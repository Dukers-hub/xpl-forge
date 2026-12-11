"""LLM-assisted translation of Ghidra pseudocode into compilable C++17.

The rewriter works in call-graph order (callees first), gives the model the
XPLM signatures, plugin strings and already translated callees, and validates
each result before writing ``src/plugin.cpp``. Anything that cannot be
translated safely becomes a clearly marked stub, never silently broken code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import TOOL_NAME, __version__
from .errors import ProjectLayoutError
from .llm_client import LLMClient, LLMError
from .sdk_reference import (
    DECOMPILER_ARTIFACTS,
    ENTRY_POINTS,
    GHIDRA_TYPE_MAP,
    REQUIRED_ENTRY_POINTS,
    RETURN_TYPES,
    header_for,
    load_header_signatures,
    resolve_sdk_dir,
    prototype_for,
    prompt_table,
    type_header,
)
from .util import ensure_dir, read_json, read_text, sanitize_identifier, truncate, utc_now_iso, write_json, write_text

TODO_MARKER = "// TODO: MANUAL_REVIEW"
MAX_PSEUDOCODE_CHARS = 14000

CORE_HEADERS = (
    "XPLMPlugin.h",
    "XPLMDataAccess.h",
    "XPLMProcessing.h",
    "XPLMUtilities.h",
)

PLUGIN_API_BLOCK = """\
#if defined(_WIN32)
#  define PLUGIN_API __declspec(dllexport)
#elif defined(__GNUC__)
#  define PLUGIN_API __attribute__((visibility("default")))
#else
#  define PLUGIN_API
#endif
"""

HELPER_BLOCK = """\
namespace xplforge {

// Ghidra CONCAT44(high, low) is a 64-bit value built from two 32-bit halves.
template <typename High, typename Low>
constexpr uint64_t concat44(High high, Low low) {
    return (static_cast<uint64_t>(static_cast<uint32_t>(high)) << 32) |
           static_cast<uint32_t>(low);
}

template <typename High, typename Low>
constexpr uint32_t concat22(High high, Low low) {
    return (static_cast<uint32_t>(static_cast<uint16_t>(high)) << 16) |
           static_cast<uint16_t>(low);
}

template <typename High, typename Low>
constexpr uint32_t concat13(High high, Low low) {
    return (static_cast<uint32_t>(static_cast<uint8_t>(high)) << 24) |
           (static_cast<uint32_t>(low) & 0x00FFFFFFu);
}

// SUB84 is a 64-bit subtraction from a 128-bit value in Ghidra output.
template <typename First, typename Second>
constexpr uint64_t sub84(First first, Second second) {
    return static_cast<uint64_t>(first) - static_cast<uint64_t>(second);
}

// Last-resort replacement for an artifact without a safe mapping. Every use is
// flagged with a TODO marker by the rewriter.
template <typename... Args>
constexpr uint64_t unresolved_artifact(Args...) {
    return 0;
}

}  // namespace xplforge
"""

_ARTIFACT_CALLS = {
    "CONCAT44": "xplforge::concat44",
    "CONCAT22": "xplforge::concat22",
    "CONCAT13": "xplforge::concat13",
    "SUB84": "xplforge::sub84",
    "SUB168": "xplforge::unresolved_artifact",
    "SUB41": "xplforge::unresolved_artifact",
    "__PAIR__": "xplforge::unresolved_artifact",
}

_SIGNATURE_RE = re.compile(r"^[a-z][a-z0-9_]{0,32}(?:\.[A-Za-z0-9_\-]{1,40}){2,}$")
_VERSION_RE = re.compile(r"^[vV]?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?$")
_STRING_LITERAL_RE = re.compile(r'"((?:[^"\\\n]|\\.){2,400})"')
_FATAL_HEURISTIC_TOKENS = (
    "DAT_",
    "unaff_",
    "in_stack_",
    "extraout_",
    "uRam",
    "sRam",
    "__int128",
)
_MSVC_TLS_SYMBOLS = {"ThreadLocalStoragePointer", "_tls_index"}
_MSVC_CRT_VOID_CALLS = {
    "Init_thread_header",
    "Init_thread_footer",
    "Init_thread_abort",
    "security_check_cookie",
    "security_init_cookie",
}
_MSVC_CRT_SYMBOLS = _MSVC_CRT_VOID_CALLS | {
    "Init_thread_epoch",
    "DllMainCRTStartup",
    "tmainCRTStartup",
    "mainCRTStartup",
    "CRT_INIT",
    "atexit",
    "onexit",
    "onexitbegin",
    "onexitend",
}
_CPP_TOKENS = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?P<name>[A-Za-z_]\w*)""",
    re.DOTALL,
)

_MARKER_START = "// >>> xpl-forge function: {name} @ {address}"
_MARKER_END = "// <<< xpl-forge function: {name}"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class FunctionUnit:
    """One reconstructed function."""

    name: str
    original_name: str
    address: str
    order: int
    is_entry_point: bool
    pseudocode: str = ""
    pseudocode_path: str = ""
    callees: list[str] = field(default_factory=list)
    status: str = "pending"
    todo_count: int = 0
    notes: list[str] = field(default_factory=list)
    signature: str = ""
    code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "original_name": self.original_name,
            "address": self.address,
            "order": self.order,
            "is_entry_point": self.is_entry_point,
            "status": self.status,
            "todo_count": self.todo_count,
            "signature": self.signature,
            "pseudocode": self.pseudocode_path,
            "callees": self.callees,
            "notes": self.notes,
        }


@dataclass
class ReconstructResult:
    """Result of a reconstruction run."""

    project_dir: Path
    source_path: Path
    report_path: Path
    units: list[FunctionUnit]
    mode: str
    provider: str
    model: str
    warnings: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for unit in self.units:
            counts[unit.status] = counts.get(unit.status, 0) + 1
        return counts

    @property
    def manual_review_total(self) -> int:
        return sum(unit.todo_count for unit in self.units)


# ---------------------------------------------------------------------------
# C++ text helpers
# ---------------------------------------------------------------------------

def strip_fences(text: str) -> str:
    """Remove Markdown code fences without touching the code."""

    lines = [line for line in text.splitlines() if not line.strip().startswith("```")]
    return "\n".join(lines).strip()


def _skip_quoted(text: str, index: int) -> int:
    quote = text[index]
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1
        if char == "\n" and quote == "'":
            return index
        index += 1
    return index


def _skip_comment(text: str, index: int) -> int:
    if text.startswith("//", index):
        newline = text.find("\n", index)
        return len(text) if newline == -1 else newline + 1
    end = text.find("*/", index + 2)
    return len(text) if end == -1 else end + 2


def find_body_open(text: str, start: int = 0) -> int:
    """Return the index of the first top-level ``{`` at or after ``start``."""

    index = start
    paren_depth = 0
    while index < len(text):
        char = text[index]
        if char == "/" and index + 1 < len(text) and text[index + 1] in "/*":
            index = _skip_comment(text, index)
            continue
        if char in "\"'":
            index = _skip_quoted(text, index)
            continue
        if char == "(":
            paren_depth += 1
        elif char == ")":
            paren_depth = max(0, paren_depth - 1)
        elif char == "{" and paren_depth == 0:
            return index
        index += 1
    return -1


def match_brace(text: str, open_index: int) -> int:
    """Return the end of a brace or parenthesis group."""

    opening = text[open_index]
    closing = ")" if opening == "(" else "}"
    depth = 0
    index = open_index
    while index < len(text):
        char = text[index]
        if char == "/" and index + 1 < len(text) and text[index + 1] in "/*":
            index = _skip_comment(text, index)
            continue
        if char in "\"'":
            index = _skip_quoted(text, index)
            continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _msvc_crt_name(name: str) -> str:
    name = name.removeprefix("thunk_").removeprefix("__imp_").split("@", 1)[0].lstrip("_")
    return name if name in _MSVC_CRT_SYMBOLS or name.startswith("scrt_") else ""


def _runtime_stub(signature: str, name: str, reason: str) -> str:
    returns_void = re.search(
        r"\bvoid\s+(?:(?:__cdecl|__stdcall|__fastcall|__vectorcall)\s+)*" + re.escape(name) + r"\s*\(",
        signature,
    ) or re.search(r"->\s*void$", signature)
    return_statement = "" if returns_void else "\n    return {};"
    return "{\n    " + TODO_MARKER + ": " + reason + return_statement + "\n}"


def _normalize_msvc_runtime(body: str, signature: str, name: str) -> str:
    """Remove compiler-managed calls and replace code that depends on foreign TLS."""
    symbols = [match for match in _CPP_TOKENS.finditer(body) if match.group("name")]
    if any(match.group("name") in _MSVC_TLS_SYMBOLS for match in symbols):
        return _runtime_stub(signature, name, "MSVC TLS artifact")

    pieces: list[str] = []
    cursor = 0
    for match in symbols:
        symbol = match.group("name")
        if match.start() < cursor or symbol == "atexit":
            # The C library supplies the public atexit function.
            continue
        crt = _msvc_crt_name(symbol)
        if not crt:
            continue
        opening = match.end()
        while opening < len(body) and body[opening].isspace():
            opening += 1
        if (
            crt not in _MSVC_CRT_VOID_CALLS
            or opening == len(body)
            or body[opening] != "("
            or body[:match.start()].rstrip().endswith(("::", ".", "->"))
        ):
            return _runtime_stub(signature, name, "MSVC CRT artifact")
        closing = match_brace(body, opening)
        if closing == -1:
            return _runtime_stub(signature, name, "MSVC CRT artifact")
        # Ghidra can pass compiler-generated globals with no declarations here.
        pieces.extend((body[cursor:match.start()], "static_cast<void>(0)"))
        cursor = closing + 1

    if not pieces:
        return body
    pieces.append(body[cursor:])
    return "{\n    " + TODO_MARKER + ": MSVC CRT artifact\n" + "".join(pieces)[1:]


def extract_function_block(text: str, name: str) -> str | None:
    """Extract the full definition of ``name`` from a larger text."""

    pattern = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    for match in pattern.finditer(text):
        brace = find_body_open(text, match.start())
        if brace == -1:
            continue
        end = match_brace(text, brace)
        if end == -1:
            continue
        prefix = text[: match.start()]
        cut = max(prefix.rfind(";"), prefix.rfind("}"), prefix.rfind("\n\n"))
        start = cut + 1
        while True:
            comment = re.match(r"\s*(?://[^\n]*\n|/\*.*?\*/)", text[start:], re.DOTALL)
            if not comment:
                break
            start += comment.end()
        return text[start : end + 1].strip()
    return None


def normalize_artifacts(text: str) -> tuple[str, int]:
    """Replace Ghidra type and operator artifacts with C++17 equivalents.

    Returns the new text and the number of replacements that could not be
    mapped exactly (those become ``xplforge::unresolved_artifact``).
    """

    for ghidra_type, cpp_type in sorted(GHIDRA_TYPE_MAP.items(), key=lambda item: -len(item[0])):
        text = re.sub(r"\b" + re.escape(ghidra_type) + r"\b", cpp_type, text)

    unresolved_ops = 0

    def replace_call(match: re.Match[str]) -> str:
        nonlocal unresolved_ops
        token = match.group(1)
        replacement = _ARTIFACT_CALLS.get(token, "xplforge::unresolved_artifact")
        if replacement == "xplforge::unresolved_artifact":
            unresolved_ops += 1
        return replacement + "("

    text = re.sub(r"\b(" + "|".join(map(re.escape, _ARTIFACT_CALLS)) + r")\s*\(", replace_call, text)
    text = re.sub(r"\bcode\s*\*", "void *", text)
    return text, unresolved_ops


def has_fatal_artifacts(text: str, known_names: Iterable[str]) -> bool:
    """True when unresolved decompiler-only tokens remain."""

    scrubbed = text
    for name in sorted(known_names, key=len, reverse=True):
        if name:
            scrubbed = scrubbed.replace(name, "known_function")
    for token in _FATAL_HEURISTIC_TOKENS:
        if token in scrubbed:
            return True
    if re.search(r"\bFUN_[0-9A-Fa-f]+", scrubbed):
        return True
    return False


def merge_parameter_names(signature: str, name: str) -> str:
    """Collapse whitespace in a declaration and keep it on one line."""

    return " ".join(signature.split())


# ---------------------------------------------------------------------------
# Reconstructor
# ---------------------------------------------------------------------------

class Reconstructor:
    """Translate a decoded project into a C++17 source file."""

    def __init__(
        self,
        project_dir: str | Path,
        sdk_dir: str | Path | None = None,
        llm: LLMClient | None = None,
        include_all: bool = False,
        max_functions: int = 200,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.manifest = self._load_manifest()
        self.callgraph = self._load_callgraph()
        self.mode = str(self.callgraph.get("mode", "ghidra"))
        self.decompiled_dir = self.project_dir / "decompiled"
        self.sdk_dir = resolve_sdk_dir(sdk_dir)
        self.include_all = include_all
        self.max_functions = max_functions
        self.progress = progress or (lambda _message: None)
        self.warnings: list[str] = []
        self.units: list[FunctionUnit] = []
        self.units_by_name: dict[str, FunctionUnit] = {}
        self.sdk_prototypes: dict[str, str] = load_header_signatures(self.sdk_dir) if self.sdk_dir else {}
        self.llm = llm if llm is not None else LLMClient()
        self.metadata = self._extract_plugin_metadata()
        self.existing_report: dict[str, Any] = {}
        self._entries: dict[str, FunctionUnit] = {}
        self._load_units()

    # -- loading -------------------------------------------------------

    def _load_manifest(self) -> dict[str, Any]:
        path = self.project_dir / "manifest.json"
        if not path.is_file():
            raise ProjectLayoutError(
                f"manifest.json not found in {self.project_dir}. "
                f"Run: xpl-forge inspect <plugin.xpl> -o {self.project_dir}"
            )
        return read_json(path)

    def _load_callgraph(self) -> dict[str, Any]:
        path = self.project_dir / "decompiled" / "callgraph.json"
        if not path.is_file():
            raise ProjectLayoutError(
                f"decompiled/callgraph.json not found in {self.project_dir}. "
                f"Run: xpl-forge decode <plugin.xpl> -o {self.project_dir}"
            )
        return read_json(path)

    def _extract_plugin_metadata(self) -> dict[str, str]:
        """Infer plugin name, signature and description from strings in XPluginStart."""

        strings = self.manifest.get("strings", {})
        metadata = strings.get("metadata", {}) if isinstance(strings, dict) else {}
        stem = Path(self.manifest.get("plugin", {}).get("file_name", "plugin")).stem

        name = ""
        signature = ""
        description = ""
        start_unit = next(
            (
                function
                for function in self.callgraph.get("functions", [])
                if function.get("name") == "XPluginStart" and function.get("pseudocode")
            ),
            None,
        )
        if start_unit:
            pseudo_path = self.decompiled_dir / str(start_unit["pseudocode"])
            if pseudo_path.is_file():
                pseudocode = read_text(pseudo_path)
                literals = [match.group(1) for match in _STRING_LITERAL_RE.finditer(pseudocode)]
                for literal in literals:
                    if not signature and _SIGNATURE_RE.match(literal):
                        signature = literal
                    elif not name and 3 <= len(literal) <= 80 and literal.isascii() and "/" not in literal:
                        name = literal
                candidates = [
                    literal
                    for literal in literals
                    if len(literal) >= 20 and literal not in {name, signature}
                ]
                if candidates:
                    description = max(candidates, key=len)

        fallback_name = (metadata.get("name_candidates") or [""])[0]
        if not name:
            name = fallback_name or stem.replace("_", " ").replace("-", " ").title()
        if not signature:
            signatures = metadata.get("signatures") or []
            signature = signatures[0] if signatures else f"org.xplforge.{sanitize_identifier(stem).lower()}"
        if not description:
            descriptions = metadata.get("description_candidates") or []
            description = descriptions[0] if descriptions else "Reconstructed X-Plane plugin."
        return {
            "name": name or stem,
            "signature": signature,
            "description": description,
        }

    def _reachable_names(self, edges: list[dict[str, str]]) -> set[str]:
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            adjacency.setdefault(str(edge.get("from", "")), []).append(str(edge.get("to", "")))
        seeds = {
            str(function.get("name"))
            for function in self.callgraph.get("functions", [])
            if function.get("is_entry_point") or function.get("name") in REQUIRED_ENTRY_POINTS
        }
        if not seeds:
            seeds = {
                str(function.get("name"))
                for function in self.callgraph.get("functions", [])
                if not function.get("is_external")
            }
        reachable: set[str] = set()
        queue = list(seeds)
        index = 0
        while index < len(queue):
            name = queue[index]
            index += 1
            if not name or name in reachable or _msvc_crt_name(name):
                continue
            reachable.add(name)
            queue.extend(adjacency.get(name, []))
        return reachable

    def _load_units(self) -> None:
        functions = list(self.callgraph.get("functions", []))
        if not functions:
            raise ProjectLayoutError("The call graph has no functions. Re-run decode with Ghidra enabled.")

        reachable = self._reachable_names(list(self.callgraph.get("edges", [])))
        used_names: set[str] = set()
        skipped_crt = []
        for record in functions:
            original = str(record.get("name") or "")
            if not original:
                continue
            if record.get("is_external"):
                continue
            if _msvc_crt_name(original):
                skipped_crt.append(original)
                continue
            if not self.include_all and original not in reachable:
                continue
            address = str(record.get("address") or "0x0")
            name = sanitize_identifier(original)
            if name in used_names:
                name = f"{name}_{len(used_names)}"
            used_names.add(name)

            relative = str(record.get("pseudocode") or "")
            pseudocode = ""
            if relative:
                path = self.decompiled_dir / relative
                if path.is_file():
                    pseudocode = read_text(path)
                else:
                    self.warnings.append(f"Pseudocode file missing for {original}: {relative}")

            unit = FunctionUnit(
                name=name,
                original_name=original,
                address=address,
                order=int(record.get("order", len(self.units))),
                is_entry_point=bool(record.get("is_entry_point")) or original in REQUIRED_ENTRY_POINTS,
                pseudocode=pseudocode,
                pseudocode_path=relative,
                callees=[str(item) for item in record.get("callees", []) or []],
            )
            self.units.append(unit)
            self.units_by_name[name] = unit
            if unit.is_entry_point:
                self._entries[original] = unit

        if skipped_crt:
            self.warnings.append("Skipped MSVC CRT definitions: " + ", ".join(sorted(set(skipped_crt))))

        # Always keep the five entry points, even if the decompiler missed them.
        for entry_name in REQUIRED_ENTRY_POINTS:
            if entry_name in self._entries:
                continue
            unit = FunctionUnit(
                name=entry_name,
                original_name=entry_name,
                address="0x0",
                order=len(self.units),
                is_entry_point=True,
                notes=["entry point not found in the decompiled call graph; a stub will be emitted"],
            )
            self.units.append(unit)
            self.units_by_name[entry_name] = unit
            self._entries[entry_name] = unit
            self.warnings.append(f"Entry point {entry_name} was not found in the decode output; emitting a stub.")

        if len(self.units) > self.max_functions:
            self.warnings.append(
                f"{len(self.units)} functions selected; only {self.max_functions} will be translated."
            )
            # Never drop the five entry points, even with a very small limit.
            entry_units = [unit for unit in self.units if unit.is_entry_point]
            other_units = [unit for unit in self.units if not unit.is_entry_point]
            keep = max(0, self.max_functions - len(entry_units))
            self.units = entry_units + other_units[:keep]
            self.units_by_name = {unit.name: unit for unit in self.units}
            self._entries = {unit.original_name: unit for unit in self.units if unit.is_entry_point}

        self.units.sort(key=lambda unit: (not unit.is_entry_point, unit.order))
        self.units = self._dependency_order()
        self.units_by_name = {unit.name: unit for unit in self.units}
        self._merge_existing_report()

    def _merge_existing_report(self) -> None:
        """Load statuses from a previous reconstruction run.

        This matters when a fresh :class:`Reconstructor` is created only to
        repair compiler errors: the report must keep the other functions'
        statuses and TODO counts.
        """

        path = self.project_dir / "reconstruction_report.json"
        if not path.is_file():
            return
        try:
            data = read_json(path)
        except (OSError, ValueError):
            return
        by_name = {str(item.get("name")): item for item in data.get("functions", [])}
        for unit in self.units:
            record = by_name.get(unit.name)
            if not record:
                continue
            unit.status = str(record.get("status", unit.status))
            unit.todo_count = int(record.get("todo_count", 0))
            unit.notes = [str(note) for note in record.get("notes", [])]
            unit.signature = str(record.get("signature", ""))
        self.existing_report = data

    def _dependency_order(self) -> list[FunctionUnit]:
        """Order functions so each callee is emitted before its callers."""

        adjacency = {
            unit.name: [
                self.units_by_name[callee].name
                for callee in unit.callees
                if callee in self.units_by_name
            ]
            for unit in self.units
        }
        roots = [
            unit.name
            for unit in self.units
            if unit.is_entry_point or not any(unit.name in deps for deps in adjacency.values())
        ]
        order: list[FunctionUnit] = []
        state: dict[str, str] = {}

        def visit(root: str) -> None:
            stack: list[tuple[str, bool]] = [(root, False)]
            while stack:
                name, expanded = stack.pop()
                if expanded:
                    if state.get(name) != "done":
                        state[name] = "done"
                        order.append(self.units_by_name[name])
                    continue
                if state.get(name) in {"done", "visiting"}:
                    continue
                state[name] = "visiting"
                stack.append((name, True))
                for callee in reversed(adjacency.get(name, [])):
                    if state.get(callee) not in {"done", "visiting"}:
                        stack.append((callee, False))

        for root in roots:
            visit(root)
        for unit in self.units:
            visit(unit.name)
        return order

    # -- translation ---------------------------------------------------

    def _entry_for(self, unit: FunctionUnit) -> str | None:
        if unit.original_name in ENTRY_POINTS:
            return unit.original_name
        if unit.name in ENTRY_POINTS:
            return unit.name
        return None

    def _used_sdk_names(self, text: str) -> list[str]:
        names = set(re.findall(r"\b(XPLM[A-Za-z0-9_]+|XP[A-Z][A-Za-z0-9_]+)\b", text))
        return sorted(names)

    def _signature_line(self, name: str) -> str:
        return self.sdk_prototypes.get(name) or prototype_for(name) or f"/* unknown */ void {name}(void)"

    def _system_prompt(self, sdk_names: list[str]) -> str:
        lines = [
            "You reconstruct X-Plane 12 plugins from Ghidra pseudocode into compilable C++17.",
            "Return exactly one complete function definition. No Markdown fences. No prose.",
            "",
            "Rules:",
            "- Keep the function name and the approximate behaviour. Entry points keep their XPlugin* names.",
            "- Use XPLM types and functions from the SDK signatures below.",
            "- Use uint8_t/uint16_t/uint32_t/uint64_t/intptr_t instead of undefined types.",
            "- Replace param_1/param_2 with meaningful names when the logic makes it clear.",
            "- Keep all original side effects: DataRef writes, command handling, callbacks, logs.",
            "- Do not invent XPLM calls or globals that are not in the pseudocode.",
            "- If logic is ambiguous, keep a safe approximation and add a line comment:",
            "  " + TODO_MARKER + ": <reason>",
            "- Do not add #include lines.",
            "",
            "Required entry points:",
            "\n".join(f"- {entry.returns} {entry.name}({entry.params});" for entry in ENTRY_POINTS.values()),
            "",
            "XPLM signatures in this function:",
            prompt_table(sdk_names) or "- (none)",
        ]
        return "\n".join(lines)

    def _hints_for(self, unit: FunctionUnit) -> dict[str, list[str]]:
        strings = self.manifest.get("strings", {})
        text = unit.pseudocode
        datarefs = [value for value in strings.get("datarefs", []) if value in text][:12]
        commands = [value for value in strings.get("commands", []) if value in text][:12]
        literals = [match.group(1) for match in _STRING_LITERAL_RE.finditer(text)]
        literals = [value for value in literals if len(value) <= 200][:20]
        return {"datarefs": datarefs, "commands": commands, "literals": literals}

    def _user_prompt(self, unit: FunctionUnit, feedback: str | None = None) -> str:
        hints = self._hints_for(unit)
        callees = [
            self.units_by_name[name].signature
            for name in unit.callees
            if name in self.units_by_name and self.units_by_name[name].signature
        ]
        platform = self.manifest.get("plugin", {}).get("platform", "unknown")
        arch = self.manifest.get("binary", {}).get("arch", "unknown")
        lines = [
            f"Function: {unit.original_name}",
            f"Address: {unit.address}",
            f"Required entry point: {'yes' if unit.is_entry_point else 'no'}",
            f"Target: {platform} / {arch}",
            "",
        ]
        if unit.is_entry_point:
            entry_name = self._entry_for(unit) or unit.name
            entry = ENTRY_POINTS[entry_name]
            lines.append(f"Use this exact entry point signature: {entry.returns} {entry_name}({entry.params})")
            lines.append("")
        if hints["datarefs"]:
            lines.append("DataRefs referenced nearby:")
            lines.extend(f"- {value}" for value in hints["datarefs"])
            lines.append("")
        if hints["commands"]:
            lines.append("Commands referenced nearby:")
            lines.extend(f"- {value}" for value in hints["commands"])
            lines.append("")
        if hints["literals"]:
            lines.append("String literals nearby: " + ", ".join(repr(value) for value in hints["literals"]))
            lines.append("")
        if callees:
            lines.append("Already reconstructed callees (use these exact signatures):")
            lines.extend(f"- {signature};" for signature in callees)
            lines.append("")
        lines.append("Ghidra pseudocode:")
        lines.append("```c")
        lines.append(truncate(unit.pseudocode, MAX_PSEUDOCODE_CHARS))
        lines.append("```")
        if feedback:
            lines.append("")
            lines.append("The previous attempt failed. Fix the cause and return the full function again:")
            lines.append(truncate(feedback, 3000))
        return "\n".join(lines)

    def _translate_with_llm(self, unit: FunctionUnit, feedback: str | None = None) -> str | None:
        sdk_names = self._used_sdk_names(unit.pseudocode)
        try:
            response = self.llm.complete(self._system_prompt(sdk_names), self._user_prompt(unit, feedback))
        except LLMError as exc:
            unit.notes.append(f"LLM error: {exc}")
            self.warnings.append(f"{unit.name}: LLM error: {exc}")
            return None
        return response

    def _finalize(self, text: str, unit: FunctionUnit) -> tuple[str, str] | None:
        """Return ``(signature, full_code)`` for a candidate function body."""

        cleaned = strip_fences(text)
        cleaned = "\n".join(line for line in cleaned.splitlines() if not line.strip().startswith("#include"))
        block = extract_function_block(cleaned, unit.original_name) or extract_function_block(cleaned, unit.name)
        if block is None:
            block = cleaned.strip()
        if "{" not in block or "}" not in block:
            return None
        brace = find_body_open(block)
        if brace == -1:
            return None
        body = block[brace:]
        end = match_brace(body, 0)
        if end == -1:
            return None
        body = body[: end + 1]
        declaration = merge_parameter_names(block[:brace], unit.name)
        if not declaration:
            return None

        entry_name = self._entry_for(unit)
        if entry_name:
            entry = ENTRY_POINTS[entry_name]
            body = _rename_entry_params(body, entry.params)
            signature = f'extern "C" PLUGIN_API {entry.returns} {entry_name}({entry.params})'
            return signature, signature + "\n" + _normalize_msvc_runtime(body, signature, entry_name)

        declaration = re.sub(r'\bextern\s+"C"\s*', "", declaration)
        if not re.match(r"(?:\[\[[^\]]*\]\]\s*)*static\b", declaration):
            declaration = "[[maybe_unused]] static " + declaration
        if re.search(r"\b" + re.escape(unit.name) + r"\s*\(", declaration) is None:
            unit.notes.append("translated declaration does not contain the function name")
            return None
        body = _normalize_msvc_runtime(body, declaration, unit.name)
        return declaration, declaration + "\n" + body

    def _infer_local_types(self, text: str) -> str:
        """Type Ghidra locals that receive an XPLM function result.

        Example: ``undefined8 uVar1; ... uVar1 = XPLMFindDataRef(...);`` becomes
        ``XPLMDataRef uVar1;``. This is a best-effort improvement for offline
        translation; anything ambiguous keeps its original type and a TODO.
        """

        assignments = re.findall(
            r"\b([A-Za-z_]\w*)\s*=\s*(XPLM[A-Za-z0-9_]+|XP[A-Z][A-Za-z0-9_]+)\s*\(", text
        )
        for variable, function_name in assignments:
            return_type = RETURN_TYPES.get(function_name)
            if not return_type:
                prototype = self.sdk_prototypes.get(function_name)
                if prototype:
                    return_type = prototype.split(function_name, 1)[0].strip()
            if not return_type or return_type == "void":
                continue
            pattern = (
                r"\b(?:uint64_t|uint32_t|uint16_t|uint8_t|int64_t|int32_t|unsigned int|"
                r"long long|unsigned long long|int|void\s*\*)\s+" + re.escape(variable) + r"\b"
            )
            text = re.sub(pattern, lambda _match, rt=return_type: f"{rt} {variable}", text)
        return text

    def _validate(self, unit: FunctionUnit, signature: str, code: str, strict: bool) -> list[str]:
        problems: list[str] = []
        if re.search(r"\b" + re.escape(unit.name) + r"\s*\(", signature) is None:
            problems.append(f"signature does not declare {unit.name}")
        if code.count("{") != code.count("}"):
            problems.append("unbalanced braces")
        if "```" in code:
            problems.append("Markdown fences were not removed")
        if "#include" in code:
            problems.append("#include lines must not appear in a function body")
        if strict:
            for token in DECOMPILER_ARTIFACTS:
                if token in code:
                    problems.append(f"decompiler artifact remains: {token}")
                    break
            if re.search(r"\bparam_\d+", code):
                problems.append("decompiler parameter names remain")
        entry_name = self._entry_for(unit)
        if entry_name and entry_name not in signature:
            problems.append(f"entry point signature must name {entry_name}")
        return problems

    def _apply_stub(self, unit: FunctionUnit, reason: str, status: str = "stub") -> None:
        entry_name = self._entry_for(unit)
        metadata = self.metadata
        if entry_name:
            entry = ENTRY_POINTS[entry_name]
            signature = f'extern "C" PLUGIN_API {entry.returns} {entry_name}({entry.params})'
            lines = [
                signature,
                "{",
                f"    {TODO_MARKER}: {reason}",
                f"    // Original pseudocode: {unit.pseudocode_path or '(not available)'}",
            ]
            if entry_name == "XPluginStart":
                lines.extend(
                    [
                        "    std::snprintf(outName, 256, \"%s\", " + _cpp_string(metadata["name"]) + ");",
                        "    std::snprintf(outSig, 256, \"%s\", " + _cpp_string(metadata["signature"]) + ");",
                        "    std::snprintf(outDesc, 256, \"%s\", " + _cpp_string(metadata["description"]) + ");",
                        "    return 1;",
                    ]
                )
            elif entry_name == "XPluginEnable":
                lines.append("    return 1;")
            elif entry_name == "XPluginReceiveMessage":
                lines.append("    (void)inFromWho;")
                lines.append("    (void)inMessage;")
                lines.append("    (void)inParam;")
            elif entry.returns != "void":
                lines.append("    return 0;")
            lines.append("}")
            code = "\n".join(lines)
        else:
            signature = f"[[maybe_unused]] static void {unit.name}(void)"
            code = "\n".join(
                [
                    signature,
                    "{",
                    f"    {TODO_MARKER}: {reason}",
                    f"    // Original pseudocode: {unit.pseudocode_path or '(not available)'}",
                    "}",
                ]
            )
        unit.signature = signature
        unit.code = code
        unit.status = status
        unit.todo_count = code.count(TODO_MARKER)

    def _try_heuristic(self, unit: FunctionUnit) -> bool:
        if not unit.pseudocode.strip():
            self._apply_stub(unit, "no pseudocode was produced for this function", "stub")
            return False
        block = extract_function_block(unit.pseudocode, unit.original_name) or unit.pseudocode
        normalized, unresolved = normalize_artifacts(block)
        normalized = self._infer_local_types(normalized)
        finalized = self._finalize(normalized, unit)
        if finalized is None:
            return False
        signature, code = finalized
        problems = self._validate(unit, signature, code, strict=False)
        if problems:
            unit.notes.append("heuristic translation rejected: " + "; ".join(problems))
            return False
        known = set(self.units_by_name) | {unit.original_name}
        if has_fatal_artifacts(code, known):
            unit.notes.append("heuristic output still contained unresolved Ghidra artifacts")
            return False
        todo = (
            f"{TODO_MARKER}: heuristic translation without an LLM; verify semantics, "
            "types and variable names against the pseudocode."
        )
        if unresolved:
            todo += f" {unresolved} Ghidra operator(s) were replaced with xplforge helpers."
        unit.signature = signature
        unit.code = todo + "\n" + code
        unit.status = "heuristic"
        unit.todo_count = unit.code.count(TODO_MARKER)
        if unresolved:
            unit.notes.append(f"{unresolved} CONCAT/SUB artifact(s) replaced with helper calls")
        return True

    def _translate_unit(self, unit: FunctionUnit) -> None:
        if self.mode == "assembly":
            self._apply_stub(
                unit,
                "Ghidra pseudocode is not available (assembly fallback); install Ghidra and rerun decode.",
                "assembly_stub",
            )
            return
        if not unit.pseudocode.strip():
            self._apply_stub(unit, "no pseudocode was produced for this function", "stub")
            return

        if self.llm.available:
            response = self._translate_with_llm(unit)
            if response:
                finalized = self._finalize(response, unit)
                if finalized:
                    signature, code = finalized
                    problems = self._validate(unit, signature, code, strict=True)
                    if not problems:
                        unit.signature = signature
                        unit.code = code
                        unit.status = "translated"
                        unit.todo_count = code.count(TODO_MARKER)
                        return
                    unit.notes.append("first LLM attempt rejected: " + "; ".join(problems))
                    response = self._translate_with_llm(
                        unit, feedback="Validation errors:\n" + "\n".join(problems)
                    )
                    if response:
                        finalized = self._finalize(response, unit)
                        if finalized:
                            signature, code = finalized
                            problems = self._validate(unit, signature, code, strict=True)
                            if not problems:
                                unit.signature = signature
                                unit.code = code
                                unit.status = "translated"
                                unit.todo_count = code.count(TODO_MARKER)
                                return
                            unit.notes.append("second LLM attempt rejected: " + "; ".join(problems))
                else:
                    unit.notes.append("LLM response did not contain a function body")
            if self._try_heuristic(unit):
                unit.notes.append("LLM output was unusable; heuristic translation was used")
                return
            self._apply_stub(unit, "no valid LLM or heuristic translation was produced", "stub")
            return

        if self._try_heuristic(unit):
            self.progress(f"heuristic: {unit.name}")
            return
        self._apply_stub(unit, "offline heuristic translation could not produce valid C++ for this function", "stub")

    def reconstruct(self) -> ReconstructResult:
        """Translate all selected functions and write ``src/plugin.cpp``."""

        # Keep the five entry points last, in a predictable order, so the file
        # is easy to review.
        dependency_order = self._dependency_order()
        ordered = [unit for unit in dependency_order if not unit.is_entry_point] + [
            self._entries[name] for name in REQUIRED_ENTRY_POINTS if name in self._entries
        ]

        total = len(ordered)
        for index, unit in enumerate(ordered, start=1):
            self.progress(f"[{index}/{total}] {unit.name} ({'+'.join(unit.callees[:3]) or 'no calls'})")
            self._translate_unit(unit)

        source_path = ensure_dir(self.project_dir / "src") / "plugin.cpp"
        headers = self._required_headers()
        source = self._render_source(ordered, headers)
        write_text(source_path, source)

        report_path = self.project_dir / "reconstruction_report.json"
        result = ReconstructResult(
            project_dir=self.project_dir,
            source_path=source_path,
            report_path=report_path,
            units=ordered,
            mode=self.mode,
            provider=self.llm.config.provider,
            model=self.llm.config.model,
            warnings=self.warnings,
        )
        self._write_report(result, headers)
        return result

    def _required_headers(self) -> list[str]:
        headers = list(CORE_HEADERS)
        tokens: set[str] = set()
        for unit in self.units:
            tokens.update(self._used_sdk_names(unit.code))
        for token in sorted(tokens):
            if token in ENTRY_POINTS:
                continue
            header = header_for(token) or type_header(token)
            if header and header not in headers:
                headers.append(header)
            elif not header and token.startswith("XPLM") and token not in {
                "XPLMPluginID", "XPLMDataRef", "XPLMCommandRef",
            }:
                self.warnings.append(f"Unknown SDK symbol or type {token}; no header mapping was found.")
        return headers

    def _render_source(self, ordered: list[FunctionUnit], headers: list[str]) -> str:
        plugin = self.manifest.get("plugin", {})
        counts = {unit.status: 0 for unit in ordered}
        for unit in ordered:
            counts[unit.status] = counts.get(unit.status, 0) + 1
        lines = [
            f"// Generated by {TOOL_NAME} {__version__} from {plugin.get('file_name', 'plugin')}",
            f"// Original SHA-256: {plugin.get('sha256', 'unknown')}",
            f"// Decode mode: {self.mode} | Reconstructor: {self.llm.label}",
            f"// Functions: {len(ordered)} | Status counts: {counts}",
            "// Review every TODO: MANUAL_REVIEW marker before shipping this plugin.",
            "",
            "#include <cstdint>",
            "#include <cstdio>",
            "#include <cstdlib>",
            "#include <cstring>",
            "#include <cmath>",
            "#include <array>",
            "#include <string>",
            "#include <vector>",
            "#include <algorithm>",
            "#if defined(IBM)",
            "#  ifndef NOMINMAX",
            "#    define NOMINMAX",
            "#  endif",
            "#  include <windows.h>",
            "#endif",
            "",
        ]
        lines.extend(f'#include "{header}"' for header in headers)
        lines.extend(["", PLUGIN_API_BLOCK, HELPER_BLOCK, ""])
        for unit in ordered:
            if unit.signature:
                lines.append(unit.signature + ";")
        lines.append("")
        for unit in ordered:
            start = _MARKER_START.format(name=unit.name, address=unit.address)
            end = _MARKER_END.format(name=unit.name)
            lines.extend([start, unit.code, end, ""])
        return "\n".join(lines).rstrip() + "\n"

    def _write_report(self, result: ReconstructResult, headers: list[str]) -> None:
        counts = result.counts()
        functions = [unit.to_dict() for unit in result.units]
        todos = [
            {"function": unit.name, "count": unit.todo_count, "notes": unit.notes}
            for unit in result.units
            if unit.todo_count
        ]
        write_json(
            result.report_path,
            {
                "schema_version": 1,
                "generated_at": utc_now_iso(),
                "project_dir": str(result.project_dir),
                "source": str(result.source_path),
                "mode": result.mode,
                "llm": {
                    "provider": result.provider,
                    "model": result.model,
                    "label": self.llm.label,
                    "available": self.llm.available,
                },
                "plugin_metadata": self.metadata,
                "headers": headers,
                "counts": counts,
                "functions": functions,
                "todos": todos,
                "warnings": result.warnings,
            },
        )

    # -- compiler feedback loop ---------------------------------------

    def repair_function(self, function_name: str, compiler_error: str) -> bool:
        """Ask the LLM to fix one function using a compiler error.

        Returns ``True`` when a new, valid function body was written back into
        ``src/plugin.cpp``. Without an LLM provider this returns ``False`` and
        the compiler module reports the failure for manual review.
        """

        unit = self.units_by_name.get(function_name)
        if unit is None:
            unit = next((item for item in self.units if item.original_name == function_name), None)
        if unit is None:
            self.warnings.append(f"Cannot repair {function_name}: function is not in the project.")
            return False
        if not self.llm.available:
            return False

        feedback = (
            "Compiler error:\n"
            + compiler_error
            + "\n\nCurrent generated code:\n"
            + (unit.code or self._read_unit_code(unit))
            + "\n\nReturn a corrected complete function definition. Keep the behaviour."
        )
        response = self._translate_with_llm(unit, feedback=feedback)
        if not response:
            return False
        finalized = self._finalize(response, unit)
        if finalized is None:
            unit.notes.append("repair attempt did not return a function body")
            return False
        signature, code = finalized
        problems = self._validate(unit, signature, code, strict=True)
        if problems:
            unit.notes.append("repair attempt rejected: " + "; ".join(problems))
            return False

        previous_status = unit.status
        unit.signature = signature
        unit.code = code
        unit.status = "repaired"
        unit.todo_count = code.count(TODO_MARKER)
        unit.notes.append(f"repaired after compiler feedback (was {previous_status})")
        self._replace_unit_in_source(unit)
        self._update_report_after_repair(unit)
        return True

    def _read_unit_code(self, unit: FunctionUnit) -> str:
        """Read a function block back from ``src/plugin.cpp``."""

        source_path = self.project_dir / "src" / "plugin.cpp"
        if not source_path.is_file():
            return unit.code
        text = read_text(source_path)
        start = _MARKER_START.format(name=unit.name, address=unit.address)
        end = _MARKER_END.format(name=unit.name)
        if start not in text or end not in text:
            return unit.code
        block = text.split(start, 1)[1].split(end, 1)[0]
        unit.code = block.strip()
        return unit.code

    def _update_report_after_repair(self, unit: FunctionUnit) -> None:
        """Update only one function entry in ``reconstruction_report.json``."""

        path = self.project_dir / "reconstruction_report.json"
        data: dict[str, Any] = self.existing_report or {}
        if not data and path.is_file():
            try:
                data = read_json(path)
            except (OSError, ValueError):
                data = {}
        functions = list(data.get("functions", []))
        replaced = False
        for index, record in enumerate(functions):
            if str(record.get("name")) == unit.name:
                functions[index] = unit.to_dict()
                replaced = True
                break
        if not replaced:
            functions.append(unit.to_dict())
        data["functions"] = functions
        counts: dict[str, int] = {}
        for record in functions:
            status = str(record.get("status", "pending"))
            counts[status] = counts.get(status, 0) + 1
        data["counts"] = counts
        data["todos"] = [
            {"function": record.get("name"), "count": record.get("todo_count", 0), "notes": record.get("notes", [])}
            for record in functions
            if record.get("todo_count")
        ]
        data.setdefault("generated_at", utc_now_iso())
        data.setdefault("schema_version", 1)
        write_json(path, data)

    def _replace_unit_in_source(self, unit: FunctionUnit) -> None:
        source_path = self.project_dir / "src" / "plugin.cpp"
        if not source_path.is_file():
            return
        text = read_text(source_path)
        start = re.escape(_MARKER_START.format(name=unit.name, address=unit.address))
        end = re.escape(_MARKER_END.format(name=unit.name))
        pattern = re.compile(start + r".*?" + end, re.DOTALL)
        replacement = _MARKER_START.format(name=unit.name, address=unit.address) + "\n" + unit.code + "\n" + _MARKER_END.format(name=unit.name)
        new_text, count = pattern.subn(lambda _match: replacement, text, count=1)
        if count:
            write_text(source_path, new_text)


def _rename_entry_params(body: str, params: str) -> str:
    """Rename Ghidra ``param_N`` arguments to the real entry point names."""

    names: list[str] = []
    for chunk in params.split(","):
        parts = chunk.strip().split()
        if parts:
            names.append(parts[-1].lstrip("*"))
    for index, name in enumerate(names, start=1):
        body = re.sub(r"\bparam_" + str(index) + r"\b", name, body)
    return body


def _cpp_string(value: str) -> str:
    """Escape a Python string for a C++ string literal."""

    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def reconstruct_project(
    project_dir: str | Path,
    sdk_dir: str | Path | None = None,
    llm: LLMClient | None = None,
    include_all: bool = False,
    max_functions: int = 200,
    progress: Callable[[str], None] | None = None,
) -> ReconstructResult:
    """Convenience wrapper around :class:`Reconstructor`."""

    return Reconstructor(
        project_dir=project_dir,
        sdk_dir=sdk_dir,
        llm=llm,
        include_all=include_all,
        max_functions=max_functions,
        progress=progress,
    ).reconstruct()
