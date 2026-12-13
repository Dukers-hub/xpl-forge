"""LLM-assisted translation of Ghidra pseudocode into compilable C++17.

The rewriter works in call-graph order (callees first), gives the model the
XPLM signatures, plugin strings and already translated callees, and validates
each result before writing ``src/plugin.cpp``. Anything that cannot be
translated safely becomes a clearly marked stub, never silently broken code.
"""

from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field as dataclass_field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import TOOL_NAME, __version__
from .errors import PipelineCancelledError, ProjectLayoutError
from .full_translation import address_number, addressed_strings, dependency_layers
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
EMPTY_PSEUDOCODE_REASON = (
    "empty Ghidra decompilation (likely thunk or non-code block)"
)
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

// Ghidra writes LOCK()/UNLOCK() pseudo-calls around atomic x86 instructions.
// They are hints, not callable functions, so they become no-ops here unless the
// translated logic uses std::atomic or Interlocked* operations.
inline void lock_hint() {}
inline void unlock_hint() {}

}  // namespace xplforge
"""

LOCK_FALLBACK_BLOCK = """\
// Keep Ghidra's atomic pseudo-calls compiling if the rewriter misses one.
#ifndef LOCK
#  define LOCK() xplforge::lock_hint()
#endif
#ifndef UNLOCK
#  define UNLOCK() xplforge::unlock_hint()
#endif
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
_C_TYPE_KEYWORDS = {
    "void", "char", "short", "int", "long", "float", "double", "bool",
    "signed", "unsigned", "const", "volatile", "struct", "class", "enum",
}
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
_GCC_STARTUP_SYMBOLS = {
    "_start", "_init", "_fini", "__main", "__libc_start_main", "frame_dummy",
    "__do_global_dtors_aux", "__libc_csu_init", "__libc_csu_fini",
    "_pei386_runtime_relocator", "__gcc_register_frame", "__gcc_deregister_frame",
    "register_tm_clones", "deregister_tm_clones",
}
_CALLBACK_REGISTRATION = {
    "XPLMRegisterFlightLoopCallback", "XPLMCreateWindowEx",
    "XPLMCreateMenu", "XPLMRegisterCommandHandler",
}
_CPP_TOKENS = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?P<address>\b0[xX][0-9a-fA-F]+\b)|(?P<name>[A-Za-z_]\w*)""",
    re.DOTALL,
)
_HANDLE_ASSIGNMENT = re.compile(
    r"\b(DAT_[0-9a-fA-F]+)\s*=\s*(?:\([^();]*\)\s*)*"
    r"(XPLMFindDataRef|XPLMFindCommand|XPLMCreateCommand)\s*\("
)
_TRIVIAL_BODY = re.compile(
    r"(?:(?:return\s*(?:(?:\([^()]+\)\s*)*"
    r"(?:[-+]?(?:0x[0-9a-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d+)?)[ulf]*"
    r"|false|true|nullptr|\{\s*\}))?\s*;)|;)?",
    re.IGNORECASE,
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
    callees: list[str] = dataclass_field(default_factory=list)
    status: str = "pending"
    todo_count: int = 0
    notes: list[str] = dataclass_field(default_factory=list)
    signature: str = ""
    code: str = ""
    decoded_signature: str = ""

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
    warnings: list[str] = dataclass_field(default_factory=list)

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


def _bare_symbol(name: str) -> str:
    """Strip thunk/import decorations from a Ghidra symbol name."""

    return name.removeprefix("thunk_").removeprefix("__imp_").split("@", 1)[0].lstrip("_")


def _parameter_names(declaration: str) -> list[str] | None:
    """Return the parameter names of a declaration, or ``None`` if any is unnamed."""

    opening = declaration.find("(")
    if opening == -1:
        return None
    closing = match_brace(declaration, opening)
    if closing == -1:
        return None
    inner = declaration[opening + 1:closing].strip()
    if inner in {"", "void"}:
        return []
    names: list[str] = []
    for chunk in inner.split(","):
        part = chunk.strip()
        if not part or part == "...":
            return None
        tokens = re.findall(r"[A-Za-z_]\w*", part)
        if not tokens or tokens[-1] in _C_TYPE_KEYWORDS:
            return None
        if len(tokens) < 2 and not part.endswith("*"):
            return None
        names.append(tokens[-1])
    return names


def _returns_void(declaration: str, name: str) -> bool:
    """True when the declaration before ``name`` ends in ``void``."""

    prefix = declaration[: declaration.find(name)].rstrip()
    return bool(re.search(r"\bvoid$", prefix))


def _sanitize_decompiler_calls(text: str) -> str:
    """Replace Ghidra atomic pseudo-calls and void dereferences."""

    text = re.sub(r"\bLOCK\s*\(\s*\)", "xplforge::lock_hint()", text)
    text = re.sub(r"\bUNLOCK\s*\(\s*\)", "xplforge::unlock_hint()", text)
    return re.sub(r"(\*+\s*\(\s*)void(\s*\*+)", r"\1uint8_t\2", text)


def _msvc_crt_name(name: str) -> str:
    name = name.removeprefix("thunk_").removeprefix("__imp_").split("@", 1)[0].lstrip("_")
    return name if name in _MSVC_CRT_SYMBOLS or name.startswith("scrt_") else ""


def _cpp_identifiers(text: str) -> set[str]:
    return {match["name"] for match in _CPP_TOKENS.finditer(text) if match["name"]}


def _code_references(text: str) -> set[str]:
    return {token for match in _CPP_TOKENS.finditer(text) if (token := match["name"] or match["address"])}


def _trivial_function(text: str) -> bool:
    opening = find_body_open(text)
    if opening == -1:
        return False
    closing = match_brace(text, opening)
    if closing == -1:
        return False
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", text[opening + 1:closing], flags=re.DOTALL)
    return _TRIVIAL_BODY.fullmatch(body.strip()) is not None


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
        max_functions: int | None = None,
        progress: Callable[[str], None] | None = None,
        *,
        full_translate: bool = False,
        single_file: bool = False,
        translation_progress: Callable[[int, int], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.manifest = self._load_manifest()
        self.callgraph = self._load_callgraph()
        self.mode = str(self.callgraph.get("mode", "ghidra"))
        self.decompiled_dir = self.project_dir / "decompiled"
        self.sdk_dir = resolve_sdk_dir(sdk_dir)
        self.include_all = include_all
        self.full_translate = full_translate
        self.single_file = single_file
        self.max_functions = 200 if max_functions is None and not full_translate else max_functions
        self.progress = progress or (lambda _message: None)
        self.translation_progress = translation_progress or (lambda _done, _total: None)
        self.warnings: list[str] = []
        self.units: list[FunctionUnit] = []
        self.units_by_name: dict[str, FunctionUnit] = {}
        self.sdk_prototypes: dict[str, str] = load_header_signatures(self.sdk_dir) if self.sdk_dir else {}
        self.llm = llm if llm is not None else LLMClient()
        self.metadata = self._extract_plugin_metadata()
        self.existing_report: dict[str, Any] = {}
        self._entries: dict[str, FunctionUnit] = {}
        self._load_units()
        self.full_context: dict[str, dict[str, str]] = {}
        self.full_dependencies: dict[str, set[str]] = {}
        self.cancel_event = cancel_event or threading.Event()

    def _raise_if_cancelled(self) -> None:
        """Stop between LLM calls so a stop request does not spend more tokens."""

        if self.cancel_event.is_set():
            raise PipelineCancelledError("Pipeline cancelled by user.")

    @classmethod
    def for_repair(cls, project_dir: str | Path, **kwargs: Any) -> Reconstructor:
        """Reuse the mode and selection of the generated source being repaired."""
        try:
            report = read_json(Path(project_dir) / "reconstruction_report.json")
        except (OSError, ValueError):
            report = {}
        options = report.get("options", {}) if isinstance(report, dict) else {}
        return cls(
            project_dir,
            full_translate=bool(options.get("full_translate")),
            single_file=bool(options.get("single_file")),
            include_all=bool(options.get("include_all")),
            max_functions=options.get("max_functions"),
            **kwargs,
        )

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
            if _msvc_crt_name(original) or (self.full_translate and original in _GCC_STARTUP_SYMBOLS):
                skipped_crt.append(original)
                continue
            if not (self.include_all or self.full_translate) and original not in reachable:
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
                decoded_signature=str(record.get("signature") or ""),
            )
            self.units.append(unit)
            self.units_by_name[name] = unit
            if unit.is_entry_point:
                self._entries[original] = unit

        if skipped_crt:
            self.warnings.append("Skipped CRT definitions: " + ", ".join(sorted(set(skipped_crt))))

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

        if self.max_functions is not None and len(self.units) > self.max_functions:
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
        if not self.full_translate:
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

    def _prepare_full_context(self) -> None:
        try:
            symbols = read_json(self.decompiled_dir / "symbols.json")
        except (OSError, ValueError):
            symbols = {}
        if not isinstance(symbols, dict):
            symbols = {}
        strings = addressed_strings(self.manifest, symbols, self.callgraph.get("image_base"))
        addresses = {
            address_number(unit.address): unit.name for unit in self.units
            if address_number(unit.address) is not None
        }
        aliases = {unit.original_name: unit.name for unit in self.units}
        aliases.update({unit.name: unit.name for unit in self.units})
        pointer_targets = {
            address_number(address): aliases[symbol]
            for address, symbol in symbols.get("function_pointers", {}).items() if symbol in aliases
        }
        signatures: dict[str, str] = {}
        globals_: dict[str, str] = {}
        types: dict[str, str] = {}
        literals: dict[str, str] = {}
        handles: dict[str, str] = {}
        for unit in self.units:
            for symbol, call in _HANDLE_ASSIGNMENT.findall(unit.pseudocode):
                kind = "XPLMDataRef" if call == "XPLMFindDataRef" else "XPLMCommandRef"
                handles[symbol] = kind
                globals_[symbol] = f"static {kind} {symbol} = nullptr;"

        self.full_dependencies = {unit.name: set() for unit in self.units}
        for edge in self.callgraph.get("edges", []):
            caller, callee = aliases.get(edge.get("from")), aliases.get(edge.get("to"))
            if caller and callee and caller != callee:
                self.full_dependencies[caller].add(callee)

        for unit in self.units:
            referenced = _code_references(unit.pseudocode) | set(unit.callees)
            for token in sorted(referenced):
                if not token.startswith(("DAT_", "FUN_", "LAB_", "PTR_", "0x", "0X")):
                    continue
                address = address_number(token)
                if address in pointer_targets:
                    aliases[token] = pointer_targets[address]
                elif address in addresses and token.startswith(("FUN_", "LAB_", "0x", "0X")):
                    aliases[token] = addresses[address]
                elif address in strings and token.startswith("DAT_") and token not in handles:
                    literals[token] = strings[address]
                    globals_[token] = f"static const char {token}[] = {_cpp_string(strings[address])};"
            self.full_dependencies[unit.name].update(
                target for symbol in referenced if (target := aliases.get(symbol)) and target != unit.name
            )

        self.full_context = {
            "signatures": signatures, "globals": globals_, "types": types,
            "strings": literals, "handles": handles, "aliases": aliases,
        }

    def _full_system_prompt(self, sdk_names: list[str]) -> str:
        return "\n".join([
            "Translate one decompiled X-Plane function to complete, idiomatic C++17.",
            'Return a JSON object with "code" (one complete function), "types" (a map of type names to C++ definitions),',
            'and "globals" (a map of shared variable names to C++ definitions). Use empty maps when appropriate.',
            "Preserve every branch, loop, calculation and XPLM call, including indirect callbacks passed as values.",
            "Keep the target function's name, parameter types and return type consistent with its call sites and ABI.",
            "No stubs, placeholder returns, guessed APIs, unresolved binary addresses, TODO bodies, or omitted logic.",
            "Only use an empty or constant-return body if that is the actual behavior in the input.",
            "Reuse shared declarations and translated signatures exactly. Define each new shared type or variable once.",
            "Ghidra writes LOCK() and UNLOCK() pseudo-calls around atomic x86 instructions. Translate them into",
            "std::atomic operations or the matching Interlocked* call; never leave a literal LOCK() or UNLOCK() call.",
            "Never dereference a void pointer: cast it to a typed pointer first, for example *(uint8_t *)ptr.",
            "Keep shared variable identifiers from the original pseudocode so other functions can reference them.",
            "Skip compiler-managed CRT startup and replace foreign TLS with native C++ storage if the logic requires it.",
            "Use the canonical callback names in the supplied address map. Use resolved string arrays without taking their address.",
            "Use fixed-width integer types and the SDK prototypes. Do not include headers or preprocessor directives.",
            "SDK prototypes:",
            prompt_table(sdk_names) or "(none)",
        ])

    def _full_user_prompt(
        self, unit: FunctionUnit, context: dict[str, dict[str, str]], feedback: str,
    ) -> str:
        identifiers = _code_references(unit.pseudocode)
        dependencies = self.full_dependencies[unit.name]
        shared = {
            "callees": {
                name: context["signatures"].get(name) or self.units_by_name[name].decoded_signature
                for name in sorted(dependencies)
            },
            "callbacks": {key: context["aliases"][key] for key in sorted(identifiers & context["aliases"].keys())},
            "types": context["types"],
            "globals": {key: value for key, value in context["globals"].items() if key in identifiers},
            "handles": {key: value for key, value in context["handles"].items() if key in identifiers},
            "strings": {key: value for key, value in context["strings"].items() if key in identifiers},
            **self._hints_for(unit),
        }
        entry = self._entry_for(unit)
        signature = ENTRY_POINTS[entry].prototype if entry else unit.decoded_signature
        return "\n".join([
            f"Function: {unit.original_name}", f"Emit function name: {unit.name}",
            f"Required signature: {context['signatures'].get(unit.name) or signature}",
            f"Target: {self.manifest.get('plugin', {}).get('platform', 'unknown')}",
            "Shared context:", json.dumps(shared, ensure_ascii=True),
            "Ghidra pseudocode:", unit.pseudocode,
            feedback,
        ])

    def _full_translation(
        self, unit: FunctionUnit, context: dict[str, dict[str, str]], feedback: str = "",
    ) -> tuple[str, str, dict[str, dict[str, str]]]:
        system = self._full_system_prompt(self._used_sdk_names(unit.pseudocode))
        for attempt in range(2):
            self._raise_if_cancelled()
            try:
                answer = self.llm.complete_json(system, self._full_user_prompt(unit, context, feedback))
                return self._validate_full_response(unit, context, answer)
            except LLMError as exc:
                if attempt:
                    raise LLMError(f"Full translation failed for {unit.name}: {exc}") from exc
                feedback += f"\nFix the previous response: {exc}"
        raise AssertionError("Full translation did not complete")

    def _validate_full_response(
        self, unit: FunctionUnit, context: dict[str, dict[str, str]], answer: dict[str, Any],
    ) -> tuple[str, str, dict[str, dict[str, str]]]:
        code = answer.get("code")
        finalized = self._finalize(code, unit) if isinstance(code, str) else None
        if finalized is None:
            raise LLMError("A complete function definition is required.")
        signature, code = finalized
        problems = self._validate(unit, signature, code, strict=False)
        if TODO_MARKER in code or (_trivial_function(code) and not _trivial_function(unit.pseudocode)):
            problems.append("the response replaced original logic with a stub")
        original_symbols = _code_references(unit.pseudocode)
        translated_symbols = _code_references(code)
        registration = original_symbols & _CALLBACK_REGISTRATION
        if registration:
            missing_registrations = registration - translated_symbols
            if missing_registrations:
                problems.append("preserve callback registration through " + ", ".join(sorted(missing_registrations)))
            aliases = context["aliases"]
            callback_targets = {aliases[name] for name in original_symbols & aliases.keys()} - {unit.name}
            if callback_targets - translated_symbols:
                problems.append("retain the referenced callbacks: " + ", ".join(sorted(callback_targets - translated_symbols)))
        expected = context["signatures"].get(unit.name)
        if expected and expected != signature:
            problems.append(f"keep the existing signature {expected}")

        declarations: dict[str, dict[str, str]] = {}
        for field in ("types", "globals"):
            values = answer.get(field, {})
            if not isinstance(values, dict):
                raise LLMError(f"{field} must be an object of named C++ declarations.")
            declarations[field] = {}
            for name, definition in values.items():
                if (
                    not re.fullmatch(r"[A-Za-z_]\w*", name) or not isinstance(definition, str)
                    or not definition.rstrip().endswith(";")
                    or re.search(r"(?m)^\s*#", definition) or TODO_MARKER in definition
                    or name not in _cpp_identifiers(definition) or name in self.units_by_name
                ):
                    raise LLMError(f"Invalid shared {field} declaration for {name!r}.")
                definition = definition.strip()
                if name in context[field] and definition != context[field][name]:
                    problems.append(f"reuse the existing {name} declaration exactly")
                declarations[field][name] = definition

        known = set(self.units_by_name) | context["globals"].keys() | context["types"].keys()
        known.update(declarations["globals"], declarations["types"])
        declaration_code = "\n".join(definition for values in declarations.values() for definition in values.values())
        for name in sorted(_code_references(code + "\n" + declaration_code) - known):
            if (
                name in _MSVC_TLS_SYMBOLS or (name != "atexit" and _msvc_crt_name(name))
                or name in _GCC_STARTUP_SYMBOLS or self.full_context["aliases"].get(name, name) != name
                or any(artifact in name for artifact in DECOMPILER_ARTIFACTS)
                or re.fullmatch(r"param_\d+", name)
            ):
                problems.append(f"unresolved decompiler symbol {name}")
                break
        if problems:
            raise LLMError("; ".join(problems))
        return signature, code, declarations

    def _accept_full_translation(
        self, unit: FunctionUnit, translation: tuple[str, str, dict[str, dict[str, str]]],
    ) -> None:
        signature, code, declarations = translation
        for field, values in declarations.items():
            for name, definition in values.items():
                existing = self.full_context[field].get(name, definition)
                if existing != definition:
                    raise LLMError(f"{unit.name} disagreed on shared declaration {name}.")
        for field, values in declarations.items():
            self.full_context[field].update(values)
        self.full_context["signatures"][unit.name] = signature
        unit.signature, unit.code = signature, code
        unit.status = "translated"
        unit.todo_count = 0

    def _reconstruct_full(self) -> list[FunctionUnit]:
        if not self.llm.available:
            raise LLMError("Full translation requires a configured LLM provider.")
        if self.mode == "assembly":
            raise ProjectLayoutError("Full translation requires Ghidra pseudocode. Re-run Decode with Ghidra.")

        self._prepare_full_context()
        # Ghidra returns no C text for some functions (import thunks, jmp
        # wrappers, switch tables). Emit a wrapper or a marked stub instead of
        # aborting the whole run.
        skipped: set[str] = set()
        stubbed: list[FunctionUnit] = []
        for unit in self.units:
            if unit.pseudocode.strip():
                continue
            skipped.add(unit.name)
            self._stub_empty_pseudocode(unit)
            if not unit.is_entry_point:
                stubbed.append(unit)
        if stubbed:
            self.warnings.append(
                f"{len(stubbed)} function(s) had empty Ghidra pseudocode; "
                "emitted import wrappers or TODO stubs."
            )
        graph = {
            name: {callee for callee in callees if callee in self.full_dependencies and callee not in skipped}
            for name, callees in self.full_dependencies.items()
            if name not in skipped
        }
        ordered: list[FunctionUnit] = list(stubbed)
        self.translation_progress(len(ordered), len(self.units))
        with ThreadPoolExecutor(max_workers=6) as pool:
            for layer in dependency_layers(graph):
                self._raise_if_cancelled()
                snapshot = {field: values.copy() for field, values in self.full_context.items()}
                pending = [
                    (self.units_by_name[name], pool.submit(self._full_translation, self.units_by_name[name], snapshot))
                    for name in layer
                ]
                try:
                    for unit, future in pending:
                        self._raise_if_cancelled()
                        translation = future.result()
                        try:
                            self._accept_full_translation(unit, translation)
                        except LLMError as conflict:
                            translation = pool.submit(
                                self._full_translation, unit, self.full_context, str(conflict),
                            ).result()
                            self._accept_full_translation(unit, translation)
                        ordered.append(unit)
                        self.translation_progress(len(ordered), len(self.units))
                        self.progress(f"Translated {len(ordered)} / {len(self.units)} functions")
                except Exception:
                    for _, future in pending:
                        future.cancel()
                    raise
        return ordered

    # -- functions without pseudocode -----------------------------------

    def _external_names(self) -> set[str]:
        """Names of imported functions recorded by the Ghidra decoder."""

        try:
            symbols = read_json(self.decompiled_dir / "symbols.json")
        except (OSError, ValueError):
            return set()
        if not isinstance(symbols, dict):
            return set()
        values = symbols.get("external_functions", [])
        if isinstance(values, dict):
            values = list(values)
        names: set[str] = set()
        for value in values or []:
            if isinstance(value, dict):
                value = value.get("name")
            if isinstance(value, str) and value:
                names.add(value)
        return names

    def _import_target(self, unit: FunctionUnit) -> str:
        """Return the import a thunk-like function forwards to, if any."""

        external = self._external_names()
        for name in [*unit.callees, unit.original_name]:
            if not name:
                continue
            for form in (name, _bare_symbol(name)):
                if form in external:
                    return form
        return ""

    def _declaration_for(self, unit: FunctionUnit) -> str:
        """Turn the decoded Ghidra signature into a C++ declaration."""

        decoded = (unit.decoded_signature or "").strip().rstrip(";")
        if not decoded:
            return ""
        decoded = " ".join(normalize_artifacts(decoded)[0].split())
        if unit.original_name and unit.original_name != unit.name:
            decoded = re.sub(
                r"\b" + re.escape(unit.original_name) + r"\s*\(", unit.name + "(", decoded, count=1,
            )
        if re.search(r"\b" + re.escape(unit.name) + r"\s*\(", decoded) is None:
            return ""
        if not re.match(r"(?:\[\[[^\]]*\]\]\s*)*static\b", decoded):
            decoded = "[[maybe_unused]] static " + decoded
        return decoded

    def _external_wrapper(self, unit: FunctionUnit, target: str) -> tuple[str, str] | None:
        """Return ``(signature, code)`` for a thunk that forwards to an import."""

        declaration = self._declaration_for(unit)
        prototype = self.sdk_prototypes.get(target) or prototype_for(target) or ""
        if not declaration or not prototype:
            return None
        arguments = _parameter_names(declaration)
        parameters = _parameter_names(prototype)
        if arguments is None or parameters is None or len(arguments) != len(parameters):
            return None
        call = f"{target}({', '.join(arguments)})"
        statement = f"    {call};" if _returns_void(declaration, unit.name) else f"    return {call};"
        code = "\n".join([
            declaration + " {",
            f"    // Empty Ghidra decompilation: import thunk forwarding to {target}.",
            statement,
            "}",
        ])
        return declaration, code

    def _stub_empty_pseudocode(self, unit: FunctionUnit) -> None:
        """Recover a function that Ghidra could not decompile, or stub it."""

        if self._entry_for(unit):
            self._apply_stub(unit, EMPTY_PSEUDOCODE_REASON)
            self.full_context["signatures"][unit.name] = unit.signature
            return
        target = self._import_target(unit)
        wrapper = self._external_wrapper(unit, target) if target else None
        if wrapper is not None:
            unit.signature, unit.code = wrapper
            unit.notes.append(f"empty Ghidra pseudocode; forwarded to import {target}")
        else:
            declaration = self._declaration_for(unit)
            if declaration:
                unit.signature = declaration
                unit.code = declaration + "\n" + _runtime_stub(declaration, unit.name, EMPTY_PSEUDOCODE_REASON)
            else:
                self._apply_stub(unit, EMPTY_PSEUDOCODE_REASON)
            unit.notes.append(EMPTY_PSEUDOCODE_REASON)
            if target:
                unit.notes.append(f"Ghidra calls external function {target}; add a manual wrapper if required")
        unit.status = "stub"
        unit.todo_count = unit.code.count(TODO_MARKER)
        self.full_context["signatures"][unit.name] = unit.signature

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
            "- Replace Ghidra LOCK()/UNLOCK() pseudo-calls with std::atomic or Interlocked* operations.",
            "- Never dereference a void pointer; cast it to a typed pointer first.",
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

        cleaned = _sanitize_decompiler_calls(strip_fences(text))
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
            if not self.full_translate:
                body = _normalize_msvc_runtime(body, signature, entry_name)
            return signature, signature + "\n" + body

        declaration = re.sub(r'\bextern\s+"C"\s*', "", declaration)
        if not re.match(r"(?:\[\[[^\]]*\]\]\s*)*static\b", declaration):
            declaration = "[[maybe_unused]] static " + declaration
        if re.search(r"\b" + re.escape(unit.name) + r"\s*\(", declaration) is None:
            unit.notes.append("translated declaration does not contain the function name")
            return None
        if not self.full_translate:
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
        self._raise_if_cancelled()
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
                    self._raise_if_cancelled()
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

        self._raise_if_cancelled()
        dependency_order = self._reconstruct_full() if self.full_translate else self._dependency_order()
        ordered = [unit for unit in dependency_order if not unit.is_entry_point] + [
            self._entries[name] for name in REQUIRED_ENTRY_POINTS if name in self._entries
        ]

        if not self.full_translate:
            total = len(ordered)
            for index, unit in enumerate(ordered, start=1):
                self._raise_if_cancelled()
                self.progress(f"[{index}/{total}] {unit.name} ({'+'.join(unit.callees[:3]) or 'no calls'})")
                self._translate_unit(unit)

        source_path = ensure_dir(self.project_dir / "src") / "plugin.cpp"
        headers = self._required_headers()
        source = self._render_source(ordered, headers)
        if self.single_file:
            combined = "\n\n".join(
                f"// {unit.original_name} @ {unit.address}\n{unit.pseudocode.rstrip()}"
                for unit in sorted(ordered, key=lambda item: item.order) if unit.pseudocode.strip()
            )
            write_text(self.decompiled_dir / "pseudocode_all.c", combined + "\n")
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
        self.existing_report = {}
        return result

    def _required_headers(self) -> list[str]:
        headers = list(CORE_HEADERS)
        tokens: set[str] = set()
        for unit in self.units:
            tokens.update(self._used_sdk_names(unit.code))
        for field in ("types", "globals"):
            for definition in self.full_context.get(field, {}).values():
                tokens.update(self._used_sdk_names(definition))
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
            "#include <atomic>",
            "#if defined(IBM)",
            "#  ifndef NOMINMAX",
            "#    define NOMINMAX",
            "#  endif",
            "#  include <windows.h>",
            "#endif",
            "",
        ]
        lines.extend(f'#include "{header}"' for header in headers)
        lines.extend(["", PLUGIN_API_BLOCK, HELPER_BLOCK, LOCK_FALLBACK_BLOCK, ""])
        if self.full_translate:
            lines.extend([self._shared_section("types", self.full_context["types"]), ""])
        for unit in ordered:
            if unit.signature:
                lines.append(unit.signature + ";")
        lines.append("")
        if self.full_translate:
            lines.extend([self._shared_section("globals", self.full_context["globals"]), ""])
        for unit in ordered:
            start = _MARKER_START.format(name=unit.name, address=unit.address)
            end = _MARKER_END.format(name=unit.name)
            lines.extend([start, unit.code, end, ""])
        return "\n".join(lines).rstrip() + "\n"

    @staticmethod
    def _shared_section(field: str, declarations: dict[str, str]) -> str:
        return "\n".join([
            f"// >>> xpl-forge shared {field}",
            *declarations.values(),
            f"// <<< xpl-forge shared {field}",
        ])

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
                "options": {
                    "full_translate": self.full_translate,
                    "single_file": self.single_file,
                    "include_all": self.include_all,
                    "max_functions": self.max_functions,
                },
                "shared_declarations": {field: self.full_context.get(field, {}) for field in ("types", "globals")},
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

        self._raise_if_cancelled()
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
        if self.full_translate:
            return self._repair_full_function(unit, feedback)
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

    def _repair_full_function(self, unit: FunctionUnit, feedback: str) -> bool:
        if not self.full_context:
            self._prepare_full_context()
            self.full_context["signatures"].update(
                (item.name, item.signature) for item in self.units if item.signature
            )
            for field in ("types", "globals"):
                self.full_context[field].update(
                    self.existing_report.get("shared_declarations", {}).get(field, {})
                )
        try:
            signature, code, proposed = self._full_translation(unit, self.full_context, feedback)
        except LLMError as exc:
            self.warnings.append(str(exc))
            return False
        shared = {field: self.full_context[field] | proposed[field] for field in ("types", "globals")}
        if not self._replace_unit_in_source(unit, code=code, shared=shared):
            return False
        self.full_context.update(shared)
        self.full_context["signatures"][unit.name] = signature
        unit.signature, unit.code = signature, code
        unit.status = "repaired"
        unit.todo_count = 0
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
        if self.full_translate:
            data["shared_declarations"] = {field: self.full_context[field] for field in ("types", "globals")}
        write_json(path, data)
        self.existing_report = data

    def _replace_unit_in_source(
        self,
        unit: FunctionUnit,
        *,
        code: str | None = None,
        shared: dict[str, dict[str, str]] | None = None,
    ) -> bool:
        source_path = self.project_dir / "src" / "plugin.cpp"
        if not source_path.is_file():
            return False
        text = read_text(source_path)
        start = re.escape(_MARKER_START.format(name=unit.name, address=unit.address))
        end = re.escape(_MARKER_END.format(name=unit.name))
        pattern = re.compile(start + r".*?" + end, re.DOTALL)
        body = unit.code if code is None else code
        replacement = _MARKER_START.format(name=unit.name, address=unit.address) + "\n" + body + "\n" + _MARKER_END.format(name=unit.name)
        new_text, count = pattern.subn(lambda _match: replacement, text, count=1)
        if not count:
            return False
        if shared is not None:
            for field, declarations in shared.items():
                boundary = re.compile(rf"// >>> xpl-forge shared {field}\n.*?// <<< xpl-forge shared {field}", re.DOTALL)
                new_text, count = boundary.subn(lambda _match: self._shared_section(field, declarations), new_text, count=1)
                if not count:
                    return False
            tokens = self._used_sdk_names(body + "\n" + "\n".join(
                definition for declarations in shared.values() for definition in declarations.values()
            ))
            new_headers = sorted({header_for(token) or type_header(token) or "" for token in tokens} - {""})
            includes = "".join(f'#include "{header}"\n' for header in new_headers if f'#include "{header}"' not in text)
            new_text = new_text.replace('#include "XPLMPlugin.h"', includes + '#include "XPLMPlugin.h"', 1)
        write_text(source_path, new_text)
        return True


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
    max_functions: int | None = None,
    progress: Callable[[str], None] | None = None,
    *,
    full_translate: bool = False,
    single_file: bool = False,
    cancel_event: threading.Event | None = None,
) -> ReconstructResult:
    """Convenience wrapper around :class:`Reconstructor`."""

    return Reconstructor(
        project_dir=project_dir,
        sdk_dir=sdk_dir,
        llm=llm,
        include_all=include_all,
        max_functions=max_functions,
        progress=progress,
        full_translate=full_translate,
        single_file=single_file,
        cancel_event=cancel_event,
    ).reconstruct()
