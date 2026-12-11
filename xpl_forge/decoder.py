"""Headless Ghidra decompilation with a Capstone disassembly fallback.

Ghidra is the preferred backend: it produces C-like pseudocode, a call graph
and a symbol map. When Ghidra is not installed (or fails), the decoder falls
back to Capstone and exports assembly listings with a best-effort call graph so
the pipeline can still produce a compilable skeleton.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .errors import InvalidBinaryError, ToolNotFoundError
from .inspector import describe_binary
from .sdk_reference import REQUIRED_ENTRY_POINTS
from .util import (
    ensure_dir,
    read_text,
    run_command,
    sha256_file,
    truncate,
    utc_now_iso,
    which_first,
    write_json,
    write_text,
)

GHIDRA_SCRIPT_NAME = "ExtractPlugin.py"
GHIDRA_SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra"

_GHIDRA_EXE_CANDIDATES = (
    "support/analyzeHeadless.bat",
    "support/analyzeHeadless",
    "analyzeHeadless.bat",
    "analyzeHeadless",
)

_CODE_SECTION_NAMES = {".text", "__text", ".init", ".fini", ".plt", "__stubs", "__init"}


@dataclass
class DecodeResult:
    """Result of a decode run."""

    mode: str
    output_dir: Path
    callgraph_path: Path
    function_count: int
    warnings: list[str] = field(default_factory=list)
    log_path: Path | None = None

    @property
    def index_path(self) -> Path:
        return self.output_dir / "decode_index.json"


# ---------------------------------------------------------------------------
# Ghidra discovery
# ---------------------------------------------------------------------------

def find_analyze_headless(ghidra_dir: str | Path | None = None) -> str | None:
    """Locate ``analyzeHeadless``.

    Search order: the explicit ``ghidra_dir`` (install root or its ``support``
    folder), the ``GHIDRA_HOME`` / ``GHIDRA_INSTALL_DIR`` / ``GHIDRA_DIR``
    environment variables, and finally ``PATH``.
    """

    roots: list[Path] = []
    if ghidra_dir:
        roots.append(Path(ghidra_dir))
    for variable in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR", "GHIDRA_DIR"):
        value = os.environ.get(variable)
        if value:
            roots.append(Path(value))

    for root in roots:
        for relative in _GHIDRA_EXE_CANDIDATES:
            candidate = root / relative
            if candidate.is_file():
                return str(candidate)
        # The user may have passed the support directory itself.
        for name in ("analyzeHeadless.bat", "analyzeHeadless"):
            candidate = root / name
            if candidate.is_file():
                return str(candidate)

    return which_first(["analyzeHeadless.bat", "analyzeHeadless"])


def _ghidra_command(executable: str) -> list[str]:
    """Wrap a Ghidra launcher so Windows batch files can run without a shell."""

    if executable.lower().endswith((".bat", ".cmd")):
        return ["cmd", "/c", executable]
    if not os.access(executable, os.X_OK):
        return ["bash", executable]
    return [executable]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def decode_plugin(
    plugin_path: str | Path,
    project_dir: str | Path,
    ghidra_dir: str | Path | None = None,
    allow_fallback: bool = True,
    timeout: float = 1800.0,
    progress: Callable[[str], None] | None = None,
) -> DecodeResult:
    """Decompile a plugin into ``<project_dir>/decompiled``.

    Tries Ghidra first. If Ghidra is unavailable and ``allow_fallback`` is true,
    uses Capstone to write assembly listings instead. Raises
    :class:`ToolNotFoundError` when no backend can run.
    """

    source = Path(plugin_path)
    info = describe_binary(source)
    project = ensure_dir(project_dir)
    output_dir = ensure_dir(project / "decompiled")
    warnings: list[str] = []
    notify = progress or (lambda _message: None)

    executable = find_analyze_headless(ghidra_dir)
    log_tail = ""
    if executable and GHIDRA_SCRIPT_DIR.is_dir():
        notify(f"running Ghidra: {executable}")
        try:
            log_path = _run_ghidra(
                executable=executable,
                source=source,
                output_dir=output_dir,
                timeout=timeout,
            )
            callgraph = _load_callgraph(output_dir)
            if callgraph and callgraph.get("functions"):
                result = DecodeResult(
                    mode="ghidra",
                    output_dir=output_dir,
                    callgraph_path=output_dir / "callgraph.json",
                    function_count=len(callgraph["functions"]),
                    warnings=warnings,
                    log_path=log_path,
                )
                _write_index(result, source, info)
                return result
            log_tail = truncate(read_text(log_path) if log_path and log_path.is_file() else "", 3000)
            warnings.append("Ghidra finished but produced no functions.")
        except (ToolNotFoundError, InvalidBinaryError):
            raise
        except Exception as exc:
            warnings.append(f"Ghidra decompilation failed: {exc}")
            log_file = output_dir / "ghidra.log"
            if log_file.is_file():
                log_tail = truncate(read_text(log_file), 3000)
    else:
        warnings.append(
            "Ghidra was not found. Set --ghidra-dir or GHIDRA_HOME to enable C pseudocode."
        )

    if not allow_fallback:
        detail = f"\nGhidra log tail:\n{log_tail}" if log_tail else ""
        raise ToolNotFoundError(
            "Ghidra analyzeHeadless was not found or failed. Install Ghidra from "
            "https://ghidra-sre.org/ and pass --ghidra-dir <ghidra install root>, "
            "or omit --no-fallback to use the Capstone assembly fallback." + detail
        )

    notify("falling back to Capstone assembly")
    callgraph = _decode_with_capstone(source, output_dir, info, warnings)
    result = DecodeResult(
        mode="assembly",
        output_dir=output_dir,
        callgraph_path=output_dir / "callgraph.json",
        function_count=len(callgraph["functions"]),
        warnings=warnings,
        log_path=None,
    )
    _write_index(result, source, info)
    return result


def _load_callgraph(output_dir: Path) -> dict[str, Any] | None:
    path = output_dir / "callgraph.json"
    if not path.is_file():
        return None
    import json

    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_index(result: DecodeResult, source: Path, info: dict[str, Any]) -> None:
    """Write ``decode_index.json`` so later stages know which backend ran."""

    write_json(
        result.index_path,
        {
            "schema_version": 1,
            "generated_at": utc_now_iso(),
            "source": str(source.resolve()),
            "source_sha256": sha256_file(source),
            "mode": result.mode,
            "callgraph": "callgraph.json",
            "pseudocode_dir": "pseudocode",
            "function_count": result.function_count,
            "format": info["format"],
            "arch": info["arch"],
            "warnings": result.warnings,
        },
    )


# ---------------------------------------------------------------------------
# Ghidra backend
# ---------------------------------------------------------------------------

def _run_ghidra(executable: str, source: Path, output_dir: Path, timeout: float) -> Path:
    """Run analyzeHeadless and return the log path."""

    script = GHIDRA_SCRIPT_DIR / GHIDRA_SCRIPT_NAME
    if not script.is_file():
        raise ToolNotFoundError(
            f"Ghidra post-script missing: {script}. Reinstall xpl-forge (package data must include xpl_forge/ghidra)."
        )

    project_parent = Path(tempfile.mkdtemp(prefix=".ghidra_", dir=str(output_dir)))
    log_path = output_dir / "ghidra.log"
    project_name = "xplforge_tmp"
    command = _ghidra_command(executable) + [
        str(project_parent),
        project_name,
        "-import",
        str(source.resolve()),
        "-scriptPath",
        str(GHIDRA_SCRIPT_DIR),
        "-postScript",
        GHIDRA_SCRIPT_NAME,
        str(output_dir.resolve()),
        "-deleteProject",
        "-analysisTimeoutPerFile",
        str(int(min(max(timeout, 60), 3600))),
    ]

    try:
        result = run_command(command, timeout=timeout)
    finally:
        shutil.rmtree(project_parent, ignore_errors=True)

    log_text = (
        "command: " + " ".join(command) + "\n\n"
        "exit code: " + str(result.returncode) + "\n\n"
        "--- stdout ---\n" + result.stdout + "\n--- stderr ---\n" + result.stderr
    )
    write_text(log_path, log_text)

    if result.returncode != 0:
        raise ToolNotFoundError(
            f"Ghidra failed with exit code {result.returncode}. See {log_path}.\n"
            + truncate(result.output, 1500)
        )

    if not (output_dir / "callgraph.json").is_file():
        raise ToolNotFoundError(
            "Ghidra did not write callgraph.json. Check that the post-script ran and that "
            "the binary is a supported format. See " + str(log_path)
        )
    return log_path


# ---------------------------------------------------------------------------
# Capstone fallback
# ---------------------------------------------------------------------------

def _is_code_section(name: str) -> bool:
    return name in _CODE_SECTION_NAMES or name.startswith((".text", "__text"))


def _capstone_targets(arch: str) -> tuple[int, int]:
    """Return ``(CS_ARCH_*, CS_MODE_*)`` for an arch string."""

    try:
        import capstone
    except ImportError as exc:  # pragma: no cover
        raise ToolNotFoundError(
            "Capstone is not installed, so the assembly fallback cannot run. "
            "Run: python -m pip install capstone"
        ) from exc

    mapping = {
        "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
    }
    if arch not in mapping:
        raise ToolNotFoundError(
            f"The assembly fallback does not support arch {arch!r}. Install Ghidra for this binary."
        )
    return mapping[arch]


def _code_ranges(binary: Any, info: dict[str, Any]) -> list[dict[str, Any]]:
    """Build virtual-address ranges with their bytes for code sections."""

    binary_format = info["format"]
    imagebase = info["imagebase"]
    ranges: list[dict[str, Any]] = []
    for section in getattr(binary, "sections", []) or []:
        name = str(getattr(section, "name", "") or "")
        if not _is_code_section(name):
            continue
        content = getattr(section, "content", None)
        if content is None:
            continue
        try:
            data = bytes(content)
        except (TypeError, ValueError):
            continue
        if not data:
            continue
        virtual = int(getattr(section, "virtual_address", 0) or 0)
        if binary_format == "PE":
            virtual += imagebase
        size = len(data)
        ranges.append(
            {
                "name": name,
                "start": virtual,
                "end": virtual + size,
                "data": data,
            }
        )
    ranges.sort(key=lambda item: item["start"])
    return ranges


def _read_code(ranges: Iterable[dict[str, Any]], address: int, max_bytes: int = 65536) -> tuple[bytes, int] | None:
    for item in ranges:
        if item["start"] <= address < item["end"]:
            offset = address - item["start"]
            return item["data"][offset : offset + max_bytes], item["end"]
    return None


def _is_return(instruction: Any) -> bool:
    mnemonic = instruction.mnemonic.lower()
    operand = instruction.op_str.lower()
    if mnemonic.startswith("ret"):
        return True
    if mnemonic == "bx" and operand == "lr":
        return True
    if mnemonic == "pop" and "pc" in operand.split(", "):
        return True
    return False


def _call_target(instruction: Any) -> int | None:
    mnemonic = instruction.mnemonic.lower()
    if mnemonic not in {"call", "callq", "bl", "blr", "jal"}:
        return None
    operand = instruction.op_str.strip().split(" ")[0]
    if re.fullmatch(r"0x[0-9a-fA-F]+", operand):
        return int(operand, 16)
    return None


def _decode_with_capstone(
    source: Path,
    output_dir: Path,
    info: dict[str, Any],
    warnings: list[str],
) -> dict[str, Any]:
    """Disassemble code sections and write an assembly-mode call graph."""

    try:
        import capstone
    except ImportError as exc:  # pragma: no cover
        raise ToolNotFoundError(
            "Capstone is not installed, so the assembly fallback cannot run. "
            "Run: python -m pip install capstone"
        ) from exc

    arch_value, mode_value = _capstone_targets(info["arch"])
    engine = capstone.Cs(arch_value, mode_value)
    engine.detail = False

    binary = info["binary"]
    ranges = _code_ranges(binary, info)
    if not ranges:
        raise InvalidBinaryError("No executable code section was found in the binary.")

    pseudo_dir = ensure_dir(output_dir / "pseudocode")
    known: dict[int, dict[str, Any]] = {}
    queue: list[int] = []

    exports = {export.name: export for export in info["exports"]}
    for name in REQUIRED_ENTRY_POINTS:
        export = exports.get(name)
        if export is None:
            continue
        address = export.virtual_address or export.address or 0
        if _read_code(ranges, address) is None:
            warnings.append(f"Export {name} at 0x{address:x} is outside executable sections.")
            continue
        known[address] = {"name": name, "entry": True}
        queue.append(address)

    for export in info["exports"]:
        address = export.virtual_address or export.address or 0
        if address in known or _read_code(ranges, address) is None:
            continue
        known[address] = {"name": export.name, "entry": False}
        queue.append(address)

    if not queue:
        # No exports point into code. Start at the first code range.
        queue.append(ranges[0]["start"])

    records: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    processed: set[int] = set()
    index = 0

    while queue and len(processed) < 500:
        address = queue.pop(0)
        if address in processed:
            continue
        payload = _read_code(ranges, address)
        if payload is None:
            continue
        code, section_end = payload
        processed.add(address)

        name = known.get(address, {}).get("name") or f"sub_{address:x}"
        is_entry = bool(known.get(address, {}).get("entry"))
        instructions: list[Any] = []
        calls: list[int] = []
        for instruction in engine.disasm(code, address):
            instructions.append(instruction)
            target = _call_target(instruction)
            if target is not None:
                calls.append(target)
            if _is_return(instruction):
                break
            if len(instructions) >= 400:
                break
            if instruction.address >= section_end:
                break

        lines = [
            "/* xpl-forge assembly fallback (install Ghidra for C pseudocode) */",
            f"/* function: {name} @ 0x{address:x} */",
            "",
            f"{name}:",
        ]
        for instruction in instructions:
            lines.append(f"    0x{instruction.address:x}:  {instruction.mnemonic:<8} {instruction.op_str}")
        asm_path = pseudo_dir / f"{index:03d}_{re.sub(r'[^0-9A-Za-z_.-]', '_', name)}.asm"
        write_text(asm_path, "\n".join(lines) + "\n")

        callees: list[str] = []
        for target in calls:
            if target == address or target in processed:
                continue
            if _read_code(ranges, target) is None:
                continue
            if target not in known:
                known[target] = {"name": f"sub_{target:x}", "entry": False}
                queue.append(target)
            callee_name = known[target]["name"]
            if callee_name not in callees:
                callees.append(callee_name)
                edges.append({"from": name, "to": callee_name})

        records.append(
            {
                "name": name,
                "address": f"0x{address:x}",
                "address_value": address,
                "signature": "/* unknown (assembly fallback) */",
                "order": index,
                "size": sum(instruction.size for instruction in instructions),
                "is_entry_point": is_entry,
                "entry_point_name": name if is_entry else None,
                "is_external": False,
                "is_thunk": False,
                "decompiled": False,
                "decompile_error": "Ghidra not available; assembly only",
                "pseudocode": str(asm_path.relative_to(output_dir)).replace("\\", "/"),
                "language": "asm",
                "callees": callees,
            }
        )
        index += 1

    callgraph = {
        "mode": "assembly",
        "generated_at": utc_now_iso(),
        "binary": str(source.resolve()),
        "entry_points": [name for name in REQUIRED_ENTRY_POINTS if name in exports],
        "functions": records,
        "edges": edges,
    }
    write_json(output_dir / "callgraph.json", callgraph)
    write_json(
        output_dir / "symbols.json",
        {
            "addresses": {f"0x{key:x}": value["name"] for key, value in known.items()},
            "external_functions": [],
            "entry_points": {
                name: f"0x{(exports[name].virtual_address or exports[name].address or 0):x}"
                for name in REQUIRED_ENTRY_POINTS
                if name in exports
            },
        },
    )
    return callgraph


def describe_decode_output(project_dir: str | Path) -> dict[str, Any]:
    """Read ``decode_index.json`` and report the last decode result."""

    index = Path(project_dir) / "decompiled" / "decode_index.json"
    if not index.is_file():
        raise InvalidBinaryError(
            f"No decode output in {Path(project_dir)}. Run 'xpl-forge decode <plugin.xpl> -o {project_dir}' first."
        )
    import json

    with open(index, "r", encoding="utf-8") as handle:
        return json.load(handle)
