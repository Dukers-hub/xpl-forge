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
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .errors import InvalidBinaryError, PipelineCancelledError, ToolNotFoundError
from .ghidra_setup import find_ghidra
from .inspector import describe_binary
from .sdk_reference import REQUIRED_ENTRY_POINTS
from .util import (
    CANCEL_MESSAGE,
    ProcessRegistry,
    check_cancelled,
    ensure_dir,
    package_resource,
    read_text,
    run_command,
    sha256_file,
    utc_now_iso,
    write_json,
    write_text,
)

GHIDRA_SCRIPT_NAME = "ExtractPlugin.java"
GHIDRA_SCRIPT_DIR = package_resource("ghidra")
_WINDOWS = os.name == "nt"
_GHIDRA_BATCH_PATH_CHARS = frozenset("()&^")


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
    """Locate the configured, managed, or system ``analyzeHeadless`` launcher."""
    location = find_ghidra(ghidra_dir)
    return str(location.launcher) if location else None


def _ghidra_command(executable: str) -> list[str]:
    """Use Bash when a Unix launcher does not have its executable bit set."""

    if not _WINDOWS and not os.access(executable, os.X_OK):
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
    cancel_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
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
                cancel_event=cancel_event,
                registry=registry,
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
            log_tail = _ghidra_log_tail(log_path)
            warnings.append("Ghidra finished but produced no functions.")
        except (ToolNotFoundError, InvalidBinaryError, PipelineCancelledError):
            raise
        except Exception as exc:
            warnings.append(f"Ghidra decompilation failed: {exc}")
            log_tail = _ghidra_log_tail(output_dir / "ghidra.log")
    else:
        warnings.append(
            "Ghidra was not found. Use Auto-Install Ghidra in Settings or set --ghidra-dir."
        )

    if not allow_fallback:
        detail = f"\nGhidra log tail:\n{log_tail}" if log_tail else ""
        raise ToolNotFoundError(
            "Ghidra analyzeHeadless was not found or failed. Install Ghidra from "
            "https://ghidra-sre.org/ and pass --ghidra-dir <ghidra install root>, "
            "or omit --no-fallback to use the Capstone assembly fallback." + detail
        )

    check_cancelled(cancel_event)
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

def _ghidra_log_tail(log_path: Path) -> str:
    if not log_path.is_file():
        return ""
    return "\n".join(read_text(log_path).rstrip("\r\n").splitlines()[-40:])


def _unsafe_ghidra_path(path: str | Path) -> bool:
    return any(character in _GHIDRA_BATCH_PATH_CHARS for character in str(path))


def _windows_ghidra_workspace() -> Path:
    temp_root = Path(tempfile.gettempdir()).resolve()
    if _unsafe_ghidra_path(temp_root):
        temp_root = (Path.home() / ".xpl-forge" / "tmp").resolve()
        if _unsafe_ghidra_path(temp_root):
            raise ToolNotFoundError(
                "Ghidra needs a Windows temporary directory without parentheses, ampersands, "
                "or carets. Set TEMP to a directory with a clean path."
            )
        ensure_dir(temp_root)
    return Path(tempfile.mkdtemp(prefix="xpl_forge_ghidra_", dir=temp_root))


def _copy_ghidra_outputs(staged: Path, output_dir: Path) -> None:
    pseudocode = staged / "pseudocode"
    if pseudocode.is_dir():
        shutil.copytree(pseudocode, output_dir / pseudocode.name, dirs_exist_ok=True)
    symbols = staged / "symbols.json"
    if symbols.is_file():
        shutil.copyfile(symbols, output_dir / symbols.name)
    shutil.copyfile(staged / "callgraph.json", output_dir / "callgraph.json")


def _run_ghidra(
    executable: str,
    source: Path,
    output_dir: Path,
    timeout: float,
    cancel_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> Path:
    """Run analyzeHeadless and return the log path."""

    script = GHIDRA_SCRIPT_DIR / GHIDRA_SCRIPT_NAME
    if not script.is_file():
        raise ToolNotFoundError(
            f"Ghidra post-script missing: {script}. Reinstall xpl-forge (package data must include xpl_forge/ghidra)."
        )

    workspace = (
        _windows_ghidra_workspace() if _WINDOWS
        else Path(tempfile.mkdtemp(prefix=".ghidra_", dir=output_dir))
    )
    log_path = output_dir / "ghidra.log"
    try:
        project_parent = workspace
        import_path = source.resolve()
        script_dir = GHIDRA_SCRIPT_DIR
        ghidra_output = output_dir.resolve()
        if _WINDOWS:
            # Ghidra's batch files reparse the arguments after the initial CMD invocation.
            project_parent = ensure_dir(workspace / "project")
            script_dir = ensure_dir(workspace / "scripts")
            ghidra_output = ensure_dir(workspace / "decompiled")
            shutil.copyfile(script, script_dir / script.name)
            if _unsafe_ghidra_path(import_path):
                filename = "plugin.xpl" if _unsafe_ghidra_path(import_path.name) else import_path.name
                staged_import = workspace / filename
                shutil.copyfile(import_path, staged_import)
                import_path = staged_import

        command = _ghidra_command(executable) + [
            str(project_parent),
            "xplforge_tmp",
            "-import",
            str(import_path),
            "-scriptPath",
            str(script_dir),
            "-postScript",
            GHIDRA_SCRIPT_NAME,
            str(ghidra_output),
            "-deleteProject",
            "-analysisTimeoutPerFile",
            str(int(min(max(timeout, 60), 3600))),
        ]
        result = run_command(
            command,
            cwd=workspace if _WINDOWS else None,
            timeout=timeout,
            cancel_event=cancel_event,
            registry=registry,
        )
        log_text = (
            "command: " + " ".join(command) + "\n\n"
            "exit code: " + str(result.returncode) + "\n\n"
            "--- stdout ---\n" + result.stdout + "\n--- stderr ---\n" + result.stderr
        )
        write_text(log_path, log_text)

        if result.cancelled:
            raise PipelineCancelledError(CANCEL_MESSAGE)
        if result.returncode != 0:
            raise ToolNotFoundError(
                f"Ghidra failed with exit code {result.returncode}. See {log_path}.\n"
                f"Ghidra log tail:\n{_ghidra_log_tail(log_path)}"
            )

        if not (ghidra_output / "callgraph.json").is_file():
            raise ToolNotFoundError(
                "Ghidra did not write callgraph.json. Check that the post-script ran and that "
                f"the binary is a supported format. See {log_path}.\n"
                f"Ghidra log tail:\n{_ghidra_log_tail(log_path)}"
            )
        if _WINDOWS:
            _copy_ghidra_outputs(ghidra_output, output_dir)
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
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
