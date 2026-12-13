"""CMake scaffolding, compilation and the compiler feedback loop.

The scaffolder writes a cross-platform ``CMakeLists.txt`` that links the local
X-Plane SDK, hides all symbols except the ``PLUGIN_API`` entry points and names
the output ``win.xpl``, ``mac.xpl`` or ``lin.xpl``. The compiler then builds,
parses compiler errors, maps them back to reconstructed functions and asks the
reconstructor for fixes (up to N retries). A ``build_report.md`` is written for
every run.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import TOOL_NAME, __version__
from .errors import PipelineCancelledError, SDKNotFoundError, ToolNotFoundError
from .inspector import quick_export_check
from .sdk_reference import find_sdk_include_dirs, resolve_sdk_dir
from .util import (
    CANCEL_MESSAGE,
    ProcessRegistry,
    check_cancelled,
    ensure_dir,
    human_size,
    package_resource,
    read_json,
    read_text,
    run_command,
    sanitize_identifier,
    sha256_file,
    utc_now_iso,
    which_first,
    write_text,
)

ARTIFACT_STEMS = {"windows": "win", "macos": "mac", "linux": "lin"}
PLATFORM_NAMES = {"win32": "windows", "cygwin": "windows", "darwin": "macos", "linux": "linux"}

_TEMPLATE_PATH = package_resource("templates", "CMakeLists.txt.in")

_GCC_ERROR_RE = re.compile(
    r"^(?P<file>.+?\.(?:cpp|cc|cxx|c|hpp|h|hxx)):(?P<line>\d+):"
    r"(?:(?P<column>\d+):)?\s*(?:fatal\s+)?error:\s*(?P<message>.+)$"
)
_MSVC_ERROR_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+)(?:,(?P<column>\d+))?\)\s*:\s*"
    r"(?:fatal\s+)?error\s+(?P<code>[A-Za-z]+\d+)\s*:\s*(?P<message>.+)$"
)
_LINK_ERROR_RE = re.compile(
    r"(undefined reference to|unresolved external symbol|LNK\d+|ld returned \d+ exit status|collect2: error)",
    re.IGNORECASE,
)
_MARKER_RE = re.compile(r"^// >>> xpl-forge function: (?P<name>\S+) @")
_MARKER_END_RE = re.compile(r"^// <<< xpl-forge function: (?P<name>\S+)")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class ScaffoldResult:
    """Paths written by :func:`scaffold_project`."""

    project_dir: Path
    cmakelists: Path
    source_path: Path
    source_created: bool
    output_name: str
    platform: str


@dataclass
class CompilerDiagnostic:
    """One parsed compiler error."""

    file: str | None
    line: int | None
    column: int | None
    message: str
    code: str = ""

    def text(self) -> str:
        location = ""
        if self.file:
            location = self.file
            if self.line:
                location += f":{self.line}"
                if self.column:
                    location += f":{self.column}"
            location += ": "
        prefix = f"{self.code}: " if self.code else ""
        return f"{location}{prefix}{self.message}"


@dataclass
class BuildReport:
    """Result of a build run."""

    project_dir: Path
    report_path: Path
    status: str
    message: str
    platform: str
    output_name: str
    sdk_dir: Path | None
    build_dir: Path
    cmake: str | None = None
    artifact: Path | None = None
    artifact_size: int = 0
    artifact_sha256: str = ""
    export_check: dict[str, Any] | None = None
    attempts: int = 0
    configure_log: str = ""
    build_log: str = ""
    diagnostics: list[CompilerDiagnostic] = field(default_factory=list)
    repaired: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_markdown(self) -> str:
        recon = _load_reconstruction_report(self.project_dir)
        lines = [
            "# xpl-forge build report",
            "",
            f"- Generated: {utc_now_iso()}",
            f"- Tool: {TOOL_NAME} {__version__}",
            f"- Project: `{self.project_dir}`",
            f"- Build directory: `{self.build_dir}`",
            f"- SDK: `{self.sdk_dir}`" if self.sdk_dir else "- SDK: not found",
            f"- CMake: `{self.cmake}`" if self.cmake else "- CMake: not found",
            f"- Target platform: {self.platform} (`{self.output_name}.xpl`)",
            "- XPLM API level: XPLM200, XPLM210, XPLM300, XPLM301, XPLM303, "
            "XPLM400, XPLM411, XPLM420, XPLM430",
            "- Platform macro: IBM=1 on Windows, APL=1 on macOS, LIN=1 on Linux",
            f"- Status: **{self.status.upper()}**",
            f"- Attempts: {self.attempts}",
            "",
        ]
        if self.message:
            lines.extend([self.message, ""])
        if self.artifact:
            lines.extend(
                [
                    "## Artifact",
                    "",
                    f"- Path: `{self.artifact}`",
                    f"- Size: {human_size(self.artifact_size)} ({self.artifact_size} bytes)",
                    f"- SHA-256: `{self.artifact_sha256}`",
                    "",
                ]
            )
        if self.export_check:
            check = self.export_check
            lines.extend(
                [
                    "## Required exports in the artifact",
                    "",
                    f"- Format: {check.get('format', 'unknown')}",
                    f"- Architecture: {check.get('arch', 'unknown')}",
                    f"- Found: {', '.join(check.get('found', [])) or '(none)'}",
                    f"- Missing: {', '.join(check.get('missing', [])) or '(none)'}",
                    "",
                ]
            )
        if self.repaired:
            lines.extend(["## Automatic repairs", ""])
            lines.extend(f"- `{name}` rebuilt after compiler feedback" for name in self.repaired)
            lines.append("")
        if self.diagnostics:
            lines.extend(["## Compiler diagnostics", "", "```text"])
            lines.extend(diagnostic.text() for diagnostic in _unique_diagnostics(self.diagnostics)[:60])
            lines.extend(["```", ""])
        if recon:
            counts = recon.get("counts", {})
            markers = sum(item.get("todo_count", 0) for item in recon.get("functions", []))
            lines.extend(
                [
                    "## Reconstructed functions",
                    "",
                    f"Manual review markers: **{markers}**",
                    "",
                    "| Status | Count |",
                    "| --- | --- |",
                ]
            )
            for status, count in sorted(counts.items()):
                lines.append(f"| {status} | {count} |")
            lines.extend(
                [
                    "",
                    "| Function | Address | Status | Manual review markers |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for function in recon.get("functions", []):
                lines.append(
                    f"| `{function.get('name', '?')}` | {function.get('address', '?')} | "
                    f"{function.get('status', '?')} | {function.get('todo_count', 0)} |"
                )
            lines.append("")
            todos = recon.get("todos", [])
            lines.extend(["## Remaining manual review items", ""])
            if todos:
                for todo in todos:
                    notes = "; ".join(todo.get("notes", []))
                    suffix = f" ({notes})" if notes else ""
                    lines.append(f"- `{todo.get('function')}`: {todo.get('count', 0)} marker(s){suffix}")
                lines.append("- Grep `src/plugin.cpp` for `TODO: MANUAL_REVIEW` before shipping.")
            else:
                lines.append("- No TODO markers were recorded.")
            lines.append("")
        if self.warnings:
            lines.extend(["## Warnings", ""])
            lines.extend(f"- {warning}" for warning in self.warnings)
            lines.append("")
        lines.extend(
            [
                "## Logs",
                "",
                "- Configure log tail:",
                "",
                "```text",
                _tail(self.configure_log, 10),
                "```",
                "",
                "- Last build output:",
                "",
                "```text",
                _tail(self.build_log or self.configure_log, 40),
                "```",
                "",
            ]
        )
        return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _host_platform() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return PLATFORM_NAMES.get(sys.platform, "linux")


def _tail(text: str, lines: int) -> str:
    chunks = (text or "").splitlines()
    return "\n".join(chunks[-lines:]) if chunks else "(no output)"


def _load_manifest(project_dir: Path) -> dict[str, Any]:
    path = project_dir / "manifest.json"
    if not path.is_file():
        return {}
    try:
        return read_json(path)
    except (OSError, ValueError):
        return {}


def _load_reconstruction_report(project_dir: Path) -> dict[str, Any]:
    path = project_dir / "reconstruction_report.json"
    if not path.is_file():
        return {}
    try:
        return read_json(path)
    except (OSError, ValueError):
        return {}


def _unique_diagnostics(diagnostics: Iterable[CompilerDiagnostic]) -> list[CompilerDiagnostic]:
    result: list[CompilerDiagnostic] = []
    seen: set[str] = set()
    for diagnostic in diagnostics:
        key = diagnostic.text()
        if key not in seen:
            seen.add(key)
            result.append(diagnostic)
    return result


# ---------------------------------------------------------------------------
# Scaffolding
# ---------------------------------------------------------------------------

def render_placeholder_source(metadata: dict[str, str]) -> str:
    """Return a minimal plugin that starts but does nothing.

    Used only when ``src/plugin.cpp`` is missing, so a scaffold can compile
    before reconstruction has run.
    """

    name = _cpp_literal(metadata.get("name", "xpl-forge plugin"))
    signature = _cpp_literal(metadata.get("signature", "org.xplforge.placeholder"))
    description = _cpp_literal(metadata.get("description", "Placeholder created by xpl-forge."))
    return f"""\
// Placeholder generated by {TOOL_NAME} {__version__}.
// Run 'xpl-forge reconstruct' to replace it with reconstructed code.
#include <cstdint>
#include <cstdio>
#include "XPLMPlugin.h"

#if defined(_WIN32)
#  define PLUGIN_API __declspec(dllexport)
#elif defined(__GNUC__)
#  define PLUGIN_API __attribute__((visibility("default")))
#else
#  define PLUGIN_API
#endif

extern "C" PLUGIN_API int XPluginStart(char * outName, char * outSig, char * outDesc)
{{
    std::snprintf(outName, 256, "%s", {name});
    std::snprintf(outSig, 256, "%s", {signature});
    std::snprintf(outDesc, 256, "%s", {description});
    return 0;  // The placeholder disables itself so X-Plane keeps loading other plugins.
}}

extern "C" PLUGIN_API void XPluginStop(void) {{}}
extern "C" PLUGIN_API int XPluginEnable(void) {{ return 1; }}
extern "C" PLUGIN_API void XPluginDisable(void) {{}}
extern "C" PLUGIN_API void XPluginReceiveMessage(XPLMPluginID inFromWho, intptr_t inMessage, void * inParam)
{{
    (void)inFromWho;
    (void)inMessage;
    (void)inParam;
}}
"""


def _cpp_literal(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _plugin_metadata(project_dir: Path) -> dict[str, str]:
    manifest = _load_manifest(project_dir)
    strings = manifest.get("strings", {}) if isinstance(manifest, dict) else {}
    metadata = strings.get("metadata", {}) if isinstance(strings, dict) else {}
    file_name = manifest.get("plugin", {}).get("file_name", project_dir.name) if manifest else project_dir.name
    stem = Path(file_name).stem
    name = (metadata.get("name_candidates") or [stem])[0]
    signatures = metadata.get("signatures") or []
    signature = signatures[0] if signatures else f"org.xplforge.{sanitize_identifier(stem).lower()}"
    descriptions = metadata.get("description_candidates") or []
    description = descriptions[0] if descriptions else "Placeholder created by xpl-forge."
    return {"name": name, "signature": signature, "description": description}


def scaffold_project(
    project_dir: str | Path,
    sdk_dir: str | Path | None = None,
    plugin_name: str | None = None,
    platform: str | None = None,
) -> ScaffoldResult:
    """Write ``CMakeLists.txt`` (and a placeholder source when needed)."""

    project = ensure_dir(project_dir)
    manifest = _load_manifest(project)
    manifest_platform = manifest.get("plugin", {}).get("platform") if manifest else None
    target_platform = platform or manifest_platform or _host_platform()
    output_name = ARTIFACT_STEMS.get(str(target_platform), "plugin")

    cmake_source = _TEMPLATE_PATH.read_text(encoding="utf-8")
    project_name = plugin_name or (
        sanitize_identifier(manifest.get("plugin", {}).get("file_name", project.name).split(".")[0])
        if manifest
        else sanitize_identifier(project.name)
    )
    cmake_text = (
        cmake_source.replace("@PROJECT_NAME@", project_name)
        .replace("@OUTPUT_NAME@", output_name)
        .replace("@SDK_DIR@", str(sdk_dir) if sdk_dir else "")
    )
    cmakelists = write_text(project / "CMakeLists.txt", cmake_text)

    source_path = project / "src" / "plugin.cpp"
    source_created = False
    if not source_path.is_file():
        write_text(source_path, render_placeholder_source(_plugin_metadata(project)))
        source_created = True

    return ScaffoldResult(
        project_dir=project,
        cmakelists=cmakelists,
        source_path=source_path,
        source_created=source_created,
        output_name=output_name,
        platform=str(target_platform),
    )


# ---------------------------------------------------------------------------
# Compiler
# ---------------------------------------------------------------------------

class Compiler:
    """Configure, build and verify a scaffolded plugin project."""

    def __init__(
        self,
        project_dir: str | Path,
        sdk_dir: str | Path | None = None,
        build_dir: str | Path | None = None,
        generator: str | None = None,
        progress: Callable[[str], None] | None = None,
        cancel_event: threading.Event | None = None,
        registry: ProcessRegistry | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.sdk_dir = resolve_sdk_dir(sdk_dir)
        self.build_dir = Path(build_dir) if build_dir else self.project_dir / "build"
        self.generator = generator
        self.progress = progress or (lambda _message: None)
        self.cancel_event = cancel_event or threading.Event()
        self.registry = registry
        self.cmake = which_first(
            [os.environ.get("CMAKE_EXE", ""), "cmake", "cmake.exe"]
        )
        self.active_build_dir = self.build_dir / "default"
        self.configure_log = ""
        self.build_log = ""
        self.warnings: list[str] = []

    # -- environment ---------------------------------------------------

    def _require_tools(self) -> None:
        if not self.cmake:
            raise ToolNotFoundError(
                "CMake was not found on PATH. Install CMake 3.20 or newer from "
                "https://cmake.org/download/ and reopen the terminal (or set CMAKE_EXE)."
            )
        if self.sdk_dir is None:
            raise SDKNotFoundError(
                "No X-Plane SDK was found. Use Auto-Install SDK in Settings, "
                "pass --sdk-dir <sdk root>, or set XPLANE_SDK_DIR."
            )
        if not self.sdk_dir.is_dir():
            raise SDKNotFoundError(f"X-Plane SDK directory does not exist: {self.sdk_dir}")
        include_dirs = find_sdk_include_dirs(self.sdk_dir)
        if not include_dirs:
            raise SDKNotFoundError(
                f"No XPLM headers found under {self.sdk_dir}. Expected a layout such as "
                f"{self.sdk_dir / 'CHeaders' / 'XPLM' / 'XPLMPlugin.h'}."
            )

    # -- configure -----------------------------------------------------

    def _generator_candidates(self) -> list[tuple[str | None, str]]:
        if self.generator:
            return [(self.generator, sanitize_identifier(self.generator).lower())]
        candidates: list[tuple[str | None, str]] = [(None, "default")]
        if which_first(["ninja"]):
            candidates.append(("Ninja", "ninja"))
        if sys.platform.startswith("win"):
            if which_first(["mingw32-make", "make"]):
                candidates.append(("MinGW Makefiles", "mingw"))
        elif which_first(["make"]):
            candidates.append(("Unix Makefiles", "makefiles"))
        return candidates

    def configure(self) -> bool:
        """Run CMake configure. Tries a few generators when none is given."""

        self._require_tools()
        scaffold = scaffold_project(self.project_dir, self.sdk_dir)
        if scaffold.source_created:
            self.warnings.append(
                "src/plugin.cpp was missing; a placeholder plugin was scaffolded."
            )
        assert self.cmake is not None
        self.output_name = scaffold.output_name
        self.platform = scaffold.platform

        last_result = None
        for generator, slug in self._generator_candidates():
            check_cancelled(self.cancel_event)
            build_dir = self.build_dir / slug
            ensure_dir(build_dir)
            command = [
                self.cmake,
                "-S",
                str(self.project_dir),
                "-B",
                str(build_dir),
                f"-DXPLANE_SDK_DIR={self.sdk_dir}",
                "-DCMAKE_BUILD_TYPE=Release",
            ]
            if generator:
                command.extend(["-G", generator])
            self.progress(f"configure ({generator or 'default generator'})")
            result = run_command(
                command, timeout=600, cancel_event=self.cancel_event, registry=self.registry,
            )
            if result.cancelled:
                raise PipelineCancelledError(CANCEL_MESSAGE)
            self.configure_log = result.output
            last_result = result
            if result.ok:
                self.active_build_dir = build_dir
                return True
            # A failed generator leaves a cache that blocks the next attempt.
            shutil.rmtree(build_dir, ignore_errors=True)

        if last_result is not None:
            self.configure_log = last_result.output
        self.build_log = self.configure_log
        return False

    # -- build ---------------------------------------------------------

    def verify(
        self,
        auto_fix_retries: int = 3,
        repair_handler: Callable[[str, str], bool] | None = None,
    ) -> BuildReport:
        """Configure, build and optionally repair compiler errors.

        ``repair_handler(function_name, error_text)`` must return True when it
        wrote a corrected function.
        """

        check_cancelled(self.cancel_event)
        self._require_tools()
        report = BuildReport(
            project_dir=self.project_dir,
            report_path=self.project_dir / "build_report.md",
            status="failed",
            message="",
            platform=getattr(self, "platform", _host_platform()),
            output_name=getattr(self, "output_name", "plugin"),
            sdk_dir=self.sdk_dir,
            build_dir=self.build_dir,
            cmake=self.cmake,
        )

        if not self.configure():
            report.configure_log = self.configure_log
            report.build_log = self.configure_log
            report.diagnostics = parse_compiler_output(self.configure_log)
            report.message = "CMake configure failed. Check the log below and the SDK path."
            if report.diagnostics:
                report.message += " First error: " + report.diagnostics[0].text()
            self._write_report(report)
            return report

        report.platform = getattr(self, "platform", report.platform)
        report.output_name = getattr(self, "output_name", report.output_name)
        report.build_dir = self.active_build_dir
        report.configure_log = self.configure_log
        attempts = 0
        success = False
        last_output = self.configure_log
        retries = max(0, auto_fix_retries)

        for attempt in range(retries + 1):
            check_cancelled(self.cancel_event)
            attempts += 1
            self.progress(f"build attempt {attempts}/{retries + 1}")
            assert self.cmake is not None
            result = run_command(
                [
                    self.cmake,
                    "--build",
                    str(self.active_build_dir),
                    "--config",
                    "Release",
                    "--parallel",
                ],
                timeout=1800,
                cancel_event=self.cancel_event,
                registry=self.registry,
            )
            if result.cancelled:
                raise PipelineCancelledError(CANCEL_MESSAGE)
            self.build_log = result.output
            last_output = result.output
            report.build_log = result.output
            report.attempts = attempts
            if result.ok:
                success = True
                break

            diagnostics = parse_compiler_output(result.output)
            report.diagnostics = diagnostics
            if attempt >= retries:
                break
            if repair_handler is None or not diagnostics:
                break

            by_function: dict[str, list[str]] = {}
            for diagnostic in diagnostics:
                name = self._map_diagnostic_to_function(diagnostic)
                if name:
                    by_function.setdefault(name, []).append(diagnostic.text())

            repaired_any = False
            for name, messages in by_function.items():
                check_cancelled(self.cancel_event)
                self.progress(f"asking the rewriter to repair {name}")
                try:
                    if repair_handler(name, "\n".join(messages)):
                        report.repaired.append(name)
                        repaired_any = True
                except PipelineCancelledError:
                    raise
                except Exception as exc:  # keep building even if one repair fails
                    self.warnings.append(f"repair of {name} failed: {exc}")
            if not repaired_any:
                break

        report.warnings.extend(self.warnings)
        if success:
            report.status = "success"
            report.diagnostics = []
            report.message = "The plugin compiled successfully."
            artifact = self._find_artifact()
            if artifact is None:
                report.status = "failed"
                report.message = (
                    f"The build succeeded but no {report.output_name}.xpl artifact was found under "
                    f"{self.active_build_dir}."
                )
            else:
                report.artifact = artifact
                report.artifact_size = artifact.stat().st_size
                report.artifact_sha256 = sha256_file(artifact)
                report.export_check = quick_export_check(artifact)
                missing = report.export_check.get("missing", [])
                if missing:
                    report.warnings.append(
                        "The artifact is missing required exports: " + ", ".join(missing)
                    )
        else:
            report.status = "failed"
            if not report.diagnostics:
                report.diagnostics = [
                    CompilerDiagnostic(
                        file=None,
                        line=None,
                        column=None,
                        message=_tail(last_output, 3) or "Build failed without diagnostics.",
                    )
                ]
            first = _unique_diagnostics(report.diagnostics)[0].text() if report.diagnostics else "unknown error"
            report.message = f"The build failed after {attempts} attempt(s). First error: {first}"

        self._write_report(report)
        return report

    def _find_artifact(self) -> Path | None:
        needle = f"{getattr(self, 'output_name', 'plugin')}.xpl"
        candidates = [path for path in self.active_build_dir.rglob("*") if path.is_file() and path.name == needle]
        if not candidates:
            candidates = [path for path in self.build_dir.rglob("*.xpl") if path.is_file()]
        if not candidates:
            return None
        return max(candidates, key=lambda path: path.stat().st_mtime)

    def _map_diagnostic_to_function(self, diagnostic: CompilerDiagnostic) -> str | None:
        if not diagnostic.file or not diagnostic.line:
            return None
        source_path = Path(diagnostic.file)
        if not source_path.is_file():
            source_path = self.project_dir / "src" / "plugin.cpp"
        if not source_path.is_file():
            return None
        ranges = function_ranges(source_path)
        for start, end, name in ranges:
            if start <= diagnostic.line <= end:
                return name
        return None

    def _write_report(self, report: BuildReport) -> None:
        write_text(report.report_path, report.to_markdown())


# ---------------------------------------------------------------------------
# Compiler output parsing
# ---------------------------------------------------------------------------

def parse_compiler_output(output: str) -> list[CompilerDiagnostic]:
    """Parse GCC/Clang and MSVC error lines from compiler output."""

    diagnostics: list[CompilerDiagnostic] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = _GCC_ERROR_RE.match(stripped)
        if match:
            diagnostic = CompilerDiagnostic(
                file=match.group("file"),
                line=int(match.group("line")),
                column=int(match.group("column")) if match.group("column") else None,
                message=match.group("message").strip(),
            )
        else:
            match = _MSVC_ERROR_RE.match(stripped)
            if not match:
                if _LINK_ERROR_RE.search(stripped):
                    diagnostic = CompilerDiagnostic(
                        file=None, line=None, column=None, message=stripped
                    )
                else:
                    continue
            else:
                diagnostic = CompilerDiagnostic(
                    file=match.group("file"),
                    line=int(match.group("line")),
                    column=int(match.group("column")) if match.group("column") else None,
                    message=match.group("message").strip(),
                    code=match.group("code"),
                )
        key = diagnostic.text()
        if key not in seen:
            seen.add(key)
            diagnostics.append(diagnostic)
    return diagnostics


def function_ranges(source_path: Path) -> list[tuple[int, int, str]]:
    """Return ``(start_line, end_line, function)`` for xpl-forge marker blocks."""

    try:
        lines = read_text(source_path).splitlines()
    except OSError:
        return []
    ranges: list[tuple[int, int, str]] = []
    current: tuple[int, str] | None = None
    for number, line in enumerate(lines, start=1):
        start_match = _MARKER_RE.match(line.strip())
        if start_match:
            current = (number, start_match.group("name"))
            continue
        end_match = _MARKER_END_RE.match(line.strip())
        if end_match and current:
            ranges.append((current[0], number, current[1]))
            current = None
    if current:
        ranges.append((current[0], len(lines), current[1]))
    return ranges


def build_project(
    project_dir: str | Path,
    sdk_dir: str | Path | None = None,
    auto_fix_retries: int = 3,
    build_dir: str | Path | None = None,
    generator: str | None = None,
    repair_handler: Callable[[str, str], bool] | None = None,
    progress: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> BuildReport:
    """Scaffold (if needed), build and verify a project."""

    check_cancelled(cancel_event)
    scaffold_project(project_dir, sdk_dir)
    compiler = Compiler(
        project_dir=project_dir,
        sdk_dir=sdk_dir,
        build_dir=build_dir,
        generator=generator,
        progress=progress,
        cancel_event=cancel_event,
        registry=registry,
    )
    return compiler.verify(auto_fix_retries=auto_fix_retries, repair_handler=repair_handler)
