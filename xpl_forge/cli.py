"""Command line interface for xpl-forge."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Callable, Sequence

from . import TOOL_NAME, __version__
from .compiler import build_project, scaffold_project
from .decoder import decode_plugin
from .errors import XplForgeError
from .inspector import inspect_plugin
from .llm_client import LLMClient
from .patcher import list_strings, parse_hex_bytes, parse_offset, patch_bytes, replace_string
from .reconstructor import Reconstructor, ReconstructResult


# ---------------------------------------------------------------------------
# Printing helpers
# ---------------------------------------------------------------------------

def _default_project(plugin_path: str | Path) -> Path:
    return Path.cwd() / f"{Path(plugin_path).stem}-forge"


def _print_warnings(warnings: Sequence[str]) -> None:
    for warning in warnings:
        print(f"  warning: {warning}")


def _progress(message: str) -> None:
    print(f"  {message}", file=sys.stderr)


def _print_reconstruction(result: ReconstructResult) -> None:
    counts = result.counts()
    print(f"  mode          : {result.mode}")
    print(f"  translator    : {result.provider}:{result.model}" if result.provider != "none" else "  translator    : offline heuristics")
    print("  function status:")
    for status, count in sorted(counts.items()):
        print(f"    {status:<22}: {count}")
    print(f"  manual review : {result.manual_review_total} marker(s)")
    print(f"  source        : {result.source_path}")
    print(f"  report        : {result.report_path}")
    _print_warnings(result.warnings)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_inspect(args: argparse.Namespace) -> int:
    result = inspect_plugin(args.plugin, args.out)
    manifest = result.manifest
    binary = manifest["binary"]
    plugin = manifest["plugin"]
    entry = manifest["entry_points"]
    strings = manifest["strings"]
    sdk = manifest["sdk"]

    print(f"{TOOL_NAME} inspect: {plugin['path']}")
    print(f"  format        : {binary['format']} ({binary['arch']}, {binary['bitness']}-bit, {binary['endianness']}-endian)")
    print(f"  target        : {plugin['platform']} -> {plugin['suggested_artifact']}")
    print(f"  size          : {plugin['size_human']}")
    print(f"  entry points  : {len(entry['found'])}/{len(entry['required'])} found")
    if entry["missing"]:
        print(f"  missing       : {', '.join(entry['missing'])}")
    print(f"  SDK linked    : {'yes' if sdk['xplm_linked'] else 'no'} ({', '.join(sdk['libraries']) or 'no XPLM libraries'})")
    print(f"  imports       : {len(manifest['imports'])} libraries, {len(sdk['imported_xplm_functions'])} XPLM functions")
    print(f"  DataRefs      : {len(strings['datarefs'])}")
    print(f"  commands      : {len(strings['commands'])}")
    print(f"  file paths    : {len(strings['file_paths'])}")
    print(f"  log messages  : {len(strings['log_messages'])}")
    print(f"  manifest      : {result.manifest_path}")
    _print_warnings(result.warnings)
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    project = Path(args.out) if args.out else _default_project(args.plugin)
    result = decode_plugin(
        args.plugin,
        project,
        ghidra_dir=args.ghidra_dir,
        allow_fallback=not args.no_fallback,
        timeout=args.timeout,
        progress=_progress,
    )
    print(f"{TOOL_NAME} decode: {args.plugin}")
    print(f"  project       : {project}")
    print(f"  backend       : {result.mode}")
    print(f"  functions     : {result.function_count}")
    print(f"  call graph    : {result.callgraph_path}")
    print(f"  index         : {result.index_path}")
    if result.log_path:
        print(f"  ghidra log    : {result.log_path}")
    _print_warnings(result.warnings)
    if result.mode == "assembly":
        print("  note          : assembly fallback only; install Ghidra to get C pseudocode.")
    return 0


def cmd_reconstruct(args: argparse.Namespace) -> int:
    llm = LLMClient()
    reconstructor = Reconstructor(
        args.project_dir,
        sdk_dir=args.sdk_dir,
        llm=llm,
        include_all=args.include_all,
        max_functions=args.max_functions,
        progress=_progress,
        full_translate=args.full_translate,
        single_file=args.single_file,
    )
    result = reconstructor.reconstruct()
    print(f"{TOOL_NAME} reconstruct: {args.project_dir}")
    _print_reconstruction(result)
    return 0


def _repair_handler(
    project_dir: str | Path,
    sdk_dir: str | Path | None,
) -> tuple[Callable[[str, str], bool] | None, str | None]:
    """Create a repair callback when auto-fix can actually help."""

    try:
        reconstructor = Reconstructor.for_repair(project_dir, sdk_dir=sdk_dir)
    except XplForgeError as exc:
        return None, f"auto-fix disabled: {exc}"
    if not reconstructor.llm.available:
        return None, "auto-fix disabled: no LLM provider is configured"
    return reconstructor.repair_function, None


def cmd_build(args: argparse.Namespace) -> int:
    repair, reason = (None, None)
    if args.auto_fix_retries > 0:
        repair, reason = _repair_handler(args.project_dir, args.sdk_dir)
    if reason:
        print(f"  note: {reason}", file=sys.stderr)
    report = build_project(
        project_dir=args.project_dir,
        sdk_dir=args.sdk_dir,
        auto_fix_retries=args.auto_fix_retries,
        build_dir=args.build_dir,
        generator=args.generator,
        repair_handler=repair,
        progress=_progress,
    )
    print(f"{TOOL_NAME} build: {args.project_dir}")
    print(f"  status        : {report.status}")
    print(f"  target        : {report.platform} -> {report.output_name}.xpl")
    if report.artifact:
        print(f"  artifact      : {report.artifact} ({report.artifact_size} bytes)")
        check = report.export_check or {}
        if check:
            print(f"  exports       : {len(check.get('found', []))}/5 found")
            if check.get("missing"):
                print(f"  missing       : {', '.join(check['missing'])}")
    if report.repaired:
        print(f"  repaired      : {', '.join(report.repaired)}")
    print(f"  attempts      : {report.attempts}")
    print(f"  report        : {report.report_path}")
    if report.status != "success":
        print(f"  error         : {report.message}", file=sys.stderr)
        for warning in report.warnings:
            print(f"  warning       : {warning}", file=sys.stderr)
        return 1
    _print_warnings(report.warnings)
    return 0


def cmd_run_all(args: argparse.Namespace) -> int:
    plugin = Path(args.plugin)
    project = Path(args.project_dir) if args.project_dir else _default_project(plugin)

    print(f"=== {TOOL_NAME} run-all: {plugin} ===")
    print(f"project: {project}")

    print("[1/4] inspect")
    inspect_plugin(plugin, project)

    print("[2/4] decode")
    decoded = decode_plugin(
        plugin,
        project,
        ghidra_dir=args.ghidra_dir,
        allow_fallback=not (args.no_fallback or args.full_translate),
        progress=_progress,
    )
    print(f"  backend: {decoded.mode}, functions: {decoded.function_count}")
    _print_warnings(decoded.warnings)

    print("[3/4] reconstruct")
    llm = LLMClient()
    reconstructor = Reconstructor(
        project,
        sdk_dir=args.sdk_dir,
        llm=llm,
        include_all=args.include_all,
        max_functions=args.max_functions,
        progress=_progress,
        full_translate=args.full_translate,
        single_file=args.single_file,
    )
    reconstructed = reconstructor.reconstruct()
    _print_reconstruction(reconstructed)

    print("[4/4] build")
    scaffold_project(project, args.sdk_dir)
    report = build_project(
        project_dir=project,
        sdk_dir=args.sdk_dir,
        auto_fix_retries=args.auto_fix_retries,
        build_dir=args.build_dir,
        generator=args.generator,
        repair_handler=reconstructor.repair_function if reconstructor.llm.available else None,
        progress=_progress,
    )
    print(f"  status  : {report.status}")
    if report.artifact:
        print(f"  artifact: {report.artifact}")
        check = report.export_check or {}
        print(f"  exports : {len(check.get('found', []))}/5 found")
    print(f"  report  : {report.report_path}")
    if report.status != "success":
        print(f"  error   : {report.message}", file=sys.stderr)
        return 1
    return 0


def cmd_patch_strings(args: argparse.Namespace) -> int:
    if args.list or not args.replace:
        strings = list_strings(
            args.plugin,
            min_length=args.min_length,
            contains=args.contains,
            limit=args.limit,
        )
        print(f"{TOOL_NAME} patch strings: {len(strings)} match(es)")
        for item in strings:
            print(f"  0x{item.offset:08x}  {item.section:<12}  {item.value}")
        if args.limit and len(strings) >= args.limit:
            print(f"  (limit {args.limit} reached)")
        return 0

    source = Path(args.plugin)
    current = source
    target = source if args.in_place else Path(args.out) if args.out else source.with_name(
        f"{source.stem}.patched{source.suffix}"
    )
    total = 0
    warnings: list[str] = []
    for expression in args.replace:
        if "=" not in expression:
            raise XplForgeError(f"--replace expects OLD=NEW, got {expression!r}")
        old, new = expression.split("=", 1)
        result = replace_string(
            current,
            old,
            new,
            out=target,
            in_place=args.in_place,
            allow_longer=args.force,
        )
        total += result.changed
        warnings.extend(result.warnings)
        current = target
        print(f"  replaced {old!r} -> {new!r} ({result.changed} occurrence(s))")
    print(f"{TOOL_NAME} patch: {total} byte region(s) updated")
    print(f"  output: {target}")
    _print_warnings(warnings)
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    """Open the desktop app without importing its optional dependencies."""

    from .app import main as app_main

    argv: list[str] = []
    if args.browser:
        argv.append("--browser")
    if args.port:
        argv.extend(["--port", str(args.port)])
    return app_main(argv)


def cmd_patch_bytes(args: argparse.Namespace) -> int:
    offset = parse_offset(args.offset)
    payload = parse_hex_bytes(args.hex)
    expect = parse_hex_bytes(args.expect_hex) if args.expect_hex else None
    result = patch_bytes(
        args.plugin,
        offset,
        payload,
        out=args.out,
        in_place=args.in_place,
        expect=expect,
    )
    print(f"{TOOL_NAME} patch bytes: 0x{offset:x} <- {payload.hex()}")
    print(f"  output: {result.target}")
    _print_warnings(result.warnings)
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xpl-forge",
        description="Inspect, decompile, reconstruct and rebuild X-Plane .xpl plugins.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect = subparsers.add_parser("inspect", help="Read binary metadata and write manifest.json")
    inspect.add_argument("plugin", help="Path to win.xpl, mac.xpl or lin.xpl")
    inspect.add_argument("-o", "--out", help="Project output directory (default: <plugin>-forge)")
    inspect.set_defaults(func=cmd_inspect)

    decode = subparsers.add_parser("decode", help="Decompile with Ghidra (Capstone fallback)")
    decode.add_argument("plugin", help="Path to the .xpl plugin")
    decode.add_argument("-o", "--out", help="Project directory (default: <plugin>-forge)")
    decode.add_argument("--ghidra-dir", help="Ghidra install root, or its support directory")
    decode.add_argument("--no-fallback", action="store_true", help="Fail instead of using Capstone")
    decode.add_argument("--timeout", type=float, default=1800.0, help="Ghidra timeout in seconds")
    decode.set_defaults(func=cmd_decode)

    reconstruct = subparsers.add_parser("reconstruct", help="Translate decompiled output into C++17")
    reconstruct.add_argument("project_dir", help="Project directory from inspect/decode")
    reconstruct.add_argument("--sdk-dir", help="X-Plane SDK root (optional, improves signatures)")
    reconstruct.add_argument("--include-all", action="store_true", help="Translate every function")
    reconstruct.set_defaults(func=cmd_reconstruct)

    build = subparsers.add_parser("build", help="Scaffold CMake, build and verify the plugin")
    build.add_argument("project_dir", help="Project directory")
    build.add_argument("--sdk-dir", help="X-Plane SDK root (default: discover a local SDK)")
    build.add_argument("--auto-fix-retries", type=int, default=3, help="LLM repair attempts (default 3)")
    build.add_argument("--build-dir", help="Build output directory (default: <project>/build)")
    build.add_argument("--generator", help="CMake generator, e.g. 'Ninja'")
    build.set_defaults(func=cmd_build)

    run_all = subparsers.add_parser("run-all", help="Run inspect, decode, reconstruct and build")
    run_all.add_argument("plugin", help="Path to the .xpl plugin")
    run_all.add_argument("--project-dir", help="Project directory (default: <plugin>-forge)")
    run_all.add_argument("--ghidra-dir", help="Ghidra install root, or its support directory")
    run_all.add_argument("--sdk-dir", help="X-Plane SDK root")
    run_all.add_argument("--auto-fix-retries", type=int, default=3, help="LLM repair attempts (default 3)")
    run_all.add_argument("--build-dir", help="Build output directory (default: <project>/build)")
    run_all.add_argument("--generator", help="CMake generator, e.g. 'Ninja'")
    run_all.add_argument("--no-fallback", action="store_true", help="Fail instead of using Capstone")
    run_all.add_argument("--include-all", action="store_true", help="Translate every function")
    for command in (reconstruct, run_all):
        command.add_argument("--full-translate", action="store_true", help="Translate every function and callback with the LLM")
        command.add_argument("--single-file", action="store_true", help="Also write decompiled/pseudocode_all.c")
        command.add_argument("--max-functions", type=int, help="Function limit (default 200, unlimited in full mode)")
    run_all.set_defaults(func=cmd_run_all)

    gui = subparsers.add_parser("gui", help="Open the desktop application (requires xpl-forge[app])")
    gui.add_argument("--browser", action="store_true", help="Open the UI in the default browser")
    gui.add_argument("--port", type=int, default=0, help="Loopback port (default: pick a free port)")
    gui.set_defaults(func=cmd_gui)

    patch = subparsers.add_parser("patch", help="Quick binary edits without decompilation")
    patch_sub = patch.add_subparsers(dest="patch_command", required=True)

    strings = patch_sub.add_parser("strings", help="List or replace strings (DataRefs, commands)")
    strings.add_argument("plugin", help="Path to the .xpl plugin")
    strings.add_argument("--list", action="store_true", help="List strings and offsets")
    strings.add_argument("--contains", help="Only list strings containing this text")
    strings.add_argument("--min-length", type=int, default=4, help="Minimum string length")
    strings.add_argument("--limit", type=int, default=200, help="Maximum strings to list")
    strings.add_argument("--replace", action="append", metavar="OLD=NEW", help="Replace a string (same length or shorter)")
    strings.add_argument("--force", action="store_true", help="Allow a longer replacement (overwrites adjacent bytes)")
    strings.add_argument("-o", "--out", help="Output file (default: <plugin>.patched.xpl)")
    strings.add_argument("--in-place", action="store_true", help="Overwrite the input file")
    strings.set_defaults(func=cmd_patch_strings)

    raw = patch_sub.add_parser("bytes", help="Overwrite raw bytes at a file offset")
    raw.add_argument("plugin", help="Path to the .xpl plugin")
    raw.add_argument("--offset", required=True, help="File offset, decimal or 0x-prefixed")
    raw.add_argument("--hex", required=True, help="Bytes to write, e.g. 909090")
    raw.add_argument("--expect-hex", help="Only patch when the current bytes match this value")
    raw.add_argument("-o", "--out", help="Output file (default: <plugin>.patched.xpl)")
    raw.add_argument("--in-place", action="store_true", help="Overwrite the input file")
    raw.set_defaults(func=cmd_patch_bytes)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except XplForgeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
