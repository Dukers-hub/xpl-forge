"""Build a standalone xpl-forge desktop executable with PyInstaller.

Examples:
    python build_app.py
    python build_app.py --onedir
    python build_app.py --console
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parent
DATA_SEP = ";" if os.name == "nt" else ":"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Bundle xpl-forge with PyInstaller.")
    parser.add_argument("--name", default="xpl-forge", help="Application name (default: xpl-forge)")
    layout = parser.add_mutually_exclusive_group()
    layout.add_argument("--onefile", action="store_true", help="Build one executable file (default)")
    layout.add_argument("--onedir", action="store_true", help="Build an executable with a support directory")
    parser.add_argument(
        "--console",
        action="store_true",
        help="Keep a console window (useful for debugging)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if importlib.util.find_spec("PyInstaller") is None:
        print(
            "error: PyInstaller is not installed. Run: pip install 'xpl-forge[app,build]'",
            file=sys.stderr,
        )
        return 2

    spec_dir = ROOT / "build" / "pyinstaller"
    spec_dir.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--name",
        args.name,
        "--paths",
        str(ROOT),
        "--specpath",
        str(spec_dir),
        "--distpath",
        str(ROOT / "dist"),
        "--workpath",
        str(ROOT / "build"),
        "--onedir" if args.onedir else "--onefile",
    ]
    if not args.console:
        command.append("--windowed")

    data = (
        (ROOT / "xpl_forge" / "static", "xpl_forge/static"),
        (ROOT / "xpl_forge" / "templates", "xpl_forge/templates"),
        (ROOT / "xpl_forge" / "ghidra" / "ExtractPlugin.java", "xpl_forge/ghidra"),
    )
    for source, destination in data:
        command.extend(["--add-data", f"{source}{DATA_SEP}{destination}"])

    command.extend([
        "--collect-binaries", "lief",
        "--collect-binaries", "capstone",
        "--collect-submodules", "uvicorn",
        "--copy-metadata", "fastapi",
        "--collect-all", "webview",
    ])

    command.append(str(ROOT / "xpl_forge" / "app.py"))
    print("Running:", " ".join(command))
    result = subprocess.call(command, cwd=ROOT)
    if result == 0:
        print(f"Bundle written under {ROOT / 'dist'}")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
