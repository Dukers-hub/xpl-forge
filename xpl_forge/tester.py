"""Load a built ``.xpl`` and exercise its entry points.

The plugin runs in a child process, so an access violation during
``XPluginStart`` cannot take down the desktop app. The child writes one JSON
report to a file, because the windowed build has no standard output.

Usage::

    python -m xpl_forge.tester path/to/win.xpl [report.json]

"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .sdk_reference import REQUIRED_ENTRY_POINTS

BUFFER_SIZE = 256
DEFAULT_TIMEOUT = 10.0
EXPORTS = tuple(REQUIRED_ENTRY_POINTS)
CHILD_FLAG = "--xpl-forge-test-load"


def _text(buffer: ctypes.Array[Any]) -> str:
    value = buffer.value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00").strip()
    return ""


def _empty_result(path: Path, error: str = "") -> dict[str, Any]:
    return {
        "ok": False,
        "loaded": False,
        "crash": False,
        "load_status": "failed",
        "path": str(path),
        "error": error,
        "found_exports": [],
        "missing_exports": list(EXPORTS),
        "name": "",
        "signature": "",
        "description": "",
        "outName": "",
        "outSig": "",
        "outDesc": "",
        "start_result": None,
        "enable_result": None,
    }


def _load_in_process(path: str) -> dict[str, Any]:
    """Load the plugin and call ``XPluginStart``/``XPluginEnable``."""

    result: dict[str, Any] = {
        "loaded": False,
        "found_exports": [],
        "missing_exports": list(EXPORTS),
        "name": "",
        "signature": "",
        "description": "",
        "start_result": None,
        "enable_result": None,
        "error": "",
    }
    library = ctypes.CDLL(path)
    result["loaded"] = True
    found = [name for name in EXPORTS if hasattr(library, name)]
    result["found_exports"] = found
    result["missing_exports"] = [name for name in EXPORTS if name not in found]

    start = getattr(library, "XPluginStart", None)
    if start is None:
        result["error"] = "XPluginStart is missing; the plugin cannot start."
        return result
    start.restype = ctypes.c_int
    start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
    name = ctypes.create_string_buffer(BUFFER_SIZE)
    signature = ctypes.create_string_buffer(BUFFER_SIZE)
    description = ctypes.create_string_buffer(BUFFER_SIZE)
    result["start_result"] = int(start(name, signature, description))
    result["name"] = _text(name)
    result["signature"] = _text(signature)
    result["description"] = _text(description)

    enable = getattr(library, "XPluginEnable", None)
    if enable is not None:
        enable.restype = ctypes.c_int
        enable.argtypes = []
        result["enable_result"] = int(enable())
    return result


def _child_command(path: Path, report: Path) -> list[str]:
    """Build the command that runs the loader in its own process."""

    if getattr(sys, "frozen", False):
        return [sys.executable, CHILD_FLAG, str(path), str(report)]
    return [sys.executable, "-m", "xpl_forge.tester", str(path), str(report)]


def _read_report(report: Path) -> dict[str, Any] | None:
    try:
        text = report.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not text:
        return None
    try:
        data = json.loads(text.splitlines()[-1])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def smoke_test_plugin(xpl_path: str | Path, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Load ``xpl_path`` in a child process and report the result.

    The 5 ``XPlugin*`` exports are checked, then ``XPluginStart`` and
    ``XPluginEnable`` run. A crash inside the plugin stays in the child
    process, so the desktop app keeps running.
    """

    path = Path(xpl_path).expanduser()
    if not path.is_file():
        return _empty_result(path, f"Plugin not found: {path}")

    handle, report_name = tempfile.mkstemp(prefix="xpl-forge-load-", suffix=".json")
    os.close(handle)
    report = Path(report_name)
    try:
        try:
            completed = subprocess.run(
                _child_command(path, report),
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            result = _empty_result(path, f"The plugin did not finish within {timeout:g}s.")
            result["timed_out"] = True
            return result
        except OSError as exc:
            result = _empty_result(path, f"Could not start the loader process: {exc}")
            result["crash"] = True
            return result

        data = _read_report(report)
        if data is None:
            detail = ((completed.stderr or "") + (completed.stdout or "")).strip()[-800:]
            reason = "access violation or crash" if completed.returncode else "no result"
            result = _empty_result(
                path,
                f"The loader stopped with exit code {completed.returncode} ({reason}). {detail}".strip(),
            )
            result["crash"] = completed.returncode != 0
            return result
    finally:
        try:
            report.unlink()
        except OSError:
            pass

    data["path"] = str(path)
    data["crash"] = False
    data["ok"] = bool(
        data.get("loaded")
        and not data.get("missing_exports")
        and data.get("start_result") == 1
        and data.get("enable_result") in {1, None}
        and not data.get("error")
    )
    data["outName"] = str(data.get("name") or "")
    data["outSig"] = str(data.get("signature") or "")
    data["outDesc"] = str(data.get("description") or "")
    data["load_status"] = "loaded" if data["ok"] else "failed"
    return data


# Older callers use the previous name.
test_load_plugin = smoke_test_plugin


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        if sys.stderr is not None:
            print("usage: python -m xpl_forge.tester <plugin.xpl> [report.json]", file=sys.stderr)
        return 2
    path = Path(args[0])
    report = Path(args[1]) if len(args) > 1 else None
    try:
        result = _load_in_process(str(path))
    except OSError as exc:
        result = _empty_result(path, f"Could not load the plugin: {exc}")
    text = json.dumps(result, ensure_ascii=True)
    if report is not None:
        try:
            report.write_text(text + "\n", encoding="utf-8")
        except OSError:
            return 1
    if sys.stdout is not None:
        try:
            print(text)
        except (OSError, ValueError):
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
