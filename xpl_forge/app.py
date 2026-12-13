"""Desktop launcher for xpl-forge.

Starts the FastAPI server on a loopback port and opens a native pywebview
window. Console launches can use the default browser as a fallback.
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import webbrowser
from typing import Any, Sequence


def _wait_for_server(server: Any, thread: threading.Thread, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if getattr(server, "started", False):
            return True
        if not thread.is_alive():
            return False
        time.sleep(0.05)
    return bool(getattr(server, "started", False))


class DesktopApi:
    """Small pywebview bridge for native file and folder pickers."""

    def __init__(self, window: Any, webview: Any) -> None:
        self._window = window
        self._webview = webview

    def pick_file(self) -> str | None:
        result = self._window.create_file_dialog(
            self._webview.OPEN_DIALOG,
            allow_multiple=False,
            # pywebview accepts word characters and spaces in filter labels.
            file_types=("X Plane plugins (*.xpl)", "All files (*.*)"),
        )
        if not result:
            return None
        if isinstance(result, (list, tuple)):
            return str(result[0]) if result else None
        return str(result)

    def pick_directory(self) -> str | None:
        result = self._window.create_file_dialog(self._webview.FOLDER_DIALOG)
        if not result:
            return None
        if isinstance(result, (list, tuple)):
            return str(result[0]) if result else None
        return str(result)


def _open_browser(url: str, thread: threading.Thread) -> None:
    webbrowser.open(url)
    print(f"xpl-forge is running at {url}")
    print("Press Ctrl+C to stop.")
    try:
        while thread.is_alive():
            thread.join(0.5)
    except KeyboardInterrupt:
        pass


def main(argv: Sequence[str] | None = None) -> int:
    windowed = sys.stderr is None
    # PyInstaller's Windows GUI bootloader does not provide standard streams.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = sys.stdout

    # The bundled app also runs the plugin test loader as its own child process.
    incoming = list(sys.argv[1:] if argv is None else argv)
    if incoming[:1] == ["--xpl-forge-test-load"]:
        from xpl_forge.tester import main as tester_main

        return tester_main(incoming[1:])

    parser = argparse.ArgumentParser(
        prog="xpl-forge-app",
        description="Open the xpl-forge desktop application.",
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Open the UI in the default browser instead of a native window.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Loopback port (default: pick a free port).",
    )
    args = parser.parse_args(argv)

    try:
        import uvicorn

        from xpl_forge.server import create_app
    except ImportError as exc:
        message = "The desktop dependencies are missing. Install them with: pip install 'xpl-forge[app]'"
        if windowed:
            raise RuntimeError(message) from exc
        print(f"error: {message}", file=sys.stderr)
        return 2

    try:
        import webview
    except Exception:  # pywebview can fail on systems without a GUI backend
        webview = None  # type: ignore[assignment]

    if args.port and not (1 <= args.port <= 65535):
        print("error: --port must be between 1 and 65535.", file=sys.stderr)
        return 2
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", args.port))
        except OSError as exc:
            if windowed:
                raise
            print(f"error: could not bind the local server: {exc}", file=sys.stderr)
            return 2
        port = listener.getsockname()[1]
        config = uvicorn.Config(
            create_app(),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
            timeout_graceful_shutdown=2,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, daemon=True, name="xpl-forge-server"
        )
        thread.start()
        try:
            if not _wait_for_server(server, thread):
                message = "The local server did not start."
                if windowed:
                    raise RuntimeError(message)
                print(f"error: {message}", file=sys.stderr)
                return 2

            url = f"http://127.0.0.1:{port}/"
            if args.browser:
                _open_browser(url, thread)
                return 0

            try:
                if webview is None:
                    raise RuntimeError("pywebview is unavailable")
                window = webview.create_window("xpl-forge", url, width=1360, height=860)
                api = DesktopApi(window, webview)
                window.expose(api.pick_file, api.pick_directory)
                webview.start()
            except Exception as exc:
                if windowed:
                    raise RuntimeError(f"The desktop window failed to start: {exc}") from exc
                print(f"warning: the desktop window failed ({exc}); opening the browser.", file=sys.stderr)
                _open_browser(url, thread)
        finally:
            server.should_exit = True
            thread.join(timeout=5)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
