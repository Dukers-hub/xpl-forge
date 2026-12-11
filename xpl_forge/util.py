"""Small helpers shared by all xpl-forge modules."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence


# ---------------------------------------------------------------------------
# Files and JSON
# ---------------------------------------------------------------------------

def package_resource(*parts: str) -> Path:
    """Resolve a packaged file in an installation or a PyInstaller bundle."""
    bundle_dir = getattr(sys, "_MEIPASS", None)
    package_dir = Path(bundle_dir) / "xpl_forge" if bundle_dir else Path(__file__).resolve().parent
    return package_dir.joinpath(*parts)


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_dir(path: str | Path) -> Path:
    """Create ``path`` (and parents) if needed and return it as a Path."""

    result = Path(path)
    result.mkdir(parents=True, exist_ok=True)
    return result


def ensure_parent(path: str | Path) -> Path:
    """Create the parent directory of ``path`` if needed and return the path."""

    result = Path(path)
    result.parent.mkdir(parents=True, exist_ok=True)
    return result


def read_json(path: str | Path) -> Any:
    """Read a UTF-8 JSON file. Raises FileNotFoundError when it is absent."""

    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: str | Path, data: Any) -> Path:
    """Write ``data`` as indented UTF-8 JSON and return the written path."""

    target = ensure_parent(path)
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2, sort_keys=False, ensure_ascii=False)
        handle.write("\n")
    return target


def write_text(path: str | Path, text: str) -> Path:
    """Write UTF-8 text with Windows-safe newlines and return the path."""

    target = ensure_parent(path)
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return target


def read_text(path: str | Path) -> str:
    """Read UTF-8 text, replacing undecodable bytes."""

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the SHA-256 hex digest of a file."""

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def human_size(size: int) -> str:
    """Return a short human readable size such as ``1.4 MiB``."""

    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def truncate(text: str, limit: int) -> str:
    """Cut ``text`` to at most ``limit`` characters, adding a clear marker."""

    if len(text) <= limit:
        return text
    return text[: max(0, limit - 20)] + "\n… [truncated] …"


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------

def _decode_run(raw: bytes) -> str:
    """Decode a printable byte run as UTF-8 with a Latin-1 fallback."""

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def printable_strings(data: bytes, min_length: int = 4) -> list[tuple[int, str]]:
    """Extract printable ASCII/UTF-8 runs from raw bytes.

    Returns pairs of ``(offset_in_data, text)``. A run keeps bytes in the
    printable ASCII range, tab, and valid UTF-8 continuation bytes. Runs that
    decode to more than 25% replacement characters are dropped as binary noise.
    """

    results: list[tuple[int, str]] = []
    buffer = bytearray()
    start = 0

    def flush() -> None:
        nonlocal buffer
        if len(buffer) >= min_length:
            text = _decode_run(bytes(buffer))
            if text:
                bad = text.count("\ufffd")
                if bad == 0 or bad / max(1, len(text)) < 0.25:
                    results.append((start, text))
        buffer = bytearray()

    for index, byte in enumerate(data):
        printable = 0x20 <= byte <= 0x7E or byte == 0x09
        if printable or byte >= 0x80:
            if not buffer:
                start = index
            buffer.append(byte)
        else:
            flush()
    flush()
    return results


def sanitize_identifier(name: str) -> str:
    """Turn an arbitrary symbol name into a valid C++ identifier."""

    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", name or "")
    if not cleaned:
        cleaned = "unnamed"
    if cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    if cleaned in {
        "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case",
        "catch", "char", "class", "const", "constexpr", "continue", "delete",
        "do", "double", "else", "enum", "explicit", "export", "extern", "false",
        "float", "for", "friend", "goto", "if", "inline", "int", "long",
        "namespace", "new", "noexcept", "nullptr", "operator", "or", "private",
        "protected", "public", "register", "return", "short", "signed", "sizeof",
        "static", "struct", "switch", "template", "this", "throw", "true", "try",
        "typedef", "typename", "union", "unsigned", "using", "virtual", "void",
        "volatile", "while",
    }:
        cleaned = f"_{cleaned}_"
    return cleaned


# ---------------------------------------------------------------------------
# Subprocesses
# ---------------------------------------------------------------------------

@dataclass
class CommandResult:
    """Result of an external command."""

    command: Sequence[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def output(self) -> str:
        return (self.stdout or "") + (("\n" + self.stderr) if self.stderr else "")


def run_command(
    command: Sequence[str],
    cwd: str | Path | None = None,
    timeout: float = 600.0,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Run a command without a shell and capture its output.

    A timeout returns ``timed_out=True`` instead of raising, so callers can put
    the failure into a report.
    """

    merged_env = os.environ.copy()
    creationflags = 0
    if getattr(sys, "frozen", False):
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NO_WINDOW
        elif sys.platform.startswith("linux"):
            # PyInstaller's libraries are for this process, not system tools.
            original = merged_env.pop("LD_LIBRARY_PATH_ORIG", None)
            if original is None:
                merged_env.pop("LD_LIBRARY_PATH", None)
            else:
                merged_env["LD_LIBRARY_PATH"] = original
    if env:
        merged_env.update({str(key): str(value) for key, value in env.items()})

    launch_args: str | list[str] = list(command)
    if sys.platform == "win32" and Path(command[0]).suffix.lower() in {".bat", ".cmd"}:
        # CMD /s removes the outer quotes. Expand each quoted argument once so
        # spaces and CMD metacharacters in paths survive the batch invocation.
        placeholders = []
        for index, argument in enumerate(command):
            key = f"XPL_FORGE_BATCH_ARG_{index}"
            merged_env[key] = argument
            placeholders.append(f'"%{key}%"')
        invocation = " ".join(placeholders)
        launch_args = f'cmd.exe /d /v:off /s /c "{invocation}"'

    try:
        completed = subprocess.run(
            launch_args,
            cwd=str(cwd) if cwd is not None else None,
            env=merged_env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
    except FileNotFoundError as exc:
        return CommandResult(command=command, returncode=127, stdout="", stderr=str(exc))
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
        stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode(errors="replace")
        return CommandResult(
            command=command,
            returncode=124,
            stdout=stdout,
            stderr=(stderr + f"\ncommand timed out after {timeout:g}s").strip(),
            timed_out=True,
        )
    return CommandResult(
        command=command,
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )


def which_first(candidates: Iterable[str]) -> str | None:
    """Return the first candidate that exists as an executable file or on PATH."""

    from shutil import which

    for candidate in candidates:
        if not candidate:
            continue
        direct = Path(candidate)
        if direct.is_file():
            return str(direct)
        found = which(candidate)
        if found:
            return found
    return None


def eprint(*args: Any) -> None:
    """Print a message to stderr."""

    print(*args, file=sys.stderr)


def chunked(items: Sequence[Any], size: int) -> Iterator[Sequence[Any]]:
    """Yield consecutive slices of at most ``size`` items."""

    for index in range(0, len(items), size):
        yield items[index : index + size]
