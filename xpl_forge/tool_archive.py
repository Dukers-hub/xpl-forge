"""Download and stage ZIP distributions for the desktop tool installers."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO, Callable
from urllib.parse import SplitResult, urlsplit
from urllib.request import Request, urlopen

from .errors import XplForgeError

Progress = Callable[[str], None]


class ToolArchiveError(XplForgeError):
    """A tool distribution could not be downloaded or safely extracted."""


def https_url(url: str, error: str) -> SplitResult:
    try:
        parsed = urlsplit(url)
        if parsed.scheme == "https" and parsed.hostname and parsed.username is None:
            return parsed
    except ValueError:
        pass
    raise ToolArchiveError(error)


def _download(
    url: str, output: BinaryIO, label: str, notify: Progress, open_url: Callable,
) -> None:
    notify(f"Downloading {label}…")
    request = Request(url, headers={"User-Agent": "xpl-forge"})
    with open_url(request, timeout=60) as response:
        length = response.headers.get("Content-Length", "")
        total = int(length) if length.isdecimal() else 0
        downloaded = last_progress = 0
        while chunk := response.read(1024 * 1024):
            output.write(chunk)
            downloaded += len(chunk)
            if total:
                percent = min(99, downloaded * 100 // total)
                if percent >= last_progress + 5:
                    notify(f"Downloading {label}… {percent}%")
                    last_progress = percent
            elif downloaded - last_progress >= 16 * 1024 * 1024:
                notify(f"Downloaded {downloaded // (1024 * 1024)} MiB of {label}…")
                last_progress = downloaded
        if total and downloaded != total:
            raise ToolArchiveError(f"The {label} download was incomplete. Try the install again.")
    notify(f"{label} download complete (100%).")


def _reserved_windows_name(name: str) -> bool:
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(name)
    return name.endswith((" ", ".")) or PureWindowsPath(name).is_reserved()


def _zip_path(name: str, *, link_target: bool = False) -> PurePosixPath:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    if not path.parts or path.is_absolute() or ":" in normalized or (".." in path.parts and not link_target):
        raise ToolArchiveError(f"Unsupported path in ZIP: {name!r}.")
    if os.name == "nt" and any(_reserved_windows_name(part) for part in path.parts if part != ".."):
        raise ToolArchiveError(f"Unsupported Windows path in ZIP: {name!r}.")
    return path


def _extract_symlinks(links: dict[Path, PurePosixPath], destination: Path) -> None:
    """Resolve in-archive links after all regular files have been unpacked."""
    root = destination.resolve()
    pending = list(links.items())
    while pending:
        unresolved = []
        for link, relative in pending:
            target = link.parent.joinpath(*relative.parts).resolve()
            if not target.is_relative_to(root) or link.is_relative_to(target):
                raise ToolArchiveError(f"Unsupported symlink in ZIP: {link.name!r}.")
            if not target.exists():
                unresolved.append((link, relative))
                continue
            if os.name != "nt":
                link.symlink_to(relative.as_posix(), target_is_directory=target.is_dir())
            # Windows may lack permission to create symlinks. The framework's
            # file layout is usable there with the validated targets copied.
            elif target.is_dir():
                shutil.copytree(target, link)
            else:
                with target.open("rb") as source, link.open("xb") as output:
                    shutil.copyfileobj(source, output)
        if len(unresolved) == len(pending):
            raise ToolArchiveError("The ZIP contains a broken or circular symlink.")
        pending = unresolved


def _extract(
    archive_path: Path, destination: Path, label: str, notify: Progress, allow_symlinks: bool,
) -> None:
    destination.mkdir()
    notify(f"Extracting {label}…")
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.infolist()
        links: dict[Path, PurePosixPath] = {}
        last_progress = 0
        for index, member in enumerate(members, start=1):
            path = _zip_path(member.filename)
            target = destination.joinpath(*path.parts)
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                if not allow_symlinks or member.file_size > 4096 or target in links:
                    raise ToolArchiveError(f"Unsupported symlink in ZIP: {member.filename!r}.")
                target.parent.mkdir(parents=True, exist_ok=True)
                links[target] = _zip_path(archive.read(member).decode("utf-8"), link_target=True)
            elif member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, length=1024 * 1024)
                if os.name != "nt" and mode & 0o111:
                    target.chmod(target.stat().st_mode | (mode & 0o111))
            percent = index * 100 // len(members)
            if percent >= last_progress + 10 and percent < 100:
                notify(f"Extracting {label}… {percent}%")
                last_progress = percent
        _extract_symlinks(links, destination)
    notify(f"Extracting {label}… 100%")


def install_tool_zip(
    url: str,
    directory: Path,
    label: str,
    find_root: Callable[[Path], Path],
    notify: Progress,
    *,
    open_url: Callable = urlopen,
    allow_symlinks: bool = False,
) -> Path:
    """Stage the distribution privately and publish it only after validation."""
    directory.mkdir(parents=True, exist_ok=True)
    directory = directory.resolve()
    with tempfile.TemporaryDirectory(prefix=".install-", dir=directory) as temp_dir:
        archive = Path(temp_dir) / "download.zip"
        extracted = Path(temp_dir) / "extracted"
        with archive.open("wb") as output:
            _download(url, output, label, notify, open_url)
        _extract(archive, extracted, label, notify, allow_symlinks)
        root = find_root(extracted)
        suffix = uuid.uuid4().hex[:8]
        name = root.name if root != extracted else f"{directory.name}-{suffix}"
        installed = directory / name
        if name.startswith(".") or installed.exists():
            installed = directory / f"{directory.name}-{suffix}"
        root.rename(installed)
    return installed
