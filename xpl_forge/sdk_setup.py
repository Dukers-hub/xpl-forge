"""Resolve and install official X-Plane SDK ZIP releases."""

from __future__ import annotations

import json
import re
import zipfile
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

from .config import config_path, update_config
from .errors import XplForgeError
from .sdk_reference import iter_sdk_roots
from .tool_archive import Progress, ToolArchiveError, https_url, install_tool_zip

_RELEASES_API = "https://api.github.com/repos/X-Plane/xpsdk/releases/latest"
_DOWNLOADS_PAGE = "https://developer.x-plane.com/sdk/plugin-sdk-downloads/"
_SDK_ZIP_NAME = re.compile(r"XPSDK(\d+)(?:-r(\d+))?\.zip", re.IGNORECASE)
_INVALID_URL = "Enter a direct HTTPS URL for an X-Plane SDK ZIP."


class SDKInstallError(XplForgeError):
    """The X-Plane SDK could not be downloaded or installed."""


class _SDKLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.downloads: list[tuple[int, int, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if not href:
            return
        url = urljoin(_DOWNLOADS_PAGE, href)
        parsed = urlsplit(url)
        match = _SDK_ZIP_NAME.fullmatch(PurePosixPath(parsed.path).name)
        if match and parsed.scheme == "https" and parsed.hostname == "developer.x-plane.com":
            self.downloads.append((int(match[1]), int(match[2] or 0), url))


def _release_zip() -> str | None:
    request = Request(_RELEASES_API, headers={"User-Agent": "xpl-forge", "Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=15) as response:
        release = json.load(response)
    assets = release.get("assets") if isinstance(release, dict) else None
    if not isinstance(assets, list):
        return None
    archives = []
    candidates = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name")
        url = asset.get("browser_download_url")
        if not isinstance(name, str) or not name.lower().endswith(".zip") or not isinstance(url, str):
            continue
        https_url(url, _INVALID_URL)
        archives.append(url)
        match = _SDK_ZIP_NAME.fullmatch(name)
        if match:
            candidates.append((int(match[1]), int(match[2] or 0), url))
    if candidates:
        return max(candidates)[2]
    return archives[0] if len(archives) == 1 else None


def _latest_zip(notify: Progress) -> str:
    notify("Checking GitHub for the latest X-Plane SDK…")
    try:
        release = _release_zip()
    except (OSError, ValueError, ToolArchiveError):
        release = None
    if release:
        return release

    notify("Checking the official X-Plane SDK downloads page…")
    request = Request(_DOWNLOADS_PAGE, headers={"User-Agent": "xpl-forge"})
    parser = _SDKLinks()
    with urlopen(request, timeout=15) as response:
        parser.feed(response.read().decode("utf-8", errors="replace"))
    parser.close()
    if not parser.downloads:
        raise SDKInstallError("No SDK ZIP was found on the X-Plane downloads page. Enter a direct ZIP URL.")
    return max(parser.downloads)[2]


def _find_archive_root(extracted: Path) -> Path:
    roots = [root for root in iter_sdk_roots(extracted) if (root / "Libraries").is_dir()]
    if len(roots) != 1:
        raise SDKInstallError("The ZIP must contain one SDK root with CHeaders/XPLM/XPLMPlugin.h and Libraries/.")
    return roots[0]


def install_sdk_from_url(url: str | None = None, progress_cb: Progress | None = None) -> Path:
    """Install a verified SDK layout and persist the resolved SDK directory."""
    notify = progress_cb or (lambda _message: None)
    try:
        archive_url = url.strip() if url else ""
        if archive_url:
            parsed = https_url(archive_url, _INVALID_URL)
            if not parsed.path.lower().endswith(".zip"):
                raise SDKInstallError(_INVALID_URL)
        else:
            archive_url = _latest_zip(notify)
        installed = install_tool_zip(
            archive_url, config_path().parent / "sdk", "X-Plane SDK", _find_archive_root, notify,
            open_url=urlopen, allow_symlinks=True,
        )
        update_config({"sdk_dir": str(installed)})
    except (OSError, ValueError, zipfile.BadZipFile, ToolArchiveError) as exc:
        raise SDKInstallError(f"Could not install the X-Plane SDK: {exc}") from exc
    notify(f"X-Plane SDK installed in {installed}.")
    return installed
