"""Discover Java and Ghidra, and install a Ghidra release locally."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote
from urllib.request import Request, urlopen

from .config import config_path, read_config, update_config
from .errors import XplForgeError
from .tool_archive import Progress, ToolArchiveError, https_url, install_tool_zip
from .util import run_command, which_first

_GITHUB_REPO = "/NationalSecurityAgency/ghidra/releases"
_RELEASES_API = f"https://api.github.com/repos{_GITHUB_REPO}"
_INVALID_URL = "Enter an HTTPS Ghidra release page or a direct ZIP download URL."
_LAUNCHER = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"


class GhidraInstallError(XplForgeError):
    """A Ghidra release could not be downloaded or installed."""


@dataclass(frozen=True)
class GhidraLocation:
    root: Path
    launcher: Path
    source: str


def _managed_dir() -> Path:
    return config_path().parent / "ghidra"


def _find_launcher(directory: Path) -> Path | None:
    for root in (directory / "support", directory):
        launcher = root / _LAUNCHER
        if launcher.is_file():
            return launcher.resolve()
    return None


def _location(launcher: Path, source: str) -> GhidraLocation:
    root = launcher.parent
    if root.name.lower() == "support":
        root = root.parent
    if root.is_relative_to(_managed_dir().resolve()):
        source = "installed"
    return GhidraLocation(root, launcher, source)


def find_ghidra(ghidra_dir: str | Path | None = None) -> GhidraLocation | None:
    """Find the configured, managed, or system installation in that order."""
    configured = ghidra_dir if ghidra_dir is not None else read_config().get("ghidra_dir")
    if configured:
        launcher = _find_launcher(Path(str(configured)).expanduser())
        if launcher:
            return _location(launcher, "configured")

    managed = _managed_dir()
    releases = sorted((path for path in managed.glob("*") if not path.name.startswith(".")), reverse=True)
    for directory in (managed, *releases):
        launcher = _find_launcher(directory)
        if launcher:
            return _location(launcher, "installed")

    for variable in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR", "GHIDRA_DIR"):
        directory = os.environ.get(variable, "").strip()
        if directory:
            launcher = _find_launcher(Path(directory).expanduser())
            if launcher:
                return _location(launcher, "auto-detected")
    launcher_on_path = which_first([_LAUNCHER])
    if launcher_on_path:
        return _location(Path(launcher_on_path).resolve(), "auto-detected")

    if os.name == "nt":
        for directory in sorted(Path("C:/").glob("ghidra*"), reverse=True):
            launcher = _find_launcher(directory)
            if launcher:
                return _location(launcher, "auto-detected")
    return None


def detect_java() -> tuple[bool, bool]:
    """Report Java 17 or 21+ availability, and Java 21+ availability separately."""
    executable = "java.exe" if os.name == "nt" else "java"
    java_home = os.environ.get("JAVA_HOME", "").strip()
    candidates = [which_first([executable])]
    if java_home:
        candidates.insert(0, which_first([str(Path(java_home) / "bin" / executable)]))

    java_17 = False
    for java in dict.fromkeys(candidates):
        if not java:
            continue
        try:
            result = run_command([java, "-version"], timeout=3)
        except OSError:
            continue
        match = re.search(r'\bversion\s+"(\d+)', result.output) if result.ok else None
        if match:
            version = int(match[1])
            if version >= 21:
                return True, True
            java_17 = java_17 or version == 17
    return java_17, False


def _archive_url(url: str | None) -> str:
    api_url = f"{_RELEASES_API}/latest"
    if url:
        parsed = https_url(url, _INVALID_URL)
        path = parsed.path.rstrip("/")
        if path.lower().endswith(".zip"):
            return url
        if parsed.hostname == "github.com" and path.startswith(f"{_GITHUB_REPO}/tag/"):
            tag = unquote(path.removeprefix(f"{_GITHUB_REPO}/tag/"))
            api_url = f"{_RELEASES_API}/tags/{quote(tag, safe='')}"
        elif parsed.hostname != "github.com" or path != f"{_GITHUB_REPO}/latest":
            raise GhidraInstallError("Enter a Ghidra GitHub release page or a direct ZIP download URL.")

    request = Request(api_url, headers={"User-Agent": "xpl-forge", "Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as response:
        release = json.load(response)
    assets = release.get("assets", []) if isinstance(release, dict) else []
    for asset in assets if isinstance(assets, list) else []:
        if not isinstance(asset, dict):
            continue
        asset_url = asset.get("browser_download_url")
        if asset_url and fnmatch.fnmatchcase(asset.get("name", ""), "ghidra_*_PUBLIC_*.zip"):
            https_url(asset_url, _INVALID_URL)
            return asset_url
    raise GhidraInstallError("The GitHub release does not contain a public Ghidra ZIP archive.")


def _find_archive_root(extracted: Path) -> Path:
    roots = [
        path for path in (extracted, *extracted.iterdir())
        if (path / "support" / _LAUNCHER).is_file()
    ]
    if len(roots) != 1:
        raise GhidraInstallError("The ZIP must contain one Ghidra installation with an analyzeHeadless launcher.")
    return roots[0]


def install_ghidra_from_url(url: str | None = None, progress_cb: Progress | None = None) -> Path:
    """Install a release in the user's managed directory and save its root."""
    notify = progress_cb or (lambda _message: None)
    try:
        archive_url = _archive_url(url.strip() if url else None)
        installed = install_tool_zip(
            archive_url, _managed_dir(), "Ghidra", _find_archive_root, notify, open_url=urlopen,
        )
        update_config({"ghidra_dir": str(installed)})
    except (OSError, ValueError, zipfile.BadZipFile, ToolArchiveError) as exc:
        raise GhidraInstallError(f"Could not install Ghidra: {exc}") from exc
    notify(f"Ghidra installed in {installed}.")
    return installed
