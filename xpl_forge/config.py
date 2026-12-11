"""Shared storage for the desktop settings and managed tools."""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from .util import read_json, write_json

_config_lock = threading.RLock()


def config_path() -> Path:
    override = os.environ.get("XPL_FORGE_CONFIG_DIR", "").strip()
    directory = Path(override).expanduser() if override else Path.home() / ".xpl-forge"
    return directory / "config.json"


def read_config() -> dict[str, Any]:
    with _config_lock:
        try:
            data = read_json(config_path())
        except (OSError, ValueError):
            return {}
    return data if isinstance(data, dict) else {}


def update_config(patch: dict[str, Any]) -> None:
    """Merge a patch and publish the file atomically for concurrent readers."""
    path = config_path()
    with _config_lock:
        data = read_config()
        data.update(patch)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".config-", dir=path.parent) as temp_dir:
            temporary = Path(temp_dir) / path.name
            write_json(temporary, data)
            temporary.chmod(0o600)
            temporary.replace(path)
