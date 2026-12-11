"""Ghidra discovery and installation using small, local archive fixtures."""

from __future__ import annotations

import io
import json
import os
import time
import zipfile
from threading import Event

import pytest

from xpl_forge import ghidra_setup
from xpl_forge.config import read_config, update_config
from xpl_forge.decoder import find_analyze_headless
from xpl_forge.util import CommandResult


ASSET_NAME = "ghidra_12.1_PUBLIC_20260501.zip"
RELEASE_URL = "https://github.com/NationalSecurityAgency/ghidra/releases"
ASSET_URL = f"{RELEASE_URL}/download/Ghidra_12.1_build/{ASSET_NAME}"
ARCHIVE_ROOT = "ghidra_12.1_PUBLIC"
LAUNCHER = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"


class Response(io.BytesIO):
    def __init__(self, body):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}


def fake_archive(extra=None):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        launcher = zipfile.ZipInfo(f"{ARCHIVE_ROOT}/support/{LAUNCHER}")
        launcher.create_system = 3
        launcher.external_attr = 0o100755 << 16
        archive.writestr(launcher, "test launcher")
        if extra:
            archive.writestr(extra, "unexpected content")
    return output.getvalue()


@pytest.fixture
def config_dir(monkeypatch, tmp_path):
    home = tmp_path / "config"
    monkeypatch.setenv("XPL_FORGE_CONFIG_DIR", str(home))
    return home


def test_latest_release_installs_and_preserves_settings(config_dir, monkeypatch):
    requests = []

    def open_url(request, *, timeout):
        requests.append(request.full_url)
        if request.full_url == f"https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest":
            assets = [
                {"name": "unrelated.zip", "browser_download_url": "https://example.test/unrelated.zip"},
                {"name": ASSET_NAME, "browser_download_url": ASSET_URL},
            ]
            return Response(json.dumps({"assets": assets}).encode())
        assert request.full_url == ASSET_URL
        return Response(fake_archive())

    monkeypatch.setattr(ghidra_setup, "urlopen", open_url)
    update_config({"sdk_dir": "existing SDK path"})
    progress = []
    root = ghidra_setup.install_ghidra_from_url(progress_cb=progress.append)
    assert root == config_dir / "ghidra" / ARCHIVE_ROOT
    launcher = root / "support" / LAUNCHER
    assert launcher.read_text() == "test launcher"
    if os.name != "nt":
        assert os.access(launcher, os.X_OK)
    assert requests[-1] == ASSET_URL
    assert read_config() == {"ghidra_dir": str(root), "sdk_dir": "existing SDK path"}
    assert not list(root.parent.glob(".install-*"))
    assert find_analyze_headless() == str(launcher)
    assert ghidra_setup.find_ghidra().source == "installed"
    assert any("download" in message and "100%" in message for message in progress)
    assert any("Extracting" in message and "100%" in message for message in progress)


def test_zip_path_traversal_keeps_existing_install(config_dir, monkeypatch):
    update_config({"ghidra_dir": "keep this path"})
    monkeypatch.setattr(ghidra_setup, "urlopen", lambda *args, **kwargs: Response(fake_archive("../escaped")))
    with pytest.raises(ghidra_setup.GhidraInstallError, match="Unsupported path"):
        ghidra_setup.install_ghidra_from_url(ASSET_URL)
    assert list((config_dir / "ghidra").iterdir()) == []
    assert read_config()["ghidra_dir"] == "keep this path"


def test_local_discovery_and_java_versions(config_dir, tmp_path, monkeypatch):
    system_root = tmp_path / "local ghidra"
    launcher = system_root / "support" / LAUNCHER
    launcher.parent.mkdir(parents=True)
    launcher.touch()
    monkeypatch.setenv("GHIDRA_HOME", str(system_root))
    result = ghidra_setup.find_ghidra()
    assert (result.root, result.launcher, result.source) == (system_root, launcher, "auto-detected")
    assert ghidra_setup.find_ghidra(launcher.parent).source == "configured"

    managed_launcher = config_dir / "ghidra" / "local-build" / "support" / LAUNCHER
    managed_launcher.parent.mkdir(parents=True)
    managed_launcher.touch()
    assert find_analyze_headless() == str(managed_launcher)

    monkeypatch.setenv("JAVA_HOME", str(tmp_path / "jdk"))
    monkeypatch.setattr(ghidra_setup, "which_first", lambda candidates: candidates[0])

    def run_java(command, *, timeout):
        version = 21 if "jdk" in command[0] else 17
        return CommandResult(command, 0, "", f'openjdk version "{version}.0.1"')

    monkeypatch.setattr(ghidra_setup, "run_command", run_java)
    assert ghidra_setup.detect_java() == (True, True)
    monkeypatch.delenv("JAVA_HOME")
    assert ghidra_setup.detect_java() == (True, False)
    monkeypatch.setattr(ghidra_setup, "which_first", lambda candidates: None)
    assert ghidra_setup.detect_java() == (False, False)


def test_install_endpoint_logs_progress_and_returns_installed_path(config_dir, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from xpl_forge import server

    download_started = Event()
    allow_download = Event()

    def open_url(request, *, timeout):
        if request.full_url.endswith("/tags/Ghidra_12.1_build"):
            return Response(json.dumps({"assets": [{"name": ASSET_NAME, "browser_download_url": ASSET_URL}]}).encode())
        assert request.full_url == ASSET_URL
        download_started.set()
        assert allow_download.wait(timeout=5)
        return Response(fake_archive())

    monkeypatch.setattr(ghidra_setup, "urlopen", open_url)
    monkeypatch.setattr(server, "detect_java", lambda: (True, False))
    app = server.create_app()
    with TestClient(app) as client:
        try:
            initial = client.post("/api/ghidra/install", json={"url": f"{RELEASE_URL}/tag/Ghidra_12.1_build"})
            assert initial.status_code == 202
            assert download_started.wait(timeout=3)
            assert client.post("/api/ghidra/install").status_code == 409
        finally:
            allow_download.set()

        for _ in range(100):
            job = client.get("/api/pipeline/status").json()["job"]
            if job["status"] != "running":
                break
            time.sleep(0.02)
        assert job["id"] == initial.json()["job"]["id"]
        assert job["status"] == "success", job["error"]
        settings = client.get("/api/settings").json()["settings"]
        assert settings["ghidra_dir"] == settings["detected_ghidra_dir"]
        assert settings["ghidra_source"] == "installed"
        assert settings["java_available"] is True
        assert settings["java_21_available"] is False
        assert app.state.forge.broker.since(0)[-1][1]["status"] == "success"
        logs = [event["line"] for _, event in app.state.forge.broker.since(0) if event["type"] == "log"]
        assert any("download" in line and "100%" in line for line in logs)
        assert any("Extracting" in line for line in logs)
