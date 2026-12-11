"""SDK discovery, archive installation and desktop integration tests."""

from __future__ import annotations

import io
import json
import stat
import time
import zipfile
from urllib.error import HTTPError

import pytest

from xpl_forge import sdk_reference, sdk_setup
from xpl_forge.compiler import Compiler
from xpl_forge.config import read_config, update_config

API = "https://api.github.com/repos/X-Plane/xpsdk/releases/latest"
DOWNLOADS = "https://developer.x-plane.com/sdk/plugin-sdk-downloads/"
ASSET = "https://github.com/X-Plane/xpsdk/releases/download/xpsdk_4.4.0-r2/XPSDK440-r2.zip"


class Response(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}


def sdk_zip(*, link_target: str = "Versions/Current/XPLM") -> bytes:
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as archive:
        archive.writestr("release/SDK/CHeaders/XPLM/XPLMPlugin.h", "int XPLMGetDatai(void *dataref);\n")
        archive.writestr("release/SDK/Libraries/Win/XPLM_64.lib", b"test library")
        framework = "release/SDK/Libraries/Mac/XPLM.framework"
        archive.writestr(f"{framework}/Versions/C/XPLM", b"test framework binary")
        for name, target in (("XPLM", link_target), ("Versions/Current", "C")):
            link = zipfile.ZipInfo(f"{framework}/{name}")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, target)
    return result.getvalue()


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    directory = tmp_path / "config"
    monkeypatch.setenv("XPL_FORGE_CONFIG_DIR", str(directory))
    monkeypatch.delenv("XPLANE_SDK_DIR", raising=False)
    monkeypatch.setattr(sdk_reference, "_common_sdk_paths", lambda: [])
    return directory


def test_latest_zip_is_installed_and_discovered(config_dir, tmp_path, monkeypatch):
    requested = []

    def open_url(request, *, timeout):
        requested.append(request.full_url)
        if request.full_url == API:
            return Response(json.dumps({"assets": [{
                "name": "XPSDK440-r2.zip", "browser_download_url": ASSET,
            }]}).encode())
        assert request.full_url == ASSET
        return Response(sdk_zip())

    monkeypatch.setattr(sdk_setup, "urlopen", open_url)
    update_config({"ghidra_dir": "existing Ghidra"})
    progress = []
    root = sdk_setup.install_sdk_from_url(progress_cb=progress.append)
    assert requested == [API, ASSET]
    assert root == config_dir / "sdk" / "SDK"
    assert (root / "Libraries/Mac/XPLM.framework/XPLM").read_bytes() == b"test framework binary"
    assert read_config() == {"sdk_dir": str(root), "ghidra_dir": "existing Ghidra"}
    assert sdk_reference.find_sdk() == sdk_reference.SDKLocation(root, "installed")
    assert Compiler(tmp_path / "project").sdk_dir == root
    assert "XPLMGetDatai" in sdk_reference.load_header_signatures(None)
    assert "X-Plane SDK download complete (100%)." in progress
    assert "Extracting X-Plane SDK… 100%" in progress


def test_official_page_is_used_when_github_is_unavailable(config_dir, monkeypatch):
    latest = "https://developer.x-plane.com/downloads/XPSDK1000.zip"
    requested = []

    def open_url(request, *, timeout):
        requested.append(request.full_url)
        if request.full_url == API:
            raise HTTPError(API, 403, "GitHub rate limit", {}, None)
        if request.full_url == DOWNLOADS:
            return Response(b'''
                <a href="/downloads/XPSDK430.zip">Older SDK</a>
                <a href="/downloads/XPSDK1000.zip">Latest SDK</a>
            ''')
        assert request.full_url == latest
        return Response(sdk_zip())

    monkeypatch.setattr(sdk_setup, "urlopen", open_url)
    assert sdk_setup.install_sdk_from_url().parent == config_dir / "sdk"
    assert requested == [API, DOWNLOADS, latest]


def test_symlink_outside_the_zip_is_rejected(config_dir, monkeypatch):
    update_config({"sdk_dir": "previous SDK"})
    monkeypatch.setattr(sdk_setup, "urlopen", lambda *args, **kwargs: Response(sdk_zip(link_target="../" * 10)))
    with pytest.raises(sdk_setup.SDKInstallError, match="Unsupported symlink"):
        sdk_setup.install_sdk_from_url(ASSET)
    assert list((config_dir / "sdk").iterdir()) == []
    assert read_config()["sdk_dir"] == "previous SDK"


def test_discovery_order_and_unfinished_installs(config_dir, tmp_path, monkeypatch):
    configured = tmp_path / "custom" / "SDK"
    managed = config_dir / "sdk" / "release" / "SDK"
    common = tmp_path / "X-Plane-SDK"
    unfinished = config_dir / "sdk" / ".install-incomplete" / "extracted"
    for root in (configured, managed, common, unfinished):
        header = root / sdk_reference.SDK_PLUGIN_HEADER
        header.parent.mkdir(parents=True)
        header.touch()
    monkeypatch.setattr(sdk_reference, "_common_sdk_paths", lambda: [common])
    update_config({"sdk_dir": str(configured.parent)})
    assert sdk_reference.find_sdk() == sdk_reference.SDKLocation(configured, "configured")
    update_config({"sdk_dir": str(tmp_path / "removed SDK")})
    assert sdk_reference.find_sdk() == sdk_reference.SDKLocation(managed, "installed")
    (managed / sdk_reference.SDK_PLUGIN_HEADER).unlink()
    assert sdk_reference.find_sdk() == sdk_reference.SDKLocation(common, "auto-detected")
    (common / sdk_reference.SDK_PLUGIN_HEADER).unlink()
    assert sdk_reference.find_sdk() is None


def test_install_endpoint_streams_progress_and_updates_settings(config_dir, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from xpl_forge import server

    def open_url(request, *, timeout):
        assert request.full_url == ASSET
        return Response(sdk_zip())

    monkeypatch.setattr(sdk_setup, "urlopen", open_url)
    monkeypatch.setattr(server, "detect_java", lambda: (False, False))
    app = server.create_app()
    with TestClient(app) as client:
        assert client.get("/api/settings").json()["settings"]["sdk_source"] == "missing"
        initial = client.post("/api/sdk/install", json={"url": ASSET})
        assert initial.status_code == 202
        for _ in range(100):
            job = client.get("/api/pipeline/status").json()["job"]
            if job["status"] != "running":
                break
            time.sleep(0.02)
        assert job["id"] == initial.json()["job"]["id"]
        assert job["status"] == "success", job["error"]
        settings = client.get("/api/settings").json()["settings"]
        assert settings["sdk_dir"] == settings["detected_sdk_dir"] == str(config_dir / "sdk" / "SDK")
        assert settings["sdk_source"] == "installed"
        events = [event for _, event in app.state.forge.broker.since(0)]
        assert any(event.get("line") == "X-Plane SDK download complete (100%)." for event in events)
        assert events[-1]["job"]["stage"] == "sdk-install"
