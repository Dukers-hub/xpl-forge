"""FastAPI TestClient tests for the desktop backend."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from xpl_forge.server import create_app  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("XPL_FORGE_CONFIG_DIR", str(tmp_path / "config"))
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def plugin(tmp_path_factory):
    compiler = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not compiler:
        pytest.skip("a C compiler is required for the binary fixture")
    root = tmp_path_factory.mktemp("plugin")
    source = root / "fake.c"
    source.write_text(
        """
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

static const char *kDataref =
    "sim/cockpit2/gauges/indicators/airspeed_kts_pilot";
static const char *kCommand = "myplugin/toggle_gear";

EXPORT int XPluginStart(char *name, char *signature, char *description) {
    strcpy(name, "Fake Plugin");
    strcpy(signature, "org.example.fake");
    strcpy(description, "Test plugin for xpl-forge.");
    return 1;
}

EXPORT void XPluginStop(void) { (void)kDataref; }
EXPORT void XPluginDisable(void) { (void)kCommand; }
EXPORT int XPluginEnable(void) { return 1; }
EXPORT void XPluginReceiveMessage(void *from, int message, void *param) {
    (void)from;
    (void)message;
    (void)param;
}
""",
        encoding="utf-8",
    )
    output = root / "lin.xpl"
    command = [compiler, "-shared", "-fPIC", "-o", str(output), str(source)]
    subprocess.run(command, check=True, capture_output=True)
    return output


def test_inspect(client, plugin, tmp_path):
    project = tmp_path / "inspect-project"
    response = client.post(
        "/api/inspect",
        json={"path": str(plugin), "project_dir": str(project)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    manifest = body["manifest"]
    assert manifest["entry_points"]["all_present"] is True
    assert len(manifest["entry_points"]["found"]) == 5
    assert (project / "manifest.json").is_file()
    assert body["project_dir"] == str(project)


def test_patch_strings(client, plugin):
    response = client.get(
        "/api/patch/strings",
        params={"path": str(plugin), "contains": "sim/", "limit": 100},
    )
    assert response.status_code == 200, response.text
    values = [item["value"] for item in response.json()["strings"]]
    assert any("airspeed_kts_pilot" in value for value in values)
    assert all("max_bytes" in item for item in response.json()["strings"])


def test_patch_apply(client, plugin, tmp_path):
    old = "sim/cockpit2/gauges/indicators/airspeed_kts_pilot"
    new = old[:-1] + "X"
    output = tmp_path / "patched.xpl"
    response = client.post(
        "/api/patch/apply",
        json={
            "path": str(plugin),
            "replacements": [{"old": old, "new": new}],
            "out": str(output),
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["changed"] == 1
    assert body["export_check"]["all_present"] is True
    assert output.is_file()
    assert old.encode() not in output.read_bytes()
    assert new.encode() in output.read_bytes()


def test_project_files(client, tmp_path):
    project = tmp_path / "files-project"
    (project / "decompiled" / "pseudocode").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "manifest.json").write_text('{"plugin": {"file_name": "lin.xpl"}}', encoding="utf-8")
    (project / "decompiled" / "callgraph.json").write_text('{"functions": []}', encoding="utf-8")
    (project / "decompiled" / "pseudocode" / "000_XPluginStart.c").write_text(
        "int XPluginStart(void) { return 1; }\n", encoding="utf-8"
    )
    (project / "src" / "plugin.cpp").write_text(
        "// >>> xpl-forge function: XPluginStart @ 0x1\n"
        "// TODO: MANUAL_REVIEW\n"
        "// <<< xpl-forge function: XPluginStart\n",
        encoding="utf-8",
    )
    (project / "reconstruction_report.json").write_text('{"counts": {}}', encoding="utf-8")
    (project / "build_report.md").write_text("# build\n", encoding="utf-8")

    response = client.get("/api/project/files", params={"project_dir": str(project)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["manifest"]["plugin"]["file_name"] == "lin.xpl"
    assert body["callgraph"] == {"functions": []}
    assert body["reconstruction_report"] == {"counts": {}}
    assert body["build_report"].startswith("# build")
    assert "XPluginStart" in body["plugin_cpp"]
    assert body["pseudocode"][0]["path"] == "decompiled/pseudocode/000_XPluginStart.c"


def test_settings_roundtrip(client):
    response = client.post(
        "/api/settings",
        json={
            "ghidra_dir": "/opt/ghidra",
            "llm_provider": "ollama",
            "llm_model": "qwen2.5-coder:7b",
            "llm_timeout": 240,
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["settings"]["ghidra_dir"] == "/opt/ghidra"
    assert body["settings"]["llm_provider"] == "ollama"
    assert body["settings"]["llm_timeout"] == 240
    assert "openai_api_key" not in body["settings"]

    loaded = client.get("/api/settings").json()
    assert loaded["settings"]["llm_model"] == "qwen2.5-coder:7b"
    assert Path(loaded["config_path"]).is_file()


def test_retry_function_requires_llm(client, tmp_path):
    project = tmp_path / "retry-project"
    project.mkdir()
    response = client.post(
        "/api/reconstruct/retry-function",
        json={"project_dir": str(project), "function": "FUN_0001"},
    )
    assert response.status_code == 400
    assert "API key" in response.json()["detail"] or "provider" in response.json()["detail"].lower()


def test_static_index(client):
    index = client.get("/")
    assert index.status_code == 200
    assert "xpl-forge" in index.text
    script = client.get("/static/app.js")
    assert script.status_code == 200
    assert "EventSource" in script.text


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
