"""FastAPI TestClient tests for the desktop backend."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from xpl_forge.config import read_config, update_config  # noqa: E402
from xpl_forge.errors import PipelineCancelledError  # noqa: E402
from xpl_forge.server import _make_llm, create_app, load_settings  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("XPL_FORGE_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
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
    assert body["settings"]["openai_api_key"] == ""

    loaded = client.get("/api/settings").json()
    assert loaded["settings"]["llm_model"] == "qwen2.5-coder:7b"
    assert Path(loaded["config_path"]).is_file()


def test_api_keys_persist_and_stay_masked(client, monkeypatch):
    openai = "test-openai-token"
    anthropic = "test-anthropic-token"
    response = client.post("/api/settings", json={
        "llm_provider": "openai",
        "openai_api_key": openai,
        "anthropic_api_key": anthropic,
        "openai_base_url": "https://provider.example/v1",
        "anthropic_base_url": "http://localhost:8080",
    })
    assert response.status_code == 200, response.text
    for result in (response, client.get("/api/settings")):
        assert result.headers["Cache-Control"] == "no-store"
        assert openai not in result.text
        assert anthropic not in result.text
        body = result.json()
        assert body["settings"]["openai_api_key"] == "sk-..."
        assert body["settings"]["anthropic_api_key"] == "sk-..."
        assert body["api_keys_present"] == {"openai": True, "anthropic": True}

    assert read_config()["openai_api_key"] == openai
    assert read_config()["anthropic_api_key"] == anthropic
    assert os.environ["OPENAI_API_KEY"] == openai
    assert os.environ["ANTHROPIC_API_KEY"] == anthropic
    assert _make_llm(load_settings(), require=True).config.api_key == openai

    response = client.post("/api/settings", json={"openai_api_key": "sk-...", "anthropic_api_key": ""})
    assert response.status_code == 200, response.text
    assert read_config()["openai_api_key"] == openai
    assert read_config()["anthropic_api_key"] == anthropic

    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    create_app()
    assert os.environ["OPENAI_API_KEY"] == openai
    assert os.environ["ANTHROPIC_API_KEY"] == anthropic


@pytest.mark.parametrize("field", ["openai_base_url", "anthropic_base_url"])
def test_base_url_rejects_misplaced_api_key(client, field):
    misplaced = "test-token-in-url-field"
    update_config({field: misplaced})
    loaded = client.get("/api/settings")
    assert loaded.json()["settings"][field] == ""
    assert misplaced not in loaded.text

    response = client.post("/api/settings", json={field: misplaced, "llm_model": "should not be saved"})
    assert response.status_code == 400
    assert "http://" in response.json()["detail"]
    assert misplaced not in response.text
    assert "llm_model" not in read_config()


def test_reconstruct_estimate(client, tmp_path):
    project = tmp_path / "estimate-project"
    (project / "decompiled").mkdir(parents=True)
    (project / "manifest.json").write_text(
        json.dumps({"plugin": {"file_name": "lin.xpl", "platform": "windows"}}), encoding="utf-8"
    )
    (project / "decompiled" / "callgraph.json").write_text(
        json.dumps({
            "mode": "ghidra",
            "functions": [
                {
                    "name": "XPluginStart", "address": "0x1000", "order": 0,
                    "signature": "int XPluginStart(char*, char*, char*)",
                    "pseudocode": "", "is_entry_point": True, "callees": [],
                },
                {
                    "name": "helper", "address": "0x1100", "order": 1,
                    "signature": "void helper(void)", "pseudocode": "", "callees": [],
                },
            ],
            "edges": [],
        }),
        encoding="utf-8",
    )
    response = client.post(
        "/api/reconstruct/estimate",
        json={"project_dir": str(project), "full_translate": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total_functions"] == 2
    assert body["core_functions"] >= 5
    assert body["pending_functions"] == body["core_functions"]
    assert body["estimated_input_tokens"] > 0
    assert body["estimated_output_tokens"] > 0
    assert body["estimated_cost_usd"] >= 0
    assert body["ready"] is True
    assert "model" in body and "pricing_known" in body

    missing = client.post(
        "/api/reconstruct/estimate", json={"project_dir": str(tmp_path / "missing")}
    )
    assert missing.status_code == 404


def test_reconstruct_estimate_before_decode(client, plugin, tmp_path):
    project = tmp_path / "pre-decode-project"
    project.mkdir()
    response = client.post(
        "/api/reconstruct/estimate",
        json={"project_dir": str(project), "plugin_path": str(plugin)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ready"] is False
    assert body["code_section_bytes"] > 0
    assert body["estimated_functions_low"] >= 1
    assert body["estimated_functions_high"] >= body["estimated_functions_low"]
    assert "Not decoded yet" in body["message"]
    assert "Inspect + Decode" in body["message"]

    no_plugin = client.post(
        "/api/reconstruct/estimate", json={"project_dir": str(project)}
    )
    assert no_plugin.status_code == 400


def test_explain_function_offline(client, tmp_path):
    project = tmp_path / "explain-project"
    (project / "decompiled" / "pseudocode").mkdir(parents=True)
    (project / "manifest.json").write_text(
        json.dumps({
            "plugin": {"file_name": "lin.xpl", "platform": "windows"},
            "strings": {"datarefs": ["sim/test/switch"], "commands": []},
        }),
        encoding="utf-8",
    )
    (project / "decompiled" / "callgraph.json").write_text(
        json.dumps({
            "mode": "ghidra",
            "functions": [{
                "name": "update", "address": "0x1000", "order": 0,
                "signature": "void update(void)", "pseudocode": "pseudocode/update.c",
                "callees": [],
            }],
            "edges": [],
        }),
        encoding="utf-8",
    )
    (project / "decompiled" / "pseudocode" / "update.c").write_text(
        "void update(void) {\n"
        '    DAT_a = XPLMFindDataRef("sim/test/switch");\n'
        "    XPLMSetDatai(DAT_a, 1);\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "reconstruction_report.json").write_text(
        json.dumps({
            "schema_version": 1,
            "functions": [{"name": "update", "summary": "Writes the test switch"}],
        }),
        encoding="utf-8",
    )

    request = {"project_dir": str(project), "function_name": "update"}
    response = client.post("/api/reconstruct/explain-function", json=request)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cached"] is False
    assert body["source"] == "offline"
    assert body["what_it_does"] == "Writes the test switch"
    assert any("sim/test/switch" in line for line in body["inputs_outputs"])
    assert body["steps"]

    cached = client.post("/api/reconstruct/explain-function", json=request)
    assert cached.status_code == 200, cached.text
    assert cached.json()["cached"] is True
    assert cached.json()["what_it_does"] == body["what_it_does"]
    report = json.loads((project / "reconstruction_report.json").read_text(encoding="utf-8"))
    assert report["explanations"]["update"]["what_it_does"] == "Writes the test switch"

    missing = client.post(
        "/api/reconstruct/explain-function",
        json={"project_dir": str(tmp_path / "missing"), "function_name": "update"},
    )
    assert missing.status_code == 404
    unknown = client.post(
        "/api/reconstruct/explain-function",
        json={"project_dir": str(project), "function_name": "ghost"},
    )
    assert unknown.status_code == 400


def test_build_smoke_test(client, plugin):
    response = client.post("/api/build/smoke-test", json={"path": str(plugin)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True, body
    assert body["load_status"] == "loaded"
    assert body["outName"] == "Fake Plugin"
    assert body["outSig"] == "org.example.fake"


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


def test_pipeline_stop_cancels_running_job(client, tmp_path, monkeypatch):
    import xpl_forge.server as server

    started = threading.Event()

    def fake_decode(plugin, project, **kwargs):
        started.set()
        cancel_event = kwargs.get("cancel_event")
        assert cancel_event is not None, "decode_plugin must receive cancel_event"
        for _ in range(500):
            if cancel_event.is_set():
                raise PipelineCancelledError("Pipeline cancelled by user.")
            time.sleep(0.02)
        raise AssertionError("cancel_event was not set by /api/pipeline/stop")

    monkeypatch.setattr(server, "decode_plugin", fake_decode)
    forge = client.app.state.forge
    request = {
        "plugin_path": str(tmp_path / "fake.xpl"),
        "project_dir": str(tmp_path / "stop-project"),
    }
    response = client.post("/api/pipeline/decode", json=request)
    assert response.status_code == 200, response.text
    assert started.wait(5)

    stop = client.post("/api/pipeline/stop")
    assert stop.status_code == 200, stop.text
    body = stop.json()
    assert body["stopped"] is True
    assert body["job"]["status"] == "cancelled"
    assert body["job"]["error"] == ""
    assert forge.cancel_event.is_set()
    assert forge.processes.count == 0
    assert client.get("/api/pipeline/status").json()["job"]["status"] == "cancelled"

    # The next run must start with a fresh token.
    monkeypatch.setattr(
        server,
        "decode_plugin",
        lambda *args, **kwargs: SimpleNamespace(mode="ghidra", function_count=1),
    )
    again = client.post("/api/pipeline/decode", json=request)
    assert again.status_code == 200, again.text
    assert not forge.cancel_event.is_set()
    for _ in range(250):
        if client.get("/api/pipeline/status").json()["job"]["status"] != "running":
            break
        time.sleep(0.02)
    assert client.get("/api/pipeline/status").json()["job"]["status"] == "success"

    idle = client.post("/api/pipeline/stop")
    assert idle.status_code == 200, idle.text
    assert idle.json()["stopped"] is False
