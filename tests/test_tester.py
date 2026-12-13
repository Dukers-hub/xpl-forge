"""Tests for the plugin test loader."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from xpl_forge.tester import smoke_test_plugin


def _build_plugin(tmp_path):
    compiler = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not compiler:
        pytest.skip("a C compiler is required for the plugin fixture")
    source = tmp_path / "tester_plugin.c"
    source.write_text(
        """
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

EXPORT int XPluginStart(char *name, char *signature, char *description) {
    strcpy(name, "Tester Plugin");
    strcpy(signature, "org.example.tester");
    strcpy(description, "Loaded by the xpl-forge test loader.");
    return 1;
}

EXPORT void XPluginStop(void) {}
EXPORT int XPluginEnable(void) { return 1; }
EXPORT void XPluginDisable(void) {}
EXPORT void XPluginReceiveMessage(void *from, int message, void *param) {
    (void)from;
    (void)message;
    (void)param;
}
""",
        encoding="utf-8",
    )
    output = tmp_path / "lin.xpl"
    subprocess.run(
        [compiler, "-shared", "-fPIC", "-o", str(output), str(source)],
        check=True, capture_output=True,
    )
    return output


def test_smoke_test_plugin_reports_entry_points(tmp_path):
    plugin = _build_plugin(tmp_path)
    result = smoke_test_plugin(plugin)
    assert result["ok"] is True, result
    assert result["loaded"] is True
    assert result["crash"] is False
    assert len(result["found_exports"]) == 5
    assert result["missing_exports"] == []
    assert result["name"] == "Tester Plugin"
    assert result["signature"] == "org.example.tester"
    assert result["outName"] == "Tester Plugin"
    assert result["outSig"] == "org.example.tester"
    assert result["outDesc"] == "Loaded by the xpl-forge test loader."
    assert result["load_status"] == "loaded"
    assert result["start_result"] == 1
    assert result["enable_result"] == 1


def test_smoke_test_plugin_reports_missing_file(tmp_path):
    result = smoke_test_plugin(tmp_path / "missing.xpl")
    assert result["ok"] is False
    assert result["loaded"] is False
    assert result["load_status"] == "failed"
    assert "not found" in result["error"].lower()
