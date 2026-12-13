"""Tests for plain-English function summaries and explanations."""

from __future__ import annotations

import json

import pytest

from xpl_forge.llm_client import LLMClient, LLMConfig
from xpl_forge.reconstructor import FunctionUnit, Reconstructor, heuristic_summary


def test_heuristic_summary_names_datarefs_and_callbacks():
    pseudocode = """
void update(void) {
    DAT_a = XPLMFindDataRef("sim/a");
    DAT_b = XPLMFindDataRef("sim/b");
    DAT_c = XPLMFindDataRef("sim/c");
    XPLMRegisterFlightLoopCallback(update, -1.0, 0);
    XPLMDebugString("update ran");
}
"""
    unit = FunctionUnit(
        name="update", original_name="update", address="0x1000", order=1,
        is_entry_point=False, pseudocode=pseudocode,
    )
    summary = heuristic_summary(
        unit,
        {"datarefs": ["sim/a", "sim/b", "sim/c"]},
    )
    assert summary.startswith("Reads 3 DataRefs and registers a flight loop callback")


def test_heuristic_summary_for_helper_without_xplm_calls():
    unit = FunctionUnit(
        name="helper", original_name="helper", address="0x1100", order=2,
        is_entry_point=False, pseudocode="int helper(int value) { return value + 1; }", callees=[],
    )
    assert heuristic_summary(unit, {}) == "Small helper function; it makes no XPLM calls"


def test_heuristic_summary_marks_entry_points():
    unit = FunctionUnit(
        name="XPluginStart", original_name="XPluginStart", address="0x1000", order=0,
        is_entry_point=True,
        pseudocode='int XPluginStart(char *a, char *b, char *c) { XPLMDebugString("hi"); return 1; }',
    )
    summary = heuristic_summary(unit, {})
    assert summary.startswith("Plugin start entry point.")
    assert "writes log messages" in summary


@pytest.fixture
def decoded_project(tmp_path):
    decoded = tmp_path / "decompiled"
    (decoded / "pseudocode").mkdir(parents=True)
    body = """
void update(void) {
    DAT_a = XPLMFindDataRef("sim/test/switch");
    XPLMSetDatai(DAT_a, 1);
    XPLMRegisterFlightLoopCallback(update, -1.0, 0);
}
"""
    (decoded / "pseudocode" / "update.c").write_text(body, encoding="utf-8")
    (decoded / "callgraph.json").write_text(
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
    (tmp_path / "manifest.json").write_text(
        json.dumps({
            "plugin": {"file_name": "fixture.xpl", "platform": "windows"},
            "strings": {"datarefs": ["sim/test/switch"], "commands": []},
        }),
        encoding="utf-8",
    )
    return tmp_path


def test_reconstruct_writes_purpose_comments_and_report_summaries(decoded_project):
    reconstructor = Reconstructor(
        decoded_project, llm=LLMClient(LLMConfig(provider="none")),
    )
    result = reconstructor.reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert source.count("// Purpose:") == len(result.units)
    assert "// Purpose: Uses 1 DataRef and registers a flight loop callback" in source

    report = json.loads(result.report_path.read_text(encoding="utf-8"))
    summaries = {item["name"]: item["summary"] for item in report["functions"]}
    assert summaries
    assert all(summaries.values())
    assert summaries["update"] == "Uses 1 DataRef and registers a flight loop callback"
    assert summaries["XPluginStart"] == "Plugin start entry point."


def test_llm_purpose_comment_becomes_the_summary(decoded_project, monkeypatch):
    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))

    def complete(_system, _user):
        return "\n".join([
            "// Purpose: Keeps the test switch in sync with the simulator.",
            '[[maybe_unused]] static void update(void) {',
            "    return;",
            "}",
        ])

    monkeypatch.setattr(llm, "complete", complete)
    result = Reconstructor(decoded_project, llm=llm).reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert source.count("// Purpose:") == len(result.units)
    assert "// Purpose: Keeps the test switch in sync with the simulator." in source
    assert "// Purpose: Keeps the test switch in sync with the simulator.\n[[maybe_unused]] static void update" in source
    report = json.loads(result.report_path.read_text(encoding="utf-8"))
    summaries = {item["name"]: item["summary"] for item in report["functions"]}
    assert summaries["update"] == "Keeps the test switch in sync with the simulator."
