"""Regression tests for compiler-managed symbols in reconstructed C++."""

from __future__ import annotations

import os
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from xpl_forge.llm_client import LLMClient, LLMConfig
from xpl_forge.reconstructor import Reconstructor
from xpl_forge.util import write_json


def test_reconstructed_msvc_crt_and_tls_code_compiles(tmp_path, monkeypatch):
    project = tmp_path / "project"
    decoded = project / "decompiled"
    pseudocode = decoded / "pseudocode"
    pseudocode.mkdir(parents=True)
    functions = {
        "XPluginStart": """
int XPluginStart(char *outName, char *outSig, char *outDesc) {
    _Init_thread_header(&DAT_14000);
    atexit(cleanup);
    return tls_helper(1) != nullptr;
}
""",
        "XPluginEnable": "int XPluginEnable(void) { return 1; }",
        "XPluginDisable": "void XPluginDisable(void) { *(int *)ThreadLocalStoragePointer = 4; }",
        "cleanup": "void cleanup(void) {}",
        "tls_helper": """
int *tls_helper(int index) {
    return *(int **)(ThreadLocalStoragePointer + (ulonglong)_tls_index * index);
}
""",
        "_Init_thread_header": "void _Init_thread_header(int *state) { *state = _Init_thread_epoch; }",
        "atexit": "int atexit(void (*callback)(void)) { return __onexitbegin != 0; }",
        "__security_check_cookie": "void __security_check_cookie(uintptr_t cookie) {}",
        "_DllMainCRTStartup": "int _DllMainCRTStartup(void) { return 1; }",
    }
    edges = {
        "XPluginStart": ["_Init_thread_header", "atexit", "cleanup", "tls_helper"],
    }
    records = []
    for order, (name, code) in enumerate(functions.items()):
        file = pseudocode / f"{name}.c"
        file.write_text(code, encoding="utf-8")
        records.append({
            "name": name,
            "address": hex(order + 1),
            "order": order,
            "callees": edges.get(name, []),
            "pseudocode": file.relative_to(decoded).as_posix(),
        })
    write_json(project / "manifest.json", {"plugin": {"file_name": "fixture.xpl"}})
    write_json(decoded / "callgraph.json", {
        "mode": "ghidra",
        "functions": records,
        "edges": [{"from": caller, "to": callee} for caller, names in edges.items() for callee in names],
    })

    include = tmp_path / "headers"
    include.mkdir()
    (include / "XPLMPlugin.h").write_text("using XPLMPluginID = int;\n", encoding="utf-8")
    for header in ("XPLMDataAccess.h", "XPLMProcessing.h", "XPLMUtilities.h"):
        (include / header).touch()
    reconstructor = Reconstructor(
        project, include_all=True, llm=LLMClient(LLMConfig(provider="none")),
    )
    result = reconstructor.reconstruct()
    names = {unit.name for unit in result.units}
    assert names.isdisjoint({"_Init_thread_header", "atexit", "__security_check_cookie", "_DllMainCRTStartup"})

    # Compiler feedback must go through the same TLS handling as reconstruction.
    monkeypatch.setattr(reconstructor, "llm", SimpleNamespace(available=True))
    monkeypatch.setattr(
        reconstructor, "_translate_with_llm",
        lambda unit, feedback: "int XPluginEnable(void) { return _tls_index; }",
    )
    assert reconstructor.repair_function("XPluginEnable", "C2065: '_tls_index': undeclared identifier")
    source = result.source_path.read_text(encoding="utf-8")
    for symbol in ("ThreadLocalStoragePointer", "_tls_index", "_Init_thread_header", "DAT_14000"):
        assert symbol not in source
    assert source.count("// TODO: MANUAL_REVIEW: MSVC TLS artifact") == 3
    assert "atexit(cleanup);" in source
    assert "tls_helper(1)" in source

    msvc = shutil.which("cl") if os.name == "nt" else None
    if msvc:
        command = [msvc, "/nologo", "/std:c++17", "/Zs", "/DIBM=1", f"/I{include}"]
    else:
        compiler = shutil.which("g++") or shutil.which("clang++")
        if not compiler:
            pytest.skip("syntax checking requires a C++ compiler")
        command = [compiler, "-std=c++17", "-fsyntax-only", f"-I{include}"]
        if os.name == "nt":
            command.append("-DIBM=1")
    compiled = subprocess.run(
        [*command, str(result.source_path)], cwd=tmp_path, capture_output=True, text=True, errors="replace",
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
