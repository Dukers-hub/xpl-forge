"""Regression tests for full-mode coverage, shared context, and failures."""

import json
import shutil
import subprocess
from threading import Barrier
from types import SimpleNamespace

import pytest

from xpl_forge.cli import build_parser
from xpl_forge.errors import LLMError
from xpl_forge.full_translation import dependency_layers
from xpl_forge.llm_client import LLMClient, LLMConfig
from xpl_forge.reconstructor import Reconstructor
from xpl_forge.util import read_json, write_json


@pytest.fixture
def decoded_project(tmp_path):
    decoded = tmp_path / "decompiled"
    (decoded / "pseudocode").mkdir(parents=True)
    bodies = {
        "XPluginStart": """
int XPluginStart(char *outName, char *outSig, char *outDesc) {
    DAT_400400 = XPLMFindDataRef(&DAT_401010);
    state.counter = 1;
    XPLMDebugString(&DAT_401030);
    XPLMRegisterFlightLoopCallback(PTR_DAT_401080, -1.0, 0);
    return 1;
}
""",
        "XPluginStop": "void XPluginStop(void) {}",
        "XPluginEnable": "int XPluginEnable(void) { return 1; }",
        "XPluginDisable": "void XPluginDisable(void) {}",
        "XPluginReceiveMessage": "void XPluginReceiveMessage(int from, intptr_t msg, void *data) {}",
        "flight_loop": """
float flight_loop(float elapsed, float simulator, int counter, void *refcon) {
    if (counter % 2 == 0) {
        XPLMSetDatai(DAT_400400, state.counter++);
    }
    return -elapsed;
}
""",
        "_Init_thread_header": "void _Init_thread_header(int *state) { *state = 0; }",
        "__do_global_dtors_aux": "void __do_global_dtors_aux(void) {}",
    }
    records = []
    for order, (name, body) in enumerate(bodies.items()):
        path = f"pseudocode/{name}.c"
        (decoded / path).write_text(body, encoding="utf-8")
        records.append({
            "name": name, "address": hex(0x402000 + order * 0x100),
            "order": order, "signature": body.split("{", 1)[0].strip(), "pseudocode": path, "callees": [],
        })
    write_json(decoded / "callgraph.json", {
        "mode": "ghidra", "image_base": "0x400000", "functions": records, "edges": [],
    })
    write_json(decoded / "symbols.json", {
        "strings": {"0x401030": "fixture callback enabled"},
        "function_pointers": {"0x401080": "flight_loop"},
    })
    write_json(tmp_path / "manifest.json", {
        "plugin": {"file_name": "fixture.xpl", "platform": "windows"},
        "binary": {"format": "PE", "image_base": 0x400000, "sections": [
            {"name": ".rdata", "virtual_address": 0x1000, "offset": 0x80},
        ]},
        "strings": {"by_section": {".rdata": [{"offset": 0x90, "value": "sim/test/callback"}]}},
    })
    return tmp_path, bodies


def test_full_translation_includes_address_only_callback(decoded_project, monkeypatch):
    project, bodies = decoded_project
    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))
    parallel = Barrier(2, timeout=5)

    def complete(system, user):
        assert "No stubs" in system
        name = user.splitlines()[0].removeprefix("Function: ")
        code = bodies[name]
        types, globals_ = {}, {}
        if name in {"XPluginStop", "XPluginDisable"}:
            parallel.wait()
        if name == "flight_loop":
            types = {"FixtureState": "struct FixtureState { int counter; };"}
            globals_ = {"state": "static FixtureState state{};"}
            assert '"DAT_400400": "XPLMDataRef"' in user
        if name == "XPluginStart":
            context = json.loads(user.split("Shared context:\n", 1)[1].split("\nGhidra pseudocode:", 1)[0])
            assert context["callbacks"]["PTR_DAT_401080"] == "flight_loop"
            assert "static float flight_loop" in context["callees"]["flight_loop"]
            assert context["types"]["FixtureState"] == "struct FixtureState { int counter; };"
            assert context["globals"]["state"] == "static FixtureState state{};"
            assert context["strings"] == {
                "DAT_401010": "sim/test/callback",
                "DAT_401030": "fixture callback enabled",
            }
            code = code.replace("PTR_DAT_401080", "flight_loop").replace("&DAT_", "DAT_")
            code = code.replace("-1.0, 0", "-1.0f, nullptr")
        return json.dumps({"code": code, "types": types, "globals": globals_})

    monkeypatch.setattr(llm, "complete", complete)
    progress = []
    reconstructor = Reconstructor(
        project, llm=llm, full_translate=True, single_file=True,
        translation_progress=lambda done, total: progress.append((done, total)),
    )
    result = reconstructor.reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert progress == [(done, 6) for done in range(7)]
    assert result.counts() == {"translated": 6}
    assert "return -elapsed;" in source
    assert "XPLMRegisterFlightLoopCallback(flight_loop" in source
    assert 'static const char DAT_401010[] = "sim/test/callback";' in source
    assert "static XPLMDataRef DAT_400400 = nullptr;" in source
    assert source.count("struct FixtureState { int counter; };") == 1
    assert "_Init_thread_header" not in source
    assert "__do_global_dtors_aux" not in source
    assert "PTR_DAT_401080" in (project / "decompiled/pseudocode_all.c").read_text(encoding="utf-8")
    repair = Reconstructor.for_repair(project, llm=llm)
    assert repair.full_translate

    def repair_completion(_system, user):
        assert "Compiler error:" in user
        assert "static FixtureState state{};" in user
        return json.dumps({
            "code": bodies["flight_loop"].replace("return -elapsed;", "return -elapsed * scale;"),
            "globals": {"scale": "static float scale = 1.0f;"},
        })

    monkeypatch.setattr(llm, "complete", repair_completion)
    assert repair.repair_function("flight_loop", "fixture compiler feedback")
    assert "static float scale = 1.0f;" in result.source_path.read_text(encoding="utf-8")

    # Type-check the merged output with fixture SDK declarations where a compiler is available.
    compiler = shutil.which("g++") or shutil.which("clang++")
    if compiler:
        headers = project / "headers"
        headers.mkdir()
        (headers / "XPLMPlugin.h").write_text("using XPLMPluginID = int;\n", encoding="utf-8")
        (headers / "XPLMDataAccess.h").write_text(
            "using XPLMDataRef = void*;\nXPLMDataRef XPLMFindDataRef(const char*);\n"
            "void XPLMSetDatai(XPLMDataRef,int);\n", encoding="utf-8",
        )
        (headers / "XPLMProcessing.h").write_text(
            "void XPLMRegisterFlightLoopCallback(float(*)(float,float,int,void*),float,void*);\n",
            encoding="utf-8",
        )
        (headers / "XPLMUtilities.h").write_text("void XPLMDebugString(const char*);\n", encoding="utf-8")
        compiled = subprocess.run(
            [compiler, "-std=c++17", "-fsyntax-only", f"-I{headers}", str(result.source_path)],
            capture_output=True, text=True,
        )
        assert compiled.returncode == 0, compiled.stderr


def test_full_translation_has_no_implicit_limit(decoded_project):
    project, _ = decoded_project
    graph_path = project / "decompiled/callgraph.json"
    graph = read_json(graph_path)
    graph["functions"].extend(
        {"name": f"extra_{index}", "address": hex(0x500000 + index)} for index in range(205)
    )
    write_json(graph_path, graph)
    assert len(Reconstructor(project, full_translate=True).units) == 211
    assert len(Reconstructor(project, full_translate=True, max_functions=7).units) == 7
    assert len(Reconstructor(project, include_all=True).units) == 200
    args = build_parser().parse_args(["run-all", "test.xpl", "--full-translate", "--single-file"])
    assert args.full_translate and args.single_file and args.max_functions is None


def test_full_translation_rejects_stubs_without_replacing_source(decoded_project, monkeypatch):
    project, bodies = decoded_project
    source = project / "src/plugin.cpp"
    source.parent.mkdir()
    source.write_text("// Previous source\n", encoding="utf-8")
    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))

    def complete(_system, user):
        name = user.splitlines()[0].removeprefix("Function: ")
        code = (
            "float flight_loop(float elapsed, float simulator, int counter, void *refcon) { return 0; }"
            if name == "flight_loop" else bodies[name]
        )
        return json.dumps({"code": code})

    monkeypatch.setattr(llm, "complete", complete)
    with pytest.raises(LLMError, match="flight_loop.*stub"):
        Reconstructor(project, llm=llm, full_translate=True).reconstruct()
    assert source.read_text(encoding="utf-8") == "// Previous source\n"


def test_full_translation_handles_functions_without_pseudocode(decoded_project, monkeypatch):
    project, bodies = decoded_project
    graph_path = project / "decompiled/callgraph.json"
    graph = read_json(graph_path)
    graph["functions"].extend([
        {
            "name": "import_thunk", "address": "0x409000", "order": 90,
            "signature": "int import_thunk(XPLMDataRef inDataRef)", "pseudocode": "",
            "is_thunk": True, "callees": ["XPLMGetDatai"],
        },
        {
            "name": "empty_block", "address": "0x409100", "order": 91,
            "signature": "undefined8 empty_block(int param_1)", "pseudocode": "",
            "callees": [],
        },
    ])
    write_json(graph_path, graph)
    symbols_path = project / "decompiled/symbols.json"
    symbols = read_json(symbols_path)
    symbols["external_functions"] = ["XPLMGetDatai"]
    write_json(symbols_path, symbols)

    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))
    prompted = []

    def complete(_system, user):
        name = user.splitlines()[0].removeprefix("Function: ")
        prompted.append(name)
        code = bodies[name]
        if name == "XPluginStart":
            code = code.replace("PTR_DAT_401080", "flight_loop").replace("&DAT_", "DAT_")
        return json.dumps({"code": code})

    monkeypatch.setattr(llm, "complete", complete)
    result = Reconstructor(project, llm=llm, full_translate=True).reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert result.counts() == {"translated": 6, "stub": 2}
    assert "import_thunk" not in prompted and "empty_block" not in prompted
    assert "return XPLMGetDatai(inDataRef);" in source
    assert "uint64_t empty_block(int param_1)" in source
    assert "TODO: MANUAL_REVIEW: empty Ghidra decompilation" in source


def test_full_translation_rewrites_lock_calls_and_void_dereference(decoded_project, monkeypatch):
    project, bodies = decoded_project
    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))

    def complete(_system, user):
        name = user.splitlines()[0].removeprefix("Function: ")
        code = bodies[name]
        if name == "flight_loop":
            code = code.replace(
                "return -elapsed;",
                "LOCK();\n    *(void *)refcon = 1;\n    UNLOCK();\n    return -elapsed;",
            )
        if name == "XPluginStart":
            code = code.replace("PTR_DAT_401080", "flight_loop").replace("&DAT_", "DAT_")
        return json.dumps({"code": code})

    monkeypatch.setattr(llm, "complete", complete)
    result = Reconstructor(project, llm=llm, full_translate=True).reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert "xplforge::lock_hint();" in source
    assert "xplforge::unlock_hint();" in source
    assert "LOCK();" not in source
    assert "*(uint8_t *)refcon = 1;" in source
    assert "#  define LOCK() xplforge::lock_hint()" in source
    assert "#  define UNLOCK() xplforge::unlock_hint()" in source


def test_full_translation_prunes_library_functions(decoded_project, monkeypatch):
    project, bodies = decoded_project
    graph_path = project / "decompiled/callgraph.json"
    graph = read_json(graph_path)
    for record in graph["functions"]:
        if record["name"] == "flight_loop":
            record["callees"] = ["_memcpy"]
    graph["functions"].extend([
        {
            "name": "_memcpy", "address": "0x409000", "order": 90,
            "signature": "void *_memcpy(void *dst, void *src, uint64_t size)",
            "pseudocode": "pseudocode/_memcpy.c", "callees": [],
        },
        {
            "name": "inflateInit_", "address": "0x409100", "order": 91,
            "signature": "int inflateInit_(void *strm, char *version, int size)",
            "pseudocode": "pseudocode/inflateInit_.c", "callees": [],
        },
    ])
    graph["edges"].append({"from": "flight_loop", "to": "_memcpy"})
    write_json(graph_path, graph)
    (project / "decompiled/pseudocode/_memcpy.c").write_text(
        "void *_memcpy(void *dst, void *src, uint64_t size) { return dst; }\n", encoding="utf-8"
    )
    (project / "decompiled/pseudocode/inflateInit_.c").write_text(
        "int inflateInit_(void *strm, char *version, int size) { return 0; }\n", encoding="utf-8"
    )

    llm = LLMClient(LLMConfig(provider="ollama", model="fixture"))
    prompted = []

    def complete(_system, user):
        name = user.splitlines()[0].removeprefix("Function: ")
        prompted.append(name)
        code = bodies[name]
        if name == "XPluginStart":
            code = code.replace("PTR_DAT_401080", "flight_loop").replace("&DAT_", "DAT_")
        return json.dumps({"code": code})

    monkeypatch.setattr(llm, "complete", complete)
    # Six core functions plus one pruned stub that flight_loop still calls.
    assert len(Reconstructor(project, full_translate=True).units) == 7
    assert len(Reconstructor(project, full_translate=True, filter_libraries=False).units) == 8

    result = Reconstructor(project, llm=llm, full_translate=True).reconstruct()
    source = result.source_path.read_text(encoding="utf-8")
    assert result.counts() == {"translated": 6, "pruned": 1}
    assert "_memcpy" not in prompted and "inflateInit_" not in prompted
    assert "// Pruned MSVC CRT function. Kept as a stub." in source
    assert "inflateInit_" not in source
    assert "Pruned 2 library/CRT functions; 6 core plugin functions selected" in result.warnings


def test_ghidra_compat_header_compiles(tmp_path):
    from xpl_forge.reconstructor import GHIDRA_COMPAT_HEADER

    compiler = shutil.which("g++") or shutil.which("clang++")
    if not compiler:
        pytest.skip("a C++ compiler is required")
    (tmp_path / "ghidra_compat.h").write_text(GHIDRA_COMPAT_HEADER, encoding="utf-8")
    source = tmp_path / "use_compat.cpp"
    source.write_text(
        """
#include "ghidra_compat.h"
#include <cstdint>

int use_compat(const std::uint8_t *raw, std::uint32_t a, std::uint32_t b) {
    LOCK();
    undefined1 u1 = 1;
    undefined8 wide = CONCAT44(a, b);
    const std::uint16_t pair = CONCAT11(a, b);
    const std::uint32_t triple = CONCAT22(a, b);
    const std::uint32_t quad = CONCAT13(a, b);
    wide += SUB41(a, b) + SUB42(a, b) + SUB43(a, b) + SUB44(a, b);
    wide += SUB81(a, b) + SUB82(a, b) + SUB83(a, b) + SUB84(a, b);
    wide += ZEXT48(a) + SEXT48(b);
    const int flags = SBORROW4(b, a) + SCARRY4(a, b) + static_cast<int>(u1) + pair + triple + quad;
    UNLOCK();
    return flags + static_cast<int>(wide & 0xff) + (raw ? 0 : 1);
}
""",
        encoding="utf-8",
    )
    compiled = subprocess.run(
        [compiler, "-std=c++17", "-fsyntax-only", f"-I{tmp_path}", str(source)],
        capture_output=True, text=True,
    )
    assert compiled.returncode == 0, compiled.stderr


def test_dependency_layers_keep_recursive_functions_together():
    assert list(dependency_layers({
        "entry": {"first"}, "first": {"second"}, "second": {"first", "leaf"}, "leaf": set(),
    })) == [["leaf"], ["first", "second"], ["entry"]]


def test_pipeline_publishes_full_translation_progress(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from xpl_forge import server

    def reconstruct(project_dir, *, full_translate, single_file, max_functions, translation_progress, **kwargs):
        assert project_dir == tmp_path
        assert full_translate and single_file and max_functions is None

        def run():
            translation_progress(1, 2)
            return SimpleNamespace(mode="ghidra", manual_review_total=0)

        return SimpleNamespace(reconstruct=run)

    monkeypatch.setattr(server, "Reconstructor", reconstruct)
    monkeypatch.setattr(server, "_make_llm", lambda settings, require: None)
    monkeypatch.setattr(server, "load_settings", lambda: {"ghidra_dir": ""})
    request = server.PipelineRequest(project_dir=str(tmp_path), full_translate=True, single_file=True)
    state = server.AppState()
    server._execute_stage(state, "reconstruct", server._dump(request))
    assert {"type": "translation-progress", "completed": 1, "total": 2} in [
        event for _, event in state.broker.since(0)
    ]
