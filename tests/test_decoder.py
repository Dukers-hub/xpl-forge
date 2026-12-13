"""Regression checks for the Windows Ghidra batch launcher."""

import json
from pathlib import Path

import pytest

from xpl_forge import decoder
from xpl_forge.errors import ToolNotFoundError
from xpl_forge.util import CommandResult


@pytest.mark.parametrize(
    ("folder", "filename", "unsafe_temp"),
    [
        ("Folder (1)", "plane.xpl", False),
        ("Folder (1)", "plane (1)&^.xpl", True),
        ("Folder", "plane.xpl", False),
    ],
)
def test_windows_ghidra_stages_paths(tmp_path, monkeypatch, folder, filename, unsafe_temp):
    temp_root = tmp_path / ("Temp (1)" if unsafe_temp else "Temp")
    temp_root.mkdir()
    profile = tmp_path / "profile"
    project = tmp_path / "Project (1)"
    plugin = tmp_path / folder / filename
    plugin.parent.mkdir()
    plugin.write_bytes(b"mock plugin")
    scripts = tmp_path / "Scripts (1)"
    scripts.mkdir()
    (scripts / "ExtractPlugin.java").write_text("// test post-script", encoding="utf-8")

    monkeypatch.setattr(decoder, "_WINDOWS", True)
    monkeypatch.setattr(decoder, "GHIDRA_SCRIPT_DIR", scripts)
    monkeypatch.setattr(decoder, "find_analyze_headless", lambda _path: "analyzeHeadless.bat")
    monkeypatch.setattr(decoder, "describe_binary", lambda _path: {"format": "PE", "arch": "x86_64"})
    monkeypatch.setattr(decoder.tempfile, "gettempdir", lambda: str(temp_root))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: profile))

    workspaces = []

    def run_headless(command, *, cwd, timeout, **kwargs):
        workspaces.append(cwd)
        expected_root = profile / ".xpl-forge" / "tmp" if unsafe_temp else temp_root
        assert cwd.parent == expected_root
        assert cwd.name.startswith("xpl_forge_ghidra_")
        project_parent = Path(command[1])
        imported = Path(command[command.index("-import") + 1])
        script_dir = Path(command[command.index("-scriptPath") + 1])
        script_flag = command.index("-postScript")
        assert command[script_flag + 1] == "ExtractPlugin.java"
        staged_output = Path(command[script_flag + 2])
        for path in (cwd, project_parent, imported, script_dir, staged_output):
            assert not any(character in str(path) for character in "()&^")
        assert project_parent.parent == script_dir.parent == staged_output.parent == cwd
        assert (script_dir / "ExtractPlugin.java").is_file()
        assert imported.read_bytes() == plugin.read_bytes()
        if "(1)" in folder:
            assert imported.parent == cwd
            assert imported.name == ("plugin.xpl" if "(1)" in filename else filename)
        else:
            assert imported == plugin

        (staged_output / "pseudocode").mkdir()
        (staged_output / "pseudocode" / "start.c").write_text("int start(void) { return 1; }", encoding="utf-8")
        (staged_output / "callgraph.json").write_text(
            '{"functions":[{"name":"start","pseudocode":"pseudocode/start.c"}]}', encoding="utf-8"
        )
        (staged_output / "symbols.json").write_text('{"symbols":[]}', encoding="utf-8")
        return CommandResult(command, 0, "stub completed", "")

    monkeypatch.setattr(decoder, "run_command", run_headless)
    result = decoder.decode_plugin(plugin, project, allow_fallback=False)

    expected = project / "decompiled"
    assert result.mode == "ghidra"
    assert result.function_count == 1
    assert result.callgraph_path == expected / "callgraph.json"
    assert (expected / "symbols.json").is_file()
    assert (expected / "pseudocode" / "start.c").is_file()
    assert "stub completed" in result.log_path.read_text(encoding="utf-8")
    assert json.loads(result.index_path.read_text(encoding="utf-8"))["source"] == str(plugin)
    assert len(workspaces) == 1 and not workspaces[0].exists()


@pytest.mark.parametrize("exit_code", [1, 0])
def test_ghidra_error_reports_last_40_log_lines(tmp_path, monkeypatch, exit_code):
    plugin = tmp_path / "plugin.xpl"
    plugin.touch()
    output = tmp_path / "decompiled"
    output.mkdir()
    stdout = "\n".join(f"startup line {index}" for index in range(60))
    stack = ["ERROR: Java post-script failed"] + [
        f"\tat example.ExtractPlugin.readFunction(ExtractPlugin.java:{index})"
        for index in range(39)
    ]
    stderr = "\n".join(stack) + "\n"
    monkeypatch.setattr(decoder, "_WINDOWS", False)
    monkeypatch.setattr(
        decoder, "run_command",
        lambda command, **kwargs: CommandResult(command, exit_code, stdout, stderr),
    )

    with pytest.raises(ToolNotFoundError) as error:
        decoder._run_ghidra("analyzeHeadless", plugin, output, timeout=60)

    log = (output / "ghidra.log").read_text(encoding="utf-8")
    assert "startup line 0" in log
    assert str(error.value).split("Ghidra log tail:\n", 1)[1].splitlines() == stack
