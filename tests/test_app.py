"""Tests for the desktop file picker bridge."""

from types import SimpleNamespace

import pytest

from xpl_forge.app import DesktopApi


def test_plugin_picker_filters_use_pywebview_syntax():
    parser = pytest.importorskip("webview.util")

    class FilePicker:
        def create_file_dialog(self, dialog, *, allow_multiple, file_types):
            assert dialog == 1
            assert allow_multiple is False
            assert tuple(map(parser.parse_file_type, file_types)) == (
                ("X Plane plugins", "*.xpl"),
                ("All files", "*.*"),
            )
            return ("example.xpl",)

    api = DesktopApi(FilePicker(), SimpleNamespace(OPEN_DIALOG=1))
    assert api.pick_file() == "example.xpl"
