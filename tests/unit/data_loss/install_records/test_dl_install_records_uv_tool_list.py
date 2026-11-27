"""One malformed line of ``uv tool list`` does not end the listing for every tool.

The listing text is handed to the parser as data through a stand-in for the
process boundary; nothing is started.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from automated_security_helper.utils import uv_tool_runner as module
from automated_security_helper.utils.uv_tool_runner import (
    UVToolRunner,
    _reset_uv_tool_runner_caches,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

_WELL_FORMED = "checkov v3.2.1\n- checkov\nsemgrep v1.100.0\n- semgrep\n"
_BARE_DASH = "checkov v3.2.1\n- checkov\n-\nsemgrep v1.100.0\n- semgrep\n"
_EXPECTED = ["checkov", "checkov", "semgrep", "semgrep"]


@pytest.fixture(autouse=True)
def _fresh_caches():
    _reset_uv_tool_runner_caches()
    yield
    _reset_uv_tool_runner_caches()


def _listing(tmp_path, text):
    """The tool names the runner reads from *text*, and the runner."""
    runner = UVToolRunner(uv_executable=str(tmp_path / "uv"))

    def fake_spawn(command, **kwargs):
        return SimpleNamespace(stdout=text)

    with (
        patch.object(UVToolRunner, "is_uv_available", return_value=True),
        patch.object(module, "spawn_run", fake_spawn),
    ):
        tools = runner.list_available_tools()
        installed = runner.is_tool_installed("semgrep")
    return tools, installed


def test_a_well_formed_listing_is_read_with_no_warning(tmp_path, capture):
    tools, installed = _listing(tmp_path, _WELL_FORMED)

    assert tools == _EXPECTED
    assert installed is True
    assert_no_ash_warning(capture)


def test_a_line_holding_only_a_dash_is_named_and_the_others_are_kept(tmp_path, capture):
    tools, installed = _listing(tmp_path, _BARE_DASH)

    assert tools == _EXPECTED
    assert installed is True
    assert_ash_warning_naming(capture, "uv tool list", "line 3")


def test_blank_lines_between_tools_are_ignored(tmp_path, capture):
    tools, _ = _listing(
        tmp_path, "checkov v3.2.1\n- checkov\n\n\nsemgrep v1.100.0\n- semgrep\n"
    )

    assert tools == _EXPECTED
    assert_no_ash_warning(capture)


def test_a_name_with_a_replacement_character_is_kept_as_given(tmp_path, capture):
    name = "che" + chr(0xFFFD) + "kov"

    tools, _ = _listing(tmp_path, f"{name} v1.0\n- {name}\n")

    assert tools == [name, name]
    assert_no_ash_warning(capture)


def test_a_cut_last_line_adds_the_cut_name(tmp_path, capture):
    tools, _ = _listing(tmp_path, "checkov v3.2.1\n- checkov\nsemgrep v1.100.0\n- sem")

    assert tools == ["checkov", "checkov", "semgrep", "sem"]
    assert_no_ash_warning(capture)
