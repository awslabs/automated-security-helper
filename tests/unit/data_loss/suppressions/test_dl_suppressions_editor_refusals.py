"""The suppression editor refuses every risky shape and leaves the file as it was."""

import os

import pytest
import yaml

from automated_security_helper.config.ash_config import add_suppression_to_config
from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES
from automated_security_helper.models.core import AshSuppression
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_bytes_unchanged,
    assert_refusal,
)

pytestmark = pytest.mark.unit

CONFIG = """\
# ASH configuration for the data-loss editor tests
project_name: demo
global_settings:
  # reviewed suppressions
  suppressions:
    - rule_id: B101
      path: src/a.py
      reason: test asserts
    - rule_id: B602
      path: src/b.py
      reason: "constant command"
    - rule_id: B603
      path: src/c.py
      reason: fixed argument list
"""

NEW = AshSuppression(rule_id="B105", path="src/d.py", reason="placeholder text")


def _entries(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))["global_settings"][
        "suppressions"
    ]


def _refused(path, needle):
    before = path.read_bytes()
    with pytest.raises(ValueError) as excinfo:
        add_suppression_to_config(path, NEW)
    assert_refusal(excinfo, ValueError, needle, "is unchanged")
    assert_bytes_unchanged(path, before)


def test_control_appends_and_keeps_everything(tmp_path):
    path = write_text(tmp_path / ".ash.yaml", CONFIG)
    assert add_suppression_to_config(path, NEW) is True
    text = path.read_text(encoding="utf-8")
    assert text.startswith(CONFIG)
    assert "# reviewed suppressions" in text
    assert [e["rule_id"] for e in _entries(path)] == ["B101", "B602", "B603", "B105"]


def test_an_empty_list_is_appended_to(tmp_path):
    path = write_text(
        tmp_path / ".ash.yaml",
        "# kept\nproject_name: demo\nglobal_settings:\n  suppressions: []\n",
    )
    assert add_suppression_to_config(path, NEW) is True
    assert [e["rule_id"] for e in _entries(path)] == ["B105"]
    assert "# kept" in path.read_text(encoding="utf-8")


def test_an_unknown_top_level_key_is_kept(tmp_path):
    path = write_text(tmp_path / ".ash.yaml", CONFIG + "custom_note: kept\n")
    assert add_suppression_to_config(path, NEW) is True
    text = path.read_text(encoding="utf-8")
    assert "custom_note: kept" in text
    assert len(_entries(path)) == 4


@pytest.mark.parametrize(
    "text,needle",
    [
        ("project_name: demo\nglobal_settings: [x]\n", "is not a mapping"),
        (
            "project_name: demo\nglobal_settings:\n  suppressions:\n    key: value\n",
            "is not a list the entry can be appended to",
        ),
        (
            "extends: base.yaml\nproject_name: demo\nglobal_settings:\n  severity_threshold: HIGH\n",
            "extends another config and has no suppressions list",
        ),
        (
            "project_name: demo\nglobal_settings:\n  suppressions: [{rule_id: B101, path: a.py, reason: r}]\n",
            "is written on its key's line",
        ),
    ],
    ids=["wrong-type", "block-mapping", "missing-field", "flow-list"],
)
def test_a_shape_the_editor_cannot_extend_is_refused(tmp_path, text, needle):
    _refused(write_text(tmp_path / ".ash.yaml", text), needle)


def test_a_toml_config_is_refused(tmp_path):
    _refused(write_text(tmp_path / ".ash.toml", 'project_name = "demo"\n'), "is TOML")


def test_an_oversized_config_is_refused(tmp_path):
    padding = "#" + "x" * 1000 + "\n"
    count = ASH_CONFIG_MAX_FILE_BYTES // len(padding) + 2
    path = write_text(tmp_path / ".ash.yaml", CONFIG + padding * count)
    _refused(path, "is larger than")


def test_undecodable_bytes_are_refused(tmp_path):
    data = CONFIG.encode("utf-8").replace(
        b"test asserts", b"test " + UNDECODABLE_UTF8 + b" asserts"
    )
    path = write_bytes(tmp_path / ".ash.yaml", data)
    _refused(path, "could not be parsed")


def test_a_truncated_config_is_refused(tmp_path):
    path = write_text(tmp_path / ".ash.yaml", cut_inside(CONFIG, '"constant command"'))
    _refused(path, "could not be parsed")


def test_a_repeated_suppressions_key_is_refused(tmp_path):
    text = (
        CONFIG
        + "  suppressions:\n    - rule_id: B999\n      path: x.py\n      reason: r\n"
    )
    path = write_text(tmp_path / ".ash.yaml", text)
    before = path.read_bytes()
    with pytest.raises(ValueError) as excinfo:
        add_suppression_to_config(path, NEW)
    assert "is unchanged" in str(excinfo.value)
    assert_bytes_unchanged(path, before)


def test_an_alias_in_the_file_is_refused(tmp_path):
    text = CONFIG.replace("    - rule_id: B101\n", "    - &a\n      rule_id: B101\n", 1)
    path = write_text(tmp_path / ".ash.yaml", text + "extra: *a\n")
    before = path.read_bytes()
    with pytest.raises(ValueError) as excinfo:
        add_suppression_to_config(path, NEW)
    assert "is unchanged" in str(excinfo.value)
    assert_bytes_unchanged(path, before)


if hasattr(os, "mkfifo"):

    def test_a_pipe_in_place_of_the_config_is_refused(tmp_path):
        path = tmp_path / ".ash.yaml"
        os.mkfifo(path)
        with pytest.raises(ValueError) as excinfo:
            add_suppression_to_config(path, NEW)
        assert_refusal(excinfo, ValueError, "is not a regular file", "is unchanged")


if os.name == "posix":

    def test_a_link_to_a_file_outside_its_directory_is_refused(tmp_path):
        outside = write_text(tmp_path / "outside.yaml", CONFIG)
        inner = tmp_path / "tree"
        inner.mkdir()
        link = inner / ".ash.yaml"
        os.symlink(outside, link)
        before = outside.read_bytes()
        with pytest.raises(ValueError) as excinfo:
            add_suppression_to_config(link, NEW)
        assert_refusal(excinfo, ValueError, "is unchanged")
        assert_bytes_unchanged(outside, before)
