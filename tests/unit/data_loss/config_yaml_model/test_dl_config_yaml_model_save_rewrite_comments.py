"""Saving a suppression into a config written in flow style keeps every setting
and says that the rewrite removed its comments.

A block-style file is edited in place and keeps its comments. A file whose
``global_settings`` (or whole document) is written as an inline mapping is
written again whole, and a whole rewrite cannot keep comments. These cases
measure whether the rewrite is reported.
"""

import pytest
import yaml

from automated_security_helper.config.ash_config import add_suppression_to_config
from automated_security_helper.models.core import AshSuppression
from tests.unit.data_loss.config_yaml_model.dl_config_documents import write_config
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

INLINE = (
    f"# notes: {CANARY} keeps this config small\n"
    "project_name: demo  # the project's name\n"
    "global_settings: {severity_threshold: HIGH, ignore_paths: "
    "[{path: build/, reason: generated}]}\n"
    "scanners:\n"
    "  # bandit stays on\n"
    "  bandit:\n"
    "    enabled: true\n"
    "  checkov:\n"
    "    enabled: false  # off for now\n"
)
NO_COMMENTS = (
    "project_name: demo\n"
    "global_settings: {severity_threshold: HIGH, ignore_paths: "
    "[{path: build/, reason: generated}]}\n"
    "scanners:\n"
    "  bandit:\n"
    "    enabled: true\n"
    "  checkov:\n"
    "    enabled: false\n"
)
BLOCK = (
    "# a note about this file\n"
    "project_name: demo\n"
    "global_settings:\n"
    "  # the threshold\n"
    "  severity_threshold: HIGH\n"
    "scanners:\n"
    "  bandit:\n"
    "    enabled: true\n"
)
ENTRY = AshSuppression(rule_id="NEW-1", path="a.py", reason="pinned")


def _saved(tmp_path, text):
    path = write_config(tmp_path, text)
    assert add_suppression_to_config(path, ENTRY) is True
    return path.read_text(encoding="utf-8")


def _saved_rule_ids(new_text):
    """The rules of the suppressions the saved file holds: the read of the bytes
    the save wrote, so a save that returns True and writes nothing has none."""
    new = yaml.safe_load(new_text)
    return [s["rule_id"] for s in new["global_settings"]["suppressions"]]


def _settings_survive(new_text):
    new = yaml.safe_load(new_text)
    assert new["project_name"] == "demo"
    assert new["global_settings"]["severity_threshold"] == "HIGH"
    assert new["global_settings"]["ignore_paths"] == [
        {"path": "build/", "reason": "generated"}
    ]
    assert new["scanners"]["bandit"]["enabled"] is True
    assert new["scanners"]["checkov"]["enabled"] is False
    assert _saved_rule_ids(new_text) == ["NEW-1"]


def test_a_rewrite_of_an_inline_global_settings_names_the_comment_lines(
    tmp_path, capture
):
    new_text = _saved(tmp_path, INLINE)

    _settings_survive(new_text)
    assert_ash_warning_naming(capture, ".ash.yaml", "comment", "lines 1, 2, 5 and 9")
    assert_not_echoed(ash_messages(capture))


def test_a_rewrite_of_a_flow_style_document_names_the_comment_line(tmp_path, capture):
    text = "# a note\n{project_name: demo, scanners: {bandit: {enabled: true}}}\n"

    new_text = _saved(tmp_path, text)

    assert yaml.safe_load(new_text)["project_name"] == "demo"
    assert _saved_rule_ids(new_text) == ["NEW-1"]
    assert_ash_warning_naming(capture, ".ash.yaml", "comment", "line 1")


def test_a_rewrite_with_no_comments_has_nothing_to_report(tmp_path, capture):
    new_text = _saved(tmp_path, NO_COMMENTS)

    _settings_survive(new_text)
    assert_no_ash_warning(capture)


def test_a_block_style_file_keeps_its_comments_and_reports_nothing(tmp_path, capture):
    new_text = _saved(tmp_path, BLOCK)

    assert "# a note about this file" in new_text
    assert "# the threshold" in new_text
    assert yaml.safe_load(new_text)["global_settings"]["severity_threshold"] == "HIGH"
    assert _saved_rule_ids(new_text) == ["NEW-1"]
    assert_no_ash_warning(capture)


def test_a_file_that_reads_the_environment_is_refused_and_left_alone(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ASH_VAR_V", "demo")
    text = INLINE.replace("project_name: demo", "project_name: ${ASH_VAR_V}")
    path = write_config(tmp_path, text)

    with pytest.raises(
        ValueError, match="reads values from the environment"
    ) as refused:
        add_suppression_to_config(path, ENTRY)

    assert path.name in str(refused.value)
    assert str(refused.value).endswith("is unchanged")
    assert path.read_text(encoding="utf-8") == text


def test_a_file_that_repeats_a_key_is_refused_and_left_alone(tmp_path):
    text = INLINE + "scanners:\n  bandit:\n    enabled: false\n"
    path = write_config(tmp_path, text)

    with pytest.raises(ValueError, match="is unchanged"):
        add_suppression_to_config(path, ENTRY)

    assert path.read_text(encoding="utf-8") == text
