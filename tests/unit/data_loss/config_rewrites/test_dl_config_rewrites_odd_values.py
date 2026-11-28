"""Odd values through the rewriting commands: nothing is lost on the way.

A rewrite stages the new text and renames it over the file, so there is no
half-written file to look for. What can go wrong is a lost setting, so each case
compares every suppression the file held.
"""

from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    LINT_FIXTURE,
    rule_fields,
    run_config,
    suppressions_of,
    wizard_answers,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    write_text,
    yaml_text_with_lone_surrogate_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_bytes_unchanged,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

# Two shapes an echo of the value could take besides the character itself: the
# escaped spelling that a console or repr writes for a lone surrogate, and the
# replacement character that a lossy decode writes for bytes it cannot read.
# Both are built from ASCII source.
ESCAPED_LONE_SURROGATE = LONE_SURROGATE.encode("unicode_escape").decode("ascii")
REPLACEMENT_CHARACTER = chr(0xFFFD)

THREE = [
    ("B101", "src/one.py", "reviewed one"),
    ("B102", "src/two.py", "reviewed two"),
    ("B103", "src/three.py", "reviewed three"),
]
LINT_ORDER = [
    ("B102", "src/two.py", "reviewed two"),
    ("B101", "src/one.py", "reviewed one"),
    ("B103", "src/three.py", "reviewed three"),
]


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return tmp_path / ".ash.yaml"


def _with_surrogate_in_the_third_reason(text: str) -> str:
    return yaml_text_with_lone_surrogate_at(
        yaml.safe_load(text), "/global_settings/suppressions/2/reason"
    )


def test_update_refuses_a_lone_surrogate_value_by_name_and_writes_nothing(cfg):
    """AshConfig sets str_strip_whitespace in its model_config (ash_config.py), the
    strip refuses a lone surrogate in a str field, and project_name is one: the
    override is refused whole, naming the key and not the value. A suppression's
    reason is on a model with no strip, which the two cases below show."""
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = run_config(
        ["update", "--config", str(cfg), "--set", "project_name=demo" + LONE_SURROGATE]
    )
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 3, result.output
    assert "project_name" in result.output, result.output
    # The runner decodes the output as UTF-8 with replacement, so the character
    # itself can never be in it. An echo would show as the escaped spelling (the
    # console writes a lone surrogate that way, as repr does) or as the
    # replacement character, and the spelling's hex digits may be either case.
    assert LONE_SURROGATE not in result.output
    assert_not_echoed([result.output.lower()], ESCAPED_LONE_SURROGATE)
    assert_not_echoed([result.output], REPLACEMENT_CHARACTER)
    assert_bytes_unchanged(cfg, before)


def test_wizard_keeps_every_suppression_of_a_file_holding_a_lone_surrogate(cfg):
    write_text(cfg, _with_surrogate_in_the_third_reason(COMMENTED_CONFIG))
    result = run_config(["wizard", "--config", str(cfg)], stdin=wizard_answers("demo"))
    assert result.exit_code == 0, result.output
    entries = suppressions_of(cfg)
    assert rule_fields(entries)[:2] == THREE[:2]
    assert entries[2]["rule_id"] == "B103"
    assert LONE_SURROGATE in entries[2]["reason"]


def test_lint_fix_keeps_every_suppression_of_a_file_holding_a_lone_surrogate(cfg):
    write_text(cfg, _with_surrogate_in_the_third_reason(LINT_FIXTURE))
    result = run_config(["lint", "--config", str(cfg), "--fix", "--non-interactive"])
    assert result.exit_code == 0, result.output
    entries = suppressions_of(cfg)
    assert rule_fields(entries)[:2] == LINT_ORDER[:2]
    assert entries[2]["rule_id"] == "B103"
    assert LONE_SURROGATE in entries[2]["reason"]


def test_update_with_an_empty_value_writes_the_empty_value_and_keeps_every_suppression(
    cfg,
):
    write_text(cfg, COMMENTED_CONFIG)
    result = run_config(["update", "--config", str(cfg), "--set", "project_name="])
    assert result.exit_code == 0, result.output
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["project_name"] == ""
    assert rule_fields(suppressions_of(cfg)) == THREE


def test_update_with_an_index_past_the_end_of_the_list_is_refused_and_untouched(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = run_config(
        [
            "update",
            "--config",
            str(cfg),
            "--set",
            "global_settings.suppressions.7.reason=x",
        ]
    )
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 3, result.output
    assert "suppressions" in result.output, result.output
    assert_bytes_unchanged(cfg, before)
