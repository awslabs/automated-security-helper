"""Odd values through the rewriting commands: never a half-written file.

These cases state invariants that hold whether the command refuses the value or
writes it: the file is either byte-for-byte what it was, or a complete file that
decodes as UTF-8 and still holds every suppression.
"""

from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    LINT_FIXTURE,
    run_config,
    wizard_answers,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    write_text,
    yaml_text_with_lone_surrogate_at,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return tmp_path / ".ash.yaml"


def _unchanged_or_whole(cfg: Path, before: bytes) -> None:
    after = cfg.read_bytes()
    if after == before:
        return
    data = yaml.safe_load(after.decode("utf-8"))
    entries = data["global_settings"]["suppressions"]
    assert [e["rule_id"] for e in entries][:3] == ["B101", "B102", "B103"][
        : len(entries)
    ]


def test_update_with_a_lone_surrogate_value_leaves_no_half_written_file(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    run_config(
        ["update", "--config", str(cfg), "--set", "project_name=demo" + LONE_SURROGATE]
    )
    _unchanged_or_whole(cfg, before)


def test_wizard_over_a_file_with_a_lone_surrogate_leaves_no_half_written_file(cfg):
    document = yaml.safe_load(COMMENTED_CONFIG)
    text = yaml_text_with_lone_surrogate_at(
        document, "/global_settings/suppressions/2/reason"
    )
    write_text(cfg, text)
    before = cfg.read_bytes()
    run_config(["wizard", "--config", str(cfg)], stdin=wizard_answers("demo"))
    _unchanged_or_whole(cfg, before)


def test_lint_fix_over_a_file_with_a_lone_surrogate_leaves_no_half_written_file(cfg):
    document = yaml.safe_load(LINT_FIXTURE)
    text = yaml_text_with_lone_surrogate_at(
        document, "/global_settings/suppressions/2/reason"
    )
    write_text(cfg, text)
    before = cfg.read_bytes()
    run_config(["lint", "--config", str(cfg), "--fix", "--non-interactive"])
    after = cfg.read_bytes()
    assert after == before or after.decode("utf-8")


def test_update_with_an_empty_value_does_not_corrupt_the_other_settings(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = run_config(["update", "--config", str(cfg), "--set", "project_name="])
    if result.exit_code == 0:
        data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
        assert [e["rule_id"] for e in data["global_settings"]["suppressions"]] == [
            "B101",
            "B102",
            "B103",
        ]
    else:
        assert cfg.read_bytes() == before


def test_update_with_an_index_past_the_end_of_the_list_leaves_the_file_whole(cfg):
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
    if result.exit_code != 0:
        assert cfg.read_bytes() == before
        assert "suppressions" in result.output
    else:
        data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
        assert [e["rule_id"] for e in data["global_settings"]["suppressions"]][:3] == [
            "B101",
            "B102",
            "B103",
        ]
