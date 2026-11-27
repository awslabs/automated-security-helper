"""`ash config wizard` rewrites an existing file: what it must keep or say."""

from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    SCHEMA_LINE_CONFIG,
    rule_fields,
    run_config,
    suppressions_of,
    wizard_answers,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
)

pytestmark = pytest.mark.unit

INVALID_CONFIG_EXIT = 3


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return tmp_path / ".ash.yaml"


def _wizard(cfg: Path, project_name: str = "demo"):
    return run_config(
        ["wizard", "--config", str(cfg)], stdin=wizard_answers(project_name)
    )


def _rewrite_reports(capture) -> list[str]:
    """The message of every ASH record that reports a rewrite, in either tense: the
    report a write makes says "was rewritten", the preview a dry run makes says
    "would be rewritten"."""
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if "rewritten" in record.getMessage()
    ]


def test_a_rewrite_reports_the_comments_and_the_build_section_it_removes(cfg, capture):
    write_text(cfg, COMMENTED_CONFIG)
    result = _wizard(cfg)
    assert result.exit_code == 0, result.output
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "3 comment lines",
        "lines 1, 4 and 6",
        "'build' section (line 16)",
    )
    assert_not_echoed(ash_messages(capture))
    assert rule_fields(suppressions_of(cfg)) == [
        ("B101", "src/one.py", "reviewed one"),
        ("B102", "src/two.py", "reviewed two"),
        ("B103", "src/three.py", "reviewed three"),
    ]


def test_a_custom_schema_line_the_wizard_replaces_is_reported(cfg, capture):
    write_text(cfg, SCHEMA_LINE_CONFIG)
    result = _wizard(cfg)
    assert result.exit_code == 0, result.output
    assert_ash_warning_naming(capture, ".ash.yaml", "1 comment line (line 1)")


def test_a_fresh_wizard_run_with_no_existing_file_reports_nothing(cfg, capture):
    result = _wizard(cfg)
    assert result.exit_code == 0, result.output
    assert cfg.is_file()
    # There was no file to lose anything from, so no report is logged, in either tense.
    assert _rewrite_reports(capture) == []


def test_a_config_with_nothing_to_lose_is_rewritten_without_a_report(cfg, capture):
    write_text(cfg, "project_name: demo\n")
    result = _wizard(cfg, "renamed")
    assert result.exit_code == 0, result.output
    assert yaml.safe_load(cfg.read_text(encoding="utf-8"))["project_name"] == "renamed"
    # No comment and no section is lost, so no report is logged, in either tense.
    assert _rewrite_reports(capture) == []


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        pytest.param(
            "project_name: demo\nfail_on_incomplete_scanners: sometimes\n",
            "fail_on_incomplete_scanners",
            id="wrong-type",
        ),
        pytest.param(
            "project_name: demo\nglobal_settings:\n  severity_threshold: SEVERE\n",
            "severity_threshold",
            id="bad-enum",
        ),
        pytest.param(
            "project_name: demo\nmcp-resource-management:\n  max_concurrent_scans: 101\n",
            "max_concurrent_scans",
            id="out-of-range",
        ),
        pytest.param(
            "project_name: [unclosed\n", "could not be parsed", id="truncated"
        ),
    ],
)
def test_a_config_the_model_refuses_is_refused_and_untouched(cfg, text, needle):
    write_text(cfg, text)
    before = cfg.read_bytes()
    result = _wizard(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert needle in result.output
    assert_bytes_unchanged(cfg, before)


def test_an_environment_reference_in_the_file_is_refused_and_untouched(
    cfg, monkeypatch
):
    monkeypatch.setenv("ASH_DEMO_TOKEN", CANARY)
    write_text(cfg, "project_name: ${ASH_DEMO_TOKEN}\n")
    before = cfg.read_bytes()
    result = _wizard(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 1, result.output
    # The refusal's own sentence: "environment" alone is part of this test's
    # temporary directory name, which the refusal prints with the config path.
    assert "would replace each reference with the value it has now" in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)


def test_an_unknown_top_level_key_is_kept_and_no_removal_names_it(cfg, capture):
    write_text(cfg, "project_name: demo\nlegacy_option: true\n")
    result = _wizard(cfg)
    assert result.exit_code == 0, result.output
    assert yaml.safe_load(cfg.read_text(encoding="utf-8"))["legacy_option"] is True
    # The key is kept and the file holds no comment or section to lose, so no report
    # is logged, in either tense.
    assert _rewrite_reports(capture) == []


def test_a_suppression_without_a_reason_is_refused_and_untouched(cfg):
    mutated = COMMENTED_CONFIG.replace("      reason: reviewed three\n", "")
    # The edit took: without it the file would load and the wizard would run.
    assert mutated != COMMENTED_CONFIG
    write_text(cfg, mutated)
    before = cfg.read_bytes()
    result = _wizard(cfg)
    # The entry model requires a reason, so the file does not load and the
    # wizard refuses it before the first prompt.
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "suppressions" in result.output, result.output
    assert "reason" in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_suppression_path_outside_the_tree_is_kept_as_written(cfg):
    mutated = COMMENTED_CONFIG.replace("src/three.py", "../outside/three.py")
    # The edit took: the input holds the outside path the case is about.
    assert mutated != COMMENTED_CONFIG
    write_text(cfg, mutated)
    result = _wizard(cfg)
    # Neither the entry model nor the wizard's load judges where a suppression's
    # path points (it is a pattern), so the file loads and every entry is written
    # back as it was: the path as typed and the reason the entry already had.
    assert result.exit_code == 0, result.output
    assert rule_fields(suppressions_of(cfg)) == [
        ("B101", "src/one.py", "reviewed one"),
        ("B102", "src/two.py", "reviewed two"),
        ("B103", "../outside/three.py", "reviewed three"),
    ]


def test_an_oversized_file_is_refused_and_untouched(cfg):
    from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES

    write_text(
        cfg, "project_name: demo\n# " + "x" * (ASH_CONFIG_MAX_FILE_BYTES + 1) + "\n"
    )
    before = cfg.read_bytes()
    result = _wizard(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    # The bound's own words: the config path is in every message this command
    # prints, so ".ash.yaml" says nothing about why it refused.
    assert "is larger than" in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_file_that_does_not_decode_is_refused_and_untouched(cfg):
    cfg.write_bytes(
        b"project_name: demo\nglobal_settings:\n  suppressions:\n    - rule_id: "
        + bytes([0xFF, 0xFE, 0xFA])
        + b"\n"
    )
    before = cfg.read_bytes()
    result = _wizard(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    # The parse refusal's own words, which give the byte's offset and not its value.
    assert "not UTF-8 at byte offset" in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_refused_wizard_run_logs_no_rewrite_warning(cfg, capture):
    # COMMENTED_CONFIG holds three comment lines and a build section, which a
    # removal report run before or after the refusal would name.
    mutated = COMMENTED_CONFIG.replace(
        "project_name: demo\n",
        "project_name: demo\nfail_on_incomplete_scanners: sometimes\n",
        1,
    )
    # The edit took: the input holds the value the model refuses.
    assert mutated != COMMENTED_CONFIG
    write_text(cfg, mutated)
    before = cfg.read_bytes()
    result = _wizard(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "fail_on_incomplete_scanners" in result.output, result.output
    assert_bytes_unchanged(cfg, before)
    assert_no_ash_warning(capture)
