"""`ash config update --set` rewrites the whole file: what it must keep or say."""

import json
import textwrap
from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    SCHEMA_LINE_CONFIG,
    SUPPRESSION_IDS,
    rule_fields,
    run_config,
    suppressions_of,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
    captured_messages,
)

pytestmark = pytest.mark.unit

INVALID_CONFIG_EXIT = 3

PLUGIN_SECTIONS = textwrap.dedent(
    """\
    project_name: demo
    scanners:
      bandit:
        enabled: true
      checkov:
        enabled: true
      grype:
        enabled: true
    """
)

# A suppression whose reason is a block scalar: a comment on its header line
# (line 6), and a '#' line among the scalar's own lines (line 8).
BLOCK_SCALAR_CONFIG = textwrap.dedent(
    f"""\
    project_name: demo
    global_settings:
      suppressions:
        - rule_id: B101
          path: src/one.py
          reason: |  # note {CANARY}
            reviewed one
            # not a comment
            in two lines
    """
)


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return tmp_path / ".ash.yaml"


def _update(cfg: Path, *sets: str, extra=()):
    args = ["update", "--config", str(cfg), *extra]
    for value in sets:
        args += ["--set", value]
    return run_config(args)


def _expected_suppressions():
    return [
        ("B101", "src/one.py", "reviewed one"),
        ("B102", "src/two.py", "reviewed two"),
        ("B103", "src/three.py", "reviewed three"),
    ]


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
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    # "was rewritten" is the write's own tense: a report worded as a preview would
    # hold every other needle.
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "was rewritten",
        "3 comment lines",
        "lines 1, 4 and 6",
        "'build' section (line 16)",
    )
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed([result.output])
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["project_name"] == "renamed"
    assert "build" not in data
    assert rule_fields(suppressions_of(cfg)) == _expected_suppressions()


def test_an_append_onto_a_mapping_is_refused_and_the_file_is_untouched(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, 'global_settings+={"severity_threshold": "' + CANARY + '"}')
    # The refusal itself, not a crash: a command that raised anything else, or
    # that exited for another reason, would leave the file as it was too.
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "global_settings" in result.output
    assert "holds a mapping, not a list" in result.output
    assert "Appended to global_settings" not in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)
    # What the append would have replaced is still in the file: the other
    # global setting and every suppression.
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["global_settings"]["severity_threshold"] == "MEDIUM"
    assert rule_fields(suppressions_of(cfg)) == _expected_suppressions()


def test_an_append_onto_the_suppressions_list_still_applies(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    entry = {"rule_id": "B104", "path": "src/four.py", "reason": "reviewed four"}
    result = _update(cfg, f"global_settings.suppressions+={json.dumps([entry])}")
    assert result.exit_code == 0, result.output
    assert [e["rule_id"] for e in suppressions_of(cfg)] == [
        *SUPPRESSION_IDS,
        "B104",
    ]


def test_an_append_onto_a_key_the_file_lacks_is_not_refused_as_a_mapping(cfg):
    write_text(cfg, "project_name: demo\n")
    result = _update(cfg, 'external_reports_to_include+=["/work/one.sarif"]')
    # Applied, not refused for any reason: a crash or another refusal would not
    # print the mapping phrase either.
    assert result.exception is None, result.output
    assert result.exit_code == 0, result.output
    assert "holds a mapping" not in result.output
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["external_reports_to_include"] == ["/work/one.sarif"]
    assert data["project_name"] == "demo"


def test_a_section_no_plugin_declares_is_written_with_a_warning(cfg, capture):
    write_text(cfg, PLUGIN_SECTIONS)
    result = _update(cfg, "scanners.banditt.enabled=false")
    assert result.exit_code == 0, result.output
    assert_ash_warning_naming(capture, "scanners.banditt", "no plugin")
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["scanners"]["banditt"]["enabled"] is False
    for name in ("bandit", "checkov", "grype"):
        assert data["scanners"][name]["enabled"] is True


def test_a_section_a_plugin_declares_is_written_without_a_warning(cfg, capture):
    write_text(cfg, "project_name: demo\n")
    result = _update(cfg, "scanners.checkov.enabled=false")
    assert result.exit_code == 0, result.output
    assert "no plugin" not in " ".join(captured_messages(capture))


def test_a_comment_free_rewrite_with_no_build_section_says_nothing(cfg, capture):
    write_text(cfg, "project_name: demo\n")
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    # Nothing to lose, so nothing is logged: no report in either tense, and no other
    # warning, as the last test of this module asserts for a one-key set on this file.
    assert_no_ash_warning(capture)


def test_a_first_line_schema_comment_is_kept_and_not_reported(cfg, capture):
    write_text(
        cfg,
        "# yaml-language-server: $schema=https://example.invalid/AshConfig.json\n"
        "project_name: demo\n",
    )
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    # The schema line is kept, so the rewrite removes nothing and logs nothing.
    assert_no_ash_warning(capture)


def test_a_custom_schema_line_is_not_reported_when_kept(cfg, capture):
    write_text(cfg, SCHEMA_LINE_CONFIG)
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    # This file's build section is dropped, so the rewrite is reported. The report
    # names that section and no comment, since the schema line is kept. It is read
    # in either tense, so a report worded as a preview would be seen as well.
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "was rewritten",
        "'build' section",
    )
    assert "1 comment" not in " ".join(_rewrite_reports(capture))


def test_a_comment_on_a_block_scalar_header_is_reported(cfg, capture):
    write_text(cfg, BLOCK_SCALAR_CONFIG)
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    # The header's comment only: the '#' line below it is the entry's own text.
    assert_ash_warning_naming(capture, ".ash.yaml", "1 comment line (line 6)")
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed([result.output])
    entry = suppressions_of(cfg)[0]
    assert entry["rule_id"] == "B101"
    assert entry["reason"].splitlines() == [
        "reviewed one",
        "# not a comment",
        "in two lines",
    ]


def test_a_dry_run_says_what_the_rewrite_would_remove_and_writes_nothing(cfg, capture):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed", extra=["--dry-run"])
    assert result.exit_code == 0, result.output
    # The removals the real run reports (the first test of this module), in the
    # conditional: this command rewrites nothing.
    record = assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "3 comment lines",
        "lines 1, 4 and 6",
        "'build' section (line 16)",
    )
    message = record.getMessage()
    assert "would be rewritten" in message, message
    assert "would remove" in message, message
    assert "was rewritten" not in message, message
    # And it is the only report of a rewrite. The checks above read the first record
    # that holds the needles: a dry run that went on to log the report a write makes
    # would still pass them, and writes nothing for the bytes check to see.
    reports = _rewrite_reports(capture)
    assert len(reports) == 1, reports
    assert "would be rewritten" in reports[0], reports
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)


def test_a_dry_run_that_would_remove_nothing_says_nothing(cfg, capture):
    write_text(cfg, "project_name: demo\n")
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed", extra=["--dry-run"])
    assert result.exit_code == 0, result.output
    assert_no_ash_warning(capture)
    assert_bytes_unchanged(cfg, before)


def test_a_json_config_reports_its_build_section_without_a_line(
    tmp_path, capture, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".ash.json"
    write_text(
        path,
        json.dumps({"project_name": "demo", "build": {"build_mode": "ONLINE"}}),
    )
    result = run_config(
        ["update", "--config", str(path), "--set", "project_name=renamed"]
    )
    assert result.exit_code == 0, result.output
    record = assert_ash_warning_naming(capture, ".ash.json", "the 'build' section")
    # JSON has no lines to name, so the report gives none.
    assert "(line" not in record.getMessage()
    # The section it names is gone from the file, and the rest was written.
    written = json.loads(path.read_text(encoding="utf-8"))
    assert "build" not in written
    assert written["project_name"] == "renamed"


def test_a_value_the_model_refuses_is_refused_and_the_file_is_untouched(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, f"global_settings.severity_threshold={CANARY}")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "severity_threshold" in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)


def test_an_out_of_range_value_is_refused_and_the_file_is_untouched(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, "mcp_resource_management.max_concurrent_scans=101")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "max_concurrent_scans" in result.output
    assert_bytes_unchanged(cfg, before)


def test_a_file_the_model_refuses_is_refused_and_untouched(cfg):
    text = "project_name: demo\nfail_on_incomplete_scanners: sometimes\n"
    write_text(cfg, text)
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert_bytes_unchanged(cfg, before)


def test_an_unknown_top_level_key_in_the_file_is_kept_without_a_report(cfg, capture):
    write_text(cfg, "project_name: demo\nlegacy_option: true\n")
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == 0, result.output
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["legacy_option"] is True
    # No comment and no section is lost, so no report is logged, in either tense.
    assert _rewrite_reports(capture) == []


def test_an_unknown_top_level_set_key_is_refused(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, f"projct_name={CANARY}")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert "projct_name" in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)


def test_an_environment_reference_in_the_file_is_refused_and_untouched(
    cfg, monkeypatch
):
    monkeypatch.setenv("ASH_DEMO_TOKEN", CANARY)
    write_text(cfg, "project_name: ${ASH_DEMO_TOKEN}\n")
    before = cfg.read_bytes()
    result = _update(cfg, "fail_on_findings=false")
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 1, result.output
    # The refusal's own sentence: "environment" alone is part of this test's
    # temporary directory name, which the refusal prints with the config path.
    assert "would replace each reference with the value it has now" in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(cfg, before)


def test_an_environment_reference_in_a_set_value_is_refused(cfg):
    write_text(cfg, COMMENTED_CONFIG)
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=${ASH_DEMO_TOKEN}")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_file_changed_while_the_command_runs_is_refused(cfg, monkeypatch):
    from automated_security_helper.cli import config as cli_config

    write_text(cfg, COMMENTED_CONFIG)
    real = cli_config.read_config_bytes
    calls = {"n": 0}

    def changing(path):
        calls["n"] += 1
        data = real(path)
        return data if calls["n"] == 1 else data + b"\n# changed\n"

    monkeypatch.setattr(cli_config, "read_config_bytes", changing)
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed")
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    # The refusal's own sentence: "changed" alone also matches "unchanged", the
    # "# changed" line the second read adds if it were echoed, and this test's
    # temporary directory name.
    assert "the file changed while this command was reading it" in result.output
    assert_bytes_unchanged(cfg, before)


def test_an_oversized_file_is_refused_and_untouched(cfg):
    from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES

    text = "project_name: demo\n# " + "x" * (ASH_CONFIG_MAX_FILE_BYTES + 1) + "\n"
    write_text(cfg, text)
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed")
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    # The bound's own words: the config path is in every message this command
    # prints, so ".ash.yaml" says nothing about why it refused.
    assert "is larger than" in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_file_that_does_not_decode_is_refused_and_untouched(cfg):
    undecodable = bytes([0xFF, 0xFE, 0xFA])
    data = b"project_name: demo\nglobal_settings:\n  suppressions:\n    - rule_id: "
    cfg.write_bytes(data + undecodable + b"\n")
    before = cfg.read_bytes()
    result = _update(cfg, "project_name=renamed")
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == INVALID_CONFIG_EXIT, result.output
    # The parse refusal's own words, which give the byte's offset and not its value.
    assert "not UTF-8 at byte offset" in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_a_plain_set_of_a_declared_key_logs_no_plugin_warning(cfg, capture):
    write_text(cfg, "project_name: demo\n")
    result = _update(cfg, "fail_on_findings=false")
    assert result.exit_code == 0, result.output
    assert_no_ash_warning(capture)
