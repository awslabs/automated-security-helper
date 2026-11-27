"""The operator's .cfnlintrc: one bad element is named, and an unreadable file stops the scan."""

from pathlib import Path

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_lint_scanner import (
    CfnLintScanner,
    CfnLintScannerConfig,
    CfnLintScannerConfigOptions,
)
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_refusal,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file, scan_context

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

_FIXTURE = (
    "ignore_checks:\n  - W3005\n  - E3012\n  - W2001\n"
    "configure_rules:\n  E3012:\n    strict: false\n"
)


def _scanner(tmp_path: Path, rc: Path) -> CfnLintScanner:
    context = scan_context(tmp_path)
    # Built from no file in the scanned tree, so the config file is the operator's.
    record_provenance(
        context.config, in_tree=[], trusted=AshConfig(), config_overrides=[]
    )
    return CfnLintScanner(
        context=context,
        config=CfnLintScannerConfig(
            enabled=True,
            options=CfnLintScannerConfigOptions(config_file=str(rc)),
        ),
    )


def _checks(tmp_path: Path, content, key="ignore_checks"):
    rc = operator_file(tmp_path, ".cfnlintrc", content)
    scanner = _scanner(tmp_path, rc)
    settings = scanner._config_file_settings(rc)
    return scanner._config_file_checks(settings, key, rc)


def test_control_the_fixture_gives_three_ids(tmp_path, capture):
    assert _checks(tmp_path, _FIXTURE) == ["W3005", "E3012", "W2001"]
    assert_no_ash_warning(capture)


def test_a_non_text_ignore_entry_is_named_and_the_rest_stay(tmp_path, capture):
    text = "ignore_checks:\n  - W3005\n  - 5\n  - W2001\n"
    capture.clear()
    assert _checks(tmp_path, text) == ["W3005", "W2001"]
    assert_ash_warning_naming(capture, "ignore_checks entry", ".cfnlintrc")


def test_an_entry_that_is_not_a_rule_id_is_named(tmp_path, capture):
    text = "ignore_checks:\n  - W3005\n  - x-not-a-rule\n  - W2001\n"
    assert _checks(tmp_path, text) == ["W3005", "W2001"]
    assert_ash_warning_naming(capture, "not a cfn-lint rule id")


def test_a_missing_key_and_an_empty_list_read_as_no_entries(tmp_path, capture):
    assert _checks(tmp_path, "configure_rules: {}\n") == []
    assert _checks(tmp_path / "second", "ignore_checks: []\n") == []
    assert_no_ash_warning(capture)


def test_an_ignore_checks_mapping_is_named_and_reads_as_no_entries(tmp_path, capture):
    capture.clear()
    assert _checks(tmp_path, "ignore_checks:\n  W3005: true\n") == []
    assert_ash_warning_naming(
        capture, ".cfnlintrc", "ignore_checks", "neither a list nor a string"
    )


def test_a_key_cfn_lint_reads_and_ash_does_not_draws_no_warning(tmp_path, capture):
    text = _FIXTURE + "templates:\n  - x.yaml\n"
    assert _checks(tmp_path, text) == ["W3005", "E3012", "W2001"]
    assert_no_ash_warning(capture)


def _refused(tmp_path: Path, content):
    rc = operator_file(tmp_path, ".cfnlintrc", content)
    scanner = _scanner(tmp_path, rc)
    with pytest.raises(ScannerError) as excinfo:
        scanner._config_file_settings(rc)
    return excinfo


def test_a_directory_is_refused_naming_the_file(tmp_path):
    rc = tmp_path / "operator" / ".cfnlintrc"
    rc.mkdir(parents=True)
    scanner = _scanner(tmp_path, rc)
    with pytest.raises(ScannerError) as excinfo:
        scanner._config_file_settings(rc)
    assert_refusal(excinfo, ScannerError, ".cfnlintrc", "could not read")


def test_undecodable_bytes_are_refused_naming_the_file(tmp_path):
    data = ("# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + _FIXTURE.encode()
    excinfo = _refused(tmp_path, data)
    assert_refusal(excinfo, ScannerError, ".cfnlintrc", "UnicodeDecodeError")


def test_a_truncated_file_is_refused_naming_the_file(tmp_path):
    quoted = 'ignore_checks:\n  - "W3005"\n  - "E3012"\n  - "W2001"\n'
    excinfo = _refused(tmp_path, cut_inside(quoted, '"E3012"'))
    assert_refusal(excinfo, ScannerError, ".cfnlintrc", "could not read")


def test_a_date_no_calendar_has_is_refused_naming_the_file(tmp_path):
    excinfo = _refused(tmp_path, _FIXTURE + "note: 2001-13-45\n")
    assert_refusal(excinfo, ScannerError, ".cfnlintrc", "could not read")


def test_a_file_nested_past_the_reader_is_refused_naming_the_file(tmp_path):
    excinfo = _refused(tmp_path, _FIXTURE + "deep: " + "[" * 3000 + "]" * 3000 + "\n")
    assert_refusal(excinfo, ScannerError, ".cfnlintrc", "could not read")


def test_an_alias_is_refused(tmp_path):
    text = "x-strict: &strict\n  strict: false\nconfigure_rules:\n  E3012: *strict\n"
    excinfo = _refused(tmp_path, text)
    assert_refusal(excinfo, ScannerError, "alias", ".cfnlintrc")
