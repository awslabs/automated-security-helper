"""``ash config validate`` reports what a scan ignores and refuses what a scan
refuses; it never rewrites the file.

Most cases pin what the command already does. The two for a key read from the
environment check that its report names the key by the placeholder and never
says which declared field the variable's value respells.
"""

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.config import config_app
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    document,
    write_config,
)
from tests.unit.data_loss.dl_kit.dl_mutations import yaml_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged

pytestmark = pytest.mark.unit

runner = CliRunner()


def _validate(tmp_path, monkeypatch, plain):
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    before = path.read_bytes()
    result = runner.invoke(config_app, ["validate", "--config", str(path)])
    assert_bytes_unchanged(path, before)
    return result


def test_an_unknown_top_level_field_is_reported_and_exit_is_zero(tmp_path, monkeypatch):
    plain = document()
    plain["legacy_option"] = 1

    result = _validate(tmp_path, monkeypatch, plain)

    assert result.exit_code == 0, result.output
    assert (
        "Unknown top-level field 'legacy_option' - a scan ignores it" in result.output
    )


def test_two_spellings_of_one_field_are_reported(tmp_path, monkeypatch):
    plain = document()
    plain["mcp_resource_management"] = {"max_concurrent_scans": 2}
    plain["mcp-resource-management"] = {"max_concurrent_scans": 4}

    result = _validate(tmp_path, monkeypatch, plain)

    assert "Top-level field 'mcp-resource-management' is set twice" in result.output


def test_an_internal_field_is_reported(tmp_path, monkeypatch):
    plain = document()
    plain["build"] = {}

    result = _validate(tmp_path, monkeypatch, plain)

    assert result.exit_code == 0, result.output
    assert "Top-level field 'build' is an internal field" in result.output


def test_a_value_of_the_wrong_type_is_refused(tmp_path, monkeypatch):
    plain = document()
    plain["fail_on_findings"] = "dlcanary"

    result = _validate(tmp_path, monkeypatch, plain)

    assert result.exit_code == 3, result.output
    assert "fail_on_findings" in result.output


def _unknown_field_lines(output):
    return [line for line in output.splitlines() if "Unknown top-level field" in line]


def _assert_names_no_declared_field(line):
    """The report says nothing of the field the variable's text respells."""
    for hint in ("write '", "Write '", "global_settings", "global-settings"):
        assert hint not in line, line


def test_a_key_read_from_the_environment_is_reported_with_no_hint(
    tmp_path, monkeypatch
):
    """The plain key ``global-settings`` is told to write ``global_settings``;
    a variable holding that text is reported as an unknown field and no more."""
    monkeypatch.setenv("ASH_VAR_K", "global-settings")
    plain = {
        ("${ASH_VAR_K}" if key == "global_settings" else key): value
        for key, value in document().items()
    }

    result = _validate(tmp_path, monkeypatch, plain)

    lines = _unknown_field_lines(result.output)
    assert result.exit_code == 0, result.output
    assert len(lines) == 1, result.output
    assert "Unknown top-level field '<value>' - a scan ignores it" in lines[0]
    _assert_names_no_declared_field(lines[0])


def test_a_key_read_from_the_environment_that_a_chain_folds_names_no_field(
    tmp_path, monkeypatch
):
    """A base sets ``global_settings`` and the child writes its own settings under
    a variable that holds ``global-settings``: whatever the chain does with the
    key, the report does not name the field it respells."""
    monkeypatch.setenv("ASH_VAR_K", "global-settings")
    write_config(
        tmp_path,
        yaml_text(
            {"project_name": "demo", "global_settings": {"severity_threshold": "LOW"}}
        ),
        name="base.yaml",
    )
    child = write_config(
        tmp_path,
        "extends: base.yaml\n${ASH_VAR_K}:\n  severity_threshold: HIGH\n",
    )
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(config_app, ["validate", "--config", str(child)])

    lines = _unknown_field_lines(result.output)
    assert len(lines) == 1, result.output
    _assert_names_no_declared_field(lines[0])
