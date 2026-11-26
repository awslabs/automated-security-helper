"""``ash config validate`` reports what a scan ignores and refuses what a scan
refuses; it never rewrites the file.

These cases pin what the base already does.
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
