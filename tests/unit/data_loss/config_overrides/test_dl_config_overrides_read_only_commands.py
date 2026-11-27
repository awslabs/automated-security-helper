"""The commands that read a configuration with overrides never rewrite the file,
and a refused override is refused by every one of them.

``config get`` and ``config validate-plugin-dependencies`` only read; ``config
update --set`` writes, so a refusal must leave its file byte for byte as it was.
"""

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.config import config_app
from tests.unit.data_loss.config_yaml_model.dl_config_documents import write_document
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_bytes_unchanged,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

runner = CliRunner()

# The second writing's value holds the canary: the parse refuses the repeat
# before any check of the value's type, so the refusal has no reason to quote it.
_REPEATED_JSON_KEY = (
    'mcp_resource_management={"max_concurrent_scans":5,'
    f'"max_concurrent_scans":"{CANARY}"}}'
)


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    path = write_document(tmp_path)
    monkeypatch.chdir(tmp_path)
    return path


def _get(path, tmp_path, override):
    return runner.invoke(
        config_app,
        [
            "get",
            "--config",
            str(path),
            "--source-dir",
            str(tmp_path),
            "--config-overrides",
            override,
        ],
    )


def _update(path, setting):
    return runner.invoke(
        config_app,
        ["update", "--config", str(path), "--set", setting],
    )


@pytest.mark.parametrize(
    "override, key, needle",
    [
        pytest.param(
            'global_settings+={"severity_threshold":"LOW"}',
            "global_settings",
            "holds a mapping",
            id="get-append-onto-a-mapping",
        ),
        pytest.param(
            "output_formats=[sarif,,html]",
            "output_formats",
            "empty item at position 2",
            id="get-empty-list-item",
        ),
        pytest.param(
            "fail_on_findings=maybe",
            "fail_on_findings",
            "fail_on_findings",
            id="get-bad-override",
        ),
    ],
)
def test_config_get_refuses_a_bad_override_and_prints_no_config(
    config_file, tmp_path, override, key, needle
):
    before = config_file.read_bytes()

    result = _get(config_file, tmp_path, override)

    assert result.exit_code == 3, result.output
    assert key in result.output
    assert needle in result.output
    assert "project_name: demo" not in result.output
    assert_bytes_unchanged(config_file, before)


def test_config_get_applies_a_good_override_read_only(config_file, tmp_path):
    before = config_file.read_bytes()

    result = _get(config_file, tmp_path, "global_settings.severity_threshold=LOW")

    assert result.exit_code == 0, result.output
    assert "severity_threshold: LOW" in result.output
    assert_bytes_unchanged(config_file, before)


@pytest.mark.parametrize(
    "setting, key, needle",
    [
        pytest.param(
            'global_settings+={"severity_threshold":"LOW"}',
            "global_settings",
            "holds a mapping",
            id="update-append-onto-a-mapping",
        ),
        pytest.param(
            _REPEATED_JSON_KEY,
            "mcp_resource_management",
            "appears more than once",
            id="update-repeated-json-key",
        ),
        pytest.param(
            "output_formats=[sarif,,html]",
            "output_formats",
            "empty item at position 2",
            id="update-empty-list-item",
        ),
    ],
)
def test_config_update_refuses_a_bad_setting_and_leaves_the_file(
    config_file, setting, key, needle
):
    before = config_file.read_bytes()

    result = _update(config_file, setting)

    assert result.exit_code == 3, result.output
    assert key in result.output
    assert needle in result.output
    assert_not_echoed([result.output])
    assert_bytes_unchanged(config_file, before)


def test_validate_plugin_dependencies_refuses_a_bad_override(config_file, tmp_path):
    before = config_file.read_bytes()

    result = runner.invoke(
        config_app,
        [
            "validate-plugin-dependencies",
            str(config_file),
            "--config-overrides",
            "fail_on_findings=maybe",
        ],
    )

    assert result.exit_code == 3, result.output
    assert "fail_on_findings" in result.output
    assert_bytes_unchanged(config_file, before)


def test_validate_plugin_dependencies_names_an_empty_project_name(
    config_file, tmp_path
):
    before = config_file.read_bytes()

    result = runner.invoke(
        config_app,
        [
            "validate-plugin-dependencies",
            str(config_file),
            "--config-overrides",
            "project_name=",
        ],
    )

    assert result.exit_code == 1, result.output
    assert "does not name a project" in result.output
    assert_bytes_unchanged(config_file, before)
