"""An operator-only option written in a repository's config is left out and
named; the repository's other settings are read as written."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_mutations import write_text, yaml_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _no_operator_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _resolve(tmp_path, extra_options):
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    options = {"skip_generated_lockfiles": False, **extra_options}
    document = {
        "global_settings": {"severity_threshold": "LOW"},
        "scanners": {
            "bandit": {"options": {"confidence_level": "high"}},
            "detect-secrets": {"options": options},
        },
    }
    write_text(repo / ".ash.yaml", yaml_text(document))
    return resolve_config(source_dir=repo)


def _siblings_survive(config):
    dumped = config.scanners.model_dump(by_alias=True)
    assert config.global_settings.severity_threshold == "LOW"
    assert config.scanners.bandit.options.confidence_level == "high"
    assert dumped["detect-secrets"]["options"]["skip_generated_lockfiles"] is False


def test_control_no_operator_only_option_warns_of_nothing(tmp_path, capture):
    config = _resolve(tmp_path, {})

    _siblings_survive(config)
    assert_no_ash_warning(capture)


def _worker_output_mib(config):
    return config.scanners.detect_secrets.options.max_worker_output_mib


@pytest.mark.parametrize(
    "value",
    ["lots", "", 99999, 512],
    ids=["wrong-type", "empty", "out-of-range", "valid-value"],
)
def test_an_operator_only_option_is_ignored_and_named(tmp_path, capture, value):
    # What the scan reads where no repository sets the option, read here and not
    # written out, so a change of the default cannot make the test pass.
    default = _worker_output_mib(_resolve(tmp_path / "control", {}))
    assert value != default

    config = _resolve(tmp_path / "scan", {"max_worker_output_mib": value})

    _siblings_survive(config)
    assert_ash_warning_naming(capture, "Ignoring", "max_worker_output_mib")
    assert _worker_output_mib(config) == default
