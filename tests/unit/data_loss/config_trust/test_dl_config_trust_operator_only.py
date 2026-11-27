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


@pytest.mark.parametrize(
    "value", ["lots", "", 99999], ids=["wrong-type", "empty", "out-of-range"]
)
def test_an_operator_only_option_is_ignored_and_named(tmp_path, capture, value):
    config = _resolve(tmp_path, {"max_worker_output_mib": value})

    _siblings_survive(config)
    assert_ash_warning_naming(capture, "Ignoring", "max_worker_output_mib")
    assert (
        config.scanners.model_dump(by_alias=True)["detect-secrets"]["options"].get(
            "max_worker_output_mib"
        )
        != value
    )
