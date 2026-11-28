"""Two spellings of one known plugin's section in a config: the declared spelling
wins where both set a key, and the keys the other spelling loses are named."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_refusal,
)

pytestmark = pytest.mark.unit

HEAD = """\
project_name: dl-demo
scanners:
  bandit:
    enabled: true
  checkov:
    enabled: false
"""

BOTH = (
    HEAD
    + """\
  cdk_nag:
    enabled: true
    options:
      nag_packs: {HIPAASecurityChecks: true}
  cdk-nag:
    enabled: false
"""
)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _siblings_survive(config):
    assert config.project_name == "dl-demo"
    assert config.scanners.bandit.enabled is True
    assert config.scanners.checkov.enabled is False


def test_repeated_key_the_declared_spelling_wins_and_the_lost_key_is_named(
    tmp_path, capture
):
    write_text(tmp_path / ".ash.yaml", BOTH)

    config = resolve_config(source_dir=tmp_path)

    _siblings_survive(config)
    assert config.scanners.cdk_nag.enabled is False
    dumped = config.scanners.model_dump(by_alias=True)
    # HIPAASecurityChecks is false unless the section sets it, so true is the
    # kept spelling's own value and not a default.
    assert dumped["cdk-nag"]["options"]["nag_packs"]["HIPAASecurityChecks"] is True
    record = assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "scanners.cdk_nag",
        "scanners.cdk-nag",
        "enabled",
        "Keep one spelling",
    )
    assert "nag_packs" not in record.getMessage()


def test_repeated_key_a_base_and_the_child_holding_both_spellings(tmp_path, capture):
    write_text(tmp_path / "base.yaml", "scanners:\n  cdk-nag:\n    enabled: true\n")
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\n" + BOTH,
    )

    config = resolve_config(source_dir=tmp_path)

    assert config.scanners.cdk_nag.enabled is False
    assert_ash_warning_naming(
        capture, ".ash.yaml", "scanners.cdk_nag", "scanners.cdk-nag", "enabled"
    )


def test_wrong_type_a_variant_that_is_not_a_mapping_is_named_whole(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD + "  cdk_nag: false\n  cdk-nag:\n    enabled: false\n",
    )

    config = resolve_config(source_dir=tmp_path)

    _siblings_survive(config)
    assert config.scanners.cdk_nag.enabled is False
    assert_ash_warning_naming(
        capture, "scanners.cdk_nag", "scanners.cdk-nag", "whole value"
    )


def test_bad_enum_another_non_declared_spelling_is_named_too(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD + "  CDK_NAG:\n    enabled: true\n  cdk-nag:\n    enabled: false\n",
    )

    config = resolve_config(source_dir=tmp_path)

    _siblings_survive(config)
    assert config.scanners.cdk_nag.enabled is False
    assert_ash_warning_naming(
        capture, "scanners.CDK_NAG", "scanners.cdk-nag", "enabled"
    )


def test_empty_field_an_empty_variant_loses_nothing(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD + "  cdk_nag: {}\n  cdk-nag:\n    enabled: false\n",
    )

    config = resolve_config(source_dir=tmp_path)

    _siblings_survive(config)
    assert config.scanners.cdk_nag.enabled is False
    assert_no_ash_warning(capture)


def test_unknown_field_a_variant_that_sets_other_keys_loses_nothing(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD
        + "  cdk_nag:\n    options:\n      nag_packs: {HIPAASecurityChecks: true}\n"
        + "  cdk-nag:\n    enabled: false\n",
    )

    config = resolve_config(source_dir=tmp_path)

    _siblings_survive(config)
    assert config.scanners.cdk_nag.enabled is False
    dumped = config.scanners.model_dump(by_alias=True)
    assert dumped["cdk-nag"]["options"]["nag_packs"]["HIPAASecurityChecks"] is True
    assert_no_ash_warning(capture)


def test_unknown_field_equal_values_on_both_spellings_lose_nothing(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD + "  cdk_nag:\n    enabled: false\n  cdk-nag:\n    enabled: false\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert config.scanners.cdk_nag.enabled is False
    assert_no_ash_warning(capture)
    assert not [m for m in captured_messages(capture) if "Keep one spelling" in m]


def test_two_non_declared_spellings_stay_refused(tmp_path):
    write_text(
        tmp_path / ".ash.yaml",
        HEAD + "  cdk_nag:\n    enabled: true\n  CDK_NAG:\n    enabled: false\n",
    )

    with pytest.raises((ASHConfigSourceError, ASHConfigValidationError)) as excinfo:
        resolve_config(source_dir=tmp_path)

    assert_refusal(
        excinfo,
        (ASHConfigSourceError, ASHConfigValidationError),
        "are two spellings of the cdk-nag section: ambiguous, keep one",
    )
