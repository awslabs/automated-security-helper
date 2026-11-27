"""A built-in plugin's option that is the wrong type, out of range, unknown or
misplaced refuses the config at load, naming the plugin and the option."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_refusal,
)

pytestmark = pytest.mark.unit

BASE = (
    "project_name: dl-demo\nscanners:\n  bandit:\n    options:\n"
    "      confidence_level: high\n      scan_timeout: 60\n"
    "  checkov:\n    enabled: false\n  cdk-nag:\n    enabled: true\n"
)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _cfg(tmp_path, text):
    folder = tmp_path / "cfg"
    folder.mkdir()
    return write_text(folder / "ash.yaml", text)


def test_control_the_valid_file_loads_every_scanner(tmp_path, capture):
    config = resolve_config(config_path=_cfg(tmp_path, BASE))

    assert config.scanners.bandit.options.confidence_level == "high"
    assert config.scanners.bandit.options.scan_timeout == 60
    assert config.scanners.checkov.enabled is False
    assert config.scanners.cdk_nag.enabled is True
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("replace", "with_text", "needles"),
    [
        (
            "      scan_timeout: 60\n",
            "      scan_timeout: soon\n",
            ("scanners.bandit.options", "scan_timeout"),
        ),
        (
            "      scan_timeout: 60\n",
            "      scan_timeout: 0\n",
            ("scanners.bandit.options", "scan_timeout"),
        ),
        # A value outside the field's closed set is refused by the value check,
        # which locates the field itself: the unknown-option refusal below
        # locates the options section and would not say this.
        (
            "      scan_timeout: 60\n",
            "      severity_threshold: SEVERE\n",
            ("Invalid value at 'scanners.bandit.options.severity_threshold'",),
        ),
        (
            "      scan_timeout: 60\n",
            "      severity_level: HIGH\n",
            ("scanners.bandit.options", "severity_level", "did you mean"),
        ),
        (
            "  bandit:\n",
            "  bandit:\n    severity_threshold: HIGH\n",
            ("scanners.bandit", "severity_threshold"),
        ),
        (
            "  bandit:\n",
            '  bandit:\n    name: ""\n',
            ("scanners.bandit.name",),
        ),
    ],
    ids=[
        "wrong-type",
        "out-of-range",
        "bad-enum",
        "unknown-option",
        "section-level-key",
        "empty-name",
    ],
)
def test_a_bad_option_refuses_the_config_naming_it(
    tmp_path, replace, with_text, needles
):
    cfg = _cfg(tmp_path, BASE.replace(replace, with_text, 1))

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, ASHConfigValidationError, *needles)
