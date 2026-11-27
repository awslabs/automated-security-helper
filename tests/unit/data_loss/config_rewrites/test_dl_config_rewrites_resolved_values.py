"""What a rewrite writes back: environment values and plugin-section keys.

A rewrite must never write a value it read from the environment into the file,
and must name every plugin-section key the old text held and the new text drops.
"""

from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    run_config,
    wizard_answers,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_not_echoed,
    ash_messages,
)

pytestmark = pytest.mark.unit

# A suppression whose reason reads the environment: no wizard prompt sets it, so
# a rewrite that resolved it would write the value, not the reference. The text
# holds the canary nowhere else (COMMENTED_CONFIG's comment does), so the canary
# in the file after a run can only be a value the run wrote.
REFERENCE_CONFIG = COMMENTED_CONFIG.replace(
    f"# Reviewed entries {CANARY}.", "# Reviewed entries."
).replace("reason: reviewed three", "reason: ${ASH_DEMO_CANARY}")


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_DEMO_CANARY", CANARY)
    return tmp_path / ".ash.yaml"


def test_the_wizard_refuses_a_file_that_reads_the_environment_and_writes_nothing(cfg):
    write_text(cfg, REFERENCE_CONFIG)
    before = cfg.read_bytes()
    assert CANARY not in before.decode("utf-8")
    result = run_config(["wizard", "--config", str(cfg)], stdin=wizard_answers("demo"))
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 1, result.output
    assert "environment" in result.output
    assert_not_echoed([result.output])
    assert CANARY not in cfg.read_text(encoding="utf-8")
    assert_bytes_unchanged(cfg, before)


def test_update_refuses_a_file_that_reads_the_environment_and_writes_nothing(cfg):
    write_text(cfg, REFERENCE_CONFIG)
    before = cfg.read_bytes()
    assert CANARY not in before.decode("utf-8")
    result = run_config(
        ["update", "--config", str(cfg), "--set", "fail_on_findings=false"]
    )
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 1, result.output
    assert "environment" in result.output
    assert_not_echoed([result.output])
    assert CANARY not in cfg.read_text(encoding="utf-8")
    assert_bytes_unchanged(cfg, before)


PLUGIN_FILE = {
    "project_name": "demo",
    "scanners": {
        "bandit": {
            "name": "bandit",
            "enabled": True,
            "options": {"confidence_level": "medium", "ignore_nosec": True},
        }
    },
    "reporters": {"sarif": {"enabled": True, "extension": "dlext"}},
}


def _update_plugin_file(cfg: Path, capture):
    write_text(cfg, yaml.safe_dump(PLUGIN_FILE))
    result = run_config(
        ["update", "--config", str(cfg), "--set", "project_name=renamed"]
    )
    assert result.exit_code == 0, result.output
    return yaml.safe_load(cfg.read_text(encoding="utf-8"))


def test_update_keeps_the_declared_options_of_a_scanner_section(cfg, capture):
    after = _update_plugin_file(cfg, capture)
    options = after["scanners"]["bandit"]["options"]
    assert options["confidence_level"] == "medium"
    assert options["ignore_nosec"] is True
    assert after["scanners"]["bandit"]["enabled"] is True


def test_update_names_every_plugin_setting_the_rewrite_drops(cfg, capture):
    after = _update_plugin_file(cfg, capture)
    # The rewrite does not write a reporter's extension back (the model's
    # internal fields are left out), so it is named, not lost in silence.
    assert "extension" not in after["reporters"]["sarif"]
    assert_ash_warning_naming(capture, ".ash.yaml", "reporters.sarif.extension")
    assert_not_echoed(ash_messages(capture), "dlext")
