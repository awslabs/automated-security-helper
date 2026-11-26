"""Two measurements of what a rewrite writes back.

A rewrite must never write a value it read from the environment into the file,
and must keep every field a plugin section holds.
"""

from pathlib import Path

import pytest
import yaml

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    run_config,
    wizard_answers,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text

pytestmark = pytest.mark.unit


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_DEMO_CANARY", CANARY)
    return tmp_path / ".ash.yaml"


def test_the_wizard_never_writes_a_value_read_from_the_environment(cfg):
    write_text(cfg, "project_name: ${ASH_DEMO_CANARY}\n")
    run_config(["wizard", "--config", str(cfg)], stdin=wizard_answers("demo"))
    assert CANARY not in cfg.read_text(encoding="utf-8")


def test_update_never_writes_a_value_read_from_the_environment(cfg):
    write_text(cfg, "project_name: ${ASH_DEMO_CANARY}\n")
    run_config(["update", "--config", str(cfg), "--set", "fail_on_findings=false"])
    assert CANARY not in cfg.read_text(encoding="utf-8")


def test_update_keeps_every_field_a_plugin_section_holds(cfg):
    section = {
        "enabled": True,
        "options": {"severity_level": "high", "confidence_level": "medium"},
        "extra_args": ["--exclude", "tests"],
    }
    write_text(
        cfg,
        yaml.safe_dump({"project_name": "demo", "scanners": {"bandit": section}}),
    )
    result = run_config(
        ["update", "--config", str(cfg), "--set", "project_name=renamed"]
    )
    assert result.exit_code == 0, result.output
    after = yaml.safe_load(cfg.read_text(encoding="utf-8"))["scanners"]["bandit"]

    def missing(expected, actual, path=""):
        found = []
        for key, value in expected.items():
            if key not in actual:
                found.append(f"{path}{key}")
            elif isinstance(value, dict) and isinstance(actual[key], dict):
                found += missing(value, actual[key], f"{path}{key}.")
            elif actual[key] != value:
                found.append(f"{path}{key}")
        return found

    assert missing(section, after) == []
