"""A config load names the place of each suppression entry that carries an unknown key.

The entry validators only know where an entry sits when the load hands them the
document, so these cases go through ``build_config`` (the route a scan takes) and
not through the validators directly.
"""

import pytest

from automated_security_helper.config.resolve_config import build_config
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from automated_security_helper.models.asharp_model import AshAggregatedResults

pytestmark = pytest.mark.unit

_TYPO = "expiraton"


def _entry(path, *, typo=False):
    entry = {"rule_id": "B101", "path": path, "reason": "test asserts"}
    if typo:
        entry[_TYPO] = "2099-01-31"
    return entry


def _document(*entries):
    return {
        "project_name": "data-loss-suppressions",
        "global_settings": {"suppressions": list(entries)},
    }


def _typo_warnings(config):
    return [w for w in config._resolution_warnings if f"Unknown key '{_TYPO}'" in w]


def _two_bad_entries():
    return _document(
        _entry("src/a.py"),
        _entry("src/b.py", typo=True),
        _entry("src/c.py", typo=True),
    )


def test_each_entry_with_the_same_typo_is_named_by_its_place():
    config = build_config(_two_bad_entries())

    warnings = _typo_warnings(config)
    assert len(warnings) == 2
    assert len(set(warnings)) == 2
    assert "global_settings.suppressions[1]" in warnings[0]
    assert "global_settings.suppressions[2]" in warnings[1]


def test_an_override_of_another_key_keeps_both_located_warnings():
    config = build_config(
        _two_bad_entries(), config_overrides=["project_name=renamed-project"]
    )

    warnings = _typo_warnings(config)
    assert len(warnings) == 2
    assert "global_settings.suppressions[1]" in warnings[0]
    assert "global_settings.suppressions[2]" in warnings[1]


def test_an_override_added_entry_with_the_same_typo_gets_its_own_place():
    config = build_config(
        _two_bad_entries(),
        config_overrides=[
            (
                "global_settings.suppressions+="
                '[{"rule_id":"B101","path":"src/d.py","reason":"test asserts",'
                f'"{_TYPO}":"2099-01-31"}}]'
            )
        ],
    )

    warnings = _typo_warnings(config)
    assert len(warnings) == 3
    assert len(set(warnings)) == 3
    assert "global_settings.suppressions[3]" in warnings[2]


def test_the_results_record_holds_one_checkpoint_per_entry(tmp_path):
    config = build_config(_two_bad_entries())
    source = tmp_path / "proj"
    source.mkdir()
    orchestrator = ASHScanOrchestrator(source_dir=source, output_dir=tmp_path / "out")
    orchestrator.config = config
    results = AshAggregatedResults()

    orchestrator._record_config_warnings(results)

    recorded = [
        checkpoint["message"]
        for checkpoint in results.validation_checkpoints
        if checkpoint.get("type") == "config_warning"
        and f"Unknown key '{_TYPO}'" in checkpoint["message"]
    ]
    assert len(recorded) == 2
    assert "global_settings.suppressions[1]" in recorded[0]
    assert "global_settings.suppressions[2]" in recorded[1]
