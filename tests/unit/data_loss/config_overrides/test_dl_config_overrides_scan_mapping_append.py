"""A whole-mapping append given to the scan is refused before any scan starts.

``--config-overrides 'global_settings+={...}'`` used to replace the whole
``global_settings`` mapping with the value, which reset the suppressions and
ignore paths written beside it. The override engine now refuses an append onto a
mapping and names the key. These cases drive the refusal through the scan's own
entry point: the run exits with the invalid-config code, the message names the
key and never the value, and no scan and no results file follow.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.core.enums import AshExitCode
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY

pytestmark = pytest.mark.unit

_CONFIG = """\
project_name: dl-demo
global_settings:
  severity_threshold: HIGH
  suppressions:
    - rule_id: B101
      path: src/a.py
      reason: test asserts
    - rule_id: B602
      path: src/b.py
      reason: constant command
"""


def _scan(monkeypatch, tmp_path, override):
    source = tmp_path / "proj"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    config = tmp_path / "ash.yaml"
    config.write_text(_CONFIG, encoding="utf-8")
    output = tmp_path / "out"
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    with patch.object(ASHScanOrchestrator, "execute_scan") as execute_scan:
        result = CliRunner().invoke(
            app,
            [
                "--source-dir",
                str(source),
                "--output-dir",
                str(output),
                "--mode",
                "local",
                "--config",
                str(config),
                "--config-overrides",
                override,
            ],
        )
    return result, execute_scan, output, config


def test_a_mapping_append_is_refused_and_no_scan_starts(monkeypatch, tmp_path):
    result, execute_scan, output, config = _scan(
        monkeypatch,
        tmp_path,
        f'global_settings+={{"severity_threshold": "{CANARY}"}}',
    )

    assert result.exit_code == AshExitCode.INVALID_CONFIG.value, result.output
    assert "global_settings" in result.output
    assert "holds a mapping, not a list" in result.output
    assert CANARY not in result.output
    execute_scan.assert_not_called()
    assert not (output / "ash_aggregated_results.json").exists()
    assert config.read_text(encoding="utf-8") == _CONFIG


def test_a_list_append_reaches_the_scan(monkeypatch, tmp_path):
    """The control: an append to a list is applied and the run reaches the scan.

    It shows the harness gets as far as the scan phase, so the refusal above is
    the override's and not something earlier in the run. What the run does after
    the scan call returns is not read here.
    """
    result, execute_scan, _, _ = _scan(
        monkeypatch,
        tmp_path,
        'global_settings.suppressions+=[{"rule_id":"B603","path":"src/c.py",'
        '"reason":"fixed argument list"}]',
    )

    assert "holds a mapping, not a list" not in result.output, result.output
    execute_scan.assert_called_once()
