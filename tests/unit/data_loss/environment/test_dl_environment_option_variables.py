"""Option variables click binds: a value click cannot convert is a usage error (pins).

click converts the value before ASH sees it, so a wrong type or an unknown choice
refuses the whole run instead of reading as unset. The scan never starts here:
the orchestrator's create is patched.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

ORCHESTRATOR_CREATE = (
    "automated_security_helper.core.orchestrator.ASHScanOrchestrator.create"
)


def _scan(monkeypatch, tmp_path, variable, value):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(variable, value)
    with patch(ORCHESTRATOR_CREATE) as create:
        result = CliRunner().invoke(app, ["--source-dir", str(tmp_path)])
    return result, create.call_count


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("ASH_SHARD_INDEX", "one"),
        ("ASH_MODE", "containr"),
        ("ASH_VERBOSE", "enabled"),
    ],
    ids=["int-word", "mode-typo", "bool-word"],
)
def test_a_value_click_cannot_convert_is_a_usage_error(
    monkeypatch, tmp_path, variable, value
):
    result, created = _scan(monkeypatch, tmp_path, variable, value)

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert created == 0


def test_an_empty_integer_variable_reads_as_unset(monkeypatch, tmp_path):
    result, created = _scan(monkeypatch, tmp_path, "ASH_SHARD_INDEX", "")

    assert result.exit_code != ASH_EXIT_USAGE_ERROR, result.output
    assert created == 1
