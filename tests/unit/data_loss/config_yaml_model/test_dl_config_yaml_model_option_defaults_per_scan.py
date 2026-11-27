"""An option checked when its plugin is built is warned once for each scan.

A reporter or plugin loaded from a module keeps a plain mapping through config
resolution and is checked when the plugin is built, which happens while the
engine runs the phases. The engine runs them inside one warning scope, so a bad
value is replaced by the default with one warning per scan, and a later scan in
the same process (an MCP server runs many) is told again.
"""

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
from automated_security_helper.core.execution_engine import ScanExecutionEngine
from tests.unit.data_loss.dl_kit.dl_oracle import ash_warnings

pytestmark = pytest.mark.unit

_BEDROCK_FILE = "reporters.bedrock-summary-reporter.options.output_file"


@pytest.fixture(autouse=True)
def _warned_afresh():
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()


def _count(capture):
    return len([r for r in ash_warnings(capture) if _BEDROCK_FILE in r.getMessage()])


def _build_the_reporter_options_twice(self, phases=None):
    from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
        BedrockSummaryReporterConfigOptions,
    )

    BedrockSummaryReporterConfigOptions(output_file="a/b")
    BedrockSummaryReporterConfigOptions(output_file="a/b")
    return None


def test_each_scan_warns_once_about_a_bad_option_checked_at_build_time(
    monkeypatch, capture
):
    monkeypatch.setattr(
        ScanExecutionEngine, "_execute_phases", _build_the_reporter_options_twice
    )
    engine = object.__new__(ScanExecutionEngine)

    engine.execute_phases()
    engine.execute_phases()

    assert _count(capture) == 2
