"""An option checked when its plugin is built is warned once for each scan.

A reporter or plugin loaded from a module keeps a plain mapping through config
resolution and is checked when the plugin is built, which happens while the
engine runs the phases. A bad value is replaced by the default with one warning
per scan, and a later scan in the same process (an MCP server runs many) is told
again. The case runs two scans through ``execute_phases`` and builds the options
from the engine's start event, the way a plugin handler would.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.execution_engine import ScanExecutionEngine
from automated_security_helper.plugins import ash_plugin_manager
from automated_security_helper.plugins.events import AshEventType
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


def _an_engine(tmp_path):
    source = tmp_path / "proj"
    source.mkdir()
    engine = object.__new__(ScanExecutionEngine)
    engine._context = SimpleNamespace(
        work_dir=None,
        output_dir=tmp_path / "out",
        source_dir=source,
        config=AshConfig(project_name="test"),
        ignore_suppressions=False,
    )
    engine.progress_display = MagicMock()
    engine._asharp_model = None
    engine._handler_filter = None
    engine._init_enabled_scanners = []
    engine._init_excluded_scanners = []
    engine._python_only = False
    engine._strategy = None
    engine._simple_mode = True
    engine.show_summary = False
    return engine


def test_each_scan_warns_once_about_a_bad_option_checked_at_build_time(
    monkeypatch, tmp_path, capture
):
    from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
        BedrockSummaryReporterConfigOptions,
    )

    def build_the_options_twice(event_type, *args, **kwargs):
        if event_type == AshEventType.EXECUTION_START:
            BedrockSummaryReporterConfigOptions(output_file="a/b")
            BedrockSummaryReporterConfigOptions(output_file="a/b")

    monkeypatch.setattr(ash_plugin_manager, "notify", build_the_options_twice)
    engine = _an_engine(tmp_path)

    engine.execute_phases(phases=[])
    engine.execute_phases(phases=[])

    assert _count(capture) == 2
