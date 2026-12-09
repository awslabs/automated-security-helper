"""Offline, dependency-check is recorded SKIPPED, not MISSING.

dependency-check downloads its vulnerability database from the NVD, so it does not
run under ``--offline``. Offline is the operator's choice, and nothing is missing that
an install would supply, so the run is recorded SKIPPED with its reason and the
completeness gate (``fail_on_incomplete_scanners``) does not fail the scan for it. An
online scan that finds the tool absent still records MISSING.

The scan phase asks a scanner whose dependency check failed for its
``nothing_to_scan_reason()``: a reason records the scanner SKIPPED, and no reason keeps
MISSING. These tests drive the real scan phase over the real scanner class, and the
hook itself for the scanner's own ``offline`` option.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.phases.scan_phase import ScanPhase
from automated_security_helper.core.unified_metrics import (
    populate_metrics_from_unified_source,
)
from automated_security_helper.interactions.run_ash_scan import incomplete_scanners
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_dependency_check_plugins.dependency_check_scanner import (
    DependencyCheckScanner,
    DependencyCheckScannerConfig,
    DependencyCheckScannerConfigOptions,
)
from automated_security_helper.utils.scan_completeness import scan_incompleteness

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

SCANNER = "dependency-check"


@pytest.fixture
def context(tmp_path):
    """A tree holding input the scanner reads, so an empty tree cannot be the reason."""
    source = tmp_path / "source"
    (source / "lib").mkdir(parents=True)
    (source / "lib" / "log4j-core-2.14.1.jar").write_bytes(b"PK")
    (source / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    (source / "package-lock.json").write_text(
        '{"name": "app", "lockfileVersion": 3}\n', encoding="utf-8"
    )
    output = tmp_path / "output"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setenv("ASH_OFFLINE", "YES")


@pytest.fixture
def online(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)


def _without_its_tool(scanner_class):
    """The real scanner class with its dependency check answering False."""

    class _NoTool(scanner_class):
        def validate_plugin_dependencies(self) -> bool:
            return False

    _NoTool.__name__ = scanner_class.__name__
    _NoTool.__module__ = scanner_class.__module__
    return _NoTool


def _scan(context, plugins) -> AshAggregatedResults:
    aggregated = AshAggregatedResults()
    phase = ScanPhase(
        plugin_context=context,
        plugins=plugins,
        progress_display=MagicMock(),
        asharp_model=aggregated,
    )
    results = phase._execute_phase(aggregated_results=aggregated, parallel=False)
    return populate_metrics_from_unified_source(aggregated_results=results)


def test_an_offline_scan_records_dependency_check_skipped(context, offline):
    results = _scan(context, [DependencyCheckScanner])

    row = results.scanner_results[SCANNER]
    assert row.status == ScannerStatus.SKIPPED, row
    assert row.excluded is False, "nothing deselected it: the operator chose offline"
    assert row.dependencies_satisfied is True, row
    assert "offline" in (row.skipped_reason or "").lower(), row.skipped_reason


def test_an_offline_dependency_check_is_not_an_incomplete_scanner(context, offline):
    """SKIPPED is outside the classes the completeness gate fails a scan on."""
    results = _scan(context, [DependencyCheckScanner])

    assert incomplete_scanners(results) == []
    incompleteness = scan_incompleteness(results, gate=True)
    assert incompleteness.scanners == ()
    assert incompleteness.missing_reasons == ()


def test_online_without_its_tool_dependency_check_is_still_missing(context, online):
    """The gate holds for a tool that is absent: only an offline run is let off."""
    results = _scan(context, [_without_its_tool(DependencyCheckScanner)])

    row = results.scanner_results[SCANNER]
    assert row.status == ScannerStatus.MISSING, row
    assert row.dependencies_satisfied is False, row
    assert (SCANNER, "MISSING") in incomplete_scanners(results)


def test_the_hook_names_a_reason_only_when_offline(context, monkeypatch):
    scanner = DependencyCheckScanner(
        context=context, config=DependencyCheckScannerConfig(enabled=True)
    )

    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    assert scanner.nothing_to_scan_reason() is None

    monkeypatch.setenv("ASH_OFFLINE", "YES")
    assert "offline" in (scanner.nothing_to_scan_reason() or "").lower()


def test_the_scanners_own_offline_option_gives_the_same_reason(context, online):
    config = DependencyCheckScannerConfig(
        options=DependencyCheckScannerConfigOptions(offline=True)
    )
    scanner = DependencyCheckScanner(context=context, config=config)

    assert "offline" in (scanner.nothing_to_scan_reason() or "").lower()
