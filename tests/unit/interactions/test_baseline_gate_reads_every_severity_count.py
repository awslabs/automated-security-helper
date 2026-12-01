# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The baseline arm of the exit-code count reads every severity's count field.

With a baseline, the exit code adds the counts each scanner's own dict result
carries. That arm reads one count per ``Severity`` member, by the member's bucket
name, from the object ``ScannerStatisticsCalculator.dict_result_counts`` returns,
with no fallback value. An object without a counted member's field stops the count
with an error that names the field, and an object with every field is added as
before: one per severity, the suppressed tally left out.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.models.vocab import SEVERITY_COUNT_FIELDS, Severity
from automated_security_helper.utils.inner_run_outcome import record_reports_written

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

SCANNER = "bandit"


def _counts(*, lacking: Severity | None = None) -> SimpleNamespace:
    """A counts object holding a one in every count field except *lacking*'s.

    It stands in for the ``ScannerSeverityCount`` the gate reads and is built from
    the count model's own field names, so two objects differ only in the field the
    test leaves out. The suppressed tally is one of those fields, and the gate
    does not add it.
    """
    fields = dict.fromkeys(SEVERITY_COUNT_FIELDS, 1)
    if lacking is not None:
        del fields[lacking.bucket]
    return SimpleNamespace(**fields)


def _results_with_a_baseline(tmp_path) -> AshAggregatedResults:
    """Results that name a baseline, hold one scanner metric and a written report.

    The written SARIF report holds no result, so the count the gate returns comes
    from the baseline arm alone. The threshold is ALL, so every severity gates.
    """
    results = AshAggregatedResults()
    results.ash_config = get_default_config()
    results.ash_config.global_settings.severity_threshold = "ALL"
    results.scanner_results = {SCANNER: ScannerTargetStatusInfo(status="PASSED")}
    results.metadata.baseline = {
        "sha256": "abc",
        "matched": 0,
        "matched_without_lines": 0,
    }
    run = {"tool": {"driver": {"name": "ASH", "version": "1.0"}}, "results": []}
    sarif = {"version": "2.1.0", "runs": [run]}
    report = tmp_path / "out" / "reports" / "ash.sarif"
    report.parent.mkdir(parents=True)
    report.write_text(json.dumps(sarif), encoding="utf-8")
    record_reports_written(results, [("ash.sarif", "sarif")])
    metrics = ras.get_unified_scanner_metrics(asharp_model=results)
    assert [metric.scanner_name for metric in metrics] == [SCANNER]
    return results


def _gate_count(tmp_path, monkeypatch, counts) -> int:
    """The gate's count when every scanner's counts are *counts*."""
    results = _results_with_a_baseline(tmp_path)

    def dict_result_counts(_results, _scanner_name):
        return counts

    monkeypatch.setattr(
        ras.ScannerStatisticsCalculator,
        "dict_result_counts",
        staticmethod(dict_result_counts),
    )
    opts = ras.ScanOptions(source_dir=tmp_path, output_dir=tmp_path / "out")
    return ras._gating_actionable_count(results, opts, True)


def test_each_severity_is_added_and_suppressed_is_not(tmp_path, monkeypatch):
    assert _gate_count(tmp_path, monkeypatch, _counts()) == len(Severity)


@pytest.mark.parametrize("member", list(Severity), ids=lambda m: m.bucket)
def test_a_missing_count_field_stops_the_count(tmp_path, monkeypatch, member):
    with pytest.raises(Exception, match=rf"\b{member.bucket}\b"):
        _gate_count(tmp_path, monkeypatch, _counts(lacking=member))
