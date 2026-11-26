"""The count the exit code is derived from, when the written SARIF report is out of spec.

The model counts ONE actionable finding. The report this run wrote holds THREE
error-level results, so a count of 3 shows the report was read and a count of 1
shows the model's count stood. A report that cannot be counted in full keeps the
model's count, as before, and now says which element or what about the file.
"""

import json
import sys

import pytest

from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.utils.inner_run_outcome import record_reports_written
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit


def _finding(index: int) -> dict:
    return {
        "ruleId": f"BANDIT-{index}",
        "level": "error",
        "message": {"text": f"finding {index}"},
        "properties": {"scanner_name": "bandit", "issue_severity": "HIGH"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"src/app{index}.py"},
                    "region": {"startLine": 1},
                }
            }
        ],
    }


def _report_document() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "ASH", "version": "1.0"}},
                "results": [_finding(index) for index in range(3)],
            }
        ],
    }


def _setup(tmp_path, monkeypatch, report):
    """A model that counts one actionable finding, and the report written by
    this run (*report*: a document, text or bytes)."""
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.core.unified_metrics import ScannerMetrics
    from automated_security_helper.models.asharp_model import (
        AshAggregatedResults,
        ScannerStatusInfo,
    )

    AshConfig.model_rebuild()
    AshAggregatedResults.model_rebuild()
    results = AshAggregatedResults()
    results.ash_config = AshConfig.model_validate(
        {
            "project_name": "gating",
            "global_settings": {"severity_threshold": "LOW"},
        }
    )
    results.scanner_results["bandit"] = ScannerStatusInfo()
    record_reports_written(results, [("ash.sarif", "sarif")])
    metric = ScannerMetrics(
        scanner_name="bandit",
        status="FAILED",
        actionable=1,
        targets_attempted=1,
        targets_failed=0,
    )
    monkeypatch.setattr(
        ras, "get_unified_scanner_metrics", lambda *_args, **_kwargs: [metric]
    )
    sarif_file = tmp_path / "out" / "reports" / "ash.sarif"
    sarif_file.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(report, bytes):
        sarif_file.write_bytes(report)
    elif isinstance(report, str):
        sarif_file.write_text(report, encoding="utf-8")
    else:
        sarif_file.write_text(json.dumps(report), encoding="utf-8")
    return results, sarif_file


def _count(tmp_path, results):
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", min_severity="low"
    )
    return ras._gating_actionable_count(results, opts, True)


def test_a_valid_report_is_counted_in_full_with_no_warning(
    tmp_path, monkeypatch, capture
):
    results, _ = _setup(tmp_path, monkeypatch, _report_document())

    assert _count(tmp_path, results) == 3
    assert_no_ash_warning(capture)


ELEMENT_ROWS = {
    "result-not-an-object": (
        lambda doc: with_value_at(doc, "/runs/0/results/1", "not a result " + CANARY),
        "runs[0].results[1]",
    ),
    "run-not-an-object": (
        lambda doc: with_value_at(doc, "/runs/0", "not a run " + CANARY),
        "runs[0]",
    ),
    "results-not-a-list": (
        lambda doc: with_value_at(doc, "/runs/0/results", {}),
        "runs[0].results",
    ),
}


@pytest.mark.parametrize(
    "mutate, locator", list(ELEMENT_ROWS.values()), ids=list(ELEMENT_ROWS)
)
def test_an_element_that_cannot_be_read_is_named_and_the_models_count_stands(
    tmp_path, monkeypatch, capture, mutate, locator
):
    results, _ = _setup(tmp_path, monkeypatch, mutate(_report_document()))

    assert _count(tmp_path, results) == 1
    assert_ash_warning_naming(capture, "ash.sarif", locator)
    assert_not_echoed(ash_messages(capture))


WHOLE_FILE_ROWS = {
    "no-runs": (lambda doc: without_member(doc, "/runs"), "runs"),
    "cut": (
        lambda doc: cut_inside(json_text(doc), '"finding 1"'),
        "not JSON",
    ),
    "not-utf8": (
        lambda doc: (
            json_text(doc)
            .encode("utf-8")
            .replace(b"finding 1", b"finding " + UNDECODABLE_UTF8)
        ),
        "not UTF-8",
    ),
    "repeated-key": (
        lambda doc: json_text_with_repeated_member(doc, "/runs/0/results", []),
        "key 'results'",
    ),
}


@pytest.mark.parametrize(
    "mutate, said", list(WHOLE_FILE_ROWS.values()), ids=list(WHOLE_FILE_ROWS)
)
def test_a_report_that_cannot_be_read_as_a_whole_is_named_and_the_models_count_stands(
    tmp_path, monkeypatch, capture, mutate, said
):
    results, _ = _setup(tmp_path, monkeypatch, mutate(_report_document()))

    assert _count(tmp_path, results) == 1
    assert_ash_warning_naming(capture, "ash.sarif", said)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_link_at_the_report_name_is_not_read(tmp_path, monkeypatch):
    results, sarif_file = _setup(tmp_path, monkeypatch, _report_document())
    real = sarif_file.with_name("earlier-run.sarif")
    sarif_file.rename(real)
    sarif_file.symlink_to(real.name)

    assert _count(tmp_path, results) == 1
