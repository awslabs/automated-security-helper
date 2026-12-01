"""One unreadable severity count of a dict-result report costs only that count.

A scanner that returns a dict instead of SARIF leaves its counts on the target
report. A bucket that is not a whole number, or is negative, must be left out
and named, and the report's other buckets and the scanner's other reports must
still count. A boolean bucket is counted as it always was (true as 1) and named,
so a scanner whose only count is a boolean never reads as clean.
"""

import copy
import json

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.scanner_statistics_calculator import (
    ScannerStatisticsCalculator,
)
from automated_security_helper.core.unified_metrics import (
    _populate_summary_stats_from_unified_metrics,
    get_unified_scanner_metrics,
)
from automated_security_helper.interactions.run_ash_scan import (
    ScanOptions,
    _gating_actionable_count,
)
from automated_security_helper.models.asharp_model import ScannerTargetStatusInfo
from automated_security_helper.utils.inner_run_outcome import record_reports_written
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import reports_model, sarif_for

pytestmark = pytest.mark.unit

WHERE = "additional_reports['semgrep']['converted']"
SCANNERS = ("bandit", "semgrep", "grype")


def dict_report(scanner, target, **counts):
    full = {"suppressed": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    full.update(counts)
    return {
        "scanner_name": scanner,
        "target_type": target,
        "status": "FAILED",
        "finding_count": sum(v for k, v in full.items() if k != "suppressed"),
        "severity_counts": full,
        "raw_results": {"severity_counts": dict(full)},
    }


ADDITIONAL_REPORTS = {
    "bandit": {"source": dict_report("bandit", "source", high=3, medium=1)},
    "semgrep": {
        "source": dict_report("semgrep", "source", critical=1, high=1),
        "converted": dict_report("semgrep", "converted", high=2, low=3),
    },
    "grype": {"source": dict_report("grype", "source", low=4)},
}


def counts_of(reports):
    model = reports_model(reports, sarif=sarif_for("bandit", ["error", "warning"]))
    return {
        name: ScannerStatisticsCalculator.extract_sarif_counts_for_scanner(model, name)
        for name in SCANNERS
    }


def control():
    return counts_of(copy.deepcopy(ADDITIONAL_REPORTS))


def assert_other_scanners_unchanged(expected, actual):
    """Every scanner but the one the case changes counts exactly as in the control."""
    assert {k: v for k, v in actual.items() if k != "semgrep"} == {
        k: v for k, v in expected.items() if k != "semgrep"
    }


def test_the_control_counts_every_report(capture):
    got = counts_of(copy.deepcopy(ADDITIONAL_REPORTS))
    # bandit has both kinds of result: its two SARIF results (an error and a
    # warning, so one critical and one medium) and its dict report (3 high and 1
    # medium). The two add: (suppressed, critical, high, medium, low, info).
    assert got["bandit"] == (0, 1, 3, 2, 0, 0)
    assert got["semgrep"] == (0, 1, 3, 0, 3, 0)
    assert got["grype"] == (0, 0, 0, 0, 4, 0)
    assert_no_ash_warning(capture)


def test_a_bucket_that_is_not_a_number_costs_only_itself(capture):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts/high", CANARY
    )
    got = counts_of(mutated)
    assert got["semgrep"] == (0, 1, 1, 0, 3, 0)
    assert_other_scanners_unchanged(control(), got)
    assert_ash_warning_naming(
        capture, WHERE, "'high'", "left out of the scanner's counts"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_severity_count_object_that_is_missing_adds_nothing_and_says_nothing(capture):
    mutated = without_member(ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts")
    model = reports_model(mutated)
    assert counts_of(mutated)["semgrep"] == (0, 1, 1, 0, 0, 0)
    assert ScannerStatisticsCalculator.dict_counts_unrecorded(model, "semgrep") is True
    assert_no_ash_warning(capture)


def test_a_severity_count_object_that_is_empty_text_is_named(capture):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts", ""
    )
    model = reports_model(mutated)
    assert counts_of(mutated)["semgrep"] == (0, 1, 1, 0, 0, 0)
    assert ScannerStatisticsCalculator.dict_counts_unrecorded(model, "semgrep") is True
    assert_ash_warning_naming(
        capture, WHERE, "not an object", "adds nothing to the scanner's counts"
    )


def test_a_bucket_name_that_is_not_a_severity_is_named(capture):
    mutated = with_member(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts", "HIGH", 2
    )
    got = counts_of(mutated)
    assert got["semgrep"] == control()["semgrep"]
    assert_ash_warning_naming(capture, WHERE, "'HIGH'", "not severities")


def test_a_negative_bucket_no_longer_cancels_the_scanners_other_reports(capture):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts/high", -3
    )
    got = counts_of(mutated)
    assert got["semgrep"] == (0, 1, 1, 0, 3, 0)
    assert_other_scanners_unchanged(control(), got)
    assert_ash_warning_naming(
        capture, WHERE, "'high'", "left out of the scanner's counts"
    )


def test_a_bucket_name_with_a_lone_surrogate_is_named_as_an_escape(capture):
    mutated = with_member(
        ADDITIONAL_REPORTS,
        "/semgrep/converted/severity_counts",
        "hi" + LONE_SURROGATE + "gh",
        2,
    )
    got = counts_of(mutated)
    assert got["semgrep"] == control()["semgrep"]
    assert_ash_warning_naming(capture, WHERE, "'hi" + chr(92) + "ud800gh'")
    assert all(LONE_SURROGATE not in text for text in ash_messages(capture))


def test_an_unknown_field_on_the_report_is_kept_and_silent(capture):
    mutated = with_member(
        ADDITIONAL_REPORTS, "/semgrep/converted", "extra_note", "kept"
    )
    assert counts_of(mutated) == control()
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(CANARY, id="a-text"),
        pytest.param(2.5, id="a-fraction"),
        pytest.param(None, id="a-null"),
        pytest.param({"pid": CANARY}, id="a-mapping"),
        pytest.param(-3, id="a-negative"),
        # Read as -3 and left out as negative, or not read as a number and left
        # out: the bucket is left out and named either way.
        pytest.param("-3", id="a-negative-text"),
        # pydantic's conversion table: a float read as an int must be exact, and
        # "raises error for nan, inf".
        pytest.param(float("inf"), id="an-infinity"),
        pytest.param(float("nan"), id="a-nan"),
    ],
)
def test_an_unreadable_bucket_costs_only_its_own_count(capture, value):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts/high", value
    )
    got = counts_of(mutated)
    assert got["semgrep"] == (0, 1, 1, 0, 3, 0)
    assert got["bandit"] == control()["bandit"]
    assert got["grype"] == control()["grype"]
    assert_ash_warning_naming(capture, WHERE, "'high'")
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    ("value", "expected_high"),
    [
        pytest.param("2", 3, id="a-numeric-text"),
        # pydantic's conversion table, for a str read as an int: "Leading and
        # trailing whitespace, underscores and a zero fractional part ... are
        # allowed". The semgrep source report adds 1 to each expected count.
        pytest.param(" 2 ", 3, id="a-padded-numeric-text"),
        pytest.param("1_000", 1001, id="an-underscored-numeric-text"),
        pytest.param(2.0, 3, id="a-whole-float"),
        pytest.param(10**30, 1 + 10**30, id="a-huge-count"),
    ],
)
def test_a_bucket_read_before_is_read_the_same(capture, value, expected_high):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts/high", value
    )
    assert counts_of(mutated)["semgrep"][2] == expected_high
    assert_no_ash_warning(capture)


def _failed_status(converted_counts):
    source = dict_report("semgrep", "source", low=1)
    source["scanner_severity_threshold"] = "MEDIUM"
    converted = dict_report("semgrep", "converted", low=1)
    converted["scanner_severity_threshold"] = "MEDIUM"
    converted["severity_counts"].update(converted_counts)
    model = reports_model({"semgrep": {"source": source, "converted": converted}})
    model.ash_config.global_settings.severity_threshold = "MEDIUM"
    model.scanner_results = {
        "semgrep": ScannerTargetStatusInfo(status=ScannerStatus.FAILED)
    }
    (metrics,) = [
        m for m in get_unified_scanner_metrics(model) if m.scanner_name == "semgrep"
    ]
    return metrics.status


def test_a_readable_count_lets_the_documented_stale_failed_read_stand(capture):
    assert _failed_status({}) == "PASSED"


def test_a_count_the_calculator_leaves_out_keeps_the_recorded_failed_row(capture):
    assert _failed_status({"high": -2}) == "FAILED"
    assert_ash_warning_naming(capture, "'high'", "left out of the scanner's counts")


@pytest.mark.parametrize(
    ("value", "expected_high"),
    [
        pytest.param(True, 2, id="a-true-boolean"),
        pytest.param(False, 1, id="a-false-boolean"),
    ],
)
def test_a_boolean_bucket_is_counted_as_it_always_was_and_named(
    capture, value, expected_high
):
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts/high", value
    )
    got = counts_of(mutated)
    assert got["semgrep"] == (0, 1, expected_high, 0, 3, 0)
    assert_other_scanners_unchanged(control(), got)
    assert ScannerStatisticsCalculator.dict_counts_unrecorded(
        reports_model(mutated), "semgrep"
    )
    assert_ash_warning_naming(capture, WHERE, "'high'", "are booleans")
    assert_not_echoed(ash_messages(capture))


def _a_scanner_whose_only_count_is_a_boolean():
    report = dict_report("semgrep", "source", high=True)
    report["scanner_severity_threshold"] = "MEDIUM"
    model = reports_model({"semgrep": {"source": report}})
    model.ash_config.global_settings.severity_threshold = "MEDIUM"
    model.scanner_results = {
        "semgrep": ScannerTargetStatusInfo(status=ScannerStatus.FAILED)
    }
    return model


def test_a_scanner_whose_only_count_is_a_boolean_still_has_a_finding(capture):
    model = _a_scanner_whose_only_count_is_a_boolean()
    metrics = get_unified_scanner_metrics(model)
    (semgrep,) = [m for m in metrics if m.scanner_name == "semgrep"]
    assert (semgrep.high, semgrep.total, semgrep.actionable) == (1, 1, 1)
    assert semgrep.status == "FAILED"
    _populate_summary_stats_from_unified_metrics(model, metrics)
    stats = model.metadata.summary_stats
    assert (stats.high, stats.total, stats.actionable) == (1, 1, 1)
    assert_ash_warning_naming(capture, "'high'", "are booleans")


@pytest.mark.parametrize(
    "baseline_with_report", [True, False], ids=["baseline-with-report", "no-report"]
)
def test_a_scanner_whose_only_count_is_a_boolean_still_fails_the_exit_count(
    tmp_path, capture, baseline_with_report
):
    model = _a_scanner_whose_only_count_is_a_boolean()
    model.sarif = sarif_for("bandit", [])
    if baseline_with_report:
        setattr(model.metadata, "baseline", {"sha256": "x", "matched": 0})
        report = tmp_path / "out" / "reports" / "ash.sarif"
        report.parent.mkdir(parents=True)
        report.write_text(
            json.dumps(model.sarif.model_dump(by_alias=True, exclude_none=True))
        )
        record_reports_written(model, [("ash.sarif", "sarif")])
    # Without a baseline a dict-result finding never qualifies under a minimum
    # severity above "none" (an existing limit of the exit count), so the
    # fallback count is measured with no minimum.
    opts = ScanOptions(
        source_dir=tmp_path,
        output_dir=tmp_path / "out",
        min_severity="low" if baseline_with_report else "none",
    )
    assert _gating_actionable_count(model, opts, baseline_with_report) == 1


def _a_report_whose_counts_are(counts):
    """The model of ADDITIONAL_REPORTS whose converted semgrep report records
    *counts* as its severity counts."""
    mutated = with_value_at(
        ADDITIONAL_REPORTS, "/semgrep/converted/severity_counts", counts
    )
    return reports_model(mutated)


@pytest.mark.parametrize(
    "counts, expected",
    [
        # A summary key (`total`, `actionable`) is no bucket and adds nothing to
        # the counts, but a count it declares that cannot be read is not one the
        # report recorded: an object whose only count is such a key says nothing
        # the gate can be judged on, so a recorded failure must stand over it.
        pytest.param({"total": "n/a"}, True, id="a-total-alone"),
        pytest.param({"actionable": "n/a"}, True, id="an-actionable-count-alone"),
        pytest.param(
            {"critical": 1, "high": 1, "total": "n/a"},
            True,
            id="a-total-beside-buckets",
        ),
        # Controls: a summary key that reads as a count, as a bucket's value does
        # ("2" reads as 2), and buckets with no summary key, stay recorded.
        pytest.param(
            {"critical": 1, "high": 1, "total": 2, "actionable": "2"},
            False,
            id="readable-summary-keys-beside-buckets",
        ),
        pytest.param({"critical": 1, "high": 1}, False, id="buckets-alone"),
    ],
)
def test_a_summary_key_that_cannot_be_read_leaves_the_counts_unrecorded(
    capture, counts, expected
):
    model = _a_report_whose_counts_are(counts)

    unrecorded = ScannerStatisticsCalculator.dict_counts_unrecorded(model, "semgrep")

    assert unrecorded is expected
