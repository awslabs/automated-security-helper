"""The count the exit code is derived from, when the written SARIF report is out of spec.

The model counts ONE actionable finding, a HIGH one that sits in its own SARIF.
The report this run wrote holds THREE error-level results, so a count of 3 shows
the report was read and a count of 1 shows the model's count stood.

The count is never lower than it was before the report's elements were named:

* a result that is not an object is read as a result with no level, as it
  always was, and is named;
* a result whose suppression cannot be read counts as one finding, judged at
  its own severity where that can be read and at MEDIUM where it cannot, and the
  count is never below the model's;
* a `results` that is not a list (a non-empty object, a non-empty string, a
  boolean or a number) cannot be walked as results: it counts as one finding
  too, and --min-severity is still answered by the model's own results when the
  report has no counted result at or above it; a null, an empty object and an
  empty string state nothing: each is named and never lowers the count, but
  adds no finding;
* a report that cannot be read as a whole keeps the model's count, and says why;
* a key the report writes twice is read as its last copy, as it always was, is
  named, and the count is never below the scan's own.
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

pytestmark = pytest.mark.unit


def _finding(index: int, severity: str = "HIGH", level: str = "error") -> dict:
    return {
        "ruleId": f"BANDIT-{index}",
        "level": level,
        "message": {"text": f"finding {index}"},
        "properties": {"scanner_name": "bandit", "issue_severity": severity},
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


def _setup(
    tmp_path,
    monkeypatch,
    report,
    *,
    model_has_a_finding=True,
    model_severity="HIGH",
    model_actionable=1,
):
    """A model that counts one actionable finding, and the report written by
    this run (*report*: a document, text or bytes).

    With *model_has_a_finding* the model's own SARIF holds that finding (a HIGH
    one, or a LOW one with *model_severity* "LOW"), so the --min-severity check
    over the model's results keeps the count it is handed when the finding is
    at or above the minimum. Without it the model's SARIF is the default empty
    run, and that check zeroes any count that stands as the model's."""
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.core.unified_metrics import ScannerMetrics
    from automated_security_helper.models.asharp_model import (
        AshAggregatedResults,
        ScannerStatusInfo,
    )
    from automated_security_helper.schemas.sarif_schema_model import (
        Result,
        Run,
        SarifReport,
        Tool,
        ToolComponent,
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
    if model_has_a_finding:
        results.sarif = SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(driver=ToolComponent(name="ASH", version="1.0")),
                    results=[
                        Result.model_validate(
                            _finding(
                                0,
                                model_severity,
                                "error" if model_severity == "HIGH" else "note",
                            )
                        )
                    ],
                )
            ],
        )
    results.scanner_results["bandit"] = ScannerStatusInfo()
    record_reports_written(results, [("ash.sarif", "sarif")])
    metric = ScannerMetrics(
        scanner_name="bandit",
        status="FAILED" if model_actionable else "PASSED",
        actionable=model_actionable,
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


def _count(tmp_path, results, min_severity="low"):
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        min_severity=min_severity,
    )
    return ras._gating_actionable_count(results, opts, True)


def test_a_valid_report_is_counted_in_full_with_no_warning(
    tmp_path, monkeypatch, capture
):
    results, _ = _setup(tmp_path, monkeypatch, _report_document())

    assert _count(tmp_path, results) == 3
    assert_no_ash_warning(capture)


def test_the_model_holding_its_finding_is_what_keeps_the_models_count(
    tmp_path, monkeypatch
):
    """Control for the rows below that expect the model's count of 1: the count
    the model's own results keep is 1, and the same count is zeroed when the
    model's SARIF holds no finding. A row that expects 1 therefore shows the
    model's count stood, and a row that expects 0 shows it was zeroed."""
    results, _ = _setup(tmp_path, monkeypatch, "not json")
    assert _count(tmp_path, results) == 1

    results, _ = _setup(
        tmp_path / "empty", monkeypatch, "not json", model_has_a_finding=False
    )
    assert _count(tmp_path / "empty", results) == 0


# (mutation of the report, the elements the warning names, the count).
# The first three read a malformed element as before (a result that is not an
# object still counts, as a result with no level); the others cannot be judged.
ELEMENT_ROWS = {
    # Two HIGH results and one that reads as a MEDIUM one: 3, as it always was.
    "result-not-an-object": (
        lambda doc: with_value_at(doc, "/runs/0/results/1", "not a result " + CANARY),
        "runs[0].results[1]",
        3,
    ),
    # A result no scanner could read: it counts as one finding. 3, where the
    # model's count alone is 1.
    "result-that-cannot-be-judged": (
        lambda doc: with_member(doc, "/runs/0/results/1", "suppressions", 7),
        "runs[0].results[1]",
        3,
    ),
    # A run that is no object cannot be read; it counts as one finding and the
    # count is not below the model's.
    "run-not-an-object": (
        lambda doc: with_value_at(doc, "/runs/0", "not a run " + CANARY),
        "runs[0]",
        1,
    ),
    # A `results` that is not a list cannot be walked as results, whatever it
    # is: the count never falls below the model's (1), where an object or a
    # string read as holding nothing counted 0. A null, an empty object and an
    # empty string state nothing, so each adds no finding of its own (see the
    # clean-scan rows below); the other values each count as one finding.
    "results-a-number": (
        lambda doc: with_value_at(doc, "/runs/0/results", 7),
        "runs[0].results",
        1,
    ),
    "results-an-empty-object": (
        lambda doc: with_value_at(doc, "/runs/0/results", {}),
        "runs[0].results",
        1,
    ),
    "results-an-empty-string": (
        lambda doc: with_value_at(doc, "/runs/0/results", ""),
        "runs[0].results",
        1,
    ),
    "results-a-string": (
        lambda doc: with_value_at(doc, "/runs/0/results", "findings " + CANARY),
        "runs[0].results",
        1,
    ),
    "results-true": (
        lambda doc: with_value_at(doc, "/runs/0/results", True),
        "runs[0].results",
        1,
    ),
    "results-null": (
        lambda doc: with_value_at(doc, "/runs/0/results", None),
        "runs[0].results",
        1,
    ),
}


@pytest.mark.parametrize(
    "mutate, locator, expected", list(ELEMENT_ROWS.values()), ids=list(ELEMENT_ROWS)
)
def test_an_element_that_is_not_a_valid_result_is_named_and_still_counted(
    tmp_path, monkeypatch, capture, mutate, locator, expected
):
    results, _ = _setup(tmp_path, monkeypatch, mutate(_report_document()))

    assert _count(tmp_path, results) == expected
    assert_ash_warning_naming(capture, "ash.sarif", locator)
    assert_not_echoed(ash_messages(capture))


# With the model's own SARIF empty, the model's count is zeroed by the
# --min-severity check, so a count that is still above 0 shows the report's
# elements were counted and not set aside. A null, an empty object and an empty
# string state nothing and add no finding, so they are not here (see the
# clean-scan rows below).
@pytest.mark.parametrize(
    "mutate, locator, expected",
    [
        ELEMENT_ROWS["result-not-an-object"],
        ELEMENT_ROWS["result-that-cannot-be-judged"],
        ELEMENT_ROWS["run-not-an-object"],
        ELEMENT_ROWS["results-a-number"],
        ELEMENT_ROWS["results-a-string"],
        ELEMENT_ROWS["results-true"],
    ],
    ids=[
        "result-not-an-object",
        "result-that-cannot-be-judged",
        "run-not-an-object",
        "results-a-number",
        "results-a-string",
        "results-true",
    ],
)
def test_a_bad_element_never_lets_the_count_fall_to_zero_when_the_report_has_findings(
    tmp_path, monkeypatch, capture, mutate, locator, expected
):
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        mutate(_report_document()),
        model_has_a_finding=False,
    )

    count = _count(tmp_path, results)

    assert count == expected
    assert count > 0, "the gate passed over a report that holds actionable findings"
    assert_ash_warning_naming(capture, "ash.sarif", locator)


def test_a_results_member_that_is_absent_reads_as_an_empty_list(
    tmp_path, monkeypatch, capture
):
    """A run with no `results` holds no results: the report is read, it counts
    none, and nothing is named, as a run whose `results` is `[]`."""
    results, _ = _setup(
        tmp_path, monkeypatch, without_member(_report_document(), "/runs/0/results")
    )

    assert _count(tmp_path, results) == 0
    assert_no_ash_warning(capture)


def test_a_null_results_adds_no_finding_to_a_scan_the_model_counts_as_clean(
    tmp_path, monkeypatch, capture
):
    """A null `results` is named, and the count is never below the model's, but
    it is no finding: a scan whose own count is 0 stays at 0, where the null was
    counted as one finding and a clean scan exited as if it had one."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        with_value_at(_report_document(), "/runs/0/results", None),
        model_has_a_finding=False,
        model_actionable=0,
    )

    assert _count(tmp_path, results) == 0
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results")


def test_the_warning_for_a_null_results_says_it_holds_none(
    tmp_path, monkeypatch, capture
):
    """The warning says what each kind of element counts as, and a null
    `results` counts as none: the scan the model counts as clean stays at 0, and
    the line that names the field does not say a finding was counted for it."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        with_value_at(_report_document(), "/runs/0/results", None),
        model_has_a_finding=False,
        model_actionable=0,
    )

    assert _count(tmp_path, results) == 0
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results", "holds none")


@pytest.mark.parametrize(
    "empty",
    [{}, ""],
    ids=["an-empty-object", "an-empty-string"],
)
def test_an_empty_results_object_or_string_adds_no_finding_to_a_scan_the_model_counts_as_clean(
    tmp_path, monkeypatch, capture, empty
):
    """An empty object and an empty string state nothing, as a null does: each
    is named, and the count is never below the model's, but neither is a
    finding. A scan whose own count is 0 stays at 0, where each was counted as
    one finding and a clean scan exited as if it had one."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        with_value_at(_report_document(), "/runs/0/results", empty),
        model_has_a_finding=False,
        model_actionable=0,
    )

    assert _count(tmp_path, results) == 0
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results")


@pytest.mark.parametrize(
    "bad_results", [{}, "", "findings", True, 7, None], ids=lambda v: repr(v)
)
@pytest.mark.parametrize(
    "model_severity, min_severity, expected",
    [
        # The model's own only finding is LOW and the minimum is high: the
        # minimum still applies, so the unreadable `results` does not make the
        # run exit on a finding the minimum sets aside.
        ("LOW", "high", 0),
        # The model's own finding is HIGH: it meets the minimum and the count
        # is the model's, which the unreadable `results` never lowers.
        ("HIGH", "high", 1),
    ],
    ids=["model-low-minimum-high", "model-high-minimum-high"],
)
def test_an_unreadable_results_still_meets_the_minimum_severity(
    tmp_path, monkeypatch, bad_results, model_severity, min_severity, expected
):
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        with_value_at(_report_document(), "/runs/0/results", bad_results),
        model_severity=model_severity,
    )

    assert _count(tmp_path, results, min_severity) == expected


def _one_result_with_an_unreadable_suppression(
    severity: str, level: str = "error"
) -> dict:
    """A report holding ONE result that states *severity* and writes a
    `suppressions` that is the number 7, where a list is written. Whether the
    result is suppressed cannot be read; its own severity can."""
    document = _report_document()
    document["runs"][0]["results"] = [_finding(0, severity, level)]
    return with_member(document, "/runs/0/results/0", "suppressions", 7)


@pytest.mark.parametrize(
    "severity, min_severity",
    [("CRITICAL", "high"), ("CRITICAL", "critical"), ("HIGH", "high")],
    ids=["critical-at-high", "critical-at-critical", "high-at-high"],
)
def test_a_result_whose_suppression_cannot_be_read_is_judged_by_the_severity_it_states(
    tmp_path, monkeypatch, capture, severity, min_severity
):
    """The result states a severity at or above the minimum, and its scanner's
    threshold (LOW) fails it: only its suppression cannot be read. The model's
    own results hold nothing, so a count of 0 would show the result was read as
    a MEDIUM one, which a minimum of high or critical sets aside, and the scan
    would exit 0 over a finding the report holds."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression(severity),
        model_has_a_finding=False,
        model_actionable=0,
    )

    assert _count(tmp_path, results, min_severity) == 1
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results[0]")


@pytest.mark.parametrize(
    "severity, level, min_severity, expected",
    [
        # Its own severity reads LOW, below the minimum, and nothing else in the
        # report or the model qualifies: the minimum still applies.
        ("LOW", "note", "high", 0),
        # A minimum it meets, as it did before.
        ("CRITICAL", "error", "low", 1),
    ],
    ids=["low-note-at-high", "critical-at-low"],
)
def test_a_result_whose_suppression_cannot_be_read_keeps_the_count_it_had(
    tmp_path, monkeypatch, severity, level, min_severity, expected
):
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression(severity, level),
        model_has_a_finding=False,
        model_actionable=0,
    )

    assert _count(tmp_path, results, min_severity) == expected


@pytest.mark.parametrize(
    "severity, level, scanner_threshold",
    [
        # Its own severity reads LOW, below a minimum of medium.
        ("LOW", "note", None),
        # Its severity meets the minimum, but its scanner's threshold is
        # CRITICAL, which a HIGH result does not fail.
        ("HIGH", "error", "CRITICAL"),
    ],
    ids=["low-note-below-the-minimum", "high-under-a-critical-threshold"],
)
def test_a_result_whose_severity_can_be_read_is_not_read_at_medium_when_it_does_not_qualify(
    tmp_path, monkeypatch, capture, severity, level, scanner_threshold
):
    """Only the suppression cannot be read; the severity can, so the result is
    judged by it alone and is not read at MEDIUM, which a minimum of medium
    accepts. It counts as one finding and is named, but it does not qualify: its
    severity reads LOW, below the minimum, or its scanner's threshold lets a
    HIGH result through. The model's own results (none here) then answer the
    minimum, so the count is 0, where a count of 1 would show the result was
    read at MEDIUM."""
    from automated_security_helper.config.ash_config import AshConfig

    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression(severity, level),
        model_has_a_finding=False,
        model_actionable=0,
    )
    if scanner_threshold is not None:
        results.ash_config = AshConfig.model_validate(
            {
                "project_name": "gating",
                "global_settings": {"severity_threshold": scanner_threshold},
            }
        )

    assert _count(tmp_path, results, "medium") == 0
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results[0]")


def test_a_result_whose_severity_cannot_be_read_is_still_read_at_medium(
    tmp_path, monkeypatch, capture
):
    """Neither the suppression nor the severity of the result can be read, so it
    counts as one finding read at MEDIUM, which a minimum of medium accepts. The
    result states LOW on purpose: were its severity read, it would fall below the
    minimum and the count would be 0, so a count of 1 shows the severity could
    not be read and the reading at MEDIUM stood."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression("LOW", "note"),
        model_has_a_finding=False,
        model_actionable=0,
    )

    def cannot_read(result):
        raise TypeError("the severity cannot be read")

    monkeypatch.setattr(ras, "_resolve_result_severity", cannot_read)

    assert _count(tmp_path, results, "medium") == 1
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results[0]")


def test_a_result_whose_suppression_cannot_be_read_still_has_to_fail_its_scanners_threshold(
    tmp_path, monkeypatch
):
    """The result states HIGH, which meets a minimum of high, but its scanner's
    threshold is CRITICAL, which a HIGH result does not fail. It is not a
    qualifying result, so the model's own results (none) answer and the count is
    0, as for any result its scanner's threshold lets through."""
    from automated_security_helper.config.ash_config import AshConfig

    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression("HIGH"),
        model_has_a_finding=False,
        model_actionable=0,
    )
    results.ash_config = AshConfig.model_validate(
        {
            "project_name": "gating",
            "global_settings": {"severity_threshold": "CRITICAL"},
        }
    )

    assert _count(tmp_path, results, "high") == 0


def _a_lookup_that_cannot_read_a_threshold(results):
    """Stands in for ``_scanner_threshold_lookup``: the lookup it returns fails
    for every scanner, with an error the count does not name."""

    def threshold_for(scanner_name):
        raise RuntimeError("the threshold cannot be read")

    return threshold_for


@pytest.mark.parametrize(
    "min_severity", ["high", "low"], ids=["critical-at-high", "critical-at-low"]
)
def test_a_result_whose_threshold_cannot_be_read_is_still_counted_as_failing_it(
    tmp_path, monkeypatch, capture, min_severity
):
    """The result's suppression cannot be read, and the lookup of its scanner's
    threshold fails with an error the count does not name. The element is still
    named and counted as one finding, and a threshold that cannot be read counts
    as failing it, so a result that states CRITICAL meets a minimum of high on
    its own: the error does not hand the count back to the model's own results
    (none here), which would give 0. At a minimum of low the reading at MEDIUM
    accepts the element as well, so that row is a control."""
    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression("CRITICAL"),
        model_has_a_finding=False,
        model_actionable=0,
    )
    monkeypatch.setattr(
        ras, "_scanner_threshold_lookup", _a_lookup_that_cannot_read_a_threshold
    )

    assert _count(tmp_path, results, min_severity) == 1
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results[0]")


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


def _findings_with_the_canary() -> list:
    findings = _report_document()["runs"][0]["results"]
    findings[0]["message"]["text"] += " " + CANARY
    return findings


def test_a_key_the_report_writes_twice_counts_its_last_copy_and_is_named(
    tmp_path, monkeypatch, capture
):
    """JSON keeps the last copy of a key. The first copy of `results` is empty
    and the last holds the three findings: the count is the last copy's (3),
    which is more than the scan's own count (1)."""
    document = _report_document()
    text = json_text_with_repeated_member(
        with_value_at(document, "/runs/0/results", []),
        "/runs/0/results",
        _findings_with_the_canary(),
    )
    results, _ = _setup(tmp_path, monkeypatch, text)

    assert _count(tmp_path, results) == 3
    assert_ash_warning_naming(capture, "ash.sarif", "key 'results'")
    assert_not_echoed(ash_messages(capture))


def test_a_key_the_report_writes_twice_still_counts_its_last_copy_at_a_high_minimum(
    tmp_path, monkeypatch
):
    """The same report, read at a minimum of high: the last copy holds three HIGH
    results that meet it and fail their scanner's threshold, so the count is
    theirs (3), not the model's (1)."""
    text = json_text_with_repeated_member(
        with_value_at(_report_document(), "/runs/0/results", []),
        "/runs/0/results",
        _findings_with_the_canary(),
    )
    results, _ = _setup(tmp_path, monkeypatch, text)

    assert _count(tmp_path, results, "high") == 3


@pytest.mark.parametrize(
    "model_has_a_finding", [True, False], ids=["model", "empty-model"]
)
def test_a_repeated_key_whose_last_copy_is_empty_never_passes_over_the_first_copy(
    tmp_path, monkeypatch, capture, model_has_a_finding
):
    """The first copy of `results` holds the three findings and the last copy is
    empty. The last copy is what JSON keeps and counts 0, so the count must not
    fall below the scan's own (1), with the model holding its finding and with
    its own SARIF empty (where a count that stands as the model's is zeroed)."""
    first_copy = with_value_at(
        _report_document(), "/runs/0/results", _findings_with_the_canary()
    )
    text = json_text_with_repeated_member(first_copy, "/runs/0/results", [])
    results, _ = _setup(
        tmp_path, monkeypatch, text, model_has_a_finding=model_has_a_finding
    )

    assert _count(tmp_path, results) == 1
    assert_ash_warning_naming(capture, "ash.sarif", "key 'results'")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_runs_key_whose_last_copy_is_empty_never_passes_over_the_first(
    tmp_path, monkeypatch, capture
):
    text = json_text_with_repeated_member(_report_document(), "/runs", [])
    results, _ = _setup(tmp_path, monkeypatch, text, model_has_a_finding=False)

    assert _count(tmp_path, results) == 1
    assert_ash_warning_naming(capture, "ash.sarif", "key 'runs'")


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_link_at_the_report_name_is_not_read(tmp_path, monkeypatch):
    """The report at the link's target holds three findings and the model's
    count is one: a count of 1 shows the link was not opened. The exit code then
    refuses the run and names the link, so a report skipped at its own name is
    never silent."""
    results, sarif_file = _setup(tmp_path, monkeypatch, _report_document())
    real = sarif_file.with_name("earlier-run.sarif")
    sarif_file.rename(real)
    sarif_file.symlink_to(real.name)

    assert _count(tmp_path, results) == 1

    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        min_severity="low",
        fail_on_incomplete_scanners=False,
    )
    with pytest.raises(ras.ReportPathRefusedExit) as excinfo:
        ras._compute_exit_code(results, opts, report_sarif_written_this_run=True)

    assert excinfo.value.code not in (0, None)
    assert "is a symlink" in excinfo.value.reason
    assert sarif_file.as_posix() in excinfo.value.reason


def _a_lookup_that_raises(error):
    """Stands in for ``_scanner_threshold_lookup``: the lookup it returns fails
    for every scanner with *error*, which the per-result handler of the count
    does not name among the errors a malformed mapping raises."""

    def lookup(results):
        def threshold_for(scanner_name):
            raise error("the threshold cannot be read")

        return threshold_for

    return lookup


def _two_critical_results_the_first_with_an_unreadable_suppression() -> dict:
    """A report holding TWO results that state CRITICAL. The first writes a
    `suppressions` that is the number 7, where a list is written; the second is
    well formed."""
    document = _report_document()
    document["runs"][0]["results"] = [
        _finding(0, "CRITICAL"),
        _finding(1, "CRITICAL"),
    ]
    return with_member(document, "/runs/0/results/0", "suppressions", 7)


@pytest.mark.parametrize(
    "error", [RuntimeError, OSError], ids=["runtime-error", "os-error"]
)
def test_a_well_formed_result_whose_threshold_lookup_raises_never_lowers_the_count(
    tmp_path, monkeypatch, capture, error
):
    """Adding a valid finding never lowers the count.

    The model counts nothing and the minimum is high. A report holding only the
    result whose suppression cannot be read counts 1. Add a well-formed CRITICAL
    result, and let the lookup of its scanner's threshold fail with an error
    outside the four the per-result handler names: the error must not leave the
    walk of the results. Leaving it lands in the handler of the whole report,
    which gives the count back to the model's 0, below what the report held
    before the result was added. Each result is named, and each counts as one
    finding whose threshold cannot be read: 2."""
    alone, _ = _setup(
        tmp_path / "alone",
        monkeypatch,
        _one_result_with_an_unreadable_suppression("CRITICAL"),
        model_has_a_finding=False,
        model_actionable=0,
    )
    both, _ = _setup(
        tmp_path,
        monkeypatch,
        _two_critical_results_the_first_with_an_unreadable_suppression(),
        model_has_a_finding=False,
        model_actionable=0,
    )
    lookup = _a_lookup_that_raises(error)
    monkeypatch.setattr(ras, "_scanner_threshold_lookup", lookup)

    before = _count(tmp_path / "alone", alone, "high")
    after = _count(tmp_path, both, "high")

    assert before == 1
    assert after >= before, f"count fell from {before} to {after}"
    assert after == 2
    assert_ash_warning_naming(
        capture, "ash.sarif", "runs[0].results[0]", "runs[0].results[1]"
    )


def test_an_unreadable_suppression_does_not_count_a_result_its_threshold_excludes(
    tmp_path, monkeypatch, capture
):
    """The result states HIGH, its scanner's threshold is CRITICAL (which a HIGH
    result does not fail) and only its suppression cannot be read. Whether that
    suppression was meant to hide the result or not, it is not actionable: the
    result whose suppression is read is set aside at the threshold, and so is
    this one. It is named, and it adds no finding. With no minimum severity
    nothing else answers for the count, so a count of 1 shows the result was
    counted before its own scanner's threshold was read."""
    from automated_security_helper.config.ash_config import AshConfig

    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression("HIGH"),
        model_has_a_finding=False,
        model_actionable=0,
    )
    results.ash_config = AshConfig.model_validate(
        {
            "project_name": "gating",
            "global_settings": {"severity_threshold": "CRITICAL"},
        }
    )

    assert _count(tmp_path, results, "none") == 0
    assert_ash_warning_naming(capture, "ash.sarif", "runs[0].results[0]")


@pytest.mark.parametrize(
    "scanner_threshold, lookup_fails",
    [
        # The lookup of the scanner's threshold fails, where a readable CRITICAL
        # threshold would set the HIGH result aside (the cell above): a threshold
        # that cannot be read counts as failing it, so the result is counted.
        pytest.param("CRITICAL", True, id="threshold-cannot-be-read"),
        # The threshold is read and the result fails it (LOW): counted.
        pytest.param("LOW", False, id="threshold-fails-it"),
    ],
)
def test_an_unreadable_suppression_still_counts_a_result_its_threshold_keeps(
    tmp_path, monkeypatch, scanner_threshold, lookup_fails
):
    """Control for the cell above: only a threshold that is read and does not
    fail the result sets it aside. One that cannot be read, and one that the
    result fails, leave it counted: 1, with no minimum severity."""
    from automated_security_helper.config.ash_config import AshConfig

    results, _ = _setup(
        tmp_path,
        monkeypatch,
        _one_result_with_an_unreadable_suppression("HIGH"),
        model_has_a_finding=False,
        model_actionable=0,
    )
    results.ash_config = AshConfig.model_validate(
        {
            "project_name": "gating",
            "global_settings": {"severity_threshold": scanner_threshold},
        }
    )
    if lookup_fails:
        monkeypatch.setattr(
            ras, "_scanner_threshold_lookup", _a_lookup_that_raises(RuntimeError)
        )

    assert _count(tmp_path, results, "none") == 1
