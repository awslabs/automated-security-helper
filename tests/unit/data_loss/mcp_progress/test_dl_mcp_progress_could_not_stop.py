"""A stop record that is not a reason is named, and it fails the run.

A scanner whose tool ASH could not stop records a reason on its report, and that
record fails the run. A record in a shape that is no reason (a boolean, a number,
a mapping, a list) comes from a merged or hand-written results file. It fails the
run too, with a row that names the kind of record and never its value, while the
other scanners' valid records still make their rows. Empty text is named and adds
no row. Every report of a scanner is read, so a record that is no reason is named
whatever its place among the reports.
"""

import copy

import pytest

from automated_security_helper.utils.scan_completeness import (
    scan_incompleteness,
    scanners_that_could_not_stop,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import reports_model

pytestmark = pytest.mark.unit

WHERE = "additional_reports['semgrep']['source']"
WHERE_OTHER = "additional_reports['semgrep']['container']"


def stop_report(scanner, pid):
    return {
        "scanner_name": scanner,
        "target_type": "source",
        "status": "ERROR",
        "could_not_stop": (
            f"the tool (process {pid}) could not be stopped and may still be running"
        ),
    }


STOP_REPORTS = {
    "bandit": {"source": stop_report("bandit", 4241)},
    "semgrep": {"source": stop_report("semgrep", 4242)},
    "grype": {"source": stop_report("grype", 4243)},
}

CONTROL_ROWS = [
    (name, reports["source"]["could_not_stop"])
    for name, reports in STOP_REPORTS.items()
]
SIBLING_ROWS = [CONTROL_ROWS[0], CONTROL_ROWS[2]]
VALID_REASON = CONTROL_ROWS[1][1]


def kind_reason(*kinds):
    """The reason a row carries when no record of its scanner is text."""
    return f"a stop record that is not a reason (found {', '.join(sorted(kinds))})"


def rows_of(reports):
    return scanners_that_could_not_stop(reports_model(copy.deepcopy(reports)))


def semgrep_reports(*pairs):
    """semgrep's reports in the order given, each with the record paired with it."""
    return {
        "semgrep": {
            target: {**stop_report("semgrep", 4242), "could_not_stop": record}
            for target, record in pairs
        }
    }


def test_the_control_gives_a_row_to_every_scanner(capture):
    assert rows_of(STOP_REPORTS) == CONTROL_ROWS
    result = scan_incompleteness(reports_model(copy.deepcopy(STOP_REPORTS)), gate=False)
    assert list(result.could_not_stop) == CONTROL_ROWS
    assert bool(result) is True
    assert_no_ash_warning(capture)


def test_one_valid_record_alone_still_fails_the_run(capture):
    only = {"semgrep": {"source": stop_report("semgrep", 4242)}}
    result = scan_incompleteness(reports_model(only), gate=False)
    assert list(result.could_not_stop) == [("semgrep", VALID_REASON)]
    assert bool(result) is True
    assert_no_ash_warning(capture)


def test_the_same_report_without_its_record_is_falsy_and_has_no_row(capture):
    only = {"semgrep": {"source": stop_report("semgrep", 4242)}}
    bare = without_member(only, "/semgrep/source/could_not_stop")
    result = scan_incompleteness(reports_model(bare), gate=False)
    assert list(result.could_not_stop) == []
    assert bool(result) is False
    assert_no_ash_warning(capture)


def test_a_record_that_is_a_boolean_gives_the_scanner_a_row_and_is_named(capture):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", True)
    rows = rows_of(mutated)
    assert rows == [CONTROL_ROWS[0], ("semgrep", kind_reason("bool")), CONTROL_ROWS[2]]
    assert [record.getMessage() for record in ash_warnings(capture)] == [
        (
            f"The could_not_stop record of {WHERE} is not a reason "
            "(found bool); it fails the run"
        )
    ]


def test_a_record_that_is_missing_is_the_shape_of_a_run_that_stopped(capture):
    mutated = without_member(STOP_REPORTS, "/semgrep/source/could_not_stop")
    assert rows_of(mutated) == SIBLING_ROWS
    assert_no_ash_warning(capture)


def test_a_record_that_is_empty_text_is_named_and_adds_no_row(capture):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", "")
    assert rows_of(mutated) == SIBLING_ROWS
    assert_ash_warning_naming(
        capture,
        WHERE,
        "could_not_stop",
        "found empty text",
        "does not by itself fail the run",
    )


def test_a_record_that_is_empty_text_alone_does_not_fail_the_run(capture):
    only = semgrep_reports(("source", ""))
    result = scan_incompleteness(reports_model(only), gate=False)
    assert list(result.could_not_stop) == []
    assert bool(result) is False
    assert_ash_warning_naming(capture, WHERE, "found empty text")


def test_a_very_long_reason_is_kept_as_written(capture):
    reason = "x" * (1 << 20)
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", reason)
    assert rows_of(mutated) == [CONTROL_ROWS[0], ("semgrep", reason), CONTROL_ROWS[2]]
    assert_no_ash_warning(capture)


def test_a_reason_with_a_lone_surrogate_is_returned_as_written(capture):
    reason = "process 4242" + LONE_SURROGATE
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", reason)
    assert rows_of(mutated)[1] == ("semgrep", reason)
    assert_no_ash_warning(capture)


def test_an_unknown_field_on_the_report_is_kept_and_silent(capture):
    mutated = with_member(
        STOP_REPORTS, "/semgrep/source", "could_not_stop_note", "kept"
    )
    assert rows_of(mutated) == CONTROL_ROWS
    assert_no_ash_warning(capture)


NOT_A_REASON = [
    pytest.param(True, "bool", id="a-boolean"),
    pytest.param(4242, "int", id="a-number"),
    pytest.param({"pid": CANARY}, "dict", id="a-mapping"),
    pytest.param([CANARY], "list", id="a-list"),
]


@pytest.mark.parametrize(("value", "kind"), NOT_A_REASON)
def test_a_stop_record_that_is_not_a_reason_gives_the_scanner_a_row_and_is_named(
    capture, value, kind
):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", value)
    rows = rows_of(mutated)
    assert rows == [CONTROL_ROWS[0], ("semgrep", kind_reason(kind)), CONTROL_ROWS[2]]
    assert_ash_warning_naming(capture, WHERE, f"found {kind}", "it fails the run")
    assert_not_echoed(ash_messages(capture) + [reason for _name, reason in rows])


def test_a_record_that_is_explicitly_unset_adds_no_row_and_no_line(capture):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", None)
    assert rows_of(mutated) == SIBLING_ROWS
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("pointer", "value", "needles"),
    [
        pytest.param(
            "/semgrep",
            CANARY,
            (
                "additional_reports['semgrep']",
                "not an object",
                "stop check cannot read it",
            ),
            id="reports-not-an-object",
        ),
        pytest.param(
            "/semgrep/source",
            [CANARY],
            (WHERE, "not an object"),
            id="report-not-an-object",
        ),
    ],
)
def test_a_report_shape_the_stop_check_cannot_read_is_named(
    capture, pointer, value, needles
):
    mutated = with_value_at(STOP_REPORTS, pointer, value)
    assert rows_of(mutated) == SIBLING_ROWS
    assert_ash_warning_naming(capture, *needles)
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(("value", "kind"), NOT_A_REASON)
def test_a_stop_record_that_is_not_a_reason_fails_the_run(capture, value, kind):
    model = reports_model(semgrep_reports(("source", value)))
    result = scan_incompleteness(model, gate=False)
    assert list(result.could_not_stop) == [("semgrep", kind_reason(kind))]
    assert bool(result) is True
    assert result.to_payload()["could_not_stop"] == [
        {"scanner": "semgrep", "reason": kind_reason(kind)}
    ]
    assert_not_echoed(
        ash_messages(capture) + [reason for _name, reason in result.could_not_stop]
    )


@pytest.mark.parametrize(
    "pairs",
    [
        pytest.param(
            [("source", VALID_REASON), ("container", True)],
            id="the-valid-record-first",
        ),
        pytest.param(
            [("container", True), ("source", VALID_REASON)],
            id="the-bad-record-first",
        ),
    ],
)
def test_a_bad_record_is_named_whatever_its_place_among_the_reports(capture, pairs):
    assert rows_of(semgrep_reports(*pairs)) == [("semgrep", VALID_REASON)]
    assert_ash_warning_naming(capture, WHERE_OTHER, "found bool", "it fails the run")
    assert len(ash_warnings(capture)) == 1
    assert not any(
        "does not fail the run" in text for text in captured_messages(capture)
    )


@pytest.mark.parametrize(
    "records",
    [
        pytest.param((True, 4242), id="a-boolean-then-a-number"),
        pytest.param((4242, True), id="a-number-then-a-boolean"),
    ],
)
def test_two_records_that_are_no_reason_give_one_row_in_either_order(capture, records):
    pairs = [("source", records[0]), ("container", records[1])]
    assert rows_of(semgrep_reports(*pairs)) == [("semgrep", kind_reason("bool", "int"))]
    assert_ash_warning_naming(
        capture, WHERE, f"found {type(records[0]).__name__}", "it fails the run"
    )
    assert_ash_warning_naming(
        capture, WHERE_OTHER, f"found {type(records[1]).__name__}", "it fails the run"
    )
    assert len(ash_warnings(capture)) == 2


def test_an_empty_record_after_a_valid_one_is_named_and_the_row_stays(capture):
    pairs = [("source", VALID_REASON), ("container", "")]
    assert rows_of(semgrep_reports(*pairs)) == [("semgrep", VALID_REASON)]
    assert_ash_warning_naming(
        capture,
        WHERE_OTHER,
        "found empty text",
        "does not by itself fail the run",
    )
    assert not any(
        "does not fail the run" in text for text in captured_messages(capture)
    )
