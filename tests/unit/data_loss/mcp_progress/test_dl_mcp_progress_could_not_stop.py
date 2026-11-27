"""A stop record that is not a reason is named, and the valid ones still count.

A scanner whose tool ASH could not stop records a reason on its report, and that
record fails the run. A record in a shape that is no reason (a boolean, a number,
a mapping, empty text) comes from a merged or hand-written results file. It must
be said, and the other scanners' valid records must still make their rows.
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
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import reports_model

pytestmark = pytest.mark.unit

WHERE = "additional_reports['semgrep']['source']"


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


def rows_of(reports):
    return scanners_that_could_not_stop(reports_model(copy.deepcopy(reports)))


def test_the_control_gives_a_row_to_every_scanner(capture):
    assert rows_of(STOP_REPORTS) == CONTROL_ROWS
    result = scan_incompleteness(reports_model(copy.deepcopy(STOP_REPORTS)), gate=False)
    assert list(result.could_not_stop) == CONTROL_ROWS
    assert bool(result) is True
    assert_no_ash_warning(capture)


def test_one_valid_record_alone_still_fails_the_run(capture):
    only = {"semgrep": {"source": stop_report("semgrep", 4242)}}
    result = scan_incompleteness(reports_model(only), gate=False)
    assert bool(result) is True
    assert_no_ash_warning(capture)


def test_a_record_that_is_a_boolean_is_named(capture):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", True)
    rows = rows_of(mutated)
    assert_siblings_survive(CONTROL_ROWS, rows, bad_index=1, key=lambda row: row[0])
    assert rows == SIBLING_ROWS
    assert_ash_warning_naming(
        capture,
        WHERE,
        "could_not_stop",
        "is not a reason",
        "found bool",
        "does not fail the run",
    )


def test_a_record_that_is_missing_is_the_shape_of_a_run_that_stopped(capture):
    mutated = without_member(STOP_REPORTS, "/semgrep/source/could_not_stop")
    assert rows_of(mutated) == SIBLING_ROWS
    assert_no_ash_warning(capture)


def test_a_record_that_is_empty_text_is_named(capture):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", "")
    assert rows_of(mutated) == SIBLING_ROWS
    assert_ash_warning_naming(capture, WHERE, "could_not_stop", "found empty text")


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


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        pytest.param(True, "found bool", id="a-boolean"),
        pytest.param(4242, "found int", id="a-number"),
        pytest.param({"pid": CANARY}, "found dict", id="a-mapping"),
        pytest.param([CANARY], "found list", id="a-list"),
    ],
)
def test_a_stop_record_that_is_not_a_reason_is_named(capture, value, kind):
    mutated = with_value_at(STOP_REPORTS, "/semgrep/source/could_not_stop", value)
    assert rows_of(mutated) == SIBLING_ROWS
    assert_ash_warning_naming(capture, WHERE, kind)
    assert_not_echoed(ash_messages(capture))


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


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="not decided: whether a stop record that is not a reason fails the run",
)
def test_a_stop_record_that_is_not_a_reason_fails_the_run():
    model = reports_model(
        {
            "semgrep": {
                "source": {**stop_report("semgrep", 4242), "could_not_stop": True}
            }
        }
    )
    result = scan_incompleteness(model, gate=False)
    assert [name for name, _reason in result.could_not_stop] == ["semgrep"]
    assert bool(result) is True
