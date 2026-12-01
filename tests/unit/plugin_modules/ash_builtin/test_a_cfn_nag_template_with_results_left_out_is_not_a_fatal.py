"""A cfn-nag template whose results ASH left out was evaluated, so it is not a FATAL.

cfn_nag exits with its count of failing violations. The one failing violation that
renders no SARIF result is FATAL, which cfn_nag makes up when cfn-model cannot parse a
template, so a non-zero exit beside a report with no result was read as a template no
rule was evaluated against. The template was refused with the FATAL text (a Ruby build
whose Psych conflicts with cfn-nag's pin, and a hint to rebuild Ruby or run ASH with
``--mode container``) and the repairs noted while its report was read were forgotten,
the note that ASH left a result out among them.

The count was taken from the report after the ingest. The ingest leaves out a result it
cannot repair, so a template with one failing violation whose one result was out of spec
had no result left in the report, and read as a FATAL. The reader was sent after a Ruby
build that was fine, the command the message suggests showed an ordinary violation, and
the note about the result ASH left out went with the rollback. The count that decides is
cfn_nag's own: the results in the document it printed. A template whose document holds a
result was evaluated, whatever the ingest kept of it, and what was left out is graded as
the executor grades it for every other scanner: ``ERROR`` with ``output_left_out`` when
what remains is clean, ``FAILED`` when it is not.

The cases drive :class:`CfnNagScanner` through the scan phase's executor with the tool's
subprocess call replaced, as the cases in
test_a_cfn_nag_report_with_no_run_is_an_unevaluated_template.py do. What they pin:

* a failing exit status beside a document whose every result was left out is ``ERROR``
  with ``output_left_out`` at each count, the left-out results are on the scanner's
  record, no target failed, and nothing says FATAL or Psych;
* the same beside a template that rendered clean;
* a failing exit status beside a document with one result kept and one left out is
  ``FAILED`` with the finding kept and the left-out result on the record, and no target
  failed: what was lost is said, and the template was evaluated;
* the control: a failing exit status beside a document that holds no result at all is
  still a template no rule was evaluated against, with the FATAL text and the repairs
  forgotten.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from tests.unit.plugin_modules.ash_builtin.test_a_cfn_nag_report_with_no_run_is_an_unevaluated_template import (
    _finding,
    _printed,
    _row,
    _sarif,
)

pytestmark = pytest.mark.unit

#: Text that belongs to the FATAL refusal and to nothing else cfn-nag says.
FATAL_TEXT = ("could not render", "FATAL", "Psych", "--mode container")


def _unreadable(template: str) -> dict:
    """A result the SARIF model refuses and no repair fixes, so the ingest leaves it out
    whole: its level is not one SARIF has."""
    result = _finding(template)
    result["level"] = "high"
    return result


def _said_fatal(row, scanner) -> list[str]:
    """Every error line of the scan or its row that carries the FATAL text."""
    lines = [str(error) for error in scanner.errors] + [
        str(error) for error in row.errors
    ]
    return [line for line in lines if any(text in line for text in FATAL_TEXT)]


@pytest.mark.parametrize("count", [1, 2, 3])
def test_a_template_whose_every_result_was_left_out_is_not_a_fatal(
    count, tmp_path, monkeypatch
):
    """One failing violation per result, so the exit status is the count of results
    cfn_nag printed, and every one of them is out of spec."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {
            "aaa.yaml": _printed(
                _sarif([_unreadable("aaa.yaml") for _ in range(count)]), code=count
            )
        },
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT, (
        row.error_reason_code,
        row.error_reason,
    )
    assert f"ASH left out {count} of the {count}" in row.error_reason, row.error_reason
    assert _said_fatal(row, scanner) == []
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)
    assert not scanner.unevaluated_targets
    assert scanner.output_ingest_record["left_out"] == count


def test_a_template_whose_results_were_left_out_beside_a_clean_one_is_not_a_fatal(
    tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {
            "aaa.yaml": _printed(_sarif([_unreadable("aaa.yaml")]), code=1),
            "bbb.yaml": _printed(_sarif([])),
        },
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT, (
        row.error_reason_code,
        row.error_reason,
    )
    assert _said_fatal(row, scanner) == []
    assert (scanner.targets_attempted, scanner.targets_failed) == (2, 0)
    assert not scanner.unevaluated_targets
    assert scanner.output_ingest_record["left_out"] == 1


def test_a_template_with_one_result_kept_and_one_left_out_stays_failed_and_says_so(
    tmp_path, monkeypatch
):
    """Not a failed target: cfn_nag evaluated the template, and the finding that
    survived fails the row. The executor grades what was left out as it does for every
    scanner, and the record says how much."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {
            "aaa.yaml": _printed(
                _sarif([_finding("aaa.yaml"), _unreadable("aaa.yaml")]), code=2
            )
        },
    )

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert row.finding_count == 1, row.finding_count
    assert _said_fatal(row, scanner) == []
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)
    assert not scanner.unevaluated_targets
    assert scanner.output_ingest_record["left_out"] == 1


def test_the_control_a_failing_exit_with_no_result_in_the_document_is_still_a_fatal(
    tmp_path, monkeypatch
):
    """cfn_nag's FATAL leaves a run with an empty list of results: the count that
    decides is zero, whatever the ingest does with the document."""
    row, scanner = _row(
        tmp_path, monkeypatch, {"aaa.yaml": _printed(_sarif([]), code=1)}
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 1 of its target(s)",
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert len(_said_fatal(row, scanner)) >= 1, scanner.errors
    assert any("--mode container" in str(error) for error in scanner.errors)
    assert scanner.output_ingest_record is None
