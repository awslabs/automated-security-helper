# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A re-scan report that is the problem gives the gitleaks row the reason the page names.

gitleaks hides the findings its ignore file names, so ASH runs the tool again over copies
of the files that file names and adds back what the first run left out. The report of
that second run is read by the scanner itself, in ``_run_rescan``, and a report that
cannot be read is refused, because reading it as no dropped findings would keep what the
ignore file hid out of the results. The results page says that when a tool's results file
is the problem, the row's reason says which way, and this reader had these gaps:

* a report that holds only a byte-order mark holds nothing, as the template reads a file,
  but json refuses the mark, so the row said ``results_unreadable`` where a report with
  no bytes said ``results_empty``;
* a report that is not UTF-8, is not valid JSON, or is nested deeper than the decoder
  reads is ``results_unreadable``, and the sentence the row showed said the first run's
  results file is not SARIF ASH can read, though that file was read. The sentence now
  names the re-scan report. A report nested too deeply is valid JSON, so its message
  does not say it is not;
* a report whose ``runs`` is not a list, a run that is not an object and a run whose
  ``results`` is not a list were skipped by the merge with nothing said, so the row
  graded on the first run's findings alone, as if the ignore file hid none. Each is now
  refused: ``results_no_run`` for the first, ``results_unreadable`` for the other two.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a tool
that finds one secret, then leaves the given bytes as the report of the re-scan. The row
is ``ERROR`` for each of them, and was before except for the last gap, where the one
secret the first run found graded the row ``FAILED``. Controls: a re-scan report that
holds a run keeps the scan from failing and its finding is merged, a run with no results
found nothing as before, and a report with no bytes, a report with no run and a re-scan
that wrote no report keep the reasons they had.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    LEAKS_EXIT_CODE,
)
from automated_security_helper.utils import subprocess_utils
from tests.unit.plugin_modules.ash_builtin.test_gitleaks_scanner import (
    _report,
    _result,
    _scanner,
    _write,
)
from tests.unit.plugin_modules.override_scanner_runs import row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: The sentences the re-scan gives its own refusals.
RESCAN_EMPTY = "its re-scan report is empty, so there is nothing to grade"
RESCAN_NO_RUN = "its re-scan report holds no SARIF run, so there is nothing to grade"
RESCAN_UNREADABLE = (
    "its re-scan report is not SARIF ASH can read, so its findings could not be graded"
)
RESCAN_FAILED = "its tool failed re-scanning the files its ignore file names"

#: A value that sits inside a report below. No message or sentence may quote it.
MARKER = "ASH-RESCAN-MARKER"

#: What the re-scan's report holds when it holds nothing.
EMPTY = {
    "no bytes": b"",
    "white space": b" \n\t ",
    "a byte-order mark": b"\xef\xbb\xbf",
    "a byte-order mark and white space": b"\xef\xbb\xbf \n",
}

#: A report that is not JSON, in the ways a tool that stopped part-way leaves one.
NOT_JSON = {
    "cut off mid-document": (
        b'{"version": "2.1.0", "runs": [{"ruleId": "' + MARKER.encode() + b'", "tool": '
    ),
    "plain text": (
        b"gitleaks wrote this instead of a report: " + MARKER.encode() + b"\n"
    ),
}

#: Valid JSON that the decoder cannot read, because it is nested deeper than it goes.
TOO_DEEP = b"[" * 100_000 + b"]" * 100_000

#: A report with no run to read, in the ways the first reader of it already refused.
NO_RUN = {
    "an empty object": b"{}",
    "an empty list of runs": b'{"runs": []}',
    "runs that is null": b'{"runs": null}',
    "a list": b"[]",
    "null": b"null",
}

#: A report whose ``runs`` is there and is not a list, so the merge had no run to read.
RUNS_NOT_A_LIST = {
    "a string": b'{"version": "2.1.0", "runs": "x"}',
    "a number": b'{"version": "2.1.0", "runs": 1}',
    "an object": b'{"version": "2.1.0", "runs": {"a": 1}}',
    "true": b'{"version": "2.1.0", "runs": true}',
}

#: A list of runs that holds one that is not an object.
RUN_NOT_AN_OBJECT = {
    "a number": b'{"runs": [1]}',
    "a string": b'{"runs": ["x"]}',
    "null": b'{"runs": [null]}',
    "a list": b'{"runs": [[]]}',
    "a number beside a run that is an object": b'{"runs": [{"results": []}, 1]}',
}

#: A run whose ``results`` is there, is not null and is not a list. An empty object and
#: false are among them: they hold nothing, and are still not a list of results.
RESULTS_NOT_A_LIST = {
    "a number": b'{"runs": [{"results": 5}]}',
    "a string": b'{"runs": [{"results": "x"}]}',
    "an empty object": b'{"runs": [{"results": {}}]}',
    "false": b'{"runs": [{"results": false}]}',
    "a number beside a run with a list": (
        b'{"runs": [{"results": []}, {"results": 5}]}'
    ),
}

#: A run that found nothing: it has no results, or null for them, or an empty list.
FOUND_NOTHING = {
    "no results": b'{"runs": [{"tool": {}}]}',
    "results that are null": b'{"runs": [{"results": null}]}',
    "an empty list of results": b'{"runs": [{"results": []}]}',
}


def _row(tmp_path, monkeypatch, rescan_report: bytes | None):
    """The row for a scan whose first run finds a secret in a file the ignore file
    names, and whose re-scan of that file leaves ``rescan_report``, or no report."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    runs = []

    def launch(command, **kwargs):
        report = Path(
            next(a.split("=", 1)[1] for a in command if a.startswith("--report-path="))
        )
        report.parent.mkdir(parents=True, exist_ok=True)
        if not runs:
            found = _result("app/x.py", "aws-access-token", 5)
            report.write_text(json.dumps(_report(found)), encoding="utf-8")
        elif rescan_report is not None:
            report.write_bytes(rescan_report)
        runs.append(list(command))
        return {"returncode": LEAKS_EXIT_CODE}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    row = row_of(scanner, source, "gitleaks", monkeypatch)
    assert len(runs) == 2, f"the first run and the re-scan were expected, got {runs}"
    return row


def _says(row, code, sentence):
    return (row.error_reason_code, row.error_reason) == (code, sentence)


def _quotes(row, value: str) -> bool:
    """Whether the row's errors or its sentence hold ``value``."""
    return value in " ".join([*map(str, row.errors), str(row.error_reason)])


@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_a_rescan_report_that_holds_nothing_gives_results_empty(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, EMPTY[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_EMPTY,
        RESCAN_EMPTY,
    )


def test_a_rescan_report_that_is_not_utf8_gives_results_unreadable(
    tmp_path, monkeypatch
):
    row = _row(
        tmp_path,
        monkeypatch,
        b'{"version": "2.1.0", "runs": [{"x": "' + MARKER.encode() + b'\x80"}]}',
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("is not UTF-8 text" in str(e) for e in row.errors), row.errors
    assert not any("its results file" in str(e) for e in row.errors), row.errors
    assert not _quotes(row, MARKER)


@pytest.mark.parametrize("kind", sorted(NOT_JSON))
def test_a_rescan_report_that_is_not_json_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_JSON[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("is not valid JSON" in str(e) for e in row.errors), row.errors
    assert not any("its results file" in str(e) for e in row.errors), row.errors
    assert not _quotes(row, MARKER)


def test_a_rescan_report_nested_deeper_than_the_decoder_reads_gives_results_unreadable(
    tmp_path, monkeypatch
):
    """The document is valid JSON, so the message does not say it is not."""
    row = _row(tmp_path, monkeypatch, TOO_DEEP)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("nested deeper than ASH reads" in str(e) for e in row.errors), row.errors
    assert not any("not valid JSON" in str(e) for e in row.errors), row.errors
    assert not any("its results file" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("kind", sorted(RUNS_NOT_A_LIST))
def test_a_rescan_report_whose_runs_is_not_a_list_gives_results_no_run(
    kind, tmp_path, monkeypatch
):
    """It graded ``FAILED`` on the first run's one finding, as if nothing were hidden."""
    row = _row(tmp_path, monkeypatch, RUNS_NOT_A_LIST[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NO_RUN, RESCAN_NO_RUN), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("holds no SARIF run" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("kind", sorted(RUN_NOT_AN_OBJECT))
def test_a_rescan_report_with_a_run_that_is_not_an_object_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, RUN_NOT_AN_OBJECT[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("holds a run that is not an object" in str(e) for e in row.errors), (
        row.errors
    )


@pytest.mark.parametrize("kind", sorted(RESULTS_NOT_A_LIST))
def test_a_rescan_report_with_results_that_are_not_a_list_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, RESULTS_NOT_A_LIST[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any(
        "holds a run whose results are not a list" in str(e) for e in row.errors
    ), row.errors


@pytest.mark.parametrize("kind", sorted(NO_RUN))
def test_control_a_rescan_report_with_no_run_still_gives_results_no_run(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NO_RUN[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NO_RUN, RESCAN_NO_RUN), (
        row.error_reason_code,
        row.error_reason,
    )


def test_control_a_rescan_that_leaves_no_report_still_gives_rescan_failed(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESCAN_FAILED, RESCAN_FAILED), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("kind", sorted(FOUND_NOTHING))
def test_control_a_run_that_found_nothing_leaves_the_first_runs_finding_alone(
    kind, tmp_path, monkeypatch
):
    """The scanner rates the first run's finding CRITICAL, which fails the default gate,
    so the row is ``FAILED`` on it, and the re-scan adds nothing to it."""
    row = _row(tmp_path, monkeypatch, FOUND_NOTHING[kind])

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 1, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def test_control_a_rescan_report_with_a_run_is_still_merged(tmp_path, monkeypatch):
    """The re-scan finds what the ignore file hid, and the row reports it beside the
    finding the first run made."""
    hidden = json.dumps(_report(_result("app/x.py", "github-pat", 4)))

    row = _row(tmp_path, monkeypatch, hidden.encode("utf-8"))

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 2, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
