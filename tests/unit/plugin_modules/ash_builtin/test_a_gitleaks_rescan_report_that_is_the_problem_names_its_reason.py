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
* a report that is not valid JSON, or is nested deeper than the decoder reads, is
  ``results_unreadable``, and the sentence the row showed said the first run's results
  file is not SARIF ASH can read, though that file was read. The sentence now names the
  re-scan report. A report nested too deeply is valid JSON, so its message does not say
  it is not;
* a report whose ``runs`` is not a list, a run that is not an object and a run whose
  ``results`` is not a list raised from the merge, so the row was ``ERROR`` with no
  reason, except a ``results`` that was empty (``{}``, ``false``, ``0``, ``""``), which
  the merge skipped with nothing said, so the row graded on the first run's findings
  alone, as if the ignore file hid none. Each is now refused with a reason.

That reader then drifted from the template's, which reads the same bytes into a
different reason: it called ``null``, a list, a string, a number and a ``runs`` that is
not a list documents with no run, where the template says ``results_empty`` for the
first and ``results_unreadable`` for the rest; it refused a report with a byte that is
not UTF-8 inside a string, which the template repairs and says so; it refused a report
that begins with a byte-order mark before its document; it read a run with no ``tool``;
it read a report of any size, through a link; and the results page said so. It reads
what the template reads, and gives it the reason the template gives it.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a tool
that finds one secret, then leaves the given bytes as the report of the re-scan. The row
is ``ERROR`` for each of them. Controls: a re-scan report that holds a run keeps the scan
from failing and its finding is merged, a run with no results found nothing as before,
and a report with no bytes, a report with no run and a re-scan that wrote no report keep
the reasons they had.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.base import scanner_plugin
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

#: What the re-scan's report holds when it holds nothing. JSON ``null`` is among them: the
#: template reads a file of only ``null`` as one with nothing in it.
EMPTY = {
    "no bytes": b"",
    "white space": b" \n\t ",
    "a byte-order mark": b"\xef\xbb\xbf",
    "a byte-order mark and white space": b"\xef\xbb\xbf \n",
    "null": b"null",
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

#: A report that is SARIF and holds no run, as the template reads one.
NO_RUN = {
    "an empty object": b"{}",
    "an empty list of runs": b'{"runs": []}',
}

#: A document that is not a SARIF log: the template refuses it as not SARIF ASH can
#: read, and it is no more a report with no run than a list of runs that is null is.
NOT_SARIF = {
    "a list": b"[]",
    "a string": b'"x"',
    "a number": b"5",
    "runs that is null": b'{"runs": null}',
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

#: gitleaks writes the tool that wrote a run into it, and a run without one is a run the
#: template refuses.
GITLEAKS_TOOL = '"tool": {"driver": {"name": "gitleaks"}}'

#: A run that found nothing: it has no results, or null for them, or an empty list.
FOUND_NOTHING = {
    "no results": ('{"runs": [{' + GITLEAKS_TOOL + "}]}").encode(),
    "results that are null": (
        '{"runs": [{' + GITLEAKS_TOOL + ', "results": null}]}'
    ).encode(),
    "an empty list of results": (
        '{"runs": [{' + GITLEAKS_TOOL + ', "results": []}]}'
    ).encode(),
}

#: A run the template refuses for the part it lacks, though it holds no result either.
NO_TOOL = {
    "no tool": b'{"runs": [{"results": []}]}',
    "a tool with no driver": b'{"runs": [{"tool": {}, "results": []}]}',
}


def _row(
    tmp_path, monkeypatch, rescan_report: bytes | None, link_to: Path | None = None
):
    """The row for a scan whose first run finds a secret in a file the ignore file
    names, and whose re-scan of that file leaves ``rescan_report``, or no report, or a
    link to the file ``link_to``."""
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
        elif link_to is not None:
            report.symlink_to(link_to)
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


def test_a_rescan_report_with_a_byte_that_is_not_utf8_is_read_as_the_template_reads_it(
    tmp_path, monkeypatch
):
    """The template reads such a file and says it repaired it, so the re-scan does the
    same: the finding it holds is merged, and the row is graded on both findings."""
    hidden = _report(_result("app/x.py", "github-pat", 4))
    hidden["runs"][0]["properties"] = {"note": MARKER + "@@BAD@@"}
    report = json.dumps(hidden).encode("utf-8").replace(b"@@BAD@@", b"\x80")

    row = _row(tmp_path, monkeypatch, report)

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 2, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert not any("UTF-8" in str(e) for e in row.errors), row.errors


def test_a_rescan_report_that_begins_with_a_byte_order_mark_is_read(
    tmp_path, monkeypatch
):
    """json refuses the mark, so the re-scan called a report the template reads, and
    notes it repaired, not valid JSON."""
    hidden = json.dumps(_report(_result("app/x.py", "github-pat", 4)))

    row = _row(tmp_path, monkeypatch, b"\xef\xbb\xbf" + hidden.encode("utf-8"))

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 2, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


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


def _says_it_is_not_sarif(row) -> bool:
    """Whether a refused report's message says so in the template's words, naming the
    re-scan report and the part of it that is wrong, and quotes nothing it holds."""
    return any("is not SARIF ASH can read" in str(e) for e in row.errors)


@pytest.mark.parametrize("kind", sorted(NOT_SARIF))
def test_a_rescan_report_that_is_not_a_sarif_log_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    """The template says ``results_unreadable`` for each of these. The re-scan called
    them reports with no run, so one document had two reasons."""
    row = _row(tmp_path, monkeypatch, NOT_SARIF[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert _says_it_is_not_sarif(row), row.errors


@pytest.mark.parametrize("kind", sorted(RUNS_NOT_A_LIST))
def test_a_rescan_report_whose_runs_is_not_a_list_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    """The merge raised on such a ``runs``, so the row was ``ERROR`` with no reason, and
    the first reading of it gave ``results_no_run``, which the template gives a log whose
    list of runs is empty and not one whose ``runs`` is not a list."""
    row = _row(tmp_path, monkeypatch, RUNS_NOT_A_LIST[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert _says_it_is_not_sarif(row), row.errors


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
    assert _says_it_is_not_sarif(row), row.errors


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
    assert _says_it_is_not_sarif(row), row.errors


@pytest.mark.parametrize("kind", sorted(NO_TOOL))
def test_a_rescan_report_with_a_run_that_names_no_tool_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    """gitleaks writes the tool into every run. The template refuses a run without one,
    and the re-scan read it, so the same run was a finding-free report in one place and
    not SARIF in the other."""
    row = _row(tmp_path, monkeypatch, NO_TOOL[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, RESCAN_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )


def test_a_rescan_report_larger_than_ash_reads_gives_results_too_large(
    tmp_path, monkeypatch
):
    """The template reads at most one limit's worth of a results file and refuses a
    larger one. The re-scan read a report of any size, and the results page said so.
    The limit is set between the first run's report and the padded one."""
    monkeypatch.setattr(scanner_plugin, "_RESULTS_FILE_READ_LIMIT", 2048)
    padded = _report(_result("app/x.py", "github-pat", 4))
    padded["runs"][0]["properties"] = {"padding": "x" * 8192}

    row = _row(tmp_path, monkeypatch, json.dumps(padded).encode("utf-8"))

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULTS_TOO_LARGE, (
        row.error_reason_code,
        row.error_reason,
    )
    assert not _quotes(row, "padding")


def test_a_rescan_report_that_is_a_link_is_not_followed(tmp_path, monkeypatch):
    """The tool's process can leave a link where its report goes, and a plain open
    follows it to any file on the host. The template's read never follows one."""
    elsewhere = tmp_path / "elsewhere.sarif"
    elsewhere.write_bytes(json.dumps(_report()).encode("utf-8"))

    row = _row(tmp_path, monkeypatch, None, link_to=elsewhere)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESCAN_FAILED, (
        row.error_reason_code,
        row.error_reason,
    )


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
