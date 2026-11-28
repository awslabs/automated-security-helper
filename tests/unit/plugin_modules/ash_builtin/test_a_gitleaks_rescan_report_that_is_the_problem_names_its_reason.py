"""A re-scan report that is the problem gives the gitleaks row the reason the page names.

gitleaks hides the findings its ignore file names, so ASH runs the tool again over copies
of the files that file names and adds back what the first run left out. The report of
that second run is read by the scanner itself, in ``_run_rescan``, and a report that
cannot be read is refused. The results page says that when a tool's results file is the
problem, the row's reason says which way, and this file had two gaps:

* a report that holds only a byte-order mark holds nothing, as the template reads a file,
  but json refuses the mark, so the row said ``results_unreadable`` where a report with
  no bytes said ``results_empty``;
* a report that is not UTF-8 raised the decoder's own error with no reason on it, so the
  row said only that the scan failed.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a tool
that finds one secret, then leaves the given bytes as the report of the re-scan. The row
is ``ERROR`` before and after: only the reason changes. Controls: a re-scan report that
holds a run keeps the scan from failing, and the three refusals the re-scan already gave
(no bytes, no run, not JSON) keep their reasons.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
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

#: What the re-scan's report holds when it holds nothing.
EMPTY = {
    "no bytes": b"",
    "white space": b" \n\t ",
    "a byte-order mark": b"\xef\xbb\xbf",
    "a byte-order mark and white space": b"\xef\xbb\xbf \n",
}


def _row(tmp_path, monkeypatch, rescan_report: bytes):
    """The row for a scan whose first run finds a secret in a file the ignore file
    names, and whose re-scan of that file leaves ``rescan_report``."""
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
        if runs:
            report.write_bytes(rescan_report)
        else:
            found = _result("app/x.py", "aws-access-token", 5)
            report.write_text(json.dumps(_report(found)), encoding="utf-8")
        runs.append(list(command))
        return {"returncode": LEAKS_EXIT_CODE}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    row = row_of(scanner, source, "gitleaks", monkeypatch)
    assert len(runs) == 2, f"the first run and the re-scan were expected, got {runs}"
    return row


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
    row = _row(tmp_path, monkeypatch, b'{"version": "2.1.0", "runs": [\x80]}')

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_UNREADABLE,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_UNREADABLE],
    )
    assert any("not SARIF ASH can read" in str(e) for e in row.errors), row.errors


def test_control_a_rescan_report_that_is_not_json_still_gives_results_unreadable(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, b'{"version": "2.1.0", "runs": [')

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_UNREADABLE,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_UNREADABLE],
    )


@pytest.mark.parametrize(
    "report", [b"{}", b'{"runs": []}'], ids=["an empty object", "an empty list of runs"]
)
def test_control_a_rescan_report_with_no_run_still_gives_results_no_run(
    report, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, report)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULTS_NO_RUN, (
        row.error_reason_code,
        row.error_reason,
    )


def test_control_a_rescan_report_with_a_run_does_not_fail_the_scan(
    tmp_path, monkeypatch
):
    report = json.dumps(_report()).encode("utf-8")

    row = _row(tmp_path, monkeypatch, report)

    assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
