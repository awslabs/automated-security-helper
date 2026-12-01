# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A results file that is the problem gives the row the reason the results page names.

The results page says that when a tool's results file is the problem, the row's reason
says which way: the file is larger than ASH reads, is empty, holds no SARIF run, is not
SARIF ASH can read, or the tool ended without writing it. A scanner that uses the
template's ``scan()`` gets all five from the template. A scanner that overrides
``scan()`` and reads its own results file has to raise them itself, and some of them
were left out:

* snyk-code and trivy-repo read the file with ``read_json_tolerant`` and had no handler
  for a document that is not valid JSON, so the decoder's error reached the catch-all
  with no reason on it and the row said only that the scan failed.
* ferret-scan, snyk-code and trivy-repo returned a report that holds no run when the
  tool wrote SARIF with none. The scan phase refuses such a result as
  ``result_ungradable``, a reason about the result ASH was handed, not about the file.
* none of the handlers for a document that is not valid JSON caught ``RecursionError``:
  the template's and ferret-scan's caught only ``json.JSONDecodeError``, and snyk-code
  and trivy-repo had none. A document nested deeper than the decoder reads raises
  ``RecursionError``, which went up with no reason on it. Its words are not "not valid
  JSON", which it is.

Each case below runs the scanner's own ``scan()`` through the scan phase's executor over
a tool that exits 0 and leaves the given bytes where it is told to write its results.
The row is ``ERROR`` and its exit code is the tool's 0 before and after: only the reason
changes. Controls: a valid results file still passes, an empty one and one the tool never
wrote keep the reasons they already had, and a tool whose exit code the scanner refuses
names the exit code, because that refusal comes before the file is read and its reason
is the one on the error.
"""

from __future__ import annotations

import json
import sys

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from tests.unit.plugin_modules.override_scanner_runs import (
    build_ferret,
    build_snyk_code,
    build_trivy_repo,
    row_of,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: A run that ended with the code every scanner here accepts.
RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}

#: Each scanner: how to build it over a tool run the test answers.
SCANNERS = {
    "ferret-scan": build_ferret,
    "snyk-code": build_snyk_code,
    "trivy-repo": build_trivy_repo,
}

#: A document that is not valid JSON, in the three ways a tool leaves one.
NOT_JSON = {
    "cut off mid-document": b'{"version": "2.1.0", "runs": [{"tool": {"driver": ',
    "plain text": b"the tool wrote a message here instead of a report\n",
    "an XML document": b'<?xml version="1.0"?><report><result/></report>',
}

#: SARIF that validates and holds no run: nothing was scanned.
NO_RUN = {
    "an empty object": b"{}",
    "a log whose list of runs is empty": b'{"version": "2.1.0", "runs": []}',
}

#: A document nested deeper than the decoder reads. The decoder gives up with a
#: ``RecursionError``, not a ``JSONDecodeError``, so the handlers for a document that
#: is not valid JSON did not see it.
TOO_DEEP = b"[" * 100_000 + b"]" * 100_000


def _valid_report(tool: str) -> bytes:
    """A valid SARIF log holding one run and no result, as ``tool`` would write it."""
    run = {"tool": {"driver": {"name": tool, "version": "1.0.0"}}, "results": []}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode("utf-8")


def _row(name, tmp_path, monkeypatch, written, response=RAN_CLEAN):
    scanner, source = SCANNERS[name](tmp_path, monkeypatch, response, written=written)
    return row_of(scanner, source, name, monkeypatch)


def _says(row, code, sentence=None):
    return (row.error_reason_code, row.error_reason) == (
        code,
        sentence if sentence is not None else DEFAULT_SENTENCES[code],
    )


@pytest.mark.parametrize("kind", sorted(NOT_JSON))
@pytest.mark.parametrize("name", ["snyk-code", "trivy-repo"])
def test_a_results_file_that_is_not_json_gives_results_unreadable(
    name, kind, tmp_path, monkeypatch
):
    row = _row(name, tmp_path, monkeypatch, NOT_JSON[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not SARIF ASH can read" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_a_results_file_nested_deeper_than_the_decoder_reads_gives_results_unreadable(
    name, tmp_path, monkeypatch
):
    row = _row(name, tmp_path, monkeypatch, TOO_DEEP)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not SARIF ASH can read" in str(e) for e in row.errors), row.errors
    assert not any("not valid JSON" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("kind", sorted(NO_RUN))
@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_a_results_file_holding_no_run_gives_results_no_run(
    name, kind, tmp_path, monkeypatch
):
    row = _row(name, tmp_path, monkeypatch, NO_RUN[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_NO_RUN), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("holds no SARIF run" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_valid_results_file_still_passes(name, tmp_path, monkeypatch):
    tool = {"ferret-scan": "ferret-scan", "snyk-code": "SnykCode"}.get(name, "Trivy")
    row = _row(name, tmp_path, monkeypatch, _valid_report(tool))

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("name", sorted(SCANNERS))
@pytest.mark.parametrize("content", [b"", b"   \n", b"\xef\xbb\xbf", b"null"])
def test_control_an_empty_results_file_still_gives_results_empty(
    name, content, tmp_path, monkeypatch
):
    row = _row(name, tmp_path, monkeypatch, content)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_tool_that_wrote_no_file_still_gives_results_not_written(
    name, tmp_path, monkeypatch
):
    row = _row(name, tmp_path, monkeypatch, None)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NOT_WRITTEN), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_refused_exit_code_beside_an_unreadable_file_names_the_exit_code(
    name, tmp_path, monkeypatch
):
    """The exit code is refused before the file is read, so its reason is the one kept."""
    refused = {"stdout": "", "stderr": "", "returncode": 2}

    row = _row(name, tmp_path, monkeypatch, NOT_JSON["plain text"], response=refused)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.EXIT_CODE_REJECTED, (
        row.error_reason_code,
        row.error_reason,
    )
