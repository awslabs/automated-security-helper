# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A hadolint report that cannot be read gives the row the reason the results page names.

hadolint prints its SARIF report on standard output, one document for each group of
Dockerfiles it is handed. The results page says that when the report is the problem,
the row's reason says which way: nothing was printed, the report holds no SARIF run,
or it is not SARIF ASH can read. hadolint named the first two and never the third.
Output that is not JSON, JSON that is not an object, JSON nested deeper than the
decoder reads, and a document the SARIF model refuses were each refused when no
group's report could be read, and the refusal went up as the decoder's or the model's
own error. That error carries no reason, so the row said only that the scan failed.
A byte-order mark with nothing after it, or only white space, holds no report, and
says ``results_empty`` as a blank report does: the mark is not white space to the
check for a blank report, so it used to be read as a document and refused. So does JSON
``null``: the template, ferret-scan, snyk-code and trivy-repo all read it as a file with
nothing in it, and hadolint refused it as not SARIF, so the same bytes gave two reasons.
A group whose report cannot be read while another group's can names the same reason
for the Dockerfiles of the group it could not read, where it said only that no rule
was evaluated against them.

Each case below runs hadolint's own ``scan()`` through the scan phase's executor over a
tool that exits 0 and prints the given text. The row is ``ERROR`` before and after:
only the reason changes. Controls: a valid report still passes, a report with nothing
in it still says ``results_empty``, and one with no run still says ``results_no_run``.
That a group whose report cannot be read leaves the other groups' findings in, and
that a report that starts with a byte-order mark before its document is read and noted
as repaired, are pinned in test_alpha_readers_repair_their_sarif.py. One document gets
the same reason from every reader of SARIF: test_one_document_gets_one_reason_from_every_sarif_reader.py.
"""

from __future__ import annotations

import json
import sys

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_hadolint_plugins import (
    hadolint_scanner as hs,
)
from tests.unit.plugin_modules.override_scanner_runs import build_hadolint, row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: The sentence for a report that cannot be read, in the form of the two refusals
#: hadolint already makes for a report with nothing in it and one with no run.
UNREADABLE_SENTENCE = (
    "its report is not SARIF ASH can read, so there is nothing to grade"
)
EMPTY_SENTENCE = "its tool exited 0 but wrote no report, so there is nothing to grade"
NO_RUN_SENTENCE = "its report holds no SARIF run, so there is nothing to grade"

#: What hadolint can print that no report can be read from.
UNREADABLE = {
    "plain text": "hadolint could not read the file it was given\n",
    "a document cut off in the middle": (
        '{"version": "2.1.0", "runs": [{"tool": {"driver": '
    ),
    "a JSON list, as hadolint's JSON format prints one": "[]",
    # The decoder gives up on this one with a RecursionError, not a JSONDecodeError.
    "a document nested deeper than the decoder reads": "[" * 100_000 + "]" * 100_000,
}

#: A byte-order mark with nothing after it, or only white space: a report with
#: nothing in it, as a blank one is. The mark is written by its code point so the
#: case can be seen in the source. It is not white space to ``str.strip``, so it is
#: pinned on its own and not among the blank controls.
A_MARK_AND_NOTHING_ELSE = {
    "a byte-order mark and nothing after it": chr(0xFEFF),
    "a byte-order mark and white space after it": chr(0xFEFF) + "   \n",
}


def _printed(text: str) -> dict:
    """A run that exited 0 and printed ``text`` on standard output."""
    return {"stdout": text, "stderr": "", "returncode": 0}


def _valid_report() -> str:
    """A report as hadolint prints it for Dockerfiles it has no finding for."""
    run = {"tool": {"driver": {"name": "Hadolint", "version": "2.15.1"}}, "results": []}
    return json.dumps({"version": "2.1.0", "runs": [run]})


def _row(tmp_path, monkeypatch, text: str):
    scanner, source = build_hadolint(tmp_path, monkeypatch, _printed(text))
    return row_of(scanner, source, "hadolint", monkeypatch)


def _says(row, code, sentence) -> bool:
    return (row.error_reason_code, row.error_reason) == (code, sentence)


@pytest.mark.parametrize("kind", sorted(UNREADABLE))
def test_a_report_that_cannot_be_read_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, UNREADABLE[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


def test_the_control_a_valid_report_still_passes(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _valid_report())

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("text", ["", "   \n"])
def test_the_control_a_report_with_nothing_in_it_still_gives_results_empty(
    text, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, text)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY, EMPTY_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("kind", sorted(A_MARK_AND_NOTHING_ELSE))
def test_a_byte_order_mark_with_nothing_else_gives_results_empty(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, A_MARK_AND_NOTHING_ELSE[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY, EMPTY_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


def test_a_report_of_json_null_gives_results_empty(tmp_path, monkeypatch):
    """``null`` holds no report, as an empty file does for every other reader of SARIF
    (the template, ferret-scan, snyk-code, trivy-repo and the gitleaks re-scan), and the
    results page says a file of only ``null`` is empty. hadolint refused it as not
    SARIF, so the same bytes gave ``results_unreadable`` from one scanner and
    ``results_empty`` from the rest."""
    row = _row(tmp_path, monkeypatch, "null")

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY, EMPTY_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("text", ["{}", json.dumps({"version": "2.1.0", "runs": []})])
def test_the_control_a_report_with_no_run_still_gives_results_no_run(
    text, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, text)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NO_RUN, NO_RUN_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


#: What the group whose report cannot be read printed, and the reason its Dockerfiles
#: are named under: the one the report would have been refused with had it stood alone.
UNREADABLE_GROUP = {
    "text that is not JSON": ("{not json", ReasonCode.RESULTS_UNREADABLE),
    "a document nested deeper than the decoder reads": (
        "[" * 100_000 + "]" * 100_000,
        ReasonCode.RESULTS_UNREADABLE,
    ),
    "a run with no tool": (
        json.dumps({"version": "2.1.0", "runs": [{"results": []}]}),
        ReasonCode.RESULTS_UNREADABLE,
    ),
    "nothing": ("", ReasonCode.RESULTS_EMPTY),
    "JSON null": ("null", ReasonCode.RESULTS_EMPTY),
    "a document with no run": ("{}", ReasonCode.RESULTS_NO_RUN),
}


@pytest.mark.parametrize("kind", sorted(UNREADABLE_GROUP))
def test_a_group_that_cannot_be_read_beside_one_that_can_names_why(
    kind, tmp_path, monkeypatch
):
    """The other group's findings are kept and the unreadable group's Dockerfile is a
    target no rule was evaluated against. Its row said ``not_evaluated`` whatever was
    wrong with the report, where a report that stood alone gave the reason above."""
    text, code = UNREADABLE_GROUP[kind]
    scanner, source = build_hadolint(tmp_path, monkeypatch, _printed(_valid_report()))
    (source / "services").mkdir()
    (source / "services" / "api.Dockerfile").write_text(
        "FROM python:3.12\n", encoding="utf-8"
    )
    answers = iter([text, _valid_report()])

    def run(command, results_dir=None, env=None, timeout=None, **kwargs):
        scanner.exit_code = 0
        fmt = command[command.index("--format") + 1]
        stdout = next(answers) if fmt == "sarif" else "[]"
        return {"returncode": 0, "stdout": stdout, "stderr": ""}

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    monkeypatch.setattr(hs, "_argv_chunks", lambda base, paths: [[p] for p in paths])

    row = row_of(scanner, source, "hadolint", monkeypatch)

    assert scanner.unevaluated_targets == ["Dockerfile"], scanner.unevaluated_targets
    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == code, (row.error_reason_code, row.error_reason)
