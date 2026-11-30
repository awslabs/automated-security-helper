# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A worker output that is the problem gives the detect-secrets row the page's reason.

detect-secrets runs no tool of its own. It starts a worker, which writes the findings as
JSON, and reads that file back. The results page says that when a results file is the
problem, the row's reason says which way. Only the output that was larger than the
option allows had one. The others reached the scan's catch-all as the decoder's or the
unpacking's own error, so the row said only that the scan failed, or they unpacked into
no pair and the row read as a scan that found nothing:

* an output that holds nothing, or JSON ``null``, is ``results_empty``;
* an output that is not valid JSON, is nested deeper than the decoder reads, is neither
  ``null`` nor a list, or is a list with an item that does not unpack into a file key and
  a list of secrets, is ``results_unreadable``. The code's own sentence says SARIF and
  this file is not SARIF, so the row says "its worker's output could not be read"
  instead. The worker always writes a list, and ``[]`` is what a scan that found nothing
  writes, so a document of any other kind is refused, ``{}`` and ``""`` included: they
  unpack into no pair, so they would read as a clean scan, and the worker writes neither.
  What unpacks inside a list is not refused and keeps the row it had: a pair whose
  secrets are empty text or an empty object holds no secret, so its file reads as a scan
  that found nothing, and a pair whose secrets are non-empty text or a non-empty object
  reads as entries ASH leaves out afterwards;
* a worker that exited 0 and left nothing at the path is ``results_not_written``. It was
  ``worker_failed``, which is the reason for a worker that failed, and this one did not.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a
worker that exits 0 and leaves the given bytes. The row is ``ERROR``. Before, only the
reason differed, except for ``{}`` and ``""``, which read ``PASSED`` (their status changes
on purpose). An object whose keys are two characters long was ``ERROR`` before too, with
the reason ``output_left_out``, so for it also only the reason changes. Controls: an
output with no finding still passes, an output with a finding is still graded, a pair
that holds no secret still reads as a scan that found nothing, an item that cannot be
loaded is still left out, a worker that exits with another code is still
``worker_failed``, and so is one that exits 0 and leaves a link that points nowhere,
since that is something to look at and not a file that was never written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from automated_security_helper.utils import subprocess_utils
from tests.unit.plugin_modules.override_scanner_runs import (
    build_detect_secrets,
    row_of,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: A worker that ended with 0, as the process runner answers for one that finished.
RAN_CLEAN = {"returncode": 0, "timed_out": False, "stdout": "", "stderr": ""}

#: The sentence of ``results_unreadable`` for the worker's output.
UNREADABLE_SENTENCE = (
    "its worker's output could not be read, so its findings could not be graded"
)

#: What the worker's output holds when it holds nothing.
EMPTY = {
    "no bytes": b"",
    "white space": b"  \n\t \n",
    "a byte-order mark": b"\xef\xbb\xbf",
    "JSON null": b"null",
}

#: Output that is not JSON, in the ways a worker that died part-way leaves some.
NOT_JSON = {
    "cut off mid-document": b'[["app.py", [{"type": ',
    "plain text": b"Traceback (most recent call last):\n",
    "bytes that are not UTF-8": b'[["app.py", [\x80]]]',
}

#: Valid JSON that the decoder cannot read, because it is nested deeper than it goes.
TOO_DEEP = b"[" * 100_000 + b"]" * 100_000

#: Valid JSON that is not a list, with what the refusal calls it. The worker always writes
#: a list, so none of these is its output. ``{}`` and ``""`` unpack into no pair, and an
#: object whose keys are two characters long unpacks into pairs that ASH then leaves out.
NOT_A_LIST = {
    "an empty object": (b"{}", "an object"),
    "an empty string": (b'""', "a string"),
    "an object": (b'{"app.py": 1}', "an object"),
    "an object whose keys are two characters long": (b'{"ab": 1}', "an object"),
    "a string": (b'"app.py"', "a string"),
    "a number": (b"5", "a number"),
    "zero": (b"0", "a number"),
    "true": (b"true", "a boolean"),
    "false": (b"false", "a boolean"),
}

#: A list with an item that does not unpack into a file key and a list of secrets.
NOT_PAIRS = {
    "a list of numbers": b"[1, 2]",
    "a pair whose secrets are a number": b'[["app.py", 5]]',
}

#: Every output the scanner does not read as the list of files and secrets.
NOT_THE_LIST = {
    **{kind: document for kind, (document, _) in NOT_A_LIST.items()},
    **NOT_PAIRS,
}

#: Items that unpack and hold no secret, so their file reads as a scan that found nothing.
HOLDS_NO_SECRET = {
    "a pair with no secret": b'[["app.py", []]]',
    "a pair whose secrets are empty text": b'[["app.py", ""]]',
    "a pair whose secrets are an empty object": b'[["app.py", {}]]',
}

#: Items that unpack and whose "secrets" cannot be loaded, so ASH leaves them out.
LEFT_OUT = {
    "a pair whose secrets are text": b'[["app.py", "x"]]',
    "a pair whose secrets are an object": b'[["app.py", {"x": 1}]]',
    "a list of two-character strings": b'["ab", "cd"]',
    "an item that is an object with two keys": b'[{"a": 1, "b": 2}]',
}


def _row(tmp_path, monkeypatch, written, response=RAN_CLEAN):
    scanner, source = build_detect_secrets(
        tmp_path, monkeypatch, response, written=written
    )
    return row_of(scanner, source, "detect-secrets", monkeypatch)


def _says(row, code, sentence=None):
    return (row.error_reason_code, row.error_reason) == (
        code,
        sentence if sentence is not None else DEFAULT_SENTENCES[code],
    )


def _one_pair_with_a_finding() -> bytes:
    """One pair as the worker writes it: the secret's hash, never its value."""
    from detect_secrets.core.potential_secret import PotentialSecret

    secret = {
        "ash_start_column": 5,
        "filename": "app.py",
        "hashed_secret": PotentialSecret.hash_secret("a placeholder value"),
        "is_verified": False,
        "line_number": 1,
        "type": "Secret Keyword",
    }
    return json.dumps([["app.py", [secret]]]).encode("utf-8")


@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_an_output_that_holds_nothing_gives_results_empty(kind, tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, EMPTY[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("output is" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("kind", sorted(NOT_JSON))
def test_an_output_that_is_not_json_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_JSON[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not valid JSON" in str(e) for e in row.errors), row.errors


def test_an_output_nested_deeper_than_the_decoder_reads_gives_results_unreadable(
    tmp_path, monkeypatch
):
    """The document is valid JSON, so the message does not say it is not."""
    row = _row(tmp_path, monkeypatch, TOO_DEEP)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("nested deeper than ASH reads" in str(e) for e in row.errors), row.errors
    assert not any("not valid JSON" in str(e) for e in row.errors), row.errors


@pytest.mark.parametrize("kind", sorted(NOT_THE_LIST))
def test_an_output_that_is_not_the_list_it_reads_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_THE_LIST[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not the list of files and secrets" in str(e) for e in row.errors), (
        row.errors
    )


@pytest.mark.parametrize("kind", sorted(NOT_A_LIST))
def test_an_output_that_is_not_a_list_says_what_it_is(kind, tmp_path, monkeypatch):
    document, what = NOT_A_LIST[kind]

    row = _row(tmp_path, monkeypatch, document)

    assert any(f"the document is {what}, not a list" in str(e) for e in row.errors), (
        row.status,
        row.errors,
    )


def test_the_refusal_of_a_document_that_is_not_a_list_does_not_quote_it(
    tmp_path, monkeypatch
):
    """The file holds the findings' hashes, so the refusal names the kind of document
    and nothing that is in it."""
    row = _row(tmp_path, monkeypatch, b'{"canary-key-5f1c": "canary-value-5f1c"}')

    said = " ".join([*(str(e) for e in row.errors), str(row.error_reason)])
    assert "the document is an object, not a list" in said, said
    assert "canary" not in said, said


def test_a_worker_that_exited_0_and_wrote_no_output_gives_results_not_written(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NOT_WRITTEN), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("without writing results" in str(e) for e in row.errors), row.errors


def test_control_an_output_with_no_finding_still_passes(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, b"[]")

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def test_control_an_output_with_a_finding_is_still_graded(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _one_pair_with_a_finding())

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("kind", sorted(HOLDS_NO_SECRET))
def test_control_a_pair_that_holds_no_secret_still_reads_as_nothing_found(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, HOLDS_NO_SECRET[kind])

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("kind", sorted(LEFT_OUT))
def test_control_an_item_that_cannot_be_loaded_is_still_left_out(
    kind, tmp_path, monkeypatch
):
    """These unpack, so they are not refused: each entry the library cannot load is
    left out and counted, and the row says so."""
    row = _row(tmp_path, monkeypatch, LEFT_OUT[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT, (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("returncode", [1, 2])
def test_control_a_worker_that_failed_is_still_worker_failed(
    returncode, tmp_path, monkeypatch
):
    response = {**RAN_CLEAN, "returncode": returncode, "stderr": "worker: it broke"}
    row = _row(tmp_path, monkeypatch, None, response)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(
        row, ReasonCode.WORKER_FAILED, "its worker process failed or wrote no results"
    ), (row.error_reason_code, row.error_reason)


def test_control_a_worker_that_failed_after_writing_is_still_worker_failed(
    tmp_path, monkeypatch
):
    """A worker that exits with a code other than 0 failed, whatever it left."""
    response = {**RAN_CLEAN, "returncode": 1, "stderr": "worker: it broke"}
    row = _row(tmp_path, monkeypatch, b"[]", response)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(
        row, ReasonCode.WORKER_FAILED, "its worker process failed or wrote no results"
    ), (row.error_reason_code, row.error_reason)


def test_control_a_link_that_points_nowhere_is_not_a_file_never_written(
    tmp_path, monkeypatch
):
    """Something is at the name, so the worker did leave a thing: it is not the
    absence ``results_not_written`` names, and it keeps the reason it had."""
    scanner, source = build_detect_secrets(tmp_path, monkeypatch, RAN_CLEAN)

    def leave_a_dangling_link(*, command, **kwargs):
        Path(command[-1]).symlink_to(tmp_path / "nowhere")
        return dict(RAN_CLEAN)

    monkeypatch.setattr(
        subprocess_utils, "run_command_with_output_handling", leave_a_dangling_link
    )
    row = row_of(scanner, source, "detect-secrets", monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(
        row, ReasonCode.WORKER_FAILED, "its worker process failed or wrote no results"
    ), (row.error_reason_code, row.error_reason)
