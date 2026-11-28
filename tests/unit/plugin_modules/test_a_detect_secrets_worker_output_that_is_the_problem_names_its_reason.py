"""A worker output that is the problem gives the detect-secrets row the page's reason.

detect-secrets runs no tool of its own. It starts a worker, which writes the findings as
JSON, and reads that file back. The results page says that when a results file is the
problem, the row's reason says which way. Only the output that was larger than the
option allows had one. The others reached the scan's catch-all as the decoder's or the
unpacking's own error, so the row said only that the scan failed:

* an output that holds nothing, or JSON ``null``, is ``results_empty``;
* an output that is not valid JSON, is nested deeper than the decoder reads, or has items
  that do not unpack into a file key and a list of secrets, is ``results_unreadable``.
  The code's own sentence says SARIF and this file is not SARIF, so the row says "its
  worker's output could not be read" instead. What does unpack is not refused and keeps
  the row it had: an empty object or string reads as a scan that found nothing, and a
  pair whose secrets are text reads as entries ASH leaves out afterwards;
* a worker that exited 0 and left nothing at the path is ``results_not_written``. It was
  ``worker_failed``, which is the reason for a worker that failed, and this one did not.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a
worker that exits 0 and leaves the given bytes. The row is ``ERROR`` before and after:
only the reason changes. Controls: an output with no finding still passes, a worker that
exits with another code is still ``worker_failed``, and so is one that exits 0 and
leaves a link that points nowhere, since that is something to look at and not a file
that was never written.
"""

from __future__ import annotations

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

#: JSON whose items do not unpack into the ``[file key, [secret, ...]]`` pairs the
#: scanner reads. (Some shapes that are not that list do unpack, and are not refused;
#: the module docstring names them.)
NOT_THE_LIST = {
    "an object": b'{"app.py": 1}',
    "a list of numbers": b"[1, 2]",
    "a pair whose secrets are a number": b'[["app.py", 5]]',
    "a number": b"5",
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
