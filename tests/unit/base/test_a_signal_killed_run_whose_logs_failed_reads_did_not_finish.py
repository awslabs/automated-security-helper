# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A tool a signal ended whose stream logs then failed to write did not finish.

One run's response can carry both ``signaled`` and ``post_run_error``: the tool died
on a signal ASH did not send, and ASH then failed to write its stream logs. The scan
phase reads such a run by the flag, because once a run kept a flag it skips its own
output-not-recorded step: the row says ``did_not_finish``. The template's
``_refuse_flagged_response`` tested the post-run error first, so its raise recorded
``output_not_recorded``, and a reason a raise site records outranks the phase's own
reading: the row blamed the log for what the tool's death caused.

The check is the template's, shared by every scanner that calls it. These rows run the
template scanner and snyk-code through the scan phase's executor. Controls: a record
failure alone is still ``output_not_recorded``, and a signal alone is still
``did_not_finish``.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    ReasonCode,
    ScannerError,
    reason_of,
)
from tests.unit.base.scanner_support import build_scanner, execute_writing
from tests.unit.plugin_modules.override_scanner_runs import (
    FLAG_REASONS,
    FLAGGED_RESPONSES,
    build_snyk_code,
    recorded,
    row_of,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: The response of a tool that ended on a signal ASH did not send, and whose stream
#: logs ASH then failed to write: the tool's negative code, ``signaled``, and the record
#: failure beside it.
SIGNALED_AND_UNRECORDED = {
    "stdout": "",
    "stderr": "",
    "returncode": -9,
    "signaled": True,
    "signal": 9,
    "post_run_error": True,
    "error": (
        "the tool ended on SIGKILL (signal 9), a signal ASH did not send; "
        "ASH could not write its stream log"
    ),
}

#: A run that ran to its own exit and whose stream logs then failed to write.
UNRECORDED_ALONE = {
    "stdout": "",
    "stderr": "",
    "returncode": 0,
    "post_run_error": True,
    "error": "ASH could not write its stream log",
}

DID_NOT_FINISH = FLAG_REASONS["signaled"]
OUTPUT_NOT_RECORDED = (
    ReasonCode.OUTPUT_NOT_RECORDED,
    DEFAULT_SENTENCES[ReasonCode.OUTPUT_NOT_RECORDED],
)


def _refusal(scanner, response) -> ScannerError:
    with pytest.raises(ScannerError) as raised:
        scanner._refuse_flagged_response(dict(response), None)
    return raised.value


def test_the_template_refuses_the_pair_as_a_run_that_did_not_finish(plugin_context):
    error = _refusal(build_scanner(plugin_context), SIGNALED_AND_UNRECORDED)

    reason = reason_of(error)
    assert reason is not None, "the refusal carries no reason"
    assert (reason.code, reason.sentence) == DID_NOT_FINISH
    assert "did not finish" in str(error), str(error)
    assert "could not record" not in str(error), str(error)


def test_control_a_signal_alone_is_a_run_that_did_not_finish(plugin_context):
    error = _refusal(build_scanner(plugin_context), FLAGGED_RESPONSES["signaled"])

    reason = reason_of(error)
    assert reason is not None, "the refusal carries no reason"
    assert (reason.code, reason.sentence) == DID_NOT_FINISH
    assert "did not finish" in str(error), str(error)


def test_control_a_record_failure_alone_is_output_not_recorded(plugin_context):
    error = _refusal(build_scanner(plugin_context), UNRECORDED_ALONE)

    reason = reason_of(error)
    assert reason is not None, "the refusal carries no reason"
    assert (reason.code, reason.sentence) == OUTPUT_NOT_RECORDED
    assert "could not record the scanner's output" in str(error), str(error)


def _template_row(plugin_context, monkeypatch, response):
    """The row of a template scanner whose run answers ``response``."""
    source = Path(plugin_context.source_dir)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    scanner = build_scanner(plugin_context, execute_scan=execute_writing(None))
    monkeypatch.setattr(
        scanner,
        "_run_subprocess",
        lambda command, **kwargs: recorded(scanner, response),
    )
    return scanner, row_of(scanner, source, "stub", monkeypatch)


def test_the_template_row_for_the_pair_reads_did_not_finish(
    plugin_context, monkeypatch
):
    scanner, row = _template_row(plugin_context, monkeypatch, SIGNALED_AND_UNRECORDED)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is not None, "the run kept no flag"
    assert scanner.scan_kept_flag[0] == "signaled", scanner.scan_kept_flag
    assert scanner.scan_post_run_error is not None, "the record failure was not kept"
    assert (row.error_reason_code, row.error_reason) == DID_NOT_FINISH


def test_control_the_template_row_for_a_record_failure_alone(
    plugin_context, monkeypatch
):
    scanner, row = _template_row(plugin_context, monkeypatch, UNRECORDED_ALONE)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is None
    assert (row.error_reason_code, row.error_reason) == OUTPUT_NOT_RECORDED


def test_the_snyk_code_row_for_the_pair_reads_did_not_finish(tmp_path, monkeypatch):
    """snyk-code calls the template's check, so it gives the same answer."""
    scanner, source = build_snyk_code(tmp_path, monkeypatch, SIGNALED_AND_UNRECORDED)

    row = row_of(scanner, source, "snyk-code", monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is not None, "the run kept no flag"
    assert scanner.scan_kept_flag[0] == "signaled", scanner.scan_kept_flag
    assert scanner.scan_post_run_error is not None, "the record failure was not kept"
    assert (row.error_reason_code, row.error_reason) == DID_NOT_FINISH


def test_control_the_snyk_code_row_for_a_record_failure_alone(tmp_path, monkeypatch):
    scanner, source = build_snyk_code(tmp_path, monkeypatch, UNRECORDED_ALONE)

    row = row_of(scanner, source, "snyk-code", monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is None
    assert (row.error_reason_code, row.error_reason) == OUTPUT_NOT_RECORDED
