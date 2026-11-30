# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""An overriding scanner's refused exit code names the flag its run kept.

actionlint, hadolint and snyk-code override ``scan()`` and refuse the exit code their
tool returned when it is outside the set they accept. A run that kept a flag (a
cancel, a rejected result, a tool a signal ASH did not send ended) has an exit code
ASH chose for it: 130, 125, or 128 plus the signal's number. The tool never returned
it, and the scan phase reads such a run by its flag. A reason a raise site records
outranks the phase's own reading of the flag, so a site that recorded the reason of
the exit code replaced the flag's: the row said ``exit_code_rejected`` where the phase
said ``cancelled``, ``result_rejected`` or ``did_not_finish``.

Each row below is one scanner's real ``scan()`` through the scan phase's executor,
over a tool run that kept one flag. Its reason code and sentence must be what the
phase derives for that flag alone. snyk-code refuses a signaled run earlier, in the
template's flagged-response check, so only a cancel and a rejected result reach its
exit-code refusal. The control runs the same scanners over a tool that exited with a
code outside the accepted set and kept no flag: the exit code is then the cause.
"""

from __future__ import annotations

import sys

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.core.phases.scanner_executor import _kept_flag_reason
from tests.unit.plugin_modules.override_scanner_runs import (
    FLAG_REASONS,
    FLAGGED_RESPONSES,
    build_actionlint,
    build_hadolint,
    build_snyk_code,
    row_of,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: Each scanner: how to build it, and the flags its exit-code refusal reads.
SCANNERS = {
    "actionlint": (build_actionlint, ("cancelled", "result_rejected", "signaled")),
    "hadolint": (build_hadolint, ("cancelled", "result_rejected", "signaled")),
    "snyk-code": (build_snyk_code, ("cancelled", "result_rejected")),
}

CASES = [
    pytest.param(name, flag, id=f"{name}-{flag}")
    for name, (_, flags) in SCANNERS.items()
    for flag in flags
]

#: What a run that kept no flag and exited 2, outside every accepted set here, says.
REJECTED_EXIT_CODE_SENTENCE = (
    "its tool exited with code 2, which this scanner does not accept as a completed "
    "run, so its results file is not graded"
)


@pytest.mark.parametrize("flag", sorted(FLAG_REASONS))
def test_the_expected_reasons_are_what_the_phase_derives_for_the_flag(flag):
    """The table the rows below are held to is the phase's own reading of the flag,
    and not a copy that could drift from it."""
    reason = _kept_flag_reason((flag, "recorded by the run"), object(), None, ())

    assert (reason.code, reason.sentence) == FLAG_REASONS[flag]


@pytest.mark.parametrize(("name", "flag"), CASES)
def test_the_row_names_the_flag_the_run_kept(name, flag, tmp_path, monkeypatch):
    build = SCANNERS[name][0]
    scanner, source = build(tmp_path, monkeypatch, FLAGGED_RESPONSES[flag])

    row = row_of(scanner, source, name, monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is not None, "the run kept no flag"
    assert scanner.scan_kept_flag[0] == flag, scanner.scan_kept_flag
    code, sentence = FLAG_REASONS[flag]
    assert (row.error_reason_code, row.error_reason) == (code, sentence)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_rejected_exit_code_with_no_flag_is_the_exit_code(
    name, tmp_path, monkeypatch
):
    build = SCANNERS[name][0]
    scanner, source = build(
        tmp_path, monkeypatch, {"stdout": "", "stderr": "", "returncode": 2}
    )

    row = row_of(scanner, source, name, monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert scanner.scan_kept_flag is None
    assert row.error_reason_code == ReasonCode.EXIT_CODE_REJECTED
    assert row.error_reason == REJECTED_EXIT_CODE_SENTENCE
