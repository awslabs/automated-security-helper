# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The reason an override refuses an exit code with is the one the template gives.

A scanner that overrides ``scan()`` raises where the template would, and a reason a
raise site records outranks the scan phase's own reading of the run. So the helper
the overrides call, ``_exit_code_refusal_reason``, has to say what the template says
for the same run.

For a run that kept a flag (cancelled, a rejected result, a tool a signal ASH did not
send ended) the exit code is one ASH chose, and the cause is the flag. For a run that
kept none, the cause is the code the tool returned.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.exceptions import FailureReason, ReasonCode
from tests.unit.base.scanner_support import build_scanner
from tests.unit.plugin_modules.override_scanner_runs import (
    FLAG_REASONS,
    FLAGGED_RESPONSES,
    recorded,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("flag", sorted(FLAG_REASONS))
def test_the_refusal_reason_of_a_flagged_run_is_the_flags(plugin_context, flag):
    scanner = build_scanner(plugin_context)
    recorded(scanner, FLAGGED_RESPONSES[flag])
    assert scanner.scan_kept_flag is not None, "the run kept no flag"
    assert scanner.scan_kept_flag[0] == flag, scanner.scan_kept_flag

    reason = scanner._exit_code_refusal_reason()

    assert (reason.code, reason.sentence) == FLAG_REASONS[flag]


def test_control_the_refusal_reason_of_a_run_with_no_flag_names_its_code(
    plugin_context,
):
    scanner = build_scanner(plugin_context)
    recorded(scanner, {"stdout": "", "stderr": "", "returncode": 2})
    assert scanner.scan_kept_flag is None

    reason = scanner._exit_code_refusal_reason()

    assert reason == FailureReason(
        ReasonCode.EXIT_CODE_REJECTED,
        "its tool exited with code 2, which this scanner does not accept as a "
        "completed run, so its results file is not graded",
    )
