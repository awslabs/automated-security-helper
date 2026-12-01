# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A report that holds no SARIF run is refused as the template refuses it.

``_refuse_a_report_with_no_run`` is what an overriding scanner calls once it has read
its tool's SARIF. Every field of a SARIF log is optional, so ``{}`` and a log whose list
of runs is empty both validate, and a run is a scan: a log with none is no scan, not a
scan that found nothing. The template raises ``results_no_run`` for such a document.
An override that returned the report left the scan phase to refuse it as
``result_ungradable``, a reason about the result ASH was handed and not about the file.

The code and the sentence are the template's for a document that validates with no run.
For one that reading the file repaired down to no run, the helper gives the repaired
wording first, which the template's own check does not: the code is the same.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.schemas.scanner_output_ingest import ingest_sarif
from tests.unit.base.scanner_support import build_scanner

pytestmark = pytest.mark.unit

RUNLESS = {
    "an empty object": {},
    "a log whose list of runs is empty": {"version": "2.1.0", "runs": []},
}

WITH_A_RUN = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "tool"}}, "results": []}],
}


@pytest.mark.parametrize("kind", sorted(RUNLESS))
def test_a_report_with_no_run_is_refused_with_the_reason(plugin_context, kind):
    scanner = build_scanner(plugin_context)
    report = ingest_sarif(RUNLESS[kind], scanner._ingest_record, isolate=True)

    with pytest.raises(ScannerError) as raised:
        scanner._refuse_a_report_with_no_run(report)

    assert reason_of(raised.value) == FailureReason(ReasonCode.RESULTS_NO_RUN)
    assert str(raised.value) == DEFAULT_SENTENCES[ReasonCode.RESULTS_NO_RUN]


def test_control_a_report_with_a_run_is_not_refused(plugin_context):
    scanner = build_scanner(plugin_context)
    report = ingest_sarif(WITH_A_RUN, scanner._ingest_record, isolate=True)

    assert scanner._refuse_a_report_with_no_run(report) is None


def test_a_report_that_repair_left_with_no_run_keeps_the_sentence_that_says_so(
    plugin_context,
):
    """The repaired-report refusal comes first, so its own sentence is the one kept.

    Reading the log changed it (a part the model does not define was dropped) and it
    holds no run once that was done: the sentence names the repair, as it did before
    the plain refusal existed.
    """
    scanner = build_scanner(plugin_context)
    scanner._ingest_record.note("dropped", "unknown_property", ("runs", 0))
    report = SarifReport(version="2.1.0", runs=[])

    with pytest.raises(ScannerError) as raised:
        scanner._refuse_a_report_with_no_run(report)

    assert reason_of(raised.value).code == ReasonCode.RESULTS_NO_RUN
    assert "set aside" in str(raised.value), str(raised.value)
