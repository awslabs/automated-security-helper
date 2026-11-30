# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The one list of cases whose outcome is to leave one unreadable result out.

A result (or a component) that cannot be read without guessing a level, a kind, a
suppression, a message, a type or a name is left out, counted and named, and the rest
of the report is read. The step that does it is the ingest step's isolation
(``isolate=True``) and the converters' own element isolation; the executor's grading
(``output_left_out``) keeps a run that lost a result from reading clean.

Before the step landed these cases were expected failures, because the branch refused
the whole document instead. They are ordinary cases now, and this list is the single
place that names them, so a suite cannot grow a left-out case that no check reads.
"""

from __future__ import annotations

from tests.unit.data_loss.scanner_outputs.converters import CONVERTER_FORMATS
from tests.unit.data_loss.scanner_outputs.cyclonedx import SBOM_FORMATS
from tests.unit.data_loss.scanner_outputs.mutations import SARIF_CASES

LEAVES_A_RESULT_OUT: frozenset[str] = frozenset(
    {case.id for case in SARIF_CASES if case.expect.kind == "left_out"}
    | {
        case.id
        for fmt in (*CONVERTER_FORMATS, *SBOM_FORMATS)
        for case in fmt.cases
        if case.expect.kind == "left_out"
    }
)
