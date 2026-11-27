"""The one list of cases that wait for the step that leaves an unreadable result out.

A result (or a component) that cannot be read without guessing a level, a kind, a
suppression, a message, a type or a name is left out and counted by a branch that has
the step that does it. This branch has not, so it refuses the whole document loudly
instead, and the cases that need the step are expected failures: ``xfail`` with
``strict=True``, so the day the step lands they fail until their marks come off.

The expected failures of every suite are drawn from :data:`NEEDS_THE_LEFT_OUT_STEP`
and nowhere else: SARIF cases, converter cases and SBOM cases alike.
"""

from __future__ import annotations

import pytest

from tests.unit.data_loss.scanner_outputs.converters import CONVERTER_FORMATS
from tests.unit.data_loss.scanner_outputs.cyclonedx import SBOM_FORMATS
from tests.unit.data_loss.scanner_outputs.mutations import SARIF_CASES

NEEDS_THE_LEFT_OUT_STEP: frozenset[str] = frozenset(
    {case.id for case in SARIF_CASES if case.expect.kind == "left_out"}
    | {
        case.id
        for fmt in (*CONVERTER_FORMATS, *SBOM_FORMATS)
        for case in fmt.cases
        if case.expect.kind == "left_out"
    }
)

#: Marks a case that needs the step. ``raises`` keeps a fault of the suite itself from
#: reading as the expected failure.
NOT_YET = pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "needs the step that leaves one unreadable result out and says so; this "
        "branch refuses the document whole instead (see NEEDS_THE_LEFT_OUT_STEP)"
    ),
)
