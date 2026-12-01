# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A scanner that builds its SARIF from the tool's own JSON keeps a finding whose field it cannot convert.

npm audit, GuardDog, detect-secrets, actionlint and cdk-nag turn the tool's JSON into
SARIF themselves, so the one field the SARIF model refuses (an advisory title that is
null, a link that is "N/A", a line that is 0, a file name that is not Unicode) used to
cost the scanner every finding of the run: the conversion raised, and the scan ended in
ERROR for a reason that was one field of one finding.

Each case here changes one part of the tool's captured JSON and reads it through the
function the scanner converts it with. Assertion 1 is that every other finding is
converted. Assertion 2 is that the part is reported: the scanner's record names its
place in the tool's JSON and the kind of change, never a value from it, or a deliberate
refusal says what it refused and quotes nothing of the document.
"""

from __future__ import annotations

from typing import Any, Callable

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from tests.unit.data_loss.scanner_outputs.catalog import LEAVES_A_RESULT_OUT
from tests.unit.data_loss.scanner_outputs.converters import CONVERTER_FORMATS
from tests.unit.data_loss.scanner_outputs.documents import (
    DocCase,
    DocFormat,
    check_doc_costs_only_itself,
    check_doc_left_out,
    check_doc_refused_and_named,
    doc_grid,
    run_doc_case,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    DROPPED,
    KEPT,
    SUITE_SEED,
    SUITE_SETTINGS,
    repaired,
)

pytestmark = pytest.mark.unit

_FORMATS = {fmt.id: fmt for fmt in CONVERTER_FORMATS}


def _label(fmt: DocFormat) -> str:
    return fmt.label


@pytest.mark.parametrize("fmt", CONVERTER_FORMATS, ids=_label)
def test_the_start_document_converts_clean(fmt: DocFormat, work: Callable) -> None:
    """The control of every case: the tool's capture converts to findings and is
    reported as nothing."""
    outcome = fmt.read(fmt.start(), work)

    assert not outcome.refused, outcome.describe()
    assert outcome.findings, f"the capture of {fmt.label} converts to no finding"
    assert outcome.record is None, outcome.record


@pytest.mark.parametrize(
    ("fmt", "case"), doc_grid(CONVERTER_FORMATS, {"repaired", "kept"})
)
def test_one_bad_field_costs_only_itself(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    check_doc_costs_only_itself(run_doc_case(fmt, case, work))


@pytest.mark.parametrize(("fmt", "case"), doc_grid(CONVERTER_FORMATS, {"refused"}))
def test_a_document_ash_reads_through_is_refused_and_says_so(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    check_doc_refused_and_named(run_doc_case(fmt, case, work))


@pytest.mark.parametrize(("fmt", "case"), doc_grid(CONVERTER_FORMATS, {"left_out"}))
def test_one_unreadable_part_costs_only_itself(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    assert case.id in LEAVES_A_RESULT_OUT
    check_doc_left_out(run_doc_case(fmt, case, work))


# --------------------------------------------------------------------------- #
# Ranges: a line of a finding
# --------------------------------------------------------------------------- #


def _secret(document: Any) -> dict[str, Any]:
    return document[0][1][0]


def _error(document: Any) -> dict[str, Any]:
    return document["errors"][3]


#: The format, the part its line sits in, the field the line is written under, and
#: the place a record writes for it.
_LINES = {
    "F20": (_secret, "line_number", "line_number"),
    "F13": (_error, "line", "errors/3/line"),
}


def _line_case(fmt_id: str, value: int, expect: Any) -> DocCase:
    part, field, at = _LINES[fmt_id]

    def mutate(document: Any) -> str:
        part(document)[field] = value
        return at

    return DocCase(f"R-line-{value}", "R", mutate, expect)


@pytest.mark.parametrize("fmt_id", sorted(_LINES))
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=-(10**6), max_value=-1))
def test_any_line_below_zero_builds_no_region_and_keeps_the_finding(
    fmt_id: str, work: Callable, line: int
) -> None:
    case = _line_case(fmt_id, line, repaired(DROPPED, "region_line_unreadable"))

    check_doc_costs_only_itself(run_doc_case(_FORMATS[fmt_id], case, work))


@pytest.mark.parametrize("fmt_id", sorted(_LINES))
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=1, max_value=2**40))
def test_any_line_from_one_is_read_as_it_stands(
    fmt_id: str, work: Callable, line: int
) -> None:
    case = _line_case(fmt_id, line, KEPT)

    check_doc_costs_only_itself(run_doc_case(_FORMATS[fmt_id], case, work))
