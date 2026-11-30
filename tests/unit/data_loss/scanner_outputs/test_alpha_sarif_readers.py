# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""ferret-scan, snyk-code and trivy-repo cost a scan only the element that is out of spec.

Each of the three reads the SARIF file its tool wrote with the model alone, so one value
the model refuses cost the scanner every finding in the report. Each now reads through
the shared ingest step: the smallest out-of-spec part is dropped or rewritten, the other
findings are kept, and a report that cannot be repaired is refused with a reason that
says what it is, where it used to be logged and returned as no result.

Each case here changes one part of the scanner's captured report and reads the result
through the real scanner's own ``scan()``, with the tool's run stubbed. Assertion 1 is
that every other finding is read. Assertion 2 is that the element is reported: the
scanner's record names its place and the kind of change, or the refusal says that the
report is not SARIF ASH can read.
"""

from __future__ import annotations

from typing import Callable

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from tests.unit.data_loss.scanner_outputs import sarif_checks as checks
from tests.unit.data_loss.scanner_outputs.formats import (
    ALPHA_FORMATS,
    Format,
    grid,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    SUITE_SEED,
    SUITE_SETTINGS,
    Case,
)

pytestmark = pytest.mark.unit

_RESULT = st.sampled_from(checks.RESULTS)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
def test_the_start_document_reads_clean(fmt: Format, work: Callable) -> None:
    checks.the_start_document_reads_clean(fmt, work)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
def test_every_case_builds_on_the_start_document(fmt: Format) -> None:
    checks.every_case_builds_on_the_start_document(fmt)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(ALPHA_FORMATS, checks.ALL_CASES, {"repaired", "kept"})
)
def test_one_bad_element_costs_only_itself(fmt: Format, case: Case, work: Callable):
    checks.one_bad_element_costs_only_itself(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(ALPHA_FORMATS, checks.ALL_CASES, {"refused"})
)
def test_a_part_ash_reads_through_is_refused_and_says_so(
    fmt: Format, case: Case, work: Callable
):
    checks.a_report_that_is_refused_on_purpose_says_so(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(ALPHA_FORMATS, checks.ALL_CASES, {"left_out"})
)
def test_one_unreadable_result_costs_only_itself(
    fmt: Format, case: Case, work: Callable
):
    checks.one_unreadable_result_costs_only_itself(fmt, case, work)


# --------------------------------------------------------------------------- #
# Ranges
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=-(10**6), max_value=0), k=_RESULT)
def test_any_line_below_one_costs_only_the_region(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_below_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=1, max_value=2**40), k=_RESULT)
def test_any_line_from_one_is_read_as_it_stands(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_from_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_message_is_read_as_it_stands(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_message(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_property_name_costs_only_the_property(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_property_name(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", ALPHA_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(k=_RESULT, case_id=st.sampled_from(checks.sampled_case_ids()))
def test_the_result_a_case_breaks_does_not_change_what_the_others_cost(
    fmt: Format, work: Callable, k: int, case_id: str
):
    checks.the_result_a_case_breaks_does_not_change_what_the_others_cost(
        fmt, work, k, case_id
    )
