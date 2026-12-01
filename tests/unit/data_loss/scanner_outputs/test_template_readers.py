# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A scan that reads one document for each template, batch or chunk loses only the unit that is out of spec.

cfn-guard and cfn-nag are run once for each template and answer a SARIF document on
stdout. cfn-lint writes one SARIF file for a batch of templates, and hadolint answers
one document for each chunk of Dockerfiles. Each unit's document was read by the model
alone, so one value it refuses cost the whole unit, recorded as a target the tool never
evaluated.

Each case here changes one part of the first unit's captured report and reads the
result through the real scanner's own ``scan()``, with the tool's run stubbed. Assertion
1 is that every other finding is read: the rest of that unit when the part can be
repaired, and every other unit's findings when the unit is refused. Assertion 2 is that
the element is reported: the record names the unit by its ordinal and the element by its
place, or the refusal names the unit it could not read.
"""

from __future__ import annotations

from typing import Callable

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from tests.unit.data_loss.scanner_outputs import sarif_checks as checks
from tests.unit.data_loss.scanner_outputs.formats import (
    TEMPLATE_FORMATS,
    Format,
    grid,
    run_case,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    REFUSED,
    SARIF_CASES,
    SUITE_SEED,
    SUITE_SETTINGS,
    Case,
    check_refused_and_named,
)

pytestmark = pytest.mark.unit

_RESULT = st.sampled_from(checks.RESULTS)

_BY_ID = {case.id: case for case in SARIF_CASES}


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
def test_the_start_documents_read_clean(fmt: Format, work: Callable) -> None:
    checks.the_start_document_reads_clean(fmt, work)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
def test_every_case_builds_on_the_start_document(fmt: Format) -> None:
    checks.every_case_builds_on_the_start_document(fmt)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(TEMPLATE_FORMATS, checks.ALL_CASES, {"repaired", "kept"})
)
def test_one_bad_element_costs_only_itself(fmt: Format, case: Case, work: Callable):
    checks.one_bad_element_costs_only_itself(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(TEMPLATE_FORMATS, checks.ALL_CASES, {"refused"})
)
def test_a_unit_ash_reads_through_is_refused_and_says_so(
    fmt: Format, case: Case, work: Callable
):
    checks.a_report_that_is_refused_on_purpose_says_so(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(TEMPLATE_FORMATS, checks.ALL_CASES, {"left_out"})
)
def test_one_unreadable_result_costs_only_itself(
    fmt: Format, case: Case, work: Callable
):
    checks.one_unreadable_result_costs_only_itself(fmt, case, work)


def _repair_then_refusal() -> Case:
    """A region that can be repaired and, in the same document, a driver with no name,
    which cannot: the unit is refused, so the repair changed nothing the report holds."""
    repair = _BY_ID["R-startLine-0"]
    refusal = _BY_ID["M-driver-name-missing"]

    def build(document: dict, k: int) -> str:
        repair.build(document, k)
        return refusal.build(document, k)

    return Case("N-repair-then-refusal", "N", build, REFUSED)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
def test_a_unit_that_is_refused_keeps_none_of_its_repairs(fmt: Format, work: Callable):
    trial = run_case(fmt, _repair_then_refusal(), work)

    check_refused_and_named(trial, fmt.refusal_for(trial.document))
    assert trial.outcome.record is None, (
        f"the repair made on the way to the refusal is counted: {trial.outcome.record}"
    )
    assert trial.outcome.extra.get("unevaluated"), trial.outcome.describe()


# --------------------------------------------------------------------------- #
# Ranges
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=-(10**6), max_value=0), k=_RESULT)
def test_any_line_below_one_costs_only_the_region(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_below_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=1, max_value=2**40), k=_RESULT)
def test_any_line_from_one_is_read_as_it_stands(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_from_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_message_is_read_as_it_stands(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_message(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_property_name_costs_only_the_property(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_property_name(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", TEMPLATE_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(k=_RESULT, case_id=st.sampled_from(checks.sampled_case_ids()))
def test_the_result_a_case_breaks_does_not_change_what_the_others_cost(
    fmt: Format, work: Callable, k: int, case_id: str
):
    checks.the_result_a_case_breaks_does_not_change_what_the_others_cost(
        fmt, work, k, case_id
    )
