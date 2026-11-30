# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The checks every SARIF format runs, written once and called from the test files.

The shared SARIF read path, the scanners that read a document for each template, batch
or chunk, and the scanners that read their own file all owe the same two things for
every case, so the bodies of those checks live here and each test file chooses the
formats it runs them over.
"""

from __future__ import annotations

from typing import Callable

from tests.unit.data_loss.scanner_outputs.catalog import LEAVES_A_RESULT_OUT
from tests.unit.data_loss.scanner_outputs.formats import (
    Format,
    read_unmutated,
    run_case,
    start_document,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    DROPPED,
    KEPT,
    MIN_RESULTS,
    SARIF_BYTE_CASES,
    SARIF_CASES,
    Case,
    check_costs_only_itself,
    check_left_out,
    check_refused_and_named,
    line_case,
    repaired,
    surrogate_key_case,
    surrogate_text_case,
)

#: Every mutation of a SARIF report: of its document and of its bytes.
ALL_CASES: tuple[Case, ...] = SARIF_CASES + SARIF_BYTE_CASES

#: The results a case may break: any one of the padded start document.
RESULTS = range(MIN_RESULTS)


def label(fmt: Format) -> str:
    return fmt.label


def the_start_document_reads_clean(fmt: Format, work: Callable) -> None:
    """The control of every case: the unmutated report, with the identities planted
    in it, costs no finding and is reported as nothing."""
    owed, outcome = read_unmutated(fmt, work)

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(owed), outcome.describe()
    assert sorted(outcome.identities("properties")) == sorted(owed)
    assert outcome.record is None, outcome.record


def every_case_builds_on_the_start_document(fmt: Format) -> None:
    """A case that cannot be built on a fixture is a fixture that changed shape, and
    is told apart here from a reader that lost something."""
    for case in ALL_CASES:
        document, ids = start_document(fmt)

        pointer = case.build(document, len(ids) // 2)

        assert isinstance(pointer, str) and pointer, case.id
        assert case.to_bytes(document), case.id


def one_bad_element_costs_only_itself(fmt: Format, case: Case, work: Callable) -> None:
    check_costs_only_itself(run_case(fmt, case, work))


def a_report_that_is_refused_on_purpose_says_so(
    fmt: Format, case: Case, work: Callable
) -> None:
    """A part ASH reads or resolves through is out of spec: the report is refused whole,
    with words that name the refusal, and a unit that is refused costs no other."""
    trial = run_case(fmt, case, work)
    check_refused_and_named(trial, fmt.refusal_for(trial.document))
    if fmt.scope:
        # A reader that takes one document for each unit records the unit it could
        # not read as one the tool never evaluated, so the run is not graded clean.
        assert trial.outcome.extra.get("unevaluated"), (
            f"{case.id}: the unit that was refused is not recorded as unevaluated: "
            f"{trial.outcome.describe()}"
        )


def one_unreadable_result_costs_only_itself(
    fmt: Format, case: Case, work: Callable
) -> None:
    assert case.id in LEAVES_A_RESULT_OUT
    check_left_out(run_case(fmt, case, work))


def any_line_below_one(fmt: Format, work: Callable, line: int, k: int) -> None:
    case = line_case(line, repaired(DROPPED, "region_line_unreadable"))
    check_costs_only_itself(run_case(fmt, case, work, k=k))


def any_line_from_one(fmt: Format, work: Callable, line: int, k: int) -> None:
    check_costs_only_itself(run_case(fmt, line_case(line, KEPT), work, k=k))


def a_lone_surrogate_in_a_message(
    fmt: Format, work: Callable, code_point: int, k: int
) -> None:
    check_costs_only_itself(run_case(fmt, surrogate_text_case(code_point), work, k=k))


def a_lone_surrogate_in_a_property_name(
    fmt: Format, work: Callable, code_point: int, k: int
) -> None:
    check_costs_only_itself(run_case(fmt, surrogate_key_case(code_point), work, k=k))


def the_result_a_case_breaks_does_not_change_what_the_others_cost(
    fmt: Format, work: Callable, k: int, case_id: str
) -> None:
    """The same case on any result of the report owes the same: the results around
    the one it breaks, first or last included, come through."""
    case = next(c for c in SARIF_CASES if c.id == case_id)
    trial = run_case(fmt, case, work, k=k)
    if trial.expect.kind in ("repaired", "kept"):
        check_costs_only_itself(trial)
    elif trial.expect.kind == "left_out":
        check_left_out(trial)
    else:
        check_refused_and_named(trial, fmt.refusal_for(trial.document))


def sampled_case_ids() -> list[str]:
    """The ids a property draws a case from, in a fixed order."""
    return sorted(case.id for case in SARIF_CASES)
