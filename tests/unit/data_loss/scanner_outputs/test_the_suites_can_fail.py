# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The checks of the data-loss suites fail on a reader that deserves it.

A suite that cannot fail guards nothing. Each test here reads a case through a
planted reader instead of a scanner, one that does one thing wrong, and expects the
check the suites use to say so. The reader that does everything right passes them
all, so a check that fails here fails because of the reader and not because it
always fails.
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Callable, Optional

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from tests.unit.data_loss.scanner_outputs.catalog import LEAVES_A_RESULT_OUT
from tests.unit.data_loss.scanner_outputs.converters import CONVERTER_FORMATS
from tests.unit.data_loss.scanner_outputs.cyclonedx import SBOM_FORMATS
from tests.unit.data_loss.scanner_outputs.documents import (
    DocCase,
    DocFormat,
    DocOutcome,
    check_doc_left_out,
    run_doc_case,
)
from tests.unit.data_loss.scanner_outputs.formats import (
    Format,
    Reader,
    read_unmutated,
    run_case,
    start_document,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    BAD,
    DROPPED,
    LEFT_OUT,
    MAX_RESULTS,
    MIN_RESULTS,
    SARIF_BYTE_CASES,
    SARIF_CASES,
    SUITE_SEED,
    SUITE_SETTINGS,
    Case,
    Outcome,
    check_costs_only_itself,
    check_left_out,
    check_refused_and_named,
    line_case,
    repaired,
)

pytestmark = pytest.mark.unit

_PLAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_LINE = repaired(DROPPED, "region_line_unreadable")


def _bad_line() -> Case:
    return line_case(0, _LINE)


def _reader(
    *,
    note: bool = True,
    lose_another: bool = False,
    leak: str = "",
    refuse: bool = False,
) -> Reader:
    """A reader of SARIF that drops each region that starts below line 1.

    It does that rightly by default. *note* False drops the region and says nothing,
    *lose_another* drops a second, valid result as well, *leak* puts text in the
    sentence the report carries, and *refuse* refuses the document instead.
    """

    def read(work: Path, data: bytes, others: list[bytes]) -> Outcome:
        if refuse:
            return Outcome(report=None, refused=True, error="could not read it")
        document = json.loads(data)
        results = document["runs"][0]["results"]
        read_count = len(results)
        elements = []
        for index, result in enumerate(results):
            for location in result.get("locations") or []:
                physical = location.get("physicalLocation") or {}
                region = physical.get("region")
                line = region.get("startLine") if isinstance(region, dict) else None
                if isinstance(line, int) and line < 1:
                    del physical["region"]
                    rule = result.get("ruleId")
                    plain = isinstance(rule, str) and _PLAIN.fullmatch(rule)
                    elements.append(
                        {
                            "action": "dropped",
                            "code": "region_line_unreadable",
                            "pointer": (
                                f"runs/0/results/{index}"
                                "/locations/0/physicalLocation/region"
                            ),
                            "rule_id": rule if plain else None,
                        }
                    )
        if lose_another:
            spared = {int(e["pointer"].split("/")[3]) for e in elements}
            del results[next(i for i in range(len(results)) if i not in spared)]
        record: Optional[dict[str, Any]] = None
        if note and elements:
            record = {
                "results_read": read_count,
                "repaired": len(elements),
                "left_out": 0,
                "changes": [
                    {
                        "action": "dropped",
                        "code": "region_line_unreadable",
                        "count": len(elements),
                    }
                ],
                "elements": elements,
                "elements_not_listed": 0,
            }
            sentence = (
                f"ASH repaired {len(elements)} part of the planted reader's report "
                "that SARIF does not allow (a region with no readable line)."
            )
            document["runs"][0].setdefault("invocations", []).append(
                {
                    "executionSuccessful": True,
                    "toolExecutionNotifications": [
                        {
                            "level": "warning",
                            "message": {"text": f"{sentence} {leak}".strip()},
                        }
                    ],
                }
            )
        return Outcome(report=document, record=record)

    return read


def _format(read: Reader) -> Format:
    return Format(
        id="F00",
        scanner="planted",
        what="a planted reader",
        fixture="scanners/bandit/captured/bandit-1.9.4-m0.sarif",
        read=read,
    )


def test_the_reader_that_does_everything_right_passes_every_check(work: Callable):
    fmt = _format(_reader())

    check_costs_only_itself(run_case(fmt, _bad_line(), work))

    ids, outcome = read_unmutated(fmt, work)
    assert sorted(outcome.identities()) == sorted(ids)
    assert outcome.record is None


def test_a_reader_that_drops_the_element_without_noting_it_fails_assertion_2(
    work: Callable,
):
    trial = run_case(_format(_reader(note=False)), _bad_line(), work)

    with pytest.raises(AssertionError, match="nothing was reported"):
        check_costs_only_itself(trial)


def test_a_reader_that_drops_a_second_valid_finding_fails_assertion_1(work: Callable):
    trial = run_case(_format(_reader(lose_another=True)), _bad_line(), work)

    with pytest.raises(AssertionError, match="findings differ"):
        check_costs_only_itself(trial)


def test_a_reader_that_repeats_the_bad_value_in_its_report_fails(work: Callable):
    case = dataclasses.replace(_bad_line(), bad=BAD)
    trial = run_case(_format(_reader(leak=f"({BAD})")), case, work)

    with pytest.raises(AssertionError, match="bad value reached"):
        check_costs_only_itself(trial)


def test_a_reader_that_refuses_what_it_should_keep_fails(work: Callable):
    trial = run_case(_format(_reader(refuse=True)), _bad_line(), work)

    with pytest.raises(AssertionError, match="was refused"):
        check_costs_only_itself(trial)


def test_a_refusal_that_does_not_say_what_it_refused_fails(work: Callable):
    case = next(c for c in SARIF_CASES if c.id == "M-driver-name-missing")
    trial = run_case(_format(_reader(refuse=True)), case, work)

    with pytest.raises(AssertionError, match="does not say what it is"):
        check_refused_and_named(trial, "not SARIF ASH can read")


def test_a_reader_that_keeps_what_it_should_refuse_fails(work: Callable):
    case = next(c for c in SARIF_CASES if c.id == "M-driver-name-missing")
    trial = run_case(_format(_reader()), case, work)

    with pytest.raises(AssertionError, match="must be refused"):
        check_refused_and_named(trial, "not SARIF ASH can read")


def test_the_left_out_check_fails_on_a_reader_that_refuses_the_report(work: Callable):
    case = next(c for c in SARIF_CASES if c.id == "M-message-missing")
    trial = run_case(_format(_reader(refuse=True)), case, work)

    with pytest.raises(AssertionError, match="cost the whole read"):
        check_left_out(trial)


def test_the_left_out_check_fails_on_a_reader_that_keeps_every_finding(work: Callable):
    case = next(c for c in SARIF_CASES if c.id == "M-message-missing")
    trial = run_case(_format(_reader()), case, work)

    with pytest.raises(AssertionError, match="findings differ"):
        check_left_out(trial)


# --------------------------------------------------------------------------- #
# The left-out check of the documents that are not SARIF
# --------------------------------------------------------------------------- #

_ITEMS = 5
_BAD_ITEM = 2


def _items_document() -> dict[str, Any]:
    return {"items": [{"name": f"item-{index}"} for index in range(_ITEMS)]}


def _replace_the_item(document: Any) -> str:
    document["items"][_BAD_ITEM] = BAD
    return f"items/{_BAD_ITEM}"


def _left_out_case(**fields: Any) -> DocCase:
    """A case that breaks one entry of the planted document so that it must be left out.
    A finding is keyed by its entry's index, which no case changes."""
    return DocCase(
        "N-item-not-an-object", "N", _replace_the_item, LEFT_OUT, bad=BAD, **fields
    )


def _doc_reader(
    *,
    leaves_out: Optional[tuple[int, ...]] = None,
    names: Optional[tuple[str, ...]] = None,
    code: str = "result_unreadable:model_type",
    also_repairs: bool = False,
) -> Callable[[Any, Callable[[], Path]], DocOutcome]:
    """A reader of the planted document that leaves out each entry that is not an
    object, and says so rightly by default.

    *leaves_out* is the entries it leaves out instead, *names* the places it names
    instead, *code* the code it gives, and *also_repairs* adds a second part to the
    record, a repair beside the entry left out.
    """

    def read(document: Any, work: Callable[[], Path]) -> DocOutcome:
        items = document["items"]
        broken = tuple(
            index for index, item in enumerate(items) if not isinstance(item, dict)
        )
        if not broken:
            return DocOutcome(findings=[(f"item-{i}",) for i in range(len(items))])
        out = broken if leaves_out is None else leaves_out
        places = tuple(f"items/{i}" for i in broken) if names is None else names
        elements = [
            {"action": "left_out", "code": code, "pointer": place, "rule_id": None}
            for place in places
        ]
        if also_repairs:
            elements.append(
                {
                    "action": "dropped",
                    "code": "unknown_key",
                    "pointer": "items/0/x",
                    "rule_id": None,
                }
            )
        record = {
            "results_read": len(items),
            "repaired": 1 if also_repairs else 0,
            "left_out": len(out),
            "changes": [{"action": "left_out", "code": code, "count": len(out)}],
            "elements": elements,
            "elements_not_listed": 0,
        }
        findings = [(f"item-{i}",) for i in range(len(items)) if i not in out]
        return DocOutcome(findings=findings, record=record)

    return read


def _doc_trial(read: Any, work: Callable, **case_fields: Any):
    fmt = DocFormat(
        id="F00",
        name="planted",
        what="a planted document reader",
        start=_items_document,
        read=read,
        cases=(),
    )
    return run_doc_case(fmt, _left_out_case(**case_fields), work)


def test_the_document_left_out_check_passes_the_reader_that_does_it_right(
    work: Callable,
):
    check_doc_left_out(_doc_trial(_doc_reader(), work))


def test_the_document_left_out_check_passes_the_reader_that_loses_the_finding_owed(
    work: Callable,
):
    check_doc_left_out(_doc_trial(_doc_reader(), work, lost=(f"item-{_BAD_ITEM}",)))


def test_the_document_left_out_check_fails_on_a_reader_that_leaves_out_another_entry(
    work: Callable,
):
    """It loses one finding, as owed, and names the place of the entry it left out; the
    entry the case broke is not that one."""
    trial = _doc_trial(_doc_reader(leaves_out=(0,), names=("items/0",)), work)

    with pytest.raises(AssertionError, match="the record names the place"):
        check_doc_left_out(trial)


def test_the_document_left_out_check_fails_on_a_reader_that_names_a_wrong_place(
    work: Callable,
):
    trial = _doc_trial(_doc_reader(names=("items/*",)), work)

    with pytest.raises(AssertionError, match="the record names the place"):
        check_doc_left_out(trial)


def test_the_document_left_out_check_fails_on_a_second_part_in_the_record(
    work: Callable,
):
    """The first element is the one owed, and a repair noted beside it was not read."""
    trial = _doc_trial(_doc_reader(also_repairs=True), work)

    with pytest.raises(AssertionError, match="owed one part"):
        check_doc_left_out(trial)


def test_the_document_left_out_check_fails_on_a_code_that_is_not_the_cases(
    work: Callable,
):
    """Any code but an empty one passed."""
    trial = _doc_trial(_doc_reader(code="unrelated_reason"), work)

    with pytest.raises(AssertionError, match="owed left_out result_unreadable"):
        check_doc_left_out(trial)


def test_the_document_left_out_check_fails_when_another_finding_is_lost(
    work: Callable,
):
    """It names the broken entry's place and loses the finding of another entry."""
    trial = _doc_trial(_doc_reader(leaves_out=(0,)), work, lost=(f"item-{_BAD_ITEM}",))

    with pytest.raises(AssertionError, match="the finding left out is"):
        check_doc_left_out(trial)


# --------------------------------------------------------------------------- #
# The tables the suites are built from
# --------------------------------------------------------------------------- #


def test_no_two_cases_share_an_id():
    ids = [case.id for case in SARIF_CASES + SARIF_BYTE_CASES]

    assert len(ids) == len(set(ids))


def test_every_class_of_the_design_has_cases():
    classes = {case.klass for case in SARIF_CASES + SARIF_BYTE_CASES}

    assert classes == set("RMETUOSN")


def test_every_case_owes_one_of_the_four_outcomes():
    kinds = {case.expect.kind for case in SARIF_CASES + SARIF_BYTE_CASES}

    assert kinds == {"repaired", "kept", "left_out", "refused"}


def test_the_left_out_list_is_the_cases_that_leave_a_result_out():
    left_out = {c.id for c in SARIF_CASES if c.expect.kind == "left_out"}
    left_out |= {
        c.id
        for fmt in (*CONVERTER_FORMATS, *SBOM_FORMATS)
        for c in fmt.cases
        if c.expect.kind == "left_out"
    }

    assert LEAVES_A_RESULT_OUT == left_out
    assert left_out, "a suite with no such case checks nothing of the step"


def test_a_start_document_has_results_to_break_and_every_one_is_marked():
    fmt = _format(_reader())

    document, ids = start_document(fmt)

    results = document["runs"][0]["results"]
    assert MIN_RESULTS <= len(results) <= MAX_RESULTS
    assert len(set(ids)) == len(ids) == len(results)
    assert [r["correlationGuid"] for r in results] == ids
    assert [r["properties"]["ash-suite-id"] for r in results] == ids


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #


def _drawn() -> list[tuple[int, str]]:
    drawn: list[tuple[int, str]] = []

    @seed(SUITE_SEED)
    @SUITE_SETTINGS
    @given(st.integers(), st.text())
    def run(number: int, text: str) -> None:
        drawn.append((number, text))

    run()
    return drawn


def test_the_seeded_examples_are_the_same_on_every_run():
    first, second = _drawn(), _drawn()

    assert len(first) >= 10
    assert first == second
