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
