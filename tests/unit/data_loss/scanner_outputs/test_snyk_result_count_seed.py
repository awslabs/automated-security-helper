# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""snyk-code counts only what is a result when it decides that a run found nothing.

snyk exits 1 when it found issues. A run that exits 1 and holds no results has not
shown what it scanned, so the scanner refuses it where it would otherwise read it as a
clean scan. That check counted with ``len()`` of whatever sat where a ``results`` list
belongs: a ``results`` that was text counted as many results as it had characters, one
that was an object counted as many as it had keys, and a ``runs`` that was a number or
``true`` raised a ``TypeError`` that the scan reported as "'int' object is not
iterable". Each passed the check or failed it for a reason that had nothing to do with
the findings, and none of them said which part of the report was out of place.

A result now counts only when it is an object inside a ``results`` list inside a run
that is an object inside the ``runs`` list. A container of any other kind counts for none,
and the count records nothing: what the reader repairs or refuses is the reader's to note.

Every case reads the format's capture, with one part changed, through the real
scanner's ``scan()`` with the tool's run stubbed. The reader reads the report first, at
exit 1 as at exit 0. A report it cannot repair (a field of the wrong type, beside
readable results or not) is refused as not SARIF ASH can read, and the record holds
nothing. A report that reads and holds no result is refused by the count.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Callable

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from tests.unit.data_loss.scanner_outputs.formats import (
    ALPHA_FORMATS,
    Format,
    read_snyk_code_exiting,
    start_document,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    BAD,
    SUITE_SEED,
    SUITE_SETTINGS,
    Outcome,
)

pytestmark = pytest.mark.unit

_SNYK: Format = next(fmt for fmt in ALPHA_FORMATS if fmt.id == "F31")


def _read(document: Any, exit_code: int, work: Callable) -> Outcome:
    return read_snyk_code_exiting(exit_code)(
        work(), json.dumps(document).encode("utf-8"), []
    )


def _with_a_second_run(value: Any) -> tuple[dict[str, Any], list[str]]:
    """The capture with a second run whose ``results`` is *value*, and the identities
    of the findings of the first, which are readable."""
    document, ids = start_document(_SNYK)
    document["runs"].append(
        {"tool": copy.deepcopy(document["runs"][0]["tool"]), "results": value}
    )
    return document, ids


def _elements(outcome: Outcome) -> list[tuple[Any, Any, Any]]:
    return [
        (e["action"], e["code"], e["pointer"])
        for e in (outcome.record or {}).get("elements", [])
    ]


def _leaks(outcome: Outcome) -> list[str]:
    places = {"error": outcome.error, "record": json.dumps(outcome.record)}
    return [name for name, text in places.items() if BAD in text]


def test_the_capture_with_issues_found_is_a_completed_scan(work: Callable) -> None:
    """The control of every case: snyk exits 1, the file holds results, and they are
    all read with nothing reported."""
    document, ids = start_document(_SNYK)

    outcome = _read(document, 1, work)

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(ids)
    assert outcome.record is None


def _results_are(value: Any) -> Callable[[dict[str, Any]], None]:
    def mutate(document: dict[str, Any]) -> None:
        document["runs"][0]["results"] = value

    return mutate


def _results_are_an_object(document: dict[str, Any]) -> None:
    first = document["runs"][0]["results"][0]
    document["runs"][0]["results"] = {"one": first, "two": copy.deepcopy(first)}


def _runs_are(value: Any) -> Callable[[dict[str, Any]], None]:
    def mutate(document: dict[str, Any]) -> None:
        document["runs"] = value

    return mutate


#: A document the reader cannot read, whose count would be none: refused as not SARIF.
_NOTHING_READABLE_AND_NOT_SARIF = {
    "results-text": _results_are(BAD),
    "results-object": _results_are_an_object,
    "runs-number": _runs_are(5),
    "runs-true": _runs_are(True),
    "runs-text": _runs_are(BAD),
}

#: A document the reader reads and that holds no result: refused by the count.
_READABLE_AND_EMPTY = {
    "results-empty": _results_are([]),
    "results-null": _results_are(None),
    "runs-empty": _runs_are([]),
}


@pytest.mark.parametrize("name", sorted(_NOTHING_READABLE_AND_NOT_SARIF))
def test_exit_one_with_a_document_the_reader_cannot_read_is_refused_as_not_sarif(
    name: str, work: Callable
) -> None:
    """snyk said it found issues and the file is not a report ASH can read: refused
    as that, at exit 1 as at exit 0, and nothing is recorded. A ``TypeError``, or a
    count of characters, stood in for it."""
    document, _ = start_document(_SNYK)
    _NOTHING_READABLE_AND_NOT_SARIF[name](document)

    outcome = _read(document, 1, work)

    assert outcome.refused, f"{name}: {outcome.describe()}"
    assert "not SARIF ASH can read" in outcome.error, f"{name}: {outcome.error!r}"
    assert "is not iterable" not in outcome.error, f"{name}: {outcome.error!r}"
    assert outcome.record is None, f"{name}: {outcome.record}"
    assert not _leaks(outcome), f"{name}: the bad value reached {_leaks(outcome)}"


@pytest.mark.parametrize("name", sorted(_READABLE_AND_EMPTY))
def test_exit_one_with_a_readable_document_that_holds_no_result_is_refused_as_holding_none(
    name: str, work: Callable
) -> None:
    """snyk said it found issues and the file, which reads, holds none: refused, with
    that reason."""
    document, _ = start_document(_SNYK)
    _READABLE_AND_EMPTY[name](document)

    outcome = _read(document, 1, work)

    assert outcome.refused, f"{name}: {outcome.describe()}"
    assert "holds no results" in outcome.error, f"{name}: {outcome.error!r}"
    assert not _leaks(outcome), f"{name}: the bad value reached {_leaks(outcome)}"


_UNREADABLE_BESIDE_A_READABLE_RUN = {
    "text": BAD,
    "object": {"one": {"ruleId": "SnykRuleA"}, "two": {"ruleId": BAD}},
    "number": 5,
    "true": True,
    "false": False,
}


@pytest.mark.parametrize("name", sorted(_UNREADABLE_BESIDE_A_READABLE_RUN))
def test_a_run_whose_results_are_not_a_list_is_refused_and_records_no_drop(
    name: str, work: Callable
) -> None:
    """The reader refuses the document: it cannot repair a field of the wrong type.
    Nothing was dropped, so the record holds no drop."""
    document, _ = _with_a_second_run(_UNREADABLE_BESIDE_A_READABLE_RUN[name])

    outcome = _read(document, 1, work)

    assert outcome.refused, f"{name}: {outcome.describe()}"
    assert "not SARIF ASH can read" in outcome.error, f"{name}: {outcome.error!r}"
    assert "holds no results" not in outcome.error, f"{name}: {outcome.error!r}"
    assert _elements(outcome) == [], f"{name}: {outcome.record}"
    assert outcome.record is None, f"{name}: {outcome.record}"
    assert not _leaks(outcome), f"{name}: the bad value reached {_leaks(outcome)}"


@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(
    value=st.one_of(
        st.integers(),
        st.booleans(),
        st.text(max_size=12).map(lambda text: BAD + text),
        st.dictionaries(st.text(max_size=5), st.integers(), max_size=3),
    )
)
def test_any_value_where_the_second_runs_results_belong_is_refused_and_records_none(
    value: Any, work: Callable
) -> None:
    document, _ = _with_a_second_run(value)

    outcome = _read(document, 1, work)

    assert outcome.refused, outcome.describe()
    assert "not SARIF ASH can read" in outcome.error, outcome.error
    assert "is not iterable" not in outcome.error, outcome.error
    assert outcome.record is None, outcome.record
    assert not _leaks(outcome), f"the bad value reached {_leaks(outcome)}"


@pytest.mark.parametrize("runs", [5, True], ids=["number", "true"])
def test_a_runs_field_that_is_not_a_list_is_refused_by_the_reader_with_its_reason(
    runs: Any, work: Callable
) -> None:
    """Exit 0, so the count is not asked: the reader refuses the document and says
    so, where a ``TypeError`` from the pass that adds a rule's CWE to its tags was
    logged as no result."""
    document, _ = start_document(_SNYK)
    document["runs"] = runs

    outcome = _read(document, 0, work)

    assert outcome.refused, outcome.describe()
    assert "not SARIF ASH can read" in outcome.error, outcome.error
    assert "is not iterable" not in outcome.error, outcome.error
