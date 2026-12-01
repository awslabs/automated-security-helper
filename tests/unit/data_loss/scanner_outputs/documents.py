# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The suites of the formats that are not SARIF: a tool's own JSON and a CycloneDX SBOM.

A scanner that builds its SARIF from the tool's JSON, or reads an SBOM, reads one
document with one reader. The cases here take the tool's captured document, change
ONE part of it so that it falls outside what the tool writes or the format allows,
and read it through the scanner's own conversion or reading function. They owe the
same two things as every other suite:

1. every other finding survives: the findings read are the baseline's, less the one
   that holds the bad part only when the case's outcome leaves it out;
2. the bad part is reported and never dropped silently: the scanner's record names
   its place in the tool's document, with the expected action and code, or the
   refusal says what it refused. Neither repeats the bad value.

The outcomes are the four of :mod:`mutations`: ``repaired``, ``kept``, ``left_out``
and ``refused``. A converter's finding is identified by the key its adapter gives it
(a rule, a package, a place), which no case of the format changes.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Hashable, Optional

from tests.unit.data_loss.scanner_outputs.mutations import Expect

#: Changes a document in place and returns the place of the one bad part as a record
#: writes it (``risks/0/threat_code``), without any scope prefix.
Mutate = Callable[[Any], str]

#: How a case sits beside the baseline's findings: ``same`` keeps exactly those, and
#: ``at_least`` allows more (a match a damaged risk no longer accounts for is
#: reported as the match it is).
SAME = "same"
AT_LEAST = "at_least"


@dataclass(frozen=True)
class DocCase:
    """One mutation of a document, and what it owes."""

    id: str
    klass: str
    mutate: Mutate
    expect: Expect
    #: The rule id the record keeps for the part, when it keeps one.
    rule_id: Optional[str] = None
    #: The words a refusal of the document must carry.
    words: str = ""
    #: The text the bad value carries, which no output may repeat.
    bad: str = ""
    findings: str = SAME
    #: For a case that leaves an entry out: the key of the one finding the entry holds,
    #: where the keys of the format tell its findings apart. ``None`` where they do not
    #: (a level or a rule that many findings share): the case then owes only that one
    #: finding is lost, and the record's place says which entry it was.
    lost: Optional[Hashable] = None


@dataclass
class DocOutcome:
    """What reading one document gave."""

    #: One hashable key for each finding read.
    findings: list[Hashable] = field(default_factory=list)
    #: The scanner's record of what the read repaired, or ``None``.
    record: Optional[dict[str, Any]] = None
    refused: bool = False
    error: str = ""

    def describe(self) -> str:
        return (
            f"refused={self.refused} error={self.error!r} "
            f"findings={len(self.findings)} record={self.record}"
        )


#: How a format's reader takes a document: the document and a function that makes a
#: fresh empty directory.
Reader = Callable[[Any, Callable[[], Path]], DocOutcome]


@dataclass(frozen=True)
class DocFormat:
    """One format read from a document, with its cases."""

    id: str
    name: str
    what: str
    #: A fresh copy of the start document, as the reader takes it.
    start: Callable[[], Any]
    read: Reader
    cases: tuple[DocCase, ...]
    #: What a record puts before a pointer when the reader names a unit of its own.
    scope: str = ""

    @property
    def label(self) -> str:
        return f"{self.id}-{self.name}"


@dataclass
class DocTrial:
    """One case run against one format."""

    case: DocCase
    baseline: DocOutcome
    pointer: str
    scope: str
    outcome: DocOutcome

    def findings_owed(self) -> Counter:
        """The baseline's findings, less every one when the document is refused."""
        if self.case.expect.kind in ("left_out", "refused"):
            return Counter()
        return Counter(self.baseline.findings)


def run_doc_case(fmt: DocFormat, case: DocCase, work: Callable[[], Path]) -> DocTrial:
    """Read the start document, then the document *case* changes."""
    baseline = fmt.read(fmt.start(), work)
    assert not baseline.refused, (
        f"{fmt.label}: the start document is refused: {baseline.describe()}"
    )
    assert baseline.record is None, (
        f"{fmt.label}: the start document needs a repair: {baseline.record}"
    )
    document = fmt.start()
    pointer = case.mutate(document)
    return DocTrial(
        case=case,
        baseline=baseline,
        pointer=pointer,
        scope=fmt.scope,
        outcome=fmt.read(document, work),
    )


def _leaks(trial: DocTrial) -> list[str]:
    bad = trial.case.bad
    if not bad:
        return []
    outcome = trial.outcome
    places = {"error": outcome.error, "record": json.dumps(outcome.record)}
    return [name for name, text in places.items() if bad in text]


def _elements(record: Optional[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return [
        (e["action"], e["code"], e["pointer"])
        for e in (record or {}).get("elements", [])
    ]


def _survivors(trial: DocTrial) -> None:
    case, outcome = trial.case, trial.outcome
    got, owed = Counter(outcome.findings), trial.findings_owed()
    lost = owed - got
    assert not lost, (
        f"{case.id}: findings were lost: {dict(lost)}; read {dict(got)}; "
        f"{outcome.describe()}"
    )
    if case.findings == SAME:
        extra = got - owed
        assert not extra, f"{case.id}: findings were added: {dict(extra)}"


def check_doc_costs_only_itself(trial: DocTrial) -> None:
    """Assertions 1 and 2 for a case that keeps every finding."""
    case, outcome, expect = trial.case, trial.outcome, trial.case.expect
    assert not outcome.refused, (
        f"{case.id}: the read was refused, and every finding with it: "
        f"{outcome.describe()}"
    )
    _survivors(trial)
    if expect.kind == "kept":
        assert outcome.record is None, (
            f"{case.id}: the reader takes this value as it stands, yet the record "
            f"says something: {outcome.record}"
        )
    else:
        record = outcome.record
        assert record is not None, f"{case.id}: nothing was reported"
        owed = [(expect.action, expect.code, trial.scope + trial.pointer)]
        assert _elements(record) == owed, (
            f"{case.id}: the record names {_elements(record)}, owed {owed}"
        )
        assert (record["repaired"], record["left_out"]) == (1, 0), (
            f"{case.id}: counts {record['repaired']}/{record['left_out']}, owed 1/0"
        )
        if case.rule_id is not None:
            kept = [e["rule_id"] for e in record["elements"]]
            assert kept == [case.rule_id], f"{case.id}: rule ids {kept}"
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"


def check_doc_refused_and_named(trial: DocTrial) -> None:
    """A case this branch refuses: loudly, with words that name the refusal."""
    case, outcome = trial.case, trial.outcome
    assert outcome.refused, (
        f"{case.id}: this branch has no way to read the part, so the document must "
        f"be refused, and it was not: {outcome.describe()}"
    )
    assert case.words, f"{case.id}: a refused case names the words of its refusal"
    assert case.words in outcome.error, (
        f"{case.id}: the refusal does not say what it is: {outcome.error!r}"
    )
    assert not outcome.findings, f"{case.id}: a refused read gave findings"
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"


def check_doc_left_out(trial: DocTrial) -> None:
    """The case where the branch leaves the unreadable part out and says so: every
    other finding survives, and the record counts the part and names it, once, with the
    action and the code the case owes and the place the case broke.

    The place is the entry that was left out, as the record writes it. A case that
    leaves out the wrong entry, writes the wrong place, notes a second part or gives
    another code does not pass: the check read only the first element, required the code
    to be anything, and tested the place with ``startswith`` of a scope that is empty for
    every converter, so every place passed.
    """
    case, outcome, expect = trial.case, trial.outcome, trial.case.expect
    assert not outcome.refused, (
        f"{case.id}: one unreadable part cost the whole read: {outcome.describe()}"
    )
    got = Counter(outcome.findings)
    lost = Counter(trial.baseline.findings) - got
    assert sum(lost.values()) == 1, (
        f"{case.id}: exactly the finding of the bad part should be left out: "
        f"{outcome.describe()}"
    )
    if case.lost is not None:
        assert lost == Counter([case.lost]), (
            f"{case.id}: the finding left out is {dict(lost)}, owed {case.lost!r}"
        )
    record = outcome.record
    assert record is not None, f"{case.id}: nothing was reported"
    assert record["left_out"] == 1, f"{case.id}: left out {record['left_out']}, owed 1"
    elements = _elements(record)
    assert len(elements) == 1, (
        f"{case.id}: the record names {len(elements)} parts, owed one part: {elements}"
    )
    (action, code, pointer) = elements[0]
    assert action == expect.action and code.startswith(expect.code), (
        f"{case.id}: the record names {action} {code}, "
        f"owed {expect.action} {expect.code}"
    )
    owed = trial.scope + trial.pointer
    assert pointer == owed, (
        f"{case.id}: the record names the place {pointer!r}, owed {owed!r}"
    )
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"


def doc_grid(formats: tuple[DocFormat, ...], kinds: set[str]) -> list[Any]:
    """Every (format, case) whose outcome is one of *kinds*, as test parameters."""
    import pytest

    params = []
    for fmt in formats:
        for case in fmt.cases:
            if case.expect.kind in kinds:
                params.append(pytest.param(fmt, case, id=f"{fmt.label}-{case.id}"))
    return params
