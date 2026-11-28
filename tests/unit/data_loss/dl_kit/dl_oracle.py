"""Assertions for out-of-spec input tests: what must survive, what must be said.

Every failure message lists what WAS seen, so a red test explains itself.
Import by dotted path:

    from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

``capture`` is the fixture of tests/unit/conftest.py: it routes the ``ash``
logger into caplog at WARNING, which ``capture.records`` holds, and keeps every
record the logger emits at DEBUG or higher in a second list. Plain caplog sees
nothing from that logger. ``captured_messages`` reads the first view, for a check
on what the run said; ``ash_messages`` reads both, for a check that a value is not
echoed.
"""

import logging
import operator
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, NoReturn, Optional, Sequence

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import CANARY


def _fail(message: str) -> NoReturn:
    raise AssertionError(message)


def ash_warnings(capture: Any) -> list[logging.LogRecord]:
    """The records on the ``ash`` logger (or a child of it) at WARNING or higher."""
    return [
        record
        for record in capture.records
        if record.levelno >= logging.WARNING
        and (record.name == "ash" or record.name.startswith("ash."))
    ]


def ash_messages(capture: Any) -> list[str]:
    """The message of every record the run emitted, at any level.

    ``capture.records`` (WARNING or higher, from any logger, or every level once a
    test lowers the handler's level) and then the ash logger's DEBUG and INFO
    records that the fixture keeps below it, each record once. For a check that a
    value is not echoed; a check on what the run said, such as a text, a count or
    an order, reads ``captured_messages``. An object that is not that fixture
    keeps no record below its level, so it is refused, not read as a quiet run.
    """
    every = getattr(capture, "every_level_records", None)
    if every is None:
        raise TypeError(
            "ash_messages needs the capture fixture of tests/unit/conftest.py; "
            "this object keeps no record below its level"
        )
    below = capture.handler.level
    records = [*capture.records, *(r for r in every if r.levelno < below)]
    return [record.getMessage() for record in records]


def captured_messages(capture: Any) -> list[str]:
    """The message of every record the capture fixture kept (``capture.records``):
    the WARNING view, from any logger. For a check on what the run said, such as a
    text, a count or an order; a check that a value is not echoed reads
    ``ash_messages``."""
    return [record.getMessage() for record in capture.records]


def _seen(records: Sequence[logging.LogRecord]) -> str:
    if not records:
        return "none"
    return "; ".join(
        f"{record.levelname} {record.name}: {record.getMessage()}" for record in records
    )


def assert_no_ash_warning(capture: Any) -> None:
    found = ash_warnings(capture)
    if found:
        _fail(
            f"expected no WARNING or higher record from the ash logger; seen: {_seen(found)}"
        )


def assert_ash_warning_naming(capture: Any, *needles: str) -> logging.LogRecord:
    """The first WARNING-or-higher ``ash`` record whose message holds every needle."""
    found = ash_warnings(capture)
    for record in found:
        message = record.getMessage()
        if all(needle in message for needle in needles):
            return record
    _fail(
        "no WARNING or higher record from the ash logger names "
        f"{list(needles)!r}; seen: {_seen(found)}"
    )


def assert_not_echoed(texts: Iterable[str], value: str = CANARY) -> None:
    """No text holds *value*: a message that names an element must not repeat
    the element's value."""
    for position, text in enumerate(texts):
        if value in str(text):
            _fail(f"the value {value!r} is echoed in text {position}: {str(text)!r}")


def _describe(position: int, element_key: Any) -> str:
    return f"position {position} (key {element_key!r})"


def assert_siblings_survive(
    expected: Sequence[Any],
    actual: Sequence[Any],
    *,
    bad_index: Optional[int],
    key: Callable[[Any], Any] = lambda element: element,
    same: Callable[[Any, Any], bool] = operator.eq,
) -> None:
    """Every sibling of the bad one is in *actual*, in order, unchanged.

    ``bad_index`` None: *actual* matches *expected* element by element.
    Otherwise every expected element except ``expected[bad_index]`` appears in
    *actual*, in order, matched by ``key()`` and equal by ``same()``; *actual*
    may hold at most one more element, and only one whose ``key()`` equals the
    bad element's (the bad element kept as written). That element is compared
    with ``same(expected[bad_index], it)``, so ``expected[bad_index]`` must be
    the bad element as the input wrote it (the mutated value), not the control
    one. The elements of *expected* are taken to be distinct by ``same()``.

    A ``bad_index`` that is not a position of *expected* (negative, or past its
    end) is refused with a ValueError that names it, since it would take a
    survivor for the bad element or no element for it.
    """
    if bad_index is not None and not 0 <= bad_index < len(expected):
        raise ValueError(
            f"bad_index {bad_index} is not a position of expected "
            f"(0 to {len(expected) - 1})"
        )
    problems: list[str] = []
    wanted = [
        (index, element) for index, element in enumerate(expected) if index != bad_index
    ]
    pool = list(enumerate(actual))
    matched_positions: list[int] = []
    # The survivors are matched first, so a survivor that shares the bad
    # element's key is never confused with it. Among the candidates with the
    # survivor's key, one that is equal to it wins over one that is not.
    for index, element in wanted:
        want_key = key(element)
        slots = [
            slot
            for slot, (_, candidate) in enumerate(pool)
            if key(candidate) == want_key
        ]
        if not slots:
            problems.append(
                f"missing: expected {_describe(index, want_key)} is not in actual"
            )
            continue
        chosen = next(
            (slot for slot in slots if same(element, pool[slot][1])), slots[0]
        )
        position, candidate = pool.pop(chosen)
        matched_positions.append(position)
        if not same(element, candidate):
            problems.append(
                f"changed: expected {_describe(index, want_key)} differs in actual "
                f"position {position}: expected {element!r}, actual {candidate!r}"
            )
    if bad_index is not None:
        bad_element = expected[bad_index]
        bad_key = key(bad_element)
        for slot, (position, candidate) in enumerate(pool):
            if key(candidate) == bad_key:
                del pool[slot]
                if not same(bad_element, candidate):
                    problems.append(
                        f"changed: the bad element {_describe(bad_index, bad_key)} "
                        f"was rewritten in actual position {position}: "
                        f"expected {bad_element!r}, actual {candidate!r}"
                    )
                break
    for position, candidate in pool:
        problems.append(f"unexpected: actual {_describe(position, key(candidate))}")
    if matched_positions != sorted(matched_positions):
        problems.append(
            f"reordered: the survivors appear in actual at positions {matched_positions}"
        )
    if problems:
        _fail(
            "; ".join(problems)
            + f"\nexpected keys: {[key(e) for e in expected]!r}"
            + f"\nactual keys: {[key(a) for a in actual]!r}"
        )


def assert_mapping_survives(
    expected: Mapping, actual: Mapping, *, bad_key: Optional[str]
) -> None:
    """Every key of *expected* except *bad_key* is in *actual* with an equal
    value; *bad_key* may be absent or kept exactly as written; no other key is
    added."""
    problems: list[str] = []
    for name, value in expected.items():
        if name == bad_key:
            if name in actual and actual[name] != value:
                problems.append(
                    f"changed: the bad key {name!r} was rewritten to {actual[name]!r}"
                )
        elif name not in actual:
            problems.append(f"missing: key {name!r}")
        elif actual[name] != value:
            problems.append(
                f"changed: key {name!r}: expected {value!r}, actual {actual[name]!r}"
            )
    for name in actual:
        if name not in expected:
            problems.append(f"unexpected: key {name!r}")
    if problems:
        _fail(
            "; ".join(problems)
            + f"\nexpected keys: {list(expected)!r}\nactual keys: {list(actual)!r}"
        )


def assert_refusal(excinfo: "pytest.ExceptionInfo", kind: type, *needles: str) -> None:
    """The refusal is a *kind*, names every needle, and does not echo the canary."""
    text = str(excinfo.value)
    if not issubclass(excinfo.type, kind):
        _fail(f"expected a {kind.__name__}, got {excinfo.type.__name__}: {text}")
    missing = [needle for needle in needles if needle not in text]
    if missing:
        _fail(f"the refusal does not name {missing!r}; it reads: {text}")
    if CANARY in text:
        _fail(f"the refusal echoes the value {CANARY!r}; it reads: {text}")


def assert_bytes_unchanged(path: Path, before: bytes) -> None:
    """The file still holds exactly *before*: it was not rewritten."""
    now = path.read_bytes()
    if now != before:
        _fail(
            f"{path.name} was rewritten: {len(before)} bytes before, {len(now)} bytes now"
        )
