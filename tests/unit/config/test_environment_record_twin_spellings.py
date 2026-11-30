# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A mapping that holds two spellings of one key, read against a reference.

``rule_set`` and ``rule-set`` are two keys of one mapping with one normal form. A
reference is read into the key its own path names, as the merge resolves a key among
them (``_Index._references_at``), and the key beside it is shown as written. The
check of a reference's own entry (``_Index._by_shape`` in the copy of a profile a
client patched, and ``_Index._moved``) looked that entry up by the normalized path,
where both keys share one table entry that whichever key was iterated later wrote.
A reference whose own key came first was judged by its twin's text and list: where
the twin's text did not hold the value the client's other entries were read by shape
(the copy was refused), and where it did hold it a value that had moved was written
as text.

A row names where the reference's own key sits in the mapping. ``reference-first``
puts the twin's entries in the shared table. ``reference-last`` is the control:
the reference's own entries were the ones the table kept.
"""

from __future__ import annotations

from typing import Any, Optional, Tuple

import pytest

from automated_security_helper.config.environment_record import (
    EnvironmentReference,
    EnvironmentValueInPath,
    environment_marker,
    record_environment_references,
)

pytestmark = pytest.mark.unit

VALUE = "ash-canary-7f3e-0123456789"
#: A client's entry that holds the value after a path prefix. Read by shape it is
#: the reference's, and a copy refuses it. Beside the reference's own entry it is the
#: client's text.
BEHIND = "/" + VALUE
MARKED = "<from ${ASH_PN}>"

_ORDERS = (("first", True), ("last", False))

#: (row name, the key the reference was written at, the key of the mapping it names,
#: the key beside it).
_WRITTEN_AT = (
    ("underscore", "rule_set", "rule_set", "rule-set"),
    ("dash", "rule-set", "rule-set", "rule_set"),
    # The mapping holds no key spelled as the reference is, and the merge's rule
    # takes its ``-`` to ``_``: it names ``rule_set``, not ``Rule_Set``.
    ("replaced", "rule-set", "rule_set", "Rule_Set"),
)


def _rows(spellings: Tuple[Tuple[str, str, str, str], ...]) -> list[Any]:
    return [
        pytest.param(written, named, twin, first, id=f"{name}-reference-{order}")
        for name, written, named, twin in spellings
        for order, first in _ORDERS
    ]


def _reference(path: Tuple[Any, ...], **written_in: int) -> EnvironmentReference:
    """A reference to ``${ASH_PN}``, which read ``VALUE``, at ``path``. ``written_in``
    is the ``length`` and ``index_at`` of the list its file wrote it in."""
    return EnvironmentReference(path, "${ASH_PN}", VALUE, VALUE, **written_in)


def _mapping(
    named: str, twin: str, mine: Any, theirs: Any, reference_first: bool
) -> dict[str, Any]:
    """One mapping that holds the reference's key and its twin, in the row's order."""
    pairs = [(named, mine), (twin, theirs)]
    return dict(pairs if reference_first else reversed(pairs))


def _client_copy(
    data: dict[str, Any], reference: EnvironmentReference
) -> Tuple[Any, Optional[str]]:
    """The copy of a profile a client patched (``anywhere`` False) as it is written
    to a session, or the key path it was refused at."""
    try:
        copied = record_environment_references(
            data, [reference], mark=lambda text: text, whole_only=True, anywhere=False
        )
    except EnvironmentValueInPath as refused:
        return None, refused.key_path
    return copied, None


@pytest.mark.parametrize("written, named, twin, reference_first", _rows(_WRITTEN_AT))
def test_a_client_copy_reads_a_reference_at_its_own_key_alone(
    written: str, named: str, twin: str, reference_first: bool
) -> None:
    """The copy of a profile a client patched reads a reference whose list position
    is unknown at its own entry alone while that entry holds the value, so an entry
    beside it that holds the value after a path prefix is the client's text. Where
    the mapping holds two spellings of the reference's key, its own entry is the one
    under the key it names, whichever of the two comes first, and the key beside it
    is written as it is."""
    reference = _reference((written, 1))
    assert reference.position_unknown
    mine = [BEHIND, VALUE]
    theirs = ["other.sarif", "second.sarif"]

    copied, refused = _client_copy(
        _mapping(named, twin, mine, theirs, reference_first), reference
    )

    assert refused is None, f"the copy was refused at {refused}"
    # Booleans, so a failure does not print the value.
    alone = copied[named] == [BEHIND, "${ASH_PN}"]
    assert alone, "the reference was not read at its own entry alone"
    beside = copied[twin] == theirs
    assert beside, "the key beside it was read"


@pytest.mark.parametrize(
    "written, named, twin, reference_first", _rows(_WRITTEN_AT[:2])
)
def test_a_client_copy_reads_by_shape_where_its_own_key_has_no_string_at_the_index(
    written: str, named: str, twin: str, reference_first: bool
) -> None:
    """Where the reference's own key holds no string at the reference's index (the
    model moved the value after the patch), the copy reads the reference by shape,
    so the value is never written as text. A string the key beside it holds at that
    index is not the reference's own entry."""
    reference = _reference((written, 1))
    assert reference.position_unknown
    mine = [VALUE]
    theirs = ["other.sarif", VALUE]

    copied, refused = _client_copy(
        _mapping(named, twin, mine, theirs, reference_first), reference
    )

    assert refused is None, f"the copy was refused at {refused}"
    referenced = copied[named] == ["${ASH_PN}"]
    assert referenced, "the value was written as text"
    beside = copied[twin] == theirs
    assert beside, "the key beside it was read"


#: (row name, the reference's index in a list its file wrote with two entries, the
#: list the load left under its key, the list beside it, what a view shows of the
#: first).
_MOVED = (
    (
        "a-length-the-twin-hides",
        1,
        ["new.sarif", "first.sarif", VALUE],
        ["a.sarif", "b.sarif"],
        ["new.sarif", "first.sarif", MARKED],
    ),
    (
        "an-entry-the-twin-holds",
        1,
        ["new.sarif", "first.sarif", VALUE],
        ["a.sarif", VALUE],
        ["new.sarif", "first.sarif", MARKED],
    ),
    (
        "an-entry-the-twin-lacks",
        0,
        [VALUE, BEHIND],
        ["a.sarif", "b.sarif", "c.sarif"],
        [MARKED, BEHIND],
    ),
)


@pytest.mark.parametrize(
    "index, mine, theirs, shown, reference_first",
    [
        pytest.param(index, mine, theirs, shown, first, id=f"{name}-reference-{order}")
        for name, index, mine, theirs, shown in _MOVED
        for order, first in _ORDERS
    ],
)
def test_a_view_asks_the_list_of_the_key_the_reference_names_whether_it_moved(
    index: int, mine: Any, theirs: Any, shown: Any, reference_first: bool
) -> None:
    """A reference its file wrote at an index of a list of two entries has moved when
    the entry at that index no longer holds it and the list is not that long. The
    list that decides is the one under the key the reference names, not the list of
    the key beside it: the entry it holds, and its length."""
    reference = _reference(("rule_set", index), length=2, index_at=1)
    assert not reference.position_unknown
    data = _mapping("rule_set", "rule-set", mine, theirs, reference_first)

    viewed = record_environment_references(data, [reference], mark=environment_marker)

    read = viewed["rule_set"] == shown
    assert read, "the reference was read against the other key's list"
    beside = viewed["rule-set"] == theirs
    assert beside, "the key beside it was read"
