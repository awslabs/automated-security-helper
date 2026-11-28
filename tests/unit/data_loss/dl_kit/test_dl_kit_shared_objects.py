"""A fixture that uses one object at two places: the builders change one place.

A deep copy keeps such an object as one object, so a builder that changed it at
/a changed it at /b too, and YAML text of it was written as an anchor and an
alias. The controls run the same rows on two equal objects that are not shared.
"""

import copy
import json

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import (
    json_text_with_repeated_member,
    with_item,
    with_member,
    with_value_at,
    without_member,
    yaml_text,
)

pytestmark = pytest.mark.unit


def _two_places(value, *, shared):
    """A document that holds *value* at /a and at /b: one object used twice when
    *shared*, two equal objects when not."""
    return {"a": value, "b": value if shared else copy.deepcopy(value)}


# Builder name -> (what both places hold, the builder run on /a, what /b must still
# hold afterwards).
CASES = {
    "with_value_at": (
        lambda: {"x": 1},
        lambda document: with_value_at(document, "/a/x", 2),
        {"x": 1},
    ),
    "without_member": (
        lambda: {"x": 1},
        lambda document: without_member(document, "/a/x"),
        {"x": 1},
    ),
    "with_member": (
        lambda: {"x": 1},
        lambda document: with_member(document, "/a", "y", 2),
        {"x": 1},
    ),
    "with_item": (
        lambda: [1, 2],
        lambda document: with_item(document, "/a", 0, 9),
        [1, 2],
    ),
}


@pytest.mark.parametrize("name", list(CASES))
def test_a_builder_leaves_the_other_place_of_a_shared_object_alone(name):
    make, build, untouched = CASES[name]
    document = _two_places(make(), shared=True)
    assert document["a"] is document["b"], "the input must share one object"

    changed = build(document)

    assert changed["b"] == untouched, (
        f"{name} changed /b too: the copy kept /a and /b as one object; "
        f"/b reads {changed['b']!r} and held {untouched!r}"
    )


@pytest.mark.parametrize("name", list(CASES))
def test_control_two_equal_objects_that_are_not_shared_stay_apart(name):
    make, build, untouched = CASES[name]
    document = _two_places(make(), shared=False)
    assert document["a"] is not document["b"]
    assert document["a"] == document["b"]

    changed = build(document)

    assert changed["b"] == untouched, (
        f"{name} changed /b of a document whose two places are separate objects"
    )


def test_yaml_text_writes_an_object_used_twice_out_in_full():
    text = yaml_text(_two_places({"x": 1}, shared=True))

    assert "&id" not in text and "*id" not in text, (
        f"yaml_text wrote an anchor or an alias for an object used twice: {text!r}"
    )


def test_control_yaml_text_of_two_equal_objects_has_no_anchor_and_reads_the_same():
    text = yaml_text(_two_places({"x": 1}, shared=False))

    assert text == "a:\n  x: 1\nb:\n  x: 1\n"


def test_the_repeated_member_text_reads_as_the_value_with_value_at_returns():
    document = _two_places({"x": 1}, shared=True)

    read = json.loads(json_text_with_repeated_member(document, "/a/x", 2))
    expected = with_value_at(document, "/a/x", 2)

    assert read == expected, (
        f"json.loads of the repeated-member text reads {read!r}, "
        f"but with_value_at gives {expected!r}"
    )


def test_control_the_repeated_member_text_of_two_equal_objects_reads_the_same():
    document = _two_places({"x": 1}, shared=False)

    read = json.loads(json_text_with_repeated_member(document, "/a/x", 2))
    expected = with_value_at(document, "/a/x", 2)

    assert read == expected == {"a": {"x": 2}, "b": {"x": 1}}
