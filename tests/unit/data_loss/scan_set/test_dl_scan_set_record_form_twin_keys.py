"""Two keys with one record form: the later value stays, and the run says so.

A name that holds a byte which is not UTF-8 is written in the record form (its
lone surrogate as the escape's text). A key that already spells that escape has
the same record form, so the two cannot both be kept. The documented rule is that
the later value stays; these cases hold that rule and require a warning that names
the shared form, never a value. Reading a results file's stored configuration back
is the one place that names not even the form: its keys are that file's own data.
"""

from __future__ import annotations

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ConfigDict

from automated_security_helper.utils.terminal_text import shown_on_one_line
from automated_security_helper.utils.undecodable_text import (
    RecordModel,
    recorded,
    text_of_undecodable,
    texts_of_undecodable,
    undecodables_of_texts,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    dl_settings,
    json_escape_of,
    oversized_text,
    sibling_lists,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
)

pytestmark = pytest.mark.unit

RAW = "k" + chr(0xDCE9)
TWIN = "k" + json_escape_of(chr(0xDCE9))
SIBLINGS = {"alpha": 1, "beta": [2, 3], "gamma": {"g": "x"}}


class _Bag(RecordModel):
    model_config = ConfigDict(extra="allow")

    name: str = "x"


def test_premise_the_raw_key_has_the_twin_as_its_record_form():
    assert text_of_undecodable(RAW) == TWIN


def test_control_a_lone_key_is_written_in_the_record_form_without_a_report(capture):
    document = {
        "alpha": 1,
        RAW: "earlier-" + CANARY,
        "beta": [2, 3],
        "gamma": {"g": "x"},
    }

    result = texts_of_undecodable(document)

    assert result == {
        "alpha": 1,
        TWIN: "earlier-" + CANARY,
        "beta": [2, 3],
        "gamma": {"g": "x"},
    }
    assert list(result) == ["alpha", TWIN, "beta", "gamma"]
    assert_no_ash_warning(capture)


def test_pin_a_one_mebibyte_value_with_a_surrogate_comes_back_in_the_form(capture):
    big = oversized_text(1 << 20) + chr(0xDCE9)
    document = {"alpha": 1, "beta": big, "gamma": 3}

    result = texts_of_undecodable(document)

    assert result["alpha"] == 1 and result["gamma"] == 3
    assert result["beta"] == oversized_text(1 << 20) + json_escape_of(chr(0xDCE9))
    assert_no_ash_warning(capture)


def _needles(capture, *needles):
    record = assert_ash_warning_naming(
        capture, "have one record form", *needles, str(shown_on_one_line(TWIN))
    )
    assert_not_echoed(ash_messages(capture))
    return record


def test_two_keys_of_a_mapping_keep_the_later_value_and_are_reported(capture):
    document = {
        "alpha": 1,
        RAW: "earlier-" + CANARY,
        TWIN: "later",
        "beta": [2, 3],
        "gamma": {"g": "x"},
    }

    result = texts_of_undecodable(document)

    assert_mapping_survives(
        {"alpha": 1, TWIN: "later", "beta": [2, 3], "gamma": {"g": "x"}},
        result,
        bad_key=TWIN,
    )
    assert result[TWIN] == "later"
    _needles(capture, "2 keys of one mapping")


def test_two_keys_of_a_mapping_reversed_keep_the_later_value_and_are_reported(
    capture,
):
    document = {"alpha": 1, TWIN: "earlier-" + CANARY, RAW: "later", "beta": [2, 3]}

    result = texts_of_undecodable(document)

    assert result == {"alpha": 1, TWIN: "later", "beta": [2, 3]}
    _needles(capture, "2 keys of one mapping")


def _warned_once_about_the_extra_names(capture) -> None:
    """The call just made warned once, naming the two extra field names."""
    assert len(ash_warnings(capture)) == 1, ash_messages(capture)
    _needles(capture, "2 extra field names of _Bag")


@pytest.mark.parametrize(
    "twin_first", [False, True], ids=["raw-then-twin", "twin-then-raw"]
)
def test_two_extra_field_names_keep_the_later_value_and_are_reported(
    capture, twin_first
):
    earlier = "earlier-" + CANARY
    names = {RAW: earlier, TWIN: "later"}
    if twin_first:
        names = {TWIN: earlier, RAW: "later"}
    bag = _Bag.model_construct(name="x", alpha=1, **names, omega=3)
    expected = {"name": "x", "alpha": 1, TWIN: "later", "omega": 3}

    # The bag itself is left as it is and each dump or read puts a copy in the
    # form, so each of the three warns once, and the log is cleared between them.
    capture.clear()
    assert bag.model_dump(mode="json") == expected
    _warned_once_about_the_extra_names(capture)

    capture.clear()
    assert json.loads(bag.model_dump_json()) == expected
    _warned_once_about_the_extra_names(capture)

    capture.clear()
    assert (recorded(bag).__pydantic_extra__ or {}) == {
        "alpha": 1,
        TWIN: "later",
        "omega": 3,
    }
    _warned_once_about_the_extra_names(capture)


def test_two_members_of_a_set_are_held_once_and_reported(capture):
    members = frozenset({"alpha", RAW, TWIN, "omega"})

    result = texts_of_undecodable(members)

    assert result == frozenset({"alpha", TWIN, "omega"})
    _needles(capture, "2 members of one set")


@pytest.mark.parametrize(
    "held_first", [False, True], ids=["spelled-then-held", "held-then-spelled"]
)
def test_two_keys_that_read_back_as_one_name_keep_the_later_value_and_are_reported(
    capture, held_first
):
    spelled = "k" + CANARY + json_escape_of(chr(0xDCE9))
    held = "k" + CANARY + chr(0xDCE9)
    first, second = (held, spelled) if held_first else (spelled, held)
    document = {"alpha": 1, first: "earlier-" + CANARY, second: "later", "omega": 3}

    result = undecodables_of_texts(document)

    assert result == {"alpha": 1, held: "later", "omega": 3}
    assert_ash_warning_naming(
        capture,
        "read back as one name",
        "2 keys of one mapping",
        "keeps the value of the last of them",
    )
    # The keys are a results file's own data: no message names one, in either form.
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed(ash_messages(capture), value=json_escape_of(chr(0xDCE9)))


@dl_settings(uses_tmp_path=True)
@given(
    siblings=sibling_lists(st.from_regex(r"[a-z]{1,8}", fullmatch=True)),
    swap=st.booleans(),
    data=st.data(),
)
def test_every_sibling_survives_wherever_the_colliding_pair_sits(
    capture, siblings, swap, data
):
    capture.clear()
    position = data.draw(st.integers(min_value=0, max_value=len(siblings)))
    items = [(name, index) for index, name in enumerate(siblings)]
    pair = [(RAW, "earlier"), (TWIN, "later")]
    if swap:
        pair = [(TWIN, "earlier"), (RAW, "later")]
    items[position:position] = pair

    result = texts_of_undecodable(dict(items))

    expected = {name: index for name, index in items if name not in (RAW, TWIN)}
    expected[TWIN] = "later"
    assert result == expected
    assert [key for key in result if key != TWIN] == siblings
    assert len(ash_warnings(capture)) == 1
    _needles(capture, "2 keys of one mapping")
