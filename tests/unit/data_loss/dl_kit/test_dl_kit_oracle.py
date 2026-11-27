import logging

import pytest

from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.repeated_keys import RepeatedKey, RepeatedKeyError
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_bytes
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    assert_siblings_survive,
)

pytestmark = pytest.mark.unit


# The ash logger through the capture fixture.


def test_a_warning_on_the_ash_logger_is_found(capture):
    ASH_LOGGER.warning("entry 2 of items.json was refused")
    records = ash_warnings(capture)
    assert [record.getMessage() for record in records] == [
        "entry 2 of items.json was refused"
    ]
    assert assert_ash_warning_naming(capture, "entry 2", "items.json") is records[0]


def test_a_warning_on_a_child_of_the_ash_logger_is_found(capture):
    logging.getLogger(ASH_LOGGER.name + ".child").error("child record for entry 3")
    assert len(ash_warnings(capture)) == 1
    assert_ash_warning_naming(capture, "entry 3")


def test_a_warning_on_another_logger_is_not_an_ash_warning(capture):
    logging.getLogger("elsewhere").warning("entry 4 was refused")
    assert ash_warnings(capture) == []
    assert "entry 4 was refused" in ash_messages(capture)
    assert_no_ash_warning(capture)
    with pytest.raises(AssertionError):
        assert_ash_warning_naming(capture, "entry 4")


def test_a_debug_and_an_info_record_are_not_warnings(capture):
    capture.set_level(logging.DEBUG, logger=ASH_LOGGER.name)
    ASH_LOGGER.debug("debug about entry 5")
    ASH_LOGGER.info("info about entry 5")
    assert ash_warnings(capture) == []
    assert len(ash_messages(capture)) == 2
    assert_no_ash_warning(capture)
    with pytest.raises(AssertionError):
        assert_ash_warning_naming(capture, "entry 5")


def test_the_naming_failure_lists_every_message_seen(capture):
    ASH_LOGGER.warning("first thing went wrong")
    ASH_LOGGER.error("second thing went wrong")
    with pytest.raises(AssertionError) as raised:
        assert_ash_warning_naming(capture, "third")
    text = str(raised.value)
    assert "first thing went wrong" in text
    assert "second thing went wrong" in text
    assert "['third']" in text


def test_the_naming_failure_says_none_when_nothing_was_logged(capture):
    with pytest.raises(AssertionError, match="seen: none"):
        assert_ash_warning_naming(capture, "anything")


def test_every_needle_must_be_in_one_record(capture):
    ASH_LOGGER.warning("alpha only")
    ASH_LOGGER.warning("beta only")
    with pytest.raises(AssertionError):
        assert_ash_warning_naming(capture, "alpha", "beta")
    ASH_LOGGER.warning("alpha and beta")
    assert assert_ash_warning_naming(capture, "alpha", "beta").getMessage() == (
        "alpha and beta"
    )


def test_assert_no_ash_warning_lists_what_it_saw(capture):
    ASH_LOGGER.warning("something was dropped")
    with pytest.raises(AssertionError, match="something was dropped"):
        assert_no_ash_warning(capture)


# Echo.


def test_the_canary_in_any_text_is_an_echo():
    assert_not_echoed(["entry 2 refused", "key 'a' repeats"])
    with pytest.raises(AssertionError, match="text 1"):
        assert_not_echoed(["fine", f"bad value {CANARY}"])
    assert_not_echoed(["has other"], value="absent")
    with pytest.raises(AssertionError):
        assert_not_echoed(["has other"], value="other")


# Siblings.

_EXPECTED = [{"id": 1, "v": "a"}, {"id": 2, "v": "b"}, {"id": 3, "v": "c"}]


def _id(element):
    return element["id"]


def test_exact_survivors_pass_with_no_bad_element():
    assert_siblings_survive(_EXPECTED, list(_EXPECTED), bad_index=None, key=_id)
    assert_siblings_survive([1, 2, 3], [1, 2, 3], bad_index=None)


def test_the_bad_element_may_be_dropped_or_kept_as_written():
    assert_siblings_survive(
        _EXPECTED, [_EXPECTED[0], _EXPECTED[2]], bad_index=1, key=_id
    )
    assert_siblings_survive(_EXPECTED, list(_EXPECTED), bad_index=1, key=_id)
    assert_siblings_survive([1, 2, 3], [1, 3], bad_index=1)


def test_a_dropped_sibling_fails_by_position_and_key():
    with pytest.raises(AssertionError) as raised:
        assert_siblings_survive(_EXPECTED, [_EXPECTED[0]], bad_index=1, key=_id)
    assert "missing" in str(raised.value)
    assert "position 2 (key 3)" in str(raised.value)
    with pytest.raises(AssertionError, match="missing"):
        assert_siblings_survive(_EXPECTED, _EXPECTED[:2], bad_index=None, key=_id)


def test_a_changed_sibling_fails():
    changed = [_EXPECTED[0], _EXPECTED[1], {"id": 3, "v": "other"}]
    with pytest.raises(AssertionError, match="changed"):
        assert_siblings_survive(_EXPECTED, changed, bad_index=1, key=_id)


def test_a_custom_same_decides_what_changed_means():
    loose = [{"id": 1, "v": "x"}, {"id": 3, "v": "y"}]
    assert_siblings_survive(
        _EXPECTED,
        loose,
        bad_index=1,
        key=_id,
        same=lambda want, got: want["id"] == got["id"],
    )


def test_a_reordered_pair_fails():
    with pytest.raises(AssertionError, match="reordered"):
        assert_siblings_survive(
            _EXPECTED, [_EXPECTED[2], _EXPECTED[0]], bad_index=1, key=_id
        )


def test_an_unexpected_extra_fails():
    extra = [_EXPECTED[0], _EXPECTED[2], {"id": 9, "v": "z"}]
    with pytest.raises(AssertionError, match="unexpected"):
        assert_siblings_survive(_EXPECTED, extra, bad_index=1, key=_id)
    with pytest.raises(AssertionError, match="unexpected"):
        assert_siblings_survive(
            _EXPECTED, [*_EXPECTED, {"id": 9, "v": "z"}], bad_index=None, key=_id
        )


def test_the_bad_element_kept_twice_fails():
    twice = [_EXPECTED[0], _EXPECTED[1], _EXPECTED[1], _EXPECTED[2]]
    with pytest.raises(AssertionError, match="unexpected"):
        assert_siblings_survive(_EXPECTED, twice, bad_index=1, key=_id)


def test_the_bad_element_kept_but_rewritten_fails():
    repaired = [_EXPECTED[0], {"id": 2, "v": "REPAIRED"}, _EXPECTED[2]]
    with pytest.raises(AssertionError) as raised:
        assert_siblings_survive(_EXPECTED, repaired, bad_index=1, key=_id)
    assert "changed" in str(raised.value)
    assert "rewritten" in str(raised.value)
    assert "position 1 (key 2)" in str(raised.value)


def test_a_survivor_that_shares_the_bad_elements_key_is_not_confused_with_it():
    shared = [{"id": 1, "v": "a"}, {"id": 2, "v": "b"}, {"id": 1, "v": "c"}]
    assert_siblings_survive(shared, shared[:2], bad_index=2, key=_id)
    assert_siblings_survive(shared, list(shared), bad_index=2, key=_id)
    with pytest.raises(AssertionError, match="missing"):
        assert_siblings_survive(shared, shared[1:2], bad_index=2, key=_id)


def test_a_rewritten_bad_element_that_shares_a_survivors_key_still_fails():
    shared = [{"id": 1, "v": "a"}, {"id": 2, "v": "b"}, {"id": 1, "v": "c"}]
    rewritten = [shared[0], shared[1], {"id": 1, "v": "REPAIRED"}]
    with pytest.raises(AssertionError, match="rewritten"):
        assert_siblings_survive(shared, rewritten, bad_index=2, key=_id)


# Mappings.


def test_a_mapping_with_every_good_key_survives():
    expected = {"a": 1, "b": 2, "c": 3}
    assert_mapping_survives(expected, dict(expected), bad_key=None)
    assert_mapping_survives(expected, {"a": 1, "c": 3}, bad_key="b")
    assert_mapping_survives(expected, dict(expected), bad_key="b")


@pytest.mark.parametrize(
    "actual, word",
    [
        pytest.param({"a": 1, "b": 2}, "missing", id="dropped-key"),
        pytest.param({"a": 1, "b": 2, "c": 4}, "changed", id="changed-value"),
        pytest.param({"a": 1, "b": 2, "c": 3, "d": 4}, "unexpected", id="added-key"),
    ],
)
def test_a_mapping_that_lost_or_changed_a_key_fails(actual, word):
    with pytest.raises(AssertionError, match=word):
        assert_mapping_survives({"a": 1, "b": 2, "c": 3}, actual, bad_key=None)


def test_the_bad_key_rewritten_fails():
    with pytest.raises(AssertionError, match="rewritten"):
        assert_mapping_survives({"a": 1, "b": 2}, {"a": 1, "b": "other"}, bad_key="b")


# Refusals.


def test_a_refusal_of_the_right_kind_naming_the_needles_passes():
    with pytest.raises(ValueError) as raised:
        raise RepeatedKeyError(RepeatedKey("k", "/a", ()))
    assert_refusal(raised, ValueError, "key 'k'", "/a")
    assert_refusal(raised, RepeatedKeyError)


def test_a_refusal_of_another_kind_fails():
    with pytest.raises(KeyError) as raised:
        raise KeyError("nope")
    with pytest.raises(AssertionError, match="expected a ValueError"):
        assert_refusal(raised, ValueError)


def test_a_refusal_that_does_not_name_a_needle_fails():
    with pytest.raises(ValueError) as raised:
        raise ValueError("something else")
    with pytest.raises(AssertionError, match="does not name"):
        assert_refusal(raised, ValueError, "missing needle")


def test_a_refusal_that_echoes_the_canary_fails():
    with pytest.raises(ValueError) as raised:
        raise ValueError(f"bad value {CANARY}")
    with pytest.raises(AssertionError, match="echoes"):
        assert_refusal(raised, ValueError, "bad value")


# Files.


def test_a_file_that_still_holds_its_bytes_is_unchanged(tmp_path):
    path = write_bytes(tmp_path / "state.bin", b"original")
    assert_bytes_unchanged(path, b"original")


def test_a_rewritten_file_fails(tmp_path):
    path = write_bytes(tmp_path / "state.bin", b"original")
    path.write_bytes(b"original and more")
    with pytest.raises(AssertionError, match="rewritten"):
        assert_bytes_unchanged(path, b"original")
