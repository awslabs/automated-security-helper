"""Merging one list over another costs a pass over each list, not a scan of one
per entry of the other, and names the same positions as the plain definition:
the entries of the earlier list the later list does not hold.

The cost is counted in keys, not in seconds: the merge holds each entry by a key
(``_equality_key``) so a list can be searched by hash, and a pass over each list
builds a number of keys that follows from the entries. A slow or busy machine
cannot fail a row."""

import pytest

from automated_security_helper.config import config_sources
from automated_security_helper.config.config_sources import (
    deep_merge,
    parse_config_text,
)

pytestmark = pytest.mark.unit

#: Entries in each list, per row. A scan of the later list per entry of the
#: earlier is N * N comparisons, far more keys than one pass over each list.
NUMBERS_SIZE = 100_000
DICT_SIZE = 50_000
SIZE = 50_000  # the numbers-under-sets row


@pytest.fixture
def equality_key_calls(monkeypatch):
    """A list that grows by one for each call of ``_equality_key``.

    The calls the function makes for what an entry holds count too: the key of a
    mapping or a set is built from the keys of its items. The real function
    still answers. ``raising=False`` because a merge from before the key existed
    has no ``_equality_key`` to replace; it never calls one either, so the list
    stays empty there.
    """
    calls = []
    real = getattr(config_sources, "_equality_key", None)

    def counted(value):
        calls.append(None)
        return real(value)

    monkeypatch.setattr(config_sources, "_equality_key", counted, raising=False)
    return calls


def _merge(base, overlay):
    drops = []
    merged = deep_merge({"x": base}, {"x": overlay}, drops=drops)
    return merged, drops


def _nodes(value):
    """The calls of ``_equality_key`` one entry takes: one for the entry, and one
    for each value nested in it (a mapping's keys are not keyed, what it holds
    is)."""
    if isinstance(value, dict):
        return 1 + sum(_nodes(held) for held in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return 1 + sum(_nodes(held) for held in value)
    return 1


def _assert_one_pass_over_each_list(calls, base, overlay):
    """The merge keyed every entry of both lists, and keyed none more than twice.

    One pass over each list takes one call for each entry and one for each value
    nested in it, so the count is the number of values in both lists: at least
    one call per entry, and at most twice the number of values (the 2 leaves room
    for a merge that keys a value a second time, as a second pass would). A scan
    of one list per entry of the other that keyed each comparison would make N * M
    calls, and a merge that keys no entry at all (the plain ``entry not in
    overlay``) makes none.
    """
    entries = len(base) + len(overlay)
    values = sum(_nodes(entry) for entry in [*base, *overlay])
    made = len(calls)
    assert entries <= made <= 2 * values, (
        f"the merge built {made} keys for {entries} entries holding {values} "
        f"values; one pass over each list builds between {entries} and {2 * values}"
    )


def test_a_long_list_of_numbers_replaced_by_another_is_merged_in_linear_time(
    equality_key_calls,
):
    base = list(range(NUMBERS_SIZE))
    overlay = list(range(NUMBERS_SIZE, 2 * NUMBERS_SIZE))

    merged, drops = _merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert (drops[0].count, drops[0].total) == (NUMBERS_SIZE, NUMBERS_SIZE)
    assert drops[0].positions == tuple(range(NUMBERS_SIZE))
    _assert_one_pass_over_each_list(equality_key_calls, base, overlay)


def test_a_long_list_of_mappings_replaced_by_another_is_merged_in_linear_time(
    equality_key_calls,
):
    def entry(number):
        return {"rule_id": f"B{number}", "path": f"src/m{number}.py", "reason": "r"}

    base = [entry(n) for n in range(DICT_SIZE)]
    overlay = [entry(n) for n in range(DICT_SIZE // 2, DICT_SIZE + DICT_SIZE // 2)]

    merged, drops = _merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert drops[0].positions == tuple(range(DICT_SIZE // 2))
    _assert_one_pass_over_each_list(equality_key_calls, base, overlay)


def test_a_long_list_of_numbers_under_a_list_of_sets_is_merged_in_linear_time(
    equality_key_calls,
):
    base = list(range(SIZE))
    overlay = [{n, n + 1} for n in range(SIZE, 2 * SIZE)]

    merged, drops = _merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert drops[0].positions == tuple(range(SIZE))
    _assert_one_pass_over_each_list(equality_key_calls, base, overlay)


def test_a_list_of_set_entries_a_config_file_writes_is_merged_in_linear_time(
    tmp_path, equality_key_calls
):
    size = 5_000
    base_text = "x: [" + ", ".join(str(n) for n in range(size)) + "]\n"
    overlay_text = "x:\n" + "".join(f"  - !!set {{a{n}, b{n}}}\n" for n in range(size))
    base = parse_config_text(tmp_path / "base.yaml", base_text)
    overlay = parse_config_text(tmp_path / "overlay.yaml", overlay_text)
    assert all(isinstance(entry, set) for entry in overlay["x"])

    merged, drops = _merge(base["x"], overlay["x"])

    assert merged == {"x": overlay["x"]}
    assert drops[0].positions == tuple(range(size))
    _assert_one_pass_over_each_list(equality_key_calls, base["x"], overlay["x"])


def test_a_set_equal_in_another_order_a_list_unlike_a_tuple_and_an_omap_entry():
    omap = [("k", {"v": 1})]
    base = [{1, 2}, [1, 2], [("k", {"v": 1})], frozenset({3}), "last"]
    overlay = [{2, 1}, (1, 2), omap, {3}]

    _, drops = _merge(base, overlay)

    plain = tuple(
        position for position, entry in enumerate(base) if entry not in overlay
    )
    assert plain == (1, 4)
    assert drops[0].positions == plain


def test_the_positions_left_out_are_those_the_plain_definition_gives():
    base = [1, "a", {"k": 1, "j": [1, 2]}, [1, [2]], {3, 4}, {5, 6}, 7.0, None]
    overlay = [True, {"j": [1, 2], "k": 1}, [1, [2]], {4, 3}, 7, "b", None]
    plain = tuple(
        position for position, entry in enumerate(base) if entry not in overlay
    )

    _, drops = _merge(base, overlay)

    assert plain == (1, 5)
    assert len(drops) == 1
    assert drops[0].positions == plain
    assert (drops[0].count, drops[0].total) == (2, len(base))


def test_a_list_that_holds_every_earlier_entry_leaves_nothing_out():
    base = [{"k": 1}, [2, 3], "a", 4]
    overlay = ["a", 4, [2, 3], {"k": 1}, "new"]

    merged, drops = _merge(base, overlay)

    assert merged == {"x": overlay}
    assert drops == []
