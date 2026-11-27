"""Merging one list over another costs a pass over each list, not a scan of one
per entry of the other, and names the same positions as the plain definition:
the entries of the earlier list the later list does not hold."""

import time

import pytest

from automated_security_helper.config.config_sources import (
    deep_merge,
    parse_config_text,
)

pytestmark = pytest.mark.unit

#: Entries in each list, per row. A scan of the later list per entry of the
#: earlier is N * N comparisons (many tens of seconds at these sizes, measured
#: at 11 s for 50,000 numbers on a desk); one pass over each is a fraction of
#: a second.
NUMBERS_SIZE = 100_000
DICT_SIZE = 50_000
SIZE = 50_000  # the numbers-under-sets row
#: Seconds: far above the pass-per-list cost, far below the scan-per-entry cost.
BOUND = 5.0


def _timed_merge(base, overlay):
    drops = []
    started = time.perf_counter()
    merged = deep_merge({"x": base}, {"x": overlay}, drops=drops)
    return merged, drops, time.perf_counter() - started


def test_a_long_list_of_numbers_replaced_by_another_is_merged_in_linear_time():
    base = list(range(NUMBERS_SIZE))
    overlay = list(range(NUMBERS_SIZE, 2 * NUMBERS_SIZE))

    merged, drops, seconds = _timed_merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert (drops[0].count, drops[0].total) == (NUMBERS_SIZE, NUMBERS_SIZE)
    assert drops[0].positions == tuple(range(NUMBERS_SIZE))
    assert seconds < BOUND, (
        f"{NUMBERS_SIZE} x {NUMBERS_SIZE} entries took {seconds:.1f} s"
    )


def test_a_long_list_of_mappings_replaced_by_another_is_merged_in_linear_time():
    def entry(number):
        return {"rule_id": f"B{number}", "path": f"src/m{number}.py", "reason": "r"}

    base = [entry(n) for n in range(DICT_SIZE)]
    overlay = [entry(n) for n in range(DICT_SIZE // 2, DICT_SIZE + DICT_SIZE // 2)]

    merged, drops, seconds = _timed_merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert drops[0].positions == tuple(range(DICT_SIZE // 2))
    assert seconds < BOUND, f"{DICT_SIZE} x {DICT_SIZE} entries took {seconds:.1f} s"


def test_a_long_list_of_numbers_under_a_list_of_sets_is_merged_in_linear_time():
    base = list(range(SIZE))
    overlay = [{n, n + 1} for n in range(SIZE, 2 * SIZE)]

    merged, drops, seconds = _timed_merge(base, overlay)

    assert merged == {"x": overlay}
    assert len(drops) == 1
    assert drops[0].positions == tuple(range(SIZE))
    assert seconds < BOUND, f"{SIZE} x {SIZE} entries took {seconds:.1f} s"


def test_a_list_of_set_entries_a_config_file_writes_is_merged_in_linear_time(tmp_path):
    size = 5_000
    base_text = "x: [" + ", ".join(str(n) for n in range(size)) + "]\n"
    overlay_text = "x:\n" + "".join(f"  - !!set {{a{n}, b{n}}}\n" for n in range(size))
    base = parse_config_text(tmp_path / "base.yaml", base_text)
    overlay = parse_config_text(tmp_path / "overlay.yaml", overlay_text)
    assert all(isinstance(entry, set) for entry in overlay["x"])

    merged, drops, seconds = _timed_merge(base["x"], overlay["x"])

    assert merged == {"x": overlay["x"]}
    assert drops[0].positions == tuple(range(size))
    assert seconds < BOUND, f"{size} x {size} entries took {seconds:.1f} s"


def test_a_set_equal_in_another_order_a_list_unlike_a_tuple_and_an_omap_entry():
    omap = [("k", {"v": 1})]
    base = [{1, 2}, [1, 2], [("k", {"v": 1})], frozenset({3}), "last"]
    overlay = [{2, 1}, (1, 2), omap, {3}]

    _, drops, _ = _timed_merge(base, overlay)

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

    _, drops, _ = _timed_merge(base, overlay)

    assert plain == (1, 5)
    assert len(drops) == 1
    assert drops[0].positions == plain
    assert (drops[0].count, drops[0].total) == (2, len(base))


def test_a_list_that_holds_every_earlier_entry_leaves_nothing_out():
    base = [{"k": 1}, [2, 3], "a", 4]
    overlay = ["a", 4, [2, 3], {"k": 1}, "new"]

    merged, drops, _ = _timed_merge(base, overlay)

    assert merged == {"x": overlay}
    assert drops == []
