"""assert_siblings_survive takes a bad_index only if it is a position of expected.

Without the check, -1 counted the last element as a survivor, so a second copy
of the bad element passed, and the length of expected raised an IndexError from
inside the helper. Neither says what is wrong with the call.
"""

import pytest

from tests.unit.data_loss.dl_kit.dl_oracle import assert_siblings_survive

pytestmark = pytest.mark.unit

A = {"id": 1, "v": "a"}
B = {"id": 2, "v": "b"}
BAD = {"id": 3, "v": "bad"}
EXPECTED = [A, B, BAD]
# The bad element is there twice: one copy is the bad element kept as written, and
# the other is a duplicate that nothing may let through.
DUPLICATED = [A, B, BAD, BAD]


def _id(element):
    return element["id"]


@pytest.mark.parametrize("n", [-1, 3], ids=["minus-one", "length-of-expected"])
def test_a_bad_index_that_is_not_a_position_is_refused_naming_it(n):
    try:
        assert_siblings_survive(EXPECTED, DUPLICATED, bad_index=n, key=_id)
    except ValueError as refused:
        assert "bad_index" in str(refused)
    except Exception as other:
        raise AssertionError(
            f"bad_index {n} raised {type(other).__name__}, not a refusal naming it"
        ) from other
    else:
        raise AssertionError(
            f"bad_index {n} was accepted: a duplicated bad element passed"
        )


def test_control_the_position_of_the_bad_element_reports_the_duplicate():
    with pytest.raises(AssertionError, match="unexpected"):
        assert_siblings_survive(EXPECTED, DUPLICATED, bad_index=2, key=_id)


def test_control_the_position_of_the_bad_element_accepts_it_kept_once_or_dropped():
    assert_siblings_survive(EXPECTED, EXPECTED, bad_index=2, key=_id)
    assert_siblings_survive(EXPECTED, [A, B], bad_index=2, key=_id)
