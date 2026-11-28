"""A state that is not text hides no result, and any mapping is read by its keys."""

import copy
from collections import UserDict

import pytest

from automated_security_helper.core.resource_management.result_filters import (
    _counts_toward_exit_2,
)
from automated_security_helper.utils.sarif_utils import (
    is_result_suppressed,
    suppressions_in_effect,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
)
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import (
    forget_warnings_already_said,
)

pytestmark = pytest.mark.unit

ACCEPTED = {
    "kind": "inSource",
    "state": "accepted",
    "justification": "(ASH inline) constant command",
}

STATE_NOT_DEFINED = "names a state SARIF does not define"


def _state(value):
    return {"kind": "inSource", "state": value}


# A state in a result read back from its JSON is text or nothing. Each value here
# is a state SARIF does not define, so the suppression is not in effect.
NOT_TEXT = [
    pytest.param(["rejected"], "a list", id="state-list"),
    pytest.param({"value": "rejected"}, "an object", id="state-object"),
    pytest.param(0, "a number", id="state-zero"),
    pytest.param(False, "a boolean", id="state-false"),
]

# Read as they always were: a text state in a dict, and a mapping that is not a
# dict that states the accepted state or none. Each row is the suppression, whether
# it is in effect, and whether the reading names a state SARIF does not define.
READ_AS_BEFORE = [
    pytest.param(_state("accepted"), True, False, id="dict-accepted"),
    pytest.param(_state("rejected"), False, False, id="dict-rejected"),
    pytest.param(_state("Rejected"), False, True, id="dict-case-variant"),
    pytest.param(UserDict(_state("accepted")), True, False, id="user-dict-accepted"),
    pytest.param(UserDict({"kind": "inSource"}), True, False, id="user-dict-no-state"),
]


@pytest.fixture(autouse=True)
def _fresh_warning_state():
    # Each row is told afresh: nothing the process has said already is kept.
    forget_warnings_already_said()


def _result(rule, uri, suppressions):
    return {
        "ruleId": rule,
        "level": "error",
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 2},
                }
            }
        ],
        "suppressions": copy.deepcopy(suppressions),
    }


def _three(middle):
    return [
        _result("B602", "src/a.py", [ACCEPTED]),
        _result("B101", "src/b.py", middle),
        _result("B603", "src/c.py", [ACCEPTED]),
    ]


def _value_warnings(capture):
    """The WARNING records about a result's suppressions value."""
    return [r for r in ash_warnings(capture) if "suppressions value" in r.getMessage()]


@pytest.mark.parametrize("state,word", NOT_TEXT)
def test_a_state_that_is_not_text_hides_nothing_and_is_named(capture, state, word):
    results = _three([_state(state)])
    assert is_result_suppressed(results[1]) is False, (
        f"a suppression whose state is {word} hides the result"
    )
    assert is_result_suppressed(results[0]) is True
    assert is_result_suppressed(results[2]) is True
    assert _counts_toward_exit_2(results[1], "LOW") is True
    assert len(_value_warnings(capture)) == 1
    assert_ash_warning_naming(
        capture, "B101", "src/b.py", STATE_NOT_DEFINED, "not suppressed"
    )


def test_a_suppression_held_in_a_mapping_that_is_not_a_dict_is_read_by_its_keys(
    capture,
):
    item = UserDict({"kind": "inSource", "state": "rejected"})
    result = _result("B101", "src/b.py", [item])
    assert is_result_suppressed(result) is False, (
        "a rejected suppression held in a mapping that is not a dict hides the result"
    )
    assert suppressions_in_effect([item]) == []
    assert _counts_toward_exit_2(result, "LOW") is True
    assert _value_warnings(capture) == []


@pytest.mark.parametrize("item,suppressed,warned", READ_AS_BEFORE)
def test_a_text_state_and_a_mapping_read_as_before(capture, item, suppressed, warned):
    result = _result("B101", "src/b.py", [item])
    assert is_result_suppressed(result) is suppressed
    assert _counts_toward_exit_2(result, "LOW") is (not suppressed)
    assert len(_value_warnings(capture)) == (1 if warned else 0)
    if warned:
        assert_ash_warning_naming(
            capture, "B101", "src/b.py", STATE_NOT_DEFINED, "not suppressed"
        )
