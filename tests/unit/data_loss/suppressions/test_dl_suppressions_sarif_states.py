"""A result's SARIF suppressions value is read closed: a malformed one hides nothing.

A suppression hides a result only when it is in effect: an object (a mapping, in a
result read back from its JSON) that states no state or the state accepted. A value
that is not a list, a list item that is not an object and a state SARIF does not
define are no suppression, so the finding still counts toward the exit code and the
actionable view, and a WARNING names the result by its rule and its first location
without showing the value. An item that is not read does not count, and an accepted
suppression beside it still applies.
"""

import copy

import pytest

from automated_security_helper.core.resource_management.result_filters import (
    _counts_toward_exit_2,
    filter_actionable_only,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.sarif_utils import (
    is_result_suppressed,
    suppressions_in_effect,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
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

NOT_A_LIST = "is not a list"
NOT_AN_OBJECT = "holds an item that is not an object"
STATE_NOT_DEFINED = "names a state SARIF does not define"

# Each value is no suppression: the finding counts and the value is named.
MALFORMED = [
    pytest.param(CANARY + "-accepted", NOT_A_LIST, id="string"),
    pytest.param("", NOT_A_LIST, id="empty-string"),
    pytest.param({"kind": "external"}, NOT_A_LIST, id="mapping"),
    pytest.param({}, NOT_A_LIST, id="empty-mapping"),
    pytest.param(1, NOT_A_LIST, id="number"),
    pytest.param(True, NOT_A_LIST, id="boolean"),
    pytest.param([None], NOT_AN_OBJECT, id="none-item"),
    pytest.param(["accepted"], NOT_AN_OBJECT, id="string-item"),
    pytest.param([1], NOT_AN_OBJECT, id="number-item"),
    pytest.param([CANARY + "-item"], NOT_AN_OBJECT, id="canary-string-item"),
    pytest.param(
        [{"kind": "inSource", "state": "Rejected"}],
        STATE_NOT_DEFINED,
        id="state-case-variant",
    ),
    pytest.param(
        [{"kind": "inSource", "state": "pending"}],
        STATE_NOT_DEFINED,
        id="state-unknown",
    ),
    pytest.param(
        [{"kind": "inSource", "state": CANARY}],
        STATE_NOT_DEFINED,
        id="canary-state",
    ),
]

# An accepted suppression beside an item that is not read still applies.
MIXED = [
    pytest.param([ACCEPTED, None], NOT_AN_OBJECT, id="none-after-accepted"),
    pytest.param([None, ACCEPTED], NOT_AN_OBJECT, id="none-before-accepted"),
    pytest.param(
        [ACCEPTED, {"kind": "inSource", "state": "Rejected"}],
        STATE_NOT_DEFINED,
        id="case-variant-after-accepted",
    ),
    pytest.param(
        [{"kind": "inSource", "state": "pending"}, ACCEPTED],
        STATE_NOT_DEFINED,
        id="unknown-before-accepted",
    ),
]

# Values read as they always were: the reading has nothing to name.
UNCHANGED = [
    pytest.param([{"state": "accepted"}], True, id="no-kind"),
    pytest.param([{}], True, id="empty-object"),
    pytest.param(
        [{"kind": "inSource", "state": "accepted", "reviewer": "x"}],
        True,
        id="unknown-field",
    ),
    pytest.param([], False, id="empty-list"),
    pytest.param(None, False, id="null"),
    pytest.param([{"kind": "inSource", "state": "rejected"}], False, id="rejected"),
    pytest.param(
        [{"kind": "inSource", "state": "underReview"}], False, id="under-review"
    ),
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


def _kept_by_the_filter(results):
    """The uris of the results the actionable view keeps, in order."""
    sarif = {"runs": [{"results": results}]}
    filtered = filter_actionable_only(
        {"raw_results": {"sarif": sarif, "severity_thresholds": {"": "LOW"}}}
    )
    kept = filtered["raw_results"]["sarif"]["runs"][0]["results"]
    return [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in kept
    ]


def _value_warnings(capture):
    """The WARNING records about a result's suppressions value."""
    return [r for r in ash_warnings(capture) if "suppressions value" in r.getMessage()]


def _a_value_that_is_not_a_list_is_named(capture):
    """Control for a check that a value was read without a word: a value that is
    not a list is named once, so an empty list of warnings is a reading and not a
    view that cannot see them."""
    assert is_result_suppressed(_result("B101", "src/b.py", "accepted")) is False
    assert len(_value_warnings(capture)) == 1


def _an_echo_is_flagged(capture):
    """Control for the no-echo check: a message that holds the canary is flagged."""
    ASH_LOGGER.warning("planted: the value was %s", CANARY)
    with pytest.raises(AssertionError):
        assert_not_echoed(ash_messages(capture))


def test_control_every_result_is_suppressed(capture):
    results = _three([ACCEPTED])
    assert [is_result_suppressed(r) for r in results] == [True, True, True]
    assert all(not _counts_toward_exit_2(r, "LOW") for r in results)
    assert _kept_by_the_filter(results) == []
    assert_no_ash_warning(capture)


def test_the_filter_keeps_a_result_whose_suppression_is_not_in_effect():
    """A rejected suppression hides nothing, so the actionable view keeps that
    result and drops its two suppressed neighbors."""
    results = _three([{"kind": "inSource", "state": "rejected"}])
    assert _kept_by_the_filter(results) == ["src/b.py"]


@pytest.mark.parametrize("value,problem", MALFORMED)
def test_a_malformed_suppressions_value_hides_nothing_and_is_named(
    capture, value, problem
):
    results = _three(value)
    assert is_result_suppressed(results[1]) is False
    assert is_result_suppressed(results[0]) is True
    assert is_result_suppressed(results[2]) is True
    assert _counts_toward_exit_2(results[1], "LOW") is True
    assert len(_value_warnings(capture)) == 1
    assert_ash_warning_naming(capture, "B101", "src/b.py", problem, "not suppressed")
    assert_not_echoed(ash_messages(capture))
    assert _kept_by_the_filter(results) == ["src/b.py"]
    _an_echo_is_flagged(capture)


@pytest.mark.parametrize(
    "value", [p.values[0] for p in MALFORMED], ids=[p.id for p in MALFORMED]
)
def test_the_state_check_reads_a_malformed_value_as_nothing_in_effect(value):
    assert suppressions_in_effect(value) == []


@pytest.mark.parametrize("value,problem", MIXED)
def test_an_accepted_suppression_beside_one_that_is_not_read_still_applies(
    capture, value, problem
):
    results = _three(value)
    assert suppressions_in_effect(results[1]["suppressions"]) == [ACCEPTED]
    assert is_result_suppressed(results[1]) is True
    assert _counts_toward_exit_2(results[1], "LOW") is False
    assert _kept_by_the_filter(results) == []
    assert_ash_warning_naming(
        capture, "B101", "src/b.py", problem, "read as suppressed"
    )
    # Control: the same view keeps the result when its one suppression is not in
    # effect, so the empty view above is a reading and not a view that keeps nothing.
    not_in_effect = _three([{"kind": "inSource", "state": "rejected"}])
    assert _kept_by_the_filter(not_in_effect) == ["src/b.py"]


@pytest.mark.parametrize("value,expected", UNCHANGED)
def test_a_well_formed_suppressions_value_is_read_as_written(capture, value, expected):
    results = _three(value)
    assert is_result_suppressed(results[1]) is expected
    assert is_result_suppressed(results[0]) is True
    assert is_result_suppressed(results[2]) is True
    assert _counts_toward_exit_2(results[1], "LOW") is (not expected)
    assert _value_warnings(capture) == []
    _a_value_that_is_not_a_list_is_named(capture)


def test_a_result_with_no_rule_id_or_location_is_named_by_what_is_absent(capture):
    result = {"suppressions": "accepted"}
    assert is_result_suppressed(result) is False
    assert_ash_warning_naming(capture, "(no rule id)", "(no location)", NOT_A_LIST)


def test_a_result_with_no_suppressions_key_is_not_suppressed(capture):
    result = _result("B101", "src/b.py", [])
    del result["suppressions"]
    assert is_result_suppressed(result) is False
    assert _value_warnings(capture) == []
    _a_value_that_is_not_a_list_is_named(capture)


def test_a_malformed_value_is_named_once_in_each_scan(capture):
    """Every count and report reads a result, so a scan names its value once; the
    next scan in the same process, an MCP server's, is told again."""
    from automated_security_helper.utils.ash_lock import scan_scope

    result = _result("B101", "src/b.py", "accepted")
    for scan_id in ("scan-one", "scan-two", "scan-two", "scan-one"):
        with scan_scope(scan_id):
            assert is_result_suppressed(result) is False
    assert len(_value_warnings(capture)) == 2
