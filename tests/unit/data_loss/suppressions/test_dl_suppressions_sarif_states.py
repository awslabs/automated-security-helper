"""Pins of how a result's SARIF suppressions value is read today.

The reading drives the exit code, the statistics and several reporters, and a
change to it is an owner decision, so these rows pin what it does now: a value
that is not a list of suppression objects is read leniently, and an unknown
state counts as in effect. A row that goes red means the reading changed.
"""

import copy

import pytest

from automated_security_helper.core.resource_management.result_filters import (
    _counts_toward_exit_2,
    filter_actionable_only,
)
from automated_security_helper.utils.sarif_utils import (
    is_result_suppressed,
    suppressions_in_effect,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning

pytestmark = pytest.mark.unit

ACCEPTED = {
    "kind": "inSource",
    "state": "accepted",
    "justification": "(ASH inline) constant command",
}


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


@pytest.mark.parametrize(
    "value,expected",
    [
        (CANARY + "-accepted", True),
        ({"kind": "external"}, True),
        ([None], True),
        (["accepted"], True),
        ([1], True),
        ([{"kind": "inSource", "state": "Rejected"}], True),
        ([{"kind": "inSource", "state": "pending"}], True),
        ([{"state": "accepted"}], True),
        ([{}], True),
        ([{"kind": "inSource", "state": "accepted", "reviewer": "x"}], True),
        ([], False),
        ([{"kind": "inSource", "state": "rejected"}], False),
        ([{"kind": "inSource", "state": "underReview"}], False),
    ],
    ids=[
        "string",
        "mapping",
        "none-item",
        "string-item",
        "number-item",
        "state-case-variant",
        "state-unknown",
        "no-kind",
        "empty-object",
        "unknown-field",
        "empty-list",
        "rejected",
        "under-review",
    ],
)
def test_todays_reading_of_a_suppressions_value(value, expected):
    results = _three(value)
    assert is_result_suppressed(results[1]) is expected
    assert is_result_suppressed(results[0]) is True
    assert is_result_suppressed(results[2]) is True
    assert _counts_toward_exit_2(results[1], "LOW") is (not expected)


@pytest.mark.parametrize("value", [1, True], ids=["number", "boolean"])
def test_a_number_or_a_boolean_raises_today(value):
    result = _result("B101", "src/b.py", value)
    with pytest.raises(TypeError):
        suppressions_in_effect(result["suppressions"])
    with pytest.raises(TypeError):
        is_result_suppressed(result)


def test_a_result_with_no_suppressions_key_is_not_suppressed():
    result = _result("B101", "src/b.py", [])
    del result["suppressions"]
    assert is_result_suppressed(result) is False
