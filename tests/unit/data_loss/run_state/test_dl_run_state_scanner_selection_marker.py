"""The scanner-selection marker handed to an inner run: a bad one stops the run.

The marker is a fail-closed check of the operator's selection. A marker that is
not readable, or that names a different selection, refuses the run before any
scanner starts; names compare normalized (the documented rule). A member written
twice makes the marker not readable, whichever copy comes last.
"""

import pytest

from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.core.scanner_selection import (
    refuse_unmet_selection_marker,
    selection_marker,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    cut_inside,
    json_escape_of,
    json_text,
    json_text_with_repeated_member,
    LONE_SURROGATE,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

ONLY = ["bandit", "semgrep", "checkov"]
ADD: list = []


def test_the_control_accepts_the_matching_marker():
    assert refuse_unmet_selection_marker(selection_marker(ONLY, ADD), ONLY, ADD) is None


REFUSED_AS_UNREADABLE = [
    pytest.param(json_text({"only": "bandit", "add": []}), id="wrong-type"),
    pytest.param(json_text({"only": ONLY}), id="missing-field"),
    pytest.param(json_text({}), id="empty-field"),
    pytest.param(cut_inside(selection_marker(ONLY, ADD), "semgrep"), id="truncated"),
    pytest.param(json_text({"only": ONLY, "add": [], "x": 1}), id="unknown-field"),
]


@pytest.mark.parametrize("marker", REFUSED_AS_UNREADABLE)
def test_a_marker_that_is_not_readable_refuses_the_run(marker):
    with pytest.raises(ASHConfigValidationError) as excinfo:
        refuse_unmet_selection_marker(marker, ONLY, ADD)
    assert_refusal(excinfo, ASHConfigValidationError, "not readable")


def test_names_compare_normalized():
    marker = json_text({"only": ["BANDIT ", "semgrep", "checkov"], "add": []})
    assert refuse_unmet_selection_marker(marker, ONLY, ADD) is None


def test_a_name_the_inner_run_does_not_hold_refuses_the_run():
    marker = (
        '{"add": [], "only": ["bandit", "semgrep'
        + json_escape_of(LONE_SURROGATE)
        + '", "checkov"]}'
    )
    with pytest.raises(ASHConfigValidationError) as excinfo:
        refuse_unmet_selection_marker(marker, ONLY, ADD)
    assert_refusal(excinfo, ASHConfigValidationError, "differs")


@pytest.mark.parametrize(
    "marker",
    [
        # The selection first and another valid one last: reading the last copy
        # would compare the other one and call it a difference.
        pytest.param(
            json_text_with_repeated_member(
                {"only": ONLY, "add": []}, "/only", ["semgrep"]
            ),
            id="repeated-key-selection-first",
        ),
        # Another valid one first and the selection last: reading the last copy
        # would accept the marker as if the first were never written.
        pytest.param(
            json_text_with_repeated_member(
                {"only": ["semgrep"], "add": []}, "/only", ONLY
            ),
            id="repeated-key-selection-last",
        ),
    ],
)
def test_a_member_written_twice_makes_the_marker_not_readable(marker):
    with pytest.raises(ASHConfigValidationError) as excinfo:
        refuse_unmet_selection_marker(marker, ONLY, ADD)
    assert_refusal(excinfo, ASHConfigValidationError, "not readable")


def test_a_marker_nested_past_the_parsers_depth_refuses_the_run():
    marker = "[" * 200_000 + "]" * 200_000
    with pytest.raises(ASHConfigValidationError) as excinfo:
        refuse_unmet_selection_marker(marker, ONLY, ADD)
    assert_refusal(excinfo, ASHConfigValidationError, "not readable")
