# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""scripts/generate_mcp_tool_reference.py: a conditional caveat that names an
error type does not also call it untyped.

A caveat given as a dict with ``error_types`` prints the types the tool returns,
and adds its ``untyped`` sentence while none of ``untyped_unless`` is among them.
Without a contract (a tool the reader did not find) every type is named, and the
sentence used to be added as well, so the paragraph listed a type and then said
the failure carried none. Without a contract every type now counts as returned,
the way every response key does for ``returns_fields``.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.unit

CAVEAT = {
    "lead": "On a refusal `error_type` is",
    "error_types": [("a_kind", ""), ("b_kind", "a note")],
    "untyped": "Other failures carry no type.",
    "untyped_unless": ["b_kind"],
}


@pytest.fixture
def conditional_caveat(script_loader):
    return script_loader("generate_mcp_tool_reference")._conditional_caveat


def test_without_a_contract_a_named_type_is_not_also_called_untyped(
    conditional_caveat,
):
    text = conditional_caveat(CAVEAT, set(), None)

    assert text == "On a refusal `error_type` is `a_kind`, or `b_kind` (a note)."


def test_without_a_contract_the_untyped_sentence_stays_when_nothing_gates_it(
    conditional_caveat,
):
    caveat = {key: value for key, value in CAVEAT.items() if key != "untyped_unless"}

    text = conditional_caveat(caveat, set(), None)

    assert text == (
        "On a refusal `error_type` is `a_kind`, or `b_kind` (a note). "
        "Other failures carry no type."
    )


def test_a_contract_without_the_gating_type_adds_the_untyped_sentence(
    conditional_caveat,
):
    text = conditional_caveat(CAVEAT, set(), {"a_kind"})

    assert (
        text == "On a refusal `error_type` is `a_kind`. Other failures carry no type."
    )


def test_a_contract_with_the_gating_type_names_it_and_drops_the_sentence(
    conditional_caveat,
):
    text = conditional_caveat(CAVEAT, set(), {"a_kind", "b_kind"})

    assert text == "On a refusal `error_type` is `a_kind`, or `b_kind` (a note)."


# The get_scan_progress paragraph that tells an agent not to report a partially
# scanned target as clean is gated on the keys it names. Losing a key must not
# lose the warning.


@pytest.fixture
def incomplete_caveat(script_loader) -> dict:
    notes = script_loader("generate_mcp_tool_reference").TOOL_NOTES
    found = [
        caveat
        for caveat in notes["get_scan_progress"]["caveats"]
        if isinstance(caveat, dict) and "incomplete_scanners" in caveat.get("needs", [])
    ]
    assert len(found) == 1
    return found[0]


def test_the_incomplete_paragraph_names_its_keys_while_the_response_has_them(
    conditional_caveat, incomplete_caveat
):
    text = conditional_caveat(incomplete_caveat, set(incomplete_caveat["needs"]), None)

    assert text is not None
    assert "do not report the target as clean" in text
    assert "`stale_content_databases`" in text


@pytest.mark.parametrize(
    "missing", ["incomplete_scanners", "stale_content_databases", "coverage_complete"]
)
def test_the_incomplete_paragraph_survives_a_missing_key_without_naming_it(
    conditional_caveat, incomplete_caveat, missing
):
    have = set(incomplete_caveat["needs"]) - {missing}

    text = conditional_caveat(incomplete_caveat, have, None)

    assert text is not None
    assert "do not report the target as clean" in text
    assert f"`{missing}`" not in text


# A key of ``dropped_plugin_modules`` is a plugin module a config named and ASH
# dropped, or the module that defines a plugin class ASH left out of the scan, and
# the response does not say which. The paragraph says what holds of both.

_CAUSE = "ASH left plugins of a plugin module out of the scan"
_KEY = "`dropped_plugin_modules` (present only when ASH left plugins out of the scan)"


def test_the_incomplete_paragraph_says_what_holds_of_both_kinds_of_dropped_module(
    conditional_caveat, incomplete_caveat
):
    """Red until the wording change: it says a config named the module."""
    text = conditional_caveat(incomplete_caveat, set(incomplete_caveat["needs"]), None)

    assert text is not None
    assert f"{_CAUSE}, a rule could not be evaluated" in text, text
    assert f"{_KEY} each module and why" in text, text
    assert "named was dropped" not in text, text
    assert "when one was dropped" not in text, text


def test_the_incomplete_paragraph_kept_without_a_key_says_it_too(
    conditional_caveat, incomplete_caveat
):
    """Red until the wording change: it says a config named the module."""
    have = set(incomplete_caveat["needs"]) - {"coverage_complete"}

    text = conditional_caveat(incomplete_caveat, have, None)

    assert text is not None
    assert f"{_CAUSE}, a rule could not be evaluated" in text, text
    assert "named was dropped" not in text, text


# A scanner tool ASH could not stop is a cause of an incomplete scan that no setting
# turns into a completed one, like a rule that could not be evaluated and a content
# database past its declared age bound. Both forms of the paragraph list it with the
# other causes, and the last sentence of the full form says which causes
# `fail_on_incomplete_scanners: false` turns into `completed` and which it does not.

_UNGATED_CAUSES = (
    "a rule could not be evaluated, a scanner tool ASH could not stop, or a content "
    "database was past its declared age bound"
)
_GATE_OFF = (
    "with `fail_on_incomplete_scanners: false`, scanners that did not run or lost "
    "targets, no scanner reaching a verdict, a converter that did not run or could "
    "not convert some of its inputs, and plugins ASH left out of the scan leave the "
    "scan `completed` with `coverage_complete: false`, while a rule that could not "
    "be evaluated, a scanner tool ASH could not stop, and a content database past "
    "its declared age bound still end it `incomplete`."
)


def test_the_incomplete_paragraph_lists_a_scanner_tool_that_could_not_be_stopped(
    conditional_caveat, incomplete_caveat
):
    """The list of causes names it between the rule and the content database."""
    text = conditional_caveat(incomplete_caveat, set(incomplete_caveat["needs"]), None)

    assert text is not None
    assert _UNGATED_CAUSES in text, text


def test_the_incomplete_paragraph_kept_without_a_key_lists_it_too(
    conditional_caveat, incomplete_caveat
):
    """The kept form carries the same list, so the warning is not shorter than the
    paragraph it stands in for."""
    have = set(incomplete_caveat["needs"]) - {"coverage_complete"}

    text = conditional_caveat(incomplete_caveat, have, None)

    assert text is not None
    assert _UNGATED_CAUSES in text, text


def test_the_incomplete_paragraph_says_which_causes_the_gate_turns_into_completed(
    conditional_caveat, incomplete_caveat
):
    """With the gate off, the scanner, set, converter and plugin-module causes leave
    the scan `completed`; the rule, the tool and the content database still end it
    `incomplete`. The sentence says the first group as well as the second."""
    text = conditional_caveat(incomplete_caveat, set(incomplete_caveat["needs"]), None)

    assert text is not None
    assert _GATE_OFF in text, text
    assert "when scanners did not run" not in text, text
