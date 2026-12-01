# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A container holds a whole reason or none, and a whole one replaces half of one.

``record_error_reason`` assigns the code and the sentence together and keeps the
first reason, but it returned early when either field was set, so a container built
from a one-key dict, or given one field by direct assignment, kept half a pair that
the readers treat as no reason and refused every full pair after it.

A part is set when it is a string with text in it, which is how the readers read it.
A code beside a blank sentence (or the reverse) is half a pair, and two blank parts
are no pair, so neither keeps a later full pair out.
"""

from __future__ import annotations

import pytest

from automated_security_helper.models.scan_results_container import (
    ScanResultsContainer,
)

pytestmark = pytest.mark.unit

FIRST = ("timed_out", "it timed out and was killed")
LATER = ("no_result", "it returned no result")

# One field missing, or one field with nothing in it but white space: half a pair.
HALVES = {
    "a-code-only": {"error_reason_code": FIRST[0]},
    "a-sentence-only": {"error_reason": FIRST[1]},
    "a-code-and-an-empty-sentence": {
        "error_reason_code": FIRST[0],
        "error_reason": "",
    },
    "a-code-and-a-blank-sentence": {
        "error_reason_code": FIRST[0],
        "error_reason": "   ",
    },
    "an-empty-code-and-a-sentence": {
        "error_reason_code": "",
        "error_reason": FIRST[1],
    },
    "a-blank-code-and-a-sentence": {
        "error_reason_code": "\t\n",
        "error_reason": FIRST[1],
    },
}
# Both parts present as strings and neither with text in it: no pair at all.
BLANK_PAIRS = {
    "two-empty-strings": ("", ""),
    "two-blank-strings": ("  ", "\t"),
    "an-empty-code-and-a-blank-sentence": ("", "   "),
}

a_half = pytest.mark.parametrize("half", list(HALVES.values()), ids=list(HALVES))
a_blank_pair = pytest.mark.parametrize(
    "pair", list(BLANK_PAIRS.values()), ids=list(BLANK_PAIRS)
)


def _pair(container: ScanResultsContainer):
    return container.error_reason_code, container.error_reason


class TestAContainerBuiltFromHalfAPair:
    @a_half
    def test_the_half_is_cleared_when_it_is_built(self, half):
        container = ScanResultsContainer.model_validate(
            {"scanner_name": "example-tool", **half}
        )

        assert _pair(container) == (None, None)

    @a_half
    def test_a_later_full_pair_wins_over_the_cleared_half(self, half):
        container = ScanResultsContainer.model_validate(
            {"scanner_name": "example-tool", **half}
        )

        container.record_error_reason(*LATER)

        assert _pair(container) == LATER

    @a_half
    def test_the_cleared_fields_are_not_in_the_dump_that_leaves_unset_ones_out(
        self, half
    ):
        container = ScanResultsContainer.model_validate(
            {"scanner_name": "example-tool", **half}
        )

        dumped = container.model_dump(exclude_unset=True)

        assert "error_reason" not in dumped
        assert "error_reason_code" not in dumped

    @a_blank_pair
    def test_a_pair_of_blanks_does_not_keep_a_later_full_pair_out(self, pair):
        container = ScanResultsContainer.model_validate(
            {
                "scanner_name": "example-tool",
                "error_reason_code": pair[0],
                "error_reason": pair[1],
            }
        )

        container.record_error_reason(*LATER)

        assert _pair(container) == LATER

    def test_control_a_whole_pair_is_kept_as_it_was_built(self):
        container = ScanResultsContainer.model_validate(
            {
                "scanner_name": "example-tool",
                "error_reason_code": FIRST[0],
                "error_reason": FIRST[1],
            }
        )

        assert _pair(container) == FIRST
        assert container.model_dump(exclude_unset=True)["error_reason"] == FIRST[1]

    def test_control_a_container_with_neither_has_neither(self):
        container = ScanResultsContainer.model_validate(
            {"scanner_name": "example-tool"}
        )

        assert _pair(container) == (None, None)


class TestAContainerGivenHalfAPairByAssignment:
    """A plain assignment runs no validator, so the recorder has to take a full
    pair over a half one itself."""

    @pytest.mark.parametrize("field", ["error_reason_code", "error_reason"])
    def test_a_full_pair_replaces_the_half(self, field):
        container = ScanResultsContainer(scanner_name="example-tool")
        setattr(container, field, FIRST[0] if field.endswith("code") else FIRST[1])

        container.record_error_reason(*LATER)

        assert _pair(container) == LATER

    @a_half
    def test_a_full_pair_replaces_a_part_with_nothing_in_it(self, half):
        container = ScanResultsContainer(scanner_name="example-tool")
        for field, value in half.items():
            setattr(container, field, value)

        container.record_error_reason(*LATER)

        assert _pair(container) == LATER

    @a_blank_pair
    def test_a_full_pair_replaces_a_pair_of_blanks(self, pair):
        container = ScanResultsContainer(scanner_name="example-tool")
        container.error_reason_code, container.error_reason = pair

        container.record_error_reason(*LATER)

        assert _pair(container) == LATER

    def test_control_the_first_whole_pair_is_kept(self):
        container = ScanResultsContainer(scanner_name="example-tool")
        container.record_error_reason(*FIRST)

        container.record_error_reason(*LATER)

        assert _pair(container) == FIRST

    def test_control_a_pair_that_is_not_two_strings_still_records_nothing(self):
        container = ScanResultsContainer(scanner_name="example-tool")

        container.record_error_reason(FIRST[0], "")
        container.record_error_reason("", FIRST[1])

        assert _pair(container) == (None, None)

    @pytest.mark.parametrize(
        ("code", "sentence"),
        [
            (FIRST[0], "   "),
            ("\t\n", FIRST[1]),
            ("  ", "\t"),
        ],
        ids=["a-blank-sentence", "a-blank-code", "two-blank-parts"],
    )
    def test_a_pair_with_a_blank_part_records_nothing(self, code, sentence):
        container = ScanResultsContainer(scanner_name="example-tool")

        container.record_error_reason(code, sentence)

        assert _pair(container) == (None, None)

    def test_control_a_blank_pair_does_not_replace_a_whole_one(self):
        container = ScanResultsContainer(scanner_name="example-tool")
        container.record_error_reason(*FIRST)

        container.record_error_reason(FIRST[0], "   ")

        assert _pair(container) == FIRST
