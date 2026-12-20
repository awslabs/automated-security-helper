# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``suppressions_in_effect`` reads a suppression's review status as ``status``.

SARIF 2.1.0 names the property ``status`` (section 3.35.3). The helper read
``state`` alone, so a suppression in its mapping form (a result read back from
JSON) that a scanner wrote with ``status: rejected`` or ``status: underReview``
counted as in effect and hid a finding nobody had agreed to hide. ``status`` is
read first; the deprecated ``state`` is read when there is no ``status``.
"""

import pytest

from automated_security_helper.schemas.sarif_schema_model import (
    Kind1,
    State,
    Suppression,
)
from automated_security_helper.utils.sarif_utils import (
    is_result_suppressed,
    suppressions_in_effect,
)

pytestmark = pytest.mark.unit


class TestMappingForm:
    @pytest.mark.parametrize("status", ["rejected", "underReview"])
    def test_a_status_not_in_effect_is_left_out(self, status):
        suppression = {"kind": "external", "status": status}

        assert suppressions_in_effect([suppression]) == []
        assert not is_result_suppressed({"suppressions": [suppression]})

    def test_an_accepted_status_is_in_effect(self):
        suppression = {"kind": "external", "status": "accepted"}

        assert suppressions_in_effect([suppression]) == [suppression]
        assert is_result_suppressed({"suppressions": [suppression]})

    @pytest.mark.parametrize("state", ["rejected", "underReview"])
    def test_the_deprecated_state_alone_is_still_read(self, state):
        suppression = {"kind": "external", "state": state}

        assert suppressions_in_effect([suppression]) == []

    def test_status_wins_over_a_disagreeing_state(self):
        """The model's rule, read the same way from a mapping."""
        rejected = {"kind": "external", "status": "rejected", "state": "accepted"}
        accepted = {"kind": "external", "status": "accepted", "state": "rejected"}

        assert suppressions_in_effect([rejected, accepted]) == [accepted]

    @pytest.mark.parametrize("state", ["rejected", "underReview"])
    def test_a_null_status_beside_a_set_state_reads_the_state(self, state):
        """A null is no status: the key's presence does not decide, so a
        rejected or underReview state still leaves the suppression out."""
        suppression = {"kind": "external", "status": None, "state": state}

        assert suppressions_in_effect([suppression]) == []
        assert not is_result_suppressed({"suppressions": [suppression]})

    def test_a_suppression_with_neither_name_is_in_effect(self):
        """Control: no review status at all hides the result, as before."""
        suppression = {"kind": "inSource"}

        assert suppressions_in_effect([suppression]) == [suppression]


class TestModelForm:
    @pytest.mark.parametrize("status", [State.rejected, State.underReview])
    def test_a_model_given_status_not_in_effect_is_left_out(self, status):
        suppression = Suppression(kind=Kind1.external, status=status)

        assert suppressions_in_effect([suppression]) == []

    def test_a_model_given_an_accepted_status_is_in_effect(self):
        suppression = Suppression(kind=Kind1.external, status=State.accepted)

        assert suppressions_in_effect([suppression]) == [suppression]

    def test_a_model_given_a_null_status_beside_a_set_state_is_left_out(self):
        suppression = Suppression.model_validate(
            {"kind": "external", "status": None, "state": "rejected"}
        )

        assert suppressions_in_effect([suppression]) == []
