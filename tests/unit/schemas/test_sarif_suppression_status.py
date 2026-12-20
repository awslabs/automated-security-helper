# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A SARIF suppression's review status is read and written as ``status``.

SARIF 2.1.0 names the property ``status`` (section 3.35.3; in the schema,
``definitions.suppression.properties.status`` with the values ``accepted``,
``underReview`` and ``rejected``) and defines no ``state``. The model declared
only ``state`` and forbids extra fields, so a scanner's SARIF that carried
``status`` was refused on read, and ASH wrote the review status under a name no
other SARIF reader looks for.

For one release the model takes either name and writes both: ``status``, and the
deprecated ``state`` with the same value. When an input gives both and they
disagree, ``status`` wins, since it is the name the standard defines.
"""

import json

import pytest
from pydantic import ValidationError

from automated_security_helper.plugin_modules.ash_builtin.reporters.github_ghas_reporter import (
    GHASReporter,
)
from automated_security_helper.schemas.sarif_schema_model import (
    Kind1,
    SarifReport,
    State,
    Suppression,
)
from automated_security_helper.utils.sarif_utils import suppressions_in_effect

pytestmark = pytest.mark.unit


def _report(suppression: dict) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "scanner"}},
                "results": [
                    {
                        "ruleId": "R1",
                        "message": {"text": "finding"},
                        "suppressions": [suppression],
                    }
                ],
            }
        ],
    }


class TestStatusIsRead:
    @pytest.mark.parametrize("status", ["accepted", "underReview", "rejected"])
    def test_a_suppression_carrying_status_parses_and_keeps_it(self, status):
        suppression = Suppression.model_validate({"kind": "external", "status": status})

        assert suppression.status == State(status)

    def test_status_parses_from_json(self):
        suppression = Suppression.model_validate_json(
            '{"kind": "inSource", "status": "underReview"}'
        )

        assert suppression.status == State.underReview

    def test_a_scanners_report_with_status_loads(self):
        """The case that was refused: a whole report from a scanner that writes
        the standard name."""
        report = SarifReport.model_validate(
            _report({"kind": "external", "status": "rejected", "justification": "no"})
        )

        (suppression,) = report.runs[0].results[0].suppressions
        assert suppression.status == State.rejected
        assert suppression.justification == "no"

    def test_status_given_as_a_keyword_is_kept(self):
        suppression = Suppression(kind=Kind1.external, status=State.accepted)

        assert suppression.status == State.accepted

    def test_a_value_outside_the_enum_is_refused_as_an_enum(self):
        """``status`` is the SARIF enum, not free text, and the refusal is the
        enum's rather than the extra-field refusal a status met before."""
        with pytest.raises(ValidationError) as raised:
            Suppression.model_validate({"kind": "external", "status": "maybe"})

        errors = raised.value.errors()
        assert [(error["loc"], error["type"]) for error in errors] == [
            (("status",), "enum")
        ]


class TestStatusIsWritten:
    def test_the_model_serializes_status(self):
        suppression = Suppression.model_validate(
            {"kind": "external", "status": "rejected"}
        )

        dumped = suppression.model_dump(mode="json", exclude_none=True)

        assert dumped["status"] == "rejected"

    def test_the_json_dump_carries_status(self):
        suppression = Suppression(kind=Kind1.inSource, status=State.underReview)

        dumped = json.loads(suppression.model_dump_json(exclude_none=True))

        assert dumped["status"] == "underReview"

    def test_status_alone_also_writes_the_deprecated_state(self):
        """Kept for this release, so a reader of ASH's output that looks for
        ``state`` still finds the value."""
        suppression = Suppression.model_validate(
            {"kind": "external", "status": "accepted"}
        )

        dumped = suppression.model_dump(mode="json", exclude_none=True)

        assert suppression.state == State.accepted
        assert dumped["state"] == "accepted"

    def test_an_unset_status_is_left_out_of_a_dump_without_nulls(self):
        """Control: a suppression with no review status writes neither name, as
        before."""
        suppression = Suppression(kind=Kind1.external, justification="reviewed")

        dumped = suppression.model_dump(mode="json", exclude_none=True)

        assert "status" not in dumped
        assert "state" not in dumped

    def test_a_dump_reads_back(self):
        """ASH's own output carries both names; both are declared, so the model
        that forbids extra fields takes it back."""
        suppression = Suppression(kind=Kind1.external, status=State.rejected)

        loaded = Suppression.model_validate_json(suppression.model_dump_json())

        assert loaded.status == State.rejected
        assert loaded.state == State.rejected


class TestStateIsStillRead:
    @pytest.mark.parametrize("state", ["accepted", "underReview", "rejected"])
    def test_state_given_alone_still_parses(self, state):
        suppression = Suppression.model_validate({"kind": "external", "state": state})

        assert suppression.state == State(state)

    @pytest.mark.parametrize("state", ["accepted", "underReview", "rejected"])
    def test_state_given_alone_is_read_as_the_status(self, state):
        suppression = Suppression.model_validate({"kind": "external", "state": state})

        assert suppression.status == State(state)
        assert suppression.model_dump(mode="json", exclude_none=True)["status"] == state

    def test_state_given_as_a_keyword_is_read_as_the_status(self):
        suppression = Suppression(kind=Kind1.inSource, state=State.rejected)

        assert suppression.status == State.rejected

    def test_a_report_written_with_state_alone_loads(self):
        report = SarifReport.model_validate(
            _report({"kind": "external", "state": "underReview"})
        )

        (suppression,) = report.runs[0].results[0].suppressions
        assert suppression.status == State.underReview
        assert suppression.state == State.underReview

    def test_a_null_status_beside_a_set_state_reads_the_state(self):
        """A tool may write ``status: null`` beside the old name, and a dump
        without exclude_none writes the key. A null is no status, so the state
        decides, and a rejected suppression does not hide its result."""
        suppression = Suppression.model_validate(
            {"kind": "external", "status": None, "state": "rejected"}
        )

        assert suppression.status == State.rejected
        assert suppression.state == State.rejected
        assert suppressions_in_effect([suppression]) == []

    def test_a_state_outside_the_enum_is_refused_at_the_state(self):
        """One error, pointing at ``state``: the refused value is not copied
        to ``status`` and reported twice."""
        with pytest.raises(ValidationError) as raised:
            Suppression.model_validate({"kind": "external", "state": "maybe"})

        errors = raised.value.errors()
        assert [(error["loc"], error["type"]) for error in errors] == [
            (("state",), "enum")
        ]


class TestWritesAfterConstruction:
    """Assignment and ``model_copy(update=...)`` are not validated, so the
    validator that holds one value under both names does not see them; the
    model holds the two together on those writes as well. Each case reads the
    three consumers: the dump, the GHAS slim suppression (which writes
    ``status`` alone, so its ``state`` reads None) and ``suppressions_in_effect``."""

    @staticmethod
    def _readings(suppression: Suppression):
        dumped = suppression.model_dump(mode="json", exclude_none=True)
        slim = GHASReporter._slim_suppression(suppression)
        return (
            (dumped.get("status"), dumped.get("state")),
            (slim.get("status"), slim.get("state")),
            suppressions_in_effect([suppression]) == [suppression],
        )

    def test_a_state_assigned_after_construction_is_the_status(self):
        suppression = Suppression(kind=Kind1.external, status=State.accepted)

        suppression.state = State.rejected

        assert suppression.status == State.rejected
        assert self._readings(suppression) == (
            ("rejected", "rejected"),
            ("rejected", None),
            False,
        )

    def test_a_status_assigned_after_construction_is_the_state(self):
        suppression = Suppression(kind=Kind1.external, state=State.rejected)

        suppression.status = State.accepted

        assert suppression.state == State.accepted
        assert self._readings(suppression) == (
            ("accepted", "accepted"),
            ("accepted", None),
            True,
        )

    def test_a_copy_updated_under_state_is_the_status(self):
        original = Suppression(kind=Kind1.external, status=State.accepted)

        copied = original.model_copy(update={"state": State.underReview})

        assert copied.status == State.underReview
        assert self._readings(copied) == (
            ("underReview", "underReview"),
            ("underReview", None),
            False,
        )
        assert original.status == State.accepted

    def test_a_copy_updated_under_both_names_takes_the_status(self):
        original = Suppression(kind=Kind1.external, status=State.accepted)

        copied = original.model_copy(
            update={"status": State.rejected, "state": State.accepted}
        )

        assert (copied.status, copied.state) == (State.rejected, State.rejected)

    def test_a_copy_updated_with_a_null_status_beside_a_state_takes_the_state(self):
        """A null status is no status, as on validation: the update's state is
        the review status, and a rejected one does not hide its result."""
        original = Suppression(kind=Kind1.external, status=State.accepted)

        copied = original.model_copy(update={"status": None, "state": State.rejected})

        assert (copied.status, copied.state) == (State.rejected, State.rejected)
        assert self._readings(copied) == (
            ("rejected", "rejected"),
            ("rejected", None),
            False,
        )

    def test_a_copy_updated_with_a_null_status_alone_clears_both_names(self):
        original = Suppression(kind=Kind1.external, status=State.rejected)

        copied = original.model_copy(update={"status": None})

        assert (copied.status, copied.state) == (None, None)
        assert self._readings(copied) == ((None, None), (None, None), True)

    def test_a_copy_updating_another_field_keeps_the_status(self):
        """Control: an update that names neither leaves both as they were."""
        original = Suppression(kind=Kind1.external, status=State.rejected)

        copied = original.model_copy(update={"justification": "reviewed"})

        assert (copied.status, copied.state) == (State.rejected, State.rejected)
        assert copied.justification == "reviewed"


class TestBothNames:
    def test_status_wins_when_the_two_disagree(self):
        suppression = Suppression.model_validate(
            {"kind": "external", "status": "rejected", "state": "accepted"}
        )

        assert suppression.status == State.rejected
        assert suppression.state == State.rejected

    def test_two_names_that_agree_are_kept(self):
        suppression = Suppression.model_validate(
            {"kind": "external", "status": "accepted", "state": "accepted"}
        )

        assert suppression.status == State.accepted
        assert suppression.state == State.accepted
