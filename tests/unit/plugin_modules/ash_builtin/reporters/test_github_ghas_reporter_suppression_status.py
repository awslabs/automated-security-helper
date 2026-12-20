# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The GHAS file's suppressions carry their review status as ``status``.

SARIF 2.1.0 names a suppression's review status ``status`` (section 3.35.3); the
slim copy wrote it as ``state``, a name the standard does not define. The upload
step validates the file against the SARIF 2.1.0 schema, whose
``definitions.suppression`` allows only ``guid``, ``kind``, ``status``,
``justification``, ``location`` and ``properties``, with ``additionalProperties``
false, so a file whose suppression carried ``state`` failed to upload. The slim
suppression writes ``status`` and never ``state``; the model's other outputs keep
the deprecated ``state`` for one release.
"""

import json
from types import SimpleNamespace

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.github_ghas_reporter import (
    GHASReporter,
    GHASReporterConfig,
    GHASReporterConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import (
    Kind1,
    Level,
    Location,
    Message,
    PropertyBag,
    Result,
    Run,
    SarifReport,
    State,
    Suppression,
    Tool,
    ToolComponent,
)

pytestmark = pytest.mark.unit

AshAggregatedResults.model_rebuild()


def _model(*results: Result) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.sarif = SarifReport(
        version="2.1.0",
        runs=[Run(tool=Tool(driver=ToolComponent(name="ASH")), results=list(results))],
    )
    return model


def _keeping_suppressed(context) -> GHASReporter:
    return GHASReporter(
        context=context,
        config=GHASReporterConfig(
            options=GHASReporterConfigOptions(exclude_suppressed=False)
        ),
    )


class TestSlimSuppression:
    def test_the_slim_suppression_carries_status(self):
        suppression = Suppression(
            kind=Kind1.external, status=State.accepted, justification="reviewed"
        )

        slim = GHASReporter._slim_suppression(suppression)

        assert slim["status"] == "accepted"

    def test_the_slim_suppression_writes_status_without_state(self):
        suppression = Suppression(kind=Kind1.inSource, status=State.underReview)

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "inSource",
            "status": "underReview",
        }

    def test_a_suppression_given_state_alone_is_written_with_status(self):
        suppression = Suppression(kind=Kind1.external, state=State.rejected)

        slim = GHASReporter._slim_suppression(suppression)

        assert slim["status"] == "rejected"
        assert "state" not in slim

    def test_a_stand_in_with_state_alone_is_written_with_status(self):
        """A suppression the model did not build (no ``status`` attribute) is read
        through the deprecated name and written under the standard one."""
        suppression = SimpleNamespace(
            kind=Kind1.external, state=State.accepted, justification="reviewed"
        )

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "external",
            "status": "accepted",
            "justification": "reviewed",
        }

    def test_a_stand_in_with_a_null_status_is_written_with_its_state(self):
        """A null status is no status, so the state is what is written, under
        ``status``."""
        suppression = SimpleNamespace(
            kind=Kind1.external, status=None, state=State.rejected, justification=""
        )

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "external",
            "status": "rejected",
        }

    def test_a_suppression_with_no_review_status_writes_neither_name(self):
        """Control: nothing is invented for a suppression that states none."""
        suppression = Suppression(kind=Kind1.external, justification="reviewed")

        slim = GHASReporter._slim_suppression(suppression)

        assert "status" not in slim
        assert "state" not in slim


#: The keys the SARIF 2.1.0 schema's ``definitions.suppression`` allows. It sets
#: ``additionalProperties`` to false, and the upload step validates the file
#: against that schema, so any other key fails the upload.
SCHEMA_SUPPRESSION_KEYS = frozenset(
    {"guid", "kind", "status", "justification", "location", "properties"}
)

_GUID = "a3bb189e-8bf9-3888-9912-ace4e6543002"


class TestSuppressionKeysAreTheSchemas:
    """The slim suppression holds only keys the SARIF 2.1.0 schema's
    ``definitions.suppression`` allows (``additionalProperties`` false), whatever
    names the suppression it is built from holds."""

    @pytest.mark.parametrize(
        "suppression",
        [
            Suppression(kind=Kind1.external, status=State.rejected),
            Suppression(kind=Kind1.external, state=State.underReview),
            Suppression(
                kind=Kind1.inSource, status=State.accepted, state=State.accepted
            ),
            Suppression(
                guid=_GUID,
                kind=Kind1.inSource,
                status=State.accepted,
                justification="reviewed",
                location=Location(),
                properties=PropertyBag(tags=["reviewed"]),
            ),
            SimpleNamespace(kind=Kind1.external, state=State.rejected),
            SimpleNamespace(kind=Kind1.external, status=None, state=State.accepted),
        ],
        ids=[
            "status",
            "state-alone",
            "both-names",
            "every-field",
            "stand-in-state-alone",
            "stand-in-null-status",
        ],
    )
    def test_the_slim_suppression_keys_are_the_schemas(self, suppression):
        slim = GHASReporter._slim_suppression(suppression)

        assert set(slim) <= SCHEMA_SUPPRESSION_KEYS, set(slim) - SCHEMA_SUPPRESSION_KEYS
        assert "status" in slim

    def test_every_suppression_in_the_file_has_only_the_schemas_keys(
        self, test_plugin_context
    ):
        reporter = _keeping_suppressed(test_plugin_context)
        result = Result(
            ruleId="R",
            level=Level.error,
            message=Message(text="m"),
            suppressions=[
                Suppression(kind=Kind1.external, state=State.accepted),
                Suppression(kind=Kind1.inSource, status=State.rejected),
            ],
        )

        (slim,) = json.loads(reporter.report(_model(result)))["runs"][0]["results"]

        assert len(slim["suppressions"]) == 2
        for suppression in slim["suppressions"]:
            assert set(suppression) <= SCHEMA_SUPPRESSION_KEYS, suppression


class TestUploadedDocument:
    def test_a_kept_suppressed_result_carries_status(self, test_plugin_context):
        reporter = _keeping_suppressed(test_plugin_context)
        result = Result(
            ruleId="R",
            level=Level.error,
            message=Message(text="m"),
            suppressions=[
                Suppression(
                    kind=Kind1.external,
                    status=State.accepted,
                    justification="reviewed",
                )
            ],
        )

        (slim,) = json.loads(reporter.report(_model(result)))["runs"][0]["results"]

        assert slim["suppressions"] == [
            {"kind": "external", "status": "accepted", "justification": "reviewed"}
        ]

    def test_a_scanners_rejected_status_keeps_the_result_open(
        self, test_plugin_context
    ):
        """A scanner's SARIF that names the standard property: the suppression
        was rejected, so it is not in effect and the result stays in the file
        with its status, under the default that leaves suppressed results out."""
        reporter = GHASReporter(context=test_plugin_context)
        report = SarifReport.model_validate(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "scanner"}},
                        "results": [
                            {
                                "ruleId": "R",
                                "level": "error",
                                "message": {"text": "m"},
                                "suppressions": [
                                    {"kind": "inSource", "status": "rejected"}
                                ],
                            }
                        ],
                    }
                ],
            }
        )
        model = AshAggregatedResults()
        model.sarif = report

        (slim,) = json.loads(reporter.report(model))["runs"][0]["results"]

        assert slim["ruleId"] == "R"
        assert slim["suppressions"][0]["status"] == "rejected"

    def test_a_scanners_accepted_status_still_leaves_the_result_out(
        self, test_plugin_context
    ):
        """Control: an accepted status is in effect, so the default leaves the
        result out of the file."""
        reporter = GHASReporter(context=test_plugin_context)
        model = _model(
            Result(
                ruleId="R",
                level=Level.error,
                message=Message(text="m"),
                suppressions=[Suppression(kind=Kind1.inSource, status=State.accepted)],
            )
        )

        assert json.loads(reporter.report(model))["runs"][0]["results"] == []
