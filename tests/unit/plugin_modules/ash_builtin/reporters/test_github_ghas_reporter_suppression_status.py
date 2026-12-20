# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The GHAS file's suppressions carry their review status as ``status``.

SARIF 2.1.0 names a suppression's review status ``status`` (section 3.35.3); the
slim copy wrote it as ``state``, a name the standard does not define, so a SARIF
reader of the uploaded file saw a suppression with no review status. The slim
suppression now writes ``status``, and the deprecated ``state`` with the same
value for one release.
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
    Message,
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

    def test_the_slim_suppression_keeps_the_deprecated_state(self):
        suppression = Suppression(kind=Kind1.inSource, status=State.underReview)

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "inSource",
            "status": "underReview",
            "state": "underReview",
        }

    def test_a_suppression_given_state_alone_is_written_with_status(self):
        suppression = Suppression(kind=Kind1.external, state=State.rejected)

        slim = GHASReporter._slim_suppression(suppression)

        assert slim["status"] == "rejected"
        assert slim["state"] == "rejected"

    def test_a_stand_in_with_state_alone_is_written_with_status(self):
        """A suppression the model did not build (no ``status`` attribute) is read
        through the deprecated name."""
        suppression = SimpleNamespace(
            kind=Kind1.external, state=State.accepted, justification="reviewed"
        )

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "external",
            "status": "accepted",
            "state": "accepted",
            "justification": "reviewed",
        }

    def test_a_stand_in_with_a_null_status_is_written_with_its_state(self):
        """A null status is no status, so the state is what is written."""
        suppression = SimpleNamespace(
            kind=Kind1.external, status=None, state=State.rejected, justification=""
        )

        assert GHASReporter._slim_suppression(suppression) == {
            "kind": "external",
            "status": "rejected",
            "state": "rejected",
        }

    def test_a_suppression_with_no_review_status_writes_neither_name(self):
        """Control: nothing is invented for a suppression that states none."""
        suppression = Suppression(kind=Kind1.external, justification="reviewed")

        slim = GHASReporter._slim_suppression(suppression)

        assert "status" not in slim
        assert "state" not in slim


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
            {
                "kind": "external",
                "status": "accepted",
                "state": "accepted",
                "justification": "reviewed",
            }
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
