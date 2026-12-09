# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scan summary lists the support notices a run recorded, worst first.

A clean result is the one a reader would otherwise trust, so a run that ended clean on a
configuration ASH does not support is not called clean. Findings, coverage gaps and stale
databases keep their stronger titles, and only a notice about the whole run at the
unsupported level moves the outcome: a polyfill, a loss, and a notice about one scanner
move nothing.
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from automated_security_helper.base.support_register import DOCS_PAGE
from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
    support_docs_link,
    support_notice_rows,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.content_db_staleness import (
    STALE_NOTIFICATION_ID,
    ContentDbAgeRecord,
)
from tests.unit.reporters._support_notice_report_helpers import (
    ARM64_HOST,
    CI_RUNNER,
    COMPAT_RUNTIME,
    CPU_FOUND,
    CPU_LINK,
    CPU_MESSAGE,
    NEWER_KERNEL,
    POLYFILL_LINK,
    POLYFILL_MESSAGE,
    REFERENCES_THAT_ARE_NOT_A_PAGE,
    SANDBOX_FOUND,
    SANDBOX_LINK,
    SANDBOX_MESSAGE,
    clean_model,
    cpu_notice,
    cpu_notice_with_docs,
    polyfill_notice,
    sandbox_notice,
    summary_of,
    three_notices_in_reverse_model,
    three_notices_model,
    with_a_scanner_that_did_not_run,
    with_notices,
)

pytestmark = pytest.mark.unit

UNSUPPORTED_TITLE = "Scan completed on an unsupported configuration"
UNSUPPORTED_NEXT_STEP = (
    "Read the configuration notice and scan again on a supported configuration "
    "before relying on this result."
)

#: What the summary says of the outcome: its title, the tone of it, the sentence under
#: it and what to do next.
OUTCOME_KEYS = ("title", "tone", "description", "next_step")


def _path(path_id, group, kind, summary):
    return {
        "id": path_id,
        "group": group,
        "kind": kind,
        "summary": summary,
        "docs": f"how-to/supported-configurations.md#{path_id}",
    }


class TestTheSummaryKey:
    def test_a_run_that_recorded_no_notice_has_no_key(self):
        assert "support_notices" not in summary_of(clean_model())

    def test_an_empty_record_is_no_key(self):
        assert "support_notices" not in summary_of(with_notices(clean_model()))

    def test_a_notice_adds_the_key_and_no_other(self):
        plain = summary_of(clean_model())
        noticed = summary_of(with_notices(clean_model(), polyfill_notice()))

        assert set(noticed) == set(plain) | {"support_notices"}


class TestTheRows:
    def test_notices_are_listed_worst_first(self):
        another_loss = sandbox_notice(
            id="host.sandbox.another-loss", message="Another function is lost."
        )
        model = with_notices(
            clean_model(),
            polyfill_notice(),
            sandbox_notice(),
            cpu_notice(),
            another_loss,
        )

        rows = summary_of(model)["support_notices"]

        # Within a level the notices keep the order the run recorded them in.
        assert [row["id"] for row in rows] == [
            "host.cpu.below-polars-runtime",
            "host.sandbox.landlock-below-6",
            "host.sandbox.another-loss",
            "scanner.guarddog.sandbox-replaced",
        ]

    def test_notices_recorded_best_first_are_listed_worst_first(self):
        rows = summary_of(three_notices_in_reverse_model())["support_notices"]

        assert [row["level"] for row in rows] == [
            "unsupported",
            "degraded",
            "polyfilled",
        ]
        # They are the rows a run that recorded the notices worst first has.
        assert rows == summary_of(three_notices_model())["support_notices"]

    def test_a_row_holds_what_a_report_prints(self):
        rows = summary_of(three_notices_model())["support_notices"]

        assert rows == [
            {
                "id": "host.cpu.below-polars-runtime",
                "scope": "ash",
                "level": "unsupported",
                "message": CPU_MESSAGE,
                "found": CPU_FOUND,
                "this_machine": [COMPAT_RUNTIME],
                "elsewhere": [ARM64_HOST, CI_RUNNER],
                "docs_link": CPU_LINK,
            },
            {
                "id": "host.sandbox.landlock-below-6",
                "scope": "ash",
                "level": "degraded",
                "message": SANDBOX_MESSAGE,
                "found": SANDBOX_FOUND,
                "this_machine": [NEWER_KERNEL],
                "elsewhere": [],
                "docs_link": SANDBOX_LINK,
            },
            {
                "id": "scanner.guarddog.sandbox-replaced",
                "scope": "guarddog",
                "level": "polyfilled",
                "message": POLYFILL_MESSAGE,
                "found": None,
                "this_machine": [],
                "elsewhere": [],
                "docs_link": POLYFILL_LINK,
            },
        ]

    def test_the_paths_keep_their_order_inside_each_group(self):
        interleaved = cpu_notice(
            paths=[
                _path("p1", "elsewhere", "other-host", "First elsewhere."),
                _path("p2", "this-machine", "same-os", "First here."),
                _path("p3", "elsewhere", "ci-runner", "Second elsewhere."),
                _path("p4", "this-machine", "wsl", "Second here."),
            ]
        )

        row = summary_of(with_notices(clean_model(), interleaved))["support_notices"][0]

        assert row["this_machine"] == ["First here.", "Second here."]
        assert row["elsewhere"] == ["First elsewhere.", "Second elsewhere."]

    @pytest.mark.parametrize("docs", REFERENCES_THAT_ARE_NOT_A_PAGE, ids=repr)
    def test_a_row_has_no_link_when_its_docs_reference_is_not_a_page(self, docs):
        model = with_notices(clean_model(), cpu_notice_with_docs(docs))

        assert summary_of(model)["support_notices"][0]["docs_link"] is None


class TestTheRecordedEntries:
    def test_a_dict_is_read_and_an_entry_the_model_refuses_is_left_out(self):
        recorded = [{"id": "host.cpu.not-a-notice"}, cpu_notice().model_dump()]
        model = SimpleNamespace(metadata=SimpleNamespace(support_notices=recorded))

        rows = support_notice_rows(model)

        assert [row["id"] for row in rows] == ["host.cpu.below-polars-runtime"]

    def test_a_model_with_no_record_has_no_rows(self):
        assert support_notice_rows(SimpleNamespace(metadata=SimpleNamespace())) == []


class TestTheDocsLink:
    @pytest.mark.parametrize(
        ("reference", "link"),
        [
            (
                "how-to/supported-configurations.md#host-cpu-below-polars-runtime",
                CPU_LINK,
            ),
            (
                "how-to/supported-configurations.md",
                f"{ASH_DOCS_URL}/how-to/supported-configurations/",
            ),
        ],
    )
    def test_the_page_the_register_names_and_a_section_become_an_address(
        self, reference, link
    ):
        assert support_docs_link(reference) == link

    def test_the_address_of_the_page_stays_the_page_the_register_names(self):
        assert support_docs_link(DOCS_PAGE) == (
            f"{ASH_DOCS_URL}/{DOCS_PAGE.removesuffix('.md')}/"
        )

    @pytest.mark.parametrize(
        "reference",
        [
            "",
            "javascript:run(1)",
            "https://example.com/x.md#y",
            "//example.com/x.md#y",
            "/how-to/x.md#y",
            "../secret.md#x",
            "how-to/../secret.md#x",
            "how-to//x.md#y",
            "how-to/.hidden.md#y",
            "how-to/x.txt#y",
            "how-to/x.md#two words",
            "how-to/x.md#one#two",
            "how-to/x.md#y)\n[z](https://example.com",
            # Only the page the register writes has an address, so another page of the
            # site does not, and neither does a spelling of that page that is not the
            # file reference the register writes, or a section name that is not one word.
            "reference/cli.md#scan",
            "how-to/supported-configurations#host-cpu",
            "how-to/supported-configurations.md/../secret.md#x",
            "how-to/supported-configurations.md#",
            "how-to/supported-configurations.md#two words",
            "how-to/supported-configurations.md#one#two",
            "how-to/supported-configurations.md#y)\n[z](https://example.com",
            # A blank or a line break at an end of the reference is no part of it. A
            # pattern that closes with ``$`` matches just before a final line feed, so
            # the first two below are the ones a check written that way would accept.
            "how-to/supported-configurations.md\n",
            "how-to/supported-configurations.md#host-cpu\n",
            " how-to/supported-configurations.md#host-cpu",
            "how-to/supported-configurations.md#host-cpu ",
            " how-to/supported-configurations.md#host-cpu ",
        ],
    )
    def test_anything_else_has_no_address(self, reference):
        assert support_docs_link(reference) is None


def _empty_model():
    return AshAggregatedResults()


def _model_with_a_stale_database():
    """grype ran against a database the fail policy rejects, and nothing else."""
    measured_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    record = ContentDbAgeRecord(
        name="grype-db",
        scanner="grype",
        built=measured_at - timedelta(days=400),
        measured_by="test",
        max_age=timedelta(days=1),
        measured_at=measured_at,
        policy="fail",
        bound_source="test",
        bound_is_tool_default=True,
        refresh="run grype db update",
    )
    notification = {
        "descriptor": {"id": STALE_NOTIFICATION_ID},
        "level": "error",
        "message": {"text": "stale"},
        "properties": {"content_database": record.to_dict()},
    }
    invocation = {
        "executionSuccessful": True,
        "toolConfigurationNotifications": [notification],
    }
    model = AshAggregatedResults()
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "grype"}},
                    "results": [],
                    "invocations": [invocation],
                }
            ],
        }
    )
    # The scanner's one row is the ERROR a clean result from that database is recorded
    # as, which the summary counts as a scanner that ran.
    model.additional_reports = {
        "grype": {
            "source": {
                "scanner_name": "grype",
                "status": "ERROR",
                "duration": 1.0,
                "rejected_content_databases": ["grype-db"],
            }
        }
    }
    return model


class TestTheOutcomeOfARunOnAnUnsupportedConfiguration:
    def test_a_clean_run_is_not_called_clean(self):
        summary = summary_of(with_notices(clean_model(), cpu_notice()))

        assert summary["title"] == UNSUPPORTED_TITLE
        assert summary["tone"] == "warning"
        assert summary["next_step"] == UNSUPPORTED_NEXT_STEP
        assert summary["actionable"] == 0
        assert summary["completed"] == 1
        assert summary["description"] == (
            "Completed scanners reported no findings at or above their configured "
            "thresholds. This scan ran on a configuration ASH does not support."
        )

    def test_the_other_notices_ride_along_without_moving_the_outcome(self):
        alone = summary_of(with_notices(clean_model(), cpu_notice()))
        summary = summary_of(three_notices_model())

        assert summary["title"] == UNSUPPORTED_TITLE
        for key in OUTCOME_KEYS:
            assert summary[key] == alone[key], key
        assert [row["level"] for row in summary["support_notices"]] == [
            "unsupported",
            "degraded",
            "polyfilled",
        ]

    @pytest.mark.parametrize(
        "notices",
        [
            pytest.param(
                [cpu_notice(scope="guarddog", behavior="skips-scanner")],
                id="an-unsupported-notice-about-one-scanner",
            ),
            pytest.param([sandbox_notice()], id="a-degraded-notice"),
            pytest.param([polyfill_notice()], id="a-polyfilled-notice"),
            pytest.param(
                [polyfill_notice(scope="ash")],
                id="a-polyfilled-notice-about-the-whole-run",
            ),
            pytest.param(
                [sandbox_notice(), polyfill_notice()], id="degraded-and-polyfilled"
            ),
        ],
    )
    def test_no_other_notice_changes_what_a_clean_run_says(self, notices):
        plain = summary_of(clean_model())
        summary = summary_of(with_notices(clean_model(), *notices))

        assert summary["title"] == "No actionable findings"
        assert summary["tone"] == "success"
        assert summary["description"] == plain["description"]
        assert summary["next_step"] == plain["next_step"]

    @pytest.mark.parametrize(
        ("build", "title", "tone"),
        [
            pytest.param(
                lambda: clean_model(("warning",)),
                "Review required",
                "danger",
                id="findings-at-the-gate",
            ),
            pytest.param(
                _empty_model,
                "No scanners completed",
                "warning",
                id="no-scanner-completed",
            ),
            pytest.param(
                lambda: with_a_scanner_that_did_not_run(clean_model()),
                "Scan incomplete",
                "warning",
                id="a-scanner-that-did-not-run",
            ),
            pytest.param(
                _model_with_a_stale_database,
                "Scan needs attention",
                "warning",
                id="a-stale-content-database",
            ),
        ],
    )
    def test_a_stronger_title_wins(self, build, title, tone):
        plain = summary_of(build())
        summary = summary_of(with_notices(build(), cpu_notice()))

        assert plain["title"] == title
        assert plain["tone"] == tone
        for key in OUTCOME_KEYS:
            assert summary[key] == plain[key], key

    def test_findings_the_workspace_policy_left_out_are_still_named(self, monkeypatch):
        # A finding the policy left out sits above the threshold and decides nothing,
        # which the clean outcome says beside its "Not gating" figure. The new outcome
        # says it too, or its first sentence would deny the finding exists.
        monkeypatch.setattr(
            ReportContentEmitter, "is_policy_not_gating", lambda self, vuln: True
        )

        summary = summary_of(with_notices(clean_model(), cpu_notice()))

        assert summary["title"] == UNSUPPORTED_TITLE
        assert summary["policy_not_gating"] == 1
        assert summary["description"] == (
            "Completed scanners reported no findings that count toward the outcome. "
            "1 workspace-policy finding is reported and left out of it because "
            "policy_scanners_gate is off. This scan ran on a configuration ASH does "
            "not support."
        )
        assert summary["next_step"] == UNSUPPORTED_NEXT_STEP
