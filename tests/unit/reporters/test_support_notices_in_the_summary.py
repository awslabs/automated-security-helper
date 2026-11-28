"""The scan summary lists the support notices a run recorded, worst first.

A clean result is the one a reader would otherwise trust, so a run that ended clean on a
configuration ASH does not support is not called clean. Findings, coverage gaps and stale
databases keep their stronger titles, and only a notice about the whole run at the
unsupported level moves the outcome: a polyfill, a loss, and a notice about one scanner
move nothing.
"""

from types import SimpleNamespace

import pytest

from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
    support_notice_rows,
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
    SANDBOX_FOUND,
    SANDBOX_LINK,
    SANDBOX_MESSAGE,
    clean_model,
    cpu_notice,
    polyfill_notice,
    sandbox_notice,
    three_notices_model,
    with_notices,
)

pytestmark = pytest.mark.unit

UNSUPPORTED_TITLE = "Scan completed on an unsupported configuration"
UNSUPPORTED_NEXT_STEP = (
    "Read the configuration notice and scan again on a supported configuration "
    "before relying on this result."
)


def _summary(model):
    return ReportContentEmitter(model, human_presentation=True).get_scan_summary()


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
        assert "support_notices" not in _summary(clean_model())

    def test_an_empty_record_is_no_key(self):
        assert "support_notices" not in _summary(with_notices(clean_model()))

    def test_a_notice_adds_the_key_and_no_other(self):
        plain = _summary(clean_model())
        noticed = _summary(with_notices(clean_model(), polyfill_notice()))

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

        rows = _summary(model)["support_notices"]

        # Within a level the notices keep the order the run recorded them in.
        assert [row["id"] for row in rows] == [
            "host.cpu.below-polars-runtime",
            "host.sandbox.landlock-below-6",
            "host.sandbox.another-loss",
            "scanner.guarddog.sandbox-replaced",
        ]

    def test_a_row_holds_what_a_report_prints(self):
        rows = _summary(three_notices_model())["support_notices"]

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

        row = _summary(with_notices(clean_model(), interleaved))["support_notices"][0]

        assert row["this_machine"] == ["First here.", "Second here."]
        assert row["elsewhere"] == ["First elsewhere.", "Second elsewhere."]

    def test_a_row_has_no_link_when_its_docs_reference_is_not_a_page(self):
        model = with_notices(clean_model(), cpu_notice(docs="javascript:run(1)"))

        assert _summary(model)["support_notices"][0]["docs_link"] is None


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
        from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
            support_docs_link,
        )

        assert support_docs_link(reference) == link

    def test_the_address_of_the_page_stays_the_page_the_register_names(self):
        from automated_security_helper.base.support_register import DOCS_PAGE
        from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
            support_docs_link,
        )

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
        ],
    )
    def test_anything_else_has_no_address(self, reference):
        from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
            support_docs_link,
        )

        assert support_docs_link(reference) is None


def _empty_model():
    return AshAggregatedResults()


def _model_with_a_scanner_that_did_not_run():
    model = clean_model()
    model.scanner_results["npm-audit"] = ScannerTargetStatusInfo(
        status=ScannerStatus.MISSING, dependencies_satisfied=False, duration=0.0
    )
    return model


class TestTheOutcomeOfARunOnAnUnsupportedConfiguration:
    def test_a_clean_run_is_not_called_clean(self):
        summary = _summary(with_notices(clean_model(), cpu_notice()))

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
        summary = _summary(three_notices_model())

        assert summary["title"] == UNSUPPORTED_TITLE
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
        plain = _summary(clean_model())
        summary = _summary(with_notices(clean_model(), *notices))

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
                _model_with_a_scanner_that_did_not_run,
                "Scan incomplete",
                "warning",
                id="a-scanner-that-did-not-run",
            ),
        ],
    )
    def test_a_stronger_title_wins(self, build, title, tone):
        plain = _summary(build())
        summary = _summary(with_notices(build(), cpu_notice()))

        assert plain["title"] == title
        assert plain["tone"] == tone
        for key in ("title", "tone", "description", "next_step"):
            assert summary[key] == plain[key], key

    def test_findings_the_workspace_policy_left_out_are_still_named(self, monkeypatch):
        # A finding the policy left out sits above the threshold and decides nothing,
        # which the clean outcome says beside its "Not gating" figure. The new outcome
        # says it too, or its first sentence would deny the finding exists.
        monkeypatch.setattr(
            ReportContentEmitter, "is_policy_not_gating", lambda self, vuln: True
        )

        summary = _summary(with_notices(clean_model(), cpu_notice()))

        assert summary["title"] == UNSUPPORTED_TITLE
        assert summary["policy_not_gating"] == 1
        assert summary["description"] == (
            "Completed scanners reported no findings that count toward the outcome. "
            "1 workspace-policy finding is reported and left out of it because "
            "policy_scanners_gate is off. This scan ran on a configuration ASH does "
            "not support."
        )
        assert summary["next_step"] == UNSUPPORTED_NEXT_STEP
