# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Support notices and a clean scan, for the tests of the human-readable reports.

Three notices stand for the three levels: the processor below polars' default runtime
(unsupported, a notice about the whole run, with ways out on this machine and
elsewhere), a Landlock kernel below ABI 6 (degraded, with a way out on this machine
only) and the sandbox GuardDog runs in instead of its own (polyfilled, a notice about
one scanner, with no way out to name). They are chosen for the shapes a notice takes,
and are not the notices one run records together. They are written out once, in
tests/utils/support_notice_plants.py, which the snapshots of the reporters read too,
and not built from the support register, so what a report prints does not move when the
register's sentences do.

``clean_model`` is a scan that completed on one scanner and found nothing at or above
the gate, which is the run a reader would otherwise trust.
"""

from __future__ import annotations

from typing import Any

from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
    SupportNotice,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.utils import support_notice_plants as plants

DOCS_PAGE = plants.DOCS_PAGE

#: Where the documentation puts the section a notice names.
CPU_LINK = (
    f"{ASH_DOCS_URL}/how-to/supported-configurations/#host-cpu-below-polars-runtime"
)
SANDBOX_LINK = (
    f"{ASH_DOCS_URL}/how-to/supported-configurations/#host-sandbox-landlock-below-6"
)
POLYFILL_LINK = (
    f"{ASH_DOCS_URL}/how-to/supported-configurations/#scanner-guarddog-sandbox-replaced"
)

CPU_MESSAGE = plants.CPU_MESSAGE
CPU_FOUND = plants.CPU_FOUND
COMPAT_RUNTIME = plants.COMPAT_RUNTIME_SUMMARY
ARM64_HOST = plants.ARM64_HOST_SUMMARY
CI_RUNNER = plants.CI_RUNNER_SUMMARY

SANDBOX_MESSAGE = plants.SANDBOX_MESSAGE
SANDBOX_FOUND = plants.SANDBOX_FOUND
NEWER_KERNEL = plants.NEWER_KERNEL_SUMMARY

POLYFILL_MESSAGE = plants.POLYFILL_MESSAGE

#: The kinds of upgrade path that change this machine; the others move the scan elsewhere.
_THIS_MACHINE_KINDS = ("same-os", "container", "wsl")


def _path(path_id: str, kind: str, summary: str) -> dict[str, str]:
    return {
        "id": path_id,
        "group": "this-machine" if kind in _THIS_MACHINE_KINDS else "elsewhere",
        "kind": kind,
        "summary": summary,
        "docs": f"{DOCS_PAGE}#{path_id}",
    }


def cpu_notice(**changes: Any) -> SupportNotice:
    """Unsupported, about the whole run: one way out here and two elsewhere."""
    return plants.with_changes(plants.cpu_notice_of_three_paths(), **changes)


def sandbox_notice(**changes: Any) -> SupportNotice:
    """Degraded, about the whole run: one way out on this machine, none elsewhere."""
    return plants.with_changes(plants.sandbox_notice_of_one_path(), **changes)


def polyfill_notice(**changes: Any) -> SupportNotice:
    """Polyfilled, about one scanner: nothing found, no way out."""
    return plants.with_changes(plants.polyfill_notice(), **changes)


def clean_model(
    levels: tuple[str, ...] = ("note",),
    *,
    scanners: tuple[str, ...] = ("bandit",),
) -> AshAggregatedResults:
    """A scan whose scanners completed, with one result at each of *levels*.

    The default is one result below the gate, so the scan reads "No actionable
    findings". A result at level ``warning`` is at the gate. No scanner row is
    unavailable and no coverage is short, so nothing else on the page asks for care.
    """
    model = AshAggregatedResults()
    model.ash_config = None
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "ASH"}},
                    "results": [
                        {
                            "ruleId": f"R{index}",
                            "level": level,
                            "message": {"text": f"R{index} message"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "a.py"},
                                        "region": {"startLine": 3},
                                    }
                                }
                            ],
                            "properties": {"scanner_name": scanners[0]},
                        }
                        for index, level in enumerate(levels, 1)
                    ],
                    "invocations": [],
                }
            ],
        }
    )
    for name in scanners:
        model.scanner_results[name] = ScannerTargetStatusInfo(duration=1.5)
    return model


def with_notices(
    model: AshAggregatedResults, *notices: SupportNotice
) -> AshAggregatedResults:
    """*model*, with *notices* recorded in its metadata as a run records them."""
    model.metadata.support_notices = list(notices)
    return model


def three_notices_model() -> AshAggregatedResults:
    """The clean scan with the three notices, recorded in the order a run meets them."""
    return with_notices(
        clean_model(), cpu_notice(), sandbox_notice(), polyfill_notice()
    )


def three_notices_in_reverse_model() -> AshAggregatedResults:
    """The clean scan with the same three notices, recorded best first.

    A run records a notice where it meets it, so the order of the record says nothing
    about severity: a report that listed the notices as recorded would read the
    stand-in before the configuration ASH does not support.
    """
    return with_notices(
        clean_model(), polyfill_notice(), sandbox_notice(), cpu_notice()
    )


def elsewhere_only_notice(**changes: Any) -> SupportNotice:
    """Unsupported, about the whole run: ways out elsewhere only, none on this machine.

    ``cpu_notice`` without its way out on this machine, which leaves an arm64 host and
    a CI runner.
    """
    elsewhere = [path for path in cpu_notice().paths if path.group == "elsewhere"]
    return cpu_notice(paths=elsewhere, **changes)


def cpu_notice_with_docs(docs: str) -> SupportNotice:
    """``cpu_notice`` holding *docs* as its documentation reference, as written.

    The model refuses some references (a protocol-relative address reads as a network
    share) and strips the blanks around the others, so the reference is put in after
    the notice is built, without a second validation. That asks a report what it prints
    for a notice that holds the reference however it came to.
    """
    return cpu_notice().model_copy(update={"docs": docs})


#: References no report turns into a link: only the page the support register writes,
#: with or without a section of it, is an address. Each one is a notice's ``docs`` as
#: ``cpu_notice_with_docs`` holds it.
REFERENCES_THAT_ARE_NOT_A_PAGE = (
    "javascript:run(1)",
    "JavaScript:run(1)",
    "https://evil.example/",
    "//evil.example/x",
    "data:text/html,x",
    f" {DOCS_PAGE}#host-cpu-below-polars-runtime",
    f"{DOCS_PAGE}#host-cpu-below-polars-runtime ",
)


def summary_of(model: AshAggregatedResults) -> dict[str, Any]:
    """The scan summary the human-readable reports are written from."""
    return ReportContentEmitter(model, human_presentation=True).get_scan_summary()


def with_a_scanner_that_did_not_run(
    model: AshAggregatedResults,
) -> AshAggregatedResults:
    """*model* with a scanner whose dependencies are missing, which a report names."""
    model.scanner_results["npm-audit"] = ScannerTargetStatusInfo(
        status=ScannerStatus.MISSING, dependencies_satisfied=False, duration=0.0
    )
    return model
