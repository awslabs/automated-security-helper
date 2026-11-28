"""Support notices and a clean scan, for the tests of the human-readable reports.

Three notices stand for the three levels, as a run on an x86-64 Linux host meets them:
the processor below polars' default runtime (unsupported, a notice about the whole run,
with ways out on this machine and elsewhere), a Landlock kernel below ABI 6 (degraded,
with a way out on this machine only) and the sandbox GuardDog runs in instead of its own
(polyfilled, a notice about one scanner, with no way out to name). They are written out
here and not built from the support register, so what a report prints does not move
when the register's sentences do.

``clean_model`` is a scan that completed on one scanner and found nothing at or above
the gate, which is the run a reader would otherwise trust.
"""

from __future__ import annotations

from typing import Any

from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
    SupportNotice,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport

DOCS_PAGE = "how-to/supported-configurations.md"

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

CPU_MESSAGE = (
    "This x86-64 processor lacks instructions the installed polars runtime is built "
    "for, and polars warns that running on it will likely crash."
)
CPU_FOUND = "avx2, bmi2 and fma are missing (polars-runtime-32 1.44.2)."
COMPAT_RUNTIME = (
    "Add polars' compatibility runtime (its rtcompat extra) to ASH's environment, at "
    "the polars version ASH uses."
)
ARM64_HOST = "Run ASH on an arm64 machine: Linux on arm64 or a Mac with Apple silicon."
CI_RUNNER = (
    "Run the scan in CI on a hosted runner; ASH's reusable GitHub workflow runs on "
    "ubuntu-latest by default."
)

SANDBOX_MESSAGE = (
    "Abstract Unix sockets and signals to processes outside the sandbox are not "
    "restricted, because the kernel's Landlock ABI is below 6."
)
SANDBOX_FOUND = "Landlock ABI 5."
NEWER_KERNEL = (
    "Use a Linux kernel whose Landlock ABI is 6 or later, or the bwrap backend."
)

POLYFILL_MESSAGE = (
    "GuardDog runs inside ASH's sandbox-exec confinement instead of its own kernel "
    "sandbox."
)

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
    fields: dict[str, Any] = {
        "id": "host.cpu.below-polars-runtime",
        "scope": "ash",
        "dimension": "cpu",
        "level": "unsupported",
        "behavior": "continues",
        "message": CPU_MESSAGE,
        "found": CPU_FOUND,
        "facts": {
            "arch": "amd64",
            "cpu_level": "compat-only",
            "polars_runtime": "runtime-32",
        },
        "raised": "start",
        "docs": f"{DOCS_PAGE}#host-cpu-below-polars-runtime",
        "paths": [
            _path("polars-compat-runtime", "same-os", COMPAT_RUNTIME),
            _path("arm64-host", "other-host", ARM64_HOST),
            _path("ci-runner", "ci-runner", CI_RUNNER),
        ],
    }
    fields.update(changes)
    return SupportNotice.model_validate(fields)


def sandbox_notice(**changes: Any) -> SupportNotice:
    """Degraded, about the whole run: one way out on this machine, none elsewhere."""
    fields: dict[str, Any] = {
        "id": "host.sandbox.landlock-below-6",
        "scope": "ash",
        "dimension": "sandbox",
        "level": "degraded",
        "behavior": "continues",
        "message": SANDBOX_MESSAGE,
        "found": SANDBOX_FOUND,
        "facts": {"sandbox_mode": "auto", "sandbox_backend": "landlock"},
        "raised": "decision",
        "docs": f"{DOCS_PAGE}#host-sandbox-landlock-below-6",
        "paths": [_path("newer-kernel-landlock", "same-os", NEWER_KERNEL)],
    }
    fields.update(changes)
    return SupportNotice.model_validate(fields)


def polyfill_notice(**changes: Any) -> SupportNotice:
    """Polyfilled, about one scanner: nothing found, no way out."""
    fields: dict[str, Any] = {
        "id": "scanner.guarddog.sandbox-replaced",
        "scope": "guarddog",
        "dimension": "tool sandbox",
        "level": "polyfilled",
        "behavior": "continues",
        "message": POLYFILL_MESSAGE,
        "polyfill": "guarddog-ash-sandbox",
        "facts": {"tool_sandbox": "replaced"},
        "raised": "decision",
        "docs": f"{DOCS_PAGE}#scanner-guarddog-sandbox-replaced",
    }
    fields.update(changes)
    return SupportNotice.model_validate(fields)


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
