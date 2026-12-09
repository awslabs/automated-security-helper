# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The three support notices the tests build, written out once.

Three rows of the support register stand for the three levels a notice can have: the
processor below polars' default runtime (unsupported, raised at the start of a run), a
Landlock kernel below ABI 6 (degraded, raised at a decision) and the sandbox GuardDog
runs in instead of its own (polyfilled, raised at a decision). The snapshots of the
reporters, the tests of the models and the tests of the human-readable reports all
build these three, and each used to write them out on its own. They are written here
and nowhere else, so a change to the shape of a notice is one edit and the copies
cannot drift apart.

They are written out, and not built from the support register, so what a snapshot or a
report prints does not move when the register's sentences do. The polars version in
``CPU_FOUND`` and the architecture among the facts are literals for the same reason:
they are what a notice recorded, and they do not follow the polars installed here or
the machine the tests run on. ``docs_url`` is the address of the section ``docs`` names
on the documentation site (``DOCS_URL_PAGE``), as a run of this version records it, so
a snapshot of a notice shows what a reader of the results file gets.

Each constructor returns a new notice that shares no object with any other, because
tests change the notices they are given. The processor row is written with every path
any test needs (four) and the Landlock row with both of its paths (two). The shapes
the reporters read are made from them by ``without_paths``, which is ``model_copy``
with the paths replaced: ``cpu_notice_of_three_paths`` and
``sandbox_notice_of_one_path``. ``without_facts`` does the same for the facts, for a
notice that leaves one out (the Landlock notice without its ``sandbox_loss``).
``with_changes`` plants a notice that differs in a field, and checks it as a notice is
checked when it is built, so a change the model refuses is refused here too.
"""

from __future__ import annotations

from typing import Any

from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.models.asharp_model import (
    SupportNotice,
    UpgradePathNotice,
)

DOCS_PAGE = "how-to/supported-configurations.md"
#: Where the documentation site serves ``DOCS_PAGE``, which the ``docs_url`` of a
#: notice and of an upgrade path names a section of.
DOCS_URL_PAGE = f"{ASH_DOCS_URL}/how-to/supported-configurations/"

CPU_ID = "host.cpu.below-polars-runtime"
SANDBOX_ID = "host.sandbox.landlock-below-6"
POLYFILL_ID = "scanner.guarddog.sandbox-replaced"

#: The ids of the upgrade paths the notices carry.
COMPAT_RUNTIME_ID = "polars-compat-runtime"
X86_HOST_ID = "x86-host-with-features"
ARM64_HOST_ID = "arm64-host"
CI_RUNNER_ID = "ci-runner"
NEWER_KERNEL_ID = "newer-kernel-landlock"
BUBBLEWRAP_ID = "install-bubblewrap"

CPU_MESSAGE = (
    "This x86-64 processor lacks instructions the installed polars runtime is built "
    "for, and polars warns that running on it will likely crash."
)
#: A literal, as the facts of the notice are: the text a notice recorded, which does
#: not follow the polars installed here or the machine the tests run on.
CPU_FOUND = "avx2, bmi2 and fma are missing (polars-runtime-32 1.44.2)."
COMPAT_RUNTIME_SUMMARY = (
    "Add polars' compatibility runtime (its rtcompat extra) to ASH's environment, at "
    "the polars version ASH uses."
)
X86_HOST_SUMMARY = (
    "Run ASH on an x86-64 processor with the instruction set polars is built for "
    "(AVX2 and its companions)."
)
ARM64_HOST_SUMMARY = (
    "Run ASH on an arm64 machine: Linux on arm64 or a Mac with Apple silicon."
)
CI_RUNNER_SUMMARY = (
    "Run the scan in CI on a hosted runner; ASH's reusable GitHub workflow runs on "
    "ubuntu-latest by default."
)

SANDBOX_MESSAGE = (
    "Abstract Unix sockets and signals to processes outside the sandbox are not "
    "restricted, because the kernel's Landlock ABI is below 6."
)
SANDBOX_FOUND = "Landlock ABI 5."
NEWER_KERNEL_SUMMARY = (
    "Use a Linux kernel whose Landlock ABI is 6 or later, or the bwrap backend."
)
BUBBLEWRAP_SUMMARY = (
    "Install bubblewrap and allow unprivileged user namespaces, or use the firejail "
    "or landlock backend."
)

POLYFILL_MESSAGE = (
    "GuardDog runs inside ASH's sandbox-exec confinement instead of its own kernel "
    "sandbox."
)

#: The path kinds that change this machine; every other kind moves the scan elsewhere.
_THIS_MACHINE = ("same-os", "container", "wsl")


def upgrade_path(
    path_id: str, kind: str, summary: str, **changes: Any
) -> UpgradePathNotice:
    """One upgrade path, in the group its kind belongs to, with ``changes`` applied."""
    fields: dict[str, Any] = {
        "id": path_id,
        "group": "this-machine" if kind in _THIS_MACHINE else "elsewhere",
        "kind": kind,
        "summary": summary,
        "docs": f"{DOCS_PAGE}#{path_id}",
        "docs_url": f"{DOCS_URL_PAGE}#{path_id}",
    }
    fields.update(changes)
    return UpgradePathNotice(**fields)


def cpu_notice() -> SupportNotice:
    """The processor row: unsupported, raised at the start, about the whole run.

    It lists four upgrade paths: one on this machine and three elsewhere.
    """
    fields: dict[str, Any] = {
        "id": CPU_ID,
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
        "docs_url": f"{DOCS_URL_PAGE}#host-cpu-below-polars-runtime",
        "paths": [
            upgrade_path(COMPAT_RUNTIME_ID, "same-os", COMPAT_RUNTIME_SUMMARY),
            upgrade_path(X86_HOST_ID, "other-host", X86_HOST_SUMMARY),
            upgrade_path(ARM64_HOST_ID, "other-host", ARM64_HOST_SUMMARY),
            upgrade_path(CI_RUNNER_ID, "ci-runner", CI_RUNNER_SUMMARY),
        ],
    }
    return SupportNotice.model_validate(fields)


def sandbox_notice() -> SupportNotice:
    """The Landlock row: degraded, raised at a decision, about the whole run.

    It lists two upgrade paths, both on this machine.
    """
    fields: dict[str, Any] = {
        "id": SANDBOX_ID,
        "scope": "ash",
        "dimension": "sandbox",
        "level": "degraded",
        "behavior": "continues",
        "message": SANDBOX_MESSAGE,
        "found": SANDBOX_FOUND,
        "facts": {
            "sandbox_mode": "auto",
            "sandbox_backend": "landlock",
            "sandbox_loss": "landlock-below-6",
        },
        "raised": "decision",
        "docs": f"{DOCS_PAGE}#host-sandbox-landlock-below-6",
        "docs_url": f"{DOCS_URL_PAGE}#host-sandbox-landlock-below-6",
        "paths": [
            upgrade_path(NEWER_KERNEL_ID, "same-os", NEWER_KERNEL_SUMMARY),
            upgrade_path(BUBBLEWRAP_ID, "same-os", BUBBLEWRAP_SUMMARY),
        ],
    }
    return SupportNotice.model_validate(fields)


def polyfill_notice() -> SupportNotice:
    """The GuardDog row: polyfilled, raised at a decision, about one scanner.

    It records nothing ASH read and lists no upgrade path, so its ``found`` and
    ``paths`` are left unset.
    """
    fields: dict[str, Any] = {
        "id": POLYFILL_ID,
        "scope": "guarddog",
        "dimension": "tool sandbox",
        "level": "polyfilled",
        "behavior": "continues",
        "message": POLYFILL_MESSAGE,
        "polyfill": "guarddog-ash-sandbox",
        "facts": {"tool_sandbox": "replaced"},
        "raised": "decision",
        "docs": f"{DOCS_PAGE}#scanner-guarddog-sandbox-replaced",
        "docs_url": f"{DOCS_URL_PAGE}#scanner-guarddog-sandbox-replaced",
    }
    return SupportNotice.model_validate(fields)


def without_paths(notice: SupportNotice, *path_ids: str) -> SupportNotice:
    """``notice`` without the upgrade paths ``path_ids`` name, the rest in their order.

    A copy that shares nothing with ``notice``. ``model_copy`` does not copy what it is
    given to update, so the paths that are kept are copied before they are given.
    """
    kept = [path for path in notice.paths if path.id not in path_ids]
    copies = [path.model_copy(deep=True) for path in kept]
    return notice.model_copy(update={"paths": copies}, deep=True)


def without_facts(notice: SupportNotice, *names: str) -> SupportNotice:
    """``notice`` without the facts called ``names``, the rest in their order.

    A copy that shares nothing with ``notice``.
    """
    kept = {name: token for name, token in notice.facts.items() if name not in names}
    return notice.model_copy(update={"facts": kept}, deep=True)


def with_changes(notice: SupportNotice, **changes: Any) -> SupportNotice:
    """``notice`` with ``changes`` applied, checked as a notice is when it is built.

    ``model_copy(update=...)`` stores what it is given without checking it, so a change
    the model refuses (an id with a control character, a message that holds a path, a
    path given as a plain record) would be kept as it is. Here the fields the notice
    was built with take the changes and the whole is validated again, which is how a
    test plants a notice that the model has to refuse or has to read.
    """
    fields = notice.model_dump(exclude_unset=True)
    fields.update(changes)
    return SupportNotice.model_validate(fields)


def cpu_notice_of_three_paths() -> SupportNotice:
    """The processor row as the reporters read it: one path here and two elsewhere.

    The compatibility runtime is the way out on this machine, and the arm64 host and
    the CI runner are the ways out elsewhere. The snapshots of the reporters and the
    tests of the reports list a group of one path and a group of two from it.
    """
    return without_paths(cpu_notice(), X86_HOST_ID)


def sandbox_notice_of_one_path() -> SupportNotice:
    """The Landlock row as the reporters read it: one path here and none elsewhere."""
    return without_paths(sandbox_notice(), BUBBLEWRAP_ID)
