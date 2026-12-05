# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Support notices as a writer builds them from the support register's rows.

Three rows stand for the three levels a notice can have: the processor below polars'
default runtime (unsupported, raised at the start of a run, with paths on this machine
and elsewhere), a Landlock kernel below ABI 6 (degraded, raised at a decision) and the
sandbox GuardDog runs in instead of its own (polyfilled, raised at a decision). The
tests of the model, of the workspace root and of ``ash merge`` share them, so each
states only what it is about. The three are written out once, in
tests/utils/support_notice_plants.py, which the snapshots of the reporters and the
tests of the reports build from as well: ``cpu_notice``, ``sandbox_notice`` and
``polyfill_notice`` here take that source with every path it lists and apply the
changes a test asks for. ``cpu_notice_on`` builds the processor row from the register
for one host, with the paths the register offers there: that is how two hosts come to
be offered different paths.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    SupportNotice,
    UpgradePathNotice,
)
from tests.utils import support_notice_plants as plants

DOCS_PAGE = plants.DOCS_PAGE

CPU_ID = plants.CPU_ID
SANDBOX_ID = plants.SANDBOX_ID
POLYFILL_ID = plants.POLYFILL_ID

#: What both hosts of ``cpu_notice_of_two_hosts`` read, and nothing else.
AGREED_CPU_FACTS = {"arch": "amd64", "polars_runtime": "runtime-32"}

#: Three hosts of the processor row, by the facts that set each apart from the
#: register's reference host, a uv tool on a processor with every instruction. The
#: first two are on a processor only the compatibility runtime runs on; the third is
#: below even that runtime.
UV_TOOL = {"cpu_level": "compat-only"}
HOMEBREW = {"cpu_level": "compat-only", "install_channel": "brew"}
BELOW_COMPAT = {"cpu_level": "below-compat"}

#: The path the register offers to the uv tool and to neither of the other two hosts,
#: and the paths it offers to all three.
COMPAT_RUNTIME = plants.COMPAT_RUNTIME_ID
OFFERED_EVERYWHERE = [plants.X86_HOST_ID, plants.ARM64_HOST_ID, plants.CI_RUNNER_ID]

#: One upgrade path, in the group its kind belongs to, with the changes applied.
upgrade_path = plants.upgrade_path


def cpu_notice(**changes: Any) -> SupportNotice:
    """An unsupported row raised at the start: the processor lacks what polars needs."""
    return plants.with_changes(plants.cpu_notice(), **changes)


def cpu_notice_of_two_hosts() -> tuple[SupportNotice, SupportNotice]:
    """The processor row as two hosts met it: one row, a different read on each.

    Both processors lack what polars is built for, but the second is further below it.
    Each notice records the flags its own host lacked and the level its own processor
    is at, so ``found`` differs and so does one fact. The architecture and the runtime
    are what both read (``AGREED_CPU_FACTS``).
    """
    near = cpu_notice(
        found="avx2, bmi2 and fma are missing (polars-runtime-32 1.44.2).",
        facts={
            "arch": "amd64",
            "cpu_level": "compat-only",
            "polars_runtime": "runtime-32",
        },
    )
    far = cpu_notice(
        found="avx, avx2, bmi2, fma and sse4.2 are missing (polars-runtime-32 1.44.2).",
        facts={
            "arch": "amd64",
            "cpu_level": "below-compat",
            "polars_runtime": "runtime-32",
        },
    )
    return near, far


def cpu_notice_on(host: Mapping[str, str], **changes: Any) -> SupportNotice:
    """The processor row's notice for one host, as the register builds it.

    ``host`` holds the facts of that host that differ from the register's reference
    host, which runs ASH as a uv tool on a processor with every instruction: the
    processor level and the install channel. The notice holds the tokens the row
    matched there and the upgrade paths the register offers there, in the row's order.
    So two hosts that meet the row can be offered different paths: the compatibility
    runtime goes to an environment ASH can add a package to, and not to a Homebrew
    install nor to a processor below even that runtime. ``changes`` is what a writer
    adds that the register does not say, such as ``found``.

    The register is imported here, not at the top, so a test that does not read it
    does not build it.
    """
    from automated_security_helper.base.support_register import (
        REFERENCE_FACTS,
        REGISTER,
        settle,
    )

    facts = settle(replace(REFERENCE_FACTS, **host))
    met = [item for item in REGISTER.evaluate(facts) if item.row.id == CPU_ID]
    assert len(met) == 1, f"the processor row does not match {dict(host)}"
    fields = notice_of_row(met[0].row).model_dump(mode="json")
    offered = {path.id for path in met[0].paths}
    fields["facts"] = dict(met[0].matched)
    fields["paths"] = [path for path in fields["paths"] if path["id"] in offered]
    fields.update(changes)
    return SupportNotice.model_validate(fields)


def cpu_notices_of_two_installs() -> tuple[SupportNotice, SupportNotice]:
    """The processor row as a uv tool and a Homebrew install record it.

    The same facts and the same found text, and not the same paths: the register offers
    the compatibility runtime to the first and not to the second, so the paths are all
    that sets the two notices apart.
    """
    found = "avx2 is missing (polars-runtime-32 1.44.2)."
    return cpu_notice_on(UV_TOOL, found=found), cpu_notice_on(HOMEBREW, found=found)


def sandbox_notice(**changes: Any) -> SupportNotice:
    """A degraded row raised at a decision: the kernel's Landlock ABI is below 6."""
    return plants.with_changes(plants.sandbox_notice(), **changes)


def polyfill_notice(**changes: Any) -> SupportNotice:
    """A polyfilled row raised at a decision: GuardDog runs in ASH's sandbox."""
    return plants.with_changes(plants.polyfill_notice(), **changes)


def results_file_with_notices(directory: Path, *notices: Any, **fields: Any) -> Path:
    """A results file whose ``metadata.support_notices`` holds ``notices`` as given.

    The notices are records, not models, so a test can write one that this version of
    ASH cannot read: a word it does not know, a fact it does not declare, a key left
    out, something that is no record at all. The file is a default run's, written as
    the engine writes it and changed here, so the rest of it reads as any results file
    does. ``fields`` are further top-level keys of the results, such as the
    ``scanner_results`` a report over existing results needs to find a scan in the
    file. Returns the path of the file.
    """
    data = json.loads(AshAggregatedResults().model_dump_json(by_alias=True))
    data.update(fields)
    data["metadata"]["support_notices"] = list(notices)
    path = directory / "ash_aggregated_results.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def said_about(capture, notice_id: str) -> list[str]:
    """The warnings of ``capture`` that name ``notice_id``, one string each.

    For the outputs that combine runs and say other things too: it is what they said
    of one notice when its runs did not read it alike.
    """
    return [
        record.getMessage()
        for record in capture.records
        if notice_id in record.getMessage()
    ]


def notice_of_row(row: Any) -> SupportNotice:
    """The notice a writer builds from a support register row, as the row declares it.

    The notice is raised when the row says it is, so a row that is never a notice (a
    matrix-only one, which has no moment) is not built here. The notice and each of its
    paths carry the address of their documentation section, which the producer
    (core/support_notices.py) builds from the same reference.

    The register is imported here, not at the top, so a test that does not read it
    does not build it.
    """
    from automated_security_helper.base.support_register import REGISTER
    from automated_security_helper.core.support_notices import docs_url

    return SupportNotice(
        id=row.id,
        scope=row.scope,
        dimension=row.dimension,
        level=row.level.value,
        behavior=row.behavior.value,
        message=row.reason,
        polyfill=row.polyfill,
        facts={name: tokens[0] for name, tokens in row.match.constraints()},
        raised=row.notify.value,
        docs=row.docs,
        docs_url=docs_url(row.docs),
        paths=[
            UpgradePathNotice(
                id=path.id,
                group="this-machine" if path.kind.here else "elsewhere",
                kind=path.kind.value,
                summary=path.summary,
                docs=path.docs,
                docs_url=docs_url(path.docs),
            )
            for path in (REGISTER.path(path_id) for path_id in row.paths)
        ],
    )
