# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A ``--use-existing`` run reports over a results file that holds a notice another ASH
version wrote.

Why these tests exist
---------------------
A run over existing results reads the file twice. ``initialize`` reads it to build the
engine, and ``execute_scan`` reads it again, because the reload replaces the engine's
model with one that carries no record an earlier run left about itself. The first read
passed the validation context of ``warning_of_dropped_keys``, so a support notice this
version of ASH cannot read was dropped and counted. The reload passed none, so the same
notice refused the whole file: the run passed its first read and failed the second with
"Failed to load existing results", on the file a later ASH version wrote.

Each read of the file now passes the context. The tests drive the run the way
``ash scan --use-existing`` does: the scan is created, which initializes it, and then
``execute_scan`` runs the report phase over the file.

Each test states the assertion that fails at the base. The controls hold both before and
after: a file whose notices all read says nothing of a drop, and a file that no longer
parses when the run reloads it is still refused, as is a ``support_notices`` value that
is no list.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.core.enums import ExportFormat
from automated_security_helper.core.exceptions import ASHValidationError
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    SANDBOX_ID,
    cpu_notice,
    results_file_with_notices,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

#: One scanner's entry, which is what a scan phase records for every scanner it
#: considered. Results that hold no scan are refused, so the file needs one.
SCANNED = {"bandit": {"source": {"scanner_name": "bandit", "status": "PASSED"}}}

#: A moment a later ASH could add for when a notice is raised.
UNKNOWN_MOMENT = "after-the-scan"

#: What the warning of a read says of one notice this version cannot read.
DROPPED = "Dropped 1 support notice that this version of ASH cannot read"


def _unreadable() -> dict[str, Any]:
    """The processor notice, raised at a moment this version does not know."""
    return {**cpu_notice().model_dump(mode="json"), "raised": UNKNOWN_MOMENT}


def _readable() -> dict[str, Any]:
    return sandbox_notice().model_dump(mode="json")


def _created(tmp_path: Path, *notices: Any) -> tuple[Path, ASHScanOrchestrator]:
    """The scan over a results file that holds ``notices``, created and so initialized."""
    output = tmp_path / "out"
    output.mkdir()
    source = tmp_path / "src"
    source.mkdir()
    results = results_file_with_notices(output, *notices, scanner_results=SCANNED)
    scan = ASHScanOrchestrator.create(
        source_dir=source,
        output_dir=output,
        existing_results_path=results,
        output_formats=[ExportFormat.YAML],
        config_overrides=["reporters.yaml.enabled=true"],
        show_progress=False,
        offline=True,
    )
    return results, scan


def _report_of(results: Path) -> str:
    return (results.parent / "reports" / "ash.yaml").read_text(encoding="utf-8")


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped a support notice, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "support notice" in record.getMessage()
    ]


def test_a_use_existing_run_reports_over_a_notice_this_version_cannot_read(
    tmp_path, capture
):
    results, scan = _created(tmp_path, _unreadable(), _readable())

    # Red at the base: the reload raised ASHValidationError("Failed to load existing
    # results"), and nothing was reported.
    scan.execute_scan(phases=["report"])

    report = _report_of(results)
    assert SANDBOX_ID in report, "the notice this version can read was not kept"
    assert CPU_ID not in report, "the notice this version cannot read was reported"
    dropped = _dropped(capture)
    assert dropped, "no warning said that a notice was dropped"
    for message in dropped:
        assert DROPPED in message, message
        assert results.name in message, message


def test_the_drop_is_counted_once_for_each_read_the_run_makes_of_the_file(
    tmp_path, capture
):
    """``initialize`` reads the file and ``execute_scan`` reads it again, and each read
    counts what it dropped, so a run over such a file says so twice.

    This pins how many reads there are, not a requirement: a change that reads the file
    once changes the second number to 1, on purpose.
    """
    _, scan = _created(tmp_path, _unreadable(), _readable())
    assert len(_dropped(capture)) == 1, _dropped(capture)

    # Red at the base: the reload raised, so the second read said nothing.
    scan.execute_scan(phases=["report"])

    assert len(_dropped(capture)) == 2, _dropped(capture)


def test_control_a_use_existing_run_over_a_file_whose_notices_all_read_says_nothing(
    tmp_path, capture
):
    results, scan = _created(
        tmp_path, cpu_notice().model_dump(mode="json"), _readable()
    )

    scan.execute_scan(phases=["report"])

    report = _report_of(results)
    assert CPU_ID in report
    assert SANDBOX_ID in report
    assert _dropped(capture) == []


def test_control_a_file_that_no_longer_parses_when_the_run_reloads_it_is_refused(
    tmp_path,
):
    results, scan = _created(tmp_path, _readable())
    whole = results.read_text(encoding="utf-8")
    results.write_text(whole[: len(whole) // 2], encoding="utf-8")

    with pytest.raises(ASHValidationError, match="Failed to load existing results"):
        scan.execute_scan(phases=["report"])


def test_control_a_support_notices_value_that_is_no_list_is_refused_at_the_reload(
    tmp_path,
):
    """The shape of the field is the contract; only a notice in the list is dropped."""
    results, scan = _created(tmp_path, _readable())
    data = json.loads(results.read_text(encoding="utf-8"))
    data["metadata"]["support_notices"] = "unsupported"
    results.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ASHValidationError, match="Failed to load existing results"):
        scan.execute_scan(phases=["report"])
