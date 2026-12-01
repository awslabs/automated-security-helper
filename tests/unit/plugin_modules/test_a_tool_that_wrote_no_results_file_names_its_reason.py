# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A tool that ended well and wrote no results file gives the row ``results_not_written``.

ferret-scan, trivy-repo and snyk-code override ``scan()`` and read their own results
file. When the tool ended without writing one, each logged "No results file found" and
returned None, which the scan phase files as ``no_result``: a row that says only that
the scanner "returned no result". The template says ``results_not_written`` for the
same event, under three conditions: its tool ran, nothing is at the results path, and
no other reason is on the error. The results page tells a reader that a results file
that is the problem is named in the row's reason, and that the tool's not writing one
is one of the ways.

Each of the three now raises under those conditions. The rows below run each scanner's
real ``scan()`` through the scan phase's executor over a tool that exits 0 and writes
nothing. The status stays ``ERROR``, as it was for the None. Controls: a valid results
file still passes, and a tool whose exit code the scanner refuses names the exit code,
because the refusal comes first and its reason is the one on the error.
"""

from __future__ import annotations

import json
import sys

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from tests.unit.plugin_modules.override_scanner_runs import (
    build_ferret,
    build_snyk_code,
    build_trivy_repo,
    row_of,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: A run that ended with the code every scanner here accepts.
RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}


def _report_with_no_results(tool: str) -> bytes:
    """A valid SARIF log holding one run and no result, as ``tool`` would write it."""
    run = {"tool": {"driver": {"name": tool, "version": "1.0.0"}}, "results": []}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode("utf-8")


#: Each scanner: how to build it, and a results file that is valid for it.
SCANNERS = {
    "ferret-scan": (build_ferret, _report_with_no_results("ferret-scan")),
    "trivy-repo": (build_trivy_repo, _report_with_no_results("Trivy")),
    "snyk-code": (build_snyk_code, _report_with_no_results("SnykCode")),
}


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_a_tool_that_wrote_no_results_file_gives_results_not_written(
    name, tmp_path, monkeypatch
):
    build = SCANNERS[name][0]
    scanner, source = build(tmp_path, monkeypatch, RAN_CLEAN, written=None)

    row = row_of(scanner, source, name, monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_NOT_WRITTEN,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_NOT_WRITTEN],
    )
    assert any(
        "ended without writing its results file" in str(e) for e in row.errors
    ), row.errors


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_valid_results_file_still_passes(name, tmp_path, monkeypatch):
    build, document = SCANNERS[name]
    scanner, source = build(tmp_path, monkeypatch, RAN_CLEAN, written=document)

    row = row_of(scanner, source, name, monkeypatch)

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_refused_exit_code_with_no_file_names_the_exit_code(
    name, tmp_path, monkeypatch
):
    """With no file and a code the scanner does not accept, the code is the cause: its
    refusal comes before the file is looked for, and its reason is the one kept."""
    build = SCANNERS[name][0]
    scanner, source = build(
        tmp_path,
        monkeypatch,
        {"stdout": "", "stderr": "", "returncode": 2},
        written=None,
    )

    row = row_of(scanner, source, name, monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.EXIT_CODE_REJECTED, (
        row.error_reason_code,
        row.error_reason,
    )
