# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A checkov results file of the wrong shape gives the row ``results_unreadable``.

checkov uses the template's ``scan()`` and reads its results through its own
``_read_results_file``, which first copies what checkov's JSON report knows (the resource
each result is about) onto the SARIF the template is about to read. Those helpers walked
``runs`` and each run's ``results`` as lists. A document whose ``runs`` is a number, or
whose run's ``results`` is one, is valid JSON and not a SARIF log ASH can read, and the
template's ingest refuses it as ``results_unreadable``. But with a record in the JSON
report to copy, the helpers met the number first and raised ``TypeError``, which reached
the catch-all with no reason on it, so the row said only that the scan failed.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a tool
that exits 0 and leaves the given SARIF beside a JSON report that holds one record. The
row is ``ERROR`` before and after: only the reason changes. Controls: a SARIF log that
holds a run still passes, and a document that is not a SARIF log at all keeps the reason
it had.
"""

from __future__ import annotations

import json
import sys

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
)
from tests.unit.plugin_modules.ash_builtin.test_checkov_results_name_their_resource import (
    _record,
    _report,
)
from tests.unit.plugin_modules.override_scanner_runs import recorded, row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}

#: SARIF that is valid JSON and not a log ASH can read, in the two places the helpers
#: walked a value as a list.
WRONG_SHAPE = {
    "runs is a number": b'{"version": "2.1.0", "runs": 5}',
    "a run whose results is a number": b'{"version": "2.1.0", "runs": [{"results": 5}]}',
}

VALID = json.dumps(
    {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Checkov"}}, "results": []}],
    }
).encode("utf-8")


def _row(tmp_path, monkeypatch, document: bytes):
    """The row for a checkov scan that left ``document`` and a JSON report with a record."""
    source = tmp_path / "src"
    output = tmp_path / "out"
    scratch = tmp_path / "work"
    for directory in (source, output, scratch):
        directory.mkdir()
    (source / "main.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=scratch,
        config=get_default_config(),
    )
    scanner = CheckovScanner(context=context, config=CheckovScannerConfig())
    results = tmp_path / "results" / "source" / "results_sarif.sarif"
    results.parent.mkdir(parents=True)
    results.write_bytes(document)
    record = _record("CKV_AWS_17", "/main.tf", (1, 7), "aws_db_instance.a")
    (results.parent / "results_json.json").write_text(
        json.dumps([_report("terraform", failed=[record])]), encoding="utf-8"
    )
    scanner.dependencies_satisfied = True
    monkeypatch.setattr(scanner, "_pre_scan", lambda **kwargs: True)
    monkeypatch.setattr(
        scanner, "_execute_scan", lambda *args, **kwargs: (["checkov"], results, None)
    )
    monkeypatch.setattr(
        scanner, "_run_subprocess", lambda *args, **kwargs: recorded(scanner, RAN_CLEAN)
    )
    monkeypatch.setattr(scanner, "_subprocess_cwd", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scanner, "_post_process_sarif", lambda report, args, target: report
    )
    return row_of(scanner, source, "checkov", monkeypatch)


@pytest.mark.parametrize("kind", sorted(WRONG_SHAPE))
def test_a_results_file_of_the_wrong_shape_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, WRONG_SHAPE[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_UNREADABLE,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_UNREADABLE],
    )
    assert any("not SARIF ASH can read" in str(e) for e in row.errors), row.errors


def test_control_a_document_that_is_not_a_sarif_log_keeps_results_unreadable(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, b'{"unrelated": true}')

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULTS_UNREADABLE, (
        row.error_reason_code,
        row.error_reason,
    )


def test_control_a_valid_results_file_still_passes(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, VALID)

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
