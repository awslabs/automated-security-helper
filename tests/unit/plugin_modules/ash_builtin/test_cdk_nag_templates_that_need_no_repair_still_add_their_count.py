# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A cdk-nag template whose report needed no repair still adds its count to the scan's.

cdk-nag reads each template's validation report in the worker's process and keeps what the
read repaired in a record, which the worker sends to the scanner with that template's
answer. A record that noted nothing has no summary, so the answer sent null for it and the
scanner read null as no record: it added nothing for that template. A scan of two templates
where only one noted a repair summed that one's results read and none of the other's, so it
reported 2 where it owed 42, and the sentence for a result left out of a template read
"1 of the 1 result" whatever the template held.

The answer now carries the count of a record that noted nothing, and the scanner adds it,
the way it adds the count of a record with a note. What the scanner reports for a scan where
no template noted anything is as it was: no output record.

Each case runs the scanner's own ``scan()`` over two templates. The stand-in for the wrapper
answers each by file name, and every answer goes through the worker's own writer and reader
(``_answer_for_response``, a JSON round trip, ``_response_from``) before the scanner sees it,
as the parent takes what the child wrote.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import create_autospec

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    cdk_nag_scanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cdk_nag_scanner import (
    CdkNagScanner,
    CdkNagScannerConfig,
)
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from automated_security_helper.utils import cdk_nag_worker, cdk_nag_wrapper
from automated_security_helper.utils.cdk_nag_wrapper import CdkNagWrapperResponse

pytestmark = pytest.mark.unit

TEMPLATE = """Resources:
  MyDataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: placeholder-bucket
"""


@pytest.fixture
def cdk(tmp_path, monkeypatch):
    """A cdk-nag scanner over an empty work directory, its CDK dependencies shown as
    present and its wrapper replaced by a double the test gives an answer to."""
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    monkeypatch.setattr(cdk_nag_scanner, "_CDK_AVAILABLE", True)
    node = tmp_path / "bin" / "node"
    node.parent.mkdir(parents=True)
    node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(cdk_nag_scanner, "find_executable", lambda name: str(node))
    double = create_autospec(
        cdk_nag_wrapper.run_cdk_nag_against_cfn_template, spec_set=True
    )
    monkeypatch.setattr(cdk_nag_scanner, "run_cdk_nag_against_cfn_template", double)
    return SimpleNamespace(
        scanner=CdkNagScanner(context=context, config=CdkNagScannerConfig()),
        wrapper=double,
        work=context.work_dir,
    )


def _record(results_read: int, *, noted: bool = False) -> IngestRecord:
    """A record holding *results_read* results, with a repair noted when *noted*."""
    record = IngestRecord()
    record.results_read = results_read
    if noted:
        record.note(
            "rewritten", "number_as_text", ("pluginReports", 0, "violations", 1)
        )
    return record


def _across_the_worker(response: CdkNagWrapperResponse) -> CdkNagWrapperResponse:
    """*response* as the parent reads it after the child wrote it."""
    return cdk_nag_worker._response_from(
        json.loads(json.dumps(cdk_nag_worker._answer_for_response(response)))
    )


def _scan_two_templates(cdk, records: dict[str, IngestRecord]) -> None:
    """Scan ``bucket.yaml`` and ``queue.yaml``, each answered with its record."""
    for name in records:
        (cdk.work / name).write_text(TEMPLATE, encoding="utf-8")

    def answer(**kwargs):
        record = records[Path(kwargs["template_path"]).name]
        return _across_the_worker(
            CdkNagWrapperResponse(results={}, failure=None, ingest=record)
        )

    cdk.wrapper.side_effect = answer
    cdk.scanner.scan(target=cdk.work, target_type="converted")


def test_a_scan_adds_the_count_of_a_template_that_needed_no_repair(cdk):
    _scan_two_templates(
        cdk,
        {"bucket.yaml": _record(40), "queue.yaml": _record(2, noted=True)},
    )

    summary = cdk.scanner.output_ingest_record

    assert summary is not None
    assert (summary["repaired"], summary["results_read"]) == (1, 42)


def test_control_templates_that_each_noted_a_repair_add_every_count(cdk):
    _scan_two_templates(
        cdk,
        {
            "bucket.yaml": _record(3, noted=True),
            "queue.yaml": _record(4, noted=True),
        },
    )

    summary = cdk.scanner.output_ingest_record

    assert summary is not None
    assert (summary["repaired"], summary["results_read"]) == (2, 7)


def test_control_templates_that_noted_nothing_leave_no_output_record(cdk):
    """The count rides the worker's answer, and the scan still reports no repair."""
    _scan_two_templates(cdk, {"bucket.yaml": _record(40), "queue.yaml": _record(2)})

    assert cdk.scanner.output_ingest_record is None
