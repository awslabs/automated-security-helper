# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A results file that is not valid JSON gives the template's row ``results_unreadable``.

The results page says that when a tool's results file is the problem, the row's reason
says which way: the file is not SARIF ASH can read, or the tool wrote none. The
template read the file with ``_read_results_file`` outside the handler that records
``results_unreadable``, so a tool that exited 0 and wrote a file that is not valid
JSON gave a row with no reason: json's own error went up as it was and the row had
nothing to show but the first sentence of its text.

A document nested deeper than the decoder reads is the same problem: the decoder gives up
with a ``RecursionError``, which is not json's own error, and the handler named only json's.

Both templates share the grading tail, so the rows below run ``scan()`` and
``scan_image()`` through the scan phase's executor. Controls: a document that is valid
JSON but not SARIF still gives ``results_unreadable`` through the ingest, in the same
words, and a valid results file still passes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import ClassVar, Literal, Optional
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.asset import Asset, ImageLocator
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import (
    OfflineStrategy,
    ScannerStatus,
    ScannerToolType,
)
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

REF = "registry.example.com/team/app:1.2.3"

#: Documents a tool can leave that are not valid JSON, and are not an empty file.
NOT_JSON = {
    "cut off mid-document": b'{"version": "2.1.0", "runs": [',
    "plain text": b"json-tool: the scan failed",
    "an XML document": b"<sarif><runs/></sarif>",
}

#: A document nested deeper than the decoder reads. It gives up with a ``RecursionError``
#: and not a ``JSONDecodeError``, and the handler named only the second, so the row
#: had no reason.
TOO_DEEP = b"[" * 100_000 + b"]" * 100_000

#: Valid JSON that is not a SARIF log: the ingest refuses it, not the read.
NOT_SARIF = b'{"unrelated": true}'

VALID_SARIF = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "json-tool", "version": "1"}}, "results": []}
        ],
    }
).encode("utf-8")

UNREADABLE = (
    ReasonCode.RESULTS_UNREADABLE,
    DEFAULT_SENTENCES[ReasonCode.RESULTS_UNREADABLE],
)


class _Config(ScannerPluginConfigBase):
    name: Literal["json-tool"] = "json-tool"


class JsonTool(ScannerPluginBase):
    """The base template over a tool that exits 0 and leaves ``written`` as its file."""

    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

    #: The bytes the run leaves as its results file; None leaves none.
    written: ClassVar[Optional[bytes]] = None

    def model_post_init(self, context):
        self.command = "json-tool"
        self.tool_type = ScannerToolType.SCA
        super().model_post_init(context)

    def validate_plugin_dependencies(self) -> bool:
        return True

    def _results_path(self, kind: str) -> Path:
        path = Path(self.results_dir) / kind / "results_sarif.sarif"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _execute_scan(self, target, target_type, global_ignore_paths):
        return ["json-tool", "scan"], self._results_path("source"), None

    def _execute_image_scan(self, image):
        return ["json-tool", "scan"], self._results_path("image"), None

    def _run_subprocess(self, command, results_dir, cwd=None, env=None, timeout=None):
        if type(self).written is not None:
            (Path(results_dir) / "results_sarif.sarif").write_bytes(type(self).written)
        return {"returncode": 0, "stdout": "", "stderr": ""}


def _row(tmp_path, monkeypatch, written: Optional[bytes], *, image: bool):
    """The row ``ScannerExecutor`` builds for a ``JsonTool`` run that left ``written``."""
    monkeypatch.setattr(JsonTool, "written", written)
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "out"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    extra = {}
    if image:
        extra["asset"] = Asset(kind="container_image", image=ImageLocator(ref=REF))
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=AshConfig(project_name="json-tool"),
        **extra,
    )
    executor = ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )
    monkeypatch.setattr(
        executor, "_assess_content_databases", lambda *args, **kwargs: None
    )
    (row,) = executor._execute_scanner(
        "json-tool",
        JsonTool(config=_Config(), context=context),
        [{"path": source, "type": "image" if image else "source"}],
    )
    return row


KINDS = pytest.mark.parametrize("image", [False, True], ids=["scan", "scan_image"])


@KINDS
@pytest.mark.parametrize("name", sorted(NOT_JSON))
def test_a_results_file_that_is_not_json_gives_results_unreadable(
    name, image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_JSON[name], image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == UNREADABLE
    assert any("not SARIF ASH can read" in str(error) for error in row.errors), (
        row.errors
    )


@KINDS
def test_a_results_file_nested_deeper_than_the_decoder_reads_gives_results_unreadable(
    image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, TOO_DEEP, image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == UNREADABLE
    assert any("not SARIF ASH can read" in str(error) for error in row.errors), (
        row.errors
    )


@KINDS
def test_control_json_that_is_not_sarif_still_gives_results_unreadable(
    image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_SARIF, image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == UNREADABLE
    assert any("not SARIF ASH can read" in str(error) for error in row.errors), (
        row.errors
    )


@KINDS
def test_control_a_tool_that_wrote_no_file_still_gives_results_not_written(
    image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None, image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.RESULTS_NOT_WRITTEN,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_NOT_WRITTEN],
    )


@KINDS
def test_control_a_valid_results_file_still_passes(image, tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, VALID_SARIF, image=image)

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None
