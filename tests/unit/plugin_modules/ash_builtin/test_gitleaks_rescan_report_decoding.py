# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A re-scan report that cannot be decoded is refused, not raised as the decoder's error.

``_run_rescan`` promises ``ScannerError`` for a re-scan whose report cannot be graded.
Its two decode lines raised the decoder's own errors instead:

* bytes that are not UTF-8 raised ``UnicodeDecodeError``, whose text quotes one byte of
  the report and its offset;
* text that is not JSON raised ``JSONDecodeError``, and JSON nested deeper than the
  decoder reads raised ``RecursionError``.

The scan then reported the first run's exit code and log, never the re-scan's report.
Each of the three is a refusal that names the re-scan's report, in the words of the
function's other refusals, and quotes no byte of it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    gitleaks_scanner as module,
)
from tests.unit.plugin_modules.ash_builtin.test_gitleaks_scanner import (
    _add_back,
    _report,
    _rescan_harness,
    _result,
    _scanner,
    _write,
)

pytestmark = pytest.mark.unit

#: Text of the report that no message may repeat, wherever it sits in the document.
MARKER = b"zq9-report-marker-4471"

#: The words of each refusal for the report, and nothing of the report's own.
NOT_UTF8 = "is not UTF-8 text"
NOT_JSON = "is not valid JSON"
TOO_DEEP = "is nested deeper than ASH reads"

#: What the decoders say, which names a byte or a position in the report.
DECODER_TEXT = (
    "codec can't decode",
    "invalid start byte",
    "Expecting",
    "Unterminated",
    "recursion depth",
    "0xff",
    "0xfe",
    "column",
)

#: (the report's bytes, the refusal's words)
UNREADABLE = [
    pytest.param(
        b'{"runs": [], "note": "' + MARKER + b'\xff\xfe"}', NOT_UTF8, id="not_utf8"
    ),
    pytest.param(b"\xff\xfe" + MARKER, NOT_UTF8, id="not_utf8_from_the_first_byte"),
    pytest.param(
        b'{"runs": [{"note": "' + MARKER + b'"', NOT_JSON, id="truncated_json"
    ),
    pytest.param(MARKER + b" is not a document", NOT_JSON, id="not_json_at_all"),
    pytest.param(b"[" * 100000 + b"]" * 100000, TOO_DEEP, id="nested_too_deep"),
]


def _rescan_writing(tmp_path, monkeypatch, data: bytes):
    """A scanner whose re-scan of the file the ignore file names writes ``data``."""
    scanner, _ = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")

    def writing(command, results_dir=None, timeout=None, cwd=None, **kwargs):
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        Path(report).write_bytes(data)
        return {"returncode": 0}

    monkeypatch.setattr(scanner, "_run_subprocess", writing)
    return scanner, source


def _scan_with_a_re_scan_report(tmp_path, monkeypatch, data: bytes):
    """``scan()`` over a tree whose ``.gitleaksignore`` names a file it scans.

    Only the process launch is replaced: the first gitleaks run reports nothing, and
    the re-scan of the named file writes ``data``, so the report goes through the read,
    the merge and the grading a scan does.
    """
    from automated_security_helper.utils import subprocess_utils

    scanner = _scanner(tmp_path)
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")

    def launch(command, **kwargs):
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        # The re-scan writes into a directory of its own beside the first run's.
        if module.RESCAN_DIR_NAME in report:
            Path(report).write_bytes(data)
        else:
            Path(report).write_text(json.dumps(_report()))
        return {"returncode": 0}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    return scanner.scan(target=source, target_type="source")


@pytest.mark.parametrize(("data", "words"), UNREADABLE)
def test_a_re_scan_report_that_cannot_be_decoded_fails_the_scan_with_a_refusal(
    tmp_path, monkeypatch, data, words
):
    """The re-scan raised the decoder's error where its docstring promises a
    ``ScannerError``, so the reader's caller never got the refusal."""
    scanner, source = _rescan_writing(tmp_path, monkeypatch, data)
    with pytest.raises(ScannerError) as raised:
        _add_back(scanner, source, _report(), tmp_path)

    message = str(raised.value)
    assert "gitleaks' report of the re-scan of the files the scanned tree's" in message
    assert words in message
    assert "so it cannot be graded" in message
    assert "without that run the findings the file hides would go unreported" in message


@pytest.mark.parametrize(("data", "words"), UNREADABLE)
def test_a_scan_whose_re_scan_report_cannot_be_decoded_fails_with_that_sentence(
    tmp_path, monkeypatch, data, words
):
    """Through ``scan()``: the row's text is the refusal, and it holds no byte of the
    report and none of the decoder's own words, which name a byte or a position in
    it."""
    with pytest.raises(ScannerError) as raised:
        _scan_with_a_re_scan_report(tmp_path, monkeypatch, data)

    text = str(raised.value)
    assert "the re-scan of the files the scanned tree's" in text
    assert words in text
    assert MARKER.decode() not in text
    for decoder_text in DECODER_TEXT:
        assert decoder_text not in text


def test_a_well_formed_re_scan_report_is_still_merged(tmp_path, monkeypatch):
    data = json.dumps(_report(_result("app/x.py", "github-pat", 4))).encode("utf-8")
    scanner, source = _rescan_writing(tmp_path, monkeypatch, data)
    assert _add_back(scanner, source, _report(), tmp_path) == [
        ("app/x.py", "github-pat", 4, None)
    ]


def test_a_well_formed_re_scan_report_with_text_that_is_not_ascii_is_still_merged(
    tmp_path, monkeypatch
):
    """UTF-8 that is not ASCII is text, not bytes the decoder refuses."""
    result = _result("app/x.py", "github-pat", 4)
    result["message"] = {"text": "café über"}
    data = json.dumps(_report(result), ensure_ascii=False).encode("utf-8")
    scanner, source = _rescan_writing(tmp_path, monkeypatch, data)
    assert _add_back(scanner, source, _report(), tmp_path) == [
        ("app/x.py", "github-pat", 4, None)
    ]
