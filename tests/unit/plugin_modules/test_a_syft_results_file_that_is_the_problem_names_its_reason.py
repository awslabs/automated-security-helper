"""A results file that is the problem gives the syft row the reason the page names.

syft writes its SBOM as CycloneDX and this scanner reads that file itself, in ``scan()``
and in ``scan_image()``, which replace the template's. Of the page's reasons for a results
file that is the problem it recorded one: a file that parses and is not CycloneDX ASH can
read (``results_unreadable``). The others reached the catch-all as the decoder's own
error, or as the missing file's, with no reason on it, so the row said only that the scan
failed:

* a file that holds nothing, which json refuses, is ``results_empty``;
* text that is not valid UTF-8 or JSON, a document nested deeper than the decoder reads,
  and a valid SBOM that starts with a byte-order mark (json refuses that too) are
  ``results_unreadable``, in the words the refusal of a document that is not CycloneDX
  already uses: the code's own sentence says SARIF;
* a run syft ended with the code the scanner accepts, that left nothing at the path, is
  ``results_not_written``.

Two cases are not changed here, and they are named so the page can say so. The read has no
size bound, so no file is "larger than ASH reads", and a bound would turn an SBOM that is
graded today into an error. A document with none of CycloneDX's fields (``{}``) validates
as an empty SBOM and passes, and refusing it would change a status.

Each case runs the scanner's own ``scan()`` or ``scan_image()`` through the scan phase's
executor over a tool that exits 0 and leaves the given bytes where it is told to write.
The row is ``ERROR`` and its exit code is the tool's 0 before and after: only the reason
changes. Controls: a valid SBOM still passes, a document that is not CycloneDX keeps its
reason, a rejected exit code still names the exit code, and a link that points nowhere is
something to look at, not a file that was never written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from tests.unit.plugin_modules.override_scanner_runs import build_syft, row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: A run that ended with the one code syft's scanner accepts.
RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}

#: The sentence of ``results_unreadable`` for the file syft writes.
UNREADABLE_SENTENCE = (
    "its results file is not CycloneDX ASH can read, so its SBOM could not be recorded"
)

VALID_SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}).encode(
    "utf-8"
)

#: What the file holds when it holds nothing json can read.
EMPTY = {
    "no bytes": b"",
    "white space": b"  \n\t \n",
    "a byte-order mark": b"\xef\xbb\xbf",
}

#: Files that are not an SBOM ASH can read, in the ways a tool leaves one.
NOT_READABLE = {
    "cut off mid-document": b'{"bomFormat": "CycloneDX", "components": [{"name": ',
    "plain text": b"syft: could not catalog the source\n",
    "an XML document": b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org"/>',
    "bytes that are not UTF-8": b'{"bomFormat": "\x80"}',
    "a valid SBOM after a byte-order mark": b"\xef\xbb\xbf" + VALID_SBOM,
    "nested deeper than the decoder reads": b"[" * 100_000 + b"]" * 100_000,
}

KINDS = pytest.mark.parametrize("image", [False, True], ids=["scan", "scan_image"])


def _row(tmp_path, monkeypatch, written, *, image, response=RAN_CLEAN):
    scanner, source = build_syft(
        tmp_path, monkeypatch, response, written=written, image=image
    )
    return row_of(
        scanner, source, "syft", monkeypatch, kind="image" if image else "source"
    )


def _says(row, code, sentence=None):
    return (row.error_reason_code, row.error_reason) == (
        code,
        sentence if sentence is not None else DEFAULT_SENTENCES[code],
    )


@KINDS
@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_a_results_file_that_holds_nothing_gives_results_empty(
    kind, image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, EMPTY[kind], image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_EMPTY), (
        row.error_reason_code,
        row.error_reason,
    )


@KINDS
@pytest.mark.parametrize("kind", sorted(NOT_READABLE))
def test_a_results_file_that_is_not_readable_gives_results_unreadable(
    kind, image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_READABLE[kind], image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )


@KINDS
def test_a_tool_that_exited_0_and_wrote_no_file_gives_results_not_written(
    image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None, image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_NOT_WRITTEN), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("without writing its results file" in str(e) for e in row.errors), (
        row.errors
    )


@KINDS
def test_control_a_valid_sbom_still_passes(image, tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, VALID_SBOM, image=image)

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@KINDS
@pytest.mark.parametrize(
    "document",
    [b"null", b'{"version": "2.1.0", "runs": []}'],
    ids=["JSON null", "a SARIF log"],
)
def test_control_a_document_that_is_not_cyclonedx_keeps_results_unreadable(
    document, image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, document, image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not CycloneDX ASH can read" in str(e) for e in row.errors), row.errors


@KINDS
def test_control_a_rejected_exit_code_still_names_the_exit_code(
    image, tmp_path, monkeypatch
):
    """The refusal of the code comes before the file is looked at, so a tool that
    failed and left nothing is not blamed for a file it never owed."""
    response = {**RAN_CLEAN, "returncode": 2, "stderr": "syft: it broke"}
    row = _row(tmp_path, monkeypatch, None, image=image, response=response)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.EXIT_CODE_REJECTED, (
        row.error_reason_code,
        row.error_reason,
    )


def test_control_a_link_that_points_nowhere_is_not_a_file_never_written(
    tmp_path, monkeypatch
):
    """Something is at the name, so it is not the absence ``results_not_written``
    names. It keeps the row it had: ``ERROR``, with no reason of its own."""
    scanner, source = build_syft(tmp_path, monkeypatch, RAN_CLEAN)

    def leave_a_dangling_link(command, **kwargs):
        (value,) = [a for a in command if str(a).startswith("cyclonedx-json@")]
        destination = Path(str(value).split("=", 1)[1])
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.symlink_to(tmp_path / "nowhere")
        return dict(RAN_CLEAN)

    monkeypatch.setattr(scanner, "_run_subprocess", leave_a_dangling_link)
    row = row_of(scanner, source, "syft", monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
