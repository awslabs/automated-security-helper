# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A results file that is the problem gives the syft row the reason the page names.

syft writes its SBOM as CycloneDX and this scanner reads that file itself, in ``scan()``
and in ``scan_image()``, which replace the template's. Of the page's reasons for a results
file that is the problem it recorded one: a file that parses and is not CycloneDX ASH can
read (``results_unreadable``). The others reached the catch-all as the decoder's own
error, or as the missing file's, with no reason on it, so the row said only that the scan
failed:

* a file that holds nothing, which json refuses, or that holds only JSON ``null``, is
  ``results_empty``, as the template reads such a file;
* text that is not valid UTF-8 or JSON, a document nested deeper than the decoder reads,
  and a valid SBOM that starts with a byte-order mark (json refuses that too) are
  ``results_unreadable``, in the words the refusal of a document that is not CycloneDX
  already uses: the code's own sentence says SARIF;
* a run syft ended with the code the scanner accepts, that left nothing at the path, is
  ``results_not_written``.

Two more cases are about a document that parses. A JSON object that names neither
``bomFormat`` nor ``specVersion`` is not an SBOM, and is ``results_unreadable``. Every
field of the model has a default, so ``{}`` and an object of nothing but model keys
validated as an SBOM and the row passed (an SBOM that lists no packages, unless the
object held components). That is the one case here that changes a status, ``PASSED`` to
``ERROR``. An object that names either key is the tool's own statement, so an SBOM with
no components still passes. And an error the ingest raises that is not a validation
error, one in ASH's own code included, is ``results_unreadable`` too and quotes nothing
of the error. The template does quote it around its own ingest, so this is stricter.
Before, that error reached the catch-all with no reason and its text in the row.

One case is not changed here, and it is named so the page can say so. The read has no
size bound, so no file is "larger than ASH reads", and a bound would turn an SBOM that is
graded today into an error.

Each case runs the scanner's own ``scan()`` or ``scan_image()`` through the scan phase's
executor over a tool that exits 0 and leaves the given bytes where it is told to write.
The row is ``ERROR`` and its exit code is the tool's 0. Before, the status and the exit
code were the same and only the reason differed, except for the objects that name
neither key, which passed. Controls: a valid SBOM still passes, a document that is not
CycloneDX keeps its reason, a rejected exit code still names the exit code, and a link
that points nowhere is something to look at, not a file that was never written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    syft_scanner as syft_module,
)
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

#: Text standing for a value in the document, which an error a bug raises may quote.
#: A row must not carry it.
ERROR_TEXT = "zz-value-from-the-document"

#: What the file holds when it holds nothing: nothing json can read, or only null.
EMPTY = {
    "no bytes": b"",
    "white space": b"  \n\t \n",
    "a byte-order mark": b"\xef\xbb\xbf",
    "JSON null": b"null",
    "JSON null with white space around it": b" \n null \n",
}

#: Objects that parse and name neither ``bomFormat`` nor ``specVersion``. Each key in
#: them is a model key and every field of the model has a default, so each validates as
#: a CycloneDXReport: the first three as an SBOM that lists no packages, the last as one
#: that lists a package. The row used to pass.
NAMES_NO_FORMAT_KEY = {
    "an empty object": b"{}",
    "a model key and no format key": b'{"components": []}',
    "a BOM version and no format key": b'{"version": 1}',
    "a component and no format key": json.dumps(
        {"components": [{"type": "library", "name": "requests"}]}
    ).encode("utf-8"),
}

#: Valid documents that name one format key or both: each passes, as it did.
NAMES_A_FORMAT_KEY = {
    "both keys and a component": json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "requests"}],
        }
    ).encode("utf-8"),
    "bomFormat alone": b'{"bomFormat": "CycloneDX"}',
    "specVersion alone": b'{"specVersion": "1.6"}',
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
@pytest.mark.parametrize("kind", sorted(NAMES_NO_FORMAT_KEY))
def test_an_object_that_names_no_format_key_gives_results_unreadable(
    kind, image, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NAMES_NO_FORMAT_KEY[kind], image=image)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any(
        "names neither bomFormat nor specVersion" in str(e) for e in row.errors
    ), row.errors


@KINDS
def test_an_ingest_error_that_is_not_a_validation_error_gives_results_unreadable(
    image, tmp_path, monkeypatch
):
    """The template refuses every error its own ingest raises, a bug in ASH's own code
    among them. syft's refusal took only a validation error, so any other reached the
    catch-all with no reason, and its text, which can quote the document, in the row."""
    scanner, source = build_syft(
        tmp_path, monkeypatch, RAN_CLEAN, written=VALID_SBOM, image=image
    )

    def raises(document, record, **kwargs):
        raise RuntimeError(ERROR_TEXT)

    monkeypatch.setattr(syft_module, "ingest_cyclonedx", raises)
    row = row_of(
        scanner, source, "syft", monkeypatch, kind="image" if image else "source"
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert _says(row, ReasonCode.RESULTS_UNREADABLE, UNREADABLE_SENTENCE), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("not CycloneDX ASH can read" in str(e) for e in row.errors), row.errors
    assert not any(ERROR_TEXT in str(e) for e in row.errors), row.errors
    assert ERROR_TEXT not in str(row.error_reason), row.error_reason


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
@pytest.mark.parametrize("kind", sorted(NAMES_A_FORMAT_KEY))
def test_control_a_document_that_names_a_format_key_still_passes(
    kind, image, tmp_path, monkeypatch
):
    """The check asks for either format key, not for both and not for components: a BOM
    with a component passes, and so does one that names only one of the keys."""
    row = _row(tmp_path, monkeypatch, NAMES_A_FORMAT_KEY[kind], image=image)

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@KINDS
@pytest.mark.parametrize(
    "document",
    [
        b'{"version": "2.1.0", "runs": []}',
        b'{"error": "syft: could not catalog the source"}',
        b"[]",
        b"5",
        b'"syft"',
    ],
    ids=[
        "a SARIF log",
        "an object of keys CycloneDX does not define",
        "a list",
        "a number",
        "a string",
    ],
)
def test_control_a_document_that_is_not_cyclonedx_keeps_results_unreadable(
    document, image, tmp_path, monkeypatch
):
    """The first two are objects that name neither format key, which the check on those
    keys refuses and the ingest refused before it: the row's status, its reason code and
    its sentence are the same, and the error line says what the check found where the
    ingest's said how many validation errors it counted. The rest are not objects, and
    the ingest refuses them."""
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
