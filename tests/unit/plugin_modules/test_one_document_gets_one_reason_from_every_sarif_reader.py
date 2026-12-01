"""One document gets one reason from every reader of a tool's SARIF.

A tool's SARIF reaches ASH through three readers. The template reads the results file a
scanner wrote. hadolint reads the SARIF its tool printed, one chunk of Dockerfiles at a
time. gitleaks reads the report of the second run it makes over the files its ignore file
names. Each had its own idea of what a malformed document is, so byte-identical documents
gave different reasons depending on which scanner met them, and the results page said so
in places that did not agree with each other:

* ``null`` is an empty file for the template (``results_empty``), a document ASH cannot
  read for hadolint, and a document with no run for the gitleaks re-scan;
* ``[]``, ``"x"`` and ``5`` are not SARIF ASH can read for the template and hadolint, and
  documents with no run for the re-scan;
* a ``runs`` that is ``null``, a string, a number or an object is not SARIF ASH can read
  for the template and hadolint, and a document with no run for the re-scan;
* a run with no ``tool`` is refused by the template and hadolint and read by the re-scan;
* bytes that are not UTF-8 inside a string are repaired by the template and refused by the
  re-scan.

Each case below gives one document to the three readers and expects the one reason the
template gives it. The first test pins what the template says, so that the table is the
template's own answer and not a guess; the second compares each other reader with the
template's answer for the same bytes. The last tests run the reader the three share on
documents already decoded.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path
from typing import Optional
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.exceptions import (
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from tests.unit.base.scanner_support import build_scanner
from tests.unit.plugin_modules.ash_builtin.test_a_gitleaks_rescan_report_that_is_the_problem_names_its_reason import (
    _row as rescan_row,
)
from tests.unit.plugin_modules.override_scanner_runs import build_hadolint, row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

EMPTY = ReasonCode.RESULTS_EMPTY
NO_RUN = ReasonCode.RESULTS_NO_RUN
UNREADABLE = ReasonCode.RESULTS_UNREADABLE

_TOOL = {"driver": {"name": "a-tool", "version": "1.0.0"}}


def _log(*runs: dict) -> bytes:
    return json.dumps({"version": "2.1.0", "runs": list(runs)}).encode("utf-8")


#: Each document, and the reason the template gives it (None: it reads it).
DOCUMENTS = [
    pytest.param(b"", EMPTY, id="no-bytes"),
    pytest.param(b" \n\t ", EMPTY, id="white-space"),
    pytest.param(b"\xef\xbb\xbf", EMPTY, id="a-byte-order-mark"),
    pytest.param(b"\xef\xbb\xbf \n", EMPTY, id="a-byte-order-mark-and-white-space"),
    pytest.param(b"null", EMPTY, id="null"),
    pytest.param(b"{}", NO_RUN, id="an-empty-object"),
    pytest.param(_log(), NO_RUN, id="no-runs"),
    pytest.param(b"[]", UNREADABLE, id="a-list"),
    pytest.param(b'"x"', UNREADABLE, id="a-string"),
    pytest.param(b"5", UNREADABLE, id="a-number"),
    pytest.param(b'{"runs": null}', UNREADABLE, id="runs-null"),
    pytest.param(b'{"version": "2.1.0", "runs": "x"}', UNREADABLE, id="runs-a-string"),
    pytest.param(b'{"version": "2.1.0", "runs": 1}', UNREADABLE, id="runs-a-number"),
    pytest.param(
        b'{"version": "2.1.0", "runs": {"a": 1}}', UNREADABLE, id="runs-an-object"
    ),
    pytest.param(b'{"runs": [1]}', UNREADABLE, id="a-run-that-is-a-number"),
    pytest.param(b'{"runs": [null]}', UNREADABLE, id="a-run-that-is-null"),
    pytest.param(b'{"runs": [[]]}', UNREADABLE, id="a-run-that-is-a-list"),
    pytest.param(
        _log({"tool": _TOOL, "results": 5}), UNREADABLE, id="results-a-number"
    ),
    pytest.param(
        _log({"tool": _TOOL, "results": {}}), UNREADABLE, id="results-an-object"
    ),
    pytest.param(_log({"results": []}), UNREADABLE, id="a-run-with-no-tool"),
    pytest.param(
        _log({"tool": {}, "results": []}), UNREADABLE, id="a-tool-with-no-driver"
    ),
    pytest.param(
        b'{"version": "2.1.0", "runs": [{"tool": {"driver": ', UNREADABLE, id="cut-off"
    ),
    pytest.param(
        b"the tool wrote a message here instead of a report\n",
        UNREADABLE,
        id="plain-text",
    ),
    pytest.param(b"[" * 100_000 + b"]" * 100_000, UNREADABLE, id="too-deep"),
    pytest.param(
        b'{"runs": [], "n": ' + b"9" * 5000 + b"}", UNREADABLE, id="too-many-digits"
    ),
    pytest.param(
        _log({"tool": _TOOL, "results": []}), None, id="a-run-that-found-nothing"
    ),
]


def _template_code(tmp_path: Path, document: bytes) -> Optional[str]:
    """The reason the template scan gives *document* as a scanner's results file."""
    source = tmp_path / "template-src"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "template-out"
    work = output / ASH_WORK_DIR_NAME
    work.mkdir(parents=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=work,
        config=AshConfig(project_name="test"),
    )

    def writes(scanner, target, target_type, global_ignore_paths):
        results = scanner.results_dir / target_type / "results.json"
        results.parent.mkdir(parents=True, exist_ok=True)
        results.write_bytes(document)
        return ["stub-tool", "--scan"], results, None

    scanner = build_scanner(context, execute_scan=writes)
    scanner.dependencies_satisfied = True
    ran = {"returncode": 0, "stdout": "", "stderr": ""}
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_run_subprocess", return_value=ran),
    ):
        try:
            scanner.scan(target=source, target_type="source")
        except ScannerError as error:
            reason = reason_of(error)
            return None if reason is None else reason.code
    return None


def _hadolint_code(tmp_path: Path, monkeypatch, document: bytes) -> Optional[str]:
    """The reason hadolint gives *document* as the SARIF its tool printed."""
    printed = {"stdout": document.decode("utf-8"), "stderr": "", "returncode": 0}
    scanner, source = build_hadolint(tmp_path, monkeypatch, printed)
    return row_of(scanner, source, "hadolint", monkeypatch).error_reason_code


def _rescan_code(tmp_path: Path, monkeypatch, document: bytes) -> Optional[str]:
    """The reason the gitleaks row gets when *document* is the report of its re-scan."""
    return rescan_row(tmp_path, monkeypatch, document).error_reason_code


READERS = {"hadolint": _hadolint_code, "re-scan": _rescan_code}


@pytest.mark.parametrize(("document", "code"), DOCUMENTS)
def test_the_template_gives_each_document_its_reason(document, code, tmp_path):
    assert _template_code(tmp_path, document) == code


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize(("document", "code"), DOCUMENTS)
def test_every_other_reader_gives_a_document_the_reason_the_template_gives_it(
    reader, document, code, tmp_path, monkeypatch
):
    answered = READERS[reader](tmp_path, monkeypatch, document)

    assert answered == code, (reader, answered, code)


# --------------------------------------------------------------------------- #
# The reader the three share, on a document already decoded
# --------------------------------------------------------------------------- #


def _shared():
    """The shared reader and the refusal it raises. Imported where it is used, so a
    tree without them fails each of these tests and not the whole module."""
    from automated_security_helper.base.scanner_plugin import (
        ResultsRefusal,
        read_sarif_document,
    )

    return read_sarif_document, ResultsRefusal


def _a_result_whose_region_line_is_out_of_spec() -> dict:
    return {
        "ruleId": "R1",
        "message": {"text": "found"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "a.py"},
                    "region": {"startLine": 0},
                }
            }
        ],
    }


DECODED = [
    pytest.param(None, EMPTY, id="nothing"),
    pytest.param([], UNREADABLE, id="a-list"),
    pytest.param("x", UNREADABLE, id="a-string"),
    pytest.param(5, UNREADABLE, id="a-number"),
    pytest.param({}, NO_RUN, id="an-empty-object"),
    pytest.param({"version": "2.1.0", "runs": []}, NO_RUN, id="no-runs"),
    pytest.param({"runs": None}, UNREADABLE, id="runs-null"),
    pytest.param({"runs": "x"}, UNREADABLE, id="runs-a-string"),
    pytest.param({"runs": [1]}, UNREADABLE, id="a-run-that-is-a-number"),
    pytest.param(
        {"runs": [{"tool": _TOOL, "results": 5}]}, UNREADABLE, id="results-a-number"
    ),
    pytest.param({"runs": [{"results": []}]}, UNREADABLE, id="a-run-with-no-tool"),
    pytest.param(
        {"runs": [{"tool": _TOOL, "results": []}]}, None, id="a-run-that-found-nothing"
    ),
]


@pytest.mark.parametrize(("raw", "code"), DECODED)
def test_the_shared_reader_gives_each_document_its_code(raw, code):
    read, refusal = _shared()
    try:
        report = read(raw, IngestRecord())
    except refusal as raised:
        assert raised.code == code, (raised.code, code)
        assert reason_of(raised).code == code
        return

    assert code is None
    assert report.runs


@pytest.mark.parametrize(
    "raw", [[], {"runs": None}, {"runs": [1]}], ids=["list", "runs-null", "run-number"]
)
def test_the_shared_reader_keeps_what_made_a_document_unreadable(raw):
    read, refusal = _shared()

    with pytest.raises(refusal) as raised:
        read(raw, IngestRecord())

    assert isinstance(raised.value.cause, BaseException)


def test_the_shared_reader_does_not_change_the_document_it_is_given():
    read, _ = _shared()
    raw = {
        "runs": [
            {"tool": _TOOL, "results": [_a_result_whose_region_line_is_out_of_spec()]}
        ]
    }
    before = copy.deepcopy(raw)

    read(raw, IngestRecord())

    assert raw == before


def test_the_shared_reader_notes_what_it_repaired_on_the_record_it_is_given():
    read, _ = _shared()
    raw = {
        "runs": [
            {"tool": _TOOL, "results": [_a_result_whose_region_line_is_out_of_spec()]}
        ]
    }
    record = IngestRecord()

    report = read(raw, record)

    assert report.runs[0].results
    assert not record.is_empty


@pytest.mark.parametrize(
    ("raw", "calls"),
    [
        pytest.param({"runs": [{"tool": _TOOL, "results": []}]}, 1, id="a-run"),
        pytest.param({}, 1, id="no-run"),
        pytest.param([], 0, id="unreadable"),
        pytest.param(None, 0, id="nothing"),
    ],
)
def test_the_shared_reader_runs_the_after_hook_once_the_document_is_read(raw, calls):
    """The template says what reading repaired whether or not the log holds a run, and
    has nothing to say for a document it never read."""
    read, refusal = _shared()
    seen = []

    try:
        read(raw, IngestRecord(), after_ingest=lambda: seen.append("read"))
    except refusal:
        pass

    assert len(seen) == calls


# --------------------------------------------------------------------------- #
# The results page says the same
# --------------------------------------------------------------------------- #

_PAGE = Path(__file__).resolve().parents[3] / "docs/content/how-to/read-results.md"


def _bullet(opening: str) -> str:
    """The bullet of the results page that opens with *opening*, up to the next one."""
    text = _PAGE.read_text(encoding="utf-8")
    start = text.index(f"- {opening}")
    end = text.find("\n- ", start + 1)
    return " ".join(text[start : end if end != -1 else len(text)].split())


@pytest.mark.parametrize(
    "opening", ["gitleaks reads a second report", "hadolint reads"]
)
def test_the_page_says_a_report_of_only_null_is_empty_for_every_reader(opening):
    """The page said so for the template, syft and detect-secrets, and gave hadolint's
    ``null`` as unreadable and the re-scan's as a report with no run."""
    bullet = _bullet(opening)

    assert re.search(
        r"`null`.{0,120}`results_empty`|`results_empty`.{0,120}`null`", bullet
    ), bullet
    assert not re.search(r"`results_unreadable`[^.]*`null`", bullet), bullet


def test_the_page_does_not_say_the_re_scan_report_is_read_at_any_size():
    """It is read through the template's bounded reader, and past its limit is
    ``results_too_large``."""
    bullet = _bullet("gitleaks reads a second report")

    assert "any size" not in bullet, bullet
    assert "`results_too_large`" in bullet, bullet


def test_the_page_gives_the_re_scan_the_reason_the_template_gives_a_non_sarif_report():
    """A report that is not a JSON object, or whose ``runs`` is not a list, was a report
    with no run on the page, where the template says it is not SARIF ASH can read."""
    bullet = _bullet("gitleaks reads a second report")

    assert "is not a JSON object" not in bullet, bullet
    assert not re.search(r"not a list, is `results_no_run`", bullet), bullet
