# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A paths file ASH cannot read no longer lets a scan of nothing grade as clean.

semgrep and opengrep write the files they scanned to the file ``--json-output`` names
(``paths.scanned``), and ``_post_process_sarif`` reads that list to tell a scan of
nothing from a scan that found nothing. A list that could not be read (missing, empty,
not JSON, larger than ASH reads, not a regular file, or JSON with no ``paths`` object)
came back as nothing, with no word, and only a list that was read reaches the refusals
for a scan that read no file. So a run whose SARIF held no result graded PASSED. A list
nested deeper than the decoder reads escaped the read as a RecursionError instead: the
row was ERROR with no reason, and a report that held findings lost them.

Now each of those is said once, in a WARNING that names the cause and holds no path and
nothing from the file. A report with no result beside such a list is refused with
``nothing_scanned``, the code the other refusals of a scan of nothing use, and a
sentence that names what could not be read. Its status changes from PASSED to ERROR, by
intent. A report with a result keeps its findings and its status, since a finding proves
the tool scanned something, and so does a command with no ``--json-output`` flag, which
no scan makes.

Each case runs the scanner's own ``scan()`` through the scan phase's executor over a
tool that exits 0, writes a SARIF report where it is told to, and leaves the given
bytes where it is told to write its list of scanned files. semgrep and opengrep share
the code, so each case runs for both.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _grep_scanner_base,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.opengrep_scanner import (
    OpengrepScanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.semgrep_scanner import (
    SemgrepScanner,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.unit.plugin_modules.override_scanner_runs import recorded, row_of

PluginContext.model_rebuild()
AshConfig.model_rebuild()

pytestmark = [
    pytest.mark.unit,
    pytest.mark.usefixtures("no_tool_probes"),
    pytest.mark.skipif(
        sys.platform == "win32",
        reason="opening a directory fails differently on Windows",
    ),
]

SCANNERS = {"semgrep": SemgrepScanner, "opengrep": OpengrepScanner}

#: A run that ended with a code both scanners accept.
RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}

#: The report of a tool that found nothing: one run, no result.
EMPTY_SARIF = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "tool", "rules": []}}, "results": []}],
}

#: The report of a tool that found one thing in app.py.
ONE_FINDING_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "tool", "rules": [{"id": "example-rule"}]}},
            "results": [
                {
                    "ruleId": "example-rule",
                    "level": "error",
                    "message": {"text": "example finding"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.py"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}

#: A document nested deeper than the decoder reads.
TOO_DEEP = b"[" * 100_000 + b"]" * 100_000


def _paths(*scanned: str) -> bytes:
    """What the tools write for ``--json-output`` when they scanned ``scanned``."""
    return json.dumps(
        {"results": [], "paths": {"scanned": list(scanned), "skipped": []}}
    ).encode("utf-8")


def _holding(data: bytes) -> Callable[[Path], None]:
    """A tool that leaves ``data`` where it is told to write its list of files."""

    def leave(destination: Path) -> None:
        destination.write_bytes(data)

    return leave


def _a_directory(destination: Path) -> None:
    destination.mkdir()


#: What the tool leaves where it is told to write its list of scanned files, for each
#: way ASH cannot read it, with the words the row gives for the cause. A None leaves
#: nothing: the file the scan removed before the run is still missing after it.
UNREADABLE = {
    "no file": (None, "is missing"),
    "no bytes": (_holding(b""), "is empty"),
    "white space": (_holding(b"  \n\t \n"), "is empty"),
    "plain text": (_holding(b"semgrep: it broke\n"), "is not JSON"),
    "cut off mid-document": (
        _holding(b'{"paths": {"scanned": ["app.py"'),
        "is not JSON",
    ),
    "bytes that are not UTF-8": (_holding(b"\x80\x81\x82"), "is not JSON"),
    "nested deeper than the decoder reads": (
        _holding(TOO_DEEP),
        "is nested too deeply to read",
    ),
    "JSON null": (_holding(b"null"), "holds no paths object"),
    "a document with no paths object": (
        _holding(b'{"results": []}'),
        "holds no paths object",
    ),
    "a paths value that is a list": (
        _holding(b'{"paths": []}'),
        "holds no paths object",
    ),
    "a directory": (_a_directory, "is not a regular file"),
}

#: The warning's one stable clause, which the refusal's own text does not hold.
WARNING_CLAUSE = "so ASH cannot tell how many it scanned"


def _scanner(
    base: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    sarif: dict,
    leave: Optional[Callable[[Path], None]],
):
    """A scanner of the given kind over a tree holding one Python file, and that tree.

    Built as ``test_scanner_success_exit_codes.py`` builds one: the class's own
    ``scan()``, with only the tool replaced at ``_run_subprocess``. The stand-in
    writes ``sarif`` where the tool is told to write its report, lets ``leave`` leave
    whatever it should where the tool is told to write its list of scanned files, and
    answers with a run that ended with exit code 0.
    """
    for variable in (
        "ASH_OFFLINE",
        "SEMGREP_RULES_CACHE_DIR",
        "OPENGREP_RULES_CACHE_DIR",
    ):
        monkeypatch.delenv(variable, raising=False)
    source = base / "source"
    source.mkdir(parents=True)
    (source / "app.py").write_text("total = 1 + 1\n", encoding="utf-8")
    output = base / "output"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=AshConfig(project_name="test"),
    )
    scanner = SCANNERS[name](context=context)
    # Both are off by default on Windows; the tool is replaced, so the platform's
    # default is not what these cases measure.
    scanner.config.enabled = True
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)

    def run(command, **kwargs):
        argv = [str(word) for word in command]
        Path(argv[argv.index("--sarif-output") + 1]).write_text(
            json.dumps(sarif), encoding="utf-8"
        )
        listed = [
            word.split("=", 1)[1] for word in argv if word.startswith("--json-output=")
        ]
        assert len(listed) == 1, argv
        if leave is not None:
            leave(Path(listed[0]))
        return recorded(scanner, RAN_CLEAN)

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, source


def _row(base, monkeypatch, name, sarif, leave):
    scanner, source = _scanner(base, monkeypatch, name, sarif, leave)
    return row_of(scanner, source, name, monkeypatch)


def _sentence(words: str) -> str:
    """The reason's sentence for a list whose cause is ``words``."""
    return (
        f"its tool's list of the files it scanned {words}, so its result with no "
        "finding says nothing about the files it was given"
    )


def _assert_refused(row, words: str, tmp_path: Path) -> None:
    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.exit_code == 0, row.exit_code
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOTHING_SCANNED,
        _sentence(words),
    ), (row.error_reason_code, row.error_reason)
    assert str(tmp_path) not in row.error_reason, row.error_reason
    assert any("its SARIF report holds no result" in str(e) for e in row.errors), (
        row.errors
    )


def _warnings(capture) -> list[str]:
    return [
        record.getMessage()
        for record in capture.records
        if record.levelname == "WARNING" and WARNING_CLAUSE in record.getMessage()
    ]


@pytest.mark.parametrize("name", sorted(SCANNERS))
@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_an_empty_report_beside_a_paths_file_that_cannot_be_read_is_refused(
    case, name, tmp_path, monkeypatch
):
    """A scan of nothing, as far as ASH can tell, is no longer a clean one.

    Before this the row was PASSED: the unreadable list came back as nothing, and the
    refusals for a scan that read no file never ran. The nested list was the one
    exception, an ERROR row with no reason, since its RecursionError ended the scan.
    """
    leave, words = UNREADABLE[case]

    row = _row(tmp_path, monkeypatch, name, EMPTY_SARIF, leave)

    _assert_refused(row, words, tmp_path)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_an_empty_report_beside_a_paths_file_larger_than_ash_reads_is_refused(
    name, tmp_path, monkeypatch
):
    """The bound is the module's own constant, lowered here so the file need not be
    sixty-four mebibytes: a list of one file that is longer than the limit."""
    monkeypatch.setattr(_grep_scanner_base, "_PATHS_OUTPUT_READ_LIMIT", 16)

    row = _row(tmp_path, monkeypatch, name, EMPTY_SARIF, _holding(_paths("app.py")))

    _assert_refused(row, "is too large to read", tmp_path)


@pytest.mark.parametrize("name", sorted(SCANNERS))
@pytest.mark.parametrize(
    "report", [EMPTY_SARIF, ONE_FINDING_SARIF], ids=["no result", "a result"]
)
def test_a_paths_file_that_cannot_be_read_is_warned_about_once(
    report, name, tmp_path, monkeypatch, capture
):
    """The warning names the cause, whatever the report holds, and quotes neither the
    file's path nor anything from inside it."""
    row = _row(
        tmp_path, monkeypatch, name, report, _holding(b"secret-looking text, not JSON")
    )

    said = _warnings(capture)
    assert len(said) == 1, (said, row.status, row.errors)
    assert "is not JSON" in said[0], said[0]
    assert str(tmp_path) not in said[0], said[0]
    assert "secret-looking" not in said[0], said[0]


@pytest.mark.parametrize("name", sorted(SCANNERS))
@pytest.mark.parametrize(
    "case",
    [
        "no file",
        "no bytes",
        "plain text",
        "a document with no paths object",
        "a directory",
    ],
)
def test_control_a_report_with_a_result_keeps_its_findings_and_its_status(
    case, name, tmp_path, monkeypatch
):
    """A result in the report proves the tool scanned something, so a list that cannot
    be read changes nothing about the row: it grades as it does with the list read."""
    listed = _row(
        tmp_path / "listed",
        monkeypatch,
        name,
        ONE_FINDING_SARIF,
        _holding(_paths("app.py")),
    )
    row = _row(
        tmp_path / "unlisted", monkeypatch, name, ONE_FINDING_SARIF, UNREADABLE[case][0]
    )

    assert listed.finding_count == 1, (listed.status, listed.errors)
    assert listed.status != ScannerStatus.ERROR, listed.errors
    assert row.finding_count == 1, (row.status, row.errors)
    assert row.status == listed.status, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_a_report_with_a_result_keeps_its_findings_beside_a_list_nested_too_deeply(
    name, tmp_path, monkeypatch
):
    """The RecursionError of that read used to end the scan: the row was ERROR, and the
    finding in the report was lost with it."""
    listed = _row(
        tmp_path / "listed",
        monkeypatch,
        name,
        ONE_FINDING_SARIF,
        _holding(_paths("app.py")),
    )
    row = _row(
        tmp_path / "unlisted",
        monkeypatch,
        name,
        ONE_FINDING_SARIF,
        _holding(TOO_DEEP),
    )

    assert listed.finding_count == 1, (listed.status, listed.errors)
    assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
    assert row.status == listed.status, (row.status, row.errors)
    assert row.finding_count == 1, (row.status, row.errors)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_paths_file_that_lists_scanned_files_keeps_the_row_passed(
    name, tmp_path, monkeypatch, capture
):
    row = _row(tmp_path, monkeypatch, name, EMPTY_SARIF, _holding(_paths("app.py")))

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert row.targets_attempted == 1, row.targets_attempted
    assert _warnings(capture) == []


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_control_a_command_with_no_paths_flag_is_left_alone(
    name, tmp_path, monkeypatch, capture
):
    """Nothing was asked of the tool, so no list is missing: no warning, no refusal."""
    scanner, source = _scanner(tmp_path, monkeypatch, name, EMPTY_SARIF, None)
    report = SarifReport.model_validate(EMPTY_SARIF)
    scanner.targets_attempted = None

    graded = scanner._post_process_sarif(report, [name, "scan"], source)

    assert graded is report
    assert scanner.targets_attempted is None
    assert _warnings(capture) == []
