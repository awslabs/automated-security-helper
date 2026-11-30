# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A batch file that is the problem gives the cfn-lint row the reason the page names.

cfn-lint writes one SARIF file for each batch of templates, and this scanner reads that
file itself, in ``scan()``, which replaces the template's. A batch whose file could not
be graded fails its templates: each is recorded as a target the tool never evaluated, and
the row said only that no rule was evaluated against some of its targets, whatever was
wrong with the file. The row now says which way the file was the problem, as the results
page lists them:

* a file the tool exited 0 without writing is ``results_not_written``;
* a file that holds nothing (no bytes, white space only, a byte-order mark alone or
  ``null``) is ``results_empty``;
* text that is not valid UTF-8 or JSON, a document nested deeper than the decoder reads,
  and JSON that is not a SARIF log ASH can read are ``results_unreadable``;
* a SARIF log that holds no run (``{}``, or a log whose list of runs is empty) is
  ``results_no_run``. This one also changes the status. Every field of a SARIF log is
  optional, so such a log validated, and the batch's templates were read as a scan that
  found nothing: the row passed. A log with no run is no scan, and cfn-guard refuses the
  same document, so the row is ``ERROR``.

The reason reaches the row through the unevaluated-target channel: the scanner records
each template of a failed batch with the code of its file, and the scan phase files the
first code a run gives in place of ``not_evaluated``. The row's sentence stays the one
that counts the templates nothing evaluated, because the code speaks for one batch and
the run may have graded others.

What does not change is pinned as controls. A run with no results still passes and a run
with a finding still fails the row. A tool that exited unsuccessfully, and a link that
points nowhere or a directory at the file's name (something to look at, not the absence
that ``results_not_written`` names), keep the code ``not_evaluated``. So do a template
ASH could not read before the tool ran and a template that was not started after a
timeout: the scanner records those two with no code, and a timeout then takes the row's
reason over. Two limits are named: a row that is ``FAILED`` keeps no reason, since only
an ``ERROR`` row files one, and a row carries the first reason filed, so a run with
failures of two kinds shows the first.

The tests of a row go through the scan phase's executor, so they need the plugin base to
keep the code a scanner gives with an unevaluated target. The tests after them read what
the scanner itself records and hands over, and do not.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Sequence
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    cfn_lint_scanner as cfn_lint_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_lint_scanner import (
    CfnLintScanner,
    CfnLintScannerConfig,
    CfnLintScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.base.scanner_support import is_resource_run
from tests.unit.plugin_modules.override_scanner_runs import recorded, row_of

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]

#: A template cfn-lint takes, as the neighboring tests write one.
TEMPLATE = "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n"

#: cfn-lint's exit status is a bitmask of the levels it reported: 0 is a completed lint
#: that found nothing, 2 one that found an error.
RAN_CLEAN = {"stdout": "", "stderr": "", "returncode": 0}
FOUND_AN_ERROR = {"stdout": "", "stderr": "", "returncode": 2}
EXITED_UNSUCCESSFULLY = {"stdout": "", "stderr": "", "returncode": 1}
TIMED_OUT = {"stdout": "", "stderr": "", "returncode": None, "timed_out": True}

#: The name cfn-lint's first batch is written under.
BATCH = "cfn-lint.0.sarif"

#: What the file holds when it holds nothing the JSON reader can use.
EMPTY = {
    "no bytes": b"",
    "white space": b"  \n\t \n",
    "a byte-order mark": b"\xef\xbb\xbf",
    "JSON null": b"null",
}

#: Files that are not a SARIF log ASH can read, in the ways a tool leaves one.
NOT_READABLE = {
    "cut off mid-document": b'{"version": "2.1.0", "runs": [{"tool": {"driver": ',
    "plain text": b"cfn-lint: could not lint the templates\n",
    "an XML document": b'<?xml version="1.0"?><sarif><runs/></sarif>',
    "bytes that are not UTF-8": b"\xff\xfe\x00\x80",
    "a JSON list": b"[]",
    "a JSON string": b'"cfn-lint"',
    "a log whose tool has no name": json.dumps(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"version": "1.57.2"}}, "results": []}],
        }
    ).encode("utf-8"),
    "nested deeper than the decoder reads": b"[" * 100_000 + b"]" * 100_000,
}

#: SARIF that validates and holds no run: nothing was linted.
NO_RUN = {
    "an empty object": b"{}",
    "a log whose list of runs is empty": b'{"version": "2.1.0", "runs": []}',
    "a log with no list of runs": b'{"version": "2.1.0"}',
}


def _leave_a_link_that_points_nowhere(destination: Path, templates: list[str]) -> None:
    destination.symlink_to(destination.parent / "nowhere")


def _leave_a_directory(destination: Path, templates: list[str]) -> None:
    destination.mkdir()


#: Things at the file's name that are not a file the tool wrote, and not nothing.
NOT_A_FILE = {
    "a link that points nowhere": _leave_a_link_that_points_nowhere,
    "a directory": _leave_a_directory,
}


def _finding(uri: str, line: int = 4) -> dict[str, Any]:
    """An E rule's result, which cfn-lint's severity map reads as MEDIUM."""
    return {
        "ruleId": "E3002",
        "level": "error",
        "message": {"text": "E3002 was found"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }
        ],
    }


def _report(*results: dict[str, Any]) -> bytes:
    """A valid SARIF log holding one run and ``results``, as cfn-lint writes it."""
    run = {
        "tool": {
            "driver": {
                "name": "cfn-lint",
                "version": "1.57.2",
                "rules": [
                    {"id": "E3002", "shortDescription": {"text": "invalid property"}}
                ],
            }
        },
        "results": list(results),
    }
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode("utf-8")


def _write_a_finding(destination: Path, templates: list[str]) -> None:
    destination.write_bytes(_report(_finding(templates[0])))


def build_cfn_lint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: dict[str, Any],
    written: bytes | Callable[[Path, list[str]], None] | None = None,
    names: Sequence[str] = ("a.yaml",),
    record: bool = True,
    commands: list[list[str]] | None = None,
    **options: Any,
) -> tuple[CfnLintScanner, Path]:
    """A cfn-lint scanner over a tree holding the templates ``names``, and that directory.

    Built as ``test_cfn_lint_scanner_batches_and_gates.py`` builds one: the options set
    by the operator, the dependency check answered, and ``_run_subprocess`` replaced.
    The stand-in writes ``written`` where cfn-lint is told to write its SARIF. Bytes are
    written as they are for every invocation. A callable is given the file's path and
    the templates of the invocation, and writes or makes whatever it likes there. None
    writes nothing. With ``record`` the response is recorded the way
    ``_run_subprocess`` records one, as the other builders of the scan phase's
    executor do. ``commands`` takes each invocation's argv. The scanner's own second
    run, which asks for JSON to name each result's resource, is answered with a report
    that names none and is not counted. The threshold is LOW so that a finding of any
    rule fails the row.
    """
    monkeypatch.setattr(
        CfnLintScanner, "validate_plugin_dependencies", lambda self: True
    )
    source = tmp_path / "src"
    source.mkdir()
    for name in names:
        (source / name).write_text(TEMPLATE, encoding="utf-8")
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig(), config_overrides=[])
    output = tmp_path / "out"
    scanner = CfnLintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=CfnLintScannerConfig(
            enabled=True,
            options=CfnLintScannerConfigOptions(
                **{"severity_threshold": "LOW", **options}
            ),
        ),
    )

    def run(command, **kwargs):
        destination = Path(
            next(a.split("=", 1)[1] for a in command if a.startswith("--output-file="))
        )
        if is_resource_run(command):
            destination.write_text("[]", encoding="utf-8")
            return {"stdout": "", "stderr": "", "returncode": 4}
        if commands is not None:
            commands.append(list(command))
        if callable(written):
            written(destination, command[command.index("--") + 1 :])
        elif written is not None:
            destination.write_bytes(written)
        return recorded(scanner, response) if record else dict(response)

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, source


def _row(tmp_path, monkeypatch, written, *, response=RAN_CLEAN, **kwargs):
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, response, written=written, **kwargs
    )
    return row_of(scanner, source, "cfn-lint", monkeypatch)


#: What the row says for the one template these cases run over, whatever the code: the
#: sentence counts the templates nothing evaluated, as it does for a run that graded
#: others, and does not say there is nothing to grade.
ONE_TEMPLATE_UNEVALUATED = "no rule was evaluated against 1 of its target(s)"


def _says(row, code, sentence=None):
    return (row.error_reason_code, row.error_reason) == (
        code,
        sentence if sentence is not None else ONE_TEMPLATE_UNEVALUATED,
    )


# --------------------------------------------------------------------------- #
# The row the scan phase builds
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_a_batch_file_that_holds_nothing_gives_results_empty(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, EMPTY[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_EMPTY), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("no rule was evaluated against a.yaml" in str(e) for e in row.errors), (
        row.errors
    )


@pytest.mark.parametrize("kind", sorted(NOT_READABLE))
def test_a_batch_file_that_is_not_readable_gives_results_unreadable(
    kind, tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, NOT_READABLE[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_UNREADABLE), (
        row.error_reason_code,
        row.error_reason,
    )


@pytest.mark.parametrize("kind", sorted(NO_RUN))
def test_a_batch_file_with_no_run_fails_the_row_with_results_no_run(
    kind, tmp_path, monkeypatch
):
    """Such a log validates and holds no result, so it was read as a clean scan."""
    row = _row(tmp_path, monkeypatch, NO_RUN[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NO_RUN), (
        row.error_reason_code,
        row.error_reason,
    )
    assert any("no rule was evaluated against a.yaml" in str(e) for e in row.errors), (
        row.errors
    )


def test_a_batch_file_that_reading_left_with_no_run_gives_results_no_run(
    tmp_path, monkeypatch
):
    """The reading set aside the only run, so the log no longer names a scan. The code is
    the same as for a log that had none, and the failure's own words say the file did
    name one (the next group of tests reads them)."""

    def set_the_run_aside(raw, record, **_):
        record.note("dropped", "unknown_property", ("runs", 0))
        return SarifReport(version="2.1.0", runs=[])

    monkeypatch.setattr(cfn_lint_module, "ingest_sarif", set_the_run_aside)

    row = _row(tmp_path, monkeypatch, _report())

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NO_RUN), (
        row.error_reason_code,
        row.error_reason,
    )


def test_a_tool_that_exited_0_and_wrote_no_file_gives_results_not_written(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(row, ReasonCode.RESULTS_NOT_WRITTEN), (
        row.error_reason_code,
        row.error_reason,
    )


def test_a_failed_batch_beside_a_batch_with_a_finding_leaves_the_row_failed_with_no_reason(
    tmp_path, monkeypatch
):
    """The named limit: a row that is FAILED files no reason, because its findings are
    real and the failed batch is the lesser fact. The template of the failed batch is
    still named, on the plugin with the code of its file and on the row's error lines."""

    def write(destination, templates):
        if Path(templates[0]).name == "a.yaml":
            destination.write_bytes(b"{}")
        else:
            _write_a_finding(destination, templates)

    scanner, source = build_cfn_lint(
        tmp_path,
        monkeypatch,
        FOUND_AN_ERROR,
        written=write,
        names=("a.yaml", "b.yaml"),
        honor_inline_ignores=True,
    )

    row = row_of(scanner, source, "cfn-lint", monkeypatch)

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert scanner.unevaluated_targets == ["a.yaml"], scanner.unevaluated_targets
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_NO_RUN
    assert any("no rule was evaluated against a.yaml" in str(e) for e in row.errors), (
        row.errors
    )


def test_a_run_of_two_failed_batches_shows_the_reason_of_the_first_template_recorded(
    tmp_path, monkeypatch
):
    """The named limit: a row carries one reason, the first filed. Each template's batch
    fails for a different file, so the row says the first recorded template's."""
    files = {
        "a.yaml": (b"{}", ReasonCode.RESULTS_NO_RUN),
        "b.yaml": (b"", ReasonCode.RESULTS_EMPTY),
    }

    def write(destination, templates):
        destination.write_bytes(files[Path(templates[0]).name][0])

    scanner, source = build_cfn_lint(
        tmp_path,
        monkeypatch,
        RAN_CLEAN,
        written=write,
        names=tuple(files),
        honor_inline_ignores=True,
    )

    row = row_of(scanner, source, "cfn-lint", monkeypatch)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert sorted(scanner.unevaluated_targets) == sorted(files), (
        scanner.unevaluated_targets
    )
    first = scanner.unevaluated_targets[0]
    assert row.error_reason_code == files[first][1], (
        first,
        row.error_reason_code,
        row.error_reason,
    )


def test_control_a_run_with_no_results_still_passes(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _report())

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def test_control_a_run_with_a_finding_still_fails_the_row(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _write_a_finding, response=FOUND_AN_ERROR)

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def test_control_a_tool_that_exited_unsuccessfully_keeps_the_count_sentence(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, None, response=EXITED_UNSUCCESSFULLY)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(
        row,
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 1 of its target(s)",
    ), (row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("kind", sorted(NOT_A_FILE))
def test_control_something_at_the_name_that_is_not_a_file_keeps_the_count_sentence(
    kind, tmp_path, monkeypatch
):
    """Something is at the name, so it is not the absence ``results_not_written`` names.
    It keeps the row it had: ``ERROR``, with the sentence that counts targets."""
    row = _row(tmp_path, monkeypatch, NOT_A_FILE[kind])

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says(
        row,
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 1 of its target(s)",
    ), (row.error_reason_code, row.error_reason)


# --------------------------------------------------------------------------- #
# What the failure of one invocation carries
# --------------------------------------------------------------------------- #


def test_a_batch_file_that_was_never_written_carries_results_not_written(tmp_path):
    failure = CfnLintScanner._batch_failure(
        {"returncode": 0}, tmp_path / BATCH, values=()
    )

    assert failure == f"cfn-lint exited 0 without writing {BATCH}"
    assert failure.code == ReasonCode.RESULTS_NOT_WRITTEN


def test_a_batch_file_of_no_bytes_carries_results_empty_and_is_not_called_unwritten(
    tmp_path,
):
    batch = tmp_path / BATCH
    batch.write_bytes(b"")

    failure = CfnLintScanner._batch_failure({"returncode": 0}, batch, values=())

    assert failure == f"cfn-lint exited 0 and wrote an empty {BATCH}"
    assert "without writing" not in failure
    assert failure.code == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize("kind", sorted(NOT_A_FILE))
def test_control_something_at_the_name_that_is_not_a_file_carries_no_code(
    kind, tmp_path
):
    batch = tmp_path / BATCH
    NOT_A_FILE[kind](batch, [])

    failure = CfnLintScanner._batch_failure({"returncode": 0}, batch, values=())

    assert failure == f"cfn-lint exited 0 without writing {BATCH}"
    assert getattr(failure, "code", None) is None


@pytest.mark.parametrize(
    "response",
    [
        None,
        {"returncode": 32},
        {"returncode": 1, "stderr": "boom"},
        TIMED_OUT,
        {"returncode": None, "error": "No such file"},
    ],
    ids=["did not run", "exit 32", "exit 1", "timed out", "could not be started"],
)
def test_control_a_failure_that_is_not_about_the_file_carries_no_code(
    response, tmp_path
):
    failure = CfnLintScanner._batch_failure(response, tmp_path / BATCH, values=())

    assert failure is not None
    assert getattr(failure, "code", None) is None


def _lint_once(scanner, source, tmp_path, label="batch 1"):
    """One invocation of the scanner over the tree's ``a.yaml``: its failure, its report
    and the file it read."""
    results_dir = tmp_path / "direct"
    results_dir.mkdir(exist_ok=True)
    cwd = tmp_path / "cwd"
    cwd.mkdir(exist_ok=True)
    batch_file = results_dir / BATCH
    failure, report, _ = scanner._lint_once(
        [(source / "a.yaml").as_posix()],
        batch_file,
        [],
        results_dir,
        cwd,
        {},
        label=label,
    )
    return failure, report, batch_file


@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_an_invocation_that_left_a_file_holding_nothing_carries_results_empty(
    kind, tmp_path, monkeypatch
):
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=EMPTY[kind], record=False
    )

    failure, report, _ = _lint_once(scanner, source, tmp_path)

    assert report is None
    assert failure == f"cfn-lint exited 0 and wrote an empty {BATCH}", failure
    assert failure.code == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize("kind", sorted(NOT_READABLE))
def test_an_invocation_that_left_a_file_that_is_not_readable_carries_results_unreadable(
    kind, tmp_path, monkeypatch
):
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=NOT_READABLE[kind], record=False
    )

    failure, report, batch_file = _lint_once(scanner, source, tmp_path)

    assert report is None
    assert failure is not None
    assert failure.startswith("cfn-lint output was not valid SARIF ("), failure
    assert failure.code == ReasonCode.RESULTS_UNREADABLE
    assert batch_file.exists(), "a file that could not be read stays for a look"


@pytest.mark.parametrize("kind", sorted(NO_RUN))
def test_an_invocation_that_left_a_log_with_no_run_carries_results_no_run(
    kind, tmp_path, monkeypatch
):
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=NO_RUN[kind], record=False
    )

    failure, report, batch_file = _lint_once(scanner, source, tmp_path)

    assert report is None
    assert failure == "cfn-lint exited 0 with SARIF that holds no run", failure
    assert failure.code == ReasonCode.RESULTS_NO_RUN
    assert batch_file.exists(), "a log with no run stays for a look"


def test_a_log_that_reading_left_with_no_run_says_parts_were_set_aside(
    tmp_path, monkeypatch
):
    def set_the_run_aside(raw, record, **_):
        record.note("dropped", "unknown_property", ("runs", 0))
        return SarifReport(version="2.1.0", runs=[])

    monkeypatch.setattr(cfn_lint_module, "ingest_sarif", set_the_run_aside)
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=_report(), record=False
    )

    failure, report, _ = _lint_once(scanner, source, tmp_path)

    assert report is None
    assert failure == (
        "cfn-lint exited 0 with SARIF that holds no run once the parts ASH could "
        "not read were set aside"
    ), failure
    assert failure.code == ReasonCode.RESULTS_NO_RUN
    assert scanner.output_ingest_record is None, (
        "the repair made on the way to the refusal is not counted"
    )


def test_a_log_with_no_run_is_not_called_repaired_for_an_earlier_batchs_repair(
    tmp_path, monkeypatch
):
    """The record of repairs is the scan's, so the first batch's is in it when the second
    is read. A log that needed none must not be told as one that did."""
    documents = [
        _report(_finding("a.yaml", line=0)),
        b"{}",
    ]

    def write(destination, templates):
        destination.write_bytes(documents.pop(0))

    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=write, record=False
    )

    first_failure, first_report, _ = _lint_once(scanner, source, tmp_path)
    assert first_failure is None, first_failure
    assert first_report is not None and first_report.runs
    assert scanner.output_ingest_record is not None, "the first batch was repaired"

    failure, report, _ = _lint_once(scanner, source, tmp_path, label="batch 2")

    assert report is None
    assert failure == "cfn-lint exited 0 with SARIF that holds no run", failure
    assert failure.code == ReasonCode.RESULTS_NO_RUN


def test_control_an_invocation_that_left_a_valid_log_has_no_failure_and_its_file_is_removed(
    tmp_path, monkeypatch
):
    scanner, source = build_cfn_lint(
        tmp_path, monkeypatch, RAN_CLEAN, written=_report(), record=False
    )

    failure, report, batch_file = _lint_once(scanner, source, tmp_path)

    assert failure is None, failure
    assert report is not None and report.runs
    assert not batch_file.exists()


# --------------------------------------------------------------------------- #
# What scan() hands the unevaluated-target channel
# --------------------------------------------------------------------------- #


def _recorded_targets(
    tmp_path,
    monkeypatch,
    response,
    written,
    names=("a.yaml",),
    commands=None,
    **options,
):
    """``(name, reason)`` for every template the scan recorded as unevaluated, in order.

    ``record_unevaluated_target`` is replaced at the class by a stand-in that notes its
    arguments, so what ``scan()`` passes is read whatever the plugin base keeps of it.
    """
    scanner, source = build_cfn_lint(
        tmp_path,
        monkeypatch,
        response,
        written=written,
        names=names,
        record=False,
        commands=commands,
        **options,
    )
    calls: list[tuple[str, Any]] = []

    def note(name, reason=None):
        calls.append((str(name), reason))

    with patch.object(CfnLintScanner, "record_unevaluated_target", side_effect=note):
        scanner.scan(target=source, target_type="source")
    return calls


@pytest.mark.parametrize(
    ("written", "code"),
    [
        (b"{}", ReasonCode.RESULTS_NO_RUN),
        (b"", ReasonCode.RESULTS_EMPTY),
        (b"not json", ReasonCode.RESULTS_UNREADABLE),
        (None, ReasonCode.RESULTS_NOT_WRITTEN),
    ],
    ids=["no run", "empty", "unreadable", "not written"],
)
def test_each_template_of_a_failed_batch_is_recorded_with_the_code_of_its_file(
    written, code, tmp_path, monkeypatch
):
    """Two templates in one batch. The batch fails, the first template is run alone and
    fails alike, and the one that remains is run alone and fails too: each is recorded
    with the code."""
    calls = _recorded_targets(
        tmp_path, monkeypatch, RAN_CLEAN, written, names=("a.yaml", "b.yaml")
    )

    assert sorted(calls) == [("a.yaml", code), ("b.yaml", code)], calls


def test_the_templates_of_a_run_wide_failure_are_recorded_with_the_code_of_the_file(
    tmp_path, monkeypatch
):
    """Four templates. The batch fails, the first template alone fails alike, and a probe
    template fails alike too, so the three that remain are recorded with the batch's
    failure and not run. That failure is a new text built from the batch's, and it keeps
    the batch's code."""
    commands: list[list[str]] = []

    calls = _recorded_targets(
        tmp_path,
        monkeypatch,
        RAN_CLEAN,
        b"{}",
        names=("a.yaml", "b.yaml", "c.yaml", "d.yaml"),
        commands=commands,
    )

    assert len(commands) == 3, "the batch, the first template alone, and the probe"
    assert sorted(calls) == [
        (name, ReasonCode.RESULTS_NO_RUN)
        for name in ("a.yaml", "b.yaml", "c.yaml", "d.yaml")
    ], calls


def test_control_a_tool_that_exited_unsuccessfully_records_its_templates_with_no_code(
    tmp_path, monkeypatch
):
    calls = _recorded_targets(
        tmp_path,
        monkeypatch,
        EXITED_UNSUCCESSFULLY,
        None,
        names=("a.yaml", "b.yaml"),
    )

    assert sorted(calls) == [("a.yaml", None), ("b.yaml", None)], calls


def test_control_templates_not_started_after_a_timeout_are_recorded_with_no_code(
    tmp_path, monkeypatch
):
    calls = _recorded_targets(
        tmp_path,
        monkeypatch,
        TIMED_OUT,
        None,
        names=("a.yaml", "b.yaml", "c.yaml"),
        honor_inline_ignores=True,
    )

    assert sorted(calls) == [("a.yaml", None), ("b.yaml", None), ("c.yaml", None)], (
        calls
    )


def test_control_templates_ash_could_not_read_before_the_tool_ran_are_recorded_with_no_code(
    tmp_path, monkeypatch
):
    """One is text ASH cannot decode and one is a CloudFormation file its model rejects.
    The tool lints the third without trouble, so these two are the only targets the tool
    never evaluated, and they have no results file to name."""
    scanner, source = build_cfn_lint(
        tmp_path,
        monkeypatch,
        RAN_CLEAN,
        written=_report(),
        names=("good.yaml",),
        record=False,
    )
    (source / "latin.yaml").write_bytes(b"Resources:\n  caf\xe9: {}\n")
    (source / "custom.yaml").write_text(
        "Resources:\n  X:\n    Type: 'Not A Valid Type!'\n", encoding="utf-8"
    )
    calls: list[tuple[str, Any]] = []

    def note(name, reason=None):
        calls.append((str(name), reason))

    with patch.object(CfnLintScanner, "record_unevaluated_target", side_effect=note):
        scanner.scan(target=source, target_type="source")

    assert sorted(calls) == [("custom.yaml", None), ("latin.yaml", None)], calls
