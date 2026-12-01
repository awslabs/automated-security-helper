# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A first gitleaks report the reading step refuses is refused the same way when the
tree has an ignore file.

When the scanned tree's ``.gitleaksignore`` names a file, ASH runs gitleaks again over a
copy of that file and adds what the first run left out to the first run's document,
before the shared reading step reads it. The add-back read the run's ``results`` with
``or []``, so every value that is false in Python became an empty list: a ``results``
written ``{}``, ``""``, ``0`` or ``false``. The re-scan then ran, its findings were added
to that list, and the report was graded as a run that found nothing, or only what the
re-scan added. The same report without the ignore file reaches the reading step, which
refuses it as ``results_unreadable``, since SARIF's ``results`` is a list and none of
those values is one. So the ignore file turned a refused report into a graded one,
clean when the re-scan found nothing.

A ``results`` that is present and is neither a list nor ``null`` is now left as it is,
with no re-scan, and the reading step refuses it whether the tree has an ignore file or
not. A ``results`` that is absent or ``null`` still means a run that found nothing, as
the reading step reads it, so the add-back puts an empty list there and adds the
re-scan's findings to it. A list is read as before.

The tests of the add-back compare the document before and after it as JSON text, so
``0`` and ``false``, which are equal in Python, are told apart. The tests of the row run
the scanner's own ``scan()`` through the scan phase's executor, with the ignore file and
without it, over a tool that writes the given first report and, for the re-scan, a
report that holds the findings the test names.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    LEAKS_EXIT_CODE,
)
from automated_security_helper.utils import subprocess_utils
from tests.unit.plugin_modules.ash_builtin.test_gitleaks_scanner import (
    _report,
    _rescan_harness,
    _result,
    _scanner,
    _write,
)
from tests.unit.plugin_modules.override_scanner_runs import row_of

pytestmark = pytest.mark.unit

#: The row tests drive the scan phase's executor, as the other gitleaks row tests do.
posix_paths = pytest.mark.skipif(
    sys.platform == "win32", reason="the fixtures use POSIX paths"
)

#: A finding the first run reports, and one the tree's ignore file hides from it.
FINDING = _result("app/x.py", "aws-access-token", 5)
HIDDEN = _result("app/x.py", "github-pat", 4)

#: The tree's ignore file: it names ``app/x.py``, so the add-back re-scans that file.
IGNORE_ENTRY = "app/x.py:github-pat:4\n"

#: Stands for a run that has no ``results`` key at all.
ABSENT = object()

#: A ``results`` that is present, is neither a list nor null, and is false in Python. The
#: add-back put an empty list in place of each.
FALSE_AND_NOT_A_LIST = [
    pytest.param({}, id="results_an_empty_object"),
    pytest.param("", id="results_an_empty_string"),
    pytest.param(0, id="results_zero"),
    pytest.param(False, id="results_false"),
]

#: A ``results`` that is present, is neither a list nor null, and is true in Python. The
#: add-back left each as it was.
TRUE_AND_NOT_A_LIST = [
    pytest.param(5, id="results_a_number"),
    pytest.param("x", id="results_a_string"),
    pytest.param(True, id="results_true"),
    pytest.param({"a": 1}, id="results_an_object"),
]

#: A run that found nothing: no ``results``, ``null`` for them, or an empty list.
FOUND_NOTHING = [
    pytest.param(ABSENT, id="results_absent"),
    pytest.param(None, id="results_null"),
    pytest.param([], id="results_an_empty_list"),
]


def _first_report(results: Any) -> dict:
    """gitleaks' report with its one run's ``results`` set to a copy of *results*, or
    with no ``results`` key for ``ABSENT``."""
    document = _report()
    if results is ABSENT:
        del document["runs"][0]["results"]
    else:
        document["runs"][0]["results"] = copy.deepcopy(results)
    return document


def _re_scans_of_the_add_back(tmp_path, monkeypatch, raw: dict) -> list:
    """Run the add-back on *raw* in a tree whose ignore file names ``app/x.py``, over a
    re-scan that reports the hidden finding; each re-scan run the stand-in recorded."""
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {"app/x.py": [HIDDEN]})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text(IGNORE_ENTRY)
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    scanner._add_back_gitleaksignore_drops(
        raw, source, scanner._build_arguments(source, results_file), results_file
    )
    return calls


def _holds_a_finding(document: dict) -> bool:
    """Whether a run of *document* lists a result, the run gitleaks exits leaks for."""
    return any(
        isinstance(run.get("results"), list) and bool(run["results"])
        for run in document["runs"]
    )


def _row(tmp_path, monkeypatch, name: str, first: dict, *, ignore_file: bool, found=()):
    """The row for a scan whose first gitleaks run writes *first* as its report.

    The tree is a directory of its own, *name* under *tmp_path*, so the rows of one test
    share nothing. With *ignore_file* its ``.gitleaksignore`` names ``app/x.py``, and the
    re-scan of that file, when it runs, writes a report that holds *found*. Each run
    exits as gitleaks does: ``LEAKS_EXIT_CODE`` when its report holds a finding, 0 when it
    holds none.
    """
    base = tmp_path / name
    base.mkdir()
    scanner = _scanner(base)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    if ignore_file:
        (source / ".gitleaksignore").write_text(IGNORE_ENTRY)
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    runs = []

    def launch(command, **kwargs):
        report = Path(
            next(a.split("=", 1)[1] for a in command if a.startswith("--report-path="))
        )
        report.parent.mkdir(parents=True, exist_ok=True)
        document = _report(*found) if runs else first
        report.write_text(json.dumps(document), encoding="utf-8")
        runs.append(list(command))
        return {"returncode": LEAKS_EXIT_CODE if _holds_a_finding(document) else 0}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    return row_of(scanner, source, "gitleaks", monkeypatch)


def _graded(row) -> tuple:
    """What the row says of the scan: its status, reason code and reason sentence."""
    return (row.status, row.error_reason_code, row.error_reason)


@pytest.mark.parametrize("results", FALSE_AND_NOT_A_LIST)
def test_a_false_results_that_is_not_a_list_is_left_to_the_reading_step(
    tmp_path, monkeypatch, results
):
    """The add-back put an empty list in place of the value and ran the re-scan, whose
    finding it then added, so the reading step read the document as a run with that one
    finding."""
    raw = _first_report(results)
    before = json.dumps(raw, sort_keys=True)

    calls = _re_scans_of_the_add_back(tmp_path, monkeypatch, raw)

    assert json.dumps(raw, sort_keys=True) == before
    assert calls == []


@pytest.mark.parametrize("results", TRUE_AND_NOT_A_LIST)
def test_control_a_true_results_that_is_not_a_list_is_left_to_the_reading_step(
    tmp_path, monkeypatch, results
):
    """Left as it was, with no re-scan, before the change as after it. It fails if the
    add-back put an empty list in place of every ``results`` that is not a list."""
    raw = _first_report(results)
    before = json.dumps(raw, sort_keys=True)

    calls = _re_scans_of_the_add_back(tmp_path, monkeypatch, raw)

    assert json.dumps(raw, sort_keys=True) == before
    assert calls == []


@pytest.mark.parametrize("results", FOUND_NOTHING)
def test_control_a_run_that_found_nothing_gets_the_re_scans_finding(
    tmp_path, monkeypatch, results
):
    """No ``results``, ``null`` for them and an empty list are a run that found nothing.
    The re-scan runs once and its finding is the run's one result, before the change as
    after it. It fails if the add-back returned for a ``results`` that is absent or null
    (the first two cases), or for every list (the third)."""
    raw = _first_report(results)

    calls = _re_scans_of_the_add_back(tmp_path, monkeypatch, raw)

    assert len(calls) == 1, calls
    assert raw["runs"][0]["results"] == [HIDDEN]


@posix_paths
@pytest.mark.parametrize("results", FALSE_AND_NOT_A_LIST)
def test_a_false_results_that_is_not_a_list_gives_the_same_row_with_an_ignore_file(
    tmp_path, monkeypatch, results
):
    """The reading step refuses the report, ``results_unreadable``, with the ignore file
    as it does without it. With the ignore file the row was ``PASSED``: the add-back put
    an empty list in place of the value, and the re-scan found nothing to add to it."""
    first = _first_report(results)

    with_file = _row(tmp_path, monkeypatch, "with", first, ignore_file=True)
    without = _row(tmp_path, monkeypatch, "without", first, ignore_file=False)

    assert _graded(with_file) == _graded(without), (with_file.errors, without.errors)
    assert with_file.status == ScannerStatus.ERROR, (with_file.status, with_file.errors)
    assert with_file.error_reason_code == ReasonCode.RESULTS_UNREADABLE, (
        with_file.error_reason_code,
        with_file.error_reason,
    )


@posix_paths
@pytest.mark.parametrize("results", TRUE_AND_NOT_A_LIST)
def test_control_a_true_results_that_is_not_a_list_gives_the_same_row(
    tmp_path, monkeypatch, results
):
    """The add-back left these as they were before the change too, so the reading step
    refused the report either way. It fails if the add-back put an empty list in place
    of every ``results`` that is not a list."""
    first = _first_report(results)

    with_file = _row(tmp_path, monkeypatch, "with", first, ignore_file=True)
    without = _row(tmp_path, monkeypatch, "without", first, ignore_file=False)

    assert _graded(with_file) == _graded(without), (with_file.errors, without.errors)
    assert with_file.status == ScannerStatus.ERROR, (with_file.status, with_file.errors)
    assert with_file.error_reason_code == ReasonCode.RESULTS_UNREADABLE, (
        with_file.error_reason_code,
        with_file.error_reason,
    )


@posix_paths
def test_control_a_list_of_results_is_read_as_before(tmp_path, monkeypatch):
    """The first run reports one finding and the ignore file hides another, which the
    re-scan reports beside the first. With the ignore file the row counts the two, once
    each; without it, the one. It fails if the add-back returned for every list."""
    first = _report(copy.deepcopy(FINDING))

    with_file = _row(
        tmp_path, monkeypatch, "with", first, ignore_file=True, found=(FINDING, HIDDEN)
    )
    without = _row(tmp_path, monkeypatch, "without", first, ignore_file=False)

    assert with_file.status == ScannerStatus.FAILED, (
        with_file.status,
        with_file.errors,
    )
    assert with_file.finding_count == 2, with_file.finding_count
    assert with_file.error_reason_code is None, (
        with_file.error_reason_code,
        with_file.error_reason,
    )
    assert without.status == ScannerStatus.FAILED, (without.status, without.errors)
    assert without.finding_count == 1, without.finding_count
    assert without.error_reason_code is None, (
        without.error_reason_code,
        without.error_reason,
    )


@posix_paths
@pytest.mark.parametrize("results", FOUND_NOTHING)
def test_control_a_run_that_found_nothing_gives_the_same_row_and_gets_the_re_scans_findings(
    tmp_path, monkeypatch, results
):
    """No ``results``, ``null`` for them and an empty list are read as a run that found
    nothing: the row is ``PASSED`` with no finding, without the ignore file and with it
    over a re-scan that finds nothing. A re-scan that reports the hidden finding adds it
    to the run, and the row is ``FAILED`` on it. It fails if the add-back returned for a
    ``results`` that is absent or null, or for every list: the re-scan's finding would
    not be added. The row over a re-scan that finds nothing is clean either way, so only
    the last row tells."""
    first = _first_report(results)

    without = _row(tmp_path, monkeypatch, "without", first, ignore_file=False)
    nothing_added = _row(tmp_path, monkeypatch, "nothing", first, ignore_file=True)
    hidden_added = _row(
        tmp_path, monkeypatch, "hidden", first, ignore_file=True, found=(HIDDEN,)
    )

    assert without.status == ScannerStatus.PASSED, (without.status, without.errors)
    assert without.finding_count == 0, without.finding_count
    assert without.error_reason_code is None, (
        without.error_reason_code,
        without.error_reason,
    )
    assert _graded(nothing_added) == _graded(without), nothing_added.errors
    assert nothing_added.finding_count == 0, nothing_added.finding_count
    assert hidden_added.status == ScannerStatus.FAILED, (
        hidden_added.status,
        hidden_added.errors,
    )
    assert hidden_added.finding_count == 1, hidden_added.finding_count
