# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The probe-name help tests are tied to this checkout's ``ash`` and to the probes.

tests/unit/deploy/test_probe_markers_are_in_this_trees_help.py runs the ``ash``
console script and asserts that its help names ``scan fs``, ``results merge`` and
``results report``, the names the deploy probes look for. Two checks here keep that
assertion about this checkout and about the probes.

The console script
------------------
The help tests run the ``ash`` beside ``sys.executable``, and no other. The first
``ash`` on PATH can be an older ASH installed by Homebrew, pipx or ``uv tool``, or the
BusyBox shell ``/bin/ash``, and the help of either says nothing about this checkout.
One cell puts an ``ash`` on PATH that ``_ash`` must refuse to return; another puts one
beside the interpreter, and ``_ash`` must return that one.

The probe files
---------------
``PROBED`` restates the names, and nothing in that module reads a probe. Each probe
looks for a command's name in the help with a fixed search: a ``case`` arm
``0:*"scan fs"*)``, a constant ``SUBJECT_COMMAND = "scan fs"`` and the condition that
searches the help with it, a Ruby condition that ends ``include?("scan fs")``, or the
TypeScript entry ``name: 'scan fs',`` and the line that writes the pipeline stack's
``case`` arm from it. The help tests assert only the bare name, so a probe whose
search asked for other text or for more (the program's name, the usage line, the
``[OPTIONS]`` placeholder) would depend on help text those tests do not assert, and
they would stay green.

The tables hold each search whole, and a cell asserts that the file still holds it:
a ``case`` arm or an entry with whitespace, or the start or end of its line, on each
side, and any other search as a whole line, apart from the whitespace around it. A
search that asks for other text, for more text or for a further condition no longer
matches, though it still holds the name. The same files print the bare name in their
log lines, so the bare name alone would not show such a change. The checks read only
these searches. What a probe captures and searches, and where its exit status comes
from, are set outside them, and a change there leaves every cell green.

The generated CloudFormation templates under deploy/cdk/templates hold JSON-escaped
copies of these scripts. Their TypeScript sources are in the tables.
"""

from __future__ import annotations

import re
import shutil
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

import pytest

from tests.unit.deploy.test_probe_markers_are_in_this_trees_help import (
    PROBED,
    _ash,
    posix_only,
)

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]


def _interpreter_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Make ``tmp_path/venv/bin/python`` the interpreter; return its directory."""
    bin_dir = tmp_path / "venv" / "bin"
    bin_dir.mkdir(parents=True)
    monkeypatch.setattr(sys, "executable", str(bin_dir / "python"))
    return bin_dir


def _console_script(directory: Path) -> Path:
    """An executable file named ``ash``, as ``shutil.which`` accepts one on PATH."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "ash"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    return script


@posix_only
def test_a_console_script_found_only_on_path_is_refused(tmp_path, monkeypatch):
    """No ``ash`` beside the interpreter is a refusal, whatever PATH offers."""
    bin_dir = _interpreter_dir(tmp_path, monkeypatch)
    on_path = _console_script(tmp_path / "elsewhere")
    monkeypatch.setenv("PATH", str(on_path.parent))
    # Control: PATH offers an `ash`, so the refusal below is a refusal to use it and
    # not a lookup that came up empty.
    assert shutil.which("ash") == str(on_path)

    with pytest.raises(AssertionError) as refused:
        _ash()

    assert str(bin_dir / "python") in str(refused.value)
    assert "uv run pytest" in str(refused.value)


@posix_only
def test_the_console_script_beside_the_interpreter_wins_over_one_on_path(
    tmp_path, monkeypatch
):
    bin_dir = _interpreter_dir(tmp_path, monkeypatch)
    beside = _console_script(bin_dir)
    on_path = _console_script(tmp_path / "elsewhere")
    monkeypatch.setenv("PATH", str(on_path.parent))
    # Control: PATH offers a different `ash`, so only the one beside the interpreter
    # can satisfy the assertion below.
    assert shutil.which("ash") == str(on_path)

    assert _ash() == str(beside)


class ProbeSite(NamedTuple):
    """A probe file, the name it looks for in the help, and its whole search."""

    site: str
    path: str
    name: str
    text: str
    #: Whether *text* must be a whole line of the file. If not, the line may hold
    #: other code too (a ``case`` arm's commands, an entry's other fields), and *text*
    #: needs whitespace, or the start or end of the line, on each side.
    whole_line: bool


class UseSite(NamedTuple):
    """A probe file and the whole line that searches the help with the name."""

    site: str
    path: str
    text: str


#: The names ``PROBED`` records, by the words of their command.
_PROBED_NAMES = dict(PROBED)
SCAN_FS = _PROBED_NAMES[("scan", "fs")]
RESULTS_MERGE = _PROBED_NAMES[("results", "merge")]
RESULTS_REPORT = _PROBED_NAMES[("results", "report")]

#: The probe files, each of which decides, by looking for a command's name in the
#: help, whether the installed ASH has the command, with that name and the file's
#: whole search. The names are the ones ``PROBED`` records, and each search is
#: written from one.
PROBE_SITES = [
    ProbeSite(
        "cdk-gate-handler",
        "deploy/cdk/lib/ash-container-scripts.ts",
        SCAN_FS,
        f'SUBJECT_COMMAND = "{SCAN_FS}"',
        whole_line=True,
    ),
    ProbeSite(
        "terraform-gate-handler",
        "deploy/terraform/modules/codecommit-gate/files/ash_pr_gate.py",
        SCAN_FS,
        f'SUBJECT_COMMAND = "{SCAN_FS}"',
        whole_line=True,
    ),
    ProbeSite(
        "terraform-shard-buildspec",
        "deploy/terraform/modules/codepipeline-executor/buildspec-shard.yml.tftpl",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "terraform-merge-buildspec",
        "deploy/terraform/modules/codepipeline-executor/buildspec-merge.yml.tftpl",
        RESULTS_MERGE,
        f'0:*"{RESULTS_MERGE}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "cdk-pipeline-scan",
        "deploy/cdk/lib/ash-distributed-pipeline-stack.ts",
        SCAN_FS,
        f"name: '{SCAN_FS}',",
        whole_line=False,
    ),
    ProbeSite(
        "cdk-pipeline-merge",
        "deploy/cdk/lib/ash-distributed-pipeline-stack.ts",
        RESULTS_MERGE,
        f"name: '{RESULTS_MERGE}',",
        whole_line=False,
    ),
    ProbeSite(
        "cdk-constructs-buildspec",
        "deploy/cdk-constructs/buildspec.yml",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "cdk-constructs-shard-buildspec",
        "deploy/cdk-constructs/buildspec-shard.yml",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "cdk-constructs-merge-buildspec",
        "deploy/cdk-constructs/buildspec-merge.yml",
        RESULTS_MERGE,
        f'0:*"{RESULTS_MERGE}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "scan-workflow-scan",
        ".github/workflows/run-ash-security-scan.yml",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "scan-workflow-report",
        ".github/workflows/run-ash-security-scan.yml",
        RESULTS_REPORT,
        f'0:*"{RESULTS_REPORT}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "example-buildspec-scan",
        "examples/AWSCodeBuild/buildspec.yml",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "example-buildspec-report",
        "examples/AWSCodeBuild/buildspec.yml",
        RESULTS_REPORT,
        f'0:*"{RESULTS_REPORT}"*)',
        whole_line=False,
    ),
    ProbeSite(
        "homebrew-formula",
        "Formula/ash.rb",
        SCAN_FS,
        f'if fs_status.success? && fs_help.include?("{SCAN_FS}")',
        whole_line=True,
    ),
    ProbeSite(
        "gate-regression-script",
        "tests/integration/codecommit_gate_regression/run_regression.sh",
        SCAN_FS,
        f'0:*"{SCAN_FS}"*)',
        whole_line=False,
    ),
]

SITE_CASES = [pytest.param(entry, id=entry.site) for entry in PROBE_SITES]

#: The probe files that keep the name in a constant, or write their ``case`` arm from
#: an entry, with the whole line that searches with it. The constant and the entry
#: are in ``PROBE_SITES``; the line that uses them is in this table.
USE_SITES = [
    UseSite(
        "cdk-gate-handler-search",
        "deploy/cdk/lib/ash-container-scripts.ts",
        "if status == 0 and SUBJECT_COMMAND in help_text:",
    ),
    UseSite(
        "terraform-gate-handler-search",
        "deploy/terraform/modules/codecommit-gate/files/ash_pr_gate.py",
        "if status == 0 and SUBJECT_COMMAND in help_text:",
    ),
    UseSite(
        "cdk-pipeline-case-pattern",
        "deploy/cdk/lib/ash-distributed-pipeline-stack.ts",
        '`  0:*"${command.name}"*)`,',
    ),
]

USE_SITE_CASES = [pytest.param(entry, id=entry.site) for entry in USE_SITES]

#: A probe's case arm, followed on its line by the arm's commands, which do not change
#: what the arm searches for.
THE_NAME_ALONE = f'0:*"{SCAN_FS}"*) spelling=current ;;'

#: Searches that hold the name but ask the help for other text in its place, or for
#: more text or a further condition with it, each by the entry whose search it
#: changes. A check of the bare name passes on every one, and a check of a part of
#: the search, such as ``*"scan fs"*``, passes on the ones that keep that part.
CHANGED_SEARCHES = {
    "arm-names-the-program": (
        "terraform-shard-buildspec",
        f'0:*"ash {SCAN_FS}"*) spelling=current ;;',
    ),
    "arm-names-the-usage-line": (
        "terraform-shard-buildspec",
        f'0:*"Usage: ash {SCAN_FS}"*) spelling=current ;;',
    ),
    "arm-names-the-placeholder": (
        "terraform-shard-buildspec",
        f'0:*"{SCAN_FS} [OPTIONS]"*) spelling=current ;;',
    ),
    "arm-needs-the-usage-line-too": (
        "terraform-shard-buildspec",
        f'0:*"Usage: ash"*"{SCAN_FS}"*) spelling=current ;;',
    ),
    "arm-needs-the-usage-label-too": (
        "terraform-shard-buildspec",
        f'0:*"Usage:"*"{SCAN_FS}"*) spelling=current ;;',
    ),
    "arm-needs-the-placeholder-too": (
        "terraform-shard-buildspec",
        f'0:*"{SCAN_FS}"*"[OPTIONS]"*) spelling=current ;;',
    ),
    "formula-needs-the-placeholder-too": (
        "homebrew-formula",
        (
            f'if fs_status.success? && fs_help.include?("{SCAN_FS}")'
            ' && fs_help.include?("[OPTIONS]")'
        ),
    ),
    "constant-adds-the-placeholder": (
        "terraform-gate-handler",
        f'SUBJECT_COMMAND = "{SCAN_FS}" + " [OPTIONS]"',
    ),
}

#: Search lines changed the same ways, each by the entry whose line it changes: the
#: gate handlers' condition and the line the pipeline stack writes its ``case`` arm
#: with. The two gate handlers share their line, so a change filed under one stands
#: for both.
CHANGED_SEARCH_LINES = {
    "condition-names-the-program": (
        "terraform-gate-handler-search",
        'if status == 0 and f"ash {SUBJECT_COMMAND}" in help_text:',
    ),
    "condition-formats-the-program-name": (
        "cdk-gate-handler-search",
        'if status == 0 and "ash %s" % SUBJECT_COMMAND in help_text:',
    ),
    "condition-needs-the-usage-line-too": (
        "terraform-gate-handler-search",
        'if status == 0 and SUBJECT_COMMAND in help_text and "Usage:" in help_text:',
    ),
    "condition-reads-the-first-line-only": (
        "terraform-gate-handler-search",
        "if status == 0 and SUBJECT_COMMAND in help_text.splitlines()[0]:",
    ),
    "pattern-names-the-program": (
        "cdk-pipeline-case-pattern",
        '`  0:*"ash ${command.name}"*)`,',
    ),
    "pattern-needs-the-placeholder-too": (
        "cdk-pipeline-case-pattern",
        '`  0:*"${command.name}"*"[OPTIONS]"*)`,',
    ),
}


def _site(site: str) -> ProbeSite:
    (found,) = [entry for entry in PROBE_SITES if entry.site == site]
    return found


def _holds_search(file_text: str, text: str, *, whole_line: bool) -> bool:
    """Whether *file_text* holds *text* as a line, or with whitespace on each side.

    A line is compared without the whitespace around it, and the start and the end
    of *file_text* count as whitespace.
    """
    if whole_line:
        return text in {line.strip() for line in file_text.splitlines()}
    return re.search(rf"(?<!\S){re.escape(text)}(?!\S)", file_text) is not None


def _not_searched_for(probe_text: str, entries: Iterable[ProbeSite]) -> list[str]:
    """The names among *entries* whose whole search is not in *probe_text*."""
    return [
        entry.name
        for entry in entries
        if not _holds_search(probe_text, entry.text, whole_line=entry.whole_line)
    ]


def _use_site(site: str) -> UseSite:
    (found,) = [entry for entry in USE_SITES if entry.site == site]
    return found


def _texts_missing_from(file_text: str, entries: Iterable[UseSite]) -> list[str]:
    """The search lines among *entries* that are not a line of *file_text*."""
    return [
        entry.text
        for entry in entries
        if not _holds_search(file_text, entry.text, whole_line=True)
    ]


@pytest.mark.parametrize("entry", SITE_CASES)
def test_each_probe_file_still_searches_the_help_for_its_name(entry):
    """The file holds the probe's whole search, not only the bare name."""
    probe_text = (REPO_ROOT / entry.path).read_text(encoding="utf-8")

    assert _not_searched_for(probe_text, [entry]) == [], (
        f"{entry.path} no longer holds {entry.text!r} whole, its search of the help "
        f"for {entry.name!r}"
    )


def test_the_table_names_exactly_the_names_the_help_tests_assert():
    """A name in ``PROBED`` or in the table alone is a failure."""
    tabled = {entry.name for entry in PROBE_SITES}
    probed = {name for _, name in PROBED}

    assert tabled == probed, (
        f"only in the table: {sorted(tabled - probed)}; "
        f"only in PROBED: {sorted(probed - tabled)}"
    )


def test_each_search_text_holds_the_name_it_is_filed_under():
    """The name of an entry is what its search text looks for."""
    strays = [entry.site for entry in PROBE_SITES if entry.name not in entry.text]

    assert strays == []


@pytest.mark.parametrize(
    ("site", "changed"), CHANGED_SEARCHES.values(), ids=list(CHANGED_SEARCHES)
)
def test_a_probe_whose_search_is_changed_is_not_searching_for_the_name(site, changed):
    """The check names the name as not searched for, though the search holds it."""
    entry = _site(site)

    # A check of the bare name would pass on this text.
    assert entry.name in changed
    assert _not_searched_for(changed, [entry]) == [entry.name]


def test_a_probe_that_searches_for_the_name_alone_is_searching_for_it():
    entry = _site("terraform-shard-buildspec")

    assert _not_searched_for(THE_NAME_ALONE, [entry]) == []


@pytest.mark.parametrize("entry", USE_SITE_CASES)
def test_each_search_line_is_still_in_its_probe_file(entry):
    """The line that searches with the constant or the entry is in the file."""
    file_text = (REPO_ROOT / entry.path).read_text(encoding="utf-8")

    assert _texts_missing_from(file_text, [entry]) == [], (
        f"{entry.path} no longer holds the line {entry.text!r}, the line that "
        "searches the help with the name it keeps"
    )


@pytest.mark.parametrize(
    ("site", "changed"), CHANGED_SEARCH_LINES.values(), ids=list(CHANGED_SEARCH_LINES)
)
def test_a_changed_search_line_is_not_the_search_line(site, changed):
    """A line changed to search for other or more text is not the entry's line."""
    entry = _use_site(site)

    # `PROBE_SITES` holds the constant and the entry, and this line leaves both as
    # they are, so only the line itself tells it from the real one.
    assert _texts_missing_from(changed, [entry]) == [entry.text]
