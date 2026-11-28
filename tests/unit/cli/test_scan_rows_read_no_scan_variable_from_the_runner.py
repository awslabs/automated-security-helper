"""Scan rows that read the runner's environment pass with a scan variable exported.

Every option of a scan can be set by an environment variable as well as on the command
line (``envvar=`` in cli/scan.py, and the FILE argument of ``ash scan workspace``), and a
runner that exports one changes what a scan run in-process does. With ASH_STAGED or
ASH_CHANGED_FILES_ONLY exported, ``ash scan fs --archive`` is refused beside the scope
the variable asks for, so each row that expects the archive to be scanned failed. With
ASH_SOURCE_DIR or ASH_WORKSPACE_CONFIG exported, ``ash scan fs`` and ``ash scan
workspace`` print the variable's deprecation line, so the rows that pin that a subject
prints none failed. With ASH_MODE exported as ``container``, a workspace scan that names
no mode refuses the changed-files scope, so the row that hands every spelling of it
that scope failed.

Each row here runs the rows it names in a child pytest with one such variable exported
and every other variable a scan reads taken out of the child's environment, under this
checkout's own ``pytest.ini`` and root directory, so no configuration above the
checkout is read. The control runs the same rows with none exported: a row the variable
turns red is green without it.

This module starts a child pytest, so it is an integration test.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import typer.main

from automated_security_helper.cli.main import app
from tests.utils.helpers import REPO_ROOT, checkout_env

pytestmark = pytest.mark.integration

_ARCHIVE_MODULE = "tests/unit/cli/test_scan_fs_archive_option.py"
#: The rows of ``ash scan fs --archive`` that expect the archive to be scanned.
_ARCHIVE_ROWS = tuple(
    f"{_ARCHIVE_MODULE}::{name}"
    for name in (
        "test_the_engine_is_handed_the_members_extracted_as_the_directory_to_scan",
        "test_the_scan_entry_point_is_handed_the_members_by_the_real_engine",
        "test_the_option_may_be_given_by_a_json_document",
        "test_a_directory_variable_in_the_environment_is_replaced",
        "test_the_results_default_to_the_working_directory_not_the_temporary_tree",
        "test_an_output_directory_that_was_named_is_kept",
        "test_the_temporary_tree_is_gone_after_a_scan",
    )
)
#: The row that pins that each subject's spelling prints no deprecation line.
_NOUN_ROWS = (
    (
        "tests/unit/cli/test_legacy_spellings_warn_once.py"
        "::test_the_noun_spelling_prints_no_deprecation_line"
    ),
)
_SCAN_GROUP_MODULE = "tests/unit/cli/test_scan_group.py"
#: The rows that run ``ash scan fs`` with no PATH and pin that it prints no deprecation
#: line.
_SCAN_GROUP_ROWS = tuple(
    f"{_SCAN_GROUP_MODULE}::{name}"
    for name in (
        "test_fs_prints_no_deprecation_line",
        "test_a_subject_may_follow_options",
        "test_root_options_given_before_scan_reach_fs",
    )
)
#: The row that hands every spelling of a workspace scan the changed-files scope, with
#: no mode named.
_WORKSPACE_ROWS = (
    (
        "tests/unit/cli/test_scan_workspace_subject.py"
        "::test_every_spelling_hands_the_scan_the_same_changed_files_scope"
    ),
)


def _scan_variables() -> set:
    """Every environment variable a parameter of a scan command binds: the root's, and
    those of ``ash scan fs``, ``ash scan workspace`` and the form with no subject."""
    root = typer.main.get_command(app)
    scan = root.commands["scan"]
    names = set()
    for command in (
        root,
        scan.commands["fs"],
        scan.commands["workspace"],
        scan.legacy_command(),
    ):
        for param in command.params:
            if isinstance(param.envvar, str):
                names.add(param.envvar)
            elif param.envvar:
                names.update(param.envvar)
    return names


def _run(rows, tmp_path: Path, exported: dict) -> subprocess.CompletedProcess:
    """*rows* in a child pytest of this checkout, with *exported* the only variables of
    a scan in its environment.

    What ties a child to this run goes too: pytest-xdist, pytest-cov and pytest keep
    per-run state in PYTEST_*, COV_CORE_* and COVERAGE_* variables, and tests/conftest.py
    its session directory in ASH_TEST_* ones (tests/unit/test_home_isolation.py)."""
    scan_variables = _scan_variables()
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("PYTEST_", "COV_CORE_", "COVERAGE_", "ASH_TEST_"))
        and key not in scan_variables
    }
    env.update(exported)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            *rows,
            # This checkout's own configuration and root, so nothing above it is read.
            "-c",
            str(REPO_ROOT / "pytest.ini"),
            "--rootdir",
            str(REPO_ROOT),
            # The repository's addopts run every CPU and write the JUnit report CI
            # publishes; neither belongs to a child run.
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:randomly",
            "-q",
            f"--basetemp={tmp_path / 'basetemp'}",
        ],
        cwd=REPO_ROOT,
        env=checkout_env(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
    )


def _assert_passed(result: subprocess.CompletedProcess) -> None:
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    assert " passed" in result.stdout, output[-4000:]


def test_the_variables_named_here_are_variables_a_scan_reads():
    assert {
        "ASH_CHANGED_FILES_ONLY",
        "ASH_STAGED",
        "ASH_SOURCE_DIR",
        "ASH_WORKSPACE_CONFIG",
        "ASH_MODE",
    } <= _scan_variables()


@pytest.mark.parametrize(
    ("variable", "rows"),
    [
        pytest.param(
            "ASH_CHANGED_FILES_ONLY", _ARCHIVE_ROWS, id="ASH_CHANGED_FILES_ONLY"
        ),
        pytest.param("ASH_STAGED", _ARCHIVE_ROWS, id="ASH_STAGED"),
        pytest.param(
            "ASH_SOURCE_DIR", _NOUN_ROWS + _SCAN_GROUP_ROWS, id="ASH_SOURCE_DIR"
        ),
        pytest.param("ASH_WORKSPACE_CONFIG", _NOUN_ROWS, id="ASH_WORKSPACE_CONFIG"),
        pytest.param("ASH_MODE", _WORKSPACE_ROWS, id="ASH_MODE"),
    ],
)
def test_the_rows_pass_with_a_scan_variable_exported(variable, rows, tmp_path):
    value = {
        "ASH_CHANGED_FILES_ONLY": "true",
        "ASH_STAGED": "true",
        "ASH_SOURCE_DIR": str(tmp_path),
        "ASH_WORKSPACE_CONFIG": str(tmp_path / "ash-workspace.yaml"),
        # A workspace scan refuses the changed-files scope in container mode, before
        # anything is built.
        "ASH_MODE": "container",
    }[variable]

    _assert_passed(_run(rows, tmp_path, {variable: value}))


@pytest.mark.parametrize(
    "rows",
    [
        pytest.param(_ARCHIVE_ROWS, id="archive-rows"),
        pytest.param(_NOUN_ROWS, id="noun-rows"),
        pytest.param(_SCAN_GROUP_ROWS, id="scan-group-rows"),
        pytest.param(_WORKSPACE_ROWS, id="workspace-rows"),
    ],
)
def test_the_rows_pass_with_no_scan_variable_exported(rows, tmp_path):
    """The control: with no variable of a scan exported the rows pass, so a row above
    that fails fails on its variable."""
    _assert_passed(_run(rows, tmp_path, {}))
