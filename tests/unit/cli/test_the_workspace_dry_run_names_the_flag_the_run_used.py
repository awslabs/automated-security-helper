# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A workspace dry run refuses a selection naming the flag the real run names.

``ash scan workspace <file> --dry-run`` makes the real run's selection pre-check
before it prints the plan, so a selection the run refuses is refused here too, with
the run's code and text. The settings it checked were built without the selection's
origin, so the check took the CLI's default and named ``--scanners`` whichever flag
the command line used: ``--only-scanners bandit --exclude-scanners bandit`` was
refused as "Every scanner named by --scanners is also named by --exclude-scanners",
where the real run names ``--only-scanners``.

Each cell runs the dry run, then the same command without ``--dry-run``, and reads
the flag each refusal names, alone and beside the operator's ``default_scanners``.
The real run refuses before any project starts, so no scanner runs. The controls are
``--scanners``, ``ASH_SCANNERS`` (which the CLI reads as that option) and
``--scanners`` beside ``--add-scanners``, whose wording the dry run already shares
with the run.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Tuple

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.models.workspace import WorkspaceExitCode

pytestmark = pytest.mark.unit

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: A scanner the operator's default_scanners names, beside the ones the cells name.
DEFAULT_SCANNER = "detect-secrets"


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    for name in (
        "ASH_SOURCE_DIR",
        "ASH_OUTPUT_DIR",
        "ASH_CONFIG",
        "ASH_WORKSPACE",
        "ASH_SCANNERS",
        "ASH_EXCLUDED_SCANNERS",
        "ASH_OUTER_SELECTION_FLAG",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)


def _words(output: str) -> str:
    """The output as plain words: color codes removed, whitespace collapsed."""
    return " ".join(_ANSI.sub("", output).split())


def _workspace(tmp_path) -> str:
    root = tmp_path / "ws"
    (root / "api").mkdir(parents=True)
    definition = root / "dev.code-workspace"
    definition.write_text(json.dumps({"folders": [{"path": "api"}]}), encoding="utf-8")
    return str(definition)


def _operator_config(tmp_path) -> str:
    """The operator's config, outside the workspace root, naming one scanner."""
    path = tmp_path / "operator" / "ash.yaml"
    path.parent.mkdir()
    path.write_text(
        f"project_name: t\ndefault_scanners:\n  only: [{DEFAULT_SCANNER}]\n",
        encoding="utf-8",
    )
    return str(path)


#: Each cell: the command line it adds, the environment it sets, and the flag both
#: refusals name. The exclusions empty the selection, which both runs refuse.
CELLS: Dict[str, Tuple[List[str], Dict[str, str], str]] = {
    "only-scanners": (
        ["--only-scanners", "bandit", "--exclude-scanners", "bandit"],
        {},
        "--only-scanners",
    ),
    "add-scanners": (
        ["--add-scanners", "bandit", "--exclude-scanners", "bandit"],
        {},
        "--add-scanners",
    ),
    "control-scanners": (
        ["--scanners", "bandit", "--exclude-scanners", "bandit"],
        {},
        "--scanners",
    ),
    "control-ASH_SCANNERS": (
        ["--exclude-scanners", "bandit"],
        {"ASH_SCANNERS": "bandit"},
        "--scanners",
    ),
    "control-scanners-beside-add-scanners": (
        [
            "--scanners",
            "bandit",
            "--add-scanners",
            "checkov",
            "--exclude-scanners",
            "bandit",
            "--exclude-scanners",
            "checkov",
        ],
        {},
        "--scanners",
    ),
}

#: The same, beside the operator's default_scanners.only, which the additive flags
#: join and --only-scanners replaces.
CELLS_WITH_THE_DEFAULT: Dict[str, Tuple[List[str], Dict[str, str], str]] = {
    "only-scanners": (
        ["--only-scanners", "bandit", "--exclude-scanners", "bandit"],
        {},
        "--only-scanners",
    ),
    "add-scanners": (
        [
            "--add-scanners",
            "bandit",
            "--exclude-scanners",
            "bandit",
            "--exclude-scanners",
            DEFAULT_SCANNER,
        ],
        {},
        "--add-scanners and default_scanners in the ASH config",
    ),
    "control-scanners": (
        [
            "--scanners",
            "bandit",
            "--exclude-scanners",
            "bandit",
            "--exclude-scanners",
            DEFAULT_SCANNER,
        ],
        {},
        "--scanners and default_scanners in the ASH config",
    ),
}


def _run(workspace: str, args: List[str], *, dry_run: bool):
    return CliRunner().invoke(
        app,
        [
            "scan",
            "workspace",
            workspace,
            "--no-progress",
            "--output-dir",
            "out",
            *(["--dry-run"] if dry_run else []),
            *args,
        ],
    )


def _assert_both_refusals_name(workspace: str, args: List[str], allowlist: str):
    sentence = f"Every scanner named by {allowlist} is also named by --exclude-scanners"
    dry = _run(workspace, args, dry_run=True)
    real = _run(workspace, args, dry_run=False)

    assert real.exit_code == WorkspaceExitCode.USAGE_ERROR, real.output
    assert sentence in _words(real.output), real.output
    assert dry.exit_code == WorkspaceExitCode.USAGE_ERROR, dry.output
    assert sentence in _words(dry.output), dry.output


@pytest.mark.parametrize("cell", sorted(CELLS))
def test_the_dry_run_refusal_names_the_flag_the_run_names(tmp_path, monkeypatch, cell):
    args, environment, allowlist = CELLS[cell]
    for name, value in environment.items():
        monkeypatch.setenv(name, value)

    _assert_both_refusals_name(_workspace(tmp_path), args, allowlist)


@pytest.mark.parametrize("cell", sorted(CELLS_WITH_THE_DEFAULT))
def test_the_dry_run_refusal_beside_the_operators_default_names_the_flag_the_run_names(
    tmp_path, cell
):
    args, _environment, allowlist = CELLS_WITH_THE_DEFAULT[cell]
    config = _operator_config(tmp_path)

    _assert_both_refusals_name(
        _workspace(tmp_path), [*args, "--config", config], allowlist
    )


def test_a_dry_run_selection_naming_no_scanner_names_the_flag_it_used(tmp_path):
    """The other selection refusal, a name no scanner has, ends the same way."""
    workspace = _workspace(tmp_path)
    args = ["--only-scanners", "no-such-scanner"]

    dry = _run(workspace, args, dry_run=True)
    real = _run(workspace, args, dry_run=False)

    sentence = "drop --only-scanners to run them all."
    assert real.exit_code == WorkspaceExitCode.USAGE_ERROR, real.output
    assert sentence in _words(real.output), real.output
    assert dry.exit_code == WorkspaceExitCode.USAGE_ERROR, dry.output
    assert sentence in _words(dry.output), dry.output
