# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A workspace scan given a shard is refused in every mode, before anything starts.

``ash scan workspace`` takes no shard option: the workspace subject leaves out the
directory options (``cli.scan_group.DIRECTORY_OPTIONS``), because a workspace scans
every project whole and the merged report counts a finding once per shard that saw it.
The command line refuses the combination in its own words
(``cli.scan._validate_shard_options``). A library caller that gives ``run_ash_scan``
a workspace plan and a shard reached each mode's own handling of it, and the three
differed:

* local mode refused it in ``build_project_scan_settings``, after the logger had made
  the output directory and opened ``ash.log`` there;
* container mode read that refusal as a selection it could not resolve on the host,
  and ended with exit 4 and a message about ``default_scanners``;
* Nix mode handed both options to the scan inside the shell, whose ``scan workspace``
  command does not take them, after the shell had been entered.

``run_ash_scan`` refuses the combination once, before any mode starts, in the words
``build_project_scan_settings`` always used. Each cell reads how the call ended and
that nothing began: no container was run, no shell entered, no project scanned, and
no output directory made.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Dict, List

import pytest
import typer.main

from automated_security_helper.cli.main import app
from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.interactions import run_ash_nix as nix
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process
from tests.unit.test_committed_output_refused_at_entry_points import (
    _execute_with_a_fake_orchestrator,
    _workspace_plan,
)

pytestmark = pytest.mark.unit

#: What the refusal says, as ``build_project_scan_settings`` always said it.
REFUSAL = (
    "Sharding is not supported in workspace mode, and workspace mode "
    "cannot silently ignore it: every shard would scan every project in "
    "full and the merged report would count each finding once per shard. "
    "Scan the workspace whole, or scan one project per job with "
    "source_dir and shard that."
)

MODES = [
    pytest.param(RunMode.local, id="local"),
    pytest.param(RunMode.container, id="container"),
    pytest.param(RunMode.nix, id="nix"),
]

#: A shard as a library caller can give one: a pair, or a half the scan phase would
#: refuse on its own for a directory scan.
SHARDS = [
    pytest.param({"shard_index": 0, "shard_count": 2}, id="a-pair"),
    pytest.param({"shard_index": 1}, id="an-index-alone"),
    pytest.param({"shard_count": 3}, id="a-count-alone"),
]


@pytest.fixture
def started(monkeypatch) -> Dict[str, list]:
    """What would start a scan, each replaced by a recorder that starts nothing: the
    container runtime's one call, the Nix shell's one call, and a workspace's projects."""
    containers: List[List[str]] = []
    shells: List[List[str]] = []

    def refuse(cmd_list, check=True, debug=False, shell=False, env=None):
        raise AssertionError(f"a real runner command was attempted: {cmd_list}")

    def run_container(cmd, debug=False, env=None):
        containers.append(list(cmd))
        return create_completed_process(args=list(cmd), returncode=0, stderr="")

    def enter_shell(cmd, env):
        shells.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(rac, "run_cmd_direct", refuse)
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: "/nonexistent/ash-test/docker"
    )
    monkeypatch.setattr(rac, "_execute_container", run_container)
    monkeypatch.setattr(nix, "_enter_shell", enter_shell)
    monkeypatch.setattr(
        nix,
        "find_executable",
        lambda name: "/nonexistent/ash-test/nix" if name == "nix" else None,
    )
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", lambda runner: [])
    monkeypatch.setattr(ras, "sweep_env_dirs", lambda *_args, **_kwargs: [])
    for name in (
        "CI",
        "IsCI",
        "ISCI",
        "CODEBUILD_BUILD_ID",
        "ASH_IMAGE_NAME",
        "ASH_CONFIG",
        "ASH_SCANNERS",
        "ASH_IN_CONTAINER",
        nix.ASH_IN_NIX_ENV_VAR,
        nix.ASH_NIX_FLAKE_REF_ENV_VAR,
    ):
        monkeypatch.delenv(name, raising=False)
    projects = _execute_with_a_fake_orchestrator(monkeypatch)
    return {"container": containers, "nix": shells, "projects": projects}


def _ended(source: Path, output: Path, mode: RunMode, **shards):
    """How ``run_ash_scan`` ended for a workspace plan under *mode*: what it raised or
    exited with, or None when it returned."""
    try:
        ras.run_ash_scan(
            source_dir=source,
            output_dir=output,
            mode=mode,
            workspace_plan=_workspace_plan(source),
            build=False,
            progress=False,
            show_summary=False,
            **shards,
        )
    except (RuntimeError, SystemExit) as ended:
        return ended
    return None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("shards", SHARDS)
def test_a_workspace_scan_given_a_shard_is_refused_before_anything_starts(
    tmp_path, started, mode, shards
):
    output = tmp_path / "out"

    ended = _ended(tmp_path / "ws", output, mode, **shards)

    assert type(ended) is RuntimeError, repr(ended)
    assert str(ended) == REFUSAL
    assert started == {"container": [], "nix": [], "projects": []}
    assert not output.exists(), "the refused scan made the output directory"


def test_a_workspace_scan_given_no_shard_is_not_refused(tmp_path, started):
    """Control: the refusal is the shard's, not the workspace's. The same scan with
    none runs its project."""
    ended = _ended(tmp_path / "ws", tmp_path / "out", RunMode.local)

    assert not isinstance(ended, RuntimeError), repr(ended)
    assert len(started["projects"]) == 1


def test_a_directory_scan_in_container_mode_still_forwards_its_shard(tmp_path, started):
    """Control: a directory scan has shards to hand over, and the container is given
    the pair."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")

    try:
        ras.run_ash_scan(
            source_dir=source,
            output_dir=tmp_path / "out",
            mode=RunMode.container,
            build=False,
            progress=False,
            shard_index=1,
            shard_count=3,
        )
    except SystemExit:
        # The runtime was replaced and wrote no results; what was handed over is
        # what is read.
        pass

    [run] = started["container"]
    assert run[run.index("--shard-index") + 1] == "1"
    assert run[run.index("--shard-count") + 1] == "3"


@pytest.mark.parametrize(
    ("option", "value"),
    [
        pytest.param("--shard-index", "0", id="shard-index"),
        pytest.param("--shard-count", "2", id="shard-count"),
    ],
)
def test_the_scan_workspace_command_takes_neither_shard_option(option, value):
    """The premise of the refusal: the subject a container or a Nix shell runs for a
    workspace scan does not know the options, so handing them over could only end
    in a usage error inside."""
    subject = typer.main.get_command(app).commands["scan"].commands["workspace"]

    with pytest.raises(Exception, match=f"No such option: {option}"):
        subject.make_context(
            "workspace",
            ["dev.code-workspace", option, value],
            resilient_parsing=False,
        )
