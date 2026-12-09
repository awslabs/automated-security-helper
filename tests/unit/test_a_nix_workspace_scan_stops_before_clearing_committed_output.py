# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A Nix workspace scan stops before the host clears an output file git tracks.

Nix mode clears the output directory on the host before the shell starts, as
container mode does, and for a workspace it clears in full whether or not
``--use-existing`` is given, since a workspace scan reads no saved results: the
working directories ``analysis/``, ``scanners/`` and ``converted/`` and every file
of a previous run. The check made before that clear covered a workspace's root as a
workspace scan run on the host writes it (the unified results, ``reports/``, the
spool and the log files), so a committed file under ``scanners/`` there passed the
check and the clear deleted it. Container mode checks every results path at the
root for a workspace, and refused the same layout with exit 3.

Each red cell commits a file under the output root's ``scanners/``, runs a Nix
workspace scan with the shell replaced, and checks that it exits 3, names the file,
starts no shell and leaves the output as it was. The controls: the same layout in
container mode, which refuses already; a local workspace scan, which writes nothing
under ``scanners/`` at the root and runs; and a Nix workspace scan whose output holds
nothing git tracks, which still starts the shell.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

import pytest

from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions import run_ash_scan as run_ash_scan_module
from automated_security_helper.interactions.run_ash_scan import run_ash_scan
from automated_security_helper.utils.subprocess_utils import create_completed_process
from tests.unit.test_committed_output_refused_at_entry_points import (
    _execute_with_a_fake_orchestrator,
    _repo,
    _workspace_plan,
)
from tests.unit.test_committed_results_paths_are_never_deleted import (
    _confined,
    _results_json,
    _snapshot,
)

pytestmark = pytest.mark.integration

#: Committed under the workspace output root, where Nix mode's clear removes it.
COMMITTED_FILE = "scanners/bandit/notes.txt"
COMMITTED = {COMMITTED_FILE: "committed notes\n"}


def _layout(tmp_path: Path, monkeypatch, committed=COMMITTED) -> Tuple[Path, Path]:
    source, output = _repo(tmp_path, monkeypatch, committed=committed)
    _confined(tmp_path, source, output)
    return source, output


def _stand_ins(monkeypatch) -> List[str]:
    """The Nix shell and the container, each recorded when started; neither runs."""
    started: List[str] = []

    def _nix(**_kwargs):
        started.append("nix")
        return create_completed_process(args=["nix"], returncode=0)

    def _container(**_kwargs):
        started.append("container")
        return create_completed_process(args=["container"], returncode=0)

    monkeypatch.setattr(run_ash_scan_module, "run_ash_nix", _nix)
    monkeypatch.setattr(run_ash_scan_module, "nix_preflight", lambda: None)
    monkeypatch.setattr(run_ash_scan_module, "run_ash_container", _container)
    monkeypatch.setattr(
        run_ash_scan_module, "sweep_leftovers_before_run", lambda _r: []
    )
    monkeypatch.setattr(
        run_ash_scan_module, "sweep_env_dirs", lambda *_args, **_kwargs: []
    )
    return started


def _saved_results(output: Path, existing: bool) -> dict:
    """``--use-existing`` reads the output directory's own results file, which the
    CLI requires to be there; it is written here and not committed."""
    if not existing:
        return {}
    results = output / "ash_aggregated_results.json"
    results.write_text(_results_json("earlier-run"), encoding="utf-8")
    return {"existing_results": str(results)}


def _scan(source: Path, output: Path, mode: RunMode, **extra):
    """The workspace scan's exit code; None when it returned."""
    try:
        run_ash_scan(
            source_dir=source,
            output_dir=output,
            workspace_plan=_workspace_plan(source),
            mode=mode,
            progress=False,
            show_summary=False,
            **extra,
        )
    except SystemExit as exited:
        return exited.code
    return None


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "use-existing"])
def test_a_nix_workspace_scan_stops_before_the_host_clears_a_committed_scanners_file(
    tmp_path, monkeypatch, capsys, existing
):
    source, output = _layout(tmp_path, monkeypatch)
    extra = _saved_results(output, existing)
    before = _snapshot(output)
    started = _stand_ins(monkeypatch)

    code = _scan(source, output, RunMode.nix, **extra)

    assert _snapshot(output) == before, "the committed file was removed"
    assert started == [], "the Nix shell was started"
    assert code == 3
    assert COMMITTED_FILE in capsys.readouterr().out.replace("\n", "")


def test_a_container_workspace_scan_stops_before_the_same_clear(
    tmp_path, monkeypatch, capsys
):
    """Control: container mode checks every results path at the root already."""
    source, output = _layout(tmp_path, monkeypatch)
    before = _snapshot(output)
    started = _stand_ins(monkeypatch)

    code = _scan(source, output, RunMode.container)

    assert _snapshot(output) == before, "the committed file was removed"
    assert started == [], "the container was started"
    assert code == 3
    assert COMMITTED_FILE in capsys.readouterr().out.replace("\n", "")


def test_a_local_workspace_scan_is_not_stopped_by_the_committed_file(
    tmp_path, monkeypatch
):
    """Control: at the root a local workspace scan writes the unified results and
    reports/ only, so the committed file neither stops it nor is touched."""
    source, output = _layout(tmp_path, monkeypatch)
    executed = _execute_with_a_fake_orchestrator(monkeypatch)

    _scan(source, output, RunMode.local)

    assert len(executed) == 1
    assert (output / COMMITTED_FILE).read_text(encoding="utf-8") == "committed notes\n"


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "use-existing"])
def test_a_nix_workspace_scan_whose_output_holds_nothing_committed_starts_the_shell(
    tmp_path, monkeypatch, existing
):
    """Control: the same output, its scanners/ file a previous run's and not in
    git, is cleared and the shell starts."""
    source, output = _layout(tmp_path, monkeypatch, committed={})
    (output / COMMITTED_FILE).parent.mkdir(parents=True)
    (output / COMMITTED_FILE).write_text("a previous run's notes\n", encoding="utf-8")
    extra = _saved_results(output, existing)
    started = _stand_ins(monkeypatch)

    _scan(source, output, RunMode.nix, **extra)

    assert started == ["nix"]
