# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A container or Nix scan names the selection flag the host was given.

A scan's SKIPPED rows read ``not named by <flag>`` and its selection refusals name
the same flag: ``--only-scanners`` or ``--add-scanners`` when the run was given one,
``--scanners`` for the deprecated flag and for ``ASH_SCANNERS``, which the CLI reads
as that option (tests/unit/cli/test_selection_reasons_name_the_flag_the_run_used.py).
Container and Nix mode run the scan inside a container or a Nix shell, and that scan
names the flag it was handed, which is not always the one the host was given:

* container mode, when the operator's ``default_scanners`` selects nothing, hands
  every name over as ``--scanners``, the one spelling every image reads, so a scan
  given ``--only-scanners`` or ``--add-scanners`` named ``--scanners``;
* Nix mode hands ``--scanners`` over as ``--add-scanners``, so that the shell, which
  shares the host's stderr, prints no second deprecation line, and a scan given
  ``--scanners`` or ``ASH_SCANNERS`` named ``--add-scanners``.

Neither changes what is selected, and neither changes here: what changes is what the
scan inside names. Each cell runs the host's CLI with the runtime
replaced (the container runtime's one call and the shell's one call are recorded),
then replays the scan inside in this process: the CLI's own chain in local mode,
given the selection lists the host handed over and the ``ASH_*`` variables it set,
with only ``ScanPhase._execute_phase`` replaced, reading the origin it is called
with. The origin decides the SKIPPED reason and both refusals (a selection that
names no scanner, one its exclusions empty), so each cell reads the flag that origin
names and the refusal sentence it ends with.

The local cells are the table both outer modes are held to, and the controls are the
cells whose wording is right already: the legacy spellings in container mode, every
cell beside an operator's ``default_scanners`` in container mode (where the
spellings are handed over as they were given), and ``--only-scanners`` and
``--add-scanners`` in Nix mode. Every cell also pins the selection handed over, which
stays as it is.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest
import typer
from typer.testing import CliRunner

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.cli.main import app
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core import scanner_selection
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ExecutionPhase, RunMode
from automated_security_helper.core.exceptions import ScannerSelectionError
from automated_security_helper.core.phases.scan_phase import ScanPhase
from automated_security_helper.core.scanner_selection import (
    refuse_selection_matching_no_scanner,
    selection_names,
)
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.interactions import run_ash_nix as nix
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process
from tests.unit.cli.test_selection_reasons_name_the_flag_the_run_used import (
    _PhaseSpy,
    _skipped_reason,
)

pytestmark = pytest.mark.unit

#: The variable the host sets for the scan inside, naming the flag it was given.
OUTER_SELECTION_FLAG = "ASH_OUTER_SELECTION_FLAG"

#: The hidden option a container scan is handed beside the operator's selection.
MARKER = "--require-scanner-selection"

#: The inclusion flags a scan inside can be handed.
SELECTION_FLAGS = ("--scanners", "--only-scanners", "--add-scanners")

#: The variables that say a scan runs for a host: the image sets the first for every
#: scan it runs (its Dockerfile's ENV), and the Nix launcher sets the second for the
#: scan inside its shell. A scan reads ``ASH_OUTER_SELECTION_FLAG`` only when one is
#: set, so each replay below sets the one its host sets.
IN_CONTAINER = "ASH_IN_CONTAINER"
INSIDE: Dict[str, Tuple[str, str]] = {
    "a-container": (IN_CONTAINER, "YES"),
    "a-nix-shell": (nix.ASH_IN_NIX_ENV_VAR, "1"),
}

#: What the host sets for the scan inside to run at all, which a replay in this
#: process cannot take and no selection reads. ``ASH_IN_NIX`` is not here: the scan
#: inside reads the flag only beside it, so the shell's replay takes it.
_PLUMBING = frozenset(
    {
        "ASH_ACTUAL_SOURCE_DIR",
        "ASH_ACTUAL_OUTPUT_DIR",
        "ASH_ALLOW_IN_TREE_TOOLS",
        "ASH_DEBUG",
        "ASH_NIX_OUTER_PYTHONPATH",
        "ASH_OFFLINE",
        "ASH_OUTER_RUN_ID",
        "ASH_SCAN_SOURCE",
    }
)

#: Each host spelling: the command line it adds and the environment it sets.
SPELLINGS: Dict[str, Tuple[List[str], Dict[str, str]]] = {
    "scanners": (["--scanners", "checkov"], {}),
    "ASH_SCANNERS": ([], {"ASH_SCANNERS": "checkov"}),
    "only-scanners": (["--only-scanners", "checkov"], {}),
    "add-scanners": (["--add-scanners", "checkov"], {}),
    "scanners-beside-add-scanners": (
        ["--scanners", "checkov", "--add-scanners", "detect-secrets"],
        {},
    ),
}

_AND_THE_DEFAULT = " and default_scanners in the ASH config"

#: The flag a local scan names, by spelling and by whether the operator's
#: default_scanners.only is set. The additive spellings join that default, so the
#: row names both; --only-scanners replaces it.
LOCAL: Dict[Tuple[str, bool], str] = {
    ("scanners", False): "--scanners",
    ("ASH_SCANNERS", False): "--scanners",
    ("only-scanners", False): "--only-scanners",
    ("add-scanners", False): "--add-scanners",
    ("scanners-beside-add-scanners", False): "--scanners",
    ("scanners", True): "--scanners" + _AND_THE_DEFAULT,
    ("ASH_SCANNERS", True): "--scanners" + _AND_THE_DEFAULT,
    ("only-scanners", True): "--only-scanners",
    ("add-scanners", True): "--add-scanners" + _AND_THE_DEFAULT,
    ("scanners-beside-add-scanners", True): "--scanners" + _AND_THE_DEFAULT,
}

#: The selection the container is handed. With no default_scanners every name goes
#: over as --scanners, which an image of any revision reads; beside the operator's
#: default_scanners the spellings go over as given, with the marker.
CONTAINER_SELECTION: Dict[Tuple[str, bool], List[Tuple[str, str]]] = {
    ("scanners", False): [("--scanners", "checkov")],
    ("ASH_SCANNERS", False): [("--scanners", "checkov")],
    ("only-scanners", False): [("--scanners", "checkov")],
    ("add-scanners", False): [("--scanners", "checkov")],
    ("scanners-beside-add-scanners", False): [
        ("--scanners", "checkov"),
        ("--scanners", "detect-secrets"),
    ],
    ("scanners", True): [("--scanners", "checkov")],
    ("ASH_SCANNERS", True): [("--scanners", "checkov")],
    ("only-scanners", True): [("--only-scanners", "checkov")],
    ("add-scanners", True): [("--add-scanners", "checkov")],
    ("scanners-beside-add-scanners", True): [
        ("--scanners", "checkov"),
        ("--add-scanners", "detect-secrets"),
    ],
}

#: The selection the Nix shell is handed: the legacy names as --add-scanners, which
#: the scan CLI reads as it reads --scanners and does not deprecate.
NIX_SELECTION: Dict[str, List[Tuple[str, str]]] = {
    "scanners": [("--add-scanners", "checkov")],
    "ASH_SCANNERS": [("--add-scanners", "checkov")],
    "only-scanners": [("--only-scanners", "checkov")],
    "add-scanners": [("--add-scanners", "checkov")],
    "scanners-beside-add-scanners": [
        ("--add-scanners", "checkov"),
        ("--add-scanners", "detect-secrets"),
    ],
}

CELLS = [
    pytest.param(
        spelling,
        default,
        id=f"{spelling}-{'beside' if default else 'without'}-the-operators-default",
    )
    for default in (False, True)
    for spelling in SPELLINGS
]


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    for name in (
        "ASH_CONFIG",
        "ASH_SCANNERS",
        OUTER_SELECTION_FLAG,
        *(name for name, _value in INSIDE.values()),
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_real_runner(monkeypatch):
    def refuse(cmd_list, check=True, debug=False, shell=False, env=None):
        raise AssertionError(f"a real runner command was attempted: {cmd_list}")

    monkeypatch.setattr(rac, "run_cmd_direct", refuse)


@pytest.fixture
def container_runs(monkeypatch) -> List[List[str]]:
    """Each command the container runtime would have run; no container starts."""
    runs: List[List[str]] = []
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: "/nonexistent/ash-test/docker"
    )

    def fake_execute(cmd, debug=False, env=None):
        runs.append(list(cmd))
        return create_completed_process(args=list(cmd), returncode=0, stderr="")

    monkeypatch.setattr(rac, "_execute_container", fake_execute)
    for name in ("CI", "IsCI", "ISCI", "CODEBUILD_BUILD_ID", "ASH_IMAGE_NAME"):
        monkeypatch.delenv(name, raising=False)
    return runs


@pytest.fixture
def shell(monkeypatch) -> List[Tuple[List[str], Dict[str, str]]]:
    """Each command and environment the Nix shell would have been entered with."""
    entered: List[Tuple[List[str], Dict[str, str]]] = []

    def enter(cmd, env):
        entered.append((list(cmd), dict(env)))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(nix, "_enter_shell", enter)
    monkeypatch.setattr(
        nix,
        "find_executable",
        lambda name: "/nonexistent/ash-test/nix" if name == "nix" else None,
    )
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", lambda runner: [])
    monkeypatch.setattr(ras, "sweep_env_dirs", lambda *_args, **_kwargs: [])
    for name in (nix.ASH_IN_NIX_ENV_VAR, nix.ASH_NIX_FLAKE_REF_ENV_VAR):
        monkeypatch.delenv(name, raising=False)
    return entered


def _operator_config(tmp_path: Path) -> str:
    """The operator's config, outside the scanned tree, selecting one scanner."""
    path = tmp_path.parent / f"{tmp_path.name}-operator" / "ash.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        "project_name: t\ndefault_scanners:\n  only: [bandit]\n", encoding="utf-8"
    )
    return str(path)


def _invoke(monkeypatch, spelling: str, mode: str, config: Optional[str], *extra):
    """The host's ``ash scan fs src`` with *spelling*, in *mode*."""
    args, environment = SPELLINGS[spelling]
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    return CliRunner().invoke(
        app,
        [
            "scan",
            "fs",
            "src",
            "--mode",
            mode,
            *extra,
            "--no-progress",
            "--output-dir",
            "out",
            "--phases",
            "scan",
            *(["--config", config] if config else []),
            *args,
        ],
    )


@dataclass(frozen=True)
class _Crossed:
    """What reaches the scan inside: its command line, the ``ASH_*`` variables the
    host set for it, and the ones of this process it does not get."""

    argv: List[str]
    environment: Dict[str, str]
    removed: Tuple[str, ...] = ()

    def values(self, flag: str) -> List[str]:
        return [self.argv[i + 1] for i, arg in enumerate(self.argv[:-1]) if arg == flag]

    def selection(self) -> List[Tuple[str, str]]:
        """The inclusion flags handed over, in order, each with its value."""
        return [
            (arg, self.argv[i + 1])
            for i, arg in enumerate(self.argv[:-1])
            if arg in SELECTION_FLAGS
        ]


def _crossed_into_the_container(run: List[str]) -> _Crossed:
    """The ash command line after the image, and each ``-e NAME=VALUE`` before it."""
    start = next(
        i for i in range(len(run) - 1) if run[i] == "ash" and run[i + 1] == "scan"
    )
    environment: Dict[str, str] = {}
    for i in range(start - 1):
        if run[i] != "-e" or "=" not in run[i + 1]:
            continue
        name, _, value = run[i + 1].partition("=")
        if name.startswith("ASH_") and name not in _PLUMBING:
            environment[name] = value
    # Not handed by an option: the image sets it for every scan it runs.
    environment[IN_CONTAINER] = "YES"
    return _Crossed(argv=run[start + 1 :], environment=environment)


def _crossed_into_the_shell(cmd: List[str], env: Dict[str, str]) -> _Crossed:
    """The inner command line after this ASH's entry point, and the ``ASH_*``
    variables the shell's environment sets or leaves out against this process's."""
    start = cmd.index("--command") + 1 + len(nix._this_ash())
    environment = {
        name: value
        for name, value in env.items()
        if name.startswith("ASH_")
        and name not in _PLUMBING
        and os.environ.get(name) != value
    }
    removed = tuple(
        name for name in os.environ if name.startswith("ASH_") and name not in env
    )
    return _Crossed(argv=list(cmd[start:]), environment=environment, removed=removed)


def _phase_calls(
    root: Path,
    monkeypatch,
    environment: Dict[str, str],
    removed: Tuple[str, ...],
    config: Optional[str],
    **lists,
) -> List[dict]:
    """What the scan phase is called with when the CLI's chain runs *lists* in local
    mode under *environment*, with only ``ScanPhase._execute_phase`` replaced."""
    from automated_security_helper.cli.scan import run_ash_scan_cli_command

    source = root / "inner-src"
    source.mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    ctx = MagicMock()
    ctx.resilient_parsing = False
    ctx.invoked_subcommand = None
    ctx.args = []
    spy = _PhaseSpy()
    with monkeypatch.context() as inside:
        # Neither scan inside reads it: the container is not handed it, and the
        # shell's environment drops it (run_ash_nix.INNER_SCAN_OPTION_VARIABLES).
        inside.delenv("ASH_SCANNERS", raising=False)
        for name in removed:
            inside.delenv(name, raising=False)
        for name, value in environment.items():
            inside.setenv(name, value)
        with patch.object(ScanPhase, "_execute_phase", spy.as_method()):
            try:
                run_ash_scan_cli_command(
                    ctx,
                    source_dir=str(source),
                    output_dir=str(root / "inner-out"),
                    phases=[ExecutionPhase.SCAN],
                    progress=False,
                    show_summary=False,
                    quiet=True,
                    config=config,
                    **lists,
                )
            except (typer.Exit, SystemExit):
                # The phase it was handed was replaced, so the scanners it selected
                # never ran; the exit code is not what is read.
                pass
    return spy.calls


def _replayed_origins(
    root: Path, monkeypatch, crossed: _Crossed, config: Optional[str]
) -> List[Optional[str]]:
    """The origin the scan inside hands its scan phase, from what reached it.

    *config* is the host's path of the operator's config, which the container is
    handed under another path and the shell under the same one. The marker the host
    adds beside a forwarded selection is a check the scan inside makes of the same
    default_scanners; it decides no wording, so it is not replayed.
    """
    calls = _phase_calls(
        root,
        monkeypatch,
        crossed.environment,
        crossed.removed,
        config,
        scanners=crossed.values("--scanners"),
        only_scanners=crossed.values("--only-scanners") or None,
        add_scanners=crossed.values("--add-scanners"),
        exclude_scanners=crossed.values("--exclude-scanners"),
    )
    return [call.get("selection_origin") for call in calls]


def _assert_names(origins: List[Optional[str]], allowlist: str, output: str = ""):
    """One scan phase ran, and its origin names *allowlist* in the SKIPPED reason
    and in the refusal of a selection that names no scanner."""
    assert len(origins) == 1, (origins, output)
    [origin] = origins
    assert selection_names(origin).allowlist == allowlist, origin
    with pytest.raises(ScannerSelectionError) as refused:
        refuse_selection_matching_no_scanner(["no-such-scanner"], ["checkov"], origin)
    assert f"drop {allowlist} to run them all." in str(refused.value), str(
        refused.value
    )


def _crossed(mode, container_runs, shell, monkeypatch, spelling, config) -> _Crossed:
    """What the host hands the scan inside for *spelling* in *mode*."""
    if mode == "container":
        result = _invoke(monkeypatch, spelling, "container", config, "--no-build")
        assert len(container_runs) == 1, result.output
        return _crossed_into_the_container(container_runs[0])
    result = _invoke(monkeypatch, spelling, "nix", config)
    assert len(shell) == 1, result.output
    return _crossed_into_the_shell(*shell[0])


# ---------------------------------------------------------------------------
# Local mode: the table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("spelling", "default"), CELLS)
def test_a_local_scan_names_the_flag_it_was_given(
    tmp_path, monkeypatch, spelling, default
):
    """Control: the flag each spelling is named by when the scan runs on the host,
    which the two outer modes are held to below."""
    config = _operator_config(tmp_path) if default else None
    spy = _PhaseSpy()

    with patch.object(ScanPhase, "_execute_phase", spy.as_method()):
        result = _invoke(monkeypatch, spelling, "local", config)

    origins = [call.get("selection_origin") for call in spy.calls]
    _assert_names(origins, LOCAL[(spelling, default)], result.output)


# ---------------------------------------------------------------------------
# Container mode
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("spelling", "default"), CELLS)
def test_a_container_scan_names_the_flag_the_host_was_given(
    container_runs, tmp_path, monkeypatch, spelling, default
):
    config = _operator_config(tmp_path) if default else None

    crossed = _crossed("container", container_runs, None, monkeypatch, spelling, config)

    assert crossed.selection() == CONTAINER_SELECTION[(spelling, default)]
    assert (MARKER in crossed.argv) is default
    origins = _replayed_origins(tmp_path / "inside", monkeypatch, crossed, config)
    _assert_names(origins, LOCAL[(spelling, default)])


def test_a_library_selection_naming_both_lists_is_settled_on_the_host(
    container_runs, tmp_path, monkeypatch
):
    """ScanOptions promises a library caller that only_scanners wins beside scanners.
    With no default_scanners the host settles that before anything crosses: the
    container is handed the only_scanners names alone, so the scan inside does not
    refuse the pair, and it names --only-scanners, as a local scan does."""
    try:
        ras.run_ash_scan(
            source_dir=str(tmp_path / "src"),
            output_dir=str(tmp_path / "out"),
            mode=RunMode.container,
            build=False,
            progress=False,
            phases=[ExecutionPhase.SCAN],
            only_scanners=["checkov"],
            scanners=["detect-secrets"],
        )
    except (typer.Exit, SystemExit):
        # The runtime was replaced and wrote no results; what was handed over is
        # what is read.
        pass

    assert len(container_runs) == 1
    crossed = _crossed_into_the_container(container_runs[0])
    assert crossed.selection() == [("--scanners", "checkov")]
    assert MARKER not in crossed.argv
    origins = _replayed_origins(tmp_path / "inside", monkeypatch, crossed, None)
    _assert_names(origins, "--only-scanners")


def _no_orchestrator(**kwargs):
    raise AssertionError("a refused selection must not start a project")


def test_a_container_workspace_scan_names_the_flag_the_host_was_given(
    container_runs, tmp_path, monkeypatch
):
    """The workspace scan inside builds its settings from the options it is given
    (build_project_scan_settings), as the host's own workspace run does, and refuses
    a selection that names no scanner before any project starts."""
    from automated_security_helper.workspace.execution import execute_workspace
    from automated_security_helper.workspace.resolver import resolve_workspace

    root = tmp_path / "ws"
    (root / "api").mkdir(parents=True)
    definition = root / "dev.code-workspace"
    definition.write_text(json.dumps({"folders": [{"path": "api"}]}), encoding="utf-8")

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "workspace",
            str(definition),
            "--mode",
            "container",
            "--no-build",
            "--no-progress",
            "--output-dir",
            str(tmp_path / "out"),
            "--only-scanners",
            "no-such-scanner",
        ],
    )

    assert len(container_runs) == 1, result.output
    crossed = _crossed_into_the_container(container_runs[0])
    assert crossed.argv[:2] == ["scan", "workspace"], crossed.argv
    assert crossed.selection() == [("--scanners", "no-such-scanner")]
    inner_output = tmp_path / "inner-out"
    inner_output.mkdir()
    with monkeypatch.context() as inside:
        for name, value in crossed.environment.items():
            inside.setenv(name, value)
        settings = ras.build_project_scan_settings(
            ras.ScanOptions(
                source_dir=root,
                output_dir=inner_output,
                scanners=crossed.values("--scanners"),
            )
        )
        with pytest.raises(ScannerSelectionError) as refused:
            execute_workspace(
                resolve_workspace(definition),
                settings,
                orchestrator_factory=_no_orchestrator,
            )

    assert "drop --only-scanners to run them all." in str(refused.value), str(
        refused.value
    )


# ---------------------------------------------------------------------------
# Nix mode
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("spelling", "default"), CELLS)
def test_a_nix_scan_names_the_flag_the_host_was_given(
    shell, tmp_path, monkeypatch, spelling, default
):
    config = _operator_config(tmp_path) if default else None

    crossed = _crossed("nix", None, shell, monkeypatch, spelling, config)

    assert crossed.selection() == NIX_SELECTION[spelling]
    # The shell shares this filesystem, so the scan inside reads the operator's file.
    assert [Path(named).resolve() for named in crossed.values("--config")] == (
        [Path(config).resolve()] if config else []
    )
    origins = _replayed_origins(tmp_path / "inside", monkeypatch, crossed, config)
    _assert_names(origins, LOCAL[(spelling, default)])


def test_a_flag_left_in_the_hosts_environment_does_not_reach_the_shell(
    shell, tmp_path, monkeypatch
):
    """The shell starts from this process's environment. With --add-scanners alone
    the scan inside reads the flag it was given and is handed nothing more, and a
    value of the variable set before this run does not rename it."""
    monkeypatch.setenv(OUTER_SELECTION_FLAG, "--scanners")

    crossed = _crossed("nix", None, shell, monkeypatch, "add-scanners", None)

    assert crossed.selection() == NIX_SELECTION["add-scanners"]
    origins = _replayed_origins(tmp_path / "inside", monkeypatch, crossed, None)
    _assert_names(origins, "--add-scanners")


# ---------------------------------------------------------------------------
# The SKIPPED row a real scan phase writes inside
# ---------------------------------------------------------------------------


def _context(root: Path) -> PluginContext:
    source = root / "source"
    source.mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = root / "output"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


@pytest.mark.parametrize(
    ("mode", "spelling", "reason"),
    [
        pytest.param(
            "container",
            "only-scanners",
            "not named by --only-scanners",
            id="container-only-scanners",
        ),
        pytest.param(
            "container",
            "add-scanners",
            "not named by --add-scanners",
            id="container-add-scanners",
        ),
        pytest.param("nix", "scanners", "not named by --scanners", id="nix-scanners"),
    ],
)
def test_the_skipped_row_inside_names_the_flag_the_host_was_given(
    container_runs, shell, tmp_path, monkeypatch, mode, spelling, reason
):
    """The origin the scan inside hands its scan phase, then the row a real scan
    phase writes with it for a scanner the selection leaves out."""
    crossed = _crossed(mode, container_runs, shell, monkeypatch, spelling, None)
    [origin] = _replayed_origins(tmp_path / "inside", monkeypatch, crossed, None)

    assert _skipped_reason(_context(tmp_path / "row"), origin) == reason


# ---------------------------------------------------------------------------
# The scan inside reads the flag it is handed for its wording only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lists", "handed", "origin"),
    [
        pytest.param(
            {"scanners": ["checkov"]},
            "--only-scanners",
            "cli-only",
            id="folded-names-given-as-only-scanners",
        ),
        pytest.param(
            {"scanners": ["checkov"]},
            "--add-scanners",
            "cli-add",
            id="folded-names-given-as-add-scanners",
        ),
        pytest.param(
            {"add_scanners": ["checkov"]},
            "--scanners",
            "cli",
            id="added-names-given-as-scanners",
        ),
        pytest.param(
            {"scanners": ["checkov"]}, None, "cli", id="control-nothing-handed"
        ),
        pytest.param(
            {"only_scanners": ["checkov"]},
            "--add-scanners",
            "cli-only",
            id="control-only-scanners-keeps-its-name",
        ),
        pytest.param(
            {"scanners": ["checkov"]},
            "--sideways",
            "cli",
            id="control-a-value-that-names-no-flag",
        ),
        pytest.param({}, "--only-scanners", "cli", id="control-no-inclusion-flag"),
    ],
)
@pytest.mark.parametrize("inside", sorted(INSIDE))
def test_the_scan_inside_names_the_flag_it_is_handed(
    tmp_path, monkeypatch, inside, lists, handed, origin
):
    """Inside a container and inside a Nix shell, the two places a host starts a scan
    and hands it the flag."""
    name, value = INSIDE[inside]
    monkeypatch.setenv(name, value)
    if handed is not None:
        monkeypatch.setenv(OUTER_SELECTION_FLAG, handed)
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", **lists
    )

    assert ras._selection_origin(opts) == origin


def test_an_mcp_selection_keeps_its_own_names_whatever_is_handed(tmp_path, monkeypatch):
    """Control: the MCP workspace tool's origin names its own parameters."""
    monkeypatch.setenv(OUTER_SELECTION_FLAG, "--only-scanners")
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        scanners=["checkov"],
        selection_origin="mcp",
    )

    assert ras._selection_origin(opts) == "mcp"


@pytest.mark.parametrize("handed", list(SELECTION_FLAGS))
def test_the_flag_handed_over_changes_no_scanner_the_scan_selects(
    tmp_path, monkeypatch, handed
):
    """Control: beside the operator's default_scanners, --add-scanners checkov selects
    the same scanners whatever flag is handed over; only the wording may differ."""
    config = _operator_config(tmp_path)
    lists = {"add_scanners": ["checkov"], "exclude_scanners": []}

    inside = {IN_CONTAINER: "YES"}
    plain = _phase_calls(tmp_path / "plain", monkeypatch, inside, (), config, **lists)
    named = _phase_calls(
        tmp_path / "named",
        monkeypatch,
        {**inside, OUTER_SELECTION_FLAG: handed},
        (),
        config,
        **lists,
    )

    assert len(plain) == 1 and len(named) == 1, (plain, named)
    for key in ("enabled_scanners", "excluded_scanners"):
        assert named[0].get(key) == plain[0].get(key), key


# ---------------------------------------------------------------------------
# A scan no host started reads no flag from its environment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lists", "handed", "origin"),
    [
        pytest.param(
            {"scanners": ["checkov"]},
            "--only-scanners",
            "cli",
            id="folded-names-beside-a-left-over-only-scanners",
        ),
        pytest.param(
            {"scanners": ["checkov"]},
            "--add-scanners",
            "cli",
            id="folded-names-beside-a-left-over-add-scanners",
        ),
        pytest.param(
            {"add_scanners": ["checkov"]},
            "--scanners",
            "cli-add",
            id="added-names-beside-a-left-over-scanners",
        ),
    ],
)
@pytest.mark.parametrize(
    "markers",
    [
        pytest.param({}, id="no-marker"),
        pytest.param({IN_CONTAINER: "NO"}, id="a-container-marker-that-says-no"),
        pytest.param({nix.ASH_IN_NIX_ENV_VAR: "0"}, id="a-nix-marker-that-says-no"),
        pytest.param({IN_CONTAINER: ""}, id="an-empty-container-marker"),
    ],
)
def test_a_scan_no_host_started_ignores_a_flag_left_in_its_environment(
    tmp_path, monkeypatch, markers, lists, handed, origin
):
    """The variable is the host's note to the scan it starts. An operator's shell or a
    CI job can hold one (an export, a value copied from a log), and a scan that no
    host started names the flag it was given, as it did before the variable existed."""
    for name, value in markers.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv(OUTER_SELECTION_FLAG, handed)
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", **lists
    )

    assert ras._selection_origin(opts) == origin


@pytest.mark.parametrize(
    ("spelling", "left_over", "named"),
    [
        pytest.param(
            "add-scanners",
            "--scanners",
            "--add-scanners",
            id="add-scanners-beside-a-left-over-scanners",
        ),
        pytest.param(
            "scanners",
            "--add-scanners",
            "--scanners",
            id="scanners-beside-a-left-over-add-scanners",
        ),
        pytest.param(
            "scanners",
            "--only-scanners",
            "--scanners",
            id="scanners-beside-a-left-over-only-scanners",
        ),
    ],
)
def test_a_local_scan_names_its_own_flag_whatever_the_operators_shell_exports(
    tmp_path, monkeypatch, spelling, left_over, named
):
    """The whole local command, ``ash scan fs src`` with an inclusion flag, under an
    exported ``ASH_OUTER_SELECTION_FLAG`` naming another one: the SKIPPED reason and
    both refusals the scan phase is handed name the flag the operator typed."""
    monkeypatch.setenv(OUTER_SELECTION_FLAG, left_over)
    spy = _PhaseSpy()

    with patch.object(ScanPhase, "_execute_phase", spy.as_method()):
        result = _invoke(monkeypatch, spelling, "local", None)

    origins = [call.get("selection_origin") for call in spy.calls]
    _assert_names(origins, named, result.output)


@pytest.mark.parametrize("inside", sorted(INSIDE))
@pytest.mark.parametrize("spelling", ["yes", "True", "1"])
def test_a_marker_is_read_as_the_rest_of_ash_reads_it(
    tmp_path, monkeypatch, inside, spelling
):
    """Control: ``yes``, ``true`` and ``1`` in any case say a host started the scan, as
    they do wherever else ASH reads these two variables."""
    monkeypatch.setenv(INSIDE[inside][0], spelling)
    monkeypatch.setenv(OUTER_SELECTION_FLAG, "--only-scanners")
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        scanners=["checkov"],
    )

    assert ras._selection_origin(opts) == "cli-only"


def test_the_host_scan_markers_are_the_ones_the_image_and_the_nix_launcher_set():
    """The selection reads the markers by name and cannot import the Nix runner, which
    imports it; this keeps the two spellings one."""
    assert scanner_selection.HOST_SCAN_MARKERS == (IN_CONTAINER, nix.ASH_IN_NIX_ENV_VAR)
