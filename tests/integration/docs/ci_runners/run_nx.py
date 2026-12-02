# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Running Nx on the workspace the Nx page describes, and judging what its cache did.

The page says that ``ash scan``, run as a cacheable Nx target with the inputs and
outputs it declares, gives a result that can be trusted when Nx serves it from its
cache: a hit restores the output directory of the earlier run, a change to a scanned
file or to a project's ``.ash.yaml`` makes the entry miss, a failed scan is never
cached, and ``nx affected`` runs only the projects a change reaches. This leg runs the
page's own configuration, every ``config kind=nx`` block of the page saved at its
``save-as`` path in a new git workspace (workspace_plan), through the steps STEPS
names, and judges what Nx printed and what the steps left behind against each claim.

A run that only checked for success would pass a cache that hid a change, so the judge
(nx_problems) reads every task's announcement (cache_state), every step's exit code,
ASH's verdict line, the output directories the steps left, and the page's own files.
The control (STALE_CACHE) plants the defect, a cache whose inputs leave the sources
out, to show that the judge reports it.

The steps, each one launch of ``nx`` with its own log, ANSI codes removed before they
are read. P1 and P2 are the projects of the first two ``project.json`` blocks:

1. ``run-many``: every project runs, ``Cache: 0/N hit``, and every output directory
   exists with ``reports/ash.sarif``.
2. The same: every project is a hit, ``Cache: N/N hit``.
3. Every project's ``.ash/ash_output`` removed, the same: all hits, and every output
   directory is back with the files the first run wrote.
4. A line the secrets scanner reports added to P1's module, the same: P1 runs, the
   others are hits, nx exits 1, ASH's verdict line appears once, and ``Failed tasks:``
   lists P1 only.
5. The same again: P1 runs again, since a failed scan is never cached.
6. P1's module restored byte for byte: every project is a hit again.
7. A valid ``.ash.yaml`` added to P1: only P1 runs, and it passes. The file removed:
   every project is a hit again.
8. A commit on a branch off ``main`` that changes P2's module, ``nx affected``: only P2
   runs, and P1 does not appear.
9. Nothing of the run is left running (leftover_processes).

The ASH that runs is the wheel under test, installed into a virtual environment the
harness builds (build_ash_environment); nothing else on Nx's PATH provides ``ash``. Nx
starts in an environment built from nothing (nx_launch_env): no daemon, no cloud, no
terminal interface, a new empty HOME for every step, and no credential of the test
process. Nx keeps its cache under HOME by default, so a HOME of every step's own would
leave every step a miss; the one directory the steps of a run share is therefore Nx's
cache directory, which NX_CACHE_DIRECTORY names, outside the workspace and outside
every HOME, and new and empty when the first step starts. A launch starts no
container, so none is swept.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from . import fixture, provenance, reports, verdict
from .env import (
    SYSTEM_PATH,
    LaunchTimedOut,
    fresh_home,
    launch,
    launch_env,
    run_in_new_session,
)

NX_TOOL = "tools.nx"
MANIFEST_KEYS = (NX_TOOL,)
#: The kind of the page's blocks, which is also the leg's name and its runner.
KIND = "nx"
#: The target nx.json's targetDefaults define and each project opts into.
TARGET = "ash-scan"
NX_CONFIG = "nx.json"
PROJECT_FILE = "project.json"
#: What the leg adds to each project: one clean module, and, for step 7, a config.
MODULE = "module.py"
MODULE_SOURCE = "def add(a, b):\n    return a + b\n"
ASH_CONFIG = ".ash.yaml"
ASH_CONFIG_TEXT = "project_name: api-docs-fixture\n"
#: What step 8 appends to the second project's module, and the branch it commits on.
CHANGE_SOURCE = "\n\ndef subtract(a, b):\n    return a - b\n"
CHANGE_BRANCH = "change-the-second-project"
GITIGNORE = ".nx/\nnode_modules\n"
#: Where ASH keeps its output in each project, and the report the page names.
OUTPUT_DIRECTORY = PurePosixPath(".ash") / "ash_output"
SARIF = "reports/ash.sarif"
#: The file of the docs fixture whose assignment of a string is the planted finding.
SAMPLE_APP = (
    fixture.REPO_ROOT
    / "tests"
    / "test_data"
    / "docs_fixtures"
    / "sample-project"
    / "app.py"
)

#: The only two command lines nx is started with (nx_argv).
RUN_MANY = ("run-many", "-t", TARGET, "--output-style=static")
AFFECTED_COMMAND = (
    "affected",
    "-t",
    TARGET,
    "--base=main",
    "--head=HEAD",
    "--output-style=static",
)
COMMANDS = (RUN_MANY, AFFECTED_COMMAND)

FIRST_RUN = "1-first-run"
SECOND_RUN = "2-second-run"
RESTORE = "3-restore-outputs"
SECRET_ADDED = "4-secret-added"
SECRET_KEPT = "5-secret-kept"
SECRET_REMOVED = "6-secret-removed"
CONFIG_ADDED = "7-config-added"
CONFIG_REMOVED = "7-config-removed"
AFFECTED = "8-affected"
STEPS = (
    FIRST_RUN,
    SECOND_RUN,
    RESTORE,
    SECRET_ADDED,
    SECRET_KEPT,
    SECRET_REMOVED,
    CONFIG_ADDED,
    CONFIG_REMOVED,
    AFFECTED,
)
#: The control plants the stale cache with the first step and the one after it.
STALE_CACHE = "stale-cache"
CONTROL_STEPS = (FIRST_RUN, SECRET_ADDED)
#: The inputs the control gives the target: the sources are left out.
STALE_INPUTS = [{"runtime": "ash --version"}]
#: The words of every problem that reports a task served from the cache that had to run.
STALE_HIT = "served from the cache although"
DAY_MOVED = "UNMEASURED: the UTC day changed during the run; run it again"

#: Files the launches write under the run's output directory.
OBSERVATIONS = "nx-observations.json"
COMBINED_LOG = "nx.log"
VENV_LOG = "ash-environment-venv.log"
INSTALL_LOG = "ash-environment-install.log"
PROVENANCE_LOG = "ash-environment-provenance.log"

#: What Nx and the tools it starts are told, on top of the base environment.
#: ASH_SCANNERS restricts a scan to the one scanner that needs no tool download.
NX_ENVIRONMENT = {
    "NX_DAEMON": "false",
    "NX_NO_CLOUD": "true",
    "NX_TUI": "false",
    "CI": "true",
    "ASH_SCANNERS": "detect-secrets",
    "npm_config_update_notifier": "false",
    "npm_config_userconfig": os.devnull,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}
#: What the installs of the ASH environment are told, so pip never asks or checks.
PIP_ENVIRONMENT = {"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"}
#: A variable name of this shape is never passed on.
_CREDENTIAL = re.compile(
    r"TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH|_KEY$",
    re.IGNORECASE,
)


class WorkspaceError(ValueError):
    """The page's nx blocks cannot be made into the workspace the steps need."""


class NxSetupError(RuntimeError):
    """The ASH environment could not be built, or its build ran out of time."""


def tool_root(bin_dir: Path) -> Path:
    """Where install_tools.py puts the Nx tool: its own directory under ``bin_dir``."""
    return Path(bin_dir) / NX_TOOL.split(".", 1)[1]


def tool_node_modules(bin_dir: Path) -> Path:
    """The ``node_modules`` of the Nx tool, which each workspace is linked to."""
    return tool_root(bin_dir) / "node_modules"


# ---------------------------------------------------------------------------
# The environment, the command lines and the launch
# ---------------------------------------------------------------------------


def credential_shaped(name: str) -> bool:
    """Whether an environment variable's name is that of a credential."""
    return bool(_CREDENTIAL.search(name))


def nx_launch_env(
    *,
    home: Path,
    cache_dir: Path,
    runner_bin: Path,
    node_dir: Path,
    ash_bin: Path,
    tool_cache: Path,
    outer: Mapping[str, str],
) -> dict[str, str]:
    """The whole environment the Nx process starts in.

    It is env.launch_env's base (a new, empty HOME, LANG, the session's one ASH tool
    download cache) with NX_ENVIRONMENT on top, NX_CACHE_DIRECTORY set to
    ``cache_dir``, and a PATH of its own: the ASH environment's ``bin``, the directory
    of the node that runs Nx, and the system PATH, in that order, so the one ``ash``
    it finds is the ASH under test. ``runner_bin`` is the directory of the Nx tool's
    program, which nx is started by and which is not on that PATH.

    ``cache_dir`` is where Nx keeps its local cache. Nx would keep it under HOME,
    which is new for every launch, and no step could then read what another step
    cached; so every step of a run is given the one same directory (run_steps makes
    it), and a path that is not absolute is refused. Nothing is taken from ``outer``,
    and a variable whose name is that of a credential is refused, whatever put it
    there.
    """
    if not Path(cache_dir).is_absolute():
        raise ValueError(
            f"the cache directory {cache_dir} is not an absolute path; every step of "
            "a run must name the one same directory"
        )
    env = launch_env(
        KIND, home=home, runner_bin=runner_bin, tool_cache=tool_cache, outer=outer
    )
    env["PATH"] = os.pathsep.join([str(ash_bin), str(node_dir), SYSTEM_PATH])
    env.update(NX_ENVIRONMENT)
    env["NX_CACHE_DIRECTORY"] = str(cache_dir)
    leaked = sorted(name for name in env if credential_shaped(name))
    if leaked:
        raise ValueError(
            f"the environment nx starts in holds {', '.join(leaked)}; no credential "
            "is passed to it"
        )
    return env


def nx_argv(*, program: Path, args: Sequence[str]) -> list[str]:
    """``[program, *args]`` for one of the two command lines the steps run, no other."""
    words = tuple(args)
    if words not in COMMANDS:
        allowed = " or ".join(" ".join(each) for each in COMMANDS)
        raise ValueError(f"nx is started with {allowed}, not {' '.join(words)!r}")
    return [str(program), *words]


def node_dir(outer: Mapping[str, str], *, poisoned: Path | None = None) -> Path:
    """The directory of the ``node`` the outer PATH finds first.

    A directory that holds an ``ash`` is refused, since the PATH nx starts with would
    then hold a second ``ash``: the checkout's editable one, or the poisoned one the
    session puts first on its own PATH, which ``poisoned`` names when it is given.
    """
    found = shutil.which("node", path=outer.get("PATH", ""))
    if not found:
        raise ValueError("no node is on the outer PATH, and nx runs on node")
    directory = Path(found).parent
    if poisoned is not None and directory.resolve() == Path(poisoned).resolve():
        raise ValueError(
            f"the node the outer PATH finds is in {directory}, the directory of the "
            "poisoned ash; nx would find that ash first"
        )
    if (directory / "ash").exists():
        raise ValueError(
            f"{directory}, where the outer PATH finds node, also holds an ash; nx "
            "would find a second ash there, and the ash under test must be the only one"
        )
    return directory


def run_nx(
    argv: list[str],
    *,
    runner_bin: Path,
    node_dir: Path,
    ash_bin: Path,
    cwd: Path,
    home: Path,
    cache_dir: Path,
    tool_cache: Path,
    outer: Mapping[str, str],
    log: Path,
    run: Callable[..., subprocess.CompletedProcess] = run_in_new_session,
    timeout: float | None = None,
) -> int:
    """Start nx through env -i and return its exit code.

    ``home`` is new and empty for this launch alone; ``cache_dir`` is the directory
    every launch of the run shares (nx_launch_env). nx starts no container, so the
    launch removes none. Everything it started, a node process or ``ash``, is stopped
    when it ends (env.run_in_new_session).
    """
    env = nx_launch_env(
        home=home,
        cache_dir=cache_dir,
        runner_bin=runner_bin,
        node_dir=node_dir,
        ash_bin=ash_bin,
        tool_cache=tool_cache,
        outer=outer,
    )
    return launch(
        env,
        argv,
        cwd=cwd,
        log=log,
        run=run,
        timeout=timeout,
        remove_containers=False,
    )


# ---------------------------------------------------------------------------
# What a step's output says about the cache
# ---------------------------------------------------------------------------

#: A task's line: some marks in front (the check or cross of the summary, the ``>`` of
#: the static style's header), ``nx run`` and the task id, then whatever Nx adds.
_TASK_LINE = re.compile(r"^\s*[^\w\s]+\s+nx run\s+(?P<task>[^\s\[]+)(?P<rest>.*)$")
_NOTE = re.compile(r"\[(?P<note>[^\]]*)\]")
_SUMMARY = re.compile(
    r"read the output from the cache instead of running the command for "
    r"(\d+) out of (\d+) tasks?"
)
_CACHE_LINE = re.compile(r"\bCache:\s+(\d+)/(\d+)\s+hit\b")
_FAILED_HEADER = re.compile(r"^\s*Failed tasks:\s*$")
_FAILED_ITEM = re.compile(r"^\s*-\s+(\S+)\s*$")


@dataclass(frozen=True)
class CacheState:
    """What one step's output says about each task and about the cache."""

    #: Task ids announced with ``[local cache]``: served from the cache.
    hits: tuple[str, ...] = ()
    #: Task ids announced with no note: Nx ran the command.
    ran: tuple[str, ...] = ()
    #: The numbers of ``Nx read the output from the cache ... for N out of M tasks``.
    summary_hit: tuple[int, int] | None = None
    #: The numbers of the ``Cache: N/M hit`` line.
    cache_line: tuple[int, int] | None = None
    #: Task ids listed under ``Failed tasks:``.
    failed: tuple[str, ...] = ()
    #: (task id, note) of each task announced with a note the judge does not know.
    other: tuple[tuple[str, str], ...] = ()


def _is_hit(note: str) -> bool:
    return note in ("local cache", "remote cache") or note.startswith(
        "existing outputs match the cache"
    )


def _add(items: list, value: Any) -> None:
    if value not in items:
        items.append(value)


def cache_state(text: str) -> CacheState:
    """One step's output, read: which tasks hit the cache, which ran, and the totals.

    ANSI codes and carriage returns are taken out first. A task is announced by a
    line ``<mark> nx run <task>``, with ``[local cache]`` after it for a hit; the
    static output style announces each task in a ``>`` line and again in the summary,
    so a task may be announced twice, and is counted once. A task announced both ways
    is in ``hits`` and in ``ran``, which the judge reports.
    """
    hits: list[str] = []
    ran: list[str] = []
    failed: list[str] = []
    other: list[tuple[str, str]] = []
    summary = cache_line = None
    in_failed = False
    for line in verdict.log_texts(text):
        if in_failed:
            item = _FAILED_ITEM.match(line)
            if item:
                _add(failed, item[1])
                continue
            if not line.strip():
                continue
            in_failed = False
        if _FAILED_HEADER.match(line):
            in_failed = True
            continue
        task = _TASK_LINE.match(line)
        if task:
            found = _NOTE.search(task["rest"])
            if found is None:
                _add(ran, task["task"])
            elif _is_hit(found["note"]):
                _add(hits, task["task"])
            else:
                _add(other, (task["task"], found["note"]))
            continue
        counted = _SUMMARY.search(line)
        if counted:
            summary = (int(counted[1]), int(counted[2]))
            continue
        counted = _CACHE_LINE.search(line)
        if counted:
            cache_line = (int(counted[1]), int(counted[2]))
    return CacheState(
        hits=tuple(hits),
        ran=tuple(ran),
        summary_hit=summary,
        cache_line=cache_line,
        failed=tuple(failed),
        other=tuple(other),
    )


# ---------------------------------------------------------------------------
# The workspace
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NxProject:
    """One project the page saves: its name and its directory in the workspace."""

    name: str
    directory: str

    @property
    def module(self) -> str:
        return f"{self.directory}/{MODULE}"

    @property
    def config(self) -> str:
        return f"{self.directory}/{ASH_CONFIG}"

    @property
    def output(self) -> str:
        return f"{self.directory}/{OUTPUT_DIRECTORY.as_posix()}"

    @property
    def task(self) -> str:
        return f"{self.name}:{TARGET}"


@dataclass(frozen=True)
class WorkspacePlan:
    """The files of the workspace, in the order the page saves them and then the leg."""

    #: Relative path -> text, the page's files first, in page order.
    files: Mapping[str, str]
    #: The paths the page saves.
    saved: tuple[str, ...]
    projects: tuple[NxProject, ...]


def _saved_path(path: str) -> str:
    relative = PurePosixPath(path)
    parts = relative.parts
    if (
        not path
        or not parts
        or "\\" in path
        or relative.is_absolute()
        or ".." in parts
        or relative.as_posix() != path
        or parts[0] in (".git", ".nx", "node_modules")
    ):
        raise WorkspaceError(
            f"save-as={path!r} is not a plain relative path inside the workspace, "
            "outside .git, .nx and node_modules"
        )
    return path


def _json(path: str, text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError as error:
        raise WorkspaceError(f"{path} is not JSON: {error}") from error


def _project(path: str, text: str) -> NxProject:
    document = _json(path, text)
    name = document.get("name") if isinstance(document, dict) else None
    if not isinstance(name, str) or not name.strip():
        raise WorkspaceError(f"{path} has no project name")
    directory = PurePosixPath(path).parent.as_posix()
    if directory == ".":
        raise WorkspaceError(
            f"{path} is at the workspace root; each project needs a directory of "
            "its own"
        )
    targets = document.get("targets")
    if not isinstance(targets, dict) or TARGET not in targets:
        raise WorkspaceError(f"{path} does not opt into the {TARGET} target")
    return NxProject(name=name, directory=directory)


def workspace_plan(
    blocks: Iterable[tuple[str, str]], *, replace: Mapping[str, str] | None = None
) -> WorkspacePlan:
    """The workspace of the page's blocks, each ``(save_as, text)``, in page order.

    The text of a block is written as it stands. ``replace`` gives another text for a
    path the page saves, which is how the control changes nx.json. The leg adds a
    ``.gitignore`` and one clean ``module.py`` in each project's directory, and
    nothing else. Raises WorkspaceError for a path that is not a plain relative path,
    one saved twice, an nx.json that defines no target, a project that is not in a
    directory of its own or does not opt into the target, a project name used twice,
    fewer than two projects, and a page file the leg would write over.
    """
    files: dict[str, str] = {}
    for save_as, text in blocks:
        path = _saved_path(save_as)
        if path in files:
            raise WorkspaceError(f"two blocks of the page save {path}")
        files[path] = text
    for path, text in (replace or {}).items():
        if path not in files:
            raise WorkspaceError(f"{path} is replaced, and the page does not save it")
        files[path] = text
    saved = tuple(files)
    if NX_CONFIG not in files:
        raise WorkspaceError(
            f"the page saves no {NX_CONFIG}, which Nx reads at the workspace root"
        )
    config = _json(NX_CONFIG, files[NX_CONFIG])
    defaults = config.get("targetDefaults") if isinstance(config, dict) else None
    if not isinstance(defaults, dict) or not isinstance(defaults.get(TARGET), dict):
        raise WorkspaceError(
            f"{NX_CONFIG} defines no targetDefaults[{TARGET!r}], the target the "
            "steps run"
        )
    projects = [
        _project(path, files[path])
        for path in saved
        if PurePosixPath(path).name == PROJECT_FILE
    ]
    names = [project.name for project in projects]
    if len(set(names)) != len(names):
        raise WorkspaceError(f"two projects of the page are named alike: {names}")
    if len(projects) < 2:
        raise WorkspaceError(
            f"the page saves {len(projects)} {PROJECT_FILE} blocks; the steps change "
            "one project and leave another as it is, so they need two"
        )
    additions = {".gitignore": GITIGNORE}
    additions.update({project.module: MODULE_SOURCE for project in projects})
    for path, text in additions.items():
        if path in files:
            raise WorkspaceError(f"the page saves {path}, which the leg writes itself")
        files[path] = text
    return WorkspacePlan(files=files, saved=saved, projects=tuple(projects))


def stale_cache_config(text: str) -> str:
    """The page's nx.json with the target's inputs reduced to ``ash --version``.

    That leaves the sources out of the hash, so a result Nx cached for them is served
    after they change. It is the defect the control plants. Raises ValueError for a
    text with no such target or inputs to reduce.
    """
    document = json.loads(text)
    defaults = document.get("targetDefaults") if isinstance(document, dict) else None
    target = defaults.get(TARGET) if isinstance(defaults, dict) else None
    if not isinstance(target, dict) or "inputs" not in target:
        raise ValueError(
            f"{NX_CONFIG} has no targetDefaults[{TARGET!r}] with inputs to reduce"
        )
    target["inputs"] = [dict(each) for each in STALE_INPUTS]
    return json.dumps(document, indent=2) + "\n"


def fixture_secret_line(source: Path = SAMPLE_APP) -> str:
    """The line of the docs fixture's ``app.py`` that assigns the string the secrets
    scanner reports, so step 4 plants what the other legs' fixture plants."""
    for line in Path(source).read_text(encoding="utf-8").splitlines():
        if re.fullmatch(r'[A-Z][A-Z0-9_]* = ".*"', line):
            return line
    raise ValueError(f"{source} has no line that assigns a string to a constant")


@dataclass(frozen=True)
class NxRun:
    """What a prepared run of the Nx leg holds beyond a Prepared's own fields."""

    plan: WorkspacePlan
    #: The workspace root, the working tree of the fixture.
    root: Path
    #: The Nx tool's directory, for the check that nothing of it is left running.
    tool_root: Path
    #: The virtual environment ``ash`` runs from.
    venv: Path
    install_log: Path
    provenance_log: Path
    steps: tuple[str, ...] = STEPS
    #: STALE_CACHE for the control, None for a run of the page.
    control: str | None = None

    @property
    def ash_bin(self) -> Path:
        return self.venv / "bin"


# ---------------------------------------------------------------------------
# The ASH under test
# ---------------------------------------------------------------------------


def base_python() -> Path:
    """The interpreter the ASH environment is made from: the one running the tests,
    which the checkout's own requires-python already admits."""
    return Path(sys.executable)


def build_ash_environment(
    *,
    python: Path,
    venv: Path,
    requirement: str,
    work: Path,
    out: Path,
    tool_cache: Path,
    outer: Mapping[str, str],
    timeout: float | None = None,
    run: Callable[..., subprocess.CompletedProcess] = run_in_new_session,
    record: Callable[[str, list[str]], None] | None = None,
) -> tuple[Path, Path]:
    """Make ``venv``, install ``requirement`` into it, and print what was installed.

    ``requirement`` is rewrite.install_spec's: the wheel under test by its file URI
    and sha256, which pip checks. Three launches, each with a new empty HOME and its
    own log under ``out``: ``python -m venv``, ``pip install``, and the environment's
    own interpreter, isolated, printing the installed distribution's direct_url.json
    between the provenance markers. Returns the install log and the provenance log,
    which the judge reads. Raises NxSetupError for a launch that fails or runs out of
    time, and for an install that leaves no ``ash`` command.
    """
    venv_python = venv / "bin" / "python"
    launches = [
        ("venv", [str(python), "-m", "venv", str(venv)], VENV_LOG),
        (
            "install",
            [str(venv_python), "-m", "pip", "install", requirement],
            INSTALL_LOG,
        ),
        (
            "provenance",
            [str(venv_python), "-I", "-c", provenance.PRINT_PROGRAM],
            PROVENANCE_LOG,
        ),
    ]
    for label, argv, log_name in launches:
        env = launch_env(
            KIND,
            home=fresh_home(work, f"home-ash-environment-{label}"),
            runner_bin=venv / "bin",
            tool_cache=tool_cache,
            outer=outer,
        )
        env.update(PIP_ENVIRONMENT)
        log = out / log_name
        if record is not None:
            record(f"ash environment {label}", argv)
        try:
            code = launch(
                env,
                argv,
                cwd=work,
                log=log,
                run=run,
                timeout=timeout,
                remove_containers=False,
            )
        except LaunchTimedOut as error:
            raise NxSetupError(
                f"the {label} step of the ASH environment ran out of time: {error}"
            ) from error
        if code != 0:
            raise NxSetupError(
                f"the {label} step of the ASH environment exited {code}:\n"
                + reports.tail(log, 20)
            )
    if not (venv / "bin" / "ash").exists():
        raise NxSetupError(
            f"installing the wheel left no ash command in {venv / 'bin'}; the leg "
            "runs the ash of that environment"
        )
    return out / INSTALL_LOG, out / PROVENANCE_LOG


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------


def step_log_name(name: str) -> str:
    """The file in the run's output directory that holds step ``name``'s output."""
    return f"nx-{name}.log"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _with_line(data: bytes, line: str) -> bytes:
    if data and not data.endswith(b"\n"):
        data += b"\n"
    return data + line.encode("utf-8") + b"\n"


def remove_outputs(root: Path, plan: WorkspacePlan) -> list[str]:
    """Remove each project's ``.ash/ash_output``; the paths removed, relative to root.

    A link in its place is refused, never followed, and so is a path that leaves the
    workspace.
    """
    base = Path(root).resolve()
    removed: list[str] = []
    for project in plan.projects:
        target = base / project.output
        if target.is_symlink():
            raise ValueError(
                f"{target} is a link; only the directory ASH made is removed"
            )
        if not target.exists():
            continue
        if not target.resolve().is_relative_to(base):
            raise ValueError(f"{target} is outside the workspace {base}")
        shutil.rmtree(target)
        removed.append(project.output)
    return removed


def outputs_snapshot(root: Path, plan: WorkspacePlan) -> dict[str, list[str] | None]:
    """Each project's files under ``.ash/ash_output``, by project name: the sorted
    paths relative to that directory, or None when the directory does not exist."""
    found: dict[str, list[str] | None] = {}
    for project in plan.projects:
        directory = Path(root) / project.output
        if not directory.is_dir():
            found[project.name] = None
            continue
        files = [
            Path(current, name).relative_to(directory).as_posix()
            for current, _dirs, names in os.walk(directory)
            for name in names
        ]
        found[project.name] = sorted(files)
    return found


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def file_hashes(root: Path, paths: Iterable[str]) -> dict[str, str | None]:
    """The sha256 of each of ``paths`` under ``root``, None for a file that is gone."""
    return {path: _sha256(Path(root) / path) for path in paths}


def _command_line(entry: Path) -> str:
    try:
        raw = (entry / "cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\0", b" ").decode("utf-8", "replace")


def leftover_processes(
    directories: Iterable[Path],
    *,
    mentions: Iterable[Path] = (),
    proc_root: Path = Path("/proc"),
    ignore: Iterable[int] = (),
) -> list[str]:
    """The processes whose working directory is in one of ``directories``, or whose
    command line names one of ``mentions``, one line each. Read only: nothing is
    signalled.

    ``ignore`` holds pids that are never the run's, the test process's own. A command
    line names a path only where the name ends at a path boundary. The Nx tool's
    directory is a place to look for a working directory and not a name to look for in
    command lines: another run of the same tool, in a workspace of its own, names it
    too.
    """
    skip = {int(pid) for pid in ignore}
    places = [str(Path(each)) for each in directories]
    names = [
        re.compile(re.escape(str(Path(each))) + r"(?=$|[\s/])") for each in mentions
    ]
    try:
        entries = sorted(
            (entry for entry in Path(proc_root).iterdir() if entry.name.isdigit()),
            key=lambda entry: int(entry.name),
        )
    except OSError:
        return []
    found: list[str] = []
    for entry in entries:
        if int(entry.name) in skip:
            continue
        try:
            cwd = os.readlink(entry / "cwd")
        except OSError:
            cwd = ""
        command = _command_line(entry)
        inside = any(cwd == place or cwd.startswith(place + os.sep) for place in places)
        if inside or any(name.search(command) for name in names):
            found.append(
                f"pid {entry.name}, working directory {cwd or '(unreadable)'}, "
                f"command {command.strip()[:200]!r}"
            )
    return found


@dataclass(frozen=True)
class StepsResult:
    """What run_steps leaves for the launch's caller."""

    #: The combined log: each step's output under a ``### <step name>`` header.
    log: Path
    #: The exit code of the last step that ran, or -1 when none did.
    code: int
    #: Each planned step's exit code, None for one that did not run.
    steps: dict[str, int | None]
    #: Why the launch was stopped, when a step ran out of time.
    timed_out: str | None = None


def _before_step(
    name: str,
    nx: NxRun,
    *,
    secret: str,
    originals: dict[str, bytes],
    git_home: Path,
    commit: Callable[..., str],
) -> None:
    """What the leg does to the workspace before step ``name`` starts nx."""
    plan, root = nx.plan, nx.root
    first, second = plan.projects[0], plan.projects[1]
    if name == RESTORE:
        remove_outputs(root, plan)
    elif name == SECRET_ADDED:
        module = root / first.module
        originals[first.module] = module.read_bytes()
        module.write_bytes(_with_line(originals[first.module], secret))
    elif name == SECRET_REMOVED:
        if first.module not in originals:
            raise ValueError(f"step {name} restores a file no earlier step changed")
        (root / first.module).write_bytes(originals[first.module])
    elif name == CONFIG_ADDED:
        (root / first.config).write_text(ASH_CONFIG_TEXT, encoding="utf-8")
    elif name == CONFIG_REMOVED:
        (root / first.config).unlink()
    elif name == AFFECTED:
        text = (root / second.module).read_text(encoding="utf-8") + CHANGE_SOURCE
        commit(
            root,
            git_home,
            branch=CHANGE_BRANCH,
            files={second.module: text},
            message=f"Change {second.module}",
        )


def _append_log(combined: Path, name: str, log: Path) -> None:
    try:
        text = log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    with combined.open("a", encoding="utf-8") as handle:
        handle.write(f"### {name}\n{text}")
        if text and not text.endswith("\n"):
            handle.write("\n")


def run_steps(
    nx: NxRun,
    *,
    program: Path,
    node: Path,
    work: Path,
    out: Path,
    tool_cache: Path,
    outer: Mapping[str, str],
    git_home: Path,
    secret: str | None = None,
    timeout: float | None = None,
    run: Callable[..., subprocess.CompletedProcess] = run_in_new_session,
    record: Callable[[str, list[str]], None] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    commit: Callable[..., str] = fixture.commit_on_new_branch,
    proc_root: Path = Path("/proc"),
) -> StepsResult:
    """Run the steps of ``nx`` one after another in its workspace.

    Each step starts nx with a new empty HOME and its own log (step_log_name), after
    the change the step needs (_before_step); the logs are also joined into the
    combined log. All steps share one cache directory, ``nx-cache`` in ``work``, which
    NX_CACHE_DIRECTORY names: Nx keeps its cache under HOME by default, so a HOME for
    each step would leave every step a miss. The directory is made here before the
    first step, and one that exists already is an error, since the first step must
    start from an empty cache. Under ``out`` the run writes OBSERVATIONS: the UTC date
    before the first step and after the last, each project's output files after every
    step, the sha256 of each file the page saved, and the processes of the run still
    alive at the end. A step that runs out of time ends the run, and the rest of its
    steps do not start. ``secret`` is the line step 4 adds; the fixture's own by
    default.
    """
    plan, root = nx.plan, nx.root
    line = secret if secret is not None else fixture_secret_line()
    combined = Path(out) / COMBINED_LOG
    combined.parent.mkdir(parents=True, exist_ok=True)
    combined.write_text("", encoding="utf-8")
    codes: dict[str, int | None] = dict.fromkeys(nx.steps)
    observed: dict[str, Any] = {
        "date_before": clock().date().isoformat(),
        "date_after": None,
        "outputs": {},
        "files": {},
        "leftover": [],
    }
    originals: dict[str, bytes] = {}
    timed_out: str | None = None
    cache_dir = Path(work) / "nx-cache"
    cache_dir.mkdir(parents=True, exist_ok=False)
    try:
        for name in nx.steps:
            _before_step(
                name,
                nx,
                secret=line,
                originals=originals,
                git_home=git_home,
                commit=commit,
            )
            command = AFFECTED_COMMAND if name == AFFECTED else RUN_MANY
            argv = nx_argv(program=program, args=command)
            if record is not None:
                record(f"nx {name}", argv)
            log = Path(out) / step_log_name(name)
            try:
                codes[name] = run_nx(
                    argv,
                    runner_bin=Path(program).parent,
                    node_dir=node,
                    ash_bin=nx.ash_bin,
                    cwd=root,
                    home=fresh_home(work, f"home-nx-{name}"),
                    cache_dir=cache_dir,
                    tool_cache=tool_cache,
                    outer=outer,
                    log=log,
                    run=run,
                    timeout=timeout,
                )
            except LaunchTimedOut as error:
                timed_out = str(error)
            _append_log(combined, name, log)
            if timed_out is not None:
                break
            observed["outputs"][name] = outputs_snapshot(root, plan)
        observed["date_after"] = clock().date().isoformat()
    finally:
        observed["files"] = file_hashes(root, plan.saved)
        observed["leftover"] = leftover_processes(
            [root, nx.tool_root],
            mentions=[root],
            proc_root=proc_root,
            ignore={os.getpid()},
        )
        (Path(out) / OBSERVATIONS).write_text(
            json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    ran = [code for code in codes.values() if code is not None]
    return StepsResult(
        log=combined,
        code=ran[-1] if ran else -1,
        steps=codes,
        timed_out=timed_out,
    )


# ---------------------------------------------------------------------------
# The judge
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Expect:
    """What one step must show, by the index of each project it concerns."""

    code: int
    ran: tuple[int, ...] = ()
    hit: tuple[int, ...] = ()
    absent: tuple[int, ...] = ()
    failed: tuple[int, ...] = ()
    #: ASH's verdict line, exactly once.
    verdict_once: bool = False
    #: The summary and Cache lines must be there, not only right when they are.
    counted: bool = False
    #: Why a task that must run may not be a hit.
    why: str = "nothing in its inputs let it be skipped"


def _expectations(count: int) -> dict[str, _Expect]:
    every = tuple(range(count))
    rest = tuple(range(1, count))
    return {
        FIRST_RUN: _Expect(
            0, ran=every, counted=True, why="nothing had been cached yet"
        ),
        SECOND_RUN: _Expect(0, hit=every, counted=True),
        RESTORE: _Expect(0, hit=every, counted=True),
        SECRET_ADDED: _Expect(
            1,
            ran=(0,),
            hit=rest,
            failed=(0,),
            verdict_once=True,
            why="its source changed (a hardcoded secret was added)",
        ),
        SECRET_KEPT: _Expect(
            1,
            ran=(0,),
            hit=rest,
            failed=(0,),
            verdict_once=True,
            why=(
                "the same source failed in the step before, and a failed scan is "
                "never cached"
            ),
        ),
        SECRET_REMOVED: _Expect(0, hit=every, counted=True),
        CONFIG_ADDED: _Expect(
            0, ran=(0,), hit=rest, counted=True, why="its .ash.yaml was added"
        ),
        CONFIG_REMOVED: _Expect(0, hit=every, counted=True),
        AFFECTED: _Expect(
            0,
            ran=(1,),
            absent=tuple(index for index in every if index != 1),
            why="its source changed on the branch",
        ),
    }


def _seen(task: str, state: CacheState) -> str:
    """How the output announces ``task``: both, hit, ran, other or absent."""
    hit, ran = task in state.hits, task in state.ran
    if hit and ran:
        return "both"
    if hit:
        return "hit"
    if ran:
        return "ran"
    if any(each == task for each, _ in state.other):
        return "other"
    return "absent"


def _note_of(task: str, state: CacheState) -> str:
    return next((note for each, note in state.other if each == task), "")


def _announced_as(task: str, state: CacheState) -> str:
    if task in state.hits:
        return "a hit"
    if task in state.ran:
        return "a run"
    return "nothing"


def _announcement_problem(
    where: str, task: str, state: CacheState, *, wants: str, why: str
) -> str | None:
    """What is wrong with how the output announces ``task``, when it must have been
    ``wants`` (``ran`` or ``hit``); None when it is announced that way, and only so."""
    seen = _seen(task, state)
    if seen == wants:
        return None
    if seen == "both":
        return f"{where}: {task} is announced both as a hit and as a run"
    if seen == "other":
        return f"{where}: {task} is announced with the note [{_note_of(task, state)}]"
    if seen == "absent":
        needs = "run" if wants == "ran" else "be a cache hit"
        return f"{where}: nx did not announce {task}, which had to {needs}"
    if wants == "ran":
        return f"{where}: {task} was {STALE_HIT} {why}"
    return (
        f"{where}: {task} ran, and had to be served from the cache ([local cache]), "
        "so the earlier result was not reused"
    )


def _count_problems(
    where: str, expect: _Expect, state: CacheState, wanted: tuple[int, int]
) -> list[str]:
    hits, total = wanted
    problems = []
    if state.summary_hit is None:
        if expect.counted and hits:
            problems.append(
                f"{where}: nx's output has no line 'Nx read the output from the "
                f"cache instead of running the command for {hits} out of {total} "
                "tasks'"
            )
    elif state.summary_hit != wanted:
        problems.append(
            f"{where}: nx read the output from the cache for {state.summary_hit[0]} "
            f"out of {state.summary_hit[1]} tasks, expected {hits} out of {total}"
        )
    if state.cache_line is None:
        if expect.counted:
            problems.append(
                f"{where}: nx's output has no line 'Cache: {hits}/{total} hit'"
            )
    elif state.cache_line != wanted:
        problems.append(
            f"{where}: nx reports Cache: {state.cache_line[0]}/{state.cache_line[1]} "
            f"hit, expected {hits}/{total}"
        )
    return problems


def _step_problems(
    name: str,
    expect: _Expect,
    *,
    code: int,
    text: str,
    projects: Sequence[NxProject],
) -> list[str]:
    state = cache_state(text)
    where = f"step {name}"
    problems: list[str] = []
    if code != expect.code:
        problems.append(f"{where}: nx exited {code}, expected {expect.code}")
    for wants, indexes in (("ran", expect.ran), ("hit", expect.hit)):
        for index in indexes:
            found = _announcement_problem(
                where, projects[index].task, state, wants=wants, why=expect.why
            )
            if found:
                problems.append(found)
    for index in expect.absent:
        task = projects[index].task
        if _seen(task, state) != "absent" or task in text:
            problems.append(
                f"{where}: {task} appears in nx's output, and nothing it holds changed"
            )
    expected = {
        projects[index].task for index in (*expect.ran, *expect.hit, *expect.absent)
    }
    for task in (*state.hits, *state.ran):
        if task not in expected:
            problems.append(
                f"{where}: nx announced {task}, which this step has no use for"
            )
    if expect.failed:
        wanted = [projects[index].task for index in expect.failed]
        if list(state.failed) != wanted:
            problems.append(
                f"{where}: Failed tasks lists {list(state.failed) or 'nothing'}, "
                f"expected only {wanted}"
            )
    elif state.failed:
        problems.append(
            f"{where}: Failed tasks lists {list(state.failed)} in a step that must pass"
        )
    scans = [each for each in verdict.ash_verdicts(text) if each.source == "scan"]
    if expect.verdict_once:
        problems += [
            f"{where}: {problem}"
            for problem in verdict.verdict_problems(text, actionable=1)
        ]
        if len(scans) > 1:
            problems.append(
                f"{where}: ASH's verdict line appears {len(scans)} times, expected once"
            )
    elif scans:
        problems.append(
            f"{where}: ASH's verdict line ({scans[0].actionable} actionable findings) "
            "appears in a step that must pass"
        )
    if expect.code == 0:
        wanted_counts = (len(expect.hit), len(expect.ran) + len(expect.hit))
        problems += _count_problems(where, expect, state, wanted_counts)
    return problems


def _directory_problems(
    name: str, project: NxProject, files: list[str] | None
) -> list[str]:
    if files is None:
        return [f"step {name}: {project.output} does not exist afterwards"]
    if SARIF not in files:
        return [f"step {name}: {project.output} holds no {SARIF} afterwards"]
    return []


def _output_problems(
    outputs: Mapping[str, Any], steps: Sequence[str], projects: Sequence[NxProject]
) -> list[str]:
    problems: list[str] = []
    if FIRST_RUN in steps and FIRST_RUN in outputs:
        for project in projects:
            problems += _directory_problems(
                FIRST_RUN, project, outputs[FIRST_RUN].get(project.name)
            )
    if RESTORE in steps and RESTORE in outputs:
        for project in projects:
            back = outputs[RESTORE].get(project.name)
            found = _directory_problems(RESTORE, project, back)
            problems += found
            first = (outputs.get(FIRST_RUN) or {}).get(project.name)
            if not found and isinstance(first, list):
                missing = sorted(set(first) - set(back))
                if missing:
                    problems.append(
                        f"step {RESTORE}: {len(missing)} of the {len(first)} files "
                        f"the first run wrote under {project.output} are not back "
                        f"after the hit, for example {', '.join(missing[:3])}"
                    )
    return problems


def _file_problems(hashes: Mapping[str, Any], plan: WorkspacePlan) -> list[str]:
    problems = []
    for path in plan.saved:
        expected = hashlib.sha256(plan.files[path].encode("utf-8")).hexdigest()
        found = hashes.get(path)
        if found is None:
            problems.append(f"{path}, a file of the page, is missing after the run")
        elif found != expected:
            problems.append(
                f"{path} no longer holds what the page shows after the run (sha256 "
                f"{found}, expected {expected}): nothing may edit the configuration"
            )
    return problems


def read_observations(out: Path) -> dict[str, Any] | None:
    """The observations run_steps wrote under ``out``, or None when there are none."""
    try:
        data = json.loads((Path(out) / OBSERVATIONS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _step_text(out: Path, name: str) -> str | None:
    try:
        return (Path(out) / step_log_name(name)).read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        return None


def nx_problems(prepared: Any, launched: Any, session: Any = None) -> list[str]:
    """The cache-correctness judge: every way the run fails to show what the page says.

    Pure: it reads each step's log and OBSERVATIONS under ``prepared.out`` and starts
    nothing; ``session`` is accepted for run_problems' signature and not used. Each
    problem is one string naming the step, the project and what was seen. When the UTC
    day changed during the run the only problem is DAY_MOVED, since the date input of
    the target expires every entry at midnight and a miss then proves nothing.
    """
    nx = prepared.nx
    if launched.timed_out is not None:
        return [f"the run did not finish in time: {launched.timed_out}"]
    observed = read_observations(prepared.out)
    if observed is None:
        return [
            (
                f"{OBSERVATIONS} under {prepared.out} is missing or unreadable, so "
                "what the steps left behind is unknown"
            )
        ]
    before, after = observed.get("date_before"), observed.get("date_after")
    if not before or not after:
        return [
            f"{OBSERVATIONS} records no UTC date at the start and the end of the run"
        ]
    if before != after:
        return [DAY_MOVED]
    projects = nx.plan.projects
    if len(projects) < 2:
        return [f"the workspace has {len(projects)} projects; the steps need two"]
    expectations = _expectations(len(projects))
    problems: list[str] = []
    for name in nx.steps:
        code = launched.steps.get(name)
        if code is None:
            problems.append(f"step {name}: nx was not started")
            continue
        text = _step_text(prepared.out, name)
        if text is None:
            problems.append(
                f"step {name}: its log {step_log_name(name)} is missing under "
                f"{prepared.out}"
            )
            continue
        problems += _step_problems(
            name, expectations[name], code=code, text=text, projects=projects
        )
    problems += _output_problems(observed.get("outputs") or {}, nx.steps, projects)
    problems += _file_problems(observed.get("files") or {}, nx.plan)
    problems += [
        f"step 9: a process of the run is still running after the last step: {line}"
        for line in observed.get("leftover") or []
    ]
    return problems


def stale_cache_problems(
    prepared: Any, launched: Any, session: Any = None
) -> list[str]:
    """What the control must show, and [] when it shows it.

    The control runs the first step and step 4 with a target whose inputs leave the
    sources out, so a result cached for them is served after they change. It shows the
    judge works when nx_problems reports that stale hit in step 4. Otherwise it says
    which half failed: the judge missed a stale hit that is there, or the run did not
    produce one, so it shows nothing about the judge.
    """
    if launched.timed_out is not None:
        return [f"the control did not finish in time: {launched.timed_out}"]
    nx = prepared.nx
    if nx.control != STALE_CACHE:
        return [f"the run is not the {STALE_CACHE} control"]
    reported = nx_problems(prepared, launched, session)
    if DAY_MOVED in reported:
        return [DAY_MOVED]
    if any(STALE_HIT in problem and SECRET_ADDED in problem for problem in reported):
        return []
    task = nx.plan.projects[0].task
    code = launched.steps.get(SECRET_ADDED)
    state = cache_state(_step_text(prepared.out, SECRET_ADDED) or "")
    if code == 0 and task in state.hits:
        return [
            (
                f"step {SECRET_ADDED} shows {task} as a cache hit with exit 0 after "
                "its source changed, and nx_problems did not report it: the judge "
                "misses a stale cache"
            )
        ]
    return [
        (
            f"the control did not produce a stale cache: in step {SECRET_ADDED} nx "
            f"exited {code} and announced {task} as {_announced_as(task, state)}, so "
            "the run shows nothing about the judge"
        )
    ]
