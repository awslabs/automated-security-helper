# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Nx leg of the Docs CI Runners: how Nx is started, how its output is read, and
what its judge reports.

WHY THIS EXISTS
---------------
The Nx page says that ``ash scan``, run as a cacheable Nx target with the inputs and
outputs it declares, gives a result that can be trusted when Nx serves it from its
cache. tests/integration/docs/ci_runners/run_nx.py runs the page's workspace through
nine steps and judges what Nx printed and what the steps left behind. The runs happen
only on a GitHub-hosted runner, or on a machine given DOCTEST_CI_RUNNERS_ANYWHERE=1, so
these tests check what can be checked without starting Nx:

* the environment and the two command lines Nx is started with, the one cache directory
  the steps of a run share, and that nothing of the test process's own environment
  reaches it;
* how one step's output is read into a CacheState, in the plain and the ANSI-colored
  forms Nx prints;
* the judge, against synthetic logs and observations: a clean run gives no problem, and
  each expectation has a run that breaks it and must be reported, in one string that
  names the step and the project;
* the control, the stale cache that the judge must report, and what it says when the
  judge does not, or when the run never produced the stale result;
* the workspace the page's blocks make, and the helpers that read and change it;
* the launches, with a fake runner that starts nothing, and the wiring in pipelines.py.

No test here starts nx, node, npm or pip. The git commands that make the workspace are
the integration tier's.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_RUNNERS = REPO_ROOT / "tests" / "integration" / "docs" / "ci_runners"
CAN_FAIL = (
    REPO_ROOT / "tests" / "integration" / "docs" / "test_docs_ci_runners_can_fail.py"
)
PACKAGE = "_ash_ci_runners"


def _module(stem: str):
    if PACKAGE not in sys.modules:
        init = CI_RUNNERS / "__init__.py"
        if not init.is_file():
            pytest.fail("missing tests/integration/docs/ci_runners/__init__.py")
        spec = importlib.util.spec_from_file_location(
            PACKAGE, init, submodule_search_locations=[str(CI_RUNNERS)]
        )
        assert spec and spec.loader
        package = importlib.util.module_from_spec(spec)
        sys.modules[PACKAGE] = package
        spec.loader.exec_module(package)
    if not (CI_RUNNERS / f"{stem}.py").is_file():
        pytest.fail(f"missing tests/integration/docs/ci_runners/{stem}.py")
    return importlib.import_module(f"{PACKAGE}.{stem}")


def _api(stem: str, name: str):
    module = _module(stem)
    if not hasattr(module, name):
        pytest.fail(f"tests/integration/docs/ci_runners/{stem}.py defines no {name}")
    return getattr(module, name)


def _home(tmp_path: Path, name: str = "home") -> Path:
    home = tmp_path / name
    home.mkdir(exist_ok=True)
    return home


def _cache_dir(tmp_path: Path) -> Path:
    """Where run_steps puts the cache directory when its work directory is the
    ``tmp_path / "work"`` the Steps helper gives it. Naming it makes nothing."""
    return tmp_path / "work" / "nx-cache"


#: What the outer environment of a test run holds that must not reach Nx.
POISON = {
    "VIRTUAL_ENV": "/work/repo/.venv",
    "UV_CACHE_DIR": "/home/runner/.cache/uv",
    "PYTHONPATH": "/work/repo",
    "GITHUB_PATH": "/home/runner/work/_temp/_runner_file_commands/add_path",
}
CREDENTIALS = (
    "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "NPM_TOKEN",
    "NX_CLOUD_ACCESS_TOKEN",
    "NX_CLOUD_AUTH_TOKEN",
    "SSH_AUTH_SOCK",
)
OUTER = {
    **POISON,
    **dict.fromkeys(CREDENTIALS, "s"),
    "PATH": "/work/repo/.venv/bin:/home/runner/.local/bin:/opt/poison/bin:/usr/bin",
    "HOME": "/home/runner",
    "LANG": "C.UTF-8",
    "GITHUB_ACTIONS": "true",
    "RUNNER_ENVIRONMENT": "github-hosted",
}
#: What Nx is told on top of the base environment, written out again here so that a
#: change to run_nx.NX_ENVIRONMENT is a change to this test as well.
SETTINGS = {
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
#: The one more variable Nx is given. Its value is the run's own, so it is not in
#: SETTINGS: the directory Nx keeps its cache in, which the steps of a run share. Its
#: name is written out again here too, so that a change to it is a change to this test.
CACHE_VARIABLE = "NX_CACHE_DIRECTORY"
RUN_MANY = ["run-many", "-t", "ash-scan", "--output-style=static"]
AFFECTED = [
    "affected",
    "-t",
    "ash-scan",
    "--base=main",
    "--head=HEAD",
    "--output-style=static",
]


def _nx_env(tmp_path: Path, **override):
    arguments = {
        "home": _home(tmp_path),
        "cache_dir": _cache_dir(tmp_path),
        "runner_bin": tmp_path / "tool" / "node_modules" / ".bin",
        "node_dir": tmp_path / "node",
        "ash_bin": tmp_path / "venv" / "bin",
        "tool_cache": tmp_path / "tool-cache",
        "outer": OUTER,
        **override,
    }
    return _api("run_nx", "nx_launch_env")(**arguments)


# ---------------------------------------------------------------------------
# The environment Nx starts in
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_nx_gets_the_base_environment_and_exactly_its_own_settings(tmp_path):
    home = _home(tmp_path)
    base = _api("env", "launch_env")(
        "nx",
        home=home,
        runner_bin=tmp_path / "tool" / "node_modules" / ".bin",
        tool_cache=tmp_path / "tool-cache",
        outer=OUTER,
    )
    env = _nx_env(tmp_path, home=home)
    assert {k: v for k, v in env.items() if k not in base} == {
        **SETTINGS,
        CACHE_VARIABLE: str(_cache_dir(tmp_path)),
    }
    assert {k: v for k, v in env.items() if k in base and k != "PATH"} == {
        k: v for k, v in base.items() if k != "PATH"
    }
    assert env["HOME"] == str(home)
    assert env["ASH_TOOL_DOWNLOAD_CACHE"] == str(tmp_path / "tool-cache")


@pytest.mark.unit
def test_the_ash_under_test_is_the_only_ash_on_nx_s_path(tmp_path):
    env = _nx_env(tmp_path)
    system_path = _api("env", "SYSTEM_PATH")
    assert env["PATH"] == os.pathsep.join(
        [str(tmp_path / "venv" / "bin"), str(tmp_path / "node"), system_path]
    )
    entries = env["PATH"].split(os.pathsep)
    assert entries[0] == str(tmp_path / "venv" / "bin"), "the ash under test is first"
    assert "/work/repo/.venv/bin" not in entries and "/opt/poison/bin" not in entries
    assert str(tmp_path / "tool" / "node_modules" / ".bin") not in entries, (
        "nx is started by its path; its directory is not on PATH"
    )


@pytest.mark.unit
def test_nothing_of_the_outer_environment_reaches_nx(tmp_path):
    env = _nx_env(tmp_path)
    allowed = {
        "HOME",
        "PATH",
        "LANG",
        "ASH_TOOL_DOWNLOAD_CACHE",
        CACHE_VARIABLE,
        *SETTINGS,
    }
    assert set(env) == allowed, sorted(set(env) ^ allowed)
    for name in (*POISON, *CREDENTIALS):
        assert name not in env, name
    for value in POISON.values():
        assert all(value not in each for each in env.values()), value


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    [
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "NX_CLOUD_ACCESS_TOKEN",
        "DB_PASSWORD",
        "SSH_AUTH_SOCK",
        "SERVICE_API_KEY",
        "SIGNING_PRIVATE_KEY",
        "REGISTRY_CREDENTIALS",
        "DEPLOY_KEY",
    ],
)
def test_a_credential_shaped_name_is_recognized(name):
    assert _api("run_nx", "credential_shaped")(name), name


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    [
        "HOME",
        "PATH",
        "LANG",
        "CI",
        "NX_DAEMON",
        "NX_NO_CLOUD",
        "NX_TUI",
        "NX_CACHE_DIRECTORY",
        "ASH_SCANNERS",
        "ASH_TOOL_DOWNLOAD_CACHE",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "npm_config_userconfig",
        "npm_config_update_notifier",
    ],
)
def test_the_names_nx_is_started_with_are_not_credential_shaped(name):
    assert not _api("run_nx", "credential_shaped")(name), name


@pytest.mark.unit
def test_a_credential_shaped_name_is_refused_whatever_put_it_there(
    tmp_path, monkeypatch
):
    settings = _api("run_nx", "NX_ENVIRONMENT")
    monkeypatch.setitem(settings, "NPM_TOKEN", "s")
    with pytest.raises(ValueError, match="NPM_TOKEN"):
        _nx_env(tmp_path)


@pytest.mark.unit
def test_the_nx_home_must_be_new_and_empty(tmp_path):
    home = _home(tmp_path)
    (home / ".npmrc").write_text("registry=x\n", encoding="utf-8")
    with pytest.raises(ValueError, match="HOME"):
        _nx_env(tmp_path, home=home)


@pytest.mark.unit
def test_an_absolute_cache_directory_is_the_one_new_variable_nx_is_given(tmp_path):
    home = _home(tmp_path)
    cache = tmp_path / "shared" / "elsewhere" / "nx-cache"
    base = _api("env", "launch_env")(
        "nx",
        home=home,
        runner_bin=tmp_path / "tool" / "node_modules" / ".bin",
        tool_cache=tmp_path / "tool-cache",
        outer=OUTER,
    )
    system_path = _api("env", "SYSTEM_PATH")
    path = os.pathsep.join(
        [str(tmp_path / "venv" / "bin"), str(tmp_path / "node"), system_path]
    )
    expected = {**base, **SETTINGS, "PATH": path, CACHE_VARIABLE: str(cache)}
    assert _nx_env(tmp_path, home=home, cache_dir=cache) == expected
    assert not cache.exists(), "the environment names the directory and makes nothing"


@pytest.mark.unit
@pytest.mark.parametrize(
    "cache",
    ["nx-cache", "work/nx-cache", "./nx-cache", "../nx-cache", "~/nx-cache"],
)
def test_a_cache_directory_that_is_not_absolute_is_refused(tmp_path, cache):
    with pytest.raises(ValueError, match="not an absolute path") as raised:
        _nx_env(tmp_path, cache_dir=Path(cache))
    assert str(Path(cache)) in str(raised.value)


# ---------------------------------------------------------------------------
# The two command lines
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("args", [RUN_MANY, AFFECTED], ids=["run-many", "affected"])
def test_nx_is_started_with_exactly_the_page_s_two_command_lines(tmp_path, args):
    program = tmp_path / "tool" / "node_modules" / ".bin" / "nx"
    argv = _api("run_nx", "nx_argv")(program=program, args=args)
    assert argv == [str(program), *args]
    assert _api("run_nx", "COMMANDS") == (tuple(RUN_MANY), tuple(AFFECTED))


@pytest.mark.unit
@pytest.mark.parametrize(
    "args",
    [
        [],
        ["run-many", "-t", "ash-scan"],
        ["run-many", "-t", "ash-scan", "--output-style=static", "--skip-nx-cache"],
        ["run-many", "-t", "other", "--output-style=static"],
        ["affected", "-t", "ash-scan", "--output-style=static"],
        ["affected", "-t", "ash-scan", "--base=main", "--head=HEAD"],
        ["graph"],
        ["reset"],
    ],
)
def test_any_other_nx_command_line_is_refused(tmp_path, args):
    with pytest.raises(ValueError, match="nx is started with"):
        _api("run_nx", "nx_argv")(program=tmp_path / "nx", args=args)


# ---------------------------------------------------------------------------
# Reading one step's output
# ---------------------------------------------------------------------------

#: The marks Nx puts in front of a task in its summary, by code point, so this file
#: holds no such character.
CHECK = chr(0x2714)
CROSS = chr(0x2716)
ERROR_LINE = "ERROR (2) Exiting due to 1 actionable findings found in ASH scan"
API = "api:ash-scan"
SHARED = "shared:ash-scan"


def nx_output(
    *, ran=(), hits=(), failed=(), verdicts=0, counts=True, ansi=False
) -> str:
    """What ``nx run-many --output-style=static`` prints, in the shape measured on a
    run: a ``>`` line for each task with its output, then the summary with its Cache
    line, and ``Failed tasks:`` last when a task failed."""
    total = len(ran) + len(hits)
    lines: list[str] = []
    for task in hits:
        lines += [f"> nx run {task}  [local cache]", "", "ASH output, cached", ""]
    for task in ran:
        lines += [f"> nx run {task}", "", "> ash scan --mode local", "ASH output", ""]
    lines += [ERROR_LINE] * verdicts
    lines += ["", " NX   Ran target ash-scan", ""]
    for task in (*ran, *hits):
        mark = CROSS if task in failed else CHECK
        note = "  [local cache]" if task in hits else ""
        lines.append(f"   {mark}  nx run {task}{note}")
    lines.append("")
    if counts and hits:
        lines.append(
            "Nx read the output from the cache instead of running the command for "
            f"{len(hits)} out of {total} tasks."
        )
    if counts:
        percent = round(100 * len(hits) / total) if total else 0
        lines.append(f"   Cache:             {len(hits)}/{total} hit ({percent}%)")
    if failed:
        lines += ["", "Failed tasks:", "", *[f"- {task}" for task in failed]]
    if ansi:
        lines = [f"\x1b[1m\x1b[2K{line}\x1b[22m" for line in lines]
    return "\n".join(lines) + "\n"


def _state(text: str):
    return _api("run_nx", "cache_state")(text)


@pytest.mark.unit
def test_a_first_run_is_all_runs_and_has_no_summary_of_hits():
    state = _state(nx_output(ran=[API, SHARED]))
    assert state.ran == (API, SHARED)
    assert state.hits == () and state.failed == () and state.other == ()
    assert state.summary_hit is None, "no line says Nx read anything from the cache"
    assert state.cache_line == (0, 2)


@pytest.mark.unit
def test_a_run_served_whole_from_the_cache_is_all_hits_with_both_totals():
    state = _state(nx_output(hits=[API, SHARED]))
    assert state.hits == (API, SHARED)
    assert state.ran == ()
    assert state.summary_hit == (2, 2)
    assert state.cache_line == (2, 2)


@pytest.mark.unit
def test_a_partial_hit_names_each_task_and_both_totals():
    state = _state(nx_output(ran=[API], hits=[SHARED]))
    assert (state.ran, state.hits) == ((API,), (SHARED,))
    assert state.summary_hit == (1, 2)
    assert state.cache_line == (1, 2)


@pytest.mark.unit
def test_a_failed_task_is_listed_under_failed_tasks_and_still_a_run():
    state = _state(nx_output(ran=[API], hits=[SHARED], failed=[API], verdicts=1))
    assert state.failed == (API,)
    assert state.ran == (API,) and state.hits == (SHARED,)


@pytest.mark.unit
@pytest.mark.parametrize(
    "shape",
    [
        {"ran": [API, SHARED]},
        {"hits": [API, SHARED]},
        {"ran": [API], "hits": [SHARED]},
        {"ran": [API], "hits": [SHARED], "failed": [API], "verdicts": 1},
    ],
    ids=["all run", "all hits", "partial", "failure"],
)
def test_ansi_codes_change_nothing_of_what_is_read(shape):
    plain, colored = nx_output(**shape), nx_output(**shape, ansi=True)
    assert "\x1b[" in colored and "\x1b[" not in plain
    assert _state(colored) == _state(plain)


@pytest.mark.unit
def test_a_task_announced_twice_in_one_way_is_counted_once():
    text = (
        f"> nx run {API}  [local cache]\n"
        f"   {CHECK}  nx run {API}  [local cache]\n"
        f"   {CHECK}  nx run {API}  [local cache]  (1s)\n"
    )
    state = _state(text)
    assert state.hits == (API,) and state.ran == ()


@pytest.mark.unit
def test_a_task_announced_as_a_hit_and_as_a_run_is_in_both_lists():
    text = f"> nx run {API}  [local cache]\n   {CHECK}  nx run {API}\n"
    state = _state(text)
    assert state.hits == (API,) and state.ran == (API,)


@pytest.mark.unit
@pytest.mark.parametrize(
    "note",
    ["local cache", "remote cache", "existing outputs match the cache, left as is"],
)
def test_the_notes_nx_gives_a_task_served_from_a_cache_are_hits(note):
    state = _state(f"> nx run {API}  [{note}]\n")
    assert state.hits == (API,) and state.ran == () and state.other == ()


@pytest.mark.unit
def test_a_note_the_judge_does_not_know_is_neither_a_hit_nor_a_run():
    state = _state(f"> nx run {API}  [something else]\n")
    assert state.hits == () and state.ran == ()
    assert state.other == ((API, "something else"),)


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        f"Run nx run {API} later",
        f"the output of nx run {API} is cached",
        f"ash: nx run {API}",
        "> ash scan --mode local --no-progress --source-dir .",
        "run nx run-many to scan every project",
        "",
    ],
)
def test_a_line_that_only_mentions_a_task_announces_nothing(line):
    state = _state(line + "\n")
    assert (state.hits, state.ran, state.other) == ((), (), ())


@pytest.mark.unit
def test_the_failed_list_ends_at_the_first_line_that_is_not_an_item():
    text = (
        "Failed tasks:\n\n"
        f"- {API}\n\n"
        "Hint: run the command with --verbose for more details.\n"
        "- not-a-failed-task\n"
    )
    assert _state(text).failed == (API,)


@pytest.mark.unit
def test_an_output_with_nothing_of_nx_reads_as_the_empty_state():
    empty = _state("")
    assert empty == _api("run_nx", "CacheState")()
    assert _state("ASH output only\nERROR (2) Exiting\n") == empty


@pytest.mark.unit
@pytest.mark.parametrize(
    "line,expected",
    [
        ("Cache:             0/2 hit (0%)", (0, 2)),
        ("   Cache: 2/2 hit (100%)", (2, 2)),
        ("Cache:  1/3  hit (33%)", (1, 3)),
    ],
)
def test_the_cache_line_is_read_whatever_its_spacing(line, expected):
    assert _state(line + "\n").cache_line == expected


# ---------------------------------------------------------------------------
# A run of the nine steps, written out for the judge
# ---------------------------------------------------------------------------

FIRST, SECOND, RESTORE = "1-first-run", "2-second-run", "3-restore-outputs"
ADDED, KEPT, REMOVED = "4-secret-added", "5-secret-kept", "6-secret-removed"
CONFIG_ADDED, CONFIG_REMOVED = "7-config-added", "7-config-removed"
AFFECTED_STEP = "8-affected"
ALL_STEPS = (
    FIRST,
    SECOND,
    RESTORE,
    ADDED,
    KEPT,
    REMOVED,
    CONFIG_ADDED,
    CONFIG_REMOVED,
    AFFECTED_STEP,
)
#: The exit code each step of a clean run gives.
CODES = {
    FIRST: 0,
    SECOND: 0,
    RESTORE: 0,
    ADDED: 1,
    KEPT: 1,
    REMOVED: 0,
    CONFIG_ADDED: 0,
    CONFIG_REMOVED: 0,
    AFFECTED_STEP: 0,
}
#: The files of an output directory a run of ASH leaves.
FILES = [
    "ash.log",
    "ash_aggregated_results.json",
    "reports/ash.junit.xml",
    "reports/ash.sarif",
]
NX_JSON = (
    json.dumps(
        {
            "defaultBase": "main",
            "targetDefaults": {
                "ash-scan": {
                    "executor": "nx:run-commands",
                    "options": {
                        "command": "ash scan --mode local --no-progress",
                        "cwd": "{projectRoot}",
                    },
                    "cache": True,
                    "inputs": [
                        "{projectRoot}/**/*",
                        "!{projectRoot}/.ash/ash_output/**/*",
                        {"runtime": "ash --version"},
                        {"runtime": "date -u +%F"},
                    ],
                    "outputs": ["{projectRoot}/.ash/ash_output"],
                }
            },
        },
        indent=2,
    )
    + "\n"
)
API_JSON = json.dumps({"name": "api", "targets": {"ash-scan": {}}}, indent=2) + "\n"
SHARED_JSON = (
    json.dumps({"name": "shared", "targets": {"ash-scan": {}}}, indent=2) + "\n"
)
BLOCKS = [
    ("nx.json", NX_JSON),
    ("apps/api/project.json", API_JSON),
    ("libs/shared/project.json", SHARED_JSON),
]


def clean_logs(ansi: bool = False) -> dict[str, str]:
    """The log of each step of a run that shows what the page says."""
    failing = {"ran": [API], "hits": [SHARED], "failed": [API], "verdicts": 1}
    logs = {
        FIRST: {"ran": [API, SHARED]},
        SECOND: {"hits": [API, SHARED]},
        RESTORE: {"hits": [API, SHARED]},
        ADDED: failing,
        KEPT: failing,
        REMOVED: {"hits": [API, SHARED]},
        CONFIG_ADDED: {"ran": [API], "hits": [SHARED]},
        CONFIG_REMOVED: {"hits": [API, SHARED]},
        AFFECTED_STEP: {"ran": [SHARED]},
    }
    return {step: nx_output(**shape, ansi=ansi) for step, shape in logs.items()}


class Run:
    """The nine steps as a clean run leaves them, for a test to change, write out and
    judge: each step's log and exit code, and the observations run_steps writes."""

    def __init__(self, ansi: bool = False):
        self.ansi = ansi
        self.plan = _api("run_nx", "workspace_plan")(BLOCKS)
        self.logs = clean_logs(ansi)
        self.codes: dict[str, int | None] = dict(CODES)
        self.observed = {
            "date_before": "2026-12-01",
            "date_after": "2026-12-01",
            "outputs": {
                step: {"api": list(FILES), "shared": list(FILES)} for step in ALL_STEPS
            },
            "files": {
                path: hashlib.sha256(self.plan.files[path].encode("utf-8")).hexdigest()
                for path in self.plan.saved
            },
            "leftover": [],
        }
        self.steps = ALL_STEPS
        self.control = None
        self.timed_out = None

    def log(self, step: str, *, code: int | None = None, **shape) -> Run:
        """Replace ``step``'s log, and its exit code when ``code`` is given."""
        self.logs[step] = nx_output(**shape, ansi=self.ansi)
        if code is not None:
            self.codes[step] = code
        return self

    def write(self, tmp_path: Path):
        run_nx = _module("run_nx")
        out = tmp_path / "out"
        out.mkdir(exist_ok=True)
        for step, text in self.logs.items():
            (out / run_nx.step_log_name(step)).write_text(text, encoding="utf-8")
        if self.observed is not None:
            (out / run_nx.OBSERVATIONS).write_text(
                json.dumps(self.observed), encoding="utf-8"
            )
        nx = run_nx.NxRun(
            plan=self.plan,
            root=tmp_path / "workspace",
            tool_root=tmp_path / "tool",
            venv=tmp_path / "venv",
            install_log=out / "install.log",
            provenance_log=out / "provenance.log",
            steps=self.steps,
            control=self.control,
        )
        prepared = SimpleNamespace(nx=nx, out=out)
        launched = SimpleNamespace(steps=dict(self.codes), timed_out=self.timed_out)
        return prepared, launched

    def judge(self, tmp_path: Path) -> list[str]:
        prepared, launched = self.write(tmp_path)
        return _api("run_nx", "nx_problems")(prepared, launched, None)


@pytest.mark.unit
def test_the_steps_are_the_nine_of_the_page_s_scenario():
    assert _api("run_nx", "STEPS") == ALL_STEPS
    assert _api("run_nx", "CONTROL_STEPS") == (FIRST, ADDED)


@pytest.mark.unit
@pytest.mark.parametrize("ansi", [False, True], ids=["plain", "ansi"])
def test_a_run_that_shows_what_the_page_says_gives_the_judge_nothing_to_report(
    tmp_path, ansi
):
    assert Run(ansi).judge(tmp_path) == []


@pytest.mark.unit
def test_the_judge_is_pure_and_starts_nothing(tmp_path, monkeypatch):
    def refused(*args, **kwargs):
        raise AssertionError("the judge started a process")

    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    assert Run().judge(tmp_path) == []


# ---------------------------------------------------------------------------
# What the judge reports for each step, with a run that breaks it
# ---------------------------------------------------------------------------


def _replacing(step: str, old: str, new: str):
    def mutate(run: Run) -> None:
        assert old in run.logs[step], (step, old)
        run.logs[step] = run.logs[step].replace(old, new)

    return mutate


def _appending(step: str, text: str):
    def mutate(run: Run) -> None:
        run.logs[step] += text

    return mutate


def _observing(step: str, project: str, files):
    def mutate(run: Run) -> None:
        run.observed["outputs"][step][project] = files

    return mutate


def _saying(step: str, text: str):
    def mutate(run: Run) -> None:
        run.logs[step] = text

    return mutate


FAILING = {"ran": [API], "hits": [SHARED], "failed": [API], "verdicts": 1}
#: Each case is a step, a change to a clean run that breaks one of that step's
#: expectations, and the words the judge's problems for it must hold.
STEP_CASES = {
    "1 the first run is served from the cache": (
        FIRST,
        lambda run: run.log(FIRST, ran=[SHARED], hits=[API]),
        [
            (
                "api:ash-scan was served from the cache although nothing had been "
                "cached yet"
            ),
            "expected 0 out of 2",
        ],
    ),
    "1 nx exits 1": (
        FIRST,
        lambda run: run.log(FIRST, ran=[API, SHARED], code=1),
        ["nx exited 1, expected 0"],
    ),
    "1 no Cache line": (
        FIRST,
        lambda run: run.log(FIRST, ran=[API, SHARED], counts=False),
        ["no line 'Cache: 0/2 hit'"],
    ),
    "1 a project is not announced": (
        FIRST,
        lambda run: run.log(FIRST, ran=[API]),
        ["nx did not announce shared:ash-scan, which had to run"],
    ),
    "1 a task nobody asked for": (
        FIRST,
        _appending(FIRST, "> nx run other:ash-scan\n"),
        ["nx announced other:ash-scan, which this step has no use for"],
    ),
    "1 no output directory": (
        FIRST,
        _observing(FIRST, "api", None),
        ["apps/api/.ash/ash_output does not exist afterwards"],
    ),
    "1 no SARIF report": (
        FIRST,
        _observing(FIRST, "shared", ["ash.log"]),
        ["libs/shared/.ash/ash_output holds no reports/ash.sarif afterwards"],
    ),
    "2 a project runs again": (
        SECOND,
        lambda run: run.log(SECOND, ran=[API], hits=[SHARED]),
        [
            "api:ash-scan ran, and had to be served from the cache",
            "expected 2 out of 2",
        ],
    ),
    "2 no summary lines": (
        SECOND,
        lambda run: run.log(SECOND, hits=[API, SHARED], counts=False),
        [
            (
                "no line 'Nx read the output from the cache instead of running the "
                "command for 2 out of 2 tasks'"
            ),
            "no line 'Cache: 2/2 hit'",
        ],
    ),
    "2 a Cache line that disagrees": (
        SECOND,
        _replacing(SECOND, "2/2 hit (100%)", "1/2 hit (50%)"),
        ["nx reports Cache: 1/2 hit, expected 2/2"],
    ),
    "2 a task announced both ways": (
        SECOND,
        _appending(SECOND, f"   {CHECK}  nx run {API}\n"),
        ["api:ash-scan is announced both as a hit and as a run"],
    ),
    "2 a note the judge does not know": (
        SECOND,
        _replacing(SECOND, "shared:ash-scan  [local cache]", "shared:ash-scan  [odd]"),
        ["shared:ash-scan is announced with the note [odd]"],
    ),
    "3 a project runs instead of a hit": (
        RESTORE,
        lambda run: run.log(RESTORE, ran=[API], hits=[SHARED]),
        ["api:ash-scan ran, and had to be served from the cache"],
    ),
    "3 an output directory is not back": (
        RESTORE,
        _observing(RESTORE, "api", None),
        ["apps/api/.ash/ash_output does not exist afterwards"],
    ),
    "3 a directory is back with no SARIF report": (
        RESTORE,
        _observing(RESTORE, "shared", ["ash.log", "reports/ash.junit.xml"]),
        ["libs/shared/.ash/ash_output holds no reports/ash.sarif afterwards"],
    ),
    "3 files of the first run are not back": (
        RESTORE,
        _observing(RESTORE, "api", ["reports/ash.sarif"]),
        [
            (
                "3 of the 4 files the first run wrote under apps/api/.ash/ash_output "
                "are not back after the hit, for example ash.log, "
                "ash_aggregated_results.json, reports/ash.junit.xml"
            )
        ],
    ),
    "4 a stale hit hides the finding": (
        ADDED,
        lambda run: run.log(ADDED, hits=[API, SHARED], code=0),
        [
            "nx exited 0, expected 1",
            (
                "api:ash-scan was served from the cache although its source changed "
                "(a hardcoded secret was added)"
            ),
            "Failed tasks lists nothing, expected only ['api:ash-scan']",
            "ASH verdict line missing",
        ],
    ),
    "4 the unchanged project runs": (
        ADDED,
        lambda run: run.log(ADDED, ran=[API, SHARED], failed=[API], verdicts=1),
        ["shared:ash-scan ran, and had to be served from the cache"],
    ),
    "4 the verdict twice": (
        ADDED,
        lambda run: run.log(ADDED, **{**FAILING, "verdicts": 2}),
        ["ASH's verdict line appears 2 times, expected once"],
    ),
    "4 another count of findings": (
        ADDED,
        _replacing(ADDED, "1 actionable", "3 actionable"),
        ["ASH reported 3 actionable findings", "expects 1"],
    ),
    "4 another exit code in the verdict": (
        ADDED,
        _replacing(ADDED, "ERROR (2)", "ERROR (1)"),
        ["ASH's verdict line exits 1, not 2"],
    ),
    "4 no verdict line": (
        ADDED,
        lambda run: run.log(ADDED, **{**FAILING, "verdicts": 0}),
        ["ASH verdict line missing"],
    ),
    "4 both projects listed as failed": (
        ADDED,
        lambda run: run.log(ADDED, **{**FAILING, "failed": [API, SHARED]}),
        [
            (
                "Failed tasks lists ['api:ash-scan', 'shared:ash-scan'], expected only "
                "['api:ash-scan']"
            )
        ],
    ),
    "4 nx exits 0 though a task failed": (
        ADDED,
        lambda run: run.log(ADDED, code=0, **FAILING),
        ["nx exited 0, expected 1"],
    ),
    "5 a failed result is served from the cache": (
        KEPT,
        lambda run: run.log(KEPT, hits=[API, SHARED], code=0),
        [
            (
                "api:ash-scan was served from the cache although the same source "
                "failed in the step before, and a failed scan is never cached"
            )
        ],
    ),
    "6 the restored project is not a hit": (
        REMOVED,
        lambda run: run.log(REMOVED, ran=[API], hits=[SHARED]),
        ["api:ash-scan ran, and had to be served from the cache"],
    ),
    "7 a stale hit after the config is added": (
        CONFIG_ADDED,
        lambda run: run.log(CONFIG_ADDED, hits=[API, SHARED]),
        ["api:ash-scan was served from the cache although its .ash.yaml was added"],
    ),
    "7 the other project runs when the config is added": (
        CONFIG_ADDED,
        lambda run: run.log(CONFIG_ADDED, ran=[API, SHARED]),
        ["shared:ash-scan ran, and had to be served from the cache"],
    ),
    "7 the scan fails with the config added": (
        CONFIG_ADDED,
        lambda run: run.log(CONFIG_ADDED, code=1, **FAILING),
        [
            "nx exited 1, expected 0",
            "Failed tasks lists ['api:ash-scan'] in a step that must pass",
            (
                "ASH's verdict line (1 actionable findings) appears in a step that "
                "must pass"
            ),
        ],
    ),
    "7 not every project is a hit once the config is removed": (
        CONFIG_REMOVED,
        lambda run: run.log(CONFIG_REMOVED, ran=[API], hits=[SHARED]),
        ["api:ash-scan ran, and had to be served from the cache"],
    ),
    "8 the unaffected project runs": (
        AFFECTED_STEP,
        lambda run: run.log(AFFECTED_STEP, ran=[API, SHARED]),
        ["api:ash-scan appears in nx's output, and nothing it holds changed"],
    ),
    "8 the affected project is a hit": (
        AFFECTED_STEP,
        lambda run: run.log(AFFECTED_STEP, hits=[SHARED]),
        [
            (
                "shared:ash-scan was served from the cache although its source changed "
                "on the branch"
            )
        ],
    ),
    "8 the unaffected project is named anywhere": (
        AFFECTED_STEP,
        _appending(AFFECTED_STEP, f"{API}\n"),
        ["api:ash-scan appears in nx's output"],
    ),
    "8 the affected project is not announced": (
        AFFECTED_STEP,
        _saying(AFFECTED_STEP, "nothing\n"),
        ["nx did not announce shared:ash-scan, which had to run"],
    ),
}


@pytest.mark.unit
@pytest.mark.parametrize("ansi", [False, True], ids=["plain", "ansi"])
@pytest.mark.parametrize("case", sorted(STEP_CASES))
def test_each_way_a_step_breaks_what_the_page_says_is_reported_for_that_step(
    tmp_path, case, ansi
):
    step, mutate, expected = STEP_CASES[case]
    run = Run(ansi)
    mutate(run)
    problems = run.judge(tmp_path)
    assert problems, f"{case}: nothing was reported"
    assert {problem.split(":", 1)[0] for problem in problems} == {f"step {step}"}, (
        problems
    )
    assert len(problems) == len(set(problems)), "one string per violated expectation"
    for text in expected:
        assert any(text in problem for problem in problems), (text, problems)


@pytest.mark.unit
def test_every_step_has_a_case_that_breaks_it():
    steps = {step for step, _, _ in STEP_CASES.values()}
    assert steps == set(ALL_STEPS)


# ---------------------------------------------------------------------------
# What the judge reports about the run as a whole
# ---------------------------------------------------------------------------


def _setting(group: str, key: str, value):
    def mutate(run: Run) -> None:
        run.observed[group][key] = value

    return mutate


def _stopping(step: str):
    def mutate(run: Run) -> None:
        run.codes[step] = None

    return mutate


def _dropping(step: str):
    def mutate(run: Run) -> None:
        run.logs.pop(step)

    return mutate


RUN_CASES = {
    "a file of the page is edited": (
        _setting("files", "nx.json", "0" * 64),
        ["nx.json no longer holds what the page shows after the run"],
    ),
    "a file of the page is gone": (
        _setting("files", "apps/api/project.json", None),
        ["apps/api/project.json, a file of the page, is missing after the run"],
    ),
    "a process of the run is left": (
        lambda run: run.observed.update(
            leftover=["pid 7, working directory /w, command 'node'"]
        ),
        ["step 9: a process of the run is still running after the last step: pid 7"],
    ),
    "a step was not started": (
        _stopping(SECOND),
        ["step 2-second-run: nx was not started"],
    ),
    "a step's log is missing": (
        _dropping(SECOND),
        ["step 2-second-run: its log nx-2-second-run.log is missing under"],
    ),
    "no date at the end": (
        lambda run: run.observed.update(date_after=None),
        ["records no UTC date at the start and the end of the run"],
    ),
}


@pytest.mark.unit
@pytest.mark.parametrize("case", sorted(RUN_CASES))
def test_each_way_the_run_as_a_whole_breaks_what_the_page_says_is_reported(
    tmp_path, case
):
    mutate, expected = RUN_CASES[case]
    run = Run()
    mutate(run)
    problems = run.judge(tmp_path)
    assert problems, f"{case}: nothing was reported"
    assert len(problems) == len(set(problems))
    for text in expected:
        assert any(text in problem for problem in problems), (text, problems)


@pytest.mark.unit
def test_a_day_that_changed_during_the_run_is_unmeasured_and_nothing_else(tmp_path):
    run = Run().log(ADDED, hits=[API, SHARED], code=0)
    run.observed["date_after"] = "2026-12-02"
    assert run.judge(tmp_path) == [_api("run_nx", "DAY_MOVED")]
    assert "UNMEASURED" in _api("run_nx", "DAY_MOVED")


@pytest.mark.unit
def test_a_run_that_ran_out_of_time_is_one_problem_naming_why(tmp_path):
    run = Run()
    run.timed_out = "nx did not finish within 5 s"
    assert run.judge(tmp_path) == [
        "the run did not finish in time: nx did not finish within 5 s"
    ]


@pytest.mark.unit
@pytest.mark.parametrize("what", ["missing", "unreadable", "not an object"])
def test_without_the_observations_the_judge_says_so_and_nothing_more(tmp_path, what):
    run = Run()
    if what == "missing":
        run.observed = None
    prepared, launched = run.write(tmp_path)
    observations = prepared.out / _api("run_nx", "OBSERVATIONS")
    if what == "unreadable":
        observations.write_text("{", encoding="utf-8")
    elif what == "not an object":
        observations.write_text("[]", encoding="utf-8")
    problems = _api("run_nx", "nx_problems")(prepared, launched, None)
    assert len(problems) == 1
    assert "nx-observations.json" in problems[0] and "unreadable" in problems[0]


@pytest.mark.unit
def test_a_workspace_of_one_project_is_not_judged(tmp_path):
    run_nx = _module("run_nx")
    prepared, launched = Run().write(tmp_path)
    project = run_nx.NxProject(name="api", directory="apps/api")
    plan = SimpleNamespace(projects=(project,), saved=(), files={})
    prepared.nx = SimpleNamespace(plan=plan, steps=ALL_STEPS)
    assert run_nx.nx_problems(prepared, launched, None) == [
        "the workspace has 1 projects; the steps need two"
    ]


# ---------------------------------------------------------------------------
# The control: a stale cache the judge must report
# ---------------------------------------------------------------------------


def _control_run(*, stale: bool, ansi: bool = False) -> Run:
    """The control's two steps. With ``stale``, step 4 is what a cache that leaves the
    sources out of its inputs gives: both projects hits, nx exits 0, no verdict."""
    run = Run(ansi)
    run.steps = (FIRST, ADDED)
    run.control = _api("run_nx", "STALE_CACHE")
    if stale:
        run.log(ADDED, hits=[API, SHARED], code=0)
    return run


def _control_problems(run: Run, tmp_path: Path) -> list[str]:
    prepared, launched = run.write(tmp_path)
    return _api("run_nx", "stale_cache_problems")(prepared, launched, None)


@pytest.mark.unit
def test_the_control_is_named_stale_cache_and_cuts_the_inputs_to_the_ash_version():
    assert _api("run_nx", "STALE_CACHE") == "stale-cache"
    assert _api("run_nx", "STALE_INPUTS") == [{"runtime": "ash --version"}]


@pytest.mark.unit
@pytest.mark.parametrize("ansi", [False, True], ids=["plain", "ansi"])
def test_the_control_passes_when_the_judge_reports_the_stale_hit(tmp_path, ansi):
    run = _control_run(stale=True, ansi=ansi)
    assert _control_problems(run, tmp_path) == []
    prepared, launched = run.write(tmp_path)
    reported = _api("run_nx", "nx_problems")(prepared, launched, None)
    assert any(
        _api("run_nx", "STALE_HIT") in problem and ADDED in problem
        for problem in reported
    ), reported


@pytest.mark.unit
def test_the_control_fails_when_the_judge_says_nothing_about_a_stale_hit(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(_module("run_nx"), "nx_problems", lambda *a, **k: [])
    problems = _control_problems(_control_run(stale=True), tmp_path)
    assert len(problems) == 1
    assert "the judge misses a stale cache" in problems[0]
    assert "api:ash-scan" in problems[0] and ADDED in problems[0]


@pytest.mark.unit
def test_the_control_fails_when_the_judge_reports_everything_but_the_stale_hit(
    tmp_path, monkeypatch
):
    other = ["step 1-first-run: nx exited 1, expected 0"]
    monkeypatch.setattr(_module("run_nx"), "nx_problems", lambda *a, **k: other)
    problems = _control_problems(_control_run(stale=True), tmp_path)
    assert len(problems) == 1 and "the judge misses a stale cache" in problems[0]


@pytest.mark.unit
def test_the_control_fails_when_the_run_produced_no_stale_result(tmp_path):
    problems = _control_problems(_control_run(stale=False), tmp_path)
    assert len(problems) == 1
    assert "the control did not produce a stale cache" in problems[0]
    assert "nx exited 1" in problems[0]
    assert "announced api:ash-scan as a run" in problems[0]
    assert "shows nothing about the judge" in problems[0]


@pytest.mark.unit
def test_the_control_names_a_task_nx_did_not_announce(tmp_path):
    run = _control_run(stale=False)
    run.logs[ADDED] = "nothing\n"
    problems = _control_problems(run, tmp_path)
    assert len(problems) == 1 and "announced api:ash-scan as nothing" in problems[0]


@pytest.mark.unit
def test_a_run_that_is_not_the_control_is_refused(tmp_path):
    run = _control_run(stale=True)
    run.control = None
    assert _control_problems(run, tmp_path) == [
        "the run is not the stale-cache control"
    ]


@pytest.mark.unit
def test_a_day_that_changed_during_the_control_is_unmeasured(tmp_path):
    run = _control_run(stale=True)
    run.observed["date_after"] = "2026-12-02"
    assert _control_problems(run, tmp_path) == [_api("run_nx", "DAY_MOVED")]


@pytest.mark.unit
def test_a_control_that_ran_out_of_time_says_so(tmp_path):
    run = _control_run(stale=True)
    run.timed_out = "nx did not finish within 5 s"
    assert _control_problems(run, tmp_path) == [
        "the control did not finish in time: nx did not finish within 5 s"
    ]


# ---------------------------------------------------------------------------
# The workspace the page's blocks make
# ---------------------------------------------------------------------------


def _plan(blocks=BLOCKS, **kwargs):
    return _api("run_nx", "workspace_plan")(blocks, **kwargs)


@pytest.mark.unit
def test_the_workspace_is_the_page_s_blocks_in_page_order_and_what_the_leg_adds():
    plan = _plan()
    assert list(plan.files) == [
        "nx.json",
        "apps/api/project.json",
        "libs/shared/project.json",
        ".gitignore",
        "apps/api/module.py",
        "libs/shared/module.py",
    ]
    assert plan.saved == tuple(path for path, _ in BLOCKS)
    assert [(p.name, p.directory) for p in plan.projects] == [
        ("api", "apps/api"),
        ("shared", "libs/shared"),
    ]
    assert plan.files[".gitignore"] == ".nx/\nnode_modules\n"
    for module in ("apps/api/module.py", "libs/shared/module.py"):
        assert plan.files[module] == "def add(a, b):\n    return a + b\n"


@pytest.mark.unit
def test_the_page_s_text_is_written_as_it_stands():
    blocks = [(path, text.rstrip("\n")) for path, text in BLOCKS]
    plan = _plan(blocks)
    for path, text in blocks:
        assert plan.files[path] == text, path


@pytest.mark.unit
def test_a_project_knows_its_files_and_its_task():
    api = _plan().projects[0]
    assert api.module == "apps/api/module.py"
    assert api.config == "apps/api/.ash.yaml"
    assert api.output == "apps/api/.ash/ash_output"
    assert api.task == "api:ash-scan"


def _without(path: str):
    return [(each, text) for each, text in BLOCKS if each != path]


def _with(*extra):
    return [*BLOCKS, *extra]


def _altered(path: str, text: str):
    return [(each, text if each == path else old) for each, old in BLOCKS]


REFUSED_WORKSPACES = {
    "an absolute path": (_with(("/etc/x.json", "{}")), "not a plain relative path"),
    "a path that climbs out": (_with(("../x.json", "{}")), "not a plain relative"),
    "a backslash": (_with(("apps\\x.json", "{}")), "not a plain relative"),
    "a path that is not normalized": (_with(("apps//x.json", "{}")), "not a plain"),
    "a dot segment": (_with(("./x.json", "{}")), "not a plain relative path"),
    "an empty path": (_with(("", "{}")), "not a plain relative path"),
    "a path into .git": (_with((".git/config", "x")), "outside .git, .nx and"),
    "a path into .nx": (_with((".nx/cache/x", "x")), "outside .git, .nx and"),
    "a path into node_modules": (
        _with(("node_modules/x/project.json", "{}")),
        "outside .git, .nx and node_modules",
    ),
    "a path saved twice": (
        _with(("apps/api/project.json", API_JSON)),
        "two blocks of the page save apps/api/project.json",
    ),
    "no nx.json": (_without("nx.json"), "the page saves no nx.json"),
    "an nx.json that is not JSON": (_altered("nx.json", "{"), "nx.json is not JSON"),
    "an nx.json with no target": (
        _altered("nx.json", '{"targetDefaults": {}}'),
        "defines no targetDefaults['ash-scan']",
    ),
    "a project that is not JSON": (
        _altered("apps/api/project.json", "name: api"),
        "apps/api/project.json is not JSON",
    ),
    "a project with no name": (
        _altered("apps/api/project.json", '{"targets": {"ash-scan": {}}}'),
        "apps/api/project.json has no project name",
    ),
    "a project that does not opt in": (
        _altered("apps/api/project.json", '{"name": "api", "targets": {}}'),
        "does not opt into the ash-scan target",
    ),
    "a project at the root": (
        _with(("project.json", '{"name": "root", "targets": {"ash-scan": {}}}')),
        "each project needs a directory of its own",
    ),
    "two projects named alike": (
        _altered("libs/shared/project.json", API_JSON),
        "two projects of the page are named alike",
    ),
    "one project only": (
        _without("libs/shared/project.json"),
        "they need two",
    ),
    "a page that saves the .gitignore": (
        _with((".gitignore", "x\n")),
        ".gitignore, which the leg writes itself",
    ),
    "a page that saves a module": (
        _with(("apps/api/module.py", "x = 1\n")),
        "apps/api/module.py, which the leg writes itself",
    ),
}


@pytest.mark.unit
@pytest.mark.parametrize("case", sorted(REFUSED_WORKSPACES))
def test_blocks_that_make_no_workspace_are_refused_saying_why(case):
    blocks, why = REFUSED_WORKSPACES[case]
    with pytest.raises(_api("run_nx", "WorkspaceError"), match=re.escape(why)):
        _plan(blocks)


@pytest.mark.unit
def test_a_workspace_error_is_a_value_error():
    assert issubclass(_api("run_nx", "WorkspaceError"), ValueError)


@pytest.mark.unit
def test_replace_changes_a_page_file_and_keeps_the_order():
    stale = _api("run_nx", "stale_cache_config")(NX_JSON)
    plan = _plan(replace={"nx.json": stale})
    assert plan.files["nx.json"] == stale != NX_JSON
    assert plan.saved == tuple(path for path, _ in BLOCKS)
    assert plan.files["apps/api/project.json"] == API_JSON


@pytest.mark.unit
def test_replace_names_only_a_file_the_page_saves():
    with pytest.raises(
        _api("run_nx", "WorkspaceError"), match="the page does not save it"
    ):
        _plan(replace={"other.json": "{}"})


# ---------------------------------------------------------------------------
# The stale-cache config and the planted secret
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_stale_config_cuts_the_inputs_to_the_ash_version_and_changes_nothing_else():
    text = _api("run_nx", "stale_cache_config")(NX_JSON)
    changed, original = json.loads(text), json.loads(NX_JSON)
    assert changed["targetDefaults"]["ash-scan"]["inputs"] == [
        {"runtime": "ash --version"}
    ]
    original["targetDefaults"]["ash-scan"]["inputs"] = [{"runtime": "ash --version"}]
    assert changed == original
    assert text == json.dumps(original, indent=2) + "\n"


@pytest.mark.unit
@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"targetDefaults": {}}',
        '{"targetDefaults": {"ash-scan": {"cache": true}}}',
        '{"targetDefaults": []}',
    ],
)
def test_a_config_with_no_inputs_to_cut_is_refused(text):
    with pytest.raises(ValueError, match="inputs to reduce"):
        _api("run_nx", "stale_cache_config")(text)


@pytest.mark.unit
def test_the_secret_line_is_the_fixture_s_own_assignment_of_a_string():
    line = _api("run_nx", "fixture_secret_line")()
    sample = REPO_ROOT / "tests/test_data/docs_fixtures/sample-project/app.py"
    assert line in sample.read_text(encoding="utf-8").splitlines()
    assert "\n" not in line and line.endswith('"') and " = " in line
    compile(line + "\n", "<secret>", "exec")


@pytest.mark.unit
def test_the_first_assignment_of_a_string_is_the_one_taken(tmp_path):
    source = tmp_path / "app.py"
    source.write_text('LIMIT = 3\nNAME = "a"\nOTHER = "b"\n', encoding="utf-8")
    assert _api("run_nx", "fixture_secret_line")(source) == 'NAME = "a"'
    source.write_text("LIMIT = 3\ndef f():\n    return 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no line that assigns a string"):
        _api("run_nx", "fixture_secret_line")(source)


# ---------------------------------------------------------------------------
# What the leg reads and changes in the workspace
# ---------------------------------------------------------------------------

API_OUTPUT = "apps/api/.ash/ash_output"
SHARED_OUTPUT = "libs/shared/.ash/ash_output"
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")


def _workspace_with_outputs(tmp_path: Path):
    """A workspace root holding both projects' output directories, each with files,
    and a file beside each that the leg must never remove."""
    root = tmp_path / "workspace"
    plan = _plan()
    for project in plan.projects:
        output = root / project.output
        (output / "reports").mkdir(parents=True)
        (output / "reports" / "ash.sarif").write_text("{}", encoding="utf-8")
        (output / "ash.log").write_text("log\n", encoding="utf-8")
        (root / project.directory / "keep.txt").write_text("keep\n", encoding="utf-8")
    return root, plan


@pytest.mark.unit
def test_the_outputs_are_removed_and_nothing_beside_them(tmp_path):
    root, plan = _workspace_with_outputs(tmp_path)
    removed = _api("run_nx", "remove_outputs")(root, plan)
    assert removed == [API_OUTPUT, SHARED_OUTPUT]
    for project in plan.projects:
        assert not (root / project.output).exists()
        assert (root / project.directory / ".ash").is_dir(), "only ash_output goes"
        assert (root / project.directory / "keep.txt").read_text() == "keep\n"


@pytest.mark.unit
def test_an_output_directory_that_is_not_there_is_left_alone(tmp_path):
    root, plan = _workspace_with_outputs(tmp_path)
    _api("run_nx", "remove_outputs")(root, plan)
    assert _api("run_nx", "remove_outputs")(root, plan) == []


@POSIX_ONLY
@pytest.mark.unit
def test_an_output_that_is_a_link_is_refused_and_not_followed(tmp_path):
    root, plan = _workspace_with_outputs(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "reports").mkdir(parents=True)
    (elsewhere / "reports" / "ash.sarif").write_text("{}", encoding="utf-8")
    shutil.rmtree(root / API_OUTPUT)
    (root / API_OUTPUT).symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(ValueError, match="is a link"):
        _api("run_nx", "remove_outputs")(root, plan)
    assert (elsewhere / "reports" / "ash.sarif").is_file()


@POSIX_ONLY
@pytest.mark.unit
def test_an_output_that_leaves_the_workspace_by_a_linked_parent_is_refused(tmp_path):
    root, plan = _workspace_with_outputs(tmp_path)
    outside = tmp_path / "outside"
    (outside / "ash_output").mkdir(parents=True)
    (outside / "ash_output" / "keep.txt").write_text("keep\n", encoding="utf-8")
    shutil.rmtree(root / "apps" / "api" / ".ash")
    (root / "apps" / "api" / ".ash").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="outside the workspace"):
        _api("run_nx", "remove_outputs")(root, plan)
    assert (outside / "ash_output" / "keep.txt").is_file()


@pytest.mark.unit
def test_the_snapshot_lists_each_output_s_files_and_none_for_a_missing_one(tmp_path):
    root, plan = _workspace_with_outputs(tmp_path)
    shutil.rmtree(root / SHARED_OUTPUT)
    assert _api("run_nx", "outputs_snapshot")(root, plan) == {
        "api": ["ash.log", "reports/ash.sarif"],
        "shared": None,
    }


@pytest.mark.unit
def test_file_hashes_are_sha256_and_none_for_a_missing_file(tmp_path):
    (tmp_path / "a.json").write_bytes(b"{}\n")
    found = _api("run_nx", "file_hashes")(tmp_path, ["a.json", "b.json"])
    assert found == {"a.json": hashlib.sha256(b"{}\n").hexdigest(), "b.json": None}


# ---------------------------------------------------------------------------
# Nothing of the run is left running
# ---------------------------------------------------------------------------


def _processes(tmp_path: Path, entries: dict) -> Path:
    """A /proc of ``entries``: pid -> (working directory or None, command line)."""
    proc = tmp_path / "proc"
    proc.mkdir()
    for pid, (cwd, command) in entries.items():
        directory = proc / str(pid)
        directory.mkdir()
        if cwd is not None:
            (directory / "cwd").symlink_to(cwd)
        words = command.split(" ")
        (directory / "cmdline").write_bytes(("\0".join(words) + "\0").encode())
    (proc / "self").mkdir()
    (proc / "cpuinfo").write_text("model name: x\n", encoding="utf-8")
    return proc


@POSIX_ONLY
@pytest.mark.unit
def test_a_process_in_the_workspace_or_the_tool_directory_is_left_over(tmp_path):
    root, tool = tmp_path / "ws", tmp_path / "tool"
    proc = _processes(
        tmp_path,
        {
            11: (str(root / "apps" / "api"), "node run.js"),
            12: (str(tool / "node_modules" / "nx" / "src" / "daemon"), "node d.js"),
            13: (str(tmp_path / "elsewhere"), f"node x.js {root}/apps"),
        },
    )
    found = _api("run_nx", "leftover_processes")(
        [root, tool], mentions=[root], proc_root=proc
    )
    assert [line.split(",")[0] for line in found] == ["pid 11", "pid 12", "pid 13"]
    assert "working directory " + str(root / "apps" / "api") in found[0]
    assert "node run.js" in found[0]


@POSIX_ONLY
@pytest.mark.unit
def test_a_process_that_only_names_the_tool_directory_is_another_run_s(tmp_path):
    root, tool = tmp_path / "ws", tmp_path / "tool"
    proc = _processes(
        tmp_path,
        {
            14: (str(tmp_path / "other-ws"), f"node {tool}/node_modules/nx/bin/nx.js"),
            15: (str(tmp_path / "ws-other"), "node run.js"),
            16: (str(tmp_path / "elsewhere"), f"node x.js {root}-other/apps"),
            17: (None, "sleep 1"),
        },
    )
    assert (
        _api("run_nx", "leftover_processes")(
            [root, tool], mentions=[root], proc_root=proc
        )
        == []
    ), "a name that only starts like the workspace's is not the workspace"


@POSIX_ONLY
@pytest.mark.unit
def test_the_test_process_itself_is_never_left_over(tmp_path):
    root = tmp_path / "ws"
    proc = _processes(tmp_path, {21: (str(root), "pytest"), 22: (str(root), "node")})
    found = _api("run_nx", "leftover_processes")(
        [root], mentions=[root], proc_root=proc, ignore={21}
    )
    assert [line.split(",")[0] for line in found] == ["pid 22"]


@pytest.mark.unit
def test_a_missing_proc_directory_finds_nothing(tmp_path):
    assert (
        _api("run_nx", "leftover_processes")(
            [tmp_path / "ws"], proc_root=tmp_path / "no-proc"
        )
        == []
    )


# ---------------------------------------------------------------------------
# The node that runs Nx
# ---------------------------------------------------------------------------


def _program(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o755)
    return path


@POSIX_ONLY
@pytest.mark.unit
def test_the_node_dir_is_where_the_outer_path_finds_node_first(tmp_path):
    _program(tmp_path / "first", "node")
    _program(tmp_path / "second", "node")
    outer = {"PATH": f"{tmp_path / 'none'}:{tmp_path / 'first'}:{tmp_path / 'second'}"}
    assert _api("run_nx", "node_dir")(outer) == tmp_path / "first"


@POSIX_ONLY
@pytest.mark.unit
def test_a_node_dir_that_holds_an_ash_is_refused(tmp_path):
    _program(tmp_path / "bin", "node")
    _program(tmp_path / "bin", "ash")
    with pytest.raises(ValueError, match="also holds an ash"):
        _api("run_nx", "node_dir")({"PATH": str(tmp_path / "bin")})


@POSIX_ONLY
@pytest.mark.unit
def test_the_poisoned_ash_directory_is_never_the_node_dir(tmp_path):
    _program(tmp_path / "poison", "node")
    with pytest.raises(ValueError, match="poisoned ash"):
        _api("run_nx", "node_dir")(
            {"PATH": str(tmp_path / "poison")}, poisoned=tmp_path / "poison"
        )
    assert _api("run_nx", "node_dir")({"PATH": str(tmp_path / "poison")}) == (
        tmp_path / "poison"
    )


@pytest.mark.unit
@pytest.mark.parametrize("outer", [{}, {"PATH": ""}, {"PATH": "/no/such/directory"}])
def test_no_node_on_the_outer_path_is_refused(outer):
    with pytest.raises(ValueError, match="no node is on the outer PATH"):
        _api("run_nx", "node_dir")(outer)


# ---------------------------------------------------------------------------
# The launches, with a runner that starts nothing
# ---------------------------------------------------------------------------


class ScriptedRun:
    """Stands in for env.run_in_new_session: records each launch, runs ``effects`` with
    the launch's number, writes what ``script`` says for that number into the launch's
    log, and starts nothing. A script entry is (exit code, text), or "timeout"."""

    def __init__(self, script=None, effects=None):
        self.calls: list[tuple[list[str], dict]] = []
        self.script = script or {}
        self.effects = effects

    def __call__(self, command, **kwargs):
        index = len(self.calls)
        self.calls.append((list(command), kwargs))
        if self.effects is not None:
            self.effects(index)
        scripted = self.script.get(index, (0, ""))
        if scripted == "timeout":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        code, text = scripted
        kwargs["stdout"].write(text.encode("utf-8"))
        kwargs["stdout"].flush()
        return subprocess.CompletedProcess(list(command), code)


def _launched(call):
    """The environment, the words after it, and the keyword arguments of one launch."""
    command, kwargs = call
    assert command[:2] == ["env", "-i"], command
    rest, env = list(command[2:]), {}
    while rest and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", rest[0]):
        key, value = rest.pop(0).split("=", 1)
        env[key] = value
    return env, rest, kwargs


def _without_marker(env: dict) -> dict:
    marker = _api("env", "LAUNCH_MARKER")
    assert env.get(marker), "each launch carries a marker of its own"
    return {key: value for key, value in env.items() if key != marker}


@pytest.mark.unit
def test_nx_is_started_with_env_i_in_a_session_of_its_own_and_nothing_is_swept(
    tmp_path,
):
    fake = ScriptedRun({0: (3, "output\n")})
    home = _home(tmp_path)
    cache = tmp_path / "the-run-s-cache" / "nx-cache"
    log = tmp_path / "logs" / "nx.log"
    code = _api("run_nx", "run_nx")(
        ["/tool/nx", *RUN_MANY],
        runner_bin=tmp_path / "tool" / "node_modules" / ".bin",
        node_dir=tmp_path / "node",
        ash_bin=tmp_path / "venv" / "bin",
        cwd=tmp_path,
        home=home,
        cache_dir=cache,
        tool_cache=tmp_path / "tool-cache",
        outer=OUTER,
        log=log,
        run=fake,
        timeout=37,
    )
    assert code == 3 and log.read_text(encoding="utf-8") == "output\n"
    env, words, kwargs = _launched(fake.calls[0])
    assert words == ["/tool/nx", *RUN_MANY]
    assert env[CACHE_VARIABLE] == str(cache), "the launch names the directory it got"
    assert _without_marker(env) == _nx_env(tmp_path, home=home, cache_dir=cache)
    assert kwargs["cwd"] == tmp_path and kwargs["stdin"] == subprocess.DEVNULL
    process_env = kwargs["env"]
    assert set(process_env) == {"PATH"}
    assert process_env["PATH"] == _api("env", "SYSTEM_PATH")
    assert kwargs["timeout"] == 37 and kwargs["start_new_session"] is True
    assert kwargs["containers"] is None, "nx starts no container, so none is swept"


@pytest.mark.unit
def test_a_launch_of_nx_that_runs_out_of_time_names_its_log(tmp_path):
    log = tmp_path / "logs" / "nx.log"
    with pytest.raises(_api("env", "LaunchTimedOut")) as raised:
        _api("run_nx", "run_nx")(
            ["/tool/nx", *RUN_MANY],
            runner_bin=tmp_path / "tool",
            node_dir=tmp_path / "node",
            ash_bin=tmp_path / "venv" / "bin",
            cwd=tmp_path,
            home=_home(tmp_path),
            cache_dir=_cache_dir(tmp_path),
            tool_cache=tmp_path / "tool-cache",
            outer=OUTER,
            log=log,
            run=ScriptedRun({0: "timeout"}),
            timeout=5,
        )
    assert str(log) in str(raised.value)


REQUIREMENT = "automated-security-helper[cdk] @ file:///wheels/x.whl#sha256=" + "a" * 64


def _build(tmp_path: Path, fake: ScriptedRun, **override):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    arguments = {
        "python": tmp_path / "base-python" / "python3",
        "venv": work / "ash-venv",
        "requirement": REQUIREMENT,
        "work": work,
        "out": tmp_path / "out",
        "tool_cache": tmp_path / "tool-cache",
        "outer": OUTER,
        "timeout": 11,
        "run": fake,
        **override,
    }
    return _api("run_nx", "build_ash_environment")(**arguments), arguments


def _installing(tmp_path: Path):
    """An effect that makes the install's ``ash`` the way pip does, at launch 1."""

    def effect(index: int) -> None:
        if index == 1:
            bin_dir = tmp_path / "work" / "ash-venv" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            (bin_dir / "ash").write_text("#!/bin/sh\n", encoding="utf-8")

    return effect


@pytest.mark.unit
def test_the_ash_environment_is_made_installed_and_read_back_in_three_launches(
    tmp_path,
):
    fake = ScriptedRun(effects=_installing(tmp_path))
    seen: list[tuple[str, list[str]]] = []
    (install_log, provenance_log), arguments = _build(
        tmp_path, fake, record=lambda label, argv: seen.append((label, list(argv)))
    )
    venv = arguments["venv"]
    python = str(venv / "bin" / "python")
    wanted = [
        [str(arguments["python"]), "-m", "venv", str(venv)],
        [python, "-m", "pip", "install", REQUIREMENT],
        [python, "-I", "-c", _api("provenance", "PRINT_PROGRAM")],
    ]
    assert len(fake.calls) == 3
    assert [_launched(call)[1] for call in fake.calls] == wanted
    assert seen == [
        ("ash environment venv", wanted[0]),
        ("ash environment install", wanted[1]),
        ("ash environment provenance", wanted[2]),
    ]
    assert install_log == tmp_path / "out" / "ash-environment-install.log"
    assert provenance_log == tmp_path / "out" / "ash-environment-provenance.log"
    homes = set()
    for call in fake.calls:
        env, _, kwargs = _launched(call)
        assert env["PATH"].split(os.pathsep)[0] == str(venv / "bin")
        assert env["PIP_DISABLE_PIP_VERSION_CHECK"] == "1"
        assert env["PIP_NO_INPUT"] == "1"
        assert not {"CI", "NX_DAEMON", "ASH_SCANNERS", CACHE_VARIABLE} & set(env), env
        assert kwargs["cwd"] == tmp_path / "work" and kwargs["timeout"] == 11
        assert kwargs["containers"] is None
        homes.add(env["HOME"])
    assert homes == {
        str(tmp_path / "work" / f"home-ash-environment-{label}")
        for label in ("venv", "install", "provenance")
    }, "each launch has a new, empty HOME of its own"


@pytest.mark.unit
def test_a_step_of_the_ash_environment_that_fails_stops_it_and_shows_the_end_of_its_log(
    tmp_path,
):
    fake = ScriptedRun({1: (2, "ERROR: no matching distribution found\n")})
    with pytest.raises(_api("run_nx", "NxSetupError")) as raised:
        _build(tmp_path, fake)
    assert "the install step of the ASH environment exited 2" in str(raised.value)
    assert "no matching distribution found" in str(raised.value)
    assert len(fake.calls) == 2, "no provenance print runs after a failed install"


@pytest.mark.unit
def test_an_install_that_leaves_no_ash_command_is_refused(tmp_path):
    with pytest.raises(_api("run_nx", "NxSetupError"), match="left no ash command"):
        _build(tmp_path, ScriptedRun())


@pytest.mark.unit
def test_a_step_of_the_ash_environment_that_runs_out_of_time_is_a_setup_error(tmp_path):
    fake = ScriptedRun({0: "timeout"})
    with pytest.raises(
        _api("run_nx", "NxSetupError"), match="venv step .* ran out of time"
    ):
        _build(tmp_path, fake)
    assert len(fake.calls) == 1


# ---------------------------------------------------------------------------
# The nine steps, with launches that start nothing
# ---------------------------------------------------------------------------

PLANTED = 'PLANTED_BY_THE_LEG = "added before step 4"'
MODULE_TEXT = "def add(a, b):\n    return a + b\n"
CHANGE_TEXT = "\n\ndef subtract(a, b):\n    return a - b\n"
CONFIG_TEXT = "project_name: api-docs-fixture\n"
PLANTED_MODULE = MODULE_TEXT + PLANTED + "\n"
GONE = {"api": False, "shared": False}
BACK = {"api": True, "shared": True}
#: What nx finds when each step starts: the api module, the shared module, the api
#: config, whether each project's output directory exists, and the commits made so far.
WORKSPACE_BEFORE = {
    FIRST: (MODULE_TEXT, MODULE_TEXT, None, GONE, 0),
    SECOND: (MODULE_TEXT, MODULE_TEXT, None, BACK, 0),
    RESTORE: (MODULE_TEXT, MODULE_TEXT, None, GONE, 0),
    ADDED: (PLANTED_MODULE, MODULE_TEXT, None, BACK, 0),
    KEPT: (PLANTED_MODULE, MODULE_TEXT, None, BACK, 0),
    REMOVED: (MODULE_TEXT, MODULE_TEXT, None, BACK, 0),
    CONFIG_ADDED: (MODULE_TEXT, MODULE_TEXT, CONFIG_TEXT, BACK, 0),
    CONFIG_REMOVED: (MODULE_TEXT, MODULE_TEXT, None, BACK, 0),
    AFFECTED_STEP: (MODULE_TEXT, MODULE_TEXT, None, BACK, 1),
}


class Commits:
    """Stands in for fixture.commit_on_new_branch: records the call, commits nothing."""

    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, project, home, *, branch, files, message):
        self.calls.append(
            {
                "project": project,
                "home": home,
                "branch": branch,
                "files": dict(files),
                "message": message,
            }
        )
        return "0" * 40


class Clock:
    """Gives the days it was made with, one for each reading; a third reading fails."""

    def __init__(self, *days: str):
        self.days = list(days)

    def __call__(self):
        return datetime.fromisoformat(f"{self.days.pop(0)}T23:59:59+00:00")


class Steps:
    """A prepared Nx run on a workspace written to disk, and a runner that starts
    nothing. Each launch records what nx would find in the workspace (``seen``), then
    leaves each project's output directory with a report, as ASH does. ``script``
    changes what launches give, by launch number; ``extra`` names more files a launch
    leaves in each output directory; ``breaks_at`` is a launch that fails; ``git``
    makes the workspace a real repository, whose step 8 commit is the real one."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        steps=None,
        script=None,
        days=None,
        extra=None,
        breaks_at=None,
        git=False,
    ):
        run_nx = _module("run_nx")
        self.tmp_path = tmp_path
        self.plan = run_nx.workspace_plan(BLOCKS)
        self.git, self.git_home, self.base_sha = git, tmp_path / "git-home", None
        if git:
            workspace = _module("fixture").make_workspace_fixture(
                tmp_path / "git-workspace", files=self.plan.files
            )
            self.root, self.git_home = workspace.project, workspace.home
            self.base_sha = workspace.base_sha
        else:
            self.root = tmp_path / "workspace"
            for path, text in self.plan.files.items():
                target = self.root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
        self.steps = tuple(steps or ALL_STEPS)
        self.nx = run_nx.NxRun(
            plan=self.plan,
            root=self.root,
            tool_root=tmp_path / "tool",
            venv=tmp_path / "venv",
            install_log=tmp_path / "out" / "install.log",
            provenance_log=tmp_path / "out" / "provenance.log",
            steps=self.steps,
        )
        logs = clean_logs()
        scripted = {
            index: (CODES[step], logs[step]) for index, step in enumerate(self.steps)
        }
        scripted.update(script or {})
        self.commits = Commits()
        self.clock = Clock(*(days or ("2026-12-01", "2026-12-01")))
        self.extra = extra or {}
        self.breaks_at = breaks_at
        self.seen: list[dict] = []
        self.fake = ScriptedRun(scripted, effects=self._launching)
        self.program = tmp_path / "tool" / "node_modules" / ".bin" / "nx"

    def _text(self, path: str):
        file = self.root / path
        return file.read_text(encoding="utf-8") if file.exists() else None

    def _launching(self, index: int) -> None:
        api, shared = self.plan.projects
        self.seen.append(
            {
                "api module": self._text(api.module),
                "shared module": self._text(shared.module),
                "api config": self._text(api.config),
                "outputs": {
                    project.name: (self.root / project.output).is_dir()
                    for project in self.plan.projects
                },
                "commits": len(self.commits.calls),
            }
        )
        if index == self.breaks_at:
            raise RuntimeError("the launch broke")
        for project in self.plan.projects:
            for name in ["reports/ash.sarif", *self.extra.get(index, [])]:
                path = self.root / project.output / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("{}", encoding="utf-8")

    def run(self, **override):
        arguments = {
            "program": self.program,
            "node": self.tmp_path / "node",
            "work": self.tmp_path / "work",
            "out": self.tmp_path / "out",
            "tool_cache": self.tmp_path / "tool-cache",
            "outer": OUTER,
            "git_home": self.git_home,
            "secret": PLANTED,
            "run": self.fake,
            "clock": self.clock,
            "proc_root": self.tmp_path / "no-proc",
        }
        if not self.git:
            arguments["commit"] = self.commits
        return _api("run_nx", "run_steps")(self.nx, **{**arguments, **override})

    def observations(self) -> dict:
        path = self.tmp_path / "out" / _api("run_nx", "OBSERVATIONS")
        return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.unit
def test_the_nine_steps_start_nx_one_after_another_with_the_two_command_lines(
    tmp_path,
):
    steps = Steps(tmp_path)
    result = steps.run()
    nx = str(steps.program)
    assert [_launched(call)[1] for call in steps.fake.calls] == [
        [nx, *RUN_MANY]
    ] * 8 + [[nx, *AFFECTED]]
    assert list(result.steps) == list(ALL_STEPS) and result.steps == CODES
    assert result.code == CODES[AFFECTED_STEP] and result.timed_out is None


@pytest.mark.unit
def test_each_step_has_a_new_home_a_marker_of_its_own_and_the_legs_environment(
    tmp_path,
):
    steps = Steps(tmp_path)
    steps.run(timeout=90)
    assert len(steps.fake.calls) == 9
    homes, markers = set(), set()
    for step, call in zip(ALL_STEPS, steps.fake.calls):
        env, _, kwargs = _launched(call)
        home = tmp_path / "work" / f"home-nx-{step}"
        assert home.is_dir() and not any(home.iterdir()), step
        assert _without_marker(env) == _nx_env(tmp_path, home=home), step
        homes.add(env["HOME"])
        markers.add(env[_api("env", "LAUNCH_MARKER")])
        assert kwargs["cwd"] == steps.root and kwargs["timeout"] == 90, step
        assert kwargs["containers"] is None, step
    assert len(homes) == 9, "each step has a new HOME of its own"
    assert len(markers) == 9, "each launch has a marker of its own"


@pytest.mark.unit
def test_the_nine_steps_share_one_cache_directory_outside_every_home_and_the_workspace(
    tmp_path,
):
    # Nx keeps its local cache under HOME unless NX_CACHE_DIRECTORY says where, so a
    # HOME for each step would make every step a miss. The one directory the steps
    # share is new and empty when the first step starts, and nothing empties it.
    steps = Steps(tmp_path)
    cache = tmp_path / "work" / "nx-cache"
    listed: list[list[str] | None] = []
    launching = steps.fake.effects

    def watching(index: int) -> None:
        if cache.is_dir():
            listed.append(sorted(path.name for path in cache.iterdir()))
            (cache / f"entry-{index}").write_text("cached\n", encoding="utf-8")
        else:
            listed.append(None)
        launching(index)

    steps.fake.effects = watching
    steps.run()
    assert len(steps.fake.calls) == 9
    # Each step finds what the steps before it cached, and the first finds nothing.
    assert listed == [[f"entry-{n}" for n in range(index)] for index in range(9)]
    named, homes = set(), []
    for call in steps.fake.calls:
        env, _, _ = _launched(call)
        named.add(env[CACHE_VARIABLE])
        homes.append(Path(env["HOME"]))
    assert named == {str(cache)}, "every step names the one same directory"
    assert cache.is_dir() and len(set(homes)) == 9
    for home in homes:
        assert not cache.is_relative_to(home), home
        assert not home.is_relative_to(cache), home
    assert not cache.is_relative_to(steps.root), "the cache is outside the workspace"
    assert not steps.root.is_relative_to(cache), "and the workspace is outside it"


@pytest.mark.unit
def test_the_workspace_nx_finds_at_each_step_is_the_one_the_scenario_needs(tmp_path):
    steps = Steps(tmp_path)
    steps.run()
    assert len(steps.seen) == 9
    found = {
        step: (
            seen["api module"],
            seen["shared module"],
            seen["api config"],
            seen["outputs"],
            seen["commits"],
        )
        for step, seen in zip(ALL_STEPS, steps.seen)
    }
    assert found == WORKSPACE_BEFORE


@pytest.mark.unit
def test_step_8_commits_the_second_project_s_change_on_a_branch_of_its_own(tmp_path):
    steps = Steps(tmp_path)
    steps.run()
    assert steps.commits.calls == [
        {
            "project": steps.root,
            "home": tmp_path / "git-home",
            "branch": "change-the-second-project",
            "files": {"libs/shared/module.py": MODULE_TEXT + CHANGE_TEXT},
            "message": "Change libs/shared/module.py",
        }
    ]


@pytest.mark.unit
def test_a_module_with_no_final_newline_gets_one_and_comes_back_as_it_was(tmp_path):
    steps = Steps(tmp_path)
    (steps.root / "apps" / "api" / "module.py").write_bytes(b"x = 1")
    steps.run()
    seen = dict(zip(ALL_STEPS, steps.seen))
    assert seen[ADDED]["api module"] == "x = 1\n" + PLANTED + "\n"
    assert seen[KEPT]["api module"] == "x = 1\n" + PLANTED + "\n"
    assert seen[REMOVED]["api module"] == "x = 1"


@pytest.mark.unit
def test_the_line_step_4_adds_is_the_fixture_s_own_unless_one_is_given(tmp_path):
    steps = Steps(tmp_path)
    steps.run(secret=None)
    line = _api("run_nx", "fixture_secret_line")()
    seen = dict(zip(ALL_STEPS, steps.seen))
    assert seen[ADDED]["api module"] == MODULE_TEXT + line + "\n"
    assert seen[REMOVED]["api module"] == MODULE_TEXT


@pytest.mark.unit
def test_each_step_has_a_log_of_its_own_and_the_combined_log_joins_them(tmp_path):
    steps = Steps(tmp_path)
    result = steps.run()
    logs, out = clean_logs(), tmp_path / "out"
    for step in ALL_STEPS:
        assert (out / f"nx-{step}.log").read_text(encoding="utf-8") == logs[step]
    assert result.log == out / "nx.log"
    assert result.log.read_text(encoding="utf-8") == "".join(
        f"### {step}\n{logs[step]}" for step in ALL_STEPS
    )


@pytest.mark.unit
def test_the_combined_log_ends_each_text_with_a_newline_and_keeps_an_empty_one_empty(
    tmp_path,
):
    steps = Steps(
        tmp_path, steps=(FIRST, SECOND), script={0: (0, "no newline"), 1: (0, "")}
    )
    result = steps.run()
    assert result.log.read_text(encoding="utf-8") == (
        f"### {FIRST}\nno newline\n### {SECOND}\n"
    )


@pytest.mark.unit
def test_the_run_writes_what_the_judge_reads_beyond_the_logs(tmp_path):
    steps = Steps(tmp_path, extra={1: ["reports/extra.txt"]})
    steps.run()
    observed = steps.observations()
    assert set(observed) == {
        "date_before",
        "date_after",
        "outputs",
        "files",
        "leftover",
    }
    assert observed["date_before"] == observed["date_after"] == "2026-12-01"
    assert list(observed["outputs"]) == list(ALL_STEPS)
    for step, found in observed["outputs"].items():
        listed = ["reports/ash.sarif"]
        if step == SECOND:
            listed.append("reports/extra.txt")
        assert found == {"api": listed, "shared": listed}, step
    assert observed["files"] == {
        path: hashlib.sha256(text.encode("utf-8")).hexdigest() for path, text in BLOCKS
    }
    assert observed["leftover"] == []


@pytest.mark.unit
def test_the_run_records_the_day_it_started_and_the_day_it_ended(tmp_path):
    steps = Steps(tmp_path, days=("2026-12-01", "2026-12-02"))
    steps.run()
    observed = steps.observations()
    assert (observed["date_before"], observed["date_after"]) == (
        "2026-12-01",
        "2026-12-02",
    )


@pytest.mark.unit
def test_each_launch_is_recorded_before_it_starts(tmp_path):
    steps = Steps(tmp_path)
    recorded = []
    steps.run(
        record=lambda label, argv: recorded.append(
            (label, list(argv), len(steps.fake.calls))
        )
    )
    nx = str(steps.program)
    assert [(label, argv) for label, argv, _ in recorded] == [
        (f"nx {step}", [nx, *(AFFECTED if step == AFFECTED_STEP else RUN_MANY)])
        for step in ALL_STEPS
    ]
    assert [started for _, _, started in recorded] == list(range(9))


@pytest.mark.unit
def test_a_step_that_runs_out_of_time_ends_the_run_and_the_rest_do_not_start(tmp_path):
    steps = Steps(tmp_path, script={3: "timeout"})
    result = steps.run(timeout=5)
    assert len(steps.fake.calls) == 4
    assert list(result.steps.values()) == [0, 0, 0] + [None] * 6
    assert result.code == 0
    assert "did not finish within 5 s" in result.timed_out
    assert "nx-4-secret-added.log" in result.timed_out
    text = result.log.read_text(encoding="utf-8")
    headers = [line for line in text.splitlines() if line.startswith("### ")]
    assert headers == [f"### {step}" for step in ALL_STEPS[:4]]
    assert "the launch was stopped after its time limit of 5 s" in text
    observed = steps.observations()
    assert list(observed["outputs"]) == list(ALL_STEPS[:3])
    assert observed["date_after"] == "2026-12-01"


@pytest.mark.unit
def test_a_run_whose_first_step_runs_out_of_time_has_no_exit_code(tmp_path):
    steps = Steps(tmp_path, script={0: "timeout"})
    result = steps.run(timeout=5)
    assert result.code == -1 and set(result.steps.values()) == {None}
    assert steps.observations()["outputs"] == {}


@POSIX_ONLY
@pytest.mark.unit
def test_a_process_the_run_leaves_behind_is_recorded_for_the_judge(tmp_path):
    root, tool = tmp_path / "workspace", tmp_path / "tool"
    proc = _processes(
        tmp_path,
        {
            9000001: (str(root / "apps" / "api"), "node run.js"),
            9000002: (str(tool / "node_modules" / "nx"), "node daemon.js"),
            9000003: (str(tmp_path / "elsewhere"), "node other.js"),
        },
    )
    steps = Steps(tmp_path)
    steps.run(proc_root=proc)
    left = steps.observations()["leftover"]
    assert [line.split(",")[0] for line in left] == ["pid 9000001", "pid 9000002"]


@pytest.mark.unit
def test_the_observations_are_written_when_a_launch_fails_some_other_way(tmp_path):
    steps = Steps(tmp_path, breaks_at=2)
    with pytest.raises(RuntimeError, match="the launch broke"):
        steps.run()
    observed = steps.observations()
    assert list(observed["outputs"]) == [FIRST, SECOND]
    assert observed["date_after"] is None
    assert set(observed["files"]) == {path for path, _ in BLOCKS}


@pytest.mark.unit
def test_restoring_a_file_that_no_step_changed_is_refused(tmp_path):
    steps = Steps(tmp_path, steps=(FIRST, REMOVED))
    with pytest.raises(ValueError, match="restores a file no earlier step changed"):
        steps.run()
    assert len(steps.fake.calls) == 1, "only the first step started"


@pytest.mark.unit
def test_a_cache_directory_left_by_an_earlier_run_stops_the_run_before_any_step(
    tmp_path,
):
    steps = Steps(tmp_path)
    left = tmp_path / "work" / "nx-cache"
    left.mkdir(parents=True)
    (left / "entry").write_text("cached by an earlier run\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        steps.run()
    assert steps.fake.calls == [], "no step starts on a cache that is not new"
    assert [path.name for path in left.iterdir()] == ["entry"], "and it is left alone"


@pytest.mark.unit
def test_the_control_runs_its_two_steps_and_no_others(tmp_path):
    steps = Steps(tmp_path, steps=_api("run_nx", "CONTROL_STEPS"))
    result = steps.run()
    nx = str(steps.program)
    assert [_launched(call)[1] for call in steps.fake.calls] == [[nx, *RUN_MANY]] * 2
    assert result.steps == {FIRST: CODES[FIRST], ADDED: CODES[ADDED]}
    assert result.code == CODES[ADDED]
    assert steps.seen[1]["api module"] == PLANTED_MODULE


# ---------------------------------------------------------------------------
# The wiring in pipelines.py: what an Nx block is, its control, and its install
# ---------------------------------------------------------------------------

NX_PAGE = "docs/content/docs/ci/nx.md"
OTHER_PAGE = "docs/content/docs/ci/nx-monorepo.md"
WHEEL_NAME = "automated_security_helper-1-py3-none-any.whl"


def _census_run(runner="nx", *, page=NX_PAGE, ordinal=1, line=10):
    return _api("census", "CensusRun")(
        runner=runner,
        page=page,
        ordinal=ordinal,
        line=line,
        kind="nx" if runner == "nx" else "github-actions",
        event=None if runner == "nx" else "push",
        changed_files=False,
        composed_from=None,
    )


@pytest.mark.unit
def test_the_blocks_of_the_nx_leg_install_nothing_whatever_their_text_says():
    pipelines = _module("pipelines")
    texts = [
        "",
        "{}\n",
        pipelines.RELEASE_INSTALL + "1.2.3\n",
        pipelines.REUSABLE + "run-ash-security-scan.yml@v1.2.3\n",
        pipelines.BUILT_IMAGE,
    ]
    for text in texts:
        assert pipelines.install_mechanism("nx", text) == "harness", text
    assert "harness" not in pipelines.CONTROLLED_MECHANISMS


@pytest.mark.unit
def test_an_nx_block_is_saved_as_nx_json_whatever_its_save_as_says():
    pipeline_path = _api("pipelines", "pipeline_path")
    assert _api("pipelines", "PIPELINE_PATHS")["nx"] == "nx.json"
    assert pipeline_path("nx") == "nx.json"
    assert pipeline_path("nx", save_as="apps/api/project.json") == "nx.json"


@pytest.mark.unit
def test_no_negative_control_is_made_for_the_nx_leg():
    pipelines = _module("pipelines")
    release = pipelines.RELEASE_INSTALL + "1.2.3"
    runs = [
        _census_run(ordinal=1),
        _census_run(ordinal=2, line=30),
        _census_run(page=OTHER_PAGE),
    ]
    assert pipelines.negative_controls(runs, composed=lambda run: release) == []
    act = _census_run("act", page="docs/content/docs/ci/github-actions.md")
    controls = pipelines.negative_controls([act, *runs], composed=lambda run: release)
    assert [(run.runner, mechanism) for run, mechanism in controls] == [
        ("act", "wheel")
    ]


@pytest.mark.unit
def test_the_cache_control_is_the_first_nx_block_of_each_page():
    pipelines = _module("pipelines")
    first, second = _census_run(ordinal=1), _census_run(ordinal=2, line=30)
    other = _census_run(page=OTHER_PAGE)
    act = _census_run("act", page=NX_PAGE)
    stale = _api("run_nx", "STALE_CACHE")
    assert pipelines.cache_controls([act, first, second, other]) == [
        (first, stale),
        (other, stale),
    ]
    assert pipelines.cache_controls([act]) == []
    assert pipelines.cache_controls([]) == []


def _wheel_state(tmp_path: Path, mechanism):
    wheel = tmp_path / WHEEL_NAME
    wheel.write_bytes(b"the wheel under test")
    return SimpleNamespace(
        mechanism=mechanism,
        under_test=SimpleNamespace(
            wheel=wheel,
            wheel_sha256=hashlib.sha256(b"the wheel under test").hexdigest(),
        ),
    )


@pytest.mark.unit
def test_the_wheel_the_harness_installed_must_still_be_the_one_the_session_hashed(
    tmp_path,
):
    check = _api("pipelines", "wheel_hash_problems")
    prepared = _wheel_state(tmp_path, "harness")
    assert check(prepared) == []
    wheel = prepared.under_test.wheel
    wheel.write_bytes(b"another wheel")
    problems = check(prepared)
    assert len(problems) == 1
    assert str(wheel) in problems[0] and prepared.under_test.wheel_sha256 in problems[0]
    wheel.unlink()
    assert "is not a file after the run" in check(prepared)[0]


@POSIX_ONLY
@pytest.mark.unit
def test_a_link_in_place_of_the_wheel_is_not_the_wheel(tmp_path):
    prepared = _wheel_state(tmp_path, "harness")
    real = prepared.under_test.wheel
    link = tmp_path / "link.whl"
    link.symlink_to(real)
    prepared.under_test.wheel = link
    problems = _api("pipelines", "wheel_hash_problems")(prepared)
    assert len(problems) == 1 and "is not a file after the run" in problems[0]


@pytest.mark.unit
@pytest.mark.parametrize("mechanism", ["git", "built", None])
def test_only_an_install_of_the_wheel_has_a_wheel_to_hash(tmp_path, mechanism):
    prepared = _wheel_state(tmp_path, mechanism)
    prepared.under_test.wheel.write_bytes(b"another wheel")
    assert _api("pipelines", "wheel_hash_problems")(prepared) == []


class Evidence:
    """What nx_install_problems reads: the wheel, the install log of the ASH
    environment and the log of the print of the installed distribution's record."""

    def __init__(self, tmp_path: Path):
        self.wheel = tmp_path / "wheels" / WHEEL_NAME
        self.wheel.parent.mkdir()
        self.wheel.write_bytes(b"the wheel under test")
        self.sha = hashlib.sha256(b"the wheel under test").hexdigest()
        self.install_log = tmp_path / "ash-environment-install.log"
        self.provenance_log = tmp_path / "ash-environment-provenance.log"
        self.install_log.write_text(
            "Successfully installed automated-security-helper-1\n", encoding="utf-8"
        )
        self.say(self.pip_record())
        self.prepared = SimpleNamespace(
            run=SimpleNamespace(runner="nx"),
            under_test=SimpleNamespace(wheel=self.wheel, wheel_sha256=self.sha),
            nx=SimpleNamespace(
                install_log=self.install_log, provenance_log=self.provenance_log
            ),
        )

    def uri(self) -> str:
        return _api("provenance", "file_uri")(self.wheel)

    def pip_record(self) -> dict:
        """pip names the wheel by its URI and records its sha256."""
        return {"url": self.uri(), "archive_info": {"hashes": {"sha256": self.sha}}}

    def uv_record(self) -> dict:
        """uv records the URL as given, the sha256 in its fragment, and no hash."""
        return {"url": f"{self.uri()}#sha256={self.sha}", "archive_info": {}}

    def say(self, *records) -> None:
        begin = _api("provenance", "PROVENANCE_BEGIN")
        end = _api("provenance", "PROVENANCE_END")
        self.provenance_log.write_text(
            "".join(f"{begin}\n{json.dumps(record)}\n{end}\n" for record in records),
            encoding="utf-8",
        )

    def problems(self) -> list[str]:
        return _api("pipelines", "nx_install_problems")(self.prepared)


@pytest.mark.unit
@pytest.mark.parametrize("form", ["pip_record", "uv_record"])
def test_the_one_record_of_the_wheel_under_test_is_the_install_the_page_needs(
    tmp_path, form
):
    evidence = Evidence(tmp_path)
    evidence.say(getattr(evidence, form)())
    assert evidence.problems() == []


@pytest.mark.unit
def test_an_environment_that_printed_no_record_is_reported(tmp_path):
    evidence = Evidence(tmp_path)
    evidence.say()
    problems = evidence.problems()
    assert len(problems) == 1
    assert "gave 0 records" in problems[0]
    assert str(evidence.provenance_log) in problems[0]
    evidence.provenance_log.unlink()
    assert "gave 0 records" in evidence.problems()[0], "a print that never ran"


@pytest.mark.unit
def test_two_records_are_not_one(tmp_path):
    evidence = Evidence(tmp_path)
    evidence.say(evidence.pip_record(), evidence.uv_record())
    problems = evidence.problems()
    assert len(problems) == 1 and "gave 2 records" in problems[0]


@pytest.mark.unit
def test_a_distribution_with_no_direct_url_is_reported(tmp_path):
    evidence = Evidence(tmp_path)
    begin = _api("provenance", "PROVENANCE_BEGIN")
    end = _api("provenance", "PROVENANCE_END")
    none = _api("provenance", "NO_DIRECT_URL")
    evidence.provenance_log.write_text(
        f"{begin}\n{none} (0 installed)\n{end}\n", encoding="utf-8"
    )
    problems = evidence.problems()
    assert len(problems) == 1 and "no direct_url.json was printed" in problems[0]


@pytest.mark.unit
@pytest.mark.parametrize(
    "change,words",
    [
        (
            lambda e: {
                "url": f"file:///elsewhere/{e.wheel.name}#sha256={e.sha}",
                "archive_info": {},
            },
            "not from the wheel the run built",
        ),
        (
            lambda e: {
                "url": e.uri(),
                "archive_info": {"hashes": {"sha256": "0" * 64}},
            },
            "archive_info records sha256",
        ),
        (
            lambda e: {"url": e.uri(), "archive_info": {}},
            "archive_info records no sha256",
        ),
        (
            lambda e: {
                "url": "https://github.com/awslabs/automated-security-helper.git",
                "vcs_info": {"vcs": "git", "commit_id": "a" * 40},
            },
            "no archive_info",
        ),
        (
            lambda e: {"url": e.uri(), "dir_info": {}},
            "installed from a directory",
        ),
    ],
    ids=[
        "another file",
        "another sha256",
        "no sha256",
        "a git install",
        "a directory install",
    ],
)
def test_a_record_that_is_not_the_wheel_under_test_is_reported(tmp_path, change, words):
    evidence = Evidence(tmp_path)
    evidence.say(change(evidence))
    problems = evidence.problems()
    assert problems and any(words in problem for problem in problems), problems


@pytest.mark.unit
def test_ash_fetched_from_a_package_index_is_reported_beside_a_good_record(tmp_path):
    evidence = Evidence(tmp_path)
    name = "automated_security_helper-3.0.0-py3-none-any.whl"
    index = f"https://files.pythonhosted.org/packages/ab/cd/{name}"
    for line in (f"Downloading {name} (1.0 MB)", f"  Downloading {index}"):
        evidence.install_log.write_text(line + "\n", encoding="utf-8")
        problems = evidence.problems()
        assert len(problems) == 1, (line, problems)
        assert "ASH fetched from a package index" in problems[0]


@pytest.mark.unit
def test_an_install_of_the_wheel_from_a_file_is_not_a_download_from_an_index(tmp_path):
    evidence = Evidence(tmp_path)
    evidence.install_log.write_text(
        " + automated-security-helper==1 (from file:///work/wheels/x.whl)\n"
        "Downloading click (100 kB)\n",
        encoding="utf-8",
    )
    assert evidence.problems() == []


@pytest.mark.unit
def test_run_problems_hands_an_nx_run_to_the_nx_judge_and_then_to_the_install_checks(
    monkeypatch,
):
    pipelines = _module("pipelines")
    seen: list[tuple] = []

    def record(name, result):
        def call(*args):
            seen.append((name, *args))
            return [result]

        return call

    monkeypatch.setattr(_module("run_nx"), "nx_problems", record("judge", "a"))
    monkeypatch.setattr(pipelines, "nx_install_problems", record("install", "b"))
    monkeypatch.setattr(pipelines, "wheel_hash_problems", record("hash", "c"))
    prepared = SimpleNamespace(run=SimpleNamespace(runner="nx"))
    launched, session = SimpleNamespace(timed_out=None), object()
    assert pipelines.run_problems(prepared, launched, session) == ["a", "b", "c"]
    assert seen == [
        ("judge", prepared, launched, session),
        ("install", prepared),
        ("hash", prepared),
    ]


@pytest.mark.unit
def test_a_run_that_ran_out_of_time_is_reported_before_anything_is_judged(monkeypatch):
    pipelines = _module("pipelines")

    def refused(*args):
        raise AssertionError("a run that ran out of time was judged")

    monkeypatch.setattr(_module("run_nx"), "nx_problems", refused)
    monkeypatch.setattr(pipelines, "nx_install_problems", refused)
    prepared = SimpleNamespace(run=SimpleNamespace(runner="nx"))
    launched = SimpleNamespace(timed_out="nx did not finish within 5 s")
    assert pipelines.run_problems(prepared, launched, None) == [
        "the run did not finish in time: nx did not finish within 5 s"
    ]


# ---------------------------------------------------------------------------
# The page's blocks, the launch and the preparation, with fakes that run nothing
# ---------------------------------------------------------------------------


def _fake_page(monkeypatch, entries):
    """Make the census read a page whose blocks are ``entries``, each (kind, save_as,
    body); a kind of None is a block that is no CI block."""
    candidates = [
        SimpleNamespace(
            fence_line=10 + index,
            body=body,
            marker=(
                None if kind is None else SimpleNamespace(kind=kind, save_as=save_as)
            ),
        )
        for index, (kind, save_as, body) in enumerate(entries)
    ]
    census = _module("census")
    checks = SimpleNamespace(
        ci_marker=lambda block: block.marker,
        ci_pipeline_text=lambda page, block: NX_JSON,
    )
    monkeypatch.setattr(census, "page", lambda rel: SimpleNamespace(blocks=candidates))
    monkeypatch.setattr(census, "docs_checks", lambda: checks)
    monkeypatch.setattr(census, "block", lambda run: candidates[0])


PAGE_ENTRIES = [("nx", path, text) for path, text in BLOCKS]


@pytest.mark.unit
def test_the_workspace_is_made_of_the_page_s_nx_blocks_in_page_order(monkeypatch):
    _fake_page(
        monkeypatch,
        [
            ("nx", "nx.json", NX_JSON),
            ("github-actions", ".github/workflows/x.yml", "on: push\n"),
            (None, None, "not a CI block\n"),
            ("nx", "apps/api/project.json", API_JSON),
            ("nx", "libs/shared/project.json", SHARED_JSON),
        ],
    )
    assert _module("pipelines")._nx_blocks(_census_run()) == BLOCKS


@pytest.mark.unit
def test_an_nx_block_with_no_save_as_makes_no_workspace(monkeypatch):
    _fake_page(monkeypatch, [("nx", "nx.json", NX_JSON), ("nx", None, API_JSON)])
    pipelines = _module("pipelines")
    why = f"{NX_PAGE}:11: a config kind=nx block has no save-as="
    with pytest.raises(pipelines.HarnessError, match=re.escape(why)):
        pipelines._nx_blocks(_census_run())


class Session:
    """The parts of a Session that _launch_nx reads."""

    def __init__(self, tmp_path: Path, *, poisoned=True):
        self.program_path = tmp_path / "bin" / "nx" / "node_modules" / ".bin" / "nx"
        self.poisoned_ash = tmp_path / "poison" / "ash" if poisoned else None
        self.tool_cache = tmp_path / "tool-cache"
        self.options = SimpleNamespace(launch_timeout=77.0)
        self.asked: list[str] = []

    def program(self, key: str) -> Path:
        self.asked.append(key)
        return self.program_path


def _launch_nx(tmp_path: Path, monkeypatch, *, session=None, node_error=None):
    """pipelines._launch_nx on fakes; the arguments run_nx.node_dir and run_nx.run_steps
    were given, and what it returned."""
    run_nx = _module("run_nx")
    session = session or Session(tmp_path)
    seen: dict = {}

    def node_dir(outer, *, poisoned=None):
        seen["node_dir"] = (outer, poisoned)
        if node_error is not None:
            raise node_error
        return tmp_path / "node"

    def run_steps(nx, **kwargs):
        seen["steps"] = (nx, kwargs)
        return SimpleNamespace(
            log=tmp_path / "out" / "nx.log",
            code=1,
            steps={"1-first-run": 0, "2-second-run": None},
            timed_out="did not finish",
        )

    monkeypatch.setattr(run_nx, "node_dir", node_dir)
    monkeypatch.setattr(run_nx, "run_steps", run_steps)
    (tmp_path / "out").mkdir()
    prepared = SimpleNamespace(
        nx=object(),
        work=tmp_path / "work",
        out=tmp_path / "out",
        fixture=SimpleNamespace(home=tmp_path / "git-home"),
    )
    launched = _module("pipelines")._launch_nx(prepared, session)
    return prepared, session, seen, launched


@pytest.mark.unit
def test_launch_nx_runs_the_steps_with_the_session_s_tool_and_the_run_s_directories(
    tmp_path, monkeypatch
):
    prepared, session, seen, launched = _launch_nx(tmp_path, monkeypatch)
    assert session.asked == ["tools.nx"]
    assert seen["node_dir"] == (os.environ, tmp_path / "poison")
    nx, kwargs = seen["steps"]
    assert nx is prepared.nx
    assert {key: value for key, value in kwargs.items() if key != "record"} == {
        "program": session.program_path,
        "node": tmp_path / "node",
        "work": prepared.work,
        "out": prepared.out,
        "tool_cache": session.tool_cache,
        "outer": os.environ,
        "git_home": tmp_path / "git-home",
        "timeout": 77.0,
    }
    outer_is_environ = kwargs["outer"] is os.environ
    assert outer_is_environ
    assert (launched.log, launched.code) == (tmp_path / "out" / "nx.log", 1)
    assert launched.steps == {"1-first-run": 0, "2-second-run": None}
    assert launched.timed_out == "did not finish"


@pytest.mark.unit
def test_launch_nx_records_each_command_line_in_the_run_s_commands(
    tmp_path, monkeypatch
):
    prepared, _, seen, _ = _launch_nx(tmp_path, monkeypatch)
    record = seen["steps"][1]["record"]
    program = tmp_path / "tool" / "nx"
    record("nx 1-first-run", [program, "run-many", "-t", "ash-scan"])
    record("nx 2-second-run", [str(program), "run-many"])
    lines = (prepared.out / "commands.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == [
        {
            "name": "nx 1-first-run",
            "argv": [str(program), "run-many", "-t", "ash-scan"],
        },
        {"name": "nx 2-second-run", "argv": [str(program), "run-many"]},
    ]


@pytest.mark.unit
def test_launch_nx_keeps_the_poisoned_ash_s_directory_off_the_node_it_picks(
    tmp_path, monkeypatch
):
    session = Session(tmp_path, poisoned=False)
    _, _, seen, _ = _launch_nx(tmp_path, monkeypatch, session=session)
    assert seen["node_dir"] == (os.environ, None)


@pytest.mark.unit
def test_launch_nx_reports_a_node_it_cannot_use_as_a_harness_error(
    tmp_path, monkeypatch
):
    problem = ValueError("no node is on the outer PATH, and nx runs on node")
    with pytest.raises(_module("pipelines").HarnessError, match="no node is on"):
        _launch_nx(tmp_path, monkeypatch, node_error=problem)


@pytest.mark.unit
def test_a_control_is_refused_for_every_runner_but_nx(tmp_path, monkeypatch):
    pipelines = _module("pipelines")
    run = _census_run("act", page="docs/content/docs/ci/github-actions.md")
    _fake_page(monkeypatch, [])
    monkeypatch.setattr(
        _module("census"),
        "docs_checks",
        lambda: SimpleNamespace(
            ci_marker=lambda block: None, ci_pipeline_text=lambda page, block: "x: 1\n"
        ),
    )
    monkeypatch.setattr(_module("census"), "block", lambda run: SimpleNamespace())
    with pytest.raises(pipelines.HarnessError, match="act has no control named 'x'"):
        pipelines.prepare(
            run,
            SimpleNamespace(),
            session=SimpleNamespace(),
            out=tmp_path / "out",
            work=tmp_path / "work",
            control="x",
        )


@pytest.mark.unit
def test_prepare_hands_an_nx_run_to_the_nx_preparation_with_its_control(
    tmp_path, monkeypatch
):
    pipelines = _module("pipelines")
    run = _census_run()
    _fake_page(monkeypatch, PAGE_ENTRIES)
    monkeypatch.setattr(
        pipelines,
        "rewrite_context",
        lambda runner, under_test, pins: SimpleNamespace(
            runner=runner, install_spec=REQUIREMENT
        ),
    )
    captured: dict = {}

    def prepare_nx(run, under_test, **kwargs):
        captured.update(run=run, under_test=under_test, **kwargs)
        return "prepared"

    monkeypatch.setattr(pipelines, "_prepare_nx", prepare_nx)
    under_test, session = object(), SimpleNamespace(pins={})
    out, work = tmp_path / "out", tmp_path / "work"
    prepared = pipelines.prepare(
        run, under_test, session=session, out=out, work=work, control="stale-cache"
    )
    assert prepared == "prepared"
    assert (captured["run"], captured["under_test"]) == (run, under_test)
    assert captured["session"] is session
    assert (captured["out"], captured["work"]) == (out, work)
    assert captured["control"] == "stale-cache"
    assert captured["composed"] == NX_JSON and captured["path"] == "nx.json"
    assert captured["where"] == f"{NX_PAGE}:{run.line}"
    assert captured["context"].install_spec == REQUIREMENT
    assert captured["result"].text == NX_JSON
    assert tuple(captured["result"].applied) == ()


class Prep:
    """Everything pipelines._prepare_nx reads, as fakes: the page, the session, the
    maker of the workspace and the build of the ASH environment. They run no git and
    no pip; each records the arguments it was given."""

    def __init__(self, tmp_path, monkeypatch, *, entries=None, node_modules=True):
        self.tmp_path = tmp_path
        self.out, self.work = tmp_path / "out", tmp_path / "work"
        self.out.mkdir()
        self.work.mkdir()
        self.bin_dir = tmp_path / "bin"
        if node_modules:
            (self.bin_dir / "nx" / "node_modules").mkdir(parents=True)
        self.session = SimpleNamespace(
            options=SimpleNamespace(bin_dir=self.bin_dir, launch_timeout=123.0),
            tool_cache=tmp_path / "tool-cache",
        )
        self.workspaces: list[dict] = []
        self.builds: list[dict] = []
        self.failure: Exception | None = None
        _fake_page(monkeypatch, PAGE_ENTRIES if entries is None else entries)
        monkeypatch.setattr(
            _module("fixture"), "make_workspace_fixture", self._workspace
        )
        monkeypatch.setattr(_module("run_nx"), "build_ash_environment", self._build)

    def _workspace(self, root, *, files, links=None, message=""):
        self.workspaces.append(
            {
                "root": root,
                "files": dict(files),
                "links": dict(links or {}),
                "message": message,
            }
        )
        return SimpleNamespace(project=Path(root) / "project", home=Path(root) / "home")

    def _build(self, **kwargs):
        self.builds.append(kwargs)
        if self.failure is not None:
            raise self.failure
        return (
            kwargs["out"] / "ash-environment-install.log",
            kwargs["out"] / "ash-environment-provenance.log",
        )

    def call(self, *, control=None, composed=NX_JSON, result=None, **override):
        arguments = {
            "session": self.session,
            "context": SimpleNamespace(install_spec=REQUIREMENT),
            "result": (
                SimpleNamespace(applied=(), text=composed) if result is None else result
            ),
            "out": self.out,
            "work": self.work,
            "composed": composed,
            "path": "nx.json",
            "where": f"{NX_PAGE}:10",
            "control": control,
            **override,
        }
        under_test = SimpleNamespace(
            wheel=self.tmp_path / WHEEL_NAME, wheel_sha256="a" * 64
        )
        return _module("pipelines")._prepare_nx(_census_run(), under_test, **arguments)

    def written(self, name: str) -> str:
        return (self.out / name).read_text(encoding="utf-8")

    def records(self) -> list[dict]:
        return json.loads(self.written("rewrites.json"))


def _identity(path: str) -> dict:
    return {
        "file": path,
        "rule": "identity",
        "old": None,
        "new": None,
        "count": 0,
        "job": None,
        "matrix": False,
    }


@pytest.mark.unit
def test_the_nx_preparation_commits_the_page_s_workspace_and_builds_the_ash_environment(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch)
    prepared = prep.call()
    run_nx, plan = _module("run_nx"), _plan()
    nx = prepared.nx
    assert nx.plan == plan and nx.steps == run_nx.STEPS and nx.control is None
    assert prep.workspaces == [
        {
            "root": prep.work / "fixture",
            "files": plan.files,
            "links": {"node_modules": prep.bin_dir / "nx" / "node_modules"},
            "message": "Add the Nx workspace of the page",
        }
    ]
    assert list(prep.workspaces[0]["files"]) == list(plan.files), "in the plan's order"
    assert nx.root == prep.work / "fixture" / "project"
    assert nx.tool_root == prep.bin_dir / "nx"
    assert nx.venv == prep.work / "ash-venv" and nx.ash_bin == nx.venv / "bin"
    assert nx.install_log == prep.out / "ash-environment-install.log"
    assert nx.provenance_log == prep.out / "ash-environment-provenance.log"
    (build,) = prep.builds
    assert build["python"] == Path(sys.executable)
    assert (build["venv"], build["requirement"]) == (nx.venv, REQUIREMENT)
    assert (build["work"], build["out"]) == (prep.work, prep.out)
    assert build["tool_cache"] == prep.session.tool_cache and build["timeout"] == 123.0
    outer_is_environ = build["outer"] is os.environ
    assert outer_is_environ


@pytest.mark.unit
def test_the_nx_preparation_returns_a_run_of_the_block_as_the_page_shows_it(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch)
    prepared = prep.call()
    assert prepared.run == _census_run() and prepared.path == "nx.json"
    assert prepared.composed == prepared.rewritten == NX_JSON
    assert prepared.applied == [] and prepared.expected == {}
    assert prepared.mechanism == "harness"
    assert (prepared.out, prepared.work) == (prep.out, prep.work)
    assert prepared.fixture.project == prep.work / "fixture" / "project"
    assert prep.written("composed-nx.json") == NX_JSON == prep.written("nx.json")
    assert prep.records() == [_identity(path) for path, _ in BLOCKS]


@pytest.mark.unit
def test_the_ash_environment_builds_are_recorded_in_the_run_s_commands(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch)
    prep.call()
    record = prep.builds[0]["record"]
    record("ash environment venv", ["/usr/bin/python3", "-m", "venv", "/w/ash-venv"])
    commands = (prep.out / "commands.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in commands] == [
        {
            "name": "ash environment venv",
            "argv": ["/usr/bin/python3", "-m", "venv", "/w/ash-venv"],
        }
    ]


@pytest.mark.unit
def test_the_control_runs_two_steps_on_a_workspace_whose_cache_leaves_the_sources_out(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch)
    run_nx = _module("run_nx")
    stale = run_nx.stale_cache_config(NX_JSON)
    prepared = prep.call(control=run_nx.STALE_CACHE)
    nx = prepared.nx
    assert nx.control == "stale-cache" and nx.steps == run_nx.CONTROL_STEPS
    assert prepared.rewritten == stale != NX_JSON
    assert prep.workspaces[0]["files"]["nx.json"] == stale
    assert prep.workspaces[0]["files"]["apps/api/project.json"] == API_JSON
    assert prep.written("nx.json") == stale
    assert prep.written("composed-nx.json") == NX_JSON, "the page as it is"
    page_inputs = json.loads(NX_JSON)["targetDefaults"]["ash-scan"]["inputs"]
    assert prep.records() == [
        {
            **_identity("nx.json"),
            "rule": "stale-cache",
            "old": json.dumps(page_inputs),
            "new": json.dumps([{"runtime": "ash --version"}]),
            "count": 1,
        },
        _identity("apps/api/project.json"),
        _identity("libs/shared/project.json"),
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "result",
    [
        SimpleNamespace(applied=(object(),), text=NX_JSON),
        SimpleNamespace(applied=(), text=NX_JSON + "changed\n"),
    ],
    ids=["a rewrite is recorded", "the text is changed"],
)
def test_a_rewrite_that_changed_an_nx_block_is_refused(tmp_path, monkeypatch, result):
    prep = Prep(tmp_path, monkeypatch)
    with pytest.raises(
        _module("pipelines").HarnessError, match="the rewrite of an nx block changed it"
    ):
        prep.call(result=result)
    assert not prep.workspaces and not prep.builds


@pytest.mark.unit
def test_an_nx_tool_that_is_not_installed_is_refused_before_anything_is_made(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch, node_modules=False)
    with pytest.raises(_module("pipelines").HarnessError) as raised:
        prep.call()
    assert "does not exist; install the Nx tool first" in str(raised.value)
    assert "install_tools.py --runner nx" in str(raised.value)
    assert not prep.workspaces and not prep.builds


@pytest.mark.unit
def test_a_control_nx_does_not_have_is_refused_naming_the_block(tmp_path, monkeypatch):
    prep = Prep(tmp_path, monkeypatch)
    with pytest.raises(_module("pipelines").HarnessError) as raised:
        prep.call(control="no-such-control")
    assert str(raised.value).startswith(f"{NX_PAGE}:10: ")
    assert "no control named 'no-such-control'" in str(raised.value)
    assert not prep.workspaces and not prep.builds


@pytest.mark.unit
def test_blocks_that_make_no_workspace_are_refused_naming_the_block(
    tmp_path, monkeypatch
):
    entries = [("nx", path, text) for path, text in BLOCKS[:2]]
    prep = Prep(tmp_path, monkeypatch, entries=entries)
    with pytest.raises(_module("pipelines").HarnessError) as raised:
        prep.call()
    assert str(raised.value).startswith(f"{NX_PAGE}:10: ")
    assert "they need two" in str(raised.value)
    assert not prep.workspaces and not prep.builds


@pytest.mark.unit
def test_a_control_on_a_config_with_no_inputs_to_cut_is_refused(tmp_path, monkeypatch):
    bare = '{"targetDefaults": {"ash-scan": {"cache": true}}}\n'
    entries = [("nx", "nx.json", bare), *PAGE_ENTRIES[1:]]
    prep = Prep(tmp_path, monkeypatch, entries=entries)
    run_nx = _module("run_nx")
    prep.call(composed=bare)
    with pytest.raises(_module("pipelines").HarnessError, match="inputs to reduce"):
        prep.call(composed=bare, control=run_nx.STALE_CACHE)


@pytest.mark.unit
def test_an_ash_environment_that_cannot_be_built_is_a_harness_error(
    tmp_path, monkeypatch
):
    prep = Prep(tmp_path, monkeypatch)
    prep.failure = _module("run_nx").NxSetupError(
        "the install step of the ASH environment exited 2:\nno matching distribution"
    )
    with pytest.raises(_module("pipelines").HarnessError) as raised:
        prep.call()
    assert "the install step of the ASH environment exited 2" in str(raised.value)
    assert "no matching distribution" in str(raised.value)
    assert len(prep.workspaces) == 1, "the workspace was made before the build"


# ---------------------------------------------------------------------------
# The control: the module that runs it, and the junit file that counts it
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_cache_control_is_judged_by_the_nx_judge_on_the_prepared_run(monkeypatch):
    seen = []

    def stale_cache_problems(prepared, launched, session=None):
        seen.append((prepared, launched, session))
        return ["the judge misses a stale cache"]

    monkeypatch.setattr(_module("run_nx"), "stale_cache_problems", stale_cache_problems)
    prepared, launched = object(), object()
    problems = _module("pipelines").cache_control_problems(prepared, launched)
    assert problems == ["the judge misses a stale cache"]
    assert seen == [(prepared, launched, None)]


@pytest.mark.unit
def test_the_negative_controls_module_runs_the_cache_control_of_each_nx_page():
    tree = ast.parse(CAN_FAIL.read_text(encoding="utf-8"))
    name = "test_a_cache_that_serves_a_stale_result_is_reported_by_the_judge"
    function = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == name
        ),
        None,
    )
    assert function is not None, f"{CAN_FAIL.name} defines no {name}"
    calls = {
        ast.unparse(node.func): node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
    }
    for called in (
        "pipelines.prepare",
        "pipelines.launch",
        "pipelines.cache_control_problems",
    ):
        assert called in calls, f"{name} never calls {called}"
    assert "control" in {keyword.arg for keyword in calls["pipelines.prepare"].keywords}
    parametrized = [ast.unparse(each) for each in function.decorator_list]
    assert any(
        "parametrize" in each and "CACHE_CONTROLS" in each for each in parametrized
    )
    assigned = {
        target.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    assert "CACHE_CONTROLS" in assigned


def _junit(tmp_path: Path, tests: int) -> Path:
    """A junit file as pytest writes it, of ``tests`` passed test cases."""
    cases = "".join(f'<testcase classname="t" name="p{n}"/>' for n in range(tests))
    path = tmp_path / "junit-controls.xml"
    path.write_text(
        f'<testsuites><testsuite name="pytest" skipped="0" tests="{tests}">'
        f"{cases}</testsuite></testsuites>",
        encoding="utf-8",
    )
    return path


def _check_controls(tmp_path, monkeypatch, texts, tests) -> int:
    """check_junit.py --controls on an Nx page whose blocks are ``texts``, with a
    controls' junit file of ``tests`` cases; the census and the blocks are given."""
    census, pipelines = _module("census"), _module("pipelines")
    runs = [_census_run(ordinal=n, line=n) for n in range(1, len(texts) + 1)]
    monkeypatch.setattr(census, "leg_runs", lambda runner, page: runs)
    monkeypatch.setattr(pipelines, "composed_text", lambda run: texts[run.ordinal - 1])
    return _api("check_junit", "main")(
        [
            "--junit",
            str(_junit(tmp_path, tests)),
            "--runner",
            "nx",
            "--page",
            NX_PAGE,
            "--controls",
        ]
    )


@pytest.mark.unit
def test_an_nx_page_has_one_cache_control_and_the_outer_ash_test(
    tmp_path, monkeypatch, capsys
):
    code = _check_controls(tmp_path, monkeypatch, [NX_JSON], tests=2)
    out = capsys.readouterr().out
    assert code == 0, out
    assert f"nx on {NX_PAGE}: 1 negative controls and the outer-ash test" in out


@pytest.mark.unit
def test_an_nx_page_whose_junit_lacks_the_cache_control_fails(
    tmp_path, monkeypatch, capsys
):
    assert _check_controls(tmp_path, monkeypatch, [NX_JSON], tests=1) == 1
    assert "1 tests ran for the 2 tests of the leg's negative controls" in (
        capsys.readouterr().out
    )


@pytest.mark.unit
def test_the_blocks_of_a_page_share_its_one_cache_control(tmp_path, monkeypatch):
    texts = [NX_JSON, API_JSON, SHARED_JSON]
    assert _check_controls(tmp_path, monkeypatch, texts, tests=2) == 0
    assert _check_controls(tmp_path, monkeypatch, texts, tests=4) == 1


@pytest.mark.unit
def test_an_nx_block_that_runs_ash_needs_no_install_a_control_breaks():
    """The harness installs the ASH that Nx's tasks run, so a block that runs ``ash
    scan`` is covered by its mechanism, not reported as an install no control breaks."""
    runs = [_census_run()]
    assert _api("check_junit", "uncovered_problems")(runs, {runs[0]: NX_JSON}) == []


# ---------------------------------------------------------------------------
# With real git: the workspace the leg makes and the commit step 8 makes
# ---------------------------------------------------------------------------


def _git(project: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(project),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return subprocess.run(
        ["git", *args], cwd=project, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


@POSIX_ONLY
@pytest.mark.integration
def test_the_workspace_of_the_plan_is_clean_with_the_tool_s_node_modules_linked_in(
    tmp_path,
):
    plan = _plan()
    tool = tmp_path / "tool" / "node_modules"
    tool.mkdir(parents=True)
    workspace = _module("fixture").make_workspace_fixture(
        tmp_path / "run", files=plan.files, links={"node_modules": tool}
    )
    project = workspace.project
    assert (project / "node_modules").is_symlink()
    listed = _git(project, "ls-tree", "-r", "--name-only", workspace.base_sha)
    assert listed.split("\n") == sorted(plan.files), "the link is not in the commit"
    assert _git(project, "status", "--porcelain") == ""
    for name in (".nx/cache/entry", ".nx/workspace-data/project-graph.json"):
        made = project / name
        made.parent.mkdir(parents=True, exist_ok=True)
        made.write_text("{}", encoding="utf-8")
    assert _git(project, "status", "--porcelain") == "", "Nx's own directory is ignored"


@pytest.mark.integration
def test_step_8_makes_a_real_commit_that_changes_only_the_second_project(tmp_path):
    steps = Steps(tmp_path, git=True)
    steps.run()
    project = steps.root
    branch = "change-the-second-project"
    assert _git(project, "symbolic-ref", "--short", "HEAD") == branch
    assert _git(project, "rev-parse", "refs/heads/main") == steps.base_sha
    assert (
        _git(project, "diff", "--name-only", "main", "HEAD") == "libs/shared/module.py"
    )
    assert (
        _git(project, "show", "HEAD:libs/shared/module.py")
        == (MODULE_TEXT + CHANGE_TEXT).strip()
    )
    assert _git(project, "log", "--format=%s", "-1") == "Change libs/shared/module.py"
    assert _git(project, "status", "--porcelain", "--untracked-files=no") == ""
    seen = dict(zip(ALL_STEPS, steps.seen))
    assert seen[AFFECTED_STEP]["shared module"] == MODULE_TEXT + CHANGE_TEXT
    assert seen[AFFECTED_STEP]["api module"] == MODULE_TEXT
