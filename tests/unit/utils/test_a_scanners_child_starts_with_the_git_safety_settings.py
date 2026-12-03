# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The child of a scanner starts with git's safety settings, sandboxed or not.

A scanner may run git itself, on the directory it scans, and that git reads the
configuration of the repository it runs in. ASH's own git commands start with
``core.fsmonitor=false`` and ``core.hooksPath=/dev/null`` (``-c``,
``utils/git_command.GIT_SAFETY_OPTIONS``); the child of a scanner gets the same
settings, and ``safe.bareRepository=explicit``, as a ``GIT_CONFIG_COUNT`` block in its
environment. Before, only opengrep's child had a block, and it held a
``safe.directory`` entry alone; semgrep's, and every other scanner's, held none.

``subprocess_utils._spawn_env`` (``child_environ``) builds the environment of every
child the spawn helpers start, after the sandbox has filtered the scanner's own, so
the cells below read what it returns for each scanner's environment, and what Popen
is given by a helper (replaced by a recorder; no process is started).

- A sandboxed child: ``SandboxPolicy.filter_env`` keeps no ``GIT_CONFIG_*`` variable
  of the operator's for a scanner that asks for none (semgrep), and rebuilds
  opengrep's ``safe.directory`` block; the safety entries come last in both.
- An unsandboxed child: the environment the scanner hands its spawn, the operator's
  block included when the operator set one.
"""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Any, Dict, List, Tuple

import pytest

from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.policy import build_scanner_policy
from automated_security_helper.utils.subprocess_utils import (
    child_environ,
    run_ended_with_the_server,
)
from tests.utils.env_assertions import differing_names
from tests.utils.tool_guard import stub_tool_probes

pytestmark = pytest.mark.unit

#: The scanners the sandbox cells read, as (module, class). Each declares
#: ``sandbox_requirements``; opengrep alone asks for git's ``safe.directory``.
SCANNERS = [
    ("semgrep_scanner", "SemgrepScanner"),
    ("opengrep_scanner", "OpengrepScanner"),
    ("bandit_scanner", "BanditScanner"),
    ("checkov_scanner", "CheckovScanner"),
    ("gitleaks_scanner", "GitleaksScanner"),
    ("grype_scanner", "GrypeScanner"),
    ("syft_scanner", "SyftScanner"),
    ("trivy_scanner", "TrivyScanner"),
]

_BASE_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


@pytest.fixture(autouse=True)
def _no_tool_probe(monkeypatch):
    stub_tool_probes(monkeypatch)


def _block(env: Dict[str, str]) -> List[Tuple[str, str]]:
    count = int(env.get("GIT_CONFIG_COUNT", "0"))
    return [
        (env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"])
        for index in range(count)
    ]


def _effective(env: Dict[str, str]) -> Dict[str, str]:
    """What git reads for each key of the block: the last entry that names it."""
    return {key.lower(): value for key, value in _block(env)}


def _safety() -> List[Tuple[str, str]]:
    """The three settings, written out here and not read from ``git_command``, so a
    cell fails on the environment a child gets and not on a missing name."""
    return [
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("safe.bareRepository", "explicit"),
    ]


def _assert_the_three_settings(env: Dict[str, str]) -> None:
    effective = _effective(env)
    for key, value in _safety():
        assert effective.get(key.lower()) == value, (key, _block(env))


def _scanner_class(module: str, name: str):
    import importlib

    path = f"automated_security_helper.plugin_modules.ash_builtin.scanners.{module}"
    return getattr(importlib.import_module(path), name)


def _policy(tmp_path, module: str, name: str):
    """The policy the sandbox builds for the scanner, through the production builder."""
    source = tmp_path / "source"
    results = tmp_path / "results"
    source.mkdir(exist_ok=True)
    results.mkdir(exist_ok=True)
    return build_scanner_policy(
        name,
        _scanner_class(module, name).sandbox_requirements,
        argv0=sys.executable,
        source_dir=source,
        output_dir=tmp_path,
        results_dir=results,
        scan_target=source,
        cwd=None,
        offline=False,
        network_scanners=None,
    )


@pytest.fixture(autouse=True)
def _no_block_in_the_test_process(monkeypatch):
    for name in list(os.environ):
        if name.startswith("GIT_CONFIG"):
            monkeypatch.delenv(name, raising=False)


# ---------------------------------------------------------------------------
# A sandboxed child
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("module, name", SCANNERS, ids=[n for _m, n in SCANNERS])
def test_a_sandboxed_scanners_child_gets_the_three_settings(tmp_path, module, name):
    policy = _policy(tmp_path, module, name)

    env = child_environ(policy.filter_env(dict(_BASE_ENV)))

    _assert_the_three_settings(env)
    assert _block(env)[-len(_safety()) :] == _safety()


def test_semgreps_sandboxed_block_is_the_three_settings_and_nothing_else(tmp_path):
    policy = _policy(tmp_path, "semgrep_scanner", "SemgrepScanner")

    env = child_environ(policy.filter_env(dict(_BASE_ENV)))

    assert _block(env) == _safety()


def test_the_operators_own_block_still_does_not_reach_a_sandboxed_child(tmp_path):
    policy = _policy(tmp_path, "semgrep_scanner", "SemgrepScanner")

    env = child_environ(policy.filter_env({**_BASE_ENV, **_operators_block()}))

    assert ("core.pager", "cat") not in _block(env)
    assert _block(env) == _safety()


def _operators_block() -> Dict[str, str]:
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.pager",
        "GIT_CONFIG_VALUE_0": "cat",
    }


def test_opengreps_safe_directory_entry_stays_and_the_three_settings_follow_it(
    tmp_path,
):
    policy = _policy(tmp_path, "opengrep_scanner", "OpengrepScanner")

    env = child_environ(policy.filter_env(dict(_BASE_ENV)))

    block = _block(env)
    assert ("safe.directory", os.path.realpath(tmp_path / "source")) in block
    assert block[-len(_safety()) :] == _safety()
    assert all(value != "*" for _key, value in block)


# ---------------------------------------------------------------------------
# An unsandboxed child: the environment the scanner hands its spawn
# ---------------------------------------------------------------------------


def _semgrep(test_plugin_context):
    from automated_security_helper.plugin_modules.ash_builtin.scanners.semgrep_scanner import (
        SemgrepScanner,
        SemgrepScannerConfig,
        SemgrepScannerConfigOptions,
    )

    config = SemgrepScannerConfig(options=SemgrepScannerConfigOptions())
    scanner = SemgrepScanner(context=test_plugin_context, config=config)
    scanner.dependencies_satisfied = True
    return scanner


def test_semgreps_unsandboxed_child_gets_the_three_settings(test_plugin_context):
    scanner = _semgrep(test_plugin_context)

    env = child_environ({**_BASE_ENV, **(scanner.extra_subprocess_env() or {})})

    assert _block(env) == _safety()


def test_an_operators_block_stays_ahead_of_the_three_settings(test_plugin_context):
    scanner = _semgrep(test_plugin_context)

    env = child_environ(
        {
            **_BASE_ENV,
            **_operators_block(),
            **(scanner.extra_subprocess_env() or {}),
        }
    )

    assert _block(env) == [("core.pager", "cat"), *_safety()]


def test_opengreps_unsandboxed_child_gets_the_three_settings(
    test_plugin_context, tmp_path
):
    from automated_security_helper.plugin_modules.ash_builtin.scanners.opengrep_scanner import (
        OpengrepScanner,
        OpengrepScannerConfig,
        OpengrepScannerConfigOptions,
    )

    config = OpengrepScannerConfig(options=OpengrepScannerConfigOptions())
    scanner = OpengrepScanner(context=test_plugin_context, config=config)
    scanner.dependencies_satisfied = True
    _args, _results, scanner_env = scanner._execute_scan(
        target=tmp_path, target_type="source", global_ignore_paths=[]
    )

    env = child_environ(scanner_env)

    block = _block(env)
    assert ("safe.directory", os.path.realpath(tmp_path)) in block
    assert block[-len(_safety()) :] == _safety()


def test_a_call_with_no_environment_gets_the_three_settings():
    env = child_environ()

    _assert_the_three_settings(env)


def test_the_parent_process_environment_is_not_changed():
    before = snapshot_environ()

    child_environ()
    child_environ({"PATH": "/usr/bin"})

    assert differing_names(snapshot_environ(), before) == []


# ---------------------------------------------------------------------------
# What the spawn helpers hand Popen
# ---------------------------------------------------------------------------


class _Child:
    """A stand-in for a child that has exited 0. No process is behind it."""

    pid = 2**30 + 2004
    returncode = 0
    args = ["tool"]
    stdin = None
    stdout = None
    stderr = None

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0

    def communicate(self, *args, **kwargs):
        return "", ""


@pytest.fixture(autouse=True)
def _unresolved_names_reach_the_mocked_spawn(monkeypatch):
    monkeypatch.setattr(subprocess_utils, "_refuse_unresolved_on_windows", False)


@pytest.fixture
def started(monkeypatch) -> List[Tuple[List[str], Dict[str, Any]]]:
    """Popen replaced by a recorder: each start's argv and keyword arguments."""
    monkeypatch.setattr(subprocess_utils, "_RUNNING_GROUPS", {})
    monkeypatch.setattr(subprocess_utils, "_STOPPING", False)
    monkeypatch.setattr(subprocess_utils, "_SPAWNS_STARTING", 0)
    starts: List[Tuple[List[str], Dict[str, Any]]] = []

    def popen(args, **kwargs):
        starts.append((list(args), kwargs))
        return _Child()

    monkeypatch.setattr(subprocess, "Popen", popen)
    return starts


def test_a_helper_hands_its_child_the_three_settings(started):
    result = run_ended_with_the_server(["tool"], env={"ASH_TEST_UNRELATED": "kept"})

    assert result.returncode == 0
    handed = started[0][1]["env"]
    assert handed["ASH_TEST_UNRELATED"] == "kept"
    # Narrowed to the block first: an assertion that names the environment itself
    # would print it when it fails (tests/utils/env_assertions.py).
    block = _block(handed)
    assert block == _safety()


def test_a_helper_called_with_no_environment_hands_its_child_the_settings(started):
    run_ended_with_the_server(["tool"])

    _assert_the_three_settings(started[0][1]["env"])


def test_a_helper_keeps_a_block_of_the_callers_ahead_of_the_settings(started):
    run_ended_with_the_server(["tool"], env=_operators_block())

    block = _block(started[0][1]["env"])
    assert block == [("core.pager", "cat"), *_safety()]
