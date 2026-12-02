# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``scope.sets_environment`` writes settings into a sandboxed spawn's environment.

The sandbox policy keeps an allowlist of the caller's environment and drops every
``GIT_`` and ``AWS_`` variable. ASH's own code that starts a tool for a task those
settings belong to (trivy's module download) names them with ``sets_environment``.
They are written after the allowlist has run, for the spawns of the block alone, and
never name a place the sandbox chooses for the scanner (its home and its temporary
directory).

These tests plan spawns under a recording backend that hands the child the policy's
filtered environment, as every backend does; nothing is run.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils.sandbox import scope as scope_module
from automated_security_helper.utils.sandbox.backends import SpawnPlan
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

pytestmark = pytest.mark.unit

SETTINGS = {"GIT_TERMINAL_PROMPT": "0", "AWS_EC2_METADATA_DISABLED": "true"}


class _Recorder:
    name = "recorder"

    def __init__(self):
        self.policies = []

    def probe(self):
        return None

    def plan(self, argv, env, policy):
        self.policies.append(policy)
        return SpawnPlan(argv=list(argv), env=policy.filter_env(env))


@pytest.fixture
def recorded(tmp_path):
    """Plan every spawn under a recording sandbox scope instead of running it."""
    source = tmp_path / "src"
    source.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    recorder = _Recorder()
    scope = scope_module.SandboxScope(
        backend=recorder,
        scanner_name="probe",
        requirements=SandboxRequirements(),
        source_dir=source,
        output_dir=output,
        results_dir=output / "scanners" / "probe",
        scan_target=source,
        offline=False,
    )
    with scope_module.sandbox_scope(scope):
        yield recorder


def _child_env(env=None):
    """The environment a spawn planned under the active scope would start with."""
    plan = scope_module.prepare_spawn(["/bin/true"], env or {"PATH": "/usr/bin"}, None)
    plan.run_cleanup()
    return plan.env


def test_the_settings_reach_the_spawns_of_the_block(recorded):
    with scope_module.sets_environment(SETTINGS):
        env = _child_env()

    assert {name: env.get(name) for name in SETTINGS} == SETTINGS


def test_the_spawns_before_and_after_the_block_get_none_of_them(recorded):
    before = _child_env()
    with scope_module.sets_environment(SETTINGS):
        _child_env()
    after = _child_env()

    assert set(before).isdisjoint(SETTINGS)
    assert set(after).isdisjoint(SETTINGS)


def test_the_block_ends_when_its_body_raises(recorded):
    with pytest.raises(RuntimeError):
        with scope_module.sets_environment(SETTINGS):
            raise RuntimeError("stop")

    assert set(_child_env()).isdisjoint(SETTINGS)


def test_a_setting_replaces_a_value_the_allowlist_kept(recorded):
    with scope_module.sets_environment({"LANG": "C"}):
        env = _child_env({"PATH": "/usr/bin", "LANG": "en_US.UTF-8"})

    assert env["LANG"] == "C"


def test_nested_blocks_add_to_each_other_and_the_inner_one_wins(recorded):
    with scope_module.sets_environment({"GIT_TERMINAL_PROMPT": "0", "LANG": "C"}):
        with scope_module.sets_environment({"LANG": "POSIX"}):
            inner = _child_env()
        outer = _child_env()

    assert inner["GIT_TERMINAL_PROMPT"] == "0"
    assert inner["LANG"] == "POSIX"
    assert outer["LANG"] == "C"


@pytest.mark.parametrize(
    "name", ["HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "home"]
)
def test_a_place_the_sandbox_chooses_is_refused(recorded, name):
    with pytest.raises(ValueError, match=name):
        with scope_module.sets_environment({name: "/somewhere"}):
            pass  # pragma: no cover - refused before the block

    assert _child_env().get(name) != "/somewhere"


def test_home_stays_the_policys_own_inside_a_block(recorded):
    with scope_module.sets_environment(SETTINGS):
        env = _child_env()

    assert env["HOME"] == recorded.policies[-1].home.as_posix()
