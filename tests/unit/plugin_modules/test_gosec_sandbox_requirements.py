# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the gosec community scanner gets from the scanner sandbox.

It declares the strict default (no network, the baseline read-only paths, the results
directory as the only writable place, the baseline environment allowlist) and one name
beside it, ``GOWORK``, which needs no grant. ``gosec_go_work`` leaves ``GOWORK`` unset
or ``off`` in the environment ASH builds for gosec, so the only value the name lets
through is ``off``: set when the scanned tree has no ``go.work`` of its own and a
directory above it holds one, or by the operator. Some backends show the go command
the directories above the tree, so a sandboxed run is told to leave such a ``go.work``
unused, as a run without ``--sandbox`` is. Grants for ``GOPATH``, ``GOMODCACHE`` and
the Go toolchain wait for the sandbox's grant gates, so the sandbox passes no other Go
environment variable.

In an offline run the spawn adds ``GOPROXY=off`` and ``GOTOOLCHAIN=local`` to that
environment. It sets the variables that turn off each tool's network checks over the
environment a sandbox plans, the same ones for every tool: grype and syft declare the
two Go ones, and gosec declares none. Online it adds nothing.

The policy is built with ``build_scanner_policy``, the function every sandboxed
spawn goes through, so a declaration the policy ignores fails here. The tests read the
environment the policy passes on, and the one ``subprocess_utils._spawn_env`` builds
from it, and start no go command and no sandbox backend.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from automated_security_helper.plugin_modules.ash_gosec_plugins.gosec_scanner import (
    GosecScanner,
    gosec_environment,
    gosec_go_work,
)
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.sandbox.policy import (
    SandboxRequirements,
    build_scanner_policy,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def layout(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    source = tmp_path / "src"
    source.mkdir()
    output = source / ".ash" / "ash_output"
    output.mkdir(parents=True)
    return SimpleNamespace(home=home, source=source, output=output, tmp=tmp_path)


def _policy(layout, requirements):
    return build_scanner_policy(
        "gosec",
        requirements,
        argv0=sys.executable,
        source_dir=layout.source,
        output_dir=layout.output,
        results_dir=layout.output / "scanners" / "gosec",
        scan_target=layout.source,
        cwd=layout.source,
        offline=False,
        network_scanners=None,
    )


def _real(paths):
    return {p.resolve() for p in paths}


def _layout_with_go_works(layout, own):
    """Write the go.work files of one layout and return the operator's environment.

    One go.work sits above the scanned tree (the tree is ``layout.source``, under
    ``layout.tmp``), and ``own`` adds one in the tree itself. The operator's ``GOWORK``
    names a file and its ``GOPATH`` a directory: neither may reach the sandboxed child.
    """
    (layout.tmp / "go.work").write_text("go 1.22\n\nuse ./src\n", encoding="utf-8")
    if own:
        (layout.source / "go.work").write_text("go 1.22\n\nuse .\n", encoding="utf-8")
    operators = layout.tmp / "operators.work"
    operators.write_text("go 1.22\n", encoding="utf-8")
    return {
        "GOWORK": operators.as_posix(),
        "GOPATH": (layout.home / "go").as_posix(),
    }


def _sandboxed_child(layout, parent):
    """What the sandbox passes on from the environment ASH builds for gosec."""
    environment = gosec_go_work(gosec_environment(parent), layout.source)
    return _policy(layout, GosecScanner.sandbox_requirements).filter_env(environment)


def _go_variables(env):
    """The Go variables ``env`` holds, by name, with their values."""
    return {k: v for k, v in env.items() if k.upper().startswith("GO")}


def test_gosec_declares_the_strict_default_and_the_gowork_name(layout):
    declared = GosecScanner.sandbox_requirements
    # The name is spelled out, so this test does not follow the module's constant.
    assert declared == SandboxRequirements(env_names=("GOWORK",))
    assert declared.env_requires_grant is False
    assert declared.network is False
    policy = _policy(layout, declared)
    default = _policy(layout, SandboxRequirements())
    assert policy.network is False
    assert _real(policy.read_only) == _real(default.read_only)
    assert _real(policy.cache) == _real(default.cache)


def test_the_go_environment_is_not_passed_into_the_sandbox(layout):
    policy = _policy(layout, GosecScanner.sandbox_requirements)
    passed = policy.filter_env(
        {
            "GOPATH": "/home/user/go",
            "GOMODCACHE": "/home/user/go/pkg/mod",
            "GOFLAGS": "-mod=mod",
            "GOPROXY": "https://proxy.example.invalid",
        }
    )
    assert passed.keys() == {"HOME"} | set(policy.extra_env)


def test_a_go_work_above_the_tree_reaches_the_sandboxed_child_as_gowork_off(layout):
    parent = _layout_with_go_works(layout, own=False)

    child = _sandboxed_child(layout, parent)

    assert child.get("GOWORK") == "off", "not the operator's file, and not missing"
    # The operator's GOPATH and the values gosec_environment sets are not passed.
    assert [name for name in child if name.upper().startswith("GO")] == ["GOWORK"]


def test_a_go_work_in_the_tree_itself_leaves_the_sandboxed_child_no_gowork(layout):
    """Control: the layout of the test above, with a go.work in the tree itself.

    ``gosec_go_work`` removes the operator's ``GOWORK``, which names a file, and sets
    none, so the declared name has nothing to pass.
    """
    parent = _layout_with_go_works(layout, own=True)

    child = _sandboxed_child(layout, parent)

    assert not [name for name in child if name.upper() == "GOWORK"]


def test_an_offline_run_adds_goproxy_and_gotoolchain_to_the_sandboxed_child(
    layout, monkeypatch
):
    """An offline run adds ``GOPROXY=off`` and ``GOTOOLCHAIN=local`` to the child.

    The sandbox passes ``GOWORK`` and no other Go variable. The spawn then sets the
    variables that turn off each tool's network checks over that environment
    (``subprocess_utils._spawn_env``, which the runner applies to the sandbox plan's
    environment); every backend starts the child from the environment of the process
    it starts. Those variables are the same for every tool: grype and syft declare
    the two Go ones, gosec declares none, and gosec's child is given them too. No
    other Go variable is added.
    """
    monkeypatch.setenv("ASH_OFFLINE", "YES")
    planned = _sandboxed_child(layout, _layout_with_go_works(layout, own=False))
    assert _go_variables(planned) == {"GOWORK": "off"}, "the sandbox's own answer"

    spawned = subprocess_utils._spawn_env(planned)

    assert _go_variables(spawned) == {
        "GOPROXY": "off",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
    }


def test_control_an_online_run_adds_no_go_variable_to_the_sandboxed_child(
    layout, monkeypatch
):
    """The same plan with ASH online: the spawn adds none of them."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    planned = _sandboxed_child(layout, _layout_with_go_works(layout, own=False))

    spawned = subprocess_utils._spawn_env(planned)

    assert _go_variables(spawned) == {"GOWORK": "off"}
