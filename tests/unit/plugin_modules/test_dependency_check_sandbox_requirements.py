# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the dependency-check community scanner gets from the scanner sandbox.

It declares ``network=True`` (the NVD database download), the ``JAVA_`` variable
prefix, ``NVD_API_KEY`` and the two variables that turn the tool's telemetry call off,
``SCARF_NO_ANALYTICS`` and ``DO_NOT_TRACK`` (see ``dependency_check_environment``).
The sandbox passes only the variables it lists, so without those two names the
opt-outs would not reach a sandboxed run. The policy is built with
``build_scanner_policy``, the function every sandboxed spawn goes through, so a
declaration the policy ignores fails here.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from automated_security_helper.plugin_modules.ash_dependency_check_plugins.dependency_check_scanner import (
    NVD_API_KEY_ENV,
    TELEMETRY_ENV_NAMES,
    DependencyCheckScanner,
    dependency_check_environment,
)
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
    return SimpleNamespace(source=source, output=output)


def _policy(layout, requirements, *, offline=False):
    return build_scanner_policy(
        "dependency-check",
        requirements,
        argv0=sys.executable,
        source_dir=layout.source,
        output_dir=layout.output,
        results_dir=layout.output / "scanners" / "dependency-check",
        scan_target=layout.source,
        cwd=layout.source,
        offline=offline,
        network_scanners=None,
    )


def test_declaration_asks_for_network_java_env_the_nvd_key_and_the_opt_outs():
    declared = DependencyCheckScanner.sandbox_requirements
    assert isinstance(declared, SandboxRequirements)
    assert declared.network is True
    assert declared.env_prefixes == ("JAVA_",)
    assert NVD_API_KEY_ENV in declared.env_names
    assert set(TELEMETRY_ENV_NAMES) <= set(declared.env_names)


def test_the_policy_grants_the_network_online(layout):
    declared = DependencyCheckScanner.sandbox_requirements
    strict = _policy(layout, SandboxRequirements())
    granted = _policy(layout, declared)
    assert granted.network is True
    assert strict.network is False


def test_the_policy_withholds_the_network_offline(layout):
    declared = DependencyCheckScanner.sandbox_requirements
    assert _policy(layout, declared, offline=True).network is False


def test_the_nvd_key_reaches_the_tool_and_other_secrets_do_not(layout):
    declared = DependencyCheckScanner.sandbox_requirements
    env = {
        NVD_API_KEY_ENV: "nvd-key-value",
        "JAVA_HOME": "/opt/java",
        "AWS_SECRET_ACCESS_KEY": "other-secret",
        "SOME_API_TOKEN": "other-token",
    }
    kept = _policy(layout, declared).filter_env(env)
    assert kept[NVD_API_KEY_ENV] == "nvd-key-value"
    assert kept["JAVA_HOME"] == "/opt/java"
    assert "AWS_SECRET_ACCESS_KEY" not in kept
    assert "SOME_API_TOKEN" not in kept
    # A scanner without the declaration does not receive the key.
    assert NVD_API_KEY_ENV not in _policy(layout, SandboxRequirements()).filter_env(env)


def test_the_telemetry_opt_outs_reach_a_sandboxed_run(layout):
    """The environment is the one ``dependency_check_environment`` builds from a parent
    that leaves the telemetry call on, and what comes out of the sandbox is ASH's two
    values, beside the names the scanner already passes."""
    declared = DependencyCheckScanner.sandbox_requirements
    env = dependency_check_environment(
        {
            "SCARF_NO_ANALYTICS": "false",
            "DO_NOT_TRACK": "0",
            "JAVA_HOME": "/opt/java",
            "AWS_SECRET_ACCESS_KEY": "other-secret",
        }
    )
    kept = _policy(layout, declared).filter_env(env)
    assert {name: kept[name] for name in TELEMETRY_ENV_NAMES} == dict.fromkeys(
        TELEMETRY_ENV_NAMES, "true"
    )
    assert kept["JAVA_HOME"] == "/opt/java"
    assert "AWS_SECRET_ACCESS_KEY" not in kept


def test_control_without_the_declaration_the_sandbox_drops_both_variables(layout):
    """The declaration is what carries them: with the strict default they are gone."""
    bare = _policy(layout, SandboxRequirements()).filter_env(
        dependency_check_environment({})
    )
    assert not set(TELEMETRY_ENV_NAMES) & set(bare)
