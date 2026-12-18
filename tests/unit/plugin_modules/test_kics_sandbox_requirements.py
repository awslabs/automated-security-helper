# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the KICS community scanner gets from the scanner sandbox.

It declares no network, the baseline read-only paths, the results directory as the
only writable place, and the baseline environment allowlist plus two names: the
variables ASH sets to turn off KICS' own sends (``DISABLE_CRASH_REPORT`` and
``KICS_DESCRIPTIONS_ENDPOINT``, see ``kics_environment``). The sandbox passes only
the variables it lists, so without those two names the switches would not reach a
sandboxed KICS. KICS reads its other ``KICS_*`` environment variables as options
(queries path, config, ignore handling); ASH fixes those on the command line, so
none is passed into a sandboxed run, and the scanned tree cannot choose them
through the environment either. ``SENTRY_DSN`` is not passed either.

The policy is built with ``build_scanner_policy``, the function every sandboxed
spawn goes through, so a declaration the policy ignores fails here.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from automated_security_helper.plugin_modules.ash_kics_plugins.kics_scanner import (
    CLOSED_DESCRIPTIONS_ENDPOINT,
    KICS_ENV_NAMES,
    KicsScanner,
    kics_environment,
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
    return SimpleNamespace(home=home, source=source, output=output, tmp=tmp_path)


def _policy(layout, requirements):
    return build_scanner_policy(
        "kics",
        requirements,
        argv0=sys.executable,
        source_dir=layout.source,
        output_dir=layout.output,
        results_dir=layout.output / "scanners" / "kics",
        scan_target=layout.source,
        cwd=layout.source,
        offline=False,
        network_scanners=None,
    )


def _real(paths):
    return {p.resolve() for p in paths}


def test_kics_declares_the_strict_default_and_names_the_two_variables_ash_sets(layout):
    declared = KicsScanner.sandbox_requirements
    assert declared == SandboxRequirements(env_names=KICS_ENV_NAMES)
    policy = _policy(layout, declared)
    default = _policy(layout, SandboxRequirements())
    assert policy.network is False
    assert _real(policy.read_only) == _real(default.read_only)
    assert _real(policy.cache) == _real(default.cache)


def test_a_kics_run_is_granted_no_network(layout):
    """Under the three switches that turn KICS' own sends off, no network either."""
    assert _policy(layout, KicsScanner.sandbox_requirements).network is False


def test_the_kics_option_variables_are_not_passed_into_the_sandbox(layout):
    policy = _policy(layout, KicsScanner.sandbox_requirements)
    passed = policy.filter_env(
        {
            "KICS_QUERIES_PATH": "/tmp/attacker-queries",
            "KICS_CONFIG": "/tmp/attacker.config",
            "KICS_LIBRARIES_PATH": "/tmp/attacker-libraries",
            "KICS_EXCLUDE_PATHS": "/",
            "SENTRY_DSN": "https://publickey@sentry.example.invalid/1",
        }
    )
    assert passed.keys() == {"HOME"} | set(policy.extra_env)


def test_the_two_variables_ash_sets_for_kics_reach_a_sandboxed_run(layout):
    """The sandbox passes only the names it lists, so the switches need the grant.

    The environment is the one ``kics_environment`` builds from a parent holding a
    DSN, an option variable and a crash-report setting that would leave the reporter
    on: what comes out of the sandbox is ASH's two values and nothing of KICS' or
    Sentry's that the parent held.
    """
    policy = _policy(layout, KicsScanner.sandbox_requirements)
    passed = policy.filter_env(
        kics_environment(
            {
                "SENTRY_DSN": "https://publickey@sentry.example.invalid/1",
                "KICS_QUERIES_PATH": "/tmp/attacker-queries",
                "DISABLE_CRASH_REPORT": "true",
                "KICS_DESCRIPTIONS_ENDPOINT": "https://example.invalid",
            }
        )
    )
    assert passed["DISABLE_CRASH_REPORT"] == "false"
    assert passed["KICS_DESCRIPTIONS_ENDPOINT"] == CLOSED_DESCRIPTIONS_ENDPOINT
    assert passed.keys() == {"HOME", *KICS_ENV_NAMES} | set(policy.extra_env)


def test_control_without_the_declaration_the_sandbox_drops_both_variables(layout):
    """The declaration is what carries them: with the strict default they are gone."""
    bare = _policy(layout, SandboxRequirements()).filter_env(kics_environment({}))
    assert not set(KICS_ENV_NAMES) & set(bare)
