# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""trivy-repo's module fetch carries its git and cloud settings into a sandbox.

A sandboxed scanner's environment is the policy's: ``SandboxPolicy.filter_env`` keeps
an allowlist of the caller's and drops every ``GIT_`` and ``AWS_`` variable. With the
operator's ``fetch_terraform_modules`` on and ASH online, the policy of each trivy
child of the scan, the scan and its second, JSON run, also carries the fetch's
settings: git reads no system or global configuration and asks for no credential, its
ssh command uses no agent or key, and the cloud SDKs do not ask the instance metadata
service for credentials. ``HOME`` stays the sandbox's own. A scan whose Terraform
checks are left out, and every spawn made after the scan, get the policy as it was.

The cells plan each spawn under a recording backend that hands the child the policy's
filtered environment, as every backend does (``policy.filter_env``); no process runs.
"""

from __future__ import annotations

import pytest

from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
)
from automated_security_helper.utils.sandbox import scope as scope_module
from automated_security_helper.utils.sandbox.backends import SpawnPlan
from tests.utils.trivy_repo_fetch_scan import (
    build_scanner,
    git_block,
    missing_fetch_settings,
    run_scan,
)

pytestmark = pytest.mark.unit

#: The first child is the scan, the second its JSON run.
EACH_CHILD = pytest.mark.parametrize("which", [0, 1], ids=["scan", "second-run"])

#: Names only the fetch sets: the sandbox's filter drops each of them from the
#: caller's environment, and ``child_environ`` adds none of them.
FETCH_ONLY = frozenset(
    {
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_TERMINAL_PROMPT",
        "GIT_SSH_COMMAND",
        "AWS_EC2_METADATA_DISABLED",
    }
)


class RecordingBackend:
    """A sandbox backend that wraps nothing: the child gets the policy's environment."""

    name = "recorder"

    def __init__(self) -> None:
        self.policies = []

    def probe(self):
        return None

    def plan(self, argv, env, policy):
        self.policies.append(policy)
        return SpawnPlan(argv=list(argv), env=policy.filter_env(env))


@pytest.fixture(autouse=True)
def _online(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
        monkeypatch.delenv(name, raising=False)


def scope_for(scanner, backend) -> scope_module.SandboxScope:
    """The scope a sandboxed scan of the scanner's tree runs in, online."""
    context = scanner.context
    return scope_module.SandboxScope(
        backend=backend,
        scanner_name="trivy-repo",
        requirements=TrivyRepoScanner.sandbox_requirements,
        source_dir=context.source_dir,
        output_dir=context.output_dir,
        results_dir=context.output_dir / "scanners" / "trivy-repo",
        scan_target=context.source_dir,
        offline=False,
    )


def sandboxed_scan(monkeypatch, tmp_path, *, fetch: bool):
    """The recording backend and the trivy children of a sandboxed scan."""
    scanner = build_scanner(tmp_path, fetch=fetch)
    backend = RecordingBackend()
    with scope_module.sandbox_scope(scope_for(scanner, backend)):
        children = run_scan(monkeypatch, scanner)
    assert len(children) == 2, "the scan and its second run were both started"
    return backend, children


@EACH_CHILD
def test_a_sandboxed_fetch_child_gets_the_fetch_settings(monkeypatch, tmp_path, which):
    _, children = sandboxed_scan(monkeypatch, tmp_path, fetch=True)

    assert missing_fetch_settings(children[which].env) == []


@EACH_CHILD
def test_a_sandboxed_fetch_child_keeps_the_sandboxs_own_home(
    monkeypatch, tmp_path, which
):
    backend, children = sandboxed_scan(monkeypatch, tmp_path, fetch=True)

    homes = {policy.home.as_posix() for policy in backend.policies}
    assert children[which].env.get("HOME") in homes


def test_a_sandboxed_scan_without_the_fetch_gets_none_of_the_settings(
    monkeypatch, tmp_path
):
    _, children = sandboxed_scan(monkeypatch, tmp_path, fetch=False)

    for child in children:
        keys = {key.lower() for key, _ in git_block(child.env)}
        assert set(child.env).isdisjoint(FETCH_ONLY)
        assert "credential.helper" not in keys


def test_the_fetch_settings_end_with_the_scan(monkeypatch, tmp_path):
    scanner = build_scanner(tmp_path, fetch=True)
    backend = RecordingBackend()
    with scope_module.sandbox_scope(scope_for(scanner, backend)):
        run_scan(monkeypatch, scanner)
        later = scope_module.prepare_spawn(["/bin/true"], None, None)
        later.run_cleanup()

    during = backend.policies[0].filter_env({"PATH": "/usr/bin"})
    after = backend.policies[-1].filter_env({"PATH": "/usr/bin"})
    assert missing_fetch_settings(during) == []
    assert set(after).isdisjoint(FETCH_ONLY)
