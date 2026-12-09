# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scratch repository and the runner of the scan workflow's config-ref steps.

Why this exists
---------------
``run-ash-security-scan.yml`` reads the config a scan uses, and the tool config files
that config names, from a base commit instead of the checkout. Those steps (the ones
gated on ``steps.inputs.outputs.config_ref``) run git against an ``origin`` and write
files under ``RUNNER_TEMP``, so testing them takes a real repository, a ``uv`` that
runs this interpreter, and the steps run in the workflow's order. Two test modules do
that: tests/unit/test_required_scan_reads_the_base_branchs_config.py and
tests/unit/test_scan_workflow_reads_toml_without_tomllib.py. The setup lives here, under
public names, so neither module imports the other's private helpers and a change to it
is made once.

What it holds
-------------
* ``Repository``: an ``origin`` with one base commit, and a checkout whose working tree
  holds a different config (``CHECKOUT_CONFIG``), as a pull request's merge commit
  would. ``git`` runs git for it.
* ``pull_request``: the context of a ``pull_request`` event for a base commit.
* ``run_config_ref_step``: runs the steps ``config_ref_steps`` finds, each with its own
  shell, in the workflow's order, and stops at the first one that fails. ``outputs``
  reads what a step wrote to ``GITHUB_OUTPUT``.
* ``NEEDS_BASH_AND_GIT``: the marker for a test that runs those steps.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.utils import github_actions as ga
from tests.utils.helpers import CHILD_TIMEOUT_SECONDS

#: A test that runs the config-ref steps needs both: they are bash steps that run git.
NEEDS_BASH_AND_GIT = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None or shutil.which("git") is None,
    reason="the config-ref steps are bash steps that run git on ubuntu-latest",
)

SCAN_WORKFLOW = ga.WORKFLOWS_DIR / "run-ash-security-scan.yml"
BASE_REPO = "awslabs/automated-security-helper"
FORK_REPO = "contributor/automated-security-helper"
DEFAULT_BRANCH = "main"
PR_NUMBER = 812
HEAD_SHA = "2222222222222222222222222222222222222222"
MERGE_SHA = "3333333333333333333333333333333333333333"

#: Where a config sits: in the base commit when a test puts one there, and in every
#: checkout, where Repository writes CHECKOUT_CONFIG. That config names another
#: project and ignores every path, so a scan that reads it where it should read the
#: base commit's config shows at once.
CONFIG_PATH = ".ash.yaml"
CHECKOUT_CONFIG = (
    "# the checkout's config\nproject_name: checkout\nglobal_settings:\n"
    "  ignore_paths:\n    - path: '**'\n      reason: added by the pull request\n"
)


def git(*args: str, cwd: Path, home: Path) -> str:
    """Run git in `cwd` as a fixed identity with no system config; return stdout."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    proc = subprocess.run(  # nosec B603 B607 - fixed git argv in a temp directory
        ["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    assert proc.returncode == 0, f"git {' '.join(args)}: {proc.stderr}"
    return proc.stdout.strip()


class Repository:
    """An origin with one base commit, and a checkout of a different tree."""

    def __init__(
        self,
        root: Path,
        *,
        base_files: dict[str, str | None],
        checkout_files: dict[str, str] | None = None,
    ):
        self.sandbox = ga.StepSandbox(root / "runner")
        # `uv run ... -- python ...` runs that python here, as the real uv would run
        # it from the environment it builds; this interpreter has ASH and PyYAML.
        shim_dir = root / "uv-shim"
        shim_dir.mkdir()
        shim = shim_dir / "uv"
        shim.write_text(
            "#!/bin/sh\n"
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done\n'
            '[ "$#" -gt 0 ] && shift\n'
            '[ "$1" = "python" ] && shift\n'
            f'exec "{sys.executable}" "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)
        self.uv_env = {
            "PATH": os.pathsep.join(
                [str(shim_dir), str(self.sandbox.stub_dir), os.environ.get("PATH", "")]
            )
        }
        home = self.sandbox.home
        origin = root / "origin.git"
        origin.mkdir()
        git("init", "-q", "--bare", ".", cwd=origin, home=home)
        git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=origin, home=home)
        seed = root / "seed"
        seed.mkdir()
        git("init", "-q", ".", cwd=seed, home=home)
        (seed / "README").write_text("base\n", encoding="utf-8")
        for name, content in base_files.items():
            path = seed / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                path.symlink_to("/etc/hostname")
            else:
                path.write_text(content, encoding="utf-8")
        git("add", "-A", cwd=seed, home=home)
        git("commit", "-q", "-m", "base", cwd=seed, home=home)
        git(
            "push",
            "-q",
            f"file://{origin}",
            "HEAD:refs/heads/main",
            cwd=seed,
            home=home,
        )
        self.base_sha = git("rev-parse", "HEAD", cwd=seed, home=home)
        self.origin = origin
        self._seed = seed

        workspace = self.sandbox.workspace
        git("init", "-q", ".", cwd=workspace, home=home)
        git("remote", "add", "origin", f"file://{origin}", cwd=workspace, home=home)
        checkout_config = workspace / CONFIG_PATH
        checkout_config.parent.mkdir(parents=True, exist_ok=True)
        checkout_config.write_text(CHECKOUT_CONFIG, encoding="utf-8")
        for name, content in (checkout_files or {}).items():
            path = workspace / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def advance(self, files: dict[str, str]) -> str:
        """Commit `files` on main and push it: the branch moves on mid-run."""
        home = self.sandbox.home
        for name, content in files.items():
            path = self._seed / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git("add", "-A", cwd=self._seed, home=home)
        git("commit", "-q", "-m", "later", cwd=self._seed, home=home)
        git(
            "push",
            "-q",
            f"file://{self.origin}",
            "HEAD:refs/heads/main",
            cwd=self._seed,
            home=home,
        )
        return git("rev-parse", "HEAD", cwd=self._seed, home=home)

    def ash_url_env(self) -> dict[str, str]:
        """Serve https://github.com/<BASE_REPO>.git from origin, for the pin step's git."""
        return {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.file://{self.origin}.insteadOf",
            "GIT_CONFIG_VALUE_0": f"https://github.com/{BASE_REPO}.git",
        }


def pull_request(base_sha: str, *, fork: bool, base_ref: str = DEFAULT_BRANCH):
    """The context of a pull request event whose base commit is `base_sha`."""
    head_repo = FORK_REPO if fork else BASE_REPO
    return ga.base_context(
        event_name="pull_request",
        repository=BASE_REPO,
        repository_owner=BASE_REPO.split("/")[0],
        ref=f"refs/pull/{PR_NUMBER}/merge",
        ref_name=f"{PR_NUMBER}/merge",
        sha=MERGE_SHA,
        head_ref="feature-branch",
        base_ref=base_ref,
        event={
            "repository": {"default_branch": DEFAULT_BRANCH, "full_name": BASE_REPO},
            "pull_request": {
                "number": PR_NUMBER,
                "head": {
                    "ref": "feature-branch",
                    "sha": HEAD_SHA,
                    "repo": {"full_name": head_repo},
                },
                "base": {
                    "ref": base_ref,
                    "sha": base_sha,
                    "repo": {"full_name": BASE_REPO},
                },
            },
        },
    )


def job() -> tuple[ga.Workflow, dict[str, Any]]:
    """The scan workflow, and its one job."""
    workflow = ga.load_workflow(SCAN_WORKFLOW)
    return workflow, workflow.jobs["ash"]


def config_ref_steps() -> list[dict[str, Any]]:
    """The steps gated on config-ref, in the order the job runs them."""
    _, scan_job = job()
    # Gated on the input check's checked config-ref (steps.inputs.outputs.config_ref).
    return [
        s
        for s in scan_job.get("steps") or []
        if "outputs.config_ref" in str(s.get("if") or "")
    ]


def outputs(sandbox: ga.StepSandbox) -> dict[str, str]:
    """What the step that just ran wrote to GITHUB_OUTPUT, by name."""
    path = sandbox.runner_temp / "_runner_file_commands" / "output"
    if not path.exists():
        return {}
    pairs = [
        line.split("=", 1) for line in path.read_text().splitlines() if "=" in line
    ]
    return dict(pairs)


def run_config_ref_step(
    repo: Repository,
    context: dict[str, Any],
    inputs: dict[str, Any],
    earlier: dict[str, Any] | None = None,
) -> tuple[ga.StepRun | None, dict[str, Any]]:
    """Run the steps gated on config-ref in order, stopping at the first failure.

    ``earlier`` is the steps context of steps that ran before them, such as the pin.
    """
    workflow, scan_job = job()
    ctx = ga.with_inputs(context, inputs)
    # ga.with_inputs put the input check's outputs in ctx["steps"]; keep them.
    steps: dict[str, Any] = {**ctx["steps"], **(earlier or {})}
    run = None
    for step in config_ref_steps():
        scoped = {**ctx, "steps": steps}
        if not ga.condition_holds(step.get("if"), scoped):
            continue
        output_file = repo.sandbox.runner_temp / "_runner_file_commands" / "output"
        if output_file.exists():
            output_file.write_text("", encoding="utf-8")
        run = ga.run_step(
            repo.sandbox, workflow, scan_job, step, scoped, extra_env=repo.uv_env
        )
        ok = run.proc.returncode == 0
        steps[step["id"]] = {
            "outputs": outputs(repo.sandbox) if ok else {},
            "outcome": "success" if ok else "failure",
            "stdout": run.proc.stdout,
        }
        if not ok:
            break
    return run, steps
