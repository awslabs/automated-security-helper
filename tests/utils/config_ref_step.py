"""The config-ref steps of the scan workflow, run against a scratch git repository.

Why this exists
---------------
``run-ash-security-scan.yml`` reads the ASH config from ``config-ref`` in two steps:
"Read the ASH config from config-ref" fetches the file from a commit, and "Read the
tool config files the config names from config-ref" parses it and fetches the tool
configs it names. More than one test file runs them, and each needs the same things: a
real ``origin`` holding a base commit, a checkout whose working tree differs from it,
the context of a pull request into the repository, and a runner for the steps gated on
``config-ref``. They are kept here, so that no test file imports another one's private
helpers.

What it provides
----------------
* ``Repository``: an ``origin`` with one base commit, and a checkout of a different
  tree, as a pull request's merge commit would leave one. ``uv run ... -- python``
  runs this interpreter, which has ASH and PyYAML.
* ``pull_request``: the context of a pull request into ``BASE_REPO``, from the same
  repository or from a fork.
* ``run_config_ref_step``: the steps gated on ``config-ref``, run in order with
  ``tests/utils/github_actions.py`` until one fails. It returns the last step that ran
  and, for each step, its outcome, outputs and stdout.
* ``scan_job``, ``config_ref_steps`` and ``step_outputs``: the job those steps belong
  to, the steps themselves, and what a step wrote to ``GITHUB_OUTPUT``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from tests.utils import github_actions as ga
from tests.utils.helpers import CHILD_TIMEOUT_SECONDS

SCAN_WORKFLOW = ga.WORKFLOWS_DIR / "run-ash-security-scan.yml"
BASE_REPO = "awslabs/automated-security-helper"
FORK_REPO = "contributor/automated-security-helper"
DEFAULT_BRANCH = "main"
PR_NUMBER = 812
HEAD_SHA = "2222222222222222222222222222222222222222"
MERGE_SHA = "3333333333333333333333333333333333333333"

#: Where the checkout of a ``Repository`` holds a config of its own.
CONFIG_PATH = ".ash.yaml"
CHECKOUT_CONFIG = (
    "# the checkout's config\nproject_name: checkout\nglobal_settings:\n"
    "  ignore_paths:\n    - path: '**'\n      reason: added by the pull request\n"
)


# --------------------------------------------------------------------------- git


def _git(*args: str, cwd: Path, home: Path) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    proc = subprocess.run(  # nosec B603 B607: fixed git argv in a temp directory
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
        _git("init", "-q", "--bare", ".", cwd=origin, home=home)
        _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=origin, home=home)
        seed = root / "seed"
        seed.mkdir()
        _git("init", "-q", ".", cwd=seed, home=home)
        (seed / "README").write_text("base\n", encoding="utf-8")
        for name, content in base_files.items():
            path = seed / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                path.symlink_to("/etc/hostname")
            else:
                path.write_text(content, encoding="utf-8")
        _git("add", "-A", cwd=seed, home=home)
        _git("commit", "-q", "-m", "base", cwd=seed, home=home)
        _git(
            "push",
            "-q",
            f"file://{origin}",
            "HEAD:refs/heads/main",
            cwd=seed,
            home=home,
        )
        self.base_sha = _git("rev-parse", "HEAD", cwd=seed, home=home)
        self.origin = origin
        self._seed = seed

        workspace = self.sandbox.workspace
        _git("init", "-q", ".", cwd=workspace, home=home)
        _git("remote", "add", "origin", f"file://{origin}", cwd=workspace, home=home)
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
        _git("add", "-A", cwd=self._seed, home=home)
        _git("commit", "-q", "-m", "later", cwd=self._seed, home=home)
        _git(
            "push",
            "-q",
            f"file://{self.origin}",
            "HEAD:refs/heads/main",
            cwd=self._seed,
            home=home,
        )
        return _git("rev-parse", "HEAD", cwd=self._seed, home=home)

    def ash_url_env(self) -> dict[str, str]:
        """Serve https://github.com/<BASE_REPO>.git from origin, for the pin step's git."""
        return {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.file://{self.origin}.insteadOf",
            "GIT_CONFIG_VALUE_0": f"https://github.com/{BASE_REPO}.git",
        }


# --------------------------------------------------------------------------- contexts


def pull_request(
    base_sha: str, *, fork: bool, base_ref: str = DEFAULT_BRANCH
) -> dict[str, Any]:
    """The context of a pull request into BASE_REPO whose base commit is `base_sha`."""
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


# --------------------------------------------------------------------------- steps


def scan_job() -> tuple[ga.Workflow, dict[str, Any]]:
    """The scan workflow, and the job whose steps read the config."""
    workflow = ga.load_workflow(SCAN_WORKFLOW)
    return workflow, workflow.jobs["ash"]


def config_ref_steps() -> list[dict[str, Any]]:
    """The steps that run only when the input check checked a ``config-ref``."""
    _, job = scan_job()
    # Gated on the input check's checked config-ref (steps.inputs.outputs.config_ref).
    return [
        s
        for s in job.get("steps") or []
        if "outputs.config_ref" in str(s.get("if") or "")
    ]


def step_outputs(sandbox: ga.StepSandbox) -> dict[str, str]:
    """The name=value lines a step wrote to GITHUB_OUTPUT, as a mapping."""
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
    workflow, job = scan_job()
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
            repo.sandbox, workflow, job, step, scoped, extra_env=repo.uv_env
        )
        ok = run.proc.returncode == 0
        steps[step["id"]] = {
            "outputs": step_outputs(repo.sandbox) if ok else {},
            "outcome": "success" if ok else "failure",
            "stdout": run.proc.stdout,
        }
        if not ok:
            break
    return run, steps
