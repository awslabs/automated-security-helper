# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The last step of the contributors workflow opens one pull request, or none.

Why this file exists
--------------------
.github/workflows/ash-contributors.yml reads the contributor list from GitHub after a
release, once a week and on request, and its last step has to do something sensible
with what the earlier steps left in the tree. Three mistakes are cheap to make and slow
to notice:

* A step that opens a pull request on every run piles up a new one each week until
  somebody merges the last.
* A step that commits everything in the tree carries a stray file from an earlier step
  into the pull request.
* A step that looks at the whole tree, not at the three files it owns, proposes a
  refresh when only an unrelated file changed.

tests/unit/test_contributors_wiring.py pins the shape of the workflow file. This file
runs the step's own shell, read from the YAML and not copied, the way a runner starts a
step (``bash -e``). The clone it runs in is shallow and tracks only main, which is what
the checkout action leaves, and its remote is a bare repository on disk that plays
GitHub. The ``gh`` on PATH is a stand-in that records what it was asked and answers
``pr list`` from a file.

What it asserts
---------------
* A tree that matches the last commit proposes nothing: no push, no ``gh`` call.
* A change to a file the workflow does not own proposes nothing either.
* A changed list is committed as the bot on one branch, built on the tip of main, and
  one pull request is opened with the commit's subject as its title.
* Only the owned files are committed, and the files the step did not own are left as
  they were. The control plants a step that adds everything and shows this file's
  assertion fails on it.
* With a pull request already open the branch is replaced and no second one is created.
  With the branch left over from a pull request that is gone, a new one is created.
* A push the remote refuses ends the step before any pull request is created.

What it deliberately does not check
-----------------------------------
That GitHub accepts the push, that the token holds the grants, or that the checks start
on the pull request. Those belong to the platform; the workflow file says so in a
comment where a maintainer will look.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.utils.helpers import CHILD_TIMEOUT_SECONDS

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ash-contributors.yml"
JOB = "refresh"
STEP = "Open or update the pull request"
BRANCH = "automation/refresh-contributors"
BRANCH_REF = f"refs/heads/{BRANCH}"
TITLE = "chore(docs): refresh the contributors list"
BOT = "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>"
CONVENTIONAL = re.compile(
    r"(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)"
    r"(\([\w-]+\))?!?: \S.*"
)

#: Who the setup commits are by. The step under test is never given an identity.
FIXTURE_IDENTITY = (
    "-c",
    "user.name=fixture",
    "-c",
    "user.email=fixture@example.invalid",
)

#: What the earlier steps would have written: the data file and both README twins.
CHANGED = {
    "README.md": "the readme, with the new list\n",
    "README.md.template": "the readme template, with the new list\n",
    "docs/data/contributors.json": '{"contributors": [{"login": "alice"}]}\n',
}

# The same skip idiom as tests/unit/test_release_line_workflow.py, for the same reason:
# on a Windows runner `bash` is the WSL stub, and the step only runs on Linux.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.name == "nt",
        reason="bash on Windows runners is the WSL stub; the step runs on Linux",
    ),
    pytest.mark.skipif(
        shutil.which("bash") is None, reason="the step under test is a bash script"
    ),
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]

#: The stand-in for ``gh``: one JSON line per call, ``pr list`` answered from a file.
GH_PROGRAM = """\
import json
import os
import sys

argv = sys.argv[1:]
with open(os.environ["GH_STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(argv) + "\\n")
if argv[:2] == ["pr", "list"]:
    with open(os.environ["GH_STUB_OPEN_PR"], encoding="utf-8") as answer:
        sys.stdout.write(answer.read())
elif argv[:2] == ["pr", "create"]:
    print("https://github.com/example/example/pull/7")
else:
    print("the stand-in for gh does not know " + " ".join(argv), file=sys.stderr)
    sys.exit(2)
"""


def _step() -> dict:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    matches = [s for s in workflow["jobs"][JOB]["steps"] if s.get("name") == STEP]
    assert len(matches) == 1, f"expected one step named {STEP!r}, got {len(matches)}"
    assert "${{" not in matches[0]["run"], (
        "the step has an Actions expression in its run block, which this harness "
        "does not expand; values reach the script through env"
    )
    return matches[0]


def _flag(argv: list[str], flag: str) -> str:
    assert flag in argv, f"{flag} is not among {argv}"
    return argv[argv.index(flag) + 1]


class Rig:
    """A bare repository standing in for GitHub, a stand-in gh, and a step's env."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.origin = root / "origin.git"
        self.gh_log = root / "gh-calls.jsonl"
        self.open_pr = root / "open-pr.txt"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        program = bin_dir / "gh_stub.py"
        program.write_text(GH_PROGRAM, encoding="utf-8")
        launcher = bin_dir / "gh"
        command = shlex.join([sys.executable, "-I", "-B", str(program)])
        launcher.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
        launcher.chmod(0o755)
        self.env = {
            "PATH": os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")]),
            "HOME": str(root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        ceiling = os.environ.get("GIT_CEILING_DIRECTORIES")
        if ceiling:
            self.env["GIT_CEILING_DIRECTORIES"] = ceiling
        self.git(root, "init", "-q", "--bare", "-b", "main", str(self.origin))
        seed = root / "seed"
        self.git(root, "init", "-q", "-b", "main", str(seed))
        seeded = {
            "README.md": "the readme\n",
            "README.md.template": "the readme template\n",
            "docs/data/contributors.json": '{"contributors": []}\n',
            "docs/data/other.json": "{}\n",
            "uv.lock": "version = 1\n",
        }
        self.change(seed, seeded)
        self.git(seed, "add", "-A")
        self.git(seed, *FIXTURE_IDENTITY, "commit", "-q", "-m", "chore: seed")
        self.git(seed, "remote", "add", "origin", str(self.origin))
        self.git(seed, "push", "-q", "origin", "main")
        self.main_tip = self.git(seed, "rev-parse", "HEAD")

    def git(self, cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=self.env,
            check=True,
            capture_output=True,
            text=True,
            timeout=CHILD_TIMEOUT_SECONDS,
        ).stdout.rstrip("\n")

    def clone(self, name: str) -> Path:
        """What the checkout action leaves: shallow, one branch, no identity set."""
        path = self.root / name
        options = ["--depth=1", "--single-branch", "--branch", "main"]
        self.git(self.root, "clone", "-q", *options, self.origin.as_uri(), str(path))
        return path

    def change(self, clone: Path, files: dict[str, str]) -> None:
        for relative, text in files.items():
            target = clone / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")

    def run_step(
        self, clone: Path, *, open_pr: str = "", script: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        step = _step()
        runner_script = self.root / "step.sh"
        runner_script.write_text(script or step["run"], encoding="utf-8")
        self.open_pr.write_text(open_pr, encoding="utf-8")
        self.gh_log.write_text("", encoding="utf-8")
        env = {
            **self.env,
            "GH_TOKEN": "stub-token",
            "BRANCH": step["env"]["BRANCH"],
            "BASE": "main",
            "GH_STUB_LOG": str(self.gh_log),
            "GH_STUB_OPEN_PR": str(self.open_pr),
        }
        # `bash -e {0}` is what Actions runs a `run:` block with when no shell is set.
        return subprocess.run(
            ["bash", "-e", str(runner_script)],
            cwd=clone,
            env=env,
            capture_output=True,
            text=True,
            timeout=CHILD_TIMEOUT_SECONDS,
        )

    def gh_calls(self) -> list[list[str]]:
        lines = self.gh_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line]

    def gh_verbs(self) -> list[list[str]]:
        return [call[:2] for call in self.gh_calls()]

    def refs(self) -> dict[str, str]:
        listing = self.git(
            self.origin, "for-each-ref", "--format=%(refname) %(objectname)"
        )
        return dict(line.split(" ") for line in listing.splitlines())

    def committed_files(self, ref: str) -> list[str]:
        listing = self.git(
            self.origin, "diff-tree", "--no-commit-id", "--name-only", "-r", ref
        )
        return sorted(listing.splitlines())

    def commit_facts(self, ref: str) -> dict[str, str]:
        fields = ("author", "committer", "subject", "parents")
        shown = self.git(
            self.origin, "log", "-1", "--format=%an <%ae>%n%cn <%ce>%n%s%n%P", ref
        )
        return dict(zip(fields, shown.split("\n"), strict=True))


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_a_tree_that_matches_the_last_commit_proposes_nothing(rig: Rig):
    clone = rig.clone("run")

    proc = rig.run_step(clone)

    assert proc.returncode == 0, proc.stderr
    assert "already current" in proc.stdout
    assert rig.gh_calls() == []
    assert set(rig.refs()) == {"refs/heads/main"}


def test_a_change_to_a_file_the_workflow_does_not_own_proposes_nothing(rig: Rig):
    clone = rig.clone("run")
    stray = {"uv.lock": "version = 2\n", "docs/data/other.json": '{"a": 1}\n'}
    rig.change(clone, stray)

    proc = rig.run_step(clone)

    assert proc.returncode == 0, proc.stderr
    assert "already current" in proc.stdout
    assert rig.gh_calls() == []
    assert set(rig.refs()) == {"refs/heads/main"}


def test_a_changed_list_is_committed_on_one_branch_and_one_pull_request_is_opened(
    rig: Rig,
):
    clone = rig.clone("run")
    rig.change(clone, CHANGED)

    proc = rig.run_step(clone)

    assert proc.returncode == 0, proc.stderr
    refs = rig.refs()
    assert set(refs) == {"refs/heads/main", BRANCH_REF}
    assert refs["refs/heads/main"] == rig.main_tip
    facts = rig.commit_facts(BRANCH_REF)
    assert facts["parents"] == rig.main_tip
    assert facts["subject"] == TITLE
    assert facts["author"] == BOT
    assert facts["committer"] == BOT
    assert rig.committed_files(BRANCH_REF) == sorted(CHANGED)
    listed, created = rig.gh_calls()
    assert listed[:2] == ["pr", "list"] and BRANCH in listed, listed
    assert created[:2] == ["pr", "create"], created
    assert _flag(created, "--base") == "main"
    assert _flag(created, "--head") == BRANCH
    title = _flag(created, "--title")
    assert title == TITLE and CONVENTIONAL.fullmatch(title), title
    assert "docs/data/contributors.json" in _flag(created, "--body")


def test_only_the_owned_files_are_committed_and_the_rest_is_left(rig: Rig):
    clone = rig.clone("run")
    rig.change(clone, CHANGED)
    stray = {
        "uv.lock": "version = 2\n",
        "docs/data/other.json": '{"a": 1}\n',
        "scratch.txt": "left behind by an earlier step\n",
    }
    rig.change(clone, stray)

    proc = rig.run_step(clone)

    assert proc.returncode == 0, proc.stderr
    assert rig.committed_files(BRANCH_REF) == sorted(CHANGED)
    left = rig.git(clone, "status", "--porcelain").splitlines()
    assert sorted(left) == [
        " M docs/data/other.json",
        " M uv.lock",
        "?? scratch.txt",
    ]


def test_the_rig_sees_a_commit_that_carries_a_file_the_step_does_not_own(rig: Rig):
    """The control for the test above: a step that adds everything must fail it."""
    original = _step()["run"]
    widened = re.sub(
        r"^(\s*)git add\b.*$", r"\1git add -A", original, flags=re.MULTILINE
    )
    assert widened != original, "the step has no git add line to widen"
    clone = rig.clone("run")
    rig.change(clone, CHANGED)
    rig.change(clone, {"uv.lock": "version = 2\n"})

    proc = rig.run_step(clone, script=widened)

    assert proc.returncode == 0, proc.stderr
    assert "uv.lock" in rig.committed_files(BRANCH_REF)


def test_a_pull_request_already_open_gets_the_new_commit_and_no_second_one(rig: Rig):
    first = rig.clone("first")
    rig.change(first, CHANGED)
    assert rig.run_step(first).returncode == 0
    old_tip = rig.refs()[BRANCH_REF]
    second = rig.clone("second")
    newer = {**CHANGED, "docs/data/contributors.json": '{"contributors": ["bob"]}\n'}
    rig.change(second, newer)

    proc = rig.run_step(second, open_pr="7\n")

    assert proc.returncode == 0, proc.stderr
    tip = rig.refs()[BRANCH_REF]
    assert tip == rig.git(second, "rev-parse", "HEAD")
    assert tip != old_tip
    assert rig.commit_facts(tip)["parents"] == rig.main_tip
    assert old_tip not in rig.git(rig.origin, "rev-list", tip).splitlines()
    assert rig.gh_verbs() == [["pr", "list"]]
    assert "already open" in proc.stdout and "7" in proc.stdout
    assert set(rig.refs()) == {"refs/heads/main", BRANCH_REF}


def test_a_branch_left_by_a_closed_pull_request_is_replaced_and_reopened(rig: Rig):
    first = rig.clone("first")
    rig.change(first, CHANGED)
    assert rig.run_step(first).returncode == 0
    second = rig.clone("second")
    rig.change(second, {**CHANGED, "README.md": "the readme, a week later\n"})

    proc = rig.run_step(second, open_pr="")

    assert proc.returncode == 0, proc.stderr
    assert rig.refs()[BRANCH_REF] == rig.git(second, "rev-parse", "HEAD")
    assert rig.gh_verbs() == [["pr", "list"], ["pr", "create"]]


def test_a_push_the_remote_refuses_ends_the_step_before_any_pull_request(rig: Rig):
    hook = rig.origin / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'refused for the test' >&2\nexit 1\n", "utf-8")
    hook.chmod(0o755)
    clone = rig.clone("run")
    rig.change(clone, CHANGED)

    proc = rig.run_step(clone)

    assert proc.returncode != 0
    assert ["pr", "create"] not in rig.gh_verbs()
    assert set(rig.refs()) == {"refs/heads/main"}
