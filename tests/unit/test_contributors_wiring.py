# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What runs the contributors list: the commit hook, the workflow and the lists that name it.

The README block is rendered by scripts/_contributors_block.py and its data is read from
GitHub by scripts/refresh_contributors.py (tests/unit/test_contributors_block.py and
tests/unit/test_refresh_contributors.py). This file pins the four places that make those
two scripts run, so none of them can stop without a test going red:

* The pre-commit hook re-renders the block in the commit that causes drift, with the
  command shape the other sync hooks use, and only on the files the renderer reads or
  writes.
* The docs freshness gate registers a check under its own label, so a stale block fails
  the gate (the gate's own tests, tests/unit/test_docs_freshness_gate_can_fail.py, hold the
  registry and the wiring of every label).
* The workflow reads GitHub on a release, once a week and on dispatch, and opens a pull
  request with the data and the block. It asks for what it uses and no more, names no
  secret beyond the job token, pins every action by commit, and keeps its two jobs apart:
  the check runs on a pull request and never writes, the refresh never runs on one.
* The two lists that read every workflow file know it: the one that says which runs a
  newer run cancels, and the one the dependabot auto-merge waits on. The second is pinned
  to exactly the workflows that run on a pull request, which is why the workflow has a
  pull request trigger at all.

Nothing here runs the workflow. What its pull request step does is exercised against a
local repository in tests/unit/test_contributors_workflow_step.py.
"""

from __future__ import annotations

import ast
import re
import shlex
from pathlib import Path

import pytest
import yaml

from tests.utils.env_assertions import differing_names

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
WORKFLOW_FILE = "ash-contributors.yml"
WORKFLOW = WORKFLOWS / WORKFLOW_FILE
WORKFLOW_NAME = "ASH - Contributors"
PRE_COMMIT = REPO_ROOT / ".pre-commit-config.yaml"
AUTO_MERGE = WORKFLOWS / "ash-dependabot-auto-merge.yml"
CANCEL_TEST = (
    REPO_ROOT
    / "tests"
    / "unit"
    / "test_workflows_cancel_superseded_runs_outside_main.py"
)
GATE = REPO_ROOT / "scripts" / "verify_docs_freshness.py"

HOOK = "sync-contributors-block"
GATE_LABEL = "README contributors block matches its data file"
RENDERER = "scripts/_contributors_block.py"
REFRESHER = "scripts/refresh_contributors.py"
CHECK_JOB = "block-matches-data"
REFRESH_JOB = "refresh"
BRANCH = "automation/refresh-contributors"
TOKEN = "${{ secrets.GITHUB_TOKEN }}"


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _triggers(workflow: dict) -> dict:
    # PyYAML reads the bare key ``on`` as the boolean True.
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict), "the triggers are spelled as a map"
    return triggers


def _local_hooks() -> list[dict]:
    config = yaml.safe_load(PRE_COMMIT.read_text(encoding="utf-8"))
    return [
        hook
        for repo in config["repos"]
        if repo["repo"] == "local"
        for hook in repo["hooks"]
    ]


def _runs(job: dict) -> list[str]:
    return [step["run"] for step in job["steps"] if "run" in step]


# ---------------------------------------------------------------------------
# The commit hook
# ---------------------------------------------------------------------------


def test_the_hook_runs_the_renderer_in_fix_mode_outside_the_project():
    (hook,) = [h for h in _local_hooks() if h["id"] == HOOK]
    argv = shlex.split(hook["entry"])

    assert argv[:3] == ["uv", "run", "--no-project"], argv
    assert argv[argv.index("--python") + 1] == "3.13", argv
    assert argv[-2:] == [RENDERER, "--fix"], argv
    assert hook["language"] == "system"
    assert hook["pass_filenames"] is False


@pytest.mark.parametrize(
    ("path", "fires"),
    [
        ("docs/data/contributors.json", True),
        ("README.md", True),
        ("README.md.template", True),
        ("scripts/_contributors_block.py", True),
        ("scripts/_generated_blocks.py", True),
        ("scripts/refresh_contributors.py", False),
        ("docs/data/other.json", False),
        ("docs/README.md", False),
        ("CONTRIBUTING.md", False),
        ("uv.lock", False),
        ("tests/unit/test_contributors_block.py", False),
    ],
)
def test_the_hook_fires_on_what_the_renderer_reads_and_writes(path, fires):
    (hook,) = [h for h in _local_hooks() if h["id"] == HOOK]

    assert bool(re.search(hook["files"], path)) is fires


# ---------------------------------------------------------------------------
# The docs gate
# ---------------------------------------------------------------------------


def _registered_checks() -> dict[str, str]:
    tree = ast.parse(GATE.read_text(encoding="utf-8"))
    main_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "main"
    )
    for node in ast.walk(main_fn):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "checks" for t in node.targets
        ):
            return {
                element.elts[0].value: element.elts[1].id for element in node.value.elts
            }
    raise AssertionError("the gate's `checks` list was not found in main()")


def test_the_gate_registers_the_block_check_under_its_label():
    assert _registered_checks().get(GATE_LABEL) == "check_contributors_block"


# ---------------------------------------------------------------------------
# The workflow
# ---------------------------------------------------------------------------


def test_the_workflow_has_the_name_the_auto_merge_list_spells():
    assert _workflow()["name"] == WORKFLOW_NAME


def test_the_workflow_runs_on_a_pull_request_a_release_a_schedule_and_dispatch():
    triggers = _triggers(_workflow())
    expected = {"pull_request", "release", "schedule", "workflow_dispatch"}

    assert set(triggers) == expected
    assert triggers["release"] == {"types": ["published"]}


def test_dispatch_takes_no_input():
    """checkov's CKV_GHA_7 rejects a dispatch input, and the refresh needs none."""
    triggers = _triggers(_workflow())

    assert not (triggers["workflow_dispatch"] or {}).get("inputs")


def test_the_schedule_is_one_weekly_run_off_the_hour():
    schedule = _triggers(_workflow())["schedule"]

    assert len(schedule) == 1
    minute, hour, day, month, weekday = schedule[0]["cron"].split()
    assert (day, month) == ("*", "*")
    assert re.fullmatch(r"[0-6]", weekday), schedule
    assert minute not in {"0", "*"} and hour != "*", schedule


def test_the_pull_request_trigger_names_what_the_check_reads():
    paths = set(_triggers(_workflow())["pull_request"]["paths"])

    assert paths == {
        "docs/data/contributors.json",
        "README.md",
        "README.md.template",
        "scripts/_contributors_block.py",
        "scripts/_generated_blocks.py",
        "scripts/refresh_contributors.py",
        f".github/workflows/{WORKFLOW_FILE}",
    }


def test_the_workflow_reads_only_and_each_job_asks_for_its_own_grant():
    workflow = _workflow()
    jobs = workflow["jobs"]

    assert workflow["permissions"] == {"contents": "read"}
    assert set(jobs) == {CHECK_JOB, REFRESH_JOB}
    assert jobs[CHECK_JOB]["permissions"] == {"contents": "read"}
    assert jobs[REFRESH_JOB]["permissions"] == {
        "contents": "write",
        "pull-requests": "write",
    }


def test_no_secret_beyond_the_job_token_is_named():
    text = WORKFLOW.read_text(encoding="utf-8")

    assert set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text)) <= {"GITHUB_TOKEN"}
    assert "PERSONAL" not in text.upper() and "_PAT" not in text.upper()
    assert "client-id" not in text and "private-key" not in text


def test_every_action_is_pinned_by_commit_and_nothing_is_cached():
    steps = [
        step
        for job in _workflow()["jobs"].values()
        for step in job["steps"]
        if "uses" in step
    ]
    uses = [step["uses"] for step in steps]

    assert {use.split("@")[0] for use in uses} == {
        "actions/checkout",
        "actions/setup-python",
    }
    for use in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", use), use
    for step in steps:
        if step["uses"].startswith("actions/setup-python"):
            assert step["with"] == {"python-version": "3.13"}, step["with"]


def test_the_check_job_runs_on_pull_requests_only_and_only_checks():
    job = _workflow()["jobs"][CHECK_JOB]
    runs = [shlex.split(run) for run in _runs(job)]

    assert "github.event_name == 'pull_request'" in job["if"]
    assert runs == [["python", RENDERER, "--check"]]
    checkout = job["steps"][0]
    assert checkout["with"]["persist-credentials"] is False


def test_the_refresh_job_runs_for_a_release_or_on_main_never_on_a_pull_request():
    condition = _workflow()["jobs"][REFRESH_JOB]["if"]

    assert "github.event_name != 'pull_request'" in condition
    assert "github.repository == 'awslabs/automated-security-helper'" in condition
    assert "github.event_name == 'release'" in condition
    assert "github.ref == 'refs/heads/main'" in condition


def test_two_refreshes_queue_behind_each_other_and_none_is_cancelled():
    """Two runs can start in one minute, and both push one branch."""
    concurrency = _workflow()["jobs"][REFRESH_JOB]["concurrency"]

    assert concurrency["group"] == "contributors-refresh"
    assert concurrency["cancel-in-progress"] is False


def test_the_refresh_job_reads_then_renders_then_opens_the_pull_request():
    runs = _runs(_workflow()["jobs"][REFRESH_JOB])

    assert len(runs) == 3, runs
    assert REFRESHER in runs[0]
    assert f"{RENDERER} --fix" in runs[1]
    assert "gh pr create" in runs[2]


def test_the_read_uses_the_job_token_and_the_pull_request_step_names_its_branch():
    job = _workflow()["jobs"][REFRESH_JOB]
    read = next(step for step in job["steps"] if REFRESHER in step.get("run", ""))
    open_pr = next(
        step for step in job["steps"] if "gh pr create" in step.get("run", "")
    )

    assert differing_names(read["env"], {"GH_TOKEN": TOKEN}) == []
    assert open_pr["name"] == "Open or update the pull request"
    assert open_pr["env"]["BRANCH"] == BRANCH
    assert open_pr["env"]["GH_TOKEN"] == TOKEN
    assert "default_branch" in open_pr["env"]["BASE"]


def _pull_request_script() -> str:
    return next(
        step["run"]
        for step in _workflow()["jobs"][REFRESH_JOB]["steps"]
        if "gh pr create" in step.get("run", "")
    )


def _push_command() -> str:
    pushes = re.findall(
        r"^\s*git push\b.*$", _pull_request_script(), flags=re.MULTILINE
    )
    assert len(pushes) == 1, pushes
    return pushes[0].strip()


def test_the_push_is_one_lease_on_the_one_branch_and_never_a_plain_force():
    forcing = [w for w in shlex.split(_push_command()) if w.startswith("--force")]

    assert len(forcing) == 1, forcing
    assert forcing[0].startswith(f"--force-with-lease=refs/heads/{BRANCH}:"), forcing
    forbidden = r"--force(?!-with-lease)|\s-f\s|--no-verify|--delete"
    assert not re.search(forbidden, _pull_request_script())


def test_the_push_writes_its_destination_out_so_the_force_push_rule_can_read_it():
    """tests/unit/test_docs_deploy_never_force_pushes.py reads a force spelling pushed
    to a destination that holds a variable as a push that could be gh-pages, and
    refuses it; the workflow broke that rule while its destination was
    ``refs/heads/${BRANCH}``. A destination written out is read as the branch it
    names, which is not gh-pages."""
    words = shlex.split(_push_command())
    positional = [word for word in words[2:] if not word.startswith("-")]

    assert positional == ["origin", f"HEAD:refs/heads/{BRANCH}"], positional


def test_expressions_reach_scripts_only_through_env():
    for name, job in _workflow()["jobs"].items():
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), (name, step.get("name"))


def test_the_refresh_checks_out_the_default_branch_for_a_release():
    job = _workflow()["jobs"][REFRESH_JOB]
    checkout = job["steps"][0]

    assert checkout["uses"].startswith("actions/checkout@")
    assert "release" in checkout["with"]["ref"]
    assert "default_branch" in checkout["with"]["ref"]


# ---------------------------------------------------------------------------
# The lists that read every workflow file
# ---------------------------------------------------------------------------


def _superseding() -> set[str]:
    tree = ast.parse(CANCEL_TEST.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "SUPERSEDING" for t in node.targets
        ):
            return set(ast.literal_eval(node.value))
    raise AssertionError("SUPERSEDING was not found in the cancel test")


def test_the_cancel_list_classifies_the_workflow_as_superseding():
    assert WORKFLOW_FILE in _superseding()


def test_the_auto_merge_waits_for_the_workflow():
    workflow = yaml.safe_load(AUTO_MERGE.read_text(encoding="utf-8"))
    listened = _triggers(workflow)["workflow_run"]["workflows"]

    assert WORKFLOW_NAME in listened


def test_the_workflow_runs_on_a_pull_request_because_the_auto_merge_list_requires_it():
    """That list is pinned to exactly the workflows with a pull_request trigger, so a
    workflow named there without one, or with one and not named, turns it red."""
    auto_merge = yaml.safe_load(AUTO_MERGE.read_text(encoding="utf-8"))
    listed = WORKFLOW_NAME in _triggers(auto_merge)["workflow_run"]["workflows"]
    has_trigger = "pull_request" in _triggers(_workflow())

    assert listed is True
    assert has_trigger is True
