# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The workspace results file records the support notices of every project, by id.

Why this exists
---------------
The metadata of a workspace's unified results file is written fresh, with only the
keys the writer names, so a key a project's own metadata holds reaches the root only
if the writer carries it. Each project's scan records what it met: the rows raised at
the start of a run are the same for every project, and a row raised at a decision (a
scanner that is skipped, a sandbox backend that falls back) is recorded only by the
projects that reached the decision. A root that kept the first project's notices alone
would drop the others'.

The writer takes each project's ``metadata.support_notices`` and records them united by
id, in workspace-file order. They come with the project: ``add`` takes them beside the
outcome, so the writer pairs them with the project by its key, in whatever order the
projects were added. A list in workspace-file order can be given to the writer itself
instead, and it replaces what ``add`` was given. A notice that two projects met is
recorded once, and what it holds of what the projects read, and of the paths the
register offered them, is what every one of them recorded: the facts they recorded
alike, the ``found`` text when they recorded the same, and the paths every project was
offered. That is the rule ``ash merge`` needs, where the shards ran on different
runners: one can have been a uv tool and another a Homebrew install, so the
compatibility runtime was offered to one and not to the other, and the processor flags
and level they read can differ. A
workspace run scans all its projects in one interpreter on one machine, so those
readings and that install are the same for every project of it, and for them the rule
is applied defensively: the writer shares the merge's rule and keeps no second one.
The cases below that differ in those things are the merge's cases, written through the
workspace's writer. What one workspace run can read differently from project to
project is what a decision found, because each project's scan reaches its own
decision. Whatever the projects read differently, the first project's record alone
would publish its read and its offer as the workspace's. The writer says so when it
leaves something out: one warning for each notice the projects did not read alike,
naming the notice, the projects that recorded it and what the record leaves out. The
writer writes no key when no project recorded one, so the results of a workspace on a
fully supported configuration are written as they were before the field existed.

The controls are the same file with no notice in any project, a project that holds
none beside one that does, and projects that met a notice alike.
"""

import json
from pathlib import Path

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.models.workspace import (
    ProjectRunStatus,
    WorkspaceProjectResult,
)
from automated_security_helper.workspace.aggregation import WorkspaceAggregator
from automated_security_helper.workspace.plan import ProjectPlan, WorkspacePlan
from tests.unit.models._support_notice_helpers import (
    AGREED_CPU_FACTS,
    COMPAT_RUNTIME,
    CPU_ID,
    OFFERED_EVERYWHERE,
    POLYFILL_ID,
    SANDBOX_ID,
    cpu_notice,
    cpu_notice_of_two_hosts,
    cpu_notices_of_two_installs,
    polyfill_notice,
    said_about,
    sandbox_notice,
)

pytestmark = pytest.mark.unit


def _written(tmp_path: Path, per_project, run: int = 1):
    """The unified file the writer makes for projects holding ``per_project``'s
    notices, as parsed JSON and as the results model reads it back."""
    plan = WorkspacePlan(
        workspace_file=(tmp_path / "platform.code-workspace").as_posix(),
        workspace_root=tmp_path.as_posix(),
        projects=[],
    )
    aggregator = WorkspaceAggregator(plan=plan, output_dir=tmp_path / f"out{run}")
    path = aggregator.write(
        exit_code=0, wall_clock_seconds=1.0, support_notices=per_project
    )
    text = path.read_text(encoding="utf-8")
    return json.loads(text), AshAggregatedResults.model_validate_json(text)


def _ids(document: dict) -> list[str]:
    return [notice["id"] for notice in document["metadata"]["support_notices"]]


def _a_workspace_of(tmp_path: Path, *keys: str) -> WorkspacePlan:
    return WorkspacePlan(
        workspace_file=(tmp_path / "platform.code-workspace").as_posix(),
        workspace_root=tmp_path.as_posix(),
        projects=[
            ProjectPlan(
                key=key,
                relative_path=key,
                path=(tmp_path / key).as_posix(),
                label=key,
                display_label=key,
                severity_threshold="MEDIUM",
            )
            for key in keys
        ],
    )


def _written_by_project(tmp_path: Path, plan: WorkspacePlan, added, run: int = 1):
    """The unified file the writer makes for projects added in the order given, each
    with its own notices (``added`` is ``(project key, notices)`` pairs), as parsed
    JSON and as the results model reads it back. The writer is given no list."""
    aggregator = WorkspaceAggregator(plan=plan, output_dir=tmp_path / f"out{run}")
    for key, notices in added:
        project = next(entry for entry in plan.projects if entry.key == key)
        outcome = WorkspaceProjectResult(
            project=key,
            relative_path=key,
            display_label=key,
            status=ProjectRunStatus.COMPLETED,
            output_path=f"projects/{key}",
        )
        aggregator.add(outcome, None, project, support_notices=notices)
    path = aggregator.write(exit_code=0, wall_clock_seconds=1.0)
    text = path.read_text(encoding="utf-8")
    return json.loads(text), AshAggregatedResults.model_validate_json(text)


class TestEveryProjectsNoticesAreRecorded:
    def test_a_later_projects_notice_reaches_the_root(self, tmp_path):
        document, model = _written(
            tmp_path, [[cpu_notice()], [sandbox_notice(), polyfill_notice()]]
        )

        assert _ids(document) == [CPU_ID, SANDBOX_ID, POLYFILL_ID]
        assert [notice.id for notice in model.metadata.support_notices] == [
            CPU_ID,
            SANDBOX_ID,
            POLYFILL_ID,
        ]

    def test_the_root_holds_each_notice_whole(self, tmp_path):
        document, model = _written(tmp_path, [[], [cpu_notice()]])

        assert document["metadata"]["support_notices"] == [
            cpu_notice().model_dump(mode="json")
        ]
        assert model.metadata.support_notices == [cpu_notice()]

    def test_a_notice_two_projects_met_differently_is_recorded_once_with_what_both_read(
        self, tmp_path
    ):
        near, far = cpu_notice_of_two_hosts()

        document, model = _written(tmp_path, [[near], [far, sandbox_notice()]])

        assert _ids(document) == [CPU_ID, SANDBOX_ID]
        # What the file says of the row is what both projects read and no more: the
        # flags and the level the two recorded differently are not in it.
        record = document["metadata"]["support_notices"][0]
        assert record.get("found") is None, record
        assert record["facts"] == AGREED_CPU_FACTS, record
        assert model.metadata.support_notices[0].found is None
        assert model.metadata.support_notices[0].facts == AGREED_CPU_FACTS

    def test_a_notice_two_projects_met_differently_is_named_in_the_log(
        self, tmp_path, capture
    ):
        near, far = cpu_notice_of_two_hosts()

        _written(tmp_path, [[near], [far]])

        said = said_about(capture, CPU_ID)
        assert len(said) == 1, said
        # No project was added to this aggregator, so they are named by their place in
        # the list, in workspace-file order.
        assert "project 1 and project 2" in said[0]
        assert "found" in said[0]
        assert "facts.cpu_level" in said[0]

    def test_a_path_only_some_projects_were_offered_is_left_out_of_the_record(
        self, tmp_path
    ):
        uv_tool, homebrew = cpu_notices_of_two_installs()

        document, model = _written(tmp_path, [[uv_tool], [homebrew]])

        # The compatibility runtime was offered to the first project's host and not to
        # the second's, so the root does not offer it. The two notices differ in their
        # paths and in nothing else, so the root's record is the second one whole: the
        # found text and the facts both projects recorded are kept, and the row is
        # recorded once.
        assert [path.id for path in homebrew.paths] == OFFERED_EVERYWHERE
        assert document["metadata"]["support_notices"] == [
            homebrew.model_dump(mode="json")
        ]
        assert model.metadata.support_notices == [homebrew]
        assert COMPAT_RUNTIME not in json.dumps(document["metadata"]["support_notices"])

    def test_a_path_only_some_projects_were_offered_is_named_in_the_log(
        self, tmp_path, capture
    ):
        uv_tool, homebrew = cpu_notices_of_two_installs()

        _written(tmp_path, [[uv_tool], [homebrew]])

        said = said_about(capture, CPU_ID)
        assert len(said) == 1, said
        assert "project 1 and project 2" in said[0]
        assert f"paths.{COMPAT_RUNTIME}" in said[0]

    def test_control_projects_that_met_a_notice_alike_record_it_whole(self, tmp_path):
        near, _ = cpu_notice_of_two_hosts()

        document, model = _written(tmp_path, [[near], [near.model_copy(deep=True)]])

        written = document["metadata"]["support_notices"]
        assert written == [near.model_dump(mode="json")]
        assert model.metadata.support_notices == [near]

    def test_control_projects_that_met_a_notice_alike_say_nothing_of_it(
        self, tmp_path, capture
    ):
        near, _ = cpu_notice_of_two_hosts()

        _written(tmp_path, [[near], [near.model_copy(deep=True)]])

        assert said_about(capture, CPU_ID) == []

    def test_the_order_is_the_workspace_file_order_of_the_projects(self, tmp_path):
        document, _ = _written(
            tmp_path, [[polyfill_notice()], [sandbox_notice()], [cpu_notice()]]
        )

        assert _ids(document) == [POLYFILL_ID, SANDBOX_ID, CPU_ID]

    def test_a_project_holding_none_beside_one_that_does_records_the_one(
        self, tmp_path
    ):
        document, _ = _written(tmp_path, [None, [], [cpu_notice()], None])

        assert _ids(document) == [CPU_ID]


class TestTheNoticesOfAProjectAreNamedByTheProject:
    """The pairing of a project with its notices is made in one call, ``add``, and is
    the project's key, so no second loop has to keep in step with the first and the
    order the projects were added in does not matter."""

    def test_the_notices_given_with_each_project_are_recorded_in_workspace_file_order(
        self, tmp_path
    ):
        plan = _a_workspace_of(tmp_path, "api", "web")

        # Added in the order the projects finished, which is not the file's order.
        document, model = _written_by_project(
            tmp_path,
            plan,
            [("web", [sandbox_notice(), polyfill_notice()]), ("api", [cpu_notice()])],
        )

        assert _ids(document) == [CPU_ID, SANDBOX_ID, POLYFILL_ID]
        assert [notice.id for notice in model.metadata.support_notices] == [
            CPU_ID,
            SANDBOX_ID,
            POLYFILL_ID,
        ]

    def test_projects_that_read_a_notice_differently_are_named_in_file_order(
        self, tmp_path, capture
    ):
        near, far = cpu_notice_of_two_hosts()
        plan = _a_workspace_of(tmp_path, "api", "web")

        # Added in the order the projects finished, which is not the file's order.
        _written_by_project(tmp_path, plan, [("web", [far]), ("api", [near])])

        said = said_about(capture, CPU_ID)
        assert len(said) == 1, said
        # The projects are named by their keys, in workspace-file order, and not by
        # their place in the list as a writer given no project would name them.
        assert "api and web" in said[0], said
        assert "project 1" not in said[0], said

    def test_a_project_that_recorded_none_does_not_shift_the_names_of_the_others(
        self, tmp_path, capture
    ):
        near, far = cpu_notice_of_two_hosts()
        plan = _a_workspace_of(tmp_path, "api", "mid", "web")

        _written_by_project(
            tmp_path, plan, [("web", [far]), ("api", None), ("mid", [near])]
        )

        said = said_about(capture, CPU_ID)
        assert len(said) == 1, said
        assert "mid and web" in said[0], said

    def test_a_project_left_out_of_the_run_leaves_no_gap_in_the_pairing(
        self, tmp_path, capture
    ):
        near, far = cpu_notice_of_two_hosts()
        plan = _a_workspace_of(tmp_path, "api", "mid", "web")

        # ``mid`` was never added (nothing ran for it): the other two keep their own.
        _written_by_project(tmp_path, plan, [("web", [far]), ("api", [near])])

        said = said_about(capture, CPU_ID)
        assert len(said) == 1, said
        assert "api and web" in said[0], said

    def test_a_list_given_to_write_takes_the_place_of_what_add_was_given(
        self, tmp_path
    ):
        plan = _a_workspace_of(tmp_path, "api")
        aggregator = WorkspaceAggregator(plan=plan, output_dir=tmp_path / "out")
        outcome = WorkspaceProjectResult(
            project="api",
            relative_path="api",
            display_label="api",
            status=ProjectRunStatus.COMPLETED,
            output_path="projects/api",
        )
        aggregator.add(outcome, None, plan.projects[0], support_notices=[cpu_notice()])

        path = aggregator.write(
            exit_code=0, wall_clock_seconds=1.0, support_notices=[[sandbox_notice()]]
        )

        document = json.loads(path.read_text(encoding="utf-8"))
        assert _ids(document) == [SANDBOX_ID]


class TestAWorkspaceOnASupportedConfigurationWritesNoKey:
    @pytest.mark.parametrize(
        "per_project",
        [
            pytest.param(None, id="no projects given"),
            pytest.param([], id="no project"),
            pytest.param([None, None], id="projects that recorded none"),
            pytest.param([[], []], id="projects that recorded an empty list"),
        ],
    )
    def test_the_key_is_absent_and_the_model_reads_none(self, tmp_path, per_project):
        document, model = _written(tmp_path, per_project)

        assert "support_notices" not in document["metadata"], sorted(
            document["metadata"]
        )
        assert model.metadata.support_notices is None
