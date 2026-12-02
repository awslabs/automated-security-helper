# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A project that failed after its scan returned still hands over its support notices.

Why this exists
---------------
A project's scan records the configurations it met that ASH supports only in part in
``metadata.support_notices``, and the workspace's unified results record every
project's notices, united by id. They reached the unified results through the
reduction of the project's results, which runs under the arms of
``_scan_one_project`` so that a raise from it is recorded. The cancel, config-refusal
and general arms built the failed outcome with the secret values the scan exposed and
left the notices out, so a project whose reduction raised after the scan returned lost
them. The project's own results file kept them, but the workspace's file is the one a
reader opens, and a notice that only that project met left it with no key at all, which
is exactly what a run on a fully supported configuration writes.

Each arm now reads the notices off the results the scan returned, as the finished
project does.

A project the deadline poll gave up on is recorded FAILED at once, and its worker, when
it comes back within the grace, brings back an outcome of its own: the late branch of the
reduction builds it when the project's commit was refused, and an arm builds it when the
scan or its reduction raised. The outcome the poll recorded is the one the workspace
results are written from, and the read-back that follows the pool took only the secret
values and whether the output was written from the worker's. The notices the worker's
scan recorded were in its outcome and went no further, so a project that overran its
budget after it met a notice left the workspace's file without it: the project's own
file, which the abandon discards, held the only copy. The late outcome and the read-back
now carry the notices too.

The controls are the finished project, a scan that raised before it returned any
results, a scan that recorded none, and a worker that has not come back, which have
nothing new to hand over.
"""

from __future__ import annotations

import json
from concurrent.futures import Future
from typing import Any, List

import pytest

from automated_security_helper.core.cancellation import CancelEvent, ScanCancelled
from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.models.asharp_model import SupportNotice
from automated_security_helper.models.workspace import ProjectRunStatus
from automated_security_helper.workspace import execution
from automated_security_helper.workspace.execution import execute_workspace
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    SANDBOX_ID,
    cpu_notice,
    sandbox_notice,
)
from tests.unit.workspace.test_execution import (
    PROJECT_TIMEOUT,
    FakeOrchestrator,
    _make_workspace,
    _sarif,
    _settings,
)

pytestmark = pytest.mark.unit


class _RecordingOrchestrator(FakeOrchestrator):
    """A scan that records ``notices`` in the metadata of the results it returns."""

    notices: List[SupportNotice] = []

    def execute_scan(self, phases=None):
        model = super().execute_scan(phases)
        model.metadata.support_notices = list(type(self).notices) or None
        return model


@pytest.fixture(autouse=True)
def _reset_fake():
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}
    _RecordingOrchestrator.notices = []
    yield
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}
    _RecordingOrchestrator.notices = []


def _a_reduction_that_raises(error: BaseException):
    def reduction(*args: Any, **kwargs: Any):
        raise error

    return reduction


def _scan_whose_reduction_raises(tmp_path, monkeypatch, error: BaseException):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    _RecordingOrchestrator.notices = [cpu_notice(), sandbox_notice()]
    monkeypatch.setattr(
        execution, "_reduce_project_scan", _a_reduction_that_raises(error)
    )
    return execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("the reduction broke"),
        ASHConfigValidationError("a config the reduction refused"),
        ScanCancelled("cancelled while reducing"),
    ],
    ids=["a raise", "a config refusal", "a cancel"],
)
def test_the_notices_the_scan_recorded_reach_the_outcome_of_a_failed_project(
    tmp_path, monkeypatch, error
):
    run = _scan_whose_reduction_raises(tmp_path, monkeypatch, error)

    # RED at the base: the arm built its outcome without them, so this was None.
    assert run.support_notices == [cpu_notice(), sandbox_notice()]
    assert run.output_written is True


def test_the_workspace_results_record_the_notices_of_a_project_that_failed(
    tmp_path, monkeypatch
):
    """The one project of this workspace is the only one that met the notices."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    _RecordingOrchestrator.notices = [cpu_notice(), sandbox_notice()]
    monkeypatch.setattr(
        execution,
        "_reduce_project_scan",
        _a_reduction_that_raises(RuntimeError("the reduction broke")),
    )

    result = execute_workspace(
        plan, _settings(tmp_path), orchestrator_factory=_RecordingOrchestrator.create
    )

    document = json.loads(result.results_path.read_text(encoding="utf-8"))
    recorded = document["metadata"].get("support_notices") or []
    assert [notice["id"] for notice in recorded] == [CPU_ID, SANDBOX_ID]


def _the_gate_of_an_abandoned_project():
    """The gate of a project the poll gave up on: its worker can no longer commit."""
    gate = execution._AbandonGate()
    assert gate.set() is True
    return gate


def test_a_scan_that_returned_after_its_abandon_hands_over_the_notices_it_recorded(
    tmp_path,
):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    _RecordingOrchestrator.notices = [cpu_notice(), sandbox_notice()]

    late = execution._scan_one_project(
        plan.projects[0],
        _settings(tmp_path),
        _RecordingOrchestrator.create,
        _the_gate_of_an_abandoned_project(),
    )

    # The late branch of the reduction built this outcome, not one of the arms.
    assert "abandoned at its project_timeout" in (late.outcome.error or "")
    # RED at the base: the late outcome carried the secret values and nothing else,
    # so this was None.
    assert late.support_notices == [cpu_notice(), sandbox_notice()]


def test_the_read_back_carries_the_notices_of_an_abandoned_worker(tmp_path):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    project = plan.projects[0]
    settings = _settings(tmp_path)
    recorded = execution._failed_outcome(project, settings, "timed out after 3.0s")
    late = execution._failed_outcome(
        project, settings, "abandoned at its project_timeout"
    )
    late.support_notices = [cpu_notice(), sandbox_notice()]
    late.output_written = True
    returned: Future = Future()
    returned.set_result(late)

    execution._read_back_abandoned_workers(
        {returned: project}, {project.key: recorded}, {returned: 0.0}
    )

    # RED at the base: only the secret values and whether the output was written
    # were read back, so this was None.
    assert recorded.support_notices == [cpu_notice(), sandbox_notice()]
    # What the poll recorded stands, and so does what the worker did write.
    assert recorded.outcome.error == "timed out after 3.0s"
    assert recorded.output_written is True


def test_the_workspace_results_record_the_notices_of_a_project_abandoned_at_its_timeout(
    tmp_path,
):
    """The one project of this workspace is the only one that met the notices, and its
    scan returns after the poll has given up on it.

    The scan waits on its own cancel event, which the abandon sets, so it returns right
    after the abandon, and the pool waits for it because the caller gave the event. No
    duration decides whether the scan came back inside the grace. The budget is the
    only duration here, and a scan that waits on the abandon overruns any budget.
    """
    _, plan = _make_workspace(tmp_path, ("stalled", "MEDIUM"))
    events = {"stalled": CancelEvent()}
    FakeOrchestrator.behaviour["stalled"] = {
        "block": events["stalled"],
        "sarif": _sarif(level="warning"),
    }
    _RecordingOrchestrator.notices = [cpu_notice(), sandbox_notice()]

    result = execute_workspace(
        plan,
        _settings(tmp_path, project_timeout=PROJECT_TIMEOUT),
        orchestrator_factory=_RecordingOrchestrator.create,
        cancel_events=events,
    )

    # The abandon happened, and its verdict stands.
    entry = result.payload.projects[0]
    assert entry.status is ProjectRunStatus.FAILED
    assert "timed out" in (entry.error or ""), entry.error
    document = json.loads(result.results_path.read_text(encoding="utf-8"))
    recorded = document["metadata"].get("support_notices") or []
    # RED at the base: the read-back dropped the notices, so the file had no key.
    assert [notice["id"] for notice in recorded] == [CPU_ID, SANDBOX_ID]


def test_control_a_project_that_finished_hands_over_its_notices(tmp_path):
    """Green on both sides: the success path already carried them."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    _RecordingOrchestrator.notices = [cpu_notice(), sandbox_notice()]

    run = execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )

    assert run.support_notices == [cpu_notice(), sandbox_notice()]


def test_control_a_scan_that_raised_before_it_returned_has_no_notices_to_hand_over(
    tmp_path,
):
    """Green on both sides: no results, no notices, and no error."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"raise": RuntimeError("the tool crashed")}
    _RecordingOrchestrator.notices = [cpu_notice()]

    run = execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )

    assert run.outcome.status is ProjectRunStatus.FAILED
    assert run.support_notices is None


def test_control_a_scan_that_recorded_none_hands_over_none_on_a_failed_path(
    tmp_path, monkeypatch
):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    monkeypatch.setattr(
        execution,
        "_reduce_project_scan",
        _a_reduction_that_raises(RuntimeError("the reduction broke")),
    )

    run = execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )

    assert run.outcome.status is ProjectRunStatus.FAILED
    assert run.support_notices is None


def test_control_an_abandoned_scan_that_recorded_none_hands_over_none(tmp_path):
    """Green on both sides: the late outcome and the read-back add nothing when the
    scan met no notice."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    project = plan.projects[0]
    settings = _settings(tmp_path)
    late = execution._scan_one_project(
        project,
        settings,
        _RecordingOrchestrator.create,
        _the_gate_of_an_abandoned_project(),
    )
    recorded = execution._failed_outcome(project, settings, "timed out after 3.0s")
    returned: Future = Future()
    returned.set_result(late)

    execution._read_back_abandoned_workers(
        {returned: project}, {project.key: recorded}, {returned: 0.0}
    )

    assert "abandoned at its project_timeout" in (late.outcome.error or "")
    assert late.support_notices is None
    assert recorded.support_notices is None


def test_control_a_worker_that_has_not_come_back_brings_no_notices(tmp_path):
    """Green on both sides: a scan still running when the pool is read has returned
    nothing, and the project's error says what the workspace lost."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    project = plan.projects[0]
    recorded = execution._failed_outcome(project, _settings(tmp_path), "timed out")
    still_running: Future = Future()

    execution._read_back_abandoned_workers(
        {still_running: project}, {project.key: recorded}, {still_running: 0.0}
    )

    assert recorded.support_notices is None
    assert "had not stopped" in (recorded.outcome.error or "")
