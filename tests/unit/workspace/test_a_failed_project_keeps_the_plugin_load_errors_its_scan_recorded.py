# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A project that did not finish still hands over the plugin load errors its scan recorded.

Why this exists
---------------
A project's scan records the plugin modules it could not import in
``metadata.plugin_load_errors``, and the workspace's unified results record every
project's, combined (``plugins.loader.combined_plugin_load_errors``). The completeness
gate reads a module the file does not list as one that loaded, so an error that never
reached the workspace's file reads as a plugin that ran.

The reduction of a project that finished carries the errors. Every outcome built for a
project that did not finish left them out: the cancel, config-refusal and general arms
of ``_scan_one_project``, which build a failed outcome after the scan returned; the late
branch of the reduction, which builds the outcome of a scan that returned after the
deadline poll had abandoned it; and the read-back of an abandoned worker, which takes
the late outcome's fields onto the outcome the poll recorded at the abandon. A project
whose reduction raised, or whose scan overran its budget, left the workspace's file
without the error, and the project's own file, where the scan saved it, is not the one a
reader of the workspace opens.

Each case below reads the outcome one of those builds. The controls are the project that
finished, a scan that recorded none, a scan that raised before it returned any results,
and a worker that has not come back, which have nothing to hand over.
"""

from __future__ import annotations

import json
from concurrent.futures import Future
from typing import Any, Dict

import pytest

from automated_security_helper.core.cancellation import CancelEvent, ScanCancelled
from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.models.workspace import ProjectRunStatus
from automated_security_helper.workspace import execution
from automated_security_helper.workspace.execution import execute_workspace
from tests.unit.workspace.test_execution import (
    PROJECT_TIMEOUT,
    FakeOrchestrator,
    _make_workspace,
    _sarif,
    _settings,
)

pytestmark = pytest.mark.unit

#: The modules a scan could not import, as ``metadata.plugin_load_errors`` holds them.
LOAD_ERRORS = {
    "vendor_plugins.checker": "ModuleNotFoundError: No module named 'vendor_sdk'",
    "vendor_plugins.renderer": "ImportError: cannot import name 'render'",
}


class _RecordingOrchestrator(FakeOrchestrator):
    """A scan that records ``load_errors`` in the metadata of the results it returns."""

    load_errors: Dict[str, str] = {}

    def execute_scan(self, phases=None):
        model = super().execute_scan(phases)
        model.metadata.plugin_load_errors = dict(type(self).load_errors)
        return model


@pytest.fixture(autouse=True)
def _reset_fake():
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}
    _RecordingOrchestrator.load_errors = dict(LOAD_ERRORS)
    yield
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}
    _RecordingOrchestrator.load_errors = {}


def _a_reduction_that_raises(error: BaseException):
    def reduction(*args: Any, **kwargs: Any):
        raise error

    return reduction


def _the_gate_of_an_abandoned_project():
    """The gate of a project the poll gave up on: its worker can no longer commit."""
    gate = execution._AbandonGate()
    assert gate.set() is True
    return gate


def _scan_whose_reduction_raises(tmp_path, monkeypatch, error: BaseException):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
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
def test_the_plugin_load_errors_the_scan_recorded_reach_the_outcome_of_a_failed_project(
    tmp_path, monkeypatch, error
):
    run = _scan_whose_reduction_raises(tmp_path, monkeypatch, error)

    # RED at the base: each arm built its outcome without them, so this was empty.
    assert run.plugin_load_errors == LOAD_ERRORS
    assert run.output_written is True


def test_a_scan_that_returned_after_its_abandon_hands_over_its_plugin_load_errors(
    tmp_path,
):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}

    late = execution._scan_one_project(
        plan.projects[0],
        _settings(tmp_path),
        _RecordingOrchestrator.create,
        _the_gate_of_an_abandoned_project(),
    )

    # The late branch of the reduction built this outcome, not one of the arms.
    assert "abandoned at its project_timeout" in (late.outcome.error or "")
    # RED at the base: the late outcome carried the secret values and nothing else,
    # so this was empty.
    assert late.plugin_load_errors == LOAD_ERRORS


def test_the_read_back_carries_the_plugin_load_errors_of_an_abandoned_worker(tmp_path):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    project = plan.projects[0]
    settings = _settings(tmp_path)
    recorded = execution._failed_outcome(project, settings, "timed out after 3.0s")
    late = execution._failed_outcome(
        project, settings, "abandoned at its project_timeout"
    )
    late.plugin_load_errors = dict(LOAD_ERRORS)
    late.output_written = True
    returned: Future = Future()
    returned.set_result(late)

    execution._read_back_abandoned_workers(
        {returned: project}, {project.key: recorded}, {returned: 0.0}
    )

    # RED at the base: only the secret values and whether the output was written
    # were read back, so this was empty.
    assert recorded.plugin_load_errors == LOAD_ERRORS
    # What the poll recorded stands, and so does what the worker did write.
    assert recorded.outcome.error == "timed out after 3.0s"
    assert recorded.output_written is True


def test_the_read_back_hands_the_recorded_outcome_a_copy_of_the_errors(tmp_path):
    """The recorded outcome and the worker's do not share one map: a later change to
    one is not a change to the other."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    project = plan.projects[0]
    settings = _settings(tmp_path)
    recorded = execution._failed_outcome(project, settings, "timed out after 3.0s")
    late = execution._failed_outcome(
        project, settings, "abandoned at its project_timeout"
    )
    late.plugin_load_errors = dict(LOAD_ERRORS)
    returned: Future = Future()
    returned.set_result(late)

    execution._read_back_abandoned_workers(
        {returned: project}, {project.key: recorded}, {returned: 0.0}
    )

    assert recorded.plugin_load_errors == LOAD_ERRORS
    assert recorded.plugin_load_errors is not late.plugin_load_errors


def test_the_workspace_results_record_the_plugin_load_errors_of_a_project_that_failed(
    tmp_path, monkeypatch
):
    """The one project of this workspace is the only one whose scan could not import
    the modules, and its reduction raised."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}
    monkeypatch.setattr(
        execution,
        "_reduce_project_scan",
        _a_reduction_that_raises(RuntimeError("the reduction broke")),
    )

    result = execute_workspace(
        plan, _settings(tmp_path), orchestrator_factory=_RecordingOrchestrator.create
    )

    document = json.loads(result.results_path.read_text(encoding="utf-8"))
    # RED at the base: the failed project's outcome held none, so the key was absent.
    assert document["metadata"].get("plugin_load_errors") == LOAD_ERRORS


def test_the_workspace_results_record_the_plugin_load_errors_of_an_abandoned_project(
    tmp_path,
):
    """The one project of this workspace is the only one whose scan could not import
    the modules, and its scan returns after the poll has given up on it.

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
    # RED at the base: the read-back dropped the errors, so the key was absent.
    assert document["metadata"].get("plugin_load_errors") == LOAD_ERRORS


def test_control_a_project_that_finished_hands_over_its_plugin_load_errors(tmp_path):
    """Green on both sides: the success path already carried them."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"sarif": _sarif(level="warning")}

    run = execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )

    assert run.outcome.status is ProjectRunStatus.COMPLETED
    assert run.plugin_load_errors == LOAD_ERRORS


def test_control_a_scan_that_raised_before_it_returned_has_no_errors_to_hand_over(
    tmp_path,
):
    """Green on both sides: no results, no errors, and no error raised for it."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {"raise": RuntimeError("the tool crashed")}

    run = execution._scan_one_project(
        plan.projects[0], _settings(tmp_path), _RecordingOrchestrator.create
    )

    assert run.outcome.status is ProjectRunStatus.FAILED
    assert run.plugin_load_errors == {}


def test_control_a_scan_that_recorded_none_hands_over_none_on_a_failed_path(
    tmp_path, monkeypatch
):
    """Green on both sides: the arms add nothing the scan did not record."""
    _RecordingOrchestrator.load_errors = {}

    run = _scan_whose_reduction_raises(
        tmp_path, monkeypatch, RuntimeError("the reduction broke")
    )

    assert run.outcome.status is ProjectRunStatus.FAILED
    assert run.plugin_load_errors == {}


def test_control_an_abandoned_scan_that_recorded_none_hands_over_none(tmp_path):
    """Green on both sides: the late outcome and the read-back add nothing when the
    scan could import every module."""
    _RecordingOrchestrator.load_errors = {}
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
    assert late.plugin_load_errors == {}
    assert recorded.plugin_load_errors == {}


def test_control_a_worker_that_has_not_come_back_brings_no_errors(tmp_path):
    """Green on both sides: a scan still running when the pool is read has returned
    nothing, and the project's error says what the workspace lost."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    project = plan.projects[0]
    recorded = execution._failed_outcome(project, _settings(tmp_path), "timed out")
    still_running: Future = Future()

    execution._read_back_abandoned_workers(
        {still_running: project}, {project.key: recorded}, {still_running: 0.0}
    )

    assert recorded.plugin_load_errors == {}
    assert "had not stopped" in (recorded.outcome.error or "")
