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
project does. The controls are the finished project and a scan that raised before it
returned any results, which have nothing new to hand over.
"""

from __future__ import annotations

import json
from typing import Any, List

import pytest

from automated_security_helper.core.cancellation import ScanCancelled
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
