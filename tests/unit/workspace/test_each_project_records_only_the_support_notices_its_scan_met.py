# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Each project of a workspace records the support notices its own scan met.

Why this exists
---------------
The projects of a workspace run in one process, under one run sink for the support
notices (``core/support_notices.py``). A row raised where a decision is made (a scanner
that is skipped, a sandbox backend that falls back) belongs to the project that reached
the decision, and the text it found is what that project saw. A project's
``metadata.support_notices`` holds the rows raised at the start of the run, which are
the same for every project, and the rows its own engine raised. It once held every row
any project had raised so far: a project that met nothing showed a row it never
reached, and when two projects reached one row the second carried the first's ``found``
text, so the workspace results never said that the projects had read it differently.

This is the check ``workspace/execution.py`` asks for: run the same code twice in one
process with different input and assert that each run saw its own. Each project's scan
is a real engine whose scan phase raises what the project is made to meet. The cases
run with the projects one after the other and at once, and with and without a run sink
bound as the CLI binds it, because what a project records must not depend on how the
scan was started.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core import support_notices
from automated_security_helper.core.execution_engine import ScanExecutionEngine
from automated_security_helper.models.asharp_model import ScannerTargetStatusInfo
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.workspace.execution import execute_workspace
from tests.unit.core.test_support_notices_reach_the_results import (
    ReportPhaseThatRendersNothing,
    a_decision_row,
    cpu,
)
from tests.unit.models._support_notice_helpers import CPU_ID, said_about
from tests.unit.workspace.test_execution import _make_workspace, _sarif, _settings
from tests.utils.planted_child_host import Recorder

pytestmark = pytest.mark.unit

MET_BY_API = "host.test.met-by-api"
MET_BY_WEB = "host.test.met-by-web"
MET_BY_BOTH = "host.test.met-by-both"

#: What each project's scan phase raises: the row id, and the text it found if any.
Meeting = List[Tuple[str, Optional[str]]]


class ScanPhaseOfAProject:
    """The scan phase of a project's engine: it raises what its project is made to meet,
    then, when the cases ask, waits for the other project to have raised its own."""

    meets: Dict[str, Meeting] = {}
    meeting: Optional[threading.Barrier] = None

    def __init__(self, **kwargs: Any) -> None:
        self._completed_scanners: List[Any] = []
        self._shard_assignment = None
        self._project = Path(kwargs["plugin_context"].source_dir).name

    def execute(self, aggregated_results=None, **kwargs):
        # The sink a decision site's ``raise_row`` writes to: the run's when one is
        # bound, else a throwaway one that prints and keeps nothing.
        sink = support_notices._the_sink(None)
        for row_id, found in type(self).meets.get(self._project, []):
            sink.raise_notices(
                [a_decision_row(row_id)],
                raised="decision",
                found={row_id: found} if found else None,
            )
        if type(self).meeting is not None:
            type(self).meeting.wait(30)
        return aggregated_results


class ProjectOrchestrator:
    """The runner of one project: a real engine over the scan phase above, with the
    notices it recorded kept by project, as the project's results hold them."""

    recorded: Dict[str, List[Any]] = {}

    def __init__(self, **kwargs: Any) -> None:
        self._source = Path(kwargs["source_dir"])
        self._output = Path(kwargs["output_dir"])

    @classmethod
    def create(cls, **kwargs: Any) -> "ProjectOrchestrator":
        return cls(**kwargs)

    def execute_scan(self, phases=None):
        engine = ScanExecutionEngine(
            context=PluginContext(
                source_dir=self._source,
                output_dir=self._output,
                config=get_default_config(),
            ),
            show_progress=False,
            show_summary=False,
        )
        results = engine.execute_phases(phases=["scan"])
        # What a scan that ran leaves, so the workspace takes the project's own results
        # for a finished scan and reads the notices they hold.
        results.sarif = SarifReport.model_validate(_sarif(count=0))
        results.scanner_results["bandit"] = ScannerTargetStatusInfo(
            status="PASSED", excluded=False, dependencies_satisfied=True
        )
        type(self).recorded[self._source.name] = list(
            results.metadata.support_notices or []
        )
        return results


@pytest.fixture
def projects(monkeypatch):
    monkeypatch.setattr(
        "automated_security_helper.core.execution_engine.ScanPhase",
        ScanPhaseOfAProject,
    )
    monkeypatch.setattr(
        "automated_security_helper.core.execution_engine.ReportPhase",
        ReportPhaseThatRendersNothing,
    )
    ScanPhaseOfAProject.meets = {}
    ScanPhaseOfAProject.meeting = None
    ProjectOrchestrator.recorded = {}
    yield ScanPhaseOfAProject
    ScanPhaseOfAProject.meets = {}
    ScanPhaseOfAProject.meeting = None
    ProjectOrchestrator.recorded = {}


def run_workspace(tmp_path, *, parallel: int = 1, bound: bool = True, start=()):
    """The workspace of the projects ``api`` and ``web``, scanned as the CLI scans one:
    inside the run's sink with *start* raised in it, or with no sink bound."""
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"), ("web", "MEDIUM"))
    settings = _settings(tmp_path, max_parallel_projects=parallel)
    if not bound:
        assert support_notices.current_sink() is None
        return execute_workspace(
            plan, settings, orchestrator_factory=ProjectOrchestrator.create
        )
    with support_notices.run_support_notices(emitter=Recorder()) as sink:
        if start:
            sink.raise_notices(start, raised="start")
        return execute_workspace(
            plan, settings, orchestrator_factory=ProjectOrchestrator.create
        )


def ids_of(project: str) -> List[str]:
    return [notice.id for notice in ProjectOrchestrator.recorded[project]]


def root_ids(result) -> List[str]:
    document = json.loads(result.results_path.read_text("utf-8"))
    return [notice["id"] for notice in document["metadata"]["support_notices"]]


class TestEachProjectRecordsTheRowsItsScanRaised:
    def test_a_project_does_not_record_a_row_only_another_project_reached(
        self, tmp_path, projects
    ):
        projects.meets = {"api": [(MET_BY_API, None)], "web": [(MET_BY_WEB, None)]}

        result = run_workspace(tmp_path, parallel=1)

        assert ids_of("api") == [MET_BY_API]
        assert ids_of("web") == [MET_BY_WEB]
        assert root_ids(result) == [MET_BY_API, MET_BY_WEB]

    def test_the_projects_that_run_at_once_each_record_their_own(
        self, tmp_path, projects
    ):
        """Both rows are raised before either project's engine writes its results, so
        the answer cannot depend on which project finished first."""
        projects.meets = {"api": [(MET_BY_API, None)], "web": [(MET_BY_WEB, None)]}
        projects.meeting = threading.Barrier(2)

        result = run_workspace(tmp_path, parallel=2)

        assert ids_of("api") == [MET_BY_API]
        assert ids_of("web") == [MET_BY_WEB]
        assert root_ids(result) == [MET_BY_API, MET_BY_WEB]

    def test_a_project_that_met_nothing_records_nothing(self, tmp_path, projects):
        projects.meets = {"api": [(MET_BY_API, None)]}

        result = run_workspace(tmp_path, parallel=1)

        assert ids_of("api") == [MET_BY_API]
        assert ids_of("web") == []
        assert root_ids(result) == [MET_BY_API]

    def test_the_rows_raised_at_the_start_are_every_projects(self, tmp_path, projects):
        projects.meets = {"api": [(MET_BY_API, None)]}

        run_workspace(tmp_path, parallel=1, start=[cpu()])

        assert ids_of("api") == [CPU_ID, MET_BY_API]
        assert ids_of("web") == [CPU_ID]


class TestTwoProjectsThatReachedOneRow:
    def test_each_records_the_text_it_found(self, tmp_path, projects, capture):
        projects.meets = {
            "api": [(MET_BY_BOTH, "api found the first thing.")],
            "web": [(MET_BY_BOTH, "web found the second thing.")],
        }

        result = run_workspace(tmp_path, parallel=1)

        assert [notice.found for notice in ProjectOrchestrator.recorded["api"]] == [
            "api found the first thing."
        ]
        assert [notice.found for notice in ProjectOrchestrator.recorded["web"]] == [
            "web found the second thing."
        ]
        # They read it differently, so the workspace results say so and keep no text.
        said = said_about(capture, MET_BY_BOTH)
        assert len(said) == 1, said
        assert "api and web" in said[0]
        document = json.loads(result.results_path.read_text("utf-8"))
        (record,) = document["metadata"]["support_notices"]
        assert record["id"] == MET_BY_BOTH
        assert record.get("found") is None, record

    def test_control_two_that_found_the_same_text_say_nothing(
        self, tmp_path, projects, capture
    ):
        projects.meets = {
            "api": [(MET_BY_BOTH, "both found this.")],
            "web": [(MET_BY_BOTH, "both found this.")],
        }

        result = run_workspace(tmp_path, parallel=1)

        assert said_about(capture, MET_BY_BOTH) == []
        document = json.loads(result.results_path.read_text("utf-8"))
        (record,) = document["metadata"]["support_notices"]
        assert record["found"] == "both found this."


class TestWhatAProjectRecordsDoesNotDependOnHowTheScanStarted:
    @pytest.mark.parametrize(
        "bound", [True, False], ids=["run sink bound", "no sink bound"]
    )
    def test_each_project_records_the_row_it_reached(self, tmp_path, projects, bound):
        projects.meets = {"api": [(MET_BY_API, None)], "web": [(MET_BY_WEB, None)]}

        result = run_workspace(tmp_path, parallel=1, bound=bound)

        assert ids_of("api") == [MET_BY_API]
        assert ids_of("web") == [MET_BY_WEB]
        assert root_ids(result) == [MET_BY_API, MET_BY_WEB]
