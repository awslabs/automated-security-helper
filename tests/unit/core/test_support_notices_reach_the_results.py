"""The engine writes the run's support notices into the results' metadata.

Why this exists
---------------
A run that met a configuration ASH supports only in part says so in its results, so a
report rendered later, on another machine, still says what the scan ran on.
``metadata.support_notices`` is a declared field that is absent while the run met
nothing (``tests/unit/models/test_support_notices_are_a_declared_field.py``), and the
engine is what fills it, for a run that scans:

* before the first phase, as ``suppressions_ignored`` is written, so a run that stops
  at the scan phase, or whose scan phase fails, still records the rows raised at the
  start;
* again when the scan phase ends, or fails, so the rows raised where a decision was
  made are in the results the report phase writes;
* never for a row that keeps itself out of the results, and never for a run that does
  not scan: a report rendered from saved results keeps what those results recorded.

The scan phase is a stand-in that raises what a case asks for and returns the results
unchanged; no scanner runs.
"""

from __future__ import annotations

import importlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.execution_engine import ScanExecutionEngine
from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.models._support_notice_helpers import CPU_ID, cpu_notice

pytestmark = pytest.mark.unit

DECIDED = "host.test.decided"
EXPRESS = "host.express.unavailable"
PYTHON = "host.python.outside-requires"


def notices():
    return importlib.import_module("automated_security_helper.core.support_notices")


class Silent:
    """An emitter that drops what it is given: these cases read the results."""

    def stderr(self, text: str) -> None:
        pass

    def log(self, level: int, text: str) -> None:
        pass

    def log_file(self, level: int, text: str) -> None:
        pass


def evaluation(row_id: str, **overrides: str) -> sr.Evaluation:
    """The START row *row_id* as the register raises it on the reference host with
    *overrides* on it."""
    host = sr.settle(replace(sr.REFERENCE_FACTS, **overrides))
    return {
        item.row.id: item
        for item in sr.REGISTER.evaluate(host, "ash", notify=sr.Notify.START)
    }[row_id]


def cpu() -> sr.Evaluation:
    return evaluation(CPU_ID, cpu_level="compat-only")


def a_decision_row() -> sr.Evaluation:
    """A degraded row raised where a decision is made, which the shipped register
    declares for other scopes only."""
    row = sr.SupportRow(
        id=DECIDED,
        scope="ash",
        dimension="platform",
        match=sr.Match(),
        level=sr.SupportLevel.DEGRADED,
        behavior=sr.Behavior.CONTINUES,
        notify=sr.Notify.DECISION,
        reason="A planted configuration that loses a planted function.",
        cell="planted loss",
        lost="A planted configuration that loses a planted function.",
        paths=("ci-runner",),
        cli=False,
    )
    return sr.Evaluation(
        row=row,
        facts=sr.settle(sr.REFERENCE_FACTS),
        paths=(sr.REGISTER.path("ci-runner"),),
        polyfill=None,
        matched={},
    )


def raise_decision() -> None:
    """What a scanner or the scan phase does where it decides something."""
    notices().current_sink().raise_notices([a_decision_row()], raised="decision")


class ScanPhaseThatRunsNothing:
    """The scan phase, with a hook where a case raises what it wants raised."""

    on_execute = None

    def __init__(self, **kwargs):
        self._completed_scanners = []
        self._shard_assignment = None

    def execute(self, aggregated_results=None, **kwargs):
        if type(self).on_execute is not None:
            type(self).on_execute()
        return aggregated_results


class ReportPhaseThatRendersNothing:
    def __init__(self, **kwargs):
        pass

    def execute(self, aggregated_results=None, **kwargs):
        return aggregated_results


def an_engine(tmp_path: Path, monkeypatch, *, on_scan=None, model=None):
    phase = type("ScanPhase", (ScanPhaseThatRunsNothing,), {"on_execute": on_scan})
    monkeypatch.setattr(
        "automated_security_helper.core.execution_engine.ScanPhase", phase
    )
    monkeypatch.setattr(
        "automated_security_helper.core.execution_engine.ReportPhase",
        ReportPhaseThatRendersNothing,
    )
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    return ScanExecutionEngine(
        context=PluginContext(
            source_dir=source,
            output_dir=tmp_path / "out",
            config=get_default_config(),
        ),
        show_progress=False,
        show_summary=False,
        asharp_model=model,
    )


def run(tmp_path, monkeypatch, phases, *, start=(), found=None, on_scan=None):
    """The phases of a run, inside a run sink that was handed *start* before them."""
    engine = an_engine(tmp_path, monkeypatch, on_scan=on_scan)
    with notices().run_support_notices(emitter=Silent()) as sink:
        if start:
            sink.raise_notices(start, raised="start", found=found)
        results = engine.execute_phases(phases=phases)
    return results, sink


def recorded(results) -> list[str]:
    return [notice.id for notice in results.metadata.support_notices or []]


class TestARunThatScans:
    def test_a_run_that_stops_at_the_scan_phase_records_the_rows_raised_at_the_start(
        self, tmp_path, monkeypatch
    ):
        results, _ = run(tmp_path, monkeypatch, ["scan"], start=[cpu()])

        assert recorded(results) == [CPU_ID]
        (notice,) = results.metadata.support_notices
        assert notice.raised == "start"
        dumped = results.model_dump(mode="json")["metadata"]["support_notices"]
        assert [item["id"] for item in dumped] == [CPU_ID]

    def test_a_run_that_reports_too_carries_them_into_the_report_phase(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            ScanExecutionEngine,
            "_apply_final_suppressions",
            lambda self: None,
        )

        results, _ = run(tmp_path, monkeypatch, ["scan", "report"], start=[cpu()])

        assert recorded(results) == [CPU_ID]

    def test_the_rows_raised_during_the_scan_phase_are_in_the_results_after_it(
        self, tmp_path, monkeypatch
    ):
        results, _ = run(
            tmp_path, monkeypatch, ["scan"], start=[cpu()], on_scan=raise_decision
        )

        assert recorded(results) == [CPU_ID, DECIDED]
        assert [notice.raised for notice in results.metadata.support_notices] == [
            "start",
            "decision",
        ]

    def test_a_row_raised_only_during_the_scan_phase_is_recorded_too(
        self, tmp_path, monkeypatch
    ):
        results, _ = run(tmp_path, monkeypatch, ["scan"], on_scan=raise_decision)

        assert recorded(results) == [DECIDED]

    def test_a_row_that_keeps_itself_out_of_the_results_never_reaches_them(
        self, tmp_path, monkeypatch
    ):
        express = evaluation(EXPRESS, express_requested="yes", express_available="no")
        assert express.row.results is False

        results, sink = run(tmp_path, monkeypatch, ["scan"], start=[express, cpu()])

        assert recorded(results) == [CPU_ID]
        assert EXPRESS in sink.shown

    def test_a_scan_that_fails_leaves_what_was_raised_on_the_results(
        self, tmp_path, monkeypatch
    ):
        """The start rows are written before the phases and the decision rows as the
        scan phase ends, whether it returns or raises."""
        model = AshAggregatedResults()

        def decide_then_fail():
            raise_decision()
            raise RuntimeError("a scanner that took the run down")

        engine = an_engine(tmp_path, monkeypatch, on_scan=decide_then_fail, model=model)
        with notices().run_support_notices(emitter=Silent()) as sink:
            sink.raise_notices([cpu()], raised="start")
            with pytest.raises(RuntimeError):
                engine.execute_phases(phases=["scan"])

        assert recorded(model) == [CPU_ID, DECIDED]


class TestARunThatRaisedNothing:
    def test_it_writes_no_key(self, tmp_path, monkeypatch):
        """Control: a supported run's results stay what they were."""
        results, _ = run(tmp_path, monkeypatch, ["scan"])

        assert getattr(results.metadata, "support_notices", None) is None
        assert "support_notices" not in results.model_dump(mode="json")["metadata"]

    def test_a_run_with_no_sink_writes_no_key_either(self, tmp_path, monkeypatch):
        assert notices().current_sink() is None
        engine = an_engine(tmp_path, monkeypatch)

        results = engine.execute_phases(phases=["scan"])

        assert getattr(results.metadata, "support_notices", None) is None
        assert "support_notices" not in results.model_dump(mode="json")["metadata"]


class TestTheSavedFile:
    def test_the_notices_survive_the_saved_results_file(self, tmp_path, monkeypatch):
        results, _ = run(tmp_path, monkeypatch, ["scan"], start=[cpu()])
        saved = tmp_path / "saved"
        saved.mkdir()

        results.save_model(saved)

        text = (saved / "ash_aggregated_results.json").read_text(encoding="utf-8")
        on_disk = json.loads(text)["metadata"]["support_notices"]
        assert [item["id"] for item in on_disk] == [CPU_ID]
        assert recorded(AshAggregatedResults.from_json(text)) == [CPU_ID]

    def test_a_report_over_saved_results_keeps_what_they_recorded_and_adds_nothing(
        self, tmp_path, monkeypatch
    ):
        """The notices belong to the scan that ran. A report rendered on another
        machine, or later, does not read its own host into them: a row its sink holds
        is left out."""
        saved = AshAggregatedResults()
        saved.metadata.support_notices = [cpu_notice()]
        engine = an_engine(tmp_path, monkeypatch, model=saved)
        monkeypatch.setattr(engine, "_apply_final_suppressions", lambda: None)

        with notices().run_support_notices(emitter=Silent()) as sink:
            sink.raise_notices(
                [evaluation(PYTHON, python_in_range="no")], raised="start"
            )
            sink.raise_notices([a_decision_row()], raised="decision")
            assert [record.id for record in sink.records()] == [PYTHON, DECIDED]
            results = engine.execute_phases(phases=["report"])

        assert results.metadata.support_notices == [cpu_notice()]
        assert recorded(results) == [CPU_ID]

    def test_a_report_over_saved_results_with_no_notices_gets_none(
        self, tmp_path, monkeypatch
    ):
        saved = AshAggregatedResults()
        engine = an_engine(tmp_path, monkeypatch, model=saved)
        monkeypatch.setattr(engine, "_apply_final_suppressions", lambda: None)

        with notices().run_support_notices(emitter=Silent()) as sink:
            sink.raise_notices([cpu()], raised="start")
            results = engine.execute_phases(phases=["report"])

        assert getattr(results.metadata, "support_notices", None) is None


class TestANoticeTheResultsRefuse:
    def test_it_does_not_stop_the_run(self, tmp_path, monkeypatch):
        """A record the results model refuses (its text names a path on this machine)
        is not written, and the scan is never failed over its own notice."""
        results, sink = run(
            tmp_path,
            monkeypatch,
            ["scan"],
            start=[cpu()],
            found={CPU_ID: f"read {tmp_path / 'a-file'}"},
        )

        assert getattr(results.metadata, "support_notices", None) is None
        assert CPU_ID in sink.shown
