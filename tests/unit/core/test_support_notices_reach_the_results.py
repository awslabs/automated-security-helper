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
from tests.utils.planted_child_host import Recorder

pytestmark = pytest.mark.unit

DECIDED = "host.test.decided"
EXPRESS = "host.express.unavailable"
PYTHON = "host.python.outside-requires"
CONTAINER_SANDBOX = "host.sandbox.not-applied-in-container"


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


class Counting(Silent):
    """An emitter that counts the log records it is given. The planted decision row is
    degraded without ``cli``, so a print of it is one log record."""

    def __init__(self) -> None:
        self.logged = 0

    def log(self, level: int, text: str) -> None:
        self.logged += 1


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


def a_decision_row(row_id: str = DECIDED) -> sr.Evaluation:
    """A degraded row raised where a decision is made, which the shipped register
    declares for other scopes only."""
    row = sr.SupportRow(
        id=row_id,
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


def a_notice_the_results_refuse(row_id: str) -> sr.Evaluation:
    """A decision row whose matched facts name a path on this machine, which the
    results model refuses whatever text the row found."""
    decided = a_decision_row(row_id)
    return sr.Evaluation(
        row=decided.row,
        facts=decided.facts,
        paths=decided.paths,
        polyfill=None,
        matched={"arch": "/Users/planted-user/arch"},
    )


def raise_decision() -> None:
    """What a scanner or the scan phase does where it decides something."""
    notices().current_sink().raise_notices([a_decision_row()], raised="decision")


def raise_a_row_by_facts() -> None:
    """What a decision site does with no sink in hand: raise the register's row for
    the facts it found, through the module, as ``raise_row`` is meant to be called."""
    notices().raise_row(
        CONTAINER_SANDBOX,
        sr.settle(
            replace(sr.REFERENCE_FACTS, run_mode="container", sandbox_mode="named")
        ),
        raised="decision",
    )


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
    with notices().run_support_notices(emitter=Recorder()) as sink:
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
        with notices().run_support_notices(emitter=Recorder()) as sink:
            sink.raise_notices([cpu()], raised="start")
            with pytest.raises(RuntimeError):
                engine.execute_phases(phases=["scan"])

        assert recorded(model) == [CPU_ID, DECIDED]


class TestEachEngineRecordsTheRowsItRaised:
    """The engines of one process share the run's sink, and each records its own."""

    def test_an_engine_does_not_record_a_row_another_engine_raised(
        self, tmp_path, monkeypatch
    ):
        (tmp_path / "one").mkdir()
        (tmp_path / "two").mkdir()

        def meeting(row_id: str):
            return lambda: (
                notices()
                .current_sink()
                .raise_notices([a_decision_row(row_id)], raised="decision")
            )

        with notices().run_support_notices(emitter=Silent()) as sink:
            sink.raise_notices([cpu()], raised="start")
            first = an_engine(
                tmp_path / "one", monkeypatch, on_scan=meeting("host.test.met-by-one")
            ).execute_phases(phases=["scan"])
            second = an_engine(
                tmp_path / "two", monkeypatch, on_scan=meeting("host.test.met-by-two")
            ).execute_phases(phases=["scan"])

        assert recorded(first) == [CPU_ID, "host.test.met-by-one"]
        assert recorded(second) == [CPU_ID, "host.test.met-by-two"]

    def test_two_engines_that_raise_one_row_each_record_what_they_found(
        self, tmp_path, monkeypatch
    ):
        (tmp_path / "one").mkdir()
        (tmp_path / "two").mkdir()

        def raising(text: str):
            return lambda: (
                notices()
                .current_sink()
                .raise_notices(
                    [a_decision_row()], raised="decision", found={DECIDED: text}
                )
            )

        with notices().run_support_notices(emitter=Silent()):
            first = an_engine(
                tmp_path / "one", monkeypatch, on_scan=raising("one found this.")
            ).execute_phases(phases=["scan"])
            second = an_engine(
                tmp_path / "two", monkeypatch, on_scan=raising("two found that.")
            ).execute_phases(phases=["scan"])

        assert [notice.found for notice in first.metadata.support_notices] == [
            "one found this."
        ]
        assert [notice.found for notice in second.metadata.support_notices] == [
            "two found that."
        ]

    def test_a_row_still_prints_once_for_the_run_however_many_engines_raise_it(
        self, tmp_path, monkeypatch
    ):
        (tmp_path / "one").mkdir()
        (tmp_path / "two").mkdir()
        printed = Counting()
        with notices().run_support_notices(emitter=printed) as sink:
            for name in ("one", "two"):
                an_engine(
                    tmp_path / name,
                    monkeypatch,
                    on_scan=lambda: (
                        notices()
                        .current_sink()
                        .raise_notices([a_decision_row()], raised="decision")
                    ),
                ).execute_phases(phases=["scan"])

        assert printed.logged == 1
        assert DECIDED in sink.shown

    def test_an_unsupported_row_an_engine_raised_counts_for_the_end_of_the_run(
        self, tmp_path, monkeypatch
    ):
        with notices().run_support_notices(emitter=Silent()) as sink:
            assert sink.unsupported_raised is False
            an_engine(
                tmp_path,
                monkeypatch,
                on_scan=lambda: (
                    notices().current_sink().raise_notices([cpu()], raised="decision")
                ),
            ).execute_phases(phases=["scan"])

        assert sink.unsupported_raised is True

    def test_the_run_sink_is_the_one_bound_again_when_the_engine_ends(
        self, tmp_path, monkeypatch
    ):
        with notices().run_support_notices(emitter=Silent()) as sink:
            an_engine(tmp_path, monkeypatch).execute_phases(phases=["scan"])
            assert notices().current_sink() is sink

        assert notices().current_sink() is None


class TestARunStartedWithOrWithoutTheRunsSink:
    """What a scan records does not depend on how it was started."""

    @pytest.mark.parametrize(
        "bound", [True, False], ids=["run sink bound", "no sink bound"]
    )
    def test_the_results_hold_the_rows_the_scan_raised(
        self, tmp_path, monkeypatch, bound
    ):
        engine = an_engine(tmp_path, monkeypatch, on_scan=raise_a_row_by_facts)

        if bound:
            with notices().run_support_notices(emitter=Silent()):
                results = engine.execute_phases(phases=["scan"])
        else:
            assert notices().current_sink() is None
            results = engine.execute_phases(phases=["scan"])

        assert recorded(results) == [CONTAINER_SANDBOX]
        assert notices().current_sink() is None

    def test_with_no_sink_bound_a_row_raised_at_two_sites_prints_once(
        self, tmp_path, monkeypatch, capsys
    ):
        def raised_twice():
            raise_a_row_by_facts()
            raise_a_row_by_facts()

        engine = an_engine(tmp_path, monkeypatch, on_scan=raised_twice)
        assert notices().current_sink() is None

        results = engine.execute_phases(phases=["scan"])

        said = " ".join(capsys.readouterr().err.split())
        assert said.count("degraded configuration:") == 1, said
        assert recorded(results) == [CONTAINER_SANDBOX]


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

        with notices().run_support_notices(emitter=Recorder()) as sink:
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

        with notices().run_support_notices(emitter=Recorder()) as sink:
            sink.raise_notices([cpu()], raised="start")
            results = engine.execute_phases(phases=["report"])

        assert getattr(results.metadata, "support_notices", None) is None


class TestANoticeTheResultsRefuse:
    def test_it_does_not_stop_the_run_and_costs_only_the_text(
        self, tmp_path, monkeypatch
    ):
        """A found text the results model refuses (it names a path on this machine) is
        left out of the record, which is written without it, and the scan is never
        failed over its own notice."""
        results, sink = run(
            tmp_path,
            monkeypatch,
            ["scan"],
            start=[cpu()],
            found={CPU_ID: f"read {tmp_path / 'a-file'}"},
        )

        (notice,) = results.metadata.support_notices
        assert notice.id == CPU_ID
        assert notice.found is None
        assert CPU_ID in sink.shown

    def test_one_refused_notice_leaves_the_others_of_the_run_in_the_results(
        self, tmp_path, monkeypatch
    ):
        """The model refuses this notice whatever text it found, so it is left out, and
        the rows raised before and after it are in the results."""

        def raised_in_the_scan():
            notices().current_sink().raise_notices(
                [a_notice_the_results_refuse("host.test.unrecordable")],
                raised="decision",
            )
            raise_decision()

        results, _ = run(
            tmp_path,
            monkeypatch,
            ["scan"],
            start=[cpu()],
            on_scan=raised_in_the_scan,
        )

        assert recorded(results) == [CPU_ID, DECIDED]
