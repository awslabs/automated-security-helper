# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A cancel that escapes the results write after the history record discards it.

Why these tests exist
---------------------
``_write_results_file`` reads the cancel once more after the file is written and
appends the run's history record only when that read passes. A cancel that lands
after the record is appended and before ``execute_scan`` returns (an interrupt in
the write step's tail, or a check added after the record later) left the record
in ``history/`` with no caller able to remove it: the caller's ``results`` name
is never bound when ``execute_scan`` raises, so ``ash results trend`` showed the
taken-back run as a completed one. ``execute_scan``'s arm around the write now
discards what ``_record_history`` recorded before it re-raises.

The engine is a stub and the cancel is injected right after the real write step
ran, standing for an exception raised in that window.

Two more tests raise the cancel inside the write step, once the record is on
disk. When it has records to remove, the history prune that follows the
record's write lists git's index, and that listing reads the cancel before it
starts git. One test raises the cancel from the prune itself; the other sets it
while the prune lists the index, in a cancelled scope with the output directory
inside a git repository, so the take-back has to list the index again with the
cancel set.

Each test states the assertion that fails at the base.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from unittest.mock import MagicMock

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core import orchestrator as orchestrator_module
from automated_security_helper.core.cancellation import (
    CancelEvent,
    ScanCancelled,
    cancel_scope,
    raise_if_cancelled,
)
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from automated_security_helper.core.previous_results import HELD_DIR_NAME
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.utils import scan_history, scan_output_dirs

pytestmark = pytest.mark.unit

RESULTS_NAME = "ash_aggregated_results.json"


def _orchestrator_recording_history(
    tmp_path,
    monkeypatch,
    *,
    output_dir: Path | None = None,
    history: dict | None = None,
) -> ASHScanOrchestrator:
    """The orchestrator the tests below run, over a stub engine.

    The history is on, and the previous results are set aside. ``output_dir``
    replaces the default output directory and ``history`` the
    ``global_settings.history`` section (``{"enabled": True}``).
    """
    source = tmp_path / "proj"
    source.mkdir()
    output = tmp_path / "out" if output_dir is None else output_dir
    output.mkdir()
    (output / RESULTS_NAME).write_text("previous results", encoding="utf-8")
    orchestrator = ASHScanOrchestrator(
        source_dir=source, output_dir=output, keep_previous_results=True
    )
    section = {"enabled": True} if history is None else history
    orchestrator.config = AshConfig.model_validate(
        {"global_settings": {"history": section}}
    )
    engine = MagicMock()
    engine.execute_phases.return_value = AshAggregatedResults()
    orchestrator.execution_engine = engine
    monkeypatch.setattr(orchestrator_module, "scan_set", lambda **_kw: [])
    orchestrator._set_previous_results_aside()
    assert (output / HELD_DIR_NAME / RESULTS_NAME).is_file()
    return orchestrator


def _cancel_right_after_the_write_step(monkeypatch) -> None:
    """Raise the cancel once the real write step, record included, has run."""
    real = ASHScanOrchestrator._write_results_file

    def write(self, phases, results):
        real(self, phases, results)
        raise ScanCancelled("cancelled after the record, for the test")

    monkeypatch.setattr(ASHScanOrchestrator, "_write_results_file", write)


def _record_names(output: Path) -> list[str]:
    history = output / "history"
    if not history.is_dir():
        return []
    return sorted(p.name for p in history.iterdir())


def test_a_cancel_after_the_record_discards_it(tmp_path, monkeypatch) -> None:
    orchestrator = _orchestrator_recording_history(tmp_path, monkeypatch)
    output = Path(orchestrator.output_dir)
    _cancel_right_after_the_write_step(monkeypatch)

    with pytest.raises(ScanCancelled):
        orchestrator.execute_scan(phases=["scan"])

    # Red at the base: the record of the taken-back run stayed in history/,
    # so ``ash results trend`` showed the cancelled run as a completed one.
    assert _record_names(output) == []
    # The previous results were put back, as for any cancel at the write.
    assert (output / RESULTS_NAME).read_text(encoding="utf-8") == "previous results"
    assert not (output / HELD_DIR_NAME).exists()


def test_a_cancel_raised_by_the_history_prune_discards_the_record(
    tmp_path, monkeypatch
) -> None:
    orchestrator = _orchestrator_recording_history(tmp_path, monkeypatch)
    output = Path(orchestrator.output_dir)

    def cancelled_in_the_prune(*_args, **_kwargs):
        raise ScanCancelled("cancelled while the history was pruned, for the test")

    # write_run_record calls prune_history by this module-level name once the
    # record is on disk.
    monkeypatch.setattr(scan_history, "prune_history", cancelled_in_the_prune)

    with pytest.raises(ScanCancelled):
        orchestrator.execute_scan(phases=["scan"])

    # Red at the base: the record stayed in history/. Its id was kept only after
    # the write returned, and a cancel raised by the prune leaves the write with
    # the record on disk and no path to return.
    assert _record_names(output) == []
    # The previous results were put back, as for any cancel at the write.
    assert (output / RESULTS_NAME).read_text(encoding="utf-8") == "previous results"
    assert not (output / HELD_DIR_NAME).exists()


def test_a_cancel_in_the_prunes_listing_in_a_repository_discards_the_record(
    tmp_path, monkeypatch
) -> None:
    cancel_event = CancelEvent()

    # Git's index listing, answering that nothing is tracked and starting no
    # process. ``spawn_run`` reads the cancel before it starts git, so a listing
    # made under a cancel raises it.
    def listing(root, relative, *, values=()):
        if PurePosixPath(relative).name == "history" and not cancel_event.is_set():
            # The cancel lands while git lists the history for the prune.
            cancel_event.set()
        raise_if_cancelled()
        return [], None, False

    # Installed first: the output directory below is in a repository, and no
    # step may start git.
    monkeypatch.setattr(scan_output_dirs, "_index_listing", listing)
    # A stand-in checkout: any ``.git`` entry marks a repository root. The source
    # stays outside it.
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    orchestrator = _orchestrator_recording_history(
        tmp_path,
        monkeypatch,
        output_dir=checkout / "out",
        history={"enabled": True, "keep_runs": 1},
    )
    output = Path(orchestrator.output_dir)
    # One older record, so the prune has a candidate and lists the index.
    older = "ASH-20000101000000-000000000000.json"
    (output / "history").mkdir()
    (output / "history" / older).write_text("{}", encoding="utf-8")

    with cancel_scope(cancel_event):
        with pytest.raises(ScanCancelled):
            orchestrator.execute_scan(phases=["scan"])

    # Red at the base: this run's record stayed in history/, because its id was
    # kept only after the write returned. The take-back lists git's index too,
    # and the cancel it is taking the record back for must not refuse that
    # listing (made under a cancelled scope it raises, as ``spawn_run`` does), or
    # the record stays. The older record stays either way: the prune never
    # finished.
    assert _record_names(output) == [older]
    # The previous results were put back, as for any cancel at the write.
    assert (output / RESULTS_NAME).read_text(encoding="utf-8") == "previous results"
    assert not (output / HELD_DIR_NAME).exists()


def test_a_scan_that_finished_keeps_its_record(tmp_path, monkeypatch) -> None:
    """The control: a run no cancel took back stays a point in the history."""
    orchestrator = _orchestrator_recording_history(tmp_path, monkeypatch)
    output = Path(orchestrator.output_dir)

    results = orchestrator.execute_scan(phases=["scan"])

    assert _record_names(output) == [f"{results.metadata.report_id}.json"]
    assert not (output / HELD_DIR_NAME).exists()
