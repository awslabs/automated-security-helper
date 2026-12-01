# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A timeout's reason wins over a per-target code filed in the same pass.

After a scan returns, the executor accounts for what the run left undone on each
target before it grades a timeout: a target no rule was evaluated against (the
reason the scanner gave for it, else a count), and a result ASH could not read and
left out of the report (``output_left_out``). The first reason filed on a row stays,
so those codes sat in front of the timeout's: a row whose tool was killed said that
a result was left out, or that no rule was evaluated, and not that the tool timed
out. A killed tool leaves its targets without a result, so the timeout is taken as
the cause and the accounting as what follows from it. A target that failed for a
reason of its own (a results file that could not be read) is replaced too: its error
line stays, and the row's one reason is the timeout's.

Both timeout branches now clear what the kill left on the row before they file their
own: the code the accounting put there in this pass, and only that code, and the scan's
own answer (the paragraph after the two branches):

* the branch for a timeout recorded with its limit, where the scanner cleared its
  kept flag: ``timed_out``, or ``could_not_stop`` when ASH's stop of the tool failed;
* the branch for a scanner that runs its tool once per target, recorded the
  timed-out target itself and kept the flag with no limit recorded: the same two
  codes, from how the stop went.

The lines the accounting wrote ("no rule was evaluated against <name>", the
sentence about a result left out) stay in the row's errors, and no status changes.

A killed tool also leaves its scan's own answer on the row: a scan that returned
nothing (``no_result``, the commonest ending of a kill) or a result ASH refused to
grade (``result_ungradable``, ``run_failed``). Both branches replace that reason with
the timeout's too, so one kill gives one reason however the recorder stored it, and
the line the scan's answer wrote stays in the row's errors. A scan that returns
nothing while its flag is kept never reaches the second branch: the executor raises on
the kept flag before it grades, and the failure handler leads with the flag.

Controls: the same runs without a timeout keep the accounting's reasons, and a row
that is already ERROR for another cause keeps that cause's reason, which is what
"only that code" means.

Each case runs a real ``ScannerPluginBase`` through the executor. Its ``scan()``
records what a tool run left on the plugin and returns normally. A scanner records
a target without a code by calling ``record_unevaluated_target(name)`` with one
argument, and the hooks here do the same, so a case that gives no code depends on
the precedence alone and not on the parameter that carries a code.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import DEFAULT_SENTENCES, ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from automated_security_helper.utils.short_reason import is_short_reason
from automated_security_helper.utils.subprocess_utils import COULD_NOT_STOP_ENDING

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

#: The sentence of each timeout code for a limit of 30 seconds, and for a flag kept
#: with no limit recorded.
KILLED = "it timed out after '30' s and was killed"
NOT_STOPPED = f"it timed out after '30' s{COULD_NOT_STOP_ENDING}"
KILLED_NO_LIMIT = "it timed out and was killed"
NOT_STOPPED_NO_LIMIT = f"it timed out{COULD_NOT_STOP_ENDING}"

#: The error line the unevaluated-target accounting writes for target ``a.yaml``.
UNEVALUATED_LINE = "no rule was evaluated against a.yaml"

#: The error line a scan that returned nothing writes.
NO_RESULT_LINE = "scripted returned no result on source"


class _ScannerConfig(ScannerPluginConfigBase):
    name: str = "scripted"


class _Scripted(ScannerPluginBase):
    """A real ScannerPluginBase whose scan() runs ``after_scan``, which records what a
    tool run left on the plugin, and then replays the scripted outcome."""

    def validate_plugin_dependencies(self) -> bool:
        return True

    def _execute_scan(self, target, target_type, global_ignore_paths):
        raise NotImplementedError("scan() is overridden directly")

    def scan(
        self,
        target,
        target_type=None,
        global_ignore_paths=None,
        config=None,
        *args,
        **kwargs,
    ):
        hook = getattr(self, "after_scan", None)
        if callable(hook):
            hook(self)
        outcome = self.scripted_result
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _context(tmp_path) -> PluginContext:
    source_dir = tmp_path / "source"
    source_dir.mkdir(exist_ok=True)
    (source_dir / "app.py").write_text("print('x')\n", encoding="utf-8")
    output_dir = tmp_path / "output"
    output_dir.mkdir(exist_ok=True)
    work_dir = tmp_path / "work"
    work_dir.mkdir(exist_ok=True)
    return PluginContext(
        source_dir=source_dir,
        output_dir=output_dir,
        work_dir=work_dir,
        config=AshConfig(project_name="timeout-reasons"),
    )


def _sarif() -> SarifReport:
    return SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "tool"}}, "results": []}],
        }
    )


def _clean_result() -> dict:
    """What a per-target scanner returns: the merged findings of the targets that ran,
    here none."""
    return {"findings": []}


def _row(tmp_path, result, *hooks):
    """The one row the executor builds for a scan that records what *hooks* say."""
    context = _context(tmp_path)
    config = _ScannerConfig()
    config.options.severity_threshold = "MEDIUM"
    scanner = _Scripted(config=config, context=context)
    scanner.scripted_result = result
    scanner.after_scan = _all_of(*hooks)
    scanner.exit_code = 0
    executor = ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )
    targets = [{"path": context.source_dir, "type": "source"}]
    (row,) = executor._execute_scanner("scripted", scanner, targets)
    return row


def _all_of(*hooks):
    """One ``after_scan`` hook that runs *hooks* in the order given."""

    def hook(plugin):
        for each in hooks:
            each(plugin)

    return hook


def _sets(**attributes):
    """An ``after_scan`` hook that sets *attributes* on the plugin, as a tool run
    would record them while ``scan()`` ran."""

    def hook(plugin):
        for name, value in attributes.items():
            setattr(plugin, name, value)

    return hook


def _unevaluated(code=None):
    """A hook that records target ``a.yaml`` as unevaluated. With a *code* it gives
    that reason; without one it records the name alone, as a scanner always could."""

    def hook(plugin):
        if code is None:
            plugin.record_unevaluated_target("a.yaml")
        else:
            plugin.record_unevaluated_target("a.yaml", reason=code)

    return hook


def _left_out():
    """A hook that leaves the plugin a record in which one result was left out."""
    record = IngestRecord()
    record.results_read = 12
    record.note(
        "left_out",
        "result_unreadable:missing",
        ["runs", 0, "results", 0],
        rule_id="F38",
    )
    return _sets(_ingest_record=record)


def _not_stopped() -> dict:
    """What the plugin records when ASH's stop of a timed-out tool failed."""
    return {
        "_scan_could_not_stop": "the tool (pid 7), which may still be running",
        "_scan_could_not_stop_runs": {"timed_out": "the tool (pid 7)"},
    }


def _timed_out(stopped=True):
    """A hook that records a timeout with its limit and no kept flag, as a scanner
    that cleared its flag does. With ``stopped=False`` ASH's stop of the tool failed."""
    attributes = {"_scan_timed_out_after": 30.0}
    if not stopped:
        attributes |= _not_stopped()
    return _sets(**attributes)


def _kept_timeout(stopped=True):
    """A hook for a scanner that runs its tool once per target: one of two targets
    failed, the timed-out one, which the scanner recorded in its own accounting, and
    the flag is kept with no limit recorded."""
    attributes = {
        "targets_attempted": 2,
        "targets_failed": 1,
        "_scan_kept_flag": ("timed_out", "the tool was killed"),
    }
    if not stopped:
        attributes |= _not_stopped()
    return _sets(**attributes)


def _assert_reason(row, code, sentence):
    """The row is ERROR for *code*, said as *sentence*, which is fit to show."""
    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (code, sentence), (
        row.error_reason_code,
        row.error_reason,
    )
    assert code in DEFAULT_SENTENCES, code
    assert is_short_reason(sentence), sentence


def _assert_lines(row, *needles):
    """Every needle is part of a line in the row's errors."""
    for needle in needles:
        assert any(needle in error for error in row.errors), (needle, row.errors)


# A timeout recorded with its limit ---------------------------------------------


def test_a_timeout_with_its_limit_replaces_the_reason_for_a_result_left_out(tmp_path):
    row = _row(tmp_path, _sarif(), _left_out(), _timed_out())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)
    # The line about the lost result stays beside the timeout's.
    _assert_lines(row, row.output_left_out.sentence, "timed out after '30' s on source")


def test_a_timeout_whose_stop_failed_replaces_the_reason_for_a_result_left_out(
    tmp_path,
):
    row = _row(tmp_path, _sarif(), _left_out(), _timed_out(stopped=False))

    _assert_reason(row, ReasonCode.COULD_NOT_STOP, NOT_STOPPED)
    _assert_lines(row, row.output_left_out.sentence)


def test_a_timeout_with_its_limit_replaces_the_reason_for_an_unevaluated_target(
    tmp_path,
):
    row = _row(tmp_path, _sarif(), _unevaluated(), _timed_out())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)
    _assert_lines(row, UNEVALUATED_LINE, "timed out after '30' s on source")


def test_a_timeout_with_its_limit_replaces_the_code_a_scanner_gave_for_a_target(
    tmp_path,
):
    row = _row(
        tmp_path, _sarif(), _unevaluated(ReasonCode.RESULTS_UNREADABLE), _timed_out()
    )

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)
    _assert_lines(row, UNEVALUATED_LINE)


def test_a_timeout_replaces_the_reason_filed_when_a_target_and_a_result_were_lost(
    tmp_path,
):
    """An unevaluated target and a result left out on one row: the first filed the
    row's reason, the second filed none, and the timeout replaces the one there is."""
    row = _row(tmp_path, _sarif(), _unevaluated(), _left_out(), _timed_out())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)
    _assert_lines(row, UNEVALUATED_LINE, row.output_left_out.sentence)


# A flag kept with no limit recorded --------------------------------------------


def test_a_kept_timeout_replaces_the_reason_for_an_unevaluated_target(tmp_path):
    row = _row(tmp_path, _clean_result(), _unevaluated(), _kept_timeout())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED_NO_LIMIT)
    _assert_lines(row, UNEVALUATED_LINE, "timed out on source")


def test_a_kept_timeout_replaces_the_code_a_scanner_gave_for_a_target(tmp_path):
    row = _row(
        tmp_path,
        _clean_result(),
        _unevaluated(ReasonCode.RESULTS_UNREADABLE),
        _kept_timeout(),
    )

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED_NO_LIMIT)
    _assert_lines(row, UNEVALUATED_LINE)


def test_a_kept_timeout_replaces_the_reason_for_a_result_left_out(tmp_path):
    row = _row(tmp_path, _clean_result(), _left_out(), _kept_timeout())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED_NO_LIMIT)
    _assert_lines(row, row.output_left_out.sentence, "timed out on source")


def test_a_kept_timeout_whose_stop_failed_replaces_the_reason_for_a_target(tmp_path):
    row = _row(tmp_path, _clean_result(), _unevaluated(), _kept_timeout(stopped=False))

    _assert_reason(row, ReasonCode.COULD_NOT_STOP, NOT_STOPPED_NO_LIMIT)
    _assert_lines(row, UNEVALUATED_LINE)


# A scan that returned nothing, or a result ASH refused to grade ------------------


def test_a_timeout_with_its_limit_replaces_the_reason_for_a_scan_with_no_result(
    tmp_path,
):
    """A killed tool most often makes ``scan()`` return nothing, and the executor files
    ``no_result`` for that before it reads the timeout. The row said the scan returned
    no result, which is what the kill left behind, and not that the tool timed out."""
    row = _row(tmp_path, None, _timed_out())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)
    # The line that says the scan returned nothing stays beside the timeout's.
    _assert_lines(row, NO_RESULT_LINE, "timed out after '30' s on source")


def test_a_timeout_whose_stop_failed_replaces_the_reason_for_a_scan_with_no_result(
    tmp_path,
):
    row = _row(tmp_path, None, _timed_out(stopped=False))

    _assert_reason(row, ReasonCode.COULD_NOT_STOP, NOT_STOPPED)
    _assert_lines(row, NO_RESULT_LINE)


@pytest.mark.parametrize(
    ("result", "line"),
    [
        pytest.param(
            {"status": "failed"}, "failed without saying why", id="a failed result"
        ),
        pytest.param(
            {"status": "odd"},
            "does not say its tool completed",
            id="an ungradable result",
        ),
    ],
)
def test_a_kept_timeout_replaces_the_reason_for_a_result_ash_refused_to_grade(
    tmp_path, result, line
):
    """The refusal is what the kill left behind here as it is when the limit is
    recorded (``test_every_error_path_records_a_reason``): the scan returned the other
    targets' report, and the timed-out target is why the row is ERROR. The row kept
    the refusal's reason, so one kill read two ways by how the recorder stored it."""
    row = _row(tmp_path, result, _unevaluated(), _kept_timeout())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED_NO_LIMIT)
    # The refusal's own line stays beside the accounting's and the timeout's.
    _assert_lines(row, line, UNEVALUATED_LINE, "timed out on source")


# The same runs with no timeout, and the rows the timeout does not take over ------


def test_control_a_result_left_out_with_no_timeout_keeps_its_reason(tmp_path):
    row = _row(tmp_path, _sarif(), _left_out())

    _assert_reason(row, ReasonCode.OUTPUT_LEFT_OUT, row.output_left_out.sentence)


def test_control_an_unevaluated_target_with_no_timeout_keeps_its_reason(tmp_path):
    row = _row(tmp_path, _sarif(), _unevaluated())

    _assert_reason(
        row,
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 1 of its target(s)",
    )


def test_control_a_timeout_alone_is_the_reason(tmp_path):
    row = _row(tmp_path, _sarif(), _timed_out())

    _assert_reason(row, ReasonCode.TIMED_OUT, KILLED)


def test_control_a_row_already_error_for_a_stale_database_keeps_that_reason(
    tmp_path, monkeypatch
):
    """The database check files its reason before the accounting, so the accounting
    files none and the timeout has no reason of the accounting's to replace: the row
    says why it is ERROR as it did, with the unevaluated target, the lost result and
    the timeout all named in its errors."""
    record = SimpleNamespace(
        absent=False, enforced=True, name="vuln-db", message=lambda: "db stale"
    )
    monkeypatch.setattr(
        ScannerExecutor, "_assess_content_databases", lambda *a: [record]
    )

    row = _row(tmp_path, _sarif(), _unevaluated(), _left_out(), _timed_out())

    _assert_reason(
        row,
        ReasonCode.CONTENT_DATABASE_STALE,
        DEFAULT_SENTENCES[ReasonCode.CONTENT_DATABASE_STALE],
    )
    _assert_lines(
        row,
        UNEVALUATED_LINE,
        row.output_left_out.sentence,
        "timed out after '30' s on source",
    )


def test_control_a_scan_with_no_result_and_no_timeout_keeps_its_reason(tmp_path):
    row = _row(tmp_path, None)

    _assert_reason(row, ReasonCode.NO_RESULT, DEFAULT_SENTENCES[ReasonCode.NO_RESULT])
    _assert_lines(row, NO_RESULT_LINE)


def test_control_a_result_ash_could_not_grade_with_no_timeout_keeps_its_reason(
    tmp_path,
):
    row = _row(tmp_path, {"status": "odd"}, _unevaluated())

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULT_UNGRADABLE, (
        row.error_reason_code,
        row.error_reason,
    )
    _assert_lines(row, UNEVALUATED_LINE)
