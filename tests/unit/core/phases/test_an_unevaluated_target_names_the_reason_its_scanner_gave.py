# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A row that names unevaluated targets files the reason their scanner gave.

The executor grades a run ERROR when its tool never evaluated one of its targets,
and the row's reason was a count: "no rule was evaluated against 2 of its
target(s)". A scanner that knows why a target's result could not be graded (its
results file was empty, held no run, could not be read, or was never written)
records that with the target, ``record_unevaluated_target(name, reason=code)``, and
the executor files the code as the row's code, in place of ``not_evaluated``, under
the same counted sentence. The sentence stays the count because the code speaks for
one target and the run may have graded others: "so there is nothing to grade" would
be false for them.

* a run that kept a code files it: the row is ERROR, its code is the one the scanner
  gave and its sentence counts the targets; the row's error lines still say "no rule
  was evaluated against <name>" for every target;
* the first code a run records is the one filed, and a later target recorded with
  none does not take it away;
* a run that kept no code files the counted sentence, as it always did, and so does
  a plugin whose reason attribute is not a reason code: a test double answers every
  attribute with another mock;
* only an ERROR row gets a reason. A FAILED row keeps its status and has none, and a
  row that is already ERROR for another cause keeps that cause's reason;
* one target's code is not charged to the next: the executor clears it before each
  scan.

A scan that raises is not on this channel. The failure handler files the reason the
raise carries, and the last case shows that a code recorded before the raise does
not replace it.

The cases run a real ``ScannerPluginBase`` through the executor whose ``scan()``
records its targets as a scanner that returns normally would. A scanner records its
targets without a code by calling ``record_unevaluated_target(name)`` with one
argument, and the hooks here do the same, so a case about a run with no code does
not depend on the parameter that carries a code.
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
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    FailureReason,
    ReasonCode,
    ScannerError,
)
from automated_security_helper.core.phases import scanner_executor
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.short_reason import is_short_reason

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

#: The codes for a result that could not be graded, one per way a results file can be
#: the problem.
RESULT_CODES = [
    ReasonCode.RESULTS_EMPTY,
    ReasonCode.RESULTS_NO_RUN,
    ReasonCode.RESULTS_UNREADABLE,
    ReasonCode.RESULTS_NOT_WRITTEN,
]


class _ScannerConfig(ScannerPluginConfigBase):
    name: str = "scripted"


class _Scripted(ScannerPluginBase):
    """A real ScannerPluginBase whose scan() runs ``after_scan``, which records what a
    tool run left on the plugin, and then replays the scripted outcome: raised when it
    is an exception, returned otherwise."""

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
        config=AshConfig(project_name="unevaluated-reasons"),
    )


def _scanner(context, scripted_result=None, after_scan=None):
    config = _ScannerConfig()
    config.options.severity_threshold = "MEDIUM"
    scanner = _Scripted(config=config, context=context)
    scanner.scripted_result = scripted_result
    scanner.after_scan = after_scan
    scanner.exit_code = 0
    return scanner


def _executor(context) -> ScannerExecutor:
    return ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )


def _one_row(context, scanner):
    targets = [{"path": context.source_dir, "type": "source"}]
    (row,) = _executor(context)._execute_scanner("scripted", scanner, targets)
    return row


def _sarif() -> SarifReport:
    return SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "tool"}}, "results": []}],
        }
    )


def _clean_result() -> dict:
    """A result with no finding in it, which the grading reads as a clean run."""
    return {"findings": []}


def _failing_result() -> dict:
    """A result with one finding at a level that fails the row's gate."""
    return {"findings": [{"severity": "critical"}]}


def _records(*targets):
    """An ``after_scan`` hook that records *targets*, each a ``(name, code)`` pair,
    as a scan that returns normally would. A code of None records the name alone."""

    def hook(plugin):
        for name, code in targets:
            if code is None:
                plugin.record_unevaluated_target(name)
            else:
                plugin.record_unevaluated_target(name, reason=code)

    return hook


def _why(row):
    return row.error_reason_code, row.error_reason


def _counted(count: int) -> str:
    """The sentence a row says for *count* targets that nothing evaluated."""
    return f"no rule was evaluated against {count} of its target(s)"


def _assert_reason(row, code, sentence):
    """The row is ERROR for *code*, said as *sentence*, which is fit to show."""
    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _why(row) == (code, sentence), _why(row)
    assert code in DEFAULT_SENTENCES, code
    assert is_short_reason(sentence), sentence


def _row_errors(row):
    """Every error the row's readers see: a failed run's reasons are in raw_results,
    and what the grading recorded on a run that returned is in the container."""
    raw = row.raw_results if isinstance(row.raw_results, dict) else {}
    return [str(error) for error in [*(raw.get("errors") or []), *(row.errors or [])]]


def _names(row, name):
    return [
        error
        for error in _row_errors(row)
        if error == f"no rule was evaluated against {name}"
    ]


@pytest.mark.parametrize("code", RESULT_CODES)
def test_a_target_recorded_with_a_reason_files_that_code(tmp_path, code):
    context = _context(tmp_path)
    scanner = _scanner(context, _sarif(), after_scan=_records(("second.yaml", code)))

    row = _one_row(context, scanner)

    _assert_reason(row, code, _counted(1))
    assert _names(row, "second.yaml"), _row_errors(row)


def test_two_targets_with_one_code_file_the_code_under_the_count(tmp_path):
    """Two targets with the code of the first: the row says that code, and its
    sentence counts both targets rather than speaking for the whole run. The error
    lines carry the names."""
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _sarif(),
        after_scan=_records(
            ("first.yaml", ReasonCode.RESULTS_UNREADABLE),
            ("second.yaml", ReasonCode.RESULTS_UNREADABLE),
        ),
    )

    row = _one_row(context, scanner)

    _assert_reason(row, ReasonCode.RESULTS_UNREADABLE, _counted(2))
    assert "nothing to grade" not in row.error_reason, row.error_reason
    assert _names(row, "first.yaml"), _row_errors(row)
    assert _names(row, "second.yaml"), _row_errors(row)


def test_control_targets_recorded_with_no_reason_are_counted(tmp_path):
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _sarif(),
        after_scan=_records(("first.yaml", None), ("second.yaml", None)),
    )

    row = _one_row(context, scanner)

    _assert_reason(
        row,
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 2 of its target(s)",
    )
    assert _names(row, "first.yaml"), _row_errors(row)
    assert _names(row, "second.yaml"), _row_errors(row)


def test_the_first_reason_a_run_records_is_the_one_filed(tmp_path):
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _sarif(),
        after_scan=_records(
            ("first.yaml", ReasonCode.RESULTS_EMPTY),
            ("second.yaml", ReasonCode.RESULTS_UNREADABLE),
        ),
    )

    row = _one_row(context, scanner)

    _assert_reason(row, ReasonCode.RESULTS_EMPTY, _counted(2))
    assert _names(row, "second.yaml"), _row_errors(row)


def test_a_later_target_recorded_with_no_reason_leaves_the_reason_filed(tmp_path):
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _sarif(),
        after_scan=_records(
            ("first.yaml", ReasonCode.RESULTS_NO_RUN), ("second.yaml", None)
        ),
    )

    row = _one_row(context, scanner)

    _assert_reason(row, ReasonCode.RESULTS_NO_RUN, _counted(2))
    assert _names(row, "second.yaml"), _row_errors(row)


def test_the_first_code_given_is_filed_whichever_target_gave_it(tmp_path):
    """A target recorded with no code before one that has a code does not stop the
    code being filed: the row carries one reason, and it is the first code given."""
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _sarif(),
        after_scan=_records(
            ("first.yaml", None), ("second.yaml", ReasonCode.RESULTS_NOT_WRITTEN)
        ),
    )

    row = _one_row(context, scanner)

    _assert_reason(row, ReasonCode.RESULTS_NOT_WRITTEN, _counted(2))


def test_control_a_plugin_whose_reason_is_a_mock_files_the_counted_sentence(
    tmp_path, monkeypatch
):
    """A test double answers every attribute with another mock. It is not a reason
    code, so the row says what it says for a run that kept none, and nothing fails
    on the mock."""
    monkeypatch.setattr(
        _Scripted, "unevaluated_target_reason", MagicMock(), raising=False
    )
    context = _context(tmp_path)
    scanner = _scanner(context, _sarif(), after_scan=_records(("second.yaml", None)))

    row = _one_row(context, scanner)

    _assert_reason(
        row,
        ReasonCode.NOT_EVALUATED,
        "no rule was evaluated against 1 of its target(s)",
    )
    assert _names(row, "second.yaml"), _row_errors(row)


def test_a_failed_row_keeps_its_status_and_files_no_reason(tmp_path):
    """The findings are real, so the row stays FAILED and the target is still named,
    as it was before. A reason is filed for an ERROR row only."""
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        _failing_result(),
        after_scan=_records(("second.yaml", ReasonCode.RESULTS_EMPTY)),
    )

    row = _one_row(context, scanner)

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert _why(row) == (None, None), _why(row)
    assert _names(row, "second.yaml"), _row_errors(row)


def test_a_row_already_error_for_another_cause_keeps_that_reason(tmp_path):
    """A result ASH cannot grade is the row's cause and is filed first. The code the
    scanner gave for its target is not filed over it."""
    context = _context(tmp_path)
    scanner = _scanner(
        context,
        {"status": "odd"},
        after_scan=_records(("second.yaml", ReasonCode.RESULTS_EMPTY)),
    )

    row = _one_row(context, scanner)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULT_UNGRADABLE, _why(row)
    assert _names(row, "second.yaml"), _row_errors(row)


def test_the_next_target_does_not_inherit_the_code(tmp_path):
    """One plugin scans the source and then the converted files. The executor clears
    the unevaluated targets before each scan, and the code goes with the names: the
    second row says what its own run gave, here nothing, so its target is counted."""
    context = _context(tmp_path)
    scans = []

    def hook(plugin):
        scans.append(len(scans) + 1)
        if scans[-1] == 1:
            plugin.record_unevaluated_target(
                "first.yaml", reason=ReasonCode.RESULTS_EMPTY
            )
        else:
            plugin.record_unevaluated_target("second.yaml")

    scanner = _scanner(context, _clean_result(), after_scan=hook)
    targets = [
        {"path": context.source_dir, "type": "source"},
        {"path": context.work_dir, "type": "converted"},
    ]

    first, second = _executor(context)._execute_scanner("scripted", scanner, targets)

    _assert_reason(first, ReasonCode.RESULTS_EMPTY, _counted(1))
    _assert_reason(second, ReasonCode.NOT_EVALUATED, _counted(1))


def test_a_scan_that_raised_files_the_reason_its_raise_carries(tmp_path):
    """The failure handler reads the reason from the raise, and does not read the
    code recorded with a target: the raise says why the whole scan failed."""
    context = _context(tmp_path)
    raised = ScannerError(
        "the tool wrote no results file",
        reason=FailureReason(ReasonCode.RESULTS_NOT_WRITTEN),
    )
    scanner = _scanner(
        context,
        raised,
        after_scan=_records(("second.yaml", ReasonCode.RESULTS_EMPTY)),
    )

    row = _one_row(context, scanner)

    _assert_reason(
        row,
        ReasonCode.RESULTS_NOT_WRITTEN,
        DEFAULT_SENTENCES[ReasonCode.RESULTS_NOT_WRITTEN],
    )
    assert _names(row, "second.yaml"), _row_errors(row)


@pytest.mark.parametrize(
    "plugin, expected",
    [
        pytest.param(
            SimpleNamespace(unevaluated_target_reason=ReasonCode.RESULTS_EMPTY),
            ReasonCode.RESULTS_EMPTY,
            id="a reason code",
        ),
        pytest.param(SimpleNamespace(), None, id="no attribute"),
        pytest.param(SimpleNamespace(unevaluated_target_reason=None), None, id="none"),
        pytest.param(
            SimpleNamespace(unevaluated_target_reason=""), None, id="an empty string"
        ),
        pytest.param(
            SimpleNamespace(unevaluated_target_reason="Not a code"),
            None,
            id="text that is not a code",
        ),
        pytest.param(SimpleNamespace(unevaluated_target_reason=5), None, id="a number"),
        pytest.param(
            SimpleNamespace(unevaluated_target_reason=MagicMock()),
            None,
            id="a mock attribute",
        ),
        pytest.param(MagicMock(), None, id="a mock plugin"),
    ],
)
def test_only_a_string_written_as_a_reason_code_is_read_off_a_plugin(plugin, expected):
    assert scanner_executor._unevaluated_target_reason(plugin) == expected
