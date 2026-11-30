# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A cdk-nag template whose result is the problem gives the row the reason the page names.

cdk-nag scans its templates one at a time and records each one it did not evaluate on the
plugin (``record_unevaluated_target``); the scan phase reads the plugin afterwards and
files one reason for the row. Every such template read as ``not_evaluated`` ("no rule was
evaluated against N of its targets") whatever had gone wrong, so a template whose
validation report was never written, held nothing or could not be read said the same as one
whose pack threw. The scanner now records the template with the reason code the worker
answered for it, and the row says that code:

* a response whose failure carries ``results_not_written``, ``results_empty``,
  ``results_unreadable`` or ``results_no_run`` gives the row that code, under the sentence
  that counts the templates nothing evaluated: the code speaks for one template, and the
  run may have graded others, so a sentence that says there is nothing to grade would be
  false for them;
* a template whose evaluation raised an error that carries a reason of its own keeps its
  code. The scanner's guard for a wrapper that did not import raises
  ``module_import_failed``, and the per-template handler that catches it used to drop the
  reason;
* a failure that names no code (a pack that reported failure, or a response from a stand-in
  that carries no field for one) and an error with no reason keep ``not_evaluated``.

The row is ``ERROR`` before and after, and a clean sibling changes neither the status nor the
reason: only the reason changes. With two failed templates the plugin keeps the first one's.

The worker is replaced by a stand-in that answers each template by its file name, as the
scanner's other executor-level cases do, so the scanner's own bookkeeping of a failed
template runs as it does in production, and the row is the one the real scan phase builds.
The cases read the plugin's per-target reason and the row's, which the reason channel of
``record_unevaluated_target`` carries; each is the check that the scanner passes the code on.
"""

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.plugin_modules.ash_builtin.scanners.cdk_nag_scanner import (
    CdkNagScanner,
    CdkNagScannerConfig,
)

pytestmark = pytest.mark.unit

_MOD = "automated_security_helper.plugin_modules.ash_builtin.scanners.cdk_nag_scanner"

TEMPLATE = """Resources:
  MyQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: placeholder-queue
"""

#: A template the wrapper evaluated and found clean.
CLEAN = SimpleNamespace(failure=None, failure_code=None, results={})

#: The ways the validation report is the problem, which the reader gives a code.
REPORT_CODES = [
    ReasonCode.RESULTS_NOT_WRITTEN,
    ReasonCode.RESULTS_EMPTY,
    ReasonCode.RESULTS_UNREADABLE,
    ReasonCode.RESULTS_NO_RUN,
]


def _context(tmp_path, names) -> PluginContext:
    source = tmp_path / "src"
    source.mkdir()
    for name in names:
        (source / name).write_text(TEMPLATE, encoding="utf-8")
    output = tmp_path / "out"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


def _run(context, names, wrapper):
    """The scanner and the row the scan phase builds for a cdk-nag run over *names*.

    *wrapper* stands in for ``run_cdk_nag_against_cfn_template`` in the scanner's module:
    a function that answers one template per call, or None, which is what the module holds
    when the wrapper did not import.
    """
    scanner = CdkNagScanner(context=context, config=CdkNagScannerConfig())
    candidates = [str(context.source_dir / name) for name in names]
    with (
        patch.object(
            CdkNagScanner,
            "validate_plugin_dependencies",
            autospec=True,
            return_value=True,
        ),
        patch(f"{_MOD}.cloudformation_candidate_files", return_value=candidates),
        # The batch's two records, empty: the scanner reads them directly after the
        # loop, and a bare ``nullcontext()`` yields None.
        patch(
            f"{_MOD}.cdk_nag_worker_batch",
            return_value=nullcontext(
                SimpleNamespace(failed_child_responses=[], could_not_stop_response=None)
            ),
        ),
        patch(f"{_MOD}.run_cdk_nag_against_cfn_template", wrapper),
    ):
        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        (row,) = executor._execute_scanner(
            "cdk-nag", scanner, [{"path": context.source_dir, "type": "source"}]
        )
    return scanner, row


def _row_for(context, responses):
    """The scanner and the row for templates answered by file name from *responses*.

    A value is what the wrapper answers for that template, or an exception its evaluation
    raises. A template the stand-in is not asked for, or one it is asked for and has no
    answer for, fails the case.
    """
    served = []

    def wrapper(*args, **kwargs):
        name = Path(kwargs["template_path"]).name
        served.append(name)
        answer = responses[name]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    scanner, row = _run(context, list(responses), wrapper)
    assert sorted(served) == sorted(responses), (served, list(responses))
    return scanner, row


def _failure_of_the_report(code):
    """What the wrapper answers for a template whose validation report is the problem."""
    return SimpleNamespace(
        failure="cdk-nag validation report could not be graded",
        failure_code=code,
        results={},
    )


def _counted(count):
    """The sentence the row says for *count* templates that nothing evaluated."""
    return f"no rule was evaluated against {count} of its target(s)"


def _names(scanner):
    return sorted(Path(name).name for name in scanner.unevaluated_targets)


def _kept_reason(scanner):
    """The reason the plugin kept for its unevaluated targets, None when it kept none."""
    return getattr(scanner, "unevaluated_target_reason", None)


@pytest.mark.parametrize("code", REPORT_CODES)
def test_a_template_whose_report_is_the_problem_gives_the_row_its_code(tmp_path, code):
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _row_for(
        context, {"aaa.yaml": CLEAN, "bbb.yaml": _failure_of_the_report(code)}
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    # One of the two templates was graded clean, so the sentence counts the one that
    # was not and does not say there is nothing to grade.
    assert (row.error_reason_code, row.error_reason) == (code, _counted(1)), (
        row.error_reason_code,
        row.error_reason,
    )
    assert _kept_reason(scanner) == code
    assert _names(scanner) == ["bbb.yaml"]


def test_the_first_failed_template_with_a_code_keeps_its_code(tmp_path):
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _row_for(
        context,
        {
            "aaa.yaml": _failure_of_the_report(ReasonCode.RESULTS_EMPTY),
            "bbb.yaml": _failure_of_the_report(ReasonCode.RESULTS_NOT_WRITTEN),
        },
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.RESULTS_EMPTY, (
        row.error_reason_code,
        row.error_reason,
    )
    assert _kept_reason(scanner) == ReasonCode.RESULTS_EMPTY
    assert _names(scanner) == ["aaa.yaml", "bbb.yaml"]


def test_a_wrapper_that_did_not_import_gives_the_row_module_import_failed(tmp_path):
    """The guard raises with a reason of its own; the handler per template kept none."""
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _run(context, ["aaa.yaml", "bbb.yaml"], None)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.MODULE_IMPORT_FAILED,
        _counted(2),
    ), (row.error_reason_code, row.error_reason)
    assert _kept_reason(scanner) == ReasonCode.MODULE_IMPORT_FAILED
    assert _names(scanner) == ["aaa.yaml", "bbb.yaml"]


@pytest.mark.parametrize(
    "failing",
    [
        pytest.param(
            SimpleNamespace(
                failure="a requested pack reported failure",
                failure_code=None,
                results={},
            ),
            id="a failure that names no code",
        ),
        pytest.param(
            SimpleNamespace(failure="a requested pack reported failure", results={}),
            id="a stand-in with no field for a code",
        ),
    ],
)
def test_control_a_failure_that_names_no_code_keeps_not_evaluated(tmp_path, failing):
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _row_for(context, {"aaa.yaml": CLEAN, "bbb.yaml": failing})

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.NOT_EVALUATED, (
        row.error_reason_code,
        row.error_reason,
    )
    assert _kept_reason(scanner) is None
    assert _names(scanner) == ["bbb.yaml"]


def test_control_an_error_with_no_reason_keeps_not_evaluated(tmp_path):
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _row_for(
        context,
        {
            "aaa.yaml": CLEAN,
            "bbb.yaml": RuntimeError("the template's evaluation raised"),
        },
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.NOT_EVALUATED, (
        row.error_reason_code,
        row.error_reason,
    )
    assert _kept_reason(scanner) is None
    assert _names(scanner) == ["bbb.yaml"]


def test_control_a_clean_run_is_passed_and_names_no_reason(tmp_path):
    context = _context(tmp_path, ["aaa.yaml", "bbb.yaml"])

    scanner, row = _row_for(context, {"aaa.yaml": CLEAN, "bbb.yaml": CLEAN})

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert _kept_reason(scanner) is None
    assert _names(scanner) == []
