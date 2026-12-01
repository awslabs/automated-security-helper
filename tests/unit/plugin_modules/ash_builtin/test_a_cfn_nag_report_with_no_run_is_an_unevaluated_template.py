# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A cfn-nag report that holds no SARIF run is a template nothing evaluated.

cfn_nag prints one SARIF document for each template it is handed, and the document
holds a run whether or not the template has a finding: a clean template is a run with
an empty list of results. Every field of a SARIF log is optional, so ``{}`` and
``{"version": "2.1.0", "runs": []}`` are valid logs, and a template whose output was
one of them read as evaluated and clean. Its exit status was 0, no result was counted
against it, and the merge of its report into the scan's returned before it read a run,
so a scan of only such templates was ``PASSED``. cfn-guard refuses the same document;
cfn-nag now does too, on the path it already uses for a template whose output it
cannot use: the template's repairs are forgotten, it is counted as a failed target, it
is named as one no rule was evaluated against, and the scan goes on to the next
template. The reason stays the one that path gives, ``not_evaluated``: cfn-nag reads
standard output, so none of the codes for a results file applies to it.

A run that does not say whether it found anything is the same document. SARIF lets a run
leave ``results`` out when it only exports rules and requires the list, empty when need
be, when the run is a scan, and cfn_nag always writes it, so a run with no ``results``
key, or a null one, is no more a scan of the template than ``{}`` is. It read as
evaluated and clean at exit 0 for the same reason and is refused on the same path.

Both checks come before the one for a failure cfn_nag could not render, which is a
non-zero exit beside a run with an empty list of results and is cfn_nag's FATAL. Until
they did, a report with no run at a failing exit status was refused as a FATAL and its
reader was told to rebuild Ruby for a document the tool's FATAL does not produce, and
the exit status in the message could only ever read 0. The report is now refused as what
it is at every exit status, and the message names the status it had.

The cases drive :class:`CfnNagScanner` through the scan phase's executor with the
tool's subprocess call replaced underneath the plugin's own bookkeeping, as
test_unevaluated_targets_refuse_passed.py does. What they pin:

* a lone template whose report holds no run is ``ERROR`` with ``not_evaluated`` and is
  named on the row, for each shape of a document with no run and at each exit status;
* a run with no list of results is refused the same way, at exit 0 and at a failing
  exit status, and its message says the list is missing and not that cfn_nag FATALed;
* a template next to it that rendered is graded as any other partial loss is: ``ERROR``
  when what survives is clean, ``FAILED`` (no reason, the finding kept) when it is not;
* a template that printed nothing beside it is a per-template failure and not a failure
  of the whole run, because the report that holds no run did parse as a document;
* a run in which no template's output was read says that no rule was evaluated against
  any of its templates, not against some of them, and says for how many the tool printed
  nothing, with the singular where there is one template;
* the controls: a run with an empty list of results is still ``PASSED``, and a report
  with no run that a rule that raised already refused is counted as one failed target,
  not two.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_nag_scanner import (
    CfnNagScanner,
    CfnNagScannerConfig,
)
from automated_security_helper.utils.normalizers import get_normalized_filename

pytestmark = pytest.mark.unit

#: The templates each case writes, by file name: two the template model reads.
TEMPLATES = {
    "aaa.yaml": (
        "Resources:\n"
        "  MyRole:\n"
        "    Type: AWS::IAM::Role\n"
        "    Properties:\n"
        "      RoleName: placeholder-role\n"
    ),
    "bbb.yaml": (
        "Resources:\n"
        "  MyQueue:\n"
        "    Type: AWS::SQS::Queue\n"
        "    Properties:\n"
        "      QueueName: placeholder-queue\n"
    ),
}

#: The sentence of the row's reason for one target no rule was evaluated against.
ONE_TARGET = "no rule was evaluated against 1 of its target(s)"
TWO_TARGETS = "no rule was evaluated against 2 of its target(s)"

#: The sentence of the row for a run in which no template's output was read: none was
#: evaluated, and the tool printed nothing for the one template or for both.
ONE_SILENT = "no rule was evaluated against its template; its tool printed nothing"
TWO_SILENT = (
    "no rule was evaluated against any of its 2 templates; "
    "its tool printed nothing for 2 of them"
)

#: A document that validates as SARIF and holds no run, in each of the ways a tool
#: leaves one.
NO_RUN = {
    "an empty object": "{}",
    "a log whose list of runs is empty": json.dumps({"version": "2.1.0", "runs": []}),
    "a log that names a version and no runs": json.dumps({"version": "2.1.0"}),
}

#: A document with a run that does not say whether it found anything. cfn_nag always
#: writes the list of results, an empty one for a template with no finding.
NO_RESULTS = {
    "a run with no results key": json.dumps(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "cfn_nag", "rules": []}}}],
        }
    ),
    "a run whose results are null": json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "cfn_nag", "rules": []}}, "results": None}
            ],
        }
    ),
}

#: What cfn_nag prints to stderr when a rule raises under
#: ``--isolate-custom-rule-exceptions``: Ruby's message with no class name.
ISOLATED_RULE_STDERR = "wrong number of arguments (given 1, expected 2)\n"


def _sarif(results) -> str:
    """The document cfn_nag prints for a template it rendered: one run."""
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "cfn_nag", "rules": []}},
                    "results": results,
                }
            ],
        }
    )


def _finding(template: str) -> dict:
    return {
        "ruleId": "F38",
        "level": "error",
        "message": {"text": "IAM policy allows *"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": template},
                    "region": {"startLine": 3},
                }
            }
        ],
    }


def _printed(text: str, code: int = 0, stderr: str = "") -> dict:
    """A run that exited with ``code`` and printed ``text`` on standard output."""
    return {"stdout": text, "stderr": stderr, "returncode": code}


def _context(tmp_path, names) -> PluginContext:
    source = tmp_path / "src"
    source.mkdir()
    for name in names:
        (source / name).write_text(TEMPLATES[name], encoding="utf-8")
    output = tmp_path / "out"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


def _row(tmp_path, monkeypatch, responses):
    """The executor's row for a cfn-nag run, and the scanner that made it.

    *responses* maps a template's file name to the subprocess response its invocation
    gets. The ``--input-path`` argument names a copy of the template in a results
    directory named after the template, so the template is read off that directory's
    name. The stand-in replaces ``subprocess_utils.run_command_with_output_handling``,
    the call under the real ``_run_subprocess``, so the plugin's own bookkeeping of a
    response (the exit code, the stderr) runs as production runs it. A command the
    stand-in cannot match is collected and failed on after the run: an assertion
    raised inside ``scan()`` would be wrapped into an ERROR row and read as the
    refusal under test.
    """
    context = _context(tmp_path, responses)
    scanner = CfnNagScanner(context=context, config=CfnNagScannerConfig())
    unmatched: list[str] = []
    served: set[str] = set()

    def template_of(staged: str):
        results_dir = Path(staged).parent.parent.name
        for name in responses:
            normalized = get_normalized_filename(name)
            if results_dir == normalized or results_dir.endswith(f"_s{normalized}"):
                return name
        return None

    def tool(command=None, **kwargs):
        parts = [str(part) for part in command or []]
        if "--input-path" in parts:
            template = template_of(parts[parts.index("--input-path") + 1])
            if template is not None:
                served.add(template)
                return dict(responses[template])
        unmatched.append(" ".join(parts))
        return {"stdout": "", "stderr": "no stand-in response", "returncode": 86}

    monkeypatch.setattr(
        "automated_security_helper.utils.subprocess_utils."
        "run_command_with_output_handling",
        tool,
    )
    with patch.object(
        CfnNagScanner, "validate_plugin_dependencies", autospec=True, return_value=True
    ):
        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        (row,) = executor._execute_scanner(
            "cfn-nag", scanner, [{"path": context.source_dir, "type": "source"}]
        )
    assert unmatched == [], unmatched
    assert served == set(responses), (served, set(responses))
    return row, scanner


def _unevaluated_errors(row) -> list[str]:
    return [
        str(error)
        for error in row.errors
        if "no rule was evaluated against" in str(error)
    ]


@pytest.mark.parametrize("kind", sorted(NO_RUN))
def test_a_report_with_no_run_is_a_template_no_rule_was_evaluated_against(
    kind, tmp_path, monkeypatch
):
    row, scanner = _row(tmp_path, monkeypatch, {"aaa.yaml": _printed(NO_RUN[kind])})

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        ONE_TARGET,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any("aaa.yaml" in line for line in _unevaluated_errors(row)), row.errors
    assert any("holds no run" in str(error) for error in scanner.errors), scanner.errors


def test_the_control_a_run_with_an_empty_list_of_results_is_still_passed(
    tmp_path, monkeypatch
):
    row, scanner = _row(tmp_path, monkeypatch, {"aaa.yaml": _printed(_sarif([]))})

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)
    assert _unevaluated_errors(row) == []


@pytest.mark.parametrize("code", [1, 2, 7])
@pytest.mark.parametrize("kind", sorted(NO_RUN))
def test_a_report_with_no_run_at_a_failing_exit_status_is_refused_as_one_and_counted_once(
    kind, code, tmp_path, monkeypatch
):
    """A failing exit status beside a document with no run was refused by the check for
    a failure cfn_nag could not render, which told its reader to rebuild Ruby for a FATAL
    the tool did not write: cfn_nag's FATAL comes with a run. The check for a report
    with no run comes first, so the template is refused as what it is, once, and the
    message names the exit status it had."""
    row, scanner = _row(
        tmp_path, monkeypatch, {"aaa.yaml": _printed(NO_RUN[kind], code=code)}
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        ONE_TARGET,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        f"cfn_nag exited {code} with SARIF that holds no run" in str(error)
        for error in scanner.errors
    ), scanner.errors
    assert not any("could not render" in str(error) for error in scanner.errors), (
        scanner.errors
    )


@pytest.mark.parametrize("code", [0, 1])
@pytest.mark.parametrize("kind", sorted(NO_RESULTS))
def test_a_run_that_lists_no_results_is_a_template_no_rule_was_evaluated_against(
    kind, code, tmp_path, monkeypatch
):
    """The run is there and says nothing about the template. At exit 0 it read as
    evaluated and clean and was merged; at a failing exit status it was refused as a
    FATAL cfn_nag does not write, because a FATAL's run lists its results, empty."""
    row, scanner = _row(
        tmp_path, monkeypatch, {"aaa.yaml": _printed(NO_RESULTS[kind], code=code)}
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        ONE_TARGET,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        f"cfn_nag exited {code} with SARIF whose run has no results list" in str(error)
        for error in scanner.errors
    ), scanner.errors
    assert not any("could not render" in str(error) for error in scanner.errors), (
        scanner.errors
    )
    assert any("aaa.yaml" in line for line in _unevaluated_errors(row)), row.errors


def test_the_control_a_report_with_no_run_after_a_rule_raised_is_counted_once(
    tmp_path, monkeypatch
):
    """A rule that raised was already counted as a failed target, and its template's
    report is read after that. The new check leaves such a template alone."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {"aaa.yaml": _printed("{}", stderr=ISOLATED_RULE_STDERR)},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any("rule(s) raised" in str(error) for error in scanner.errors), (
        scanner.errors
    )


def test_a_report_with_no_run_beside_a_clean_template_is_error_not_passed(
    tmp_path, monkeypatch
):
    """One template of two lost, and what survives is clean: ERROR, as every other
    per-template failure is graded."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {"aaa.yaml": _printed("{}"), "bbb.yaml": _printed(_sarif([]))},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        ONE_TARGET,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (2, 1)
    assert any("aaa.yaml" in line for line in _unevaluated_errors(row)), row.errors
    assert not any("bbb.yaml" in line for line in _unevaluated_errors(row)), row.errors


def test_a_report_with_no_run_beside_a_failing_template_stays_failed_and_is_named(
    tmp_path, monkeypatch
):
    """One template of two lost, and what survives fails the severity gate: FAILED, as
    a partial loss is graded, with the finding kept and no reason (a FAILED row keeps
    none). The row said FAILED before too; what it did not say is that the template
    with no run was never evaluated."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {
            "aaa.yaml": _printed("{}"),
            "bbb.yaml": _printed(_sarif([_finding("bbb.yaml")]), code=1),
        },
    )

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert row.finding_count == 1, row.finding_count
    assert (scanner.targets_attempted, scanner.targets_failed) == (2, 1)
    assert any("aaa.yaml" in line for line in _unevaluated_errors(row)), row.errors


def test_a_report_with_no_run_beside_a_template_that_printed_nothing_is_not_a_whole_run_failure(
    tmp_path, monkeypatch
):
    """The scan refuses a run whose every template printed nothing as a failure of the
    tool. A report with no run did parse as a document, so it is not one of those
    templates: both are named, the scan returns, and the row counts both."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        {"aaa.yaml": _printed("{}"), "bbb.yaml": _printed("")},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        TWO_TARGETS,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (2, 2)
    assert any("aaa.yaml" in line for line in _unevaluated_errors(row)), row.errors
    assert any("bbb.yaml" in line for line in _unevaluated_errors(row)), row.errors


def test_a_run_whose_one_template_printed_nothing_says_no_rule_was_evaluated_against_it(
    tmp_path, monkeypatch
):
    """No template's output was read, which the run refuses as a failure of the tool.
    The line the row shows said "1 of its 1 templates", a count and a plural that read as
    if a template had been evaluated."""
    row, scanner = _row(tmp_path, monkeypatch, {"aaa.yaml": _printed("")})

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        ONE_SILENT,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)


def test_a_run_whose_templates_all_printed_nothing_says_no_rule_was_evaluated_against_any(
    tmp_path, monkeypatch
):
    """The line says "2 of its 2 templates", as it said "1 of its 2" where one template
    printed nothing and the other was never run: it reads as if one of them was
    evaluated, and none was."""
    row, scanner = _row(
        tmp_path, monkeypatch, {"aaa.yaml": _printed(""), "bbb.yaml": _printed("")}
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert (row.error_reason_code, row.error_reason) == (
        ReasonCode.NOT_EVALUATED,
        TWO_SILENT,
    ), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (2, 2)
