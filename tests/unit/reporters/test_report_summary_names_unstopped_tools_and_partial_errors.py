# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Two more readings of the scan summary that disagreed with the exit code.

A scanner whose tool ASH could not stop fails the run whatever the severity gate
says, and the tool may still be writing after the report is rendered. The
summary ignored ``scan_incompleteness().could_not_stop``, so the HTML, Markdown
and text reports could read "No actionable findings" on a run that exits 1, and
no report said a tool was still running. Each report now names the tool.

A scanner that lost SOME of its targets ran against the rest. When one of its
target reports also carried ERROR, the status alone counted it as not completed
and listed it under "Scanners needing attention" beside the "Incomplete
coverage" row that already named it with its counts. A partial-loss scanner now
counts as having run; a total loss and an unknown-size loss do not.
"""

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    MarkdownReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
)
from tests.utils.dropped_plugin_modules import (
    record_of_a_submodule_of_an_operator_package,
    record_of_two_modules_shown_as_value,
)

pytestmark = pytest.mark.unit

REASON = "the tool (pid 4242) did not exit after SIGTERM and SIGKILL"


def _model(reports: dict) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.additional_reports = reports
    return model


class TestAToolThatCouldNotBeStoppedIsNamed:
    @staticmethod
    def _unstopped() -> AshAggregatedResults:
        return _model(
            {
                "bandit": {
                    "source": {
                        "scanner_name": "bandit",
                        "status": "PASSED",
                        "duration": 1.0,
                        "could_not_stop": REASON,
                    }
                }
            }
        )

    def test_the_summary_is_not_a_clean_pass(self):
        summary = ReportContentEmitter(self._unstopped()).get_scan_summary()
        assert summary["title"] != "No actionable findings", summary
        assert summary["could_not_stop"] == [("bandit", REASON)]
        assert "may not be final" in summary["description"]

    @pytest.mark.parametrize(
        "reporter",
        [HtmlReporter, MarkdownReporter, TextReporter],
        ids=lambda r: r.__name__,
    )
    def test_every_human_report_names_the_tool(self, reporter, test_plugin_context):
        document = reporter(context=test_plugin_context).report(self._unstopped())
        assert "pid 4242" in document, document[:3000]
        assert "not stopped" in document.lower(), document[:3000]

    @pytest.mark.parametrize(
        "reporter",
        [HtmlReporter, MarkdownReporter, TextReporter],
        ids=lambda r: r.__name__,
    )
    def test_a_run_whose_tools_stopped_carries_no_such_notice(
        self, reporter, test_plugin_context
    ):
        model = _model(
            {
                "bandit": {
                    "source": {
                        "scanner_name": "bandit",
                        "status": "PASSED",
                        "duration": 1.0,
                    }
                }
            }
        )
        document = reporter(context=test_plugin_context).report(model)
        # The spelling the positive check above uses, in all three reporters:
        # the text report writes the heading in capitals, the others in
        # sentence case, so a case-sensitive control for one spelling would
        # pass a report that wrote the other on every run.
        assert "not stopped" not in document.lower()
        assert ReportContentEmitter(model).get_scan_summary()["could_not_stop"] == []


#: The two kinds of key ``dropped_plugin_modules`` holds: a plugin module a config
#: the operator did not write named and ASH dropped, and the module that defines a
#: plugin class ASH left out of the scan. The record carries a module and a reason
#: either way, so the summary says only what holds of both.
_NAMED_MODULE = ("zz_off_host_plugins", "its plugins send data off the host")
_LEFT_OUT_CLASS_MODULE = (
    "acme_ash_plugins.s3_variant",
    "its reporters send findings off the host",
)


class TestADroppedPluginModuleIsNotACleanPass:
    """A plugin module a config the operator did not write named, and ASH dropped, is
    a gap in the scan the exit code fails on (``scan_incompleteness``). The summary
    read the same object's other arms and not this one, so the HTML, Markdown and
    text reports read "No actionable findings" for a run that exits 1."""

    @staticmethod
    def _scan(dropped: bool, row=_NAMED_MODULE) -> AshAggregatedResults:
        model = _model(
            {
                "bandit": {
                    "source": {
                        "scanner_name": "bandit",
                        "status": "PASSED",
                        "duration": 1.0,
                    }
                }
            }
        )
        if dropped:
            model.metadata.dropped_plugin_modules = {row[0]: row[1]}
        return model

    @pytest.mark.parametrize(
        "row",
        [_NAMED_MODULE, _LEFT_OUT_CLASS_MODULE],
        ids=["named-module", "left-out-class"],
    )
    def test_the_summary_is_incomplete_and_names_the_gap(self, row):
        """Red until the wording change: the summary says the module was not loaded."""
        summary = ReportContentEmitter(self._scan(True, row)).get_scan_summary()

        said = (
            "ASH left plugins of 1 plugin module(s) out of the scan, so those "
            "plugins may not have run."
        )
        assert summary["title"] == "Scan incomplete", summary
        assert said in summary["description"], summary
        assert "not loaded" not in summary["description"], summary
        # The module is the only gap, so the sentence about scanners is not said.
        assert "were not evaluated" not in summary["description"], summary

    def test_a_run_that_dropped_nothing_is_not_incomplete(self):
        """Control, green at the base and after the change: the same scan without the
        record, which says nothing about plugin modules in either wording."""
        summary = ReportContentEmitter(self._scan(False)).get_scan_summary()

        assert summary["title"] != "Scan incomplete", summary
        assert "not loaded" not in summary["description"], summary
        assert "plugin module" not in summary["description"], summary


class TestTheSummaryCountsAndWordsEveryRowOfTheRecord:
    """The record holds a row per module, so two modules an environment entry names
    are counted as two. A row can also be a module whose plugins ran (a config file
    names a submodule of a package the operator names with --ash-plugin-modules, and
    that option clears a module a config file named only under its exact name), so
    the summary does not say that the plugins of a listed module did not run."""

    @staticmethod
    def _summary_of(record):
        model = TestADroppedPluginModuleIsNotACleanPass._scan(False)
        model.metadata.dropped_plugin_modules = dict(record)
        return ReportContentEmitter(model).get_scan_summary()

    def test_two_modules_shown_as_value_are_counted_as_two(self):
        """Red at the base: the two modules shared one row, so the sentence said one."""
        summary = self._summary_of(record_of_two_modules_shown_as_value())

        assert summary["title"] == "Scan incomplete", summary
        assert (
            "ASH left plugins of 2 plugin module(s) out of the scan"
            in summary["description"]
        ), summary

    def test_a_module_the_operators_package_can_load_is_not_said_not_to_have_run(
        self,
    ):
        """Red at the base: the sentence says its plugins did not run."""
        summary = self._summary_of(record_of_a_submodule_of_an_operator_package())

        assert summary["title"] == "Scan incomplete", summary
        assert "plugins did not run" not in summary["description"], summary
        assert (
            "ASH left plugins of 1 plugin module(s) out of the scan, so those "
            "plugins may not have run."
        ) in summary["description"], summary


class TestAPartialLossErrorScannerCountsAsRun:
    @staticmethod
    def _report(status: str, attempted: int, failed: int) -> dict:
        return {
            "cdk-nag": {
                "source": {
                    "scanner_name": "cdk-nag",
                    "status": status,
                    "duration": 1.0,
                    "targets_attempted": attempted,
                    "targets_failed": failed,
                }
            }
        }

    def test_a_partial_loss_in_error_is_completed_and_not_unavailable(self):
        summary = ReportContentEmitter(
            _model(self._report("ERROR", 3, 1))
        ).get_scan_summary()
        assert summary["completed"] == 1, summary
        assert "cdk-nag" not in summary["unavailable"], summary
        assert summary["shortfalls"] == [("cdk-nag", 3, 1)]
        assert summary["title"] == "Scan incomplete", summary

    def test_a_total_loss_in_error_still_needs_attention(self):
        summary = ReportContentEmitter(
            _model(self._report("ERROR", 3, 3))
        ).get_scan_summary()
        assert summary["completed"] == 0, summary
        assert "cdk-nag" in summary["unavailable"], summary

    @pytest.mark.parametrize(
        "counters",
        [
            {"targets_failed": 2},
            {"targets_attempted": None, "targets_failed": 2},
            {"targets_attempted": 3, "targets_failed": 0},
            {"targets_attempted": 3},
            {},
        ],
        ids=[
            "failed-without-attempted",
            "failed-with-attempted-none",
            "error-with-no-failed-targets",
            "attempted-without-failed",
            "no-counters",
        ],
    )
    def test_an_error_with_no_readable_partial_loss_still_needs_attention(
        self, counters
    ):
        """The docstring's other half: a total loss and an unknown-size loss do
        not count as run. A loose "has a shortfall field" check would let these
        through: a failure count with no attempt count (the size is unknown), an
        ERROR whose failed count is zero (nothing was lost, so something else
        is wrong), and an ERROR with no usable counters."""
        report = {
            "cdk-nag": {
                "source": {
                    "scanner_name": "cdk-nag",
                    "status": "ERROR",
                    "duration": 1.0,
                    **counters,
                }
            }
        }

        summary = ReportContentEmitter(_model(report)).get_scan_summary()

        assert summary["completed"] == 0, summary
        assert "cdk-nag" in summary["unavailable"], summary
