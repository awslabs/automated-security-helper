# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The text report prints the configuration support section right after its headline.

A reader who sees "Next: ..." under the headline is sent on to the section that says
which configuration ASH ran on, so the section follows that line and comes before every
other notice about what the scan did not examine. It is written from the rows of the
scan summary, which has read the model's notices, so the report does not read them a
second time, and it prints whether or not the summary tables are on.
"""

import pytest

from automated_security_helper.core import unified_metrics
from automated_security_helper.models.asharp_model import SupportNotice
from automated_security_helper.plugin_modules.ash_builtin.reporters import text_reporter
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from tests.unit.reporters._support_notice_report_helpers import (
    three_notices_model,
    with_a_scanner_that_did_not_run,
)

pytestmark = pytest.mark.unit

SECTION = "CONFIGURATION SUPPORT"
INCOMPLETE = "INCOMPLETE COVERAGE"
METADATA = "SCAN METADATA"


def _lines(model, context, **options):
    config = TextReporterConfig(options=TextReporterConfigOptions(**options))
    return TextReporter(context=context, config=config).report(model).splitlines()


def _next_line(lines):
    return next(index for index, line in enumerate(lines) if line.startswith("Next: "))


def _with_a_coverage_shortfall(monkeypatch):
    """Make the scan summary list a scanner that could not evaluate one input."""
    monkeypatch.setattr(
        unified_metrics, "coverage_shortfalls", lambda model: [("bandit", 4, 1)]
    )


class TestTheSectionComesRightAfterTheHeadline:
    @pytest.mark.parametrize("include_summary", [True, False])
    def test_it_is_the_block_after_the_next_line(
        self, include_summary, test_plugin_context
    ):
        lines = _lines(
            three_notices_model(), test_plugin_context, include_summary=include_summary
        )

        following = _next_line(lines) + 1
        assert lines[following] == ""
        assert lines[following + 1] == SECTION
        assert lines.count(SECTION) == 1

    @pytest.mark.parametrize("include_summary", [True, False])
    def test_it_comes_before_the_notices_about_coverage(
        self, include_summary, test_plugin_context, monkeypatch
    ):
        _with_a_coverage_shortfall(monkeypatch)
        model = with_a_scanner_that_did_not_run(three_notices_model())

        lines = _lines(model, test_plugin_context, include_summary=include_summary)

        section = lines.index(SECTION)
        needing_attention = next(
            index
            for index, line in enumerate(lines)
            if line.startswith("Scanners needing attention:")
        )
        assert _next_line(lines) < section
        assert section < lines.index(INCOMPLETE)
        assert section < needing_attention
        assert section < lines.index(METADATA)


class TestTheSectionIsNotACoverageSection:
    def test_the_coverage_sections_do_not_hold_it(self):
        lines = text_reporter._coverage_sections(three_notices_model())

        assert SECTION not in lines
        assert not any("[UNSUPPORTED]" in line for line in lines)

    def test_the_module_does_not_read_the_models_notices_itself(self):
        assert not hasattr(text_reporter, "support_notice_rows")


class TestTheModelsNoticesAreReadOnce:
    @pytest.mark.parametrize("include_summary", [True, False])
    def test_each_recorded_notice_is_read_once_for_a_whole_report(
        self, include_summary, test_plugin_context, monkeypatch
    ):
        model = three_notices_model()
        # Recorded as a results file holds them, as plain mappings, so each entry is
        # validated when it is read and a spy on the model's validation counts the reads.
        model.metadata.support_notices = [
            notice.model_dump() for notice in model.metadata.support_notices
        ]
        read = []
        original = SupportNotice.model_validate

        def counting(entry, *args, **kwargs):
            read.append(entry)
            return original(entry, *args, **kwargs)

        monkeypatch.setattr(SupportNotice, "model_validate", staticmethod(counting))

        lines = _lines(model, test_plugin_context, include_summary=include_summary)

        assert SECTION in lines
        assert len(read) == len(model.metadata.support_notices) == 3
