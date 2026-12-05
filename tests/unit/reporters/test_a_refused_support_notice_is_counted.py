# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A recorded support notice the model refuses is counted, logged and said, never printed.

A results file can hold a notice this version of ASH cannot read: a fact the register does
not name, a level the model does not know, a path on the machine that wrote it. The
reports leave such an entry out, so they must not read as clean because of it. The summary
counts the entries the model refused (under a key that exists only when there are some),
one warning names the count and nothing an entry said, each report says in its
"Configuration support" section how many it could not show, and a refused entry that says
it is a notice about the whole run at the unsupported level keeps the outcome off the
success title and tone.
"""

import html
from types import SimpleNamespace

import pytest

from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
    BedrockSummaryReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters import (
    report_content_emitter as emitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    MarkdownReporter,
    MarkdownReporterConfig,
    MarkdownReporterConfigOptions,
    coverage_markdown,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from tests.unit.reporters._support_notice_report_helpers import (
    clean_model,
    cpu_notice,
    polyfill_notice,
)

pytestmark = pytest.mark.unit

#: Text only a refused entry holds, so a report that prints it printed that entry.
CANARY = "refused-canary-text"

ONE_REFUSED = "1 recorded support notice could not be shown by this version of ASH."
TWO_REFUSED = "2 recorded support notices could not be shown by this version of ASH."
UNSUPPORTED_TITLE = "Scan completed on an unsupported configuration"
HTML_SECTION_OPEN = '<div class="notice"><h3>Configuration support</h3>'

#: A fact name the register does not declare, which makes the model refuse the notice.
LATER_FACTS = {"a_fact_from_a_later_register": "x"}

#: What makes the model refuse an entry, as the change to make to a valid one.
REASONS = {
    "a-level-the-model-does-not-name": {"level": "a-level-from-a-later-release"},
    "a-fact-the-register-does-not-name": {"facts": LATER_FACTS},
    "a-path-on-the-machine-that-wrote-it": {
        "message": f"{CANARY} message, found under /opt/alice/.venv for a reason."
    },
}


def _valid_entry():
    """A recorded notice about the whole run, at the unsupported level, that the model
    reads. Its id, sentence and found text hold ``CANARY``."""
    return cpu_notice(
        id=f"host.{CANARY}", message=f"{CANARY} message", found=f"{CANARY} found"
    ).model_dump()


def _refused_entry(**changes):
    """The same notice with a fact the register does not name, so the model refuses it."""
    entry = _valid_entry()
    entry["facts"] = LATER_FACTS
    entry.update(changes)
    return entry


def _model(*entries):
    model = clean_model()
    model.metadata.support_notices = list(entries)
    return model


def _summary(model):
    return emitter.ReportContentEmitter(
        model, human_presentation=True
    ).get_scan_summary()


def _html(model, context):
    return HtmlReporter(context=context).report(model)


def _markdown(model, context):
    config = MarkdownReporterConfig(options=MarkdownReporterConfigOptions())
    return MarkdownReporter(context=context, config=config).report(model)


def _text(model, context):
    config = TextReporterConfig(options=TextReporterConfigOptions())
    return TextReporter(context=context, config=config).report(model)


def _html_section(report):
    """The "Configuration support" notice, from its heading to the end of its div.

    The page dumps the scan's metadata at its foot, which holds every text the results
    recorded as escaped text, so a text is looked for in the notice and not the page.
    """
    start = report.index(HTML_SECTION_OPEN)
    return report[start : report.index("</div>", start) + len("</div>")]


def _the_warnings_that_name_a_count(capture):
    return [
        record.getMessage()
        for record in capture.records
        if "recorded support notice" in record.getMessage()
    ]


class TestTheSummary:
    def test_a_run_whose_notices_all_read_has_no_such_key(self):
        assert "support_notices_refused" not in _summary(clean_model())
        assert "support_notices_refused" not in _summary(_model(polyfill_notice()))

    def test_a_refused_entry_is_counted_and_the_valid_one_is_listed(self):
        model = _model(polyfill_notice(), _refused_entry(level="a-later-level"))

        summary = _summary(model)

        assert summary["support_notices_refused"] == 1
        ids = [row["id"] for row in summary["support_notices"]]
        assert ids == ["scanner.guarddog.sandbox-replaced"]

    def test_the_count_is_the_only_key_a_refusal_adds(self):
        plain = _summary(clean_model())

        only_refused = _summary(_model(_refused_entry()))
        both = _summary(_model(polyfill_notice(), _refused_entry()))

        assert set(only_refused) == set(plain) | {"support_notices_refused"}
        assert set(both) == set(plain) | {
            "support_notices",
            "support_notices_refused",
        }

    def test_the_valid_entry_the_reasons_change_is_read(self):
        model = _model(_valid_entry())

        assert "support_notices_refused" not in _summary(model)
        assert len(_summary(model)["support_notices"]) == 1

    @pytest.mark.parametrize("reason", sorted(REASONS))
    def test_every_way_the_model_refuses_an_entry_counts(self, reason):
        model = _model(polyfill_notice(), {**_valid_entry(), **REASONS[reason]})

        assert _summary(model)["support_notices_refused"] == 1

    def test_the_rows_leave_a_refused_entry_out_as_they_always_did(self):
        model = _model(_refused_entry(), cpu_notice(), {"id": "host.partial"})

        rows = emitter.support_notice_rows(model)

        assert [row["id"] for row in rows] == ["host.cpu.below-polars-runtime"]
        assert emitter.read_support_notices(model).refused == 2


class TestWhatARefusedEntrySays:
    @pytest.mark.parametrize(
        ("entry", "says_the_run_is_unsupported"),
        [
            pytest.param({"scope": "ash", "level": "unsupported"}, True, id="exact"),
            pytest.param(
                {"scope": " ash ", "level": " unsupported "}, True, id="blanks-around"
            ),
            pytest.param(
                {"scope": "guarddog", "level": "unsupported"}, False, id="a-scanner"
            ),
            pytest.param({"scope": "ash", "level": "degraded"}, False, id="degraded"),
            pytest.param({"scope": "ash", "level": "Unsupported"}, False, id="case"),
            pytest.param({"scope": "ash"}, False, id="no-level"),
            pytest.param(None, False, id="no-mapping"),
            pytest.param("unsupported", False, id="a-string"),
        ],
    )
    def test_only_the_scope_and_the_level_are_read(
        self, entry, says_the_run_is_unsupported
    ):
        # A fact the register does not name makes the model refuse every one of these.
        if isinstance(entry, dict):
            entry = {**entry, "facts": {"a_fact_from_a_later_register": "x"}}
        model = SimpleNamespace(metadata=SimpleNamespace(support_notices=[entry]))

        read = emitter.read_support_notices(model)

        assert read.rows == []
        assert read.refused == 1
        assert read.refused_unsupported_run is says_the_run_is_unsupported


class TestTheLog:
    def test_one_warning_names_the_count_and_nothing_an_entry_said(self, capture):
        model = _model(polyfill_notice(), _refused_entry(), _refused_entry())

        _summary(model)

        warnings = _the_warnings_that_name_a_count(capture)
        assert len(warnings) == 1
        assert TWO_REFUSED in warnings[0]
        assert CANARY not in warnings[0]

    def test_a_summary_built_again_says_it_again(self, capture):
        model = _model(_refused_entry())

        _summary(model)
        _summary(model)

        assert len(_the_warnings_that_name_a_count(capture)) == 2

    def test_a_run_whose_notices_all_read_logs_nothing(self, capture):
        _summary(_model(polyfill_notice(), cpu_notice()))

        assert _the_warnings_that_name_a_count(capture) == []


class TestTheReports:
    @pytest.mark.parametrize(
        ("entries", "line"),
        [
            pytest.param([_refused_entry()], ONE_REFUSED, id="one"),
            pytest.param([_refused_entry(), _refused_entry()], TWO_REFUSED, id="two"),
        ],
    )
    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_each_report_says_how_many_it_could_not_show(
        self, entries, line, test_plugin_context
    ):
        model = _model(polyfill_notice(), *entries)

        section = _html_section(_html(model, test_plugin_context))
        markdown = _markdown(model, test_plugin_context)
        text = _text(model, test_plugin_context)

        assert f"<p>{html.escape(line)}</p>" in section
        assert section.count("<li><strong>") == 1
        assert line in markdown.splitlines()
        assert line in text.splitlines()
        assert CANARY not in section
        assert CANARY not in markdown
        assert CANARY not in text

    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_the_section_prints_when_no_notice_could_be_read(self, test_plugin_context):
        entry = _refused_entry(scope="guarddog", level="a-later-level")
        model = _model(entry)

        section = _html_section(_html(model, test_plugin_context))
        markdown = coverage_markdown(_summary(model)).splitlines()
        text = _text(model, test_plugin_context).splitlines()

        assert "<ul>" not in section
        assert f"<p>{html.escape(ONE_REFUSED)}</p>" in section
        assert markdown[0] == "### Configuration support"
        assert markdown[-1] == ONE_REFUSED
        assert text[text.index("CONFIGURATION SUPPORT") + 3] == ONE_REFUSED

    def test_the_line_stands_apart_from_the_last_bullet_in_markdown(self):
        model = _model(polyfill_notice(), _refused_entry())

        lines = coverage_markdown(_summary(model)).splitlines()

        line = lines.index(ONE_REFUSED)
        assert lines[line - 1] == ""
        assert lines[line - 2].startswith("- **Polyfilled:**")

    def test_the_bedrock_summary_carries_it_with_the_outcome(self):
        outcome = BedrockSummaryReporter._scan_outcome(
            _model(polyfill_notice(), _refused_entry())
        )

        assert "### Configuration support" in outcome
        assert ONE_REFUSED in outcome
        assert CANARY not in outcome


class TestTheOutcome:
    def test_a_refused_notice_about_the_whole_run_is_not_a_success(self):
        summary = _summary(_model(_refused_entry()))

        assert summary["title"] != "No actionable findings"
        assert summary["tone"] != "success"
        assert summary["title"] == UNSUPPORTED_TITLE
        assert summary["tone"] == "warning"
        assert summary["actionable"] == 0

    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_each_report_carries_that_title(self, test_plugin_context):
        model = _model(_refused_entry())

        assert UNSUPPORTED_TITLE in _html(model, test_plugin_context)
        assert f"**{UNSUPPORTED_TITLE}**" in _markdown(model, test_plugin_context)
        assert UNSUPPORTED_TITLE.upper() in _text(model, test_plugin_context)

    def test_a_clean_run_with_no_refusal_stays_a_success(self):
        summary = _summary(_model(polyfill_notice()))

        assert summary["title"] == "No actionable findings"
        assert summary["tone"] == "success"

    def test_findings_keep_their_stronger_title(self):
        model = clean_model(("warning",))
        model.metadata.support_notices = [_refused_entry()]

        summary = _summary(model)

        assert summary["title"] == "Review required"
        assert summary["tone"] == "danger"
