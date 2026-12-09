# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Markdown, text and HTML reports each carry a "Configuration support" section.

It lists the notices a run recorded, worst first: the level, the sentence, what ASH
found, the ways out on this machine and the ways out elsewhere, and a link to the
documentation. A notice about a polyfill is one line. The section renders whatever the
report's options say, and a run on a supported configuration reads as it always has.
The notices are the run's own record: a report built from saved results prints them as
saved and never reads the host it is rendered on.
"""

import html
import re

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
    BedrockSummaryReporter,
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
    _coverage_sections,
)
from automated_security_helper.utils import host_facts
from tests.unit.reporters._support_notice_report_helpers import (
    ARM64_HOST,
    CI_RUNNER,
    COMPAT_RUNTIME,
    CPU_FOUND,
    CPU_LINK,
    CPU_MESSAGE,
    NEWER_KERNEL,
    POLYFILL_LINK,
    POLYFILL_MESSAGE,
    REFERENCES_THAT_ARE_NOT_A_PAGE,
    SANDBOX_FOUND,
    SANDBOX_LINK,
    SANDBOX_MESSAGE,
    clean_model,
    cpu_notice,
    cpu_notice_with_docs,
    elsewhere_only_notice,
    polyfill_notice,
    summary_of,
    three_notices_in_reverse_model,
    three_notices_model,
    with_a_scanner_that_did_not_run,
    with_notices,
)

pytestmark = pytest.mark.unit

INTRO = (
    "This scan ran on a configuration that ASH supports only in part. "
    "The notices are listed worst first."
)
ON_THIS_MACHINE = "Upgrade paths on this machine"
ELSEWHERE = "Upgrade paths elsewhere (another machine or operating system)"

#: Exactly what ``coverage_markdown`` writes for the three notices of the helpers.
MARKDOWN_SECTION = "\n".join(
    [
        "### Configuration support",
        "",
        INTRO,
        "",
        f"- **Unsupported:** {CPU_MESSAGE}",
        f"  - Found: {CPU_FOUND}",
        f"  - {ON_THIS_MACHINE}:",
        f"    - {COMPAT_RUNTIME}",
        f"  - {ELSEWHERE}:",
        f"    - {ARM64_HOST}",
        f"    - {CI_RUNNER}",
        f"  - [Details]({CPU_LINK})",
        f"- **Degraded:** {SANDBOX_MESSAGE}",
        f"  - Found: {SANDBOX_FOUND}",
        f"  - {ON_THIS_MACHINE}:",
        f"    - {NEWER_KERNEL}",
        f"  - [Details]({SANDBOX_LINK})",
        f"- **Polyfilled:** {POLYFILL_MESSAGE} [Details]({POLYFILL_LINK})",
        "",
    ]
)

#: Exactly the lines the text report's coverage sections hold for them.
TEXT_SECTION = [
    "CONFIGURATION SUPPORT",
    "---------------------",
    INTRO,
    f"- [UNSUPPORTED] {CPU_MESSAGE}",
    f"    Found: {CPU_FOUND}",
    f"    {ON_THIS_MACHINE}:",
    f"      - {COMPAT_RUNTIME}",
    f"    {ELSEWHERE}:",
    f"      - {ARM64_HOST}",
    f"      - {CI_RUNNER}",
    f"    Details: {CPU_LINK}",
    f"- [DEGRADED] {SANDBOX_MESSAGE}",
    f"    Found: {SANDBOX_FOUND}",
    f"    {ON_THIS_MACHINE}:",
    f"      - {NEWER_KERNEL}",
    f"    Details: {SANDBOX_LINK}",
    f"- [POLYFILLED] {POLYFILL_MESSAGE} Details: {POLYFILL_LINK}",
    "",
]

HTML_SECTION_OPEN = '<div class="notice"><h3>Configuration support</h3>'

#: Exactly what the HTML report writes for the three notices of the helpers.
HTML_SECTION = "".join(
    [
        HTML_SECTION_OPEN,
        f"<p>{html.escape(INTRO)}</p>",
        "<ul>",
        f"<li><strong>Unsupported:</strong> {html.escape(CPU_MESSAGE)}",
        "<ul>",
        f"<li>Found: {html.escape(CPU_FOUND)}</li>",
        f"<li>{html.escape(ON_THIS_MACHINE)}:",
        f"<ul><li>{html.escape(COMPAT_RUNTIME)}</li></ul></li>",
        f"<li>{html.escape(ELSEWHERE)}:",
        "<ul>",
        f"<li>{html.escape(ARM64_HOST)}</li>",
        f"<li>{html.escape(CI_RUNNER)}</li>",
        "</ul></li>",
        f'<li><a href="{html.escape(CPU_LINK)}">Details</a></li>',
        "</ul></li>",
        f"<li><strong>Degraded:</strong> {html.escape(SANDBOX_MESSAGE)}",
        "<ul>",
        f"<li>Found: {html.escape(SANDBOX_FOUND)}</li>",
        f"<li>{html.escape(ON_THIS_MACHINE)}:",
        f"<ul><li>{html.escape(NEWER_KERNEL)}</li></ul></li>",
        f'<li><a href="{html.escape(SANDBOX_LINK)}">Details</a></li>',
        "</ul></li>",
        f"<li><strong>Polyfilled:</strong> {html.escape(POLYFILL_MESSAGE)}",
        f' <a href="{html.escape(POLYFILL_LINK)}">Details</a></li>',
        "</ul></div>",
    ]
)

#: Text a results file can hold that a report must show and never obey. Besides markup
#: and a terminal sequence it holds each character a viewer reads as the end of a line:
#: a line feed, a bare carriage return, a line separator, a paragraph separator and the
#: next-line character. It holds the one-character control sequence introducer too. A
#: word follows each of them, so a test can tell on which line the word was printed.
HOSTILE = (
    "**bold** [x](y) | @someone <img onerror=alert(1)> red \x1b[31mtext"
    "\nafter-line-feed"
    "\rafter-carriage-return"
    "\N{LINE SEPARATOR}after-line-separator"
    "\N{PARAGRAPH SEPARATOR}after-paragraph-separator"
    "\x85after-next-line"
    "\x9bafter-control-sequence"
)

#: The word of HOSTILE after each line end, in the order it holds them.
HOSTILE_WORDS = (
    "after-line-feed",
    "after-carriage-return",
    "after-line-separator",
    "after-paragraph-separator",
    "after-next-line",
    "after-control-sequence",
)

#: What HOSTILE holds that must reach no report as it is. The line feed is not among
#: them: the report's own lines end with one.
HOSTILE_CONTROLS = (
    "\x1b",
    "\r",
    "\N{LINE SEPARATOR}",
    "\N{PARAGRAPH SEPARATOR}",
    "\x85",
    "\x9b",
)


def _markdown(model, context, **options):
    config = MarkdownReporterConfig(options=MarkdownReporterConfigOptions(**options))
    return MarkdownReporter(context=context, config=config).report(model)


def _text(model, context, **options):
    config = TextReporterConfig(options=TextReporterConfigOptions(**options))
    return TextReporter(context=context, config=config).report(model)


def _html(model, context):
    return HtmlReporter(context=context).report(model)


def _html_section(report):
    """The "Configuration support" notice, from its heading to the end of its div.

    The page also dumps the scan's metadata at its foot, which holds every text the
    results file recorded as escaped text, so a check for a text anywhere in the page
    cannot tell the notice from that dump.
    """
    start = report.index(HTML_SECTION_OPEN)
    return report[start : report.index("</div>", start) + len("</div>")]


def _text_section(report):
    """The "CONFIGURATION SUPPORT" section of a text report, as its lines.

    From the heading to the blank line that closes it, the last line returned, wherever
    the report puts the section.
    """
    lines = report.splitlines()
    start = lines.index("CONFIGURATION SUPPORT")
    return lines[start : lines.index("", start) + 1]


#: What a polyfill that recorded something ASH read says on its one line.
FOUND_BY_THE_POLYFILL = "bubblewrap 0.9.0"


class TestMarkdown:
    def test_the_section_lists_every_notice_worst_first(self):
        summary = summary_of(three_notices_model())

        assert coverage_markdown(summary) == MARKDOWN_SECTION

    def test_notices_recorded_best_first_are_listed_worst_first(
        self, test_plugin_context
    ):
        report = _markdown(three_notices_in_reverse_model(), test_plugin_context)

        assert report.count("### Configuration support") == 1
        assert MARKDOWN_SECTION in report

    @pytest.mark.parametrize("include_summary", [True, False])
    @pytest.mark.parametrize("compact", [False, True])
    def test_the_section_stays_whatever_the_options_say(
        self, compact, include_summary, test_plugin_context
    ):
        report = _markdown(
            three_notices_model(),
            test_plugin_context,
            compact=compact,
            include_summary=include_summary,
        )

        assert report.count("### Configuration support") == 1
        assert MARKDOWN_SECTION in report

    def test_a_polyfilled_notice_is_one_line(self):
        section = coverage_markdown(summary_of(three_notices_model()))
        expected = f"- **Polyfilled:** {POLYFILL_MESSAGE} [Details]({POLYFILL_LINK})"

        lines = [line for line in section.splitlines() if "GuardDog" in line]

        assert lines == [expected]
        # Nothing is nested under it: it is the last line of the section.
        assert section.splitlines()[-1] == expected

    def test_a_polyfilled_notice_keeps_what_it_found_on_its_line(self):
        model = with_notices(
            clean_model(), polyfill_notice(found=FOUND_BY_THE_POLYFILL)
        )

        section = coverage_markdown(summary_of(model))

        assert section.splitlines()[-1] == (
            f"- **Polyfilled:** {POLYFILL_MESSAGE} "
            f"Found: {FOUND_BY_THE_POLYFILL} [Details]({POLYFILL_LINK})"
        )

    def test_a_group_with_no_path_is_left_out(self):
        section = coverage_markdown(summary_of(three_notices_model()))

        assert section.count(ON_THIS_MACHINE) == 2
        assert section.count(ELSEWHERE) == 1

    def test_ways_out_only_elsewhere_leave_out_the_heading_for_this_machine(self):
        model = with_notices(clean_model(), elsewhere_only_notice())

        lines = coverage_markdown(summary_of(model)).splitlines()

        assert not [line for line in lines if ON_THIS_MACHINE in line]
        assert lines.count(f"  - {ELSEWHERE}:") == 1
        heading = lines.index(f"  - {ELSEWHERE}:")
        assert lines[heading + 1 : heading + 3] == [
            f"    - {ARM64_HOST}",
            f"    - {CI_RUNNER}",
        ]

    def test_the_section_comes_before_the_other_coverage_notices(self):
        model = with_notices(
            with_a_scanner_that_did_not_run(clean_model()), cpu_notice()
        )

        report = coverage_markdown(summary_of(model))

        assert "Scanners needing attention" in report
        assert report.index("### Configuration support") < report.index(
            "Scanners needing attention"
        )

    def test_the_section_is_not_called_a_warning_or_a_list_of_paths(self):
        report = coverage_markdown(summary_of(three_notices_model()))

        headings = [line for line in report.splitlines() if line.startswith("#")]
        assert headings == ["### Configuration support"]
        assert "Configuration warning" not in report

    def test_a_supported_run_has_no_section(self, test_plugin_context):
        report = _markdown(clean_model(), test_plugin_context)

        assert "Configuration support" not in report
        assert "Upgrade paths" not in report

    def test_text_from_a_results_file_is_shown_and_not_obeyed(self):
        model = with_notices(clean_model(), cpu_notice(message=HOSTILE, found=HOSTILE))

        section = coverage_markdown(summary_of(model))

        assert "\\*\\*bold\\*\\*" in section
        assert "\\[x\\](y)" in section
        assert "\\|" in section
        assert "`@someone`" in section
        assert "&lt;img onerror=alert(1)&gt;" in section
        assert "<img" not in section
        for character in HOSTILE_CONTROLS:
            assert character not in section, repr(character)
        # Each line end is written as an escape: the notice and what it found each
        # stay on one line.
        lines = section.splitlines()
        unsupported = [line for line in lines if "Unsupported" in line]
        found = [line for line in lines if "Found:" in line]
        assert len(unsupported) == 1
        assert len(found) == 1
        for word in HOSTILE_WORDS:
            assert word in unsupported[0], word
            assert word in found[0], word

    @pytest.mark.parametrize("docs", REFERENCES_THAT_ARE_NOT_A_PAGE, ids=repr)
    def test_a_docs_reference_that_is_not_a_page_gets_no_link(self, docs):
        model = with_notices(clean_model(), cpu_notice_with_docs(docs))

        section = coverage_markdown(summary_of(model))

        assert "### Configuration support" in section
        assert "Details" not in section
        assert docs.strip() not in section


class TestText:
    def test_the_section_lists_every_notice_worst_first(self, test_plugin_context):
        report = _text(three_notices_model(), test_plugin_context)

        assert _text_section(report) == TEXT_SECTION

    def test_notices_recorded_best_first_are_listed_worst_first(
        self, test_plugin_context
    ):
        report = _text(three_notices_in_reverse_model(), test_plugin_context)

        assert report.count("CONFIGURATION SUPPORT") == 1
        assert _text_section(report) == TEXT_SECTION

    @pytest.mark.parametrize("include_summary", [True, False])
    def test_the_section_stays_in_both_branches(
        self, include_summary, test_plugin_context
    ):
        report = _text(
            three_notices_model(), test_plugin_context, include_summary=include_summary
        )

        assert report.count("CONFIGURATION SUPPORT") == 1
        assert "\n".join(TEXT_SECTION) in report
        assert ("SUMMARY\n-------" in report) is include_summary

    def test_a_polyfilled_notice_is_one_line(self, test_plugin_context):
        lines = _text_section(_text(three_notices_model(), test_plugin_context))

        assert [line for line in lines if "GuardDog" in line] == [
            f"- [POLYFILLED] {POLYFILL_MESSAGE} Details: {POLYFILL_LINK}"
        ]
        assert lines[-2].startswith("- [POLYFILLED]")

    def test_a_polyfilled_notice_keeps_what_it_found_on_its_line(
        self, test_plugin_context
    ):
        model = with_notices(
            clean_model(), polyfill_notice(found=FOUND_BY_THE_POLYFILL)
        )

        lines = _text_section(_text(model, test_plugin_context))

        assert lines[-2] == (
            f"- [POLYFILLED] {POLYFILL_MESSAGE} "
            f"Found: {FOUND_BY_THE_POLYFILL} Details: {POLYFILL_LINK}"
        )

    def test_ways_out_only_elsewhere_leave_out_the_heading_for_this_machine(
        self, test_plugin_context
    ):
        model = with_notices(clean_model(), elsewhere_only_notice())

        lines = _text_section(_text(model, test_plugin_context))

        assert not [line for line in lines if ON_THIS_MACHINE in line]
        assert lines.count(f"    {ELSEWHERE}:") == 1
        heading = lines.index(f"    {ELSEWHERE}:")
        assert lines[heading + 1 : heading + 3] == [
            f"      - {ARM64_HOST}",
            f"      - {CI_RUNNER}",
        ]

    def test_the_section_comes_before_the_other_coverage_sections(
        self, monkeypatch, test_plugin_context
    ):
        monkeypatch.setattr(
            "automated_security_helper.plugin_modules.ash_builtin.reporters"
            ".text_reporter.inputs_not_scanned",
            lambda model: [("bandit", "a.py", "too large")],
        )

        lines = _text(three_notices_model(), test_plugin_context).splitlines()

        assert "INPUTS NOT SCANNED" in lines
        assert lines.index("CONFIGURATION SUPPORT") < lines.index("INPUTS NOT SCANNED")

    def test_a_supported_run_has_no_section(self, test_plugin_context):
        report = _text(clean_model(), test_plugin_context)

        assert "CONFIGURATION SUPPORT" not in report
        assert _coverage_sections(clean_model()) == []

    def test_text_from_a_results_file_is_shown_and_not_obeyed(
        self, test_plugin_context
    ):
        model = with_notices(clean_model(), cpu_notice(message=HOSTILE, found=HOSTILE))

        report = _text(model, test_plugin_context)

        # No raw line end or control character reaches the printed report, so none of
        # them splits a line or starts a terminal sequence.
        for character in HOSTILE_CONTROLS:
            assert character not in report, repr(character)
        # Each line end is written as an escape: the notice and what it found each stay
        # on one printed line, and each holds every word the results file put after a
        # line end. A line end left raw would leave a word on a line of its own.
        lines = _text_section(report)
        unsupported = [line for line in lines if line.startswith("- [UNSUPPORTED]")]
        found = [line for line in lines if line.startswith("    Found:")]
        assert len(unsupported) == 1
        assert len(found) == 1
        for word in HOSTILE_WORDS:
            assert word in unsupported[0], word
            assert word in found[0], word

    @pytest.mark.parametrize("docs", REFERENCES_THAT_ARE_NOT_A_PAGE, ids=repr)
    def test_a_docs_reference_that_is_not_a_page_gets_no_link(
        self, docs, test_plugin_context
    ):
        model = with_notices(clean_model(), cpu_notice_with_docs(docs))

        section = "\n".join(_text_section(_text(model, test_plugin_context)))

        assert "Details" not in section
        assert docs.strip() not in section


class TestHtml:
    def test_one_notice_div_lists_every_notice_worst_first(self, test_plugin_context):
        report = _html(three_notices_model(), test_plugin_context)

        assert report.count(HTML_SECTION_OPEN) == 1
        order = [
            report.index(f"<strong>{level}:</strong>")
            for level in ("Unsupported", "Degraded", "Polyfilled")
        ]
        assert order == sorted(order)

    def test_the_notice_holds_exactly_what_the_run_recorded(self, test_plugin_context):
        report = _html(three_notices_model(), test_plugin_context)

        assert _html_section(report) == HTML_SECTION

    def test_notices_recorded_best_first_are_listed_worst_first(
        self, test_plugin_context
    ):
        report = _html(three_notices_in_reverse_model(), test_plugin_context)

        assert report.count(HTML_SECTION_OPEN) == 1
        assert _html_section(report) == HTML_SECTION

    def test_each_part_of_a_notice_is_listed(self, test_plugin_context):
        section = _html_section(_html(three_notices_model(), test_plugin_context))

        for text in (
            CPU_MESSAGE,
            CPU_FOUND,
            COMPAT_RUNTIME,
            ARM64_HOST,
            CI_RUNNER,
            SANDBOX_MESSAGE,
            SANDBOX_FOUND,
            NEWER_KERNEL,
            POLYFILL_MESSAGE,
            ON_THIS_MACHINE,
            ELSEWHERE,
        ):
            assert html.escape(text) in section, text
        for link in (CPU_LINK, SANDBOX_LINK, POLYFILL_LINK):
            assert f'<a href="{link}">Details</a>' in section

    def test_ways_out_only_elsewhere_leave_out_the_heading_for_this_machine(
        self, test_plugin_context
    ):
        model = with_notices(clean_model(), elsewhere_only_notice())
        ways_out = (
            f"<li>{html.escape(ELSEWHERE)}:"
            f"<ul><li>{html.escape(ARM64_HOST)}</li>"
            f"<li>{html.escape(CI_RUNNER)}</li></ul></li>"
        )

        section = _html_section(_html(model, test_plugin_context))

        assert html.escape(ON_THIS_MACHINE) not in section
        assert section.count(html.escape(ELSEWHERE)) == 1
        assert ways_out in section

    def test_a_polyfilled_notice_is_one_list_item(self, test_plugin_context):
        report = _html(three_notices_model(), test_plugin_context)

        item = re.search(r"<li><strong>Polyfilled:</strong>(.*?)</li>", report)

        assert item is not None
        assert "<ul>" not in item.group(1)
        assert html.escape(POLYFILL_MESSAGE) in item.group(1)
        assert f'<a href="{POLYFILL_LINK}">Details</a>' in item.group(1)

    def test_a_polyfilled_notice_keeps_what_it_found_in_its_item(
        self, test_plugin_context
    ):
        model = with_notices(
            clean_model(), polyfill_notice(found=FOUND_BY_THE_POLYFILL)
        )

        report = _html(model, test_plugin_context)

        item = re.search(r"<li><strong>Polyfilled:</strong>(.*?)</li>", report)
        assert item is not None
        assert "<ul>" not in item.group(1)
        assert f" Found: {FOUND_BY_THE_POLYFILL}" in item.group(1)

    def test_the_notice_sits_in_the_masthead_with_the_others(self, test_plugin_context):
        report = _html(three_notices_model(), test_plugin_context)

        assert report.index(HTML_SECTION_OPEN) < report.index('<a href="#findings">')

    def test_the_notice_comes_before_the_other_coverage_notices(
        self, test_plugin_context
    ):
        model = with_notices(
            with_a_scanner_that_did_not_run(clean_model()), cpu_notice()
        )

        report = _html(model, test_plugin_context)

        other = "<h3>Scanners needing attention</h3>"
        assert other in report
        assert report.index(HTML_SECTION_OPEN) < report.index(other)

    def test_a_supported_run_has_no_notice(self, test_plugin_context):
        report = _html(clean_model(), test_plugin_context)

        assert "Configuration support" not in report

    def test_text_from_a_results_file_is_shown_and_not_obeyed(
        self, test_plugin_context
    ):
        model = with_notices(clean_model(), cpu_notice(message=HOSTILE, found=HOSTILE))

        report = _html(model, test_plugin_context)
        section = _html_section(report)

        assert "<img onerror" not in report
        assert "&lt;img onerror=alert(1)&gt;" in section
        assert "\x1b" not in report
        # Each line end is written as an escape, so none is left raw in the notice, and
        # the word printed after each one is there twice: in the sentence and in what
        # it found.
        for character in ("\n", *HOSTILE_CONTROLS):
            assert character not in section, repr(character)
        for word in HOSTILE_WORDS:
            assert section.count(word) == 2, word

    @pytest.mark.parametrize("docs", REFERENCES_THAT_ARE_NOT_A_PAGE, ids=repr)
    def test_a_docs_reference_that_is_not_a_page_gets_no_link(
        self, docs, test_plugin_context
    ):
        model = with_notices(clean_model(), cpu_notice_with_docs(docs))

        report = _html(model, test_plugin_context)

        # The scan metadata at the foot of the page dumps what the results hold, the
        # reference included, as escaped text. What must not exist is a link to it.
        assert HTML_SECTION_OPEN in report
        assert "<a " not in _html_section(report)
        assert f'href="{html.escape(docs)}"' not in report
        assert ">Details</a>" not in report


class TestTheOtherReportsThatShareTheSection:
    def test_the_bedrock_summary_carries_it_with_the_outcome(self):
        outcome = BedrockSummaryReporter._scan_outcome(
            with_notices(clean_model(), cpu_notice())
        )

        assert "Scan completed on an unsupported configuration" in outcome
        assert "### Configuration support" in outcome
        assert CPU_MESSAGE in outcome


def _guard_against_reading_the_host(monkeypatch):
    """Make any read of the machine a report is rendered on fail, and keep a record.

    ``read_host_facts`` is replaced, for a caller that looks it up when it calls it. The
    process-wide reader reads the host through ``Sources``, so it is made unreachable as
    well: a caller that imported the function earlier meets a ``Sources`` that raises.
    Each attempt is recorded too, for a caller that catches the error.
    """
    attempts = []

    def refuse(*args, **kwargs):
        attempts.append((args, kwargs))
        raise AssertionError("a report read the host it was rendered on")

    monkeypatch.setattr(host_facts, "read_host_facts", refuse)
    monkeypatch.setattr(host_facts, "_PROCESS_READER", None)
    monkeypatch.setattr(host_facts, "Sources", refuse)
    return attempts


class TestSavedResults:
    def test_a_report_of_saved_results_prints_what_the_scan_recorded(
        self, tmp_path, monkeypatch, test_plugin_context
    ):
        # In place before the results are saved and loaded, so that no step of the
        # round trip reads the host either.
        host_reads = _guard_against_reading_the_host(monkeypatch)

        model = three_notices_model()
        model.ash_config = get_default_config()
        model.save_model(tmp_path)
        loaded = AshAggregatedResults.load_model(
            tmp_path / "ash_aggregated_results.json"
        )

        assert loaded is not None
        recorded = summary_of(model)["support_notices"]
        assert summary_of(loaded)["support_notices"] == recorded
        assert MARKDOWN_SECTION in coverage_markdown(summary_of(loaded))
        assert "\n".join(TEXT_SECTION) in _text(loaded, test_plugin_context)
        assert host_reads == []
