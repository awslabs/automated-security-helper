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
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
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
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
    _coverage_sections,
)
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
    SANDBOX_FOUND,
    SANDBOX_LINK,
    SANDBOX_MESSAGE,
    clean_model,
    cpu_notice,
    polyfill_notice,
    three_notices_model,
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

#: Text a results file can hold that a report must show and never obey.
HOSTILE = (
    "**bold** [x](y) | @someone <img onerror=alert(1)> red \x1b[31mtext\nnext line"
)


def _summary(model):
    return ReportContentEmitter(model, human_presentation=True).get_scan_summary()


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


#: What a polyfill that recorded something ASH read says on its one line.
FOUND_BY_THE_POLYFILL = "bubblewrap 0.9.0"


def _with_a_scanner_that_did_not_run(model):
    """*model* with a scanner whose dependencies are missing, which a report names."""
    model.scanner_results["npm-audit"] = ScannerTargetStatusInfo(
        status=ScannerStatus.MISSING, dependencies_satisfied=False, duration=0.0
    )
    return model


class TestMarkdown:
    def test_the_section_lists_every_notice_worst_first(self):
        summary = _summary(three_notices_model())

        assert coverage_markdown(summary) == MARKDOWN_SECTION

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
        section = coverage_markdown(_summary(three_notices_model()))
        expected = f"- **Polyfilled:** {POLYFILL_MESSAGE} [Details]({POLYFILL_LINK})"

        lines = [line for line in section.splitlines() if "GuardDog" in line]

        assert lines == [expected]
        # Nothing is nested under it: it is the last line of the section.
        assert section.splitlines()[-1] == expected

    def test_a_polyfilled_notice_keeps_what_it_found_on_its_line(self):
        model = with_notices(
            clean_model(), polyfill_notice(found=FOUND_BY_THE_POLYFILL)
        )

        section = coverage_markdown(_summary(model))

        assert section.splitlines()[-1] == (
            f"- **Polyfilled:** {POLYFILL_MESSAGE} "
            f"Found: {FOUND_BY_THE_POLYFILL} [Details]({POLYFILL_LINK})"
        )

    def test_a_group_with_no_path_is_left_out(self):
        section = coverage_markdown(_summary(three_notices_model()))

        assert section.count(ON_THIS_MACHINE) == 2
        assert section.count(ELSEWHERE) == 1

    def test_the_section_comes_before_the_other_coverage_notices(self):
        model = with_notices(
            _with_a_scanner_that_did_not_run(clean_model()), cpu_notice()
        )

        report = coverage_markdown(_summary(model))

        assert "Scanners needing attention" in report
        assert report.index("### Configuration support") < report.index(
            "Scanners needing attention"
        )

    def test_the_section_is_not_called_a_warning_or_a_list_of_paths(self):
        report = coverage_markdown(_summary(three_notices_model()))

        headings = [line for line in report.splitlines() if line.startswith("#")]
        assert headings == ["### Configuration support"]
        assert "Configuration warning" not in report

    def test_a_supported_run_has_no_section(self, test_plugin_context):
        report = _markdown(clean_model(), test_plugin_context)

        assert "Configuration support" not in report
        assert "Upgrade paths" not in report

    def test_text_from_a_results_file_is_shown_and_not_obeyed(self):
        model = with_notices(clean_model(), cpu_notice(message=HOSTILE, found=HOSTILE))

        section = coverage_markdown(_summary(model))

        assert "\\*\\*bold\\*\\*" in section
        assert "\\[x\\](y)" in section
        assert "\\|" in section
        assert "`@someone`" in section
        assert "&lt;img onerror=alert(1)&gt;" in section
        assert "<img" not in section
        assert "\x1b" not in section
        # The line break is written as an escape, so the notice stays on its line.
        unsupported = [line for line in section.splitlines() if "Unsupported" in line]
        assert len(unsupported) == 1
        assert "next line" in unsupported[0]

    def test_a_docs_reference_that_is_not_a_page_gets_no_link(self):
        model = with_notices(clean_model(), cpu_notice(docs="javascript:run(1)"))

        section = coverage_markdown(_summary(model))

        assert "javascript:" not in section
        assert "Details" not in section


class TestText:
    def test_the_section_lists_every_notice_worst_first(self):
        assert _coverage_sections(three_notices_model()) == TEXT_SECTION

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

    def test_a_polyfilled_notice_is_one_line(self):
        lines = _coverage_sections(three_notices_model())

        assert [line for line in lines if "GuardDog" in line] == [
            f"- [POLYFILLED] {POLYFILL_MESSAGE} Details: {POLYFILL_LINK}"
        ]
        assert lines[-2].startswith("- [POLYFILLED]")

    def test_a_polyfilled_notice_keeps_what_it_found_on_its_line(self):
        model = with_notices(
            clean_model(), polyfill_notice(found=FOUND_BY_THE_POLYFILL)
        )

        lines = _coverage_sections(model)

        assert lines[-2] == (
            f"- [POLYFILLED] {POLYFILL_MESSAGE} "
            f"Found: {FOUND_BY_THE_POLYFILL} Details: {POLYFILL_LINK}"
        )

    def test_the_section_comes_before_the_other_coverage_sections(self, monkeypatch):
        monkeypatch.setattr(
            "automated_security_helper.plugin_modules.ash_builtin.reporters"
            ".text_reporter.inputs_not_scanned",
            lambda model: [("bandit", "a.py", "too large")],
        )

        lines = _coverage_sections(three_notices_model())

        assert "INPUTS NOT SCANNED" in lines
        assert lines.index("CONFIGURATION SUPPORT") < lines.index("INPUTS NOT SCANNED")

    def test_a_supported_run_has_no_section(self, test_plugin_context):
        report = _text(clean_model(), test_plugin_context)

        assert "CONFIGURATION SUPPORT" not in report
        assert _coverage_sections(clean_model()) == []

    def test_text_from_a_results_file_is_shown_and_not_obeyed(self):
        model = with_notices(clean_model(), cpu_notice(message=HOSTILE, found=HOSTILE))

        lines = _coverage_sections(model)

        assert "\x1b" not in "\n".join(lines)
        unsupported = [line for line in lines if line.startswith("- [UNSUPPORTED]")]
        assert len(unsupported) == 1
        assert "next line" in unsupported[0]

    def test_a_docs_reference_that_is_not_a_page_gets_no_link(self):
        model = with_notices(clean_model(), cpu_notice(docs="javascript:run(1)"))

        section = "\n".join(_coverage_sections(model))

        assert "javascript:" not in section
        assert "Details" not in section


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
            _with_a_scanner_that_did_not_run(clean_model()), cpu_notice()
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

        assert "<img onerror" not in report
        assert "&lt;img onerror=alert(1)&gt;" in _html_section(report)
        assert "\x1b" not in report

    def test_a_docs_reference_that_is_not_a_page_gets_no_link(
        self, test_plugin_context
    ):
        model = with_notices(clean_model(), cpu_notice(docs="javascript:run(1)"))

        report = _html(model, test_plugin_context)

        # The scan metadata at the foot of the page dumps what the results hold, the
        # reference included, as escaped text. What must not exist is a link to it.
        assert HTML_SECTION_OPEN in report
        assert 'href="javascript' not in report
        assert ">Details</a>" not in report


class TestTheOtherReportsThatShareTheSection:
    def test_the_bedrock_summary_carries_it_with_the_outcome(self):
        outcome = BedrockSummaryReporter._scan_outcome(
            with_notices(clean_model(), cpu_notice())
        )

        assert "Scan completed on an unsupported configuration" in outcome
        assert "### Configuration support" in outcome
        assert CPU_MESSAGE in outcome


class TestSavedResults:
    def test_a_report_of_saved_results_prints_what_the_scan_recorded(
        self, tmp_path, monkeypatch
    ):
        from automated_security_helper.utils import host_facts

        model = three_notices_model()
        model.ash_config = get_default_config()
        model.save_model(tmp_path)
        loaded = AshAggregatedResults.load_model(
            tmp_path / "ash_aggregated_results.json"
        )

        def _the_host_is_not_read(*args, **kwargs):
            raise AssertionError("a report read the host it was rendered on")

        monkeypatch.setattr(host_facts, "read_host_facts", _the_host_is_not_read)

        assert loaded is not None
        assert _summary(loaded)["support_notices"] == _summary(model)["support_notices"]
        assert MARKDOWN_SECTION in coverage_markdown(_summary(loaded))
        assert "\n".join(TEXT_SECTION) in "\n".join(_coverage_sections(loaded))
