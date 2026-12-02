# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The data chooses how a support notice is laid out, at every level.

A notice with ways out lists them under its sentence, each group under its heading, with
what ASH found and the link to the documentation beside them. A notice with none is one
line that carries the found text and the link. The level does not decide it: a polyfilled
notice that carries upgrade paths lists them in the HTML, Markdown and text reports, and
an unsupported or degraded notice with none is one line, as a polyfilled one is.
"""

import html

import pytest

from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    coverage_markdown,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from tests.unit.reporters._support_notice_report_helpers import (
    ARM64_HOST,
    CI_RUNNER,
    COMPAT_RUNTIME,
    CPU_FOUND,
    CPU_LINK,
    CPU_MESSAGE,
    POLYFILL_LINK,
    POLYFILL_MESSAGE,
    SANDBOX_FOUND,
    SANDBOX_LINK,
    SANDBOX_MESSAGE,
    clean_model,
    cpu_notice,
    polyfill_notice,
    sandbox_notice,
    with_notices,
)

pytestmark = pytest.mark.unit

ON_THIS_MACHINE = "Upgrade paths on this machine"
ELSEWHERE = "Upgrade paths elsewhere (another machine or operating system)"
HERE_WAY = "Install bubblewrap so GuardDog runs in its own kernel sandbox."
THERE_WAY = "Run the scan in CI on a runner that ships bubblewrap."
HTML_SECTION_OPEN = '<div class="notice"><h3>Configuration support</h3>'

HERE = {
    "id": "bubblewrap-install",
    "group": "this-machine",
    "kind": "same-os",
    "summary": HERE_WAY,
    "docs": "how-to/supported-configurations.md#bubblewrap-install",
}
THERE = {
    "id": "bubblewrap-ci",
    "group": "elsewhere",
    "kind": "ci-runner",
    "summary": THERE_WAY,
    "docs": "how-to/supported-configurations.md#bubblewrap-ci",
}

#: Each combination of groups: the paths, and the (heading, sentences) the report lists.
COMBINATIONS = {
    "both-groups": (
        [HERE, THERE],
        [(ON_THIS_MACHINE, [HERE_WAY]), (ELSEWHERE, [THERE_WAY])],
    ),
    "this-machine-only": ([HERE], [(ON_THIS_MACHINE, [HERE_WAY])]),
    "elsewhere-only": ([THERE], [(ELSEWHERE, [THERE_WAY])]),
}


def _summary(model):
    return ReportContentEmitter(model, human_presentation=True).get_scan_summary()


def _text(model, context):
    config = TextReporterConfig(options=TextReporterConfigOptions())
    return TextReporter(context=context, config=config).report(model)


def _html_section(report):
    start = report.index(HTML_SECTION_OPEN)
    return report[start : report.index("</div>", start) + len("</div>")]


def _markdown_block(label, message, found, groups, link):
    lines = [f"- **{label}:** {message}"]
    if found:
        lines.append(f"  - Found: {found}")
    for heading, sentences in groups:
        lines.append(f"  - {heading}:")
        lines.extend(f"    - {sentence}" for sentence in sentences)
    lines.append(f"  - [Details]({link})")
    return "\n".join(lines)


def _text_block(label, message, found, groups, link):
    lines = [f"- [{label.upper()}] {message}"]
    if found:
        lines.append(f"    Found: {found}")
    for heading, sentences in groups:
        lines.append(f"    {heading}:")
        lines.extend(f"      - {sentence}" for sentence in sentences)
    lines.append(f"    Details: {link}")
    return "\n".join(lines)


def _html_item(label, message, found, groups, link):
    nested = f"<li>Found: {html.escape(found)}</li>" if found else ""
    for heading, sentences in groups:
        listed = "".join(f"<li>{html.escape(sentence)}</li>" for sentence in sentences)
        nested += f"<li>{html.escape(heading)}:<ul>{listed}</ul></li>"
    nested += f'<li><a href="{link}">Details</a></li>'
    return f"<li><strong>{label}:</strong> {html.escape(message)}<ul>{nested}</ul></li>"


class TestAPolyfilledNoticeThatCarriesPaths:
    @pytest.mark.parametrize("combination", sorted(COMBINATIONS))
    def test_the_markdown_report_lists_them(self, combination):
        paths, groups = COMBINATIONS[combination]
        model = with_notices(clean_model(), polyfill_notice(paths=paths))

        section = coverage_markdown(_summary(model))

        block = _markdown_block(
            "Polyfilled", POLYFILL_MESSAGE, None, groups, POLYFILL_LINK
        )
        assert block in section
        assert section.count(ON_THIS_MACHINE) == int(ON_THIS_MACHINE in block)
        assert section.count(ELSEWHERE) == int(ELSEWHERE in block)

    @pytest.mark.parametrize("combination", sorted(COMBINATIONS))
    def test_the_text_report_lists_them(self, combination, test_plugin_context):
        paths, groups = COMBINATIONS[combination]
        model = with_notices(clean_model(), polyfill_notice(paths=paths))

        report = _text(model, test_plugin_context)

        block = _text_block("Polyfilled", POLYFILL_MESSAGE, None, groups, POLYFILL_LINK)
        assert block in report

    @pytest.mark.parametrize("combination", sorted(COMBINATIONS))
    def test_the_html_report_lists_them(self, combination, test_plugin_context):
        paths, groups = COMBINATIONS[combination]
        model = with_notices(clean_model(), polyfill_notice(paths=paths))

        section = _html_section(HtmlReporter(context=test_plugin_context).report(model))

        item = _html_item("Polyfilled", POLYFILL_MESSAGE, None, groups, POLYFILL_LINK)
        assert item in section

    def test_what_it_found_sits_beside_the_paths(self, test_plugin_context):
        paths, groups = COMBINATIONS["both-groups"]
        found = "bubblewrap 0.9.0"
        model = with_notices(clean_model(), polyfill_notice(found=found, paths=paths))

        markdown = coverage_markdown(_summary(model))
        text = _text(model, test_plugin_context)

        assert (
            _markdown_block(
                "Polyfilled", POLYFILL_MESSAGE, found, groups, POLYFILL_LINK
            )
            in markdown
        )
        assert (
            _text_block("Polyfilled", POLYFILL_MESSAGE, found, groups, POLYFILL_LINK)
            in text
        )


class TestTheLayoutFollowsTheDataAtEveryLevel:
    @pytest.mark.parametrize("level", ["unsupported", "degraded", "polyfilled"])
    def test_the_same_paths_are_laid_out_the_same_at_each_level(
        self, level, test_plugin_context
    ):
        groups = [
            (ON_THIS_MACHINE, [COMPAT_RUNTIME]),
            (ELSEWHERE, [ARM64_HOST, CI_RUNNER]),
        ]
        model = with_notices(clean_model(), cpu_notice(level=level))
        label = level.capitalize()

        markdown = coverage_markdown(_summary(model))
        text = _text(model, test_plugin_context)

        expected = _markdown_block(label, CPU_MESSAGE, CPU_FOUND, groups, CPU_LINK)
        assert expected in markdown
        expected = _text_block(label, CPU_MESSAGE, CPU_FOUND, groups, CPU_LINK)
        assert expected in text

    def test_an_unsupported_notice_with_no_path_is_one_line(self, test_plugin_context):
        model = with_notices(clean_model(), cpu_notice(paths=[]))

        markdown = coverage_markdown(_summary(model))
        text = _text(model, test_plugin_context)
        section = _html_section(HtmlReporter(context=test_plugin_context).report(model))

        line = (
            f"- **Unsupported:** {CPU_MESSAGE} Found: {CPU_FOUND} [Details]({CPU_LINK})"
        )
        assert line in markdown.splitlines()
        line = f"- [UNSUPPORTED] {CPU_MESSAGE} Found: {CPU_FOUND} Details: {CPU_LINK}"
        assert line in text.splitlines()
        item = (
            f"<li><strong>Unsupported:</strong> {html.escape(CPU_MESSAGE)} "
            f"Found: {html.escape(CPU_FOUND)} "
            f'<a href="{html.escape(CPU_LINK)}">Details</a></li>'
        )
        assert item in section
        assert "<ul><li>" not in section.split("<ul>", 1)[1]

    def test_a_degraded_notice_with_no_path_is_one_line(self):
        model = with_notices(clean_model(), sandbox_notice(paths=[]))

        markdown = coverage_markdown(_summary(model))

        line = (
            f"- **Degraded:** {SANDBOX_MESSAGE} Found: {SANDBOX_FOUND} "
            f"[Details]({SANDBOX_LINK})"
        )
        assert line in markdown.splitlines()

    def test_a_polyfilled_notice_with_no_path_stays_one_line(self):
        model = with_notices(clean_model(), polyfill_notice())

        markdown = coverage_markdown(_summary(model))

        line = f"- **Polyfilled:** {POLYFILL_MESSAGE} [Details]({POLYFILL_LINK})"
        assert line in markdown.splitlines()
        assert markdown.splitlines()[-1] == line
