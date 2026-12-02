# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A report links a notice's documentation from ``docs``, never from ``docs_url``.

Why this exists
---------------
A support notice holds its documentation section twice. ``docs`` is the register's
reference (``how-to/supported-configurations.md#host-cpu``), and ``docs_url`` is the
address of the same section that the run which wrote the notice built, there for a
reader of the YAML or JSON results who cannot follow a repository path. The text,
Markdown and HTML reports build their link from ``docs`` alone, and only when it has the
one shape the register writes, so a results file cannot put another page, another
scheme or another host in a link a report prints.

``docs_url`` is as free as any text of a results file. The model keeps what it is given
and does not tie the field to the documentation site, so that a results file from
another release loads. The field is a record and never an input to a report. The tests
plant addresses a results file can hold (another host, a lookalike of the documentation
site's host, a script) and hold each report to the section it prints for the same
notice with the address ASH writes. A results file written before the field existed has
none, loads with none and reports as it did.
"""

from __future__ import annotations

import html
from typing import Any

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    coverage_markdown,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from tests.unit.models._support_notice_helpers import results_file_with_notices
from tests.unit.reporters._support_notice_report_helpers import (
    CPU_LINK,
    clean_model,
    cpu_notice,
    summary_of,
    with_notices,
)

pytestmark = pytest.mark.unit

HTML_SECTION_OPEN = '<div class="notice"><h3>Configuration support</h3>'

#: Addresses a results file can hold in ``docs_url``. The model keeps each one as it
#: is, and no report may turn any of them into a link.
HOSTILE_ADDRESSES = {
    "another host": "https://evil.example/supported-configurations/#host-cpu",
    "a lookalike of the docs host": "https://awslabs.github.io.evil.example/#host-cpu",
    "a script": "javascript:run(1)",
}


def _record(**changes: Any) -> dict[str, Any]:
    """The processor notice as a results file holds it, with ``changes`` applied."""
    return {**cpu_notice().model_dump(mode="json"), **changes}


def _record_without_the_address() -> dict[str, Any]:
    """The processor notice as a file written before ``docs_url`` existed holds it."""
    record = _record()
    record.pop("docs_url", None)
    for path in record["paths"]:
        path.pop("docs_url", None)
    return record


def _record_with_the_address(address: str) -> dict[str, Any]:
    """The processor notice with ``address`` on it and on each of its paths."""
    record = _record(docs_url=address)
    for path in record["paths"]:
        path["docs_url"] = address
    return record


def _read_from_a_file(directory, record):
    """The one notice of a results file that holds ``record``, as a reader loads it."""
    path = results_file_with_notices(directory, record)
    loaded = AshAggregatedResults.load_model(path)
    assert loaded is not None
    notices = loaded.metadata.support_notices
    assert notices, "the file's notice was dropped"
    (notice,) = notices
    return notice


def _read_with_the_address(directory, address):
    """The notice of a results file whose ``docs_url`` says ``address``, as loaded.

    The address is on the notice and on its paths, so a report that ignores it has
    something to ignore.
    """
    notice = _read_from_a_file(directory, _record_with_the_address(address))
    assert notice.docs_url == address
    assert {path.docs_url for path in notice.paths} == {address}
    return notice


def _markdown_of(notice):
    """The notice's section in the Markdown report of a clean scan."""
    model = with_notices(clean_model(), notice)
    return coverage_markdown(summary_of(model))


def _text_of(notice, context):
    """The notice's section in the text report of a clean scan, as its lines."""
    model = with_notices(clean_model(), notice)
    config = TextReporterConfig(options=TextReporterConfigOptions())
    report = TextReporter(context=context, config=config).report(model)
    lines = report.splitlines()
    start = lines.index("CONFIGURATION SUPPORT")
    return lines[start : lines.index("", start) + 1]


def _html_report(notice, context):
    """The HTML report of a clean scan that recorded ``notice``."""
    model = with_notices(clean_model(), notice)
    return HtmlReporter(context=context).report(model)


def _html_section(report):
    """The notice's section of an HTML report, from its heading to its closing div."""
    start = report.index(HTML_SECTION_OPEN)
    return report[start : report.index("</div>", start) + len("</div>")]


class TestANoticeWrittenBeforeTheAddressExisted:
    def test_it_loads_and_holds_no_address(self, tmp_path):
        notice = _read_from_a_file(tmp_path, _record_without_the_address())

        assert notice.docs == cpu_notice().docs
        assert notice.docs_url is None
        assert notice.paths
        assert {path.docs_url for path in notice.paths} == {None}

    def test_its_reports_are_those_of_a_notice_that_has_one(
        self, tmp_path, test_plugin_context
    ):
        notice = _read_from_a_file(tmp_path, _record_without_the_address())
        # The control: the notice it is compared with holds the address ASH writes,
        # which is the link the reports print.
        assert cpu_notice().docs_url == CPU_LINK
        assert notice.docs_url is None

        assert _markdown_of(notice) == _markdown_of(cpu_notice())
        text = _text_of(notice, test_plugin_context)
        assert text == _text_of(cpu_notice(), test_plugin_context)
        section = _html_section(_html_report(notice, test_plugin_context))
        baseline = _html_section(_html_report(cpu_notice(), test_plugin_context))
        assert section == baseline
        assert f'<a href="{CPU_LINK}">Details</a>' in section


@pytest.mark.parametrize(
    "address", HOSTILE_ADDRESSES.values(), ids=list(HOSTILE_ADDRESSES)
)
class TestAnAddressAResultsFileGave:
    def test_the_markdown_report_links_docs_whatever_the_address_says(
        self, tmp_path, address
    ):
        notice = _read_with_the_address(tmp_path, address)

        section = _markdown_of(notice)

        assert section == _markdown_of(cpu_notice())
        assert f"  - [Details]({CPU_LINK})" in section.splitlines()
        assert address not in section

    def test_the_text_report_links_docs_whatever_the_address_says(
        self, tmp_path, test_plugin_context, address
    ):
        notice = _read_with_the_address(tmp_path, address)

        section = _text_of(notice, test_plugin_context)

        assert section == _text_of(cpu_notice(), test_plugin_context)
        assert f"    Details: {CPU_LINK}" in section
        assert address not in "\n".join(section)

    def test_the_html_report_links_docs_whatever_the_address_says(
        self, tmp_path, test_plugin_context, address
    ):
        notice = _read_with_the_address(tmp_path, address)

        report = _html_report(notice, test_plugin_context)

        section = _html_section(report)
        baseline = _html_section(_html_report(cpu_notice(), test_plugin_context))
        assert section == baseline
        assert section.count("<a ") == 1
        assert f'<a href="{CPU_LINK}">Details</a>' in section
        # The scan metadata at the foot of the page dumps what the results hold as
        # escaped text. What must not exist is a link to the address.
        assert f'href="{html.escape(address)}"' not in report
