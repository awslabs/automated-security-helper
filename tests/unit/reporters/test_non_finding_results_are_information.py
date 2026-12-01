# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A result that states no finding is listed as information and counted nowhere.

A SARIF result whose ``kind`` is ``pass``, ``notApplicable`` or ``informational``
(SARIF 3.27.9) states no finding when nothing in it reports a problem: its level is
``none`` or not stated, and no ``issue_severity`` it declares is above INFO. The
note ASH writes when nothing scanned a container image is one. The reports listed it
and graded it like a finding: at the ``ALL`` threshold it was an actionable card, a
row of the findings overview, a line of the detailed findings and a count in the
headline.

The CSV and flat JSON reports now keep its row and name its kind in ``result_kind``.
The HTML, Markdown and text reports list it under Information: never as a card,
never in the findings overview, never in a total.

The model is one bandit result and the note, graded at ``ALL``, the threshold at
which the note reaches the gate; at the default threshold it is below it either way.
"""

import csv
import io
import json
from pathlib import Path

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
    CsvReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.flatjson_reporter import (
    FlatJSONReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.github_ghas_reporter import (
    GHASReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    MarkdownReporter,
    MarkdownReporterConfig,
    MarkdownReporterConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.utils.scanner_thresholds import without_scanner_thresholds

pytestmark = pytest.mark.unit

NOTE = "ASH-container-image-not-scanned"
MESSAGE = "container image example:1 was not scanned"


def _model(
    *,
    scanner_rows: bool = True,
    with_note: bool = True,
    note_message: str = MESSAGE,
) -> AshAggregatedResults:
    """One bandit result, and the note ASH writes when nothing scanned an image.

    With *scanner_rows* the model has a bandit row, as a scan has; without it the
    model has no scanner rows, as imported SARIF has.
    """
    bandit = {
        "ruleId": "B602",
        "level": "error",
        "message": {"text": "subprocess call with shell=True"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/app.py"},
                    "region": {"startLine": 3},
                }
            }
        ],
    }
    if scanner_rows:
        bandit["properties"] = {"scanner_name": "bandit"}
    results = [bandit]
    if with_note:
        results.append(
            {
                "ruleId": NOTE,
                "kind": "informational",
                "level": "none",
                "message": {"text": note_message},
            }
        )
    model = AshAggregatedResults()
    model.ash_config = get_default_config()
    without_scanner_thresholds(model)
    model.ash_config.global_settings.severity_threshold = "ALL"
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "bandit"}}, "results": results}],
        }
    )
    if scanner_rows:
        model.additional_reports["bandit"] = {
            "source": {"scanner_name": "bandit", "status": "PASSED", "duration": 1.0}
        }
    return model


def _emitter(**options) -> ReportContentEmitter:
    return ReportContentEmitter(_model(**options), human_presentation=True)


def _by_rule(emitter: ReportContentEmitter) -> dict:
    return {vuln.rule_id: vuln for vuln in emitter.flat_vulns}


# --- CSV and flat JSON ----------------------------------------------------------


def test_the_csv_report_keeps_the_row_and_names_its_kind(test_plugin_context):
    text = CsvReporter(context=test_plugin_context).report(_model())

    rows = list(csv.DictReader(io.StringIO(text)))

    assert [(row["rule_id"], row.get("result_kind")) for row in rows] == [
        ("B602", "fail"),
        (NOTE, "informational"),
    ]


def test_the_csv_column_follows_every_older_column(test_plugin_context):
    text = CsvReporter(context=test_plugin_context).report(_model())

    header = next(csv.reader(io.StringIO(text)))

    assert header[-2:] == ["correlation_id", "result_kind"]


def test_the_csv_header_of_a_report_with_no_findings_ends_the_same_way(
    test_plugin_context,
):
    text = CsvReporter(context=test_plugin_context).report(AshAggregatedResults())

    header = next(csv.reader(io.StringIO(text)))

    assert header[-2:] == ["correlation_id", "result_kind"]


def test_the_flat_json_report_keeps_both_findings_and_names_the_kind(
    test_plugin_context,
):
    text = FlatJSONReporter(context=test_plugin_context).report(_model())

    findings = json.loads(text)["findings"]

    assert [(row["rule_id"], row.get("result_kind")) for row in findings] == [
        ("B602", "fail"),
        (NOTE, "informational"),
    ]


def test_the_csv_and_flat_json_rows_of_the_note_keep_its_severity(
    test_plugin_context,
):
    """Control, green before and after: the two flat reports keep the note's
    severity beside its kind."""
    csv_rows = list(
        csv.DictReader(
            io.StringIO(CsvReporter(context=test_plugin_context).report(_model()))
        )
    )
    flat_rows = json.loads(
        FlatJSONReporter(context=test_plugin_context).report(_model())
    )["findings"]

    (csv_note,) = [row for row in csv_rows if row["rule_id"] == NOTE]
    (flat_note,) = [row for row in flat_rows if row["rule_id"] == NOTE]
    for note in (csv_note, flat_note):
        assert (note["severity"], note["result_kind"]) == ("INFO", "informational")


def test_the_changelog_gives_no_severity_only_to_the_human_listings():
    """The entry gives the columns of the HTML, Markdown and text listings, which
    show no severity, to those listings alone, and says that the CSV and flat JSON
    rows keep their severity."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert "`result_kind` and no severity: the HTML report" not in changelog
    assert (
        "each with its scanner, rule, message, file and `result_kind` and no "
        "severity." in changelog
    )
    assert (
        "The CSV and flat JSON rows keep it, with its severity, and gain a "
        "`result_kind` field." in changelog
    )


def test_the_changelog_names_the_inputs_whose_exit_code_changes():
    """At the default threshold the exit code changes for a result of these kinds
    that declares no ``issue_severity`` naming an ASH severity: at level ``note``
    with a rule score from 4.0 to 10, at level ``warning`` or ``error`` with a score
    above 0 and below 4.0, and with a ``null`` level; the entry names all three."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert "`MEDIUM`, the exit code does not change." not in changelog
    assert "the exit code changes for one input:" not in changelog
    assert (
        "At the default threshold, `MEDIUM`, the exit code therefore changes for a "
        "result of these kinds that is not suppressed and declares no "
        "`issue_severity` that names an ASH severity: at level `note` with a rule "
        "score from 4.0 to 10 it now fails that threshold, and at level `warning` or "
        "`error` with a score above 0 and below 4.0 it no longer does. It also "
        "changes for one that sets its level to `null`. It states no finding, yet its "
        "severity reads `MEDIUM`, so it failed that threshold, and it no longer "
        "does." in changelog
    )


def test_the_changelog_grades_a_reporting_result_by_its_rules_score():
    """A result of these kinds that reports a problem is graded as a failing result
    is, by its rule's ``security-severity`` when it declares no ASH severity, which
    ASH did not read for these kinds before; the entry says so and no longer says
    that such a result is graded as before."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert "is a finding, graded as before:" not in changelog
    assert (
        "A result of such a kind that does report a problem is a finding, graded as "
        "a failing result is: by its `issue_severity` when that names an ASH "
        "severity, otherwise by its rule's `security-severity` score, which ASH now "
        "reads for these kinds too, otherwise by its level." in changelog
    )


def test_the_changelog_says_when_junit_writes_an_error():
    """JUnit writes an error only for a kind that asserts a finding or a level of
    ``error`` or ``warning``, and skips every ``notApplicable`` result; the entry
    says so and no longer says that JUnit grades each result by its level."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert "JUnit grades each result by its level" not in changelog
    assert (
        "JUnit writes an error only for a result whose kind is `fail`, `open` or "
        "`review` or whose level is `error` or `warning`, and it writes a "
        "`notApplicable` result as a skipped case at any level, so a result of these "
        "kinds that the exit code counts is not written as an error when its level "
        "is `note`, `none` or `null`, or when its kind is "
        "`notApplicable`." in changelog
    )


def test_the_changelog_says_where_the_explorer_lists_such_a_result():
    """The entry says that ``ash inspect findings`` lists a result that states no
    finding only under its Show filter's Only information, where no Severity value
    lists it, and that every other view leaves it out."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert "`ash inspect findings` counts it as information. The CSV" not in changelog
    assert (
        "`ash inspect findings` counts it as information. It lists such a result only "
        "when its Show filter is set to Only information, and no Severity value lists "
        "one; every other view, the one shown at start included, leaves it out, and "
        "the status bar's `Showing N of M` line names how many it hides." in changelog
    )


def test_the_changelog_says_ghas_now_takes_such_a_result_that_reports_a_problem(
    test_plugin_context,
):
    """A result of kind pass, notApplicable or informational that reports a problem
    by its level or its declared ``issue_severity`` is in the GitHub code scanning
    file, at its level and without its kind; one that states no finding is not. The
    file used to leave out every result whose kind is not fail. The entry says so."""
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )
    assert (
        "The GitHub code scanning export now holds a result of kind `pass`, "
        "`notApplicable` or `informational` whose level or `issue_severity` reports "
        "a problem, at its level and without its kind; it used to leave out every "
        "result whose kind is not `fail`." in changelog
    )

    results = [
        {"ruleId": rule, "kind": "pass", "level": level, "message": {"text": rule}}
        for rule, level in (("R-LEVEL", "warning"), ("R-NONE", "none"))
    ]
    results.append(
        {
            "ruleId": "R-SEVERITY",
            "kind": "pass",
            "level": "none",
            "message": {"text": "R-SEVERITY"},
            "properties": {"issue_severity": "HIGH"},
        }
    )
    model = AshAggregatedResults()
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ASH"}}, "results": results}],
        }
    )

    document = GHASReporter(context=test_plugin_context).report(model)
    (run,) = json.loads(document)["runs"]
    uploaded = {result["ruleId"]: result for result in run["results"]}
    assert sorted(uploaded) == ["R-LEVEL", "R-SEVERITY"]
    assert [uploaded[rule]["level"] for rule in ("R-LEVEL", "R-SEVERITY")] == [
        "warning",
        "none",
    ]
    assert all("kind" not in result for result in uploaded.values())


def test_the_changelog_says_where_suppressed_information_is_named():
    changelog = " ".join(
        (Path(__file__).resolve().parents[3] / "CHANGELOG.md")
        .read_text(encoding="utf-8")
        .split()
    )

    assert (
        "in no suppressed figure; `ash inspect findings` names how many are suppressed "
        "beside its information figure, as in `2 information (1 suppressed)`, and the "
        "scan summary prints a line for each scanner that holds such results)"
        in changelog
    )


# --- the emitter ----------------------------------------------------------------


def test_the_note_has_a_disposition_of_its_own():
    emitter = _emitter()
    rows = _by_rule(emitter)

    assert emitter.disposition(rows["B602"]).value == "actionable"
    assert emitter.disposition(rows[NOTE]).value == "information"


def test_the_note_is_not_actionable_even_where_everything_else_is():
    emitter = _emitter()
    rows = _by_rule(emitter)

    assert emitter.is_finding_actionable(rows["B602"])
    assert not emitter.is_finding_actionable(rows[NOTE])


def test_the_findings_overview_leaves_the_note_out():
    overview = _emitter().get_findings_overview()

    assert [row["rule_id"] for row in overview] == ["B602"]


def test_the_information_overview_lists_the_note_alone():
    overview = _emitter().get_information_overview()

    assert [row["rule_id"] for row in overview] == [NOTE]


def test_the_detailed_findings_and_their_count_leave_the_note_out():
    emitter = _emitter()

    assert [row["rule_id"] for row in emitter.get_detailed_findings()] == ["B602"]
    assert emitter.actionable_finding_count() == 1


def test_a_summary_with_no_scanner_rows_counts_the_note_nowhere():
    summary = _emitter(scanner_rows=False).get_scan_summary()

    assert summary["actionable"] == 1
    assert summary["counts"]["info"] == 0


# --- HTML -----------------------------------------------------------------------


def test_the_html_report_has_one_card_for_the_one_finding(test_plugin_context):
    document = HtmlReporter(context=test_plugin_context).report(_model())

    assert document.count('<article class="finding-card"') == 1
    assert 'data-status="information"' not in document


def test_the_html_report_lists_the_note_in_a_section_of_its_own(test_plugin_context):
    document = HtmlReporter(context=test_plugin_context).report(_model())

    assert 'id="information"' in document
    assert document.index('id="findings"') < document.index('id="information"')
    section = document.split('id="information"', 1)[1].split("</section>", 1)[0]
    assert NOTE in section
    assert "B602" not in section


def test_the_html_finding_count_is_the_cards_it_holds():
    emitter = _emitter()

    assert HtmlReporter._shown_finding_count(emitter) == 1


def test_a_report_with_no_such_result_has_no_information_section(test_plugin_context):
    """Control, green before and after: the page is the one it always was."""
    document = HtmlReporter(context=test_plugin_context).report(_model(with_note=False))

    assert 'id="information"' not in document
    assert document.count('<article class="finding-card"') == 1


# --- Markdown and text ----------------------------------------------------------


def _markdown(context, model) -> str:
    options = MarkdownReporterConfigOptions(
        include_findings_table=True, include_detailed_findings=True
    )
    reporter = MarkdownReporter(
        context=context, config=MarkdownReporterConfig(options=options)
    )
    return reporter.report(model)


def _text(context, model) -> str:
    options = TextReporterConfigOptions(
        include_findings_table=True, include_detailed_findings=True
    )
    return TextReporter(
        context=context, config=TextReporterConfig(options=options)
    ).report(model)


def test_the_markdown_report_lists_the_note_after_the_overview_and_not_in_it(
    test_plugin_context,
):
    text = _markdown(test_plugin_context, _model())

    assert "## Information" in text
    overview_at = text.index("## Findings overview")
    information_at = text.index("## Information")
    assert overview_at < information_at
    overview = text[overview_at:information_at]
    assert "B602" in overview
    assert NOTE not in overview
    assert NOTE in text[information_at:]


def test_the_markdown_report_counts_the_note_in_no_total(test_plugin_context):
    text = _markdown(test_plugin_context, _model())

    assert "Showing 1 of 1 actionable findings" in text


def test_the_text_report_lists_the_note_after_the_overview_and_not_in_it(
    test_plugin_context,
):
    text = _text(test_plugin_context, _model())

    heading = "\nINFORMATION\n-----------\n"
    assert heading in text
    overview_at = text.index("FINDINGS OVERVIEW")
    information_at = text.index(heading)
    assert overview_at < information_at
    # The text table cuts a rule id to the 15 characters of its column.
    cut = NOTE[:15]
    overview = text[overview_at:information_at]
    assert "B602" in overview
    assert cut not in overview
    assert cut in text[information_at:]


# --- the information row --------------------------------------------------------


def test_the_information_rows_name_the_message_and_the_kind_and_no_severity():
    (row,) = _emitter().get_information_overview()

    assert set(row) == {"scanner", "rule_id", "message", "file_path", "result_kind"}
    assert row["message"] == MESSAGE
    assert row["result_kind"] == "informational"


def test_an_information_message_is_cut_to_two_hundred_characters():
    (row,) = _emitter(note_message="x" * 1000).get_information_overview()

    assert row["message"] == "x" * 200


def test_the_html_information_section_shows_the_message_and_the_kind(
    test_plugin_context,
):
    document = HtmlReporter(context=test_plugin_context).report(_model())

    section = document.split('id="information"', 1)[1].split("</section>", 1)[0]
    assert '<th scope="col">Message</th>' in section
    assert '<th scope="col">Result kind</th>' in section
    assert f"<td>{MESSAGE}</td>" in section
    assert "<td>informational</td>" in section


def test_the_markdown_information_table_shows_the_message_and_no_severity(
    test_plugin_context,
):
    text = _markdown(test_plugin_context, _model())

    section = text[text.index("## Information") :].split("\n## ", 1)[0]
    assert "| Scanner | Rule ID | Message | File | Result kind |" in section
    assert "was not scanned" in section
    assert "informational" in section
    assert "| INFO |" not in section


def test_the_text_information_table_shows_the_message_and_no_severity(
    test_plugin_context,
):
    text = _text(test_plugin_context, _model())

    heading = "\nINFORMATION\n-----------\n"
    section = text[text.index(heading) :].split("DETAILED FINDINGS", 1)[0]
    assert MESSAGE in section
    assert "Result kind" in section
    assert not any(line.startswith("INFO ") for line in section.splitlines())


def test_with_default_options_the_markdown_and_text_reports_list_no_information(
    test_plugin_context,
):
    """Guard: the Information table is part of the findings table, which is off
    by default in both reports."""
    markdown = MarkdownReporter(
        context=test_plugin_context,
        config=MarkdownReporterConfig(options=MarkdownReporterConfigOptions()),
    ).report(_model())
    text = TextReporter(
        context=test_plugin_context,
        config=TextReporterConfig(options=TextReporterConfigOptions()),
    ).report(_model())

    assert "## Information" not in markdown
    assert "\nINFORMATION\n-----------\n" not in text


def test_the_findings_table_option_describes_the_information_table():
    markdown = MarkdownReporterConfigOptions.model_fields["include_findings_table"]
    text = TextReporterConfigOptions.model_fields["include_findings_table"]

    assert "an Information table" in markdown.description
    assert "an INFORMATION table" in text.description


def test_the_image_page_ties_the_markdown_and_text_listing_to_the_table_option():
    page = (
        Path(__file__).resolve().parents[3]
        / "docs"
        / "content"
        / "how-to"
        / "scan-container-images.md"
    )
    text = " ".join(page.read_text(encoding="utf-8").split())

    assert "the HTML, Markdown and text reports list it under Information" not in text
    assert "only when their `include_findings_table` option is on" in text


# --- a result that contradicts its kind ----------------------------------------


def _single_model(
    kind: str, level: str, *, threshold: str, scanner: str | None = None
) -> AshAggregatedResults:
    """One result of *kind* at *level*, under *threshold*, and nothing else."""
    result = {
        "ruleId": "R-ONE",
        "kind": kind,
        "level": level,
        "message": {"text": "the one result"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/app.py"},
                    "region": {"startLine": 3},
                }
            }
        ],
    }
    if scanner:
        result["properties"] = {"scanner_name": scanner}
    model = AshAggregatedResults()
    model.ash_config = get_default_config()
    without_scanner_thresholds(model)
    model.ash_config.global_settings.severity_threshold = threshold
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "bandit"}}, "results": [result]}],
        }
    )
    if scanner:
        model.additional_reports[scanner] = {
            "source": {"scanner_name": scanner, "status": "PASSED", "duration": 1.0}
        }
    return model


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_a_result_whose_level_reports_a_problem_is_a_card_and_not_information(
    test_plugin_context, kind
):
    """A result that contradicts its kind is a finding: at MEDIUM the page holds a
    card for it, the information rows leave it out and the actionable count is 1."""
    model = _single_model(kind, "warning", threshold="MEDIUM")
    emitter = ReportContentEmitter(model, human_presentation=True)

    document = HtmlReporter(context=test_plugin_context).report(model)

    assert document.count('<article class="finding-card"') == 1
    assert emitter.get_information_overview() == []
    assert emitter.actionable_finding_count() == 1


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_a_scanner_named_note_is_counted_in_no_scanner_row_total(kind):
    """Guard: a result that states no finding and names its scanner is in no
    figure of that scanner's row, so the summary's info and actionable figures
    stay 0 at ALL."""
    model = _single_model(kind, "none", threshold="ALL", scanner="bandit")

    summary = ReportContentEmitter(model, human_presentation=True).get_scan_summary()

    assert summary["actionable"] == 0
    assert summary["counts"]["info"] == 0
