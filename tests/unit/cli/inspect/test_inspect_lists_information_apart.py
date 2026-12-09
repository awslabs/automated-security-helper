# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash inspect`` lists a result that states no finding as information.

A SARIF result whose ``kind`` is ``pass``, ``notApplicable`` or ``informational``
(SARIF 3.27.9) states no finding when nothing in it reports a problem: its level is
``none`` or not stated, and no ``issue_severity`` it declares is above INFO. The
note ASH writes when nothing scanned a container image is one. The findings table
showed it as an active finding with the severity INFO, and the summary line counted
it among the active findings.

The table now names its severity INFORMATION, and the summary line counts it apart:
``1 active  ·  1 high  ·  1 information``. A suppressed one is still information, not
a suppressed finding.

Two more places still treated the note as a finding. The selected-finding strip named
its state Active, and the detail screen opened with its severity. The strip now says
Information, and the detail screen's first line reads INFORMATION in the muted color
the table gives it. A result that states no finding reads Information on the strip,
the table and the summary line, suppressed or not; its suppression still shows in the
detail screen. Every other line of both screens is unchanged.

A result of such a kind that reports a problem by its level contradicts its kind and
is a finding: each finding dict carries the verdict the whole result gave, and the
screens read it.

In the explorer's table a result that states no finding is listed only under the
Show option Only information, and no Severity value lists one. Every other view, the
one at start included, lists findings alone, and the status bar names how many
results that state no finding it leaves out. Sorted by severity, such a result ranks
after every finding.
"""

from types import SimpleNamespace

import pytest
from rich.console import Console
from textual.widgets import Select, Static

from automated_security_helper.cli.inspect.inspect_findings_app import (
    FindingDetailScreen,
    FindingsExplorerApp,
    _finding_cells,
    _metadata_table,
    _named_finding,
    _summary_line,
    extract_findings,
)
from automated_security_helper.models.vocab import SEVERITY_BUCKETS
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.severity_ladder import (
    is_not_a_finding,
    result_states_no_finding,
)
from automated_security_helper.utils.ui_theme import COLORS

pytestmark = pytest.mark.unit

NOTE = "ASH-container-image-not-scanned"


def _finding(rule_id, severity, kind=None, **extra):
    """A finding dict shaped as ``extract_findings`` builds it, the verdict included."""
    finding = {
        "id": -1,
        "rule_id": rule_id,
        "message": f"result of {rule_id}",
        "level": "none" if severity == "info" else "error",
        "severity": severity,
        "scanner": "bandit",
        "suppressed": False,
    }
    if kind is not None:
        finding["kind"] = kind
    finding["states_no_finding"] = result_states_no_finding(
        {
            "kind": kind,
            "level": finding["level"],
            "properties": {"issue_severity": severity},
        }
    )
    finding.update(extra)
    return finding


def test_the_summary_line_counts_the_note_as_information_not_as_active():
    findings = [
        _finding("B602", "high", "fail"),
        _finding(NOTE, "info", "informational"),
    ]

    assert _summary_line(findings).plain == "1 active  ·  1 high  ·  1 information"


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_every_kind_that_states_no_finding_is_counted_as_information(kind):
    findings = [_finding("B602", "high", "fail"), _finding(NOTE, "info", kind)]

    assert _summary_line(findings).plain.endswith("  ·  1 information")


def test_a_suppressed_note_is_information_and_not_a_suppressed_finding():
    findings = [
        _finding("B602", "high", "fail"),
        _finding(NOTE, "info", "informational", suppressed=True),
    ]

    assert (
        _summary_line(findings).plain
        == "1 active  ·  1 high  ·  1 information (1 suppressed)"
    )


def test_a_finding_that_names_no_kind_is_counted_as_before():
    """Control, green before and after: a dict with no ``kind`` is a finding."""
    findings = [_finding("B602", "high"), _finding("B101", "low")]

    assert _summary_line(findings).plain == "2 active  ·  1 high  ·  1 low"


def test_the_severity_cell_of_the_note_reads_information():
    note = _finding(NOTE, "info", "informational")
    finding = _finding("B602", "high", "fail")

    (note_cell,) = _finding_cells(note, ["severity"])
    (finding_cell,) = _finding_cells(finding, ["severity"])

    assert note_cell.plain == "INFORMATION"
    assert finding_cell.plain == "HIGH"


def _strip_first_line(finding):
    """The selected-finding strip's first line: the rule id, the scanner and the state."""
    return _named_finding(finding, status=True).plain.split("\n")[0]


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_the_strip_names_every_kind_that_states_no_finding_information(kind):
    note = _finding(NOTE, "info", kind)

    assert _strip_first_line(note) == f"{NOTE}  ·  bandit  ·  Information"


@pytest.mark.parametrize("kind", [None, "fail", "open", "review"])
def test_the_strip_of_a_result_that_states_a_finding_still_reads_active(kind):
    """Control, green before and after: a result that names no kind, or a kind that
    asserts a finding, is an active finding."""
    finding = _finding("B602", "high", kind)

    assert _strip_first_line(finding) == "B602  ·  bandit  ·  Active"


def test_a_suppressed_note_reads_information_on_the_strip():
    """A result that states no finding reads Information on the strip, the table and
    the summary line, suppressed or not."""
    note = _finding(NOTE, "info", "informational", suppressed=True)

    assert _strip_first_line(note) == f"{NOTE}  ·  bandit  ·  Information"


def test_the_severity_cell_of_a_suppressed_note_reads_information():
    """Guard: the table already names a suppressed note by its kind."""
    note = _finding(NOTE, "info", "informational", suppressed=True)

    (cell,) = _finding_cells(note, ["severity"])

    assert cell.plain == "INFORMATION"


@pytest.mark.asyncio
async def test_the_detail_screen_still_shows_the_suppression_of_a_note():
    """Guard: the strip names the note Information, and its suppression is still
    shown where the detail is."""
    note = _finding(
        NOTE,
        "info",
        "informational",
        suppressed=True,
        suppression_reason="accepted for this image",
    )
    app = FindingsExplorerApp([note])
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.push_screen(FindingDetailScreen(note))
        await pilot.pause()
        shown = [
            getattr(widget.content, "plain", str(widget.content))
            for widget in app.screen.query(Static)
        ]

    assert "Suppression" in shown
    assert any("accepted for this image" in text for text in shown)


def _pair_findings(kind):
    """The findings ``extract_findings`` builds from a HIGH failing result and a
    result of *kind* at level warning, which reports a problem despite its kind."""
    report = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "t"}},
                    "results": [
                        {
                            "ruleId": "B602",
                            "level": "error",
                            "message": {"text": "a finding"},
                            "properties": {
                                "scanner_details": {"tool_name": "bandit"},
                                "issue_severity": "HIGH",
                            },
                        },
                        {
                            "ruleId": "R-PAIR",
                            "kind": kind,
                            "level": "warning",
                            "message": {"text": "reports a problem despite its kind"},
                            "properties": {
                                "scanner_details": {"tool_name": "bandit"},
                            },
                        },
                    ],
                }
            ],
        }
    )
    return extract_findings(SimpleNamespace(sarif=report))


def _extracted_note():
    """The finding ``extract_findings`` builds from a SARIF model's informational note."""
    report = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "bandit"}},
                    "results": [
                        {
                            "ruleId": NOTE,
                            "kind": "informational",
                            "level": "none",
                            "message": {"text": "image example:1 was not scanned"},
                            "properties": {"scanner_name": "bandit"},
                        }
                    ],
                }
            ],
        }
    )
    (note,) = extract_findings(SimpleNamespace(sarif=report))
    return note


def test_a_note_extract_findings_builds_from_the_model_reads_information():
    """Guard: the dict holds the model's own kind, and both the kind rule and the
    stored verdict read it as a result that states no finding."""
    note = _extracted_note()

    assert is_not_a_finding(note)
    assert note["states_no_finding"] is True
    assert _summary_line([note]).plain == "0 active  ·  1 information"


def _shown(table) -> str:
    console = Console(record=True, width=120)
    console.print(table)
    return console.export_text()


def test_the_detail_context_of_a_note_names_its_kind_and_not_its_severity():
    shown = _shown(_metadata_table(_finding(NOTE, "info", kind="informational")))

    assert "Result kind" in shown
    assert "informational" in shown
    assert "Severity" not in shown


def test_the_detail_context_of_a_finding_still_names_its_severity():
    """Control, green before and after."""
    shown = _shown(_metadata_table(_finding("B602", "high", kind="fail")))

    assert "Severity" in shown
    assert "Result kind" not in shown


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_such_a_pair_is_counted_as_active(kind):
    findings = _pair_findings(kind)

    assert _summary_line(findings).plain == "2 active  ·  1 high  ·  1 medium"


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_such_a_pair_reads_its_severity_in_the_table(kind):
    pair = next(f for f in _pair_findings(kind) if f["rule_id"] == "R-PAIR")

    (cell,) = _finding_cells(pair, ["severity"])

    assert cell.plain == "MEDIUM"


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_such_a_pair_reads_active_on_the_strip(kind):
    pair = next(f for f in _pair_findings(kind) if f["rule_id"] == "R-PAIR")

    assert _strip_first_line(pair) == "R-PAIR  ·  bandit  ·  Active"


#: Pauses to wait for the strip before giving up. Each is one trip through the app's
#: message queue; the strip is normally written within a few.
_STRIP_PAUSES = 200


async def _explorer_strip(app, pilot) -> str:
    """The selected-finding strip's text, read once the explorer has written it.

    The strip is empty until the explorer handles the highlight message of the
    table's first row, which the handler of the Show option's change message
    starts. A pause waits for the messages queued when it began, not for the ones
    their handlers post, so this pauses until the strip holds a finding's text.
    Bounded, so a strip the explorer never writes fails here instead of hanging
    the suite.
    """
    for _ in range(_STRIP_PAUSES):
        await pilot.pause()
        strip = str(app.query_one("#selected_finding", Static).render())
        if strip:
            return strip
    raise AssertionError(
        f"the selected-finding strip held no text after {_STRIP_PAUSES} pauses"
    )


@pytest.mark.asyncio
async def test_the_explorers_selected_finding_strip_names_the_note_information():
    note = _finding(NOTE, "info", "informational")
    app = FindingsExplorerApp([note])
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        # The note is information, which the Show option Only information lists.
        app.query_one("#suppressed_select", Select).value = "information"
        strip = await _explorer_strip(app, pilot)

    assert strip.split("\n")[0] == f"{NOTE}  ·  bandit  ·  Information"


@pytest.mark.asyncio
async def test_the_strip_reads_information_with_an_instant_idle_wait(monkeypatch):
    """The strip test's scenario, with a Pilot whose idle wait ends at once.

    A pause then covers only the messages queued when it began. The explorer writes
    the strip from the handler of the table's highlight message, which the handler
    of the Show option's change message starts, so the strip holds the note some
    pauses after the option changes.
    """

    async def instant_idle_wait(*_args, **_kwargs):
        return None

    monkeypatch.setattr("textual.pilot.wait_for_idle", instant_idle_wait)
    note = _finding(NOTE, "info", "informational")
    app = FindingsExplorerApp([note])
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        # The note is information, which the Show option Only information lists.
        app.query_one("#suppressed_select", Select).value = "information"
        strip = await _explorer_strip(app, pilot)

    assert strip.split("\n")[0] == f"{NOTE}  ·  bandit  ·  Information"


async def _detail_first_line(finding):
    """The detail screen's first line as the Text the screen was built with."""
    app = FindingsExplorerApp([finding])
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.push_screen(FindingDetailScreen(finding))
        await pilot.pause()
        return app.screen.query_one(".detail-severity", Static).content


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
async def test_the_detail_screen_opens_with_information_not_the_severity(kind):
    # A severity above info, so a first line that kept the severity cannot pass for
    # the word, and the verdict of the result stated: the result states no finding.
    note = _finding(NOTE, "medium", kind, states_no_finding=True)

    first = await _detail_first_line(note)

    assert first.plain == "INFORMATION"


@pytest.mark.asyncio
async def test_the_detail_screen_gives_the_note_the_tables_information_style():
    note = _finding(NOTE, "info", "informational")
    (table_cell,) = _finding_cells(note, ["severity"])

    first = await _detail_first_line(note)

    assert str(table_cell.style) in str(first.style)
    assert COLORS["info"] not in str(first.style)


@pytest.mark.asyncio
async def test_the_detail_screen_of_a_finding_still_opens_with_its_severity():
    """Control, green before and after."""
    first = await _detail_first_line(_finding("B602", "high", "fail"))

    assert first.plain == "HIGH"
    assert COLORS["high"] in str(first.style)


def _result(rule_id, *, kind=None, level="error", suppressed=False):
    """A SARIF result for ``extract_findings``; *level* None leaves the level unset."""
    result = {
        "ruleId": rule_id,
        "message": {"text": f"result of {rule_id}"},
        "properties": {"scanner_name": "bandit"},
    }
    if kind is not None:
        result["kind"] = kind
    if level is not None:
        result["level"] = level
    if suppressed:
        result["suppressions"] = [{"kind": "external", "justification": "accepted"}]
    return result


def _extracted(*results):
    """The findings ``extract_findings`` builds from *results*, as the explorer does."""
    report = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "bandit"}}, "results": list(results)}
            ],
        }
    )
    return extract_findings(SimpleNamespace(sarif=report))


def _rows():
    """An active finding, a suppressed finding, a note and a suppressed note."""
    return _extracted(
        _result("B602"),
        _result("B101", level="note", suppressed=True),
        _result(NOTE, kind="informational", level="none"),
        _result("R-NOTE-SUPPRESSED", kind="pass", level="none", suppressed=True),
    )


def _listed(app):
    """The rule ids the explorer's table lists for its current view, in order."""
    app._apply_filters()
    app._apply_sorting()
    return [finding["rule_id"] for finding in app.filtered_findings]


def _status(app):
    """The status bar's text."""
    return str(app.query_one("#status_bar", Static).render())


def test_the_view_at_start_lists_only_the_active_findings():
    """The summary counts one active finding, one suppressed and two information; the
    view at start, Only active, lists the active finding alone."""
    rows = _rows()
    app = FindingsExplorerApp(rows)

    assert _summary_line(rows).plain.startswith(
        "1 active  ·  1 critical  ·  1 suppressed  ·  2 information"
    )
    assert _listed(app) == ["B602"]


def test_only_suppressed_lists_the_suppressed_finding_and_no_note():
    app = FindingsExplorerApp(_rows())
    app.suppression_filter = app.current_filter = "suppressed"
    app.show_suppressed = True

    assert _listed(app) == ["B101"]


def test_all_findings_lists_every_finding_and_no_note():
    app = FindingsExplorerApp(_rows())
    app.show_suppressed = True

    assert _listed(app) == ["B602", "B101"]


def test_only_information_lists_every_result_that_states_no_finding():
    """Suppressed or not, as the summary counts them."""
    app = FindingsExplorerApp(_rows())
    app.suppression_filter = "information"

    assert _listed(app) == [NOTE, "R-NOTE-SUPPRESSED"]


@pytest.mark.asyncio
async def test_the_status_bar_names_the_information_the_view_hides():
    app = FindingsExplorerApp(_rows())
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        at_start = ([f["rule_id"] for f in app.filtered_findings], _status(app))
        app.action_toggle_suppressed()
        await pilot.pause()
        after_h = ([f["rule_id"] for f in app.filtered_findings], _status(app))

    assert at_start == (
        ["B602"],
        "Showing 1 of 4 · Suppressed hidden · 2 information hidden · Enter: details",
    )
    assert after_h == (
        ["B602", "B101"],
        "Showing 2 of 4 · Suppressed visible · 2 information hidden · Enter: details",
    )


@pytest.mark.asyncio
async def test_only_information_is_a_show_option_of_its_own():
    """Only information lists the results that state no finding, and the status bar
    says so; the toggle leaves that view for every finding, and reset restores the
    view at start."""
    app = FindingsExplorerApp(_rows())
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.query_one("#suppressed_select", Select).value = "information"
        await pilot.pause()
        information = ([f["rule_id"] for f in app.filtered_findings], _status(app))
        app.action_toggle_suppressed()
        await pilot.pause()
        toggled = [f["rule_id"] for f in app.filtered_findings]
        app.action_reset_filters()
        await pilot.pause()
        reset = [f["rule_id"] for f in app.filtered_findings]

    assert information == (
        [NOTE, "R-NOTE-SUPPRESSED"],
        "Showing 2 of 4 · Information only · Enter: details",
    )
    assert toggled == ["B602", "B101"]
    assert reset == ["B602"]


@pytest.mark.asyncio
async def test_h_from_only_information_shows_every_finding():
    """Only information hides the suppressed findings, so the toggle shows them,
    whatever the view was before."""
    app = FindingsExplorerApp(_rows())
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.action_toggle_suppressed()
        await pilot.pause()
        app.query_one("#suppressed_select", Select).value = "information"
        await pilot.pause()
        app.action_toggle_suppressed()
        await pilot.pause()
        listed = [f["rule_id"] for f in app.filtered_findings]

    assert listed == ["B602", "B101"]


@pytest.mark.asyncio
async def test_a_view_with_no_information_keeps_its_status_text():
    """Control, green before and after: with no result that states no finding, the
    status bar reads as it did."""
    app = FindingsExplorerApp(_extracted(_result("B602")))
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        status = _status(app)

    assert status == "Showing 1 of 1 · Suppressed hidden · Enter: details"


@pytest.mark.asyncio
async def test_a_view_that_lists_nothing_names_where_its_information_is():
    """A report that holds only the note opens on an empty view, which says where the
    note is listed."""
    note = _result(NOTE, kind="informational", level="none")
    app = FindingsExplorerApp(_extracted(note))
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        empty = str(app.query_one("#empty_findings", Static).render())

    assert empty == (
        "No findings match this view.\n\nPress r to reset filters and search.\n"
        "Set Show to Only information (f shows or hides the filters) to list the "
        "results that state no finding."
    )


def test_a_result_that_states_no_finding_sorts_after_every_finding():
    """By severity such a result has a rank of its own, after every finding: the
    summary counts it in no severity. The note names no level, so the ladder grades the
    model's default level and its severity reads medium."""
    rows = _extracted(
        _result("R-LOW", level="note"),
        _result("R-NOTE-MEDIUM", kind="informational", level=None),
        _result("R-MEDIUM", level="warning"),
    )
    note = next(f for f in rows if f["rule_id"] == "R-NOTE-MEDIUM")
    assert (note["severity"], note["states_no_finding"]) == ("medium", True)
    app = FindingsExplorerApp(rows)
    app.filtered_findings = list(rows)

    app._apply_sorting()

    assert [f["rule_id"] for f in app.filtered_findings] == [
        "R-MEDIUM",
        "R-LOW",
        "R-NOTE-MEDIUM",
    ]


def test_no_severity_value_lists_a_result_that_states_no_finding():
    """Such a result is in no severity. Only information lists both notes, in their
    report order, the one graded medium included; no Severity value lists either,
    while the same value still lists a finding in the view at start."""
    app = FindingsExplorerApp(
        _extracted(
            _result("B602"),
            _result(NOTE, kind="informational", level="none"),
            _result("R-NOTE-MEDIUM", kind="informational", level=None),
        )
    )
    app.suppression_filter = "information"
    assert _listed(app) == [NOTE, "R-NOTE-MEDIUM"]

    for level in SEVERITY_BUCKETS:
        app.severity_filter = f"severity:{level}"
        assert _listed(app) == [], level

    app.suppression_filter = "all"
    app.severity_filter = "severity:critical"
    assert _listed(app) == ["B602"]


def test_a_finding_dict_without_the_stored_verdict_is_a_finding():
    """A dict built without the verdict ``extract_findings`` stores is a finding, so a
    caller's own dict cannot hide a finding as information."""
    note = _finding(NOTE, "info", "informational")
    del note["states_no_finding"]

    assert _summary_line([note]).plain == "1 active  ·  1 info"


def test_an_extracted_note_reads_information_in_its_table_cell():
    (cell,) = _finding_cells(_extracted_note(), ["severity"])

    assert cell.plain == "INFORMATION"


def test_an_extracted_note_reads_information_on_the_strip():
    assert _strip_first_line(_extracted_note()) == f"{NOTE}  ·  bandit  ·  Information"


def test_an_extracted_note_names_its_kind_in_the_detail_context():
    shown = _shown(_metadata_table(_extracted_note()))

    assert "Result kind" in shown
    assert "informational" in shown
    assert "Severity" not in shown


@pytest.mark.asyncio
async def test_an_extracted_note_opens_the_detail_screen_with_information():
    first = await _detail_first_line(_extracted_note())

    assert first.plain == "INFORMATION"


def test_the_information_figure_names_the_suppressed_information_apart():
    findings = [
        _finding("B602", "high", "fail"),
        _finding("B101", "low", "fail", suppressed=True),
        _finding(NOTE, "info", "informational"),
        _finding("R-NOTE-SUPPRESSED", "info", "pass", suppressed=True),
    ]

    assert _summary_line(findings).plain == (
        "1 active  ·  1 high  ·  1 suppressed  ·  2 information (1 suppressed)"
    )
