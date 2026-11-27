"""The SARIF report a workspace project's own run wrote, read back for its verdict.

Every case starts from a report holding three results, makes ONE element wrong,
and asserts that the other results are counted and carried, and that what is
left out is named.
"""

import json
import os

import pytest

from automated_security_helper.models.workspace import ProjectRunStatus
from automated_security_helper.workspace.execution import (
    _last_wins_first_run_results,
    _verdict_results,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
    DEEP_TEXT,
    deep_report_text,
    parse_overflows_on_deep_text,
    sarif_report,
    sarif_result,
    verdict_inputs,
)
from tests.unit.workspace.test_execution import (
    FakeOrchestrator,
    _make_workspace,
    _run,
)

pytestmark = pytest.mark.unit

REPORT = sarif_report([sarif_result(1), sarif_result(2), sarif_result(3)])
MODEL_IDS = ["model-1", "model-2", "model-3", "model-4"]


@pytest.fixture(autouse=True)
def _reset_fake():
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}
    yield
    FakeOrchestrator.built = []
    FakeOrchestrator.behaviour = {}


def _read(tmp_path, *, text=None, data=None):
    results, run, project_output, project = verdict_inputs(
        tmp_path, text=text, data=data
    )
    return _verdict_results(results, run, project_output, project)


def _ids(entries):
    return [entry["ruleId"] for entry in entries]


def test_the_unmutated_report_counts_every_result(tmp_path, capture):
    entries = _read(tmp_path, text=json_text(REPORT))

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert_no_ash_warning(capture)


def test_a_result_that_is_not_an_object_is_named_and_the_rest_are_counted(
    tmp_path, capture
):
    report = with_value_at(REPORT, "/runs/0/results/1", "not an object")

    entries = _read(tmp_path, text=json_text(report))

    assert _ids(entries) == ["rule-1", "rule-3"]
    assert_ash_warning_naming(
        capture,
        "Project 'api'",
        "ash.sarif",
        "1 result(s) that are not objects",
        "runs[0].results 1",
    )


def test_a_result_that_is_not_an_object_is_never_echoed(tmp_path, capture):
    report = with_value_at(REPORT, "/runs/0/results/1", CANARY)

    entries = _read(tmp_path, text=json_text(report))

    assert _ids(entries) == ["rule-1", "rule-3"]
    assert_ash_warning_naming(capture, "runs[0].results 1")
    assert_not_echoed(ash_messages(capture))


def test_a_report_whose_runs_is_not_a_list_falls_back_to_the_scans_results(
    tmp_path, capture
):
    entries = _read(tmp_path, text=json_text(with_value_at(REPORT, "/runs", {})))

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(
        capture, "Project 'api'", "carries no run to count its verdict from"
    )


def test_a_report_with_an_empty_runs_list_falls_back_to_the_scans_results(
    tmp_path, capture
):
    entries = _read(tmp_path, text=json_text(with_value_at(REPORT, "/runs", [])))

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(capture, "carries no run")


def _results_set_to(value):
    """REPORT with its first run's ``results`` written as *value*."""
    return with_value_at(REPORT, "/runs/0/results", value)


@pytest.mark.parametrize(
    "report",
    [
        pytest.param(_results_set_to({"r": 1}), id="mapping"),
        pytest.param(_results_set_to(CANARY), id="text"),
        pytest.param(without_member(REPORT, "/runs/0/results"), id="missing"),
        pytest.param(_results_set_to(None), id="null"),
        pytest.param(_results_set_to(False), id="false"),
        pytest.param(_results_set_to(0), id="zero"),
        pytest.param(_results_set_to(""), id="empty-text"),
    ],
)
def test_a_first_run_with_no_results_list_counts_the_scans_results_and_says_so(
    tmp_path, capture, report
):
    entries = _read(tmp_path, text=json_text(report))

    # What the first run holds in place of a list cannot be counted, so the
    # scan's own results are counted: none is lost to a zero, and the report is
    # named once.
    assert _ids(entries) == MODEL_IDS
    assert len(ash_warnings(capture)) == 1
    assert_ash_warning_naming(
        capture,
        "Project 'api'",
        "ash.sarif",
        "runs[0].results",
        "counted from the scan's own results",
    )
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("value", [True, 7], ids=["true", "non-zero-number"])
def test_a_first_run_whose_results_cannot_be_iterated_fails_naming_the_field(
    tmp_path, capture, value
):
    report = with_value_at(REPORT, "/runs/0/results", value)

    with pytest.raises(ValueError) as excinfo:
        _read(tmp_path, text=json_text(report))

    assert "runs[0].results" in str(excinfo.value)
    assert_ash_warning_naming(capture, "Project 'api'", "runs[0].results")


def test_a_project_whose_first_run_results_is_true_is_recorded_as_failed(
    tmp_path, capture
):
    report = with_value_at(REPORT, "/runs/0/results", True)

    outcome = _scan_one_project(tmp_path, report)

    entry = outcome.payload.projects[0]
    assert entry.status is ProjectRunStatus.FAILED
    assert "runs[0].results" in str(entry.error)


def test_a_repeated_results_key_ending_in_true_fails_naming_the_field(
    tmp_path, capture
):
    text = json_text_with_repeated_member(REPORT, "/runs/0/results", True)

    with pytest.raises(ValueError) as excinfo:
        _read(tmp_path, text=text)

    assert "runs[0].results" in str(excinfo.value)
    assert "appears more than once" not in str(excinfo.value)
    assert_ash_warning_naming(capture, "Project 'api'", "runs[0].results")


def test_a_repeated_key_elsewhere_still_falls_back_when_results_can_be_counted(
    tmp_path, capture
):
    text = json_text_with_repeated_member(REPORT, "/runs/0/results/1/ruleId", "rule-x")

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS


def test_an_empty_results_list_counts_zero_without_a_warning(tmp_path, capture):
    entries = _read(
        tmp_path, text=json_text(with_value_at(REPORT, "/runs/0/results", []))
    )

    assert entries == []
    assert_no_ash_warning(capture)


def test_a_level_outside_the_set_is_carried_as_written(tmp_path, capture):
    report = with_value_at(REPORT, "/runs/0/results/1/level", "bogus")

    entries = _read(tmp_path, text=json_text(report))

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert entries[1]["level"] == "bogus"


def test_a_huge_message_is_carried_whole(tmp_path):
    report = with_value_at(
        REPORT, "/runs/0/results/1/message/text", oversized_text(1024 * 1024)
    )

    entries = _read(tmp_path, text=json_text(report))

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert len(entries[1]["message"]["text"]) == 1024 * 1024 + 1


def test_a_lone_surrogate_in_a_message_is_carried_as_written(tmp_path):
    text = json_text_with_lone_surrogate_at(REPORT, "/runs/0/results/1/message/text")

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert entries[1]["message"]["text"] == "finding 2" + LONE_SURROGATE


def test_undecodable_bytes_fall_back_to_the_scans_results_and_say_so(tmp_path, capture):
    data = (
        json_text(REPORT)
        .encode("ascii")
        .replace(b"finding 2", b"find" + UNDECODABLE_UTF8 + b"ing 2")
    )

    entries = _read(tmp_path, data=data)

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(
        capture, "could not read its SARIF report ash.sarif to count its verdict"
    )


def test_a_truncated_report_falls_back_to_the_scans_results_and_says_so(
    tmp_path, capture
):
    text = cut_inside(json_text(REPORT), '"finding 2"')

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(capture, "could not read its SARIF report")


def _says_the_report_is_nested_too_deep(capture):
    """One line names the report, why it was not read and what is counted
    instead, and nothing the report holds is repeated in any message."""
    assert len(ash_warnings(capture)) == 1
    assert_ash_warning_naming(
        capture,
        "Project 'api'",
        "could not read its SARIF report ash.sarif",
        "nested deeper than the parser reads",
        "counted from the scan's own results",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_report_nested_past_the_parser_counts_the_scans_results_and_says_why(
    tmp_path, capture, monkeypatch
):
    """Fails if the line says only what the parser raised, or if the overflow
    ends the project's scan instead of falling back as an unreadable report does."""
    parse_overflows_on_deep_text(monkeypatch)
    report = with_value_at(REPORT, "/runs/0/results/1/message/text", CANARY)
    text = deep_report_text(report)
    assert DEEP_TEXT in text
    assert CANARY in text

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS
    _says_the_report_is_nested_too_deep(capture)


def test_a_repeated_key_before_a_part_nested_past_the_parser_is_read_the_same_way(
    tmp_path, capture, monkeypatch
):
    """The repeat closes before the deep part, so the helper's first read stops
    at it and its second read overflows: the same fallback and the same line."""
    parse_overflows_on_deep_text(monkeypatch)
    report = with_value_at(REPORT, "/runs/0/results/1/message/text", CANARY)
    text = deep_report_text(report, repeated=("/runs/0/results/1/ruleId", "rule-x"))
    assert DEEP_TEXT in text
    assert CANARY in text

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS
    _says_the_report_is_nested_too_deep(capture)


def test_the_last_value_reading_of_a_report_nested_past_the_parser_is_none(
    tmp_path, monkeypatch
):
    """Fails if the overflow leaves ``_last_wins_first_run_results`` instead of
    reading as ``None``, which counts as nothing to refuse."""
    parse_overflows_on_deep_text(monkeypatch)
    _, _, project_output, _ = verdict_inputs(tmp_path, text=deep_report_text(REPORT))
    target = project_output / "reports" / "ash.sarif"

    assert _last_wins_first_run_results(target) is None


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            with_member(REPORT, "/runs/0/results/1", "extra", 1), id="element"
        ),
        pytest.param(with_member(REPORT, "", "extra", 1), id="top-level"),
    ],
)
def test_keys_the_reader_does_not_define_are_carried_as_written(
    tmp_path, capture, document
):
    entries = _read(tmp_path, text=json_text(document))

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert_no_ash_warning(capture)


def test_a_repeated_runs_key_is_not_read_and_the_scans_results_are_counted(
    tmp_path, capture
):
    text = json_text_with_repeated_member(
        REPORT,
        "/runs",
        [{"tool": {"driver": {"name": "ASH"}}, "results": [sarif_result(9)]}],
    )

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(
        capture,
        "Project 'api'",
        "could not read its SARIF report ash.sarif",
        "'runs' appears more than once",
        "at the top level",
    )


def test_a_repeated_key_inside_a_result_is_not_read_and_is_named(tmp_path, capture):
    text = json_text_with_repeated_member(REPORT, "/runs/0/results/1/ruleId", "rule-x")

    entries = _read(tmp_path, text=text)

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(
        capture,
        "'ruleId' appears more than once",
        "in the object at /runs/0/results/1",
    )


def test_later_runs_are_left_out_and_the_warning_counts_what_they_held(
    tmp_path, capture
):
    report = sarif_report(
        [sarif_result(1), sarif_result(2), sarif_result(3)],
        [sarif_result(4)],
        [sarif_result(5), sarif_result(6)],
    )

    entries = _read(tmp_path, text=json_text(report))

    assert _ids(entries) == ["rule-1", "rule-2", "rule-3"]
    assert_ash_warning_naming(
        capture,
        "Project 'api'",
        "carries 3 runs",
        "counts only the first",
        "runs[1] to runs[2]",
        "3 result(s)",
    )


def test_a_name_that_is_not_a_file_in_reports_is_never_read(tmp_path, capture):
    results, run, project_output, project = verdict_inputs(
        tmp_path, report_name="../ash.sarif"
    )
    stray = sarif_report([{**sarif_result(1), "ruleId": CANARY}])
    write_text(project_output / "ash.sarif", json_text(stray))

    entries = _verdict_results(results, run, project_output, project)

    assert _ids(entries) == MODEL_IDS


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_report_that_is_a_link_is_never_read_through_the_link(tmp_path, capture):
    results, run, project_output, project = verdict_inputs(tmp_path)
    elsewhere = write_text(
        tmp_path / "elsewhere.sarif",
        json_text(sarif_report([{**sarif_result(1), "ruleId": CANARY}])),
    )
    (project_output / "reports" / "ash.sarif").symlink_to(elsewhere)

    entries = _verdict_results(results, run, project_output, project)

    assert _ids(entries) == MODEL_IDS
    assert_ash_warning_naming(capture, "Project 'api'", "rather than through the link")


def _scan_one_project(tmp_path, written, model=None):
    from tests.unit.workspace.test_execution import _sarif

    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"))
    FakeOrchestrator.behaviour["api"] = {
        "sarif": model if model is not None else _sarif(level="error", count=4),
        "written_sarif": written,
    }
    return _run(tmp_path, plan)


def _carried(outcome):
    parsed = json.loads(outcome.results_path.read_text(encoding="utf-8"))
    return [r["ruleId"] for run in parsed["sarif"]["runs"] for r in run["results"]]


def test_a_second_run_is_left_out_of_the_count_and_the_unified_file_and_named(
    tmp_path, capture
):
    two_runs = sarif_report([sarif_result(1), sarif_result(2)], [sarif_result(3)])

    outcome = _scan_one_project(tmp_path, two_runs, model=two_runs)

    entry = outcome.payload.projects[0]
    assert entry.status is ProjectRunStatus.COMPLETED, entry.error
    assert entry.finding_count == 2
    assert _carried(outcome) == ["rule-1", "rule-2"]
    assert_ash_warning_naming(
        capture, "carries 2 runs", "counts only the first", "runs[1]", "1 result(s)"
    )


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_linked_project_output_fails_that_project_and_not_its_sibling(
    tmp_path, capture
):
    from tests.unit.workspace.test_execution import _sarif

    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"), ("web", "MEDIUM"))
    projects = tmp_path / "out" / "projects"
    projects.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (projects / "api").symlink_to(elsewhere, target_is_directory=True)
    FakeOrchestrator.behaviour["web"] = {"sarif": _sarif(level="error", count=1)}

    outcome = _run(tmp_path, plan)

    by_project = {entry.project: entry for entry in outcome.payload.projects}
    assert by_project["api"].status is ProjectRunStatus.FAILED
    assert by_project["web"].status is ProjectRunStatus.COMPLETED
    assert_ash_warning_naming(capture, "Project 'api' was not scanned")
