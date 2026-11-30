"""The scanner status summary names every entry or value it cannot read.

The summary lists each scanner ASH considered, with the ones that did not run.
An entry that is not an object, a flag it cannot read, a dependency flag that a
missing scanner does not record, a reason that is not text, a document that is
not an object and a repeated key are said once per version of the file, and the
other scanners' entries are unchanged. A file it cannot read as UTF-8 JSON
(bytes that are not UTF-8, text that does not parse), a link and a named pipe
read as empty here and say nothing of their own: the other view of the same
file names them.
"""

import os
import sys

import pytest

from automated_security_helper.core.resource_management import scan_tracking
from automated_security_helper.core.resource_management.error_handling import (
    MCPResourceError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    returns_within,
    symlink_where_allowed,
    with_undecodable_inside,
    write_aggregated_text,
)

pytestmark = pytest.mark.unit

SUMMARY_DOCUMENT = {
    "scanner_results": {
        "bandit": {
            "status": "PASSED",
            "excluded": False,
            "dependencies_satisfied": True,
        },
        "grype": {
            "status": "MISSING",
            "excluded": False,
            "dependencies_satisfied": False,
            "missing_reason": "grype was not found",
        },
        "checkov": {
            "status": "SKIPPED",
            "excluded": True,
            "dependencies_satisfied": True,
            "skipped_reason": "disabled in the configuration",
        },
    },
    "sarif": {"version": "2.1.0", "runs": []},
}

EMPTY = {"scanner_statuses": {}, "skipped_scanners": []}


@pytest.fixture(autouse=True)
def _fresh_record(monkeypatch):
    monkeypatch.setattr(scan_tracking, "_REPORTED_UNREADABLE", set(), raising=False)


def summary_of(tmp_path, document=None, text=None):
    out = tmp_path / "ash_output"
    path = write_aggregated_text(out, text if text is not None else json_text(document))
    return scan_tracking.summarize_scanner_statuses(out), path, out


def control(tmp_path):
    return summary_of(tmp_path / "control", SUMMARY_DOCUMENT)[0]


def test_the_control_answers_every_entry(tmp_path, capture):
    got = control(tmp_path)
    assert got["scanner_statuses"]["bandit"] == {
        "status": "PASSED",
        "excluded": False,
        "dependencies_satisfied": True,
    }
    assert got["skipped_scanners"] == [
        {
            "scanner": "grype",
            "status": "MISSING",
            "reason": "missing_dependencies",
            "detail": "grype was not found",
        },
        {
            "scanner": "checkov",
            "status": "SKIPPED",
            "reason": "excluded_by_configuration",
            "detail": "disabled in the configuration",
        },
    ]
    assert_no_ash_warning(capture)


def scanner_view(scan):
    """Each scanner's source target as the progress view of a scan reads it."""
    return {
        name: (
            targets["source"].status.value,
            targets["source"].finding_count,
            dict(targets["source"].severity_counts),
        )
        for name, targets in scan.scanners.items()
    }


def test_an_entry_that_is_not_an_object_is_left_out_and_named(tmp_path, capture):
    """Two readings of one file. The summary leaves the one entry out and keeps
    the others. The progress view does the same: the other scanners read as in
    the control and the scan completes, and the entry is named once, by its type
    and not its value."""
    expected = control(tmp_path)
    control_scan = scan_tracking.create_scan_progress_from_files(
        "scan-1", tmp_path / "control" / "ash_output"
    )
    capture.clear()
    mutated = with_value_at(SUMMARY_DOCUMENT, "/scanner_results/grype", CANARY)
    got, path, out = summary_of(tmp_path / "case", mutated)
    assert_mapping_survives(
        expected["scanner_statuses"], got["scanner_statuses"], bad_key="grype"
    )
    assert "grype" not in got["scanner_statuses"]
    assert_siblings_survive(
        expected["skipped_scanners"],
        got["skipped_scanners"],
        bad_index=0,
        key=lambda entry: entry["scanner"],
    )
    assert_ash_warning_naming(
        capture,
        str(path),
        "scanner_results['grype']",
        "left out of the scanner status summary",
    )
    assert_not_echoed(ash_messages(capture))
    scan = scan_tracking.create_scan_progress_from_files("scan-1", out)
    assert scan.status == "completed"
    assert set(control_scan.scanners) == {"bandit", "grype", "checkov"}
    assert scanner_view(scan) == {
        name: view
        for name, view in scanner_view(control_scan).items()
        if name != "grype"
    }
    named = [
        record.getMessage()
        for record in ash_warnings(capture)
        if "scanner_results['grype'] must be an object, found str"
        in record.getMessage()
    ]
    assert len(named) == 1 and str(path) in named[0]
    # The progress view names the entry's type only: its WARNING, now in the
    # capture beside the summary's, and the scan's message hold no value.
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed([scan.error_message])


def test_an_entry_with_no_status_is_kept_as_written(tmp_path, capture):
    mutated = without_member(SUMMARY_DOCUMENT, "/scanner_results/grype/status")
    got, _path, _out = summary_of(tmp_path, mutated)
    assert got["scanner_statuses"]["grype"] == {
        "status": None,
        "excluded": False,
        "dependencies_satisfied": False,
    }
    assert "grype" not in [e["scanner"] for e in got["skipped_scanners"]]
    assert_no_ash_warning(capture)


def test_an_empty_entry_is_kept_as_written(tmp_path, capture):
    mutated = with_value_at(SUMMARY_DOCUMENT, "/scanner_results/grype", {})
    got, _path, _out = summary_of(tmp_path, mutated)
    assert got["scanner_statuses"]["grype"] == {
        "status": None,
        "excluded": False,
        "dependencies_satisfied": True,
    }
    assert_no_ash_warning(capture)


def test_a_status_word_that_is_misspelled_is_kept_as_written(tmp_path, capture):
    mutated = with_value_at(SUMMARY_DOCUMENT, "/scanner_results/grype/status", "MISING")
    got, _path, _out = summary_of(tmp_path, mutated)
    assert got["scanner_statuses"]["grype"]["status"] == "MISING"
    assert [e["scanner"] for e in got["skipped_scanners"]] == ["checkov"]
    assert_no_ash_warning(capture)


def test_a_flag_that_is_out_of_range_reads_as_its_default_and_is_named(
    tmp_path, capture
):
    mutated = with_value_at(
        SUMMARY_DOCUMENT, "/scanner_results/grype/dependencies_satisfied", 7
    )
    got, path, _out = summary_of(tmp_path, mutated)
    assert got["scanner_statuses"]["grype"]["dependencies_satisfied"] is False
    assert got["skipped_scanners"][0]["reason"] == "missing_dependencies"
    assert_ash_warning_naming(
        capture,
        str(path),
        "dependencies_satisfied of scanner_results['grype']",
        "reads it as False",
    )


def test_a_flag_that_is_out_of_range_on_a_scanner_that_ran_reads_as_satisfied(
    tmp_path, capture
):
    expected = control(tmp_path)
    capture.clear()
    mutated = with_value_at(
        SUMMARY_DOCUMENT, "/scanner_results/bandit/dependencies_satisfied", 7
    )
    got, path, _out = summary_of(tmp_path / "case", mutated)
    assert got["scanner_statuses"]["bandit"]["dependencies_satisfied"] is True
    assert got["scanner_statuses"] == expected["scanner_statuses"]
    assert got["skipped_scanners"] == expected["skipped_scanners"]
    assert_ash_warning_naming(
        capture,
        str(path),
        "dependencies_satisfied of scanner_results['bandit']",
        "reads it as True",
    )


def test_a_missing_scanner_with_no_dependency_flag_reads_as_missing_dependencies(
    tmp_path, capture
):
    expected = control(tmp_path)
    capture.clear()
    mutated = without_member(
        SUMMARY_DOCUMENT, "/scanner_results/grype/dependencies_satisfied"
    )
    got, path, out = summary_of(tmp_path / "case", mutated)
    assert got["scanner_statuses"]["grype"]["dependencies_satisfied"] is False
    assert got["skipped_scanners"][0]["reason"] == "missing_dependencies"
    # Every other entry, and this one's detail, read as the control reads them.
    assert got == expected
    # A second poll of the same version of the file says nothing more.
    assert scan_tracking.summarize_scanner_statuses(out) == expected
    warnings = ash_warnings(capture)
    assert len(warnings) == 1, [record.getMessage() for record in warnings]
    assert_ash_warning_naming(
        capture,
        str(path),
        "dependencies_satisfied of scanner_results['grype']",
        "is not recorded",
        "reads it as False",
    )


@pytest.mark.parametrize(
    "scanner, status",
    [
        pytest.param("bandit", "PASSED", id="passed"),
        pytest.param("bandit", "FAILED", id="failed"),
        pytest.param("checkov", "SKIPPED", id="skipped"),
        pytest.param("bandit", 7, id="a-status-that-is-not-text"),
    ],
)
def test_an_absent_dependency_flag_on_any_other_status_reads_as_satisfied(
    tmp_path, capture, scanner, status
):
    recorded = with_value_at(
        SUMMARY_DOCUMENT, f"/scanner_results/{scanner}/status", status
    )
    expected, _path, _out = summary_of(tmp_path / "recorded", recorded)
    capture.clear()
    absent = without_member(
        recorded, f"/scanner_results/{scanner}/dependencies_satisfied"
    )
    got, _path, out = summary_of(tmp_path / "absent", absent)
    assert got["scanner_statuses"][scanner]["dependencies_satisfied"] is True
    assert got == expected
    assert scan_tracking.summarize_scanner_statuses(out) == expected
    assert_no_ash_warning(capture)


def test_a_very_long_reason_is_kept(tmp_path, capture):
    reason = "x" * (1 << 20)
    mutated = with_value_at(
        SUMMARY_DOCUMENT, "/scanner_results/grype/missing_reason", reason
    )
    got, _path, _out = summary_of(tmp_path, mutated)
    assert got["skipped_scanners"][0]["detail"] == reason
    assert_no_ash_warning(capture)


def test_a_reason_with_a_lone_surrogate_is_shown_as_an_escape(tmp_path, capture):
    text = json_text_with_lone_surrogate_at(
        SUMMARY_DOCUMENT, "/scanner_results/grype/missing_reason"
    )
    got, _path, _out = summary_of(tmp_path, text=text)
    assert got["skipped_scanners"][0]["detail"] == (
        "grype was not found" + chr(92) + "ud800"
    )
    assert_no_ash_warning(capture)


def test_undecodable_bytes_make_the_summary_empty_and_the_other_view_names_them(
    tmp_path, capture
):
    out = tmp_path / "ash_output"
    out.mkdir()
    path = write_bytes(
        out / "ash_aggregated_results.json",
        with_undecodable_inside(json_text(SUMMARY_DOCUMENT), "not found"),
    )
    assert scan_tracking.summarize_scanner_statuses(out) == EMPTY
    # The summary says nothing of its own for a file it cannot read as UTF-8;
    # the other view names it, so the check comes before that view runs.
    assert_no_ash_warning(capture)
    scan = scan_tracking.create_scan_progress_from_files("scan-1", out)
    assert scan.status == "failed"
    assert str(path) in scan.error_message and "not valid UTF-8" in scan.error_message


def test_a_repeated_key_refuses_the_one_document_and_names_it(tmp_path, capture):
    text = json_text_with_repeated_member(
        SUMMARY_DOCUMENT, "/scanner_results", {"bandit": {"status": "PASSED"}}
    )
    got, path, _out = summary_of(tmp_path, text=text)
    assert got == EMPTY
    assert_ash_warning_naming(
        capture,
        str(path),
        "key 'scanner_results' appears more than once at the top level",
    )


def test_a_repeated_key_is_said_once_per_version_of_the_file(tmp_path, capture):
    text = json_text_with_repeated_member(
        SUMMARY_DOCUMENT, "/scanner_results", {"bandit": {"status": "PASSED"}}
    )
    got, path, out = summary_of(tmp_path, text=text)
    assert got == EMPTY
    assert scan_tracking.summarize_scanner_statuses(out) == EMPTY

    def said():
        return [
            record
            for record in ash_warnings(capture)
            if "appears more than once" in record.getMessage()
        ]

    assert len(said()) == 1
    write_aggregated_text(out, text + " " * 64)
    assert scan_tracking.summarize_scanner_statuses(out) == EMPTY
    assert len(said()) == 2
    assert all(str(path) in record.getMessage() for record in said())


def cut_file_text(path):
    """What a progress view says of a file whose text ends before its document
    does: it is still being written, and the view reads it again."""
    return (
        f"{path} does not parse as a whole document yet (still being written); "
        "the progress view reads it again"
    )


def test_a_truncated_document_is_empty_here_and_named_in_the_other_view(
    tmp_path, capture
):
    text = cut_inside(json_text(SUMMARY_DOCUMENT), '"dependencies_satisfied"')
    got, path, out = summary_of(tmp_path, text=text)
    assert got == EMPTY
    # Text that does not parse may be a file being written: the summary stays
    # empty, reads the file again on the next poll, and names it once.
    assert scan_tracking.summarize_scanner_statuses(out) == EMPTY
    named = [
        record.getMessage()
        for record in ash_warnings(capture)
        if cut_file_text(path) in record.getMessage()
    ]
    assert len(named) == 1, [record.getMessage() for record in ash_warnings(capture)]
    scan = scan_tracking.create_scan_progress_from_files("scan-1", out)
    assert str(path) in scan.error_message
    assert "Invalid JSON format" in scan.error_message


def test_an_unknown_field_is_kept_and_silent(tmp_path, capture):
    expected = control(tmp_path)
    capture.clear()
    mutated = with_member(
        SUMMARY_DOCUMENT, "/scanner_results/grype", "statuss", "MISSING"
    )
    got, _path, _out = summary_of(tmp_path / "case", mutated)
    assert got == expected
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("pointer", "value", "text", "needles"),
    [
        pytest.param(
            "/scanner_results",
            ["bandit"],
            None,
            ("scanner_results in", "the scanner status summary is empty"),
            id="scanner-results-not-an-object",
        ),
        pytest.param(
            "",
            None,
            json_text(["bandit"]),
            ("not an object",),
            id="document-not-an-object",
        ),
        pytest.param(
            "/scanner_results/grype/missing_reason",
            7,
            None,
            ("missing_reason of scanner_results['grype']", "carries no detail"),
            id="a-reason-that-is-not-text",
        ),
        pytest.param(
            "/scanner_results/checkov/excluded",
            CANARY,
            None,
            ("excluded of scanner_results['checkov']", "reads it as False"),
            id="a-flag-word-it-does-not-know",
        ),
    ],
)
def test_a_document_shape_the_summary_cannot_read_is_named(
    tmp_path, capture, pointer, value, text, needles
):
    if text is None:
        text = json_text(with_value_at(SUMMARY_DOCUMENT, pointer, value))
    got, path, _out = summary_of(tmp_path, text=text)
    if pointer == "/scanner_results/grype/missing_reason":
        assert "detail" not in got["skipped_scanners"][0]
    elif pointer == "/scanner_results/checkov/excluded":
        assert got["scanner_statuses"]["checkov"]["excluded"] is False
        assert got["skipped_scanners"][1]["reason"] == "skipped"
    else:
        assert got == EMPTY
    assert_ash_warning_naming(capture, str(path), *needles)
    assert_not_echoed(ash_messages(capture))


def test_a_document_with_no_scanner_results_is_pending_and_silent(tmp_path, capture):
    got, _path, _out = summary_of(tmp_path, {"sarif": {"version": "2.1.0", "runs": []}})
    assert got == EMPTY
    assert_no_ash_warning(capture)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_a_link_at_the_aggregated_name_is_refused(tmp_path, capture):
    out = tmp_path / "ash_output"
    out.mkdir()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json_text(SUMMARY_DOCUMENT))
    symlink_where_allowed(out / "ash_aggregated_results.json", elsewhere)
    got = scan_tracking.summarize_scanner_statuses(out)
    assert got == EMPTY
    assert_no_ash_warning(capture)
    assert "bandit" not in got["scanner_statuses"]
    with pytest.raises(MCPResourceError) as refusal:
        scan_tracking.parse_aggregated_results(out)
    assert "not a regular file" in str(refusal.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_at_the_aggregated_name_is_refused_without_blocking(
    tmp_path, capture
):
    out = tmp_path / "ash_output"
    out.mkdir()
    os.mkfifo(out / "ash_aggregated_results.json")
    assert (
        returns_within(5, lambda: scan_tracking.summarize_scanner_statuses(out))
        == EMPTY
    )
    assert_no_ash_warning(capture)
    with pytest.raises(MCPResourceError) as refusal:
        returns_within(5, lambda: scan_tracking.parse_aggregated_results(out))
    assert "not a regular file" in str(refusal.value)
