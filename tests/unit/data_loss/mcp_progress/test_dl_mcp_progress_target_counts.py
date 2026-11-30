"""The progress views read every readable count and name the ones they drop.

The per-target files and the aggregated results file feed two progress views.
One count that is not a non-negative whole number is left out of both views and
named once per version of the file; one document that repeats a key is left out
whole and named. The other scanners and the other buckets are unchanged.
"""

import json
import os
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.core.resource_management import scan_tracking
from tests.unit.data_loss.dl_kit.dl_mutations import (
    cut_inside,
    dl_settings,
    example_dir,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    sibling_lists,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    padded_to,
    returns_within,
    symlink_where_allowed,
    target_file,
    with_undecodable_inside,
    write_aggregated_text,
    write_target_bytes,
    write_target_text,
)

pytestmark = pytest.mark.unit

TARGET_DOCUMENTS = {
    "bandit": {
        "scanner_name": "bandit",
        "status": "FAILED",
        "severity_counts": {"high": 2, "medium": 1},
    },
    "semgrep": {
        "scanner_name": "semgrep",
        "status": "FAILED",
        "severity_counts": {"critical": 1, "high": 1, "low": 3},
    },
    "grype": {
        "scanner_name": "grype",
        "status": "PASSED",
        "severity_counts": {"low": 1},
    },
}

AGGREGATED_COUNTS_DOCUMENT = {
    "scanner_results": {
        name: {"status": d["status"], "severity_counts": d["severity_counts"]}
        for name, d in TARGET_DOCUMENTS.items()
    },
    "sarif": {"version": "2.1.0", "runs": []},
}


@pytest.fixture(autouse=True)
def _fresh_record(monkeypatch):
    monkeypatch.setattr(scan_tracking, "_REPORTED_UNREADABLE", set(), raising=False)


def write_targets(out, texts=None):
    files = {}
    for name, document in TARGET_DOCUMENTS.items():
        text = (texts or {}).get(name, json_text(document))
        files[name] = write_target_text(out, name, text)
    return files


def progress_view(out):
    view = scan_tracking.get_scanner_progress(out)
    return {
        name: (
            info["finding_count"],
            dict(info["severity_counts"]),
            list(info["targets_completed"]),
        )
        for name, info in view.items()
    }


def scan_view(out):
    scan = scan_tracking.create_scan_progress_from_files("scan-1", out)
    return scan, {
        name: (
            targets["source"].finding_count,
            dict(targets["source"].severity_counts),
            targets["source"].status.value,
        )
        for name, targets in scan.scanners.items()
        if "source" in targets
    }


def control_views(tmp_path):
    out = tmp_path / "control_output"
    write_targets(out)
    return progress_view(out), scan_view(out)[1]


def assert_other_scanners_unchanged(expected, actual):
    """Every scanner but the one the case changes reads exactly as in the control."""
    assert {k: v for k, v in actual.items() if k != "semgrep"} == {
        k: v for k, v in expected.items() if k != "semgrep"
    }


def assert_scan_state_with_semgrep_left_out(scan):
    """A refused result file leaves its scanner out of the scan: the scan reads
    in progress, every scanner it lists is finished, and semgrep is not listed.
    This is the pinned reading of a refused irregular file (the refusal itself
    is a security refusal and stays); it is recorded here so a change shows."""
    assert scan.status == "in_progress"
    assert not scan.is_complete
    assert "semgrep" not in scan.scanners
    assert scan.scanner_status_counts == {
        "passed": 1,
        "failed": 1,
        "skipped": 0,
        "running": 0,
        "pending": 0,
    }


def cut_file_text(path):
    """What a per-target progress view says of a file whose text ends before its
    document does: it is still being written, and the view reads it again."""
    return (
        f"{path} does not parse as a whole document yet (still being written); "
        "the progress view reads it again"
    )


def assert_cut_file_named_once(capture, path):
    """One WARNING on the ash logger names the cut file, in the views' words."""
    named = [
        record.getMessage()
        for record in ash_warnings(capture)
        if cut_file_text(path) in record.getMessage()
    ]
    assert len(named) == 1, [record.getMessage() for record in ash_warnings(capture)]


def test_the_control_reads_every_scanner_in_both_views(tmp_path, capture):
    out = tmp_path / "ash_output"
    write_targets(out)
    progress = progress_view(out)
    scan, statuses = scan_view(out)
    assert progress["bandit"][0] == 3
    assert progress["semgrep"][0] == 5
    assert progress["grype"][0] == 1
    assert all(info[2] == ["source"] for info in progress.values())
    assert scan.total_findings == 9
    # The per-target files alone leave the scan in progress: only the aggregated
    # results file completes it.
    assert scan.status == "in_progress"
    assert not scan.is_complete
    assert statuses["bandit"][2] == "failed"
    assert statuses["semgrep"][2] == "failed"
    assert statuses["grype"][2] == "completed"
    assert_no_ash_warning(capture)


def test_a_bucket_that_is_text_is_left_out_and_named_once(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts/high", "1")
    files = write_targets(out, {"semgrep": json_text(mutated)})
    progress = progress_view(out)
    scan, statuses = scan_view(out)
    assert progress["semgrep"][0] == 4
    assert statuses["semgrep"][0] == 4
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    named = [
        record
        for record in ash_warnings(capture)
        if "severity count 'high'" in record.getMessage()
    ]
    assert len(named) == 1
    for needle in (str(files["semgrep"]), "left out of the progress counts"):
        assert needle in named[0].getMessage()


def test_a_missing_count_object_reads_as_nothing_recorded(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = without_member(TARGET_DOCUMENTS["semgrep"], "/severity_counts")
    write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out)["semgrep"][0] == 0
    assert scan_view(out)[1]["semgrep"][2] == "failed"
    assert_no_ash_warning(capture)


def test_a_count_object_that_is_empty_text_is_named(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts", "")
    files = write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out)["semgrep"][0] == 0
    assert_ash_warning_naming(
        capture,
        str(files["semgrep"]),
        "severity_counts in",
        "taken from the findings instead",
    )


def test_a_total_alone_is_counted_as_unknown_and_named_once(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    mutated = with_value_at(
        TARGET_DOCUMENTS["semgrep"], "/severity_counts", {"total": 5}
    )
    files = write_targets(out, {"semgrep": json_text(mutated)})
    # The file declares five findings and holds no bucket and no finding_count:
    # both views count the five as unknown severity, and the file is named once
    # over two polls.
    for _ in range(2):
        progress = progress_view(out)
        _scan, statuses = scan_view(out)
    assert progress["semgrep"][0] == 5
    assert progress["semgrep"][1]["unknown"] == 5
    assert statuses["semgrep"][0] == 5
    assert statuses["semgrep"][1]["unknown"] == 5
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    named = [r for r in ash_warnings(capture) if "'total'" in r.getMessage()]
    assert len(named) == 1
    for needle in (
        str(files["semgrep"]),
        "5 finding(s) were counted as unknown severity",
    ):
        assert needle in named[0].getMessage()


@pytest.mark.parametrize(
    ("counts", "count", "beyond"),
    [
        pytest.param(
            {"critical": 1, "total": 3},
            3,
            2,
            id="a-total-beside-a-bucket",
        ),
        pytest.param(
            {"high": 2, "total": 2},
            2,
            0,
            id="a-total-equal-to-the-buckets",
        ),
        pytest.param(
            {"high": 2, "suppressed": 5, "total": 2},
            2,
            0,
            id="a-total-that-leaves-the-suppressed-bucket-out",
        ),
    ],
)
def test_a_total_beyond_the_buckets_adds_only_what_they_leave_out(
    tmp_path, capture, counts, count, beyond
):
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts", counts)
    files = write_targets(out, {"semgrep": json_text(mutated)})
    progress = progress_view(out)
    _scan, statuses = scan_view(out)
    assert progress["semgrep"][0] == count
    assert statuses["semgrep"][0] == count
    assert progress["semgrep"][1].get("unknown", 0) == beyond
    assert statuses["semgrep"][1].get("unknown", 0) == beyond
    # A total at or below what the buckets hold says nothing.
    texts = [record.getMessage() for record in ash_warnings(capture)]
    assert len(texts) == (1 if beyond else 0), texts
    for text in texts:
        for needle in (
            str(files["semgrep"]),
            "'total'",
            f"{beyond} finding(s) were counted as unknown severity",
        ):
            assert needle in text


def test_a_total_alone_in_the_aggregated_file_reads_as_unknown(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_value_at(
        AGGREGATED_COUNTS_DOCUMENT,
        "/scanner_results/semgrep/severity_counts",
        {"total": 5},
    )
    path = write_aggregated_text(out, json_text(mutated))
    for _ in range(2):
        _scan, statuses = scan_view(out)
    assert statuses["semgrep"][0] == 5
    assert statuses["semgrep"][1]["unknown"] == 5
    assert statuses["bandit"][0] == 3
    assert statuses["grype"][0] == 1
    named = [r for r in ash_warnings(capture) if "'total'" in r.getMessage()]
    assert len(named) == 1
    for needle in (
        str(path),
        "scanner_results['semgrep']",
        "5 finding(s) were counted as unknown severity",
    ):
        assert needle in named[0].getMessage()


def test_a_bucket_off_the_ladder_is_counted_as_unknown(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_member(TARGET_DOCUMENTS["semgrep"], "/severity_counts", "severe", 2)
    write_targets(out, {"semgrep": json_text(mutated)})
    count, counts, _targets = progress_view(out)["semgrep"]
    assert count == 7
    assert counts["unknown"] == 2
    assert_no_ash_warning(capture)


def test_a_negative_bucket_is_left_out_and_named(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts/high", -1)
    files = write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out)["semgrep"][0] == 4
    assert scan_view(out)[1]["semgrep"][0] == 4
    assert_ash_warning_naming(
        capture, str(files["semgrep"]), "severity count 'high'", "left out"
    )


def test_two_buckets_that_differ_only_in_case_are_added_and_named(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    mutated = with_member(TARGET_DOCUMENTS["semgrep"], "/severity_counts", "High", 2)
    files = write_targets(out, {"semgrep": json_text(mutated)})
    progress = progress_view(out)
    scan, statuses = scan_view(out)
    assert progress["semgrep"][0] == 7
    assert progress["semgrep"][1]["high"] == 3
    assert statuses["semgrep"][0] == 7
    assert statuses["semgrep"][1]["high"] == 3
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    assert_ash_warning_naming(
        capture,
        str(files["semgrep"]),
        "severity count 'high' written in more than one case",
        "added together",
    )


def test_a_file_over_the_bound_shows_its_scanner_as_failed_and_is_named_once(
    tmp_path, capture
):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    text = padded_to(
        json_text(TARGET_DOCUMENTS["semgrep"]),
        scan_tracking._SCANNER_RESULT_FILE_MAX_BYTES + 1,
    )
    files = write_targets(out, {"semgrep": text})
    for _ in range(2):
        progress = progress_view(out)
        scan, statuses = scan_view(out)
    assert "semgrep" in statuses
    assert statuses["semgrep"][2] == "failed"
    assert progress["semgrep"][2] == []
    assert scan.total_findings == 4
    assert scan.scanner_status_counts == {
        "passed": 1,
        "failed": 2,
        "skipped": 0,
        "running": 0,
        "pending": 0,
    }
    assert scan.status == "in_progress"
    assert not scan.is_complete
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "larger than")
    named = [
        record
        for record in ash_warnings(capture)
        if "larger than" in record.getMessage()
    ]
    assert len(named) == 1


def test_a_status_with_a_lone_surrogate_is_read_as_failed(tmp_path, capture):
    out = tmp_path / "ash_output"
    text = json_text_with_lone_surrogate_at(TARGET_DOCUMENTS["semgrep"], "/status")
    write_targets(out, {"semgrep": text})
    assert scan_view(out)[1]["semgrep"][2] == "failed"
    assert progress_view(out)["semgrep"][0] == 5
    assert_no_ash_warning(capture)


def test_an_undecodable_file_reads_as_failed_and_is_named_once(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    write_targets(out)
    path = write_target_bytes(
        out,
        "semgrep",
        with_undecodable_inside(json_text(TARGET_DOCUMENTS["semgrep"]), "semgrep"),
    )
    scan, statuses = scan_view(out)
    assert scan.scanner_status_counts["running"] == 0
    assert scan.scanner_status_counts["failed"] == 2
    assert statuses["semgrep"][2] == "failed"
    assert progress_view(out)["semgrep"][2] == []
    assert_other_scanners_unchanged(expected_progress, progress_view(out))
    assert_other_scanners_unchanged(expected_scan, statuses)
    assert_ash_warning_naming(capture, str(path), "not valid UTF-8")
    named = [
        record
        for record in ash_warnings(capture)
        if "not valid UTF-8" in record.getMessage()
    ]
    assert len(named) == 1


def test_a_file_cut_inside_a_character_at_its_end_is_still_being_written(
    tmp_path, capture
):
    out = tmp_path / "ash_output"
    character = chr(0xE9)
    # json_text writes every character outside ASCII as an escape, which leaves
    # no character to cut; ensure_ascii=False writes it as its two UTF-8 bytes.
    text = json.dumps(
        with_member(TARGET_DOCUMENTS["semgrep"], "", "note", character),
        indent=2,
        ensure_ascii=False,
    )
    data = text.encode("utf-8")
    written = data[: data.index(character.encode("utf-8")) + 1]
    # The input reaches the arm this case pins: what is written ends inside the
    # character, which the decoder reports as a sequence cut off at the very end.
    with pytest.raises(UnicodeDecodeError) as cut_short:
        written.decode("utf-8")
    assert cut_short.value.reason == "unexpected end of data"
    write_targets(out)
    path = write_target_bytes(out, "semgrep", written)
    scan, statuses = scan_view(out)
    assert statuses["semgrep"][2] == "running"
    assert scan.scanner_status_counts["running"] == 1
    assert progress_view(out)["semgrep"][2] == []
    # A file that is still being written is read again on the next poll, and it
    # is named once, not left unsaid.
    assert_cut_file_named_once(capture, path)


def test_a_repeated_key_leaves_out_the_one_document_and_names_it(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    text = json_text_with_repeated_member(
        TARGET_DOCUMENTS["semgrep"], "/severity_counts/high", 7
    )
    files = write_targets(out, {"semgrep": text})
    progress = progress_view(out)
    scan, statuses = scan_view(out)
    assert progress["semgrep"][2] == []
    assert scan.scanner_status_counts["running"] == 0
    assert statuses["semgrep"][2] == "failed"
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    assert_ash_warning_naming(
        capture,
        str(files["semgrep"]),
        "key 'high' appears more than once in the object at /severity_counts",
    )


def test_a_truncated_file_reads_as_not_finished_and_is_named_once(tmp_path, capture):
    out = tmp_path / "ash_output"
    text = cut_inside(json_text(TARGET_DOCUMENTS["semgrep"]), '"critical"')
    files = write_targets(out, {"semgrep": text})
    # Both views read the same bytes on two polls each: the file reads as
    # running every time, and is named once, not once per view or per poll.
    for _poll in range(2):
        assert progress_view(out)["semgrep"][2] == []
        assert scan_view(out)[0].scanner_status_counts["running"] == 1
    assert_cut_file_named_once(capture, files["semgrep"])


def test_an_unknown_field_is_kept_and_silent(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    mutated = with_member(TARGET_DOCUMENTS["semgrep"], "", "extra_note", "kept")
    write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out) == expected_progress
    assert scan_view(out)[1] == expected_scan
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("3", id="a-text-count"),
        pytest.param(-1, id="a-negative-count"),
        pytest.param(float("nan"), id="a-count-that-is-not-a-number"),
        pytest.param(True, id="a-boolean-count"),
        pytest.param(2.5, id="a-fraction-count"),
    ],
)
def test_an_unreadable_finding_count_is_named(tmp_path, capture, value):
    out = tmp_path / "ash_output"
    mutated = with_member(TARGET_DOCUMENTS["semgrep"], "", "finding_count", value)
    files = write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out)["semgrep"][0] == 5
    assert scan_view(out)[1]["semgrep"][0] == 5
    assert_ash_warning_naming(capture, str(files["semgrep"]), "finding_count in")


def test_a_null_finding_count_reads_as_no_count_recorded(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_member(TARGET_DOCUMENTS["semgrep"], "", "finding_count", None)
    write_targets(out, {"semgrep": json_text(mutated)})
    assert progress_view(out)["semgrep"][0] == 5
    assert scan_view(out)[1]["semgrep"][0] == 5
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(True, id="a-boolean-bucket"),
        pytest.param(None, id="a-null-bucket"),
        pytest.param(2.5, id="a-fraction-bucket"),
    ],
)
def test_a_bucket_that_is_not_a_whole_number_is_left_out_and_named(
    tmp_path, capture, value
):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts/high", value)
    files = write_targets(out, {"semgrep": json_text(mutated)})
    progress = progress_view(out)
    _scan, statuses = scan_view(out)
    assert progress["semgrep"][0] == 4
    assert statuses["semgrep"][0] == 4
    assert_other_scanners_unchanged(expected_progress, progress)
    assert_other_scanners_unchanged(expected_scan, statuses)
    assert_ash_warning_naming(
        capture, str(files["semgrep"]), "severity count 'high'", "left out"
    )


def test_a_document_that_is_not_an_object_is_named(tmp_path, capture):
    out = tmp_path / "ash_output"
    files = write_targets(out, {"semgrep": json_text(["semgrep"])})
    assert progress_view(out)["semgrep"][2] == []
    scan, statuses = scan_view(out)
    assert scan.scanner_status_counts["running"] == 0
    assert statuses["semgrep"][2] == "failed"
    assert_ash_warning_naming(capture, str(files["semgrep"]), "not an object")


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("1", id="wrong-type"),
        pytest.param(-1, id="out-of-range"),
        pytest.param(True, id="a-boolean"),
        pytest.param(None, id="a-null"),
        pytest.param(2.5, id="a-fraction"),
    ],
)
def test_an_unreadable_bucket_in_the_aggregated_file_is_named(tmp_path, capture, value):
    out = tmp_path / "ash_output"
    mutated = with_value_at(
        AGGREGATED_COUNTS_DOCUMENT,
        "/scanner_results/semgrep/severity_counts/high",
        value,
    )
    path = write_aggregated_text(out, json_text(mutated))
    scan, statuses = scan_view(out)
    assert scan.status != "failed"
    assert statuses["semgrep"][0] == 4
    assert statuses["bandit"][0] == 3
    assert statuses["grype"][0] == 1
    assert_ash_warning_naming(
        capture,
        str(path),
        "severity count 'high' of scanner_results['semgrep']",
    )


def test_the_warning_is_said_once_per_version_of_a_file(tmp_path, capture):
    out = tmp_path / "ash_output"
    mutated = with_value_at(TARGET_DOCUMENTS["semgrep"], "/severity_counts/high", "1")
    files = write_targets(out, {"semgrep": json_text(mutated)})

    def said():
        return [
            r
            for r in ash_warnings(capture)
            if "severity count 'high'" in r.getMessage()
        ]

    for _ in range(3):
        progress_view(out)
    assert len(said()) == 1
    longer = with_member(mutated, "", "extra_note", "x" * 64)
    write_target_text(out, "semgrep", json_text(longer))
    assert files["semgrep"].exists()
    progress_view(out)
    assert len(said()) == 2


@given(
    counts=sibling_lists(
        st.fixed_dictionaries({"high": st.integers(0, 5), "low": st.integers(0, 5)})
    ),
    bad=st.integers(0, 5),
)
@dl_settings(uses_tmp_path=True, max_examples=25)
def test_one_unreadable_bucket_costs_only_its_own_count(tmp_path, capture, counts, bad):
    capture.clear()
    scan_tracking._REPORTED_UNREADABLE.clear()
    out = example_dir(tmp_path) / "ash_output"
    bad = bad % len(counts)
    files = {}
    for index, document in enumerate(counts):
        record = dict(document)
        if index == bad:
            record["medium"] = -1
        files[index] = write_target_text(
            out,
            f"scanner-{index}",
            json_text({"scanner_name": f"scanner-{index}", "severity_counts": record}),
        )
    progress = scan_tracking.get_scanner_progress(out)
    for index, document in enumerate(counts):
        assert progress[f"scanner-{index}"]["finding_count"] == sum(document.values())
    named = [
        r
        for r in ash_warnings(capture)
        if str(files[bad]) in r.getMessage() and "'medium'" in r.getMessage()
    ]
    assert len(named) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_a_link_at_a_result_name_is_refused_and_named(tmp_path, capture):
    expected_progress, expected_scan = control_views(tmp_path)
    capture.clear()
    out = tmp_path / "ash_output"
    write_targets(out)
    link = target_file(out, "semgrep")
    link.unlink()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json_text({"severity_counts": {"critical": 9}}))
    symlink_where_allowed(link, elsewhere)
    progress = progress_view(out)
    scan, statuses = scan_view(out)
    assert "semgrep" not in statuses
    assert_scan_state_with_semgrep_left_out(scan)
    assert not progress.get("semgrep", (0, {}, []))[2]
    for view in (progress, statuses):
        assert all(info[1].get("critical", 0) != 9 for info in view.values())
    assert_ash_warning_naming(capture, str(link), "is not a regular file")
    for name in ("bandit", "grype"):
        assert progress[name] == expected_progress[name]
        assert statuses[name] == expected_scan[name]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_at_a_result_name_is_refused_without_blocking(tmp_path, capture):
    out = tmp_path / "ash_output"
    write_targets(out)
    pipe = target_file(out, "semgrep")
    pipe.unlink()
    os.mkfifo(pipe)
    progress = returns_within(5, lambda: progress_view(out))
    scan, statuses = returns_within(5, lambda: scan_view(out))
    assert not progress.get("semgrep", (0, {}, []))[2]
    assert "semgrep" not in statuses
    assert_scan_state_with_semgrep_left_out(scan)
    assert_ash_warning_naming(capture, str(pipe), "is not a regular file")
