"""A held set ASH did not write must not cost the real previous results unseen.

The keeper moves the last scan's results aside while a new scan runs and puts
them back if that scan ends without results. A directory at the held name is
taken for the last complete results (the documented, pinned rule); what that
rule removes, and what the keeper removes beside it, is now said aloud. A held
directory that holds no scan result at all is not one ASH wrote, so it is not
trusted: a set aside removes it and sets the real results aside, and a restore
removes it and leaves the failed scan's own output where it is, with no marker.
"""

import pytest

from automated_security_helper.core.previous_results import (
    HELD_DIR_NAME,
    RESTORED_MARKER_NAME,
    PreviousResults,
    holds_restored_results,
)
from automated_security_helper.utils.log import console_text
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

PREVIOUS = {
    "ash_aggregated_results.json": '{"run": "previous"}',
    "reports/ash.sarif": '{"previous": "sarif"}',
    "reports/ash.summary.md": "# previous summary\n",
    "scanners/bandit/ASH.ScanResults.json": '{"status": "PASSED"}',
    "ash-scan-set-files-list.txt": "app.py\n",
}
NEW_OUTPUT = {"reports/new.sarif": '{"new": 1}'}


def _write_tree(directory, files):
    for relative, text in files.items():
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text(path, text)


def _contents(directory):
    return {
        path.relative_to(directory).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(directory.rglob("*"))
        if path.is_file() and path.name != RESTORED_MARKER_NAME
    }


@pytest.fixture
def out(tmp_path):
    directory = tmp_path / "out"
    _write_tree(directory, PREVIOUS)
    return directory


def _held(out):
    return out / HELD_DIR_NAME


def test_the_control_sets_aside_and_restores_without_a_warning(out, capture):
    keeper = PreviousResults(out)
    keeper.set_aside()
    assert _contents(_held(out)) == PREVIOUS
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    assert _contents(out) == PREVIOUS
    assert holds_restored_results(out)
    assert_no_ash_warning(capture)


def test_a_held_set_a_scan_did_not_leave_has_its_removals_named(out, capture):
    _write_tree(
        _held(out), {"ash_aggregated_results.json": '{"run": "another project"}'}
    )
    keeper = PreviousResults(out)
    keeper.set_aside()
    assert _contents(_held(out)) == {
        "ash_aggregated_results.json": '{"run": "another project"}'
    }
    assert [p.name for p in out.iterdir()] == [HELD_DIR_NAME]
    assert_ash_warning_naming(
        capture,
        ".ash_previous_results",
        "4 result entries",
        "ash_aggregated_results.json",
        "reports",
        "scanners",
        "ash-scan-set-files-list.txt",
    )
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    assert _contents(out) == {
        "ash_aggregated_results.json": '{"run": "another project"}'
    }
    assert holds_restored_results(out)


def test_a_file_at_the_held_name_is_removed_and_named(out, capture):
    write_text(_held(out), "x")
    PreviousResults(out).set_aside()
    assert _held(out).is_dir()
    assert _contents(_held(out)) == PREVIOUS
    assert [p.name for p in out.iterdir()] == [HELD_DIR_NAME]
    assert_ash_warning_naming(capture, ".ash_previous_results", "not a directory")


def test_a_link_at_the_held_name_is_never_followed_and_is_named(out, tmp_path, capture):
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = write_text(outside / "keep.txt", "kept")
    before = keep.read_bytes()
    try:
        _held(out).symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.fail("this platform cannot make the link the case needs")
    PreviousResults(out).set_aside()
    assert not _held(out).is_symlink()
    assert _contents(_held(out)) == PREVIOUS
    assert_bytes_unchanged(keep, before)
    assert_ash_warning_naming(capture, ".ash_previous_results", "a link")


@pytest.mark.parametrize(
    "held_files, extra_needle",
    [
        pytest.param({}, None, id="empty-field"),
        pytest.param({"notes.txt": "x"}, "notes.txt", id="unknown-field"),
    ],
)
def test_a_held_set_with_no_scan_results_is_not_taken_for_the_previous_results(
    out, capture, held_files, extra_needle
):
    _held(out).mkdir()
    _write_tree(_held(out), held_files)
    keeper = PreviousResults(out)
    keeper.set_aside()
    assert _contents(_held(out)) == PREVIOUS
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    assert _contents(out) == PREVIOUS
    assert holds_restored_results(out)
    needles = [".ash_previous_results", "holds no scan results"]
    if extra_needle:
        needles.append(extra_needle)
    assert_ash_warning_naming(capture, *needles)


def test_a_restore_over_a_held_set_with_no_scan_results_leaves_the_failed_scans_output(
    tmp_path, capture
):
    # The failed scan wrote reports/new.sarif and ended without results. What is
    # at the held name holds no scan result, so there is nothing to put back and
    # nothing that justifies clearing what the scan wrote.
    out = tmp_path / "bare"
    _write_tree(out, NEW_OUTPUT)
    _write_tree(_held(out), {"notes.txt": "x"})
    PreviousResults(out).restore()
    assert _contents(out) == NEW_OUTPUT
    assert [p.name for p in out.iterdir()] == ["reports"]
    assert not holds_restored_results(out)
    assert_ash_warning_naming(
        capture, ".ash_previous_results", "holds no scan results", "notes.txt"
    )
    assert len(ash_warnings(capture)) == 1


def test_a_restoring_directory_with_no_scan_results_is_removed_and_held_set_restored(
    out, capture
):
    keeper = PreviousResults(out)
    keeper.set_aside()
    restoring = out / (HELD_DIR_NAME + ".restoring")
    _write_tree(restoring, {"notes.txt": "x"})
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    assert _contents(out) == PREVIOUS
    assert holds_restored_results(out)
    assert not restoring.exists()
    assert not _held(out).exists()
    assert_ash_warning_naming(
        capture, ".ash_previous_results.restoring", "holds no scan results"
    )
    assert len(ash_warnings(capture)) == 1


def test_a_restoring_directory_with_no_scan_results_and_no_held_set_leaves_the_output(
    tmp_path, capture
):
    out = tmp_path / "bare"
    _write_tree(out, NEW_OUTPUT)
    restoring = out / (HELD_DIR_NAME + ".restoring")
    _write_tree(restoring, {"notes.txt": "x"})
    PreviousResults(out).restore()
    assert _contents(out) == NEW_OUTPUT
    assert [p.name for p in out.iterdir()] == ["reports"]
    assert not holds_restored_results(out)
    assert_ash_warning_naming(
        capture, ".ash_previous_results.restoring", "holds no scan results", "notes.txt"
    )
    assert len(ash_warnings(capture)) == 1


def test_a_name_that_is_not_a_scan_result_is_not_put_back_and_is_named(
    tmp_path, capture
):
    # A scan that ended without any results: nothing at the top, a held set holding
    # two result entries and a case variant of a third.
    out = tmp_path / "bare"
    kept = {
        "ash_aggregated_results.json": PREVIOUS["ash_aggregated_results.json"],
        "scanners/bandit/ASH.ScanResults.json": PREVIOUS[
            "scanners/bandit/ASH.ScanResults.json"
        ],
    }
    _write_tree(_held(out), {**kept, "Reports/ash.sarif": '{"previous": "sarif"}'})
    PreviousResults(out).restore()
    assert _contents(out) == kept
    assert not (out / "Reports").exists()
    assert holds_restored_results(out)
    assert_ash_warning_naming(
        capture, ".ash_previous_results.restoring", "Reports", "not scan results"
    )


def test_an_entry_the_scan_left_beside_a_leftover_copy_keeps_the_newer_and_says_so(
    out, capture
):
    restoring = out / (HELD_DIR_NAME + ".restoring")
    _write_tree(restoring, {"ash_aggregated_results.json": "old"})
    PreviousResults(out).set_aside()
    held = _held(out)
    assert (held / "ash_aggregated_results.json").read_text(
        encoding="utf-8"
    ) == PREVIOUS["ash_aggregated_results.json"]
    assert not restoring.exists()
    assert_ash_warning_naming(
        capture,
        ".ash_previous_results.restoring",
        "ash_aggregated_results.json",
        "kept",
    )


def test_a_planted_name_in_the_held_set_never_reaches_the_top_and_is_named(
    out, capture
):
    keeper = PreviousResults(out)
    keeper.set_aside()
    write_text(_held(out) / "notes.txt", "x")
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    assert _contents(out) == PREVIOUS
    assert not (out / "notes.txt").exists()
    assert holds_restored_results(out)
    assert_ash_warning_naming(
        capture, ".ash_previous_results.restoring", "notes.txt", "not scan results"
    )


def test_a_control_character_in_a_planted_name_is_shown_once(out, capture):
    keeper = PreviousResults(out)
    keeper.set_aside()
    # U+0085 is a control character a file name may hold on every platform.
    planted = "notes" + chr(0x85) + ".txt"
    write_text(_held(out) / planted, "x")
    _write_tree(out, NEW_OUTPUT)
    keeper.restore()
    record = assert_ash_warning_naming(capture, "not scan results", "notes")
    # At the sink: the text the console prints holds the escape once, never raw
    # and never with its backslash doubled.
    printed = console_text(record, record.getMessage())
    assert chr(0x85) not in printed
    assert chr(92) + "x85" in printed
    assert chr(92) * 2 + "x85" not in printed
