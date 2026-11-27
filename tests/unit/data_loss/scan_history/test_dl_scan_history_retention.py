"""Pruning a scan-history directory that holds a record out of spec.

The pruning rule counts record names, not content, and keeps that rule. Every
case writes the call ``write_run_record`` makes after writing record 4, with
one earlier record unreadable or dated after the run, and asserts that the
rule's result holds and that the records which kept a place are named.
"""

import os

import pytest

from automated_security_helper.utils import scan_history
from tests.unit.data_loss.dl_kit.dl_mutations import (
    cut_inside,
    json_text,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    ash_warnings,
)
from tests.unit.data_loss.scan_history.dl_history_records import (
    FUTURE_ID,
    history_dir,
    new_run_results,
    parse_overflows_on_deep_text,
    record_id,
    run_record,
    write_record,
)

pytestmark = pytest.mark.unit

KEEP = 3
KEEP_NAME = record_id(4) + ".json"


@pytest.fixture(autouse=True)
def _no_repository_above_the_history(no_checkout_above_tmp_path):
    """No git is started: the history sits in no repository."""


def _name(second):
    return record_id(second) + ".json"


def _prune(tmp_path):
    return scan_history.prune_history(tmp_path, keep_runs=KEEP, keep_name=KEEP_NAME)


def _present(tmp_path):
    return sorted(path.name for path in history_dir(tmp_path).iterdir())


def test_the_documented_rule_removes_the_oldest_and_says_nothing_at_warning(
    tmp_path, capture
):
    directory = history_dir(tmp_path)
    for second in (1, 2, 3, 4):
        write_record(directory, run_record(second))

    removed = _prune(tmp_path)

    assert removed == [_name(1)]
    assert_no_ash_warning(capture)


def test_a_record_that_cannot_be_read_holds_a_place_and_is_named(tmp_path, capture):
    directory = history_dir(tmp_path)
    write_record(directory, run_record(1))
    write_record(directory, run_record(2))
    write_record(
        directory,
        text=cut_inside(json_text(run_record(3)), '"B101"'),
        name=_name(3),
    )
    write_record(directory, run_record(4))

    removed = _prune(tmp_path)

    assert removed == [_name(1)]
    assert _present(tmp_path) == [_name(2), _name(3), _name(4)]
    assert_ash_warning_naming(
        capture,
        "keep_runs=3",
        _name(1),
        _name(3),
        "cannot be read",
        "remove it, or raise keep_runs",
    )


def test_a_record_dated_after_the_run_holds_a_place_and_is_named(tmp_path, capture):
    directory = history_dir(tmp_path)
    for second in (1, 2, 3):
        write_record(directory, run_record(second))
    write_record(directory, run_record(0, report_id=FUTURE_ID))
    write_record(directory, run_record(4))

    removed = _prune(tmp_path)

    assert removed == [_name(1), _name(2)]
    assert_ash_warning_naming(
        capture,
        FUTURE_ID + ".json",
        "is dated after this run",
        _name(1),
        _name(2),
    )


def test_a_record_from_a_newer_format_holds_a_place_and_is_named(tmp_path, capture):
    directory = history_dir(tmp_path)
    write_record(directory, run_record(1))
    write_record(directory, run_record(2))
    write_record(
        directory, with_value_at(run_record(3), "/record_version", 2), name=_name(3)
    )
    write_record(directory, run_record(4))

    removed = _prune(tmp_path)

    assert removed == [_name(1)]
    warning = assert_ash_warning_naming(
        capture, _name(3), "cannot be read (its record_version is not 1"
    )
    # A newer ASH may have written it: the advice is to raise keep_runs, never to
    # remove it.
    message = warning.getMessage()
    assert "remove it" not in message
    assert f"A newer ASH may have written {_name(3)}, so raise keep_runs" in message


def test_only_the_record_of_another_version_is_spared_the_advice_to_remove_it(
    tmp_path, capture
):
    directory = history_dir(tmp_path)
    write_record(directory, run_record(1))
    write_record(
        directory, with_value_at(run_record(2), "/record_version", 2), name=_name(2)
    )
    write_record(
        directory,
        text=cut_inside(json_text(run_record(3)), '"B101"'),
        name=_name(3),
    )
    write_record(directory, run_record(4))

    removed = _prune(tmp_path)

    assert removed == [_name(1)]
    message = assert_ash_warning_naming(
        capture, _name(2), _name(3), "hold a place"
    ).getMessage()
    assert f"Remove {_name(3)}, or raise keep_runs." in message
    assert f"Remove {_name(2)}" not in message
    assert (
        f"A newer ASH may have written {_name(2)}, so raise keep_runs rather than "
        "removing it."
    ) in message


def test_a_record_nested_past_the_parser_holds_a_place_and_the_scan_is_still_recorded(
    tmp_path, capture, monkeypatch
):
    deep = parse_overflows_on_deep_text(monkeypatch)
    directory = history_dir(tmp_path)
    write_record(directory, run_record(1))
    write_record(directory, run_record(2))
    write_record(
        directory,
        with_value_at(run_record(3), "/findings/1/identity_base", deep),
        name=_name(3),
    )

    path = scan_history.record_run(
        new_run_results(record_id(4)), tmp_path, keep_runs=KEEP
    )

    assert path == directory / KEEP_NAME
    assert path.exists()
    assert _present(tmp_path) == [_name(2), _name(3), _name(4)]
    assert not [
        record
        for record in ash_warnings(capture)
        if "Could not record" in record.getMessage()
    ]
    assert_ash_warning_naming(
        capture,
        "keep_runs=3",
        _name(1),
        _name(3),
        "identity_base nested deeper than the parser reads",
    )


def test_nothing_is_removed_when_git_cannot_list_the_index(
    tmp_path, capture, monkeypatch
):
    directory = history_dir(tmp_path)
    for second in (1, 2, 3, 4):
        write_record(directory, run_record(second))
    monkeypatch.setattr(scan_history, "_tracked_record_names", lambda directory: None)

    removed = _prune(tmp_path)

    assert removed == []
    assert _present(tmp_path) == [_name(s) for s in (1, 2, 3, 4)]
    assert_ash_warning_naming(capture, "Not pruning run records in")


def test_a_record_git_tracks_is_never_pruned(tmp_path, capture, monkeypatch):
    directory = history_dir(tmp_path)
    for second in (1, 2, 4):
        write_record(directory, run_record(second))
    # Record 3 cannot be read. A prune that looked for the kept records holding a
    # place although it removed nothing would name it, so the last assertion fails
    # if that look is made.
    write_record(
        directory,
        text=cut_inside(json_text(run_record(3)), '"B101"'),
        name=_name(3),
    )
    monkeypatch.setattr(
        scan_history, "_tracked_record_names", lambda directory: {_name(1)}
    )

    removed = _prune(tmp_path)

    assert removed == []
    assert _present(tmp_path) == [_name(s) for s in (1, 2, 3, 4)]
    assert_ash_warning_naming(capture, "a committed file is never pruned")
    assert not [
        record
        for record in ash_warnings(capture)
        if "hold a place" in record.getMessage()
    ]


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_history_directory_that_is_a_link_is_never_pruned_through(tmp_path, capture):
    elsewhere = tmp_path / "elsewhere"
    for second in (1, 2, 3, 4):
        write_record(elsewhere, run_record(second))
    (tmp_path / "history").symlink_to(elsewhere, target_is_directory=True)

    removed = _prune(tmp_path)

    assert removed == []
    assert sorted(path.name for path in elsewhere.iterdir()) == [
        _name(s) for s in (1, 2, 3, 4)
    ]
