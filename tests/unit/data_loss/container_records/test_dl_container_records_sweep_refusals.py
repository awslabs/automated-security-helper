"""Refusals of the leftover-container sweep that protect the host stay refusals."""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.interactions import container_leftovers
from tests.unit.data_loss.container_records.dl_leftover_state import (
    GONE_START,
    prepare_env_dir_parent,
    prepare_state,
    private_directory,
    env_dir_record,
    record_run_command,
    runtime_stub,
    write_container_records,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, json_text, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="the records need directory descriptors"
    ),
]


def test_a_symlinked_state_directory_is_refused_and_named_once(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch, name="real-state")
    write_container_records(state)
    link = tmp_path / f"linked-state-{CANARY}"
    link.symlink_to(state)
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(link))

    listed = container_leftovers.leftover_records()
    results = list(listed)
    again = container_leftovers.leftover_records()
    said = [m for m in captured_messages(capture) if "symbolic link" in m]

    assert results == []
    assert again == []
    assert len(said) == 1
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "symbolic link"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_state_directory_that_is_a_file_is_refused_and_named(
    tmp_path, monkeypatch, capture
):
    prepare_state(tmp_path, monkeypatch)
    plain = write_text(tmp_path / f"state-file-{CANARY}", "not a directory\n")
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(plain))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == []
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "is not a directory"
    )
    assert_not_echoed(ash_messages(capture))


def test_another_users_state_directory_is_refused_and_named(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    write_container_records(state)
    mine = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: mine + 1)

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == []
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "belongs to another user"
    )
    assert_not_echoed(ash_messages(capture), value=str(state))


def test_a_state_directory_that_is_not_there_is_not_named(
    tmp_path, monkeypatch, capture
):
    prepare_state(tmp_path, monkeypatch)
    missing = tmp_path / "not-made-yet"
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(missing))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == []
    assert_no_ash_warning(capture)


# The same state directory, met when a run takes its record rather than when a
# later start sweeps: the refusal is said once per process, in the words the sweeps
# use, and never with the path.

NEW_CONTAINER = "ash-scan-1-0a1b2c3d"


def test_a_state_directory_that_cannot_be_reached_is_named_when_a_record_is_taken(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch, name=f"state-{CANARY}")
    unreachable = str(state)
    real_lstat = os.lstat
    real_open = os.open

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == unreachable:
            raise PermissionError(errno.EACCES, "Permission denied", unreachable)
        return real_lstat(path, *args, **kwargs)

    def open_(path, *args, **kwargs):
        if os.fspath(path) == unreachable:
            raise PermissionError(errno.EACCES, "Permission denied", unreachable)
        return real_open(path, *args, **kwargs)

    # This directory's path only: every other path goes to the real call.
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os, "open", open_)

    recorded = container_leftovers.record_container(NEW_CONTAINER)
    warnings = ash_warnings(capture)

    assert recorded is None
    assert len(warnings) == 1
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "cannot be opened"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_symlinked_state_directory_is_named_once_when_a_record_is_taken(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch, name="real-state")
    link = tmp_path / f"linked-state-{CANARY}"
    link.symlink_to(state)
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(link))

    recorded = container_leftovers.record_container(NEW_CONTAINER)
    again = container_leftovers.record_container(NEW_CONTAINER + "0")
    warnings = ash_warnings(capture)

    assert recorded is None
    assert again is None
    assert len(warnings) == 1
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "is a symbolic link"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_state_directory_that_is_a_file_is_named_when_a_record_is_taken(
    tmp_path, monkeypatch, capture
):
    prepare_state(tmp_path, monkeypatch)
    plain = write_text(tmp_path / f"state-file-{CANARY}", "not a directory\n")
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(plain))

    recorded = container_leftovers.record_container(NEW_CONTAINER)
    warnings = ash_warnings(capture)

    assert recorded is None
    assert len(warnings) == 1
    assert_ash_warning_naming(
        capture, container_leftovers.STATE_DIR_ENV, "is not a directory"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_state_directory_that_is_not_there_and_cannot_be_made_says_nothing_at_warning(
    tmp_path, monkeypatch, capture
):
    prepare_state(tmp_path, monkeypatch)
    missing = tmp_path / "not-made-yet" / "state"
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(missing))

    def refuse(self, *args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied", str(self))

    monkeypatch.setattr(Path, "mkdir", refuse)

    recorded = container_leftovers.record_container(NEW_CONTAINER)

    assert recorded is None
    assert_no_ash_warning(capture)


def test_a_lax_state_directory_is_tightened(tmp_path, monkeypatch):
    state = prepare_state(tmp_path, monkeypatch)
    state.chmod(0o755)

    container_leftovers.leftover_records()
    mode = state.stat().st_mode & 0o777

    assert mode == 0o700


def test_a_record_name_off_the_pattern_never_reaches_the_runtime(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    # The record sits under the file its own name asks for, so the name pattern
    # is the only thing that can refuse it.
    b_file.unlink()
    b_record = dict(b_record, name=b_record["name"][:-8] + "0000000B")
    off_pattern = write_text(state / f"{b_record['name']}.json", json_text(b_record))
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = [argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"]]

    assert b_record["name"] not in named
    assert len(named) == 2
    assert_ash_warning_naming(
        capture, off_pattern.name, "in the shape ASH names its containers"
    )


@pytest.mark.parametrize(
    "name",
    ["--volumes", "postgres"],
    ids=["option-shaped", "another-container"],
)
def test_an_option_or_another_containers_name_in_a_record_never_reaches_the_runtime(
    tmp_path, monkeypatch, capture, name
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    # The name sits in b's own record file: a file named after it would not match
    # the sweep's own file-name pattern and would never be read.
    b_file.unlink()
    write_text(b_file, json_text(dict(b_record, name=name)))
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = [argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"]]
    expected = [written["a"][1]["name"], written["c"][1]["name"]]

    assert not any(name in argv for argv in calls)
    assert sorted(named) == sorted(expected)
    assert_ash_warning_naming(
        capture, b_file.name, "in the shape ASH names its containers"
    )


def test_a_symlinked_record_file_is_not_read(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, _record = written["b"]
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(b_file.read_text(encoding="utf-8"), encoding="utf-8")
    b_file.unlink()
    b_file.symlink_to(elsewhere)

    listed = container_leftovers.leftover_records()
    results = [name for _file, name in listed]

    assert written["b"][1]["name"] not in results
    assert len(results) == 2
    assert_ash_warning_naming(capture, b_file.name, "plain file")


# Where the warning for a directory left for its mode says to look for it: by what
# chooses each place (the variables that choose the temporary directory, the
# default one, the fixed places), never by a path.
SEARCHED_PLACES = (
    "the directories the temporary-directory variables (TMPDIR, TEMP, TMP) name, "
    "the default temporary directory, and /dev/shm, /var/tmp, /tmp"
)


def test_a_directory_of_this_user_that_differs_only_in_its_mode_is_left_and_named(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    parent = prepare_env_dir_parent(tmp_path, monkeypatch)
    directory = private_directory(parent, "dla")
    directory.chmod(0o755)
    record = env_dir_record(directory, start=GONE_START)
    write_text(
        state / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}{directory.name}.json",
        json_text(record),
    )

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)
    container_leftovers.sweep_env_dirs()
    mode = directory.stat().st_mode & 0o777
    texts = ash_messages(capture)
    said = [m for m in captured_messages(capture) if directory.name in m]

    assert results == []
    assert (directory / "container.env").exists()
    assert mode == 0o755
    assert len(said) == 1
    assert_ash_warning_naming(
        capture, directory.name, "mode is not 0700", SEARCHED_PLACES
    )
    # The temporary directory the test sets, the state directory and the directory
    # itself are paths: none of them is in a message.
    for path in (parent, state, directory):
        assert_not_echoed(texts, value=str(path))


def test_a_directory_of_another_user_is_left_without_a_warning(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    parent = prepare_env_dir_parent(tmp_path, monkeypatch)
    directory = private_directory(parent, "dla")
    record = env_dir_record(directory, start=GONE_START)
    write_text(
        state / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}{directory.name}.json",
        json_text(record),
    )
    mine = os.geteuid()
    # The state directory is checked as this user's; only the directories found
    # under the parents are judged as another user's.
    monkeypatch.setattr(
        container_leftovers,
        "_AFTER_STATE_DIR_OPENED",
        lambda: monkeypatch.setattr(os, "geteuid", lambda: mine + 1),
    )

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == []
    assert (directory / "container.env").exists()
    assert_no_ash_warning(capture)


def test_a_link_inside_a_private_directory_is_unlinked_not_followed(
    tmp_path, monkeypatch
):
    state = prepare_state(tmp_path, monkeypatch)
    parent = prepare_env_dir_parent(tmp_path, monkeypatch)
    directory = private_directory(parent, "dla")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep\n", encoding="utf-8")
    os.symlink(outside, directory / "link")
    record = env_dir_record(directory, start=GONE_START)
    write_text(
        state / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}{directory.name}.json",
        json_text(record),
    )

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == [directory.name]
    assert not directory.exists()
    assert not os.path.lexists(directory / "link")
    assert outside.is_dir()
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep\n"


def test_a_directory_nested_too_deep_is_kept_and_named(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    parent = prepare_env_dir_parent(tmp_path, monkeypatch)
    directory = private_directory(parent, "dlb")
    deepest = directory
    for level in range(10):
        deepest = deepest / f"d{level}"
        deepest.mkdir()
    (deepest / "keep.txt").write_text("keep\n", encoding="utf-8")
    record = env_dir_record(directory, start=GONE_START)
    write_text(
        state / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}{directory.name}.json",
        json_text(record),
    )

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == []
    assert (deepest / "keep.txt").exists()
    assert_ash_warning_naming(capture, directory.name, "Could not delete")


def test_a_runtime_that_refuses_a_removal_keeps_the_record(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    stub = runtime_stub(tmp_path)
    record_run_command(monkeypatch, returncode=1, stderr="permission denied")

    removed = container_leftovers.sweep_leftover_containers([str(stub)])
    results = list(removed)

    assert results == []
    assert_ash_warning_naming(capture, written["b"][1]["name"], "was not removed")
    for file, _record in written.values():
        assert file.exists()
