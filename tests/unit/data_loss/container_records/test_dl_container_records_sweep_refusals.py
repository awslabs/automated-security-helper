"""Refusals of the leftover-container sweep that protect the host stay refusals."""

from __future__ import annotations

import os
import sys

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
from tests.unit.data_loss.dl_kit.dl_mutations import json_text, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="the records need directory descriptors"
    ),
]


def test_a_symlinked_state_directory_is_refused(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch, name="real-state")
    write_container_records(state)
    link = tmp_path / "linked-state"
    link.symlink_to(state)
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(link))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == []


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


def test_only_a_private_directory_of_this_user_is_deleted(tmp_path, monkeypatch):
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

    assert results == []
    assert (directory / "container.env").exists()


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
    assert (outside / "keep.txt").exists()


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
