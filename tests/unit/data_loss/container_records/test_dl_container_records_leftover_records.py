"""Out-of-spec leftover-container and private-directory records.

One of three records is made out of spec; the other two must still be listed (or
left alone) and the bad one must be named in a warning, never skipped silently.
"""

from __future__ import annotations

import os
import shutil
import sys

import pytest

from automated_security_helper.interactions import container_leftovers
from tests.unit.data_loss.container_records.dl_ascii_failure import ascii_failure
from tests.unit.data_loss.container_records.dl_leftover_state import (
    GONE_START,
    container_name,
    prepare_env_dir_parent,
    prepare_state,
    record_run_command,
    runtime_stub,
    write_container_records,
    write_env_dir_records,
)
from tests.unit.data_loss.container_records.dl_repeated_key_rows import (
    KEY_ROW_IDS,
    KEY_ROWS,
    cut_key,
    cut_pointer,
    huge_key,
    text_repeating_a_key,
    text_repeating_a_key_under_a_huge_key,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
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

PID = os.getpid()
EXTRA_NAME = container_name(PID, "000000ff")
# An integer no float can hold: float() of it raises OverflowError.
TOO_LARGE_FOR_A_FLOAT = 10**400


def _listed(written, *letters):
    return [(written[x][0].name, written[x][1]["name"]) for x in letters]


# ---------------------------------------------------------------------------
# container records
# ---------------------------------------------------------------------------

_BAD_CONTAINER_RECORDS = [
    (
        "pid-as-text",
        lambda b: json_text(with_value_at(b, "/creator_pid", str(PID))),
        ("creator_pid",),
    ),
    (
        "start-as-number",
        lambda b: json_text(with_value_at(b, "/creator_start", 200)),
        ("creator_start",),
    ),
    ("record-is-a-list", lambda b: json_text([b]), ("JSON object",)),
    ("record-is-null", lambda b: json_text(None), ("JSON object",)),
    ("nested-too-deep", lambda b: "[" * 100000, ("nests too deeply",)),
    (
        "name-missing",
        lambda b: json_text(without_member(b, "/name")),
        ("its name field",),
    ),
    (
        "pid-missing",
        lambda b: json_text(without_member(b, "/creator_pid")),
        ("creator_pid",),
    ),
    (
        "name-empty",
        lambda b: json_text(with_value_at(b, "/name", "")),
        ("its name field",),
    ),
    (
        "pid-zero",
        lambda b: json_text(with_value_at(b, "/creator_pid", 0)),
        ("creator_pid",),
    ),
    (
        "pid-negative",
        lambda b: json_text(with_value_at(b, "/creator_pid", -5)),
        ("creator_pid",),
    ),
    (
        "kind-case-variant",
        lambda b: json_text(with_value_at(b, "/kind", "Container")),
        ("kind",),
    ),
    (
        "name-lone-surrogate",
        lambda b: json_text_with_lone_surrogate_at(b, "/name"),
        ("its name field",),
    ),
    ("undecodable", lambda b: UNDECODABLE_UTF8 + json_text(b).encode(), ("UTF-8",)),
    (
        "name-repeated",
        lambda b: json_text_with_repeated_member(b, "/name", EXTRA_NAME),
        ("key 'name'", "more than once"),
    ),
    ("truncated", lambda b: cut_inside(json_text(b), '"creator_pid"'), ("JSON",)),
    (
        "name-oversized",
        lambda b: json_text(
            with_value_at(b, "/name", "ash-scan-1-" + CANARY + oversized_text(1 << 20))
        ),
        ("its name field",),
    ),
]


@pytest.mark.parametrize(
    "make",
    [row[1] for row in _BAD_CONTAINER_RECORDS],
    ids=[row[0] for row in _BAD_CONTAINER_RECORDS],
)
def test_a_bad_container_record_is_named_and_the_others_are_listed(
    make, request, tmp_path, monkeypatch, capture
):
    needles = {row[0]: row[2] for row in _BAD_CONTAINER_RECORDS}[
        request.node.callspec.id
    ]
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    data = make(b_record)
    if isinstance(data, bytes):
        write_bytes(b_file, data)
    else:
        write_text(b_file, data)

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == _listed(written, "a", "c")
    assert b_file.exists()
    # Through ascii_failure: the lone-surrogate row feeds a value no failure text
    # may carry as written.
    ascii_failure(assert_ash_warning_naming, capture, b_file.name, *needles)
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_name_never_reaches_the_runtime(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text_with_repeated_member(b_record, "/name", EXTRA_NAME))
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = [argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"]]

    assert sorted(named) == sorted([written["a"][1]["name"], written["c"][1]["name"]])
    assert b_file.exists()
    # The repeat is the reason given: the record also names a container that is
    # not its own file's, so only this needle shows the repeat was seen.
    assert_ash_warning_naming(capture, b_file.name, "key 'name'", "more than once")


@pytest.mark.parametrize("row", KEY_ROWS, ids=KEY_ROW_IDS)
def test_a_repeated_key_is_named_on_one_line_in_a_container_record(
    row, tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, text_repeating_a_key(b_record, row.key))

    listed = container_leftovers.leftover_records()
    results = list(listed)
    texts = ash_messages(capture)

    assert results == _listed(written, "a", "c")
    assert b_file.exists()
    assert_ash_warning_naming(
        capture,
        b_file.name,
        f"key '{row.shown}' appears more than once at the top level",
    )
    assert not [t for t in texts if any(raw in t for raw in row.raw)]
    assert_not_echoed(texts)


def test_a_key_of_a_megabyte_is_cut_and_counted_in_a_container_record(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, text_repeating_a_key(b_record, huge_key()))
    cut = cut_key(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    listed = container_leftovers.leftover_records()
    results = list(listed)
    said = assert_ash_warning_naming(
        capture, b_file.name, f"key '{cut}' appears more than once at the top level"
    )
    message = said.getMessage()

    assert results == _listed(written, "a", "c")
    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_pointer_of_a_megabyte_is_cut_and_counted_in_a_container_record(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    # The repeated key is short; the key above it is a megabyte, and the pointer to
    # the repeat joins it, so a cut of the key alone leaves the message that long.
    write_text(b_file, text_repeating_a_key_under_a_huge_key(b_record))
    cut = cut_pointer(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    listed = container_leftovers.leftover_records()
    results = list(listed)
    said = assert_ash_warning_naming(
        capture, b_file.name, f"key 'x' appears more than once in the object at {cut}"
    )
    message = said.getMessage()
    # The reason is also what the process remembers it said, for as long as it runs.
    remembered = [len(reason) for _file, reason in container_leftovers._RECORDS_SAID]

    assert results == _listed(written, "a", "c")
    assert len(message) < 1000
    assert remembered
    assert max(remembered) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_creator_start_that_is_not_text_does_not_kill_a_live_run(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text(with_value_at(b_record, "/creator_start", 200)))
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = [argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"]]

    assert b_record["name"] not in named
    assert_ash_warning_naming(capture, b_file.name, "creator_start")


# PIN rows: the base already does the right thing here.


def test_a_record_without_a_kind_is_a_container_record(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text(without_member(b_record, "/kind")))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == _listed(written, "a", "b", "c")
    assert_no_ash_warning(capture)


def test_a_record_without_a_host_is_another_hosts_and_stays(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text(without_member(b_record, "/host")))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == _listed(written, "a", "c")
    assert b_file.exists()
    assert_no_ash_warning(capture)


def test_an_unknown_field_is_ignored(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text(with_member(b_record, "", "note", "x")))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == _listed(written, "a", "b", "c")
    assert_no_ash_warning(capture)


def test_a_live_creator_with_a_text_start_is_not_listed(tmp_path, monkeypatch, capture):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(b_file, json_text(with_value_at(b_record, "/creator_start", "200")))

    listed = container_leftovers.leftover_records()
    results = list(listed)

    assert results == _listed(written, "a", "c")
    assert_no_ash_warning(capture)


# ---------------------------------------------------------------------------
# private-directory records
# ---------------------------------------------------------------------------

_BAD_ENV_DIR_RECORDS = [
    (
        "start-as-number",
        lambda r, dirs: with_value_at(r, "/creator_start", 200),
        ("creator_start",),
    ),
    ("record-is-null", lambda r, dirs: None, ("JSON object",)),
    (
        "pid-missing-and-created-too-large",
        lambda r, dirs: with_value_at(
            without_member(r, "/creator_pid"), "/created", TOO_LARGE_FOR_A_FLOAT
        ),
        ("creator_pid",),
    ),
    ("dir-as-number", lambda r, dirs: with_value_at(r, "/dir", 5), ("its dir",)),
    (
        "pid-missing",
        lambda r, dirs: without_member(r, "/creator_pid"),
        ("creator_pid",),
    ),
    ("dir-missing", lambda r, dirs: without_member(r, "/dir"), ("its dir",)),
    ("dir-empty", lambda r, dirs: with_value_at(r, "/dir", ""), ("its dir",)),
    (
        "kind-case-variant",
        lambda r, dirs: with_value_at(r, "/kind", "Env-Dir"),
        ("kind",),
    ),
    (
        "pid-bool",
        lambda r, dirs: with_value_at(r, "/creator_pid", True),
        ("creator_pid",),
    ),
    (
        "pid-negative",
        lambda r, dirs: with_value_at(r, "/creator_pid", -5),
        ("creator_pid",),
    ),
    (
        "dir-oversized",
        lambda r, dirs: with_value_at(
            r,
            "/dir",
            os.path.dirname(r["dir"]) + "/ash-container-env-" + CANARY + "x" * 40,
        ),
        ("its dir",),
    ),
]


def _assert_env_dirs_all_kept(written):
    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)
    assert results == []
    for directory, _file, _record in written.values():
        assert (directory / "container.env").exists()


def _env_fixture(tmp_path, monkeypatch):
    state = prepare_state(tmp_path, monkeypatch)
    parent = prepare_env_dir_parent(tmp_path, monkeypatch)
    return state, parent, write_env_dir_records(state, parent)


@pytest.mark.parametrize(
    "make",
    [row[1] for row in _BAD_ENV_DIR_RECORDS],
    ids=[row[0] for row in _BAD_ENV_DIR_RECORDS],
)
def test_a_bad_env_dir_record_is_named_and_no_directory_is_deleted(
    make, request, tmp_path, monkeypatch, capture
):
    needles = {row[0]: row[2] for row in _BAD_ENV_DIR_RECORDS}[request.node.callspec.id]
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, b_file, b_record = written["b"]
    # b's creator is gone in the record each row starts from, so a sweep that took
    # the refused record for b's directory would delete it. A row that sets the
    # start itself, or replaces the record, keeps its own.
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, json_text(make(gone, written)))

    _assert_env_dirs_all_kept(written)

    assert_ash_warning_naming(capture, b_file.name, *needles)
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    "kind", ["lone-surrogate", "undecodable", "truncated", "too-deep"]
)
def test_an_unreadable_env_dir_record_is_named(kind, tmp_path, monkeypatch, capture):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, b_file, b_record = written["b"]
    if kind == "too-deep":
        write_text(b_file, "[" * 100000)
        needles = ("nests too deeply",)
    elif kind == "lone-surrogate":
        write_text(b_file, json_text_with_lone_surrogate_at(b_record, "/dir"))
        needles = ("its dir",)
    elif kind == "undecodable":
        write_bytes(b_file, UNDECODABLE_UTF8 + json_text(b_record).encode())
        needles = ("UTF-8",)
    else:
        write_text(b_file, cut_inside(json_text(b_record), '"creator_pid"'))
        needles = ("JSON",)

    _assert_env_dirs_all_kept(written)

    ascii_failure(assert_ash_warning_naming, capture, b_file.name, *needles)
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_dir_does_not_replace_another_directorys_record(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    a_directory, _a_file, a_record = written["a"]
    _b_directory, b_file, b_record = written["b"]
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, json_text_with_repeated_member(gone, "/dir", a_record["dir"]))

    _assert_env_dirs_all_kept(written)

    assert_ash_warning_naming(capture, b_file.name, "key 'dir'", "more than once")
    assert (a_directory / "container.env").exists()


@pytest.mark.parametrize("row", KEY_ROWS, ids=KEY_ROW_IDS)
def test_a_repeated_key_is_named_on_one_line_in_an_env_dir_record(
    row, tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, b_file, b_record = written["b"]
    # b's creator is gone in this record, so a sweep that took the refused record
    # for b's directory would delete it: the directory stays only if the record is
    # refused. With a live creator it would stay whether or not the record was.
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, text_repeating_a_key(gone, row.key))

    _assert_env_dirs_all_kept(written)
    texts = ash_messages(capture)

    assert_ash_warning_naming(
        capture,
        b_file.name,
        f"key '{row.shown}' appears more than once at the top level",
    )
    assert not [t for t in texts if any(raw in t for raw in row.raw)]
    assert_not_echoed(texts)


def test_a_key_of_a_megabyte_is_cut_and_counted_in_an_env_dir_record(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, b_file, b_record = written["b"]
    # b's creator is gone in this record, as in the row above: the directory stays
    # only if the record is refused.
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, text_repeating_a_key(gone, huge_key()))
    cut = cut_key(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    _assert_env_dirs_all_kept(written)
    said = assert_ash_warning_naming(
        capture, b_file.name, f"key '{cut}' appears more than once at the top level"
    )
    message = said.getMessage()

    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_pointer_of_a_megabyte_is_cut_and_counted_in_an_env_dir_record(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, b_file, b_record = written["b"]
    # b's creator is gone in this record, as in the rows above: the directory stays
    # only if the record is refused. The repeated key is short; the key above it is
    # a megabyte, and the pointer to the repeat joins it.
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, text_repeating_a_key_under_a_huge_key(gone))
    cut = cut_pointer(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    _assert_env_dirs_all_kept(written)
    said = assert_ash_warning_naming(
        capture, b_file.name, f"key 'x' appears more than once in the object at {cut}"
    )
    message = said.getMessage()
    # The reason is also what the process remembers it said, for as long as it runs.
    remembered = [len(reason) for _file, reason in container_leftovers._RECORDS_SAID]

    assert len(message) < 1000
    assert remembered
    assert max(remembered) < 1000
    assert_not_echoed(ash_messages(capture))


def test_an_unknown_field_in_an_env_dir_record_is_ignored(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    directory, b_file, b_record = written["b"]
    # b's creator is gone, so the record is used (and the directory swept) only if
    # the unknown field leaves it readable.
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(b_file, json_text(with_member(gone, "", "note", "x")))

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == [directory.name]
    assert not directory.exists()
    for letter in ("a", "c"):
        assert (written[letter][0] / "container.env").exists()
    assert_no_ash_warning(capture)


def test_a_record_naming_a_parent_not_searched_never_deletes_there(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    stranger = elsewhere / "ash-container-env-dlz"
    stranger.mkdir(mode=0o700)
    stranger.chmod(0o700)
    (stranger / "container.env").write_text("DL_NAME=value\n", encoding="utf-8")
    _directory, b_file, b_record = written["b"]
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    write_text(
        b_file,
        json_text(with_value_at(gone, "/dir", str(stranger))),
    )

    _assert_env_dirs_all_kept(written)

    assert (stranger / "container.env").exists()


# A record filed under a name other than its own never acts on what it names.


def test_a_copied_container_record_is_refused_and_a_matching_one_is_swept(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    a_file, a_record = written["a"]
    copy = write_text(state / "ash-scan-1-0000ffff.json", json_text(a_record))
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = sorted(argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"])

    assert named == sorted(record["name"] for _file, record in written.values())
    assert copy.exists()
    assert_ash_warning_naming(capture, copy.name, "not the file of the container")


def test_a_copied_env_dir_record_never_replaces_the_real_one(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    _directory, _b_file, b_record = written["b"]
    gone = with_value_at(b_record, "/creator_start", GONE_START)
    copy = write_text(
        state
        / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}ash-container-env-dlz.json",
        json_text(gone),
    )

    _assert_env_dirs_all_kept(written)

    assert_ash_warning_naming(capture, copy.name, "not the file of the directory")


def test_an_env_dir_record_under_its_own_name_with_a_gone_creator_is_swept(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    directory, b_file, b_record = written["b"]
    write_text(b_file, json_text(with_value_at(b_record, "/creator_start", GONE_START)))

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == [directory.name]
    assert not directory.exists()
    assert_no_ash_warning(capture)


# A created time no float can hold stops no sweep, is named, and is never echoed.


def test_a_created_time_too_large_for_a_float_stops_no_container_sweep(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    write_text(
        b_file, json_text(with_value_at(b_record, "/created", TOO_LARGE_FOR_A_FLOAT))
    )
    stub = runtime_stub(tmp_path)
    calls = record_run_command(monkeypatch)

    container_leftovers.sweep_leftover_containers([str(stub)])
    named = sorted(argv[-1] for argv in calls if argv[1:3] == ["rm", "-f"])

    # The record stays usable: its creator is gone, so its container is removed.
    assert named == sorted(record["name"] for _file, record in written.values())
    assert_ash_warning_naming(capture, b_file.name, "its created field")
    assert_not_echoed(ash_messages(capture), str(TOO_LARGE_FOR_A_FLOAT))


def test_an_ignored_records_created_time_too_large_for_a_float_stops_no_env_dir_sweep(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    a_directory, a_file, a_record = written["a"]
    b_directory, b_file, b_record = written["b"]
    write_text(a_file, json_text(with_value_at(a_record, "/creator_start", GONE_START)))
    # b's record names a parent that is not searched, so the sweep ignores it and
    # asks only its age. A record whose directory exists is never asked its age, so
    # only an ignored one reaches the read an oversized created time could stop.
    elsewhere = tmp_path / "elsewhere" / b_directory.name
    moved = with_value_at(b_record, "/dir", str(elsewhere))
    write_text(
        b_file, json_text(with_value_at(moved, "/created", TOO_LARGE_FOR_A_FLOAT))
    )

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    assert results == [a_directory.name]
    assert (b_directory / "container.env").exists()
    assert (written["c"][0] / "container.env").exists()
    assert_ash_warning_naming(capture, b_file.name, "its created field")
    assert_not_echoed(ash_messages(capture), str(TOO_LARGE_FOR_A_FLOAT))


def test_a_gone_directorys_record_with_a_created_time_too_large_is_kept_and_named(
    tmp_path, monkeypatch, capture
):
    state, parent, written = _env_fixture(tmp_path, monkeypatch)
    a_directory, a_file, a_record = written["a"]
    b_directory, b_file, b_record = written["b"]
    write_text(a_file, json_text(with_value_at(a_record, "/creator_start", GONE_START)))
    write_text(
        b_file, json_text(with_value_at(b_record, "/created", TOO_LARGE_FOR_A_FLOAT))
    )
    shutil.rmtree(b_directory)

    removed = container_leftovers.sweep_env_dirs()
    results = list(removed)

    # The record of the gone directory has a live creator, so it is kept; its
    # age is read as none and said once, and the sweep goes on to a's directory.
    assert results == [a_directory.name]
    assert b_file.exists()
    assert_ash_warning_naming(capture, b_file.name, "its created field")
    assert_not_echoed(ash_messages(capture), str(TOO_LARGE_FOR_A_FLOAT))


def _older_than_the_age_bound(*paths):
    old = container_leftovers._now() - container_leftovers.RECORD_MAX_AGE_SECONDS - 3600
    for path in paths:
        os.utime(path, (old, old))


def test_a_live_runs_container_is_not_listed_when_its_created_time_is_too_large(
    tmp_path, monkeypatch, capture
):
    state = prepare_state(tmp_path, monkeypatch)
    written = write_container_records(state)
    b_file, b_record = written["b"]
    live = with_value_at(b_record, "/creator_start", "200")
    write_text(
        b_file, json_text(with_value_at(live, "/created", TOO_LARGE_FOR_A_FLOAT))
    )
    _older_than_the_age_bound(b_file)

    listed = container_leftovers.leftover_records()
    results = list(listed)

    # The record's file is older than the bound, so what becomes of it depends on
    # how its age is read when its created time cannot be: that is not asserted
    # here. The live run's container is not listed whichever way that read goes,
    # and the record is named.
    assert results == _listed(written, "a", "c")
    assert_ash_warning_naming(capture, b_file.name, "its created field")
    assert_not_echoed(ash_messages(capture), str(TOO_LARGE_FOR_A_FLOAT))
