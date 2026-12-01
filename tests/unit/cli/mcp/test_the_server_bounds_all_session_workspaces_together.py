# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The server bounds all its session workspaces together, beside each one's own bounds.

A session's delivery is bounded (a zip of at most 100 MiB, at most 500 MiB and 50,000
entries once extracted, four uploads in progress). Those bounds say nothing about how
many sessions there are, so a client that opens sessions one after another, or many
clients at once, could fill the disk under the workspace root one bounded session at a
time. Two bounds cover every session workspace under the root together:

- at most ``_MAX_SESSION_WORKSPACES`` session workspaces at once. A session that has no
  workspace yet is refused while the server holds that many; one that has its workspace
  is never refused for it. A workspace the server removes (a session that ends, a TTL
  sweep) frees its place. Only directories the server made as session workspaces count:
  a directory with no session marker, a file and a link do not, and neither does what an
  ended session's delete left under its hidden name.
- at most ``_MAX_TOTAL_WORKSPACE_BYTES`` bytes in them together, counting what an ended
  session's delete left behind. A delivery is refused, before it writes or extracts
  anything, when the workspaces already hold so much that it could take them past the
  bound: an upload is counted as the largest zip it may grow to, a clone as the largest
  tree it may grow to, and a zip's extraction as the size of the tree it unpacks. A
  delivery under way keeps that room until it ends, so deliveries that start at the same
  moment, or one after another before the first has written much, cannot pass the bound
  together: an upload keeps it for as long as its partial archive exists (the first
  chunk's check and write are one step), a clone and an extraction until its tree is in
  place and the one it replaced is deleted, however it ends. A root the server cannot
  list refuses the delivery, and so does a session workspace it cannot search; neither
  is read as empty.

Each refusal is a ``SessionWorkspaceError``, which the delivery tools answer with
``error_type`` ``session_workspace_unavailable``. A finalize that is refused for the byte
bound keeps its uploaded zip and its previous tree, so the same finalize can be sent
again once there is room.

How the tests work
------------------
Every test is DISARMED: the workspace root is the test's own tmp_path, the bounds are
set small for the test, and nothing runs git, a scanner or the network.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import io
import os
import threading
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp_tools import (
    mcp_set_source_zip_chunk,
    mcp_set_source_zip_finalize,
)
from automated_security_helper.cli.mcp.session_paths import (
    SESSION_MARKER,
    hidden_deleting_name,
)

pytestmark = pytest.mark.unit

POSIX = pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")

SESSION = "bounded-delivery"

KIB = 1024


@pytest.fixture(autouse=True)
def root(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "ws"
    path.mkdir()
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(path))
    monkeypatch.setattr(sd, "_SESSION_SOURCE_DIRS", {})
    # The room deliveries under way have set aside is the module's own state: a test that
    # ends with one still in flight must not hand it to the next. As with the bounds, a
    # module that lacks the name gets it anyway.
    monkeypatch.setattr(sd, "_SERVER_BYTES_RESERVED", {}, raising=False)
    return path


def _ensure_session_workspace(session_id: str) -> Path:
    """The session's workspace, created as a delivery creates it.

    v3.8.0 has no public ``ensure_session_workspace``; this is what it wraps.
    """
    return sd._created_session_dir(sd.resolve_workspace_root(), session_id)


def _bound(monkeypatch, name: str, value: int) -> None:
    """Set a bound of the module. A module that lacks it gets it set anyway, so its
    cells fail on what the delivery does and not on a missing name."""
    monkeypatch.setattr(sd, name, value, raising=False)


def _held(root: Path, workspace: str, relative: str, size: int, *, marked=True) -> Path:
    """A workspace of ``root`` named ``workspace`` that holds a file of ``size`` bytes."""
    directory = root / workspace
    directory.mkdir(exist_ok=True)
    if marked:
        (directory / SESSION_MARKER).touch()
    path = directory / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def _b64(payload: bytes) -> str:
    return base64.b64encode(payload).decode("ascii")


def _zip(members: Dict[str, str], *, compressed: bool = False) -> bytes:
    """A zip of ``members``. Stored, a zip is a little larger than its tree; compressed,
    the tree this module writes is a few hundred bytes."""
    buffer = io.BytesIO()
    method = zipfile.ZIP_DEFLATED if compressed else zipfile.ZIP_STORED
    with zipfile.ZipFile(buffer, "w", compression=method) as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return buffer.getvalue()


def _upload(payload: bytes, upload_id: str = "up", session: str = SESSION) -> str:
    sd.set_source_zip_chunk(
        upload_id=upload_id,
        sequence=0,
        data_b64=_b64(payload),
        last=True,
        session_id=session,
    )
    return hashlib.sha256(payload).hexdigest()


def _start_upload(session: str, upload_id: str = "up") -> Dict[str, object]:
    """The first chunk of an upload that has more to come."""
    return sd.set_source_zip_chunk(
        upload_id=upload_id,
        sequence=0,
        data_b64=_b64(b"x" * 10),
        last=False,
        session_id=session,
    )


def _in_a_thread(call: Callable[[], object]) -> Tuple[threading.Thread, List[object]]:
    """Run ``call`` in a thread. The list holds one item once the thread has ended: what
    ``call`` returned, or the exception it raised."""
    outcome: List[object] = []

    def run() -> None:
        try:
            outcome.append(call())
        except BaseException as problem:  # noqa: BLE001 - the test reads it back
            outcome.append(problem)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, outcome


# ---------------------------------------------------------------------------
# How many session workspaces
# ---------------------------------------------------------------------------


def test_a_session_with_no_workspace_is_refused_while_the_server_holds_the_most_it_keeps(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        _ensure_session_workspace(f"held-{index}")

    with pytest.raises(sd.SessionWorkspaceError) as refused:
        _ensure_session_workspace("one-too-many")

    assert "3 session workspaces" in str(refused.value)
    assert not (root / "one-too-many").exists()


def test_a_session_that_has_its_workspace_is_not_refused_at_the_limit(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        _ensure_session_workspace(f"held-{index}")

    again = _ensure_session_workspace("held-1")

    assert again == root / "held-1"


def test_a_workspace_the_server_removes_frees_its_place(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        _ensure_session_workspace(f"held-{index}")
    with pytest.raises(sd.SessionWorkspaceError):
        _ensure_session_workspace("waiting")

    sd.remove_session_workspace("held-0")

    assert _ensure_session_workspace("waiting") == root / "waiting"


def test_only_directories_made_as_session_workspaces_count(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    # What an operator keeps under the root, and what a delete left: none of it is a
    # session, so none of it takes a place.
    _held(root, "operators-notes", "todo.txt", 10, marked=False)
    (root / "a-file").write_text("x")
    _held(root, hidden_deleting_name("ended"), "source/old.py", 10, marked=False)
    _ensure_session_workspace("first")
    _ensure_session_workspace("second")

    assert _ensure_session_workspace("third") == root / "third"
    with pytest.raises(sd.SessionWorkspaceError):
        _ensure_session_workspace("fourth")


@POSIX
def test_a_link_to_a_workspace_is_not_a_second_workspace(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 2)
    _ensure_session_workspace("real")
    (root / "alias").symlink_to(root / "real", target_is_directory=True)

    assert _ensure_session_workspace("second") == root / "second"
    with pytest.raises(sd.SessionWorkspaceError):
        _ensure_session_workspace("third")


def test_sessions_created_at_the_same_moment_cannot_pass_the_limit_together(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 5)
    racers = 12
    start = threading.Barrier(racers)
    outcomes: List[str] = []

    def create(index: int) -> None:
        start.wait()
        try:
            _ensure_session_workspace(f"racer-{index}")
        except sd.SessionWorkspaceError:
            outcomes.append("refused")
        else:
            outcomes.append("created")

    threads = [threading.Thread(target=create, args=(n,)) for n in range(racers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert outcomes.count("created") == 5
    assert outcomes.count("refused") == racers - 5


def test_the_upload_tool_answers_a_refused_workspace_as_session_workspace_unavailable(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 1)
    _ensure_session_workspace("held")

    answer = mcp_set_source_zip_chunk("up", 0, _b64(b"x"), True, session_id="late")

    assert answer["success"] is False
    assert answer["error_type"] == "session_workspace_unavailable"
    assert not (root / "late").exists()


# ---------------------------------------------------------------------------
# How many bytes, in all of them
# ---------------------------------------------------------------------------


def test_the_bytes_held_are_those_of_the_session_workspaces_and_what_a_delete_left(
    root,
) -> None:
    _held(root, "one", "source/app.py", 1000)
    _held(root, "two", "incoming/up.zip", 2500)
    _held(root, hidden_deleting_name("ended"), "source/old.py", 400, marked=False)
    _held(root, "operators-notes", "big.txt", 9999, marked=False)

    assert sd._session_workspace_bytes(root, stop_after=10**9) == 3900


@POSIX
def test_a_link_inside_a_workspace_is_neither_followed_nor_counted(
    root, tmp_path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "big.bin").write_bytes(b"x" * 50_000)
    _held(root, "one", "source/app.py", 100)
    (root / "one" / "source" / "file-link").symlink_to(outside / "big.bin")
    (root / "one" / "source" / "directory-link").symlink_to(
        outside, target_is_directory=True
    )

    assert sd._session_workspace_bytes(root, stop_after=10**9) == 100


def test_the_count_stops_once_it_is_past_the_bound(root) -> None:
    for index in range(5):
        _held(root, f"session-{index}", "source/file.bin", 1000)

    held = sd._session_workspace_bytes(root, stop_after=1500)

    assert 1500 < held < 5000


def test_the_bytes_held_under_a_root_that_does_not_exist_yet_are_none(tmp_path) -> None:
    assert sd._session_workspace_bytes(tmp_path / "nothing-here", stop_after=10) == 0


def test_an_upload_is_refused_while_the_workspaces_hold_too_much_for_it(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 128 * KIB)
    _held(root, "busy", "source/big.bin", 100 * KIB)

    with pytest.raises(sd.SessionWorkspaceError) as refused:
        sd.set_source_zip_chunk(
            upload_id="up",
            sequence=0,
            data_b64=_b64(b"x" * 10),
            last=False,
            session_id="late",
        )

    assert str(128 * KIB) in str(refused.value)
    assert list((root / "late").rglob("*.part")) == []


def test_the_upload_tool_answers_that_refusal_as_session_workspace_unavailable(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 128 * KIB)
    _held(root, "busy", "source/big.bin", 100 * KIB)

    answer = mcp_set_source_zip_chunk(
        "up", 0, _b64(b"x" * 10), False, session_id="late"
    )

    assert answer["success"] is False
    assert answer["error_type"] == "session_workspace_unavailable"


def test_an_upload_is_accepted_while_the_workspaces_have_room(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 128 * KIB)
    _held(root, "busy", "source/big.bin", 10 * KIB)

    result = sd.set_source_zip_chunk(
        upload_id="up",
        sequence=0,
        data_b64=_b64(b"x" * 10),
        last=False,
        session_id="late",
    )

    assert result["received"] == 10


def test_a_finalize_that_could_take_the_server_past_its_bound_is_refused_and_keeps_what_it_had(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 150 * KIB)
    first = _upload(_zip({"app.py": "v1"}), "first")
    sd.set_source_zip_finalize(
        upload_id="first", expected_sha256=first, session_id=SESSION
    )
    second = _upload(_zip({"app.py": "v2" * (20 * KIB)}), "second")
    filler = _held(root, "busy", "source/big.bin", 100 * KIB)
    session_dir = root / SESSION

    with pytest.raises(sd.SessionWorkspaceError):
        sd.set_source_zip_finalize(
            upload_id="second", expected_sha256=second, session_id=SESSION
        )

    assert (session_dir / "source" / "app.py").read_text() == "v1"
    assert sd.get_session_source_dir(SESSION) == session_dir / "source"
    assert len(list(session_dir.rglob("second.zip"))) == 1
    assert list(session_dir.glob(".source.incoming-*")) == []

    filler.unlink()
    delivered = sd.set_source_zip_finalize(
        upload_id="second", expected_sha256=second, session_id=SESSION
    )
    assert len((delivered / "app.py").read_text()) == 2 * 20 * KIB


def test_the_finalize_tool_answers_that_refusal_as_session_workspace_unavailable(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 150 * KIB)
    sha = _upload(_zip({"app.py": "x" * (40 * KIB)}))
    _held(root, "busy", "source/big.bin", 100 * KIB)

    answer = mcp_set_source_zip_finalize("up", sha, session_id=SESSION)

    assert answer["success"] is False
    assert answer["error_type"] == "session_workspace_unavailable"


def test_a_clone_is_refused_before_git_runs_while_the_workspaces_hold_too_much_for_it(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "MAX_CLONE_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 128 * KIB)
    _held(root, "busy", "source/big.bin", 100 * KIB)
    ran: List[str] = []
    monkeypatch.setattr(sd, "_git_executable", lambda: ran.append("git") or "git")
    monkeypatch.setattr(sd, "_clone", lambda *a, **k: ran.append("clone"))

    with pytest.raises(sd.SessionWorkspaceError):
        sd.set_source_git("https://example.test/org/repo.git", session_id="late")

    assert ran == []


# ---------------------------------------------------------------------------
# A delivery under way keeps its room
# ---------------------------------------------------------------------------


def test_an_upload_in_progress_holds_the_room_of_the_largest_zip_it_may_grow_to(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 150 * KIB)
    _start_upload("first")
    _start_upload("second")

    # Two uploads that may each grow to 64 KiB leave no room for a third in 150 KiB,
    # though the three would hold thirty bytes today.
    with pytest.raises(sd.SessionWorkspaceError):
        _start_upload("third")

    assert list((root / "third").rglob("*.part")) == []
    # The room of an upload whose workspace goes comes back with it.
    sd.remove_session_workspace("first")
    assert _start_upload("third")["received"] == 10


def test_the_room_of_an_upload_comes_back_when_its_last_chunk_lands(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 150 * KIB)
    _start_upload("first")
    _start_upload("second")
    with pytest.raises(sd.SessionWorkspaceError):
        _start_upload("third")

    # The last chunk assembles the zip, which holds what it holds and no more.
    sd.set_source_zip_chunk(
        upload_id="up", sequence=1, data_b64=_b64(b"y"), last=True, session_id="first"
    )

    assert _start_upload("third")["received"] == 10


def test_uploads_that_start_at_the_same_moment_cannot_pass_the_bound_together(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 150 * KIB)  # room for two
    racers = 8
    start = threading.Barrier(racers)
    outcomes: List[str] = []

    def begin(index: int) -> None:
        start.wait()
        try:
            _start_upload(f"racer-{index}")
        except sd.SessionWorkspaceError:
            outcomes.append("refused")
        else:
            outcomes.append("admitted")

    threads = [threading.Thread(target=begin, args=(n,)) for n in range(racers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert outcomes.count("admitted") == 2
    assert outcomes.count("refused") == racers - 2


def test_a_finalize_that_is_extracting_holds_its_room_against_another_session(
    root, monkeypatch
) -> None:
    # A stored zip of the 20 KiB tree is a little over 20 KiB, and an upload may start
    # while the other session's zip is held: 20 + 32 fits in 70. Two zips and a tree being
    # unpacked (20), and a second tree (20) after it, do not: 80 is more than 70.
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 32 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 70 * KIB)
    tree = {"app.py": "x" * (20 * KIB)}
    first = _upload(_zip(tree), "up", "first")
    second = _upload(_zip(tree), "up", "second")
    inside, release = threading.Event(), threading.Event()
    extractions: List[object] = []
    real_extractall = zipfile.ZipFile.extractall

    def extractall(self, path=None, members=None, pwd=None):
        extractions.append(path)
        if len(extractions) == 1:
            inside.set()
            assert release.wait(60), "the test never let the first extraction go on"
        return real_extractall(self, path, members, pwd)

    monkeypatch.setattr(zipfile.ZipFile, "extractall", extractall)
    thread, outcome = _in_a_thread(
        lambda: sd.set_source_zip_finalize(
            upload_id="up", expected_sha256=first, session_id="first"
        )
    )
    try:
        assert inside.wait(60)
        # The first tree is not on disk yet, so what the workspaces hold is the two zips.
        # The tree being unpacked still has its room, and a second 20 KiB tree has none.
        with pytest.raises(sd.SessionWorkspaceError):
            sd.set_source_zip_finalize(
                upload_id="up", expected_sha256=second, session_id="second"
            )
        assert len(extractions) == 1
    finally:
        release.set()
        thread.join(timeout=60)

    assert outcome == [root / "first" / "source"]
    # The refused finalize kept its zip, and the first one's room is now the bytes it
    # wrote: the same call goes through.
    delivered = sd.set_source_zip_finalize(
        upload_id="up", expected_sha256=second, session_id="second"
    )
    assert (delivered / "app.py").read_text() == "x" * (20 * KIB)


def test_finalizes_of_different_sessions_that_run_together_cannot_pass_the_bound_together(
    root, monkeypatch
) -> None:
    """The case the bound exists for: many sessions deliver at once, each reads the
    bytes held before any of the others has written a byte, and together they pass it.

    Every extraction waits at a gate until each racer has been either let through to
    extract or refused, so no tree is on disk, and no room has come back, when the last
    one decides. Compressed zips are a few hundred bytes, so what the workspaces hold
    when they decide is the zips and the room the others have set aside.
    """
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 32 * KIB)
    # Room for three 20 KiB trees, and not for a fourth.
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 70 * KIB)
    racers = 6
    tree = {"app.py": "x" * (20 * KIB)}
    shas = {
        f"racer-{n}": _upload(_zip(tree, compressed=True), "up", f"racer-{n}")
        for n in range(racers)
    }
    decided = threading.Condition()
    counts = {"extracting": 0, "refused": 0}
    let_go = threading.Event()
    outcomes: List[str] = []
    real_extractall = zipfile.ZipFile.extractall

    def extractall(self, path=None, members=None, pwd=None):
        with decided:
            counts["extracting"] += 1
            decided.notify_all()
        assert let_go.wait(60), "the test never let the extractions go on"
        return real_extractall(self, path, members, pwd)

    def finalize(name: str) -> None:
        try:
            sd.set_source_zip_finalize(
                upload_id="up", expected_sha256=shas[name], session_id=name
            )
        except sd.SessionWorkspaceError:
            with decided:
                counts["refused"] += 1
                decided.notify_all()
            outcomes.append("refused")
        except Exception as problem:  # noqa: BLE001 - the test reads it back
            outcomes.append(f"failed: {problem!r}")
        else:
            outcomes.append("admitted")

    monkeypatch.setattr(zipfile.ZipFile, "extractall", extractall)
    threads = [threading.Thread(target=finalize, args=(name,)) for name in shas]
    for thread in threads:
        thread.start()
    try:
        with decided:
            everyone_decided = decided.wait_for(
                lambda: counts["extracting"] + counts["refused"] == racers, timeout=60
            )
        assert everyone_decided, f"racers still undecided: {counts}"
        in_flight = dict(counts)
    finally:
        let_go.set()
        for thread in threads:
            thread.join(timeout=60)

    assert in_flight == {"extracting": 3, "refused": racers - 3}
    assert sorted(outcomes) == ["admitted"] * 3 + ["refused"] * (racers - 3)


def test_a_clone_under_way_holds_the_room_of_the_largest_tree_it_may_grow_to(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "MAX_CLONE_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 100 * KIB)
    inside, release = threading.Event(), threading.Event()
    cloning: List[str] = []

    def clone(*args, **kwargs) -> None:
        cloning.append("clone")
        if len(cloning) == 1:
            inside.set()
            assert release.wait(60), "the test never let the first clone go on"

    monkeypatch.setattr(sd, "_git_executable", lambda: "git")
    monkeypatch.setattr(sd, "_clone", clone)
    url = "https://example.test/org/repo.git"
    thread, outcome = _in_a_thread(lambda: sd.set_source_git(url, session_id="first"))
    try:
        assert inside.wait(60)
        # Nothing of the first clone is on disk yet; the room it may fill is still its own.
        with pytest.raises(sd.SessionWorkspaceError):
            sd.set_source_git(url, session_id="second")
        assert cloning == ["clone"]
    finally:
        release.set()
        thread.join(timeout=60)

    assert outcome == [root / "first" / "source"]
    # Once the first clone has ended, the second one may clone.
    assert sd.set_source_git(url, session_id="second") == root / "second" / "source"


def test_a_delivery_that_fails_gives_its_room_back(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 32 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 70 * KIB)
    tree = {"app.py": "x" * (20 * KIB)}
    first = _upload(_zip(tree), "up", "first")
    second = _upload(_zip(tree), "up", "second")
    extractions: List[int] = []
    real_extractall = zipfile.ZipFile.extractall

    def extractall(self, path=None, members=None, pwd=None):
        extractions.append(1)
        if len(extractions) == 1:
            raise OSError(errno.EIO, "the disk failed while the tree was written")
        return real_extractall(self, path, members, pwd)

    monkeypatch.setattr(zipfile.ZipFile, "extractall", extractall)

    with pytest.raises(OSError) as failed:
        sd.set_source_zip_finalize(
            upload_id="up", expected_sha256=first, session_id="first"
        )
    # The failure is the disk's, not a refusal for the server's bound.
    assert failed.value.errno == errno.EIO
    assert not isinstance(failed.value, sd.ServerWorkspaceLimitError)

    # A room the failed extraction kept would leave 20 KiB too little for this one.
    delivered = sd.set_source_zip_finalize(
        upload_id="up", expected_sha256=second, session_id="second"
    )
    assert (delivered / "app.py").read_text() == "x" * (20 * KIB)
    assert sd._SERVER_BYTES_RESERVED == {}


def _the_same_place(one, other) -> bool:
    """Whether two paths name one place, however each is spelled. The staged tree is gone
    from its old name by the time the scan compares it, so it is compared by path."""
    return os.path.realpath(os.fspath(one)) == os.path.realpath(os.fspath(other))


@pytest.mark.parametrize(
    ("replacing", "another"),
    [(True, 10 * KIB), (False, 30 * KIB)],
    ids=["replacing a tree", "a first tree"],
)
def test_a_finalize_keeps_its_room_while_its_tree_is_renamed_into_place(
    root, monkeypatch, replacing: bool, another: int
) -> None:
    """A scan that is under way while the staged tree is renamed into place can read the
    workspaces one tree short. It lists the session's directory before the rename and
    reaches the staged tree after it, when the tree is not under the name the scan
    listed, and was not listed under the name it has now. The room an extraction keeps
    is what counts the tree then, so a delivery that starts in that window is admitted
    against the tree and not past it.

    In KiB, with a bound of 64: a stored zip of the tree is 20, so the zip and the tree
    it replaces come to 40, and the finalize fits with the 20 it unpacks. A clone of 10
    that scans in the window reads 40 and fits; counting the 20 the extraction keeps it
    comes to 70 and does not. A first tree has its zip only: 20 and 30 fit, 40 and 30 do
    not.
    """
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 32 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 64 * KIB)
    if replacing:
        earlier = _upload(_zip({"app.py": "x" * (20 * KIB)}), "earlier")
        sd.set_source_zip_finalize(
            upload_id="earlier", expected_sha256=earlier, session_id=SESSION
        )
    sha = _upload(_zip({"app.py": "y" * (20 * KIB)}), "later")
    real_rename = sd._rename_with_retries
    real_scandir = os.scandir
    answers: List[str] = []

    def another_delivery_starts(staging: Path, target: Path) -> None:
        renamed: List[bool] = []

        def scandir(path="."):
            if _the_same_place(path, staging) and not renamed:
                real_rename(staging, target)
                renamed.append(True)
            return real_scandir(path)

        with monkeypatch.context() as scanning:
            scanning.setattr(os, "scandir", scandir)
            try:
                with sd._room_in_the_server_bound(root, another, "a clone"):
                    answers.append("admitted")
            except sd.ServerWorkspaceLimitError:
                answers.append("refused")
        if not renamed:
            real_rename(staging, target)

    def rename(source: Path, target: Path) -> None:
        if source.name.startswith(sd._STAGING_DIR_PREFIX) and target.name == "source":
            another_delivery_starts(source, target)
        else:
            real_rename(source, target)

    monkeypatch.setattr(sd, "_rename_with_retries", rename)

    delivered = sd.set_source_zip_finalize(
        upload_id="later", expected_sha256=sha, session_id=SESSION
    )

    assert answers == ["refused"]
    assert (delivered / "app.py").read_text() == "y" * (20 * KIB)
    # The delivery has ended and so has its room: the same clone fits again.
    assert sd._SERVER_BYTES_RESERVED == {}
    with sd._room_in_the_server_bound(root, another, "a clone"):
        pass


@pytest.mark.parametrize(
    ("kind", "room"),
    [("a clone", 64 * KIB), ("an extraction", 20 * KIB)],
)
def test_a_delivery_keeps_its_room_until_the_tree_it_replaced_is_deleted(
    root, monkeypatch, kind: str, room: int
) -> None:
    """A delivery that replaces a tree keeps its room until the old tree is deleted. A
    clone does: its room covers the clone, the swap and the delete. An extraction keeps
    its room as long, so the bound errs on the safe side until the delivery has ended,
    whichever way it was delivered."""
    _bound(monkeypatch, "MAX_CLONE_BYTES", 64 * KIB)
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 4 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 256 * KIB)
    monkeypatch.setattr(sd, "_git_executable", lambda: "git")
    monkeypatch.setattr(sd, "_clone", lambda *args, **kwargs: None)
    archive = _zip({"app.py": "x" * (20 * KIB)}, compressed=True)
    kept: List[int] = []
    real_delete = sd._delete_replaced_tree

    def delete(replaced: Path) -> None:
        kept.append(sum(sd._SERVER_BYTES_RESERVED.values()))
        real_delete(replaced)

    def deliver(upload_id: str) -> None:
        if kind == "a clone":
            sd.set_source_git("https://example.test/org/repo.git", session_id=SESSION)
        else:
            sha = _upload(archive, upload_id)
            sd.set_source_zip_finalize(
                upload_id=upload_id, expected_sha256=sha, session_id=SESSION
            )

    monkeypatch.setattr(sd, "_delete_replaced_tree", delete)

    deliver("first")
    assert kept == []  # nothing was replaced, so nothing was deleted
    deliver("second")

    assert kept == [room]
    assert sd._SERVER_BYTES_RESERVED == {}


@pytest.mark.parametrize(
    "failure", ["the rename into place", "the record of the new source"]
)
def test_an_extraction_that_ends_before_its_tree_is_recorded_gives_its_room_back(
    root, monkeypatch, failure: str
) -> None:
    """The room an extraction keeps lasts past its swap, so every way out of the delivery
    has to give it back: a tree that cannot be renamed into place, and a source that
    cannot be recorded once it is."""
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 32 * KIB)
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 70 * KIB)
    sha = _upload(_zip({"app.py": "x" * (20 * KIB)}))
    real_rename = sd._rename_with_retries

    def rename(source: Path, target: Path) -> None:
        if source.name.startswith(sd._STAGING_DIR_PREFIX) and target.name == "source":
            raise OSError(errno.EIO, "the disk failed while the tree was moved")
        real_rename(source, target)

    def record(*args, **kwargs) -> None:
        raise OSError(errno.EIO, "the disk failed while the source was recorded")

    if failure == "the rename into place":
        monkeypatch.setattr(sd, "_rename_with_retries", rename)
    else:
        monkeypatch.setattr(sd, "_set_session_source_dir", record)

    with pytest.raises(OSError) as failed:
        sd.set_source_zip_finalize(
            upload_id="up", expected_sha256=sha, session_id=SESSION
        )

    # The failure is the disk's, not a refusal for the server's bound.
    assert failed.value.errno == errno.EIO
    assert not isinstance(failed.value, sd.ServerWorkspaceLimitError)
    assert sd._SERVER_BYTES_RESERVED == {}


def test_a_workspace_root_that_cannot_be_listed_refuses_a_delivery_instead_of_taking_it(
    root, monkeypatch
) -> None:
    real_scandir = os.scandir

    def scandir(path="."):
        if os.fspath(path) == os.fspath(root):
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(root))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)

    # What the workspaces hold cannot be told, and the bound would switch itself off if
    # that read as nothing. The count of workspaces, which only decides whether one more
    # may be made there, still reads as none: the creation after it needs the same access.
    with pytest.raises(PermissionError):
        sd._session_workspace_bytes(root, stop_after=10**9)
    assert sd._session_workspace_count(root) == 0
    with pytest.raises(sd.SessionWorkspaceError) as refused:
        _start_upload("late")

    assert "could not read" in str(refused.value)
    assert list((root / "late").rglob("*.part")) == []


def test_a_workspace_this_process_cannot_search_refuses_a_delivery_instead_of_being_left_out(
    root, monkeypatch
) -> None:
    """The marker that says a directory is a session workspace is the first thing this
    process cannot read in one it cannot search. Read as no workspace, the directory would
    leave its bytes out of the bound, which would switch itself off for exactly that
    workspace (a permission that changed, one another account made)."""
    _held(root, "readable", "source/app.py", 700)
    _held(root, "locked-workspace", "source/big.bin", 7000)
    marker = os.fspath(root / "locked-workspace" / SESSION_MARKER)
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == marker:
            raise PermissionError(errno.EACCES, "Permission denied", marker)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)

    with pytest.raises(PermissionError):
        sd._session_workspace_bytes(root, stop_after=10**9)
    # The count of workspaces only decides whether one more may be made, and goes on
    # without the one it cannot read.
    assert sd._session_workspace_count(root) == 1
    with pytest.raises(sd.SessionWorkspaceError) as refused:
        _start_upload("late")

    assert "could not read" in str(refused.value)
    # The path that failed is below another session's workspace: it is logged, not told.
    assert "locked-workspace" not in str(refused.value)
    assert list((root / "late").rglob("*.part")) == []


class _Unreadable:
    """A directory entry whose type cannot be read: ``is_dir`` raises ``error``."""

    def __init__(self, name: str, error: OSError) -> None:
        self.name = name
        self._error = error

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        raise self._error


def test_what_a_delete_left_that_cannot_be_read_is_not_taken_for_nothing() -> None:
    name = hidden_deleting_name("ended")
    unreadable: Any = _Unreadable(
        name, PermissionError(errno.EACCES, "Permission denied")
    )
    gone: Any = _Unreadable(
        name, FileNotFoundError(errno.ENOENT, "No such file or directory")
    )

    with pytest.raises(PermissionError):
        sd._is_what_a_delete_left(unreadable)
    # An entry that is gone is not one.
    assert sd._is_what_a_delete_left(gone) is False


@pytest.mark.parametrize(
    ("gone", "number"),
    [(FileNotFoundError, errno.ENOENT), (NotADirectoryError, errno.ENOTDIR)],
    ids=["removed", "replaced by a file"],
)
def test_a_workspace_that_is_gone_while_it_is_read_is_skipped_and_does_not_refuse(
    root, monkeypatch, gone, number: int
) -> None:
    """A control for the cell above: only a directory that cannot be read refuses a
    delivery. One that vanishes between the listing and the read is on its way out (a
    session that ends, a sweep), and refusing for it would refuse every delivery that
    starts while one is removed."""
    _held(root, "readable", "source/app.py", 700)
    _held(root, "going", "source/big.bin", 7000)
    marker = os.fspath(root / "going" / SESSION_MARKER)
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == marker:
            raise gone(number, os.strerror(number), marker)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)

    assert sd._session_workspace_bytes(root, stop_after=10**9) == 700
    assert sd._session_workspace_count(root) == 1


# ---------------------------------------------------------------------------
# Controls: the bounds leave an ordinary delivery alone
# ---------------------------------------------------------------------------


def test_an_ordinary_delivery_goes_through_under_the_default_bounds(root) -> None:
    sha = _upload(_zip({"app.py": "print('x')\n"}))

    delivered = sd.set_source_zip_finalize(
        upload_id="up", expected_sha256=sha, session_id=SESSION
    )

    assert (delivered / "app.py").read_text() == "print('x')\n"


def test_deliveries_that_do_not_overlap_fill_the_bound_and_no_further(
    root, monkeypatch
) -> None:
    """Deliveries one after another are counted by what they leave on disk: the bound
    admits as many as fit, refuses the next one, and a session that ends makes room again.
    A delivery that kept its room after it had ended would refuse one of them too early."""
    _bound(monkeypatch, "_MAX_ZIP_BYTES", 4 * KIB)
    # Room for three 20 KiB trees, and not for a fourth.
    _bound(monkeypatch, "_MAX_TOTAL_WORKSPACE_BYTES", 70 * KIB)
    archive = _zip({"app.py": "x" * (20 * KIB)}, compressed=True)

    for session in ("s1", "s2", "s3"):
        sha = _upload(archive, "up", session)
        tree = sd.set_source_zip_finalize(
            upload_id="up", expected_sha256=sha, session_id=session
        )
        assert (tree / "app.py").read_text() == "x" * (20 * KIB)
    assert sd._SERVER_BYTES_RESERVED == {}

    fourth = _upload(archive, "up", "s4")
    with pytest.raises(sd.ServerWorkspaceLimitError):
        sd.set_source_zip_finalize(
            upload_id="up", expected_sha256=fourth, session_id="s4"
        )
    assert sd._SERVER_BYTES_RESERVED == {}

    sd.remove_session_workspace("s1")
    tree = sd.set_source_zip_finalize(
        upload_id="up", expected_sha256=fourth, session_id="s4"
    )
    assert (tree / "app.py").read_text() == "x" * (20 * KIB)


def test_the_defaults_leave_room_for_a_session_at_its_own_limits() -> None:
    """One session at its bounds, with its previous tree beside the new one while a
    re-delivery is swapped in and each of its uploads in progress counted as the largest
    zip it may grow to, must fit inside the server's bound."""
    one_session = 2 * sd._MAX_EXTRACTED_BYTES + (
        sd._MAX_UPLOADS_PER_SESSION * sd._MAX_ZIP_BYTES
    )

    assert sd._MAX_TOTAL_WORKSPACE_BYTES >= one_session
    assert sd._MAX_SESSION_WORKSPACES >= 1
