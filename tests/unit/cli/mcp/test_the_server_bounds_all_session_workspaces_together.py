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
  tree it may grow to, and a zip's extraction as the size of the tree it unpacks.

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
import hashlib
import io
import os
import threading
import zipfile
from pathlib import Path
from typing import Dict, List

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp_tools import (
    mcp_set_source_zip_chunk,
    mcp_set_source_zip_finalize,
)
from automated_security_helper.config.session_paths import (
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
    return path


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


def _zip(members: Dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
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


# ---------------------------------------------------------------------------
# How many session workspaces
# ---------------------------------------------------------------------------


def test_a_session_with_no_workspace_is_refused_while_the_server_holds_the_most_it_keeps(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        sd.ensure_session_workspace(f"held-{index}")

    with pytest.raises(sd.SessionWorkspaceError) as refused:
        sd.ensure_session_workspace("one-too-many")

    assert "3 session workspaces" in str(refused.value)
    assert not (root / "one-too-many").exists()


def test_a_session_that_has_its_workspace_is_not_refused_at_the_limit(
    root, monkeypatch
) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        sd.ensure_session_workspace(f"held-{index}")

    again = sd.ensure_session_workspace("held-1")

    assert again == root / "held-1"


def test_a_workspace_the_server_removes_frees_its_place(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    for index in range(3):
        sd.ensure_session_workspace(f"held-{index}")
    with pytest.raises(sd.SessionWorkspaceError):
        sd.ensure_session_workspace("waiting")

    sd.remove_session_workspace("held-0")

    assert sd.ensure_session_workspace("waiting") == root / "waiting"


def test_only_directories_made_as_session_workspaces_count(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 3)
    # What an operator keeps under the root, and what a delete left: none of it is a
    # session, so none of it takes a place.
    _held(root, "operators-notes", "todo.txt", 10, marked=False)
    (root / "a-file").write_text("x")
    _held(root, hidden_deleting_name("ended"), "source/old.py", 10, marked=False)
    sd.ensure_session_workspace("first")
    sd.ensure_session_workspace("second")

    assert sd.ensure_session_workspace("third") == root / "third"
    with pytest.raises(sd.SessionWorkspaceError):
        sd.ensure_session_workspace("fourth")


@POSIX
def test_a_link_to_a_workspace_is_not_a_second_workspace(root, monkeypatch) -> None:
    _bound(monkeypatch, "_MAX_SESSION_WORKSPACES", 2)
    sd.ensure_session_workspace("real")
    (root / "alias").symlink_to(root / "real", target_is_directory=True)

    assert sd.ensure_session_workspace("second") == root / "second"
    with pytest.raises(sd.SessionWorkspaceError):
        sd.ensure_session_workspace("third")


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
            sd.ensure_session_workspace(f"racer-{index}")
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
    sd.ensure_session_workspace("held")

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
# Controls: the bounds leave an ordinary delivery alone
# ---------------------------------------------------------------------------


def test_an_ordinary_delivery_goes_through_under_the_default_bounds(root) -> None:
    sha = _upload(_zip({"app.py": "print('x')\n"}))

    delivered = sd.set_source_zip_finalize(
        upload_id="up", expected_sha256=sha, session_id=SESSION
    )

    assert (delivered / "app.py").read_text() == "print('x')\n"


def test_the_defaults_leave_room_for_a_session_at_its_own_limits() -> None:
    """One session at its bounds, with its previous tree beside the new one while a
    re-delivery is swapped in, must fit inside the server's bound."""
    one_session = 2 * sd._MAX_EXTRACTED_BYTES + sd._MAX_INCOMING_BYTES

    assert sd._MAX_TOTAL_WORKSPACE_BYTES >= one_session
    assert sd._MAX_SESSION_WORKSPACES >= 1
