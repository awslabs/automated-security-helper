"""The workspace sweep judges each entry on its own: one workspace that cannot
be removed does not stop the others, entries ASH did not create are never
touched, and a failed removal is named. A symbolic link to a directory that
carries the session marker and is as old as a stale session is not followed.
"""

import os
import sys
import time
from pathlib import Path

import pytest

from automated_security_helper.cli.mcp import sessions
from automated_security_helper.cli.mcp.session_paths import (
    SESSION_MARKER,
    mark_session_workspace,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
)

pytestmark = pytest.mark.unit

OLD = 400 * 24 * 3600
TTL = 24 * 3600
SESSIONS = ["sess-a", "sess-b", "sess-c"]


@pytest.fixture
def root(tmp_path, monkeypatch) -> Path:
    workspace = tmp_path / "root"
    workspace.mkdir()
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(workspace))
    monkeypatch.delenv("ASH_MCP_TRANSPORT", raising=False)
    monkeypatch.setattr(sessions, "_sweep_failures_warned", set())
    sessions.reset_default_registry_for_tests()
    yield workspace
    sessions.reset_default_registry_for_tests()


def age(path: Path) -> None:
    stamp = time.time() - OLD
    # Windows cannot set a link's own times (os.utime has no follow_symlinks
    # there); the symlink fixture is skipped there, so following is the same call.
    follow = os.utime not in os.supports_follow_symlinks
    for item in [*path.rglob("*"), path]:
        os.utime(item, (stamp, stamp), follow_symlinks=follow)


def age_link(link: Path) -> None:
    """Age the link's own times, without following it.

    A sweep that followed the link would read the times of the directory it points
    at, and the link's own are read first. Where ``os.utime`` cannot set a link's
    own times (Windows, where these cases are skipped) the link stays young, a
    sweep that followed it would keep it, and the trap is not armed.
    """
    if os.utime in os.supports_follow_symlinks:
        stamp = time.time() - OLD
        os.utime(link, (stamp, stamp), follow_symlinks=False)


def make_sessions(root: Path) -> None:
    for name in SESSIONS:
        sandbox = mark_session_workspace(root / name)
        (sandbox / "results.json").write_bytes(("{" + name + "}").encode())
        age(sandbox)


@pytest.fixture
def untouchables(tmp_path, root):
    """Entries the sweep must never remove, aged like the sessions.

    The link is the trap for a sweep that follows links: it points at a directory
    outside the root that carries the session marker, and the link and everything
    behind it are as old as a stale session. Only the sweep's refusal of a link
    keeps it.
    """
    notes = root / "notes"
    notes.mkdir()
    (notes / "todo.txt").write_bytes(b"todo\n")
    stray = root / "stray.txt"
    stray.write_bytes(b"stray\n")
    outside = mark_session_workspace(tmp_path / "outside")
    (outside / "keep.txt").write_bytes(b"keep\n")
    linked = root / "linked"
    linked.symlink_to(outside, target_is_directory=True)
    refused_name = root / "bad name"
    refused_name.mkdir()
    (refused_name / ".ash-mcp-session").write_bytes(b"")
    age(notes)
    age(refused_name)
    age(outside)
    age_link(linked)
    os.utime(stray, (time.time() - OLD,) * 2)
    return {
        "todo": (notes / "todo.txt", b"todo\n"),
        "stray": (stray, b"stray\n"),
        "keep": (outside / "keep.txt", b"keep\n"),
        "marker": (outside / SESSION_MARKER, b""),
        "link": linked,
        "refused": refused_name,
    }


def assert_untouched(items, capture) -> None:
    for key in ("todo", "stray", "keep", "marker"):
        path, data = items[key]
        assert_bytes_unchanged(path, data)
    assert items["link"].is_symlink()
    assert items["refused"].is_dir()
    # A failed removal is reported as a warning. One that names the link (by its id,
    # its path or its hidden delete name) means the sweep tried to remove it, or
    # what it points at, and failed.
    link = items["link"]
    needles = (f"'{link.name}'", str(link), f".{link.name}.deleting")
    named = [
        record.getMessage()
        for record in ash_warnings(capture)
        if any(needle in record.getMessage() for needle in needles)
    ]
    assert named == [], named


@pytest.mark.skipif(
    sys.platform == "win32", reason="symbolic links need privileges on Windows"
)
def test_the_three_aged_workspaces_go_and_everything_else_stays(
    root, untouchables, capture
):
    make_sessions(root)
    removed = sessions.sweep_stale_workspaces(TTL)
    assert sorted(removed) == SESSIONS
    assert_untouched(untouchables, capture)


@pytest.mark.skipif(
    sys.platform == "win32", reason="symbolic links need privileges on Windows"
)
def test_a_removal_that_fails_leaves_that_workspace_and_names_it_once(
    root, untouchables, monkeypatch, capture
):
    make_sessions(root)
    real = sessions._set_session_state_aside

    def failing_for_b(session_id, sandbox_path):
        if session_id == "sess-b":
            raise PermissionError(13, "Permission denied", str(sandbox_path))
        return real(session_id, sandbox_path)

    monkeypatch.setattr(sessions, "_set_session_state_aside", failing_for_b)
    removed = sessions.sweep_stale_workspaces(TTL)
    sessions.sweep_stale_workspaces(TTL)
    assert sorted(removed) == ["sess-a", "sess-c"]
    assert (root / "sess-b" / "results.json").read_bytes() == b"{sess-b}"
    assert_ash_warning_naming(
        capture, "The TTL sweep could not remove session 'sess-b'"
    )
    named = [
        record
        for record in ash_warnings(capture)
        if "could not remove session 'sess-b'" in record.getMessage()
    ]
    assert len(named) == 1, [record.getMessage() for record in named]
    assert_untouched(untouchables, capture)


def test_a_session_in_use_is_kept(root):
    make_sessions(root)
    removed = sessions.sweep_stale_workspaces(TTL, in_use={"sess-b"})
    assert sorted(removed) == ["sess-a", "sess-c"]
    assert (root / "sess-b" / "results.json").is_file()
