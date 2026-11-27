"""The workspace sweep judges each entry on its own: one workspace that cannot
be removed does not stop the others, entries ASH did not create are never
touched, and a failed removal is named.
"""

import os
import sys
import time
from pathlib import Path

import pytest

from automated_security_helper.cli.mcp import sessions
from automated_security_helper.cli.mcp.session_paths import mark_session_workspace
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


def make_sessions(root: Path) -> None:
    for name in SESSIONS:
        sandbox = mark_session_workspace(root / name)
        (sandbox / "results.json").write_bytes(("{" + name + "}").encode())
        age(sandbox)


@pytest.fixture
def untouchables(tmp_path, root):
    """Four entries the sweep must never remove, aged like the sessions."""
    notes = root / "notes"
    notes.mkdir()
    (notes / "todo.txt").write_bytes(b"todo\n")
    stray = root / "stray.txt"
    stray.write_bytes(b"stray\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"keep\n")
    linked = root / "linked"
    linked.symlink_to(outside, target_is_directory=True)
    refused_name = root / "bad name"
    refused_name.mkdir()
    (refused_name / ".ash-mcp-session").write_bytes(b"")
    age(notes)
    age(refused_name)
    os.utime(stray, (time.time() - OLD,) * 2)
    return {
        "todo": (notes / "todo.txt", b"todo\n"),
        "stray": (stray, b"stray\n"),
        "keep": (outside / "keep.txt", b"keep\n"),
        "link": linked,
        "refused": refused_name,
    }


def assert_untouched(items) -> None:
    for key in ("todo", "stray", "keep"):
        path, data = items[key]
        assert_bytes_unchanged(path, data)
    assert items["link"].is_symlink()
    assert items["refused"].is_dir()


@pytest.mark.skipif(
    sys.platform == "win32", reason="symbolic links need privileges on Windows"
)
def test_the_three_aged_workspaces_go_and_everything_else_stays(root, untouchables):
    make_sessions(root)
    removed = sessions.sweep_stale_workspaces(TTL)
    assert sorted(removed) == SESSIONS
    assert_untouched(untouchables)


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
    assert_untouched(untouchables)


def test_a_session_in_use_is_kept(root):
    make_sessions(root)
    removed = sessions.sweep_stale_workspaces(TTL, in_use={"sess-b"})
    assert sorted(removed) == ["sess-a", "sess-c"]
    assert (root / "sess-b" / "results.json").is_file()
