# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A delivered zip may not carry git's own metadata.

A zip delivered over MCP carries source, not a repository, so it never needs a ``.git``
entry. The finalize therefore refuses an archive that holds a member named ``.git`` at
any depth, a directory entry or a file (a ``.git`` file is git's pointer to a repository
kept elsewhere), and any member below one. The refusal comes with the other member
checks, before anything is extracted, and names the member.

The name is compared the way a filesystem compares it, so a spelling that opens the
same directory on macOS or Windows is refused as well: any case (``.GIT``), a trailing
dot or space, the NTFS short name ``git~1``, an NTFS stream suffix, and a character
the filesystem ignores. Names that only start with the same letters (``.gitignore``,
``.github``, ``.gitattributes``, ``.gitmodules``) or end with them (``repo.git``) name
something else and stay accepted.

How the tests work
------------------
Every test is DISARMED: the workspace root is the test's own tmp_path, and nothing
runs git, a scanner or the network.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
from pathlib import Path
from typing import Dict

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp_tools import mcp_set_source_zip_finalize
from automated_security_helper.utils import source_archive

pytestmark = pytest.mark.unit

SESSION = "zip-git-metadata"

#: A pointer to a repository kept elsewhere, the content of a ``.git`` file.
POINTER = "gitdir: ../elsewhere/.git/worktrees/tree\n"

#: Members the finalize refuses, each named by its spelling.
REFUSED = {
    "directory-entry": ".git/",
    "file-in-the-directory": ".git/config",
    "nested-directory": "project/.git/HEAD",
    "deeply-nested": "a/b/c/.git/hooks/post-checkout",
    "upper-case": ".GIT/config",
    "mixed-case": "src/.Git/config",
    "pointer-file": ".git",
    "nested-pointer-file": "vendor/lib/.git",
    "upper-case-pointer-file": "vendor/.GIT",
    "trailing-dot": ".git./config",
    "trailing-space": ".git /config",
    "ntfs-short-name": "GIT~1/config",
    "ntfs-stream": ".git::$INDEX_ALLOCATION/config",
    "ignored-character": ".g" + chr(0x200C) + "it/config",
}

#: Names that look like git's but are not, which stay accepted.
ACCEPTED = {
    "gitignore": ".gitignore",
    "github-directory": ".github/workflows/ci.yml",
    "gitattributes": ".gitattributes",
    "gitmodules": ".gitmodules",
    "gitkeep": "empty/.gitkeep",
    "a-directory-named-like-a-bare-repository": "repo.git/README.md",
    "a-name-that-contains-git": "docs/using-git.md",
    "a-name-that-starts-with-git": "git.txt",
    "a-dotted-name": ".git-hooks/pre-commit",
}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    monkeypatch.setattr(sd, "_SESSION_SOURCE_DIRS", {})
    return root


def _zip(members: Dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return buffer.getvalue()


def _upload(payload: bytes, upload_id: str) -> str:
    sd.set_source_zip_chunk(
        upload_id=upload_id,
        sequence=0,
        data_b64=base64.b64encode(payload).decode("ascii"),
        last=True,
        session_id=SESSION,
    )
    return hashlib.sha256(payload).hexdigest()


def _deliver(members: Dict[str, str], upload_id: str = "up") -> Path:
    payload = _zip(members)
    return sd.set_source_zip_finalize(
        upload_id=upload_id,
        expected_sha256=_upload(payload, upload_id),
        session_id=SESSION,
    )


# ---------------------------------------------------------------------------
# The member check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(REFUSED.values()), ids=list(REFUSED))
def test_the_member_check_refuses_a_name_that_opens_git_metadata(name):
    with pytest.raises(ValueError, match="git metadata in zip") as refused:
        sd._validate_zip_member(name)

    assert repr(name) in str(refused.value), "the refusal does not name the member"


@pytest.mark.parametrize("name", list(ACCEPTED.values()), ids=list(ACCEPTED))
def test_the_member_check_accepts_a_name_that_only_looks_like_git_metadata(name):
    sd._validate_zip_member(name)


@pytest.mark.parametrize(
    "name",
    ["../.git/config", "/.git/config", ".git/../../escape"],
)
def test_a_path_traversal_is_still_refused_as_one(name):
    with pytest.raises(ValueError, match=r"path traversal|absolute path"):
        sd._validate_zip_member(name)


@pytest.mark.parametrize(
    "name",
    [".git./config", ".git /config", ".git::$INDEX_ALLOCATION/config"],
    ids=["trailing-dot", "trailing-space", "ntfs-stream"],
)
def test_a_spelling_windows_cannot_hold_is_refused_as_git_metadata_on_windows(
    name, monkeypatch
):
    """On Windows the source-archive rules refuse these names as names Windows cannot
    hold. The ``.git`` rule runs before that rule, so the refusal names the git
    metadata there, as it does on every other platform."""
    monkeypatch.setattr(source_archive, "_ON_WINDOWS", True)

    with pytest.raises(ValueError, match="git metadata in zip") as refused:
        sd._validate_zip_member(name)

    assert repr(name) in str(refused.value), "the refusal does not name the member"


def test_a_name_windows_cannot_hold_keeps_its_own_refusal_on_windows(monkeypatch):
    monkeypatch.setattr(source_archive, "_ON_WINDOWS", True)

    with pytest.raises(source_archive.SourceArchiveRefused) as refused:
        sd._validate_zip_member("src/nul.txt")

    assert refused.value.kind is source_archive.SourceArchiveRefusal.RESERVED_NAME


# ---------------------------------------------------------------------------
# The finalize
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(REFUSED.values()), ids=list(REFUSED))
def test_a_zip_with_such_a_member_is_refused_and_nothing_is_extracted(workspace, name):
    body = POINTER if not name.endswith("/") else ""
    members = {"src/app.py": "print('x')\n", name: body}

    with pytest.raises(ValueError, match="git metadata in zip") as refused:
        _deliver(members)

    assert repr(name) in str(refused.value)
    assert sd.get_session_source_dir(SESSION) is None
    assert not (workspace / SESSION / "source").exists()
    # The member ahead of the refused one was not extracted: no file of that name
    # is anywhere under the session's workspace.
    assert list((workspace / SESSION).rglob("app.py")) == []


def test_a_pointer_file_is_refused_whatever_it_says():
    for body in (POINTER, "gitdir:no-space", "anything at all", ""):
        with pytest.raises(ValueError, match="git metadata in zip"):
            _deliver({"module/.git": body, "module/code.py": "x = 1\n"}, "pointer")


def test_a_refused_zip_is_removed_with_the_refusal(workspace):
    with pytest.raises(ValueError, match="git metadata in zip"):
        _deliver({".git/config": "[core]\n"}, "gone")

    incoming = workspace / SESSION / "incoming"
    leftovers = [p.name for p in incoming.glob("gone*")] if incoming.is_dir() else []
    assert leftovers == []


@pytest.mark.parametrize("name", list(ACCEPTED.values()), ids=list(ACCEPTED))
def test_a_zip_with_only_look_alike_names_is_delivered(name):
    source = _deliver({"README.md": "hello\n", name: "content\n"})

    assert (source / "README.md").read_text() == "hello\n"
    assert (source / name).read_text() == "content\n"


def test_a_refused_redelivery_leaves_the_delivered_tree_in_place():
    first = _deliver({"keep.txt": "kept\n"}, "first")

    with pytest.raises(ValueError, match="git metadata in zip"):
        _deliver({"new.txt": "new\n", ".git/config": "[core]\n"}, "second")

    assert sd.get_session_source_dir(SESSION) == first
    assert (first / "keep.txt").read_text() == "kept\n"
    assert not (first / "new.txt").exists()


def test_the_tool_answers_the_refusal_with_the_member_named_and_no_error_type():
    payload = _zip({"app/.git": POINTER, "app/main.py": "x = 1\n"})
    checksum = _upload(payload, "tool")

    answer = mcp_set_source_zip_finalize(
        upload_id="tool", expected_sha256=checksum, session_id=SESSION
    )

    assert answer["success"] is False
    assert "git metadata in zip" in answer["error"]
    assert re.search(r"app/\.git", answer["error"])
    assert "error_type" not in answer
