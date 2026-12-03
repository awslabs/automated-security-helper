# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An MCP image scan runs in a directory that holds only its output.

The scan's anchoring directory is the scan target and the config-confinement
boundary, so anchoring at the session's workspace put the delivered tree, the
uploads, the image archives and the materialized profile inside both. It is a
dedicated empty directory under the session instead, and a delivered archive
that is no longer on disk is refused before anything starts.

run_ash_scan also refuses that directory as a caller's ``source_dir``, in any
spelling the filesystem reads as it. On a case-insensitive volume (macOS by
default) ``Image-Scan`` names the anchor directory, but ``Path.resolve()``
keeps the letters it was given, so comparing resolved paths as text tells the
two spellings apart. The volume is simulated rather than required: the
``same_by_identity`` that source_delivery calls is replaced by a version
that folds case, so those tests read the same on a case-sensitive host. One
test runs only where the temporary directory's own volume folds case.

Some network and FUSE file systems report inode 0 for every file, which makes
any two of their directories one to a comparison of device and inode. An
``os.stat`` that reports inode 0 under the temporary directory stands in for
such a volume, and a directory beside the anchor is still not the anchor there.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import tarfile
from unittest.mock import AsyncMock, patch

import pytest

from automated_security_helper.cli import mcp_server
from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.utils import output_dir_links
from tests.snapshot.mcp.mcp_snapshot_support import make_ctx

pytestmark = pytest.mark.unit

_SESSION = "session-image-anchor"
IMAGE_REF = "registry.example.com/team/app@sha256:" + "a" * 64


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(sd, "resolve_workspace_root", lambda: tmp_path)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path))
    # The operator's registry allowlist admits nothing by default; these rows
    # are about the scan's anchoring, not the gate.
    monkeypatch.setenv("ASH_MCP_IMAGE_ALLOWED_REGISTRIES", "registry.example.com")
    yield tmp_path
    sd._drop_session_source_dir(_SESSION)
    # The locator too: left behind, it points a LATER test's session at this
    # test's deleted tmp_path (the registry is module-level state).
    sd._drop_session_image_locator(_SESSION)


def _tar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"[]"))
    return buf.getvalue()


@pytest.fixture
def case_folding_volume(monkeypatch):
    """Make ``same_by_identity`` answer as a case-insensitive volume would.

    Two names that differ only in letter case are one file there, while
    ``Path.resolve()`` keeps the letters it was given. Both sides are compared
    resolved, because the anchor is handed over unresolved. A pair that differs
    in more than letter case is left to the real function, so another directory
    is still another one and a missing path still has no identity.
    """
    real_same_by_identity = output_dir_links.same_by_identity

    def same_by_identity(first, second):
        one = os.path.realpath(first).lower()
        other = os.path.realpath(second).lower()
        if one == other:
            return True
        return real_same_by_identity(first, second)

    monkeypatch.setattr(sd, "same_by_identity", same_by_identity, raising=False)


@pytest.fixture
def a_volume_that_cannot_answer(monkeypatch):
    """Make ``same_by_identity`` find no identity, as for a missing path."""

    def same_by_identity(first, second):
        return False

    monkeypatch.setattr(sd, "same_by_identity", same_by_identity, raising=False)


@pytest.fixture
def a_volume_without_inodes(tmp_path, monkeypatch):
    """Report inode 0 for every path under ``tmp_path``, as some volumes do.

    Some network and FUSE file systems report it for every file, so comparing
    device and inode takes any two of their directories for one. Paths outside
    ``tmp_path`` are left alone.
    """
    real_stat = os.stat
    prefixes = (os.path.abspath(tmp_path), os.path.realpath(tmp_path))

    def stat(path, *args, **kwargs):
        found = real_stat(path, *args, **kwargs)
        try:
            named = os.path.abspath(os.fspath(path))
        except TypeError:
            return found
        if any(named == p or named.startswith(p + os.sep) for p in prefixes):
            fields = tuple(found)
            return os.stat_result(fields[:1] + (0,) + fields[2:])
        return found

    monkeypatch.setattr(os, "stat", stat)


async def _run(source_dir=None):
    ctx = make_ctx({"mcp-session-id": _SESSION})
    scan = AsyncMock(return_value={"success": True, "scan_id": "scan-1"})
    with patch.object(mcp_server, "mcp_scan_directory", scan):
        result = await mcp_server.run_ash_scan(ctx, source_dir=source_dir)
    return result, scan


@pytest.mark.asyncio
async def test_a_reference_scan_is_anchored_at_a_dedicated_empty_directory(workspace):
    sd.set_source_image(IMAGE_REF, session_id=_SESSION)
    # Things a session workspace holds that the scan must not see.
    session_dir = workspace / _SESSION
    (session_dir / "source").mkdir(parents=True, exist_ok=True)
    (session_dir / "source" / "old.py").write_text("x = 1\n")

    result, scan = await _run()

    assert result.get("success") is True, result
    anchor = scan.call_args.kwargs["directory_path"]
    assert anchor == str(session_dir / "image-scan")
    assert not any((session_dir / "image-scan").iterdir())
    assert scan.call_args.kwargs["asset"].image.ref == IMAGE_REF


@pytest.mark.asyncio
async def test_a_delivered_archive_that_is_gone_is_refused_before_the_scan(workspace):
    payload = _tar_bytes()
    sd.set_source_image_archive_chunk(
        upload_id="up",
        sequence=0,
        data_b64=base64.b64encode(payload).decode("ascii"),
        last=True,
        workspace_root=workspace,
        session_id=_SESSION,
    )
    archive = sd.set_source_image_archive_finalize(
        upload_id="up",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        workspace_root=workspace,
        session_id=_SESSION,
    )
    archive.unlink()

    result, scan = await _run()

    assert result["success"] is False
    assert result["error_type"] == "delivered_image_missing"
    scan.assert_not_called()


@pytest.mark.asyncio
async def test_a_delivered_archive_that_is_present_is_scanned(workspace):
    payload = _tar_bytes()
    sd.set_source_image_archive_chunk(
        upload_id="up",
        sequence=0,
        data_b64=base64.b64encode(payload).decode("ascii"),
        last=True,
        workspace_root=workspace,
        session_id=_SESSION,
    )
    sd.set_source_image_archive_finalize(
        upload_id="up",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        workspace_root=workspace,
        session_id=_SESSION,
    )

    result, scan = await _run()

    assert result.get("success") is True, result
    scan.assert_called_once()


def test_a_spelling_the_volume_folds_onto_the_anchor_names_the_anchor(
    workspace, case_folding_volume
):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)
    assert sd.is_session_image_scan_dir(anchor.parent / "Image-Scan", _SESSION)


@pytest.mark.asyncio
async def test_the_anchor_in_other_letter_case_is_refused_as_a_source_dir(
    workspace, case_folding_volume
):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)

    result, scan = await _run(source_dir=str(anchor.parent / "Image-Scan"))

    assert result["success"] is False
    assert result["error_type"] == "source_dir_not_usable"
    assert "image-scan directory" in result["error"]
    scan.assert_not_called()


def test_the_anchors_own_spelling_names_it_before_it_exists(workspace):
    anchor = workspace / _SESSION / "image-scan"
    assert not anchor.exists()
    assert sd.is_session_image_scan_dir(anchor, _SESSION)


@pytest.mark.skipif(
    os.name == "nt", reason="path equality ignores letter case on Windows"
)
def test_a_spelling_the_filesystem_cannot_answer_for_is_not_the_anchor(
    workspace, a_volume_that_cannot_answer
):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)
    assert sd.is_session_image_scan_dir(anchor.parent / "Image-Scan", _SESSION) is False
    assert sd.is_session_image_scan_dir(anchor, _SESSION)


def test_a_directory_beside_the_anchor_is_not_the_anchor(
    workspace, case_folding_volume
):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)
    beside = anchor.parent / "source"
    beside.mkdir()
    assert sd.is_session_image_scan_dir(beside, _SESSION) is False


def test_a_directory_beside_the_anchor_is_not_the_anchor_on_a_volume_without_inodes(
    workspace, a_volume_without_inodes
):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)
    beside = anchor.parent / "source"
    beside.mkdir()
    assert sd.is_session_image_scan_dir(beside, _SESSION) is False
    assert sd.is_session_image_scan_dir(anchor, _SESSION)


@pytest.mark.asyncio
async def test_the_anchor_is_refused_as_a_source_dir(workspace):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)

    result, scan = await _run(source_dir=str(anchor))

    assert result["success"] is False
    assert result["error_type"] == "source_dir_not_usable"
    assert "image-scan directory" in result["error"]
    scan.assert_not_called()


@pytest.mark.asyncio
async def test_on_a_case_folding_volume_the_anchor_in_capitals_is_refused(workspace):
    anchor = sd.ensure_session_image_scan_dir(_SESSION)
    in_capitals = anchor.parent / "IMAGE-SCAN"
    if not in_capitals.is_dir():
        pytest.skip(
            "this volume tells letter case apart, so the spelling names nothing"
        )

    result, scan = await _run(source_dir=str(in_capitals))

    assert result["success"] is False
    assert result["error_type"] == "source_dir_not_usable"
    assert "image-scan directory" in result["error"]
    scan.assert_not_called()
