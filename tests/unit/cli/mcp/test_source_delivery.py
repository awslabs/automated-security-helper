# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for Track 10.2: MCP source delivery (git-ref + chunked zip upload)."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.utils.git_command import GIT_SAFETY_OPTIONS

pytestmark = pytest.mark.unit


_SESSION = "session-test"

#: What ``_git_executable`` answers in the tests that replace ``subprocess.run``, so
#: the argv they assert is the same on every machine.
GIT = "/opt/git/bin/git"
_REAL_GIT_EXECUTABLE = sd._git_executable


@pytest.fixture(autouse=True)
def resolved_git(monkeypatch):
    monkeypatch.setattr(sd, "_git_executable", lambda: GIT)


# ---------------------------------------------------------------------------
# Workspace-root resolution.
# ---------------------------------------------------------------------------


class TestResolveWorkspaceRoot:
    def test_env_var_wins(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "custom"))
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
        assert sd.resolve_workspace_root() == tmp_path / "custom"

    def test_falls_back_to_xdg(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
        assert sd.resolve_workspace_root() == tmp_path / "xdg" / "ash-mcp"

    def test_falls_back_to_home_cache(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)
        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
        # We can't easily fake home, but the result must end in .cache/ash-mcp.
        result = sd.resolve_workspace_root()
        assert result.name == "ash-mcp"
        assert result.parent.name == ".cache"


# ---------------------------------------------------------------------------
# session_id sanitization.
# ---------------------------------------------------------------------------


class TestSessionIdSanitization:
    """These assert on ValueError rather than on the wording.

    The rule moved into ``cli/mcp/session_paths.py`` and the message changed with
    it. Matching the old text here would have coupled three call sites' tests to
    one function's phrasing; ``test_session_paths.py`` owns the message.
    """

    def test_traversal_session_id_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            sd._session_workspace(tmp_path, "../escape")

    def test_absolute_session_id_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            sd._session_workspace(tmp_path, "/etc")

    def test_empty_session_id_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            sd._session_workspace(tmp_path, "")

    @pytest.mark.parametrize("bad", ["D:x", "C:", "a b", "a?b", "a:b", "a\x00b"])
    def test_a_session_id_outside_the_allowlist_is_rejected(self, tmp_path, bad):
        """The site applies the rule, not merely the helper in isolation.

        ``test_session_paths.py`` proves the allowlist works. This proves this
        call site reaches it -- which is the half that goes wrong when one of
        several similar sites is updated and the others are left behind.
        """
        with pytest.raises(ValueError):
            sd._session_workspace(tmp_path, bad)

    def test_an_ordinary_session_id_still_returns_the_child_path(self, tmp_path):
        """Positive control, and it pins the unresolved return shape."""
        assert sd._session_workspace(tmp_path, "session-a") == tmp_path / "session-a"

    @pytest.mark.parametrize("bad", ["../elsewhere", "D:x", ".", "", "a b"])
    @pytest.mark.parametrize("builder", ["_part_path", "_meta_path", "_final_zip_path"])
    def test_an_upload_id_outside_the_allowlist_is_rejected(
        self, tmp_path, builder, bad
    ):
        """All three upload-path builders, not just the one that used to check.

        ``_part_path`` carried a check and its two siblings carried none, even
        though all three build a filename from the same caller-supplied id and are
        called independently -- ``_read_next_sequence`` reaches ``_meta_path``
        without ``_part_path`` running first. Parametrized over the three so
        adding a fourth builder without the check is a failing test rather than a
        quiet gap.
        """
        with pytest.raises(ValueError):
            getattr(sd, builder)(tmp_path, bad)

    @pytest.mark.parametrize(
        "builder,suffix",
        [
            ("_part_path", ".zip.part"),
            ("_meta_path", ".next"),
            ("_final_zip_path", ".zip"),
        ],
    )
    def test_an_ordinary_upload_id_still_builds_its_path(
        self, tmp_path, builder, suffix
    ):
        """Positive control for all three, so the parametrized refusal above
        cannot be satisfied by a builder that raises unconditionally."""
        got = getattr(sd, builder)(tmp_path, "upload-1")

        assert got.name == f"upload-1{suffix}"
        assert got.parent == tmp_path / "incoming"


# ---------------------------------------------------------------------------
# git clone (mocked).
# ---------------------------------------------------------------------------


class TestSetSourceGit:
    def test_happy_path_calls_git_clone(self, tmp_path):
        called = {}

        def fake_run(cmd, **kw):
            called.setdefault("cmds", []).append(cmd)
            res = MagicMock()
            res.returncode = 0
            res.stdout = ""
            res.stderr = ""
            return res

        with patch.object(sd, "_run_git", side_effect=fake_run):
            target = sd.set_source_git(
                url="https://example.com/foo.git",
                workspace_root=tmp_path,
                session_id=_SESSION,
            )

        assert target == tmp_path / _SESSION / "source"
        clone = called["cmds"][0]
        # git by the absolute path it resolved to, never by name.
        assert clone[0] == GIT
        # The -c options git runs with come before the subcommand; see
        # test_set_source_git_uses_no_server_credentials.py for what they do.
        at = clone.index("clone")
        assert clone[at : at + 3] == ["clone", "--depth", "1"]
        # "--" fences the url off from git's option parsing, so it sits after
        # the end-of-options marker rather than directly after the depth.
        assert clone[at + 3] == "--"
        assert clone[at + 4] == "https://example.com/foo.git"
        # Workspace was recorded.
        assert sd.get_session_source_dir(_SESSION) == target
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_every_git_run_gets_no_stdin(self, tmp_path):
        """A clone source can be a repository on this machine, and git reads the
        files it names: cloning a linked worktree whose admin commondir was
        linked to /dev/stdin, git waited on an open stdin (git 2.50.1, measured)
        and returned at once on /dev/null. On the stdio transport the server's
        stdin carries the client's requests."""
        seen = []

        class _FakeProcess:
            returncode = 0
            pid = 1

            def communicate(self, timeout=None):
                return b"", b""

        def fake_popen(cmd, **kw):
            seen.append((cmd, kw))
            return _FakeProcess()

        # _run_git starts git through subprocess.Popen, so that is the seam
        # where the stdin it hands the child is visible.
        with patch.object(sd.subprocess, "Popen", side_effect=fake_popen):
            sd.set_source_git(
                url="https://example.com/foo.git",
                ref="main",
                workspace_root=tmp_path,
                session_id=_SESSION,
            )

        # Past git and git_argv's options, then past -C <dir> where it is given.
        subcommands = []
        for cmd, _ in seen:
            rest = cmd[1 + len(GIT_SAFETY_OPTIONS) :]
            # Every command carries one more -c setting (_GIT_CONFIG),
            # before -C <dir> and the subcommand.
            while rest[0] == "-c":
                rest = rest[2:]
            subcommands.append(rest[0] if rest[0] != "-C" else rest[2])
        assert subcommands == ["clone", "fetch", "checkout", "ls-files"]
        assert all(kw.get("stdin") is sd.subprocess.DEVNULL for _, kw in seen)
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_every_git_run_carries_the_network_flags(self, tmp_path):
        """The clone, the fetch and the checkout each carry
        ``-c http.followRedirects=false`` before their subcommand and run with
        ``GIT_LFS_SKIP_SMUDGE=1`` in their environment. The checkout does not
        usually reach the network, so the flags ride every command rather than
        only the ones documented as contacting the remote."""
        seen = []

        def fake_run(cmd, **kw):
            seen.append((list(cmd), kw))
            res = MagicMock()
            res.returncode = 0
            res.stdout = ""
            res.stderr = ""
            return res

        with patch.object(sd, "_run_git", side_effect=fake_run):
            sd.set_source_git(
                url="https://example.com/foo.git",
                ref="main",
                workspace_root=tmp_path,
                session_id=_SESSION,
            )

        # The clone, the fetch, the checkout, and the listing of what it checked out.
        assert len(seen) == 4, seen
        for subcommand in ("clone", "fetch", "checkout"):
            hit = next(((cmd, kw) for cmd, kw in seen if subcommand in cmd), None)
            assert hit is not None, (subcommand, seen)
            cmd, kw = hit
            setting = cmd.index("http.followRedirects=false")
            assert cmd[setting - 1] == "-c", cmd
            assert setting < cmd.index(subcommand), cmd
            env = kw.get("env") or {}
            skip_smudge = env.get("GIT_LFS_SKIP_SMUDGE")
            assert skip_smudge == "1", (subcommand, skip_smudge)
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_clone_failure_raises_runtime_error(self, tmp_path):
        def fake_run(cmd, **kw):
            res = MagicMock()
            res.returncode = 128
            res.stderr = "fatal: not a repo"
            res.stdout = ""
            return res

        with patch.object(sd, "_run_git", side_effect=fake_run):
            with pytest.raises(RuntimeError, match="git clone failed"):
                sd.set_source_git(
                    url="https://bogus/repo.git",
                    workspace_root=tmp_path,
                    session_id=_SESSION,
                )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_bad_ref_raises_runtime_error(self, tmp_path):
        # Clone succeeds; checkout fails.
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            res = MagicMock()
            res.stdout = ""
            res.stderr = ""
            # git's -c options precede the subcommand, so match it by name.
            if cmd[0] == GIT and "clone" in cmd:
                res.returncode = 0
            elif "checkout" in cmd:
                res.returncode = 1
                res.stderr = "did not match any file(s) known to git"
            else:
                # fetch is allowed to fail without aborting the operation.
                res.returncode = 1
            return res

        with patch.object(sd, "_run_git", side_effect=fake_run):
            with pytest.raises(RuntimeError, match="git checkout"):
                sd.set_source_git(
                    url="https://example.com/foo.git",
                    ref="does-not-exist",
                    workspace_root=tmp_path,
                    session_id=_SESSION,
                )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_every_git_call_uses_the_resolved_path(self, tmp_path):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            res = MagicMock()
            res.returncode = 0
            res.stdout = ""
            res.stderr = ""
            return res

        with patch.object(sd, "_run_git", side_effect=fake_run):
            sd.set_source_git(
                url="https://example.com/foo.git",
                ref="v1.2.3",
                workspace_root=tmp_path,
                session_id=_SESSION,
            )

        assert [cmd[0] for cmd in calls] == [GIT, GIT, GIT, GIT]
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_no_git_on_path_fails_before_anything_runs(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sd, "_git_executable", _REAL_GIT_EXECUTABLE)
        empty = tmp_path / "empty-bin"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
        from automated_security_helper.utils import subprocess_utils

        monkeypatch.setattr(
            subprocess_utils, "path_independent_dirs", lambda: [tmp_path / "ash-bin"]
        )
        subprocess_utils.clear_find_executable_cache()
        try:
            with (
                patch.object(sd, "_run_git") as run,
                pytest.raises(RuntimeError, match="git was not found on PATH"),
            ):
                sd.set_source_git(
                    url="https://example.com/foo.git",
                    workspace_root=tmp_path,
                    session_id=_SESSION,
                )
        finally:
            subprocess_utils.clear_find_executable_cache()

        run.assert_not_called()
        assert not (tmp_path / _SESSION / "source").exists()

    def test_git_resolves_to_an_absolute_path_on_path(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sd, "_git_executable", _REAL_GIT_EXECUTABLE)
        bin_dir = tmp_path / "usr" / "bin"
        bin_dir.mkdir(parents=True)
        git = bin_dir / ("git.exe" if sys.platform == "win32" else "git")
        git.write_text("#!/bin/sh\nexit 0\n")
        git.chmod(0o755)
        # A git in the working directory, which Windows would look in first.
        cwd = tmp_path / "cwd"
        cwd.mkdir()
        (cwd / git.name).write_text("#!/bin/sh\nexit 0\n")
        (cwd / git.name).chmod(0o755)
        monkeypatch.chdir(cwd)
        monkeypatch.setenv("PATH", os.pathsep.join([".", str(bin_dir)]))
        from automated_security_helper.utils import subprocess_utils

        monkeypatch.setattr(
            subprocess_utils, "path_independent_dirs", lambda: [tmp_path / "ash-bin"]
        )
        subprocess_utils.clear_find_executable_cache()
        try:
            assert sd._git_executable() == str(git)
        finally:
            subprocess_utils.clear_find_executable_cache()


# ---------------------------------------------------------------------------
# Chunked zip upload helpers.
# ---------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _make_zip_bytes(entries):
    """Build an in-memory zip from {name: bytes} dict and return raw bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _make_zip_with_symlink(link_name: str, link_target: str) -> bytes:
    """Build a zip whose only entry is a symlink ``link_name`` -> ``link_target``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo(link_name)
        # S_IFLNK | 0777 in the high half of external_attr.
        info.external_attr = (0xA1FF) << 16
        zf.writestr(info, link_target)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Chunk reassembly.
# ---------------------------------------------------------------------------


class TestGitArgumentInjectionDefenses:
    """set_source_git takes url and ref straight from an MCP client.

    Building argv as a list stops the shell from re-parsing those values, but it
    does nothing to stop *git* from reading a leading "-" as an option. Two
    values turn that into command execution:

        url = "--upload-pack=<cmd>"   -> git runs <cmd>
        url = "ext::sh -c <cmd>"      -> the ext:: transport runs <cmd>

    Each test asserts subprocess is never reached, because a guard that raises
    only after spawning git is not a guard.
    """

    @pytest.mark.parametrize(
        "bad_url",
        [
            "--upload-pack=touch /tmp/pwned",
            "--config=core.sshCommand=touch /tmp/pwned",
            "-u",
            "--",
        ],
    )
    def test_option_like_url_is_rejected_before_spawning_git(self, tmp_path, bad_url):
        with (
            patch.object(sd, "_run_git") as run,
            pytest.raises(ValueError, match="must not begin with"),
        ):
            sd.set_source_git(url=bad_url, workspace_root=tmp_path, session_id=_SESSION)
        run.assert_not_called()

    @pytest.mark.parametrize("bad_url", ["ext::sh -c whoami", "EXT::sh -c whoami"])
    def test_command_executing_transport_is_rejected(self, tmp_path, bad_url):
        """ext:: is matched case-insensitively; git accepts either casing."""
        with (
            patch.object(sd, "_run_git") as run,
            pytest.raises(ValueError, match="transport"),
        ):
            sd.set_source_git(url=bad_url, workspace_root=tmp_path, session_id=_SESSION)
        run.assert_not_called()

    @pytest.mark.parametrize("bad_ref", ["--upload-pack=touch /tmp/pwned", "-x"])
    def test_option_like_ref_is_rejected_before_spawning_git(self, tmp_path, bad_ref):
        with (
            patch.object(sd, "_run_git") as run,
            pytest.raises(ValueError, match="must not begin with"),
        ):
            sd.set_source_git(
                url="https://example.com/foo.git",
                ref=bad_ref,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        run.assert_not_called()

    def test_rejection_leaves_no_session_directory_behind(self, tmp_path):
        """Validation runs before any mkdir, so a rejected call is inert."""
        with (
            patch.object(sd, "_run_git") as run,
            pytest.raises(ValueError),
        ):
            sd.set_source_git(
                url="--upload-pack=id", workspace_root=tmp_path, session_id=_SESSION
            )
        run.assert_not_called()
        assert not (tmp_path / _SESSION).exists()

    def test_legitimate_urls_and_refs_still_pass(self, tmp_path):
        """The guard must not reject ordinary remotes or ref names."""
        for url in (
            "https://example.com/foo.git",
            "git@example.com:org/repo.git",
            "ssh://git@example.com/org/repo.git",
            "/local/path/to/repo",
        ):
            assert sd._validate_clone_url(url) == url
        for ref in ("main", "v3.6.0", "release/v3.6.0", "abc1234"):
            assert sd._reject_option_like(ref, "ref") == ref


class TestChunkReassembly:
    def test_chunks_reassemble_into_finalized_zip(self, tmp_path):
        payload = _make_zip_bytes({"hello.txt": b"world"})
        # Split into two chunks.
        mid = len(payload) // 2
        c0, c1 = payload[:mid], payload[mid:]

        r0 = sd.set_source_zip_chunk(
            upload_id="u1",
            sequence=0,
            data_b64=_b64(c0),
            last=False,
            workspace_root=tmp_path,
            session_id=_SESSION,
        )
        assert r0["next_sequence"] == 1
        assert r0["last"] is False

        r1 = sd.set_source_zip_chunk(
            upload_id="u1",
            sequence=1,
            data_b64=_b64(c1),
            last=True,
            workspace_root=tmp_path,
            session_id=_SESSION,
        )
        assert r1["last"] is True

        final_path = tmp_path / _SESSION / "incoming" / "u1.zip"
        assert final_path.exists()
        assert final_path.read_bytes() == payload
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_out_of_order_sequence_rejected(self, tmp_path):
        payload = _make_zip_bytes({"a.txt": b"x"})
        with pytest.raises(ValueError, match="out-of-order"):
            sd.set_source_zip_chunk(
                upload_id="u2",
                sequence=5,  # expected 0
                data_b64=_b64(payload),
                last=True,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_oversize_chunk_rejected(self, tmp_path, monkeypatch):
        # Drop the chunk cap to exercise the rejection branch.
        monkeypatch.setattr(sd, "_MAX_CHUNK_BYTES", 16)
        with pytest.raises(ValueError, match="chunk too large"):
            sd.set_source_zip_chunk(
                upload_id="u3",
                sequence=0,
                data_b64=_b64(b"X" * 64),
                last=True,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_invalid_b64_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="invalid base64"):
            sd.set_source_zip_chunk(
                upload_id="u4",
                sequence=0,
                data_b64="not_valid_!!!",
                last=True,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)


# ---------------------------------------------------------------------------
# Finalize: checksum + size + extraction.
# ---------------------------------------------------------------------------


def _upload(payload: bytes, upload_id: str, tmp_path: Path) -> None:
    sd.set_source_zip_chunk(
        upload_id=upload_id,
        sequence=0,
        data_b64=_b64(payload),
        last=True,
        workspace_root=tmp_path,
        session_id=_SESSION,
    )


class TestZipFinalize:
    def test_happy_path_extracts_files(self, tmp_path):
        payload = _make_zip_bytes({"src/a.py": b"print('ok')\n"})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "ok", tmp_path)

        target = sd.set_source_zip_finalize(
            upload_id="ok",
            expected_sha256=sha,
            workspace_root=tmp_path,
            session_id=_SESSION,
        )
        assert (target / "src" / "a.py").read_bytes() == b"print('ok')\n"
        assert sd.get_session_source_dir(_SESSION) == target
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_sha256_mismatch_rejected(self, tmp_path):
        payload = _make_zip_bytes({"a.txt": b"hi"})
        _upload(payload, "shabad", tmp_path)
        with pytest.raises(ValueError, match="sha256 mismatch"):
            sd.set_source_zip_finalize(
                upload_id="shabad",
                expected_sha256="0" * 64,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_oversize_zip_rejected(self, tmp_path, monkeypatch):
        # Build a small zip and pretend the cap is even smaller.
        payload = _make_zip_bytes({"a.txt": b"hi"})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "big", tmp_path)
        monkeypatch.setattr(sd, "_MAX_ZIP_BYTES", 1)
        with pytest.raises(ValueError, match="zip too large"):
            sd.set_source_zip_finalize(
                upload_id="big",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_too_many_files_rejected(self, tmp_path, monkeypatch):
        payload = _make_zip_bytes({f"f{i}.txt": b"x" for i in range(5)})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "many", tmp_path)
        monkeypatch.setattr(sd, "_MAX_FILES", 2)
        with pytest.raises(ValueError, match="too many files"):
            sd.set_source_zip_finalize(
                upload_id="many",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_oversize_extraction_rejected(self, tmp_path, monkeypatch):
        payload = _make_zip_bytes({"big.bin": b"X" * 4096})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "exp", tmp_path)
        monkeypatch.setattr(sd, "_MAX_EXTRACTED_BYTES", 100)
        with pytest.raises(ValueError, match="extracted size exceeds"):
            sd.set_source_zip_finalize(
                upload_id="exp",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_missing_finalized_zip_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError, match="no finalized zip"):
            sd.set_source_zip_finalize(
                upload_id="never-uploaded",
                expected_sha256="0" * 64,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)


# ---------------------------------------------------------------------------
# Traversal-defense paths (load-bearing security checks).
# ---------------------------------------------------------------------------


class TestTraversalDefenses:
    def test_traversal_entry_rejected(self, tmp_path):
        payload = _make_zip_bytes({"../etc/passwd": b"root::0:0:..."})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "trav", tmp_path)
        with pytest.raises(ValueError, match="path traversal"):
            sd.set_source_zip_finalize(
                upload_id="trav",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_nested_traversal_entry_rejected(self, tmp_path):
        payload = _make_zip_bytes({"src/../../../etc/passwd": b"x"})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "trav2", tmp_path)
        with pytest.raises(ValueError, match="path traversal"):
            sd.set_source_zip_finalize(
                upload_id="trav2",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_absolute_path_entry_rejected(self, tmp_path):
        payload = _make_zip_bytes({"/etc/passwd": b"root::0:0:..."})
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "abs", tmp_path)
        with pytest.raises(ValueError, match="absolute path"):
            sd.set_source_zip_finalize(
                upload_id="abs",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_symlink_pointing_outside_workspace_rejected(self, tmp_path):
        # Symlink "evil" -> "/etc/passwd" must be rejected pre-extraction.
        payload = _make_zip_with_symlink("evil", "/etc/passwd")
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "symabs", tmp_path)
        with pytest.raises(ValueError, match="symlinks are not allowed"):
            sd.set_source_zip_finalize(
                upload_id="symabs",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_symlink_with_traversal_target_rejected(self, tmp_path):
        # Symlink "evil" -> "../../etc/passwd" must be rejected.
        payload = _make_zip_with_symlink("evil", "../../etc/passwd")
        sha = hashlib.sha256(payload).hexdigest()
        _upload(payload, "symtrav", tmp_path)
        with pytest.raises(ValueError, match="symlinks are not allowed"):
            sd.set_source_zip_finalize(
                upload_id="symtrav",
                expected_sha256=sha,
                workspace_root=tmp_path,
                session_id=_SESSION,
            )
        sd.clear_source(_SESSION, workspace_root=tmp_path)


# ---------------------------------------------------------------------------
# clear_source.
# ---------------------------------------------------------------------------


class TestClearSource:
    def test_clear_source_rmtree_behavior(self, tmp_path):
        session_dir = tmp_path / _SESSION
        session_dir.mkdir(parents=True)
        (session_dir / "marker").write_text("x")
        sd._set_session_source_dir(_SESSION, session_dir / "source")

        sd.clear_source(_SESSION, workspace_root=tmp_path)

        assert not session_dir.exists()
        assert sd.get_session_source_dir(_SESSION) is None

    def test_clear_source_idempotent_on_missing(self, tmp_path):
        # Calling on a session that never existed must not raise.
        sd.clear_source("never-existed", workspace_root=tmp_path)


# ---------------------------------------------------------------------------
# MCP tool wrappers.
# ---------------------------------------------------------------------------


class TestMcpWrappers:
    def test_mcp_set_source_git_success(self, tmp_path, monkeypatch):
        from automated_security_helper.cli import mcp_tools

        def fake_clone(url, ref=None, **kw):
            # Wrapper does not pass workspace_root; fall back to resolver.
            root = kw.get("workspace_root") or sd.resolve_workspace_root()
            target = root / kw["session_id"] / "source"
            target.mkdir(parents=True, exist_ok=True)
            return target

        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path))
        # The tool clones only from hosts the operator lists.
        monkeypatch.setenv("ASH_MCP_GIT_ALLOWED_HOSTS", "example.com")
        with patch.object(sd, "set_source_git", side_effect=fake_clone):
            r = mcp_tools.mcp_set_source_git(
                url="https://example.com/foo.git",
                session_id=_SESSION,
            )
        assert r["success"] is True
        # Compare path structure, not a slash-joined string: source_dir is
        # str(Path), so on Windows it ends with "\\session\\source" and a
        # forward-slash suffix check fails there while passing on POSIX.
        assert Path(r["source_dir"]).parts[-2:] == (_SESSION, "source"), r["source_dir"]
        sd.clear_source(_SESSION, workspace_root=tmp_path)

    def test_mcp_set_source_git_error_returns_dict(self, tmp_path, monkeypatch):
        from automated_security_helper.cli import mcp_tools

        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path))
        monkeypatch.setenv("ASH_MCP_GIT_ALLOWED_HOSTS", "example.com")
        with patch.object(sd, "set_source_git", side_effect=RuntimeError("boom")):
            r = mcp_tools.mcp_set_source_git(
                url="https://example.com/x.git",
                session_id=_SESSION,
            )
        assert r["success"] is False
        assert "boom" in r["error"]

    def test_mcp_zip_chunk_then_finalize_round_trip(self, tmp_path, monkeypatch):
        from automated_security_helper.cli import mcp_tools

        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path))
        payload = _make_zip_bytes({"a.txt": b"hello"})
        sha = hashlib.sha256(payload).hexdigest()

        chunk_r = mcp_tools.mcp_set_source_zip_chunk(
            upload_id="u",
            sequence=0,
            data_b64=_b64(payload),
            last=True,
            session_id=_SESSION,
        )
        assert chunk_r["success"] is True
        assert chunk_r["last"] is True

        fin = mcp_tools.mcp_set_source_zip_finalize(
            upload_id="u",
            expected_sha256=sha,
            session_id=_SESSION,
        )
        assert fin["success"] is True
        assert (Path(fin["source_dir"]) / "a.txt").read_bytes() == b"hello"

        clear_r = mcp_tools.mcp_clear_source(session_id=_SESSION)
        assert clear_r["success"] is True
        assert not (tmp_path / _SESSION).exists()

    def test_mcp_finalize_sha_mismatch_returns_error(self, tmp_path, monkeypatch):
        from automated_security_helper.cli import mcp_tools

        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path))
        payload = _make_zip_bytes({"a.txt": b"hello"})
        mcp_tools.mcp_set_source_zip_chunk(
            upload_id="u",
            sequence=0,
            data_b64=_b64(payload),
            last=True,
            session_id=_SESSION,
        )
        r = mcp_tools.mcp_set_source_zip_finalize(
            upload_id="u",
            expected_sha256="0" * 64,
            session_id=_SESSION,
        )
        assert r["success"] is False
        assert "sha256 mismatch" in r["error"]
        sd.clear_source(_SESSION, workspace_root=tmp_path)
