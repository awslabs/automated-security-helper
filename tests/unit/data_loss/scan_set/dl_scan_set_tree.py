"""Plumbing shared by the scan-set data-loss modules: trees, git stand-ins, guards.

Import by dotted path:

    from tests.unit.data_loss.scan_set.dl_scan_set_tree import build_tree
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import write_text


def build_tree(root: Path, files: Mapping[str, str]) -> Path:
    """Write each relative path with its text under *root*."""
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        write_text(root / relative, text)
    return root


def write_in(path: Path, text: str) -> Path:
    """:func:`write_text` after making the parents."""
    path.parent.mkdir(parents=True, exist_ok=True)
    return write_text(path, text)


def relative_names(root: Path, scanned: Iterable[str]) -> list[str]:
    """The sorted, ``/``-separated names of *scanned* relative to *root*."""
    return sorted(
        os.path.relpath(os.path.abspath(path), os.path.abspath(root)).replace(
            os.sep, "/"
        )
        for path in scanned
    )


def nul_joined(*names: bytes) -> bytes:
    """git's ``-z`` output for *names*, built without an escape."""
    return b"".join(name + bytes([0]) for name in names)


class GitAnswer:
    """A stand-in for a finished process: exit status and the two streams."""

    def __init__(self, returncode: int = 0, stdout: bytes = b"", stderr: bytes = b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _refuse_a_process(*args: Any, **kwargs: Any) -> Any:
    # pytest.fail raises a BaseException. An AssertionError was caught by the broad
    # ``except Exception`` around the spawn in scan_output_dirs._index_listing and
    # answered as "git could not be run", the failure path several cases expect.
    pytest.fail("a process was started")


def answer_ls_files(monkeypatch, outcome: Any, pathspec_tail: str) -> list[list[str]]:
    """Answer the index listing with *outcome* (a GitAnswer, or an exception to raise).

    Returns the list the recorded argvs are appended to. A command that is not the
    listing of *pathspec_tail* fails the test, in a way the code under test cannot
    handle (see :func:`_refuse_a_process`).
    """
    from automated_security_helper.utils import subprocess_utils

    calls: list[list[str]] = []

    def stand_in(command, **kwargs):
        argv = [str(part) for part in command]
        calls.append(argv)
        if "ls-files" not in argv:
            pytest.fail(str(argv))
        if not argv[-1].endswith(pathspec_tail):
            pytest.fail(str(argv))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(subprocess_utils, "spawn_run", stand_in)
    return calls


def no_process(monkeypatch, tmp_path: Path, *, git_listing: bool = False) -> None:
    """Fail a test that starts a process, and leave the working directory empty.

    With *git_listing* the index listing is left to :func:`answer_ls_files`.
    """
    from automated_security_helper.utils import get_scan_set, subprocess_utils

    if not git_listing:
        monkeypatch.setattr(subprocess_utils, "spawn_run", _refuse_a_process)
    monkeypatch.setattr(get_scan_set.subprocess, "run", _refuse_a_process)
    cwd = tmp_path / "cwd"
    cwd.mkdir(exist_ok=True)
    monkeypatch.chdir(cwd)


class GitStandIn:
    """A stand-in for ``get_scan_set.subprocess.run`` that records each argv."""

    def __init__(self, stdout: bytes, returncode: int = 0, stderr: bytes = b""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.calls: list[list[str]] = []

    def __call__(self, command, **kwargs):
        self.calls.append([str(part) for part in command])
        return subprocess.CompletedProcess(
            command, self.returncode, stdout=self.stdout, stderr=self.stderr
        )


def use_git(monkeypatch, stand_in: GitStandIn) -> GitStandIn:
    from automated_security_helper.utils import get_scan_set

    monkeypatch.setattr(get_scan_set.subprocess, "run", stand_in)
    monkeypatch.setattr(get_scan_set, "_git_executable", lambda: "git")
    return stand_in


def use_codec(monkeypatch, errors: str) -> None:
    from automated_security_helper.utils import get_scan_set

    monkeypatch.setattr(get_scan_set, "_git_output_codec", lambda: ("utf-8", errors))


def refusing_glob(monkeypatch, token: str) -> None:
    """Make the ignore-file library refuse a glob that holds *token*."""
    from igittigitt import igittigitt

    real = igittigitt._globmatch

    def refuse(*args: Any, **kwargs: Any) -> Optional[Any]:
        if any(isinstance(part, str) and token in part for part in args):
            raise re.error("bad character range")
        return real(*args, **kwargs)

    monkeypatch.setattr(igittigitt, "_globmatch", refuse)
