# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``earlier_output_upload_refusal`` checks the files to send against git's answer now.

The files a scanner would send are the run's scan set, classed when the walk ran.
The refusal classes the earlier run's ``.ash/ash_output`` again when the scanner
stages, and the two answers can differ. A walk whose ``git ls-files`` timed out
scans the directory, so an earlier run's untracked reports are in the list; git
answers by the time the scanner stages and names the directory, and a refusal
that looked only at the directories git cannot speak for found nothing and let
the reports go to the service. Four readings:

- A file to send that git does not list as committed under a directory it names is
  refused, whatever the walk made of it.
- When git gives no list for such a directory when the scanner stages, every file
  to send under it is refused (it fails closed).
- This run's own output directory is not looked at: its files are this run's.
- The message escapes every path it quotes and names the ignore-file route as a
  second remedy.

The tests call the shared function directly, with ``git_index_below`` replaced by an
answer for every directory it is asked about.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Callable, List, Optional, Sequence

import pytest

from automated_security_helper.utils import scan_output_dirs
from automated_security_helper.utils.display_text import escape_controls
from automated_security_helper.utils.scan_output_dirs import (
    GitIndexAnswer,
    earlier_output_upload_refusal,
)

pytestmark = pytest.mark.unit

#: An earlier run's output directory, below the scanned tree.
EARLIER = Path(".ash", "ash_output")

#: The two ways an earlier run's directory is classed: git lists a repository above it
#: (named), or cannot speak for it, and the walk scans it (scanned).
NAMED = "named"
SCANNED = "scanned"


def _tree(tmp_path: Path, name: str = "tree") -> Path:
    """A scanned tree holding an earlier run's output directory, as its real path."""
    root = Path(os.path.realpath(tmp_path)) / name
    (root / EARLIER / "reports").mkdir(parents=True)
    return root


def _git_says(
    monkeypatch: pytest.MonkeyPatch, answer: Callable[[Path], GitIndexAnswer]
) -> None:
    """Every directory git is asked about is answered by *answer*."""
    monkeypatch.setattr(
        scan_output_dirs,
        "git_index_below",
        lambda directory, *, values=(): answer(Path(directory)),
    )


def _lists(repository: Path, tracked: Sequence[str]):
    """git lists the index of *repository*, above the directory: *tracked* is what it
    holds there."""
    return lambda directory: GitIndexAnswer(
        directory, names=list(tracked), repository=repository
    )


def _gives_no_list(repository: Path):
    """The repository above the directory is found, and git gives no list for it."""
    return lambda directory: GitIndexAnswer(
        directory, repository=repository, error="git did not answer within 30 seconds"
    )


def _outside_a_checkout():
    """No repository holds the directory."""
    return lambda directory: GitIndexAnswer(directory)


def _git_for(kind: str, root: Path):
    """The answer that makes the earlier run's directory *kind*: ``NAMED`` (git lists a
    repository above it, and holds nothing there) or ``SCANNED`` (no repository)."""
    return _lists(root, []) if kind == NAMED else _outside_a_checkout()


def _refusal(root: Path, names: List[str], output_dir: Path) -> Optional[str]:
    return earlier_output_upload_refusal(
        root,
        names,
        output_dir=output_dir,
        workspace_output_dir=None,
        tool="snyk-code",
        service="Snyk",
    )


def test_a_listed_file_git_does_not_track_under_a_named_earlier_output_is_refused(
    tmp_path, monkeypatch
):
    """git names the directory and lists one of the two files to send there, so the
    other is not the repository's: nothing but a walk that scanned the directory
    could have put it in the list."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, ["reports/kept.json"]))

    message = _refusal(
        root,
        [".ash/ash_output/reports/kept.json", ".ash/ash_output/reports/new.json"],
        tmp_path / "out",
    )

    assert message is not None
    assert (root / EARLIER).as_posix() in message
    assert re.search(r"\b1 file\b", message), message
    assert "2 files" not in message


def test_only_tracked_files_under_a_named_earlier_output_are_not_refused(
    tmp_path, monkeypatch
):
    """Control: a run in a checkout, where the walk and the scanner agree. The scan
    set holds the files git lists there and no other."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, ["reports/kept.json"]))

    assert (
        _refusal(root, [".ash/ash_output/reports/kept.json"], tmp_path / "out") is None
    )


@pytest.mark.parametrize("git", ["outside a checkout", "a repository with no list"])
def test_an_earlier_output_git_cannot_speak_for_is_refused_as_before(
    tmp_path, monkeypatch, git
):
    """Control: nothing tells an earlier run's file from the repository's there, so
    every file to send under the directory is held."""
    root = _tree(tmp_path)
    _git_says(
        monkeypatch,
        _outside_a_checkout() if git == "outside a checkout" else _gives_no_list(root),
    )

    message = _refusal(
        root,
        [
            ".ash/ash_output/reports/a.json",
            ".ash/ash_output/reports/b.json",
            "app.js",
        ],
        tmp_path / "out",
    )

    assert message is not None
    assert (root / EARLIER).as_posix() in message
    assert "2 files" in message


def test_a_directory_with_another_name_is_not_earlier_output(tmp_path, monkeypatch):
    """Control: only ``.ash/ash_output`` is recognized, so a file under ``out`` is sent
    like any other."""
    root = Path(os.path.realpath(tmp_path)) / "tree"
    (root / "out").mkdir(parents=True)
    _git_says(monkeypatch, _outside_a_checkout())

    assert _refusal(root, ["out/report.json"], tmp_path / "elsewhere") is None


def test_this_runs_own_output_directory_is_not_refused(tmp_path, monkeypatch):
    """Control: this run's output directory is always named, and the files in the scan
    set under it are this run's. git gives no list there (outside a checkout), which
    held every file under an earlier run's directory."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _outside_a_checkout())

    assert _refusal(root, [".ash/ash_output/reports/new.json"], root / EARLIER) is None


def test_a_named_earlier_output_git_gives_no_list_for_is_refused_whole(
    tmp_path, monkeypatch
):
    """git listed the repository above the directory when it was classed, and gives
    no list when the files are checked. Nothing then says which of the files under
    it are the repository's, so each is held."""
    root = _tree(tmp_path)
    monkeypatch.setattr(
        scan_output_dirs, "_an_enclosing_repository_lists", lambda directory: True
    )
    _git_says(monkeypatch, _gives_no_list(root))

    message = _refusal(
        root,
        [".ash/ash_output/reports/kept.json", ".ash/ash_output/reports/new.json"],
        tmp_path / "out",
    )

    assert message is not None
    assert (root / EARLIER).as_posix() in message
    assert "2 files" in message


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows file name holds no control character"
)
@pytest.mark.parametrize("kind", [SCANNED, NAMED])
def test_the_refusal_message_escapes_control_characters_in_paths(
    tmp_path, monkeypatch, kind
):
    """A scanned tree's directory names are its author's, and an escape sequence in
    one acted on the terminal that showed the message."""
    root = _tree(tmp_path, name="tree\x1b[31mred")
    _git_says(monkeypatch, _git_for(kind, root))

    message = _refusal(root, [".ash/ash_output/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert "\x1b" not in message
    assert escape_controls(root.as_posix()) in message
    assert escape_controls((root / EARLIER).as_posix()) in message


@pytest.mark.parametrize("kind", [SCANNED, NAMED])
def test_the_refusal_names_the_ignore_file_route(tmp_path, monkeypatch, kind):
    """Removing the directory is one remedy; listing it in an ignore file the walk
    honors is the other, and keeps its files out of the scan set."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _git_for(kind, root))

    message = _refusal(root, [".ash/ash_output/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert "Remove" in message
    assert ".gitignore" in message
    assert ".ignore" in message
    assert "honor_ignore_files" in message
