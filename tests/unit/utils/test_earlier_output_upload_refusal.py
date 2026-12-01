# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``earlier_output_upload_refusal`` checks the files to send against git's answer now.

The files a scanner would try to send are the run's scan set, classed when the walk
ran. The refusal classes the earlier run's ``.ash/ash_output`` again when the scanner
stages, and the two answers can differ. A walk whose ``git ls-files`` timed out
scans the directory, so an earlier run's untracked reports are in the list; git
answers by the time the scanner stages and names the directory, and a refusal
that looked only at the directories git cannot speak for found nothing and let
the reports go to the service. Five readings:

- A file to send that git does not list as tracked under a directory it names is
  refused, whatever the walk made of it. The names below the directory are compared
  with git's exactly, with no case folding, since git's list is an allowlist; the
  directory itself is matched as the filesystem compares names.
- When git gives no list for such a directory when the scanner stages, every file
  to send under it is refused (it fails closed), and the message says so and carries
  git's error.
- This run's own output directory is not looked at: its files are this run's.
- The message escapes every path it quotes, names the first file held and how many
  more, and offers removing the files or the directory, an ignore file the walk
  honors and, for a directory git names, a new scan.
- The message says "tracked" for what git lists, and that the tool "would try to
  send" the files it counts.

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


def _gives_no_list(
    repository: Path, error: str = "git did not answer within 30 seconds"
):
    """The repository above the directory is found, and git gives no list for it."""
    return lambda directory: GitIndexAnswer(
        directory, repository=repository, error=error
    )


def _outside_a_checkout():
    """No repository holds the directory."""
    return lambda directory: GitIndexAnswer(directory)


def _git_for(kind: str, root: Path):
    """The answer that makes the earlier run's directory *kind*: ``NAMED`` (git lists a
    repository above it, and holds nothing there) or ``SCANNED`` (no repository)."""
    return _lists(root, []) if kind == NAMED else _outside_a_checkout()


def _named_then_says(
    monkeypatch: pytest.MonkeyPatch, answer: Callable[[Path], GitIndexAnswer]
) -> None:
    """The directory is classed as one git names, and git then answers as *answer*:
    the walk's own answer and the one when the scanner stages are two calls."""
    monkeypatch.setattr(
        scan_output_dirs, "_an_enclosing_repository_lists", lambda directory: True
    )
    _git_says(monkeypatch, answer)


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


def test_a_tracked_name_in_another_case_does_not_stand_for_an_untracked_one(
    tmp_path, monkeypatch
):
    """git's list is an allowlist, so its names are compared exactly. Compared with
    the key a filesystem that ignores case uses (patched in here, as on macOS and
    Windows), a tracked ``REPORTS/ASH.SARIF`` would stand for the ``reports/ash.sarif``
    of the scan set, which the repository does not hold, and the report would go
    through."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, ["REPORTS/ASH.SARIF"]))
    monkeypatch.setattr(scan_output_dirs, "output_name_key", str.casefold)

    message = _refusal(root, [".ash/ash_output/reports/ash.sarif"], tmp_path / "out")

    assert message is not None
    assert re.search(r"\b1 file\b", message), message


def test_a_tracked_name_spelled_as_the_scan_set_spells_it_is_not_refused(
    tmp_path, monkeypatch
):
    """Control: the same key, and git lists the name as the scan set spells it."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, ["reports/ash.sarif"]))
    monkeypatch.setattr(scan_output_dirs, "output_name_key", str.casefold)

    assert (
        _refusal(root, [".ash/ash_output/reports/ash.sarif"], tmp_path / "out") is None
    )


def test_the_directory_is_still_matched_as_the_filesystem_compares_names(
    tmp_path, monkeypatch
):
    """Control: only the names below the directory are compared exactly. One spelled
    ``.ASH/ASH_OUTPUT`` is under the earlier run's directory where the filesystem
    ignores case (patched in, as on macOS and Windows), and git does not list it."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, []))
    monkeypatch.setattr(scan_output_dirs, "output_name_key", str.casefold)

    message = _refusal(root, [".ASH/ASH_OUTPUT/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert re.search(r"\b1 file\b", message), message


def test_the_message_names_the_first_file_git_does_not_list(tmp_path, monkeypatch):
    """git lists one of the two files to send, so the other is the one held, and the
    message names it, as a path below the scanned tree."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, ["reports/kept.json"]))

    message = _refusal(
        root,
        [".ash/ash_output/reports/kept.json", ".ash/ash_output/reports/new.json"],
        tmp_path / "out",
    )

    assert message is not None
    assert "'.ash/ash_output/reports/new.json'" in message
    assert "kept.json" not in message
    assert not re.search(r"\band \d+ more\b", message), message


def test_the_message_counts_the_files_beyond_the_first(tmp_path, monkeypatch):
    """With git listing none of three, the first is named and the other two counted."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, []))

    message = _refusal(
        root,
        [
            ".ash/ash_output/reports/a.json",
            ".ash/ash_output/reports/b.json",
            ".ash/ash_output/reports/c.json",
        ],
        tmp_path / "out",
    )

    assert message is not None
    assert "3 files" in message
    assert "'.ash/ash_output/reports/a.json' and 2 more" in message
    assert "b.json" not in message


def test_the_first_file_named_in_the_message_is_escaped(tmp_path, monkeypatch):
    """A scanned tree's file names are its author's, and an escape sequence in one
    acted on the terminal that showed the message."""
    root = _tree(tmp_path)
    _git_says(monkeypatch, _lists(root, []))
    name = ".ash/ash_output/reports/new\x1b[31m.json"

    message = _refusal(root, [name], tmp_path / "out")

    assert message is not None
    assert "\x1b" not in message
    assert escape_controls(name) in message


def test_when_git_gives_no_list_the_message_says_so_and_carries_its_error(
    tmp_path, monkeypatch
):
    """git listed the repository above the directory when it was classed, and gives
    no list when the files are checked. The message says when that was and why, and
    still names the first file held."""
    root = _tree(tmp_path)
    _named_then_says(monkeypatch, _gives_no_list(root))

    message = _refusal(
        root,
        [".ash/ash_output/reports/kept.json", ".ash/ash_output/reports/new.json"],
        tmp_path / "out",
    )

    assert message is not None
    assert (
        "git gave no list for it when snyk-code staged its copy "
        "(git did not answer within 30 seconds)"
    ) in message
    assert "'.ash/ash_output/reports/kept.json' and 1 more" in message
    assert "git does not list" not in message


def test_the_error_git_gave_is_escaped_in_the_message(tmp_path, monkeypatch):
    """The error is git's own words, and can quote a path of the scanned tree."""
    root = _tree(tmp_path)
    error = "git exited with status 128: \x1b[31mfatal"
    _named_then_says(monkeypatch, _gives_no_list(root, error=error))

    message = _refusal(root, [".ash/ash_output/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert "\x1b" not in message
    assert escape_controls(error) in message


@pytest.mark.parametrize(
    ("git", "why"),
    [
        ("no repository", "no git repository holds it"),
        ("its own repository", "it is a git repository of its own"),
    ],
)
def test_a_reason_is_given_when_git_gives_no_list_and_no_error(
    tmp_path, monkeypatch, git, why
):
    """git's answer carries no error when no repository holds the directory, or when
    the repository is the directory itself: the message then gives its own reason."""
    root = _tree(tmp_path)
    _named_then_says(
        monkeypatch,
        _outside_a_checkout() if git == "no repository" else _lists(root / EARLIER, []),
    )

    message = _refusal(root, [".ash/ash_output/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert f"git gave no list for it when snyk-code staged its copy ({why})" in message
    assert "None" not in message


@pytest.mark.parametrize(
    ("git", "fragment"),
    [
        (
            "lists nothing",
            (
                "git does not list 1 file snyk-code would try to send under it as "
                "tracked there"
            ),
        ),
        ("gives no list", "git gave no list for it when snyk-code staged its copy"),
    ],
)
def test_the_wording_for_a_named_directory_says_tracked_and_offers_a_new_scan(
    tmp_path, monkeypatch, git, fragment
):
    """Both wordings for a directory git names: git does not list the file as
    tracked, or gave no list. Each says the tool would try to send the file, and
    offers a new scan beside the other two remedies. Neither says committed, and
    neither is the wording for a directory git cannot speak for."""
    root = _tree(tmp_path)
    _named_then_says(
        monkeypatch,
        _lists(root, []) if git == "lists nothing" else _gives_no_list(root),
    )

    message = _refusal(root, [".ash/ash_output/reports/new.json"], tmp_path / "out")

    assert message is not None
    assert fragment in message
    assert "is an earlier ASH run's output directory" in message
    assert (
        "Remove the file, list the directory in .gitignore or .ignore with "
        "honor_ignore_files on, or run the scan again, to run snyk-code on the tree"
    ) in message
    assert "committed" not in message
    assert "holds an earlier ASH run's output" not in message


@pytest.mark.parametrize("git", ["outside a checkout", "a repository with no list"])
def test_the_wording_for_a_scanned_directory_says_the_tool_would_try_to_send(
    tmp_path, monkeypatch, git
):
    """A directory git cannot speak for keeps its own message, apart from the count:
    it says the tool would try to send the files, and it names no file."""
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
    assert "holds an earlier ASH run's output" in message
    assert "so snyk-code would try to send 2 files under it" in message
    assert (
        "Remove that directory, or list it in .gitignore or .ignore with "
        "honor_ignore_files on, to run snyk-code on the tree"
    ) in message
    assert "would be sent" not in message
    assert "committed" not in message
    assert "a.json" not in message
