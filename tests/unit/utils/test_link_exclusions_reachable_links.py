# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The links leaving a target with their kind, and the refusal for one a tool reads.

``links_leaving_target`` is the walk ``file_links_leaving_tree`` makes, with each
link's kind kept (a link to a file or to a directory) and the directories a tool is
told to skip left out of it. ``reachable_link_refusal`` puts each link to a scanner's
own statement of its tool's rule and names the first the tool reads, in the wording
snyk-code's refusal has always had (``links_leaving_refusal``, whose text and outcome
are pinned here too).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Tuple

import pytest

from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    link_refusal_text,
    links_leaving_refusal,
    links_leaving_target,
    reachable_link_refusal,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    ),
]


def _tree(tmp_path: Path) -> Path:
    """A source tree, with an ``outside`` directory beside it, and links of each kind.

    Leaving it: a link to a file, a link to a directory, and one that dangles.
    Staying inside it: a link to a file and a link to a directory.
    """
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "file.txt").write_text("outside\n", encoding="utf-8")
    source = tmp_path / "source"
    (source / "sub" / "deep").mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    (source / "real.txt").write_text("real\n", encoding="utf-8")
    (source / "link_file.txt").symlink_to(outside / "file.txt")
    (source / "sub" / "link_dir").symlink_to(outside / "dir", target_is_directory=True)
    (source / "sub" / "deep" / "link_dangling").symlink_to(outside / "gone")
    (source / "in_file.txt").symlink_to(source / "real.txt")
    (source / "in_dir").symlink_to(source / "sub", target_is_directory=True)
    return source


EXPECTED = [
    LinkLeavingTree("link_file.txt", False),
    LinkLeavingTree("sub/deep/link_dangling", False),
    LinkLeavingTree("sub/link_dir", True),
]


def test_each_link_leaving_the_target_comes_with_its_path_and_kind(tmp_path):
    source = _tree(tmp_path)

    assert links_leaving_target(source) == EXPECTED


def test_a_link_that_dangles_is_a_link_to_a_file(tmp_path):
    """It leads to no directory, and a tool that opens it gets an error at most."""
    source = _tree(tmp_path)

    found = {link.path: link for link in links_leaving_target(source)}

    assert found["sub/deep/link_dangling"].is_directory is False


def test_a_link_that_stays_inside_the_target_is_not_listed(tmp_path):
    source = _tree(tmp_path)

    paths = [link.path for link in links_leaving_target(source)]

    assert "in_file.txt" not in paths
    assert "in_dir" not in paths


def test_a_target_with_no_link_leaving_it_has_none(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.txt").write_text("a\n", encoding="utf-8")
    (source / "b.txt").symlink_to(source / "a.txt")

    assert links_leaving_target(source) == []


def test_a_link_knows_its_name_and_the_directories_above_it():
    link = LinkLeavingTree("a/node_modules/@scope/pkg", True)

    assert link.name == "pkg"
    assert link.parents == ("a", "node_modules", "@scope")
    top = LinkLeavingTree("package.json", False)
    assert top.name == "package.json"
    assert top.parents == ()


# ---------------------------------------------------------------------------
# The directories a tool is told to skip
# ---------------------------------------------------------------------------


def _tree_with_an_output_directory(tmp_path: Path) -> Tuple[Path, Path]:
    source = _tree(tmp_path)
    outside = tmp_path / "outside"
    output = source / ".ash" / "ash_output"
    sibling = source / ".ash" / "ash_output2"
    for directory in (output, sibling, source / ".ash" / "deeper" / "out"):
        directory.mkdir(parents=True)
    (output / "link_in_output").symlink_to(outside / "file.txt")
    (output / "dir_in_output").symlink_to(outside / "dir", target_is_directory=True)
    (sibling / "link_in_sibling").symlink_to(outside / "file.txt")
    return source, outside


def test_a_link_under_a_skipped_directory_is_left_out(tmp_path):
    source, _ = _tree_with_an_output_directory(tmp_path)

    paths = [
        link.path for link in links_leaving_target(source, [Path(".ash/ash_output")])
    ]

    assert not [path for path in paths if path.startswith(".ash/ash_output/")]
    assert paths == [
        ".ash/ash_output2/link_in_sibling",
        "link_file.txt",
        "sub/deep/link_dangling",
        "sub/link_dir",
    ]


def test_a_directory_is_skipped_by_its_whole_name_and_not_by_a_prefix(tmp_path):
    """``ash_output2`` is not under ``ash_output``: a link in it stays in the walk."""
    source, _ = _tree_with_an_output_directory(tmp_path)

    paths = [link.path for link in links_leaving_target(source, [".ash/ash_output"])]

    assert ".ash/ash_output2/link_in_sibling" in paths


def test_a_skipped_directory_is_taken_as_written_with_or_without_a_slash(tmp_path):
    source, _ = _tree_with_an_output_directory(tmp_path)

    bare = links_leaving_target(source, [".ash/ash_output"])

    assert links_leaving_target(source, [".ash/ash_output/"]) == bare
    assert links_leaving_target(source, [Path(".ash") / "ash_output"]) == bare


def test_an_empty_or_current_directory_skips_nothing(tmp_path):
    """Not the whole target: a path that names the target itself is no directory in it."""
    source, _ = _tree_with_an_output_directory(tmp_path)
    everything = links_leaving_target(source)

    assert links_leaving_target(source, ["", ".", Path(".")]) == everything
    assert len(everything) == 6


def test_a_link_at_the_skipped_path_itself_is_kept(tmp_path):
    """Only what is below a skipped directory is left out, not a link that is it."""
    source = _tree(tmp_path)

    kept = links_leaving_target(source, ["sub/link_dir"])

    assert LinkLeavingTree("sub/link_dir", True) in kept


# ---------------------------------------------------------------------------
# reachable_link_refusal
# ---------------------------------------------------------------------------


def test_the_first_link_the_tool_reads_is_named_in_snyk_codes_wording(tmp_path):
    source = _tree(tmp_path)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.is_directory,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'sub/link_dir': "
        "link leaves the scanned tree, and demo opens it."
    )


def test_a_link_the_tool_does_not_read_is_not_a_refusal(tmp_path):
    source = _tree(tmp_path)

    assert reachable_link_refusal(source, "demo", "why", lambda *_: False) is None


def test_the_links_are_put_to_the_tool_in_path_order_and_the_first_yes_wins(tmp_path):
    source = _tree(tmp_path)
    asked: List[str] = []

    def reads_the_dangling_link(link: LinkLeavingTree, root: Path) -> bool:
        asked.append(link.path)
        return link.path.endswith("link_dangling")

    refusal = reachable_link_refusal(source, "demo", "why", reads_the_dangling_link)

    assert asked == ["link_file.txt", "sub/deep/link_dangling"]
    assert refusal is not None and "'sub/deep/link_dangling'" in refusal


def test_the_tool_is_asked_with_the_directory_it_is_given(tmp_path):
    source = _tree(tmp_path)
    roots: List[Path] = []

    def record(link: LinkLeavingTree, root: Path) -> bool:
        roots.append(root)
        return False

    reachable_link_refusal(source, "demo", "why", record)

    assert roots and all(root == source for root in roots)


def test_a_skipped_directory_is_not_asked_about(tmp_path):
    source, _ = _tree_with_an_output_directory(tmp_path)
    asked: List[str] = []

    def record(link: LinkLeavingTree, root: Path) -> bool:
        asked.append(link.path)
        return False

    reachable_link_refusal(
        source, "demo", "why", record, skip_directories=[".ash/ash_output"]
    )

    assert asked and not [path for path in asked if "/ash_output/" in path]
    assert ".ash/ash_output2/link_in_sibling" in asked


def test_control_the_same_link_in_the_directory_not_skipped_is_refused(tmp_path):
    source, _ = _tree_with_an_output_directory(tmp_path)

    refusal = reachable_link_refusal(
        source, "demo", "why", lambda link, root: "/ash_output/" in link.path
    )

    assert refusal is not None and ".ash/ash_output/" in refusal


# ---------------------------------------------------------------------------
# The wording, and snyk-code's refusal
# ---------------------------------------------------------------------------


def test_a_name_with_a_control_character_is_written_as_the_name_it_has():
    text = link_refusal_text(Path("/t"), "x", "a\nb", "why.")

    expected = "Not running x on /t: 'a\\nb': link leaves the scanned tree, and why."
    assert text == expected


def test_snyk_codes_refusal_keeps_its_text_and_still_counts_every_link(tmp_path):
    """The first link, sorted, whatever its kind; no reader decides."""
    source = _tree(tmp_path)

    assert links_leaving_refusal(source, "snyk code test", "it uploads.") == (
        f"Not running snyk code test on {source.as_posix()}: 'link_file.txt': "
        "link leaves the scanned tree, and it uploads."
    )


def test_snyk_codes_refusal_names_a_directory_link_when_it_is_the_only_one(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (source / "creds").symlink_to(outside, target_is_directory=True)

    assert links_leaving_refusal(source, "snyk code test", "it uploads.") == (
        f"Not running snyk code test on {source.as_posix()}: 'creds': "
        "link leaves the scanned tree, and it uploads."
    )


def test_snyk_codes_refusal_is_none_without_a_link_leaving_the_target(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.txt").write_text("a\n", encoding="utf-8")
    (source / "b.txt").symlink_to(source / "a.txt")

    assert links_leaving_refusal(source, "snyk code test", "it uploads.") is None
