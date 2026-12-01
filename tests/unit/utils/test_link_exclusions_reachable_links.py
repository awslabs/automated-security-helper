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

import os
import sys
from pathlib import Path
from typing import List, Tuple

import pytest

from automated_security_helper.utils import link_exclusions
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    inside_tree_directory_links,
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


# ---------------------------------------------------------------------------
# A tool that follows the links inside the tree
# ---------------------------------------------------------------------------


def _outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("outside\n", encoding="utf-8")
    return outside


def _source_with_a_link_into_the_tree(tmp_path: Path) -> Path:
    """``real/leak`` leaves the tree, and ``alias`` is a link inside it to ``real``."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    (source / "real" / "leak").symlink_to(outside / "file.txt")
    (source / "alias").symlink_to(source / "real", target_is_directory=True)
    return source


def _source_with_two_links_in_a_row(tmp_path: Path) -> Path:
    """``lib/leak`` leaves the tree; ``pkg/lib`` leads to ``lib`` and ``app`` to ``pkg``."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "lib").mkdir(parents=True)
    (source / "pkg").mkdir()
    (source / "lib" / "leak").symlink_to(outside / "file.txt")
    (source / "pkg" / "lib").symlink_to(source / "lib", target_is_directory=True)
    (source / "app").symlink_to(source / "pkg", target_is_directory=True)
    return source


def _source_with_links_to_one_directory(
    tmp_path: Path, links: int, leaks: int = 1
) -> Path:
    """``real`` holds ``leaks`` links leaving the tree, and ``a1``.. lead to ``real``."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    for number in range(1, leaks + 1):
        name = "leak" if leaks == 1 else f"leak{number}"
        (source / "real" / name).symlink_to(outside / "file.txt")
    for number in range(1, links + 1):
        (source / f"a{number}").symlink_to(source / "real", target_is_directory=True)
    return source


def _asked(source: Path, **options) -> List[str]:
    """The paths a tool that reads nothing is asked about, in the order it is asked."""
    asked: List[str] = []

    def record(link: LinkLeavingTree, root: Path) -> bool:
        asked.append(link.path)
        return False

    assert reachable_link_refusal(source, "demo", "why", record, **options) is None
    return asked


def _refusal_of_a_tool_that_reads_nothing(source: Path) -> str | None:
    return reachable_link_refusal(
        source,
        "demo",
        "why",
        lambda link, root: False,
        through_directory_links=True,
    )


def test_a_tool_that_follows_links_is_asked_about_every_path_a_link_is_reached_by(
    tmp_path,
):
    """``alias`` leads to ``real``, so the tool reads ``real/leak`` as ``alias/leak`` too."""
    source = _source_with_a_link_into_the_tree(tmp_path)

    assert _asked(source, through_directory_links=True) == ["real/leak", "alias/leak"]


def test_a_tool_is_asked_only_where_the_walk_found_the_link_unless_it_follows_links(
    tmp_path,
):
    source = _source_with_a_link_into_the_tree(tmp_path)

    assert _asked(source) == ["real/leak"]
    assert _asked(source, through_directory_links=False) == ["real/leak"]


def test_a_link_only_another_path_reaches_is_named_with_that_path(tmp_path):
    source = _source_with_a_link_into_the_tree(tmp_path)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path.startswith("alias/"),
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree (reached as 'alias/leak' through links inside "
        "the tree), and demo opens it."
    )


def test_a_link_read_where_the_walk_found_it_is_named_without_another_path(tmp_path):
    source = _source_with_a_link_into_the_tree(tmp_path)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path == "real/leak",
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree, and demo opens it."
    )


def test_a_link_to_a_directory_holding_another_link_is_followed_the_whole_way(
    tmp_path,
):
    source = _source_with_two_links_in_a_row(tmp_path)

    assert _asked(source, through_directory_links=True) == [
        "lib/leak",
        "pkg/lib/leak",
        "app/lib/leak",
    ]


def test_a_path_under_a_skipped_directory_is_not_asked_about(tmp_path):
    """The tool never opens what is in that directory, so no path through it is built."""
    source = _source_with_a_link_into_the_tree(tmp_path)
    (source / "skipped").mkdir()
    (source / "skipped" / "alias2").symlink_to(
        source / "real", target_is_directory=True
    )

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == ["real/leak", "alias/leak"]


def test_a_target_with_no_link_leaving_it_has_no_other_path_to_ask_about(tmp_path):
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    (source / "alias").symlink_to(source / "real", target_is_directory=True)

    assert _asked(source, through_directory_links=True) == []


# A link loop ends the search.


def test_a_link_that_leads_back_to_its_own_directory_ends_the_search(tmp_path):
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "loop").mkdir(parents=True)
    (source / "loop" / "leak").symlink_to(outside / "file.txt")
    (source / "loop" / "self").symlink_to(source / "loop", target_is_directory=True)

    assert _asked(source, through_directory_links=True) == [
        "loop/leak",
        "loop/self/leak",
    ]


def test_two_directories_that_link_to_each_other_end_the_search(tmp_path):
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "d1").mkdir(parents=True)
    (source / "d2").mkdir()
    (source / "d1" / "leak").symlink_to(outside / "file.txt")
    (source / "d1" / "to2").symlink_to(source / "d2", target_is_directory=True)
    (source / "d2" / "to1").symlink_to(source / "d1", target_is_directory=True)

    assert _asked(source, through_directory_links=True) == [
        "d1/leak",
        "d2/to1/leak",
        "d1/to2/to1/leak",
    ]


def test_a_loop_does_not_hide_a_link_the_tool_reads_through_it(tmp_path):
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "loop").mkdir(parents=True)
    (source / "loop" / "leak").symlink_to(outside / "file.txt")
    (source / "loop" / "self").symlink_to(source / "loop", target_is_directory=True)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path == "loop/self/leak",
        through_directory_links=True,
    )

    assert refusal is not None and "reached as 'loop/self/leak'" in refusal


# The bounds on the search.


def test_a_chain_of_links_longer_than_the_bound_is_refused_for_that_reason(
    tmp_path, monkeypatch
):
    source = _source_with_two_links_in_a_row(tmp_path)
    monkeypatch.setattr(link_exclusions, "MAX_LINK_DEPTH", 1)

    refusal = _refusal_of_a_tool_that_reads_nothing(source)

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'lib/leak': "
        "link leaves the scanned tree, and links inside the tree lead to it by a "
        "chain of more links than ASH follows (over 1), so ASH cannot tell whether "
        "demo reads it. Remove or rename the links inside the tree, or use "
        "--exclude-scanners demo."
    )


def test_a_chain_as_long_as_the_bound_is_followed(tmp_path, monkeypatch):
    source = _source_with_two_links_in_a_row(tmp_path)
    monkeypatch.setattr(link_exclusions, "MAX_LINK_DEPTH", 2)

    assert _asked(source, through_directory_links=True) == [
        "lib/leak",
        "pkg/lib/leak",
        "app/lib/leak",
    ]


def test_more_paths_than_the_bound_is_refused_for_that_reason(tmp_path, monkeypatch):
    source = _source_with_links_to_one_directory(tmp_path, links=3)
    monkeypatch.setattr(link_exclusions, "MAX_REACHING_PATHS", 2)

    refusal = _refusal_of_a_tool_that_reads_nothing(source)

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree, and links inside the tree lead to it by more "
        "paths than ASH follows (over 2), so ASH cannot tell whether demo reads it. "
        "Remove or rename the links inside the tree, or use --exclude-scanners demo."
    )


def test_as_many_paths_as_the_bound_are_followed(tmp_path, monkeypatch):
    source = _source_with_links_to_one_directory(tmp_path, links=3)
    monkeypatch.setattr(link_exclusions, "MAX_REACHING_PATHS", 3)

    assert _asked(source, through_directory_links=True) == [
        "real/leak",
        "a1/leak",
        "a2/leak",
        "a3/leak",
    ]


def test_the_bound_on_paths_counts_every_link_of_the_target(tmp_path, monkeypatch):
    """Two leaving links with two paths each are four, and the bound is three."""
    source = _source_with_links_to_one_directory(tmp_path, links=2, leaks=2)
    monkeypatch.setattr(link_exclusions, "MAX_REACHING_PATHS", 3)

    refusal = _refusal_of_a_tool_that_reads_nothing(source)

    assert refusal is not None
    assert "'real/leak2': link leaves the scanned tree" in refusal
    assert "more paths than ASH follows (over 3)" in refusal


def test_the_bounds_hold_a_tree_with_a_hundred_links_to_one_directory(tmp_path):
    source = _source_with_links_to_one_directory(tmp_path, links=100)

    assert len(_asked(source, through_directory_links=True)) == 101


# ---------------------------------------------------------------------------
# A link under a directory the tool is told to skip
# ---------------------------------------------------------------------------


def _source_with_a_link_into_a_skipped_directory(tmp_path: Path) -> Path:
    """``skipped/dir/leak`` leaves the tree and ``alias`` leads to ``skipped/dir``."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "skipped" / "dir").mkdir(parents=True)
    (source / "skipped" / "dir" / "leak").symlink_to(outside / "file.txt")
    (source / "alias").symlink_to(source / "skipped" / "dir", target_is_directory=True)
    return source


def test_a_link_under_a_skipped_directory_is_asked_about_only_where_a_link_reaches_it(
    tmp_path,
):
    """The tool never opens ``skipped``, so it never reads ``skipped/dir/leak`` there;
    ``alias`` leads into it, and the tool reads the link as ``alias/leak``."""
    source = _source_with_a_link_into_a_skipped_directory(tmp_path)

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == ["alias/leak"]


def test_a_link_under_a_skipped_directory_is_named_with_the_path_a_link_gives_it(
    tmp_path,
):
    source = _source_with_a_link_into_a_skipped_directory(tmp_path)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path.startswith("alias/"),
        skip_directories=["skipped"],
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'skipped/dir/leak': "
        "link leaves the scanned tree (reached as 'alias/leak' through links inside "
        "the tree), and demo opens it."
    )


def test_a_link_under_a_skipped_directory_is_searched_in_path_order(tmp_path):
    """The link is not asked about at its own path, and its other paths come where
    the link stands in the sorted list."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    real, skipped = source / "a_real", source / "skipped" / "dir"
    real.mkdir(parents=True)
    skipped.mkdir(parents=True)
    (real / "leak").symlink_to(outside / "file.txt")
    (skipped / "leak").symlink_to(outside / "file.txt")
    (source / "alias1").symlink_to(real, target_is_directory=True)
    (source / "alias2").symlink_to(skipped, target_is_directory=True)

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == ["a_real/leak", "alias1/leak", "alias2/leak"]


def test_the_paths_of_a_link_under_a_skipped_directory_count_toward_the_bound(
    tmp_path, monkeypatch
):
    source = _source_with_a_link_into_a_skipped_directory(tmp_path)
    skipped = source / "skipped" / "dir"
    (source / "alias2").symlink_to(skipped, target_is_directory=True)
    monkeypatch.setattr(link_exclusions, "MAX_REACHING_PATHS", 1)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "why",
        lambda link, root: False,
        skip_directories=["skipped"],
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'skipped/dir/leak': "
        "link leaves the scanned tree, and links inside the tree lead to it by more "
        "paths than ASH follows (over 1), so ASH cannot tell whether demo reads it. "
        "Remove or rename the links inside the tree, or use --exclude-scanners demo."
    )


def test_a_link_under_a_skipped_directory_that_no_link_leads_to_is_not_asked_about(
    tmp_path,
):
    """Only the walk reaches ``skipped/leak``, and the tool never opens it there."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "skipped").mkdir(parents=True)
    (source / "real").mkdir()
    (source / "skipped" / "leak").symlink_to(outside / "file.txt")
    (source / "alias").symlink_to(source / "real", target_is_directory=True)

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == []


def test_a_path_a_link_inside_a_skipped_directory_gives_a_link_is_not_asked_about(
    tmp_path,
):
    """``skipped/alias`` leads to ``skipped/dir``, but a path under ``skipped`` is a
    path the tool never opens, whichever link builds it."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "skipped" / "dir").mkdir(parents=True)
    (source / "skipped" / "dir" / "leak").symlink_to(outside / "file.txt")
    (source / "skipped" / "alias").symlink_to(
        source / "skipped" / "dir", target_is_directory=True
    )

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == []


def test_a_link_under_a_skipped_directory_is_asked_about_below_a_link_to_the_directory(
    tmp_path,
):
    """``top`` leads to ``skipped``, so the tool, which enters ``top``, reads
    ``skipped/dir/leak`` as ``top/dir/leak`` and, through ``skipped/inner``, as
    ``top/inner/leak``. The path of fewer links comes first."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "skipped" / "dir").mkdir(parents=True)
    (source / "skipped" / "dir" / "leak").symlink_to(outside / "file.txt")
    (source / "skipped" / "inner").symlink_to(
        source / "skipped" / "dir", target_is_directory=True
    )
    (source / "top").symlink_to(source / "skipped", target_is_directory=True)

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == ["top/dir/leak", "top/inner/leak"]


def _source_with_a_chain_through_a_skipped_directory(tmp_path: Path) -> Path:
    """``real/leak`` leaves the tree, and links lead to it through a skipped directory.

    ``skipped/hop`` leads to ``real`` and ``alias`` to ``skipped``. The tool never
    opens ``skipped``, so it never reads ``skipped/hop/leak``. It enters ``alias``,
    finds ``hop`` in it, follows that, and reads the link as ``alias/hop/leak``.
    """
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    (source / "skipped").mkdir()
    (source / "real" / "leak").symlink_to(outside / "file.txt")
    (source / "skipped" / "hop").symlink_to(source / "real", target_is_directory=True)
    (source / "alias").symlink_to(source / "skipped", target_is_directory=True)
    return source


def _refusal_when_the_tool_skips_a_directory(source: Path) -> str | None:
    """The refusal for a tool that reads no link and is told to skip ``skipped``."""
    return reachable_link_refusal(
        source,
        "demo",
        "why",
        lambda link, root: False,
        skip_directories=["skipped"],
        through_directory_links=True,
    )


def test_a_chain_through_a_skipped_directory_is_followed_to_the_name_that_leaves_it(
    tmp_path,
):
    """``skipped/hop/leak`` is a path the tool never opens, but ``alias`` leads into
    ``skipped``, so the tool reads the link as ``alias/hop/leak``."""
    source = _source_with_a_chain_through_a_skipped_directory(tmp_path)

    asked = _asked(source, through_directory_links=True, skip_directories=["skipped"])

    assert asked == ["real/leak", "alias/hop/leak"]


def test_a_chain_through_a_skipped_directory_is_named_with_the_path_it_ends_at(
    tmp_path,
):
    source = _source_with_a_chain_through_a_skipped_directory(tmp_path)

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path.startswith("alias/"),
        skip_directories=["skipped"],
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree (reached as 'alias/hop/leak' through links "
        "inside the tree), and demo opens it."
    )


def test_control_without_the_skip_the_chain_is_asked_about_at_every_name(tmp_path):
    """The chain is real: with nothing skipped the tool reads the link at each of its
    names, the one under ``skipped`` among them."""
    source = _source_with_a_chain_through_a_skipped_directory(tmp_path)

    assert _asked(source, through_directory_links=True) == [
        "real/leak",
        "skipped/hop/leak",
        "alias/hop/leak",
    ]


def test_a_chain_through_a_skipped_directory_counts_toward_the_bound_on_its_length(
    tmp_path, monkeypatch
):
    """The path under ``skipped`` is one link of the chain, and a bound of one link
    stops the chain there."""
    source = _source_with_a_chain_through_a_skipped_directory(tmp_path)
    monkeypatch.setattr(link_exclusions, "MAX_LINK_DEPTH", 1)

    refusal = _refusal_when_the_tool_skips_a_directory(source)

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree, and links inside the tree lead to it by a "
        "chain of more links than ASH follows (over 1), so ASH cannot tell whether "
        "demo reads it. Remove or rename the links inside the tree, or use "
        "--exclude-scanners demo."
    )


def test_a_chain_through_a_skipped_directory_counts_toward_the_bound_on_paths(
    tmp_path, monkeypatch
):
    """The path under ``skipped`` is built, so a bound of one path is passed by the
    next."""
    source = _source_with_a_chain_through_a_skipped_directory(tmp_path)
    monkeypatch.setattr(link_exclusions, "MAX_REACHING_PATHS", 1)

    refusal = _refusal_when_the_tool_skips_a_directory(source)

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree, and links inside the tree lead to it by more "
        "paths than ASH follows (over 1), so ASH cannot tell whether demo reads it. "
        "Remove or rename the links inside the tree, or use --exclude-scanners demo."
    )


# ---------------------------------------------------------------------------
# A Windows junction inside the tree
# ---------------------------------------------------------------------------


def _as_a_junction(monkeypatch, junction: Path, leads_to: Path) -> None:
    """Make the real directory ``junction`` read as a Windows junction to ``leads_to``.

    ``os.path.isjunction`` answers True for it, which is what ``get_scan_set`` asks of
    a directory entry, and ``os.path.realpath`` resolves it to ``leads_to``, as
    Windows does for a junction. Both are read off ``os.path`` when called, so the
    stand-in is seen on every host, as ``test_get_scan_set_walk_boundaries.py`` has it.
    """
    where = os.path.abspath(junction)
    destination = os.path.realpath(leads_to)
    real_realpath = os.path.realpath

    def isjunction(path) -> bool:
        return os.path.abspath(os.fspath(path)) == where

    def realpath(path, *args, **kwargs):
        text = os.fspath(path)
        if isinstance(text, str):
            absolute = os.path.abspath(text)
            if absolute == where or absolute.startswith(where + os.sep):
                return real_realpath(
                    destination + absolute[len(where) :], *args, **kwargs
                )
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "isjunction", isjunction, raising=False)
    monkeypatch.setattr(os.path, "realpath", realpath)


def _listed_directories(monkeypatch) -> List[str]:
    """The directories ``os.scandir`` is asked to list from now on."""
    listed: List[str] = []
    real_scandir = os.scandir

    def scandir(path="."):
        listed.append(os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    return listed


def test_a_junction_inside_the_tree_is_recorded_and_not_entered(tmp_path, monkeypatch):
    """The walk reads a junction as ``get_scan_set`` does, as a link to a directory.
    One that took it for a directory would enter it on Python 3.10 and 3.11, and on
    3.12 and later find neither a link nor a directory."""
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    (source / "pkg" / "junction").mkdir(parents=True)
    _as_a_junction(monkeypatch, source / "pkg" / "junction", source / "real")
    listed = _listed_directories(monkeypatch)

    assert inside_tree_directory_links(source) == {"pkg/junction": "real"}
    assert str(source / "pkg" / "junction") not in listed
    assert str(source / "pkg") in listed


def test_a_junction_to_an_ancestor_is_recorded_and_not_entered(tmp_path, monkeypatch):
    """Entered, it would lead back to ``a`` and the walk would go on until the path
    was too long."""
    source = tmp_path / "source"
    (source / "a" / "b" / "loop").mkdir(parents=True)
    _as_a_junction(monkeypatch, source / "a" / "b" / "loop", source / "a")
    listed = _listed_directories(monkeypatch)

    assert inside_tree_directory_links(source) == {"a/b/loop": "a"}
    assert str(source / "a" / "b" / "loop") not in listed
    assert str(source / "a" / "b") in listed


def test_a_junction_to_an_ancestor_ends_the_search(tmp_path, monkeypatch):
    """``loop/self`` leads back to ``loop``, as a symlink to it would: the search
    ends, with the link read under each name once."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "loop" / "self").mkdir(parents=True)
    (source / "loop" / "leak").symlink_to(outside / "file.txt")
    _as_a_junction(monkeypatch, source / "loop" / "self", source / "loop")

    assert _asked(source, through_directory_links=True) == [
        "loop/leak",
        "loop/self/leak",
    ]


def test_a_junction_leaving_the_tree_is_a_leaving_link_and_is_not_entered(
    tmp_path, monkeypatch
):
    """It is already a leaving link of the shared walk, and the search through links
    inside the tree leaves it alone."""
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "pkg" / "junction").mkdir(parents=True)
    _as_a_junction(monkeypatch, source / "pkg" / "junction", outside)
    listed = _listed_directories(monkeypatch)

    assert inside_tree_directory_links(source) == {}
    assert str(source / "pkg" / "junction") not in listed
    assert links_leaving_target(source) == [LinkLeavingTree("pkg/junction", True)]


# ---------------------------------------------------------------------------
# A link that spells its destination in another case
# ---------------------------------------------------------------------------


def _as_spelled_in_another_case(monkeypatch, link: Path, spelled: Path) -> None:
    """Make ``os.path.realpath`` give the directory ``link`` leads to as ``spelled``.

    On a volume that ignores case (macOS's default), a link written ``REAL`` opens
    the directory listed as ``real``, and ``realpath``, which resolves a link by the
    text it was written with, gives ``REAL`` back. Here ``link`` stays a plain link
    to the directory under the name the listing gives, so it opens that directory by
    device and inode, which is all such a volume adds. ``realpath`` is read off
    ``os.path`` when called, so the stand-in is seen on every host, as
    ``_as_a_junction`` has it.
    """
    where = os.path.abspath(link)
    destination = os.path.abspath(spelled)
    real_realpath = os.path.realpath

    def realpath(path, *args, **kwargs):
        text = os.fspath(path)
        if isinstance(text, str):
            absolute = os.path.abspath(text)
            if absolute == where or absolute.startswith(where + os.sep):
                return real_realpath(
                    destination + absolute[len(where) :], *args, **kwargs
                )
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", realpath)


def test_a_link_spelled_in_another_case_leads_to_the_directory_the_walk_lists(
    tmp_path, monkeypatch
):
    """``alias`` is written ``REAL``, which a volume that ignores case opens as
    ``real``. The walk lists the directory as ``real``, so that is what the link
    leads to: the paths the walk builds are looked up by that name."""
    source = _source_with_a_link_into_the_tree(tmp_path)
    _as_spelled_in_another_case(monkeypatch, source / "alias", source / "REAL")

    assert inside_tree_directory_links(source) == {"alias": "real"}


def test_a_tool_that_follows_links_is_asked_about_the_path_a_case_spelled_link_gives(
    tmp_path, monkeypatch
):
    """The tool opens ``alias`` as ``real`` whatever case it was written in, so it
    reads ``real/leak`` as ``alias/leak`` too."""
    source = _source_with_a_link_into_the_tree(tmp_path)
    _as_spelled_in_another_case(monkeypatch, source / "alias", source / "REAL")

    assert _asked(source, through_directory_links=True) == ["real/leak", "alias/leak"]


def test_a_link_reached_through_a_link_spelled_in_another_case_is_named_with_that_path(
    tmp_path, monkeypatch
):
    source = _source_with_a_link_into_the_tree(tmp_path)
    _as_spelled_in_another_case(monkeypatch, source / "alias", source / "REAL")

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path.startswith("alias/"),
        through_directory_links=True,
    )

    assert refusal == (
        f"Not running demo on {source.as_posix()}: 'real/leak': "
        "link leaves the scanned tree (reached as 'alias/leak' through links inside "
        "the tree), and demo opens it."
    )


def test_control_a_directory_that_differs_in_case_alone_is_not_the_one_a_link_leads_to(
    tmp_path,
):
    """On a volume that tells case apart ``REAL`` is a directory beside ``real``.

    ``alias`` leads to ``real``, so the link in ``REAL`` is not read as
    ``alias/leak2``.
    """
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "real").mkdir(parents=True)
    try:
        (source / "REAL").mkdir()
    except FileExistsError:
        pytest.skip("this volume ignores case, so REAL is the directory real")
    (source / "real" / "leak").symlink_to(outside / "file.txt")
    (source / "REAL" / "leak2").symlink_to(outside / "file.txt")
    (source / "alias").symlink_to(source / "real", target_is_directory=True)

    assert _asked(source, through_directory_links=True) == [
        "REAL/leak2",
        "real/leak",
        "alias/leak",
    ]


# ---------------------------------------------------------------------------
# The platform the Windows rules read
# ---------------------------------------------------------------------------


def test_the_function_the_windows_rules_read_says_no_off_windows():
    """ggshield and credsweeper take their Windows rules from this one function, and a
    test makes another host act as Windows by replacing it. This file is skipped on
    Windows, so it answers here for a host that is not."""
    assert link_exclusions.windows_host() is False


# ---------------------------------------------------------------------------
# A directory the walk cannot list
# ---------------------------------------------------------------------------

from automated_security_helper.utils import get_scan_set

needs_a_user_who_can_be_refused = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root lists every directory, whatever its mode",
)


@pytest.fixture
def unlistable(request):
    """Lock a directory; its mode comes back when the test ends."""

    def lock(directory: Path) -> Path:
        mode = directory.stat().st_mode & 0o7777
        request.addfinalizer(lambda: directory.chmod(mode))
        directory.chmod(0)
        return directory

    return lock


def _source_with_a_locked_directory(tmp_path: Path, unlistable) -> Path:
    """``sub/locked`` cannot be listed, and a link leaving the tree lies in it.

    ``sub/locked/leak`` and ``sub/locked/inner.txt`` are made before the directory is
    locked, so the walks pass them by. Beside it are ``app.py``, ``sub/ok.txt`` and
    ``in_dir``, a link inside the tree to ``sub``.
    """
    outside = _outside(tmp_path)
    source = tmp_path / "source"
    (source / "sub" / "locked").mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    (source / "sub" / "ok.txt").write_text("ok\n", encoding="utf-8")
    (source / "sub" / "locked" / "inner.txt").write_text("hidden\n", encoding="utf-8")
    (source / "sub" / "locked" / "leak").symlink_to(outside / "file.txt")
    (source / "in_dir").symlink_to(source / "sub", target_is_directory=True)
    unlistable(source / "sub" / "locked")
    return source


@needs_a_user_who_can_be_refused
def test_the_walk_names_a_directory_it_cannot_list(tmp_path, unlistable):
    """The walk goes on past it, as it always did, and now says which it passed."""
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    files: List[str] = []
    unlisted: List[str] = []

    links = get_scan_set.file_links_leaving_tree(
        source, all_files=files, unlisted=unlisted
    )

    assert unlisted == ["sub/locked"]
    assert sorted(files) == ["app.py", "sub/ok.txt"]
    assert links == [], "the link in the directory is not found"


@needs_a_user_who_can_be_refused
def test_a_walk_given_no_list_goes_on_as_it_did(tmp_path, unlistable):
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    files: List[str] = []

    links = get_scan_set.file_links_leaving_tree(source, all_files=files)

    assert sorted(files) == ["app.py", "sub/ok.txt"]
    assert links == []


@needs_a_user_who_can_be_refused
def test_a_target_that_cannot_be_listed_is_named_as_a_dot(tmp_path, unlistable):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    unlistable(source)
    files: List[str] = []
    unlisted: List[str] = []

    get_scan_set.file_links_leaving_tree(source, all_files=files, unlisted=unlisted)

    assert unlisted == ["."]
    assert files == []


def test_an_entry_whose_type_cannot_be_read_is_named(tmp_path, monkeypatch):
    """The walk cannot tell a file from a directory there, so it names the entry
    and not only passes it by: the type test is what raises, as it does on a file
    system whose listing gives no type."""
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "ok.txt").write_text("ok\n", encoding="utf-8")
    (source / "sub" / "odd").write_text("odd\n", encoding="utf-8")
    real = get_scan_set._entry_is_link_to_directory

    def unreadable(entry):
        if entry.name == "odd":
            raise PermissionError("Permission denied")
        return real(entry)

    monkeypatch.setattr(get_scan_set, "_entry_is_link_to_directory", unreadable)
    files: List[str] = []
    unlisted: List[str] = []

    get_scan_set.file_links_leaving_tree(source, all_files=files, unlisted=unlisted)

    assert unlisted == ["sub/odd"]
    assert files == ["sub/ok.txt"]


@needs_a_user_who_can_be_refused
def test_the_search_names_a_directory_it_cannot_list(tmp_path, unlistable):
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    unlisted: List[str] = []

    found = inside_tree_directory_links(source, unlisted=unlisted)

    assert found == {"in_dir": "sub"}
    assert unlisted == ["sub/locked"]


def test_the_search_names_an_entry_it_cannot_read(tmp_path, monkeypatch):
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "odd").write_text("odd\n", encoding="utf-8")
    real = link_exclusions._entry_is_link_to_directory

    def unreadable(entry):
        if entry.name == "odd":
            raise PermissionError("Permission denied")
        return real(entry)

    monkeypatch.setattr(link_exclusions, "_entry_is_link_to_directory", unreadable)
    unlisted: List[str] = []

    found = inside_tree_directory_links(source, unlisted=unlisted)

    assert found == {}
    assert unlisted == ["sub/odd"]


@needs_a_user_who_can_be_refused
def test_links_leaving_target_names_what_it_could_not_list(tmp_path, unlistable):
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    (source / "sub" / "leak").symlink_to(tmp_path / "outside" / "file.txt")
    unlisted: List[str] = []

    found = links_leaving_target(source, unlisted=unlisted)

    assert found == [LinkLeavingTree("sub/leak", False)]
    assert unlisted == ["sub/locked"]


@needs_a_user_who_can_be_refused
def test_a_link_the_walk_cannot_reach_draws_no_refusal_and_its_directory_is_named(
    tmp_path, unlistable
):
    """The refusal is as it was: a link in a directory the walk cannot list is not
    found, so a tool that reads every link is not refused for it. What the caller
    gets now is the directory, to record and name."""
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    unlisted: List[str] = []

    refusal = reachable_link_refusal(
        source, "demo", "why", lambda link, root: True, unlisted=unlisted
    )

    assert refusal is None
    assert unlisted == ["sub/locked"]


@needs_a_user_who_can_be_refused
def test_a_link_the_walk_reaches_is_refused_as_before_and_the_directory_is_named_once(
    tmp_path, unlistable
):
    """``in_dir`` leads to ``sub``, so the search through links walks the tree again;
    it meets the same directory and says nothing of it a second time."""
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    (source / "sub" / "leak").symlink_to(tmp_path / "outside" / "file.txt")
    unlisted: List[str] = []

    refusal = reachable_link_refusal(
        source,
        "demo",
        "demo opens it.",
        lambda link, root: link.path.startswith("in_dir/"),
        through_directory_links=True,
        unlisted=unlisted,
    )

    expected = link_refusal_text(
        source, "demo", "sub/leak", "demo opens it.", reached_as="in_dir/leak"
    )
    assert refusal == expected
    assert unlisted == ["sub/locked"]


@needs_a_user_who_can_be_refused
def test_snyk_codes_refusal_names_what_it_could_not_list(tmp_path, unlistable):
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    unlisted: List[str] = []

    refusal = links_leaving_refusal(
        source, "snyk code test", "it uploads.", unlisted=unlisted
    )

    assert refusal is None
    assert unlisted == ["sub/locked"]


@needs_a_user_who_can_be_refused
def test_walked_files_names_what_it_could_not_list(tmp_path, unlistable):
    source = _source_with_a_locked_directory(tmp_path, unlistable)
    unlisted: List[str] = []

    files, links = link_exclusions.walked_files(source, unlisted=unlisted)

    assert files == ["app.py", "sub/ok.txt"]
    assert links == []
    assert unlisted == ["sub/locked"]
