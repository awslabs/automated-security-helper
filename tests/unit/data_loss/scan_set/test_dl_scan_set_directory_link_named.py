"""A link to a directory outside the scanned tree is not descended, and is named.

The refusal stays: nothing behind such a link is in the scan set. The walk used to
drop it with no line at all, where a file link that leaves the tree is warned about.
A link the ignore files exclude anyway (a build tool's output link, a virtual
environment link) is left out on their say and is not named: the line comes once
the ignore files have been applied, and only for a link they do not exclude.
"""

from __future__ import annotations

import sys

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    captured_messages,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
    write_in,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    ),
]

SCANNED = ["README.md", "app.py", "lib/util.py"]

#: What the line about such a link says; the link is named by its relative path.
LINK_LINE = "is a link to a directory outside the scanned tree"


def _tree(tmp_path):
    build_tree(tmp_path / f"{CANARY}-outside", {"lib.py": "OUT = 1\n"})
    return build_tree(
        tmp_path / "tree",
        {
            "app.py": "print('app')\n",
            "lib/util.py": "def util():\n    return 1\n",
            "README.md": "# readme\n",
        },
    )


def _scan(monkeypatch, tmp_path, tree):
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    not_scanned: list = []
    scanned = relative_names(
        tree,
        scan_set(
            source=str(tree),
            output=str(tmp_path / "out"),
            links_not_scanned=not_scanned,
        ),
    )
    return scanned, not_scanned


def test_control_a_link_to_a_directory_inside_the_tree_is_not_descended_quietly(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    (tree / "shared").symlink_to(tree / "lib")

    scanned, not_scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == SCANNED
    assert not_scanned == []
    assert_no_ash_warning(capture)


def test_a_link_to_a_directory_outside_the_tree_is_refused_and_named(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    (tree / "shared").symlink_to(tmp_path / f"{CANARY}-outside")

    scanned, not_scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == SCANNED
    assert_ash_warning_naming(
        capture, "is a link to a directory outside the scanned tree", "'shared'"
    )
    assert_not_echoed(ash_messages(capture))
    assert not any(
        "link leaves the scanned tree" in m for m in captured_messages(capture)
    )
    assert not_scanned == []


def _link_lines(capture) -> list[str]:
    return [message for message in captured_messages(capture) if LINK_LINE in message]


def test_a_link_the_root_ignore_file_names_is_left_out_quietly(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    write_in(tree / ".gitignore", "shared\n")
    (tree / "shared").symlink_to(tmp_path / f"{CANARY}-outside")

    scanned, not_scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", *SCANNED]
    assert _link_lines(capture) == []
    assert not_scanned == []


def test_a_link_a_nested_ignore_file_names_is_left_out_quietly(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    write_in(tree / "lib" / ".gitignore", "shared\n")
    (tree / "lib" / "shared").symlink_to(tmp_path / f"{CANARY}-outside")

    scanned, not_scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == ["README.md", "app.py", "lib/.gitignore", "lib/util.py"]
    assert _link_lines(capture) == []
    assert not_scanned == []


def test_a_link_that_no_ignore_rule_names_is_still_named_beside_other_rules(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    write_in(tree / ".gitignore", "build/\n")
    (tree / "shared").symlink_to(tmp_path / f"{CANARY}-outside")

    scanned, not_scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", *SCANNED]
    assert_ash_warning_naming(capture, LINK_LINE, "'shared'")
    assert_not_echoed(ash_messages(capture))
    assert not_scanned == []


def test_a_walk_asked_for_no_list_names_the_link_as_it_reaches_it(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    (tree / "shared").symlink_to(tmp_path / f"{CANARY}-outside")
    no_process(monkeypatch, tmp_path)

    gss._collect_ignorefiles_and_all_files(str(tree), [])

    assert_ash_warning_naming(capture, LINK_LINE, "'shared'")


def test_a_walk_given_the_list_hands_the_link_back_and_says_nothing(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    (tree / "shared").symlink_to(tmp_path / f"{CANARY}-outside")
    no_process(monkeypatch, tmp_path)
    links: list[str] = []

    _ignore_files, all_files = gss._collect_ignorefiles_and_all_files(
        str(tree), [], directory_links_leaving=links
    )

    assert relative_names(tree, links) == ["shared"]
    assert relative_names(tree, all_files) == SCANNED
    assert _link_lines(capture) == []
