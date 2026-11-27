"""A link to a directory outside the scanned tree is not descended, and is named.

The refusal stays: nothing behind such a link is in the scan set. The walk used to
drop it with no line at all, where a file link that leaves the tree is warned about.
"""

from __future__ import annotations

import sys

import pytest

from automated_security_helper.utils.get_scan_set import scan_set
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    ),
]

SCANNED = ["README.md", "app.py", "lib/util.py"]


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
    assert not any("link leaves the scanned tree" in m for m in ash_messages(capture))
    assert not_scanned == []
