# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``_remove_tree`` reports a tree gone only when the stat says nothing is there.

What the code does, by path
---------------------------
After each pass of ``shutil.rmtree`` the function reads whether the root is still on
disk with one ``os.lstat``. ``FileNotFoundError`` is the answer "nothing is there",
and the tree is gone. Any other error (permission denied on a directory above the
root, an I/O error, a stale handle) says nothing about the tree. The function
answered True for every ``OSError``, so a caller that is told a tree is gone, and
that drops its record of it or reports nothing left to delete, did so for a tree that
may still be on disk. The answer for an error that is not "nothing is there" is False,
the answer the function gives for a tree it could not finish deleting.

How the tests work
------------------
``shutil.rmtree`` is replaced, in ``source_delivery``'s namespace only, by a double
that deletes nothing, so the tree is on disk when its presence is read. ``os.lstat``
is replaced the same way by one that refuses the tree with the error the row names
and reads through to the real one for every other path. Every row is DISARMED: the
tree is under the test's own ``tmp_path``, and nothing runs git, a scanner or the
network.
"""

from __future__ import annotations

import errno
import os
import shutil
from pathlib import Path

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from tests.utils import source_delivery_doubles as doubles

pytestmark = pytest.mark.unit


def _a_tree(tmp_path: Path) -> Path:
    tree = tmp_path / "scratch"
    tree.mkdir()
    (tree / "file.txt").write_text("kept\n", encoding="utf-8")
    return tree


@pytest.mark.parametrize(
    ("error", "reported_gone"),
    [
        pytest.param(
            FileNotFoundError(errno.ENOENT, "no such file or directory"),
            True,
            id="enoent-is-gone",
        ),
        pytest.param(
            PermissionError(errno.EACCES, "permission denied"),
            False,
            id="eacces-is-not-gone",
        ),
        pytest.param(
            OSError(errno.EIO, "input/output error"), False, id="eio-is-not-gone"
        ),
        pytest.param(
            OSError(errno.ESTALE, "stale file handle"), False, id="estale-is-not-gone"
        ),
    ],
)
def test_only_a_stat_that_finds_nothing_reports_the_tree_gone(
    tmp_path, monkeypatch, error, reported_gone
):
    tree = _a_tree(tmp_path)
    real_lstat = os.lstat
    refused: list[str] = []

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(tree):
            refused.append(os.fspath(path))
            raise error
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(sd, "os", doubles.ModuleWith(os, lstat=lstat))
    monkeypatch.setattr(
        sd, "shutil", doubles.ModuleWith(shutil, rmtree=lambda *args, **kwargs: None)
    )

    assert sd._remove_tree(tree) is reported_gone

    assert refused, "control: the stat of the tree was never refused"
    assert tree.exists(), "control: the delete double left the tree on disk"
