"""The records git leaves in a checkout decide a label only, never the scan set.

Pins. ``.gitattributes`` is never read; the gitdir record, HEAD and nesting reads
refuse what is not plain (a link, a FIFO, a name with a ``..`` part, a record over
its limit) and only decide ``metadata.scan_source``.
"""

from __future__ import annotations

import os
import sys

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils import scan_source
from automated_security_helper.utils.get_scan_set import scan_set
from tests.unit.data_loss.dl_kit.dl_mutations import write_bytes
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
    write_in,
)

pytestmark = pytest.mark.unit

posix_only = pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(os, "mkfifo"),
    reason="links and FIFOs need a POSIX platform",
)


def test_control_valid_records_are_read(tmp_path, capture):
    write_in(tmp_path / "rec" / "gitdir", "/somewhere/.git\n")
    common = tmp_path / "common"
    write_in(common / "HEAD", "ref: refs/heads/main\n")

    assert scan_source._read_gitdir_record(tmp_path / "rec" / "gitdir") == (
        "/somewhere/.git\n"
    )
    assert scan_source._head_target_is_plain(common / "HEAD", common) is True
    assert_no_ash_warning(capture)


def test_pin_a_head_that_is_not_there_names_nothing_to_wait_on(tmp_path):
    common = tmp_path / "common"
    common.mkdir()

    assert scan_source._head_target_is_plain(common / "HEAD", common) is True


def test_pin_an_empty_head_is_not_a_symbolic_ref(tmp_path):
    common = tmp_path / "common"
    write_in(common / "HEAD", "")

    assert scan_source._head_target_is_plain(common / "HEAD", common) is True


def test_pin_a_head_naming_a_ref_with_a_dot_dot_part_is_not_plain(tmp_path):
    common = tmp_path / "common"
    write_in(common / "HEAD", "ref: refs/heads/../x\n")

    assert scan_source._head_target_is_plain(common / "HEAD", common) is False


def test_pin_a_head_over_its_limit_is_not_plain(tmp_path):
    common = tmp_path / "common"
    common.mkdir()
    limit = scan_source._REF_RECORD_LIMIT
    write_bytes(common / "HEAD", b"x" * (limit + 1))

    assert scan_source._head_target_is_plain(common / "HEAD", common) is False


def test_pin_a_gitdir_record_is_read_up_to_its_limit_and_not_past_it(tmp_path):
    limit = scan_source._GITDIR_RECORD_LIMIT
    records = tmp_path / "rec"
    records.mkdir()
    write_bytes(records / "exact", b"x" * limit)
    write_bytes(records / "big", b"x" * (limit + 1))

    assert scan_source._read_gitdir_record(records / "exact") == "x" * limit
    assert scan_source._read_gitdir_record(records / "big") is None


@posix_only
def test_pin_a_gitdir_record_that_is_a_link_or_a_fifo_is_not_a_record(tmp_path):
    records = tmp_path / "rec"
    write_in(records / "gitdir", "/somewhere/.git\n")
    (records / "link").symlink_to(records / "gitdir")
    os.mkfifo(records / "fifo")

    assert scan_source._read_gitdir_record(records / "link") is None
    assert scan_source._read_gitdir_record(records / "fifo") is None


@posix_only
def test_pin_a_gitdir_record_that_is_not_utf8_keeps_the_byte_as_a_surrogate(tmp_path):
    records = tmp_path / "rec"
    records.mkdir()
    write_bytes(records / "latin", b"/some" + bytes([0xE9]) + b"/.git\n")

    text = scan_source._read_gitdir_record(records / "latin")

    assert text is not None
    assert chr(0xDCE9) in text


@posix_only
def test_pin_an_ancestor_whose_head_is_a_fifo_counts_as_nesting_and_starts_no_process(
    tmp_path, monkeypatch
):
    outer = tmp_path / "outer"
    (outer / ".git").mkdir(parents=True)
    os.mkfifo(outer / ".git" / "HEAD")
    inner = outer / "inner"
    inner.mkdir()
    monkeypatch.setattr(
        gss.subprocess,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("a process was started")
        ),
    )

    assert scan_source.repository_is_nested(inner) is True


def test_pin_git_attributes_are_never_read_so_every_file_stays_in_the_scan_set(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitattributes": "secret.py export-ignore\ngen/** linguist-generated=true\n",
            "secret.py": "S = 1\n",
            "gen/out.py": "G = 1\n",
            "app.py": "print('app')\n",
        },
    )
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()

    scanned = relative_names(
        tree, scan_set(source=str(tree), output=str(tmp_path / "out"))
    )

    assert scanned == [".gitattributes", "app.py", "gen/out.py", "secret.py"]
    assert_no_ash_warning(capture)
