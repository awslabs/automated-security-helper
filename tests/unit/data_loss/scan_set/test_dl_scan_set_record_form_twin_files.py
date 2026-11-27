"""Two scanned files whose names share one record form are reported.

A file name with a byte that is not UTF-8 is recorded with its lone surrogate
written as the escape's text. A file whose name spells that escape is recorded the
same way. Both are scanned (the documented rule), their findings are reported under
one name, and the run says so.
"""

from __future__ import annotations

import os
import sys

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set
from automated_security_helper.utils.terminal_text import shown_on_one_line
from automated_security_helper.utils.undecodable_text import text_of_undecodable
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, json_escape_of
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
    write_in,
)

pytestmark = pytest.mark.unit

TWIN_NAME = "a" + json_escape_of(chr(0xDCE9)) + ".py"
RAW_NAME = "a" + chr(0xDCE9) + ".py"
SOURCE_NAMES = ["README.md", "app.py", "lib/util.py"]


def test_premise_the_raw_name_has_the_twin_as_its_record_form():
    assert text_of_undecodable(RAW_NAME) == TWIN_NAME


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows name cannot hold a backslash"
)
def test_string_level_two_names_with_one_form_are_reported_once(tmp_path, capture):
    tree = tmp_path / "tree"
    names = [tree / "app.py", tree / RAW_NAME, tree / TWIN_NAME]

    gss._warn_about_record_form_twins(str(tree), [str(name) for name in names])

    assert_ash_warning_naming(
        capture,
        "files in the scan set have one record form",
        "2 files",
        str(shown_on_one_line(TWIN_NAME)),
    )
    assert len(ash_warnings(capture)) == 1


def test_string_level_without_a_twin_nothing_is_said(tmp_path, capture):
    tree = tmp_path / "tree"
    names = [tree / "app.py", tree / RAW_NAME, tree / "b.py"]

    gss._warn_about_record_form_twins(str(tree), [str(name) for name in names])

    assert_no_ash_warning(capture)


def _tree(tmp_path):
    return build_tree(
        tmp_path / "tree",
        {
            "app.py": "print('app')\n",
            "lib/util.py": "def util():\n    return 1\n",
            "README.md": "# readme\n",
        },
    )


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="the filesystem must hold a file name that is not UTF-8",
)
def test_control_a_name_that_is_not_utf8_alone_is_scanned_without_a_report(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    write_in(tree / os.fsdecode(b"a" + bytes([0xE9]) + b".py"), f"X = '{CANARY}'\n")
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()

    scanned = relative_names(
        tree, scan_set(source=str(tree), output=str(tmp_path / "out"))
    )

    assert scanned == sorted([*SOURCE_NAMES, RAW_NAME])
    assert_no_ash_warning(capture)


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="the filesystem must hold a file name that is not UTF-8",
)
def test_two_files_with_one_record_form_are_both_scanned_and_reported(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path)
    write_in(tree / os.fsdecode(b"a" + bytes([0xE9]) + b".py"), f"X = '{CANARY}'\n")
    write_in(tree / TWIN_NAME, f"Y = '{CANARY}'\n")
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()

    scanned = relative_names(
        tree, scan_set(source=str(tree), output=str(tmp_path / "out"))
    )

    assert scanned == sorted([*SOURCE_NAMES, RAW_NAME, TWIN_NAME])
    assert_ash_warning_naming(
        capture,
        "files in the scan set have one record form",
        "2 files",
        str(shown_on_one_line(TWIN_NAME)),
    )
    assert_not_echoed(ash_messages(capture))
