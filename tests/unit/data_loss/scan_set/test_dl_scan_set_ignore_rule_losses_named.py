"""Ignore-file rules that cannot be applied, and the files left out because of it.

A negation that cannot be compiled is skipped, and a skipped negation brings back
nothing: the files an earlier rule excluded stay excluded. An ignore file refused
for a second hard link is not read, so its negations bring nothing back either. The
rules stay as they are (a rule that cannot be applied is not applied; the refusal
of a file with a second hard link is kept); each time, the files left out are
named, never the rule's text and never a refused file's content. A directory the
walk never entered, because another rule prunes it, is named with the number of
files in it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils.get_scan_set import scan_set
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, oversized_text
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
    refusing_glob,
    relative_names,
    write_in,
)

pytestmark = pytest.mark.unit


def _scan(monkeypatch, tmp_path, tree, **kwargs):
    no_process(monkeypatch, tmp_path)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    return relative_names(tree, scan_set(source=str(tree), output=str(out), **kwargs))


def _link_or_skip(source: Path, target: Path) -> None:
    """Hard-link *target* to *source*, or skip the test where the file system under
    tmp_path makes no hard link."""
    try:
        os.link(source, target)
    except OSError as error:
        pytest.skip(f"the file system under tmp_path makes no hard link: {error}")


def _follow_ups(capture):
    """The warnings that name files a skipped negation or ignore file may have
    brought back."""
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if "brings back" in record.getMessage()
    ]


def _negation_tree(tmp_path: Path) -> Path:
    return build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "*.log\n!keep-?.log\n",
            "a.log": "a\n",
            "keep-1.log": "kept\n",
            "app.py": "print('app')\n",
            "lib/util.py": "def util():\n    return 1\n",
        },
    )


def test_control_a_negation_that_compiles_brings_its_file_back(
    tmp_path, monkeypatch, capture
):
    tree = _negation_tree(tmp_path)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "keep-1.log", "lib/util.py"]
    assert_no_ash_warning(capture)


def test_a_negation_that_cannot_be_compiled_names_the_files_it_leaves_out(
    tmp_path, monkeypatch, capture
):
    tree = _negation_tree(tmp_path)
    refusing_glob(monkeypatch, "keep-?")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "lib/util.py"]
    assert_ash_warning_naming(capture, "Skipped ignore rule")
    record = assert_ash_warning_naming(
        capture, "brings back none of", "keep-1.log", "${SOURCE_DIR}/.gitignore"
    )
    assert_not_echoed([record.getMessage()], value="keep-?")


def _hard_link_tree(tmp_path: Path) -> Path:
    return build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "*.log\n",
            "a.log": "a\n",
            "app.py": "print('app')\n",
            "sub/.gitignore": f"# {CANARY}\n!keep.log\n",
            "sub/keep.log": "kept\n",
            "sub/other.py": "x = 1\n",
        },
    )


def test_control_a_nested_negation_brings_its_file_back(tmp_path, monkeypatch, capture):
    tree = _hard_link_tree(tmp_path)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [
        ".gitignore",
        "app.py",
        "sub/.gitignore",
        "sub/keep.log",
        "sub/other.py",
    ]
    assert_no_ash_warning(capture)


def test_an_ignore_file_with_a_second_hard_link_names_the_files_it_leaves_out(
    tmp_path, monkeypatch, capture
):
    tree = _hard_link_tree(tmp_path)
    (tree / "docs").mkdir()
    _link_or_skip(tree / "sub" / ".gitignore", tree / "docs" / "ignore-copy.txt")

    scanned = _scan(monkeypatch, tmp_path, tree, write_lists=True)

    assert scanned == [
        ".gitignore",
        "app.py",
        "docs/ignore-copy.txt",
        "sub/.gitignore",
        "sub/other.py",
    ]
    assert_ash_warning_naming(
        capture, "Skipped ignore file 'sub/.gitignore'", "more than one hard link"
    )
    assert_ash_warning_naming(
        capture, "no negation in it brings back", "sub/keep.log", "sub/.gitignore"
    )
    assert_not_echoed(ash_messages(capture))
    report = (tmp_path / "out" / "ash-ignore-report.txt").read_text(encoding="utf-8")
    assert (
        "######### SKIPPED: ${SOURCE_DIR}/sub/.gitignore: it has more than one hard link"
        in report
    )
    assert CANARY not in report


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows name cannot hold a colon"
)
def test_a_hard_linked_ignore_file_in_a_directory_named_with_a_colon_and_space(
    tmp_path, monkeypatch, capture
):
    directory = "notes: v2"
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "*.log\n",
            "a.log": "a\n",
            "app.py": "print('app')\n",
            f"{directory}/.gitignore": "!keep.log\n",
            f"{directory}/keep.log": "kept\n",
            f"{directory}/other.py": "x = 1\n",
        },
    )
    (tree / "docs").mkdir()
    _link_or_skip(tree / directory / ".gitignore", tree / "docs" / "ignore-copy.txt")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [
        ".gitignore",
        "app.py",
        "docs/ignore-copy.txt",
        f"{directory}/.gitignore",
        f"{directory}/other.py",
    ]
    record = assert_ash_warning_naming(
        capture,
        "no negation in it brings back",
        f"{directory}/.gitignore",
        f"{directory}/keep.log",
    )
    assert "a.log" not in record.getMessage()


def test_a_directory_pruned_below_an_ignore_file_with_a_second_hard_link_is_named(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "build/\n",
            "a/.gitignore": f"# {CANARY}\n!build/\n",
            "a/app.py": "print('app')\n",
            "a/build/gen.py": "GEN = 1\n",
            "a/build/more.py": "MORE = 2\n",
        },
    )
    (tree / "docs").mkdir()
    _link_or_skip(tree / "a" / ".gitignore", tree / "docs" / "ignore-copy.txt")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [
        ".gitignore",
        "a/.gitignore",
        "a/app.py",
        "docs/ignore-copy.txt",
    ]
    follow_ups = [
        record.getMessage()
        for record in ash_warnings(capture)
        if "no negation in it brings back" in record.getMessage()
    ]
    assert len(follow_ups) == 1, ash_messages(capture)
    assert "a/.gitignore" in follow_ups[0]
    assert "a/build/ (2 files)" in follow_ups[0]
    assert_not_echoed(ash_messages(capture))


def test_a_directory_pruned_below_a_negation_that_cannot_be_compiled_is_named(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "out*/\n",
            "a/.gitignore": "!out-?/\n",
            "a/app.py": "print('app')\n",
            "a/out-1/gen.py": "GEN = 1\n",
            "a/out-1/more.py": "MORE = 2\n",
        },
    )
    refusing_glob(monkeypatch, "out-?")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "a/.gitignore", "a/app.py"]
    assert_ash_warning_naming(capture, "Skipped ignore rule")
    record = assert_ash_warning_naming(
        capture,
        "brings back none of",
        "${SOURCE_DIR}/a/.gitignore",
        "a/out-1/ (2 files)",
    )
    assert_not_echoed([record.getMessage()], value="out-?")


def _plain_tree(tmp_path: Path) -> Path:
    return build_tree(
        tmp_path / "tree",
        {
            "a.log": "a\n",
            "build/x.py": "x = 1\n",
            "app.py": "print('app')\n",
            "lib/util.py": "def util():\n    return 1\n",
        },
    )


def test_pin_empty_and_comment_rules_are_dropped_quietly(
    tmp_path, monkeypatch, capture
):
    tree = _plain_tree(tmp_path)
    write_in(tree / ".gitignore", "*.log\n\n# a comment\nbuild/\n")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "lib/util.py"]
    assert_no_ash_warning(capture)


def test_pin_a_very_long_rule_costs_only_itself(tmp_path, monkeypatch, capture):
    # Nothing between the ignore file and the glob caps a rule's length, so a literal
    # of 1 MiB and one character compiles, matches no file and leaves the rules around
    # it as they were: the scan says nothing. A loop over whatever warnings there
    # were, each required to be a skipped rule, passed when the rule was skipped as
    # well, so it could not tell the two apart.
    rule = oversized_text(1 << 20)
    tree = _plain_tree(tmp_path)
    write_in(tree / ".gitignore", f"*.log\n{rule}\nbuild/\n")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "lib/util.py"]
    # The count and the heads, not the records: a skipped rule's line holds the rule.
    warnings = ash_warnings(capture)
    assert not warnings, [warning.getMessage()[:80] for warning in warnings]
    assert_not_echoed(ash_messages(capture), value=rule[:64])


def test_pin_a_positive_rule_that_cannot_be_compiled_costs_only_itself(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "BAD-?.txt\n*.log\n",
            "BAD-1.txt": "x\n",
            "a.log": "a\n",
            "app.py": "print('app')\n",
        },
    )
    refusing_glob(monkeypatch, "BAD-?")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "BAD-1.txt", "app.py"]
    assert_ash_warning_naming(capture, "Skipped ignore rule")
    # A skipped positive rule leaves nothing out, so nothing is said about files it
    # may have brought back.
    assert _follow_ups(capture) == [], _follow_ups(capture)
    # Control: a skipped negation does leave files out, and the same view names them.
    refusing_glob(monkeypatch, "keep-?")
    _scan(monkeypatch, tmp_path, _negation_tree(tmp_path / "control"))
    assert _follow_ups(capture), "no follow-up was seen for a skipped negation"


@pytest.mark.skipif(
    sys.platform != "linux", reason="the filesystem must hold a name that is not UTF-8"
)
def test_pin_an_ignore_line_that_is_not_utf8_matches_the_file_of_the_same_bytes(
    tmp_path, monkeypatch, capture
):
    tree = _plain_tree(tmp_path)
    odd = b"caf" + bytes([0xE9]) + b".py"
    (tree / ".gitignore").write_bytes(odd + b"\n*.log\n")
    (tree / os.fsdecode(odd)).write_text("x = 1\n", encoding="utf-8")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "build/x.py", "lib/util.py"]
    assert_no_ash_warning(capture)
