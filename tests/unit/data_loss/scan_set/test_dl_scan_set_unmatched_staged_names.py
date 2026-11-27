"""A staged name that no walked file matches is named, not only counted.

``scan_set(restrict_to=...)`` keeps a walked file only when its source-relative name
equals a staged name exactly. A staged name that matches nothing (a file missing
from the working tree, a spelling that differs in case or in Unicode normalization,
a name cut short) leaves the run without that file; the run says which names.
"""

from __future__ import annotations

import sys
import unicodedata
from pathlib import PurePosixPath

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set
from automated_security_helper.utils.staged_files import validate_staged_entries
from automated_security_helper.utils.terminal_text import shown_on_one_line
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    dl_settings,
    example_dir,
    sibling_lists,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    assert_siblings_survive,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
)

pytestmark = pytest.mark.unit

STAGED = ["lib/util.py", "src/app.py", "src/main.py"]


def _tree(root):
    return build_tree(
        root,
        {
            "lib/util.py": "def util():\n    return 1\n",
            "src/app.py": f"APP = '{CANARY}'\n",
            "src/main.py": "print('main')\n",
            "README.md": "# readme\n",
        },
    )


def _scan(monkeypatch, tmp_path, tree, staged):
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir(exist_ok=True)
    return relative_names(
        tree,
        scan_set(source=str(tree), output=str(tmp_path / "out"), restrict_to=staged),
    )


def _named(capture, entry):
    assert_ash_warning_naming(
        capture,
        "not in the scan set",
        "--staged",
        str(shown_on_one_line(entry)),
    )
    assert_not_echoed(ash_messages(capture))


def test_control_every_staged_name_is_found(tmp_path, monkeypatch, capture):
    tree = _tree(tmp_path / "tree")

    scanned = _scan(monkeypatch, tmp_path, tree, STAGED)

    assert scanned == STAGED
    assert_no_ash_warning(capture)


def test_pin_a_staged_path_object_is_taken_as_its_text(tmp_path, monkeypatch, capture):
    tree = _tree(tmp_path / "tree")
    staged = [STAGED[0], PurePosixPath("src/app.py"), STAGED[2]]

    scanned = _scan(monkeypatch, tmp_path, tree, staged)

    assert scanned == STAGED
    assert_no_ash_warning(capture)


def test_a_staged_file_missing_from_the_working_tree_is_named(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path / "tree")
    (tree / "src" / "app.py").unlink()

    scanned = _scan(monkeypatch, tmp_path, tree, STAGED)

    assert_siblings_survive(STAGED, scanned, bad_index=1)
    _named(capture, "src/app.py")


def test_pin_nothing_staged_scans_nothing_quietly(tmp_path, monkeypatch, capture):
    tree = _tree(tmp_path / "tree")

    scanned = _scan(monkeypatch, tmp_path, tree, [])

    assert scanned == []
    assert_no_ash_warning(capture)


def test_a_staged_name_that_differs_in_case_is_named(tmp_path, monkeypatch, capture):
    tree = _tree(tmp_path / "tree")
    staged = [STAGED[0], "src/App.py", STAGED[2]]

    scanned = _scan(monkeypatch, tmp_path, tree, staged)

    assert_siblings_survive(staged, scanned, bad_index=1)
    _named(capture, "src/App.py")


def test_a_staged_name_in_another_unicode_form_is_named(tmp_path, monkeypatch, capture):
    tree = build_tree(
        tmp_path / "tree",
        {
            "lib/util.py": "def util():\n    return 1\n",
            unicodedata.normalize("NFD", "src/caf" + chr(0xE9) + ".py"): "x = 1\n",
            "src/main.py": "print('main')\n",
        },
    )
    composed = unicodedata.normalize("NFC", "src/caf" + chr(0xE9) + ".py")
    staged = [STAGED[0], composed, STAGED[2]]

    scanned = _scan(monkeypatch, tmp_path, tree, staged)

    # The whole scan set, not a view with the odd name filtered out: the file on disk
    # is spelled in the other form, so it is not the staged one and is not scanned,
    # and the two staged files that are found are all there is.
    assert scanned == ["lib/util.py", "src/main.py"]
    _named(capture, composed)


@pytest.mark.parametrize(
    "bad", ["/etc/hosts", "../x.py", ""], ids=["abs", "up", "empty"]
)
def test_pin_an_entry_that_is_not_source_relative_is_refused_by_name(bad):
    with pytest.raises(ValueError) as excinfo:
        validate_staged_entries(["src/main.py", bad, "lib/util.py"])

    assert_refusal(excinfo, ValueError, f"; {bad!r} is absolute")


def test_the_first_names_are_spelled_out_and_the_rest_counted(
    tmp_path, monkeypatch, capture
):
    tree = _tree(tmp_path / "tree")
    cap = getattr(gss, "_NAMED_IN_A_WARNING", 10)
    missing = [f"src/missing{index:02d}.py" for index in range(cap + 1)]
    staged = [STAGED[0], *missing, STAGED[2]]

    scanned = _scan(monkeypatch, tmp_path, tree, staged)

    assert scanned == [STAGED[0], STAGED[2]]
    record = assert_ash_warning_naming(
        capture, "not in the scan set", f"{cap + 1} staged files", *missing[:cap]
    )
    assert missing[cap] not in record.getMessage()
    assert "and 1 more" in record.getMessage()


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="the filesystem must hold a file name that is not UTF-8",
)
def test_pin_a_staged_name_that_is_not_utf8_matches_the_same_bytes(
    tmp_path, monkeypatch, capture
):
    import os

    odd = os.fsdecode(b"src/caf" + bytes([0xE9]) + b".py")
    tree = build_tree(
        tmp_path / "tree",
        {"lib/util.py": "x = 1\n", odd: "y = 2\n", "src/main.py": "z = 3\n"},
    )

    scanned = _scan(monkeypatch, tmp_path, tree, ["lib/util.py", odd, "src/main.py"])

    assert scanned == sorted(["lib/util.py", odd, "src/main.py"])
    assert_no_ash_warning(capture)


def test_a_staged_name_cut_inside_a_name_is_named(tmp_path, monkeypatch, capture):
    tree = _tree(tmp_path / "tree")
    cut = cut_inside("src/main.py", "main")
    staged = [STAGED[0], STAGED[1], cut]

    scanned = _scan(monkeypatch, tmp_path, tree, staged)

    assert_siblings_survive(staged, scanned, bad_index=2)
    _named(capture, cut)


@dl_settings(uses_tmp_path=True)
@given(
    names=sibling_lists(st.from_regex(r"[a-z]{1,8}[.]py", fullmatch=True)),
    where=st.integers(min_value=0, max_value=10),
)
def test_every_other_staged_file_is_scanned_wherever_the_bad_name_sits(
    tmp_path, monkeypatch, capture, names, where
):
    capture.clear()
    example = example_dir(tmp_path)
    build_tree(example / "tree", {f"src/{name}": "x = 1\n" for name in names})
    position = where % len(names)
    staged = [f"src/{name}" for name in names]
    staged[position] = staged[position].upper().replace("SRC/", "src/")
    no_process(monkeypatch, example)
    (example / "out").mkdir()

    scanned = relative_names(
        example / "tree",
        scan_set(
            source=str(example / "tree"),
            output=str(example / "out"),
            restrict_to=staged,
        ),
    )

    expected = [entry for index, entry in enumerate(staged) if index != position]
    assert scanned == sorted(expected)
    assert len(ash_warnings(capture)) == 1
    _named(capture, staged[position])
