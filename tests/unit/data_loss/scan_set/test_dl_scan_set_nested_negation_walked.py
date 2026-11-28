"""A nested negation re-includes a directory the root ``.gitignore`` excludes.

git gives an ignore file precedence over its parent's for the paths below it, so
``src/.gitignore`` holding ``!build/`` keeps ``src/build`` although the root's
``build/`` excludes every other ``build``. The walk's pruning pre-pass compiled the
root rules alone and never walked ``src/build``; the full spec keeps it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    refusing_glob,
    relative_names,
)

pytestmark = pytest.mark.unit

FILES = {
    ".gitignore": "build/\n",
    "build/out.txt": "out\n",
    "src/.gitignore": "!build/\n",
    "src/build/gen.py": "GEN = 1\n",
    "src/main.py": "print('main')\n",
    "app.py": "print('app')\n",
}


def _scan(monkeypatch, tmp_path, tree, ignorefile=None):
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    return relative_names(
        tree,
        scan_set(source=str(tree), output=str(tmp_path / "out"), ignorefile=ignorefile),
    )


def test_control_without_the_nested_negation_both_build_directories_are_excluded(
    tmp_path, monkeypatch, capture
):
    files = {name: text for name, text in FILES.items() if name != "src/.gitignore"}
    tree = build_tree(tmp_path / "tree", files)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert scanned == [".gitignore", "app.py", "src/main.py"]
    assert_no_ash_warning(capture)


def test_the_scan_set_keeps_the_directory_the_nested_negation_re_includes(
    tmp_path, monkeypatch
):
    tree = build_tree(tmp_path / "tree", FILES)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "src/build/gen.py" in scanned
    assert "build/out.txt" not in scanned
    assert scanned == [
        ".gitignore",
        "app.py",
        "src/.gitignore",
        "src/build/gen.py",
        "src/main.py",
    ]


def test_the_walk_reaches_the_directory_the_nested_negation_re_includes(
    tmp_path, monkeypatch
):
    no_process(monkeypatch, tmp_path)
    tree = build_tree(tmp_path / "tree", FILES)

    _ignore_files, all_files = gss._collect_ignorefiles_and_all_files(
        str(tree), [], pruned_counts={}
    )

    names = relative_names(tree, all_files)
    assert "src/build/gen.py" in names
    assert "build/out.txt" not in names


# A root rule that excludes build/, and a negation below the root that cannot be
# compiled. The pre-pass leaves the negation out, so it still prunes a/build, whose
# ignore file the cases below record and make unreadable (or missing).
NESTED_FILES = {
    ".gitignore": "build/\n",
    "a/.gitignore": "!bad-?\n",
    "a/app.py": "print('app')\n",
    "a/build/.gitignore": "*.tmp\n",
    "a/build/gen.py": "GEN = 1\n",
}


def _a_build_was_not_walked(opened):
    """Nothing opened a/build/.gitignore, so the walk never entered a/build."""
    assert opened == [], (
        f"a/build was walked: {opened} opened; a negation that cannot be compiled "
        "must not stop the pre-pass from pruning a/build"
    )


def test_a_nested_negation_that_cannot_be_compiled_stops_no_pruning(
    tmp_path, monkeypatch
):
    tree = build_tree(tmp_path / "tree", NESTED_FILES)
    refusing_glob(monkeypatch, "bad-?")
    real_open = gss.open_in_scanned_tree
    opened: list[str] = []

    def unreadable_inside_build(path, root):
        if Path(path).as_posix().endswith("a/build/.gitignore"):
            opened.append(Path(path).as_posix())
            raise PermissionError("not readable")
        return real_open(path, root)

    monkeypatch.setattr(gss, "open_in_scanned_tree", unreadable_inside_build)

    # Walked, a/build/.gitignore is opened by the pre-pass (which passes over the
    # error) and by the full-spec reader (which lets this one out). Either way it is
    # recorded, so the check below does not rest on the error escaping.
    try:
        scanned = _scan(monkeypatch, tmp_path, tree)
    except PermissionError:
        scanned = None

    _a_build_was_not_walked(opened)
    assert scanned is not None
    assert "a/app.py" in scanned
    assert "a/build/gen.py" not in scanned


def test_the_no_pruning_check_names_a_build_directory_the_walk_enters(
    tmp_path, monkeypatch
):
    """Control for the test above: a negation that does compile, handed to the
    pre-pass for a/, makes the walk enter a/build. Both readers pass over a missing
    ignore file, so the scan still ends and the root rule still drops
    a/build/gen.py; the check is what names the directory."""
    tree = build_tree(tmp_path / "tree", NESTED_FILES)
    refusing_glob(monkeypatch, "bad-?")
    opened: list[str] = []
    real_open = gss.open_in_scanned_tree

    def missing_inside_build(path, root):
        if Path(path).as_posix().endswith("a/build/.gitignore"):
            opened.append(Path(path).as_posix())
            raise FileNotFoundError("gone")
        return real_open(path, root)

    monkeypatch.setattr(gss, "open_in_scanned_tree", missing_inside_build)
    forced_root = build_tree(tmp_path / "forced", {".gitignore": "!build/\n"})
    forced = gss._negation_rules_in(forced_root / ".gitignore", forced_root)
    real_rules = gss._negation_rules_in

    def with_a_negation_that_compiles(ignore_file, scan_root):
        rules = real_rules(ignore_file, scan_root)
        if Path(ignore_file).parent.name == "a":
            return [*rules, *forced]
        return rules

    monkeypatch.setattr(gss, "_negation_rules_in", with_a_negation_that_compiles)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "a/app.py" in scanned
    assert "a/build/gen.py" not in scanned
    with pytest.raises(AssertionError, match="a/build/.gitignore"):
        _a_build_was_not_walked(opened)


# The root rules exclude build/, and a negation in a file the root reads cannot be
# compiled (the token is held by that rule alone). build/.gitignore is made
# unreadable by the cases that scan, so it fails them if the walk collects it.
ROOT_FILES = {
    ".gitignore": "build/\n",
    "app.py": "print('app')\n",
    "build/.gitignore": "*.tmp\n",
    "build/gen.py": "GEN = 1\n",
}
NEGATION_THAT_CANNOT_BE_COMPILED = "!bad-?\n"


def _make_unreadable(monkeypatch, ending: str) -> None:
    """Reading the ignore file whose path ends with *ending* raises PermissionError."""
    real_open = gss.open_in_scanned_tree

    def unreadable(path, root):
        if Path(path).as_posix().endswith(ending):
            raise PermissionError("not readable")
        return real_open(path, root)

    monkeypatch.setattr(gss, "open_in_scanned_tree", unreadable)


def test_control_a_root_negation_that_compiles_leaves_the_directory_pruned(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(tmp_path / "tree", {**ROOT_FILES, ".ignore": "!keep.txt\n"})
    _make_unreadable(monkeypatch, "build/.gitignore")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "app.py" in scanned
    assert "build/gen.py" not in scanned
    assert_no_ash_warning(capture)


def test_a_root_negation_that_cannot_be_compiled_leaves_the_walk_pruning(
    tmp_path, monkeypatch
):
    tree = build_tree(
        tmp_path / "tree", {**ROOT_FILES, ".ignore": NEGATION_THAT_CANNOT_BE_COMPILED}
    )
    refusing_glob(monkeypatch, "bad-?")
    no_process(monkeypatch, tmp_path)
    pruned: dict[str, int] = {}

    ignore_files, all_files = gss._collect_ignorefiles_and_all_files(
        str(tree), [], pruned_counts=pruned
    )

    assert "app.py" in relative_names(tree, all_files)
    assert "build/gen.py" not in relative_names(tree, all_files)
    assert "build/.gitignore" not in relative_names(tree, ignore_files)
    assert pruned


def test_a_root_negation_that_cannot_be_compiled_stops_no_pruning(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree", {**ROOT_FILES, ".ignore": NEGATION_THAT_CANNOT_BE_COMPILED}
    )
    refusing_glob(monkeypatch, "bad-?")
    _make_unreadable(monkeypatch, "build/.gitignore")

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "app.py" in scanned
    assert "build/gen.py" not in scanned
    assert_ash_warning_naming(capture, "Skipped ignore rule")


def test_a_negation_in_a_named_ignore_file_that_cannot_be_compiled_stops_no_pruning(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {**ROOT_FILES, "named-rules.txt": NEGATION_THAT_CANNOT_BE_COMPILED},
    )
    refusing_glob(monkeypatch, "bad-?")
    _make_unreadable(monkeypatch, "build/.gitignore")

    scanned = _scan(monkeypatch, tmp_path, tree, ignorefile=["named-rules.txt"])

    assert "app.py" in scanned
    assert "build/gen.py" not in scanned
    assert_ash_warning_naming(capture, "Skipped ignore rule")


def test_a_re_included_directory_with_a_plain_name_is_walked_without_a_warning(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(tmp_path / "tree", FILES)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "src/build/gen.py" in scanned
    assert_no_ash_warning(capture)


_NO_WILDCARD_NAMES_ON_WINDOWS = pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows name cannot hold a wildcard character"
)


@pytest.mark.parametrize(
    ("name", "rule", "other"),
    [
        pytest.param(
            "x?", "x[?]", "q?", marks=_NO_WILDCARD_NAMES_ON_WINDOWS, id="question-mark"
        ),
        pytest.param(
            "x*", "x[*]", "q*", marks=_NO_WILDCARD_NAMES_ON_WINDOWS, id="star"
        ),
        pytest.param("x[y]", "x[[]y]", "q[z]", id="bracket"),
    ],
)
def test_a_re_included_directory_named_with_a_wildcard_stays_out_and_is_named(
    tmp_path, monkeypatch, capture, name, rule, other
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": f"{rule}/\n",
            "a/.gitignore": f"!{rule}/\n",
            f"a/{name}/.gitignore": "*.py\n",
            f"a/{name}/own.py": "OWN = 1\n",
            "a/xy/z.py": "Z = 1\n",
            f"a/{other}/keep.py": "KEEP = 1\n",
        },
    )

    scanned = _scan(monkeypatch, tmp_path, tree)

    # The directory no rule excludes, with a wildcard in its name too, is scanned.
    assert scanned == [".gitignore", "a/.gitignore", f"a/{other}/keep.py", "a/xy/z.py"]
    assert_ash_warning_naming(capture, "re-includes it", f"a/{name}")


def _assembly_tree(tmp_path: Path, extra: dict[str, str]) -> Path:
    files = {
        ".gitignore": "cdk.out/\nbuild/\n",
        "infra/.gitignore": "!cdk.out/\n",
        "infra/cdk.out/cdk.out": '{"version": "1"}\n',
        "infra/cdk.out/manifest.json": '{"version": "1"}\n',
        "infra/cdk.out/App.template.json": '{"Resources": {}}\n',
        "infra/app.py": "print('app')\n",
    }
    files.update(extra)
    return build_tree(tmp_path / "tree", files)


def test_a_cloud_assembly_a_nested_negation_re_includes_is_still_kept_as_one(
    tmp_path, monkeypatch
):
    tree = _assembly_tree(
        tmp_path, {"infra/cdk.out/build/Extra.template.json": '{"Resources": {}}\n'}
    )

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "infra/cdk.out/build/Extra.template.json" in scanned
    assert "infra/cdk.out/manifest.json" in scanned
    assert "infra/cdk.out/App.template.json" in scanned


def test_an_ignore_file_inside_a_re_included_cloud_assembly_is_not_applied(
    tmp_path, monkeypatch
):
    tree = _assembly_tree(tmp_path, {"infra/cdk.out/.gitignore": "*.json\n"})

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "infra/cdk.out/manifest.json" in scanned


def test_the_full_spec_alone_keeps_the_directory_the_nested_negation_re_includes(
    tmp_path, monkeypatch
):
    no_process(monkeypatch, tmp_path)
    tree = build_tree(tmp_path / "tree", FILES)
    everything = [str(tree / name) for name in FILES if os.path.exists(tree / name)]
    lines = gss.get_ash_ignorespec_lines(
        str(tree),
        _discovered_ignore_files=[
            str(tree / ".gitignore"),
            str(tree / "src" / ".gitignore"),
        ],
    )
    spec, _ids = gss.get_ash_ignorespec_with_attribution(lines, str(tree))

    kept = gss.get_files_not_matching_spec(str(tree), spec, _all_files=everything)

    names = relative_names(tree, kept)
    assert "src/build/gen.py" in names
    assert "build/out.txt" not in names
