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


def _scan(monkeypatch, tmp_path, tree):
    no_process(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    return relative_names(
        tree, scan_set(source=str(tree), output=str(tmp_path / "out"))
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


def test_the_walk_reaches_the_directory_the_nested_negation_re_includes(tmp_path):
    tree = build_tree(tmp_path / "tree", FILES)

    _ignore_files, all_files = gss._collect_ignorefiles_and_all_files(
        str(tree), [], pruned_counts={}
    )

    names = relative_names(tree, all_files)
    assert "src/build/gen.py" in names
    assert "build/out.txt" not in names


def test_a_nested_negation_that_cannot_be_compiled_stops_no_pruning(
    tmp_path, monkeypatch
):
    tree = build_tree(
        tmp_path / "tree",
        {
            ".gitignore": "build/\n",
            "a/.gitignore": "!bad-?\n",
            "a/app.py": "print('app')\n",
            "a/build/.gitignore": "*.tmp\n",
            "a/build/gen.py": "GEN = 1\n",
        },
    )
    refusing_glob(monkeypatch, "bad-?")
    real_open = gss.open_in_scanned_tree

    def unreadable_inside_build(path, root):
        if Path(path).as_posix().endswith("a/build/.gitignore"):
            raise PermissionError("not readable")
        return real_open(path, root)

    monkeypatch.setattr(gss, "open_in_scanned_tree", unreadable_inside_build)

    scanned = _scan(monkeypatch, tmp_path, tree)

    assert "a/app.py" in scanned
    assert "a/build/gen.py" not in scanned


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
    tmp_path,
):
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
