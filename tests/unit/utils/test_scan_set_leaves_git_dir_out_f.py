# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A name with a ``.git`` component below the scan root is never in the scan set.

``ASH_INCLUSIONS`` leaves ``.git`` out and then forces ``*.template.json`` back in,
so that the CloudFormation templates a CDK app writes into an ignored ``cdk.out``
still reach the scanners that read them. The forced pass used to override the
``.git`` rule as well: a branch named like a template
(``.git/refs/heads/x.template.json``), its reflog under ``.git/logs``, a note
(``.git/notes.template.json``) and the same names in a repository nested in the tree
were in the scan set, and so in what every scanner that reads it is handed.

These pin the scan set itself and each helper that restates it from names (the test
for what ASH leaves out on its own, and the counts of what an ignore file pruned),
with the controls that keep the forced inclusion where it belongs: a template
outside ``.git`` is still forced in, an ignored ``cdk.out`` included.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict
from unittest.mock import patch

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set

pytestmark = pytest.mark.unit


def _build(root: Path, files: Dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _names(root: Path, files) -> set[str]:
    return {Path(f).relative_to(root).as_posix() for f in files}


def _below_git(names) -> list[str]:
    """The names with a ``.git`` component: none of them may be in a scan set."""
    return sorted(name for name in names if ".git" in name.split("/"))


def _record(root: Path, **kwargs) -> dict:
    exclusions: dict = {}
    scan_set(source=str(root), exclusions=exclusions, **kwargs)
    return exclusions


#: What a repository keeps under ``.git`` that is named like a template: a branch,
#: its reflog and a note, in the top-level repository and in one nested in the tree.
GIT_STATE = {
    ".git/HEAD": "ref: refs/heads/main\n",
    ".git/refs/heads/main": "0\n",
    ".git/refs/heads/x.template.json": "0\n",
    ".git/logs/refs/heads/x.template.json": "0\n",
    ".git/notes.template.json": "{}\n",
    "vendor/lib/.git/HEAD": "ref: refs/heads/main\n",
    "vendor/lib/.git/refs/heads/y.template.json": "0\n",
    "vendor/lib/.git/notes.template.json": "{}\n",
}

#: What the same tree holds outside ``.git``, templates included.
THE_REST = {
    "app.py": "x = 1\n",
    "stack.template.json": "{}\n",
    "cdk/out/Stack.template.json": "{}\n",
    "vendor/lib/lib.py": "y = 2\n",
    "vendor/lib/lib.template.json": "{}\n",
}


class TestNothingBelowAGitDirectoryIsInTheScanSet:
    @pytest.mark.parametrize("honor_ignore_files", [True, False])
    def test_git_state_named_like_a_template_is_left_out(
        self, tmp_path, honor_ignore_files
    ):
        root = _build(tmp_path / "src", {**THE_REST, **GIT_STATE})
        found = _names(
            root, scan_set(source=str(root), honor_ignore_files=honor_ignore_files)
        )
        assert _below_git(found) == []
        assert found == set(THE_REST)

    @pytest.mark.parametrize("honor_ignore_files", [True, False])
    def test_an_ignore_file_that_names_git_changes_nothing(
        self, tmp_path, honor_ignore_files
    ):
        """With ``.git/`` in the ignore file the walk never enters it; with the
        switch off it does, and the forced pass must still leave it out."""
        tree = {**THE_REST, **GIT_STATE, ".gitignore": ".git/\n"}
        root = _build(tmp_path / "src", tree)
        found = _names(
            root, scan_set(source=str(root), honor_ignore_files=honor_ignore_files)
        )
        assert found == {*THE_REST, ".gitignore"}, sorted(found)

    def test_a_scan_root_called_git_is_not_below_itself(self, tmp_path):
        """The guard is for a ``.git`` below the scan root, as the rule ``.git`` is."""
        root = _build(
            tmp_path / ".git",
            {
                "a.template.json": "{}\n",
                "refs/b.template.json": "{}\n",
                ".git/c.template.json": "{}\n",
            },
        )
        found = _names(root, scan_set(source=str(root)))
        assert found == {"a.template.json", "refs/b.template.json"}, sorted(found)


class TestTemplatesOutsideGitKeepTheirForcedInclusion:
    """The forced inclusion is for CDK output, and is what it was outside ``.git``.

    One tree holds both directions, so neither can be traded for the other: a fix
    that dropped every template, or every one under an ignored directory, would pass
    the tests above and fail these.
    """

    TREE = {
        ".gitignore": "cdk.out/\n",
        "app.py": "x = 1\n",
        "stack.template.json": "{}\n",
        # An assembly the root ignore file excludes, walked for its templates.
        "cdk.out/Stack.template.json": "{}\n",
        "cdk.out/manifest.json": "{}\n",
        "cdk.out/.git/Stray.template.json": "{}\n",
        # A directory a nested ignore file excludes.
        "cdk/.gitignore": "out/\n",
        "cdk/out/Nested.template.json": "{}\n",
        "cdk/out/manifest.json": "{}\n",
        "cdk/out/.git/Stray.template.json": "{}\n",
    }
    FORCED = {
        "stack.template.json",
        "cdk.out/Stack.template.json",
        "cdk/out/Nested.template.json",
    }
    LOOK_ALIKES = {
        ".gitx/a.template.json": "{}\n",
        "x.git/b.template.json": "{}\n",
        ".github/workflows/c.template.json": "{}\n",
        ".git-crypt/d.template.json": "{}\n",
        "git/e.template.json": "{}\n",
        "upper/.GIT/f.template.json": "{}\n",
    }

    def test_an_ignored_directory_still_gives_its_templates_back(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        found = _names(root, scan_set(source=str(root)))
        assert self.FORCED <= found, sorted(found)

    def test_the_rest_of_an_ignored_directory_stays_excluded(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        found = _names(root, scan_set(source=str(root)))
        ignored = {"cdk.out/manifest.json", "cdk/out/manifest.json"}
        assert ignored.isdisjoint(found), sorted(found)

    def test_a_git_directory_inside_an_ignored_one_is_still_left_out(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        found = _names(root, scan_set(source=str(root)))
        assert _below_git(found) == []

    def test_with_the_ignore_files_off_only_git_is_left_out(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        found = _names(root, scan_set(source=str(root), honor_ignore_files=False))
        assert found == set(self.TREE).difference(_below_git(self.TREE))

    def test_an_asset_directory_keeps_its_template_and_not_the_git_below_it(
        self, tmp_path
    ):
        root = _build(
            tmp_path / "src",
            {
                "cdk.out/asset.1/handler.py": "h = 1\n",
                "cdk.out/asset.1/Nested.template.json": "{}\n",
                "cdk.out/asset.1/.git/Stray.template.json": "{}\n",
            },
        )
        found = _names(root, scan_set(source=str(root)))
        assert found == {"cdk.out/asset.1/Nested.template.json"}, sorted(found)

    def test_only_a_component_named_exactly_git_counts(self, tmp_path):
        """``.GIT`` is an ordinary name on a case-sensitive tree, and the forced
        pass keeps its template on every platform."""
        root = _build(tmp_path / "src", self.LOOK_ALIKES)
        found = _names(root, scan_set(source=str(root)))
        assert found == set(self.LOOK_ALIKES), sorted(found)


class TestTheNameTestAgreesWithTheScanSet:
    """``_excluded_by_ash_itself`` is the scan set's answer, worked out from names.

    The totals and the counts of a pruned directory ask it instead of the parser, so
    it has to say what the scan set does for every shape of path below ``.git`` that
    a template can take. The scan here is the whole of ASH's own exclusions: with the
    ignore files off, nothing else leaves a file out of it.
    """

    PATHS = [
        "a.py",
        "a.template.json",
        ".git/HEAD",
        ".git/refs/heads/x.template.json",
        ".git/logs/refs/heads/x.template.json",
        ".git/notes.template.json",
        ".git/y.template.json/a",
        ".git/a.template.json/b.template.json",
        "sub/lib/.git/refs/heads/y.template.json",
        "worktree/.git",
        "worktree/w.template.json",
        ".gitx/a.template.json",
        "x.git/a.template.json",
        ".github/workflows/ci.template.json",
        "upper/.GIT/a.template.json",
        "cdk.out/Stack.template.json",
        "cdk.out/manifest.json",
        "cdk.out/asset.1/h.py",
        "cdk.out/asset.1/t.template.json",
        "cdk.out/asset.1/.git/u.template.json",
        "cdk.out/.git/v.template.json",
        "node_modules/aws-cdk/t.template.json",
        "dir.template.json/c.py",
        "dir.template.json/.git/d.template.json",
    ]

    def test_every_walked_name_is_in_the_scan_set_unless_ash_leaves_it_out(
        self, tmp_path
    ):
        root = _build(tmp_path / "src", dict.fromkeys(self.PATHS, "x\n"))
        found = _names(root, scan_set(source=str(root), honor_ignore_files=False))
        left_out = {
            path
            for path in self.PATHS
            if gss._excluded_by_ash_itself(
                str(root / path), tuple(path.split("/")), root.name
            )
        }
        expected = set(self.PATHS) - left_out
        assert found == expected, sorted(found ^ expected)
        # Neither side is empty, so the equality above says something.
        assert left_out
        assert found

    @pytest.mark.parametrize(
        ("parts", "left_out"),
        [
            ((".git",), True),
            (("sub", ".git"), True),
            ((".git", "x.template.json"), True),
            (("sub", ".git", "refs", "x.template.json"), True),
            ((".git", "y.template.json", "x.template.json"), True),
            (("cdk.out", "asset.1", ".git", "x.template.json"), True),
            (("x.template.json",), False),
            (("a", "x.template.json"), False),
            (("cdk.out", "asset.1", "x.template.json"), False),
            ((".GIT", "x.template.json"), False),
            ((".gitx", "x.template.json"), False),
            (("x.git", "x.template.json"), False),
            (("a", ".github", "x.template.json"), False),
        ],
    )
    def test_a_git_component_is_left_out_and_a_look_alike_is_not(self, parts, left_out):
        assert gss._excluded_by_ash_itself("ignored", parts) is left_out


class TestTheForcedPassDirectly:
    @pytest.mark.parametrize(
        ("relative", "forced"),
        [
            ("x.template.json", True),
            ("a/b/x.template.json", True),
            ("cdk.out/asset.1/x.template.json", True),
            (".git/x.template.json", False),
            ("a/.git/x.template.json", False),
            ("a/.git/b/c/x.template.json", False),
            ("a/.git/y.template.json/x.template.json", False),
            (".GIT/x.template.json", True),
            (".gitx/x.template.json", True),
            ("x.git/x.template.json", True),
            ("y.template.json/x.template.json", False),
            ("x.json", False),
        ],
    )
    def test_a_template_is_forced_in_unless_a_git_directory_is_above_it(
        self, tmp_path, relative, forced
    ):
        root = _build(tmp_path / "src", {relative: "{}\n"})
        parser = gss._forced_inclusion_spec(root)
        assert gss._forced_in(parser, str(root), root / relative, {}) == forced

    def test_a_scan_root_called_git_is_not_below_itself(self, tmp_path):
        root = _build(
            tmp_path / ".git",
            {
                "x.template.json": "{}\n",
                "refs/x.template.json": "{}\n",
                ".git/x.template.json": "{}\n",
            },
        )
        parser = gss._forced_inclusion_spec(root)
        assert gss._forced_in(parser, str(root), root / "x.template.json", {})
        assert gss._forced_in(parser, str(root), root / "refs/x.template.json", {})
        assert not gss._forced_in(parser, str(root), root / ".git/x.template.json", {})

    @pytest.mark.parametrize("reverse", [False, True])
    def test_one_memo_serves_a_scan_whatever_the_order_of_its_files(
        self, tmp_path, reverse
    ):
        """The memo of directory answers is shared by every file of a scan, so what
        it holds for the neighbors of a ``.git`` directory must not change theirs."""
        expected = {
            "a/x.template.json": True,
            "a/.git/x.template.json": False,
            "a/.git/b/x.template.json": False,
            "a/b/x.template.json": True,
        }
        root = _build(tmp_path / "src", dict.fromkeys(expected, "{}\n"))
        parser = gss._forced_inclusion_spec(root)
        memo: dict = {}
        order = list(reversed(expected)) if reverse else list(expected)
        answers = {
            name: gss._forced_in(parser, str(root), root / name, memo) for name in order
        }
        assert answers == expected


class TestWhatAPrunedDirectoryHeldIsCountedByTheSameRule:
    """A directory the root ``.gitignore`` prunes is counted, not walked for the set.

    The count is what turning the ignore files off adds back, so it has to leave out
    what the scan set leaves out whatever the ignore files say: everything below a
    ``.git`` directory, templates included.
    """

    TREE = {
        ".gitignore": "vendor/\n",
        "app.py": "x = 1\n",
        ".git/refs/heads/x.template.json": "0\n",
        "vendor/lib.py": "y = 2\n",
        "vendor/stack.template.json": "{}\n",
        "vendor/nested/ok.template.json": "{}\n",
        "vendor/.git/HEAD": "ref: refs/heads/main\n",
        "vendor/.git/refs/heads/x.template.json": "0\n",
        "vendor/nested/.git/notes.template.json": "{}\n",
        "vendor/cdk.out/asset.1/t.template.json": "{}\n",
        "vendor/cdk.out/asset.1/h.py": "h = 1\n",
        "vendor/cdk.out/asset.1/.git/u.template.json": "{}\n",
    }
    ADDED_BACK = {
        "vendor/lib.py",
        "vendor/stack.template.json",
        "vendor/nested/ok.template.json",
        "vendor/cdk.out/asset.1/t.template.json",
    }

    def test_the_ignore_files_add_back_the_names_outside_git(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        honored = _names(root, scan_set(source=str(root)))
        unhonored = _names(root, scan_set(source=str(root), honor_ignore_files=False))
        assert unhonored - honored == self.ADDED_BACK, sorted(unhonored - honored)
        assert _below_git(unhonored) == []

    def test_the_count_of_the_pruned_directory_is_the_same_number(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        count = gss._count_files_ash_would_scan(root / "vendor", str(root))
        assert count == len(self.ADDED_BACK)

    def test_the_record_counts_them_to_the_ignore_file(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        record = _record(root)
        assert record["by_ignore_file"] == {".gitignore": len(self.ADDED_BACK)}, record
        assert record["excluded_file_count"] == len(self.ADDED_BACK), record

    def test_a_pruned_git_directory_holds_nothing_to_count(self, tmp_path):
        """A root ignore file that names ``.git`` prunes it, and ASH would not have
        scanned any of it."""
        root = _build(
            tmp_path / "src",
            {
                ".git/HEAD": "ref: refs/heads/main\n",
                ".git/notes.template.json": "{}\n",
                ".git/refs/heads/x.template.json": "0\n",
            },
        )
        assert gss._count_files_ash_would_scan(root / ".git", str(root)) == 0

    def test_a_git_directory_inside_it_is_not_entered(self, tmp_path, monkeypatch):
        root = _build(
            tmp_path / "src",
            {
                "pruned/a.py": "a = 1\n",
                "pruned/.git/HEAD": "ref: refs/heads/main\n",
                "pruned/.git/refs/heads/x.template.json": "0\n",
                "pruned/sub/.git/y.template.json": "{}\n",
            },
        )
        listed = []
        real = gss._names_of_links_in

        def spy(directory):
            listed.append(Path(directory).relative_to(root).as_posix())
            return real(directory)

        monkeypatch.setattr(gss, "_names_of_links_in", spy)

        assert gss._count_files_ash_would_scan(root / "pruned", str(root)) == 1
        assert listed == ["pruned"], listed


class TestCountingTemplates:
    def test_a_git_directory_gives_nothing_back(self, tmp_path):
        root = _build(
            tmp_path / "src",
            {
                "build/.git/ok.template.json": "{}\n",
                "build/.git/refs/heads/x.template.json": "0\n",
                "build/.git/dir.template.json/inner.template.json": "{}\n",
            },
        )
        git_directory = root / "build" / ".git"
        assert gss._count_templates(str(git_directory), str(root)) == 0
        assert gss._count_templates(str(git_directory)) == 0

    def test_nor_does_a_directory_below_one(self, tmp_path):
        root = _build(
            tmp_path / "src",
            {"build/.git/refs/heads/x.template.json": "0\n"},
        )
        below = root / "build" / ".git" / "refs"
        assert gss._count_templates(str(below), str(root)) == 0
        assert gss._count_templates(str(below)) == 0

    def test_a_git_directory_inside_the_one_counted_is_not_counted(self, tmp_path):
        root = _build(
            tmp_path / "src",
            {
                "asset.1/t.template.json": "{}\n",
                "asset.1/deep/u.template.json": "{}\n",
                "asset.1/.git/v.template.json": "{}\n",
                "asset.1/deep/.git/refs/w.template.json": "{}\n",
            },
        )
        assert gss._count_templates(str(root / "asset.1"), str(root)) == 2
        assert gss._count_templates(str(root / "asset.1")) == 2

    def test_a_template_under_a_template_named_directory_is_still_not_counted(
        self, tmp_path
    ):
        """The other directory the forced inclusion does not reach into."""
        root = _build(
            tmp_path / "src",
            {
                "asset.1/ok.template.json": "{}\n",
                "asset.1/dir.template.json/inner.template.json": "{}\n",
            },
        )
        assert gss._count_templates(str(root / "asset.1"), str(root)) == 1
        assert gss._count_templates(str(root / "asset.1")) == 1

    def test_a_scan_root_called_git_is_not_below_itself(self, tmp_path):
        """Given the scan root, the component is looked for below it, as the scan set
        does; without one the whole path is read."""
        root = _build(
            tmp_path / ".git",
            {
                "a.template.json": "{}\n",
                "refs/b.template.json": "{}\n",
                ".git/c.template.json": "{}\n",
            },
        )
        assert gss._count_templates(str(root), str(root)) == 2
        assert gss._count_templates(str(root)) == 0


class TestTheRecordStillAddsUp:
    """What ASH leaves out is accounted for, ``.git`` templates among it."""

    TREE = {
        "app.py": "x = 1\n",
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/refs/heads/x.template.json": "0\n",
        ".git/notes.template.json": "{}\n",
    }

    def test_the_files_below_git_are_credited_to_ashs_own_rules(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        with patch.object(gss.ASH_LOGGER, "info") as info:
            scan_set(source=str(root))
        logged = {
            call.args[1]: call.args[2]
            for call in info.call_args_list
            if len(call.args) >= 3 and "excluded" in str(call.args[0])
        }
        assert logged.get(gss.ASH_INCLUSIONS_MARKER) == 3, logged

    def test_none_of_them_is_left_unaccounted_for(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        with patch.object(gss.ASH_LOGGER, "warning") as warning:
            scan_set(source=str(root))
        said = [str(call.args[0]) for call in warning.call_args_list if call.args]
        assert not [text for text in said if "without any ignore rule" in text], said

    def test_no_ignore_file_is_credited_with_removing_them(self, tmp_path):
        root = _build(tmp_path / "src", self.TREE)
        record = _record(root)
        assert record["excluded_file_count"] == 0, record
        assert record["by_ignore_file"] == {}, record
