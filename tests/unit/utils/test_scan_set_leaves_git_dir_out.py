# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scan set holds no name under a ``.git`` directory.

``ASH_INCLUSIONS`` leaves ``.git`` out of every scan set, and the forced pass brings
``*.template.json`` files back after the ignore files have had their say, so that
the CloudFormation templates cdk_nag and cfn_nag read are scanned. The two meet
inside a repository's own ``.git``: a file there named ``*.template.json``, a
branch named so (git keeps its ref and its reflog as files of that name), and the
same in the ``.git`` of a nested repository were all kept in the scan set.

The tests check that no name with a ``.git`` component below the scan root is
kept: not in a repository's own ``.git`` nor a nested one's, not by the name test
that restates the scan set, and not in the count of what an ignore file removes.
They also check that a template outside ``.git`` is still listed and counted.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 -- fixture repositories only
from pathlib import Path

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set

pytestmark = pytest.mark.unit

#: A branch name the forced pass matches. git keeps the branch's ref and its
#: reflog as files of this name under ``.git``.
BRANCH = "x.template.json"

#: The variables that point git at another repository (a hook's GIT_DIR, say).
_POINTS_GIT_ELSEWHERE = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
)

needs_git = pytest.mark.skipif(
    shutil.which("git") is None, reason="git is not installed"
)


@pytest.fixture(autouse=True)
def git_stops_at_tmp_path(tmp_path, monkeypatch):
    """The scan set's own git lookups stay below tmp_path.

    Without the variables that point git elsewhere, and with the ceiling at
    tmp_path, a tmp_path inside some other work tree changes nothing here."""
    for name in _POINTS_GIT_ELSEWHERE:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))


def _git(repo: Path, *args: str) -> None:
    """Run git in *repo* as the fixture, with no hook and no signing."""
    environ = {
        key: value
        for key, value in os.environ.items()
        if key not in _POINTS_GIT_ELSEWHERE
    }
    environ["GIT_CEILING_DIRECTORIES"] = str(repo.parent)
    # Refs as files, so the branch's ref is a file under .git whatever the
    # host's git defaults to.
    environ["GIT_DEFAULT_REF_FORMAT"] = "files"
    subprocess.run(  # nosec B603 B607 -- list args, no shell, fixture repositories only
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "core.logAllRefUpdates=true",
            *args,
        ],
        check=True,
        capture_output=True,
        timeout=30,
        env=environ,
    )


def _build(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _repository(path: Path, files: dict[str, str]) -> Path:
    """A repository at *path* with *files*, the ones it does not ignore committed."""
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    _build(path, files)
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "-m", "fixture")
    return path


def _listed(root: Path, **kwargs) -> set[str]:
    """The scan set of *root*, as ``/``-separated names below it."""
    return {
        Path(name).relative_to(root).as_posix()
        for name in scan_set(source=str(root), **kwargs)
    }


def _under_git(names) -> list[str]:
    """The names that have a component named exactly ``.git``, sorted."""
    return sorted(name for name in names if ".git" in name.split("/"))


def _left_out_by_name(root: Path, name: str) -> bool:
    """``_excluded_by_ash_itself`` for *name*, a ``/``-separated path below *root*."""
    return gss._excluded_by_ash_itself(str(root / name), tuple(name.split("/")))


def _record(root: Path) -> dict:
    exclusions: dict = {}
    scan_set(source=str(root), exclusions=exclusions)
    return exclusions


@pytest.fixture
def repository(tmp_path) -> Path:
    """A repository with templates in its tree, in its ignored ``cdk.out`` and in
    its ``.git``: a file there, and the ref and reflog of a branch named
    ``x.template.json``."""
    repo = _repository(
        tmp_path / "repo",
        {
            ".gitignore": "cdk.out/\n",
            "app.py": "x = 1\n",
            "src/stack.template.json": "{}\n",
            "cdk.out/Stack.template.json": "{}\n",
        },
    )
    _git(repo, "branch", BRANCH)
    if not (repo / ".git" / "refs" / "heads" / BRANCH).is_file():
        # The ref was packed: a commit on the branch writes it as a file again.
        _git(repo, "checkout", "-q", BRANCH)
        _git(repo, "commit", "-q", "--allow-empty", "-m", "on the branch")
    (repo / ".git" / "notes.template.json").write_text("{}\n", encoding="utf-8")
    return repo


class TestNoNameUnderGitIsKept:
    """Names under a ``.git`` directory that the forced pass matches are left out."""

    @needs_git
    def test_names_under_the_repository_git_are_left_out(self, repository):
        """A repository's scan set holds no name under its ``.git``, not even
        those the forced pass matches: ``.git/notes.template.json``, and the
        branch's ``.git/refs/heads/x.template.json`` and
        ``.git/logs/refs/heads/x.template.json``."""
        heads = repository / ".git" / "refs" / "heads" / BRANCH
        reflog = repository / ".git" / "logs" / "refs" / "heads" / BRANCH
        assert heads.is_file(), f"git wrote no ref file for the branch at {heads}"
        assert reflog.is_file(), f"git wrote no reflog for the branch at {reflog}"

        listed = _listed(repository)

        assert "app.py" in listed, f"the scan set held {sorted(listed)}"
        under_git = _under_git(listed)
        assert under_git == [], f"the scan set held names under .git: {under_git}"

    @needs_git
    def test_names_under_a_nested_repository_git_are_left_out(self, tmp_path):
        """The scan set holds no name under the ``.git`` of a repository nested in
        the scanned one, not even ``sub/.git/nested.template.json``, and lists the
        nested repository's ``sub/lib.py``."""
        repo = _repository(tmp_path / "repo", {"app.py": "x = 1\n"})
        _repository(repo / "sub", {"lib.py": "y = 2\n"})
        (repo / "sub" / ".git" / "nested.template.json").write_text(
            "{}\n", encoding="utf-8"
        )

        listed = _listed(repo)

        assert "sub/lib.py" in listed, f"the scan set held {sorted(listed)}"
        under_git = _under_git(listed)
        assert under_git == [], f"the scan set held names under .git: {under_git}"

    def test_the_name_test_leaves_names_under_git_out(self, tmp_path):
        """``_excluded_by_ash_itself``, which restates the scan set from names for
        the counts, leaves out each of these names under a ``.git`` directory, as
        the scan set does."""
        root = tmp_path / "src"
        names = (
            ".git/x.template.json",
            ".git/refs/heads/x.template.json",
            "sub/.git/y.template.json",
        )

        kept = [name for name in names if not _left_out_by_name(root, name)]

        assert kept == [], f"the name test keeps these names under .git: {kept}"

    def test_the_pruned_count_takes_no_template_under_git(self, tmp_path):
        """A ``.git`` directory below one the root ``.gitignore`` prunes gives its
        template neither to the count of what that file removes nor to the scan
        set when the ignore files are turned off. The count stays what turning
        them off adds back."""
        root = _build(
            tmp_path / "src",
            {
                ".gitignore": "build/\n",
                "app.py": "x = 1\n",
                "build/one.txt": "one\n",
                "build/.git/x.template.json": "{}\n",
            },
        )

        record = _record(root)
        added_back = _listed(root, honor_ignore_files=False) - _listed(root)

        assert record["by_ignore_file"] == {".gitignore": len(added_back)}, (
            record,
            sorted(added_back),
        )
        assert added_back == {"build/one.txt"}, (
            f"turning the ignore files off added back {sorted(added_back)}"
        )


class TestTemplatesOutsideGitKeepTheirAnswer:
    """What the forced pass and the template count do outside ``.git``."""

    @needs_git
    def test_templates_outside_git_are_still_listed(self, repository):
        """A template in the tree and one in the ignored ``cdk.out`` are listed,
        and the name test keeps both."""
        listed = _listed(repository)

        for name in ("src/stack.template.json", "cdk.out/Stack.template.json"):
            assert name in listed, f"the scan set held {sorted(listed)}"
            assert not _left_out_by_name(repository, name), (
                f"the name test leaves {name} out"
            )

    def test_a_file_below_a_template_named_directory_keeps_its_answer(self, tmp_path):
        """The forced pass forces in no file below a directory that is itself
        named ``*.template.json`` (``_forced_in``). A file there that an ignore
        file leaves out stays out, and one no rule names is listed."""
        root = _build(
            tmp_path / "src",
            {
                ".gitignore": "*.log\n",
                "app.py": "x = 1\n",
                "top.log": "log\n",
                "x.template.json/a.py": "y = 2\n",
                "x.template.json/a.log": "log\n",
            },
        )

        listed = _listed(root)

        expected = {".gitignore", "app.py", "x.template.json/a.py"}
        assert listed == expected, f"the scan set held {sorted(listed)}"

    def test_the_template_count_still_skips_a_template_named_directory(self, tmp_path):
        """``_count_templates`` counts the template in a CDK asset directory and
        does not enter a directory named ``*.template.json`` there. A count of a
        ``.git`` directory is 0, so this is what keeps both rules of the count
        measured."""
        root = tmp_path / "src"
        asset = _build(
            root / "build" / "cdk.out" / "asset.1",
            {
                "ok.template.json": "{}\n",
                "dir.template.json/inner.template.json": "{}\n",
                "dir.template.json/deeper/more.template.json": "{}\n",
            },
        )

        assert gss._count_templates(str(asset), str(root)) == 1
        assert gss._count_templates(str(asset)) == 1
