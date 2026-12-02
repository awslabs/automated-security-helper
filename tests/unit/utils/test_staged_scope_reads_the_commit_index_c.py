# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The staged list is read from the index a commit hook names.

Why this exists
---------------
``git commit -a`` and ``git commit <paths>`` do not commit the repository's own
index. Each builds another one that holds what the commit will contain, and starts
the commit hooks with GIT_INDEX_FILE naming it. ``--mode precommit --staged`` asks
``git diff --cached`` what is staged. Run with that variable left out of git's
environment, the read listed the repository's own index: a file the commit carried
was outside the staged scope with no record, and with nothing staged beforehand the
scope was empty, so the scan never ran.

``staged_index_environ`` builds the environment of that one read: the layout
environment the diff and the root lookup use, plus the index this process was
started with, passed on as written. git reads a relative value against the top of
the work tree, where a commit hook starts and where the staged read starts git, so
the value names the index the commit reads whichever directory this process runs
in. Every other git lookup in ``get_scan_set`` (the root lookup, the nesting
lookups and the diff between two commits) reads no index and still leaves the
variable out.

Three groups of tests:

- the environment builder, with no git started;
- the spawns, with ``subprocess.run`` replaced by a recorder: the staged read gets
  the index, and every other lookup, in the same environment, does not;
- real git: an index built the way ``git commit -a`` builds one, and real
  ``git commit`` runs whose pre-commit hook asks ASH for the staged list.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import get_staged_files
from automated_security_helper.utils.staged_files import staged_files_for_source
from tests.utils.env_assertions import differing_names, environ_names

RESOLVED = "/opt/resolved/bin/git"


def staged_index_environ(cwd):
    """``gss.staged_index_environ``, looked up when a test calls it: a tree without
    the function fails the tests that need it, and not the collection of this file."""
    return gss.staged_index_environ(cwd)


#: Everything git reads from the environment that names a repository, its index or
#: its objects. A test starts with none of them exported, whatever the host has.
GIT_STATE_VARIABLES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)

LOCATION_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")

#: Each git lookup other than the staged read, with how it is asked about a
#: directory. None of them reads an index.
OTHER_LOOKUPS = [
    pytest.param(lambda d: gss.git_repository_root(d), id="rev-parse --show-toplevel"),
    pytest.param(lambda d: gss.git_common_dir(d), id="rev-parse --git-common-dir"),
    pytest.param(
        lambda d: gss.git_absolute_git_dir(d), id="rev-parse --absolute-git-dir"
    ),
    pytest.param(lambda d: gss.git_worktree_paths(d), id="worktree list"),
    pytest.param(lambda d: gss.git_index_paths_below(d, "src"), id="ls-files"),
    pytest.param(
        lambda d: gss.git_untracked_paths_below(d, "src"), id="ls-files --others"
    ),
    pytest.param(lambda d: gss.get_changed_files("main", cwd=d), id="diff"),
]

#: The two that answer for the layout the caller names, where the object stores are
#: kept with it: the root lookup and the diff.
LAYOUT_LOOKUPS = [OTHER_LOOKUPS[0], OTHER_LOOKUPS[-1]]


@pytest.fixture(autouse=True)
def _a_git_environment_that_names_nothing(monkeypatch):
    """No repository, index or object store exported by the host, and no
    ``core.worktree`` answer remembered from an earlier test."""
    for name in GIT_STATE_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(gss, "_core_worktrees", {})


@pytest.fixture
def recorded(monkeypatch):
    """Record each ``subprocess.run`` call instead of starting git."""
    calls: list[tuple[list[str], dict]] = []

    def run(argv, **kwargs):
        calls.append((list(argv), kwargs))
        return subprocess.CompletedProcess(list(argv), 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(gss.subprocess, "run", run)
    monkeypatch.setattr(gss, "_git_executable", lambda: RESOLVED)
    return calls


def _name_a_deployed_tree(tmp_path, monkeypatch) -> tuple[str, str]:
    """GIT_DIR and GIT_WORK_TREE as a post-receive deployment exports them: a
    bare repository and an existing tree with no ``.git`` entry."""
    tree = tmp_path / "deployed"
    tree.mkdir()
    bare = str(tmp_path / "deploy.git")
    monkeypatch.setenv("GIT_DIR", bare)
    monkeypatch.setenv("GIT_WORK_TREE", str(tree))
    return bare, str(tree)


class TestTheEnvironmentOfTheStagedRead:
    """``staged_index_environ``: no git is started."""

    pytestmark = pytest.mark.unit

    def test_an_absolute_index_is_kept_as_it_is(self, tmp_path, monkeypatch):
        index = str(tmp_path / "repo" / ".git" / "index.lock")
        monkeypatch.setenv("GIT_INDEX_FILE", index)

        assert staged_index_environ(tmp_path)["GIT_INDEX_FILE"] == index

    def test_a_relative_index_is_passed_on_as_written(self, tmp_path, monkeypatch):
        """A plain ``git commit`` hands its hook ``.git/index``, relative to the top
        of the work tree. git is started in the repository root and reads the value
        against the top, the index the commit reads; read against this process's
        directory, which a hook can have changed, the same text names another file.
        So the value is kept as written, wherever this process runs."""
        process_dir = tmp_path / "process"
        repository = tmp_path / "repo"
        process_dir.mkdir()
        repository.mkdir()
        monkeypatch.chdir(process_dir)
        monkeypatch.setenv("GIT_INDEX_FILE", os.path.join(".git", "index"))

        named = staged_index_environ(repository)["GIT_INDEX_FILE"]

        assert named == os.path.join(".git", "index")

    def test_with_no_index_exported_nothing_is_added(self, tmp_path):
        """The copy is the layout environment as it was, with no index in it."""
        environment = staged_index_environ(tmp_path)
        names = set(environment)
        differing = differing_names(environment, gss._layout_environ(tmp_path))

        assert "GIT_INDEX_FILE" not in names
        assert differing == []

    def test_an_index_exported_empty_is_read_as_unset(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_INDEX_FILE", "")

        environment = staged_index_environ(tmp_path)
        names = set(environment)
        differing = differing_names(environment, gss._layout_environ(tmp_path))

        assert "GIT_INDEX_FILE" not in names
        assert differing == []

    def test_the_rest_of_a_kept_layout_is_the_layout_environment(
        self, tmp_path, monkeypatch
    ):
        """A named work tree and a pre-receive quarantine travel as they do for the
        diff; the index is the only thing added to them."""
        bare, tree = _name_a_deployed_tree(tmp_path, monkeypatch)
        objects = str(tmp_path / "quarantine")
        index = str(tmp_path / "hook.index")
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", objects)
        monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", bare + "/objects")
        monkeypatch.setenv("GIT_INDEX_FILE", index)

        environment = staged_index_environ(Path(tree))
        differing = differing_names(environment, gss._layout_environ(Path(tree)))

        assert environment["GIT_INDEX_FILE"] == index
        assert (environment["GIT_DIR"], environment["GIT_WORK_TREE"]) == (bare, tree)
        assert environment["GIT_OBJECT_DIRECTORY"] == objects
        assert differing == ["GIT_INDEX_FILE"]

    def test_discovery_still_drops_the_location_variables_and_keeps_the_index(
        self, tmp_path, monkeypatch
    ):
        """A pair left exported for another checkout is dropped as before, so git
        discovers the repository it is started in; the index is not part of that."""
        elsewhere = tmp_path / "elsewhere"
        index = str(tmp_path / "hook.index")
        monkeypatch.setenv("GIT_DIR", str(elsewhere / ".git"))
        monkeypatch.setenv("GIT_WORK_TREE", str(elsewhere))
        monkeypatch.setenv("GIT_COMMON_DIR", str(elsewhere / ".git"))
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(elsewhere / "objects"))
        monkeypatch.setenv("GIT_INDEX_FILE", index)

        environment = staged_index_environ(tmp_path)

        assert environment["GIT_INDEX_FILE"] == index
        assert not set(environment) & (
            set(LOCATION_VARIABLES)
            | {"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"}
        )

    def test_the_environment_is_a_copy(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "hook.index"))

        first = staged_index_environ(tmp_path)
        first["GIT_INDEX_FILE"] = "changed"
        first["ASH_A_NAME_NO_ONE_EXPORTS"] = "1"
        second = staged_index_environ(tmp_path)

        assert os.environ["GIT_INDEX_FILE"] == str(tmp_path / "hook.index")
        assert "ASH_A_NAME_NO_ONE_EXPORTS" not in environ_names()
        assert second["GIT_INDEX_FILE"] == str(tmp_path / "hook.index")
        assert "ASH_A_NAME_NO_ONE_EXPORTS" not in set(second)

    def test_it_is_still_the_anchored_child_environment(self, tmp_path, monkeypatch):
        """A relative or empty PATH entry names a directory under the working
        directory; the staged read gets the same anchored PATH every other git does."""
        anchored = str(tmp_path / "bin")
        monkeypatch.setenv("PATH", os.pathsep.join(["bin", "", anchored]))
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "hook.index"))

        assert staged_index_environ(tmp_path)["PATH"] == anchored


class TestTheStagedReadSpawn:
    """``get_staged_files`` starts ``git diff --cached`` with that environment."""

    pytestmark = pytest.mark.unit

    def test_the_read_runs_with_the_index_this_process_was_started_with(
        self, tmp_path, monkeypatch, recorded
    ):
        index = str(tmp_path / "repo" / ".git" / "index.lock")
        monkeypatch.setenv("GIT_INDEX_FILE", index)

        assert get_staged_files(cwd=tmp_path) == []

        ((argv, kwargs),) = recorded
        assert argv[0] == RESOLVED
        for needle in ("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"):
            assert needle in argv, f"{needle!r} missing from {argv!r}"
        environment = kwargs["env"]
        is_a_separate_mapping = environment is not os.environ
        assert argv[-1] == "--"
        assert kwargs["cwd"] == tmp_path
        assert environment["GIT_INDEX_FILE"] == index
        assert is_a_separate_mapping

    def test_a_relative_index_reaches_git_as_written(
        self, tmp_path, monkeypatch, recorded
    ):
        """git is started in the repository root, where it reads the value against
        the top of the work tree; the directory this process runs in does not
        change it."""
        process_dir = tmp_path / "process"
        repository = tmp_path / "repo"
        process_dir.mkdir()
        repository.mkdir()
        monkeypatch.chdir(process_dir)
        monkeypatch.setenv("GIT_INDEX_FILE", os.path.join(".git", "index"))

        get_staged_files(cwd=repository)

        ((_, kwargs),) = recorded
        assert kwargs["cwd"] == repository
        assert kwargs["env"]["GIT_INDEX_FILE"] == os.path.join(".git", "index")

    def test_with_no_index_exported_git_is_given_none(self, tmp_path, recorded):
        """Without the variable the repository's own index is read, as before."""
        assert get_staged_files(cwd=tmp_path) == []

        ((_, kwargs),) = recorded
        names = set(kwargs["env"])
        assert "GIT_INDEX_FILE" not in names

    def test_the_index_travels_with_a_kept_layout(
        self, tmp_path, monkeypatch, recorded
    ):
        bare, tree = _name_a_deployed_tree(tmp_path, monkeypatch)
        index = str(tmp_path / "hook.index")
        monkeypatch.setenv("GIT_INDEX_FILE", index)

        get_staged_files(cwd=Path(tree))

        ((_, kwargs),) = recorded
        environment = kwargs["env"]
        assert (environment["GIT_DIR"], environment["GIT_WORK_TREE"]) == (bare, tree)
        assert environment["GIT_INDEX_FILE"] == index


class TestEveryOtherLookupStillLeavesTheIndexOut:
    """The root lookup, the nesting lookups and the diff between two commits read no
    index, so an index exported for another purpose still never reaches them."""

    pytestmark = pytest.mark.unit

    @pytest.mark.parametrize("spelling", ["absolute", "relative"])
    @pytest.mark.parametrize("ask", OTHER_LOOKUPS)
    def test_the_lookup_leaves_the_index_out_where_the_staged_read_keeps_it(
        self, tmp_path, monkeypatch, recorded, ask, spelling
    ):
        exported = {
            "absolute": str(tmp_path / "hook.index"),
            "relative": os.path.join(".git", "index.lock"),
        }[spelling]
        monkeypatch.setenv("GIT_INDEX_FILE", exported)
        # The control: in this very environment the staged read carries it, so the
        # absence below is the lookup's doing and not an environment without it.
        get_staged_files(cwd=tmp_path)
        carried = set(recorded[0][1]["env"])
        assert "GIT_INDEX_FILE" in carried
        recorded.clear()

        ask(tmp_path)

        assert recorded, "git was not started"
        for _argv, kwargs in recorded:
            names = set(kwargs["env"])
            assert "GIT_INDEX_FILE" not in names, sorted(names)

    @pytest.mark.parametrize("ask", LAYOUT_LOOKUPS)
    def test_a_kept_layout_does_not_bring_the_index_back(
        self, tmp_path, monkeypatch, recorded, ask
    ):
        """With a layout the caller names, the object stores are kept and the index
        is still not."""
        bare, tree = _name_a_deployed_tree(tmp_path, monkeypatch)
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "hook.index"))
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(tmp_path / "quarantine"))

        ask(Path(tree))

        assert recorded, "git was not started"
        for _argv, kwargs in recorded:
            environment = kwargs["env"]
            names = set(environment)
            assert (environment["GIT_DIR"], environment["GIT_WORK_TREE"]) == (
                bare,
                tree,
            )
            assert "GIT_INDEX_FILE" not in names
            assert environment["GIT_OBJECT_DIRECTORY"] == str(tmp_path / "quarantine")


# -- real git -----------------------------------------------------------------


def _clean_git_environ(**extra: str) -> dict[str, str]:
    """The environment real git runs in here: none of the host's GIT_* variables (a
    commit hook's GIT_INDEX_FILE would send every ``add`` below to another
    repository's index), no global or system configuration, and *extra*."""
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("GIT_")
    }
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    environment["GIT_CONFIG_SYSTEM"] = os.devnull
    environment.update(extra)
    return environment


def _git(repo: Path, *args: str, **extra_environment: str) -> str:
    done = subprocess.run(  # nosec B603 B607
        [
            "git",
            "-C",
            os.fspath(repo),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=240,
        env=_clean_git_environ(**extra_environment),
    )
    assert done.returncode == 0, f"git {' '.join(args)}: {done.stderr}"
    return done.stdout


def _names(found) -> list[str]:
    return sorted(Path(name).as_posix() for name in found)


def _the_index_commit_a_builds(repo: Path, where: Path) -> Path:
    """What ``git commit -a`` hands its hooks: a copy of the index with the working
    tree's state of every tracked file added to it."""
    shutil.copyfile(repo / ".git" / "index", where)
    _git(repo, "add", "-u", GIT_INDEX_FILE=os.fspath(where))
    return where


@pytest.fixture
def work_repo(tmp_path) -> Path:
    """A repository a commit is about to be made in. ``b.py`` is staged; ``a.py`` and
    ``proj/p.py`` are modified and not staged."""
    repo = tmp_path / "repo"
    (repo / "proj").mkdir(parents=True)
    _git(repo, "init", "-q")
    for name in ("a.py", "b.py", "proj/p.py"):
        (repo / name).write_text("value = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "seed")
    for name in ("a.py", "b.py", "proj/p.py"):
        (repo / name).write_text("value = 2\n", encoding="utf-8")
    _git(repo, "add", "b.py")
    return repo


#: A pre-commit hook that asks ASH what is staged, and writes down the answers.
_HOOK_SCRIPT = """\
import json
import os
import sys
from pathlib import Path

from automated_security_helper.utils.get_scan_set import get_staged_files
from automated_security_helper.utils.staged_files import staged_files_for_source


def names(found):
    return sorted(Path(name).as_posix() for name in found)


here = Path.cwd()
record = {"index": os.environ.get("GIT_INDEX_FILE")}
record["staged"] = names(get_staged_files(cwd=here))
record["for_root"] = names(staged_files_for_source(here))
record["for_project"] = names(staged_files_for_source(here / "proj"))
# The same read with the variable taken out of this process's environment: what the
# reader listed before it followed the index its hook was started with.
os.environ.pop("GIT_INDEX_FILE", None)
record["repository_index"] = names(get_staged_files(cwd=here))
Path(sys.argv[1]).write_text(json.dumps(record), encoding="utf-8")
"""


def _install_the_hook(repo: Path, scripts: Path, record: Path) -> None:
    script = scripts / "hook_script.py"
    script.write_text(_HOOK_SCRIPT, encoding="utf-8")
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text(
        "#!/bin/sh\n"
        f"exec {shlex.quote(sys.executable)} {shlex.quote(os.fspath(script))} "
        f"{shlex.quote(os.fspath(record))}\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)


def _the_tree_under_test() -> str:
    """The directory that holds the ``automated_security_helper`` these tests run,
    so the hook's Python imports the same code and not an installed copy."""
    return os.fspath(Path(gss.__file__).resolve().parents[2])


class TestAgainstRealGit:
    pytestmark = [
        pytest.mark.integration,
        pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
    ]

    def test_the_commit_index_is_read_and_not_the_repositorys_own(
        self, work_repo, tmp_path, monkeypatch
    ):
        index = _the_index_commit_a_builds(work_repo, tmp_path / "commit-a.index")

        # The control: with no index exported the reader lists the repository's own,
        # which holds the one file staged before and none of the others.
        assert _names(get_staged_files(cwd=work_repo)) == ["b.py"]

        monkeypatch.setenv("GIT_INDEX_FILE", os.fspath(index))
        assert _names(get_staged_files(cwd=work_repo)) == [
            "a.py",
            "b.py",
            "proj/p.py",
        ]

    def test_a_relative_index_names_a_file_from_the_work_tree_top_not_this_process(
        self, work_repo, tmp_path, monkeypatch
    ):
        """git is started in the repository root and reads ``hook.index`` against the
        top of the work tree, where it names the commit's index; read against this
        process's directory, the same text names nothing."""
        process_dir = tmp_path / "process"
        process_dir.mkdir()
        _the_index_commit_a_builds(work_repo, work_repo / "hook.index")
        monkeypatch.chdir(process_dir)
        monkeypatch.setenv("GIT_INDEX_FILE", "hook.index")
        assert not (process_dir / "hook.index").exists()

        assert _names(get_staged_files(cwd=work_repo)) == [
            "a.py",
            "b.py",
            "proj/p.py",
        ]

    def test_the_source_relative_list_follows_the_commit_index(
        self, work_repo, tmp_path, monkeypatch
    ):
        """``staged_files_for_source`` is the function the CLI asks; a project below
        the repository root sees its own files, spelled relative to itself."""
        index = _the_index_commit_a_builds(work_repo, tmp_path / "commit-a.index")
        assert staged_files_for_source(work_repo / "proj") == []

        monkeypatch.setenv("GIT_INDEX_FILE", os.fspath(index))

        assert staged_files_for_source(work_repo / "proj") == ["p.py"]
        assert staged_files_for_source(work_repo) == ["a.py", "b.py", "proj/p.py"]

    @pytest.mark.skipif(
        sys.platform == "win32", reason="a commit hook here is a #!/bin/sh script"
    )
    @pytest.mark.parametrize(
        ("commit", "held", "names_a_temporary_index"),
        [
            pytest.param(
                ["commit", "-q", "-m", "x"], ["b.py"], False, id="plain-commit"
            ),
            pytest.param(
                ["commit", "-q", "-a", "-m", "x"],
                ["a.py", "b.py", "proj/p.py"],
                True,
                id="commit-a",
            ),
            pytest.param(
                ["commit", "-q", "-m", "x", "--", "a.py"],
                ["a.py"],
                True,
                id="commit-paths",
            ),
        ],
    )
    def test_a_pre_commit_hook_is_told_what_the_commit_holds(
        self, work_repo, tmp_path, commit, held, names_a_temporary_index
    ):
        """Real ``git commit`` runs a hook that asks ASH for the staged list while
        the commit is being made. Its answer is what the commit then holds, which for
        ``-a`` and for a path is not what the repository's own index lists."""
        scripts = tmp_path / "scripts"
        scripts.mkdir()
        record = scripts / "record.json"
        _install_the_hook(work_repo, scripts, record)

        _git(work_repo, *commit, PYTHONPATH=_the_tree_under_test())

        committed = sorted(
            _git(
                work_repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"
            ).split()
        )
        assert committed == held, "the commit does not hold what the case expects"
        seen = json.loads(record.read_text(encoding="utf-8"))
        if names_a_temporary_index:
            assert seen["index"], "git did not start the hook with its own index"
        assert seen["staged"] == committed
        assert seen["for_root"] == committed
        assert seen["for_project"] == [
            name.removeprefix("proj/") for name in committed if name.startswith("proj/")
        ]
        # The control that makes the case discriminate: the repository's own index
        # lists the file staged before the commit, which a commit of a path leaves
        # out and a commit of everything adds to.
        assert seen["repository_index"] == ["b.py"]
