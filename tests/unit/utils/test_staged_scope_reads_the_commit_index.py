# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``--staged`` scope under a commit hook is the index the commit is made from.

``get_staged_files`` documents the staged scope as "what a commit made now would
contain". ``git commit -a`` and ``git commit <paths>`` make the commit from an index
of their own and name it to the pre-commit hook in ``GIT_INDEX_FILE``
(``<repository>/.git/index.lock`` for ``commit -a``). The staged list is read with
the environment ``_layout_environ`` builds, which leaves that variable out, so under
such a hook the list comes from the repository's own index: a file the commit
carries is outside the scope, and with nothing staged beforehand the scope is empty
and ``--staged`` exits clean with no scanner run.

Each test names row (d) and says which kind it is. A RED test fails while the staged
list is read from the repository's own index and passes once ``git diff --cached``
reads the index ``GIT_INDEX_FILE`` names, a relative value passed on as written: git
reads it against the top of the work tree, which is where a commit hook starts and
where the staged read starts git. A GUARD test passes on both sides: with no
variable the scope is the staged names, a relative value names the index it names
from the top of the work tree, and the other git lookups still leave the variable
out. The plain-commit hook test and the relative-value test run from the project
directory also fail while a relative value is read against the directory ASH runs
in, which is not the top once a hook has changed directory.

The hook tests give ``git commit -a``, and a plain ``git commit`` whose hook changes
into a subdirectory first, a pre-commit hook that runs a small Python entry with
this interpreter and this tree's package on ``PYTHONPATH``. The entry records the
``GIT_INDEX_FILE`` git handed it, what ``git diff --cached`` lists under that index,
and what ``staged_files_for_source`` returns there; the test compares them with the
files the commit holds. A failed ``CONTROL:`` assertion means the case did not
measure the scope. Every repository is built under ``tmp_path`` with
``GIT_CEILING_DIRECTORIES`` at its parent, and the git and Python children get an
environment built here, with no ``GIT_DIR`` or ``GIT_WORK_TREE``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import automated_security_helper
from automated_security_helper.utils import get_scan_set as gss
from tests.utils.helpers import checkout_env

pytestmark = pytest.mark.integration

#: The directory holding the package under test. It goes first on the children's
#: PYTHONPATH, so the hook runs this tree's ASH and never an installed one.
_TREE = Path(automated_security_helper.__file__).resolve().parents[1]

#: pre-commit is a dev dependency; an environment built without the dev group has no
#: framework to run the hook through.
_HAS_PRE_COMMIT = importlib.util.find_spec("pre_commit") is not None

#: The identity and signing settings every commit here is made with.
_IDENTITY = (
    "-c",
    "user.name=ash-test",
    "-c",
    "user.email=ash-test@example.invalid",
    "-c",
    "commit.gpgsign=false",
)

#: The variables that point git at another repository, index or object store.
_REDIRECTING = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)

#: The names the commit at HEAD holds, against its parent.
_WHAT_HEAD_HOLDS = ("diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "HEAD")

#: The entry a hook (or a test, outside any hook) runs. It records what it was handed
#: and what it saw, always writes its record, and always exits 0, so the commit goes
#: on and the test reads the record.
_ENTRY = r"""
import json
import os
import subprocess
import sys
from pathlib import Path

seen = {
    "git_index_file": os.environ.get("GIT_INDEX_FILE"),
    "git_dir": os.environ.get("GIT_DIR"),
    "cwd": os.getcwd(),
}
source = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(os.getcwd())
try:
    listed = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    seen["git_rc"] = listed.returncode
    seen["git_lists"] = sorted(
        os.fsdecode(name) for name in listed.stdout.split(b"\0") if name
    )
except OSError as error:
    seen["git_error"] = repr(error)
try:
    import automated_security_helper
    from automated_security_helper.utils.staged_files import staged_files_for_source
except Exception as error:
    seen["import_error"] = repr(error)
else:
    seen["ash_from"] = os.path.realpath(automated_security_helper.__file__)
    try:
        seen["scope"] = staged_files_for_source(source)
    except Exception as error:
        seen["scope_error"] = repr(error)
Path(sys.argv[1]).write_text(json.dumps(seen), encoding="utf-8")
"""

#: The lookups tests/unit/utils/test_get_scan_set_git_spawns_are_anchored.py pins, by
#: the ids it gives them and asked the way it asks them, here of a real repository.
_OTHER_LOOKUPS: tuple[tuple[str, Callable[[Path], object]], ...] = (
    ("rev-parse --show-toplevel", lambda repo: gss.git_repository_root(repo)),
    ("rev-parse --git-common-dir", lambda repo: gss.git_common_dir(repo)),
    ("rev-parse --absolute-git-dir", lambda repo: gss.git_absolute_git_dir(repo)),
    ("worktree list", lambda repo: gss.git_worktree_paths(repo)),
    ("ls-files", lambda repo: gss.git_index_paths_below(repo, "src")),
    ("ls-files --others", lambda repo: gss.git_untracked_paths_below(repo, "src")),
    ("diff", lambda repo: gss.get_changed_files("main", cwd=repo)),
)


def _child_env(tmp_path: Path) -> dict[str, str]:
    """The environment of every git and Python child, built here rather than copied,
    so nothing that redirects git reaches a child unless a test sets it. Every
    repository is a direct child of *tmp_path*, which is the ceiling."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": os.fspath(home),
        "USERPROFILE": os.fspath(home),
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CEILING_DIRECTORIES": os.fspath(tmp_path),
        "PYTHONPATH": os.fspath(_TREE),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PRE_COMMIT_HOME": os.fspath(tmp_path / "pre-commit-home"),
    }
    for name in ("TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "COMSPEC", "PATHEXT"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


def _git(
    repo: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", os.fspath(repo), *_IDENTITY, *args],
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )


def _ok(result: subprocess.CompletedProcess[str]) -> subprocess.CompletedProcess[str]:
    assert result.returncode == 0, f"CONTROL: {result.args} failed: {result.stderr}"
    return result


def _repo(
    tmp_path: Path, env: dict[str, str], files: dict[str, str], name: str = "repo"
) -> Path:
    """A repository at ``tmp_path / name`` with *files* committed on branch main."""
    repo = tmp_path / name
    repo.mkdir()
    _ok(_git(repo, env, "init", "-q"))
    _ok(_git(repo, env, "symbolic-ref", "HEAD", "refs/heads/main"))
    for relative, text in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _ok(_git(repo, env, "add", "--", *files))
    _ok(_git(repo, env, "commit", "-q", "-m", "base"))
    return repo


def _staged_names(repo: Path, env: dict[str, str]) -> list[str]:
    """What ``git diff --cached`` lists in the repository's own index."""
    listed = _ok(
        _git(repo, env, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    )
    return sorted(name for name in listed.stdout.split("\0") if name)


def _entry(tmp_path: Path) -> Path:
    """The entry script, in a directory of its own: the directory a script is in is
    the first entry of its interpreter's import path."""
    directory = tmp_path / "entry"
    directory.mkdir(exist_ok=True)
    script = directory / "scope_entry.py"
    script.write_text(_ENTRY, encoding="utf-8")
    return script


def _read_seen(seen: Path) -> dict[str, Any] | None:
    if not seen.is_file():
        return None
    return json.loads(seen.read_text(encoding="utf-8"))


def _plain_hook(repo: Path, entry: Path, seen: Path) -> None:
    """A pre-commit hook file that runs the entry with this interpreter."""
    words = (sys.executable, os.fspath(entry), os.fspath(seen))
    command = " ".join(shlex.quote(Path(word).as_posix()) for word in words)
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\nexec {command}\n", encoding="utf-8", newline="\n")
    hook.chmod(0o755)


def _hook_that_enters(
    repo: Path, directory: str, entry: Path, records: dict[str, Path]
) -> None:
    """A pre-commit hook file that changes into *directory* of the work tree, then
    runs the entry with this interpreter once for each source in *records*, each run
    writing its record to the path that source maps to."""
    lines = ["#!/bin/sh", f"cd {shlex.quote(directory)} || exit 1"]
    for source, seen in records.items():
        words = (sys.executable, os.fspath(entry), os.fspath(seen), source)
        command = " ".join(shlex.quote(Path(word).as_posix()) for word in words)
        lines.append(f"{command} || exit 1")
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    hook.chmod(0o755)


def _framework_hook(repo: Path, env: dict[str, str], entry: Path, seen: Path) -> None:
    """The same entry as a ``language: system`` hook of the pre-commit framework,
    committed, then installed with this interpreter's ``python -m pre_commit``."""
    words = (sys.executable, os.fspath(entry), os.fspath(seen))
    command = " ".join(shlex.quote(word) for word in words)
    (repo / ".pre-commit-config.yaml").write_text(
        "repos:\n"
        "  - repo: local\n"
        "    hooks:\n"
        "      - id: staged-scope\n"
        "        name: staged-scope\n"
        f"        entry: {json.dumps(command)}\n"
        "        language: system\n"
        "        pass_filenames: false\n"
        "        always_run: true\n",
        encoding="utf-8",
    )
    _ok(_git(repo, env, "add", ".pre-commit-config.yaml"))
    _ok(_git(repo, env, "commit", "-q", "-m", "hook config"))
    installed = subprocess.run(
        [sys.executable, "-m", "pre_commit", "install"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    _ok(installed)


def _commit_all(
    tmp_path: Path, *, stage_b_first: bool, framework: bool
) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, Any] | None]:
    """``git commit -a`` with a.py modified (and b.py modified and staged first, when
    asked) under a hook that records what it sees: the commit, the files it holds,
    and the hook's record."""
    env = _child_env(tmp_path)
    repo = _repo(tmp_path, env, {"a.py": "A = 1\n", "b.py": "B = 1\n"})
    entry = _entry(tmp_path)
    seen = tmp_path / "seen.json"
    if framework:
        _framework_hook(repo, env, entry, seen)
    else:
        _plain_hook(repo, entry, seen)
    (repo / "a.py").write_text("A = 2\n", encoding="utf-8")
    if stage_b_first:
        (repo / "b.py").write_text("B = 2\n", encoding="utf-8")
        _ok(_git(repo, env, "add", "b.py"))
    commit = _git(repo, env, "commit", "-a", "-q", "-m", "change")
    shown = _git(repo, env, "show", "--name-only", "--format=", "HEAD")
    committed = sorted(shown.stdout.split())
    return commit, committed, _read_seen(seen)


def _run_entry(
    tmp_path: Path, env: dict[str, str], cwd: Path, source: Path | None = None
) -> dict[str, Any]:
    """Run the entry outside any hook, in *cwd*, and return its record."""
    seen = tmp_path / "seen.json"
    argv = [sys.executable, os.fspath(_entry(tmp_path)), os.fspath(seen)]
    if source is not None:
        argv.append(os.fspath(source))
    ran = subprocess.run(
        argv,
        cwd=cwd,
        env=checkout_env(env, root=_TREE),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    recorded = _read_seen(seen)
    assert recorded is not None, (
        f"CONTROL: the entry recorded nothing (rc {ran.returncode}): {ran.stderr}"
    )
    return recorded


def _check_ash_came_from_the_tree(seen: dict[str, Any]) -> None:
    where = seen.get("ash_from")
    assert where, f"CONTROL: the entry did not import ASH: {seen!r}"
    assert Path(where).is_relative_to(_TREE), (
        f"CONTROL: the entry ran ASH from {where}, not from {_TREE}"
    )


def _check_the_hook_saw_the_commits_index(
    commit: subprocess.CompletedProcess[str],
    committed: list[str],
    seen: dict[str, Any] | None,
    expected: list[str],
) -> dict[str, Any]:
    """The controls of a hook test: the commit went through holding *expected*, the
    hook ran this tree's ASH, git handed it an index other than the repository's
    own, and ``git diff --cached`` under that index lists what the commit holds."""
    assert commit.returncode == 0, f"CONTROL: the commit failed: {commit.stderr}"
    assert committed == expected, f"CONTROL: the commit holds {committed!r}"
    assert seen is not None, f"CONTROL: the hook recorded nothing: {commit.stderr}"
    _check_ash_came_from_the_tree(seen)
    index_file = seen.get("git_index_file")
    assert index_file, f"CONTROL: git handed the hook no GIT_INDEX_FILE: {seen!r}"
    assert Path(index_file).name != "index", (
        f"CONTROL: the hook's GIT_INDEX_FILE is the repository's index: {seen!r}"
    )
    assert seen.get("git_lists") == committed, (
        f"CONTROL: under the hook's index git diff --cached lists {seen!r}; "
        f"the commit holds {committed!r}"
    )
    return seen


def _check_the_hook_ran_in(
    project: Path,
    commit: subprocess.CompletedProcess[str],
    committed: list[str],
    seen: dict[str, Any] | None,
) -> dict[str, Any]:
    """The controls of the plain-commit hook test, for one of the hook's records: the
    hook ran this tree's ASH in *project*, git handed it a relative GIT_INDEX_FILE,
    and ``git diff --cached`` started there under the hook's environment, which is
    git's own reading of that value, lists what the commit holds."""
    assert seen is not None, f"CONTROL: the hook recorded nothing: {commit.stderr}"
    _check_ash_came_from_the_tree(seen)
    where = seen.get("cwd")
    assert where and os.path.samefile(where, project), (
        f"CONTROL: the hook ran the entry in {where!r}, not in {project}"
    )
    index_file = seen.get("git_index_file")
    assert index_file, f"CONTROL: git handed the hook no GIT_INDEX_FILE: {seen!r}"
    assert not os.path.isabs(index_file), (
        f"CONTROL: git handed the hook GIT_INDEX_FILE={index_file!r}, which is "
        "absolute, so the case does not measure a relative value"
    )
    assert seen.get("git_lists") == committed, (
        "CONTROL: from the hook's directory under the hook's GIT_INDEX_FILE, "
        f"git diff --cached lists {seen!r}; the commit holds {committed!r}"
    )
    return seen


def _scope_held(seen: dict[str, Any]) -> object:
    """What ``staged_files_for_source`` returned, or what it raised."""
    return seen.get("scope", seen.get("scope_error"))


def test_commit_all_with_nothing_staged_scopes_the_file_it_commits(tmp_path):
    """Row (d), RED: fails while the staged list is read from the repository's own
    index, passes once it is read from the index the commit is made from.

    Nothing is staged and a.py is modified; ``git commit -a`` commits a.py, and the
    scope ``staged_files_for_source`` returns inside the hook holds it. Read from
    the repository's own index the scope is empty, and ``--staged`` exits clean with
    no scanner run."""
    commit, committed, seen = _commit_all(
        tmp_path, stage_b_first=False, framework=False
    )
    seen = _check_the_hook_saw_the_commits_index(commit, committed, seen, ["a.py"])
    scope = _scope_held(seen)
    assert scope == committed, (
        f"row (d): inside the hook the staged scope held {scope!r}; "
        f"the commit holds {committed!r}"
    )


def test_commit_all_after_a_partial_stage_scopes_every_file_it_commits(tmp_path):
    """Row (d), RED: fails while the staged list is read from the repository's own
    index, passes once it is read from the index the commit is made from.

    b.py is staged and a.py is modified without being staged; ``git commit -a``
    commits both, and the scope inside the hook holds both. Read from the
    repository's own index the scope is b.py alone, and a.py is committed
    unscanned."""
    commit, committed, seen = _commit_all(tmp_path, stage_b_first=True, framework=False)
    seen = _check_the_hook_saw_the_commits_index(
        commit, committed, seen, ["a.py", "b.py"]
    )
    scope = _scope_held(seen)
    assert scope == committed, (
        f"row (d): inside the hook the staged scope held {scope!r}; "
        f"the commit holds {committed!r}"
    )


@pytest.mark.skipif(
    not _HAS_PRE_COMMIT, reason="the pre-commit package is not installed here"
)
def test_commit_all_under_the_pre_commit_framework_scopes_its_file(tmp_path):
    """Row (d), RED: fails while the staged list is read from the repository's own
    index, passes once it is read from the index the commit is made from.

    The first case with the hook run by the pre-commit framework, the way ASH's own
    ``--staged`` hook runs: the framework passes git's GIT_INDEX_FILE through to
    the hook, so the scope inside it holds a.py, which ``git commit -a`` commits."""
    commit, committed, seen = _commit_all(tmp_path, stage_b_first=False, framework=True)
    seen = _check_the_hook_saw_the_commits_index(commit, committed, seen, ["a.py"])
    scope = _scope_held(seen)
    assert scope == committed, (
        f"row (d): inside the framework's hook the staged scope held {scope!r}; "
        f"the commit holds {committed!r}"
    )


def test_a_plain_commit_whose_hook_enters_a_subdirectory_scopes_its_file(
    tmp_path, record_property
):
    """Row (d), GUARD: passes while the staged list is read from the repository's own
    index, and once it is read from the index GIT_INDEX_FILE names, a relative value
    passed on as written; fails while a relative value is read against the
    directory ASH runs in.

    proj/app.py is staged with ``git add`` and a plain ``git commit`` commits it.
    git hands the pre-commit hook the index the commit is made from, the
    repository's own, as the relative ``.git/index``, which git reads against the
    top of the work tree. The hook changes into proj before it starts ASH, as a hook
    scoped to one project of a repository does, and the scope
    ``staged_files_for_source`` returns there holds what the commit holds, for the
    project (``.``) and for the whole repository (``..``). Read against the hook's
    directory the value names no file, git reads that as an empty index, and
    ``--staged`` exits clean with no scanner run."""
    env = _child_env(tmp_path)
    repo = _repo(tmp_path, env, {"proj/app.py": "APP = 1\n", "top.py": "TOP = 1\n"})
    project = repo / "proj"
    records = {".": tmp_path / "seen-project.json", "..": tmp_path / "seen-top.json"}
    _hook_that_enters(repo, "proj", _entry(tmp_path), records)
    (project / "app.py").write_text("APP = 2\n", encoding="utf-8")
    _ok(_git(repo, env, "add", "proj/app.py"))
    assert _staged_names(repo, env) == ["proj/app.py"], "CONTROL: staging"

    commit = _git(repo, env, "commit", "-q", "-m", "change")

    seen = {source: _read_seen(path) for source, path in records.items()}
    record_property("git_version", _git(repo, env, "version").stdout.strip())
    record_property("hook_records", json.dumps(seen, sort_keys=True))
    assert commit.returncode == 0, f"CONTROL: the commit failed: {commit.stderr}"
    held = _ok(_git(repo, env, *_WHAT_HEAD_HOLDS))
    committed = sorted(name for name in held.stdout.split("\0") if name)
    assert committed == ["proj/app.py"], f"CONTROL: the commit holds {committed!r}"
    checked = {
        source: _check_the_hook_ran_in(project, commit, committed, record)
        for source, record in seen.items()
    }
    handed = checked["."]["git_index_file"]
    scopes = {source: _scope_held(record) for source, record in checked.items()}
    expected = {".": ["app.py"], "..": ["proj/app.py"]}
    assert scopes == expected, (
        f"row (d): inside the hook, run in proj with GIT_INDEX_FILE={handed!r}, "
        f"the staged scope held {scopes!r}; the commit holds {committed!r}"
    )


def test_outside_a_hook_the_scope_is_the_staged_names(tmp_path):
    """Row (d), GUARD: passes while the staged list is read from the repository's own
    index, and once it is read from the index GIT_INDEX_FILE names.

    With no GIT_INDEX_FILE (a ``git add``, then the scope read outside any hook) the
    scope is what the repository's index stages: the modified and the added file,
    not the file modified after staging, nor the untracked one."""
    env = _child_env(tmp_path)
    repo = _repo(tmp_path, env, {"a.py": "A = 1\n", "b.py": "B = 1\n"})
    (repo / "a.py").write_text("A = 2\n", encoding="utf-8")
    (repo / "c.py").write_text("C = 1\n", encoding="utf-8")
    _ok(_git(repo, env, "add", "a.py", "c.py"))
    (repo / "b.py").write_text("B = 2\n", encoding="utf-8")
    (repo / "d.py").write_text("D = 1\n", encoding="utf-8")

    seen = _run_entry(tmp_path, env, cwd=repo)

    _check_ash_came_from_the_tree(seen)
    staged = ["a.py", "c.py"]
    assert seen.get("git_index_file") is None, f"CONTROL: {seen!r}"
    assert seen.get("git_lists") == staged, f"CONTROL: the index stages {seen!r}"
    scope = _scope_held(seen)
    assert scope == staged, (
        f"row (d): outside a hook the staged scope held {scope!r}; "
        f"the index stages {staged!r}"
    )


@pytest.mark.parametrize("runs_in", ["project", "root"])
def test_a_relative_index_file_names_its_index_from_the_work_tree_top(
    tmp_path, runs_in
):
    """Row (d), GUARD: passes while the staged list is read from the repository's own
    index, and once it is read from the index GIT_INDEX_FILE names, a relative value
    passed on as written; fails while a relative value is read against the
    directory ASH runs in.

    git reads a relative GIT_INDEX_FILE against the top of the work tree, and a
    plain ``git commit`` hands its hook the repository's own index that way, as
    ``.git/index``. The scanned source is a project below the repository root, and
    the value is ``.git/index``, so the scope is the project's staged names
    whichever index is read. Run from the project directory, as ASH runs from a
    hook that changes directory first, that text read against ASH's directory names
    no file; run from the root, it names none read against the project directory.
    Either misreading reads an empty index and empties the scope."""
    env = _child_env(tmp_path)
    repo = _repo(
        tmp_path,
        env,
        {"proj/app.py": "APP = 1\n", "proj/lib.py": "LIB = 1\n", "top.py": "TOP = 1\n"},
    )
    project = repo / "proj"
    (project / "app.py").write_text("APP = 2\n", encoding="utf-8")
    (repo / "top.py").write_text("TOP = 2\n", encoding="utf-8")
    _ok(_git(repo, env, "add", "proj/app.py", "top.py"))
    (project / "lib.py").write_text("LIB = 2\n", encoding="utf-8")
    assert _staged_names(repo, env) == ["proj/app.py", "top.py"], "CONTROL: staging"
    reader = project if runs_in == "project" else repo
    index = repo / ".git" / "index"
    value = os.path.relpath(index, repo)
    assert os.path.samefile(repo / value, index), f"CONTROL: {value!r} from {repo}"
    assert not (project / value).exists(), (
        f"CONTROL: {value!r} read against {project} names a file"
    )

    seen = _run_entry(
        tmp_path, {**env, "GIT_INDEX_FILE": value}, cwd=reader, source=project
    )

    _check_ash_came_from_the_tree(seen)
    assert seen.get("git_index_file") == value, f"CONTROL: {seen!r}"
    scope = _scope_held(seen)
    assert scope == ["app.py"], (
        f"row (d): with GIT_INDEX_FILE={value!r} and ASH run in {reader}, the "
        f"project's staged scope held {scope!r}; the repository's index stages "
        "['app.py'] in the project"
    )


def _exported_index(tmp_path: Path, env: dict[str, str], shape: str) -> Path:
    """An index file the repository under test does not use: another repository's,
    which tracks a file this one does not, or a file that is not an index at all."""
    if shape == "foreign":
        other = _repo(
            tmp_path, env, {"src/only_in_foreign.py": "X = 1\n"}, name="foreign"
        )
        return other / ".git" / "index"
    bogus = tmp_path / "bogus.index"
    bogus.write_bytes(b"this is not a git index\n")
    return bogus


@pytest.mark.parametrize("shape", ["foreign", "bogus"])
def test_the_other_git_lookups_answer_the_same_under_an_exported_index(
    tmp_path, monkeypatch, shape
):
    """Row (d), GUARD: passes while every git lookup leaves GIT_INDEX_FILE out, and
    once only the staged list reads it.

    The root lookup, the nesting lookups and the commit-to-commit diff answer for
    the repository's own state. With GIT_INDEX_FILE naming another repository's
    index, or a file that is not an index, each gives the answer it gives without
    the variable. The anchored-spawn tests pin the environment these lookups start
    git with; this asks real git, so a lookup that read the exported index would
    list other files, or none."""
    env = _child_env(tmp_path)
    repo = _repo(tmp_path, env, {"README.md": "readme\n", "src/app.py": "APP = 1\n"})
    _ok(_git(repo, env, "checkout", "-q", "-b", "work"))
    (repo / "src" / "app.py").write_text("APP = 2\n", encoding="utf-8")
    _ok(_git(repo, env, "commit", "-q", "-a", "-m", "work"))
    (repo / "src" / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")
    index = _exported_index(tmp_path, env, shape)
    given = _git(
        repo, {**env, "GIT_INDEX_FILE": os.fspath(index)}, "ls-files", "-z", "src"
    )
    if shape == "foreign":
        listed = sorted(name for name in given.stdout.split("\0") if name)
        assert listed == ["src/only_in_foreign.py"], (
            f"CONTROL: git given the foreign index lists {listed!r}"
        )
    else:
        assert given.returncode != 0, "CONTROL: git read the bogus index without error"

    for name in _REDIRECTING:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", os.fspath(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    without = {name: ask(repo) for name, ask in _OTHER_LOOKUPS}
    assert without["ls-files"] == ["src/app.py"], f"CONTROL: {without!r}"
    assert without["ls-files --others"] == ["src/extra.py"], f"CONTROL: {without!r}"
    assert without["diff"] == [Path("src/app.py")], f"CONTROL: {without!r}"
    unanswered = [name for name, answer in without.items() if answer is None]
    assert unanswered == [], f"CONTROL: no answer without the variable: {unanswered}"

    monkeypatch.setenv("GIT_INDEX_FILE", os.fspath(index))
    under = {name: ask(repo) for name, ask in _OTHER_LOOKUPS}

    moved = {
        name: (without[name], under[name])
        for name in without
        if under[name] != without[name]
    }
    assert moved == {}, (
        f"row (d): with GIT_INDEX_FILE naming a {shape} index these lookups "
        f"answered otherwise, as (without, with): {moved!r}"
    )
