# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The rules that make a snapshot change a decision rather than a side effect.

Four properties, each with a negative control so a check that has stopped seeing
anything cannot pass by default:

* nothing CI runs passes syrupy's update or warn-unused flags (either would turn a
  failing snapshot into a rewritten or ignored one), with one exception: the single
  ``--snapshot-warn-unused`` in the "Run PyTest" step of
  ``.github/actions/run-unit-tests/action.yml``, which the step passes for a sharded leg
  only. A shard collects part of the tier, so the other shards' snapshot files are unused
  by construction and syrupy would fail a leg whose tests all passed; a whole-tier run
  keeps syrupy's failing default (tests/unit/test_unit_test_step_gates.py pins which
  legs get the flag);
* every snapshot file maps to a test module that exists, which syrupy cannot check for a
  module that was deleted or renamed;
* .github/scripts/check-snapshot-trailers.py rejects a golden change whose commit has no
  ``Snapshot-Update:`` trailer;
* a CI command that passes one of the switches that select a runtime snapshot module
  (the values of ``_RUNTIME_SNAPSHOT_MARKERS`` in tests/conftest.py) passes
  ``--run-integration`` too. Those modules carry the integration or e2e marker, so the
  switch alone selects a module, runs none of its tests, and its snapshot is never
  compared.
"""

from __future__ import annotations

import ast
import fnmatch
import functools
import importlib.util
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from types import ModuleType

import pytest
import yaml

from tests.utils.helpers import iter_repo_files

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / ".github/scripts/check-snapshot-trailers.py"


@pytest.fixture(scope="module")
def trailers() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_snapshot_trailers", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves string annotations through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# No CI path may pass the flags that defeat snapshots
# ---------------------------------------------------------------------------

# Prefix match, so --snapshot-update-new-only and any other --snapshot-update-* are
# caught by the first alternative.
_BANNED = re.compile(r"--snapshot-(?:update|warn-unused)")

# A `#` at line start or after whitespace starts a comment in YAML, shell, Python, TOML
# and INI. Comments are stripped so a note explaining the rule does not trip it; nothing
# a comment says is executed.
_COMMENT = re.compile(r"(?:^|\s)#.*$", re.MULTILINE)


def banned_flags(text: str) -> list[str]:
    return _BANNED.findall(_COMMENT.sub("", text))


# The one place CI may pass --snapshot-warn-unused: the composite action that runs a tier,
# in its "Run PyTest" step, once, and only on a sharded leg (the step's own condition).
_WARN_UNUSED = "--snapshot-warn-unused"
_ADMITTED_FILE = ".github/actions/run-unit-tests/action.yml"
_ADMITTED_STEP = "Run PyTest"


def _step_run(text: str, name: str) -> str:
    steps = yaml.safe_load(text)["runs"]["steps"]
    runs = [str(step.get("run", "")) for step in steps if step.get("name") == name]
    assert len(runs) == 1, f"expected one step named {name!r}, found {len(runs)}"
    return runs[0]


def banned_flags_in_ci_file(rel_path: str, text: str) -> list[str]:
    """The banned flags in a CI file, less the one the policy admits.

    Only ``_ADMITTED_FILE`` is looked at for the exception, and in it one
    ``--snapshot-warn-unused`` is dropped from the findings, and only when the
    ``_ADMITTED_STEP`` step's ``run`` holds one. A second occurrence anywhere in the
    file (in that step or another), any ``--snapshot-update`` and the same text under
    another path stay findings. A file without exactly one step of that name raises, so
    renaming the step reads red.
    """
    found = banned_flags(text)
    if rel_path != _ADMITTED_FILE:
        return found
    in_step = banned_flags(_step_run(text, _ADMITTED_STEP))
    if _WARN_UNUSED in in_step and _WARN_UNUSED in found:
        found.remove(_WARN_UNUSED)
    return found


# Everything CI executes or configures pytest from. .github/ is scanned whole (workflows,
# composite actions, the scripts they call); scripts/ because CI runs some of it.
_CONFIG_FILES = (
    "pytest.ini",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "noxfile.py",
    "Makefile",
    ".pre-commit-config.yaml",
)


def _ci_files() -> list[Path]:
    # __pycache__ is skipped: other xdist workers write .pyc files there (this module
    # imports a script from .github/scripts), and a half-written one can vanish mid-scan.
    files = [
        p
        for top in (".github", "scripts")
        for p in (REPO_ROOT / top).rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    ]
    files += [
        REPO_ROOT / name for name in _CONFIG_FILES if (REPO_ROOT / name).is_file()
    ]
    return files


@pytest.mark.unit
def test_banned_flag_scanner_detects_an_invocation() -> None:
    # Negative control: the forms a workflow would actually use are found.
    assert banned_flags("run: uv run pytest tests --snapshot-update")
    assert banned_flags("addopts = -n auto --snapshot-update-new-only")
    assert banned_flags('args: ["--snapshot-warn-unused"]')
    assert not banned_flags("# never pass --snapshot-update in CI")
    assert not banned_flags("run: uv run pytest tests/snapshot")


@pytest.mark.unit
def test_no_ci_file_passes_snapshot_update_or_warn_unused() -> None:
    files = _ci_files()
    assert any(p.name == "ash-unified-ci.yml" for p in files), "scanned the wrong tree"
    offenders = {}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        relative = path.relative_to(REPO_ROOT).as_posix()
        found = banned_flags_in_ci_file(relative, text)
        if found:
            offenders[relative] = found
    assert offenders == {}, (
        "CI must never update or ignore snapshots, except for the one warn-unused flag "
        f"of the {_ADMITTED_STEP!r} step in {_ADMITTED_FILE}; a failing snapshot is "
        f"fixed locally and committed with a Snapshot-Update trailer. Found: {offenders}"
    )


@pytest.mark.unit
def test_the_sharded_integration_suite_holds_no_snapshot() -> None:
    """No syrupy snapshot lives under tests/integration, the one sharded suite that
    runs without ``-m``.

    The standalone integration-test job runs tests/integration in ASH_TEST_SHARD
    shards with no marker expression, so a shard selects every test it collects --
    the case where syrupy reports the other shards' snapshot files as unused and
    fails a leg whose tests all passed (the admitted flag's rationale, the module
    docstring). That job passes no ``--snapshot-warn-unused``: this policy admits
    exactly one such flag, in the "Run PyTest" step of run-unit-tests, and a second
    un-audited site would be the thing the scan above exists to refuse. The suite
    stays safe by holding no snapshots instead. If this fails because a snapshot
    was added under tests/integration, do not add the flag to the workflow: give
    the test to a tier that runs through the admitted step (the unit or snapshot
    suites), or widen ``_ADMITTED_FILE``/``_ADMITTED_STEP`` deliberately, here,
    with the same audit the existing exception carries.
    """
    integration = REPO_ROOT / "tests" / "integration"
    found = sorted(
        p.relative_to(REPO_ROOT).as_posix()
        for p in integration.rglob("*")
        if p.name == "__snapshots__" or p.suffix == ".ambr"
    )
    assert found == [], (
        "a syrupy snapshot under tests/integration would be reported unused by the "
        f"standalone job's other shards; see this test's docstring. Found: {found}"
    )
    # Positive control: the same scan finds the snapshot tier's directories.
    control = list((REPO_ROOT / "tests" / "snapshot").rglob("__snapshots__"))
    assert control, "the scan found no snapshot directory anywhere: scanner is blind"


@pytest.mark.unit
def test_the_one_admitted_flag_is_admitted_in_one_step_of_one_file_only() -> None:
    real = (REPO_ROOT / _ADMITTED_FILE).read_text(encoding="utf-8")
    # The scanner sees the real flag, and the exception takes exactly that one away.
    assert banned_flags(real) == [_WARN_UNUSED]
    assert banned_flags_in_ci_file(_ADMITTED_FILE, real) == []

    # An update flag in the admitted step is not admitted.
    array_end = f"{_WARN_UNUSED})"
    assert real.count(array_end) == 1
    planted = real.replace(array_end, f"{_WARN_UNUSED} --snapshot-update)")
    assert banned_flags_in_ci_file(_ADMITTED_FILE, planted) == ["--snapshot-update"]

    # A second warn-unused in the admitted step stays a finding.
    planted = real.replace(array_end, f"{_WARN_UNUSED} {_WARN_UNUSED})")
    assert banned_flags_in_ci_file(_ADMITTED_FILE, planted) == [_WARN_UNUSED]

    # A warn-unused in another step of the same file stays a finding.
    planted = real + (
        "\n    - name: Another step\n      shell: bash\n"
        f"      run: uv run pytest {_WARN_UNUSED}\n"
    )
    assert yaml.safe_load(planted)["runs"]["steps"][-1]["name"] == "Another step"
    assert banned_flags_in_ci_file(_ADMITTED_FILE, planted) == [_WARN_UNUSED]

    # The same text under another path is not admitted.
    assert banned_flags_in_ci_file(".github/workflows/x.yml", real) == [_WARN_UNUSED]
    assert banned_flags_in_ci_file("scripts/run-tests.sh", real) == [_WARN_UNUSED]

    # With the step renamed, the exception has nothing to attach to.
    step_line = f"    - name: {_ADMITTED_STEP}\n"
    assert real.count(step_line) == 1
    renamed = real.replace(step_line, "    - name: Run the tests\n")
    with pytest.raises(AssertionError, match="expected one step named"):
        banned_flags_in_ci_file(_ADMITTED_FILE, renamed)


# ---------------------------------------------------------------------------
# A runtime snapshot module needs --run-integration beside its own switch
# ---------------------------------------------------------------------------

# tests/conftest.py deselects a runtime snapshot module unless the switch for its marker
# is given (the values of _RUNTIME_SNAPSHOT_MARKERS), and then skips every item that
# carries the integration or e2e marker unless --run-integration is given too. The
# modules carry one of those two markers, so a command with the switch alone selects a
# module and runs none of its tests.
_RUN_INTEGRATION = re.compile(r"(?<![\w-])--run-integration(?![\w-])")

# A backslash at the end of a line continues the command on the next one.
_CONTINUATION = re.compile(r"\\\n[ \t]*")

# Where CI commands are written: the workflows and the composite actions they call.
_WORKFLOW_ROOTS = (".github/workflows/", ".github/actions/")


@functools.cache
def _runtime_switches() -> tuple[str, ...]:
    """The switches of ``_RUNTIME_SNAPSHOT_MARKERS``, read from tests/conftest.py."""
    tree = ast.parse((REPO_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if "_RUNTIME_SNAPSHOT_MARKERS" in names:
                switches = tuple(ast.literal_eval(node.value).values())
                assert switches, "_RUNTIME_SNAPSHOT_MARKERS is empty"
                return switches
    raise AssertionError("tests/conftest.py has no _RUNTIME_SNAPSHOT_MARKERS")


def runtime_commands(text: str) -> list[str]:
    """Each command in ``text`` that passes one of the runtime switches.

    A command is one line once the comments are dropped and each backslash-newline is
    joined, which is how a shell reads the multi-line ``pytest`` invocations of a
    workflow.
    """
    named = "|".join(re.escape(switch) for switch in _runtime_switches())
    passes_one = re.compile(rf"(?<![\w-])(?:{named})(?![\w-])")
    lines = _CONTINUATION.sub(" ", _COMMENT.sub("", text)).splitlines()
    return [" ".join(line.split()) for line in lines if passes_one.search(line)]


def commands_lacking_run_integration(text: str) -> list[str]:
    return [
        command
        for command in runtime_commands(text)
        if not _RUN_INTEGRATION.search(command)
    ]


def _workflow_and_action_files() -> list[Path]:
    files = []
    for path in _ci_files():
        relative = path.relative_to(REPO_ROOT).as_posix()
        if path.suffix in (".yml", ".yaml") and relative.startswith(_WORKFLOW_ROOTS):
            files.append(path)
    return files


@pytest.mark.unit
def test_the_scanner_finds_a_runtime_command_without_run_integration() -> None:
    # Negative control: the forms a workflow would actually use are found, for every
    # switch the collection hook knows, and the look-alikes are not.
    assert "--run-nix-snapshots" in _runtime_switches()
    for switch in _runtime_switches():
        step = (
            "      run: |\n"
            "        uv run pytest \\\n"
            "          tests/x.py \\\n"
            f"          {switch} --no-cov\n"
        )
        command = f"uv run pytest tests/x.py {switch} --no-cov"
        assert commands_lacking_run_integration(step) == [command]
        with_it = step.replace(f"{switch} ", f"{switch} --run-integration ")
        assert commands_lacking_run_integration(with_it) == []
        ahead = step.replace("pytest \\\n", "pytest --run-integration \\\n")
        assert commands_lacking_run_integration(ahead) == []
        quoted = f'      run: uv run pytest tests/x.py "{switch}"\n'
        assert len(commands_lacking_run_integration(quoted)) == 1
        note = f"        # pass {switch} to select the module\n"
        assert runtime_commands(note) == []
        assert runtime_commands(step.replace(switch, "--run-other")) == []
        assert runtime_commands(step.replace(switch, f"{switch}-x")) == []


@pytest.mark.unit
def test_ci_commands_with_a_runtime_switch_also_pass_run_integration() -> None:
    files = _workflow_and_action_files()
    assert any(p.name == "ash-unified-ci.yml" for p in files), "scanned the wrong tree"
    offenders = {}
    seen: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        seen += runtime_commands(text)
        found = commands_lacking_run_integration(text)
        if found:
            offenders[path.relative_to(REPO_ROOT).as_posix()] = found
    assert seen, "no CI command passes a runtime switch: the scan is blind"
    # The scan finds a command by its switch, so a step that stopped passing its own
    # would leave nothing to check. The Nix-mode step is required by its switch.
    passes_nix_switch = re.compile(r"(?<![\w-])--run-nix-snapshots(?![\w-])")
    assert any(passes_nix_switch.search(command) for command in seen), (
        "no CI command passes --run-nix-snapshots: the step that runs the Nix-mode "
        "snapshot module is missing, or the scan no longer finds it"
    )
    assert offenders == {}, (
        "a command that passes a runtime snapshot switch must pass --run-integration "
        "too: tests/conftest.py skips the integration and e2e modules the switches "
        "select unless it is given, so the command selects them and runs none of "
        f"their tests. Found: {offenders}"
    )


# ---------------------------------------------------------------------------
# Orphaned snapshots
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_every_snapshot_belongs_to_an_existing_test_module(trailers) -> None:
    assert trailers.find_orphans(REPO_ROOT) == []


def _git_init(path: Path) -> None:
    """find_orphans reads the tree through git, so a synthetic tree has to be a repo."""
    subprocess.run(["git", "init", "-q", str(path)], check=True)


@pytest.mark.integration
def test_orphan_check_reports_a_deleted_module(trailers, tmp_path: Path) -> None:
    _git_init(tmp_path)
    snaps = tmp_path / "tests/x/__snapshots__"
    (snaps / "test_kept").mkdir(parents=True)
    (snaps / "test_kept/case.md").write_text("x")
    (tmp_path / "tests/x/test_kept.py").write_text("")
    assert trailers.find_orphans(tmp_path) == []

    (snaps / "test_deleted.ambr").write_text("x")
    (snaps / "test_renamed").mkdir()
    (snaps / "test_renamed/case.json").write_text("x")
    (tmp_path / "tests/y/__snapshots__").mkdir(parents=True)
    problems = "\n".join(trailers.find_orphans(tmp_path))
    assert "test_deleted.ambr belongs to test_deleted.py" in problems
    assert "test_renamed belongs to test_renamed.py" in problems
    assert "tests/y/__snapshots__/ is empty" in problems


@pytest.mark.integration
def test_orphan_check_counts_tracked_and_untracked_but_not_ignored(
    trailers, tmp_path: Path
) -> None:
    """The tree is what git counts: tracked, untracked, never ignored.

    tests/pytest-temp is ignored, and other test workers create and remove
    directories there while this runs on the real checkout, so the check must not
    look inside it. A snapshot that is committed and one that is not yet added are
    both checked.
    """
    _git_init(tmp_path)
    (tmp_path / ".gitignore").write_text("tests/pytest-temp/\n")
    snaps = tmp_path / "tests/x/__snapshots__"
    snaps.mkdir(parents=True)
    (tmp_path / "tests/x/test_kept.py").write_text("")
    (snaps / "test_committed_orphan.ambr").write_text("x")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    (snaps / "test_new_orphan.ambr").write_text("x")
    scratch = tmp_path / "tests/pytest-temp/worker"
    (scratch / "__snapshots__").mkdir(parents=True)
    (scratch / "__snapshots__/test_scratch.ambr").write_text("x")
    (scratch / "empty/__snapshots__").mkdir(parents=True)

    problems = "\n".join(trailers.find_orphans(tmp_path))

    assert "test_committed_orphan.ambr belongs to" in problems
    assert "test_new_orphan.ambr belongs to" in problems
    assert "pytest-temp" not in problems


@pytest.mark.integration
def test_orphan_check_refuses_a_tree_git_cannot_read(
    trailers, tmp_path: Path, monkeypatch
) -> None:
    """A tree git cannot list is an error, not a tree with no snapshots in it."""
    plain = tmp_path / "plain"
    (plain / "tests/x/__snapshots__").mkdir(parents=True)
    # Stop git searching above tmp_path, so an enclosing repository cannot answer.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    with pytest.raises(trailers.GitError):
        trailers.find_orphans(plain)


# ---------------------------------------------------------------------------
# check-snapshot-trailers.py
# ---------------------------------------------------------------------------


@pytest.fixture
def repo(trailers, tmp_path: Path):
    return trailers._Repo(tmp_path / "repo")


@pytest.mark.integration
def test_self_test_passes(trailers, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert trailers.self_test() == 0


# Characters a Windows file name cannot hold, plus the separators. ``\`` is a separator
# there, so a name holding one silently becomes a directory, then fails on the ``"``.
_NTFS_FORBIDDEN = re.compile(r'[<>:"|?*\\\x00-\x1f]')


@pytest.mark.integration
def test_self_test_writes_only_names_a_windows_checkout_can_hold(
    trailers, tmp_path: Path, monkeypatch
) -> None:
    """The self-test runs on the Windows unit-test legs too.

    A case that needs a path NTFS refuses (``"``, ``\\``, a trailing dot or space)
    must build that commit from git objects rather than write the name to the working
    tree. This makes every working-tree write behave as NTFS does, so the Linux and
    macOS legs catch such a case before it fails only on Windows.
    """
    real_write = trailers._Repo.write

    def ntfs_write(self, rel: str, text: str) -> None:
        for part in PurePosixPath(rel).parts:
            if _NTFS_FORBIDDEN.search(part) or part.endswith((" ", ".")):
                raise OSError(f"NTFS cannot hold the name {part!r} in {rel!r}")
        real_write(self, rel, text)

    monkeypatch.setattr(trailers._Repo, "write", ntfs_write)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert trailers.self_test() == 0


@pytest.mark.integration
def test_golden_change_without_trailer_fails(trailers, repo, capsys) -> None:
    # NEGATIVE CONTROL: the check exists to produce this failure.
    path = "tests/snapshot/__snapshots__/test_cli/summary.md"
    repo.write(path, "new output\n")
    repo.commit("feat(cli): change the summary")

    rng = trailers.Range(repo.base, "HEAD", "test")
    assert trailers.run_check(repo.path, rng) == 1
    out = capsys.readouterr().out
    assert f"::error file={path}::" in out
    assert "git commit --amend --no-edit --trailer" in out


@pytest.mark.integration
def test_golden_change_with_trailer_passes(trailers, repo) -> None:
    repo.write("tests/snapshot/__snapshots__/test_cli.ambr", "new\n")
    repo.commit("feat(cli): change\n\nSnapshot-Update: the summary gained a column")
    assert trailers.run_check(repo.path, trailers.Range(repo.base, "HEAD", "t")) == 0


@pytest.mark.integration
def test_fix_for_an_older_commit_is_a_rebase(trailers, repo, capsys) -> None:
    path = "tests/snapshot/__snapshots__/test_cli.ambr"
    repo.write(path, "new\n")
    repo.commit("feat: change")
    repo.write("other.txt", "x\n")
    repo.commit("chore: later")
    assert trailers.run_check(repo.path, trailers.Range(repo.base, "HEAD", "t")) == 1
    out = capsys.readouterr().out
    assert f"git rebase $(git merge-base {repo.base} HEAD) --exec" in out
    assert f"git diff-tree --quiet HEAD^ HEAD -- {path}" in out


_MCP_TOOL_REFERENCE = (
    "ash-agent-plugins/agentic-coding/transpiler/_base/references/tool-reference.md"
)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("path", "golden"),
    [
        ("tests/snapshot/__snapshots__/test_cli.ambr", True),
        ("tests/snapshot/__snapshots__/test_cli/summary.md", True),
        (".github/actions/validate-mcp/tool_surface.golden.json", True),
        ("automated_security_helper/schemas/AshConfig.json", True),
        ("docs/content/docs/cli-reference-generated.md", False),
        ("docs/content/reference/cli.md", True),
        ("docs/content/reference/environment-variables.md", True),
        ("docs/content/reference/configuration.md", True),
        ("docs/content/reference/scanners.md", True),
        ("docs/content/reference/reporters.md", True),
        ("docs/content/reference/converters.md", True),
        ("docs/content/reference/mcp-tools.md", True),
        ("docs/content/reference/index.md", False),
        (_MCP_TOOL_REFERENCE, True),
        ("tests/snapshot/test_cli.py", False),
        ("docs/content/docs/cli-reference.md", False),
        ("automated_security_helper/schemas/generate_schemas.py", False),
        ("automated_security_helper/schemas/ocsf/x.json", False),
        ("skills/ash-mcp/references/tool-reference.md", False),
    ],
)
def test_golden_set(trailers, path: str, golden: bool) -> None:
    assert bool(trailers.golden_reason(path)) is golden


@pytest.mark.unit
def test_golden_set_names_files_that_exist(trailers) -> None:
    # A golden pattern that matches nothing in the tree is a typo that silently exempts
    # the file it meant.
    #
    # Listed with iter_repo_files rather than REPO_ROOT.glob, which
    # tests/unit/test_repo_walkers_skip_scratch.py forbids (a walk from the root can
    # descend into another xdist worker's scratch dir as it is removed). Every GOLDEN
    # pattern globs a file name inside a literal directory, so only that directory is
    # listed, and the name is matched the way golden_reason matches a component.
    for pattern, _ in trailers.GOLDEN:
        if pattern == "__snapshots__":
            continue
        pattern_path = PurePosixPath(pattern)
        assert not any(c in str(pattern_path.parent) for c in "*?["), (
            f"{pattern}: a glob in a directory part needs a different existence check"
        )
        directory = REPO_ROOT / pattern_path.parent
        names = [p.name for p in iter_repo_files(directory) if p.parent == directory]
        assert any(fnmatch.fnmatchcase(name, pattern_path.name) for name in names), (
            f"{pattern} matches no file"
        )


@pytest.mark.integration
def test_squash_sections_expose_mid_message_trailers(trailers, repo) -> None:
    message = (
        "feat: x (#1)\n\n"
        "* feat: first\n\nbody\n\nSnapshot-Update: first reason\n\n"
        "* fix: second\n\nSigned-off-by: a <a@example.invalid>\n"
    )
    sections = trailers.message_sections(message)
    assert sections[0] == message
    assert len(sections) == 3
    assert trailers.snapshot_reasons(repo.path, message) == ["first reason"]
    # The same trailer is invisible to git when the message is read whole.
    whole = trailers.parse_trailers(repo.path, message)
    assert ("Snapshot-Update", "first reason") not in whole
