"""Refusals at the hand-offs a caller reaches from code, not from the command line.

Why this file exists
--------------------
Three entry points take scanner lists from code: ``run_ash_scan(...)``,
``ScanOptions(...)``, and the container hand-off (``run_ash_container(...)`` and
the runner command ``_assemble_run_command`` builds). Each refuses what it cannot
carry out:

- ``run_ash_scan`` refuses ``only_scanners`` beside ``add_scanners`` and beside
  the deprecated ``scanners``: ``only_scanners`` states the whole selection, and
  the other list was dropped without a word. It refuses the deprecated list beside
  ``add_scanners``, and a deprecated list that names no scanner. Each refusal has
  the usage-error code and its own words, as the command line's do.
- ``ScanOptions`` spells its exclusion list ``exclude_scanners``. The model ignores
  a keyword it does not declare, so a caller still passing the old name,
  ``excluded_scanners``, would scan with its exclusions dropped. The old name is
  refused by name, and the new one is kept.
- The container hand-off never forwards the deprecated ``--scanners``: the host
  hands those names over as ``only_scanners`` or ``add_scanners``, and so does
  ``run_ash_container`` for a direct caller
  (tests/unit/interactions/test_run_ash_container_carries_the_deprecated_list.py),
  which refuses the list beside ``only_scanners`` with a ValueError before an image
  is built. The runner command builder refuses a name in ``scanners`` with a
  ValueError before it reads anything. An empty list, which every existing caller
  passes, is accepted.

An empty ``only_scanners`` or ``add_scanners`` is refused in
tests/unit/cli/test_empty_only_list_refused.py. Its check of an empty deprecated
list, and the check of the deprecated list beside an addition in
tests/unit/core/test_legacy_scanners_spelling.py, match a phrase that another
refusal's text also holds, so the tests here compare whole texts.

No test here starts a scan, an image build, a container or any process.
``run_ash_scan`` meets a replaced ``ASHScanOrchestrator.create`` that stops it. The
container tests replace the git repository lookup, the image builds, the container
run and the runner commands, and in every test that runs code which could start a
process, a start fails before a child exists (``no_process_starts``).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest
from pydantic import ValidationError

from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from automated_security_helper.core.enums import (
    AshExitCode,
    ExecutionPhase,
    ExecutionStrategy,
)
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.interactions.run_ash_scan import (
    ScanOptions,
    run_ash_scan,
)
from automated_security_helper.utils import get_scan_set, subprocess_utils

pytestmark = pytest.mark.unit

#: run_ash_scan's refusal of only_scanners beside add_scanners.
ONLY_BESIDE_ADD = (
    "only_scanners cannot be combined with add_scanners: only_scanners already "
    "states the whole selection."
)

#: run_ash_scan's refusal of only_scanners beside the deprecated scanners list.
ONLY_BESIDE_LEGACY = (
    "only_scanners cannot be combined with scanners, which is deprecated: "
    "only_scanners already states the whole selection."
)

#: run_ash_scan's refusal of the deprecated scanners list beside add_scanners.
LEGACY_BESIDE_ADD = (
    "scanners cannot be combined with add_scanners: scanners is deprecated and "
    "states the whole selection outside precommit mode. Use only_scanners for the "
    "whole selection, or move every name to add_scanners."
)

#: run_ash_scan's refusal of a deprecated scanners list that names no scanner.
LEGACY_NAMES_NONE = (
    "scanners needs at least one value; omit it to use the configured list."
)

#: ScanOptions' refusal of its exclusion list's old keyword.
OLD_EXCLUSION_KEYWORD = (
    "ScanOptions takes exclude_scanners, not excluded_scanners: pass the "
    "exclusions as exclude_scanners."
)

#: The container hand-off's refusal of a name in the deprecated scanners list.
CONTAINER_REFUSES_LEGACY = (
    "The container hand-off never forwards --scanners: pass the names as "
    "only_scanners or add_scanners."
)

#: Variables that feed a scan's selection, its config or the container runner.
CLEARED_VARIABLES = (
    "ASH_CONFIG",
    "ASH_SOURCE_DIR",
    "ASH_OUTPUT_DIR",
    "ASH_WORKSPACE",
    "ASH_MODE",
    "ASH_IN_CONTAINER",
    "ASH_SCANNERS",
    "ASH_ONLY_SCANNERS",
    "ASH_ADD_SCANNERS",
    "ASH_EXCLUDE_SCANNERS",
    "ASH_EXCLUDED_SCANNERS",
    "ASH_IMAGE_NAME",
    "ASH_BASE_IMAGE_OVERRIDE",
    "OCI_RUNNER",
    "OCI_RUNNER_WRAPPER",
    "CI",
    "ASH_DEBUG",
    "ASH_VERBOSE",
)


class _ProcessRefused(OSError):
    """Raised where a process would start; an OSError, as a missing program's is."""


class _OrchestratorReached(Exception):
    """Raised by the replaced ASHScanOrchestrator.create: the refusal came too late."""


class _ImageBuildReached(Exception):
    """Raised by the replaced image build: the run got as far as building an image."""


class _ContainerReached(Exception):
    """Raised by the replaced container run and runner commands."""


@pytest.fixture
def no_process_starts() -> Iterator[List[Any]]:
    """Every process start fails before a child exists; yields what was asked for.

    ``subprocess.Popen._execute_child`` is where every Popen creates its child,
    whatever name or module started it (``subprocess.run``, the runners in
    ``utils/subprocess_utils.py``, a ``Popen`` imported by name), so replacing it
    on the class stops each one. ``os.system``, ``os.posix_spawn`` and
    ``os.posix_spawnp`` do not go through Popen and are replaced the same way.
    Only the command is recorded, never the environment it would carry.

    The replacements are this fixture's own and are undone when it ends, before
    the unit suite's autouse fixtures check what the test left: those checks run
    with the real Popen.
    """
    asked: List[Any] = []

    def refused_child(popen: Any, args: Any, *rest: Any, **kwargs: Any) -> None:
        asked.append(args)
        raise _ProcessRefused(f"a hand-off refusal test tried to start {args!r}")

    def refused_call(*args: Any, **kwargs: Any) -> None:
        asked.append(args[:1])
        raise _ProcessRefused(f"a hand-off refusal test tried to start {args[:1]!r}")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(subprocess.Popen, "_execute_child", refused_child)
        for name in ("system", "posix_spawn", "posix_spawnp"):
            if hasattr(os, name):
                patch.setattr(os, name, refused_call)
        yield asked


@pytest.fixture
def clean_environment(monkeypatch, tmp_path) -> Path:
    """No variable that feeds a scan, its config or the container runner, and a
    working directory of the test's own, which is returned."""
    for name in CLEARED_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    return cwd


@pytest.fixture
def orchestrator_builds(monkeypatch, clean_environment) -> List[Dict[str, Any]]:
    """ASHScanOrchestrator.create recorded and stopped; returns what it was handed."""
    reached: List[Dict[str, Any]] = []

    def stopped_create(*args: Any, **kwargs: Any):
        reached.append(kwargs)
        raise _OrchestratorReached("the run reached ASHScanOrchestrator.create")

    monkeypatch.setattr(ASHScanOrchestrator, "create", staticmethod(stopped_create))
    return reached


@pytest.fixture
def repository_lookups(monkeypatch) -> List[Path]:
    """The git repository lookup answered "no repository" without git; returns the
    directories it was asked about.

    The runner command names the scanned directory's place in its repository
    (``utils.scan_source.host_scan_source_label``), which asks
    ``get_scan_set.git_repository_root``, which runs git. The command builder
    imports that function when it runs, so replacing it on its module replaces it
    there.
    """
    asked: List[Path] = []

    def no_repository(path: Any, *args: Any, **kwargs: Any) -> None:
        asked.append(Path(path))

    monkeypatch.setattr(get_scan_set, "git_repository_root", no_repository)
    return asked


@pytest.fixture
def container_steps(
    monkeypatch, tmp_path, clean_environment, no_process_starts, repository_lookups
) -> Dict[str, List[Any]]:
    """run_ash_container with every step that would reach the host replaced.

    The runner lookup finds a path under the test's own directory, the revision is
    LOCAL, the Dockerfile is a path nothing reads and the host IDs are 1000. The
    image builds, the container run and the runner commands are recorders that
    raise, so a run that gets as far as the image build ends there, and
    run_ash_container returns the failed build as a run that was not started.
    Returns the recorded steps by name.
    """
    steps: Dict[str, List[Any]] = {"builds": [], "containers": [], "commands": []}
    runner = str(tmp_path / "no-runtime" / "docker")
    dockerfile = tmp_path / "no-build-context" / "Dockerfile"

    def build(**kwargs: Any) -> None:
        steps["builds"].append(kwargs)
        raise _ImageBuildReached("the run reached the image build")

    def run_container(cmd: List[str], *args: Any, **kwargs: Any) -> None:
        steps["containers"].append(list(cmd))
        raise _ContainerReached("the run reached the container")

    def run_command(cmd_list: List[str], *args: Any, **kwargs: Any) -> None:
        steps["commands"].append(list(cmd_list))
        raise _ContainerReached("the run started a runner command")

    monkeypatch.setattr(rac, "_find_runner", lambda name: runner)
    monkeypatch.setattr(rac, "get_ash_revision", lambda quiet=False: "LOCAL")
    monkeypatch.setattr(rac, "_find_dockerfile", lambda resolved_revision: dockerfile)
    monkeypatch.setattr(rac, "_host_is_windows", lambda: False)
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(rac, "_build_image", build)
    monkeypatch.setattr(rac, "_build_custom_image", build)
    monkeypatch.setattr(rac, "_execute_container", run_container)
    monkeypatch.setattr(rac, "run_cmd_direct", run_command)
    return steps


def _shown(exited: Optional[BaseException]) -> str:
    """What a refused run said: its message, or its exit code when it kept none."""
    if exited is None:
        return "the call returned instead of exiting"
    return str(getattr(exited, "message", "") or exited)


def _run_ash_scan(tmp_path: Path, **arguments: Any) -> Optional[BaseException]:
    """run_ash_scan over an empty source; the SystemExit it ended with, or None."""
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    try:
        run_ash_scan(
            source_dir=str(source),
            output_dir=str(tmp_path / "out"),
            strategy=ExecutionStrategy.SEQUENTIAL,
            progress=False,
            fail_on_findings=False,
            fail_on_incomplete_scanners=False,
            show_summary=False,
            quiet=True,
            color=False,
            **arguments,
        )
    except SystemExit as exited:
        return exited
    return None


def _exclusion_field() -> str:
    """ScanOptions' name for its exclusion list."""
    fields = getattr(ScanOptions, "model_fields", {})
    return "exclude_scanners" if "exclude_scanners" in fields else "excluded_scanners"


def _assembled(tmp_path: Path, **overrides: Any) -> List[str]:
    """The runner command, built from one fixed set of arguments.

    A source directory and an output directory beside it, no config, no wrapper,
    and a runner path under the test's own directory, which nothing runs.
    """
    source = tmp_path / "src"
    output = tmp_path / "out"
    source.mkdir(exist_ok=True)
    output.mkdir(exist_ok=True)
    arguments: Dict[str, Any] = {
        "oci_command_prefix": [],
        "resolved_oci_runner": str(tmp_path / "no-runtime" / "docker"),
        "image_name": "automated-security-helper:non-root",
        "source_dir": source,
        "output_dir": output,
        "offline": False,
        "debug": False,
        "color": False,
        "quiet": False,
        "progress": False,
        "verbose": False,
        "simple": False,
        "python_based_plugins_only": False,
        "cleanup": False,
        "inspect": False,
        "fail_on_findings": None,
        "phases": [ExecutionPhase.SCAN],
        "exclude_scanners": [],
        "output_formats": [],
        "config": None,
        "config_overrides": [],
        "existing_results": None,
        "ash_plugin_modules": [],
        "strategy": ExecutionStrategy.PARALLEL,
        "ctx": None,
    }
    arguments.update(overrides)
    return rac._assemble_run_command(**arguments)


def _run_container(tmp_path: Path, **arguments: Any) -> Any:
    """run_ash_container over an empty source and an output directory beside it."""
    source = tmp_path / "src"
    output = tmp_path / "out"
    source.mkdir(exist_ok=True)
    output.mkdir(exist_ok=True)
    return rac.run_ash_container(
        source_dir=str(source),
        output_dir=str(output),
        quiet=True,
        progress=False,
        color=False,
        **arguments,
    )


class TestRunAshScanRefusesListsThatContradictEachOther:
    @pytest.mark.parametrize(
        "arguments, refusal",
        [
            (
                {"only_scanners": ["stub-alpha"], "add_scanners": ["stub-beta"]},
                ONLY_BESIDE_ADD,
            ),
            (
                {"only_scanners": ["stub-alpha"], "scanners": ["stub-beta"]},
                ONLY_BESIDE_LEGACY,
            ),
            (
                {"scanners": ["stub-alpha"], "add_scanners": ["stub-beta"]},
                LEGACY_BESIDE_ADD,
            ),
            ({"scanners": [" , "]}, LEGACY_NAMES_NONE),
        ],
        ids=["only-with-add", "only-with-legacy", "legacy-with-add", "legacy-no-name"],
    )
    def test_refused_in_its_own_words_before_the_orchestrator_is_built(
        self, tmp_path, orchestrator_builds, no_process_starts, arguments, refusal
    ):
        """run_ash_scan refuses a call whose lists contradict each other, or whose
        deprecated list names no scanner, with the usage-error code and the whole
        text of that refusal, before the orchestrator is built.

        The whole text is compared because two of these
        refusals hold another one's words: "scanners cannot be combined with
        add_scanners" is inside the refusal of only_scanners beside add_scanners,
        and "scanners needs at least one value" is inside the refusals of an empty
        only_scanners and an empty add_scanners.
        """
        exited = _run_ash_scan(tmp_path, **arguments)

        assert orchestrator_builds == [], (
            f"the run reached the orchestrator with {arguments!r}"
        )
        assert isinstance(exited, SystemExit), _shown(exited)
        assert exited.code == ASH_EXIT_USAGE_ERROR, _shown(exited)
        assert getattr(exited, "message", None) == refusal
        assert no_process_starts == []

    def test_control_an_exclusion_beside_the_only_list_reaches_the_orchestrator(
        self, tmp_path, orchestrator_builds, no_process_starts
    ):
        """Control: exclusions beside only_scanners contradict nothing, since they
        leave names out of the stated list, so the call is not refused here. It
        reaches the replaced create once, with the exclusions, and the stopped
        create ends the run as a scan error.
        """
        exited = _run_ash_scan(
            tmp_path, only_scanners=["stub-alpha"], exclude_scanners=["stub-beta"]
        )

        assert len(orchestrator_builds) == 1, _shown(exited)
        assert orchestrator_builds[0]["excluded_scanners"] == ["stub-beta"]
        assert isinstance(exited, SystemExit), _shown(exited)
        assert exited.code == AshExitCode.SCAN_ERRORS, _shown(exited)
        assert no_process_starts == []


class TestScanOptionsSpellsItsExclusionsExcludeScanners:
    @pytest.mark.parametrize("given", [["stub-beta"], []], ids=["names", "empty"])
    def test_the_old_keyword_is_refused_by_name(self, tmp_path, given):
        """ScanOptions refuses the old keyword, excluded_scanners, whatever list it
        carries, with a validation error that names the new one. A caller the
        rename missed fails where it builds the options, instead of scanning with
        its exclusions dropped.
        """
        with pytest.raises(ValidationError) as raised:
            ScanOptions(
                source_dir=tmp_path / "src",
                output_dir=tmp_path / "out",
                excluded_scanners=given,
            )

        errors = raised.value.errors()
        assert len(errors) == 1, errors
        assert errors[0]["type"] == "value_error", errors
        assert errors[0]["msg"].endswith(OLD_EXCLUSION_KEYWORD), errors

    def test_the_new_keyword_keeps_its_names(self, tmp_path):
        """ScanOptions keeps the exclusions given as exclude_scanners."""
        options = ScanOptions(
            source_dir=tmp_path / "src",
            output_dir=tmp_path / "out",
            exclude_scanners=["stub-beta"],
        )

        kept = getattr(options, "exclude_scanners", "no exclude_scanners attribute")
        assert kept == ["stub-beta"], (
            "the exclusions were dropped: excluded_scanners is "
            f"{getattr(options, 'excluded_scanners', None)!r}"
        )

    @pytest.mark.parametrize("pass_none", [False, True], ids=["neither", "none"])
    def test_control_no_exclusions_unless_some_are_given(self, tmp_path, pass_none):
        """Control: with no exclusion list, or None, nothing is excluded. The
        field's default is empty, and None reads as an empty list.
        """
        name = _exclusion_field()
        options = ScanOptions(
            source_dir=tmp_path / "src",
            output_dir=tmp_path / "out",
            **({name: None} if pass_none else {}),
        )

        assert getattr(options, name) == []


class TestTheContainerHandOffRefusesTheDeprecatedList:
    def test_the_command_builder_refuses_a_name_before_it_reads_anything(
        self, tmp_path, clean_environment, no_process_starts, repository_lookups
    ):
        """_assemble_run_command refuses a name in scanners before it reads
        anything, with a plain ValueError: the container is never handed
        --scanners. Plain, because ContainerInputError, the error of an input the
        container cannot be given, is a ValueError too, and its callers turn it
        into an exit-3 refusal of the scan.

        Nothing can start here: the git repository lookup the builder makes is the
        test's recorder, and every process start fails before a child exists.
        """
        with pytest.raises(ValueError) as raised:
            _assembled(tmp_path, scanners=["stub-beta"])

        assert type(raised.value) is ValueError, repr(raised.value)
        assert str(raised.value) == CONTAINER_REFUSES_LEGACY
        assert repository_lookups == []
        assert no_process_starts == []

    @pytest.mark.parametrize("empty", [[], ()], ids=["empty-list", "empty-tuple"])
    def test_control_the_command_builder_takes_an_empty_list(
        self, tmp_path, clean_environment, no_process_starts, repository_lookups, empty
    ):
        """Control: an empty scanners, the list every existing caller passes or
        the empty tuple the parameter defaults to, is accepted, and the command
        carries no --scanners. The one repository lookup
        recorded is the builder's own, answered by the test's recorder, which is
        how the builder never runs git here; no process start is asked for.
        """
        cmd = _assembled(tmp_path, scanners=empty)

        assert isinstance(cmd, list), cmd
        assert "--scanners" not in cmd, cmd
        assert len(repository_lookups) == 1, repository_lookups
        assert no_process_starts == []

    def test_run_ash_container_refuses_a_name_before_any_image_build(
        self, tmp_path, container_steps, no_process_starts
    ):
        """run_ash_container refuses a name in scanners beside only_scanners with a
        plain ValueError, in run_ash_scan's words for the pair, before it builds
        anything, so a direct caller is refused before an image build rather than
        after it. A name in scanners alone is handed over as only_scanners or
        add_scanners instead
        (tests/unit/interactions/test_run_ash_container_carries_the_deprecated_list.py).

        Nothing can start here: the runner lookup, the revision, the Dockerfile
        and the host IDs are stand-ins, the image builds, the container run and the
        runner commands are recorders that raise, and every process start fails
        before a child exists.
        """
        with pytest.raises(ValueError) as raised:
            _run_container(
                tmp_path, only_scanners=["stub-alpha"], scanners=["stub-beta"]
            )

        assert type(raised.value) is ValueError, repr(raised.value)
        assert str(raised.value) == ONLY_BESIDE_LEGACY
        assert container_steps == {"builds": [], "containers": [], "commands": []}
        assert no_process_starts == []

    @pytest.mark.parametrize("scanners", [None, []], ids=["default", "empty-list"])
    def test_control_with_no_name_the_run_reaches_the_image_build(
        self, tmp_path, container_steps, no_process_starts, scanners
    ):
        """Control: with scanners left at its default or empty, the run passes
        every check before the build and reaches the image build once, where the
        test's recorder stops it. The result is a run that was not started, and no
        container ran. So the stand-ins carry a run to the build, and the pair is
        what the refusal above stops.

        Nothing can start here, as in the test above.
        """
        result = _run_container(tmp_path, scanners=scanners)

        assert len(container_steps["builds"]) == 1, result
        assert container_steps["containers"] == []
        assert container_steps["commands"] == []
        assert rac.container_was_started(result) is False
        assert no_process_starts == []
