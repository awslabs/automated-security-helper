"""A selection list that was given but names no scanner is refused, never read as "every".

Why this file exists
--------------------
``--only-scanners ","`` (or ``run_ash_scan(only_scanners=[])``) names no scanner.
Read as "not given" it would run every scanner, the opposite of what an
``--only-scanners`` asked for; read as an empty allowlist it reaches the engine,
whose empty list also means "every scanner". So a list that was given and splits
to nothing (commas, spaces, empty names) is refused where it enters, with the usage
error code and "<spelling> needs at least one value; omit it to use the configured
list.", in the spelling the caller used: the flag, the API parameter, or the
environment variable followed by "(set in the environment)". The add and legacy
lists are refused the same way.

The API tests replace ``ASHScanOrchestrator.create`` with a recorder that raises,
and the registry's scanners with stubs whose scan is refused, so a list that is not
refused stops at that recorder and never reaches a scan; the command-line tests
replace the command's ``run_ash_scan`` with a recorder.
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from automated_security_helper.core.enums import AshExitCode

pytestmark = pytest.mark.unit

#: What every refusal of an empty list says after the spelling.
NEEDS_A_VALUE = "needs at least one value; omit it to use the configured list."


class _OrchestratorReached(Exception):
    """Raised by the replaced ASHScanOrchestrator.create: the refusal came too late."""


@pytest.fixture
def orchestrator_builds(monkeypatch, tmp_path) -> List[Dict[str, Any]]:
    """ASHScanOrchestrator.create recorded and stopped; returns what it was handed.

    The registry holds stub scanners and the scan itself raises too, so a run that
    reached a scan by some other way than ``create`` still starts no scanner.
    """
    from automated_security_helper.core.orchestrator import ASHScanOrchestrator
    from tests.utils.stub_scanner_registry import (
        SELECTION_VARIABLES,
        UNIVERSE,
        install_stub_scanners,
    )

    for name in SELECTION_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    install_stub_scanners(monkeypatch, UNIVERSE)
    reached: List[Dict[str, Any]] = []

    def stopped_create(*args: Any, **kwargs: Any):
        reached.append(kwargs)
        raise _OrchestratorReached("the run reached ASHScanOrchestrator.create")

    def refused_scan(*args: Any, **kwargs: Any):
        raise _OrchestratorReached("the run reached ASHScanOrchestrator.execute_scan")

    monkeypatch.setattr(ASHScanOrchestrator, "create", staticmethod(stopped_create))
    monkeypatch.setattr(ASHScanOrchestrator, "execute_scan", refused_scan)
    return reached


def _run_ash_scan(tmp_path, **arguments: Any):
    """run_ash_scan over an empty source; the SystemExit it ended with, or None."""
    from automated_security_helper.core.enums import ExecutionStrategy
    from automated_security_helper.interactions.run_ash_scan import run_ash_scan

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


@pytest.fixture
def command_line(monkeypatch, tmp_path) -> List[Dict[str, Any]]:
    """The command line with run_ash_scan recorded; returns the recorded calls."""
    from tests.utils.stub_scanner_registry import (
        clean_command_line,
        forwarded_to_the_engine,
    )

    clean_command_line(monkeypatch, tmp_path)
    (tmp_path / "src").mkdir(exist_ok=True)
    return forwarded_to_the_engine(monkeypatch)


def _scan_fs(*args: str):
    from tests.utils.stub_scanner_registry import invoke_scan

    return invoke_scan("fs", "src", "--output-dir", "out", "--no-progress", *args)


class TestTheApiRefusesAGivenListThatNamesNoScanner:
    @pytest.mark.parametrize(
        "parameter, given",
        [
            ("only_scanners", []),
            ("only_scanners", [""]),
            ("only_scanners", [" , "]),
            ("add_scanners", [""]),
            ("add_scanners", [" , "]),
            ("scanners", [""]),
            ("scanners", [" , "]),
        ],
        ids=[
            "only-empty-list",
            "only-empty-name",
            "only-comma",
            "add-empty-name",
            "add-comma",
            "legacy-empty-name",
            "legacy-comma",
        ],
    )
    def test_refused_before_the_orchestrator_is_built(
        self, tmp_path, orchestrator_builds, parameter, given
    ):
        """The list is refused before ASHScanOrchestrator.create is reached."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        exited = _run_ash_scan(tmp_path, **{parameter: given})

        assert orchestrator_builds == [], (
            f"the run reached the orchestrator with {parameter}={given!r}"
        )
        assert exited is not None
        assert exited.code == ASH_EXIT_USAGE_ERROR, refusal_text(exited)
        assert f"{parameter} {NEEDS_A_VALUE}" in words(refusal_text(exited))

    def test_control_a_list_naming_a_scanner_reaches_the_orchestrator(
        self, tmp_path, orchestrator_builds
    ):
        """Control: a list that names a scanner is not refused here; the replaced
        create is reached once."""
        exited = _run_ash_scan(tmp_path, only_scanners=["stub-beta"])

        assert len(orchestrator_builds) == 1
        assert exited is not None and exited.code == AshExitCode.SCAN_ERRORS


class TestTheCommandLineRefusesAGivenListThatNamesNoScanner:
    @pytest.mark.parametrize(
        "spelling, value",
        [
            ("--only-scanners", ","),
            ("--only-scanners", ""),
            ("--only-scanners", " , "),
            ("--add-scanners", ","),
            ("--scanners", ","),
        ],
        ids=["only-comma", "only-empty", "only-spaces", "add-comma", "legacy-comma"],
    )
    def test_the_flag_is_refused_in_its_own_spelling(
        self, command_line, spelling, value
    ):
        """The flag is refused in its own spelling before run_ash_scan is called."""
        from tests.utils.stub_scanner_registry import words

        result = _scan_fs(spelling, value)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert f"{spelling} {NEEDS_A_VALUE}" in words(result.output)
        assert command_line == []

    def test_the_variable_is_refused_in_its_own_name(self, command_line, monkeypatch):
        """The variable is refused in its own name, with where its value came from,
        before run_ash_scan is called."""
        from tests.utils.stub_scanner_registry import words

        monkeypatch.setenv("ASH_ONLY_SCANNERS", ",")
        result = _scan_fs()

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert f"ASH_ONLY_SCANNERS (set in the environment) {NEEDS_A_VALUE}" in words(
            result.output
        )
        assert command_line == []

    def test_control_a_flag_naming_a_scanner_is_forwarded(self, command_line):
        """Control: a flag naming a scanner is forwarded."""
        result = _scan_fs("--only-scanners", "stub-beta")

        assert result.exit_code == 0, result.output
        assert len(command_line) == 1
        assert command_line[0]["only_scanners"] == ["stub-beta"]
