# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""CredSweeper's dependency check: the probe it runs and the copy on PATH it takes.

``validate_plugin_dependencies`` asks ``get_uv_tool_command`` whether credsweeper can
run, once after uv was found missing and again after uv's install of it failed. The
dependency-check tests in ``test_credsweeper_scanner_behavior.py`` stand in for that
resolver, so nothing the check hands it is ever read on a probe. Here the resolver is
the real one and only its process boundary is replaced, so each test reads what the
check puts on that boundary: the argv of the ``uv tool run`` probe, and the probes
that the check of a copy on PATH sends (``utils/pre_installed_tool``). No tool starts.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404
from pathlib import Path
from typing import Callable, Iterator
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import is_offline_mode
from automated_security_helper.plugin_modules.ash_credsweeper_plugins import (
    credsweeper_scanner as cs,
)
from automated_security_helper.plugin_modules.ash_credsweeper_plugins.credsweeper_scanner import (
    CredSweeperScanner,
    CredSweeperScannerConfig,
    CredSweeperScannerConfigOptions,
)
from automated_security_helper.utils import pre_installed_tool, uv_tool_runner
from automated_security_helper.utils.uv_tool_runner import (
    _reset_uv_tool_runner_caches,
)

pytestmark = pytest.mark.unit

#: The uv the resolver finds in the tests that give it one. The probe is spawned with
#: the process boundary replaced, so nothing exists at this path.
UV_PATH = os.path.abspath("/opt/uv/bin/uv")


def _scanner(tmp_path: Path, **options) -> CredSweeperScanner:
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    output = tmp_path / "out"
    scanner = CredSweeperScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=CredSweeperScannerConfig(
            enabled=True, options=CredSweeperScannerConfigOptions(**options)
        ),
    )
    # The version probe that construction defers is not what these tests read. With
    # it settled, the dependency check starts nothing but the probes under test.
    scanner._deferred_tool_version_probe = None
    return scanner


def _uv_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner reports uv unavailable, so the check goes to the resolver."""
    monkeypatch.setattr(
        CredSweeperScanner, "_validate_uv_tool_availability", lambda self: False
    )


def _install_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """uv is available, credsweeper is not installed and uv's install of it fails, so
    the check reaches its last resort, the resolver."""
    monkeypatch.setattr(
        CredSweeperScanner, "_validate_uv_tool_availability", lambda self: True
    )
    monkeypatch.setattr(
        CredSweeperScanner,
        "_get_tool_installation_info",
        lambda self: {"available": False},
    )
    monkeypatch.setattr(
        CredSweeperScanner, "_install_uv_tool", lambda self, *args, **kwargs: False
    )


#: The two places the dependency check asks the resolver.
ARRANGEMENTS = [
    pytest.param(_uv_missing, id="uv-missing"),
    pytest.param(_install_fails, id="install-failed"),
]


@pytest.fixture
def uv_probes(monkeypatch: pytest.MonkeyPatch) -> Iterator[MagicMock]:
    """The resolver finds a uv, and every process it would start is this recording,
    which answers that the probe exited 0."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.delenv("UV_OFFLINE", raising=False)
    spawn = MagicMock(
        return_value=subprocess.CompletedProcess([], 0, "credsweeper 1.19.7\n", "")
    )
    monkeypatch.setattr(uv_tool_runner, "spawn_run", spawn)
    monkeypatch.setattr(uv_tool_runner, "find_uv_or_none", lambda: UV_PATH)
    monkeypatch.setattr(uv_tool_runner, "find_executable", lambda name: None)
    _reset_uv_tool_runner_caches()
    try:
        yield spawn
    finally:
        _reset_uv_tool_runner_caches()


@pytest.fixture
def copy_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The resolver finds no uv to probe with, and PATH holds a credsweeper, so it
    answers with that copy, started directly."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    executable = tmp_path / "bin" / "credsweeper"
    executable.parent.mkdir()
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    found = str(executable)
    monkeypatch.setattr(uv_tool_runner, "find_uv_or_none", lambda: None)
    monkeypatch.setattr(uv_tool_runner, "find_executable", lambda name: found)
    _reset_uv_tool_runner_caches()
    try:
        yield executable
    finally:
        _reset_uv_tool_runner_caches()


def _the_copy_answers(
    monkeypatch: pytest.MonkeyPatch, executable: Path, *, version_exit: int
) -> list[list[str]]:
    """Replace the process boundary of ``verify_pre_installed_tool``: the copy's
    ``--version`` exits ``version_exit``, and anything else the check would start
    fails the test. Returns the commands the check started."""
    started: list[list[str]] = []

    def run(command, timeout):
        started.append(list(command))
        if list(command) != [str(executable), "--version"]:
            raise AssertionError(f"the check started {command!r}")
        return subprocess.CompletedProcess(
            command,
            version_exit,
            "credsweeper 1.19.7\n" if version_exit == 0 else "",
            "" if version_exit == 0 else "refused\n",
        )

    monkeypatch.setattr(pre_installed_tool, "_run", run)
    return started


def _spy_on_the_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[str, str, str | None]]:
    """Record what the check asks ``verify_pre_installed_tool``, and let the real one
    answer. Returns (executable, package, version constraint) per question."""
    real: Callable = pre_installed_tool.verify_pre_installed_tool
    asked: list[tuple[str, str, str | None]] = []

    def verify(executable, package, extras=None, version_constraint=None, **kwargs):
        asked.append((executable, package, version_constraint))
        return real(executable, package, extras, version_constraint, **kwargs)

    monkeypatch.setattr(pre_installed_tool, "verify_pre_installed_tool", verify)
    return asked


# ---------------------------------------------------------------------------
# The probe runs offline when the scanner is offline
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arrange", ARRANGEMENTS)
def test_a_scanner_offline_through_its_own_options_probes_uv_offline(
    tmp_path, monkeypatch, uv_probes, arrange
):
    """ASH runs online and this scanner's ``options.offline`` is true, so the probe
    must not resolve credsweeper from the index: it runs ``uv tool run --offline``
    with ``UV_OFFLINE`` set, as every other uv call of the scanner does.

    Fails at the base on both rows: the resolver was asked with the tool name alone,
    so it followed ASH's mode, which is online, and the probe carried neither.
    """
    scanner = _scanner(tmp_path, offline=True)
    arrange(monkeypatch)
    assert not is_offline_mode(), "premise: ASH itself runs online"
    assert scanner._is_offline_mode() is True, "premise: the option makes it offline"

    assert scanner.validate_plugin_dependencies() is True

    assert uv_probes.call_args_list, "premise: the check probed uv"
    for call in uv_probes.call_args_list:
        argv = call.args[0]
        assert argv[:3] == [UV_PATH, "tool", "run"], argv
        assert "--offline" in argv, argv
        # The one value, narrowed into a local first, so a failure prints it and
        # never the environment mapping (tests/utils/env_assertions.py).
        uv_offline = call.kwargs["env"].get("UV_OFFLINE")
        assert uv_offline == "1", argv


def test_control_an_online_scanner_probes_uv_online(tmp_path, monkeypatch, uv_probes):
    """The same check for a scanner that is not offline: the probe carries neither
    ``--offline`` nor ``UV_OFFLINE``, so the rows above are told apart by the mode."""
    scanner = _scanner(tmp_path)
    _uv_missing(monkeypatch)
    assert scanner._is_offline_mode() is False

    assert scanner.validate_plugin_dependencies() is True

    assert uv_probes.call_args_list, "premise: the check probed uv"
    for call in uv_probes.call_args_list:
        assert "--offline" not in call.args[0], call.args[0]
        # The names, narrowed into a local first, so a failure prints them and
        # never the environment's values (tests/utils/env_assertions.py).
        names = set(call.kwargs["env"])
        assert "UV_OFFLINE" not in names


# ---------------------------------------------------------------------------
# The probe asks for the environment the scan runs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arrange", ARRANGEMENTS)
def test_the_probe_asks_for_the_environment_the_scan_runs(
    tmp_path, monkeypatch, uv_probes, arrange
):
    """The scan runs ``uv tool run --from <requirement> credsweeper``, which resolves
    another environment than the bare ``uv tool run credsweeper``, so the probe is
    ``uv tool run --from <requirement> credsweeper --version``. This is the probe
    after uv's install failed, and the one made when uv was missing.

    Fails at the base on both rows: the probe was the bare one.
    """
    scanner = _scanner(tmp_path)
    arrange(monkeypatch)
    spec = f"credsweeper{cs.CREDSWEEPER_DEFAULT_VERSION_CONSTRAINT}"
    assert scanner._uv_from_spec() == spec, "premise: the scan pins its spec"

    assert scanner.validate_plugin_dependencies() is True

    argv = uv_probes.call_args.args[0]
    assert argv[:3] == [UV_PATH, "tool", "run"], argv
    assert argv[-4:] == ["--from", spec, "credsweeper", "--version"], argv


# ---------------------------------------------------------------------------
# A copy on PATH is checked before the scan runs it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arrange", ARRANGEMENTS)
def test_a_copy_on_path_that_fails_its_check_is_not_taken(
    tmp_path, monkeypatch, copy_on_path, arrange
):
    """A credsweeper found on PATH runs the scan only when it passes the check every
    copy on PATH gets (``verify_pre_installed_tool``), which asks the scanner's own
    ``tool_version`` constraint. Here its ``--version`` exits 3, so the check refuses
    it: the dependency is unsatisfied and the reason says why, without the copy's path.

    Fails at the base on both rows: the copy was taken as it was found, so the check
    was never asked and the dependency was satisfied.
    """
    scanner = _scanner(tmp_path)
    arrange(monkeypatch)
    asked = _spy_on_the_verifier(monkeypatch)
    started = _the_copy_answers(monkeypatch, copy_on_path, version_exit=3)

    assert scanner.validate_plugin_dependencies() is False

    assert asked == [
        (str(copy_on_path), "credsweeper", cs.CREDSWEEPER_DEFAULT_VERSION_CONSTRAINT)
    ]
    assert started == [[str(copy_on_path), "--version"]]
    assert scanner.dependencies_satisfied is False
    reason = scanner.dependency_unavailable_reason or ""
    assert "credsweeper cannot be used" in reason, reason
    assert "exited 3" in reason, reason
    assert str(copy_on_path) not in reason, reason


def test_the_copy_on_path_is_checked_against_the_configured_tool_version(
    tmp_path, monkeypatch, copy_on_path
):
    """``tool_version`` chooses which copy on PATH ASH accepts: the check is asked
    the constraint the operator configured, not the scanner's default.

    Fails at the base, where the check was never asked.
    """
    scanner = _scanner(tmp_path, tool_version="==1.19.6")
    _uv_missing(monkeypatch)
    asked = _spy_on_the_verifier(monkeypatch)
    _the_copy_answers(monkeypatch, copy_on_path, version_exit=3)

    assert scanner.validate_plugin_dependencies() is False

    assert asked == [(str(copy_on_path), "credsweeper", "==1.19.6")]


def test_a_copy_on_path_that_cannot_be_checked_is_still_taken(
    tmp_path, monkeypatch, copy_on_path
):
    """The other side of the check: it refuses a copy it shows does not satisfy the
    requirement, and no more. This copy runs, but with no uv to resolve the
    requirement against it cannot be judged, so the scan takes it, the only route
    left, and runs it directly.

    Fails at the base only in that the check was never asked.
    """
    scanner = _scanner(tmp_path)
    _uv_missing(monkeypatch)
    started = _the_copy_answers(monkeypatch, copy_on_path, version_exit=0)

    assert scanner.validate_plugin_dependencies() is True

    assert started == [[str(copy_on_path), "--version"]]
    assert scanner.use_uv_tool is False
    assert scanner.dependencies_satisfied is True
    assert scanner.dependency_unavailable_reason is None
