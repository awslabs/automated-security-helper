# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash scan --mode nix`` on Windows is refused with the support register's own row.

Why this exists
---------------
Native Nix cannot fetch the pinned scanners on Windows, so ASH refuses Nix mode there:
row ``host.mode.nix-on-windows`` of the support register says why and names the ways
out (WSL 2, the container image, local mode). The refusal used to be one hand-written
sentence about `nix` missing from PATH, which sent a Windows user to install a tool that
cannot work on their machine.

This file holds what stays and what changes:

* the exit code and the clean refusal are what ``test_nix_mode_refusals.py`` pins, and
  no shell is entered;
* on a Windows host the text is the register's notice, with the fact that `nix` is
  not on PATH as its ``Found:`` line (the first sentence of the old text, which the
  Nix module holds once), and without the old text's install hint;
* on every other host the refusal keeps its own text, because there a missing `nix` is
  a missing dependency, not an unsupported platform;
* the recursion guard is not the row's, and a `nix` that is found is not refused.

The Windows branch is simulated by planting the host reader's answer, as the existing
refusal test simulates a missing `nix`: no Windows host is needed.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from typer.testing import CliRunner

from automated_security_helper.base import support_register as sr
from automated_security_helper.cli.main import app
from automated_security_helper.interactions import run_ash_nix
from tests.utils.planted_child_host import WINDOWS_READING, plant_in_process

pytestmark = pytest.mark.unit

ROW = "host.mode.nix-on-windows"
SCAN_ERRORS_EXIT = 1
OLD_FRAGMENT = "--mode nix requires Nix, which was not found on PATH"
OLD_NO_FALLBACK = "ASH will not fall back to --mode local here"

SCAN = [
    "scan",
    "--mode",
    "nix",
    "--no-progress",
    "--source-dir",
    "src",
    "--output-dir",
    "out",
]


@pytest.fixture
def in_project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    for name in ("ASH_IN_NIX", "ASH_NIX_FLAKE_REF"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.fixture
def shell_calls(monkeypatch):
    """Record any attempt to enter the shell; a refusal must make none."""
    calls: list = []
    monkeypatch.setattr(
        run_ash_nix, "_enter_shell", lambda *a, **k: calls.append(a) or None
    )
    return calls


@pytest.fixture
def no_nix(monkeypatch):
    monkeypatch.setattr(run_ash_nix, "find_executable", lambda _name: None)


def _refused(result) -> str:
    assert result.exit_code == SCAN_ERRORS_EXIT, result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert "Traceback" not in result.output
    return result.stderr


class TestOnAWindowsHost:
    def test_the_refusal_is_the_registers_row(
        self, in_project, shell_calls, no_nix, monkeypatch
    ):
        plant_in_process(monkeypatch, **WINDOWS_READING)

        result = CliRunner().invoke(app, SCAN)

        text = _refused(result)
        lines = text.splitlines()
        assert (
            lines[0]
            == f"ASH: unsupported configuration: {sr.REGISTER.row(ROW).message}"
        )
        assert lines[-1] == "  ASH stops here."
        assert shell_calls == []

    def test_what_is_found_is_the_fact_that_nix_is_not_on_path_and_nothing_more(
        self, in_project, shell_calls, no_nix, monkeypatch
    ):
        """The fact is the module's one constant, which the text of every other host
        also starts with; the install hint and the rest of that text are not said on
        Windows, where they send the reader to a tool that cannot work."""
        plant_in_process(monkeypatch, **WINDOWS_READING)

        text = _refused(CliRunner().invoke(app, SCAN))

        (found,) = [line for line in text.splitlines() if line.startswith("  Found:")]
        assert found == f"  Found: {run_ash_nix.NIX_NOT_FOUND}"
        assert run_ash_nix.NIX_NOT_FOUND == f"{OLD_FRAGMENT}."
        assert "Install it from" not in text
        assert "nixos.org" not in text
        assert OLD_NO_FALLBACK not in text

    def test_the_ways_out_are_the_registers_with_the_commands_the_cli_has(
        self, in_project, shell_calls, no_nix, monkeypatch
    ):
        plant_in_process(monkeypatch, **WINDOWS_READING)

        text = _refused(CliRunner().invoke(app, SCAN))

        lines = text.splitlines()
        assert "  Upgrade paths on this machine:" in lines
        for path in ("wsl2", "container-image", "mode-local"):
            assert f"    - {sr.REGISTER.path(path).summary}" in lines, path
        assert "        ash scan --mode container" in lines
        assert "        ash scan --mode local" in lines

    def test_the_library_caller_gets_the_same_text_in_the_exception(
        self, monkeypatch, no_nix
    ):
        monkeypatch.delenv("ASH_IN_NIX", raising=False)
        plant_in_process(monkeypatch, **WINDOWS_READING)

        with pytest.raises(run_ash_nix.NixModeRefused) as excinfo:
            run_ash_nix.run_ash_nix(argv=["scan"])

        message = str(excinfo.value)
        assert message.startswith("ASH: unsupported configuration: ")
        assert OLD_FRAGMENT in message
        assert isinstance(excinfo.value, RuntimeError)

    def test_a_nix_that_is_found_is_no_refusal(self, monkeypatch):
        monkeypatch.delenv("ASH_IN_NIX", raising=False)
        plant_in_process(monkeypatch, **WINDOWS_READING)
        monkeypatch.setattr(run_ash_nix, "find_executable", lambda _name: "/bin/nix")

        assert run_ash_nix.nix_executable_for_this_run() == "/bin/nix"

    def test_the_recursion_guard_keeps_its_own_text(
        self, in_project, shell_calls, monkeypatch
    ):
        monkeypatch.setenv("ASH_IN_NIX", "1")
        plant_in_process(monkeypatch, **WINDOWS_READING)
        monkeypatch.setattr(run_ash_nix, "find_executable", lambda _name: "/bin/nix")

        text = _refused(CliRunner().invoke(app, SCAN))

        assert "already running inside a Nix shell" in text
        assert "unsupported configuration" not in text
        assert shell_calls == []


class TestOnAnyOtherHost:
    @pytest.mark.parametrize(
        "host",
        [{}, {"os": "darwin", "host_os": "darwin", "libc": "n/a", "wsl": "n/a"}],
        ids=["linux", "macos"],
    )
    def test_a_missing_nix_keeps_the_text_it_had(
        self, in_project, shell_calls, no_nix, monkeypatch, host
    ):
        plant_in_process(monkeypatch, **host)

        text = _refused(CliRunner().invoke(app, SCAN))

        assert OLD_FRAGMENT in text
        assert "Install it from https://nixos.org/download/" in text
        assert OLD_NO_FALLBACK in text
        assert "unsupported configuration" not in text
        assert "Upgrade paths" not in text
        assert shell_calls == []
        # The whole sentence, not its fragments: it is the Windows `Found:` line, the
        # install hint and the reason for not falling back, joined from their own
        # constants, so none of the three can drift from what the refusal says.
        assert " ".join(text.split()) == " ".join(
            run_ash_nix._nix_missing_text().split()
        )
        assert run_ash_nix._nix_missing_text().startswith(run_ash_nix.NIX_NOT_FOUND)

    def test_a_host_that_cannot_be_read_keeps_the_text_it_had(
        self, in_project, shell_calls, no_nix, monkeypatch
    ):
        from automated_security_helper.utils import host_facts

        def failing(sources=None, *, express_supported=None):
            raise OSError("a planted failure of the reader")

        monkeypatch.setattr(host_facts, "read_host_facts", failing)

        text = _refused(CliRunner().invoke(app, SCAN))

        assert OLD_FRAGMENT in text
        assert "unsupported configuration" not in text


def test_the_nix_module_imports_the_notices_only_inside_a_function():
    """The module is imported with every scan; the notice text is built only when a
    refusal needs it."""
    tree = ast.parse(Path(run_ash_nix.__file__).read_text(encoding="utf-8"))
    named = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            named.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            named.append(node.module or "")
            named.extend(alias.name for alias in node.names)

    assert not [name for name in named if "support_notices" in name], named
