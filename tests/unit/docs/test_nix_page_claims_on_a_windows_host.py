# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Windows branches of the Nix-mode page claims, run on any platform.

Why this exists
---------------
Three page-claim tests in ``test_page_claims.py`` end in a branch that only a Windows
host takes. Nix mode has no ``nix`` there, and ASH refuses the scan with the support
register's row for Nix mode on Windows (``test_nix_mode_refusal_on_windows.py`` holds
the row) instead of starting a shell. A Linux or macOS run never enters those
branches, so only a Windows run would measure what they assert.

Each test here calls one of those page-claim tests with the page-claims module's
``os`` naming ``nt``, so the test takes its Windows branch, and with a child ASH that
reads a Windows host from a planted host reader and finds no ``nix`` on its PATH. The
assertions of the page-claim test are then the ones a Windows run makes.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from tests.unit.docs import test_page_claims as page_claims
from tests.utils.planted_child_host import windows_reading, write_plant
from tests.utils.windows_console import WindowsOs

pytestmark = pytest.mark.integration

#: The cases of the config page-claim test that no config error ends first: a file
#: that loads, and a discovered name that is missing, so the scan goes on to ``nix``.
_CONFIGS_THAT_REACH_NIX = [
    ("named", "control-a-file-that-loads"),
    ("ash-config", "control-a-file-that-loads"),
    ("discovered", "control-a-file-that-loads"),
    ("discovered", "missing"),
]

#: The Nix cases of the Ctrl-C page-claim test, with the ids it gives them.
_NIX_CTRL_C_CASES = [
    case for case in page_claims._INTERRUPTED_SCANS if case.values[0] == "nix"
]


def _path_without_nix() -> str:
    """The test's PATH without a directory that holds ``nix``, so that a Nix installed
    on the machine running the test is not one the child ASH finds."""
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return os.pathsep.join(
        entry for entry in entries if entry and shutil.which("nix", path=entry) is None
    )


@pytest.fixture
def a_windows_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The directory a page-claim test runs in, with Windows planted around it.

    The page-claims module's ``os`` names ``nt``. It is patched in as that module's
    ``os`` and not as ``os.name``, which pathlib reads on every ``Path()``. The child
    ASH has a host reader that answers Windows on its ``PYTHONPATH``, and the PATH it
    inherits holds no ``nix``.
    """
    plant = write_plant(tmp_path / "plant", windows_reading())
    path = os.pathsep.join(filter(None, [str(plant), os.environ.get("PYTHONPATH")]))
    monkeypatch.setattr(page_claims, "os", WindowsOs())
    monkeypatch.setenv("PYTHONPATH", path)
    monkeypatch.setenv("PATH", _path_without_nix())
    run_in = tmp_path / "run"
    run_in.mkdir()
    return run_in


def _no_stand_in_nix_was_made(directory: Path) -> None:
    """A page-claim test that takes its non-Windows branch puts a stand-in ``nix`` in
    ``bin`` under its directory, so that none is there says it took the Windows one."""
    assert not (directory / "bin").exists()


@pytest.mark.parametrize("which, state", _CONFIGS_THAT_REACH_NIX)
def test_a_nix_scan_that_resolves_its_config_is_refused_on_a_windows_host(
    a_windows_host: Path, which: str, state: str
) -> None:
    page_claims.test_a_nix_scan_resolves_its_config_on_the_host_before_the_shell_starts(
        a_windows_host, which, state
    )

    _no_stand_in_nix_was_made(a_windows_host)


def test_a_nix_scan_beside_a_config_that_loads_is_refused_on_a_windows_host(
    a_windows_host: Path,
) -> None:
    page_claims.test_an_unusable_ash_config_file_beside_a_valid_config_is_refused_on_the_host(
        a_windows_host, "nix", "control-a-file-that-loads"
    )

    _no_stand_in_nix_was_made(a_windows_host)


@pytest.mark.parametrize(
    "mode, behavior, terminal, interrupts, windows", _NIX_CTRL_C_CASES
)
def test_a_nix_scan_that_would_be_interrupted_is_refused_on_a_windows_host(
    a_windows_host: Path,
    mode: str,
    behavior: str,
    terminal: bool,
    interrupts: int,
    windows: str | None,
) -> None:
    page_claims.test_ctrl_c_ends_a_scan_with_exit_code_130_in_every_mode(
        a_windows_host, mode, behavior, terminal, interrupts, windows
    )

    _no_stand_in_nix_was_made(a_windows_host)
