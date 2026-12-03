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
reads a Windows host from a planted host reader and finds no ``nix``: not on its PATH,
not in its own ASH bin directory (``ASH_BIN_PATH`` is unset, so that is a fresh one
under its home), and not in the directories it shares with this process, those of the
interpreter's environment and, off Windows, ``/usr/local/bin``. The assertions of the
page-claim test are then the ones a Windows run makes. A machine that holds a ``nix``
in one of those shared directories skips these tests.

Each test then shows that the page-claim test took its Windows branch. The page-claims
module's check of the refusal, ``_assert_nix_is_refused_on_windows``, is replaced by a
function that records its calls and then runs the check, and the test asserts one call
once the page-claim test returns. A case that the page-claim test ends before that
branch makes none, as one that a config error refuses with exit code 3 does, and fails
the count.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils import subprocess_utils
from tests.unit.docs import test_page_claims as page_claims
from tests.utils.planted_child_host import windows_reading, write_plant
from tests.utils.windows_console import WindowsOs

pytestmark = pytest.mark.integration

#: The cases of the config page-claim test that no config error ends first: a file
#: that loads, and a discovered name that is missing, so the scan goes on to ``nix``.
#: A case that one does end checks no refusal, and the test below fails on it.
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
    """The test's PATH without the entries that hold ``nix``. The child ASH also
    searches the directories of ``_directories_the_child_shares`` whatever PATH says,
    and ``a_windows_host`` skips when one of them holds a ``nix``."""
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return os.pathsep.join(
        entry for entry in entries if entry and shutil.which("nix", path=entry) is None
    )


def _directories_the_child_shares() -> list[Path]:
    """The directories that the child ASH searches for a ``nix`` whatever its PATH
    says, and that this process searches too: those of the interpreter's environment
    and, off Windows, ``/usr/local/bin``. The ASH bin directory is not one of them, as
    each process reads it from its own environment and home."""
    directories = subprocess_utils.own_environment_dirs()
    if os.name != "nt":
        directories = [*directories, Path("/usr/local/bin")]
    return directories


@pytest.fixture
def a_windows_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The directory a page-claim test runs in, with Windows planted around it.

    The page-claims module's ``os`` names ``nt``. It is patched in as that module's
    ``os`` and not as ``os.name``, which pathlib reads on every ``Path()``. The child
    ASH has a host reader that answers Windows on its ``PYTHONPATH``, and the PATH it
    inherits holds no ``nix``.

    ``ASH_BIN_PATH`` is unset, as the page-claims module's own fixture leaves it, so
    the child's ASH bin directory is a fresh one under its own home. This process's
    ASH bin directory is not one the child searches, so it is not checked. The
    directories of ``_directories_the_child_shares`` are searched by both whatever
    PATH says, so the test is skipped when one of them holds a ``nix``.
    """
    monkeypatch.delenv("ASH_BIN_PATH", raising=False)
    for directory in _directories_the_child_shares():
        if shutil.which("nix", path=str(directory)) is not None:
            pytest.skip(
                f"{directory} holds a nix, and the child ASH searches that directory "
                "whatever its PATH says"
            )
    plant = write_plant(tmp_path / "plant", windows_reading())
    path = os.pathsep.join(filter(None, [str(plant), os.environ.get("PYTHONPATH")]))
    monkeypatch.setattr(page_claims, "os", WindowsOs())
    monkeypatch.setenv("PYTHONPATH", path)
    monkeypatch.setenv("PATH", _path_without_nix())
    run_in = tmp_path / "run"
    run_in.mkdir()
    return run_in


_RefusalChecks = list[subprocess.CompletedProcess]


@pytest.fixture
def refusal_checks(monkeypatch: pytest.MonkeyPatch) -> _RefusalChecks:
    """The scans that the page-claims module's check of the Windows refusal is called
    with, in order.

    That check, ``_assert_nix_is_refused_on_windows``, is replaced as the module's
    attribute by a function that records the scan it is given and then runs the check,
    so a scan that is not refused fails as it does there.
    """
    checked: _RefusalChecks = []
    check = page_claims._assert_nix_is_refused_on_windows

    def record_then_check(result: subprocess.CompletedProcess) -> None:
        checked.append(result)
        check(result)

    monkeypatch.setattr(
        page_claims, "_assert_nix_is_refused_on_windows", record_then_check
    )
    return checked


def _the_refusal_was_checked_once(checked: _RefusalChecks) -> None:
    """The page-claim test that returned took its Windows branch, which checks the
    refusal once. A case that it ends before that branch makes no call."""
    assert len(checked) == 1, (
        f"the page-claim test checked the Windows refusal {len(checked)} times, "
        "where its Windows branch checks it once"
    )


def _no_stand_in_nix_was_made(directory: Path) -> None:
    """``directory`` has no ``bin`` directory. The Ctrl-C page-claim test makes one,
    with a stand-in ``nix`` in it, when it starts a Nix scan, which its Windows branch
    does not."""
    assert not (directory / "bin").exists()


@pytest.mark.parametrize("which, state", _CONFIGS_THAT_REACH_NIX)
def test_a_nix_scan_that_resolves_its_config_is_refused_on_a_windows_host(
    a_windows_host: Path, refusal_checks: _RefusalChecks, which: str, state: str
) -> None:
    page_claims.test_a_nix_scan_resolves_its_config_on_the_host_before_the_shell_starts(
        a_windows_host, which, state
    )

    _the_refusal_was_checked_once(refusal_checks)


def test_a_nix_scan_beside_a_config_that_loads_is_refused_on_a_windows_host(
    a_windows_host: Path, refusal_checks: _RefusalChecks
) -> None:
    page_claims.test_an_unusable_ash_config_file_beside_a_valid_config_is_refused_on_the_host(
        a_windows_host, "nix", "control-a-file-that-loads"
    )

    _the_refusal_was_checked_once(refusal_checks)


@pytest.mark.parametrize(
    "mode, behavior, terminal, interrupts, windows", _NIX_CTRL_C_CASES
)
def test_a_nix_scan_that_would_be_interrupted_is_refused_on_a_windows_host(
    a_windows_host: Path,
    refusal_checks: _RefusalChecks,
    mode: str,
    behavior: str,
    terminal: bool,
    interrupts: int,
    windows: str | None,
) -> None:
    page_claims.test_ctrl_c_ends_a_scan_with_exit_code_130_in_every_mode(
        a_windows_host, mode, behavior, terminal, interrupts, windows
    )

    _the_refusal_was_checked_once(refusal_checks)
    _no_stand_in_nix_was_made(a_windows_host)


def _a_nix_that_records_its_calls(directory: Path, record: Path) -> None:
    """``directory`` holds an executable ``nix`` that adds a line to ``record`` and
    exits 97 when it runs, so that no shell starts."""
    directory.mkdir()
    nix = directory / "nix"
    nix.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"with open({str(record)!r}, 'a', encoding='utf-8') as calls:\n"
        "    calls.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "sys.exit(97)\n",
        encoding="utf-8",
    )
    nix.chmod(0o755)


_STAND_IN_NIX_IS_A_SCRIPT = pytest.mark.skipif(
    os.name == "nt", reason="Windows does not run a stand-in nix that is a script"
)


@pytest.fixture
def ash_bin_nix_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The file that a ``nix`` in the directory ``ASH_BIN_PATH`` names adds a line to
    when it runs. It is empty until then.

    A test that asks for it asks for ``a_windows_host`` afterwards, inside the test
    with ``request.getfixturevalue``, so the host is planted with the variable already
    set.
    """
    record = tmp_path / "ash-bin-nix-calls.txt"
    record.write_text("", encoding="utf-8")
    ash_bin = tmp_path / "ash-bin"
    _a_nix_that_records_its_calls(ash_bin, record)
    monkeypatch.setenv("ASH_BIN_PATH", str(ash_bin))
    return record


@_STAND_IN_NIX_IS_A_SCRIPT
def test_a_nix_in_the_ash_bin_directory_is_not_run_on_a_windows_host(
    request: pytest.FixtureRequest,
    ash_bin_nix_calls: Path,
    refusal_checks: _RefusalChecks,
) -> None:
    """``ASH_BIN_PATH`` names a directory with a ``nix`` in it before the host is
    planted. ``ash_bin_nix_calls`` sets the variable before the test starts, and the
    test asks for the host afterwards, so planting the host is what unsets it. The
    child ASH then does not run that ``nix``, and its record file stays empty."""
    a_windows_host = request.getfixturevalue("a_windows_host")
    try:
        test_a_nix_scan_beside_a_config_that_loads_is_refused_on_a_windows_host(
            a_windows_host, refusal_checks
        )
    finally:
        assert ash_bin_nix_calls.read_text(encoding="utf-8") == ""


@_STAND_IN_NIX_IS_A_SCRIPT
def test_a_nix_beyond_path_that_the_child_would_find_skips_the_windows_host(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    searched = tmp_path / "searched"
    _a_nix_that_records_its_calls(searched, tmp_path / "searched-nix-calls.txt")
    monkeypatch.setattr(subprocess_utils, "own_environment_dirs", lambda: [searched])

    with pytest.raises(pytest.skip.Exception) as skipped:
        request.getfixturevalue("a_windows_host")

    assert str(searched) in str(skipped.value)
