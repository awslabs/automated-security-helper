# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Windows path forms ``Invoke-ASH`` refuses, and how the Windows cases start.

On Windows a path is absolute only when it starts with a drive letter, a colon and a
separator (``C:\\x``) or with two separators (``\\\\server\\share``). ``C:x`` is
relative to the current directory of drive C and ``\\x`` to the root of the current
drive, and ``IsPathRooted`` calls both rooted, so which file either names depends on
where ``Invoke-ASH`` runs. PowerShell keeps its own current directory for each drive
and the process keeps another, so a name written that way cannot be told apart from
the file the container runner or the scan would read. ``Invoke-ASH`` refuses it, with
exit 3 and the form it was read as, for ``OCI_RUNNER``, for the first word of
``OCI_RUNNER_WRAPPER`` and for ``ASH_CONFIG``; the drive-letter form needs no
separator at all (``C:docker.exe``), so a drive letter and a colon count as a
directory part on Windows.

The cases that run PowerShell are Windows-only and run under both ``pwsh`` and Windows
PowerShell 5.1 (``powershell.exe``). Windows PowerShell 5.1 on a client defaults to
the Restricted execution policy, which refuses the dot-sourced helpers, so those cases
start it with ``-ExecutionPolicy Bypass`` (``WINDOWS_START``). No case reaches another
machine: the absolute paths are one that is never made and a UNC path on the loopback
address with a share that does not exist, so a lookup of either stays on this machine.
The cases that read text, or replace the lookup of the interpreter, run anywhere.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404 - running pwsh against the wrapper is the point
from pathlib import Path

import pytest

from tests.utils import pwsh_env
from tests.utils.pwsh_env import (
    HELPERS,
    RUNNER_VARIABLES,
    WINDOWS_SCRIPT_RUN,
    WINDOWS_START,
    inherited_env,
    ps_single_quoted,
    scratch_home,
    windows_interpreter,
)

#: The code ASH uses for input it refuses.
REFUSAL_EXIT = 3


def _unwrapped(text: str) -> str:
    """``text`` without color codes, whitespace, or the ``|`` PowerShell wraps with.

    PowerShell wraps an error's message to the console width, so a phrase can break
    across lines; compared this way it is found wherever the breaks fall.
    """
    return re.sub(r"[\s|]", "", re.sub(r"\x1b\[[0-9;]*m", "", text))


# ---------------------------------------------------------------------------
# How the Windows cases start, and the text of the helpers they run
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_windows_cases_set_the_execution_policy_for_their_own_process():
    """Windows PowerShell 5.1 on a client refuses a script file and a dot-sourced
    helper under its default policy, so every Windows start carries the switch that
    sets the policy for that one process, before ``-Command`` or ``-File``."""
    assert WINDOWS_START[WINDOWS_START.index("-ExecutionPolicy") + 1] == "Bypass"
    assert WINDOWS_START[:2] == ("-NoProfile", "-NonInteractive")
    assert WINDOWS_SCRIPT_RUN == (*WINDOWS_START, "-File")


@pytest.mark.unit
def test_the_windows_powershell_case_asks_for_no_pwsh(monkeypatch):
    """Only the pwsh case needs pwsh, so a Windows host without it still runs the
    Windows PowerShell 5.1 case."""

    def which(name, *args, **kwargs):
        return "C:/WP/powershell.exe" if name == "powershell.exe" else None

    monkeypatch.setattr(pwsh_env, "PWSH", None)
    monkeypatch.setattr(shutil, "which", which)

    assert windows_interpreter("powershell.exe", in_ci=True) == "C:/WP/powershell.exe"


@pytest.mark.unit
def test_the_pwsh_case_runs_the_pwsh_that_was_found(monkeypatch):
    monkeypatch.setattr(pwsh_env, "PWSH", "C:/PS7/pwsh.exe")
    monkeypatch.setattr(shutil, "which", lambda name, *args, **kwargs: None)

    assert windows_interpreter("pwsh", in_ci=False) == "C:/PS7/pwsh.exe"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("in_ci", "outcome"),
    [
        pytest.param(True, pytest.fail.Exception, id="in-ci-it-fails"),
        pytest.param(False, pytest.skip.Exception, id="elsewhere-it-skips"),
    ],
)
@pytest.mark.parametrize("missing", ["pwsh", "powershell.exe"])
def test_a_missing_interpreter_fails_in_ci_and_skips_elsewhere(
    monkeypatch, missing, in_ci, outcome
):
    monkeypatch.setattr(pwsh_env, "PWSH", None)
    monkeypatch.setattr(shutil, "which", lambda name, *args, **kwargs: None)

    with pytest.raises(outcome):
        windows_interpreter(missing, in_ci=in_ci)


@pytest.mark.unit
def test_the_helpers_are_plain_ascii():
    """Windows PowerShell 5.1 reads a script that has no byte order mark in the ANSI
    code page, so a character above U+007F in the helpers would be read as other
    characters there. The help and the refusals name such characters as text
    (``U+2018``) and never hold them."""
    data = HELPERS.read_bytes()
    lines = data.split(b"\n")
    non_ascii = [number for number, line in enumerate(lines, 1) if not line.isascii()]
    assert data.isascii(), non_ascii


@pytest.mark.unit
def test_the_argument_check_reads_a_lookup_that_throws_as_not_found():
    """``Assert-OneArgumentEach`` looks up the wrapper and the runner to see whether
    one is a batch file. Windows PowerShell 5.1 throws from ``Get-Command`` for a UNC
    path whose server it cannot reach, which ``-ErrorAction SilentlyContinue`` does not
    stop, so the lookup is guarded as the runner and wrapper lookups are, and the
    program is reset first: a throw must not keep the previous program's answer."""
    text = " ".join(HELPERS.read_text(encoding="utf-8").split())
    start = text.index("function Assert-OneArgumentEach")
    body = text[start : text.index("Assert-AshArgumentsPassWhole -Arguments", start)]
    lookup = (
        "$found = Get-Command $program -ErrorAction SilentlyContinue "
        "| Select-Object -First 1"
    )

    assert f"$found = $null try {{ {lookup} }} catch {{ $found = $null }}" in body


@pytest.mark.unit
def test_the_help_names_the_windows_forms_it_refuses():
    """The help of -OCIRunner says what is refused and why, and the description says
    which other inputs are: the forms with a drive letter and no separator, the first
    word of the wrapper, a command that cannot be found, and ``ASH_CONFIG``."""
    help_text = HELPERS.read_text(encoding="utf-8").split("[CmdletBinding()]")[0]
    after_runner = help_text.split(".PARAMETER OCIRunner")[1]
    runner = " ".join(after_runner.split(".PARAMETER AshImageName")[0].split())
    for phrase in (
        "(a `\\` or a `/`, or on Windows a drive letter and a colon)",
        "so `C:docker.exe` and `C:sub\\docker.exe`",
        "The first word of `OCI_RUNNER_WRAPPER` is judged the same way",
        "or whose lookup fails",
    ):
        assert phrase in runner, runner
    description = help_text.split(".DESCRIPTION")[1].split(".PARAMETER")[0]
    description = " ".join(description.split())
    for phrase in (
        "the first word of OCI_RUNNER_WRAPPER, that is a relative path",
        "on Windows an ASH_CONFIG that is relative to a drive",
        "cannot be found or looked up",
    ):
        assert phrase in description, description


# ---------------------------------------------------------------------------
# The Windows cases
# ---------------------------------------------------------------------------

_WINDOWS_ONLY = pytest.mark.skipif(
    os.name != "nt",
    reason="a drive letter and a path relative to a drive are Windows path forms",
)


def _lettered_drive(tmp_path: Path) -> str:
    """The test directory's drive letter and colon (``C:``). A drive-relative name
    needs a lettered drive, so the case is skipped on a directory that has none."""
    if len(tmp_path.drive) != 2:
        pytest.skip("the temporary directory is not on a lettered drive")
    return tmp_path.drive


def _never_made(tmp_path: Path, name: str) -> str:
    """An absolute path on the test's drive that names nothing: under the drive root,
    in a directory nothing makes. Nothing is made at it or read through it."""
    return str(Path(tmp_path.anchor) / "ash-test-never-made" / name)


def _form(form: str, tmp_path: Path, name: str) -> str:
    """The value of each form a command path can take on Windows, for ``name``."""
    return {
        "drive-relative": f"C:sub\\{name}",
        "drive-relative-bare-name": f"C:{name}",
        "root-relative": f"\\tools\\{name}",
        "drive-and-separator": _never_made(tmp_path, name),
        # Two separators, so absolute, and the loopback address, so the lookup reaches
        # only this machine: no name is resolved and no credential leaves it.
        "two-separators": f"\\\\127.0.0.1\\ash-test-no-such-share\\{name}",
    }[form]


#: What each relative form is resolved against, as the refusal says it.
_RESOLVED_AGAINST = {
    "drive-relative": "the current directory of drive C",
    "drive-relative-bare-name": "the current directory of drive C",
    "root-relative": "the root of the current drive",
}

_FORMS = [
    "drive-relative",
    "drive-relative-bare-name",
    "root-relative",
    "drive-and-separator",
    "two-separators",
]


def _run(
    program: str, tmp_path: Path, invocation: str, **env: str
) -> subprocess.CompletedProcess:
    """Run ``invocation`` as a CI step does, under ``Stop``, in a ``program`` started
    with ``WINDOWS_START``, in a PATH that holds only the interpreter's own directory
    unless ``PATH`` is given, with the runner variables unset unless they are given."""
    script = (
        f"$ErrorActionPreference = 'Stop'; . '{HELPERS.as_posix()}'; "
        f"try {{ {invocation} }} "
        "catch { Write-Error -ErrorRecord $_ -ErrorAction Continue; "
        "exit $(if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 }) }; "
        "exit [int]$LASTEXITCODE"
    )
    environment = inherited_env("PATH", "ASH_CONFIG", *RUNNER_VARIABLES)
    environment["PATH"] = Path(program).resolve().parent.as_posix()
    environment.update(scratch_home(tmp_path))
    environment.update(env)
    return subprocess.run(  # nosec B603 - fixed interpreter, script built here
        [program, *WINDOWS_START, "-Command", script],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def _recording_runner(directory: Path, log: Path, name: str = "docker") -> Path:
    """A ``.cmd`` that appends its own path and its first argument to *log*. Get-Command
    resolves applications through PATHEXT, so the Windows stand-in is a ``.cmd``."""
    directory.mkdir(parents=True, exist_ok=True)
    runner = directory / f"{name}.cmd"
    runner.write_text(
        f'@>> "{log}" echo %~f0 %1\n@exit /b 0\n',
        encoding="utf-8",
    )
    return runner


@pytest.mark.integration
@_WINDOWS_ONLY
@pytest.mark.parametrize("interpreter", ["pwsh", "powershell.exe"])
@pytest.mark.parametrize("form", _FORMS)
def test_a_windows_oci_runner_is_rooted_only_by_a_drive_root_or_two_separators(
    interpreter, form, in_ci, tmp_path
):
    """``C:sub\\docker.exe`` and ``C:docker.exe`` are relative to drive C's current
    directory and ``\\tools\\docker.exe`` to the root of the current drive, so the file
    each names depends on where Invoke-ASH runs. Invoke-ASH refuses all three, exit 3,
    with the relative-path text and what the value is read against, before anything is
    looked up. A drive, a colon and a separator, and two separators, are absolute and
    are looked up as written; neither names a file here, so the lookup ends in the
    not-found refusal, which names the value (and, on Windows PowerShell 5.1, which
    throws for a share it cannot reach, the reason). Run under pwsh, which reads the
    root with ``IsPathFullyQualified``, and under Windows PowerShell 5.1, whose runtime
    has no such method."""
    program = windows_interpreter(interpreter, in_ci)
    (tmp_path / "src").mkdir()
    value = _form(form, tmp_path, "docker.exe")

    result = _run(
        program,
        tmp_path,
        "Invoke-ASH -NoBuild -NoRun -SourceDir src -OutputDir out",
        OCI_RUNNER=value,
    )

    shown = _unwrapped(result.stdout + result.stderr)
    assert result.returncode == REFUSAL_EXIT, result.stdout + result.stderr
    if form in _RESOLVED_AGAINST:
        opening = _unwrapped(f"OCI_RUNNER is the relative path {value},")
        against = _unwrapped(f"which is resolved against {_RESOLVED_AGAINST[form]}")
        assert opening in shown, shown
        assert against in shown, shown
        assert _unwrapped("takes no runner arguments") in shown, shown
    else:
        assert "relativepath" not in shown, shown
        prefix = f"Unable to resolve an OCI_RUNNER: '{value}' was not found"
        assert _unwrapped(prefix) in shown, shown


@pytest.mark.integration
@_WINDOWS_ONLY
@pytest.mark.parametrize("interpreter", ["pwsh", "powershell.exe"])
def test_a_drive_relative_runner_that_exists_is_refused_and_not_run(
    interpreter, in_ci, tmp_path
):
    """``C:docker.cmd`` is a file in the current directory of drive C. With one there
    PowerShell resolved it and ran it; it is refused with exit 3 and never started."""
    program = windows_interpreter(interpreter, in_ci)
    drive = _lettered_drive(tmp_path)
    (tmp_path / "src").mkdir()
    log = tmp_path / "runner-calls.txt"
    _recording_runner(tmp_path, log)
    value = f"{drive}docker.cmd"

    result = _run(
        program,
        tmp_path,
        "Invoke-ASH -NoBuild -SourceDir src -OutputDir out",
        OCI_RUNNER=value,
    )

    shown = _unwrapped(result.stdout + result.stderr)
    assert result.returncode == REFUSAL_EXIT, result.stdout + result.stderr
    assert _unwrapped(f"OCI_RUNNER is the relative path {value},") in shown, shown
    assert not log.exists(), log.read_text(encoding="utf-8")


@pytest.mark.integration
@_WINDOWS_ONLY
@pytest.mark.parametrize("interpreter", ["pwsh", "powershell.exe"])
@pytest.mark.parametrize("form", _FORMS)
def test_the_first_word_of_a_windows_oci_runner_wrapper_is_judged_like_the_runner(
    interpreter, form, in_ci, tmp_path
):
    """The first word of OCI_RUNNER_WRAPPER is the program the build and the run
    start. The three relative forms are refused with exit 3, as for the runner. An
    absolute word that names nothing is refused with exit 3 as well, before anything is
    built, where it used to fail at the build call: its text says it was not found."""
    program = windows_interpreter(interpreter, in_ci)
    (tmp_path / "src").mkdir()
    value = _form(form, tmp_path, "wrap.exe")

    result = _run(
        program,
        tmp_path,
        # A runner that resolves, so the wrapper is reached; nothing runs.
        f"Invoke-ASH -OCIRunner {ps_single_quoted(program)} -NoBuild -NoRun "
        "-SourceDir src -OutputDir out",
        OCI_RUNNER_WRAPPER=value,
    )

    shown = _unwrapped(result.stdout + result.stderr)
    assert result.returncode == REFUSAL_EXIT, result.stdout + result.stderr
    if form in _RESOLVED_AGAINST:
        refusal = f"OCI_RUNNER_WRAPPER starts with the relative path {value},"
        against = _unwrapped(f"which is resolved against {_RESOLVED_AGAINST[form]}")
        assert _unwrapped(refusal) in shown, shown
        assert against in shown, shown
    else:
        assert "relativepath" not in shown, shown
        refusal = f"OCI_RUNNER_WRAPPER starts with {value}, which was not found"
        assert _unwrapped(refusal) in shown, shown


@pytest.mark.integration
@_WINDOWS_ONLY
@pytest.mark.parametrize("interpreter", ["pwsh", "powershell.exe"])
def test_a_drive_relative_wrapper_that_exists_is_refused(interpreter, in_ci, tmp_path):
    program = windows_interpreter(interpreter, in_ci)
    drive = _lettered_drive(tmp_path)
    (tmp_path / "src").mkdir()
    log = tmp_path / "wrapper-calls.txt"
    _recording_runner(tmp_path, log, name="wrap")
    value = f"{drive}wrap.cmd"

    result = _run(
        program,
        tmp_path,
        f"Invoke-ASH -OCIRunner {ps_single_quoted(program)} -NoBuild -NoRun "
        "-SourceDir src -OutputDir out",
        OCI_RUNNER_WRAPPER=value,
    )

    shown = _unwrapped(result.stdout + result.stderr)
    assert result.returncode == REFUSAL_EXIT, result.stdout + result.stderr
    refusal = f"OCI_RUNNER_WRAPPER starts with the relative path {value},"
    assert _unwrapped(refusal) in shown, shown
    assert not log.exists(), log.read_text(encoding="utf-8")


@pytest.mark.integration
@_WINDOWS_ONLY
@pytest.mark.parametrize("interpreter", ["pwsh", "powershell.exe"])
def test_a_drive_relative_ash_config_is_refused_and_not_mounted(
    interpreter, in_ci, tmp_path
):
    """``C:cfg.yaml`` names a file in the current directory of drive C. PowerShell
    keeps one such directory per drive for its location and the process keeps another,
    so which file the name means cannot be told. It is refused with exit 3 before the
    run, and the runner stand-in is never started."""
    program = windows_interpreter(interpreter, in_ci)
    drive = _lettered_drive(tmp_path)
    (tmp_path / "src").mkdir()
    (tmp_path / "cfg.yaml").write_text("project_name: p\n", encoding="utf-8")
    log = tmp_path / "runner-calls.txt"
    runner = _recording_runner(tmp_path / "path-bin", log)
    value = f"{drive}cfg.yaml"
    path = os.pathsep.join(
        [runner.parent.as_posix(), Path(program).resolve().parent.as_posix()]
    )

    result = _run(
        program,
        tmp_path,
        "Invoke-ASH -OCIRunner docker -NoBuild -SourceDir src -OutputDir out",
        ASH_CONFIG=value,
        PATH=path,
    )

    shown = _unwrapped(result.stdout + result.stderr)
    assert result.returncode == REFUSAL_EXIT, result.stdout + result.stderr
    opening = _unwrapped(f"ASH_CONFIG is the drive-relative path {value},")
    where = _unwrapped(f"in the current directory of drive {drive[0].upper()}.")
    assert opening in shown, shown
    assert where in shown, shown
    assert not log.exists(), log.read_text(encoding="utf-8")
