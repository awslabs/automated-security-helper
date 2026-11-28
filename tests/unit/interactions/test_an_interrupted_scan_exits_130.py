# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A scan interrupted with Ctrl-C says so and exits 130, in every mode.

Each mode has its own way to get this wrong:
- container mode exits 241 when run_cmd_direct catches the KeyboardInterrupt, stops
  the runtime with SIGTERM (which kills it before it can pass the interrupt on
  to the container) and returns its -15, which sys.exit wraps to 241;
- local mode can exit 130 only after logging "ASH Security Scan completed" and
  "===== ASH Security Scan Completed in 0s =====" and printing the results table
  for a scan that never ran.

Every case here keeps guard stand-ins for docker, finch, nerdctl and podman first
on PATH, so no case can reach a real container runtime.
"""

from __future__ import annotations

import contextlib
import faulthandler
import itertools
import json
import os
import signal
import stat
import subprocess  # nosec B404 - the host ASH under test runs as a child process
import sys
import threading
import time
import types
from pathlib import Path
from typing import Iterator

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from tests.utils.helpers import importing_this_checkout, module_from_this_checkout

#: What a finished scan prints, none of which an interrupted one may print.
_COMPLETION_TEXT = (
    "Completed in",
    "ASH Security Scan completed",
    "Results Summary",
    "Next Steps",
)

#: What an interrupted scan prints instead.
_INTERRUPTED = "ASH scan interrupted"

_GUARD_RUNNER = """#!/bin/sh
echo "$(basename "$0") $*" >> "{log}"
exit 97
"""

#: The line a child prints on stdout once its SIGINT handler is set.
_WAITING = "waiting for the interrupt"

#: A container runtime that records its calls. Everything but `run` succeeds; `run`
#: waits for SIGINT, records it, and exits 130 as an interrupted inner scan does.
_FAKE_RUNTIME = """#!{python} -I
import os, signal, sys, time
log = os.environ["FAKE_LOG"]
with open(log, "a", encoding="utf-8") as handle:
    handle.write("call " + " ".join(sys.argv[1:2]) + "\\n")
if sys.argv[1:2] != ["run"]:
    sys.exit(0)
def _interrupted(signum, frame):
    with open(log, "a", encoding="utf-8") as handle:
        handle.write("INT\\n")
    sys.exit(130)
signal.signal(signal.SIGINT, _interrupted)
print("{waiting}", flush=True)
for _ in range(600):
    time.sleep(0.1)
"""

#: A child that takes a while to stop: `nix` (its `develop`) or a runtime (its
#: `build`), per FAKE_WAIT_ON. On the first SIGINT it records INT, takes a second to
#: clean up (longer than subprocess's 0.25 s, well inside the 5 s grace), records
#: CLEAN and exits 130. Everything else succeeds at once.
_SLOW_TO_STOP = """#!{python} -I
import os, signal, sys, time
log = os.environ["FAKE_LOG"]
def note(text):
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(text + "\\n")
note("call")
if os.environ["FAKE_WAIT_ON"] not in sys.argv[1:]:
    sys.exit(0)
interrupts = []
signal.signal(signal.SIGINT, lambda signum, frame: interrupts.append(signum))
print("{waiting}", flush=True)
deadline = time.monotonic() + 60
while not interrupts and time.monotonic() < deadline:
    time.sleep(0.05)
note("INT")
time.sleep(1.0)
note("CLEAN")
sys.exit(130)
"""

#: A runtime whose `build` writes the signals it was started ignoring (the SigIgn
#: mask of /proc/self/status, as hex) to FAKE_LOG. Every call succeeds at once.
_REPORTS_ITS_IGNORED_SIGNALS = """#!{python} -I
import os, sys
if "build" in sys.argv[1:]:
    with open("/proc/self/status", encoding="utf-8") as handle:
        [mask] = [line.split()[1] for line in handle if line.startswith("SigIgn:")]
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as handle:
        handle.write(mask + "\\n")
sys.exit(0)
"""

#: A scanner's tool that appends one JSON line to FAKE_LOG each time it is started,
#: whatever it is asked to do, and exits 0. The line holds its name, the signals it
#: was started ignoring (the SigIgn mask of /proc/self/status, as hex) and its
#: arguments, which tell the run that scans from a probe for its version.
_A_TOOL_THAT_REPORTS_ITS_IGNORED_SIGNALS = """#!{python} -I
import json, os, sys
with open("/proc/self/status", encoding="utf-8") as handle:
    [mask] = [line.split()[1] for line in handle if line.startswith("SigIgn:")]
start = dict(tool=os.path.basename(sys.argv[0]), mask=mask, argv=sys.argv[1:])
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(start) + "\\n")
sys.exit(0)
"""


@contextlib.contextmanager
def _with_sigint_at_its_default() -> Iterator[None]:
    """Start a child with SIGINT at its default, as a terminal's foreground job has it.

    A child inherits an ignored SIGINT across exec, and ASH started that way keeps
    it ignored, as a background job must (test_the_runtime_keeps_the_sigint_
    disposition_ash_was_started_with). A test run started as ``cmd &`` has SIGINT
    ignored, so every host these tests interrupt dropped the Ctrl-C: the four
    cells that interrupt a host failed there, and only there. Python's own handler
    is set for the start, not SIG_DFL, so a SIGINT meant for this process in the
    meantime is still a KeyboardInterrupt and not its end; exec resets the handler
    to the default in the child.
    """
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


#: A child that says whether it was started with SIGINT ignored.
_SAYS_IF_SIGINT_IS_IGNORED = (
    "import signal; print(signal.getsignal(signal.SIGINT) == signal.SIG_IGN)"
)


@pytest.mark.skipif(os.name == "nt", reason="an ignored SIGINT is inherited on POSIX")
@pytest.mark.parametrize("held", [True, False], ids=["at-its-default", "control"])
@pytest.mark.integration
def test_a_host_starts_with_sigint_at_its_default_when_this_run_ignores_it(held):
    """What _interrupt's host starts with, under a test run started as ``cmd &``.

    The control shows the setup has its effect: without the hold, the child is
    started ignoring SIGINT."""
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        hold = _with_sigint_at_its_default() if held else contextlib.nullcontext()
        with hold:
            child = subprocess.run(  # nosec B603 - fixed interpreter and arguments
                [sys.executable, "-I", "-c", _SAYS_IF_SIGINT_IS_IGNORED],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
        still_ignored = signal.getsignal(signal.SIGINT) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGINT, previous)

    assert child.stdout.strip() == ("False" if held else "True"), child
    assert still_ignored, "the hold did not put this process's disposition back"


def _interrupt(
    tmp_path: Path,
    env: dict,
    args: list,
    *,
    to_the_group: bool,
    cwd: Path | None = None,
):
    """Run `ash <args>` in its own session; once the child is waiting, send SIGINT.

    ``cwd`` is where ASH starts (``tmp_path`` unless named). A scan with no
    ``PATH`` scans its working directory, and ASH refuses a tool it finds
    inside the scanned tree, so a test that keeps its fake runtime in ``tmp_path``
    starts ASH in a directory beside it.

    To the process group, as a terminal's Ctrl-C reaches every process in it, or to
    the host alone, as `kill -INT` or a CI job's cancel does.

    "Waiting" is an event, not a time: the child's _WAITING line, printed once its
    handler is set, has come out of the host's stdout. A container runtime's output
    reaches there only through the threads ASH reads it with, so ASH is past
    starting the runtime and in its wait. A file the child writes says only that the
    child is waiting: under load the SIGINT can then reach ASH while it is still
    starting those threads, and the log be read before the child's cleanup. The
    Nix shell writes to the host's stdout itself, so for it the line says only that
    the shell is waiting; ASH waits on it as soon as Popen returns. The host runs
    unbuffered (-u) so the line is not held in its stdout's buffer.

    The host starts as a foreground job does, with SIGINT at its default
    (_with_sigint_at_its_default), whatever this process has.
    """
    with _with_sigint_at_its_default():
        host = subprocess.Popen(  # nosec B603 - fixed interpreter and arguments
            [
                sys.executable,
                "-I",
                "-u",
                "-c",
                module_from_this_checkout("automated_security_helper.cli.main"),
                *args,
            ],
            cwd=cwd or tmp_path,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    waiting = threading.Event()
    output: dict[str, list[str]] = {"stdout": [], "stderr": []}

    def drain(pipe, lines):
        for line in pipe:
            lines.append(line)
            if _WAITING in line:
                waiting.set()

    drains = [
        threading.Thread(
            target=drain, args=(host.stdout, output["stdout"]), daemon=True
        ),
        threading.Thread(
            target=drain, args=(host.stderr, output["stderr"]), daemon=True
        ),
    ]
    for thread in drains:
        thread.start()
    try:
        # Event.wait returns at once when the line comes; the timeout only bounds
        # how often a host that exited first is noticed.
        deadline = time.monotonic() + 120
        while not waiting.wait(timeout=0.5):
            assert host.poll() is None, "".join(output["stdout"] + output["stderr"])
            assert time.monotonic() < deadline, "the child never said it was waiting"
        if to_the_group:
            os.killpg(host.pid, signal.SIGINT)
        else:
            os.kill(host.pid, signal.SIGINT)
        host.wait(timeout=60)
    finally:
        if host.poll() is None:
            os.killpg(host.pid, signal.SIGKILL)
            host.wait()
        for thread in drains:
            thread.join(timeout=60)
    return host.returncode, "".join(output["stdout"]), "".join(output["stderr"])


def _executable(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """A scratch HOME, guard runners first on PATH, and a source dir to scan."""
    guards = tmp_path / "guards"
    guards.mkdir()
    guard_log = tmp_path / "guards.log"
    for runner in ("docker", "finch", "nerdctl", "podman"):
        _executable(guards / runner, _GUARD_RUNNER.format(log=guard_log))
    env = {
        "PATH": f"{guards}{os.pathsep}{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "home" / ".config"),
        "XDG_CACHE_HOME": str(tmp_path / "home" / ".cache"),
        "UV_TOOL_DIR": str(tmp_path / "home" / "uv-tools"),
        "ASH_BIN_PATH": str(tmp_path / "home" / "bin"),
        "UV_OFFLINE": "1",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    # A caller's ASH_SCANNERS, the environment variable of the deprecated
    # --scanners, would reach an in-process scan beside --add-scanners.
    monkeypatch.delenv("ASH_SCANNERS", raising=False)
    (tmp_path / "src").mkdir()
    monkeypatch.chdir(tmp_path)
    yield {"env": env, "guard_log": guard_log}
    assert not guard_log.exists(), guard_log.read_text(encoding="utf-8")


def _assert_interrupted(output: str, out_dir: Path) -> None:
    assert _INTERRUPTED in output, output
    for text in _COMPLETION_TEXT:
        assert text not in output, (text, output)
    log = out_dir / "ash.log"
    if log.exists():
        logged = log.read_text(encoding="utf-8")
        for text in _COMPLETION_TEXT:
            assert text not in logged, (text, logged)


@pytest.mark.skipif(os.name == "nt", reason="a terminal's Ctrl-C is SIGINT on POSIX")
@pytest.mark.integration
def test_container_mode_passes_ctrl_c_to_the_runtime_and_exits_130(tmp_path, isolated):
    """SIGINT to the process group, as a terminal's Ctrl-C sends it."""
    runtime = _executable(
        tmp_path / "fake-runtime",
        _FAKE_RUNTIME.format(python=sys.executable, waiting=_WAITING),
    )
    runtime_log = tmp_path / "runtime.log"

    returncode, stdout, stderr = _interrupt(
        tmp_path,
        {**isolated["env"], "FAKE_LOG": str(runtime_log)},
        [
            "scan",
            "fs",
            str(tmp_path / "src"),
            "--mode",
            "container",
            "--no-build",
            "--oci-runner",
            str(runtime),
            "--output-dir",
            str(tmp_path / "out"),
        ],
        to_the_group=True,
    )

    assert returncode == 130, stdout + stderr
    assert "INT" in runtime_log.read_text(encoding="utf-8").split(), (
        "the runtime was stopped before it got the interrupt"
    )
    _assert_interrupted(stdout + stderr, tmp_path / "out")


@pytest.mark.unit
def test_local_mode_says_it_was_interrupted_and_prints_no_results(
    tmp_path, isolated, monkeypatch
):
    """Ctrl-C in the scan phase, as SIGINT raises it in the main thread."""
    from automated_security_helper.core.phases import scan_phase

    def _interrupted(self, *args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(scan_phase.ScanPhase, "execute", _interrupted)

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "fs",
            "src",
            "--mode",
            "local",
            "--output-dir",
            "out",
            "--add-scanners",
            "bandit",
        ],
    )

    assert result.exit_code == 130, result.output
    _assert_interrupted(result.output, tmp_path / "out")


@pytest.mark.unit
def test_nix_mode_says_it_was_interrupted_and_exits_130(
    tmp_path, isolated, monkeypatch
):
    from automated_security_helper.interactions import run_ash_scan as mod

    def _interrupted(**kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "run_ash_nix", _interrupted)
    monkeypatch.setattr(mod, "nix_preflight", lambda: None)

    result = CliRunner().invoke(
        app,
        ["scan", "fs", "src", "--mode", "nix", "--output-dir", "out"],
    )

    assert result.exit_code == 130, result.output
    _assert_interrupted(result.output, tmp_path / "out")


def _slow_child(tmp_path: Path, env: dict, wait_on: str) -> tuple[Path, dict]:
    child = _executable(
        tmp_path / "slow-child",
        _SLOW_TO_STOP.format(python=sys.executable, waiting=_WAITING),
    )
    log = tmp_path / "child.log"
    env = {**env, "FAKE_WAIT_ON": wait_on, "FAKE_LOG": str(log)}
    env.pop("ASH_IN_NIX", None)
    return child, {**env, "_log": str(log)}


@pytest.mark.skipif(os.name == "nt", reason="a terminal's Ctrl-C is SIGINT on POSIX")
@pytest.mark.parametrize(
    "to_the_group",
    [pytest.param(True, id="terminal-ctrl-c"), pytest.param(False, id="kill-int")],
)
@pytest.mark.integration
def test_nix_mode_passes_ctrl_c_to_the_shell_and_gives_it_the_grace(
    tmp_path, isolated, to_the_group
):
    """As container mode does: SIGINT on to the shell, 5 s to stop, then a kill.

    `nix develop --command` execs the command in place, so the process ASH starts
    is the inner ASH (measured with nix 2.35.2). subprocess.run gave it 0.25 s and
    killed it, and passed nothing on when the interrupt reached the host alone.
    """
    child, env = _slow_child(tmp_path, isolated["env"], "develop")
    bin_dir = tmp_path / "nix-bin"
    bin_dir.mkdir()
    (bin_dir / "nix").symlink_to(child)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    log = Path(env.pop("_log"))

    returncode, stdout, stderr = _interrupt(
        tmp_path,
        env,
        ["scan", "fs", "src", "--mode", "nix", "--output-dir", "out"],
        to_the_group=to_the_group,
    )

    assert returncode == 130, stdout + stderr
    assert log.read_text(encoding="utf-8").split()[-2:] == ["INT", "CLEAN"], (
        "the shell was not given the interrupt and the grace to stop"
    )
    _assert_interrupted(stdout + stderr, tmp_path / "out")


@pytest.mark.skipif(os.name == "nt", reason="a terminal's Ctrl-C is SIGINT on POSIX")
@pytest.mark.integration
def test_build_image_says_it_was_interrupted_and_exits_130(tmp_path, isolated):
    """It exited 130 through typer's own handler, and said nothing."""
    runtime, env = _slow_child(tmp_path, isolated["env"], "build")
    log = Path(env.pop("_log"))

    returncode, stdout, stderr = _interrupt(
        tmp_path,
        env,
        ["container", "build", "--oci-runner", str(runtime), "--no-run"],
        to_the_group=True,
        # build-image scans its working directory; the runtime is kept outside it.
        cwd=tmp_path / "src",
    )

    assert returncode == 130, stdout + stderr
    assert log.read_text(encoding="utf-8").split()[-2:] == ["INT", "CLEAN"]
    assert "ASH container build interrupted before it finished." in stderr, stderr
    assert "verdict" not in stderr, stderr
    assert "Traceback" not in stdout + stderr


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the runtime's /proc status"
)
@pytest.mark.parametrize(
    "ignored",
    [
        pytest.param(True, id="ash-started-with-sigint-ignored"),
        pytest.param(False, id="ash-started-with-sigint-default"),
    ],
)
@pytest.mark.integration
def test_the_runtime_keeps_the_sigint_disposition_ash_was_started_with(
    tmp_path, isolated, ignored
):
    """A script run as `cmd &` starts ASH with SIGINT ignored, and the runtime
    inherits that. The hold around the runtime's start put a handler in its place,
    which exec resets, so the runtime was started with SIGINT at its default and a
    Ctrl-C meant for the foreground job reached it. Loading polars, which
    build-image does when it discovers the reporter plugins, put one there from
    native code (test_a_child_ignores_sigint_where_a_native_handler_replaced_it),
    with the same result. The control: started with
    SIGINT at its default, the runtime is not started ignoring SIGINT either. This
    test sees only the runtime's mask; that ASH holds its own Python handler there
    is checked in-process, by test_a_ctrl_c_while_the_runtime_is_started_stops_it.
    """
    runtime = _executable(
        tmp_path / "runtime",
        _REPORTS_ITS_IGNORED_SIGNALS.format(python=sys.executable),
    )
    log = tmp_path / "runtime.log"
    previous = signal.signal(
        signal.SIGINT, signal.SIG_IGN if ignored else signal.SIG_DFL
    )
    try:
        # ASH inherits this process's SIGINT disposition across fork and exec.
        result = subprocess.run(  # nosec B603 - fixed interpreter and arguments
            [
                sys.executable,
                "-I",
                "-c",
                module_from_this_checkout("automated_security_helper.cli.main"),
                "container",
                "build",
                "--oci-runner",
                str(runtime),
                "--no-run",
            ],
            # The working directory is the scanned tree, and the runtime is kept
            # outside it: ASH refuses a tool found inside the scanned tree.
            cwd=tmp_path / "src",
            env={**isolated["env"], "FAKE_LOG": str(log)},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        signal.signal(signal.SIGINT, previous)

    assert result.returncode == 0, result.stdout + result.stderr
    masks = log.read_text(encoding="utf-8").split()
    assert masks, result.stdout + result.stderr
    sigint = 1 << (signal.SIGINT - 1)
    assert [bool(int(mask, 16) & sigint) for mask in masks] == [ignored] * len(masks)


#: The argument that marks a stand-in tool's scan. gitleaks scans with its ``dir``
#: subcommand (``subcommands = ["dir"]`` in gitleaks_scanner.py) and syft is told
#: where to write its report with ``--output`` (the ToolArgs in syft_scanner.py). A
#: probe for the version, ``<tool> --version`` or ``<tool> version`` (the forms
#: core/scanner_inventory.py tries), starts the stand-in just as the scan does and
#: carries neither.
_ARGUMENT_OF_A_SCAN_RUN = {"gitleaks": "dir", "syft": "--output"}


def _is_the_scan_run(start: dict) -> bool:
    """Whether a start a stand-in tool logged is its scan, and not a probe."""
    return _ARGUMENT_OF_A_SCAN_RUN.get(start["tool"]) in start["argv"]


def _starts_logged_by_the_tools(log: Path) -> list[dict]:
    """One dict per start of a stand-in tool, in the order logged: its ``tool``, its
    SigIgn ``mask`` (hex) and its ``argv``."""
    logged = log.read_text(encoding="utf-8") if log.exists() else ""
    return [json.loads(line) for line in logged.splitlines() if line]


def _assert_every_scanner_scanned(starts: list[dict], names, output: str) -> None:
    """Each scanner in ``names`` has its scan among ``starts``, not only a probe.

    The disposition check reads every start, probes included, so a log that held
    probes alone would pass it without the scan's own start ever being read. The
    message names every start, with its arguments, and the scan's own output.
    """
    scanned = {start["tool"] for start in starts if _is_the_scan_run(start)}
    assert scanned == set(names), (
        f"the scan was seen for {sorted(scanned)}, not for {sorted(names)}: "
        f"{[(start['tool'], start['argv']) for start in starts]}\n{output}"
    )


@pytest.mark.unit
def test_a_log_of_version_probes_does_not_show_a_scan_ran():
    """Control for the scanners' disposition check: it asks for each scanner's own
    scan, so a log of version probes alone fails it, as does a log in which only
    one of two scanners scanned (the pool's case) or each tool carries the other's
    marker. A log with both scans passes."""
    probes = [
        {"tool": "gitleaks", "mask": "0", "argv": ["--version"]},
        {"tool": "syft", "mask": "0", "argv": ["version"]},
    ]
    scans = [
        {"tool": "gitleaks", "mask": "0", "argv": ["dir", "--no-banner", "--", "."]},
        {
            "tool": "syft",
            "mask": "0",
            "argv": ["--output", "cyclonedx-json@1.6=/out/syft.cdx.json", "/src"],
        },
    ]
    swapped = [
        {"tool": "gitleaks", "mask": "0", "argv": scans[1]["argv"]},
        {"tool": "syft", "mask": "0", "argv": scans[0]["argv"]},
    ]
    names = ["gitleaks", "syft"]

    for log in ([], probes, [*probes, scans[0]], [*probes, scans[1]], swapped):
        with pytest.raises(AssertionError):
            _assert_every_scanner_scanned(log, names, "")
    _assert_every_scanner_scanned([*probes, *scans], names, "")
    _assert_every_scanner_scanned(scans, names, "")


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the tools' /proc status"
)
@pytest.mark.parametrize(
    "scanners, ignored",
    [
        pytest.param("gitleaks", True, id="one-scanner-sigint-ignored"),
        pytest.param("gitleaks,syft", True, id="two-scanners-sigint-ignored"),
        pytest.param("gitleaks,syft", False, id="two-scanners-sigint-default"),
    ],
)
@pytest.mark.integration
def test_the_scanners_keep_the_sigint_disposition_ash_was_started_with(
    tmp_path, isolated, scanners, ignored
):
    """The scan's tools start with the SIGINT disposition ASH was started with.

    Loading polars, which the scan does when it discovers the reporter plugins,
    puts a SIGINT handler in place from native code. The hold around each start
    sets an ignored SIGINT again, but only on the main thread, and with two or
    more scanners every tool is started on a pool worker: in a scan run as
    `ash scan &`, each began with SIGINT at its default, exec having reset polars'
    handler, where it was meant to inherit SIGINT ignored. One scanner runs on the
    main thread, where the hold sets it; the control, started with SIGINT at its
    default, has its tools start with it at its default too. The tools here stand
    in for the scanners' own and record their mask and their arguments. A probe for
    a version starts a stand-in as the scan does, so every start they log is
    checked, and the scan's own start of each scanner has to be among them: a log
    of probes alone, which a scan that never started its tool leaves too, would
    otherwise pass.
    """
    tools = tmp_path / "tools"
    tools.mkdir()
    names = scanners.split(",")
    for name in names:
        _executable(
            tools / name,
            _A_TOOL_THAT_REPORTS_ITS_IGNORED_SIGNALS.format(python=sys.executable),
        )
    (tmp_path / "src" / "app.py").write_text('print("hello")\n', encoding="utf-8")
    log = tmp_path / "tools.log"
    env = {
        **isolated["env"],
        "FAKE_LOG": str(log),
        # The stand-ins come first; the scanned tree, src, does not hold them.
        "PATH": f"{tools}{os.pathsep}{isolated['env']['PATH']}",
    }
    previous = signal.signal(
        signal.SIGINT, signal.SIG_IGN if ignored else signal.SIG_DFL
    )
    try:
        # ASH inherits this process's SIGINT disposition across fork and exec.
        result = subprocess.run(  # nosec B603 - fixed interpreter and arguments
            [
                sys.executable,
                "-I",
                "-c",
                module_from_this_checkout("automated_security_helper.cli.main"),
                "scan",
                "--mode",
                "local",
                "--source-dir",
                "src",
                "--output-dir",
                "out",
                "--only-scanners",
                scanners,
                # The stand-ins write no results, so each scanner ends in ERROR.
                "--no-fail-on-incomplete-scanners",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    finally:
        signal.signal(signal.SIGINT, previous)

    assert result.returncode == 0, result.stdout + result.stderr
    started = _starts_logged_by_the_tools(log)
    _assert_every_scanner_scanned(started, names, result.stdout + result.stderr)
    sigint = 1 << (signal.SIGINT - 1)
    assert [
        (start["tool"], bool(int(start["mask"], 16) & sigint)) for start in started
    ] == [(start["tool"], ignored) for start in started]


#: Stand-in pids above 2**30 sit past the kernel's pid space, so a signal or
#: waitid aimed at one can only fail: no stray kill can reach a real process.
_STAND_IN_PIDS = itertools.count(2**30 + 201)


class _InterruptedRuntime:
    """A runtime Ctrl-C reaches while ASH waits on it, and that outlives the grace.

    Records what ASH does to it. Anything else Popen has raises AttributeError.
    """

    def __init__(self):
        self.stdout = iter(())
        self.stderr = iter(())
        self.returncode = None
        self.pid = next(_STAND_IN_PIDS)
        self.calls = []
        self._interrupted = False

    def poll(self):
        # The planted Ctrl-C lands at the first poll, once, as one keypress
        # does; later observations answer as Popen.poll does. On a build
        # without os.waitid (macOS) the die-now discard reads the exit
        # through poll, and a poll that re-raised there cut the stop short
        # inside its own except arm.
        if not self._interrupted:
            self._interrupted = True
            raise KeyboardInterrupt
        return self.returncode

    def send_signal(self, signum):
        self.calls.append("send_signal")

    def terminate(self):
        self.calls.append("terminate")

    def kill(self):
        self.calls.append("kill")
        # A killed child has ended: the poll arm of the die-now observation
        # then sees the exit at once instead of waiting out its bound.
        self.returncode = -9

    def wait(self, timeout=None):
        self.calls.append(f"wait({timeout})")
        if timeout is not None:
            raise subprocess.TimeoutExpired("runtime", timeout)
        return 1


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["container", "build", "--no-run"], id="build-image"),
        pytest.param(
            [
                "scan",
                "fs",
                "src",
                "--mode",
                "container",
                "--no-build",
                "--output-dir",
                "out",
            ],
            id="container-scan",
        ),
    ],
)
@pytest.mark.unit
def test_on_windows_with_a_console_the_runtime_gets_its_grace(
    tmp_path, isolated, monkeypatch, command
):
    """The runtime shares ASH's console, which sent it the Ctrl-C already.

    Windows passes a Ctrl-C to every process attached to the console
    (https://learn.microsoft.com/windows/console/ctrl-c-and-ctrl-break-signals), so it
    is not terminated at once, which cut short the runtime's own handling and can
    leave a `docker run --rm` container running after ASH exits. The platform and the
    console are stood in for; the windows-latest CI leg is the real check.
    """
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils

    from tests.utils.windows_console import as_windows, with_a_slice_clock

    clock = with_a_slice_clock(monkeypatch)
    runtime = _InterruptedRuntime()
    monkeypatch.setattr(
        subprocess_utils, "create_process_with_pipes", lambda **kwargs: runtime
    )
    # Resolved without a lookup, so the runtime need not be executable where this runs.
    runner = str(tmp_path / "runtime")
    monkeypatch.setattr(run_ash_container, "_find_runner", lambda name: runner)
    as_windows(monkeypatch, console=True)

    result = CliRunner().invoke(app, [*command, "--oci-runner", runner])

    assert result.exit_code == 130, result.output
    assert "interrupted before it finished" in result.stderr, result.stderr
    # The grace in slices of a poll and a sleep, so a second Ctrl-C lands between
    # them (and no timed Popen.wait runs, whose own Ctrl-C handler can park the
    # process); then the kill.
    slice_seconds = subprocess_utils.INTERRUPT_WAIT_SLICE_SECONDS
    slices = round(subprocess_utils.INTERRUPT_GRACE_SECONDS / slice_seconds)
    assert clock.sleeps == [slice_seconds] * slices, clock.sleeps
    # The reap after the kill is bounded (subprocess_utils._wait_after_kill): a child
    # SIGKILL did not end is not waited for without end.
    assert runtime.calls == [
        "kill",
        f"wait({subprocess_utils._REAP_SECONDS})",
    ], runtime.calls


class _NoOutput:
    """A runtime pipe with nothing in it."""

    def readline(self):
        return ""


class _StartedRuntime:
    """A runtime that is running and writes nothing.

    Bounded: a cell using this stand-in interrupts the run before any wait
    loop, so being polled thousands of times means the interrupt never fired
    -- a missed patch. Unbounded, that mistake hung whole test runs at these
    cells; bounded, it fails with its reason.
    """

    returncode = None

    def __init__(self):
        self.stdout = _NoOutput()
        self.stderr = _NoOutput()
        self.pid = next(_STAND_IN_PIDS)
        self.polls_left = 2000

    def poll(self):
        self.polls_left -= 1
        if self.polls_left <= 0:
            raise RuntimeError(
                "the stand-in runtime was polled past the test's bound: "
                "the interrupt this cell plants never fired"
            )
        return None


@pytest.mark.parametrize(
    "interrupted_at",
    [
        pytest.param(("make", 1), id="making-the-first-reader"),
        pytest.param(("make", 2), id="making-the-second-reader"),
        pytest.param(("start", 1), id="starting-the-first-reader"),
        pytest.param(("start", 2), id="starting-the-second-reader"),
    ],
)
@pytest.mark.unit
def test_a_ctrl_c_while_the_readers_start_stops_the_runtime(
    monkeypatch, interrupted_at
):
    """Ctrl-C after the runtime started and before the wait loop went past the handler.

    The window is where run_cmd_direct starts the threads that read the runtime's
    output. Measured with it held open for a second: ASH exited 130 5 ms after the
    interrupt, without the runtime's grace, and the runtime finished its cleanup a
    second later, unwaited and unkilled. Under load the window was wide enough to make
    test_build_image_says_it_was_interrupted_and_exits_130 read the runtime's log
    before that cleanup.
    """
    import types

    from automated_security_helper.core import cancellation
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils
    from automated_security_helper.utils import threads as ash_threads

    runtime = _StartedRuntime()
    monkeypatch.setattr(
        subprocess_utils, "create_process_with_pipes", lambda **kwargs: runtime
    )
    stopped = []

    def _stop(handed):
        # The real stop this stands in for is the path that discards the
        # die-now mirror record (subprocess_utils.stop_after_interrupt); the
        # stand-in pid is recorded unconditionally (run_cmd_direct), and on a
        # build without os.waitid the finally-net discard polls the stand-in
        # as still running, so without this the record survives to the
        # teardown guard.
        stopped.append(handed)
        cancellation.discard_tool_pid(handed.pid)

    monkeypatch.setattr(run_ash_container, "_stop_after_interrupt", _stop)
    step, count = interrupted_at
    seen = {"make": 0, "start": 0}

    class _Reader(threading.Thread):
        def __init__(self, *args, **kwargs):
            seen["make"] += 1
            if step == "make" and seen["make"] == count:
                raise KeyboardInterrupt
            super().__init__(*args, **kwargs)

        def start(self):
            seen["start"] += 1
            if step == "start" and seen["start"] == count:
                raise KeyboardInterrupt
            super().start()

    # The readers are made through ash_thread (utils.threads), so the window
    # under test -- the interrupt landing while a reader is made or started --
    # is intercepted at that factory's own threading binding. A patch of
    # run_ash_container.threading no longer reaches the construction: with the
    # interrupt never raised, run_cmd_direct waited on the stand-in runtime
    # for good, which wedged a whole test run at this cell.
    monkeypatch.setattr(ash_threads, "threading", types.SimpleNamespace(Thread=_Reader))

    # KeyboardInterrupt, not the RuntimeError of joining a reader never started.
    with pytest.raises(KeyboardInterrupt):
        run_ash_container.run_cmd_direct(["runtime", "build", "."])

    assert stopped == [runtime]
    assert seen[step] == count


@pytest.fixture
def default_sigint():
    """SIGINT handled as Python handles it by default, then put back as it was.

    A test worker may run with another handler; these tests send the process a real
    SIGINT and need it to raise KeyboardInterrupt unless ASH holds it.
    """
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, previous)


def _sigint_to_myself() -> None:
    """A Ctrl-C arriving now, run as Python runs a handler: at the next bytecode."""
    os.kill(os.getpid(), signal.SIGINT)
    for _ in range(1000):
        pass


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_while_the_runtime_is_started_stops_it(monkeypatch, default_sigint):
    """Ctrl-C after Popen made the runtime and before it was handed back.

    The Ctrl-C is held while the runtime is started and raised once run_cmd_direct
    has it, where the interrupt handler stops it as any other. Raised inside Popen,
    it would leave run_cmd_direct no process to stop: ASH would exit 130 at once and
    the runtime, given neither its grace nor a kill, would run on.
    """
    from automated_security_helper.core import cancellation
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils

    runtime = _StartedRuntime()

    def _started(**kwargs):
        _sigint_to_myself()
        return runtime

    monkeypatch.setattr(subprocess_utils, "create_process_with_pipes", _started)
    stopped = []

    def _stop(handed):
        # As the readers' stub: the stubbed real stop is the path that
        # discards the die-now mirror record, and on a build without
        # os.waitid the finally-net discard polls the stand-in as still
        # running, leaving the record to the teardown guard.
        stopped.append(handed)
        cancellation.discard_tool_pid(handed.pid)

    monkeypatch.setattr(run_ash_container, "_stop_after_interrupt", _stop)

    with pytest.raises(KeyboardInterrupt):
        run_ash_container.run_cmd_direct(["runtime", "build", "."])

    assert stopped == [runtime]
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_while_the_nix_shell_is_started_stops_it(monkeypatch, default_sigint):
    """The Nix shell is started the same way, and had the same gap."""
    from automated_security_helper.core import cancellation
    from automated_security_helper.interactions import run_ash_nix

    shell = _StartedRuntime()

    def _started(*args, **kwargs):
        _sigint_to_myself()
        return shell

    monkeypatch.setattr(run_ash_nix.subprocess, "Popen", _started)
    stopped = []

    def _stop(handed):
        # As the readers' stub: run_ash_nix records the shell's pid and the
        # stubbed real stop is the path that discards the die-now mirror
        # record; on a build without os.waitid the finally-net discard polls
        # the stand-in as still running.
        stopped.append(handed)
        cancellation.discard_tool_pid(handed.pid)

    monkeypatch.setattr(run_ash_nix, "stop_after_interrupt", _stop)

    with pytest.raises(KeyboardInterrupt):
        run_ash_nix._enter_shell(["nix", "develop"], env={})

    assert stopped == [shell]
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


class _ExitedChild:
    """A started child that has already exited: nothing left to stop.

    For the cells that call the runners directly: what they measure is over
    before any stop, and a child that reads as exited keeps the stop paths,
    which signal real pids, off the stand-in. No real process exists.
    """

    returncode = 0

    def __init__(self):
        self.pid = next(_STAND_IN_PIDS)
        self.stdout = None
        self.stderr = None
        self.stdin = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


def _a_ctrl_c_inside_popen() -> None:
    """A Ctrl-C delivered while Popen runs, with no real signal sent.

    The installed handler is called directly, as Python would call it at the
    next bytecode: under the launch's hold that records it; unheld, it raises.
    """
    signal.getsignal(signal.SIGINT)(signal.SIGINT, None)


@pytest.mark.skipif(os.name == "nt", reason="SIGINT handling under test is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_held_at_the_launch_is_raised_with_the_child_recorded(monkeypatch):
    """The held Ctrl-C goes off only once the child is in the spawn records.

    _run_cancellable releases its hold after _record_spawn has recorded the
    child, as run_ash_container and run_ash_nix record their children before
    releasing. The KeyboardInterrupt the release raises then finds the child in
    _RUNNING_GROUPS and the die-now mirror: a stop that fails, or a second
    Ctrl-C escaping it, leaves a child kill_running_groups can still find.
    Released before the record, the interrupt went off with the child in
    neither, and _begin_spawn's count still held.
    """
    from automated_security_helper.utils import subprocess_utils

    child = _ExitedChild()
    seen = {}

    def _notes_the_record_then_raises(signum, frame):
        seen["recorded"] = child.pid in subprocess_utils._RUNNING_GROUPS
        raise KeyboardInterrupt

    def _started_under_a_ctrl_c(*args, **kwargs):
        _a_ctrl_c_inside_popen()
        return child

    previous = signal.signal(signal.SIGINT, _notes_the_record_then_raises)
    try:
        monkeypatch.setattr(subprocess, "Popen", _started_under_a_ctrl_c)
        starting_before = subprocess_utils._SPAWNS_STARTING
        with pytest.raises(KeyboardInterrupt):
            subprocess_utils._run_cancellable(
                ["/opt/ash-test/bin/tool", "scan"],
                cancel_event=threading.Event(),
                graceful_timeout=False,
                own_group=False,
            )
        assert seen["recorded"], "the interrupt went off before the child was recorded"
        assert subprocess_utils._SPAWNS_STARTING == starting_before
        assert signal.getsignal(signal.SIGINT) is _notes_the_record_then_raises
    finally:
        signal.signal(signal.SIGINT, previous)


class _StoppableChild(_ExitedChild):
    """A running stand-in child whose terminate is recorded. No real process."""

    def __init__(self):
        super().__init__()
        self.returncode = None
        self.terminated = False

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired(["stand-in"], timeout or 0)
        return self.returncode


@pytest.mark.skipif(os.name == "nt", reason="SIGINT handling under test is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_while_a_sandboxed_spawn_starts_stops_the_child(
    monkeypatch, default_sigint
):
    """_run_stoppable holds the launch Ctrl-C too, and its stop gets the child.

    It is the runner for every sandboxed spawn outside a cancel scope, and the
    sandbox wrapper calls setsid, so its child leads a session of its own and
    never had the terminal's Ctrl-C. Raised inside Popen, the interrupt left
    the runner no process to stop; held, it is raised inside the try whose
    handling terminates the child.
    """
    from automated_security_helper.utils import subprocess_utils

    child = _StoppableChild()

    def _started_under_a_ctrl_c(*args, **kwargs):
        _a_ctrl_c_inside_popen()
        return child

    monkeypatch.setattr(subprocess, "Popen", _started_under_a_ctrl_c)

    with pytest.raises(KeyboardInterrupt):
        subprocess_utils._run_stoppable(["/opt/ash-test/bin/tool", "scan"])

    assert child.terminated, "the child was not stopped after the held Ctrl-C"
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(os.name == "nt", reason="SIGINT handling under test is POSIX")
@pytest.mark.unit
def test_a_popen_failure_after_a_held_ctrl_c_raises_the_interrupt(
    monkeypatch, default_sigint
):
    """A launch that fails under a held Ctrl-C raises the interrupt, cleaned up.

    Popen can fail after a Ctrl-C was held (the tool is gone, say). The failure
    branch must hand the held interrupt to the previous handler -- raised in
    place of the failure and chained from it -- give _begin_spawn's count back,
    and put the SIGINT handler back.
    """
    from automated_security_helper.utils import subprocess_utils

    def _fails_under_a_ctrl_c(*args, **kwargs):
        _a_ctrl_c_inside_popen()
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(subprocess, "Popen", _fails_under_a_ctrl_c)
    starting_before = subprocess_utils._SPAWNS_STARTING

    with pytest.raises(KeyboardInterrupt) as interrupted:
        subprocess_utils._run_cancellable(
            ["/opt/ash-test/bin/tool", "scan"],
            cancel_event=threading.Event(),
            graceful_timeout=False,
            own_group=False,
        )

    assert isinstance(interrupted.value.__cause__, OSError)
    assert subprocess_utils._SPAWNS_STARTING == starting_before
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_at_the_pre_spawn_check_starts_no_runtime(monkeypatch, default_sigint):
    """A Ctrl-C arriving at the pre-spawn cancel check starts nothing.

    The check sits before the held window, as the spawn paths in
    utils/subprocess_utils.py place theirs, so an interrupt here is an
    ordinary unheld one and the runtime is never started. The start count is
    the discriminator: a check inside the held window held this interrupt,
    started the runtime, and only then stopped it -- a start the operator's
    Ctrl-C asked never to make.
    """
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils

    real = run_ash_container.raise_if_cancelled

    def _interrupt_arrives_at_the_check():
        _sigint_to_myself()
        real()

    monkeypatch.setattr(
        run_ash_container, "raise_if_cancelled", _interrupt_arrives_at_the_check
    )
    spawned = []
    monkeypatch.setattr(
        subprocess_utils, "create_process_with_pipes", lambda **kw: spawned.append(kw)
    )

    with pytest.raises(KeyboardInterrupt):
        run_ash_container.run_cmd_direct(["runtime", "run", "scan"])

    assert spawned == [], "the interrupt at the check must start no runtime"
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_a_ctrl_c_at_the_shells_pre_spawn_check_starts_no_shell(
    monkeypatch, default_sigint
):
    """The Nix shell's pre-spawn check sits before its held window the same
    way, so an interrupt at the check starts no shell."""
    from automated_security_helper.interactions import run_ash_nix

    real = run_ash_nix.raise_if_cancelled

    def _interrupt_arrives_at_the_check():
        _sigint_to_myself()
        real()

    monkeypatch.setattr(
        run_ash_nix, "raise_if_cancelled", _interrupt_arrives_at_the_check
    )
    spawned = []
    monkeypatch.setattr(
        run_ash_nix.subprocess,
        "Popen",
        lambda *args, **kw: spawned.append((args, kw)),
    )

    with pytest.raises(KeyboardInterrupt):
        run_ash_nix._enter_shell(["nix", "develop"], env={})

    assert spawned == [], "the interrupt at the check must start no shell"
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_a_runtime_that_fails_to_start_during_a_ctrl_c_reports_the_ctrl_c(
    monkeypatch, default_sigint
):
    """No process to stop, so nothing is stopped; the Ctrl-C is still the outcome,
    and the handler is put back."""
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils

    def _failed(**kwargs):
        _sigint_to_myself()
        raise FileNotFoundError("runtime")

    monkeypatch.setattr(subprocess_utils, "create_process_with_pipes", _failed)
    stopped = []
    monkeypatch.setattr(run_ash_container, "_stop_after_interrupt", stopped.append)

    with pytest.raises(KeyboardInterrupt):
        run_ash_container.run_cmd_direct(["runtime", "build", "."])

    assert stopped == []
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the child's /proc status"
)
@pytest.mark.parametrize(
    "disposition",
    [
        pytest.param(signal.SIG_IGN, id="ignored"),
        pytest.param(signal.SIG_DFL, id="default"),
    ],
)
@pytest.mark.integration
def test_a_sigint_disposition_that_raises_nothing_is_left_alone(disposition):
    """Only a Python handler raises KeyboardInterrupt, so only one is held.

    A script run as `cmd &` starts with SIGINT ignored, and its children inherit
    that. A recording handler put in its place would be reset by exec, so a runtime
    started inside the hold would stop ignoring SIGINT, and a SIGINT in the hold
    would raise KeyboardInterrupt where it is ignored.
    """
    from automated_security_helper.utils.subprocess_utils import HeldInterrupt

    previous = signal.signal(signal.SIGINT, disposition)
    try:
        with HeldInterrupt() as held:
            assert signal.getsignal(signal.SIGINT) is disposition
            child = subprocess.run(  # nosec B603 - fixed interpreter and arguments
                [sys.executable, "-I", "-c", "print(open('/proc/self/status').read())"],
                capture_output=True,
                text=True,
                check=True,
            )
            if disposition is signal.SIG_IGN:
                _sigint_to_myself()
            held.release()
        assert signal.getsignal(signal.SIGINT) is disposition
    finally:
        signal.signal(signal.SIGINT, previous)
    [ignored] = [
        int(line.split()[1], 16)
        for line in child.stdout.splitlines()
        if line.startswith("SigIgn:")
    ]
    sigint_ignored = bool(ignored & (1 << (signal.SIGINT - 1)))
    assert sigint_ignored is (disposition is signal.SIG_IGN)


def _a_child_says_if_sigint_is_ignored(*, held: bool = True) -> tuple[str, bool]:
    """Start a child inside the hold, as the subprocess layer starts each one.

    Returns what the child says, and whether it was started on the main thread.
    """
    from automated_security_helper.utils.subprocess_utils import HeldInterrupt

    with HeldInterrupt() if held else contextlib.nullcontext():
        child = subprocess.run(  # nosec B603 - fixed interpreter and arguments
            [sys.executable, "-I", "-c", _SAYS_IF_SIGINT_IS_IGNORED],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
    return child.stdout.strip(), threading.current_thread() is threading.main_thread()


def _started_in_the_hold(tmp_path: Path, monkeypatch) -> list:
    return [_a_child_says_if_sigint_is_ignored()]


def _started_outside_the_hold(tmp_path: Path, monkeypatch) -> list:
    return [_a_child_says_if_sigint_is_ignored(held=False)]


def _started_on_a_thread_of_its_own(tmp_path: Path, monkeypatch) -> list:
    started: list = []
    worker = threading.Thread(
        target=lambda: started.append(_a_child_says_if_sigint_is_ignored())
    )
    worker.start()
    worker.join(timeout=120)
    return started


def _started_by_the_scanner_pool(tmp_path: Path, monkeypatch) -> list:
    """Two scanners, so the executor runs them on its pool's workers."""
    from unittest.mock import MagicMock

    from automated_security_helper.core.phases.scanner_executor import (
        ScannerExecutor,
    )

    started: list = []

    def starts_its_tool(scanner_name, scanner_plugin, scan_targets):
        started.append(_a_child_says_if_sigint_is_ignored())
        return []

    executor = ScannerExecutor(
        plugin_context=MagicMock(),
        progress_display=MagicMock(),
        scanner_tasks=[
            (name, MagicMock(), [{"path": str(tmp_path), "type": "source"}])
            for name in ("s0", "s1")
        ],
        max_workers=2,
    )
    monkeypatch.setattr(executor, "_execute_scanner", starts_its_tool)
    executor.run_parallel(MagicMock())
    return started


def _started_by_the_workspace_pool(tmp_path: Path, monkeypatch) -> list:
    """Two projects, each scanned on a worker of the workspace's project pool."""
    import json

    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.schemas.sarif_schema_model import SarifReport
    from automated_security_helper.workspace.execution import (
        ProjectScanSettings,
        execute_workspace,
    )
    from automated_security_helper.workspace.plan import ProjectPlan, WorkspacePlan

    root = tmp_path / "workspace"
    keys = ("api", "web")
    projects = []
    for key in keys:
        (root / key / "src").mkdir(parents=True)
        projects.append(
            ProjectPlan(
                key=key,
                relative_path=key,
                path=(root / key).as_posix(),
                label=key,
                display_label=key,
                severity_threshold="MEDIUM",
            )
        )
    workspace_file = root / "fixture.code-workspace"
    workspace_file.write_text(
        json.dumps({"folders": [{"path": key} for key in keys]}), encoding="utf-8"
    )
    plan = WorkspacePlan(
        workspace_file=workspace_file.as_posix(),
        workspace_root=root.as_posix(),
        projects=projects,
    )
    started: list = []

    class _StartsItsTool:
        """The project's scan, which starts one tool and finds nothing."""

        def __init__(self, **kwargs) -> None:
            pass

        def execute_scan(self, phases=None):
            started.append(_a_child_says_if_sigint_is_ignored())
            model = AshAggregatedResults()
            model.sarif = SarifReport.model_validate(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "ASH"}},
                            "results": [],
                            "invocations": [],
                        }
                    ],
                }
            )
            return model

    execute_workspace(
        plan,
        ProjectScanSettings(
            output_dir=tmp_path / "out", phases=("scan",), max_parallel_projects=2
        ),
        orchestrator_factory=_StartsItsTool,
    )
    return started


@pytest.mark.skipif(
    not hasattr(faulthandler, "register"), reason="faulthandler.register is POSIX"
)
@pytest.mark.parametrize(
    "start, count, on_the_main_thread, ignored",
    [
        pytest.param(_started_in_the_hold, 1, True, True, id="in-the-hold"),
        pytest.param(
            _started_by_the_scanner_pool, 2, False, True, id="by-the-scanner-pool"
        ),
        pytest.param(
            _started_by_the_workspace_pool, 2, False, True, id="by-the-workspace-pool"
        ),
        pytest.param(_started_outside_the_hold, 1, True, False, id="control"),
        pytest.param(
            _started_on_a_thread_of_its_own,
            1,
            False,
            False,
            id="control-off-the-main-thread",
        ),
    ],
)
@pytest.mark.integration
def test_a_child_ignores_sigint_where_a_native_handler_replaced_it(
    tmp_path, monkeypatch, start, count, on_the_main_thread, ignored
):
    """Importing polars installs a SIGINT handler behind Python's back. In ASH
    started with SIGINT ignored, signal.getsignal then still read SIG_IGN, so the
    hold left the disposition as it found it, and a child started once polars was
    loaded began with SIGINT at its default, exec having reset the handler. The hold
    sets SIG_IGN again, but only on the main thread, and the scanner pool's workers
    start every tool of a scan with two or more scanners, the workspace's project
    workers every tool of a workspace scan. Each pool sets it again on the main
    thread before its workers start. faulthandler.register stands in for the
    library: it installs a handler from C and leaves Python's record as it was. The
    controls show the stand-in has the library's effect, on the main thread without
    the hold and off it with one: the child does not start ignoring SIGINT.
    """
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        with open(tmp_path / "traceback.txt", "w", encoding="utf-8") as dump:
            faulthandler.register(signal.SIGINT, file=dump, chain=False)
            try:
                recorded = signal.getsignal(signal.SIGINT)
                started = start(tmp_path, monkeypatch)
            finally:
                faulthandler.unregister(signal.SIGINT)
        still_ignored = signal.getsignal(signal.SIGINT) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGINT, previous)

    assert recorded == signal.SIG_IGN, "the stand-in changed Python's record"
    assert started == [(str(ignored), on_the_main_thread)] * count, started
    assert still_ignored, "SIGINT was not left ignored"


#: A process that has not loaded polars. With CALL set, the main thread first does
#: what a pool does before it starts; then a worker imports polars, for the first
#: time in the process, and starts a child inside the hold, and the line printed is
#: what the child says.
_A_FIRST_POLARS_IMPORT_ON_A_WORKER = """
import os, subprocess, sys, threading
assert "polars" not in sys.modules, "polars was loaded at startup"
from automated_security_helper.utils.subprocess_utils import (
    HeldInterrupt,
    keep_an_ignored_sigint_ignored,
)
assert "polars" not in sys.modules, "the subprocess layer loaded polars"
if os.environ["CALL"] == "1":
    keep_an_ignored_sigint_ignored()
said = []
def start():
    import polars
    with HeldInterrupt():
        child = subprocess.run(
            [sys.executable, "-I", "-c", {says!r}],
            capture_output=True, text=True, timeout=60, check=True,
        )
    said.append(child.stdout.strip())
worker = threading.Thread(target=start)
worker.start()
worker.join(timeout=120)
print(said)
"""


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="polars' SIGINT handler was measured on Linux",
)
@pytest.mark.parametrize(
    "called, ignored",
    [
        pytest.param(True, True, id="set-again-before-the-pool"),
        pytest.param(False, False, id="control"),
    ],
)
@pytest.mark.integration
def test_a_first_polars_import_on_a_worker_keeps_sigint_ignored(called, ignored):
    """polars puts its SIGINT handler in place when it is first imported, and a
    scan can import it first on a pool worker, after the main thread set the
    ignored SIGINT again. So the main thread imports polars before it sets it.
    It runs in a fresh interpreter, where polars is not loaded yet. The control
    shows what a first import on the worker does without that step: the child
    does not start ignoring SIGINT.
    """
    code = importing_this_checkout(
        _A_FIRST_POLARS_IMPORT_ON_A_WORKER.format(says=_SAYS_IF_SIGINT_IS_IGNORED)
    )
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        # The interpreter inherits SIGINT ignored, as `ash scan &` starts.
        result = subprocess.run(  # nosec B603 - fixed interpreter and arguments
            [sys.executable, "-I", "-c", code],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "CALL": "1" if called else "0"},
            check=False,
        )
    finally:
        signal.signal(signal.SIGINT, previous)

    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == str([str(ignored)]), result.stdout + result.stderr


#: A process started with SIGINT ignored, in which importing polars fails with the
#: error RAISES names. A loader that raises it answers the import, as polars' own
#: startup does when a native library will not load, so polars is never loaded.
#: faulthandler.register stands in for the handler a successful import puts in
#: place from native code and leaves Python's record as it was. The line printed
#: says how keep_an_ignored_sigint_ignored ended, whether the kernel counted SIGINT
#: as ignored before the call and after it (the SigIgn mask of /proc/self/status),
#: and what ASH logged at debug.
_A_POLARS_IMPORT_THAT_FAILS = """
import builtins, faulthandler, importlib.abc, importlib.machinery, json, logging
import os, signal, sys
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.subprocess_utils import (
    keep_an_ignored_sigint_ignored,
)
assert "polars" not in sys.modules, "polars was loaded at startup"
logged = []


class Collects(logging.Handler):
    def emit(self, record):
        logged.append(record.getMessage())


class Fails(importlib.abc.Loader):
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        raise getattr(builtins, os.environ["RAISES"])("polars would not load")


class Answers(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name == "polars":
            return importlib.machinery.ModuleSpec(name, Fails())
        return None


def ignored_by_the_kernel():
    with open("/proc/self/status", encoding="utf-8") as handle:
        [mask] = [line.split()[1] for line in handle if line.startswith("SigIgn:")]
    return bool(int(mask, 16) & (1 << (signal.SIGINT - 1)))


ASH_LOGGER.addHandler(Collects(level=logging.DEBUG))
ASH_LOGGER.setLevel(logging.DEBUG)
sys.meta_path.insert(0, Answers())
faulthandler.register(signal.SIGINT, chain=False)
assert signal.getsignal(signal.SIGINT) == signal.SIG_IGN, "the record changed"
before = ignored_by_the_kernel()
try:
    keep_an_ignored_sigint_ignored()
except BaseException as error:
    outcome = "raised " + type(error).__name__
else:
    outcome = "returned"
print(
    json.dumps(
        dict(
            outcome=outcome,
            before=before,
            after=ignored_by_the_kernel(),
            logged=logged,
        )
    )
)
"""


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the process's /proc status"
)
@pytest.mark.parametrize(
    "raises, outcome",
    [
        pytest.param("OSError", "returned", id="os-error"),
        pytest.param("AttributeError", "returned", id="attribute-error"),
        pytest.param("ImportError", "returned", id="import-error"),
        pytest.param(
            "KeyboardInterrupt",
            "raised KeyboardInterrupt",
            id="keyboard-interrupt-propagates",
        ),
        pytest.param("SystemExit", "raised SystemExit", id="system-exit-propagates"),
    ],
)
@pytest.mark.integration
def test_a_failing_polars_import_does_not_stop_the_sigint_set(raises, outcome):
    """The import that keep_an_ignored_sigint_ignored makes for its side effect
    caught only ImportError, so a polars that failed another way (a native library
    that would not load, an AttributeError, a warning raised as an error) ended
    run_parallel or _run_projects before the first scanner started. Any Exception
    is now logged at debug, and SIGINT is set to ignored all the same. A
    KeyboardInterrupt or SystemExit is no Exception and propagates. It runs in a
    fresh interpreter, where polars is not loaded, started with SIGINT ignored as
    `ash scan &` is. The kernel counts SIGINT as not ignored before the call, so
    the stand-in has the library's effect, and as ignored after it.
    """
    code = importing_this_checkout(_A_POLARS_IMPORT_THAT_FAILS)
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        # The interpreter inherits SIGINT ignored, as `ash scan &` starts.
        result = subprocess.run(  # nosec B603 - fixed interpreter and arguments
            [sys.executable, "-I", "-c", code],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "RAISES": raises},
            check=False,
        )
    finally:
        signal.signal(signal.SIGINT, previous)

    assert result.returncode == 0, result.stdout + result.stderr
    said = json.loads(result.stdout.strip().splitlines()[-1])
    assert said["before"] is False, f"the stand-in has no effect: {said}"
    assert said["outcome"] == outcome, said
    if outcome == "returned":
        assert said["after"] is True, said
        assert any(
            "Importing polars failed" in line and "SIGINT stays ignored" in line
            for line in said["logged"]
        ), said


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.parametrize(
    "leaves_by",
    [
        pytest.param("release", id="released"),
        pytest.param("failure", id="the-child-failed-to-start"),
    ],
)
@pytest.mark.unit
def test_a_held_ctrl_c_goes_to_a_handler_that_raises_nothing(leaves_by):
    """A Python handler is held whatever it does with a Ctrl-C, and the held one
    was raised as KeyboardInterrupt, so a handler that only records it was skipped
    and the caller got an exception the handler never raised. The held Ctrl-C is
    handed to that handler instead."""
    from automated_security_helper.utils.subprocess_utils import HeldInterrupt

    seen = []

    def _recorded(signum, frame):
        seen.append(signum)

    previous = signal.signal(signal.SIGINT, _recorded)
    try:
        if leaves_by == "release":
            with HeldInterrupt() as held:
                _sigint_to_myself()
                assert seen == []
                held.release()
        else:
            with pytest.raises(FileNotFoundError):
                with HeldInterrupt():
                    _sigint_to_myself()
                    raise FileNotFoundError("runtime")
        handler_after = signal.getsignal(signal.SIGINT)
    except KeyboardInterrupt:
        # Caught here: pytest reads a KeyboardInterrupt as the run being stopped.
        pytest.fail("the held Ctrl-C was raised, not handed to the handler held")
    finally:
        signal.signal(signal.SIGINT, previous)
    assert seen == [signal.SIGINT]
    assert handler_after is _recorded


@pytest.mark.skipif(os.name == "nt", reason="a SIGINT sent to a process is POSIX")
@pytest.mark.unit
def test_each_held_ctrl_c_reaches_the_handler_as_python_delivers_it():
    """Python calls a handler once per SIGINT, with its number as an int and the
    frame it arrived in. The hold handed two Ctrl-Cs over as one, and passed
    signal.SIGINT, an enum member."""
    from automated_security_helper.utils.subprocess_utils import HeldInterrupt

    seen = []

    def _recorded(signum, frame):
        arrived_in = (
            frame.f_code.co_name if isinstance(frame, types.FrameType) else None
        )
        seen.append((type(signum), signum, arrived_in))

    previous = signal.signal(signal.SIGINT, _recorded)
    try:
        with HeldInterrupt() as held:
            _sigint_to_myself()
            _sigint_to_myself()
            held.release()
    except KeyboardInterrupt:
        # Caught here: pytest reads a KeyboardInterrupt as the run being stopped.
        pytest.fail("a held Ctrl-C was raised, not handed to the handler held")
    finally:
        signal.signal(signal.SIGINT, previous)

    assert seen == [(int, int(signal.SIGINT), _sigint_to_myself.__name__)] * 2


@pytest.mark.unit
def test_the_runtime_is_started_off_the_main_thread(monkeypatch):
    """Only the main thread can set a signal handler, so off it nothing is held."""
    from automated_security_helper.interactions import run_ash_container
    from automated_security_helper.utils import subprocess_utils

    class _Finished(_StartedRuntime):
        returncode = 0

        def poll(self):
            return 0

    monkeypatch.setattr(
        subprocess_utils, "create_process_with_pipes", lambda **kwargs: _Finished()
    )
    before = signal.getsignal(signal.SIGINT)
    outcome = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            run_ash_container.run_cmd_direct(["runtime", "build", "."], check=False)
        )
    )
    worker.start()
    worker.join(timeout=30)

    assert [result.returncode for result in outcome] == [0]
    assert signal.getsignal(signal.SIGINT) is before


@pytest.mark.parametrize(
    "args, says",
    [
        pytest.param(
            ["--no-run"],
            "ASH container build interrupted before it finished.",
            id="build-only",
        ),
        pytest.param(
            [],
            "ASH container build interrupted before it finished: there is no verdict",
            id="build-and-scan",
        ),
    ],
)
@pytest.mark.unit
def test_build_image_names_a_verdict_only_when_it_would_have_scanned(
    isolated, monkeypatch, args, says
):
    """Without --no-run, build-image goes on to scan, so a verdict was owed."""
    from automated_security_helper.cli import image

    def _interrupted(**kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(image, "run_ash_scan", _interrupted)

    result = CliRunner().invoke(app, ["container", "build", *args])

    assert result.exit_code == 130, result.output
    assert says in result.stderr, result.stderr
    if "--no-run" in args:
        assert "verdict" not in result.stderr, result.stderr
