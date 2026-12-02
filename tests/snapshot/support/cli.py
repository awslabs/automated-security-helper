# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Driving the ``ash`` CLI for snapshot tests, and pretending to be another host.

Nothing here normalizes output; the ``snapshot`` and ``text_snapshot`` fixtures still
do all of that. What lives here pins the *inputs* that would otherwise differ between
machines.

:func:`run_cli` invokes the real Typer ``app`` in-process with ``CliRunner`` and returns
one document per invocation: the command line, everything the user saw on the terminal
(stdout and stderr interleaved, as click 8.2+ records them), and the exit code. Each
run happens inside :func:`pinned_console`, which says what it pins and why.

:func:`displayed_cwd` fixes the cwd that ``Path.absolute()`` reports, for the few
outputs that draw a box around an absolute path.

:func:`simulated_host` makes this process answer as another OS and CPU. Patching
``platform.system`` alone is not enough, because two scanner configs read it while
their class body runs, at import:

- ``SemgrepScannerConfig.enabled = platform.system().lower() != "windows"``
- ``OpengrepScannerConfig.enabled = platform.system().lower() != "windows"``

pydantic copies those defaults into the core schema of every model that nests the
config (``ScannerConfigSegment``, ``AshConfig``) and into the default instances those
models hold, so each of those is patched and its schema rebuilt, then all of it is put
back afterwards. ``tests/snapshot/config/test_snapshot_config_hosts.py`` asserts every
path that reads the default sees the simulated value, so a change to how these
defaults are built fails there rather than as a confusing snapshot diff on Windows.

The host reader answers as the same host. The platform question a scanner answers (is
it skipped on this system) reads the operating system from the reader, not from the
``platform`` module, so a simulated Windows host skips semgrep because the reader says
Windows.
"""

from __future__ import annotations

import contextlib
import os
import platform
import shlex
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from types import ModuleType
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.utils.windows_console import windows_logging_kept_in_the_test


@dataclass(frozen=True)
class Host:
    """An OS and CPU as ``platform.system()`` and ``platform.machine()`` report them."""

    id: str
    system: str
    machine: str

    @property
    def is_windows(self) -> bool:
        return self.system.lower() == "windows"


LINUX_AMD64 = Host("linux-amd64", "Linux", "x86_64")
LINUX_ARM64 = Host("linux-arm64", "Linux", "aarch64")
DARWIN_AMD64 = Host("darwin-amd64", "Darwin", "x86_64")
DARWIN_ARM64 = Host("darwin-arm64", "Darwin", "arm64")
WINDOWS_AMD64 = Host("windows-amd64", "Windows", "AMD64")
WINDOWS_ARM64 = Host("windows-arm64", "Windows", "ARM64")
#: Neither a platform nor an architecture ASH knows, so both resolve to "unknown".
UNKNOWN_HOST = Host("freebsd-riscv64", "FreeBSD", "riscv64")

#: Every host ASH distinguishes, for surfaces that read the platform and the arch.
ALL_HOSTS = (
    LINUX_AMD64,
    LINUX_ARM64,
    DARWIN_AMD64,
    DARWIN_ARM64,
    WINDOWS_AMD64,
    WINDOWS_ARM64,
    UNKNOWN_HOST,
)

#: For surfaces that only differ between Windows and everything else (the semgrep and
#: opengrep defaults above).
CONFIG_HOSTS = (LINUX_AMD64, WINDOWS_AMD64)


def _windows_dependent_defaults():
    """(config class, segment field name) for each default evaluated at import."""
    from automated_security_helper.plugin_modules.ash_builtin.scanners.opengrep_scanner import (
        OpengrepScannerConfig,
    )
    from automated_security_helper.plugin_modules.ash_builtin.scanners.semgrep_scanner import (
        SemgrepScannerConfig,
    )

    return ((SemgrepScannerConfig, "semgrep"), (OpengrepScannerConfig, "opengrep"))


def _set_import_time_defaults(enabled: bool) -> None:
    from automated_security_helper.config.ash_config import (
        AshConfig,
        ScannerConfigSegment,
    )

    ash_config_scanners = AshConfig.model_fields["scanners"].default
    for config_cls, segment_field in _windows_dependent_defaults():
        config_cls.model_fields["enabled"].default = enabled
        config_cls.model_rebuild(force=True)
        # Default instances: object.__setattr__ skips validate_assignment, which is
        # the point; this is the value the class body would have produced.
        object.__setattr__(
            ScannerConfigSegment.model_fields[segment_field].default, "enabled", enabled
        )
        object.__setattr__(
            getattr(ash_config_scanners, segment_field), "enabled", enabled
        )
    ScannerConfigSegment.model_rebuild(force=True)
    AshConfig.model_rebuild(force=True)


#: The tokens the host reader uses for the systems and processors a ``Host`` names.
_OS_TOKENS = {"linux": "linux", "darwin": "darwin", "windows": "windows"}
_ARCH_TOKENS = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}


def host_reading(host: Host) -> Any:
    """The host reader's reading of ``host``.

    The reference host's facts with the operating system and the processor ``host``
    names, settled as a run's facts are. For linux-amd64 that is the reading the
    snapshot conftest pins.
    """
    from automated_security_helper.base import support_register as sr
    from automated_security_helper.utils import host_facts

    os_token = _OS_TOKENS.get(host.system.lower(), "other")
    arch = _ARCH_TOKENS.get(host.machine.lower(), "other")
    facts = sr.settle(
        replace(
            sr.REFERENCE_FACTS,
            os=os_token,
            host_os=os_token,
            os_release=os_token,
            arch=arch,
        )
    )
    return host_facts.HostReading(
        **{
            name: getattr(facts, name)
            for name in (*host_facts.FACT_FIELDS, "os_release")
        }
    )


def pin_host(monkeypatch: pytest.MonkeyPatch, host: Host) -> Callable[[], None]:
    """Answer as ``host`` until ``monkeypatch`` is undone; returns the defaults' undo.

    ``platform.system``/``platform.machine`` are patched on ``monkeypatch`` itself, so
    they come back when it is undone, in LIFO order with every other patch made through
    it. So is the host reader, which answers with :func:`host_reading` of ``host``: the
    platform question a scanner answers reads the operating system from it, not from the
    ``platform`` module. The import-time scanner defaults are not attributes
    ``monkeypatch`` can hold, so the caller runs the returned function to put them back.
    They are rebuilt only when ``host`` flips them relative to what
    ``platform.system()`` answers now, which on a Linux or macOS machine simulating a
    non-Windows host is never.
    """
    from automated_security_helper.utils import host_facts

    real_enabled = platform.system().lower() != "windows"
    simulated_enabled = not host.is_windows
    monkeypatch.setattr(platform, "system", lambda: host.system)
    monkeypatch.setattr(platform, "machine", lambda: host.machine)
    reading = host_reading(host)
    previous = host_facts.read_host_facts

    def read_as_host(sources: Any = None, **kwargs: Any) -> Any:
        # A read that names its own sources describes a host and reads what it
        # describes, as the snapshot conftest's pin does.
        if sources is not None:
            return previous(sources, **kwargs)
        return reading

    monkeypatch.setattr(host_facts, "read_host_facts", read_as_host)
    if host.is_windows:
        # On a CI runner, get_logger then sets the process locale and
        # PYTHONIOENCODING, which outlived the simulated host (see the helper).
        windows_logging_kept_in_the_test(monkeypatch)
    if simulated_enabled == real_enabled:
        return lambda: None
    _set_import_time_defaults(simulated_enabled)
    return lambda: _set_import_time_defaults(real_enabled)


@contextlib.contextmanager
def simulated_host(monkeypatch: pytest.MonkeyPatch, host: Host) -> Iterator[Host]:
    """Run the body as if on ``host``; restores the host it replaced on exit.

    "Replaced" is whatever ``platform.system()`` answers on entry, so this nests inside
    the linux-amd64 host tests/snapshot/conftest.py pins for every snapshot test: on
    exit the test is back on linux-amd64, and the conftest pin restores the machine's
    own host when the test's ``monkeypatch`` is undone.
    """
    with monkeypatch.context() as mp:
        restore_defaults = pin_host(mp, host)
        try:
            yield host
        finally:
            restore_defaults()


#: What ``Path.absolute()`` reports under :func:`displayed_cwd`. Same length in its
#: POSIX and Windows spellings, which is the property that matters (see below).
DISPLAYED_CWD = "/workspace/demo-project"


@contextlib.contextmanager
def displayed_cwd(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make ``Path.absolute()`` report :data:`DISPLAYED_CWD`; the real cwd is unchanged.

    For output that draws a rich box around an absolute path. The normalizer masks
    the path, but the box was padded to the real path's length first, so the border
    lands in a different column on every machine. A display-only cwd of fixed length
    keeps the geometry the same everywhere. Relative file access still goes to the
    real working directory, because only ``os.getcwd`` is replaced. A file or
    directory the product reaches through the displayed absolute path
    (``os.path.abspath`` reads ``os.getcwd``) is reached at the same place under the
    real working directory, so no test needs a writable ``/workspace``: ``Path.mkdir``
    is redirected, and so are the ``os`` calls the guarded staged write makes by
    name (``utils/sandbox/fs_guard.open_for_atomic_write`` takes ``os.path.abspath``
    of its target, then opens the staging file, stats, renames and unlinks beside
    it). Before that redirect every config the wizard wrote under this context
    failed with ENOENT at the staging open. Register DISPLAYED_CWD with
    ``snapshot_normalizer.add_root`` so its Windows spelling (backslashes)
    snapshots like the POSIX one.

    ``os.getcwd`` returns the native spelling (``\\workspace\\demo-project`` on
    Windows), as the real one does. From Python 3.13 ``Path.absolute()`` relies on
    that: it splits the cwd on the native separator only, so a POSIX-spelled cwd on
    Windows became one component, ``/workspace/demo-project\\probe``, which compares
    unequal to the same path parsed normally and failed the probe below.

    The redirect of ``pathlib``'s own accessor on Python 3.10 covers ``stat`` and
    ``lstat`` only: they are the two reads ``Path.is_dir`` and ``Path.exists`` make.
    The accessor binds its other calls (``open``, ``listdir``, ``mkdir``, ``unlink``
    and the rest) at import too, and they are not redirected, because nothing the
    product does under this context reaches them through a displayed path.
    """
    import pathlib

    native_cwd = str(pathlib.PurePath(DISPLAYED_CWD))
    real_cwd = pathlib.Path(os.getcwd())
    real_mkdir = pathlib.Path.mkdir

    def part_below_the_displayed_cwd(candidate):
        """The part of ``candidate`` below the displayed cwd, or None when it is elsewhere.

        The displayed name is rooted with no drive. On Windows, ``ntpath`` gives a
        rooted path the current drive when it makes it absolute (``realpath`` of
        a relative config path joins it onto the faked ``os.getcwd()``, then
        ``abspath`` prefixes the drive), so a path the product derived under the
        displayed cwd reads ``C:\\workspace\\demo-project\\...`` there and is
        matched with its own drive in front of the displayed name too.
        """
        try:
            return candidate.relative_to(native_cwd)
        except ValueError:
            pass
        if not candidate.drive:
            return None
        try:
            return candidate.relative_to(candidate.drive + native_cwd)
        except ValueError:
            return None

    def mkdir_below_the_real_cwd(self, *args, **kwargs):
        below = part_below_the_displayed_cwd(pathlib.PurePath(self))
        if below is None:
            return real_mkdir(self, *args, **kwargs)
        return real_mkdir(real_cwd / below, *args, **kwargs)

    def below_the_real_cwd(path):
        """A path under the displayed cwd, moved under the real one; others as given.

        Descriptors, bytes paths and paths elsewhere pass through untouched; a
        relative path is never under the displayed name, so it passes through too.
        """
        if path is None or isinstance(path, int):
            return path
        try:
            text = os.fspath(path)
        except TypeError:
            return path
        if isinstance(text, bytes):
            return path
        below = part_below_the_displayed_cwd(pathlib.PurePath(text))
        if below is None:
            return path
        return str(real_cwd / below)

    def one_path(real):
        def call(path, *args, **kwargs):
            return real(below_the_real_cwd(path), *args, **kwargs)

        return call

    def two_paths(real):
        def call(src, dst, *args, **kwargs):
            return real(
                below_the_real_cwd(src), below_the_real_cwd(dst), *args, **kwargs
            )

        return call

    with monkeypatch.context() as mp:
        mp.setattr(os, "getcwd", lambda: native_cwd)
        mp.setattr(pathlib.Path, "mkdir", mkdir_below_the_real_cwd)
        # The calls fs_guard.open_for_atomic_write makes by name on its abspath'd
        # target and the staging file beside it, and the writability read
        # ``os.access`` that ``dependencies install`` makes on the nearest
        # existing parent of its bin directory; each reaches the real cwd.
        for name in ("open", "stat", "lstat", "unlink", "remove", "chmod", "access"):
            mp.setattr(os, name, one_path(getattr(os, name)))
        for name in ("replace", "rename"):
            mp.setattr(os, name, two_paths(getattr(os, name)))
        accessor = getattr(pathlib, "_NormalAccessor", None)  # Python 3.10 only
        if accessor is not None and hasattr(accessor, "getcwd"):
            mp.setattr(accessor, "getcwd", staticmethod(lambda: native_cwd))
        if accessor is not None:
            # Python 3.10 binds ``stat`` (and, before 3.10, ``lstat``) into the
            # accessor class once, at import, so ``Path.is_dir`` and its siblings
            # never see the ``os`` names rebound above. Point the accessor at the
            # redirected functions, read after the loop; ``staticmethod`` keeps the
            # accessor from passing itself as the first argument.
            for name in ("stat", "lstat"):
                if hasattr(accessor, name):
                    mp.setattr(accessor, name, staticmethod(getattr(os, name)))
        probe = pathlib.Path("probe").absolute()
        if pathlib.PurePath(DISPLAYED_CWD, "probe") != probe:
            raise AssertionError(
                f"displayed_cwd did not take effect on this Python: {probe}"
            )
        yield


@dataclass(frozen=True)
class CliRun:
    args: tuple[str, ...]
    exit_code: int
    output: str
    exception: BaseException | None

    @property
    def document(self) -> str:
        """What a user typing the command would see, plus how it exited."""
        return (
            f"$ ash {shlex.join(self.args)}\n"
            f"{self.output.rstrip()}\n"
            f"[exit code: {self.exit_code}]\n"
        )


#: Every log record a CLI run creates is stamped with this instant (2030-03-17 UTC).
FROZEN_LOG_CLOCK = 1_900_000_000


class _FrozenLogClock:
    """Stands in for the ``time`` module inside ``logging`` only."""

    def __init__(self, real: ModuleType) -> None:
        self._real = real

    def time(self) -> float:
        return float(FROZEN_LOG_CLOCK)

    def time_ns(self) -> int:
        return FROZEN_LOG_CLOCK * 1_000_000_000

    def __getattr__(self, name: str):
        return getattr(self._real, name)


@contextlib.contextmanager
def pinned_console() -> Iterator[None]:
    """Make every rich console a CLI run builds render the same on every OS.

    - rich.print and rich.get_console share one global Console. A new one replaces it
      for the run, built last, so it reads the pinned COLUMNS/NO_COLOR/TERM and
      terminal size, not whatever terminal an earlier import saw. It is built as
      utils/console.py builds rich's global console (``new_global_console``): a run
      prints through the console ASH uses, which checks each line and does not wrap
      text off a terminal, not one rich builds without either.
    - ASH's log console passes ``_environ={}``, so it never reads COLUMNS and asks the
      process's real stdin/stdout/stderr for a size instead: 80 columns under xdist,
      the developer's terminal width under ``-n0``. The terminal is pinned to the same
      100x50 the environment advertises.
    - On real Windows rich treats any console whose stdout is not a VT-capable console
      as legacy and renders one column narrower. CliRunner's stream never is, so that
      is turned off; a simulated Windows host still gets ASH's own explicit
      ``legacy_windows=True`` log console, because that is ASH's choice, not rich's.
    - Log records are stamped with a frozen clock, so a log file a run writes into its
      tmp dir carries one instant. The console's time column does not depend on it:
      tests/snapshot/conftest.py draws that column as the constant ``[<LOG_TIME>]``
      for every snapshot test (normalize.py's docstring says why a text rule cannot).
    """
    import logging

    import rich.console

    with pytest.MonkeyPatch.context() as mp:
        # pytest's live-logging handler (log_cli = True in pytest.ini) suspends and
        # resumes capture around each record, and resuming reassigns sys.stdout,
        # undoing CliRunner's redirection for the rest of the run: everything after
        # the first propagating record (a DeprecationWarning routed through
        # py.warnings, on the first import of a module) lands in pytest's capture
        # instead of the result. tests/conftest.py detaches it from the ash logger
        # for the same reason; during a CLI run it is detached everywhere.
        loggers = [logging.getLogger()] + [
            obj
            for obj in logging.Logger.manager.loggerDict.values()
            if isinstance(obj, logging.Logger)
        ]
        for logger in loggers:
            kept = [
                h
                for h in logger.handlers
                if not type(h).__name__.startswith("_LiveLogging")
            ]
            if len(kept) != len(logger.handlers):
                mp.setattr(logger, "handlers", kept)
        mp.setattr(rich.console, "detect_legacy_windows", lambda: False)
        mp.setattr(os, "get_terminal_size", lambda *_: os.terminal_size((100, 50)))
        mp.setattr(logging, "time", _FrozenLogClock(time))
        # Last, so it is built in the environment pinned above.
        from automated_security_helper.utils.console import new_global_console

        mp.setattr(rich, "_console", new_global_console())
        yield


def run_cli(args: Sequence[str], *, stdin: str | None = None) -> CliRun:
    """Invoke ``ash <args>`` in-process. Uncaught exceptions propagate to the test."""
    from automated_security_helper.cli.main import app

    with pinned_console():
        result = CliRunner().invoke(app, list(args), input=stdin, catch_exceptions=True)
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        raise result.exception
    return CliRun(
        args=tuple(args),
        exit_code=result.exit_code,
        output=result.output,
        exception=result.exception,
    )


__all__ = [
    "ALL_HOSTS",
    "CONFIG_HOSTS",
    "CliRun",
    "Host",
    "LINUX_AMD64",
    "WINDOWS_AMD64",
    "pin_host",
    "run_cli",
    "simulated_host",
]
