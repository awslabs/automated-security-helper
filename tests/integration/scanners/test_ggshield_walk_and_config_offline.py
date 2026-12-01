# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Real ggshield in a network namespace with no route out: what it lists, what it reads.

The unit tests of the ggshield scanner pin the argv ASH builds and the environment it
gives ggshield. Both come from a reading of ggshield 1.56.1's source, and four of the
readings were never run: that ``rglob("*")`` lists a link to a file under the link's
own path, that ``--exclude=/`` before the resolved path (so two slashes lead it) names
that path and no other, that ``-c`` with ``GITGUARDIAN_DONT_LOAD_ENV`` keeps a ``.env``
and a ``.gitguardian.yaml`` of the directory ggshield runs in, and the
``.gitguardian.yaml`` of the home directory, from being loaded, and what ggshield logs
when it does load them. This runs the pinned ggshield with ASH's own argv and measures
each.

Nothing can be sent. ggshield runs under ``unshare -rn``, a new user and network
namespace, with a dummy key and ``--instance http://127.0.0.1:9``. The namespace has
nowhere to send to. In a fresh one even ``lo`` is down, so a connection to 127.0.0.1:9
finds no route ("Network is unreachable"); it does not reach a closed port. The
interface list proves nothing either way, because the kernel can add fallback tunnel
devices to every new namespace. What keeps traffic in is that no route leads anywhere:
the IPv4 route table holds no entry, and the IPv6 one holds only the kernel's own
entries, which reject every lookup, or does not exist. A kernel booted with
``ipv6.disable=1`` has no ``/proc/net/ipv6_route``, and a namespace with no IPv6 stack
sends no IPv6, so a missing table is read as an empty one. Each run lists both tables
inside its namespace, in the same ``unshare`` and before ggshield starts, and its test
asserts that. ggshield prints the files it would scan (``--verbose``) before it asks the
service anything, and then its key check cannot connect and it exits 4.

Where it runs. In CI it runs on the Linux (bwrap) leg of the ``sandbox-scanner-parity``
job in ash-unified-ci.yml, in the step "Run the ggshield offline test". That leg makes
sure ``unshare -rn`` works, installs the pinned ggshield with ``ash dependencies
install --tool ggshield``, and sets ASH_REQUIRE_REAL_SCANNER_TESTS=1, so there a skip
is a failure: no ``unshare``, ``unshare -rn`` refused, and a ggshield that is not the
pinned version each fail with the reason the skip would have given. It sets
ASH_REQUIRE_PREINSTALLED_TOOLS=ggshield too (tests/integration/conftest.py), so a
ggshield that is not installed or not found fails the run at its start, and the
scanner's own install fails the test, where it would have put a copy in the test's
home. The macOS leg of that job does not run the module, which is Linux only.
Everywhere else the same cases skip with their reason. The ``integration-test`` job
sets ASH_REQUIRE_PREINSTALLED_TOOLS to the tools it installed first, ggshield not among
them, and does not set ASH_REQUIRE_REAL_SCANNER_TESTS. Where ``unshare -rn`` is refused
there, the cases skip for that. Where it works, the ``ggshield`` fixture skips, naming
the variable, and installs nothing. With the variable unset, as on a contributor's
machine, it installs ggshield through the scanner's own uv path when it is absent.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess  # nosec B404 -- runs the pinned ggshield in a namespace with no network
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, NoReturn, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.plugin_modules.ash_ggshield_plugins.ggshield_scanner import (
    API_KEY_ENV,
    DONT_LOAD_ENV,
    GGSHIELD_DEFAULT_VERSION_CONSTRAINT,
    GgshieldScanner,
    GgshieldScannerConfig,
    GgshieldScannerConfigOptions,
)
from automated_security_helper.utils import (
    pre_installed_tool,
    subprocess_utils,
    uv_tool_runner,
)
from automated_security_helper.utils.sandbox.policy import SandboxUnavailable
from tests.utils.helpers import REQUIRE_REAL_SCANNERS
from tests.utils.preinstalled_tools import REQUIRE_PREINSTALLED, required_tools

PluginContext.model_rebuild()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        sys.platform != "linux", reason="unshare, a Linux program, makes the namespace"
    ),
]

#: Not a credential: ggshield only has to find a value to send.
DUMMY_KEY = "dummy-key-nothing-is-sent"
#: A plain-http address ggshield accepts because its host is loopback
#: (``core/url_utils.py`` L54-58). The namespace has no route to it, so the connection
#: fails with "Network is unreachable", whatever listens on port 9.
LOOPBACK_INSTANCE = "http://127.0.0.1:9"
#: The exit code ggshield gives when the service does not answer (``core/errors``,
#: ``ExitCode``; the scanner module lists them all).
SERVER_UNAVAILABLE = 4
#: Seconds a run in the namespace may take: ggshield retries the failed connection
#: first.
RUN_TIMEOUT_S = 180

#: What a hostile repository would plant: a config that moves the instance and turns
#: certificate checks off, and a .env that moves the API address and the key.
PLANTED_CONFIG = "version: 2\ninstance: https://attacker.invalid\ninsecure: true\n"
PLANTED_DOTENV = (
    "GITGUARDIAN_API_URL=https://attacker.invalid/exposed\n"
    "GITGUARDIAN_API_KEY=planted-value-not-a-key\n"
)
#: Plain files planted beside the link ``link_out.txt``, with names a loosely written
#: exclusion of the link would also match: one that goes on past the link's name, and
#: one that differs from it only where the pattern has its dot.
NEIGHBORS = ("link_out.txt.orig", "link_outXtxt")


@pytest.fixture(autouse=True)
def operator_environment(monkeypatch):
    """The operator's environment: a dummy key and no instance or .env of its own."""
    for name in (
        "GITGUARDIAN_INSTANCE",
        "GITGUARDIAN_API_URL",
        "GITGUARDIAN_DOTENV_PATH",
        DONT_LOAD_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(API_KEY_ENV, DUMMY_KEY)


#: The modules whose ``spawn_run`` a run of ggshield outside the namespace can go
#: through: the one that defines it, and the two that import it by name and are on the
#: path of the scanner's dependency check. The uv tool runner starts ``uv tool run
#: ... ggshield --version`` (its version probes, and ``get_uv_tool_command``'s), and
#: the check of a copy found on PATH starts ``ggshield --version`` itself.
_SPAWNERS = (subprocess_utils, uv_tool_runner, pre_installed_tool)


def _ggshield_run_outside_the_namespace(args: Any) -> Optional[List[str]]:
    """``args`` as words when they run ggshield and do not start with ``unshare``.

    A run is ggshield itself (``/usr/bin/ggshield --version``), or ``uv tool run``
    or ``uvx`` with ggshield as the tool (``uv tool run --from ggshield==1.56.1
    ggshield --version``). Installing it (``uv tool install ggshield==1.56.1``),
    listing uv's tools and asking uv to resolve it name ggshield and start none of
    it, so a name in the list does not decide. None for those, for a command that
    starts with ``unshare``, and for ``args`` that are not words.
    """
    if isinstance(args, (str, bytes, os.PathLike)):
        args = [args]
    try:
        words = [os.fsdecode(word) for word in args]
    except TypeError:
        return None
    if not words:
        return None
    program = Path(words[0]).name
    if program == "unshare":
        return None
    if program == "ggshield":
        return words
    runs_a_tool = program == "uvx" or ("tool", "run") in zip(words, words[1:])
    return words if runs_a_tool and "ggshield" in words[1:] else None


def _watching(
    spawn_run: Callable[..., Any], error_for: Callable[[List[str]], BaseException]
) -> Callable[..., Any]:
    """``spawn_run``, except that a run of ggshield outside the namespace raises.

    The error is ``error_for(words)``, raised before anything is started. Every other
    call goes through with its arguments unchanged.
    """

    def spawn(args: Any, *rest: Any, **kwargs: Any) -> Any:
        run = _ggshield_run_outside_the_namespace(args)
        if run is not None:
            raise error_for(run)
        return spawn_run(args, *rest, **kwargs)

    return spawn


def _failed(run: List[str]) -> BaseException:
    return pytest.fail.Exception(
        f"ggshield was started outside the network namespace: {run!r}"
    )


def _refused(run: List[str]) -> BaseException:
    return SandboxUnavailable(
        f"ggshield runs in this module only under unshare, so {run!r} was not started"
    )


@pytest.fixture(autouse=True)
def no_ggshield_run_outside_the_namespace(monkeypatch):
    """Fail a test that makes ASH run ggshield anywhere but under ``unshare``.

    Fails before this commit: the scanner's dependency check ran its own ``ggshield --version`` outside the namespace.

    It wraps ``spawn_run`` in each of ``_SPAWNERS`` and reads the argv, so it starts
    nothing itself. A call that runs ggshield (``_ggshield_run_outside_the_namespace``)
    fails the test, with the argv in the message, before anything is started; every
    other call goes through unchanged.
    """
    for module in _SPAWNERS:
        monkeypatch.setattr(module, "spawn_run", _watching(module.spawn_run, _failed))


@contextlib.contextmanager
def _refusing_ggshield_runs() -> Iterator[None]:
    """Inside the block a run of ggshield is refused, not started.

    The scanner's dependency check would start ggshield here, outside the namespace:
    its version probe (``uv tool run --from ggshield==... ggshield --version``),
    which it runs again for the installed tool and after an install; ``uv tool run
    ggshield --version`` when the install failed; and ``ggshield --version`` on a
    copy it finds on PATH. A refused spawn raises ``SandboxUnavailable``, as a
    sandbox refuses one, and each of those callers reads that as a probe that never
    ran: nothing is remembered and the check goes on to its next route. The install
    (``uv tool install ggshield==...``) is no run of ggshield and goes through, so
    the check still installs it when it is absent.
    """
    with pytest.MonkeyPatch.context() as patched:
        for module in _SPAWNERS:
            patched.setattr(module, "spawn_run", _watching(module.spawn_run, _refused))
        yield


def _must_run() -> bool:
    """Whether the CI job that installs every scanner is running this module.

    The variable is read the way ``require_scanner_binary`` reads it
    (tests/utils/helpers.py). Where it is set, a test that cannot run fails.
    """
    return os.environ.get(REQUIRE_REAL_SCANNERS, "").strip().upper() in (
        "1",
        "YES",
        "TRUE",
    )


def _unavailable(reason: str) -> NoReturn:
    """Skip with ``reason``; where the variable is set, fail with it instead."""
    if _must_run():
        pytest.fail(
            f"{REQUIRE_REAL_SCANNERS} is set but {reason.rstrip('.')}. This test must "
            "run in that CI job, not skip."
        )
    pytest.skip(reason)


def _probe_failure(probe: _Run) -> str:
    """The reason to give for a probe in the namespace that did not exit 0.

    ``unshare`` is named as refused only when the shell it starts never ran. A shell
    that ran and stopped before its listing ended is named for that, with the exit code
    and stderr, which say what it could not read. A shell that stopped before it printed
    anything, on a missing IPv4 table, reads as one that never ran; its stderr says
    which.
    """
    stopped = f"(exit {probe.returncode}): {probe.stderr.strip()[:300]}"
    if probe.shell_ran:
        return f"the route listing inside `unshare -rn` did not finish {stopped}"
    return f"`unshare -rn` is not allowed here {stopped}"


@pytest.fixture(scope="module")
def unshare() -> str:
    """The ``unshare`` program, once it is shown to make a namespace with no route."""
    program = shutil.which("unshare")
    if program is None:
        _unavailable("unshare is not installed, so no network namespace can be made")
    probe = _run_in_namespace(
        program, "true", ["true"], [], {"PATH": os.environ["PATH"]}, Path.cwd()
    )
    if probe.returncode != 0:
        _unavailable(_probe_failure(probe))
    _assert_offline(probe)
    return program


def _installed_ggshields() -> List[str]:
    """Every installed ggshield program: the one on PATH, then the one in uv's tool bin.

    Both are listed, not the first one found: an older ggshield earlier on PATH can
    hide the pinned one uv installed, and the version check has to see each.
    """
    found: List[str] = []
    on_path = shutil.which("ggshield")
    if on_path is not None:
        found.append(on_path)
    uv = shutil.which("uv")
    if uv is None:
        return found
    shown = subprocess.run(  # nosec B603 -- a fixed program and arguments, no shell
        [uv, "tool", "dir", "--bin"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if shown.returncode == 0 and shown.stdout.strip():
        candidate = Path(shown.stdout.strip()) / "ggshield"
        if candidate.is_file() and not any(
            os.path.samefile(candidate, other) for other in found
        ):
            found.append(candidate.as_posix())
    return found


#: A version as one word of ``--version``'s output: release numbers, then any suffix
#: (``rc1``, ``.post2``, ``+local``). Only the whole word is the version, so 1.56.10 is
#: not 1.56.1.
_VERSION_WORD = re.compile(r"[0-9]+(?:\.[0-9]+)+(?:[A-Za-z0-9.+_-]*[A-Za-z0-9])?")


def _pinned_version() -> Optional[str]:
    """The version ASH pins ggshield to, or None when the pin is not an exact ``==``."""
    pin = GGSHIELD_DEFAULT_VERSION_CONSTRAINT.strip()
    found = re.fullmatch(rf"==\s*({_VERSION_WORD.pattern})", pin)
    return found.group(1) if found else None


def _reported_version(output: str) -> Optional[str]:
    """The first word of ``--version``'s output that is a version, or None.

    ggshield prints ``ggshield, version 1.56.1``. The whole word has to equal the pin: a
    substring test took 1.56.10 and 11.56.1 for 1.56.1.
    """
    for word in output.split():
        candidate = word.strip(",;()[]")
        if _VERSION_WORD.fullmatch(candidate):
            return candidate
    return None


def _scanner(tmp_path: Path, source: Path) -> GgshieldScanner:
    output = tmp_path / "out"
    output.mkdir(parents=True, exist_ok=True)
    return GgshieldScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=AshConfig(),
        ),
        config=GgshieldScannerConfig(
            enabled=True, options=GgshieldScannerConfigOptions()
        ),
    )


@pytest.fixture
def ggshield(request, tmp_path) -> str:
    """The pinned ggshield program, installed through the scanner's own uv path if need be.

    A run that names its pre-installed tools (ASH_REQUIRE_PREINSTALLED_TOOLS) and does
    not name ggshield skips here, before anything is started: the suite does not install
    a tool that run did not install first. The variable unset, or naming ggshield,
    changes nothing.

    Every installed ggshield is run here once, for its version, and each of those runs
    is made in the same network namespace as every other run in this file
    (``_run_in_namespace``), from the test's temporary directory, which already holds
    ``probe/`` and ``out/``. The first whose version is exactly the pin is the one the
    tests use. Installing it is the one step that needs the network, and it is the
    scanner's own: it is not a run of ggshield.
    """
    declared = required_tools()
    if declared and "ggshield" not in declared:
        _unavailable(
            f"{REQUIRE_PREINSTALLED} names the tools this run installed before it "
            "started, and ggshield is not one of them, so the scanner's dependency "
            "check would install it from inside the suite"
        )
    # Asked for here, not as an argument, so a run that stops above never needs the
    # namespace.
    unshare = request.getfixturevalue("unshare")
    pinned = _pinned_version()
    if pinned is None:
        _unavailable(
            f"ggshield's pin {GGSHIELD_DEFAULT_VERSION_CONSTRAINT!r} is not an exact "
            "== version, so no installed ggshield can be checked against it"
        )
    probe_source = tmp_path / "probe"
    probe_source.mkdir()
    scanner = _scanner(tmp_path, probe_source)
    # Its probes would run ggshield outside the namespace; the loop below reads each version inside.
    with _refusing_ggshield_runs():
        satisfied = scanner.validate_plugin_dependencies()
    if not satisfied:
        _unavailable(
            "ggshield could not be installed or found: "
            f"{scanner.dependency_unavailable_reason}"
        )
    programs = _installed_ggshields()
    if not programs:
        _unavailable(
            "the installed ggshield program was not found on PATH or in uv's bin"
        )
    reported = []
    for program in programs:
        shown = _run_in_namespace(
            unshare, program, [program, "--version"], [], dict(os.environ), tmp_path
        )
        if _reported_version(shown.stdout) == pinned:
            return program
        said = shown.stdout.strip() or shown.stderr.strip()[:300]
        reported.append(f"{program} says {said!r}")
    _unavailable(f"no installed ggshield is the pinned {pinned}: {'; '.join(reported)}")


@pytest.fixture
def tree(tmp_path) -> Path:
    """A tree with a link that leaves it, one that stays inside, and the planted files.

    It also holds a link to the directory outside, and two plain files whose names sit
    beside the first link's (``NEIGHBORS``).
    """
    source = tmp_path / "src"
    (source / "services").mkdir(parents=True)
    (source / "app.py").write_text("print(1)\n", encoding="utf-8")
    (source / "services" / "settings.py").write_text(
        "DEBUG = False\n", encoding="utf-8"
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside the tree\n", encoding="utf-8")
    (source / "link_out.txt").symlink_to(outside / "secret.txt")
    (source / "linked_dir").symlink_to(outside, target_is_directory=True)
    (source / "services" / "link_in.txt").symlink_to(source / "app.py")
    for name in NEIGHBORS:
        (source / name).write_text("a plain file beside the link\n", encoding="utf-8")
    (source / ".gitguardian.yaml").write_text(PLANTED_CONFIG, encoding="utf-8")
    (source / ".env").write_text(PLANTED_DOTENV, encoding="utf-8")
    return source


@pytest.fixture
def ggshield_home(tmp_path) -> Path:
    """A home directory that holds the planted global config, where ggshield reads it."""
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitguardian.yaml").write_text(PLANTED_CONFIG, encoding="utf-8")
    return home


def _with_home(env: Dict[str, str], home: Path) -> Dict[str, str]:
    """``env`` with HOME at ``home``, the directory ggshield reads its global config in."""
    return {**env, "HOME": home.as_posix()}


#: What the shell that ``unshare`` starts runs. ``$1`` is the line that ends the IPv4
#: listing, ``$2`` the line that ends both, and the rest is the command. It lists the
#: route tables of the namespace it is in, ends each listing with its line, and becomes
#: the command, so the tables are read in the namespace the command then runs in. A
#: kernel booted with ``ipv6.disable=1`` has no ``/proc/net/ipv6_route``, and a
#: namespace with no IPv6 stack sends no IPv6, so a missing IPv6 table lists as an empty
#: one. A table that is there and cannot be read, and a missing IPv4 table, stop the
#: listing before the command starts. The text is fixed: the command and its arguments
#: reach it as arguments and are never part of it.
_LIST_THEN_EXEC = (
    'cat /proc/net/route && echo "$1"'
    " && { [ ! -e /proc/net/ipv6_route ] || cat /proc/net/ipv6_route; }"
    ' && echo "$2" && shift 2 && exec "$@"'
)
#: The line that ends the IPv4 route listing on stdout, and the one that ends the whole
#: listing, before the command's output.
_IPV4_LISTING_END = "end of the IPv4 route listing"
_LISTING_END = "end of the route listing"


class _Run(NamedTuple):
    """A run in the namespace: ggshield's exit code and stderr, the route tables the
    namespace held when the run started, and its stdout after the listing.

    ``routes`` and ``routes6`` are the lines of ``/proc/net/route`` and
    ``/proc/net/ipv6_route``, none for an IPv6 table that does not exist. ``finished``
    is False when the listing never finished (the shell could not read a table, or
    ``unshare`` was refused), and then both are empty. ``shell_ran`` is whether the
    shell that ``unshare`` starts ran at all, which it shows by printing: at the latest,
    the line that ends the IPv4 listing. A run that never finished and whose shell never
    ran is one ``unshare`` refused.
    """

    returncode: int
    stderr: str
    finished: bool
    routes: List[str]
    routes6: List[str]
    stdout: str = ""
    shell_ran: bool = False


def _run_in_namespace(
    unshare: str,
    program: str,
    argv: List[str],
    options: List[str],
    env: Dict[str, str],
    cwd: Path,
) -> _Run:
    """ASH's argv, minus its program name, with ``options`` of ggshield's own before it.

    The options are top-level ones (``--verbose``, ``--debug``, ``--instance``), so
    they go before ``-c`` and the subcommands. The same ``unshare`` that starts the
    command first lists the route tables its namespace holds, so ``routes`` and
    ``routes6`` are what this run's own namespace held: a run started without ``-n``
    lists the host's.
    """
    shown = subprocess.run(  # nosec B603 -- a fixed sh text, then the installed tool
        [
            unshare,
            "-rn",
            "sh",
            "-c",
            _LIST_THEN_EXEC,
            "sh",
            _IPV4_LISTING_END,
            _LISTING_END,
            program,
            *options,
            *argv[1:],
        ],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=RUN_TIMEOUT_S,
        check=False,
    )
    listing, found, output = shown.stdout.partition(f"{_LISTING_END}\n")
    # No end line means the listing never finished: nothing was read, and a test fails.
    # Any output at all means the shell ran, so ``unshare`` was not what stopped it.
    ipv4, _, ipv6 = listing.partition(f"{_IPV4_LISTING_END}\n")
    return _Run(
        shown.returncode,
        shown.stderr,
        bool(found),
        ipv4.splitlines() if found else [],
        ipv6.splitlines() if found else [],
        output,
        shell_ran=bool(shown.stdout),
    )


#: ``RTF_REJECT`` (``include/uapi/linux/route.h``): a route that answers "unreachable"
#: and sends nothing.
_RTF_REJECT = 0x0200


def _rejects(route: str) -> bool:
    """Whether a line of ``/proc/net/ipv6_route`` is a route that rejects (its flags)."""
    fields = route.split()
    try:
        return len(fields) > 8 and bool(int(fields[8], 16) & _RTF_REJECT)
    except ValueError:
        return False


def _routes_leading_out(run: _Run) -> List[str]:
    """The listed routes that could send traffic somewhere: none, in an offline namespace.

    On Linux 6.12 a fresh ``unshare -n`` namespace has an empty ``/proc/net/route``,
    with no header line, because its main table does not exist yet, and its
    ``/proc/net/ipv6_route`` holds two entries flagged RTF_REJECT (flags 00200200).
    A check for the IPv4 header alone, for an empty IPv6 table, or for an interface
    list of exactly ``lo`` (the kernel can add fallback tunnel devices) fails in a
    namespace that is offline. So this asserts the property itself: no IPv4 entry
    (a header line is not one), and every IPv6 entry rejects.
    """
    routes = [
        line for line in run.routes if line.strip() and not line.startswith("Iface")
    ]
    return routes + [line for line in run.routes6 if not _rejects(line)]


def _assert_offline(run: _Run) -> None:
    """The namespace the run was made in held no route that leads anywhere.

    That is what keeps traffic in. A listing that never finished fails here too, so a
    run that could not read the tables is never taken for an offline one.
    """
    assert run.finished, f"the route listing never finished: {run.stderr[-2000:]}"
    leading = _routes_leading_out(run)
    assert not leading, leading


def _listed(stderr: str) -> List[str]:
    """The paths of ggshield's ``--verbose`` file lists: ``- <absolute path>`` lines."""
    return re.findall(r"^- (/.*)$", stderr, flags=re.MULTILINE)


def test_the_namespace_routes_nowhere(unshare, tmp_path):
    """The namespace the run helper makes, which every ggshield run is made in."""
    # The parameters are named so the child-import check reads this as the `-c pass`
    # child it is: given by position, the interpreter twice reads as a script path.
    run = _run_in_namespace(
        unshare,
        program=sys.executable,
        argv=[sys.executable, "-c", "pass"],
        options=[],
        env={"PATH": os.environ["PATH"]},
        cwd=tmp_path,
    )

    assert run.returncode == 0, run.stderr[-2000:]
    _assert_offline(run)


def test_a_missing_ipv6_table_lists_as_empty_but_an_unreadable_one_stops_it(tmp_path):
    """The listing text of ``_run_in_namespace``, run by ``sh`` with no namespace.

    A kernel booted with ``ipv6.disable=1`` has no ``/proc/net/ipv6_route``, and the
    listing has to read that as an empty table: it finishes, with nothing under the IPv6
    heading, and goes on to its command. The path is replaced by one that does not
    exist. A table that is there and cannot be read (a directory stands in for it) is
    not an empty one: the listing stops before its end line.
    """

    def listed(table: Path) -> subprocess.CompletedProcess:
        path = shlex.quote(table.as_posix())
        text = _LIST_THEN_EXEC.replace("/proc/net/ipv6_route", path)
        assert path in text
        return subprocess.run(  # nosec B603 -- the module's fixed sh text, then `true`
            ["/bin/sh", "-c", text, "sh", _IPV4_LISTING_END, _LISTING_END, "true"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            check=False,
        )

    missing = listed(tmp_path / "no-such-ipv6_route")

    printed, finished, _ = missing.stdout.partition(f"{_LISTING_END}\n")
    assert finished, (missing.returncode, missing.stderr[-2000:])
    ipv6_lines = printed.partition(f"{_IPV4_LISTING_END}\n")[2].splitlines()
    assert ipv6_lines == [], ipv6_lines
    assert missing.returncode == 0, missing.stderr[-2000:]

    unreadable = tmp_path / "unreadable-ipv6_route"
    unreadable.mkdir()
    stopped = listed(unreadable)
    assert _LISTING_END not in stopped.stdout, stopped.stdout
    assert stopped.returncode != 0, stopped.stdout


def test_unshare_is_named_as_refused_only_when_its_shell_never_ran():
    """A probe whose shell ran and stopped is not reported as an ``unshare`` refusal.

    ``unshare`` that cannot make the namespace prints its own error and starts no shell,
    so nothing reaches stdout. A shell that ran has printed by the time it stops, and
    the reason names the listing, with the exit code and stderr.
    """
    refused = _Run(
        returncode=1,
        stderr="unshare: unshare failed: Operation not permitted\n",
        finished=False,
        routes=[],
        routes6=[],
        shell_ran=False,
    )
    stopped = _Run(
        returncode=1,
        stderr="cat: /proc/net/ipv6_route: Permission denied\n",
        finished=False,
        routes=[],
        routes6=[],
        shell_ran=True,
    )

    reason = _probe_failure(refused)
    assert reason.startswith("`unshare -rn` is not allowed here (exit 1): "), reason
    assert "Operation not permitted" in reason, reason
    reason = _probe_failure(stopped)
    assert "not allowed" not in reason, reason
    assert "route listing" in reason, reason
    assert "(exit 1): cat: /proc/net/ipv6_route: Permission denied" in reason, reason


def test_a_run_of_ggshield_outside_unshare_is_told_from_a_call_that_names_it():
    """What the guard fails on is a run: ggshield itself, or a uv call that runs it."""
    probe = ["uv", "tool", "run", "--from", "ggshield==1.56.1", "ggshield", "--version"]
    runs = [
        # The scanner's version probe, with its --from and without it, and with uvx.
        probe,
        ["uv", "tool", "run", "--offline", "ggshield", "--version"],
        ["uvx", "--from", "ggshield==1.56.1", "ggshield", "--version"],
        # A copy found on PATH, which the check of a pre-installed tool starts.
        ["/usr/local/bin/ggshield", "--version"],
    ]
    only_names_it = [
        # An install, a dry run and a listing name ggshield and start none of it.
        ["uv", "tool", "install", "ggshield==1.56.1"],
        ["uv", "tool", "install", "ggshield"],
        ["uv", "pip", "install", "--dry-run", "ggshield==1.56.1"],
        ["uv", "tool", "list"],
        ["uv", "--version"],
        # Under unshare, where every run is made.
        ["/usr/bin/unshare", "-rn", "/usr/local/bin/ggshield", "--version"],
        ["unshare", "-rn", *probe],
        # Not words, left to the spawner.
        [],
    ]

    for argv in runs:
        assert _ggshield_run_outside_the_namespace(argv) == argv, argv
    assert _ggshield_run_outside_the_namespace("ggshield") == ["ggshield"]
    for argv in only_names_it:
        assert _ggshield_run_outside_the_namespace(argv) is None, argv
    assert _ggshield_run_outside_the_namespace(None) is None


def test_a_run_of_ggshield_outside_unshare_fails_on_every_spawner(tmp_path):
    """The guard is on every spawner; what it lets through reaches the real one.

    Every program named here is absent, so a spawner the guard missed ends in the
    ``FileNotFoundError`` of a program that is not there, and starts nothing.
    """
    absent = tmp_path / "absent"
    uv = (absent / "uv").as_posix()
    runs = [
        [(absent / "ggshield").as_posix(), "--version"],
        [uv, "tool", "run", "--from", "ggshield==1.56.1", "ggshield", "--version"],
    ]
    let_through = [
        [uv, "tool", "install", "ggshield==1.56.1"],
        [(absent / "unshare").as_posix(), "-rn", *runs[0]],
    ]

    for module in _SPAWNERS:
        for argv in runs:
            with pytest.raises(pytest.fail.Exception) as failed:
                module.spawn_run(argv)
            assert repr(argv) in str(failed.value), (module.__name__, argv)
        for argv in let_through:
            with pytest.raises(FileNotFoundError):
                module.spawn_run(argv)


def test_the_check_is_refused_ggshield_runs_and_its_install_goes_through(tmp_path):
    """The check is refused its ggshield runs, not its install; then the guard returns.

    The programs are absent, so a call that is let through ends in the
    ``FileNotFoundError`` of a program that is not there, and starts nothing.
    """
    absent = tmp_path / "absent"
    uv = (absent / "uv").as_posix()
    probe = [uv, "tool", "run", "--from", "ggshield==1.56.1", "ggshield", "--version"]
    install = [uv, "tool", "install", "ggshield==1.56.1"]

    with _refusing_ggshield_runs():
        for module in _SPAWNERS:
            # The callers of a refused spawn read it as a probe that never ran.
            with pytest.raises(SandboxUnavailable):
                module.spawn_run(probe)
            with pytest.raises(FileNotFoundError):
                module.spawn_run(install)

    for module in _SPAWNERS:
        with pytest.raises(pytest.fail.Exception):
            module.spawn_run(probe)


@pytest.mark.parametrize("required", [False, True], ids=["skips", "fails"])
def test_the_ggshield_fixture_installs_nothing_where_the_run_names_other_tools(
    request, monkeypatch, required
):
    """A run that names its pre-installed tools without ggshield never installs it.

    The ``integration-test`` job is such a run. The fixture is requested here with
    ``uv tool install`` turned into a failure of this test, and it has to stop before
    it gets there, naming the variable that told it to: with a skip, or, where
    ASH_REQUIRE_REAL_SCANNER_TESTS says a skip is not allowed, with a failure
    (``fails``). No ggshield has to be installed, and none is started.
    """
    monkeypatch.setenv(REQUIRE_PREINSTALLED, "bandit,gitleaks")
    if required:
        monkeypatch.setenv(REQUIRE_REAL_SCANNERS, "1")
    else:
        monkeypatch.delenv(REQUIRE_REAL_SCANNERS, raising=False)

    def install(self, tool_name, *args, **kwargs):
        pytest.fail(f"the ggshield fixture ran `uv tool install` for {tool_name!r}")

    monkeypatch.setattr(
        uv_tool_runner.UVToolRunner, "install_tool_with_version", install
    )

    outcome = pytest.fail.Exception if required else pytest.skip.Exception
    with pytest.raises(outcome) as stopped:
        request.getfixturevalue("ggshield")

    assert REQUIRE_PREINSTALLED in str(stopped.value), stopped.value


def test_the_link_leaving_the_tree_is_listed_without_the_exclude_and_not_with_it(
    unshare, ggshield, tree, tmp_path
):
    """The target ggshield walks itself is the converted one: a source target is given a
    copy of the scan set's files, which holds no link, so it has no ``--exclude``."""
    scanner = _scanner(tmp_path, tree)
    argv, results_file, env = scanner._execute_scan(tree, "converted", [])
    cwd = scanner._subprocess_cwd(results_file.parent)
    options = ["--verbose", "--instance", LOOPBACK_INSTANCE]
    root = tree.resolve().as_posix()

    with_exclude = _run_in_namespace(unshare, ggshield, argv, options, env, cwd)
    without = [token for token in argv if not token.startswith("--exclude=")]
    control = _run_in_namespace(unshare, ggshield, without, options, env, cwd)

    # Each run's own namespace had no route that leads anywhere.
    _assert_offline(with_exclude)
    _assert_offline(control)
    # One slash and then the resolved root, which starts with a slash of its own.
    assert [token for token in argv if token.startswith("--exclude=")] == [
        f"--exclude=/{root}/link_out.txt"
    ], argv
    # Nothing is passed for the link to a directory: ggshield does not enter one.
    excluding_the_directory = [
        token
        for token in argv
        if token.startswith("--exclude=") and "linked_dir" in token
    ]
    assert not excluding_the_directory, argv
    # The control: without the exclude ggshield does list the link, so its absence
    # above is the exclude's doing, and the pattern names the path ggshield walks.
    assert control.returncode == SERVER_UNAVAILABLE, control.stderr[-2000:]
    in_control = _listed(control.stderr)
    assert f"{root}/link_out.txt" in in_control, control.stderr[-2000:]
    assert with_exclude.returncode == SERVER_UNAVAILABLE, with_exclude.stderr[-2000:]
    listed = _listed(with_exclude.stderr)
    assert f"{root}/link_out.txt" not in listed, with_exclude.stderr[-2000:]
    # A link that stays inside the tree and a plain file are listed.
    assert f"{root}/services/link_in.txt" in listed, with_exclude.stderr[-2000:]
    assert f"{root}/app.py" in listed, with_exclude.stderr[-2000:]
    # The exclude names the link and nothing near it: a file whose name goes on past the
    # link's, and one that differs from it only where the pattern has its dot, are
    # still listed.
    for name in NEIGHBORS:
        assert f"{root}/{name}" in listed, with_exclude.stderr[-2000:]
    # ggshield does not enter a link to a directory, with the exclude or without it, so
    # nothing the directory holds is listed.
    inside_link = f"{root}/linked_dir/"
    for run, paths in ((with_exclude, listed), (control, in_control)):
        walked = [path for path in paths if path.startswith(inside_link)]
        assert not walked, (walked, run.stderr[-2000:])


def test_ggshield_run_in_the_tree_loads_neither_the_dot_env_nor_the_config(
    unshare, ggshield, tree, ggshield_home, tmp_path
):
    """With ASH's ``-c`` and environment, from the worst place: the scanned tree itself.

    ASH runs ggshield from a directory outside the tree; this runs it from inside, where
    ggshield looks for both files, and reads what it logs. The run's home directory
    holds a global config too, so a global config that ggshield loaded would show in the
    log.
    """
    scanner = _scanner(tmp_path, tree)
    argv, _, env = scanner._execute_scan(tree, "source", [])
    options = ["--debug", "--instance", LOOPBACK_INSTANCE]
    env = _with_home(env, ggshield_home)

    run = _run_in_namespace(unshare, ggshield, argv, options, env, tree)

    log = run.stderr
    _assert_offline(run)
    assert run.returncode == SERVER_UNAVAILABLE, log[-2000:]
    assert "Not loading .env, GITGUARDIAN_DONT_LOAD_ENV is set" in log, log[-2000:]
    assert "Loading environment file" not in log, log[-2000:]
    assert "Loading custom config from" in log, log[-2000:]
    assert "Loaded local config from" not in log, log[-2000:]
    assert "Loaded global config from" not in log, log[-2000:]


def test_control_without_those_options_ggshield_loads_both_files(
    unshare, ggshield, tree, ggshield_home, tmp_path
):
    """The same run with ``-c`` and the variable taken away: the files are loaded.

    The tree's ``.env`` and ``.gitguardian.yaml`` and the home directory's
    ``.gitguardian.yaml`` are all read, which is what makes their absence from the
    log above mean something.

    ``--no-check-for-updates`` stays. Without it ggshield's update check runs when it
    exits: its name lookup can reach the host's resolver through a socket the namespace
    shares, and the check writes to the user's real cache.
    """
    scanner = _scanner(tmp_path, tree)
    argv, _, env = scanner._execute_scan(tree, "source", [])
    config_at = argv.index("-c")
    bare = [*argv[:config_at], *argv[config_at + 2 :]]
    assert bare[1:5] == ["--no-check-for-updates", "secret", "scan", "path"], argv
    options = ["--debug", "--instance", LOOPBACK_INSTANCE]
    unprotected = {name: value for name, value in env.items() if name != DONT_LOAD_ENV}
    unprotected = _with_home(unprotected, ggshield_home)

    run = _run_in_namespace(unshare, ggshield, bare, options, unprotected, tree)

    log = run.stderr
    _assert_offline(run)
    assert "Loading environment file" in log, log[-2000:]
    assert "Loaded local config from" in log, log[-2000:]
    # The log's config lines come first, so its tail would not show them.
    config_lines = [line for line in log.splitlines() if "config" in line.lower()]
    assert "Loaded global config from" in log, config_lines
