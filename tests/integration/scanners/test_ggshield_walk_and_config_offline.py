# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Real ggshield in a network namespace that holds only loopback: what it lists, what it reads.

The unit tests of the ggshield scanner pin the argv ASH builds and the environment it
gives ggshield. Both come from a reading of ggshield 1.56.1's source, and four of the
readings were never run: that ``rglob("*")`` lists a link to a file under the link's
own path, that ``--exclude=//<resolved path>`` names that path and no other, that
``-c`` with ``GITGUARDIAN_DONT_LOAD_ENV`` keeps a ``.env`` and a ``.gitguardian.yaml``
of the directory ggshield runs in from being loaded, and what ggshield logs when it
does load them. This runs the pinned ggshield with ASH's own argv and measures each.

Nothing can be sent. ggshield runs under ``unshare -rn``, a new user and network
namespace whose only interface is loopback (the first test records it), with a dummy
key and ``--instance http://127.0.0.1:9``. It prints the files it would scan
(``--verbose``) before it asks the service anything, and then its key check meets a
closed port and it exits 4. The tests skip, with the reason, where ``unshare -rn`` is
not allowed, or ggshield 1.56.1 cannot be installed or found.

Runs in CI in the ``integration-test`` job (``--run-integration``) when the runner can
install ggshield and make a user namespace.
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 -- runs the pinned ggshield in a namespace with no network
import sys
from pathlib import Path
from typing import Dict, List, Optional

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

PluginContext.model_rebuild()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        sys.platform != "linux", reason="unshare, a Linux program, makes the namespace"
    ),
]

#: Not a credential: ggshield only has to find a value to send to the closed port.
DUMMY_KEY = "dummy-key-nothing-is-sent"
#: A plain-http address ggshield accepts because its host is loopback
#: (``core/url_utils.py`` L54-58). Port 9 is closed, and the namespace has no network.
LOOPBACK_INSTANCE = "http://127.0.0.1:9"
#: The exit code ggshield gives when the service does not answer (``core/errors``,
#: ``ExitCode``; the scanner module lists them all).
SERVER_UNAVAILABLE = 4
#: Seconds a run in the namespace may take: ggshield retries the closed port first.
RUN_TIMEOUT_S = 180

#: What a hostile repository would plant: a config that moves the instance and turns
#: certificate checks off, and a .env that moves the API address and the key.
PLANTED_CONFIG = "version: 2\ninstance: https://attacker.invalid\ninsecure: true\n"
PLANTED_DOTENV = (
    "GITGUARDIAN_API_URL=https://attacker.invalid/exposed\n"
    "GITGUARDIAN_API_KEY=planted-value-not-a-key\n"
)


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


@pytest.fixture(scope="module")
def unshare() -> str:
    """The ``unshare`` program, once it is shown to make a user and network namespace."""
    program = shutil.which("unshare")
    if program is None:
        pytest.skip("unshare is not installed, so no network namespace can be made")
    probe = subprocess.run(  # nosec B603 -- a fixed program and arguments, no shell
        [program, "-rn", "cat", "/proc/net/dev"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip(
            f"`unshare -rn` is not allowed here (exit {probe.returncode}): "
            f"{probe.stderr.strip()[:300]}"
        )
    return program


def _interfaces(unshare: str) -> List[str]:
    """The network interfaces a new namespace holds, as /proc/net/dev lists them."""
    shown = subprocess.run(  # nosec B603 -- a fixed program and arguments, no shell
        [unshare, "-rn", "cat", "/proc/net/dev"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return [
        line.split(":", 1)[0].strip()
        for line in shown.stdout.splitlines()
        if ":" in line
    ]


def _installed_ggshield() -> Optional[str]:
    """The installed ggshield program: on PATH, else in uv's tool bin directory."""
    on_path = shutil.which("ggshield")
    if on_path is not None:
        return on_path
    uv = shutil.which("uv")
    if uv is None:
        return None
    shown = subprocess.run(  # nosec B603 -- a fixed program and arguments, no shell
        [uv, "tool", "dir", "--bin"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if shown.returncode != 0 or not shown.stdout.strip():
        return None
    candidate = Path(shown.stdout.strip()) / "ggshield"
    return candidate.as_posix() if candidate.is_file() else None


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
def ggshield(tmp_path) -> str:
    """The pinned ggshield program, installed through the scanner's own uv path if need be."""
    probe_source = tmp_path / "probe"
    probe_source.mkdir()
    scanner = _scanner(tmp_path, probe_source)
    if not scanner.validate_plugin_dependencies():
        pytest.skip(
            "ggshield could not be installed or found: "
            f"{scanner.dependency_unavailable_reason}"
        )
    program = _installed_ggshield()
    if program is None:
        pytest.skip(
            "the installed ggshield program was not found on PATH or in uv's bin"
        )
    shown = subprocess.run(  # nosec B603 -- the installed tool, no shell
        [program, "--version"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    pinned = GGSHIELD_DEFAULT_VERSION_CONSTRAINT.removeprefix("==")
    if pinned not in shown.stdout:
        pytest.skip(
            f"the installed ggshield is not the pinned {pinned}: {shown.stdout.strip()}"
        )
    return program


@pytest.fixture
def tree(tmp_path) -> Path:
    """A tree with a link that leaves it, one that stays inside, and the planted files."""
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
    (source / "services" / "link_in.txt").symlink_to(source / "app.py")
    (source / ".gitguardian.yaml").write_text(PLANTED_CONFIG, encoding="utf-8")
    (source / ".env").write_text(PLANTED_DOTENV, encoding="utf-8")
    return source


def _run_in_namespace(
    unshare: str,
    program: str,
    argv: List[str],
    options: List[str],
    env: Dict[str, str],
    cwd: Path,
) -> subprocess.CompletedProcess:
    """ASH's argv, minus its program name, with ``options`` of ggshield's own before it.

    The options are top-level ones (``--verbose``, ``--debug``, ``--instance``), so
    they go before ``-c`` and the subcommands.
    """
    return subprocess.run(  # nosec B603 -- the installed tool in a namespace, no shell
        [unshare, "-rn", program, *options, *argv[1:]],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=RUN_TIMEOUT_S,
        check=False,
    )


def _listed(stderr: str) -> List[str]:
    """The paths of ggshield's ``--verbose`` file lists: ``- <absolute path>`` lines."""
    return re.findall(r"^- (/.*)$", stderr, flags=re.MULTILINE)


def test_the_namespace_holds_nothing_but_loopback(unshare):
    assert _interfaces(unshare) == ["lo"]


def test_the_link_leaving_the_tree_is_listed_without_the_exclude_and_not_with_it(
    unshare, ggshield, tree, tmp_path
):
    scanner = _scanner(tmp_path, tree)
    argv, results_file, env = scanner._execute_scan(tree, "source", [])
    cwd = scanner._subprocess_cwd(results_file.parent)
    options = ["--verbose", "--instance", LOOPBACK_INSTANCE]
    root = tree.resolve().as_posix()

    with_exclude = _run_in_namespace(unshare, ggshield, argv, options, env, cwd)
    without = [token for token in argv if not token.startswith("--exclude=")]
    control = _run_in_namespace(unshare, ggshield, without, options, env, cwd)

    assert [token for token in argv if token.startswith("--exclude=")] == [
        f"--exclude=//{root}/link_out.txt"
    ], argv
    # The control: without the exclude ggshield does list the link, so its absence
    # above is the exclude's doing, and the pattern names the path ggshield walks.
    assert control.returncode == SERVER_UNAVAILABLE, control.stderr[-2000:]
    assert f"{root}/link_out.txt" in _listed(control.stderr), control.stderr[-2000:]
    assert with_exclude.returncode == SERVER_UNAVAILABLE, with_exclude.stderr[-2000:]
    listed = _listed(with_exclude.stderr)
    assert f"{root}/link_out.txt" not in listed, with_exclude.stderr[-2000:]
    # A link that stays inside the tree and a plain file are listed.
    assert f"{root}/services/link_in.txt" in listed, with_exclude.stderr[-2000:]
    assert f"{root}/app.py" in listed, with_exclude.stderr[-2000:]


def test_ggshield_run_in_the_tree_loads_neither_the_dot_env_nor_the_config(
    unshare, ggshield, tree, tmp_path
):
    """With ASH's ``-c`` and environment, from the worst place: the scanned tree itself.

    ASH runs ggshield from a directory outside the tree; this runs it from inside, where
    ggshield looks for both files, and reads what it logs.
    """
    scanner = _scanner(tmp_path, tree)
    argv, _, env = scanner._execute_scan(tree, "source", [])
    options = ["--debug", "--instance", LOOPBACK_INSTANCE]

    run = _run_in_namespace(unshare, ggshield, argv, options, env, tree)

    log = run.stderr
    assert run.returncode == SERVER_UNAVAILABLE, log[-2000:]
    assert "Not loading .env, GITGUARDIAN_DONT_LOAD_ENV is set" in log, log[-2000:]
    assert "Loading environment file" not in log, log[-2000:]
    assert "Loading custom config from" in log, log[-2000:]
    assert "Loaded local config from" not in log, log[-2000:]
    assert "Loaded global config from" not in log, log[-2000:]


def test_control_without_those_options_ggshield_loads_both_files(
    unshare, ggshield, tree, tmp_path
):
    """The same run with ``-c`` and the variable taken away: both files are loaded."""
    scanner = _scanner(tmp_path, tree)
    argv, _, env = scanner._execute_scan(tree, "source", [])
    bare = [*argv[:1], *argv[4:]]
    assert bare[1:4] == ["secret", "scan", "path"], argv
    options = ["--debug", "--instance", LOOPBACK_INSTANCE]
    unprotected = {name: value for name, value in env.items() if name != DONT_LOAD_ENV}

    run = _run_in_namespace(unshare, ggshield, bare, options, unprotected, tree)

    log = run.stderr
    assert "Loading environment file" in log, log[-2000:]
    assert "Loaded local config from" in log, log[-2000:]
