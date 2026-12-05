# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support notice raised by a scan the express daemon runs reaches the client, once.

Why this exists
---------------
Under express mode a scan runs in a process forked from the resident daemon, with the
client's own stdout and stderr passed to it. The start check of that scan prints into
the passed stderr, so the notice is on the client's side exactly once, as it is for a
cold run; and the daemon's own log, which holds what the daemon itself prints, holds
none of it. A notice that landed in the daemon's log would be read by nobody, and one
that was printed by both sides would be said twice.

The host the notice describes is planted in the daemon and in the scan it forks: the
``sitecustomize`` of ``tests/utils/planted_child_host.py`` is on the ``PYTHONPATH`` that the
daemon's start keeps, and no scanner runs (the planted local mode returns no results).
Every run has a private ``XDG_RUNTIME_DIR``, short enough for a socket path, so no test
and no other user of the machine shares this daemon.

Integration tier: this starts the real daemon, and the real client talks to it. The
express end-to-end cells (``test_express_e2e.py``) hold the daemon's parity with the
cold run with real scanners; this file holds what it says.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.express import runtime
from tests.utils.planted_child_host import (
    reading,
    run_planted,
    scan_arguments,
    write_plant,
)

pytestmark = pytest.mark.integration

if not runtime.express_supported():
    pytest.skip("express mode is unix-only", allow_module_level=True)

CPU = "host.cpu.below-polars-runtime"
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _one_line(text: str) -> str:
    return " ".join(_ANSI.sub("", text).split())


def _runtime_base() -> str:
    base = tempfile.mkdtemp(prefix="ash-x")
    if len(base) > 60:
        # The default temporary directory (a CI lane's TMPDIR, say) can be longer
        # than an AF_UNIX socket name allows; /tmp never is.
        shutil.rmtree(base, ignore_errors=True)
        base = tempfile.mkdtemp(prefix="ash-x", dir="/tmp")  # nosec B108 - mkdtemp makes a private 0700 dir; the fixed parent keeps the socket path under the AF_UNIX cap
    assert len(base) < 68, f"temporary directory too long for a socket: {base}"
    return base


@pytest.fixture
def world(tmp_path):
    """A private daemon world on a planted host below polars' runtime, torn down after.

    The daemon retires itself after two minutes idle whatever a failing test leaves
    behind, and the teardown stops it at once.
    """
    base = _runtime_base()
    extra_env = {"XDG_RUNTIME_DIR": base, "ASH_EXPRESS_IDLE_SECONDS": "120"}
    plant = write_plant(tmp_path / "plant", reading(cpu_level="compat-only"))
    yield plant, extra_env
    run_planted(tmp_path, plant, "express", "stop", extra_env=extra_env)
    shutil.rmtree(base, ignore_errors=True)


def _status(tmp_path, plant, extra_env) -> dict:
    """``ash express status --json``'s object, whatever the daemon's state."""
    answer = run_planted(
        tmp_path, plant, "express", "status", "--json", extra_env=extra_env
    )
    lines = answer.stdout.strip().splitlines()
    assert lines, (answer.returncode, answer.stdout, answer.stderr)
    payload = json.loads(lines[-1])
    assert isinstance(payload, dict), payload
    return payload


def test_the_notice_is_on_the_clients_stderr_once_and_not_in_the_daemons_log(
    tmp_path, world
):
    plant, extra_env = world
    started = run_planted(tmp_path, plant, "express", "start", extra_env=extra_env)
    assert started.returncode == 0, (started.stdout, started.stderr)
    before = _status(tmp_path, plant, extra_env)
    assert before.get("running") is True, before

    # The transparent path: no flag, and the socket's existence routes the scan.
    scan = run_planted(
        tmp_path,
        plant,
        *scan_arguments(tmp_path, express="default"),
        extra_env=extra_env,
    )

    reason = sr.REGISTER.row(CPU).message
    assert _one_line(scan.stderr).count(reason) == 1, (scan.stdout, scan.stderr)
    assert reason not in _one_line(scan.stdout), scan.stdout
    after = _status(tmp_path, plant, extra_env)
    assert after.get("scans_served", 0) >= before.get("scans_served", 0) + 1, (
        "the scan did not go through the daemon, so the notice above came from a "
        "cold run"
    )
    daemon_log = Path(after["socket"]).with_suffix(".log")
    assert daemon_log.is_file(), f"the daemon wrote no log at {daemon_log}"
    assert reason not in _one_line(
        daemon_log.read_text(encoding="utf-8", errors="replace")
    )


def test_a_scan_on_a_supported_host_is_as_quiet_through_the_daemon_as_cold(tmp_path):
    """The control: with nothing planted below the supported configuration, the same
    daemon path prints no notice, so the one above is the planted host's."""
    base = _runtime_base()
    extra_env = {"XDG_RUNTIME_DIR": base, "ASH_EXPRESS_IDLE_SECONDS": "120"}
    plant = write_plant(tmp_path / "plant", reading())
    try:
        started = run_planted(tmp_path, plant, "express", "start", extra_env=extra_env)
        assert started.returncode == 0, (started.stdout, started.stderr)

        scan = run_planted(
            tmp_path,
            plant,
            *scan_arguments(tmp_path, express="default"),
            extra_env=extra_env,
        )

        assert not re.search(
            r"(unsupported|degraded) configuration:",
            _one_line(scan.stdout + scan.stderr),
        )
    finally:
        run_planted(tmp_path, plant, "express", "stop", extra_env=extra_env)
        shutil.rmtree(base, ignore_errors=True)
