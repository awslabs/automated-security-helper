# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Ctrl-C stops an HTTP `ash mcp` with exit status 130, as it stops a stdio one.

Why this exists
---------------
On every transport, a user's interrupt is exit status 130 (128 + SIGINT, what a
shell reports for a process SIGINT ended). uvicorn handles SIGINT itself: it
stops the server gracefully, which ends the app's lifespan and with it the scans
(cli/mcp._stop_scans_when_the_app_stops), and then raises SIGINT again, which
reaches `ash mcp` as KeyboardInterrupt. `ash mcp` turned that into exit 0, the
status of a client that closed the connection.

These tests drive a real `ash mcp --transport streamable-http` or `sse` process
and send it SIGINT: once with no client, and once with a client session open and
a scan running, whose scanner's tool ignores SIGTERM and starts a child that
ignores it too, as in test_mcp_stdio_shutdown.py. SIGTERM, for comparison, ends
the process by SIGTERM: uvicorn raises it again once it has stopped.

A scan busy in Python, where no cancel check reaches it, would hold a Ctrl-C or
a SIGHUP for as long as it had left to run: the stop is done within 1.5 s, but
asyncio would then wait for the scan's thread before uvicorn returned, and the
interpreter would wait for it again at exit, so with a phase busy for 30 s,
Ctrl-C would exit 130 after about 32 s. The server exits once the stop is done,
as a stdio server does.

A second Ctrl-C has to end a server whose stop is waiting for a request a
client kept open. uvicorn's first Ctrl-C waits for the open connections to close
before the app's lifespan stops the scans, and its second, the "force quit" it
offers while it waits, skips that lifespan; measured on uvicorn 0.54.0 under
Python 3.14, the server went on waiting all the same, in asyncio's
Server.wait_closed (which waits for every connection since Python 3.12.1), for
as long as the client kept the request open: 20 s and 60 s, with the scan's
tool and its child running throughout, and SIGKILL, the one signal left that
ends it, would leave them both running. The second Ctrl-C kills the tools'
process groups and exits with 130 at once.

A server started with SIGINT ignored is the exception, as it is on stdio. A
shell starts a background job (`ash mcp --transport streamable-http &`) with
SIGINT ignored, so that a Ctrl-C meant for the job in the foreground does not
reach it. uvicorn installed a SIGINT handler of its own whatever was set before,
so that Ctrl-C stopped the background server. So is one started with SIGHUP
ignored, as nohup starts one so that it outlives its terminal: the server's own
SIGHUP handler replaced that, so that closing the terminal stopped it.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import anyio
import pytest

from automated_security_helper.cli.mcp import _GRACEFUL_SHUTDOWN_SECONDS
from automated_security_helper.cli.mcp_server import STDIO_SCAN_STOP_TIMEOUT_SECONDS
from automated_security_helper.core.previous_results import (
    HELD_DIR_NAME,
    RESTORING_DIR_NAME,
    holds_restored_results,
)
from tests.utils.helpers import checkout_env
from tests.utils.processes import process_running

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals"),
]

#: SIGHUP where the platform has one. Windows has none, and a bare
#: ``signal.SIGHUP`` at module level raised AttributeError at collection there,
#: before the skipif above could apply to any test, so every unit-test job on
#: Windows reported the whole module as a collection error. Read with getattr,
#: as the product does (cli/mcp/__init__.py), and the sighup parameter of each
#: test below is skipped, with its reason, where the signal is absent.
_SIGHUP = getattr(signal, "SIGHUP", None)
_SIGHUP_PARAM = pytest.param(
    _SIGHUP,
    marks=[]
    if _SIGHUP is not None
    else [pytest.mark.skip(reason="this platform has no SIGHUP")],
)

STARTUP_TIMEOUT_SECONDS = 180

#: Long enough to tell a server that does not stop from a slow one.
SIGNAL_WAIT_SECONDS = 20

#: `ash mcp`'s exit status on Ctrl-C, on every transport.
INTERRUPTED = 130

#: How long a server started with a signal ignored must outlive that signal.
IGNORED_SIGNAL_WAIT_SECONDS = 2

#: Runs the command after the signal number with that signal ignored, as a shell
#: starts a background job (SIGINT) and nohup starts a command (SIGHUP). An
#: ignored signal stays ignored across exec, and Python leaves it so.
SIGNAL_IGNORED = (
    "import os, signal, sys\n"
    "signal.signal(int(sys.argv.pop(1)), signal.SIG_IGN)\n"
    "os.execv(sys.executable, [sys.executable] + sys.argv[1:])\n"
)

BOOTSTRAP = r"""
import sys
from unittest.mock import patch

from automated_security_helper.utils.subprocess_utils import run_command

out, transport, port = sys.argv.pop(1), sys.argv.pop(1), sys.argv.pop(1)

TOOL = (
    "import os, pathlib, signal, subprocess, sys, time\n"
    "out = pathlib.Path(sys.argv[1])\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "subprocess.Popen([sys.executable, '-c', "
    "'import os, pathlib, signal, sys, time\\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
    "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\\n"
    "time.sleep(120)\\n', str(out / 'grandchild.pid')])\n"
    "for _ in range(400):\n"
    "    if (out / 'grandchild.pid').exists(): break\n"
    "    time.sleep(0.05)\n"
    "(out / 'tool.pid').write_text(str(os.getpid()))\n"
    "time.sleep(120)\n"
)


def phases(*args, **kwargs):
    run_command([sys.executable, "-c", TOOL, out])
    raise AssertionError("the scan was not stopped")


with patch(
    "automated_security_helper.core.execution_engine.ScanExecutionEngine.execute_phases",
    side_effect=phases,
):
    from automated_security_helper.cli.entrypoint import main

    sys.argv = [
        "ash", "mcp", "--transport", transport, "--host", "127.0.0.1", "--port", port
    ]
    main()
"""

PREVIOUS = {
    "reports/ash.sarif": '{"previous": "sarif"}',
    "ash_aggregated_results.json": '{"previous": "results"}',
}


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = project / ".ash" / "ash_output"
    for rel, text in PREVIOUS.items():
        path = output / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return project


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


#: The variable that tells the stop-timing probe's sitecustomize.py (further
#: down) that it runs in the server it was written for.
STOP_PROBE_GATE = "STOP_TIMING_PROBE_ON"


def _start(
    tmp_path: Path,
    project: Path,
    transport: str,
    port: int,
    stderr,
    ignored: Optional[int] = None,
    bootstrap_text: str = BOOTSTRAP,
    probe_dir: Optional[Path] = None,
):
    bootstrap = tmp_path / "bootstrap.py"
    bootstrap.write_text(bootstrap_text, encoding="utf-8")
    env = checkout_env()
    env["ASH_MCP_ALLOWED_ROOTS"] = str(tmp_path)
    env.pop("ASH_MCP_TRANSPORT", None)
    if probe_dir is not None:
        env["PYTHONPATH"] = os.pathsep.join([str(probe_dir), env["PYTHONPATH"]])
        env[STOP_PROBE_GATE] = "1"
    command = [sys.executable, str(bootstrap), str(tmp_path), transport, str(port)]
    if ignored is not None:
        command[1:1] = ["-c", SIGNAL_IGNORED, str(int(ignored))]
    return subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr,
        cwd=str(project),
        env=env,
    )


def _wait_until_listening(process: subprocess.Popen, port: int) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while True:
        assert process.poll() is None, "the server exited before it listened"
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            assert time.monotonic() < deadline, "the server never listened"
            time.sleep(0.05)


def _wait_after_signal(process: subprocess.Popen) -> Optional[int]:
    """The process's exit status, or None if it is still running."""
    try:
        return process.wait(timeout=SIGNAL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        return None


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
        process.wait()


def _pids_written(tmp_path: Path) -> Optional[Dict[str, int]]:
    """The tool's and its child's pids, or None while either is still unwritten.

    Path.write_text creates the file before it writes into it, so each pid file
    exists, empty, for a moment before it holds the pid; and TOOL's own wait for
    grandchild.pid breaks on existence, so tool.pid can be complete while
    grandchild.pid is still empty. On a loaded runner a reader that took
    existence for content read '' here, once per platform (int('') at the read).
    Content is the signal, as in the lifecycle test's CHILD, which touches its
    gate file only after the pid is written.
    """
    pids: Dict[str, int] = {}
    for name in ("tool", "grandchild"):
        path = tmp_path / f"{name}.pid"
        text = path.read_text() if path.exists() else ""
        if not text:
            return None
        pids[name] = int(text)
    return pids


def _wait_for_tree(tmp_path: Path) -> Dict[str, int]:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while (pids := _pids_written(tmp_path)) is None:
        assert time.monotonic() < deadline, (
            "the scanner's tool and its child never wrote their pids"
        )
        time.sleep(0.05)
    return pids


#: The moment a pid-file writer was preempted between creating its file and
#: writing into it, held still: one file complete, the other existing and
#: empty. The first ordering is TOOL caught before its own write; the second
#: is TOOL's existence-gated wait letting it finish while the grandchild's
#: write is still open. CI hit each once, as int('') at _wait_for_tree's read.
_PARTIAL_WRITES = {
    "tool-pid-still-empty": {"tool.pid": "", "grandchild.pid": "202"},
    "grandchild-pid-still-empty": {"tool.pid": "101", "grandchild.pid": ""},
}

_COMPLETE_PIDS = {"tool.pid": "101", "grandchild.pid": "202"}


@pytest.mark.parametrize("partial", list(_PARTIAL_WRITES))
def test_wait_for_tree_waits_out_a_pid_file_created_but_not_yet_written(
    tmp_path, partial
):
    """A pid file that exists holds its pid only once its writer has written it.

    _wait_for_tree returns the written pids, however late the writer lands,
    rather than reading existence as content.
    """
    for name, text in _PARTIAL_WRITES[partial].items():
        (tmp_path / name).write_text(text)

    def _writer_lands() -> None:
        for name, text in _PARTIAL_WRITES[partial].items():
            if not text:
                (tmp_path / name).write_text(_COMPLETE_PIDS[name])

    timer = threading.Timer(0.3, _writer_lands)
    timer.start()
    try:
        assert _wait_for_tree(tmp_path) == {"tool": 101, "grandchild": 202}
    finally:
        timer.cancel()
        timer.join()


def _kill_leftovers(pids: Dict[str, int]) -> None:
    for pid in pids.values():
        if process_running(pid):
            os.kill(pid, signal.SIGKILL)


#: _still_running's answer when the server ended the tool and its child.
NOTHING_RUNNING = {"tool": False, "grandchild": False}


def _still_running(pids: Dict[str, int]) -> Dict[str, bool]:
    """Which of the tool and its child are running.

    Read as soon as the server has exited, before _kill_leftovers. Read after
    it, the answer raced the test's own SIGKILL, so it could say a process the
    server had left running was gone.
    """
    return {name: process_running(pid) for name, pid in pids.items()}


@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_ctrl_c_stops_an_idle_http_server_with_130(tmp_path, transport):
    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(tmp_path, project, transport, port, stderr)
    try:
        _wait_until_listening(process, port)
        sent = time.monotonic()
        process.send_signal(signal.SIGINT)
        status = _wait_after_signal(process)
        took = time.monotonic() - sent
    finally:
        _stop(process)

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert status == INTERRUPTED, (status, stderr_text[-2000:])
    assert took < 10.0, (took, stderr_text[-2000:])


@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_sigterm_ends_an_idle_http_server_by_sigterm(tmp_path, transport):
    """uvicorn stops gracefully and then raises SIGTERM again, which ends the process."""
    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(tmp_path, project, transport, port, stderr)
    try:
        _wait_until_listening(process, port)
        sent = time.monotonic()
        process.send_signal(signal.SIGTERM)
        status = _wait_after_signal(process)
        took = time.monotonic() - sent
    finally:
        _stop(process)

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert status == -signal.SIGTERM, (status, stderr_text[-2000:])
    assert took < 10.0, (took, stderr_text[-2000:])


#: A request each transport's own endpoint answers without opening a session:
#: method, path, headers, and the status and body text it answers with.
PROBES = {
    "streamable-http": (
        "GET",
        "/mcp",
        {"mcp-session-id": "not-a-session"},
        404,
        "Session not found",
    ),
    "sse": (
        "POST",
        "/messages/",
        {"content-type": "application/json"},
        400,
        "session_id is required",
    ),
}


def _probe(port: int, transport: str) -> tuple:
    """The status and body the transport's endpoint answers PROBES' request with."""
    import httpx

    method, path, headers, _, _ = PROBES[transport]
    response = httpx.request(
        method, f"http://127.0.0.1:{port}{path}", headers=headers, timeout=10.0
    )
    return response.status_code, response.text


@pytest.mark.parametrize(
    "ignored", [signal.SIGINT, _SIGHUP_PARAM], ids=["sigint", "sighup"]
)
@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_an_http_server_started_with_a_signal_ignored_keeps_it_ignored(
    tmp_path, transport, ignored
):
    """As a stdio server does. SIGTERM still stops it, as it stops one that did not
    start with the signal ignored."""
    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(tmp_path, project, transport, port, stderr, ignored=ignored)
    answer = None
    try:
        _wait_until_listening(process, port)
        process.send_signal(ignored)
        try:
            after_ignored = process.wait(timeout=IGNORED_SIGNAL_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            after_ignored = None
            answer = _probe(port, transport)
        alive = process.poll() is None
        process.send_signal(signal.SIGTERM)
        after_sigterm = _wait_after_signal(process)
    finally:
        _stop(process)

    name = signal.Signals(ignored).name
    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert after_ignored is None, (
        f"the server exited with {after_ignored} on a {name} it started with ignored",
        stderr_text[-2000:],
    )
    _, _, _, status, text = PROBES[transport]
    assert answer is not None and answer[0] == status and text in answer[1], (
        answer,
        stderr_text[-2000:],
    )
    assert alive, stderr_text[-2000:]
    assert after_sigterm == -signal.SIGTERM, (after_sigterm, stderr_text[-2000:])


def test_ctrl_c_stops_the_scans_of_a_streamable_http_server(tmp_path):
    """With a client session open, as a client that has not left holds one."""
    import httpx
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(tmp_path, project, "streamable-http", port, stderr)
    found: Dict[str, object] = {}

    async def _run() -> None:
        url = f"http://127.0.0.1:{port}/mcp"
        async with httpx.AsyncClient(timeout=30.0) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (
                read,
                write,
            ):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    begun = await session.call_tool(
                        "run_ash_scan", {"source_dir": str(project)}
                    )
                    found["begun"] = begun.structured_content
                    pids = await anyio.to_thread.run_sync(_wait_for_tree, tmp_path)
                    found["pids"] = pids
                    sent = time.monotonic()
                    process.send_signal(signal.SIGINT)
                    found["status"] = await anyio.to_thread.run_sync(
                        _wait_after_signal, process
                    )
                    found["took"] = time.monotonic() - sent
                    found["running"] = _still_running(pids)
                    # The server is gone; leaving the session would only report
                    # that the connection broke.
                    raise _Done

    try:
        _wait_until_listening(process, port)
        try:
            anyio.run(_run)
        except BaseException as error:  # noqa: BLE001 -- see _Done
            if not _left_with_done(error):
                raise
    finally:
        _stop(process)
        _kill_leftovers(found.get("pids", {}))

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert found["begun"]["result"]["success"] is True, found["begun"]
    assert found["status"] == INTERRUPTED, (found["status"], stderr_text[-2000:])
    assert found["took"] < 10.0, (found["took"], stderr_text[-2000:])
    assert found["running"] == NOTHING_RUNNING, (
        "the tool or its child outlived the server",
        found["running"],
    )
    output = project / ".ash" / "ash_output"
    results = {rel: (output / rel).read_text(encoding="utf-8") for rel in PREVIOUS}
    assert results == PREVIOUS, "the previous results were not put back"
    assert holds_restored_results(output)
    assert not (output / HELD_DIR_NAME).exists(), "a held set was left behind"


#: A scan busy in Python for 30 s, where no cancel check reaches it, while its
#: scanner's tool (BOOTSTRAP's) runs on a thread of the scan's own. The cancel
#: stops the tool, but the scan's thread is still running when the server's stop
#: is done, and asyncio's shutdown waited for it before uvicorn returned: the
#: server exited 30 s after the signal.
BUSY_BOOTSTRAP = r"""
import contextvars
import pathlib
import sys
import threading
import time
from unittest.mock import patch

from automated_security_helper.utils.subprocess_utils import run_command

out, transport, port = sys.argv.pop(1), sys.argv.pop(1), sys.argv.pop(1)

TOOL = (
    "import os, pathlib, signal, subprocess, sys, time\n"
    "out = pathlib.Path(sys.argv[1])\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "subprocess.Popen([sys.executable, '-c', "
    "'import os, pathlib, signal, sys, time\\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
    "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\\n"
    "time.sleep(120)\\n', str(out / 'grandchild.pid')])\n"
    "for _ in range(400):\n"
    "    if (out / 'grandchild.pid').exists(): break\n"
    "    time.sleep(0.05)\n"
    "(out / 'tool.pid').write_text(str(os.getpid()))\n"
    "time.sleep(120)\n"
)


def phases(*args, **kwargs):
    # The scan's context, so the tool is a cancellable spawn of this scan.
    threading.Thread(
        target=contextvars.copy_context().run,
        args=(run_command, [sys.executable, "-c", TOOL, out]),
        daemon=True,
    ).start()
    while not (pathlib.Path(out) / "tool.pid").exists():
        time.sleep(0.05)
    (pathlib.Path(out) / "busy").write_text("1")
    time.sleep(30)
    raise AssertionError("the busy scan finished")


with patch(
    "automated_security_helper.core.execution_engine.ScanExecutionEngine.execute_phases",
    side_effect=phases,
):
    from automated_security_helper.cli.entrypoint import main

    sys.argv = [
        "ash", "mcp", "--transport", transport, "--host", "127.0.0.1", "--port", port
    ]
    main()
"""

#: What `ash mcp` over HTTP exits with when each signal stops it: 130 for Ctrl-C,
#: as on every transport, and 0 for SIGHUP. uvicorn raises SIGTERM again once it
#: has stopped, which ends the process by SIGTERM.
STOPPED_BY = {
    signal.SIGINT: INTERRUPTED,
    signal.SIGTERM: -signal.SIGTERM,
}
if _SIGHUP is not None:
    STOPPED_BY[_SIGHUP] = 0


def _client(transport: str, port: int, http_client):
    """The SDK's own client for ``transport``: its (read, write) streams."""
    from mcp.client.sse import sse_client
    from mcp.client.streamable_http import streamable_http_client

    if transport == "streamable-http":
        return streamable_http_client(
            f"http://127.0.0.1:{port}/mcp", http_client=http_client
        )
    return sse_client(f"http://127.0.0.1:{port}/sse")


def _wait_until_busy(tmp_path: Path) -> Dict[str, int]:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while not (tmp_path / "busy").exists():
        assert time.monotonic() < deadline, "the busy scan never started"
        time.sleep(0.05)
    return _wait_for_tree(tmp_path)


@pytest.mark.parametrize(
    "signum",
    [signal.SIGINT, _SIGHUP_PARAM, signal.SIGTERM],
    ids=["sigint", "sighup", "sigterm"],
)
@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_a_signal_stops_an_http_server_promptly_while_a_scan_is_busy_in_python(
    tmp_path, transport, signum
):
    """The stop is done within 1.5 s; the server then exits without waiting for
    the scan's thread, as a stdio server does (cli/mcp_server._stop_on_signal).

    The scan's previous results stay held in .ash_previous_results, where the
    next scan in that directory takes them back: its thread never got to put
    them back.
    """
    import httpx
    from mcp.client.session import ClientSession

    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(
            tmp_path, project, transport, port, stderr, bootstrap_text=BUSY_BOOTSTRAP
        )
    found: Dict[str, object] = {}

    async def _run() -> None:
        async with httpx.AsyncClient(timeout=30.0) as http_client:
            async with _client(transport, port, http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    begun = await session.call_tool(
                        "run_ash_scan", {"source_dir": str(project)}
                    )
                    found["begun"] = begun.structured_content
                    pids = await anyio.to_thread.run_sync(_wait_until_busy, tmp_path)
                    found["pids"] = pids
                    sent = time.monotonic()
                    process.send_signal(signum)
                    found["status"] = await anyio.to_thread.run_sync(
                        _wait_after_signal, process
                    )
                    found["took"] = time.monotonic() - sent
                    found["running"] = _still_running(pids)
                    raise _Done

    try:
        _wait_until_listening(process, port)
        try:
            anyio.run(_run)
        except BaseException as error:  # noqa: BLE001 -- see _Done
            if not _left_with_done(error):
                raise
    finally:
        _stop(process)
        _kill_leftovers(found.get("pids", {}))

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert found["begun"]["result"]["success"] is True, found["begun"]
    assert found["status"] == STOPPED_BY[signum], (
        found["status"],
        found["took"],
        stderr_text[-2000:],
    )
    assert found["took"] < 10.0, (found["took"], stderr_text[-2000:])
    assert found["running"] == NOTHING_RUNNING, (
        "the tool or its child outlived the server",
        found["running"],
    )
    held = project / ".ash" / "ash_output" / HELD_DIR_NAME
    kept = {rel: (held / rel).read_text(encoding="utf-8") for rel in PREVIOUS}
    assert kept == PREVIOUS, "the previous results were not kept"


#: What uvicorn logs once its stop is waiting for the open connections to close.
DRAINING = "Waiting for connections to close"


def _hold_a_request_open(transport: str, port: int) -> List[socket.socket]:
    """Send a request whose headers are complete and whose body never comes.

    As from a client still uploading: uvicorn's graceful stop waits for it to be
    answered or dropped. The endpoint has to be one that reads the body before
    it answers, so streamable HTTP's /mcp, and on sse the /messages/ endpoint of
    a session that exists, which takes an event stream of its own to learn.
    Returns the sockets, for the caller to close.
    """
    held: List[socket.socket] = []
    target = "/mcp"
    if transport == "sse":
        stream = socket.create_connection(("127.0.0.1", port), timeout=10)
        held.append(stream)
        stream.sendall(
            f"GET /sse HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            "Accept: text/event-stream\r\n\r\n".encode()
        )
        received = b""
        found = None
        while found is None:
            chunk = stream.recv(4096)
            assert chunk, (
                f"the event stream ended before it named a session: {received!r}"
            )
            received += chunk
            found = re.search(rb"session_id=([0-9a-f]+)\r?\n", received)
        target = f"/messages/?session_id={found.group(1).decode()}"
    request = socket.create_connection(("127.0.0.1", port), timeout=10)
    held.append(request)
    request.sendall(
        f"POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        "Content-Type: application/json\r\n"
        "Accept: application/json, text/event-stream\r\n"
        "Content-Length: 1000\r\n\r\n{".encode()
    )
    return held


def _wait_until_draining(process: subprocess.Popen, stderr_path: Path) -> None:
    """Wait until the server's stop says it is waiting for the open connections."""
    deadline = time.monotonic() + SIGNAL_WAIT_SECONDS
    while DRAINING not in stderr_path.read_text(encoding="utf-8", errors="replace"):
        assert process.poll() is None, (
            "the server exited before it waited for the request"
        )
        assert time.monotonic() < deadline, (
            "the server's stop never waited for the request"
        )
        time.sleep(0.05)


def _previous_results_kept(output: Path) -> bool:
    """Whether each previous result is back in place or held for the next scan.

    A server that exits at once may do so before, or while, a stopped scan puts
    them back. Held, or halfway back, they are taken back by the next scan in
    that directory (core/previous_results).
    """
    places = (output, output / HELD_DIR_NAME, output / RESTORING_DIR_NAME)
    return all(
        any(
            (place / rel).is_file()
            and (place / rel).read_text(encoding="utf-8") == text
            for place in places
        )
        for rel, text in PREVIOUS.items()
    )


@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_a_second_ctrl_c_ends_the_tools_and_the_server_while_a_request_is_open(
    tmp_path, transport
):
    """uvicorn's force quit, while its stop waits for a request a client keeps open.

    The first Ctrl-C makes the server wait for the request before the app's
    lifespan stops the scans. The second skips that lifespan, so it is the
    second that has to end the scanners' tools, and the server has to exit
    then rather than wait on for the request.
    """
    import httpx
    from mcp.client.session import ClientSession

    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    with stderr_path.open("wb") as stderr:
        process = _start(tmp_path, project, transport, port, stderr)
    found: Dict[str, object] = {}
    held: List[socket.socket] = []

    async def _run() -> None:
        async with httpx.AsyncClient(timeout=30.0) as http_client:
            async with _client(transport, port, http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    begun = await session.call_tool(
                        "run_ash_scan", {"source_dir": str(project)}
                    )
                    found["begun"] = begun.structured_content
                    pids = await anyio.to_thread.run_sync(_wait_for_tree, tmp_path)
                    found["pids"] = pids
                    held.extend(_hold_a_request_open(transport, port))
                    process.send_signal(signal.SIGINT)
                    await anyio.to_thread.run_sync(
                        _wait_until_draining, process, stderr_path
                    )
                    sent = time.monotonic()
                    process.send_signal(signal.SIGINT)
                    found["status"] = await anyio.to_thread.run_sync(
                        _wait_after_signal, process
                    )
                    found["took"] = time.monotonic() - sent
                    found["running"] = _still_running(pids)
                    raise _Done

    try:
        _wait_until_listening(process, port)
        try:
            anyio.run(_run)
        except BaseException as error:  # noqa: BLE001 -- see _Done
            if not _left_with_done(error):
                raise
    finally:
        for connection in held:
            connection.close()
        _stop(process)
        _kill_leftovers(found.get("pids", {}))

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert found["begun"]["result"]["success"] is True, found["begun"]
    assert found["status"] == INTERRUPTED, (
        found["status"],
        found["running"],
        stderr_text[-2000:],
    )
    assert found["took"] < 10.0, (found["took"], stderr_text[-2000:])
    assert found["running"] == NOTHING_RUNNING, (
        "the tool or its child outlived the server",
        found["running"],
    )
    output = project / ".ash" / "ash_output"
    assert _previous_results_kept(output), "the previous results were lost"


#: How long a stop that waits for an open request may take, all told: the
#: server's bound on that wait, the prompt stop of the scans after it, and a
#: teardown allowance for what follows the stop window on a loaded host.
#: The 3 s allowance is derived from the post-grace tail, none of which has a
#: product constant of its own: the scan's next cancellation check
#: (CANCEL_POLL_SECONDS 0.25 and PROMPT_STOP_GRACE_SECONDS 0.5,
#: utils/subprocess_utils.py:3317 and :3322), the restore of the previous
#: results (file IO in the scan thread, cli/mcp/workspace.py:1435, unbounded),
#: and the session termination and event-loop close that join that thread
#: (cli/mcp_tools.py:201-203). On a loaded macos-15 runner the stop after the
#: 5 s grace took about 4.0 s in all (9.04 s total); the 1.5 s stop window is
#: the bounded part of that, and 1.5 + 3 leaves the rest of it covered where
#: the earlier 1.5 + 2 did not.
#: The product contract is the assertion below this constant:
#: BOUNDED_STOP_SECONDS (5 + 1.5 + 3 = 9.5) < DOCKER_STOP_GRACE_SECONDS (10).
BOUNDED_STOP_SECONDS = _GRACEFUL_SHUTDOWN_SECONDS + STDIO_SCAN_STOP_TIMEOUT_SECONDS + 3

#: The grace ``docker stop`` gives a Linux container between SIGTERM and SIGKILL
#: (https://docs.docker.com/reference/cli/docker/container/stop/). The whole
#: bounded stop has to fit inside it.
DOCKER_STOP_GRACE_SECONDS = 10


#: A timing probe for the test below, not meant to be merged. The streamable-http
#: server's stderr comes through a pipe, so each line carries the time it arrived
#: on this process's monotonic clock, and a sitecustomize.py that the server
#: imports adds lines of its own late in the interpreter's exit. The times, in
#: seconds after the signal, go into the test's report as one JSON property,
#: stop_timing. The probe's lines in the server's stderr start with this text,
#: then JSON.
STOP_PROBE_TOKEN = "STOP_TIMING_PROBE "

#: The probe's sitecustomize.py. With the gate variable set, it takes its own
#: directory off PYTHONPATH, runs any other sitecustomize the server would have
#: run, and prints a line at the start (f0) and at three late steps of exit: the
#: last of threading's exit hooks, before its non-daemon join (f1); right after
#: that join (f1b); and the last of the atexit callbacks (f2). Without the
#: variable, as in the scan tool and its child, it does nothing.
STOP_PROBE_SITE = r"""
import os


def install():
    import atexit
    import importlib.machinery
    import importlib.util
    import json
    import sys
    import threading
    import time

    here = os.path.dirname(os.path.realpath(__file__))

    def emit(name, **fields):
        try:
            fields.update(k=name, t=round(time.monotonic(), 6))
            text = "STOP_TIMING_PROBE " + json.dumps(fields, separators=(",", ":"))
            os.write(2, ("\n" + text + "\n").encode())
        except BaseException:
            pass

    def f2():
        emit("f2")

    def f1b():
        emit("f1b")

    def f1():
        main = threading.main_thread()
        threads = [t for t in threading.enumerate() if t is not main]
        emit("f1", n=[t.name for t in threads if not t.daemon])
        atexit.register(f1b)

    head, _, tail = os.environ.get("PYTHONPATH", "").partition(os.pathsep)
    if head and os.path.realpath(head) == here:
        if tail:
            os.environ["PYTHONPATH"] = tail
        else:
            del os.environ["PYTHONPATH"]
    atexit.register(f2)
    threading._register_atexit(f1)
    chained = 0
    rest = [p for p in sys.path if os.path.realpath(p or ".") != here]
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", rest)
    if spec is not None and spec.loader is not None:
        try:
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
            chained = 1
        except Exception:
            pass
    emit("f0", c=chained)


if os.environ.pop("STOP_TIMING_PROBE_ON", None) is not None:
    try:
        install()
    except Exception:
        pass
"""

_SIGNAL_TAGS = {signal.SIGINT: "int", signal.SIGTERM: "trm"}
if _SIGHUP is not None:
    _SIGNAL_TAGS[_SIGHUP] = "hup"

#: The lines of the server's own stderr the probe looks for, in the order a stop
#: reaches them. Rich wraps a log record at the console's width, so each text is
#: looked for in the words of consecutive lines, not in one line.
_STOP_MARKERS = (
    ("sd", "Shutting down"),
    ("dr", DRAINING),
    ("a", "running task(s), timeout graceful shutdown exceeded"),
    ("b", "stopped after it was cancelled"),
    ("c", "session manager shutting down"),
    ("d", "Finished server process"),
    ("e", "MCP server shutdown requested by user"),
)

#: The order the times are written in: the lines above, the probe's own lines,
#: the end of the server's stderr (eof) and the return of the wait (w).
_STOP_ORDER = ("sd", "dr", "a", "b", "c", "d", "e", "f1", "f1b", "f2", "eof", "w")

#: What surrounds a record's words: styling, Rich's time and level, and the path
#: and line of the call that logged it.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_RICH_TIME = re.compile(r"^\s*\[[^\]]*\]\s*")
_RICH_LEVEL = re.compile(r"^\s*(?:DEBUG|INFO|WARNING|ERROR|CRITICAL)\b:?\s*")
_RICH_PATH = re.compile(r"\s+\S+\.py:\d+\s*$")


def _record_text(line: str) -> str:
    """A log line's words, without styling or Rich's time, level and path columns."""
    line = _ANSI.sub("", line)
    for column in (_RICH_TIME, _RICH_LEVEL, _RICH_PATH):
        line = column.sub("", line)
    return " ".join(line.split())


def _marker_stamps(lines: List[Tuple[float, str]], sent: float) -> Dict[str, float]:
    """When each marker's line arrived, from the server's own lines.

    A marker's stamp is the one of the first line, at or after ``sent``, that
    completes its text. The words of the lines are joined, so a record that Rich
    wrapped over several lines still matches, whatever the console's width.
    """
    words: List[str] = []
    owner: List[int] = []
    for index, (arrived, line) in enumerate(lines):
        text = _record_text(line) if arrived >= sent else ""
        if text:
            words.append(text)
            owner.extend([index] * (len(text) + 1))
    joined = " ".join(words)
    found: Dict[str, float] = {}
    for name, text in _STOP_MARKERS:
        start = joined.find(text)
        if start >= 0:
            found[name] = lines[owner[start + len(text) - 1]][0]
    return found


class _StderrReader:
    """A server's stderr, read from a pipe: written to a file, and kept by line.

    The server writes to ``write_end``. The thread appends each chunk it reads to
    the file the test reads, then keeps each line the chunk completes with the
    time the read returned, on this process's monotonic clock. It reads until the
    end of the file whatever its own processing does, so the server never waits
    on it.
    """

    def __init__(self, path: Path) -> None:
        self.lines: List[Tuple[float, str]] = []
        self.eof: Optional[float] = None
        self.errors = 0
        with contextlib.ExitStack() as undo:
            read, write = os.pipe()
            undo.callback(os.close, read)
            undo.callback(os.close, write)
            out = undo.enter_context(path.open("ab"))
            thread = threading.Thread(target=self._pump, args=(read, out), daemon=True)
            thread.start()
            undo.pop_all()
        self.write_end = write
        self._thread = thread

    def join(self, seconds: float) -> None:
        self._thread.join(seconds)

    def _pump(self, read: int, out) -> None:
        try:
            self._drain(read, out)
        except Exception:
            self.errors += 1
        finally:
            try:
                out.close()
            except OSError:
                self.errors += 1
            try:
                os.close(read)
            except OSError:
                self.errors += 1

    def _drain(self, read: int, out) -> None:
        pending = b""
        while True:
            try:
                chunk = os.read(read, 65536)
            except OSError:
                self.errors += 1
                return
            arrived = time.monotonic()
            if not chunk:
                break
            try:
                out.write(chunk)
                out.flush()
            except (OSError, ValueError):
                self.errors += 1
            try:
                *whole, pending = (pending + chunk).split(b"\n")
                for raw in whole:
                    self._keep(arrived, raw)
            except Exception:
                self.errors += 1
        self.eof = arrived
        if pending:
            self._keep(arrived, pending)

    def _keep(self, arrived: float, raw: bytes) -> None:
        self.lines.append((arrived, raw.decode("utf-8", errors="replace")))


class _StopProbe:
    """Times the steps of a streamable-http server's stop, for one test.

    The server's stderr comes through a pipe that _StderrReader stamps line by
    line, and the sitecustomize.py the server imports adds lines of its own late
    in the interpreter's exit. finish() puts every time, in seconds after the
    signal was sent, into the test's report as the stop_timing property.
    """

    def __init__(self, tmp_path: Path, stderr_path: Path) -> None:
        self.tmp_path = tmp_path
        self.stderr_path = stderr_path
        self.reader: Optional[_StderrReader] = None
        self.waited: Optional[float] = None
        self.errors = 0

    def start(self, project: Path, port: int) -> subprocess.Popen:
        """The server, with its stderr through a pipe the probe reads.

        If the probe cannot be set up, the server starts as the test starts it
        without the probe, and ``err`` in the property says so.
        """
        try:
            probe_dir = self.tmp_path / "stop-probe"
            probe_dir.mkdir()
            site = probe_dir / "sitecustomize.py"
            site.write_text(STOP_PROBE_SITE, encoding="utf-8")
            reader = _StderrReader(self.stderr_path)
        except Exception:
            self.errors += 1
            with self.stderr_path.open("wb") as stderr:
                return _start(self.tmp_path, project, "streamable-http", port, stderr)
        try:
            process = _start(
                self.tmp_path,
                project,
                "streamable-http",
                port,
                reader.write_end,
                probe_dir=probe_dir,
            )
        finally:
            os.close(reader.write_end)
        self.reader = reader
        return process

    def waiting(self, process: subprocess.Popen) -> Optional[int]:
        """_wait_after_signal, and when it returned (marker w)."""
        status = _wait_after_signal(process)
        self.waited = time.monotonic()
        return status

    def finish(self, request, signum, found: Dict[str, object]) -> None:
        """Join the reader, then record stop_timing in the test's report.

        Every outcome of the test gets the property. Nothing here raises, so no
        verdict changes with it, and ``err`` counts what the probe could not do.
        """
        try:
            if self.reader is not None:
                self.reader.join(5)
            text = json.dumps(self._timing(signum, found), separators=(",", ":"))
        except Exception:
            fallback = {"v": 1, "err": self.errors + 1}
            text = json.dumps(fallback, separators=(",", ":"))
        request.node.user_properties.append(("stop_timing", text))

    def _timing(self, signum, found: Dict[str, object]) -> Dict[str, object]:
        reader = self.reader
        lines = [] if reader is None else list(reader.lines)
        errors = self.errors + (0 if reader is None else reader.errors)
        sent, took = found.get("sent"), found.get("took")
        marks: Dict[str, float] = {}
        server: Dict[str, float] = {}
        names: List[str] = []
        chain = None
        if isinstance(sent, float):
            marks = _marker_stamps(lines, sent)
            for arrived, line in lines:
                if not line.startswith(STOP_PROBE_TOKEN):
                    continue
                try:
                    record = json.loads(line.removeprefix(STOP_PROBE_TOKEN))
                    kind = record["k"]
                    if kind == "f0":
                        chain = record["c"]
                    elif arrived >= sent and kind not in marks:
                        server[kind] = float(record["t"])
                        marks[kind] = arrived
                        if kind == "f1":
                            names = [str(name) for name in record["n"]]
                except (KeyError, TypeError, ValueError):
                    errors += 1
            if reader is not None and reader.eof is not None:
                marks["eof"] = reader.eof
            if self.waited is not None:
                marks["w"] = self.waited
        stamps: Dict[str, object] = {}
        srv: Dict[str, float] = {}
        if isinstance(sent, float):
            stamps = {n: round(marks[n] - sent, 3) for n in _STOP_ORDER if n in marks}
            srv = {n: round(t - sent, 3) for n, t in server.items()}
        timing: Dict[str, object] = {"v": 1, "sig": _SIGNAL_TAGS.get(signum, "?")}
        timing["st"] = found.get("status")
        if isinstance(took, float):
            timing["tk"] = stamps["g"] = round(took, 3)
        timing["m"] = stamps
        timing["srv"] = srv
        timing["thr"] = names
        if chain is not None:
            timing["ch"] = chain
        timing["rd"] = reader is not None and reader.eof is not None
        timing["err"] = errors
        return timing


@pytest.mark.parametrize(
    "signum",
    [signal.SIGINT, signal.SIGTERM, _SIGHUP_PARAM],
    ids=["sigint", "sigterm", "sighup"],
)
@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
def test_one_stop_signal_ends_the_server_while_a_request_is_open(
    tmp_path, transport, signum, request
):
    """A stop that waits for a request a client keeps open waits a bounded time.

    It waited for as long as the client kept the request open, with the scans'
    tools running, so a service manager's stop (SIGTERM, then SIGKILL once its
    own grace runs out) ended in the SIGKILL, which leaves the tools running.
    Once the bound is up the server stops the scans and ends the tools, and
    exits as that signal makes it exit when nothing waits.
    """
    import httpx
    from mcp.client.session import ClientSession

    project = _project(tmp_path)
    port = _free_port()
    stderr_path = tmp_path / "server.stderr"
    probe = None
    if transport == "streamable-http":
        probe = _StopProbe(tmp_path, stderr_path)
        process = probe.start(project, port)
    else:
        with stderr_path.open("wb") as stderr:
            process = _start(tmp_path, project, transport, port, stderr)
    waiter = _wait_after_signal if probe is None else probe.waiting
    found: Dict[str, object] = {}
    held: List[socket.socket] = []

    async def _run() -> None:
        async with httpx.AsyncClient(timeout=30.0) as http_client:
            async with _client(transport, port, http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    begun = await session.call_tool(
                        "run_ash_scan", {"source_dir": str(project)}
                    )
                    found["begun"] = begun.structured_content
                    pids = await anyio.to_thread.run_sync(_wait_for_tree, tmp_path)
                    found["pids"] = pids
                    held.extend(_hold_a_request_open(transport, port))
                    sent = time.monotonic()
                    process.send_signal(signum)
                    await anyio.to_thread.run_sync(
                        _wait_until_draining, process, stderr_path
                    )
                    found["status"] = await anyio.to_thread.run_sync(waiter, process)
                    found["took"] = time.monotonic() - sent
                    found["sent"] = sent
                    found["running"] = _still_running(pids)
                    raise _Done

    try:
        _wait_until_listening(process, port)
        try:
            anyio.run(_run)
        except BaseException as error:  # noqa: BLE001 -- see _Done
            if not _left_with_done(error):
                raise
    finally:
        for connection in held:
            connection.close()
        _stop(process)
        _kill_leftovers(found.get("pids", {}))
        if probe is not None:
            probe.finish(request, signum, found)

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    assert found["begun"]["result"]["success"] is True, found["begun"]
    assert found["status"] == STOPPED_BY[signum], (
        found["status"],
        found["running"],
        stderr_text[-2000:],
    )
    assert BOUNDED_STOP_SECONDS < DOCKER_STOP_GRACE_SECONDS, BOUNDED_STOP_SECONDS
    assert found["took"] < BOUNDED_STOP_SECONDS, (found["took"], stderr_text[-2000:])
    assert found["running"] == NOTHING_RUNNING, (
        "the tool or its child outlived the server",
        found["running"],
    )
    output = project / ".ash" / "ash_output"
    assert _previous_results_kept(output), "the previous results were lost"


class _Done(Exception):
    """Raised to leave a client session whose server has exited."""


def _left_with_done(error: BaseException) -> bool:
    """Whether ``error`` is, or groups, the _Done that left the session.

    The client's own errors about the server going away may be grouped beside it.
    """
    inner = getattr(error, "exceptions", None)
    if isinstance(inner, tuple):
        return any(_left_with_done(e) for e in inner)
    return isinstance(error, _Done)
