"""Doubles for driving the express frame stream in-process, with data only.

No socket, no fork, no daemon process: a scripted socket serves bytes and
records what is sent. Import by dotted path:

    from tests.unit.data_loss.express_protocol.dl_express_doubles import ScriptedSocket
"""

import contextlib
import json
import os
from typing import Iterator

from automated_security_helper.express import daemon as daemon_module
from automated_security_helper.express import runtime


class ScriptedSocket:
    """A socket that serves a fixed script and records what is written."""

    def __init__(self, script: bytes, *, then: str = "eof") -> None:
        if then not in ("eof", "block"):
            raise ValueError("then is 'eof' or 'block'")
        self._script = script
        self._then = then
        self._closed = False
        self.recv_calls = 0
        self.sent: list = []
        self.timeouts: list = []
        self.blocking: list = []

    def recv(self, size: int) -> bytes:
        self.recv_calls += 1
        if self._script:
            piece, self._script = self._script[:size], self._script[size:]
            return piece
        if self._then == "block":
            raise BlockingIOError
        return b""

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def sendmsg(self, buffers, ancdata=(), flags=0, address=None) -> int:
        chunks = [bytes(b) for b in buffers]
        self.sent.extend(chunks)
        return sum(len(chunk) for chunk in chunks)

    def settimeout(self, value) -> None:
        self.timeouts.append(value)

    def setblocking(self, flag) -> None:
        self.blocking.append(flag)

    def fileno(self) -> int:
        return -1 if self._closed else 991

    def close(self) -> None:
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


class ScriptedListener:
    """A listener whose accept hands back one scripted socket."""

    def __init__(self, sock: ScriptedSocket) -> None:
        self._sock = sock

    def accept(self):
        return self._sock, None


def frame_bytes(text: str) -> bytes:
    """One frame line from the kit's text: newlines are structural only, so
    each becomes a space; then the one newline that ends the frame."""
    return text.replace("\n", " ").strip().encode("utf-8") + b"\n"


def sent_frames(sock: ScriptedSocket) -> list:
    lines = b"".join(sock.sent).split(b"\n")
    return [json.loads(line) for line in lines if line]


@contextlib.contextmanager
def built_daemon(monkeypatch) -> Iterator["daemon_module.ExpressDaemon"]:
    """A daemon object that was never bound or started."""
    monkeypatch.setattr(runtime, "ash_version", lambda: "9.9.9")
    monkeypatch.setattr(runtime, "runtime_fingerprint", lambda: "fp-test")
    monkeypatch.setattr(daemon_module, "_thread_count", lambda: 1)
    daemon = daemon_module.ExpressDaemon(idle_timeout=60.0)
    try:
        yield daemon
    finally:
        for fd in (daemon._wakeup_read, daemon._wakeup_write):
            try:
                os.close(fd)
            except OSError:
                pass
        daemon.selector.close()


class OwnedFds:
    """Descriptors the test owns, for a recv_fds stand-in; the code under test
    closes them, and any still open are closed here."""

    def __init__(self) -> None:
        read_end, write_end = os.pipe()
        self.fds = [read_end, write_end, os.dup(write_end)]

    def close_all(self) -> None:
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass


def own_fds() -> OwnedFds:
    return OwnedFds()
