"""A request frame with one out-of-spec element: nothing else in the request is
changed, nothing is run on a guess, and the daemon's log names the problem.

The frame stream is driven in-process with scripted data; no socket opens and
nothing forks.
"""

import os
import socket

import pytest

from automated_security_helper.express import daemon as daemon_module
from automated_security_helper.express import runtime
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    SURROGATE_AS_UTF8,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_mapping_survives,
    assert_not_echoed,
)
from tests.unit.data_loss.express_protocol.dl_express_doubles import (
    ScriptedListener,
    ScriptedSocket,
    built_daemon,
    frame_bytes,
    own_fds,
    sent_frames,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        not runtime.express_supported(), reason="express mode runs on POSIX only"
    ),
]


def make_request(tmp_path):
    return {
        "op": "scan",
        "protocol": runtime.PROTOCOL_VERSION,
        "version": "9.9.9",
        "fingerprint": "fp-test",
        "argv": ["scan", "--source-dir", "."],
        "cwd": str(tmp_path / "project"),
        "env": {
            "ASH_MODE": "local",
            "HOME": str(tmp_path / "home"),
            "LANG": "C.UTF-8",
        },
        "config_hash": None,
    }


class Outcome:
    def __init__(self, started, lines, sock, received_fds_from):
        self.started = started
        self.lines = lines
        self.sock = sock
        # The connections the daemon read descriptors from (socket.recv_fds), in
        # order. A connection whose peer is refused must not be among them.
        self.received_fds_from = received_fds_from

    @property
    def replies(self):
        return sent_frames(self.sock)


def accept(monkeypatch, script, *, peer_ok=True, then="eof"):
    """Run one connection through the daemon's accept and handshake."""
    started = []
    lines = []
    received_fds_from = []
    owned = own_fds()
    sock = ScriptedSocket(script, then=then)

    def tripwire_fork():
        pytest.fail("the daemon forked on a request that should not start a scan")

    def recv_fds(connection, bufsize, maxfds):
        received_fds_from.append(connection)
        return (bytes([1]), owned.fds, 0, None)

    monkeypatch.setattr(runtime, "peer_is_this_user", lambda s: peer_ok)
    monkeypatch.setattr(socket, "recv_fds", recv_fds)
    monkeypatch.setattr(daemon_module, "_log", lines.append)
    monkeypatch.setattr(os, "fork", tripwire_fork)
    try:
        with built_daemon(monkeypatch) as daemon:

            def recorder(connection, request):
                started.append(request)
                connection.close()

            monkeypatch.setattr(daemon, "_start_scan", recorder)
            daemon._accept(ScriptedListener(sock))
    finally:
        owned.close_all()
    return Outcome(started, lines, sock, received_fds_from)


def script_of(document) -> bytes:
    return frame_bytes(json_text(document))


def test_the_unmutated_request_reaches_the_scan_whole(monkeypatch, tmp_path):
    request = make_request(tmp_path)
    got = accept(monkeypatch, script_of(request))
    assert len(got.started) == 1
    assert_mapping_survives(request, got.started[0], bad_key=None)
    assert_mapping_survives(request["env"], got.started[0]["env"], bad_key=None)
    assert got.lines == []
    # The daemon received the client's descriptors once, from the accepted
    # connection. This shows the stand-in is reached, so that its silence in the
    # case of a refused peer means the daemon did not ask.
    assert got.received_fds_from == [got.sock]


@pytest.mark.parametrize(
    "pointer,second,needle",
    [
        pytest.param(
            "/argv",
            ["scan", "--source-dir", CANARY],
            "key 'argv' appears more than once at the top level",
            id="repeated-key-top-level",
        ),
        pytest.param(
            "/env/HOME",
            CANARY + "-home",
            "key 'HOME' appears more than once in the object at /env",
            id="repeated-key-in-env",
        ),
    ],
)
def test_a_repeated_key_refuses_the_request_by_name(
    monkeypatch, tmp_path, pointer, second, needle
):
    request = make_request(tmp_path)
    text = json_text_with_repeated_member(request, pointer, second)
    got = accept(monkeypatch, frame_bytes(text))
    assert got.started == []
    assert got.sock.sent == []
    assert len(got.lines) == 1
    for part in (
        "connection dropped during handshake",
        "ExpressProtocolError",
        "frame repeats a key",
        needle,
    ):
        assert part in got.lines[0]
    assert_not_echoed(got.lines)


def test_a_wrong_type_argv_is_refused_with_a_reason(monkeypatch, tmp_path):
    request = with_value_at(make_request(tmp_path), "/argv", "scan --source-dir .")
    got = accept(monkeypatch, script_of(request))
    assert got.started == []
    assert got.replies == [
        {"ok": False, "reason": "argv is not a list of strings", "stale": False}
    ]


def test_a_missing_cwd_is_refused_with_a_reason(monkeypatch, tmp_path):
    request = without_member(make_request(tmp_path), "/cwd")
    got = accept(monkeypatch, script_of(request))
    assert got.started == []
    assert got.replies[0]["reason"] == "cwd is not a string"


@pytest.mark.parametrize(
    "pointer,empty",
    [
        pytest.param("/env", {}, id="empty-field-env"),
        pytest.param("/argv", [], id="empty-field-argv"),
    ],
)
def test_an_empty_member_is_kept_as_written(monkeypatch, tmp_path, pointer, empty):
    request = with_value_at(make_request(tmp_path), pointer, empty)
    got = accept(monkeypatch, script_of(request))
    assert got.started == [request]
    assert got.lines == []


def test_an_unknown_op_is_refused_by_name(monkeypatch, tmp_path):
    request = with_value_at(make_request(tmp_path), "/op", "scna")
    got = accept(monkeypatch, script_of(request))
    assert got.started == []
    assert got.replies[0]["reason"] == "unknown op 'scna'"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(runtime.PROTOCOL_VERSION + 1, id="bad-enum-protocol"),
        pytest.param(10**30, id="out-of-range-protocol"),
    ],
)
def test_another_protocol_is_refused_as_stale(monkeypatch, tmp_path, value):
    request = with_value_at(make_request(tmp_path), "/protocol", value)
    got = accept(monkeypatch, script_of(request))
    assert got.started == []
    assert "is not this daemon's" in got.replies[0]["reason"]
    assert got.replies[0]["stale"] is True


def test_an_oversized_frame_is_dropped_and_named(monkeypatch):
    script = b'{"pad":"' + b"a" * runtime.MAX_FRAME_BYTES + b'"}' + b"\n"
    got = accept(monkeypatch, script)
    assert got.started == []
    assert got.sock.sent == []
    assert len(got.lines) == 1
    for part in (
        "connection dropped during handshake",
        "ExpressProtocolError",
        "frame exceeds the size cap",
    ):
        assert part in got.lines[0]


def test_a_lone_surrogate_in_a_value_is_kept_as_written(monkeypatch, tmp_path):
    request = make_request(tmp_path)
    text = json_text_with_lone_surrogate_at(request, "/env/HOME")
    got = accept(monkeypatch, frame_bytes(text))
    assert len(got.started) == 1
    assert got.started[0]["env"]["HOME"] == request["env"]["HOME"] + LONE_SURROGATE
    assert got.lines == []


def test_surrogate_bytes_in_a_value_are_kept_as_written(monkeypatch, tmp_path):
    request = make_request(tmp_path)
    home = request["env"]["HOME"].encode("utf-8")
    script = script_of(request).replace(home + b'"', home + SURROGATE_AS_UTF8 + b'"')
    got = accept(monkeypatch, script)
    assert len(got.started) == 1
    assert got.started[0]["env"]["HOME"] == request["env"]["HOME"] + LONE_SURROGATE
    assert got.lines == []


def test_undecodable_bytes_in_a_value_drop_the_frame_by_name(monkeypatch, tmp_path):
    request = make_request(tmp_path)
    home = request["env"]["HOME"].encode("utf-8")
    script = script_of(request).replace(home + b'"', home + UNDECODABLE_UTF8 + b'"')
    got = accept(monkeypatch, script)
    assert got.started == []
    assert len(got.lines) == 1
    assert "frame is not JSON" in got.lines[0]


def test_a_frame_cut_inside_a_member_is_dropped_by_name(monkeypatch, tmp_path):
    text = json_text(make_request(tmp_path))
    cut = cut_inside(text, '"--source-dir"')
    got = accept(monkeypatch, frame_bytes(cut))
    assert got.started == []
    assert len(got.lines) == 1
    assert "frame is not JSON" in got.lines[0]


def test_a_frame_cut_before_its_newline_is_dropped_by_name(monkeypatch, tmp_path):
    text = json_text(make_request(tmp_path))
    cut = cut_inside(text, '"--source-dir"').replace("\n", " ").encode("utf-8")
    got = accept(monkeypatch, cut)
    assert got.started == []
    assert len(got.lines) == 1
    assert "connection ended mid-frame" in got.lines[0]


def test_an_unknown_member_is_kept_as_written(monkeypatch, tmp_path):
    request = with_member(make_request(tmp_path), "", "colour", "blue")
    got = accept(monkeypatch, script_of(request))
    assert got.started == [request]
    assert got.lines == []


def test_a_peer_that_is_not_this_user_gets_nothing(monkeypatch, tmp_path):
    got = accept(monkeypatch, script_of(make_request(tmp_path)), peer_ok=False)
    assert got.started == []
    assert got.sock.recv_calls == 0
    # No descriptor was received from the refused peer: the peer check comes
    # before anything is read from the connection, descriptors included.
    assert got.received_fds_from == []
    assert got.sock.sent == []
    assert got.lines == ["refused a connection whose peer uid is not this user"]


def test_a_handshake_past_its_deadline_is_dropped_by_name(monkeypatch, tmp_path):
    monkeypatch.setattr(daemon_module, "INLINE_HANDSHAKE_TIMEOUT_SECONDS", -1.0)
    got = accept(monkeypatch, script_of(make_request(tmp_path)))
    assert got.started == []
    assert len(got.lines) == 1
    assert (
        "connection dropped during handshake: TimeoutError: "
        "the handshake did not finish within its deadline"
    ) in got.lines[0]


def test_a_frame_nested_past_the_parser_is_dropped_by_name(monkeypatch):
    script = b"[" * 200000 + b"]" * 200000 + b"\n"
    got = accept(monkeypatch, script)
    assert got.started == []
    assert len(got.lines) == 1
    assert "frame is nested too deeply" in got.lines[0]
