"""Frames a client sends while its scan runs: a bad one is reported and not
acted on, and a signal frame is never forwarded on a guess.

Driven in-process: one scripted socket, the daemon's frame handler called once
per frame, the signal sender replaced by a recorder.
"""

import signal

import pytest

from automated_security_helper.express import daemon as daemon_module
from automated_security_helper.express import runtime
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed
from tests.unit.data_loss.express_protocol.dl_express_doubles import (
    ScriptedSocket,
    built_daemon,
    frame_bytes,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        not runtime.express_supported(), reason="express mode runs on POSIX only"
    ),
]

PID = 4242
# Windows has no SIGHUP; the daemon spells it the same way, and every item here
# is skipped there, so the module only has to be importable.
INT, TERM = int(signal.SIGINT), int(signal.SIGTERM)
HUP = int(getattr(signal, "SIGHUP", signal.SIGTERM))

FRAMES = [
    {"op": "signal", "signum": INT},
    {"op": "signal", "signum": TERM},
    {"op": "signal", "signum": HUP},
]


class Driven:
    def __init__(self, forwarded, lines, daemon, connection):
        self.forwarded = forwarded
        self.lines = lines
        self.daemon = daemon
        self.connection = connection


def drive(monkeypatch, script: bytes, *, then="block") -> Driven:
    forwarded = []
    lines = []
    monkeypatch.setattr(
        daemon_module,
        "_signal_scan",
        lambda pid, num: forwarded.append((pid, int(num))),
    )
    monkeypatch.setattr(daemon_module, "_log", lines.append)
    with built_daemon(monkeypatch) as daemon:
        connection = daemon_module._Connection(ScriptedSocket(script, then=then))
        connection.child_pid = PID
        for _ in range(4):
            daemon._on_frames(connection)
            if connection.sock.fileno() < 0:
                break
        return Driven(forwarded, lines, daemon, connection)


def script_with_middle(middle: bytes) -> bytes:
    return (
        frame_bytes(json_text(FRAMES[0])) + middle + frame_bytes(json_text(FRAMES[2]))
    )


def middle_of(document) -> bytes:
    return frame_bytes(json_text(document))


def assert_frame_ignored(got: Driven, *needles: str) -> None:
    """Outcome A: the bad frame is named and skipped; its neighbors acted and
    the scan was not touched."""
    assert got.forwarded == [(PID, INT), (PID, HUP)]
    assert PID not in got.daemon._kill_deadlines
    assert got.connection.sock.fileno() >= 0
    assert len(got.lines) == 1
    for needle in ("scan pid 4242", *needles):
        assert needle in got.lines[0]
    assert_not_echoed(got.lines)


def assert_stream_refused(got: Driven, *needles: str) -> None:
    """Outcome B: the stream broke the protocol; the scan is stopped as for a
    hang-up and the line says why."""
    assert got.forwarded == [(PID, INT), (PID, TERM)]
    assert PID in got.daemon._kill_deadlines
    assert len(got.lines) == 1
    for needle in ("scan pid 4242", "not this protocol", *needles):
        assert needle in got.lines[0]
    assert_not_echoed(got.lines)


def test_three_signal_frames_are_all_forwarded(monkeypatch):
    script = b"".join(frame_bytes(json_text(frame)) for frame in FRAMES)
    got = drive(monkeypatch, script)
    assert got.forwarded == [(PID, INT), (PID, TERM), (PID, HUP)]
    assert got.lines == []
    assert got.connection.sock.fileno() >= 0


@pytest.mark.parametrize(
    "signum",
    [
        pytest.param("15", id="wrong-type-string"),
        pytest.param(CANARY, id="wrong-type-canary"),
        pytest.param(True, id="wrong-type-boolean"),
        pytest.param(15.0, id="wrong-type-float"),
    ],
)
def test_a_signum_of_the_wrong_type_is_named_and_not_forwarded(monkeypatch, signum):
    got = drive(
        monkeypatch,
        script_with_middle(middle_of(with_value_at(FRAMES[1], "/signum", signum))),
    )
    assert_frame_ignored(got, "ignored a signal frame", "signum")


@pytest.mark.parametrize(
    "frame,needles",
    [
        pytest.param(
            without_member(FRAMES[1], "/signum"),
            ("ignored a signal frame", "signum"),
            id="missing-signum",
        ),
        pytest.param(
            without_member(FRAMES[1], "/op"),
            ("ignored a frame from its client", "op"),
            id="missing-op",
        ),
        pytest.param(
            with_value_at(FRAMES[1], "/signum", ""),
            ("ignored a signal frame", "signum"),
            id="empty-signum",
        ),
        pytest.param({}, ("ignored a frame from its client", "op"), id="empty-frame"),
        pytest.param(
            with_value_at(FRAMES[1], "/op", "sgnal"),
            ("ignored a frame from its client", "op"),
            id="bad-enum-op-typo",
        ),
        pytest.param(
            with_value_at(FRAMES[1], "/op", "go"),
            ("ignored a frame from its client", "op"),
            id="bad-enum-op-other-verb",
        ),
        pytest.param(
            with_value_at(FRAMES[1], "/signum", 9),
            ("ignored a signal frame", "signum"),
            id="out-of-range-signum-not-forwarded",
        ),
        pytest.param(
            with_value_at(FRAMES[1], "/signum", 10**30),
            ("ignored a signal frame", "signum"),
            id="out-of-range-huge",
        ),
    ],
)
def test_a_frame_that_is_not_a_forwardable_signal_is_named(monkeypatch, frame, needles):
    got = drive(monkeypatch, script_with_middle(middle_of(frame)))
    assert_frame_ignored(got, *needles)


def test_a_signum_of_nan_is_named_and_not_forwarded(monkeypatch):
    middle = frame_bytes('{"op": "signal", "signum": NaN}')
    got = drive(monkeypatch, script_with_middle(middle))
    assert_frame_ignored(got, "ignored a signal frame", "signum")


def test_a_lone_surrogate_signum_is_named_and_not_forwarded(monkeypatch):
    text = json_text_with_lone_surrogate_at(
        with_value_at(FRAMES[1], "/signum", "15"), "/signum"
    )
    got = drive(monkeypatch, script_with_middle(frame_bytes(text)))
    assert_frame_ignored(got, "ignored a signal frame", "signum")


def test_an_oversized_frame_stops_the_scan_and_says_why(monkeypatch):
    middle = b'{"op":"signal","pad":"' + b"a" * runtime.MAX_FRAME_BYTES + b'"}' + b"\n"
    got = drive(monkeypatch, script_with_middle(middle))
    assert_stream_refused(got, "frame exceeds the size cap")


def test_undecodable_bytes_stop_the_scan_and_say_why(monkeypatch):
    middle = b'{"op":"signal","signum":15,"note":"' + UNDECODABLE_UTF8 + b'"}' + b"\n"
    got = drive(monkeypatch, script_with_middle(middle))
    assert_stream_refused(got, "frame is not JSON")


def test_a_repeated_signum_stops_the_scan_and_names_the_key(monkeypatch):
    text = json_text_with_repeated_member(FRAMES[1], "/signum", INT)
    got = drive(monkeypatch, script_with_middle(frame_bytes(text)))
    assert_stream_refused(
        got,
        "frame repeats a key",
        "key 'signum' appears more than once at the top level",
    )


def test_a_frame_cut_inside_a_member_stops_the_scan_and_says_why(monkeypatch):
    cut = cut_inside(json_text(FRAMES[1]), '"signal"')
    got = drive(monkeypatch, script_with_middle(frame_bytes(cut)))
    assert_stream_refused(got, "frame is not JSON")


def test_a_frame_cut_before_its_newline_stops_the_scan_and_says_why(monkeypatch):
    cut = cut_inside(json_text(FRAMES[1]), '"signal"').replace("\n", " ").encode()
    script = frame_bytes(json_text(FRAMES[0])) + cut
    got = drive(monkeypatch, script, then="eof")
    assert_stream_refused(got, "connection ended mid-frame")


def test_an_unknown_member_does_not_stop_the_signal(monkeypatch):
    middle = middle_of(with_member(FRAMES[1], "", "colour", "blue"))
    got = drive(monkeypatch, script_with_middle(middle))
    assert got.forwarded == [(PID, INT), (PID, TERM), (PID, HUP)]
    assert got.lines == []
