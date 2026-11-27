"""The exit code a daemon reports for a finished scan: a code that is not a
whole exit status is named and reported as 1, never read as success.

The thin client is driven in-process over a scripted socket; no daemon runs.
"""

import os
import sys

import pytest

from automated_security_helper.express import client, runtime
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    json_text,
    json_text_with_repeated_member,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed
from tests.unit.data_loss.express_protocol.dl_express_doubles import (
    ScriptedSocket,
    frame_bytes,
)

pytestmark = pytest.mark.unit

#: The client hands its descriptors over with socket.send_fds, which exists only
#: where sockets can send ancillary data.
posix_only = pytest.mark.skipif(
    not runtime.express_supported(), reason="express mode runs on POSIX only"
)

BAD_CODE_NOTE = (
    "ash express: the daemon reported an exit code that is not a whole "
    "number from 0 to 255"
)


def run_client(monkeypatch, capsys, exit_frame: bytes):
    monkeypatch.setattr(runtime, "ash_version", lambda: "9.9.9")
    monkeypatch.setattr(runtime, "runtime_fingerprint", lambda: "fp-test")
    script = frame_bytes(json_text({"ok": True})) + exit_frame
    result = client._run_on_daemon(
        ScriptedSocket(script), ["scan"], {"ASH_MODE": "local"}, explicit=False
    )
    return result, capsys.readouterr().err


def exit_frame_of(code) -> bytes:
    return frame_bytes(json_text({"exit": code}))


@posix_only
@pytest.mark.parametrize("code", [0, 3, 255])
def test_a_whole_exit_status_is_returned_exactly(monkeypatch, capsys, code):
    result, err = run_client(monkeypatch, capsys, exit_frame_of(code))
    assert result == ("exit", code)
    assert err == ""


@posix_only
@pytest.mark.parametrize(
    "code",
    [
        pytest.param("3", id="wrong-type-string"),
        pytest.param(CANARY, id="wrong-type-canary"),
        pytest.param(True, id="wrong-type-true"),
        pytest.param(False, id="wrong-type-false"),
        pytest.param(None, id="wrong-type-null"),
        pytest.param([3], id="wrong-type-list"),
        pytest.param({"code": 3}, id="wrong-type-mapping"),
        pytest.param("", id="empty-field-string"),
        pytest.param([], id="empty-field-list"),
        pytest.param({}, id="empty-field-mapping"),
        pytest.param(256, id="out-of-range-256"),
        pytest.param(-1, id="out-of-range-negative"),
        pytest.param(10**30, id="out-of-range-huge"),
        pytest.param(2.5, id="out-of-range-float"),
    ],
)
def test_an_exit_code_that_is_not_a_status_is_named_and_read_as_one(
    monkeypatch, capsys, code
):
    result, err = run_client(monkeypatch, capsys, exit_frame_of(code))
    assert result == ("exit", 1)
    # True equals 1: only the type tells the base's answer from the fix's.
    assert type(result[1]) is int
    assert BAD_CODE_NOTE in err
    assert_not_echoed([err])


@posix_only
def test_an_exit_code_of_nan_is_named_and_read_as_one(monkeypatch, capsys):
    result, err = run_client(monkeypatch, capsys, frame_bytes('{"exit": NaN}'))
    assert result == ("exit", 1)
    assert BAD_CODE_NOTE in err


@posix_only
def test_a_lone_surrogate_exit_code_is_named_and_read_as_one(monkeypatch, capsys):
    result, err = run_client(monkeypatch, capsys, exit_frame_of("3" + LONE_SURROGATE))
    assert result == ("exit", 1)
    assert BAD_CODE_NOTE in err


@posix_only
def test_a_frame_without_an_exit_member_is_passed_over(monkeypatch, capsys):
    result, err = run_client(
        monkeypatch, capsys, frame_bytes(json_text({"done": True}))
    )
    assert result == ("exit", 1)
    assert (
        "the daemon closed the connection before reporting the scan's exit code" in err
    )


@posix_only
def test_an_oversized_exit_frame_is_named_and_read_as_one(monkeypatch, capsys):
    frame = b'{"exit":3,"pad":"' + b"a" * runtime.MAX_FRAME_BYTES + b'"}' + b"\n"
    result, err = run_client(monkeypatch, capsys, frame)
    assert result == ("exit", 1)
    assert "lost the daemon mid-scan (frame exceeds the size cap" in err


@posix_only
def test_undecodable_bytes_in_the_exit_frame_are_named(monkeypatch, capsys):
    frame = b'{"exit":3,"note":"' + UNDECODABLE_UTF8 + b'"}' + b"\n"
    result, err = run_client(monkeypatch, capsys, frame)
    assert result == ("exit", 1)
    assert "lost the daemon mid-scan (frame is not JSON" in err


@posix_only
def test_a_repeated_exit_member_is_named_and_not_read_as_success(monkeypatch, capsys):
    text = json_text_with_repeated_member({"exit": 3}, "/exit", 0)
    result, err = run_client(monkeypatch, capsys, frame_bytes(text))
    assert result == ("exit", 1)
    assert (
        "lost the daemon mid-scan (frame repeats a key: key 'exit' appears "
        "more than once at the top level)"
    ) in err


@posix_only
def test_an_exit_frame_cut_short_is_named(monkeypatch, capsys):
    result, err = run_client(monkeypatch, capsys, b'{"exit":')
    assert result == ("exit", 1)
    assert "connection ended mid-frame" in err


@posix_only
def test_an_unknown_member_beside_the_exit_code_is_ignored(monkeypatch, capsys):
    frame = frame_bytes(json_text({"exit": 3, "colour": "blue"}))
    result, err = run_client(monkeypatch, capsys, frame)
    assert result == ("exit", 3)
    assert err == ""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX named pipes")
def test_a_named_pipe_as_json_input_runs_cold_without_blocking(tmp_path):
    fifo = tmp_path / "doc.json"
    os.mkfifo(fifo)
    assert client._json_input_needs_cold(["scan", "--cli-json-input", str(fifo)])


def test_a_json_input_that_repeats_a_key_runs_cold(tmp_path):
    document = {"source_dir": ".", "output_dir": "out", "config": "c.yaml"}
    path = write_text(
        tmp_path / "doc.json",
        json_text_with_repeated_member(document, "/output_dir", "other"),
    )
    assert client._json_input_needs_cold(["scan", "--cli-json-input", str(path)])
