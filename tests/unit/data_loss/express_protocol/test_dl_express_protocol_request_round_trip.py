"""A request frame survives the hand-off whole: odd argument and environment
text round-trips, and a frame past the size cap is refused before anything is
sent. The child-environment rules keep their refusals.
"""

import pytest

from automated_security_helper.express import runtime
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal
from tests.unit.data_loss.express_protocol.dl_express_doubles import ScriptedSocket

pytestmark = pytest.mark.unit


def make_request(tmp_path, **changes):
    request = {
        "op": "scan",
        "protocol": runtime.PROTOCOL_VERSION,
        "version": "9.9.9",
        "fingerprint": "fp-test",
        "argv": ["scan", "--source-dir", "src" + chr(0xDCFF)],
        "cwd": str(tmp_path / ("proj" + chr(0xDC80))),
        "env": {
            "ASH_MODE": "local",
            "NOTE": "a" + LONE_SURROGATE + "b",
            "MULTI": "line1\nline2",
        },
        "config_hash": None,
    }
    request.update(changes)
    return request


def round_trip(request):
    out = ScriptedSocket(b"")
    runtime.send_frame(out, request)
    data = b"".join(out.sent)
    assert data.isascii()
    assert data.count(b"\n") == 1
    return runtime.FrameReader(ScriptedSocket(data)).read_frame()


def test_odd_text_in_the_request_round_trips(tmp_path):
    request = make_request(tmp_path)
    assert round_trip(request) == request


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"argv": []}, id="empty-field-argv"),
        pytest.param({"env": {}}, id="empty-field-env"),
    ],
)
def test_an_empty_member_round_trips(tmp_path, changes):
    request = make_request(tmp_path, **changes)
    assert round_trip(request) == request


def test_a_frame_past_the_size_cap_is_refused_before_anything_is_sent(tmp_path):
    big = {"BIG": "x" * runtime.MAX_FRAME_BYTES}
    out = ScriptedSocket(b"")
    with pytest.raises(runtime.ExpressProtocolError) as excinfo:
        runtime.send_frame(out, make_request(tmp_path, env=big))
    assert_refusal(
        excinfo,
        runtime.ExpressProtocolError,
        "exceeds the",
        str(runtime.MAX_FRAME_BYTES),
    )
    assert out.sent == []


def test_the_child_marker_is_never_taken_from_a_request():
    overrides = runtime.request_env_overrides(
        {"ASH_MODE": "local"}, {runtime.CHILD_ENV: "1", "OTHER": "x"}
    )
    assert runtime.CHILD_ENV not in overrides
    assert overrides["OTHER"] is None


def test_the_child_marker_is_never_removed_by_a_request():
    overrides = runtime.request_env_overrides(
        {runtime.CHILD_ENV: "0", "ASH_MODE": "local"}, {}
    )
    assert runtime.CHILD_ENV not in overrides


def test_a_denylisted_name_is_dropped_from_the_request_environment():
    name = min(runtime.REQUEST_ENV_DENYLIST)
    kept = runtime.request_environment({name: "x", "ASH_MODE": "local"})
    assert name not in kept
    assert kept["ASH_MODE"] == "local"
