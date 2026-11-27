"""A session id or an auth value that is out of spec is refused, never sanitized.

A session id names one directory, so an id that could name a path, a control
character or too long a name is refused with the reason. The auth value is read
from bytes and a file: a value that no request could match, or a file others
can read, is refused by the source's name and never by the value.
"""

import os
import stat
import sys

import pytest

from automated_security_helper.cli.mcp import (
    _AUTH_VALUE_MAX_BYTES,
    _auth_value_from_bytes,
    _auth_value_from_file,
)
from automated_security_helper.cli.mcp.http_sessions import (
    _canonical_sse_session,
    _query_value,
)
from automated_security_helper.cli.mcp.session_identity import (
    UNIDENTIFIED_SESSION_ID,
    resolve_session_id,
)
from automated_security_helper.config.session_profiles import DEFAULT_SESSION_ID
from automated_security_helper.core.exceptions import ASHValidationError
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, LONE_SURROGATE
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    returns_within,
    symlink_where_allowed,
)

pytestmark = pytest.mark.unit

HEADER = "mcp-session-id"


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        pytest.param("a/b", "must not contain path separators", id="a-separator"),
        pytest.param(
            "..", "must not be a relative-path component", id="a-relative-component"
        ),
        pytest.param(
            "a" + chr(1) + "b",
            "must not contain control characters",
            id="a-control-character",
        ),
        pytest.param("c:x", "may contain only letters, digits", id="a-drive-colon"),
        pytest.param(
            "a" * 129,
            "is 129 characters; the maximum is 128",
            id="one-character-too-long",
        ),
        pytest.param("a" + LONE_SURROGATE, "may contain only", id="a-lone-surrogate"),
    ],
)
def test_a_session_id_that_cannot_name_one_directory_is_refused(value, reason):
    with pytest.raises(ValueError) as refusal:
        resolve_session_id({HEADER: value})
    assert reason in str(refusal.value)


def test_a_blank_header_is_unidentified_and_never_the_default_session():
    assert resolve_session_id({HEADER: "  "}) == UNIDENTIFIED_SESSION_ID
    assert resolve_session_id({HEADER: "  "}) != DEFAULT_SESSION_ID


def test_no_headers_is_the_default_session():
    assert resolve_session_id(None) == DEFAULT_SESSION_ID


def test_headers_that_are_not_a_mapping_are_unidentified():
    assert resolve_session_id([HEADER]) == UNIDENTIFIED_SESSION_ID  # type: ignore[arg-type]


def test_a_repeated_query_parameter_names_no_session():
    scope = {"query_string": b"session_id=a&session_id=b"}
    assert _query_value(scope, "session_id") is None
    assert _query_value({"query_string": b"session_id=a"}, "session_id") == "a"


def test_a_session_the_sdk_did_not_issue_names_none():
    assert _canonical_sse_session(CANARY) is None


def check_refusal(refusal, source_needle, reason):
    text = str(refusal.value)
    assert source_needle in text and reason in text
    assert CANARY not in text


def test_an_auth_value_that_is_too_long_is_refused():
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_bytes(b"x" * (_AUTH_VALUE_MAX_BYTES + 1), "the value")
    assert f"holds more than {_AUTH_VALUE_MAX_BYTES} bytes" in str(refusal.value)


def test_an_empty_auth_value_is_refused():
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_bytes(b"\n", "the value")
    assert "holds no auth header value" in str(refusal.value)


def test_a_control_byte_in_an_auth_value_is_refused_without_the_value():
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_bytes(CANARY.encode() + b"\x00", "the value")
    check_refusal(refusal, "the value", "holds a control character")


def test_a_blank_at_an_end_of_an_auth_value_is_refused_without_the_value():
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_bytes(b" " + CANARY.encode(), "the value")
    check_refusal(refusal, "the value", "starts or ends with a space or tab")


def test_a_latin_1_byte_in_an_auth_value_is_kept():
    value = _auth_value_from_bytes(b"tok" + bytes([0xE9]) + b"n", "the value")
    assert value == "tok" + chr(0xE9) + "n"


def private_file(tmp_path, mode=0o600):
    path = tmp_path / "auth-value"
    path.write_bytes(b"token-value\n")
    path.chmod(mode)
    return path


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX file modes")
def test_an_auth_file_that_others_can_read_is_refused(tmp_path):
    path = private_file(tmp_path, 0o644)
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_file(path)
    assert "has mode 0644" in str(refusal.value)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_an_auth_file_that_is_a_link_is_refused(tmp_path):
    target = private_file(tmp_path)
    link = tmp_path / "link"
    symlink_where_allowed(link, target)
    with pytest.raises(ASHValidationError) as refusal:
        _auth_value_from_file(link)
    assert "is a symlink" in str(refusal.value)
    assert stat.S_ISREG(os.stat(target).st_mode)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_an_auth_file_that_is_a_named_pipe_is_refused_without_blocking(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(ASHValidationError) as refusal:
        returns_within(5, lambda: _auth_value_from_file(pipe))
    assert "is not a regular file" in str(refusal.value)


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX file modes")
def test_a_private_auth_file_is_read(tmp_path):
    assert _auth_value_from_file(private_file(tmp_path)) == "token-value"
