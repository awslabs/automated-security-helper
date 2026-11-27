"""Bytes a tool printed that cannot be decoded are replaced, and the replacement is counted.

The capture decodes a child's output with the replace handler (the pinned
behavior: every returned text is unchanged). What was missing was any sign that
characters were replaced: the response now carries a per-stream count, and one
warning per call says so when the stdout (the stream scanners read their results
from) holds replacements. No text and no bytes are in the warning.
"""

import subprocess  # nosec B404 - the module under test wraps subprocess
from unittest.mock import patch

import pytest

from automated_security_helper.utils import subprocess_utils
from tests.unit.data_loss.dl_kit.dl_mutations import (
    SURROGATE_AS_UTF8,
    UNDECODABLE_UTF8,
    oversized_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

CLEAN = b"line one\nline two\nline three\n"
REPLACEMENT = chr(0xFFFD)


@pytest.fixture(autouse=True)
def _unresolved_names_reach_the_mocked_spawn(monkeypatch):
    monkeypatch.setattr(subprocess_utils, "_refuse_unresolved_on_windows", False)


def _completed(stdout, stderr=""):
    return subprocess.CompletedProcess(
        args=["tool"], returncode=0, stdout=stdout, stderr=stderr
    )


def _call(**kwargs):
    return subprocess_utils.run_command_with_output_handling(
        ["tool"],
        stdout_preference="return",
        stderr_preference="return",
        encoding="utf-8",
        timeout=5,
        **kwargs,
    )


def _through_completed(stdout, stderr="", **kwargs):
    with (
        patch(
            "automated_security_helper.utils.subprocess_utils.find_executable",
            return_value=None,
        ),
        patch(
            "automated_security_helper.utils.subprocess_utils._run_plain",
            return_value=_completed(stdout, stderr),
        ),
    ):
        return _call(**kwargs)


def _through_timeout(raw):
    with (
        patch(
            "automated_security_helper.utils.subprocess_utils.find_executable",
            return_value=None,
        ),
        patch(
            "automated_security_helper.utils.subprocess_utils._run_plain",
            side_effect=subprocess.TimeoutExpired(
                cmd=["tool"], timeout=5, output=raw, stderr=b"working\n"
            ),
        ),
    ):
        return _call()


def test_the_control_has_no_count(capture):
    response = _through_completed(CLEAN.decode("utf-8"))
    assert response["stdout"] == CLEAN.decode("utf-8")
    assert "replaced_characters" not in response
    assert_no_ash_warning(capture)


def test_undecodable_bytes_in_a_finished_run_are_counted_and_named(capture):
    raw = b"line one\nca" + UNDECODABLE_UTF8 + b"\nline three\n"
    text = raw.decode("utf-8", "replace")
    response = _through_completed(text)
    assert response["stdout"] == text
    assert response["replaced_characters"] == {"stdout": 2}
    assert_ash_warning_naming(
        capture, "2 characters of the output of tool", "utf-8", "U+FFFD"
    )


def test_a_surrogate_in_a_timed_out_run_is_counted_and_named(capture):
    raw = b"line one\nca" + SURROGATE_AS_UTF8 + b"\nline three\n"
    response = _through_timeout(raw)
    assert response["timed_out"] is True
    assert response["stdout"] == raw.decode("utf-8", "replace")
    counted = response["replaced_characters"]["stdout"]
    assert counted == response["stdout"].count(REPLACEMENT)
    assert counted > 0
    assert_ash_warning_naming(capture, "tool", "U+FFFD")


def test_a_timeout_that_cut_a_character_in_half_counts_it(capture):
    raw = b"line one\nline two\ncaf" + bytes([0xC3])
    response = _through_timeout(raw)
    assert response["stdout"] == "line one\nline two\ncaf" + REPLACEMENT
    assert response["replaced_characters"] == {"stdout": 1}
    assert_ash_warning_naming(capture, "1 character of the output of tool")


def test_output_of_any_size_is_kept_whole_and_needs_no_count(capture):
    big = CLEAN.decode("utf-8") + oversized_text(1024 * 1024)
    response = _through_completed(big)
    assert response["stdout"] == big
    assert "replaced_characters" not in response
    assert_no_ash_warning(capture)


def test_a_replacement_in_stderr_alone_is_recorded_without_a_warning(capture):
    stderr = (b"pro" + UNDECODABLE_UTF8[:1] + b"gress\n").decode("utf-8", "replace")
    response = _through_completed(CLEAN.decode("utf-8"), stderr)
    assert response["stderr"] == stderr
    assert response["replaced_characters"] == {"stderr": 1}
    assert_no_ash_warning(capture)


def test_a_caller_that_asks_for_another_handler_gets_no_count(capture):
    raw = b"line one\nca" + UNDECODABLE_UTF8 + b"\nline three\n"
    # What that handler wrote for the bad bytes, and a replacement character the
    # tool itself printed: only the replace handler makes the count, so a count
    # taken for any handler would find this one character and report it.
    text = raw.decode("utf-8", "backslashreplace")
    text += "line four " + REPLACEMENT + "\n"
    assert text.count(REPLACEMENT) == 1
    response = _through_completed(text, errors="backslashreplace")
    assert response["stdout"] == text
    assert "replaced_characters" not in response
    assert_no_ash_warning(capture)
