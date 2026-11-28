"""The helper that writes a failed check in ASCII keeps a lone surrogate out of a
failure report."""

from __future__ import annotations

import pytest

from tests.unit.data_loss.container_records.dl_ascii_failure import (
    ascii_failure,
    ascii_text,
)

pytestmark = pytest.mark.unit

BACKSLASH = chr(92)


def _failing_with(text):
    def check():
        raise AssertionError(text)

    return check


def test_a_lone_surrogate_and_an_accented_letter_are_written_as_escapes():
    written = ascii_text("a" + chr(0xD800) + "b" + chr(0xE9))

    assert written == "a" + BACKSLASH + "ud800b" + BACKSLASH + "xe9"
    assert written.isascii()


def test_a_failed_check_is_raised_again_in_ascii():
    with pytest.raises(AssertionError) as excinfo:
        ascii_failure(_failing_with("seen: " + chr(0xD800)))
    message = str(excinfo.value)

    assert message == "seen: " + BACKSLASH + "ud800"


def test_the_first_failure_is_not_kept_beside_the_new_one():
    with pytest.raises(AssertionError) as excinfo:
        ascii_failure(_failing_with("seen: " + chr(0xD800)))
    raised = excinfo.value

    assert raised.__cause__ is None
    assert raised.__suppress_context__ is True


def test_a_check_that_passes_gets_its_arguments_and_returns_its_value():
    def check(first, second=0):
        return first + second

    result = ascii_failure(check, 1, second=2)

    assert result == 3
