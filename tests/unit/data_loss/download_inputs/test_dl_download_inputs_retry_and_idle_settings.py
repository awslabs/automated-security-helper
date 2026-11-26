"""The retry count, the retry delay and the express idle seconds keep their
pinned values when a variable is malformed or out of range, and a bad one is
named in a warning that holds the variable's name and never its value.

The three variables are one sibling set: each case spoils one and checks that
the other two keep their values.
"""

import logging
import math
import sys

import pytest

from automated_security_helper.express import runtime
from automated_security_helper.utils import download_utils
from automated_security_helper.utils.log import ASH_LOGGER
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    oversized_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

ATTEMPTS = "ASH_DOWNLOAD_MAX_ATTEMPTS"
DELAY = "ASH_DOWNLOAD_RETRY_DELAY"
IDLE = "ASH_EXPRESS_IDLE_SECONDS"

SETTINGS = {ATTEMPTS: "3", DELAY: "0.5"}
IDLE_VALUE = "120"


@pytest.fixture(autouse=True)
def fresh_once_only_sets(monkeypatch):
    monkeypatch.setattr(download_utils, "_warned_retry_settings", set(), raising=False)
    monkeypatch.setattr(runtime, "_warned_idle_values", set(), raising=False)


def configure(monkeypatch, **overrides):
    values = {**SETTINGS, **overrides}
    for name, value in values.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def idle_of(value):
    return runtime.idle_seconds({IDLE: value})


def named_only(capture, name):
    """Every warning names *name* and no warning names another of the three."""
    others = {ATTEMPTS, DELAY, IDLE} - {name}
    for record in ash_warnings(capture):
        message = record.getMessage()
        assert not any(other in message for other in others), message


def test_the_logger_the_idle_warning_uses_is_the_ash_logger():
    assert logging.getLogger("ash") is ASH_LOGGER


def test_the_three_settings_are_read_whole(monkeypatch, capture):
    configure(monkeypatch)
    assert download_utils._download_retry_policy() == (3, 0.5)
    assert idle_of(IDLE_VALUE) == 120
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("bad", ["abc", CANARY])
def test_a_delay_that_is_not_a_number_keeps_the_default_and_is_named(
    monkeypatch, capture, bad
):
    configure(monkeypatch, **{DELAY: bad})
    assert download_utils._download_retry_policy() == (3, 5.0)
    assert idle_of(IDLE_VALUE) == 120
    assert_ash_warning_naming(
        capture, DELAY, "is not a number of seconds", "default of 5 seconds"
    )
    named_only(capture, DELAY)
    assert_not_echoed(ash_messages(capture))


def test_an_attempts_value_that_is_not_a_number_is_named(monkeypatch, capture):
    configure(monkeypatch, **{ATTEMPTS: "abc"})
    assert download_utils._download_retry_policy() == (5, 0.5)
    assert_ash_warning_naming(
        capture, ATTEMPTS, "is not a whole number", "default of 5 attempts"
    )
    named_only(capture, ATTEMPTS)


def test_an_idle_value_that_is_not_a_number_is_named(monkeypatch, capture):
    configure(monkeypatch)
    assert idle_of("soon") == runtime.DEFAULT_IDLE_SECONDS
    assert download_utils._download_retry_policy() == (3, 0.5)
    assert_ash_warning_naming(
        capture,
        IDLE,
        "is not a whole number of seconds above 0",
        "default of 1800 seconds",
    )
    named_only(capture, IDLE)


@pytest.mark.parametrize("empty", [None, "", "   "])
def test_an_unset_or_blank_variable_is_the_default_without_a_word(
    monkeypatch, capture, empty
):
    configure(monkeypatch, **{ATTEMPTS: empty, DELAY: empty})
    assert download_utils._download_retry_policy() == (5, 5.0)
    assert idle_of("" if empty is None else empty) == runtime.DEFAULT_IDLE_SECONDS
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("value", ["0", "-1"])
def test_an_attempts_value_below_one_makes_one_attempt_and_is_named(
    monkeypatch, capture, value
):
    configure(monkeypatch, **{ATTEMPTS: value})
    assert download_utils._download_retry_policy() == (1, 0.5)
    assert_ash_warning_naming(capture, ATTEMPTS, "is below 1")
    named_only(capture, ATTEMPTS)


@pytest.mark.parametrize("value", ["-5", "nan"])
def test_a_delay_below_zero_is_not_delayed_and_is_named(monkeypatch, capture, value):
    configure(monkeypatch, **{DELAY: value})
    assert download_utils._download_retry_policy() == (3, 0.0)
    assert_ash_warning_naming(
        capture, DELAY, "is below 0 or not a number", "not delayed"
    )
    named_only(capture, DELAY)


@pytest.mark.parametrize("value", ["0", "-5"])
def test_an_idle_value_not_above_zero_keeps_the_default_and_is_named(
    monkeypatch, capture, value
):
    configure(monkeypatch)
    assert idle_of(value) == runtime.DEFAULT_IDLE_SECONDS
    assert_ash_warning_naming(capture, IDLE, "default of 1800 seconds")


def test_an_infinite_delay_is_taken_as_written(monkeypatch, capture):
    configure(monkeypatch, **{DELAY: "inf"})
    assert download_utils._download_retry_policy()[1] == math.inf
    assert_no_ash_warning(capture)


@pytest.mark.skipif(
    not sys.get_int_max_str_digits(), reason="no integer string length limit"
)
def test_a_value_past_the_integer_text_limit_keeps_the_defaults_and_is_named(
    monkeypatch, capture
):
    huge = oversized_text(sys.get_int_max_str_digits(), unit="9")
    configure(monkeypatch, **{ATTEMPTS: huge})
    assert download_utils._download_retry_policy() == (5, 0.5)
    assert idle_of(huge) == runtime.DEFAULT_IDLE_SECONDS
    assert_ash_warning_naming(capture, ATTEMPTS, "is not a whole number")
    assert_ash_warning_naming(capture, IDLE, "is not a whole number of seconds above 0")
    assert_not_echoed(ash_messages(capture), "9" * 40)


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows environment blocks are UTF-16"
)
def test_an_environment_value_with_undecodable_bytes_keeps_the_default_and_is_named(
    monkeypatch, capture
):
    configure(monkeypatch, **{DELAY: chr(0xDCFF)})
    assert download_utils._download_retry_policy() == (3, 5.0)
    assert_ash_warning_naming(capture, DELAY, "is not a number of seconds")


def test_an_idle_value_with_a_lone_surrogate_keeps_the_default_and_is_named(capture):
    assert idle_of("12" + LONE_SURROGATE) == runtime.DEFAULT_IDLE_SECONDS
    assert_ash_warning_naming(capture, IDLE, "is not a whole number of seconds above 0")


def test_a_bad_value_is_named_once_and_a_different_bad_value_again(
    monkeypatch, capture
):
    configure(monkeypatch, **{DELAY: "abc"})
    download_utils._download_retry_policy()
    download_utils._download_retry_policy()
    assert len(ash_warnings(capture)) == 1
    configure(monkeypatch, **{DELAY: "xyz"})
    download_utils._download_retry_policy()
    assert len(ash_warnings(capture)) == 2
