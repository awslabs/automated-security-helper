"""The switch reader module itself."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from automated_security_helper.core import constants
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    captured_messages,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.environment.dl_switch_readers import (
    env_switches,
    forget_said_switches,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def fresh_memory(monkeypatch):
    forget_said_switches(monkeypatch)


def test_on_words_are_compared_after_folding_only():
    assert env_switches.switch_is_on("DL_X", "Yes", ("YES", "1")) is True
    assert env_switches.switch_is_on("DL_X", " YES", ("YES", "1")) is False
    assert env_switches.switch_is_on("DL_X", "YES", ("yes",), fold=str.lower) is True


def test_off_words_are_quiet(capture):
    for word in sorted(env_switches.OFF_WORDS):
        assert env_switches.switch_is_on("DL_X", word, ("YES",)) is False

    assert_no_ash_warning(capture)


def test_none_is_off_and_quiet(capture):
    assert env_switches.switch_is_on("DL_X", None, ("YES",)) is False
    assert_no_ash_warning(capture)


def test_one_warning_per_variable_and_value(capture):
    for _ in range(2):
        env_switches.switch_is_on("DL_X", "maybe", ("YES", "1"))
    env_switches.switch_is_on("DL_X", "perhaps", ("YES", "1"))

    warnings = ash_warnings(capture)

    assert len(warnings) == 2


def test_the_message_names_the_variable_and_the_words_not_the_value(capture):
    env_switches.switch_is_on("DL_X", CANARY, ("YES", "TRUE", "1"))

    messages = captured_messages(capture)

    assert "DL_X" in messages[0]
    assert "YES, TRUE or 1" in messages[0]
    assert_not_echoed(ash_messages(capture))


def test_one_on_word_is_named_alone(capture):
    decision = env_switches.switch_is_on("DL_X", "maybe", ("YES",))

    messages = captured_messages(capture)

    assert decision is False
    assert "neither on (YES, in any case) nor off" in messages[0]
    assert "( or" not in messages[0]


def test_no_on_word_raises_nothing_and_the_message_names_none(capture):
    decision = env_switches.switch_is_on("DL_X", "maybe", ())

    messages = captured_messages(capture)

    assert decision is False
    assert "DL_X" in messages[0]
    assert "in any case" not in messages[0]


def test_a_collector_takes_the_report_and_nothing_is_logged(capture):
    held = []

    def collect(variable, raw, message):
        held.append((variable, raw, message))

    decision = env_switches.switch_is_on("DL_X", CANARY, ("YES", "1"), report=collect)
    env_switches.switch_is_on("DL_X", "NO", ("YES", "1"), report=collect)
    env_switches.switch_is_on("DL_X", "YES", ("YES", "1"), report=collect)

    assert decision is False
    assert len(held) == 1
    assert held[0][:2] == ("DL_X", CANARY)
    assert "DL_X" in held[0][2]
    assert_not_echoed([held[0][2]])
    assert_no_ash_warning(capture)


def test_what_a_collector_held_is_said_once_when_it_is_handed_on(capture):
    held = []

    def collect(variable, raw, message):
        held.append((variable, raw, message))

    env_switches.switch_is_on("DL_X", "maybe", ("YES", "1"), report=collect)
    env_switches.switch_is_on("DL_X", "maybe", ("YES", "1"), report=collect)
    for variable, raw, message in held:
        env_switches.say_once(variable, raw, message)

    warnings = ash_warnings(capture)

    assert len(held) == 2
    assert len(warnings) == 1


def test_the_off_words_are_the_offline_switchs_off_words():
    assert env_switches.OFF_WORDS == frozenset(constants._ASH_OFFLINE_OFF_VALUES)


def test_the_module_reads_no_environment_variable():
    text = Path(env_switches.__file__).read_text(encoding="utf-8")

    assert "os.environ" not in text
    assert "getenv" not in text


def test_the_key_is_recorded_before_the_message_is_logged(capture, monkeypatch):
    seen = []

    class Reentrant(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())
            env_switches.switch_is_on("DL_X", "maybe", ("YES",))

    from automated_security_helper.utils.log import ASH_LOGGER

    handler = Reentrant(level=logging.WARNING)
    ASH_LOGGER.addHandler(handler)
    try:
        env_switches.switch_is_on("DL_X", "maybe", ("YES",))
    finally:
        ASH_LOGGER.removeHandler(handler)

    assert len(seen) == 1
