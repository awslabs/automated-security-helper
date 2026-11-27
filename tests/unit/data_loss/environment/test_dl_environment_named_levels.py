"""ASH_LOG_LEVEL: a name logging does not know, or a number above CRITICAL, gates at
WARNING and is said once."""

from __future__ import annotations

import logging
import os
import sys

import pytest

from automated_security_helper.config import mcp_sandbox
from automated_security_helper.utils import log
from automated_security_helper.utils.log import ASH_LOGGER
from tests.unit.data_loss.container_records.dl_ascii_failure import ascii_failure
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    oversized_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.environment.dl_switch_readers import forget_said_switches

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="POSIX environment bytes are used"
    ),
]


@pytest.fixture
def gate(monkeypatch):
    """The last resort's gate and the logger's level, put back afterwards."""
    forget_said_switches(monkeypatch)
    last_resort_before = log._LAST_RESORT.level
    logger_before = ASH_LOGGER.level
    try:
        yield log._LAST_RESORT
    finally:
        log._LAST_RESORT.setLevel(last_resort_before)
        ASH_LOGGER.setLevel(logger_before)


_UNKNOWN = {
    "wrong-type": "1.5",
    "bad-enum": "DEBG",
    "out-of-range": "-5",
    "above-critical": "1" + "0" * 30,
    "oversized": CANARY + oversized_text(1 << 20),
    "undecodable": os.fsdecode(UNDECODABLE_UTF8),
}


@pytest.mark.parametrize("name", sorted(_UNKNOWN))
def test_an_unknown_level_gates_at_warning_and_is_named(
    name, gate, monkeypatch, capture
):
    monkeypatch.setenv("ASH_LOG_LEVEL", _UNKNOWN[name])

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.WARNING
    # Through ascii_failure: the undecodable name is decoded into lone surrogates,
    # which no failure text may carry as written.
    ascii_failure(assert_ash_warning_naming, capture, "ASH_LOG_LEVEL")
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_an_unset_or_empty_level_gates_at_warning_quietly(
    value, gate, monkeypatch, capture
):
    if value is None:
        monkeypatch.delenv("ASH_LOG_LEVEL", raising=False)
    else:
        monkeypatch.setenv("ASH_LOG_LEVEL", value)

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.WARNING
    assert_no_ash_warning(capture)


def test_a_known_name_with_case_and_blank_is_taken_quietly(gate, monkeypatch, capture):
    monkeypatch.setenv("ASH_LOG_LEVEL", "Debug ")

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.DEBUG
    assert_no_ash_warning(capture)


def test_a_number_above_critical_is_named_and_never_echoed(gate, monkeypatch, capture):
    digits = _UNKNOWN["above-critical"]
    monkeypatch.setenv("ASH_LOG_LEVEL", digits)

    log.configure_last_resort_level()
    level = gate.level
    messages = ash_messages(capture)

    assert level == logging.WARNING
    assert_ash_warning_naming(capture, "ASH_LOG_LEVEL")
    assert_not_echoed(messages, digits)


def test_critical_itself_is_taken_quietly(gate, monkeypatch, capture):
    monkeypatch.setenv("ASH_LOG_LEVEL", str(logging.CRITICAL))

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.CRITICAL
    assert_no_ash_warning(capture)


def test_the_number_after_critical_gates_at_warning_and_is_named(
    gate, monkeypatch, capture
):
    monkeypatch.setenv("ASH_LOG_LEVEL", str(logging.CRITICAL + 1))

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.WARNING
    assert_ash_warning_naming(capture, "ASH_LOG_LEVEL")


# A run of digits is a number, and int() refuses one past its length limit. The
# read at the start of the process then raised, and so did every import of the
# module, where any other value names a level or names none.


def test_a_number_of_more_digits_than_int_takes_gates_at_warning(gate, monkeypatch):
    # One digit past the limit int() has by default, built here and not written out.
    monkeypatch.setenv("ASH_LOG_LEVEL", "9" * 4301)

    level = log._last_resort_level()
    # What the module builds at import.
    stand_in = log._ShownLastResort()
    stand_in_level = stand_in.level

    assert level == logging.WARNING
    assert stand_in_level == logging.WARNING


def test_a_number_of_more_digits_than_int_takes_is_named_and_never_echoed(
    gate, monkeypatch, capture
):
    digits = "9" * 4301
    monkeypatch.setenv("ASH_LOG_LEVEL", digits)

    log.configure_last_resort_level()
    level = gate.level
    messages = ash_messages(capture)
    named = [r for r in ash_warnings(capture) if "ASH_LOG_LEVEL" in r.getMessage()]

    assert level == logging.WARNING
    assert len(named) == 1
    assert_not_echoed(messages, digits)


@pytest.mark.parametrize("value", ["0010", "  10 "], ids=["zeros", "blanks"])
def test_a_padded_number_keeps_its_level(value, gate, monkeypatch, capture):
    monkeypatch.setenv("ASH_LOG_LEVEL", value)

    log.configure_last_resort_level()
    level = gate.level

    assert level == logging.DEBUG
    assert_no_ash_warning(capture)


def test_an_entry_point_with_an_unknown_name_reads_the_variable(
    gate, monkeypatch, capture
):
    monkeypatch.setenv("ASH_LOG_LEVEL", "DEBG")

    log.configure_last_resort_level("SIMPLE")
    level = gate.level

    assert level == logging.WARNING
    assert_ash_warning_naming(capture, "ASH_LOG_LEVEL")


def test_an_entry_point_with_an_unknown_name_takes_the_level_the_variable_names(
    gate, monkeypatch, capture
):
    monkeypatch.setenv("ASH_LOG_LEVEL", "DEBUG")

    log.configure_last_resort_level("SIMPLE")
    level = gate.level

    assert level == logging.DEBUG
    assert_no_ash_warning(capture)


def test_an_entry_point_with_a_known_name_never_reads_the_variable(
    gate, monkeypatch, capture
):
    monkeypatch.setenv("ASH_LOG_LEVEL", "DEBG")

    log.configure_last_resort_level("INFO")
    level = gate.level

    assert level == logging.INFO
    assert_no_ash_warning(capture)


def test_an_unknown_level_is_said_once(gate, monkeypatch, capture):
    monkeypatch.setenv("ASH_LOG_LEVEL", "DEBG")

    log.configure_last_resort_level()
    log.configure_last_resort_level()
    named = [r for r in ash_warnings(capture) if "ASH_LOG_LEVEL" in r.getMessage()]

    assert len(named) == 1


# PIN: an unknown MCP transport reads as networked, the stricter reading.


def test_an_unknown_mcp_transport_is_networked_and_refused(monkeypatch):
    monkeypatch.setenv("ASH_MCP_TRANSPORT", "stdioo")

    networked = mcp_sandbox.transport_is_networked()
    unknown = mcp_sandbox.unknown_transport_override()

    assert networked is True
    assert unknown is not None


def test_an_unset_mcp_transport_is_not_networked(monkeypatch):
    monkeypatch.delenv("ASH_MCP_TRANSPORT", raising=False)

    networked = mcp_sandbox.transport_is_networked()

    assert networked is False
