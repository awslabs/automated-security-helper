"""The capture fixture keeps what the ash logger says below WARNING.

The checks that a value is not echoed read ``ash_messages``. While that helper
read only what pytest's handler keeps, a value logged at DEBUG or INFO never
reached them, because the logger itself was set to WARNING for the test. These
tests log through the logger the fixture routes and read both views back: the
echo checks' view, which holds every record, and the view of what the run said,
which holds the warnings alone.
"""

import pytest

from automated_security_helper.utils.log import ASH_LOGGER
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_not_echoed,
    captured_messages,
)

pytestmark = pytest.mark.unit

ECHOED = "is echoed in text 0"


def _log_debug() -> None:
    ASH_LOGGER.debug("debug %s", CANARY)


def _log_info() -> None:
    ASH_LOGGER.info("info %s", CANARY)


def _log_three_levels() -> None:
    _log_debug()
    _log_info()
    ASH_LOGGER.warning("warning %s", CANARY)


@pytest.mark.parametrize(
    ("word", "emit"),
    [
        pytest.param("debug", _log_debug, id="debug"),
        pytest.param("info", _log_info, id="info"),
    ],
)
def test_a_record_below_warning_reaches_the_echo_check(capture, word, emit):
    emit()

    messages = ash_messages(capture)

    if not any(message.startswith(word + " ") for message in messages):
        raise AssertionError(
            f"ash_messages missed the {word.upper()} record: {messages!r}"
        )
    assert messages == [f"{word} {CANARY}"]
    with pytest.raises(AssertionError, match=ECHOED):
        assert_not_echoed(messages)


def test_control_a_warning_is_flagged_by_the_echo_check(capture):
    ASH_LOGGER.warning("warning %s", CANARY)

    messages = ash_messages(capture)

    assert messages == [f"warning {CANARY}"]
    with pytest.raises(AssertionError, match=ECHOED):
        assert_not_echoed(messages)


def test_the_warning_view_keeps_only_the_warning_of_three_levels(capture):
    _log_three_levels()

    assert captured_messages(capture) == [f"warning {CANARY}"]


def test_clearing_the_fixture_empties_both_views(capture):
    _log_three_levels()
    assert captured_messages(capture) == [f"warning {CANARY}"]

    capture.clear()

    assert ash_messages(capture) == []
    assert captured_messages(capture) == []


def _assert_refused(stand_in, name):
    try:
        ash_messages(stand_in)
    except (AttributeError, TypeError) as raised:
        refusal = raised
    else:
        refusal = None
    if not isinstance(refusal, TypeError):
        raise AssertionError(
            f"ash_messages did not refuse {name} with a TypeError: {refusal!r}"
        )
    assert "capture fixture of tests/unit/conftest.py" in str(refusal)


def test_plain_caplog_is_refused_not_read_as_a_quiet_run(caplog):
    _assert_refused(caplog, "plain caplog")


def test_an_object_that_keeps_no_records_is_refused():
    _assert_refused(object(), "a bare object")
