"""A switch word read before any logger setup is named once a handler can take it.

Every typer app reads the show-locals switch as it is built, when its command's
module is imported and before get_logger has attached a handler. A word no reader
knows, said then, used to be marked as said while nothing could take it, so the
setup that attached the handlers a moment later found nothing left to say: a quiet
run's log file never named it, and a run whose last resort is gated above a
warning named it nowhere.

The cases here use a word no other case uses, built when the case runs, in place of
clearing what is remembered as said: what they pin is that the word was not marked
as said while no handler could take it, and clearing would hide that.
"""

from __future__ import annotations

import contextlib
import uuid

import pytest

from automated_security_helper.utils import log
from automated_security_helper.utils.log import ASH_LOGGER, get_logger
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_not_echoed,
)
from tests.unit.data_loss.environment.dl_switch_readers import (
    SHOW_LOCALS,
    forget_held_switch_words,
)

pytestmark = pytest.mark.unit

#: The function the logger module registers to run at exit, which a logger setup
#: runs too. A module that says a word where it reads it has none: it holds nothing
#: to hand over.
HAND_OVER = "_say_held_switch_words"


def _a_word_no_other_case_used() -> str:
    """A switch word of this case only: built here, never written out."""
    return CANARY + "-maybe-" + uuid.uuid4().hex


@contextlib.contextmanager
def _no_handler_on_the_logger():
    """Hold every handler of "ash" back for the block, and put the same ones back.

    pytest attaches its capture handler to every logger that does not propagate
    each time a phase starts, so a handler is on "ash" again when a case's body
    runs, whatever import_time_logger took off during setup. A word read while it is
    there goes into it, and the read these cases model, a command's module being
    imported, has no handler to take the word. The handlers are taken off and put
    back one at a time on the logger's own list, never by replacing it, so pytest's
    own exit removes the handler it attached as it always does.
    """
    held_back = list(ASH_LOGGER.handlers)
    for handler in held_back:
        ASH_LOGGER.removeHandler(handler)
    try:
        yield
    finally:
        for handler in held_back:
            if handler not in ASH_LOGGER.handlers:
                ASH_LOGGER.addHandler(handler)


@pytest.fixture
def import_time_logger(monkeypatch):
    """The "ash" logger as a process has it while a command's module is imported.

    No handler is on the logger and nothing above it takes a record, so a word said
    now is homeless. What the case holds back is its own, and everything is put back
    afterwards: the handlers, the logger's level, the last resort's gate, and the
    log-file handler a setup attached (closed the way the setup closes one it
    replaces). That holds while the fixture runs: pytest attaches its handler again
    as the call starts, so each case holds the handlers back itself where it reads
    the word (_no_handler_on_the_logger).
    """
    forget_held_switch_words(monkeypatch)
    monkeypatch.delenv(SHOW_LOCALS, raising=False)
    monkeypatch.setattr(ASH_LOGGER, "propagate", False)
    last_resort_before = log._LAST_RESORT.level
    level_before = ASH_LOGGER.level
    held_back = list(ASH_LOGGER.handlers)
    for handler in held_back:
        ASH_LOGGER.removeHandler(handler)
    try:
        yield
    finally:
        attached = list(ASH_LOGGER.handlers)
        log.remove_ash_handlers(ASH_LOGGER)
        for handler in attached:
            if (
                isinstance(handler, log.LogFileHandler)
                and handler not in ASH_LOGGER.handlers
            ):
                handler.close()
        for handler in held_back:
            if handler not in ASH_LOGGER.handlers:
                ASH_LOGGER.addHandler(handler)
        log._LAST_RESORT.setLevel(last_resort_before)
        ASH_LOGGER.setLevel(level_before)


def test_an_unknown_word_read_at_import_is_named_in_the_log_file_of_a_quiet_run(
    import_time_logger, tmp_path, monkeypatch
):
    word = _a_word_no_other_case_used()
    monkeypatch.setenv(SHOW_LOCALS, word)
    # A quiet run: the last resort drops a warning, so a word said while no handler
    # is on the logger is named nowhere.
    log.configure_last_resort_level("ERROR")

    # The call each typer app makes for its traceback setting as its module is
    # imported: no reporter named, before any logger setup, and with no handler on
    # the logger. pytest attaches its handler as each phase starts, so it is taken
    # off again here, for the call alone: the setup that follows is meant to have
    # its handlers on.
    with _no_handler_on_the_logger():
        shown = log.show_debug_locals()
    get_logger(output_dir=tmp_path, show_progress=True, use_color=False)
    text = (tmp_path / "ash.log").read_text(encoding="utf-8")
    named = [line for line in text.splitlines() if SHOW_LOCALS in line]

    assert shown is False
    assert len(named) == 1
    assert CANARY not in text


def test_an_unknown_word_read_at_import_reaches_stderr_once_without_a_setup(
    import_time_logger, monkeypatch, capfd
):
    word = _a_word_no_other_case_used()
    monkeypatch.setenv(SHOW_LOCALS, word)
    log.configure_last_resort_level("WARNING")
    # Where the word is said at the call, as before, there is no hand-over to run;
    # where it is held, the hand-over a process runs at exit says it. The function is
    # called by itself: the interpreter's whole list of exit functions is not run here.
    hand_over = getattr(log, HAND_OVER, None)

    # No handler on the logger through the read, the hand-over and the capture:
    # pytest attaches its handler as each phase starts, and a handler there would
    # take the word, so none would reach the last resort this case reads.
    with _no_handler_on_the_logger():
        shown = log.show_debug_locals()
        if hand_over is not None:
            hand_over()
        seen = capfd.readouterr()
    named = [line for line in seen.err.splitlines() if SHOW_LOCALS in line]

    assert shown is False
    assert len(named) == 1
    assert CANARY not in seen.err


def test_an_unknown_word_read_while_a_handler_is_on_is_named_at_the_call(
    monkeypatch, capture
):
    word = _a_word_no_other_case_used()
    monkeypatch.setenv(SHOW_LOCALS, word)

    shown = log.show_debug_locals()
    messages = ash_messages(capture)

    assert shown is False
    assert_ash_warning_naming(capture, SHOW_LOCALS)
    assert_not_echoed(messages)
