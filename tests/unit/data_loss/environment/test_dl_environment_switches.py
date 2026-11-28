"""Yes/no switches: a word no reader knows reads as off, and is said once.

The accepted words of each reader stay as they were; the decision for an
unknown word stays off. What changes is that the word is no longer silent.
"""

from __future__ import annotations

import os
import sys

import pytest

from automated_security_helper.utils import log
from automated_security_helper.utils.log import ASH_LOGGER, get_logger
from tests.unit.data_loss.container_records.dl_ascii_failure import ascii_failure
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    oversized_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.environment.dl_switch_readers import (
    BUILT_OFFLINE,
    READERS,
    forget_said_switches,
    gha_cache_disabled,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="POSIX environment bytes are used"
    ),
]


@pytest.fixture(autouse=True)
def fresh_memory(monkeypatch):
    forget_said_switches(monkeypatch)


_UNKNOWN_WORDS = {
    "wrong-type": "enabled",
    "bad-enum-on": "on",
    "bad-enum-y": "y",
    "bad-enum-padded": " YES",
    "out-of-range": "2",
    "oversized": CANARY + oversized_text(1 << 20),
    "undecodable": os.fsdecode(UNDECODABLE_UTF8),
}


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize("word", sorted(_UNKNOWN_WORDS))
def test_an_unknown_word_reads_as_off_and_is_named(reader, word, monkeypatch, capture):
    variable, probe = READERS[reader]

    decision = probe(monkeypatch, _UNKNOWN_WORDS[word])

    assert decision is False
    # Through ascii_failure: the undecodable word is decoded into lone surrogates,
    # which no failure text may carry as written.
    ascii_failure(assert_ash_warning_naming, capture, variable)
    assert_not_echoed(ash_messages(capture))


def test_a_lone_surrogate_in_a_mapping_is_named(monkeypatch, capture):
    _variable, probe = READERS["built-offline"]

    decision = probe(monkeypatch, "Y" + LONE_SURROGATE)

    assert decision is False
    ascii_failure(assert_ash_warning_naming, capture, BUILT_OFFLINE)


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_an_unset_or_empty_switch_is_off_and_quiet(reader, value, monkeypatch, capture):
    _variable, probe = READERS[reader]

    decision = probe(monkeypatch, value)

    assert decision is False
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize("value", ["YES", "yes", "1", "true", "TRUE"])
def test_the_on_words_are_on_and_quiet(reader, value, monkeypatch, capture):
    _variable, probe = READERS[reader]

    decision = probe(monkeypatch, value)

    assert decision is True
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize("value", ["NO", "false", "0", "off", "n"])
def test_the_off_words_are_off_and_quiet(reader, value, monkeypatch, capture):
    _variable, probe = READERS[reader]

    decision = probe(monkeypatch, value)

    assert decision is False
    assert_no_ash_warning(capture)


# The GitHub Actions cache switch: any value that is not blank disables the cache.


@pytest.mark.parametrize("value", ["0", "false", "no", "off"])
def test_an_off_word_still_disables_the_cache_and_says_so(value, monkeypatch, capture):
    disabled = gha_cache_disabled(monkeypatch, value)

    assert disabled is True
    assert_ash_warning_naming(capture, "ASH_DISABLE_GHA_BUILD_CACHE")


@pytest.mark.parametrize("value", ["enabled", "1"])
def test_any_other_value_disables_the_cache_quietly(value, monkeypatch, capture):
    disabled = gha_cache_disabled(monkeypatch, value)

    assert disabled is True
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("value", [None, "   "], ids=["unset", "blank"])
def test_a_blank_switch_leaves_the_cache_enabled(value, monkeypatch, capture):
    disabled = gha_cache_disabled(monkeypatch, value)

    assert disabled is False
    assert_no_ash_warning(capture)


# The switches the logger setup itself reads. A quiet scan gates its last resort
# at ERROR before the setup runs, so a word said while the setup has no handler
# attached is dropped, and the word is then never named anywhere.

_LOGGER_SETUP_SWITCHES = [
    "ASH_IN_CONTAINER",
    "ASH_LOG_TO_STDERR",
    "ASH_DEBUG_SHOW_LOCALS",
]


@pytest.fixture
def quiet_run(monkeypatch):
    """The ``ash`` logger as a quiet scan finds it when its logger setup starts.

    The last resort is gated at ERROR, as the scan's entry point sets it for a
    quiet run, and no handler is on the logger, so a record said before the setup
    attaches its own is homeless and dropped at the gate. Everything is put back
    afterwards; the log-file handler the setup attached is closed the way the
    setup closes the one it replaces.
    """
    for name in _LOGGER_SETUP_SWITCHES:
        monkeypatch.delenv(name, raising=False)
    last_resort_before = log._LAST_RESORT.level
    level_before = ASH_LOGGER.level
    held_back = list(ASH_LOGGER.handlers)
    for handler in held_back:
        ASH_LOGGER.removeHandler(handler)
    log.configure_last_resort_level("ERROR")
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


def _setup_and_read_log(output_dir, truncate_log=True):
    """The logger setup of a scan's output directory, then its ash.log text."""
    get_logger(
        output_dir=output_dir,
        show_progress=True,
        use_color=False,
        truncate_log=truncate_log,
    )
    return (output_dir / "ash.log").read_text(encoding="utf-8")


@pytest.mark.parametrize("variable", _LOGGER_SETUP_SWITCHES)
def test_an_unknown_word_is_named_in_the_log_file_of_a_quiet_run(
    variable, quiet_run, tmp_path, monkeypatch
):
    monkeypatch.setenv(variable, CANARY + "-maybe")

    text = _setup_and_read_log(tmp_path / "out")
    named = [line for line in text.splitlines() if variable in line]

    assert len(named) == 1
    assert CANARY not in text


def test_an_unknown_word_is_named_once_across_logger_setups(
    quiet_run, tmp_path, monkeypatch
):
    monkeypatch.setenv("ASH_IN_CONTAINER", CANARY + "-maybe")
    output_dir = tmp_path / "out"

    _setup_and_read_log(output_dir)
    text = _setup_and_read_log(output_dir, truncate_log=False)
    named = [line for line in text.splitlines() if "ASH_IN_CONTAINER" in line]

    assert len(named) == 1


@pytest.fixture
def said_by_the_setup(quiet_run, monkeypatch):
    """The words the logger setup hands to say_once, as (variable, raw, message).

    The last-resort gate is WARNING, as for a run that is not quiet. say_once is
    replaced by a recorder, because pytest's own log handlers sit on the logger
    during a test and take a record that would otherwise reach the last resort,
    so the stream cannot show whether a word was said. Every call is kept, where
    say_once says each (variable, raw) pair once.
    """
    log.configure_last_resort_level("WARNING")
    said = []

    def record(variable, raw, message):
        said.append((variable, raw, message))

    monkeypatch.setattr(log, "say_once", record)
    return said


def _setup_that_cannot_make_its_output_directory(tmp_path):
    """A logger setup whose output directory is a file, so it raises OSError."""
    blocked = tmp_path / "out"
    blocked.write_text("not a directory", encoding="utf-8")
    with pytest.raises(OSError):
        get_logger(
            output_dir=blocked,
            show_progress=True,
            use_color=False,
        )


@pytest.mark.parametrize("variable", _LOGGER_SETUP_SWITCHES)
def test_an_unknown_word_is_named_when_the_setup_raises(
    variable, said_by_the_setup, tmp_path, monkeypatch
):
    monkeypatch.setenv(variable, CANARY + "-maybe")

    _setup_that_cannot_make_its_output_directory(tmp_path)
    named = [entry for entry in said_by_the_setup if entry[0] == variable]
    pairs = {(entry[0], entry[1]) for entry in named}
    leaking = [entry[2] for entry in named if CANARY in entry[2]]

    # The recorder keeps every call, where say_once says each (variable, word) pair
    # once, and the setup reads one of its switches twice. What counts is how many
    # distinct pairs were handed over, so a second hand-over of one is not a
    # second word said.
    assert pairs == {(variable, CANARY + "-maybe")}
    assert leaking == []


@pytest.mark.parametrize("variable", _LOGGER_SETUP_SWITCHES)
def test_an_off_word_says_nothing_when_the_setup_raises(
    variable, said_by_the_setup, tmp_path, monkeypatch
):
    monkeypatch.setenv(variable, "NO")

    _setup_that_cannot_make_its_output_directory(tmp_path)
    named = [entry for entry in said_by_the_setup if entry[0] == variable]

    assert named == []


@pytest.mark.parametrize("variable", _LOGGER_SETUP_SWITCHES)
def test_an_off_word_says_nothing_in_the_log_file_of_a_quiet_run(
    variable, quiet_run, tmp_path, monkeypatch
):
    monkeypatch.setenv(variable, "NO")

    text = _setup_and_read_log(tmp_path / "out")
    named = [line for line in text.splitlines() if variable in line]

    assert named == []
