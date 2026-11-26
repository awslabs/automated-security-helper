"""Yes/no switches: a word no reader knows reads as off, and is said once.

The accepted words of each reader stay as they were; the decision for an
unknown word stays off. What changes is that the word is no longer silent.
"""

from __future__ import annotations

import os
import sys

import pytest

from automated_security_helper.utils import env_switches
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
    monkeypatch.setattr(env_switches, "_SAID", set())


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
    assert_ash_warning_naming(capture, variable)
    assert_not_echoed(ash_messages(capture))


def test_a_lone_surrogate_in_a_mapping_is_named(monkeypatch, capture):
    _variable, probe = READERS["built-offline"]

    decision = probe(monkeypatch, "Y" + LONE_SURROGATE)

    assert decision is False
    assert_ash_warning_naming(capture, BUILT_OFFLINE)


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
