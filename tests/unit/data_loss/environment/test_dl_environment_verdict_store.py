"""ASH_TOOL_VERDICT_STORE_DIR: a value that is not an absolute directory is not used.

A relative store would sit under the working directory, usually the repository
being scanned, and its records decide which copy of a tool is accepted.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils import pre_installed_tool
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
        sys.platform == "win32", reason="the store needs directory descriptors"
    ),
]

VARIABLE = "ASH_TOOL_VERDICT_STORE_DIR"


@pytest.fixture
def repo(tmp_path, monkeypatch) -> Path:
    forget_said_switches(monkeypatch)
    directory = tmp_path / "repo"
    directory.mkdir()
    monkeypatch.chdir(directory)
    return directory


_NOT_ABSOLUTE = {
    "word-false": "false",
    "word-disabled": "disabled",
    "word-no": "NO",
    "bare-name": "verdicts",
    "dot-relative": "./verdicts",
    "parent-relative": "../verdicts",
    "unknown-user": "~nosuchuser-dl/verdicts",
    "oversized": "rel-" + CANARY + oversized_text(1 << 20),
    "undecodable": os.fsdecode(UNDECODABLE_UTF8),
}


@pytest.mark.parametrize("name", sorted(_NOT_ABSOLUTE))
def test_a_value_that_is_not_absolute_is_not_used_and_is_named(
    name, repo, monkeypatch, capture
):
    monkeypatch.setenv(VARIABLE, _NOT_ABSOLUTE[name])

    store = pre_installed_tool._verdict_store_dir()
    descriptor = pre_installed_tool._open_verdict_store(create=True)
    left_behind = list(repo.iterdir())

    assert store is None
    assert descriptor is None
    assert left_behind == []
    # Through ascii_failure: the undecodable value is decoded into lone surrogates,
    # which no failure text may carry as written.
    ascii_failure(assert_ash_warning_naming, capture, VARIABLE)
    assert_not_echoed(ash_messages(capture))


def test_a_value_that_is_not_absolute_is_said_once(repo, monkeypatch, capture):
    monkeypatch.setenv(VARIABLE, "false")

    pre_installed_tool._verdict_store_dir()
    pre_installed_tool._verdict_store_dir()
    named = [r for r in ash_warnings(capture) if VARIABLE in r.getMessage()]

    assert len(named) == 1


# PIN rows: nothing is lost at the base.


@pytest.mark.parametrize("value", ["0", "off", "None", "OFF"])
def test_an_off_word_turns_persistence_off_quietly(value, repo, monkeypatch, capture):
    monkeypatch.setenv(VARIABLE, value)

    store = pre_installed_tool._verdict_store_dir()

    assert store is None
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("value", [None, "", "   "], ids=["unset", "empty", "blank"])
def test_an_unset_or_blank_value_is_the_default(value, repo, monkeypatch, capture):
    if value is None:
        monkeypatch.delenv(VARIABLE, raising=False)
    else:
        monkeypatch.setenv(VARIABLE, value)

    store = pre_installed_tool._verdict_store_dir()

    assert store == Path.home() / ".ash" / "state" / "tool-verdicts"
    assert_no_ash_warning(capture)


def test_an_absolute_directory_is_used(repo, tmp_path, monkeypatch, capture):
    monkeypatch.setenv(VARIABLE, str(tmp_path / "store"))

    store = pre_installed_tool._verdict_store_dir()

    assert store == tmp_path / "store"
    assert_no_ash_warning(capture)


def test_a_home_directory_is_expanded(repo, monkeypatch, capture):
    monkeypatch.setenv(VARIABLE, "~/store")

    store = pre_installed_tool._verdict_store_dir()

    assert store == Path(os.path.expanduser("~/store"))
    assert_no_ash_warning(capture)


def test_an_absolute_name_with_undecodable_bytes_is_used_as_written(
    repo, tmp_path, monkeypatch, capture
):
    written = str(tmp_path) + "/" + os.fsdecode(UNDECODABLE_UTF8)
    monkeypatch.setenv(VARIABLE, written)

    store = pre_installed_tool._verdict_store_dir()

    # As ASCII renders: the name holds lone surrogates, which a failed comparison
    # of the two strings would write into the report as they are.
    assert ascii(str(store)) == ascii(written)
    assert_no_ash_warning(capture)
