# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The warning for a relative ASH_BIN_PATH says what ASH uses in its place.

``usable_bin_path`` does not use a relative ASH_BIN_PATH. With a usable home the bin
directory is ``~/.ash/bin`` and the one warning for the value says so. With no usable
home there is no such directory, so the warning says only that the value is not used and
names no directory in its place; the warning about the home that follows says that
nothing under ``~`` is used, and the two read as one account. A path-like value is read
as the path it holds, not as the text its ``__str__`` gives.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from automated_security_helper.core import constants
from automated_security_helper.core.constants import home_bin_path
from automated_security_helper.utils import subprocess_utils

pytestmark = pytest.mark.unit

WARNING_TEXT = "ASH_BIN_PATH is the relative path"


class PathWithOtherText(os.PathLike[str]):
    """A path whose ``__str__`` gives some other text than the path it holds."""

    def __init__(self, path: str, text: str) -> None:
        self._path = path
        self._text = text

    def __fspath__(self) -> str:
        return self._path

    def __str__(self) -> str:
        return self._text


@pytest.fixture(autouse=True)
def nothing_warned_yet(monkeypatch):
    """Both once-per-value records start empty, so each test sees its own warnings."""
    monkeypatch.setattr(subprocess_utils, "_warned_relative_bin_paths", set())
    monkeypatch.setattr(constants, "_warned_relative_values", set())


def a_usable_home(monkeypatch, tmp_path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # What the home lookup reads on Windows.
    monkeypatch.setenv("USERPROFILE", str(home))
    assert home_bin_path() == home / ".ash" / "bin"
    return home


def no_usable_home(monkeypatch) -> None:
    monkeypatch.setenv("HOME", "")
    monkeypatch.setenv("USERPROFILE", "")
    assert home_bin_path() is None


def messages(caplog) -> list:
    return [record.getMessage() for record in caplog.records]


def warnings_naming(caplog, value: str) -> list:
    """The logged messages that name the relative value, as they were logged."""
    needle = f"{WARNING_TEXT} {value!r}"
    return [message for message in messages(caplog) if needle in message]


def test_a_relative_value_with_a_usable_home_uses_the_default_directory_once(
    monkeypatch, tmp_path, caplog
):
    """The control: the warning names ``~/.ash/bin``, which is what is returned."""
    home = a_usable_home(monkeypatch, tmp_path)
    with caplog.at_level(logging.WARNING):
        first = subprocess_utils.usable_bin_path("rel-bin")
        second = subprocess_utils.usable_bin_path("rel-bin")
    assert first == second == home / ".ash" / "bin"
    warnings = warnings_naming(caplog, "rel-bin")
    assert len(warnings) == 1, warnings
    assert "uses ~/.ash/bin instead" in warnings[0], warnings[0]
    # The directory the text names is the directory the function returned.
    assert Path(os.path.expanduser("~/.ash/bin")) == first


def test_an_absolute_value_is_used_as_given_without_a_warning(tmp_path, caplog):
    directory = tmp_path / "bin"
    with caplog.at_level(logging.WARNING):
        used = subprocess_utils.usable_bin_path(str(directory))
    assert used == directory
    assert [m for m in messages(caplog) if WARNING_TEXT in m] == []
    assert subprocess_utils._warned_relative_bin_paths == set()


def test_a_relative_value_without_a_usable_home_names_no_directory_in_its_place(
    monkeypatch, caplog
):
    """With no home there is no ``~/.ash/bin``; the warning does not say it is used.

    The warning was written before the directory was looked up, and said ASH used
    ``~/.ash/bin`` while the function went on to return None.
    """
    no_usable_home(monkeypatch)
    with caplog.at_level(logging.WARNING):
        used = subprocess_utils.usable_bin_path("rel-bin")
    assert used is None
    warnings = warnings_naming(caplog, "rel-bin")
    assert len(warnings) == 1, warnings
    assert "~/.ash/bin" not in warnings[0], warnings[0]
    assert "Set ASH_BIN_PATH to an absolute path" in warnings[0], warnings[0]


def test_the_lookup_without_a_usable_home_gives_one_account_of_it(monkeypatch, caplog):
    """The value's warning and the home's warning say the same thing.

    ``_bin_path`` warns about the value, finds no directory, and then warns about the
    home. The first used to say ``~/.ash/bin`` was used, which the second contradicts.
    """
    monkeypatch.setenv("ASH_BIN_PATH", "rel-bin")
    no_usable_home(monkeypatch)
    with caplog.at_level(logging.WARNING):
        assert subprocess_utils._bin_path() is None
    logged = messages(caplog)
    assert [m for m in logged if "uses ~/.ash/bin" in m] == [], logged
    assert len(warnings_naming(caplog, "rel-bin")) == 1, logged
    assert [m for m in logged if "uses nothing under ~" in m], logged


def test_a_path_like_value_is_judged_by_its_path_not_its_text(
    tmp_path, caplog, monkeypatch
):
    """An absolute path whose ``__str__`` reads as a relative one is used as given."""
    a_usable_home(monkeypatch, tmp_path)
    directory = tmp_path / "bin"
    value = PathWithOtherText(str(directory), "rel-bin")
    with caplog.at_level(logging.WARNING):
        used = subprocess_utils.usable_bin_path(value)
    assert used == directory
    assert [m for m in messages(caplog) if WARNING_TEXT in m] == []
    assert subprocess_utils._warned_relative_bin_paths == set()


def test_a_path_like_value_with_a_relative_path_is_not_used_whatever_its_text_says(
    tmp_path, caplog, monkeypatch
):
    """A relative path whose ``__str__`` reads as an absolute one is not used."""
    home = a_usable_home(monkeypatch, tmp_path)
    text = str(tmp_path / "looks-absolute")
    value = PathWithOtherText("rel-bin", text)
    with caplog.at_level(logging.WARNING):
        used = subprocess_utils.usable_bin_path(value)
    assert used == home / ".ash" / "bin"
    warnings = warnings_naming(caplog, "rel-bin")
    assert len(warnings) == 1, warnings
    assert text not in warnings[0], warnings[0]
