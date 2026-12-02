# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``GIT_CONFIG_COUNT`` block that gives a child git's safety settings.

ASH's own git commands carry ``-c core.fsmonitor=false -c core.hooksPath=/dev/null``
(``utils/git_command.GIT_SAFETY_OPTIONS``), and ``-c`` outranks the configuration of
the repository git runs in. A scanner starts git for itself, without those options, so
the same settings reach it as environment variables: git reads the
``GIT_CONFIG_COUNT`` / ``GIT_CONFIG_KEY_n`` / ``GIT_CONFIG_VALUE_n`` block at the
precedence of ``-c``, and a later entry of the block wins over an earlier one.

``with_git_safety_config`` writes the block:

- ``core.fsmonitor=false`` and ``core.hooksPath=/dev/null``, the settings ASH's own
  git commands use, so git starts no fsmonitor command and no hook;
- ``safe.bareRepository=explicit``, so git uses a bare repository only when it is
  named (``--git-dir``, ``GIT_DIR``), never one it finds by walking up from the
  directory it runs in.

A block the caller already has stays as it is and the entries follow it, so they take
precedence; a block that is not whole (a count with no key or value at an index below
it, which git refuses outright) is replaced; and applying the function to its own
result adds nothing.

The functions are looked up inside each test, so a module that lacks them fails the
cells, not the collection of the file.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils import git_command

pytestmark = pytest.mark.unit


def _block(env):
    """The ``(key, value)`` pairs of ``env``'s block, in the order git applies them."""
    count = int(env.get("GIT_CONFIG_COUNT", "0"))
    return [
        (env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"])
        for index in range(count)
    ]


def _effective(env):
    """What git reads for each key of the block: the last entry that names it."""
    return {key.lower(): value for key, value in _block(env)}


def _safety():
    return [(key.lower(), value) for key, value in git_command.GIT_SAFETY_CONFIG]


def test_the_settings_are_the_three_the_scanner_children_need():
    assert list(git_command.GIT_SAFETY_CONFIG) == [
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("safe.bareRepository", "explicit"),
    ]


def test_the_settings_include_every_one_ash_gives_its_own_git_commands():
    options = list(git_command.GIT_SAFETY_OPTIONS)
    assert options[::2] == ["-c"] * (len(options) // 2)
    own = [tuple(option.split("=", 1)) for option in options[1::2]]

    assert own, "ASH's own git commands carry no settings to match"
    for pair in own:
        assert pair in git_command.GIT_SAFETY_CONFIG


def test_an_environment_with_no_block_gets_the_three_entries_in_order():
    env = git_command.with_git_safety_config({"PATH": "/usr/bin"})

    assert env["GIT_CONFIG_COUNT"] == "3"
    assert _block(env) == list(git_command.GIT_SAFETY_CONFIG)
    assert env["PATH"] == "/usr/bin"


def test_a_whole_block_of_the_caller_is_kept_and_the_entries_follow_it():
    given = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.pager",
        "GIT_CONFIG_VALUE_0": "cat",
    }

    env = git_command.with_git_safety_config(given)

    assert env["GIT_CONFIG_COUNT"] == "4"
    assert _block(env)[0] == ("core.pager", "cat")
    assert _block(env)[1:] == list(git_command.GIT_SAFETY_CONFIG)


# The values are inputs the safety entries must outrank. Nothing opens these paths,
# and none is under /tmp, which ASH's own scan reports as a hardcoded temp directory
# (bandit B108).
@pytest.mark.parametrize(
    "key, value",
    [
        ("core.fsmonitor", "true"),
        ("core.hooksPath", "/opt/adversary/hooks"),
        ("safe.bareRepository", "all"),
        ("CORE.FSMONITOR", "/opt/adversary/monitor"),
    ],
)
def test_a_value_the_caller_set_for_one_of_the_keys_is_outranked_by_a_later_entry(
    key, value
):
    given = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": key,
        "GIT_CONFIG_VALUE_0": value,
    }

    env = git_command.with_git_safety_config(given)

    effective = _effective(env)
    for wanted_key, wanted_value in _safety():
        assert effective[wanted_key] == wanted_value, (wanted_key, _block(env))


@pytest.mark.parametrize(
    "given",
    [
        {"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "c"},
        {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b"},
        {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_VALUE_0": "c"},
        {"GIT_CONFIG_COUNT": "many"},
        {"GIT_CONFIG_COUNT": "-1"},
        {"GIT_CONFIG_COUNT": ""},
    ],
    ids=[
        "a-count-past-the-entries",
        "a-key-with-no-value",
        "a-value-with-no-key",
        "a-count-that-is-not-a-number",
        "a-negative-count",
        "an-empty-count",
    ],
)
def test_a_block_that_is_not_whole_is_replaced_by_the_three_entries(given):
    env = git_command.with_git_safety_config(given)

    assert env["GIT_CONFIG_COUNT"] == "3"
    assert _block(env) == list(git_command.GIT_SAFETY_CONFIG)


def test_applying_it_to_its_own_result_changes_nothing():
    once = git_command.with_git_safety_config({"PATH": "/usr/bin"})

    twice = git_command.with_git_safety_config(once)

    assert twice == once


def test_applying_it_after_a_block_that_already_has_the_values_adds_nothing():
    given = {"GIT_CONFIG_COUNT": str(len(git_command.GIT_SAFETY_CONFIG))}
    for index, (key, value) in enumerate(git_command.GIT_SAFETY_CONFIG):
        given[f"GIT_CONFIG_KEY_{index}"] = key.upper()
        given[f"GIT_CONFIG_VALUE_{index}"] = value

    env = git_command.with_git_safety_config(given)

    assert env == given


def test_only_the_entries_that_are_missing_are_added():
    given = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": "/dev/null",
    }

    env = git_command.with_git_safety_config(given)

    assert env["GIT_CONFIG_COUNT"] == "3"
    assert _block(env) == [
        ("core.hooksPath", "/dev/null"),
        ("core.fsmonitor", "false"),
        ("safe.bareRepository", "explicit"),
    ]


def test_the_environment_it_is_given_is_left_as_it_was():
    given = {"PATH": "/usr/bin", "GIT_CONFIG_COUNT": "0"}
    before = dict(given)

    result = git_command.with_git_safety_config(given)

    assert given == before
    assert result is not given


def test_the_block_reader_returns_nothing_for_a_block_that_is_not_whole():
    assert git_command.git_config_block({"GIT_CONFIG_COUNT": "1"}) == []
    assert git_command.git_config_block({}) == []
    assert git_command.git_config_block(
        {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": ""}
    ) == [("a.b", "")]
