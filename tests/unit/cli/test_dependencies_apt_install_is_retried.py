# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An ``apt-get install`` or an ``apk add`` that fails once is retried.

Both are tried up to three attempts, with the same pauses between them. The other
system managers (dnf, yum, zypper) are run once, and so is anything else.
"""

from __future__ import annotations

import types

import pytest

from automated_security_helper.cli import dependencies

pytestmark = pytest.mark.unit

APT = ["apt-get", "install", "-y", "curl"]
APK = ["apk", "--no-cache", "--no-interactive", "add", "jq"]


def _script(monkeypatch, codes):
    """Stand in for run_command and sleep; return (calls, sleeps)."""
    calls, sleeps = [], []
    remaining = list(codes)

    def fake_run(args, shell=False):
        calls.append(list(args))
        return remaining.pop(0)

    monkeypatch.setattr(dependencies, "run_command", fake_run)
    monkeypatch.setattr(
        dependencies, "time", types.SimpleNamespace(sleep=sleeps.append)
    )
    return calls, sleeps


def test_a_transient_failure_then_success_is_one_successful_install(monkeypatch):
    calls, sleeps = _script(monkeypatch, [100, 0])

    assert dependencies._run_install_command(APT) == 0
    assert calls == [APT, APT]
    assert sleeps == [2]


def test_a_persistent_failure_returns_the_last_exit_code_after_three_attempts(
    monkeypatch,
):
    calls, sleeps = _script(monkeypatch, [100, 100, 100])

    assert dependencies._run_install_command(APT) == 100
    assert len(calls) == 3
    assert sleeps == [2, 5]


def test_a_first_try_success_does_not_sleep_or_rerun(monkeypatch):
    calls, sleeps = _script(monkeypatch, [0])

    assert dependencies._run_install_command(APT) == 0
    assert len(calls) == 1
    assert sleeps == []


def test_a_non_apt_command_is_run_once(monkeypatch):
    calls, sleeps = _script(monkeypatch, [1])

    assert dependencies._run_install_command(["npm", "install", "-g", "x"]) == 1
    assert len(calls) == 1
    assert sleeps == []


def test_an_apk_add_that_fails_once_is_retried_after_the_apt_pause(monkeypatch):
    calls, sleeps = _script(monkeypatch, [1, 0])

    assert dependencies._run_install_command(APK) == 0
    assert calls == [APK, APK]
    assert sleeps == [2]


def test_a_persistent_apk_failure_returns_the_last_exit_code_after_three_attempts(
    monkeypatch,
):
    calls, sleeps = _script(monkeypatch, [1, 1, 1])

    assert dependencies._run_install_command(APK) == 1
    assert calls == [APK, APK, APK]
    assert sleeps == [2, 5]


def test_an_apk_add_that_succeeds_first_does_not_sleep_or_rerun(monkeypatch):
    calls, sleeps = _script(monkeypatch, [0])

    assert dependencies._run_install_command(APK) == 0
    assert calls == [APK]
    assert sleeps == []


@pytest.mark.parametrize(
    "argv",
    [
        ["apk", "add", "jq"],
        ["apk", "add", "--no-cache", "jq"],
        ["apk", "-q", "--no-cache", "--no-interactive", "add", "jq"],
    ],
)
def test_an_apk_add_is_retried_with_the_verb_anywhere_among_the_first_options(
    monkeypatch, argv
):
    calls, sleeps = _script(monkeypatch, [1, 1, 1])

    assert dependencies._run_install_command(argv) == 1
    assert calls == [argv, argv, argv]
    assert sleeps == [2, 5]


@pytest.mark.parametrize(
    "argv",
    [
        ["apk"],
        ["apk", "update"],
        ["apk", "del", "jq"],
        # The verb is looked for among the four arguments after ``apk``, which is
        # where the options ASH puts before it end.
        ["apk", "-q", "-v", "--no-cache", "--no-interactive", "add", "jq"],
    ],
)
def test_an_apk_command_without_the_add_verb_up_front_is_run_once(monkeypatch, argv):
    calls, sleeps = _script(monkeypatch, [1])

    assert dependencies._run_install_command(argv) == 1
    assert calls == [argv]
    assert sleeps == []


@pytest.mark.parametrize(
    "argv",
    [
        ["dnf", "install", "-y", "jq"],
        ["yum", "install", "-y", "jq"],
        ["zypper", "--non-interactive", "install", "jq"],
        ["pnpm", "add", "-g", "jq"],
    ],
)
def test_the_other_system_managers_are_still_run_once(monkeypatch, argv):
    calls, sleeps = _script(monkeypatch, [1])

    assert dependencies._run_install_command(argv) == 1
    assert calls == [argv]
    assert sleeps == []


def test_an_apk_add_declared_as_a_shell_command_is_run_once(monkeypatch):
    calls, sleeps = _script(monkeypatch, [1])

    assert dependencies._run_install_command(["apk", "add", "jq"], shell=True) == 1
    assert len(calls) == 1
    assert sleeps == []


def test_the_retry_line_names_the_command_it_retries(monkeypatch):
    lines = []
    monkeypatch.setattr(dependencies, "print", lines.append)
    _script(monkeypatch, [1, 1, 0])

    assert dependencies._run_install_command(APK) == 0
    assert lines == [
        "apk add failed with exit code 1; retrying in 2s (attempt 2 of 3)",
        "apk add failed with exit code 1; retrying in 5s (attempt 3 of 3)",
    ]


def test_the_apt_retry_line_is_unchanged(monkeypatch):
    lines = []
    monkeypatch.setattr(dependencies, "print", lines.append)
    _script(monkeypatch, [100, 0])

    assert dependencies._run_install_command(APT) == 0
    assert lines == [
        "apt-get install failed with exit code 100; retrying in 2s (attempt 2 of 3)"
    ]
