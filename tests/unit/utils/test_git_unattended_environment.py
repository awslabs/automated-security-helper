# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The settings of a git that downloads a source and has nobody to ask.

``git_unattended_environment`` is for a tool that runs the host's git on an address
the scanned repository chose: git reads no system or global configuration, runs no
credential helper or askpass program, does not prompt on a terminal, and starts ssh
with no agent, no key and no configuration file. The ``GIT_CONFIG_COUNT`` block it
writes starts at index 0, so ``with_git_safety_config`` puts the safety settings after
it, as it does for every child.
"""

from __future__ import annotations

import os

import pytest

from automated_security_helper.utils.git_command import (
    git_config_block,
    git_unattended_environment,
    with_git_safety_config,
)

pytestmark = pytest.mark.unit

SAFETY = [
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("safe.bareRepository", "explicit"),
]


def test_git_reads_no_configuration_and_does_not_prompt():
    env = git_unattended_environment()

    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_the_block_empties_the_credential_helper_and_the_askpass_program():
    block = git_config_block(git_unattended_environment())

    assert block == [("credential.helper", ""), ("core.askPass", "")]


def test_the_safety_settings_follow_the_block():
    env = with_git_safety_config(git_unattended_environment())

    assert git_config_block(env) == [
        ("credential.helper", ""),
        ("core.askPass", ""),
        *SAFETY,
    ]


def test_ssh_starts_with_no_configuration_file_agent_or_key():
    command = git_unattended_environment()["GIT_SSH_COMMAND"]

    words = command.split()
    assert words[:3] == ["ssh", "-F", os.devnull]
    for setting in (
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityFile=none",
        "IdentityAgent=none",
        "GSSAPIAuthentication=no",
        "ControlPath=none",
        "StrictHostKeyChecking=yes",
        f"UserKnownHostsFile={os.devnull}",
    ):
        assert f"-o {setting}" in command, setting


def test_each_call_returns_a_dict_of_its_own():
    first = git_unattended_environment()
    first["GIT_TERMINAL_PROMPT"] = "1"

    assert git_unattended_environment()["GIT_TERMINAL_PROMPT"] == "0"
