# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``--tf-exclude-downloaded-modules`` is on trivy-repo's arguments exactly once.

trivy marks every result whose module source is not local as ignored when the flag is
given, and its report keeps failures only. The flag goes right after the command and
its subcommand, where trivy takes flags and where the second, JSON run copies them
from; a spelling the arguments already carry, with a value or without, is replaced.
"""

from __future__ import annotations

import pytest

from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    _excluding_downloaded_modules,
)

pytestmark = pytest.mark.unit

FLAG = "--tf-exclude-downloaded-modules"


def test_the_flag_follows_the_command_and_its_subcommand():
    args = ["trivy", "repository", "--format", "sarif", "/src"]

    assert _excluding_downloaded_modules(args) == [
        "trivy",
        "repository",
        FLAG,
        "--format",
        "sarif",
        "/src",
    ]


@pytest.mark.parametrize(
    "carried",
    [[FLAG], [f"{FLAG}=true"], [f"{FLAG}=false"], [FLAG, f"{FLAG}=true"]],
    ids=["bare", "true", "false", "twice"],
)
def test_a_spelling_the_arguments_carry_is_replaced_not_repeated(carried):
    args = ["trivy", "repository", *carried, "/src"]

    assert _excluding_downloaded_modules(args) == ["trivy", "repository", FLAG, "/src"]


def test_the_other_arguments_keep_their_order_and_the_input_is_left_alone():
    args = ["trivy", "repository", "--a", "--b=2", "/src"]
    before = list(args)

    result = _excluding_downloaded_modules(args)

    assert [arg for arg in result if arg != FLAG] == before
    assert args == before
