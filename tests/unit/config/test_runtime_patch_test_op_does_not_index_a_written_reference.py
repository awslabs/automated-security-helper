# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A test op's path never goes into the characters of a reference it compares.

A ``test`` op compares the configuration as its files wrote it
(``_as_written``): where a file read a value from the environment, the document
holds the reference the file wrote, a string. jsonpointer indexes a string like a
list, so a path that goes on past such a reference compares one character of its
text (``.../tags/0/0`` with ``$``), which tells the reference's text, one character
at a time, from any other. ``INTO_TEXT_REFUSAL`` refused a path that goes into a
string the dump holds, and that missed the places where the dump holds something
else (a set, which jsonpointer does not index) and the document the op compares
holds the reference as a list entry. The check now reads the document the op
compares as well.

The set cells use a profile that reads a set's one member from the environment.
The list cells are the control: the dump holds the names as strings, so the refusal
already held.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from automated_security_helper.config.ash_config import (
    AshConfig,
    RuntimeOverridesConfig,
)
from automated_security_helper.config.runtime_patch import (
    INTO_TEXT_REFUSAL,
    RuntimePatchDeniedError,
    apply_runtime_patch,
)

pytestmark = pytest.mark.unit

SET_VARIABLE = "${ASH_PROBE_SET_MEMBER}"
SET_PROFILE = (
    "scanners:\n"
    "  customx:\n"
    "    enabled: true\n"
    "    options:\n"
    "      items:\n"
    "        - tags: !!set\n"
    "            ? ${ASH_PROBE_SET_MEMBER}\n"
    "          kept: y\n"
    "        - kept: z\n"
)
TAGS = "/scanners/customx/options/items/0/tags"
ALLOW_SCANNERS = RuntimeOverridesConfig(
    enabled=True, allowed_paths=["/scanners/**"], denied_paths=[]
)
FORMATS_PROFILE = "output_formats: ${ASH_PROBE_FMT}\n"
ALLOW_FORMATS = RuntimeOverridesConfig(
    enabled=True,
    allowed_paths=["/output_formats", "/output_formats/**"],
    denied_paths=[],
)


def _load(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> AshConfig:
    from automated_security_helper.config.resolve_config import load_config_file_for_run

    monkeypatch.setenv("ASH_PROBE_SET_MEMBER", "ash-canary-set-3b7a-0123456789")
    monkeypatch.setenv("ASH_PROBE_FMT", "sarif,html")
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    path = tmp_path / ".ash.yaml"
    path.write_text(text, encoding="utf-8")
    _, config = load_config_file_for_run(path)
    return config


@pytest.fixture
def set_base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AshConfig:
    return _load(tmp_path, monkeypatch, SET_PROFILE)


@pytest.fixture
def formats_base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AshConfig:
    return _load(tmp_path, monkeypatch, FORMATS_PROFILE)


def _rule(
    config: AshConfig, allowlist: RuntimeOverridesConfig, op: Dict[str, Any]
) -> Optional[str]:
    try:
        apply_runtime_patch(config, [op], allowlist=allowlist)
    except RuntimePatchDeniedError as refused:
        return refused.rule
    return None


def _test_op(path: str, value: Any) -> Dict[str, Any]:
    return {"op": "test", "path": path, "value": value}


def test_the_member_of_a_set_is_the_reference_to_a_test_op(set_base: AshConfig) -> None:
    """The control for the cells below: the document a test op reads holds the
    reference where the dump holds the set, so a test for it binds, and a test for
    the value does not."""
    assert _rule(set_base, ALLOW_SCANNERS, _test_op(f"{TAGS}/0", SET_VARIABLE)) is None
    guessed = _rule(
        set_base,
        ALLOW_SCANNERS,
        _test_op(f"{TAGS}/0", "ash-canary-set-3b7a-0123456789"),
    )
    assert guessed is not None, "the value read from the environment bound the patch"


@pytest.mark.parametrize(
    "character, right",
    [
        pytest.param(0, "$", id="first"),
        pytest.param(1, "{", id="second"),
        pytest.param(2, "A", id="third"),
    ],
)
def test_a_test_op_into_the_reference_a_set_member_was_written_as_answers_the_same_for_any_character(
    set_base: AshConfig, character: int, right: str
) -> None:
    """The character of the reference's text at ``character`` (the right guess)
    and another (the wrong one) are refused alike, as a path into a string."""
    path = f"{TAGS}/0/{character}"

    right_rule = _rule(set_base, ALLOW_SCANNERS, _test_op(path, right))
    wrong_rule = _rule(set_base, ALLOW_SCANNERS, _test_op(path, "#"))

    # Booleans, so a failure does not print the rule.
    refused = right_rule == INTO_TEXT_REFUSAL
    same = right_rule == wrong_rule
    assert refused, "the path into the reference's text was not refused as one"
    assert same, "the refusal tells the reference's character from another"


@pytest.mark.parametrize(
    "path, characters",
    [
        pytest.param("/output_formats/0/0", ("s", "$"), id="first-entry"),
        pytest.param("/output_formats/1/0", ("h", "$"), id="second-entry"),
        pytest.param("/output_formats/0/1", ("a", "{"), id="second-character"),
    ],
)
def test_a_test_op_into_an_entry_of_a_list_made_of_one_reference_is_refused_alike(
    formats_base: AshConfig, path: str, characters: tuple
) -> None:
    """The control: the dump holds the names as strings, so the path goes into
    text there, and a character of a name (``characters[0]``), one of the
    reference (``characters[1]``) and another are refused alike."""
    rules = [
        _rule(formats_base, ALLOW_FORMATS, _test_op(path, character))
        for character in (*characters, "#")
    ]

    # Booleans, so a failure does not print the rules.
    refused = rules[0] == INTO_TEXT_REFUSAL
    same = len(set(rules)) == 1
    assert refused, "the path into the entry's text was not refused as one"
    assert same, "the refusal tells one character from another"
