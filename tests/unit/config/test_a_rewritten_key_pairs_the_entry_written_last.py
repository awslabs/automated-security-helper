# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A reference that resolves onto a written key pairs the entry written last.

``environment_references`` pairs the written and the resolved readings of a
file by key and keeps, for a name two entries come to (a plain key and a
reference that resolves to it), the entry written last, as the loader does. The
document read here writes ``${ASH_VAR_K}: z`` (ASH_VAR_K=project_name) and then
``project_name: ${ASH_VAR_V}``: the plain entry is written last, so it is the
one paired, and the reference in its value is recorded with its value. The loader
says so in a warning when the plain entry is written first instead.

The pairing cases are pins. None of them writes a key twice as the same text, so
they hold without the refusal described next. The defect they were first written
for did: ``a: p`` / ``${ASH_K}: z`` / ``a: ${ASH_V}`` was read as if
``${ASH_K}: z`` were the last entry, because a dict holds a repeated key at its
first writing with its last value. So ``z`` was paired with the resolved ``v``,
and the real ``${ASH_V}`` read went unrecorded, which left its value out of the
record and out of what the record redacts. The loader now refuses a key written
twice as the same text, so that document never reaches the pairing. The one case
here that writes such a key, ``project_name`` at lines 1 and 3, is
``test_a_key_written_twice_as_written_is_refused``, which pins that refusal.
"""

from __future__ import annotations

import io

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
from automated_security_helper.config.ash_config import load_yaml_config
from automated_security_helper.config.environment_record import (
    environment_references,
)
from automated_security_helper.core.exceptions import ASHConfigSourceError
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

pytestmark = pytest.mark.unit

TEXT = "project_name: p\n${ASH_VAR_K}: z\nproject_name: ${ASH_VAR_V}\n"
# The same document with the literal repeat taken out: the reference alone
# resolves onto the written key.
PAIRED_TEXT = "${ASH_VAR_K}: z\nproject_name: ${ASH_VAR_V}\n"


@pytest.fixture(autouse=True)
def _warned_afresh():
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()


def _readings(text: str):
    written = load_yaml_config(io.StringIO(text), env="written")
    resolved = load_yaml_config(io.StringIO(text))
    return written, resolved


@pytest.mark.parametrize("env", ["written", "resolve"])
def test_a_key_written_twice_as_written_is_refused(
    monkeypatch: pytest.MonkeyPatch, env: str
) -> None:
    monkeypatch.setenv("ASH_VAR_K", "project_name")
    monkeypatch.setenv("ASH_VAR_V", "v")

    with pytest.raises(ASHConfigSourceError) as refused:
        load_yaml_config(io.StringIO(TEXT), env=env)

    assert str(refused.value) == (
        "key 'project_name' appears more than once at the top level (lines 1 and 3)"
    )


def test_the_last_written_entry_is_the_one_paired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ASH_VAR_K", "project_name")
    monkeypatch.setenv("ASH_VAR_V", "v")

    written, resolved = _readings(PAIRED_TEXT)
    reads = environment_references(written, resolved)

    assert resolved == {"project_name": "v"}
    assert list(written) == ["${ASH_VAR_K}", "project_name"]
    values = [(r.path, r.written, r.value) for r in reads if not r.key]
    assert values == [(("project_name",), "${ASH_VAR_V}", "v")]
    keys = [(r.written, r.value) for r in reads if r.key]
    assert keys == [("${ASH_VAR_K}", "project_name")]


def test_a_reference_written_before_the_plain_key_is_not_paired(
    monkeypatch: pytest.MonkeyPatch, capture
) -> None:
    """The other order: the plain entry written last is the one the loader
    kept, so the reference in the earlier value is not a read of this file's
    configuration and is not recorded as one. The loader says that two keys
    were read as one."""
    monkeypatch.setenv("ASH_VAR_K", "project_name")
    monkeypatch.setenv("ASH_VAR_V", "v")
    text = "project_name: ${ASH_VAR_V}\n${ASH_VAR_K}: z\n"

    written, resolved = _readings(text)
    reads = environment_references(written, resolved)

    assert resolved == {"project_name": "z"}
    assert [r.written for r in reads if not r.key] == []
    assert [r.written for r in reads if r.key] == ["${ASH_VAR_K}"]
    assert_ash_warning_naming(capture, "${ASH_VAR_K}", "line 2", "line 1")


def test_a_single_writing_keeps_its_place(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: with no repeated key the written mapping is in file order."""
    monkeypatch.setenv("ASH_VAR_V", "v")

    written, resolved = _readings("a: 1\nb: ${ASH_VAR_V}\nc: 3\n")

    assert list(written) == ["a", "b", "c"]
    assert [(r.path, r.value) for r in environment_references(written, resolved)] == [
        (("b",), "v")
    ]
