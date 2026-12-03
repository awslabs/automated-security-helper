# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every image stage a scan can start in has the mounted source directory as its
working directory.

``./ash`` and ``Invoke-ASH`` mount the directory to scan at ``/src`` and start the scan
inside with the container's working directory as the image set it. A scan that names a
clone, an image or a ``--cli-json-input`` document is handed no directory by either
wrapper (the CLI refuses a path beside a clone and the variable beside an image), so
what such a scan reads from the working directory, a document that names no directory
included, is the mount only if the working directory is ``/src``.

The reader below follows the stage instructions the way the builder does: a stage built
``FROM`` an earlier stage starts with that stage's working directory, and a later
``WORKDIR`` replaces it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        not (Path(__file__).resolve().parents[2] / "Dockerfile").is_file(),
        reason="repository Dockerfile not present (installed-package layout)",
    ),
]

DOCKERFILE = Path(__file__).resolve().parents[2] / "Dockerfile"
MOUNTED_SOURCE = "/src"

_FROM = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?P<base>\S+)(?:\s+AS\s+(?P<name>\S+))?\s*$",
    re.IGNORECASE,
)
_WORKDIR = re.compile(r"^\s*WORKDIR\s+(?P<path>\S+)\s*$", re.IGNORECASE)
#: Any WORKDIR instruction, read by ``_WORKDIR`` or not.
_WORKDIR_INSTRUCTION = re.compile(r"^\s*WORKDIR(?:\s|$)", re.IGNORECASE)


def _working_directory_of_each_stage(text: str) -> dict[str, str | None]:
    """The working directory each stage ends with, ``None`` for a stage that sets none
    and is built from an image that is not an earlier stage.

    A named stage is keyed by its name and an unnamed one by its position among the
    stages, ``#0`` for the first. No stage name or image reference holds a ``#``, so
    the ``WORKDIR`` of an unnamed stage never lands on a named stage, and a later
    ``FROM`` of the same image starts from that image, not from the unnamed stage. A
    ``WORKDIR`` line that ``_WORKDIR`` cannot read, such as a quoted path with a space
    in it, is refused: skipped, it left the stage with the directory it started with.
    """
    stages: dict[str, str | None] = {}
    current: str | None = None
    position = 0
    for line in text.splitlines():
        started = _FROM.match(line)
        if started:
            current = started["name"] or f"#{position}"
            position += 1
            stages[current] = stages.get(started["base"])
            continue
        if not _WORKDIR_INSTRUCTION.match(line):
            continue
        directory = _WORKDIR.match(line)
        if directory is None:
            raise ValueError(f"cannot read this WORKDIR: {line!r}")
        if current is not None:
            stages[current] = directory["path"]
    return stages


def test_the_reader_follows_a_stage_built_from_another_stage():
    text = (
        "FROM ${BASE_IMAGE} AS build\n"
        "WORKDIR /build\n"
        "FROM ${BASE_IMAGE} AS core\n"
        "WORKDIR /deps\n"
        "RUN true\n"
        "WORKDIR /src\n"
        "FROM core AS inherits\n"
        "FROM core AS replaces\n"
        "WORKDIR /elsewhere\n"
        "FROM ${BASE_IMAGE} AS sets-none\n"
    )

    assert _working_directory_of_each_stage(text) == {
        "build": "/build",
        "core": "/src",
        "inherits": "/src",
        "replaces": "/elsewhere",
        "sets-none": None,
    }


def test_the_reader_keeps_an_unnamed_stage_apart_from_the_stage_it_is_built_from():
    text = (
        "FROM ${BASE_IMAGE} AS core\n"
        "WORKDIR /deps\n"
        "FROM core\n"
        "WORKDIR /src\n"
        "FROM core AS after\n"
    )

    assert _working_directory_of_each_stage(text) == {
        "core": "/deps",
        "#1": "/src",
        "after": "/deps",
    }


def test_a_stage_built_from_an_image_does_not_start_from_an_unnamed_stage_of_it():
    text = "FROM python:3.12\nWORKDIR /src\nFROM python:3.12 AS named\n"

    assert _working_directory_of_each_stage(text) == {"#0": "/src", "named": None}


@pytest.mark.parametrize(
    "line",
    [
        pytest.param('WORKDIR "/a b"', id="a-quoted-path-with-a-space"),
        pytest.param("WORKDIR /a b", id="two-words"),
        pytest.param("WORKDIR", id="no-path"),
    ],
)
def test_the_reader_refuses_a_workdir_it_cannot_read(line):
    text = "FROM ${BASE_IMAGE} AS core\nWORKDIR /src\nFROM core AS next\n" + line

    with pytest.raises(ValueError, match="WORKDIR"):
        _working_directory_of_each_stage(text)


@pytest.mark.parametrize("stage", ["core", "ci", "non-root"])
def test_the_stage_starts_in_the_mounted_source_directory(stage):
    stages = _working_directory_of_each_stage(DOCKERFILE.read_text(encoding="utf-8"))

    assert stage in stages, sorted(stages)
    assert stages[stage] == MOUNTED_SOURCE, stages
