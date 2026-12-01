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


def _working_directory_of_each_stage(text: str) -> dict[str, str | None]:
    """The working directory each named stage ends with, ``None`` for a stage that
    sets none and is built from an image that is not an earlier stage."""
    stages: dict[str, str | None] = {}
    current: str | None = None
    for line in text.splitlines():
        started = _FROM.match(line)
        if started:
            current = started["name"] or started["base"]
            stages[current] = stages.get(started["base"])
            continue
        directory = _WORKDIR.match(line)
        if directory and current is not None:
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


@pytest.mark.parametrize("stage", ["core", "ci", "non-root"])
def test_the_stage_starts_in_the_mounted_source_directory(stage):
    stages = _working_directory_of_each_stage(DOCKERFILE.read_text(encoding="utf-8"))

    assert stage in stages, sorted(stages)
    assert stages[stage] == MOUNTED_SOURCE, stages
