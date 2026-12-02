# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The values and helpers the two build-engine test files share.

``test_build_engine_seam.py`` and ``test_buildah_engine.py`` write out the commands a
build starts and compare them with what a recorder saw, so both need the same place for
the stand-in container tools, the same pinned build date and base-image values, and the
same way to write a command and to show the places it names. The ``packaged`` and
``lookups`` fixtures are in ``conftest.py``.

Each file keeps its own ``commands`` recorder: the buildah file's answers
``image exists`` with an exit status the test sets, and the other's exits 0 for every
command.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

#: Where the stand-in container tools sit. Nothing is installed there.
PROGRAMS = "/nonexistent/ash-test"

#: What ``BUILD_DATE_EPOCH`` reads in every command.
BUILD_DATE_EPOCH = 1700000000

#: The ``<layout dir>@<digest>`` value of ASH_BASE_OCI_LAYOUT, and its digest.
LAYOUT_DIGEST = "sha256:" + "b" * 64
LAYOUT = f"/layout@{LAYOUT_DIGEST}"

#: An ASH_BASE_IMAGE_OVERRIDE value: a digest-pinned image reference.
BASE_OVERRIDE = "registry.example/ash-base@sha256:" + "a" * 64

#: The Actions variables that turn the layer cache on for docker with buildx.
ACTIONS_CACHE = {
    "ACTIONS_RUNTIME_TOKEN": "token",
    "ACTIONS_RESULTS_URL": "https://results.example/",
}

#: Environment that would change the commands under test if the suite itself runs in
#: a job that exported it.
SCRUBBED_ENV = (
    "CI",
    "IsCI",
    "ISCI",
    "CODEBUILD_BUILD_ID",
    "ASH_CONFIG",
    "ASH_IMAGE_NAME",
    "OCI_RUNNER",
    "OCI_RUNNER_WRAPPER",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_CACHE_URL",
    "ACTIONS_RESULTS_URL",
    "ASH_DISABLE_GHA_BUILD_CACHE",
    "ASH_GHA_BUILD_CACHE_EXPORT",
    "ASH_BASE_OCI_LAYOUT",
    "ASH_BASE_IMAGE_OVERRIDE",
)


def argv(line: str) -> List[str]:
    """A command written the way a shell would write it: one word per space.

    ``@name`` stands for the stand-in tool of that name.
    """
    return [
        f"{PROGRAMS}/{word[1:]}" if word.startswith("@") else word
        for word in line.split()
    ]


def shown(cmd: List[str], **places: Path) -> List[str]:
    """``cmd`` with each place's path as ``<name>``, and a moving date as ``<now>``."""
    displayed = []
    for word in cmd:
        text = re.sub(r"^(ASH_CLONE_DATE_EPOCH=)\d+$", r"\1<now>", word)
        if os.path.isabs(word):
            resolved = Path(word).resolve()
            for name, root in places.items():
                root = root.resolve()
                if resolved == root or root in resolved.parents:
                    inside = resolved.relative_to(root).as_posix()
                    text = f"<{name}>" if inside == "." else f"<{name}>/{inside}"
                    break
        displayed.append(text)
    return displayed
