# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The published ``denied_paths`` description names every plugin section ASH
always denies.

The description lists the sections of the plugins that send data off the host,
which ``ALWAYS_DENIED_PATHS`` adds to every ``denied_paths`` list whatever a
profile writes. It named the s3, aws-security-hub, cloudwatch-logs and
bedrock-summary-reporter reporters and six scanners, and left out trivy and
zizmor, which the constant denies too, so an operator reading the schema was
told a client could still configure them. Red at the base: trivy and zizmor
were missing from the description.

The comment above the constant and the description also name the top-level
sections the constant denies. ``default_scanners``, the operator's own default
scanner selection, is one of them (``/default_scanners`` and
``/default_scanners/**``), and neither text named it. Red at the base:
``default_scanners`` was missing from both.
"""

from __future__ import annotations

import inspect
import re

import pytest

from automated_security_helper.config import ash_config
from automated_security_helper.config.ash_config import (
    ALWAYS_DENIED_PATHS,
    RuntimeOverridesConfig,
)

pytestmark = pytest.mark.unit

_WHOLE_SECTION = re.compile(r"^/(scanners|reporters)/([^/*]+)/\*\*$")


def _always_denied_sections() -> list:
    found = []
    for entry in ALWAYS_DENIED_PATHS:
        matched = _WHOLE_SECTION.match(entry)
        if matched:
            found.append(matched.group(2))
    return found


def test_the_premise_the_constant_denies_whole_plugin_sections():
    sections = _always_denied_sections()

    assert "trivy" in sections and "zizmor" in sections, sections
    assert "s3" in sections, sections


def test_the_description_names_every_always_denied_plugin_section():
    description = RuntimeOverridesConfig.model_fields["denied_paths"].description
    named = set(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", description))

    missing = [name for name in _always_denied_sections() if name not in named]

    assert missing == [], missing


def test_the_premise_the_constant_denies_default_scanners():
    assert "/default_scanners" in ALWAYS_DENIED_PATHS
    assert "/default_scanners/**" in ALWAYS_DENIED_PATHS


def _names(text: str, name: str) -> bool:
    """Whether ``text`` holds ``name`` as written, its underscores and hyphens kept.

    The tokenizer above splits ``default_scanners`` into ``default`` and
    ``scanners``, two words any description holds, so it cannot say whether the
    section is named.
    """
    return re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text) is not None


def _comment_above(statement: str) -> str:
    """The ``#:`` lines directly above the module-level ``statement``, as one text."""
    source = inspect.getsource(ash_config).splitlines()
    (at,) = [n for n, line in enumerate(source) if line == statement]
    found = []
    for line in reversed(source[:at]):
        if not line.startswith("#:"):
            break
        found.append(line[2:].strip())
    text = " ".join(reversed(found))
    return " ".join(text.split())


def test_the_comment_above_the_constant_names_default_scanners():
    comment = _comment_above("ALWAYS_DENIED_PATHS = (")

    assert _names(comment, "default_scanners"), comment


def test_the_comment_above_the_constant_names_the_sections_it_already_names():
    comment = _comment_above("ALWAYS_DENIED_PATHS = (")

    assert _names(comment, "sandbox"), comment
    assert _names(comment, "detect-secrets"), comment


def test_the_description_names_default_scanners_as_written():
    description = RuntimeOverridesConfig.model_fields["denied_paths"].description

    assert _names(description, "default_scanners"), description


def test_the_description_names_the_sections_it_already_names():
    description = RuntimeOverridesConfig.model_fields["denied_paths"].description

    assert _names(description, "ash_plugin_modules"), description
    assert _names(description, "sandbox"), description
