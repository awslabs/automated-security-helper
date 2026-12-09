# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A host a test plants for the platform question.

The platform hook answers for the operating system the host reader reports,
``host_facts.read_host_facts``, which production code looks up on the module each time
it asks. A test plants a host by replacing that attribute, so the answer never depends on
the machine the suite runs on.

``plant_host`` replaces ``platform.system`` as well, for a test that holds code reading
either one to the same host. ``plant_reader`` leaves the ``platform`` module alone, for a
test that must not move what the rest of ASH reads. ``hosted_on`` is ``plant_host`` for a
body with no ``monkeypatch`` to hand.
"""

from __future__ import annotations

import contextlib
import platform
from collections.abc import Iterator
from unittest import mock

import pytest

from automated_security_helper.utils import host_facts

#: What ``platform.system()`` answers on each system the support register tells apart.
SYSTEM_NAME = {"linux": "Linux", "darwin": "Darwin", "windows": "Windows"}


def reading_of(os_token: str) -> host_facts.HostReading:
    """A reading of a supported host of ``os_token``, every other fact as such a host has it."""
    on_linux = os_token == "linux"
    return host_facts.HostReading(
        os=os_token,
        host_os=os_token,
        os_release="unknown",
        arch="amd64",
        translation="native",
        cpu_level="full",
        polars_runtime="runtime-32",
        libc="glibc" if on_linux else "n/a",
        python_in_range="yes",
        python_build="standard",
        install_channel="uv-tool",
        wsl="no" if on_linux else "n/a",
        express_available="yes",
    )


def plant_reader(monkeypatch: pytest.MonkeyPatch, os_token: str) -> None:
    """Make the host reader answer with a reading of ``os_token`` for the test."""
    reading = reading_of(os_token)
    monkeypatch.setattr(host_facts, "read_host_facts", lambda *a, **k: reading)


def plant_host(monkeypatch: pytest.MonkeyPatch, os_token: str) -> None:
    """:func:`plant_reader`, with ``platform.system`` saying the same system."""
    plant_reader(monkeypatch, os_token)
    monkeypatch.setattr(platform, "system", lambda: SYSTEM_NAME[os_token])


@contextlib.contextmanager
def hosted_on(os_token: str) -> Iterator[None]:
    """:func:`plant_host` for the length of a ``with`` block."""
    reading = reading_of(os_token)
    with (
        mock.patch.object(host_facts, "read_host_facts", lambda *a, **k: reading),
        mock.patch.object(platform, "system", lambda: SYSTEM_NAME[os_token]),
    ):
        yield
