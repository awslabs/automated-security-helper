# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fixtures of the scanner-output data-loss suites."""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Callable

import pytest


@pytest.fixture
def work(tmp_path: Path) -> Callable[[], Path]:
    """Makes a fresh, empty directory under the test's scratch directory each time
    it is called, so a test that reads many documents (a property run) never reuses
    one."""
    counter = itertools.count()

    def make() -> Path:
        path = tmp_path / f"unit-{next(counter)}"
        path.mkdir()
        return path

    return make
