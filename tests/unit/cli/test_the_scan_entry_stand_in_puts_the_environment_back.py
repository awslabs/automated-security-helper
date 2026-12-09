# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scan stand-in of test_legacy_spellings_warn_once.py puts the environment back.

A scan the tests of that module run writes to the process environment before it reaches
the stand-in for its entry point: ``--allow-in-tree-tools`` sets a variable, and so can
any option the tests are generated from. ``monkeypatch`` undoes only what it set
itself, so a variable written straight into ``os.environ`` stayed in the process for
every later test of the worker unless the fixture put the environment back.

The pin runs two tests in a child pytest under this suite's root conftest. The first
uses the fixture and writes a variable into ``os.environ``, as such an option does; the
second asserts the variable is gone, which it is only if the fixture restored the
environment.

This module starts a child pytest, so it is an integration test.
"""

import pytest

from tests.utils.helpers import run_a_child_pytest_under_this_suite

pytestmark = pytest.mark.integration

#: A module of the child run: the fixture under test, a test that writes a variable
#: after using it, and the test that comes next. They run in the order written.
_CHILD_MODULE = """\
import os

import pytest

from tests.unit.cli.test_legacy_spellings_warn_once import (  # noqa: F401
    scan_stops_at_its_entry,
)

# The suite's collection hook refuses a test that carries no tier marker.
pytestmark = pytest.mark.unit

_NAME = "ASH_TEST_SCAN_ENTRY_PROBE"


def test_a_writes_the_variable_after_using_the_fixture(scan_stops_at_its_entry):
    os.environ[_NAME] = "written"


def test_b_finds_the_variable_gone():
    assert _NAME not in os.environ
"""


def test_the_stand_in_leaves_no_variable_for_the_next_test(tmp_path):
    completed = run_a_child_pytest_under_this_suite(
        _CHILD_MODULE,
        tmp_path,
        prefix="scan-entry-",
        # Definition order is the measurement: the second test reads what the first
        # left.
        options=("-p", "no:randomly", "-q"),
        timeout=600,
    )

    output = completed.stdout + completed.stderr
    assert completed.returncode == 0, output[-3000:]
    assert "2 passed" in output, output[-3000:]
