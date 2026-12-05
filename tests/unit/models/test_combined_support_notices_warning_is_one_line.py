# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The warning for a notice the runs did not read alike is one line, whatever an id holds.

Why this exists
---------------
``combined_support_notices`` names the notice id and the ids of the upgrade paths it
leaves out in a warning. In ``ash merge`` those ids come from the shards' results
files, and nothing in the model stops a newline in one: ``str_strip_whitespace`` only
trims the ends. Printed as they were, a newline in an id would start a log line the
file chose, and a CI runner reads a log line that begins with ``::`` as a workflow
command. Every other warning that quotes a value from a results file shows it as one
line; this one now does too.
"""

import pytest

from automated_security_helper.models.asharp_model import combined_support_notices
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    cpu_notice,
    cpu_notice_of_two_hosts,
    said_about,
    upgrade_path,
)

pytestmark = pytest.mark.unit

FORGED_ID = "host.cpu.forged\n::error::planted"


def test_a_notice_id_with_a_newline_cannot_start_a_log_line(capture):
    near = cpu_notice(id=FORGED_ID, found="avx2 is missing.")
    far = cpu_notice(id=FORGED_ID, found="avx is missing.")

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    said = said_about(capture, "host.cpu.forged")
    assert len(said) == 1, said
    assert said[0].splitlines() == [said[0]], said[0]
    assert "\\x0a::error::planted" in said[0], said[0]
    assert not any(line.startswith("::") for line in said[0].splitlines())


def test_an_upgrade_path_id_with_a_newline_cannot_start_a_log_line(capture):
    hostile = "ci-runner\n::add-mask::planted"
    near = cpu_notice(paths=[upgrade_path(hostile, "ci-runner", "Run it in CI.")])
    far = cpu_notice(paths=[])

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    said = said_about(capture, CPU_ID)
    assert len(said) == 1, said
    assert said[0].splitlines() == [said[0]], said[0]
    assert "\\x0a::add-mask::planted" in said[0], said[0]
    assert not any(line.startswith("::") for line in said[0].splitlines())


def test_the_warning_for_ordinary_ids_is_the_same_sentence(capture):
    """The control: nothing a one-line rendering changes is in an ordinary id."""
    near, far = cpu_notice_of_two_hosts()

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    expected = (
        f"Support notice '{CPU_ID}' was recorded by shard 1 and shard 2, and they did "
        "not read it alike. The combined record leaves out found and "
        "facts.cpu_level, so it holds only what every one of them recorded."
    )
    assert said_about(capture, CPU_ID) == [expected]
