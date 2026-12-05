# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``combined_support_notices`` reads a record that is a mapping as far as this version can.

Why this exists
---------------
The function takes a notice as a model or as a mapping, "as one read from a results
file can be". A model was validated when it was built. A mapping was validated here with
no context, so a fact this version does not declare refused the whole combine, where the
read of a results file drops that fact, keeps the notice and says so; and a key it does
not define was dropped with no word, where the same read counts it. Both package callers
pass models today, so nothing reached the gap, but a caller that handed over what it
read would have lost every notice of every run to one fact.

A mapping is now validated under ``warning_of_dropped_keys``, named by the run it came
from: the facts and the keys this version does not know are dropped, and one warning for
that run says how many. What a notice holds that this version cannot accept (a word it
does not know, a key it needs left out) still refuses it: dropping a whole notice is the
reading of a results file, which has a file to name, and this function has none.

The controls are models, which are taken as they are with nothing said, and a mapping
this version cannot read, which is refused as it was.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from automated_security_helper.models.asharp_model import combined_support_notices
from tests.unit.models._support_notice_helpers import cpu_notice, sandbox_notice

pytestmark = pytest.mark.unit

#: A fact a later ASH could add to the register, which this version does not declare.
UNKNOWN_FACT = "kernel_lockdown"
UNKNOWN_TOKEN = "integrity-mode"


def _said(capture) -> list[str]:
    """What ASH said of a read that dropped something, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]


def _record(**changes: Any) -> dict[str, Any]:
    """The processor notice as a results file holds it, with ``changes`` applied."""
    return {**cpu_notice().model_dump(mode="json"), **changes}


def test_a_record_with_a_fact_this_version_lacks_is_read_without_it_and_said(capture):
    record = _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN})

    united = combined_support_notices([[record]], labels=["shard 1"])

    assert united == [cpu_notice()]
    said = _said(capture)
    assert len(said) == 1, said
    assert "Dropped 1 fact of a support notice that this version" in said[0], said[0]
    assert "from 'shard 1'" in said[0], said[0]
    assert UNKNOWN_FACT not in said[0], said[0]


def test_a_record_with_a_key_this_version_does_not_define_is_read_and_said(capture):
    record = _record(severity_hint="high")

    united = combined_support_notices([[record]], labels=["shard 1"])

    assert united == [cpu_notice()]
    said = _said(capture)
    assert len(said) == 1, said
    assert "Dropped 1 key" in said[0], said[0]
    assert "from 'shard 1'" in said[0], said[0]
    assert "severity_hint" not in said[0], said[0]


def test_the_run_a_dropped_fact_came_from_is_named_by_its_place_when_not_labeled(
    capture,
):
    record = _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN})

    combined_support_notices([[sandbox_notice()], [record]])

    said = _said(capture)
    assert len(said) == 1, said
    assert "from 'run 2'" in said[0], said[0]


def test_a_record_this_version_cannot_accept_is_still_refused():
    record = _record(raised="after-the-scan")

    with pytest.raises(ValidationError):
        combined_support_notices([[record]])


def test_control_models_are_combined_as_they_were_and_say_nothing(capture):
    united = combined_support_notices(
        [[cpu_notice()], [sandbox_notice()]], labels=["shard 1", "shard 2"]
    )

    assert united == [cpu_notice(), sandbox_notice()]
    assert _said(capture) == []
