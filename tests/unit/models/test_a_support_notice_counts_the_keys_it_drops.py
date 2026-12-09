# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support notice read from a results file counts the keys it drops, as other records do.

Why this exists
---------------
A refused-input record and a failed-input record keep only their own keys, and the one
warning that ``warning_of_dropped_keys`` logs after a read of a results file says how
many keys they dropped. A support notice and an upgrade path keep only their own keys
too: a key a later ASH adds is dropped, so a file that ASH wrote still loads. But they
dropped theirs with no count, so the warning that says what a read left out said nothing
of them, and ``ash merge`` wrote the merged file without the key and mentioned it
nowhere.

The count names no key and no value, which come from the file: the command an older ASH
recorded for an upgrade path stays as private as it was. A notice that is dropped whole
takes its keys with it, as it takes the facts it dropped, so the count is of what a
read left out of the notices it kept.

The tests are a file whose notice and upgrade path hold a key each, read as a parsed
file and as text; a notice that is dropped whole beside two that are kept; the count
that names nothing; and the controls, a file with no such key and a notice built in
code, which say nothing.
"""

from __future__ import annotations

import pytest

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    SupportNotice,
    warning_of_dropped_keys,
)
from tests.unit.models._support_notice_helpers import (
    cpu_notice,
    results_file_with_notices,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

UNKNOWN_MOMENT = "after-the-scan"
A_COMMAND = "python -m uv pip install --python /home/alice/.venv/bin/python polars"


def _record_with_two_unknown_keys() -> dict:
    """The processor notice as a later ASH could write it: a key on the notice and a key
    on its first upgrade path that this version does not define."""
    record = cpu_notice().model_dump(mode="json")
    record["severity_hint"] = "high"
    record["paths"][0]["rank"] = 3
    return record


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped something, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]


def test_the_keys_a_notice_and_an_upgrade_path_do_not_define_are_dropped_and_counted(
    tmp_path, capture
):
    path = results_file_with_notices(
        tmp_path,
        _record_with_two_unknown_keys(),
        sandbox_notice().model_dump(mode="json"),
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [cpu_notice(), sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 2 keys" in dropped[0], dropped[0]
    assert "support notice" in dropped[0], dropped[0]
    assert str(path) in dropped[0], dropped[0]


def test_a_json_read_counts_the_keys_too(tmp_path, capture):
    """``ash merge`` and ``ash report`` hand the text to ``model_validate_json``."""
    path = results_file_with_notices(tmp_path, _record_with_two_unknown_keys())

    with warning_of_dropped_keys(path) as context:
        loaded = AshAggregatedResults.model_validate_json(
            path.read_text(encoding="utf-8"), context=context
        )

    assert loaded.metadata.support_notices == [cpu_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 2 keys" in dropped[0], dropped[0]


def test_the_keys_of_a_notice_dropped_whole_are_not_counted_with_the_others(
    tmp_path, capture
):
    unreadable = {
        **_record_with_two_unknown_keys(),
        "raised": UNKNOWN_MOMENT,
    }
    kept = sandbox_notice().model_dump(mode="json")
    kept["severity_hint"] = "high"
    path = results_file_with_notices(tmp_path, unreadable, kept)

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    # One key, the kept notice's: the two the unreadable notice held went with it.
    assert "Dropped 1 key " in dropped[0], dropped[0]
    assert "1 support notice that this version" in dropped[0], dropped[0]


def test_the_count_names_neither_the_key_nor_what_it_held(tmp_path, capture):
    record = cpu_notice().model_dump(mode="json")
    record["command"] = A_COMMAND
    record["paths"][0]["command"] = A_COMMAND
    path = results_file_with_notices(tmp_path, record)

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [cpu_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 2 keys" in dropped[0], dropped[0]
    assert "command" not in dropped[0], dropped[0]
    assert "alice" not in dropped[0], dropped[0]


def test_control_notices_that_hold_only_their_own_keys_say_nothing(tmp_path, capture):
    path = results_file_with_notices(
        tmp_path,
        cpu_notice().model_dump(mode="json"),
        sandbox_notice().model_dump(mode="json"),
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [cpu_notice(), sandbox_notice()]
    assert _dropped(capture) == []


def test_control_a_notice_read_with_no_context_says_nothing(capture):
    notice = SupportNotice.model_validate(_record_with_two_unknown_keys())

    assert notice == cpu_notice()
    assert _dropped(capture) == []
