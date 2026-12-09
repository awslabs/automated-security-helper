# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash merge`` reads a shard whose results hold a support notice it cannot read.

Why this exists
---------------
The shards of one scan can run on different ASH versions (a fan-out of CI jobs that
pulled different images), and a notice a later version wrote can name a fact, a moment
or a path kind this one does not know. ``load_shard_results`` turned the refusal of such
a notice into ``ShardCoverageError`` for the whole shard, so the merge lost every
finding of that shard, which is the mixed-version fan-out the merge says it must
survive. The merge reads a shard with the context of ``warning_of_dropped_keys``, and
that read now drops the notice it cannot read and counts it in that warning, as it does
the keys a record does not define.

The same read drops a notice whose id holds a control character, so the warning the
merge writes when shards read a notice differently never carries an id that forges a
line of the log.

The controls are the same merge with notices every shard can read.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List

import pytest

from automated_security_helper.cli.merge import (
    load_shard_results,
    merge_shard_results,
)
from tests.unit.cli.merge_shard_support import build_shards, write_shards
from tests.unit.models._support_notice_helpers import (
    SANDBOX_ID,
    cpu_notice,
    cpu_notice_of_two_hosts,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

UNKNOWN_MOMENT = "after-the-scan"
FORGED = "host.cpu.row\n::error title=ASH::forged-line"


def _shard_files(tmp_path, notices_by_shard: List[List[Any]]) -> List[str]:
    """One results file for each entry of ``notices_by_shard``: that shard's notices
    as records, written as given, so a shard can hold one this version cannot read."""
    paths = write_shards(tmp_path, build_shards(len(notices_by_shard)), as_dirs=False)
    for path, notices in zip(paths, notices_by_shard):
        if not notices:
            continue
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data["metadata"]["support_notices"] = notices
        Path(path).write_text(json.dumps(data), encoding="utf-8")
    return paths


def _dropped(capture) -> List[str]:
    return [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]


def test_a_shard_with_a_notice_this_version_cannot_read_is_loaded_and_merged(
    tmp_path, capture
):
    unreadable = {**cpu_notice().model_dump(mode="json"), "raised": UNKNOWN_MOMENT}
    paths = _shard_files(
        tmp_path, [[], [unreadable, sandbox_notice().model_dump(mode="json")]]
    )

    loaded = load_shard_results(paths)
    merged = merge_shard_results(loaded)

    assert [model.metadata.support_notices for _, model in loaded] == [
        None,
        [sandbox_notice()],
    ]
    assert [notice.id for notice in merged.metadata.support_notices] == [SANDBOX_ID]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 1 support notice" in dropped[0], dropped[0]


def test_a_shard_whose_only_notice_cannot_be_read_merges_as_one_with_none(tmp_path):
    unreadable = {**cpu_notice().model_dump(mode="json"), "raised": UNKNOWN_MOMENT}
    paths = _shard_files(tmp_path, [[], [unreadable]])

    merged = merge_shard_results(load_shard_results(paths))

    assert merged.metadata.support_notices is None


def test_a_notice_id_that_would_forge_a_log_line_never_reaches_the_log(
    tmp_path, capture
):
    """Two shards read one notice differently, so a warning would name it."""
    near, far = cpu_notice_of_two_hosts()
    paths = _shard_files(
        tmp_path,
        [
            [{**near.model_dump(mode="json"), "id": FORGED}],
            [{**far.model_dump(mode="json"), "id": FORGED}],
        ],
    )

    merged = merge_shard_results(load_shard_results(paths))

    logged = [record.getMessage() for record in capture.records]
    # RED at the base: the warning for a notice the shards read differently named it.
    assert not [line for line in logged if "forged-line" in line], logged
    assert merged.metadata.support_notices is None
    dropped = _dropped(capture)
    assert len(dropped) == 2, dropped
    assert all("Dropped 1 support notice" in line for line in dropped), dropped


def test_control_shards_whose_notices_all_read_merge_and_say_nothing_of_dropping(
    tmp_path, capture
):
    paths = _shard_files(
        tmp_path,
        [
            [cpu_notice().model_dump(mode="json")],
            [sandbox_notice().model_dump(mode="json")],
        ],
    )

    merged = merge_shard_results(load_shard_results(paths))

    assert [notice.id for notice in merged.metadata.support_notices] == [
        cpu_notice().id,
        SANDBOX_ID,
    ]
    assert _dropped(capture) == []
