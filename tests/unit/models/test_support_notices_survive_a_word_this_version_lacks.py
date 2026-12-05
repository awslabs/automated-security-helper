# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A results file loads whole when this version reads every support notice in it.

Why this exists
---------------
A support notice is written in closed words: a level, a behavior, a moment, an upgrade
path kind and group, and fact names the support register declares. A results file
another ASH version wrote can hold a word this version lacks. A read that passes the
context of ``warning_of_dropped_keys``, as ``load_model`` does, drops what this version
cannot read and counts it: a fact whose name the register does not declare goes alone,
and a notice with anything else this version cannot accept goes whole. Validated with
no such context, or built in code, a notice this version cannot accept is refused.
Both are pinned in test_a_results_file_drops_the_support_notices_it_cannot_read.py.

The two tests here hold the cases the dropping does not touch: a file whose notices
this version reads loads whole through ``load_model``, and building a notice with a
word it lacks fails.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    SupportNotice,
)
from tests.unit.models._support_notice_helpers import (
    cpu_notice,
    polyfill_notice,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

AshAggregatedResults.model_rebuild()

#: A word no ASH version declares, so it stands for the one a later version adds.
UNKNOWN = "a-word-no-version-declares"

RESULTS_FILE = "ash_aggregated_results.json"


def _record(notice: SupportNotice) -> dict[str, Any]:
    """The notice as a results file holds it: plain data another process wrote."""
    return notice.model_dump(mode="json")


def _results_data(notices: list[dict[str, Any]]) -> dict[str, Any]:
    """The data of a results file whose metadata records *notices* as given."""
    data = json.loads(AshAggregatedResults().model_dump_json(by_alias=True))
    data.setdefault("metadata", {})["support_notices"] = notices
    return data


def _results_file(directory: Path, notices: list[dict[str, Any]]) -> Path:
    path = directory / RESULTS_FILE
    path.write_text(json.dumps(_results_data(notices)), encoding="utf-8")
    return path


def _left_out(capture) -> list[str]:
    """The warnings that say support-notice entries were left out, one string each."""
    messages = [record.getMessage() for record in capture.records]
    return [message for message in messages if message.startswith("Left out")]


def test_a_file_whose_notices_this_version_reads_loads_whole_and_says_nothing(
    tmp_path, capture
):
    notices = [cpu_notice(), sandbox_notice(), polyfill_notice()]
    path = _results_file(tmp_path, [_record(notice) for notice in notices])

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == notices
    assert _left_out(capture) == []


def test_building_a_notice_with_a_word_it_lacks_still_fails():
    """Writing stays strict: only a record read from data is read tolerantly."""
    with pytest.raises(ValidationError):
        cpu_notice(level=UNKNOWN)
    with pytest.raises(ValidationError):
        cpu_notice(facts={"kernel_lockdown": "on"})
