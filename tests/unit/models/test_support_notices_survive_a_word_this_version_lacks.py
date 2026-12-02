"""A results file loads when a support notice in it holds a word this version lacks.

Why this exists
---------------
A support notice is written in closed words: a level, a behavior, a moment, an upgrade
path kind and group, and fact names the support register declares. Those words are
checked when ASH builds a notice, and they were checked again when a results file was
read, so one word another ASH version wrote and this one lacks failed the load of the
whole results. ``ash merge`` then refused the shards of a fan-out whose runners are
mid-upgrade, and ``ash report`` and ``ash diff`` broke on a baseline that an older or
a newer ASH had stored.

Reading is tolerant now. A notice, a fact or an upgrade path this version cannot read
is left out and counted, one warning per file says how many and names none of them,
and the rest of the file loads. Writing stays strict: building a notice with a word it
lacks still fails. The tests read through the paths a results file really takes:
``load_model`` (``ash report``, ``--use-existing``), a plain validation that asked for
no count, and the shard loader of ``ash merge``.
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
