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

from automated_security_helper.cli.merge import load_shard_results, merge_shard_results
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    SupportNotice,
)
from tests.unit.cli.merge_shard_support import build_shards, write_shards
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    SANDBOX_ID,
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


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"level": UNKNOWN}, id="a level"),
        pytest.param({"behavior": UNKNOWN}, id="a behavior"),
        pytest.param({"raised": UNKNOWN}, id="a moment"),
    ],
)
def test_a_notice_with_a_word_this_version_lacks_is_left_out_and_the_file_loads(
    tmp_path, capture, changes
):
    path = _results_file(
        tmp_path, [{**_record(cpu_notice()), **changes}, _record(sandbox_notice())]
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert [notice.id for notice in loaded.metadata.support_notices] == [SANDBOX_ID]
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 1 support notice entry" in said[0], said[0]
    assert path.name in said[0], said[0]
    assert UNKNOWN not in said[0] and CPU_ID not in said[0], said[0]


def test_a_record_missing_its_keys_is_left_out_and_the_file_loads(tmp_path, capture):
    path = _results_file(tmp_path, [{"id": CPU_ID}, _record(sandbox_notice())])

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert [notice.id for notice in loaded.metadata.support_notices] == [SANDBOX_ID]
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 1 support notice entry" in said[0], said[0]


def test_a_fact_name_this_version_lacks_is_left_out_and_the_notice_stays(
    tmp_path, capture
):
    record = _record(cpu_notice())
    record["facts"] = {**record["facts"], "kernel_lockdown": "on"}

    loaded = AshAggregatedResults.load_model(_results_file(tmp_path, [record]))

    assert loaded is not None
    (notice,) = loaded.metadata.support_notices
    assert notice.id == CPU_ID
    assert notice.facts == cpu_notice().facts
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 1 support notice entry" in said[0], said[0]
    assert "kernel_lockdown" not in said[0], said[0]


def test_an_upgrade_path_this_version_cannot_read_is_left_out_and_the_notice_stays(
    tmp_path, capture
):
    record = _record(cpu_notice())
    wanted = [path["id"] for path in record["paths"]]
    record["paths"][1] = {**record["paths"][1], "kind": UNKNOWN}

    loaded = AshAggregatedResults.load_model(_results_file(tmp_path, [record]))

    assert loaded is not None
    (notice,) = loaded.metadata.support_notices
    assert [path.id for path in notice.paths] == [wanted[0], *wanted[2:]]
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 1 support notice entry" in said[0], said[0]
    assert wanted[1] not in said[0], said[0]


def test_every_entry_left_out_of_one_file_is_counted_in_one_warning(tmp_path, capture):
    fact = _record(cpu_notice())
    fact["facts"] = {**fact["facts"], "kernel_lockdown": "on"}
    path_kind = _record(sandbox_notice())
    path_kind["paths"][0] = {**path_kind["paths"][0], "group": UNKNOWN}
    level = {**_record(polyfill_notice()), "level": UNKNOWN}
    path = _results_file(tmp_path, [fact, path_kind, level])

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert [notice.id for notice in loaded.metadata.support_notices] == [
        CPU_ID,
        SANDBOX_ID,
    ]
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 3 support notice entries" in said[0], said[0]


def test_a_read_that_asked_for_no_count_says_so_at_once(capture):
    data = _results_data([{**_record(cpu_notice()), "level": UNKNOWN}])

    loaded = AshAggregatedResults.model_validate(data)

    assert not loaded.metadata.support_notices
    said = _left_out(capture)
    assert len(said) == 1, said
    assert said[0] == (
        "Left out 1 support notice entry that this version of ASH cannot read, "
        "and read the rest"
    )


def test_ash_merge_reads_a_shard_that_holds_a_word_this_version_lacks(
    tmp_path, capture
):
    shards = build_shards(3)
    shards[1].metadata.support_notices = [cpu_notice()]
    shards[2].metadata.support_notices = [sandbox_notice()]
    paths = write_shards(tmp_path, shards)
    results_file = Path(paths[2]) / RESULTS_FILE
    data = json.loads(results_file.read_text(encoding="utf-8"))
    data["metadata"]["support_notices"][0]["level"] = UNKNOWN
    results_file.write_text(json.dumps(data), encoding="utf-8")

    merged = merge_shard_results(load_shard_results(paths))

    assert [notice.id for notice in merged.metadata.support_notices] == [CPU_ID]
    said = _left_out(capture)
    assert len(said) == 1, said
    assert "Left out 1 support notice entry" in said[0], said[0]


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
