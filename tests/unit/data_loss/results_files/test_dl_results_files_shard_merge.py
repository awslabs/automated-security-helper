"""``ash merge``: shard results read together and folded into one set.

Shards come from tests.unit.cli.merge_shard_support (build_shards, write_shards):
three shards of one tree, each with its own scanners' findings. One shard gets
ONE element made wrong; the other shards' findings must reach the merged set,
and the wrong element must be refused or named.
"""

import json

import pytest

from automated_security_helper.cli.merge import (
    ShardCoverageError,
    load_shard_results,
    merge_shard_results,
)
from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.cli.merge_shard_support import build_shards, write_shards
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit


def _documents():
    return [
        json.loads(model.model_dump_json(by_alias=True, exclude_none=True))
        for model in build_shards(3)
    ]


def _write(tmp_path, documents):
    """Write documents (or text, bytes) as shard folders; return the folder paths."""
    paths = []
    for index, document in enumerate(documents):
        folder = tmp_path / f"shard-{index}"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / "ash_aggregated_results.json"
        if isinstance(document, bytes):
            target.write_bytes(document)
        elif isinstance(document, str):
            target.write_text(document, encoding="utf-8")
        else:
            target.write_text(json.dumps(document), encoding="utf-8")
        paths.append(str(folder))
    return paths


def _rule_ids(model):
    dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")
    return sorted(
        result["ruleId"]
        for run in dumped["sarif"]["runs"]
        for result in run.get("results", [])
    )


def _every_rule():
    return sorted(
        result["ruleId"]
        for document in _documents()
        for run in document["sarif"]["runs"]
        for result in run["results"]
    )


def _merged(paths):
    return merge_shard_results(load_shard_results(paths))


def _null_lines(capture) -> list:
    """The messages that say a run's ``results`` is written as null."""
    return [
        message
        for message in captured_messages(capture)
        if "runs[0].results" in message and "null" in message
    ]


def _with_a_run_in_front(document, results):
    """The shard with one more SARIF run in front, whose ``results`` member is
    *results* (None writes a null) and whose tool is the shard's own, so the merge
    folds nothing new from it."""
    document = json.loads(json.dumps(document))
    runs = document["sarif"]["runs"]
    tool = json.loads(json.dumps(runs[0]["tool"]))
    runs.insert(0, {"tool": tool, "results": results})
    return document


def _merged_counts(model):
    return {"results": len(_rule_ids(model)), "rows": len(model.scanner_results)}


def _with_dangling_index(document, position):
    """The shard's result at *position* names its file by an artifact index its
    run does not list."""
    document = json.loads(json.dumps(document))
    run = document["sarif"]["runs"][0]
    run["artifacts"] = [
        {"location": {"uri": "a.py"}},
        {"location": {"uri": "b.py"}},
    ]
    location = run["results"][position]["locations"][0]["physicalLocation"]
    location["artifactLocation"] = {"index": 9}
    return document


def test_the_valid_shards_merge_with_every_finding_and_no_warning(tmp_path, capture):
    paths = _write(tmp_path, _documents())

    merged = _merged(paths)

    assert _rule_ids(merged) == _every_rule()
    assert_no_ash_warning(capture)


def test_a_dangling_artifact_index_in_a_later_shard_is_named_before_the_fold(
    tmp_path, capture
):
    documents = _documents()
    documents[1] = _with_dangling_index(documents[1], 1)
    paths = _write(tmp_path, documents)

    merged = _merged(paths)

    assert _rule_ids(merged) == _every_rule()
    assert_ash_warning_naming(
        capture, "artifact index", "sarif.runs[0].results[1]", "shard-1"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_dangling_artifact_index_in_the_base_shard_is_named_too(tmp_path, capture):
    documents = _documents()
    documents[0] = _with_dangling_index(documents[0], 0)
    paths = _write(tmp_path, documents)

    merged = _merged(paths)

    assert _rule_ids(merged) == _every_rule()
    assert_ash_warning_naming(
        capture, "artifact index", "sarif.runs[0].results[0]", "shard-0"
    )


def test_an_index_that_names_a_listed_artifact_is_not_reported(tmp_path, capture):
    documents = _documents()
    document = _with_dangling_index(documents[1], 1)
    location = document["sarif"]["runs"][0]["results"][1]["locations"][0]
    location["physicalLocation"]["artifactLocation"] = {"index": 1}
    documents[1] = document

    _merged(_write(tmp_path, documents))

    assert_no_ash_warning(capture)


def test_a_top_level_key_in_a_shard_is_named_with_its_file(tmp_path, capture):
    documents = _documents()
    documents[0] = with_member(documents[0], "", "future_section", {"note": CANARY})
    paths = _write(tmp_path, documents)

    merged = _merged(paths)

    assert _rule_ids(merged) == _every_rule()
    assert "future_section" not in merged.model_dump_json(by_alias=True)
    assert_ash_warning_naming(capture, "top-level", "future_section", "shard-0")
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("shard", [0, 1], ids=["base-shard", "later-shard"])
def test_a_shard_run_whose_results_is_null_is_named_with_its_file(
    tmp_path, capture, shard
):
    """One shard's first SARIF run has a null ``results``. The load names the
    field and the shard's file. Every shard's findings are in the merged set,
    counted as when that run holds an empty list, which is not named."""
    with_an_empty_list = _documents()
    with_an_empty_list[shard] = _with_a_run_in_front(with_an_empty_list[shard], [])
    merged_empty = _merged(_write(tmp_path / "empty", with_an_empty_list))
    assert _null_lines(capture) == []

    with_a_null = _documents()
    with_a_null[shard] = _with_a_run_in_front(with_a_null[shard], None)
    merged = _merged(_write(tmp_path / "null", with_a_null))

    assert_ash_warning_naming(
        capture, f"shard-{shard}", "sarif.runs[0].results", "null"
    )
    assert _rule_ids(merged) == _every_rule()
    assert _merged_counts(merged) == _merged_counts(merged_empty)
    assert_not_echoed(ash_messages(capture))


def test_a_key_in_a_refused_input_record_is_counted_once_per_shard(tmp_path, capture):
    documents = _documents()
    for index in (0, 1):
        documents[index]["converter_results"] = {
            "archive": {
                "refused_inputs": [
                    {"path": "a.tar", "member": "a.js", "reason": "link", "note": 1},
                    {"path": "b.tar", "member": "b.js", "reason": "link"},
                    {"path": "c.tar", "member": "c.js", "reason": "link"},
                ]
            }
        }
    _merged(_write(tmp_path, documents))

    lines = [m for m in captured_messages(capture) if "Dropped 1 key" in m]
    assert len(lines) == 2, ash_messages(capture)


REPEAT_ROWS = {
    "scanner-rows": (1, "/scanner_results", {}, "key 'scanner_results'"),
    "sarif-results": (2, "/sarif/runs/0/results", [], "key 'results'"),
}


@pytest.mark.parametrize(
    "shard, pointer, second, needle", list(REPEAT_ROWS.values()), ids=list(REPEAT_ROWS)
)
def test_a_repeated_key_in_a_shard_refuses_the_merge_and_names_the_shard(
    tmp_path, shard, pointer, second, needle
):
    documents = _documents()
    documents[shard] = json_text_with_repeated_member(documents[shard], pointer, second)
    paths = _write(tmp_path, documents)

    with pytest.raises(ShardCoverageError) as excinfo:
        load_shard_results(paths)

    text = str(excinfo.value)
    assert "Could not read shard results from" in text
    assert f"shard-{shard}" in text
    assert needle in text


def test_a_shard_of_the_wrong_type_refuses_the_merge(tmp_path):
    documents = _documents()
    documents[1] = with_value_at(documents[1], "/scanner_results", [])

    with pytest.raises(ShardCoverageError) as excinfo:
        load_shard_results(_write(tmp_path, documents))

    assert "Could not read shard results from" in str(excinfo.value)
    assert "shard-1" in str(excinfo.value)
    assert "scanner_results" in str(excinfo.value)


def test_a_cut_shard_refuses_the_merge(tmp_path):
    documents = _documents()
    message = documents[1]["sarif"]["runs"][0]["results"][0]["message"]["text"]
    documents[1] = cut_inside(json_text(documents[1]), f'"{message}"')

    with pytest.raises(ShardCoverageError, match="Could not read shard results"):
        load_shard_results(_write(tmp_path, documents))


def test_a_shard_that_is_not_utf8_refuses_the_merge_by_offset(tmp_path):
    documents = _documents()
    message = documents[1]["sarif"]["runs"][0]["results"][0]["message"]["text"]
    data = json_text(documents[1]).encode("utf-8")
    documents[1] = data.replace(message.encode("utf-8"), b"damaged " + UNDECODABLE_UTF8)

    with pytest.raises(ShardCoverageError) as excinfo:
        load_shard_results(_write(tmp_path, documents))

    assert "not UTF-8 at byte offset" in str(excinfo.value)


def test_a_result_path_that_climbs_out_is_kept_in_the_merged_set(tmp_path, capture):
    documents = _documents()
    documents[1]["sarif"]["runs"][0]["results"][1]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] = "../outside.py"

    merged = _merged(_write(tmp_path, documents))

    dumped = merged.model_dump_json(by_alias=True)
    assert "../outside.py" in dumped
    assert _rule_ids(merged) == _every_rule()


def test_a_shard_with_no_findings_adds_none_and_loses_none(tmp_path, capture):
    documents = _documents()
    documents[1]["sarif"]["runs"][0]["results"] = []

    merged = _merged(_write(tmp_path, documents))

    expected = sorted(
        result["ruleId"]
        for index, document in enumerate(_documents())
        if index != 1
        for result in document["sarif"]["runs"][0]["results"]
    )
    assert _rule_ids(merged) == expected


def test_a_results_file_below_a_linked_folder_is_not_followed(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    _write(real, [_documents()[0]])
    folder = tmp_path / "shard"
    folder.mkdir()
    (folder / "inner").symlink_to(real / "shard-0", target_is_directory=True)

    with pytest.raises(ShardCoverageError):
        load_shard_results([str(folder)])


def test_a_folder_holding_two_results_files_is_refused(tmp_path):
    folder = tmp_path / "shard"
    (folder / "a").mkdir(parents=True)
    (folder / "b").mkdir()
    for sub in ("a", "b"):
        (folder / sub / "ash_aggregated_results.json").write_text(
            json.dumps(_documents()[0]), encoding="utf-8"
        )

    with pytest.raises(ShardCoverageError, match="2 results files"):
        load_shard_results([str(folder)])


def test_the_shards_written_by_the_helper_load_as_models(tmp_path):
    paths = write_shards(tmp_path, build_shards(3))

    loaded = load_shard_results(paths)

    assert len(loaded) == 3
    assert all(isinstance(model, AshAggregatedResults) for _, model in loaded)
