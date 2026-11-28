"""The results files a comparison reads: ``ash results diff`` sides and a baseline.

Both go through ``parse_full_scan_results``. A comparison refuses a file it
cannot read as one document, and names what it ignored from a file it reads.
"""

import json
import sys

import pytest
from typer.testing import CliRunner

from automated_security_helper.utils.scan_baseline import (
    BaselineRefused,
    check_baseline_scope,
    read_baseline,
)
from automated_security_helper.utils.scan_results_file import (
    ScanResultsRefused,
    parse_full_scan_results,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    MESSAGES,
    PLUGIN,
    PLUGIN_IDS,
    REFUSED,
    ROWS,
    RULES,
    counts_of,
    messages,
    null_and_empty_documents,
    plugin_ids,
    refused_paths,
    row_names,
    rule_ids,
    rule_ids_of_every_run,
    uris,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit

RESULT_1 = "/sarif/runs/0/results/1"


def _null_lines(capture) -> list:
    """The messages that say a run's ``results`` is written as null."""
    return [
        message
        for message in captured_messages(capture)
        if "runs[0].results" in message and "null" in message
    ]


def _bytes(content):
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8")
    return json.dumps(content).encode("utf-8")


def _parse(content):
    return parse_full_scan_results(_bytes(content))


def _unwrapped(text: str) -> str:
    """Console text with every whitespace removed: the console folds a long line
    at its width, so a needle is compared in the same form."""
    return "".join(text.split())


def _assert_siblings(model):
    assert rule_ids(model) == RULES
    assert row_names(model) == ROWS
    assert refused_paths(model) == REFUSED


def _assert_every_finding(findings):
    """Each finding by identity: the three rules of the SARIF run and the three
    plugin entries, so a duplicated finding with another lost does not pass on
    its count."""
    assert len(findings) == 6
    assert sorted(f.rule_id for f in findings if f.scanner != PLUGIN) == sorted(RULES)
    assert sorted(plugin_ids(findings)) == sorted(PLUGIN_IDS)


def test_the_valid_document_parses_with_every_sibling_and_no_warning(capture):
    model = _parse(valid_results_document())

    _assert_siblings(model)
    assert messages(model) == MESSAGES
    assert_no_ash_warning(capture)


REFUSED_ROWS = {
    "wrong-type": (
        lambda doc: with_value_at(doc, "/scanner_results", []),
        "scanner_results",
    ),
    "missing-runs": (
        lambda doc: without_member(doc, "/sarif/runs"),
        "expected scan results with metadata and SARIF runs",
    ),
    "runs-an-object": (
        lambda doc: with_value_at(doc, "/sarif/runs", {}),
        "expected scan results with metadata and SARIF runs",
    ),
    "bad-enum": (
        lambda doc: with_value_at(doc, RESULT_1 + "/level", "critical"),
        "sarif.runs[0].results[1].level",
    ),
    "out-of-range": (
        lambda doc: with_value_at(
            doc, RESULT_1 + "/locations/0/physicalLocation/region/startLine", 0
        ),
        "region.startLine",
    ),
}


@pytest.mark.parametrize(
    "mutate, said", list(REFUSED_ROWS.values()), ids=list(REFUSED_ROWS)
)
def test_a_wrong_element_refuses_the_whole_file(mutate, said):
    with pytest.raises(ScanResultsRefused) as excinfo:
        _parse(mutate(valid_results_document()))

    assert said in excinfo.value.reason


def test_a_path_that_climbs_out_and_a_large_message_are_kept_as_written(capture):
    big = CANARY + "x" * (1 << 20)
    document = with_value_at(
        valid_results_document(),
        RESULT_1 + "/locations/0/physicalLocation/artifactLocation/uri",
        "../outside.py",
    )
    document = with_value_at(document, RESULT_1 + "/message/text", big)

    model = _parse(document)

    assert uris(model) == ["a.py", "../outside.py", "c.py"]
    assert messages(model)[1] == big
    _assert_siblings(model)
    assert_no_ash_warning(capture)


def test_bytes_that_are_not_utf8_refuse_the_file_by_offset():
    data = json_text(valid_results_document()).encode("utf-8")
    data = data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8)

    with pytest.raises(ScanResultsRefused) as excinfo:
        _parse(data)

    assert "not UTF-8 at byte offset" in excinfo.value.reason


def test_a_cut_text_refuses_the_file_with_its_line():
    text = cut_inside(json_text(valid_results_document()), '"middle finding"')

    with pytest.raises(ScanResultsRefused) as excinfo:
        _parse(text)

    assert "invalid JSON at line" in excinfo.value.reason


REPEAT_ROWS = {
    "sarif-results": (
        "/sarif/runs/0/results",
        [],
        "key 'results' appears more than once in the object at /sarif/runs/0",
    ),
    "sarif-runs": (
        "/sarif/runs",
        [],
        "key 'runs' appears more than once in the object at /sarif",
    ),
    "scanner-rows": (
        "/scanner_results",
        {},
        "key 'scanner_results' appears more than once at the top level",
    ),
}


@pytest.mark.parametrize(
    "pointer, second, reason", list(REPEAT_ROWS.values()), ids=list(REPEAT_ROWS)
)
def test_a_repeated_key_refuses_the_whole_file(pointer, second, reason):
    text = json_text_with_repeated_member(valid_results_document(), pointer, second)

    with pytest.raises(ScanResultsRefused) as excinfo:
        _parse(text)

    assert excinfo.value.reason == reason


def test_a_key_in_a_refused_input_record_is_counted_and_the_file_named(capture):
    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )

    model = _parse(document)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "Dropped 1 key", "that name no file")
    assert_not_echoed(ash_messages(capture))


def test_a_top_level_key_the_model_does_not_read_is_named(capture):
    document = with_member(
        valid_results_document(), "", "future_section", {"note": CANARY}
    )

    model = _parse(document)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", "future_section")
    assert_not_echoed(ash_messages(capture))


def test_a_top_level_key_is_named_with_the_file_a_caller_gives(capture):
    document = with_member(
        valid_results_document(), "", "future_section", {"note": CANARY}
    )

    model = parse_full_scan_results(_bytes(document), source="named-file.json")

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", "future_section", "named-file.json")
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    "source, where",
    [(None, "that name no file"), ("named-file.json", "named-file.json")],
    ids=["no-file", "named-file"],
)
def test_a_run_whose_results_is_null_is_named_by_the_parse(capture, source, where):
    """The first run's ``results`` is written as null. The parse names the field,
    and the file when the caller gives one, keeps every other element, and counts
    what it counts for the same file with an empty list there, which it does not
    name."""
    null, empty = null_and_empty_documents()
    parsed_empty = _parse(empty)
    assert _null_lines(capture) == []

    model = parse_full_scan_results(_bytes(null), source=source)

    assert_ash_warning_naming(capture, where, "sarif.runs[0].results", "null")
    assert not model.sarif.runs[0].results
    assert rule_ids_of_every_run(model) == RULES
    assert row_names(model) == ROWS
    assert refused_paths(model) == REFUSED
    assert counts_of(model) == counts_of(parsed_empty)
    assert_not_echoed(ash_messages(capture))


def test_a_directory_and_a_fifo_are_refused_before_anything_is_read(tmp_path):
    from automated_security_helper.utils.scan_results_file import read_regular_file

    with pytest.raises(ScanResultsRefused, match="expected a regular scan results"):
        read_regular_file(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes need a posix host")
def test_a_named_pipe_is_refused_before_anything_is_read(tmp_path):
    import os

    from automated_security_helper.utils.scan_results_file import read_regular_file

    pipe = tmp_path / "results.json"
    os.mkfifo(pipe)

    with pytest.raises(ScanResultsRefused, match="expected a regular scan results"):
        read_regular_file(pipe)


# --- a baseline -------------------------------------------------------------


def _baseline(tmp_path, content):
    path = write_results(tmp_path / "baseline.json", content)
    return read_baseline(path, source_dir=tmp_path / "src", output_dir=tmp_path / "out")


def _scope(baseline):
    return check_baseline_scope(baseline, project_name="demo", scan_source=".")


def test_the_valid_baseline_reads_with_every_finding_and_no_warning(tmp_path, capture):
    baseline = _baseline(tmp_path, valid_results_document())

    _assert_every_finding(baseline.findings)
    assert_no_ash_warning(capture)
    assert _scope(baseline) == []


@pytest.mark.parametrize(
    "scan_source", [7, ["."], {"source": "."}], ids=["number", "list", "mapping"]
)
def test_a_scan_source_that_is_not_text_is_named_in_the_scope_warning(
    tmp_path, scan_source
):
    document = valid_results_document()
    document["metadata"]["scan_source"] = scan_source
    baseline = _baseline(tmp_path, document)

    (warning,) = _scope(baseline)

    assert "metadata.scan_source" in warning and "not text" in warning


def test_a_missing_scan_source_keeps_the_generic_scope_warning(tmp_path):
    document = valid_results_document()
    document["metadata"].pop("scan_source")

    baseline = _baseline(tmp_path, document)

    assert _scope(baseline) == ["The scan directories cannot be compared reliably."]


def test_a_scan_source_that_climbs_out_keeps_the_generic_scope_warning(tmp_path):
    document = valid_results_document()
    document["metadata"]["scan_source"] = "../other"

    baseline = _baseline(tmp_path, document)

    assert _scope(baseline) == ["The scan directories cannot be compared reliably."]


BASELINE_REPEAT_ROWS = {
    "results": ("/sarif/runs/0/results", "key 'results'", "/sarif/runs/0"),
    "runs": ("/sarif/runs", "key 'runs'", "/sarif"),
}


@pytest.mark.parametrize(
    "pointer, key, place",
    list(BASELINE_REPEAT_ROWS.values()),
    ids=list(BASELINE_REPEAT_ROWS),
)
def test_a_repeated_key_refuses_the_baseline_and_names_it(
    tmp_path, pointer, key, place
):
    text = json_text_with_repeated_member(valid_results_document(), pointer, [])

    with pytest.raises(BaselineRefused) as excinfo:
        _baseline(tmp_path, text)

    assert key in str(excinfo.value) and place in str(excinfo.value)


def test_a_baseline_top_level_key_and_record_key_are_named_with_the_file(
    tmp_path, capture
):
    document = with_member(valid_results_document(), "", "future_section", {})
    document = with_member(
        document, "/converter_results/archive/refused_inputs/1", "note", CANARY
    )

    baseline = _baseline(tmp_path, document)

    _assert_every_finding(baseline.findings)
    assert_ash_warning_naming(capture, "top-level", "future_section", "baseline.json")
    assert_ash_warning_naming(capture, "Dropped 1 key", "baseline.json")


def test_a_baseline_run_whose_results_is_null_is_named_with_the_file(tmp_path, capture):
    """The baseline's first run has a null ``results``. Its other run's findings
    and the plugin entries are all in the baseline, as many as the same file
    gives with an empty list there, and the read names the field and the file."""
    null, empty = null_and_empty_documents()
    baseline_empty = _baseline(tmp_path / "empty", empty)
    assert _null_lines(capture) == []

    baseline = _baseline(tmp_path / "null", null)

    assert_ash_warning_naming(capture, "baseline.json", "sarif.runs[0].results", "null")
    _assert_every_finding(baseline.findings)
    assert len(baseline.findings) == len(baseline_empty.findings)
    assert_not_echoed(ash_messages(capture))


def test_a_baseline_that_is_not_utf8_is_refused_by_offset(tmp_path):
    data = json_text(valid_results_document()).encode("utf-8")
    data = data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8)

    with pytest.raises(BaselineRefused, match="not UTF-8 at byte offset"):
        _baseline(tmp_path, data)


def test_a_cut_baseline_is_refused_with_its_line(tmp_path):
    text = cut_inside(json_text(valid_results_document()), '"middle finding"')

    with pytest.raises(BaselineRefused, match="invalid JSON at line"):
        _baseline(tmp_path, text)


def test_two_plugin_entries_with_one_id_refuse_the_baseline(tmp_path):
    document = valid_results_document()
    document["additional_reports"][PLUGIN][1]["id"] = "p-1"

    with pytest.raises(BaselineRefused, match="duplicate finding IDs"):
        _baseline(tmp_path, document)


def test_a_directory_at_the_baseline_path_is_refused(tmp_path):
    directory = tmp_path / "baseline-dir"
    directory.mkdir()

    with pytest.raises(BaselineRefused, match="regular scan results file"):
        read_baseline(
            directory, source_dir=tmp_path / "src", output_dir=tmp_path / "out"
        )


def test_a_baseline_inside_the_scanned_tree_is_refused(tmp_path):
    source = tmp_path / "src"
    path = write_results(source / "baseline.json", valid_results_document())

    with pytest.raises(BaselineRefused, match="inside the scanned tree"):
        read_baseline(path, source_dir=source, output_dir=tmp_path / "out")


def test_a_baseline_inside_the_output_directory_is_refused(tmp_path):
    out = tmp_path / "out"
    path = write_results(out / "baseline.json", valid_results_document())

    with pytest.raises(BaselineRefused, match="inside the output directory"):
        read_baseline(path, source_dir=tmp_path / "src", output_dir=out)


@pytest.mark.skipif(sys.platform == "win32", reason="hard links on a posix host")
def test_a_baseline_with_two_hard_links_is_refused(tmp_path):
    import os

    path = write_results(tmp_path / "baseline.json", valid_results_document())
    os.link(path, tmp_path / "second-name.json")

    with pytest.raises(BaselineRefused, match="more than one hard link"):
        read_baseline(path, source_dir=tmp_path / "src", output_dir=tmp_path / "out")


# --- ash results diff -------------------------------------------------------


def _diff(tmp_path, before, after):
    from automated_security_helper.cli.main import app

    first = write_results(tmp_path / "before.json", before)
    second = write_results(tmp_path / "after.json", after)
    return CliRunner().invoke(
        app, ["results", "diff", str(first), str(second), "--format", "json"]
    )


def _after_document():
    document = valid_results_document()
    document["additional_reports"][PLUGIN] = document["additional_reports"][PLUGIN][:1]
    return document


def test_a_plugin_entry_that_is_not_an_object_is_named_and_the_rest_compared(
    tmp_path, capture
):
    before = valid_results_document()
    before["additional_reports"][PLUGIN][1] = "not an entry " + CANARY

    result = _diff(tmp_path, before, _after_document())

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    absent = [row["id"] for row in payload["absent_after"]]
    assert PLUGIN_IDS[2] in absent
    assert PLUGIN_IDS[0] not in absent
    assert_ash_warning_naming(capture, "Entry 1", PLUGIN, "not an object")
    assert_not_echoed(ash_messages(capture))
    assert CANARY not in result.output


def test_a_plugin_entry_of_each_wrong_type_is_named(tmp_path, capture):
    before = valid_results_document()
    before["additional_reports"][PLUGIN][1] = [1, 2]

    result = _diff(tmp_path, before, _after_document())

    assert result.exit_code == 0, result.output
    assert_ash_warning_naming(capture, "Entry 1", "list")


def test_a_top_level_key_on_the_before_side_names_the_before_file(tmp_path, capture):
    before = with_member(
        valid_results_document(), "", "future_section", {"note": CANARY}
    )

    result = _diff(tmp_path, before, _after_document())

    assert result.exit_code == 0, result.output
    assert_ash_warning_naming(capture, "top-level", "future_section", "before.json")
    assert not any("after.json" in message for message in captured_messages(capture))
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_key_on_one_side_refuses_the_comparison(tmp_path):
    before = json_text_with_repeated_member(
        valid_results_document(),
        f"/additional_reports/{PLUGIN}/1/id",
        "p-9",
    )

    result = _diff(tmp_path, before, _after_document())

    assert result.exit_code == 1, result.output
    # The console wraps a long line, so the text is compared with its whitespace
    # removed, as every console check of the group does.
    printed = _unwrapped(result.stderr)
    assert _unwrapped("Error comparing scan results in") in printed
    assert _unwrapped("key 'id'") in printed
    assert result.stdout == ""


def test_an_empty_plugin_list_is_kept_without_a_warning(tmp_path, capture):
    before = valid_results_document()
    before["additional_reports"][PLUGIN] = []

    result = _diff(tmp_path, before, before)

    assert result.exit_code == 0, result.output
    assert_no_ash_warning(capture)
