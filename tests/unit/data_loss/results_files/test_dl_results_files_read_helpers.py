"""A results file read through the model: what one out-of-spec element costs.

Every case starts from a valid results document with three siblings of each kind
(findings, scanner rows, refused-input records, plugin entries), makes ONE element
wrong, and asserts that the siblings survive and the bad element is refused or
named, never dropped without a word.

``_read`` is the sequence every reader of a results file runs: parse the text
once to check it, then validate with the dropped-keys context. The model's own
parse keeps one of two equal keys and ignores a top-level key it does not
define; the checks live in the readers, and these cases pin both halves.
"""

import logging

import pytest
from pydantic import ValidationError

from automated_security_helper.config.config_validator import describe_results_error
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.models.vocab import FailureKind
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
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
    assert_refusal,
    assert_siblings_survive,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    MESSAGES,
    PLUGIN_IDS,
    REFUSED,
    RESULTS_NAME,
    ROWS,
    RULES,
    refused_paths,
    row_names,
    rule_ids,
    rule_ids_of_every_run,
    messages,
    uris,
    valid_results_document,
    with_a_run_whose_results_are,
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


def _read(path):
    """The sequence a reader of a results file runs after the check is added."""
    from automated_security_helper.models.asharp_model import (
        results_document,
        warning_of_dropped_keys,
    )

    text = path.read_text(encoding="utf-8")
    document = results_document(text)
    with warning_of_dropped_keys(path, document) as context:
        return AshAggregatedResults.model_validate_json(text, context=context)


def _file(tmp_path, content):
    return write_results(tmp_path / "out" / RESULTS_NAME, content)


def _assert_siblings(model, *, bad_index=None):
    assert_siblings_survive(RULES, rule_ids(model), bad_index=bad_index)
    assert_siblings_survive(ROWS, row_names(model), bad_index=None)
    assert_siblings_survive(REFUSED, refused_paths(model), bad_index=None)


def test_the_valid_document_reads_with_every_sibling_and_no_warning(tmp_path, capture):
    document = valid_results_document()
    path = _file(tmp_path, document)

    model = _read(path)

    _assert_siblings(model)
    assert messages(model) == MESSAGES
    flat = model.to_flat_vulnerabilities()
    assert [item.id for item in flat if item.scanner == "example-plugin"] == PLUGIN_IDS
    assert_no_ash_warning(capture)


REFUSED_ROWS = {
    "wrong-type": (
        lambda doc: with_value_at(
            with_value_at(doc, RESULT_1 + "/ruleId", 5),
            RESULT_1 + "/message/text",
            CANARY,
        ),
        "sarif.runs[0].results[1].ruleId",
    ),
    "missing-field": (
        lambda doc: without_member(doc, RESULT_1 + "/message"),
        "sarif.runs[0].results[1].message",
    ),
    "empty-field": (
        lambda doc: with_value_at(doc, "/metadata/project_name", ""),
        "metadata.project_name",
    ),
    "bad-enum": (
        lambda doc: with_value_at(doc, RESULT_1 + "/level", "critical"),
        "sarif.runs[0].results[1].level",
    ),
    "out-of-range": (
        lambda doc: with_value_at(
            doc,
            RESULT_1 + "/locations/0/physicalLocation/region/startLine",
            0,
        ),
        "region.startLine",
    ),
}


@pytest.mark.parametrize(
    "mutate, locator",
    list(REFUSED_ROWS.values()),
    ids=list(REFUSED_ROWS),
)
def test_a_wrong_element_refuses_the_whole_file_and_names_it(mutate, locator):
    text = json_text(mutate(valid_results_document()))

    with pytest.raises(ValidationError) as excinfo:
        AshAggregatedResults.model_validate_json(text)

    assert locator in describe_results_error(excinfo.value)
    assert_not_echoed([str(excinfo.value), describe_results_error(excinfo.value)])


def test_a_path_that_climbs_out_is_kept_as_written(tmp_path, capture):
    document = with_value_at(
        valid_results_document(),
        RESULT_1 + "/locations/0/physicalLocation/artifactLocation/uri",
        "../outside.py",
    )
    path = _file(tmp_path, document)

    model = _read(path)

    assert uris(model) == ["a.py", "../outside.py", "c.py"]
    _assert_siblings(model)
    assert_no_ash_warning(capture)


def test_a_one_mebibyte_message_is_kept_as_written(tmp_path, capture):
    big = CANARY + oversized_text(1 << 20)
    document = with_value_at(valid_results_document(), RESULT_1 + "/message/text", big)
    path = _file(tmp_path, document)

    model = _read(path)

    assert messages(model)[1] == big.strip()
    _assert_siblings(model)
    assert_no_ash_warning(capture)


def test_a_one_mebibyte_top_level_key_is_named_by_its_length(tmp_path, capture):
    key = CANARY + oversized_text(1 << 20)
    path = _file(tmp_path, with_member(valid_results_document(), "", key, {"a": 1}))

    model = _read(path)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", f"a key of {len(key)} characters")
    assert_not_echoed(ash_messages(capture))


def test_a_lone_surrogate_in_the_text_is_refused(tmp_path):
    text = json_text_with_lone_surrogate_at(
        valid_results_document(), RESULT_1 + "/message/text"
    )
    assert json_text(valid_results_document()) != text

    with pytest.raises((ValidationError, ValueError)) as excinfo:
        AshAggregatedResults.model_validate_json(text)

    assert_not_echoed([str(excinfo.value)])
    assert LONE_SURROGATE not in str(excinfo.value)


def test_bytes_that_are_not_utf8_are_refused_by_offset():
    data = json_text(valid_results_document()).encode("utf-8")
    data = data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8 + b"finding")

    with pytest.raises(UnicodeDecodeError) as excinfo:
        data.decode("utf-8")

    assert "not UTF-8 at byte offset" in describe_results_error(excinfo.value)


def test_a_text_cut_inside_a_finding_is_refused_with_its_position():
    text = cut_inside(json_text(valid_results_document()), '"middle finding"')

    with pytest.raises(ValidationError) as excinfo:
        AshAggregatedResults.model_validate_json(text)

    description = describe_results_error(excinfo.value)
    assert "line" in description and "column" in description


def test_an_unknown_key_in_a_sarif_result_refuses_without_printing_the_key():
    document = with_member(valid_results_document(), RESULT_1, "future_note", CANARY)

    with pytest.raises(ValidationError) as excinfo:
        AshAggregatedResults.model_validate_json(json_text(document))

    description = describe_results_error(excinfo.value)
    assert "<key>" in description
    assert_not_echoed([description])


def test_the_model_alone_keeps_the_last_of_two_equal_keys():
    """The model's own parse keeps one of two equal keys, so every reader checks
    the text first: two of the three scanner rows are gone with no word."""
    text = json_text_with_repeated_member(
        valid_results_document(),
        "/scanner_results",
        {"semgrep": {"status": "PASSED", "finding_count": 1}},
    )

    model = AshAggregatedResults.model_validate_json(text)

    assert row_names(model) == ["semgrep"]


def test_a_repeated_top_level_key_is_refused_by_name(tmp_path):
    text = json_text_with_repeated_member(
        valid_results_document(),
        "/scanner_results",
        {"semgrep": {"status": "PASSED", "finding_count": 1}},
    )
    path = _file(tmp_path, text)
    from automated_security_helper.utils.repeated_keys import RepeatedKeyError

    with pytest.raises(RepeatedKeyError) as excinfo:
        _read(path)

    assert_refusal(excinfo, RepeatedKeyError, "scanner_results", "at the top level")


def test_a_repeated_key_inside_the_sarif_run_is_refused_with_its_place(tmp_path):
    text = json_text_with_repeated_member(
        valid_results_document(), "/sarif/runs/0/results", []
    )
    path = _file(tmp_path, text)
    from automated_security_helper.utils.repeated_keys import RepeatedKeyError

    with pytest.raises(RepeatedKeyError) as excinfo:
        _read(path)

    assert_refusal(excinfo, RepeatedKeyError, "key 'results'", "/sarif/runs/0")


UNKNOWN_KEY_ROWS = {
    "one-top-level-key": ({"future_section": {"note": CANARY}}, ["future_section"]),
    "two-top-level-keys": (
        {"future_section": {"note": CANARY}, "later_section": [CANARY]},
        ["future_section", "later_section"],
    ),
}


@pytest.mark.parametrize(
    "extra, keys", list(UNKNOWN_KEY_ROWS.values()), ids=list(UNKNOWN_KEY_ROWS)
)
def test_a_top_level_key_the_model_does_not_define_is_named(
    tmp_path, capture, extra, keys
):
    document = valid_results_document()
    document.update(extra)
    path = _file(tmp_path, document)

    model = _read(path)

    _assert_siblings(model)
    assert "future_section" not in model.model_dump_json(by_alias=True)
    record = assert_ash_warning_naming(
        capture, "top-level", RESULTS_NAME, f"{len(keys)} top-level"
    )
    for key in keys:
        assert key in record.getMessage()
    assert_not_echoed(ash_messages(capture))


def test_a_key_in_a_refused_input_record_is_counted_and_the_file_named(
    tmp_path, capture
):
    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )
    path = _file(tmp_path, document)

    model = _read(path)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "Dropped 1 key", RESULTS_NAME)
    assert_not_echoed(ash_messages(capture))


def test_a_failed_input_record_with_an_unknown_kind_reads_as_a_tool_failure(tmp_path):
    document = valid_results_document()
    document["converter_results"]["archive"]["failed_inputs"] = [
        {"path": "n/a.ipynb", "reason": "it did not convert", "kind": "weird"}
    ]
    path = _file(tmp_path, document)

    model = _read(path)

    (failed,) = model.converter_results["archive"].failed_inputs
    assert failed.kind is FailureKind.TOOL
    _assert_siblings(model)


def test_the_document_check_returns_the_object_for_a_valid_text():
    from automated_security_helper.models.asharp_model import results_document

    document = results_document(json_text(valid_results_document()))

    assert isinstance(document, dict)
    assert list(document["scanner_results"]) == ROWS


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        cut_inside(json_text(valid_results_document()), '"middle finding"'),
        UNDECODABLE_UTF8,
        "[" * 100_000 + "]" * 100_000,
    ],
    ids=["not-json", "cut-short", "not-utf8", "nested-too-deep"],
)
def test_the_document_check_gives_nothing_for_text_the_model_refuses(text):
    from automated_security_helper.models.asharp_model import results_document

    assert results_document(text) is None


def test_the_document_check_refuses_a_repeated_key():
    from automated_security_helper.models.asharp_model import results_document
    from automated_security_helper.utils.repeated_keys import RepeatedKeyError

    text = json_text_with_repeated_member(
        valid_results_document(), "/scanner_results", {}
    )

    with pytest.raises(RepeatedKeyError):
        results_document(text)


def test_a_second_read_of_the_same_file_counts_and_says_nothing(tmp_path, capture):
    from automated_security_helper.models.asharp_model import (
        _DROPPED_RECORD_KEYS,
        results_document,
        warning_of_dropped_keys,
    )

    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )
    document["future_section"] = {}
    text = json_text(document)

    with warning_of_dropped_keys(
        tmp_path / RESULTS_NAME, results_document(text), said_before=True
    ) as context:
        AshAggregatedResults.model_validate_json(text, context=context)

    assert context[_DROPPED_RECORD_KEYS] == 1
    assert context["dropped_top_level_keys"] == 1
    assert_no_ash_warning(capture)


def test_results_that_name_no_file_are_said_to_name_none(capture):
    from automated_security_helper.models.asharp_model import (
        results_document,
        warning_of_dropped_keys,
    )

    document = valid_results_document()
    document["future_section"] = {}
    text = json_text(document)

    with warning_of_dropped_keys(None, results_document(text)) as context:
        AshAggregatedResults.model_validate_json(text, context=context)

    assert_ash_warning_naming(capture, "that name no file", "future_section")


def test_a_key_with_a_newline_is_shown_on_one_line(tmp_path, capture):
    document = valid_results_document()
    document["bad\nkey"] = {}
    path = _file(tmp_path, document)

    _read(path)

    (record,) = [
        r
        for r in capture.records
        if r.levelno >= logging.WARNING and "top-level" in r.getMessage()
    ]
    assert "\n" not in record.getMessage()
    assert "bad" in record.getMessage()


def test_each_run_whose_results_is_null_is_named_by_its_position(tmp_path, capture):
    """Two of the three runs write ``results`` as null: one line names both
    fields, in order, and the run that holds results is not named."""
    document = with_a_run_whose_results_are(None)
    document["sarif"]["runs"].append(
        {"tool": {"driver": {"name": "checkov"}}, "results": None}
    )
    path = _file(tmp_path, document)

    model = _read(path)

    record = assert_ash_warning_naming(
        capture,
        RESULTS_NAME,
        "sarif.runs[0].results, sarif.runs[2].results as null",
    )
    assert "sarif.runs[1].results" not in record.getMessage()
    assert rule_ids_of_every_run(model) == RULES
    assert_not_echoed(ash_messages(capture))


def test_a_null_results_member_is_said_for_results_that_name_no_file(capture):
    from automated_security_helper.models.asharp_model import warning_of_dropped_keys

    with warning_of_dropped_keys(None, with_a_run_whose_results_are(None)):
        pass

    assert_ash_warning_naming(
        capture, "Results that name no file", "sarif.runs[0].results", "null"
    )


def test_a_second_read_of_a_null_results_member_says_nothing(tmp_path, capture):
    from automated_security_helper.models.asharp_model import warning_of_dropped_keys

    document = with_a_run_whose_results_are(None)
    path = tmp_path / RESULTS_NAME

    with warning_of_dropped_keys(path, document, said_before=True):
        pass
    assert _null_lines(capture) == []

    with warning_of_dropped_keys(path, document):
        pass
    assert_ash_warning_naming(capture, RESULTS_NAME, "sarif.runs[0].results", "null")


ODD_DOCUMENTS = {
    "no-sarif": lambda doc: without_member(doc, "/sarif"),
    "sarif-null": lambda doc: with_value_at(doc, "/sarif", None),
    "runs-null": lambda doc: with_value_at(doc, "/sarif/runs", None),
    "runs-an-object": lambda doc: with_value_at(doc, "/sarif/runs", {}),
    "runs-hold-no-objects": lambda doc: with_value_at(
        doc, "/sarif/runs", [None, 5, "text", []]
    ),
    "results-left-out": lambda doc: without_member(doc, "/sarif/runs/0/results"),
}


@pytest.mark.parametrize(
    "mutate", list(ODD_DOCUMENTS.values()), ids=list(ODD_DOCUMENTS)
)
def test_a_document_with_no_null_results_member_names_none_and_never_fails(
    capture, mutate
):
    """The check reads the document before the model validates it: a shape the
    model refuses (runs that are not a list, a run that is not an object) is the
    model's to refuse, not a failure of the check, and a run that leaves
    ``results`` out is an empty one and is not named."""
    from automated_security_helper.models.asharp_model import warning_of_dropped_keys

    with warning_of_dropped_keys(None, mutate(valid_results_document())):
        pass

    assert_no_ash_warning(capture)
