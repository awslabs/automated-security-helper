"""The model's own loaders: ``from_json`` and ``load_model``, and the commands that use them.

A results file given as text, as a dict, or as a path gets ONE element made
wrong. A repeated key refuses the read, the unread top-level keys and the keys a
record drops are named with the file, and every sibling survives.
"""

import json

import pytest
from typer.testing import CliRunner

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.utils.repeated_keys import RepeatedKeyError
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
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    REFUSED,
    RESULTS_NAME,
    ROWS,
    RULES,
    refused_paths,
    row_names,
    rule_ids,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit

RESULT_1 = "/sarif/runs/0/results/1"


def _assert_siblings(model):
    assert rule_ids(model) == RULES
    assert row_names(model) == ROWS
    assert refused_paths(model) == REFUSED


def test_the_valid_text_and_dict_load_with_every_sibling_and_no_warning(capture):
    document = valid_results_document()

    from_text = AshAggregatedResults.from_json(json_text(document))
    from_dict = AshAggregatedResults.from_json(document)

    _assert_siblings(from_text)
    _assert_siblings(from_dict)
    assert_no_ash_warning(capture)


def test_a_top_level_key_and_a_record_key_are_named_with_the_file(capture):
    document = with_member(
        valid_results_document(), "", "future_section", {"n": CANARY}
    )
    document = with_member(
        document, "/converter_results/archive/refused_inputs/1", "note", CANARY
    )

    model = AshAggregatedResults.from_json(json_text(document), source="agg.json")

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", "future_section", "agg.json")
    assert_ash_warning_naming(capture, "Dropped 1 key", "agg.json")
    assert_not_echoed(ash_messages(capture))


def test_a_read_with_no_file_says_the_results_name_none(capture):
    document = with_member(valid_results_document(), "", "future_section", {})

    AshAggregatedResults.from_json(document)

    assert_ash_warning_naming(capture, "that name no file", "future_section")


def test_a_repeated_key_in_the_text_refuses_the_read(capture):
    text = json_text_with_repeated_member(
        valid_results_document(), "/scanner_results", {}
    )

    with pytest.raises(RepeatedKeyError) as excinfo:
        AshAggregatedResults.from_json(text)

    assert_refusal(excinfo, RepeatedKeyError, "scanner_results", "at the top level")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda doc: with_value_at(doc, "/scanner_results", []),
        lambda doc: with_value_at(doc, RESULT_1 + "/level", "critical"),
        lambda doc: with_value_at(
            doc, RESULT_1 + "/locations/0/physicalLocation/region/startLine", 0
        ),
        lambda doc: with_value_at(doc, "/metadata/project_name", ""),
    ],
    ids=["wrong-type", "bad-enum", "out-of-range", "empty-field"],
)
def test_a_wrong_element_refuses_the_text(mutate):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        AshAggregatedResults.from_json(json_text(mutate(valid_results_document())))


# --- load_model ---------------------------------------------------------------


def test_load_model_of_an_absent_file_gives_none(tmp_path):
    assert AshAggregatedResults.load_model(tmp_path / RESULTS_NAME) is None


def test_load_model_reads_every_sibling_with_no_warning(tmp_path, capture):
    path = write_results(tmp_path / RESULTS_NAME, valid_results_document())

    model = AshAggregatedResults.load_model(path)

    _assert_siblings(model)
    assert_no_ash_warning(capture)


def test_load_model_refuses_a_repeated_key_and_names_its_place(tmp_path):
    text = json_text_with_repeated_member(
        valid_results_document(), "/sarif/runs/0/results", []
    )
    path = write_results(tmp_path / RESULTS_NAME, text)

    with pytest.raises(RepeatedKeyError) as excinfo:
        AshAggregatedResults.load_model(path)

    assert_refusal(excinfo, RepeatedKeyError, "key 'results'", "/sarif/runs/0")


def test_load_model_names_a_top_level_key_with_the_file(tmp_path, capture):
    document = with_member(valid_results_document(), "", "future_section", [CANARY])
    path = write_results(tmp_path / RESULTS_NAME, document)

    model = AshAggregatedResults.load_model(path)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", "future_section", RESULTS_NAME)
    assert_not_echoed(ash_messages(capture))


def test_load_model_raises_for_a_cut_file(tmp_path):
    text = cut_inside(json_text(valid_results_document()), '"middle finding"')
    path = write_results(tmp_path / RESULTS_NAME, text)

    with pytest.raises(json.JSONDecodeError):
        AshAggregatedResults.load_model(path)


def test_load_model_raises_for_a_file_that_is_not_utf8(tmp_path):
    data = json_text(valid_results_document()).encode("utf-8")
    path = write_results(
        tmp_path / RESULTS_NAME,
        data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8),
    )

    with pytest.raises(UnicodeDecodeError):
        AshAggregatedResults.load_model(path)


# --- ash inspect findings ----------------------------------------------------


def _inspect(tmp_path, content):
    from automated_security_helper.cli.main import app

    out = tmp_path / "out"
    if content is not None:
        write_results(out / RESULTS_NAME, content)
    out.mkdir(parents=True, exist_ok=True)
    return CliRunner().invoke(app, ["inspect", "findings", "--output-dir", str(out)])


@pytest.mark.parametrize(
    "content",
    [
        with_value_at(valid_results_document(), "/scanner_results", []),
        cut_inside(json_text(valid_results_document()), '"middle finding"'),
        json_text(valid_results_document())
        .encode("utf-8")
        .replace(b"middle finding", b"middle " + UNDECODABLE_UTF8),
        json_text_with_repeated_member(
            valid_results_document(), "/scanner_results", {}
        ),
    ],
    ids=["wrong-type", "cut", "not-utf8", "repeated-key"],
)
def test_inspect_findings_refuses_a_file_it_cannot_read_as_one_document(
    tmp_path, content
):
    result = _inspect(tmp_path, content)

    assert result.exit_code == 1, result.output
    assert "Error loading model or report" in result.output


def test_inspect_findings_names_a_missing_results_file(tmp_path):
    result = _inspect(tmp_path, None)

    assert result.exit_code == 1, result.output
    assert "No model or report file available" in result.output
