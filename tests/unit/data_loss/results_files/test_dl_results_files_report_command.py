"""``ash report`` and the other commands that read one results file.

A valid results file with three findings, three scanner rows and three refused
inputs gets ONE element made wrong. The command either refuses the whole file
and says where, or reports on every sibling and names what it ignored.
"""

import sys

import pytest
import yaml
from typer.testing import CliRunner

from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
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
    REFUSED,
    RESULTS_NAME,
    ROWS,
    RULES,
    null_and_empty_documents,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit

RESULT_1 = "/sarif/runs/0/results/1"
REFUSAL = "Could not read the scan results in"


def _report(tmp_path, content, *extra):
    from automated_security_helper.cli.main import app

    output_dir = tmp_path / "out"
    write_results(output_dir / RESULTS_NAME, content)
    return CliRunner().invoke(
        app,
        ["report", "--format", "yaml", "--output-dir", str(output_dir), *extra],
    )


def _assert_reported_on_every_sibling(result):
    assert result.exit_code == 0, result.output
    for rule in RULES:
        assert rule in result.stdout, rule
    for row in ROWS:
        assert row in result.stdout, row
    for path in REFUSED:
        assert path in result.stdout, path


def _null_lines(capture) -> list:
    """The messages that say a run's ``results`` is written as null."""
    return [
        message
        for message in captured_messages(capture)
        if "runs[0].results" in message and "null" in message
    ]


def _rule_ids_of_every_run(document: dict) -> list:
    return [
        result["ruleId"]
        for run in document["sarif"]["runs"]
        for result in run.get("results") or []
    ]


def _refused_paths(document: dict) -> list:
    return [
        record["path"]
        for record in document["converter_results"]["archive"]["refused_inputs"]
    ]


def _counts(document: dict) -> dict:
    """What the printed report counts: the SARIF results over every run, the
    scanner rows and the refused inputs."""
    return {
        "results": len(_rule_ids_of_every_run(document)),
        "rows": len(document["scanner_results"]),
        "refused": len(_refused_paths(document)),
    }


def test_the_valid_file_is_reported_with_every_sibling_and_no_warning(
    tmp_path, capture
):
    result = _report(tmp_path, valid_results_document())

    _assert_reported_on_every_sibling(result)
    assert_no_ash_warning(capture)


def test_a_run_whose_results_is_null_is_named_and_the_report_counts_stay(
    tmp_path, capture
):
    """The first run's ``results`` is written as null. The command names the field
    and the file, reports every other element, and counts what it counts for the
    same file with an empty list there, which it does not name."""
    null, empty = null_and_empty_documents()
    reported_empty = _report(tmp_path / "empty", empty)
    assert reported_empty.exit_code == 0, reported_empty.output
    assert _null_lines(capture) == []

    result = _report(tmp_path / "null", null)

    assert_ash_warning_naming(capture, RESULTS_NAME, "sarif.runs[0].results", "null")
    assert result.exit_code == 0, result.output
    document = yaml.safe_load(result.stdout)
    assert _rule_ids_of_every_run(document) == RULES
    assert sorted(document["scanner_results"]) == sorted(ROWS)
    assert _refused_paths(document) == REFUSED
    assert _counts(document) == _counts(yaml.safe_load(reported_empty.stdout))
    assert_not_echoed(ash_messages(capture))


REFUSED_ROWS = {
    "wrong-type": (
        lambda doc: with_value_at(doc, "/scanner_results", []),
        "scanner_results",
    ),
    "missing-field": (
        lambda doc: without_member(doc, RESULT_1 + "/message"),
        "sarif.runs[0].results[1].message",
    ),
    "bad-enum": (
        lambda doc: with_value_at(doc, RESULT_1 + "/level", "critical"),
        "sarif.runs[0].results[1].level",
    ),
    "out-of-range": (
        lambda doc: with_member(doc, RESULT_1, "rank", 150),
        "sarif.runs[0].results[1].rank",
    ),
}


@pytest.mark.parametrize(
    "mutate, locator", list(REFUSED_ROWS.values()), ids=list(REFUSED_ROWS)
)
def test_a_wrong_element_refuses_the_file_and_reports_nothing(
    tmp_path, mutate, locator
):
    result = _report(tmp_path, mutate(valid_results_document()))

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    assert locator in result.output
    assert RULES[0] not in result.stdout


def test_a_lone_surrogate_refuses_the_file(tmp_path):
    text = json_text_with_lone_surrogate_at(
        valid_results_document(), RESULT_1 + "/message/text"
    )

    result = _report(tmp_path, text)

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    assert_not_echoed([result.output])


def test_bytes_that_are_not_utf8_refuse_the_file_by_offset(tmp_path):
    data = json_text(valid_results_document()).encode("utf-8")
    data = data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8 + b"finding")

    result = _report(tmp_path, data)

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    assert "not UTF-8 at byte offset" in result.output


def test_a_cut_text_refuses_the_file_with_its_position(tmp_path):
    text = cut_inside(json_text(valid_results_document()), '"middle finding"')

    result = _report(tmp_path, text)

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    assert "line" in result.output and "column" in result.output


REPEAT_ROWS = {
    "scanner-rows": (
        "/scanner_results",
        {"semgrep": {"status": "PASSED", "finding_count": 1}},
        ["key 'scanner_results'", "at the top level"],
    ),
    "sarif-results": (
        "/sarif/runs/0/results",
        [],
        ["key 'results'", "/sarif/runs/0"],
    ),
}


@pytest.mark.parametrize(
    "pointer, second, needles", list(REPEAT_ROWS.values()), ids=list(REPEAT_ROWS)
)
def test_a_repeated_key_refuses_the_file_and_names_it(
    tmp_path, pointer, second, needles
):
    text = json_text_with_repeated_member(valid_results_document(), pointer, second)

    result = _report(tmp_path, text)

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    for needle in needles:
        assert needle in result.output, needle
    assert RULES[0] not in result.stdout


def test_a_top_level_key_the_model_does_not_read_is_named(tmp_path, capture):
    document = with_member(
        valid_results_document(), "", "future_section", {"note": CANARY}
    )

    result = _report(tmp_path, document)

    _assert_reported_on_every_sibling(result)
    assert_ash_warning_naming(capture, "top-level", "future_section", RESULTS_NAME)
    assert_not_echoed(ash_messages(capture))
    assert CANARY not in result.output


def test_a_key_in_a_refused_input_record_is_counted_and_the_file_named(
    tmp_path, capture
):
    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )

    result = _report(tmp_path, document)

    _assert_reported_on_every_sibling(result)
    assert_ash_warning_naming(capture, "Dropped 1 key", RESULTS_NAME)
    assert CANARY not in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_linked_output_directory_is_refused_before_the_results_are_read(tmp_path):
    """The directory the link names holds a results file that is cut, so a
    command that read it first would refuse it as unreadable, exit 1. The
    refusal of the link comes first: exit 3, and no read refusal."""
    from automated_security_helper.cli.main import app

    real = tmp_path / "real-out"
    write_results(
        real / RESULTS_NAME,
        cut_inside(json_text(valid_results_document()), '"middle finding"'),
    )
    link = tmp_path / "out"
    link.symlink_to(real, target_is_directory=True)

    result = CliRunner().invoke(
        app, ["report", "--format", "yaml", "--output-dir", str(link)]
    )

    assert result.exit_code == 3, result.output
    assert REFUSAL not in result.output
    assert RULES[0] not in result.stdout


def test_ash_results_report_refuses_a_wrong_element_as_ash_report_does(tmp_path):
    from automated_security_helper.cli.main import app

    output_dir = tmp_path / "out"
    write_results(
        output_dir / RESULTS_NAME,
        with_value_at(valid_results_document(), "/scanner_results", []),
    )

    result = CliRunner().invoke(
        app,
        ["results", "report", "--format", "yaml", "--output-dir", str(output_dir)],
    )

    assert result.exit_code == 1, result.output
    assert REFUSAL in result.output
    assert "scanner_results" in result.output
