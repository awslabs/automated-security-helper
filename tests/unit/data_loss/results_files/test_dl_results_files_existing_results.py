"""``ash scan --use-existing``: one results file, read twice, then reported on.

The file is read once to build the engine and again before the report phase. A
top-level key the model does not read, a key written twice, and results whose
rows record findings but hold no SARIF report must each be said, not dropped.
"""

import hashlib
from pathlib import Path

import pytest
import yaml

from automated_security_helper.core.enums import ExportFormat
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from automated_security_helper.models.vocab import FailureKind
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_warnings,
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


def _orchestrator(tmp_path: Path, results: Path) -> ASHScanOrchestrator:
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    return ASHScanOrchestrator.create(
        source_dir=source,
        output_dir=results.parent,
        existing_results_path=results,
        output_formats=[ExportFormat.YAML],
        config_overrides=["reporters.yaml.enabled=true"],
        show_progress=False,
        offline=True,
    )


def _report_from(tmp_path: Path, results: Path) -> str:
    _orchestrator(tmp_path, results).execute_scan(phases=["report"])
    return (results.parent / "reports" / "ash.yaml").read_text(encoding="utf-8")


def _results(tmp_path: Path, content) -> Path:
    return write_results(tmp_path / "out" / RESULTS_NAME, content)


def _assert_every_sibling_reported(yaml_text: str) -> dict:
    """Read the report as YAML and compare each family of siblings by identity.

    A name that appears anywhere in the text is not a sibling that survived: the
    scanner names are also in the recorded metadata and in every result, so a
    report that wrote no scanner rows would still hold them. The scanner rows are
    compared by the keys of ``scanner_results``, the rules by the ``ruleId`` of the
    results of every run and the refused inputs by their ``path``.

    The report writes each mapping with its keys sorted, so the scanner rows come
    out in name order and not in the order the results file wrote them: they are
    compared as sorted names, and a lost row or an extra one still differs. The
    rules and the refused inputs are lists, which the report writes in the order
    the file held them (the runs in order, and the results of each in order), so
    those two are compared in that order. A run whose ``results`` is null has no
    result to list."""
    document = yaml.safe_load(yaml_text)
    assert sorted(document["scanner_results"]) == sorted(ROWS)
    assert [
        result["ruleId"]
        for run in document["sarif"]["runs"]
        for result in run.get("results") or []
    ] == RULES
    assert [
        record["path"]
        for record in document["converter_results"]["archive"]["refused_inputs"]
    ] == REFUSED
    return document


def _top_level_lines(capture) -> list:
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if "top-level" in record.getMessage()
    ]


def _null_lines(capture) -> list:
    """The messages that say a run's ``results`` is written as null."""
    return [
        message
        for message in captured_messages(capture)
        if "runs[0].results" in message and "null" in message
    ]


def _counts_of_report(document: dict) -> dict:
    """What the report counts, read from its YAML: the SARIF results over every
    run, the scanner rows, the refused inputs and the counts of the summary (its
    timing left out, which is this run's own)."""
    stats = document["metadata"]["summary_stats"]
    return {
        "results": sum(
            len(run.get("results") or []) for run in document["sarif"]["runs"]
        ),
        "rows": len(document["scanner_results"]),
        "refused": len(document["converter_results"]["archive"]["refused_inputs"]),
        "summary": {
            name: value
            for name, value in stats.items()
            if name not in ("start", "end", "duration")
        },
    }


def test_the_valid_file_is_reported_with_every_sibling_and_no_warning(
    tmp_path, capture
):
    yaml_text = _report_from(tmp_path, _results(tmp_path, valid_results_document()))

    _assert_every_sibling_reported(yaml_text)
    assert_no_ash_warning(capture)


def test_a_top_level_key_is_named_once_over_the_whole_run(tmp_path, capture):
    document = with_member(
        valid_results_document(), "", "baseline_comparison", {"note": CANARY}
    )

    yaml_text = _report_from(tmp_path, _results(tmp_path, document))

    _assert_every_sibling_reported(yaml_text)
    lines = _top_level_lines(capture)
    assert len(lines) == 1, ash_messages(capture)
    assert "baseline_comparison" in lines[0] and RESULTS_NAME in lines[0]
    assert_not_echoed(ash_messages(capture))


def test_a_top_level_key_added_between_the_two_reads_is_named_by_the_second(
    tmp_path, capture
):
    from automated_security_helper.core.enums import ExecutionPhase

    results = _results(tmp_path, valid_results_document())
    orchestrator = _orchestrator(tmp_path, results)
    assert_no_ash_warning(capture)
    write_results(
        results,
        with_member(valid_results_document(), "", "late_section", {"note": CANARY}),
    )

    orchestrator.execute_scan(phases=[ExecutionPhase.REPORT])

    assert_ash_warning_naming(capture, "top-level", "late_section", RESULTS_NAME)


def test_a_run_whose_results_is_null_is_named_and_the_report_counts_stay(
    tmp_path, capture
):
    """The first run's ``results`` is written as null. The run reports every
    other element, names the field and the file, and counts what it counts for
    the same file with an empty list there, which it does not name."""
    null, empty = null_and_empty_documents()
    empty_report = _report_from(tmp_path / "empty", _results(tmp_path / "empty", empty))
    assert _null_lines(capture) == []

    yaml_text = _report_from(tmp_path / "null", _results(tmp_path / "null", null))

    assert_ash_warning_naming(capture, RESULTS_NAME, "sarif.runs[0].results", "null")
    document = _assert_every_sibling_reported(yaml_text)
    assert _counts_of_report(document) == _counts_of_report(
        yaml.safe_load(empty_report)
    )
    assert_not_echoed(ash_messages(capture))


def test_a_run_whose_results_is_null_is_named_once_over_the_two_reads(
    tmp_path, capture
):
    """The file is read at create and again before the report phase: the second
    read is of the same text, so the field is named by the first only."""
    null, _ = null_and_empty_documents()

    yaml_text = _report_from(tmp_path, _results(tmp_path, null))

    _assert_every_sibling_reported(yaml_text)
    lines = _null_lines(capture)
    assert len(lines) == 1, ash_messages(capture)
    assert RESULTS_NAME in lines[0]


def test_the_first_read_keeps_the_digest_of_the_text_it_said_everything_about(
    tmp_path,
):
    """The second read compares its text with this digest to know whether the
    first already said everything: a digest never set, or made over other text,
    would make it say the file's keys again, or stay silent about a new one."""
    results = _results(tmp_path, valid_results_document())

    orchestrator = _orchestrator(tmp_path, results)

    assert (
        orchestrator._existing_results_digest
        == hashlib.sha256(results.read_bytes()).hexdigest()
    )


SECOND_READ_REFUSALS = {
    "key-written-twice": (
        lambda: json_text_with_repeated_member(
            valid_results_document(),
            "/scanner_results",
            {"semgrep": {"status": "PASSED", "finding_count": 1}},
        ),
        "key 'scanner_results'",
    ),
    "cut": (
        lambda: cut_inside(json_text(valid_results_document()), '"middle finding"'),
        "Failed to load existing results",
    ),
}


@pytest.mark.parametrize(
    "rewritten, said",
    list(SECOND_READ_REFUSALS.values()),
    ids=list(SECOND_READ_REFUSALS),
)
def test_a_file_that_becomes_unreadable_between_the_two_reads_refuses_loudly(
    tmp_path, capture, rewritten, said
):
    """The file read cleanly at create. It is rewritten before the report phase
    reads it again, and that read is the one the report is made from: it refuses
    the run, says so at error level naming the cause, and writes no report."""
    from automated_security_helper.core.enums import ExecutionPhase
    from automated_security_helper.core.exceptions import ASHValidationError

    results = _results(tmp_path, valid_results_document())
    orchestrator = _orchestrator(tmp_path, results)
    assert_no_ash_warning(capture)
    write_results(results, rewritten())

    with pytest.raises(ASHValidationError) as excinfo:
        orchestrator.execute_scan(phases=[ExecutionPhase.REPORT])

    assert "Failed to load existing results" in str(excinfo.value)
    assert said in str(excinfo.value)
    record = assert_ash_warning_naming(capture, "Failed to load existing results", said)
    assert record.levelname == "ERROR"
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_a_key_in_a_refused_input_record_is_counted_once_over_the_run(
    tmp_path, capture
):
    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )

    yaml_text = _report_from(tmp_path, _results(tmp_path, document))

    _assert_every_sibling_reported(yaml_text)
    lines = [m for m in captured_messages(capture) if "Dropped 1 key" in m]
    assert len(lines) == 1, ash_messages(capture)
    assert RESULTS_NAME in lines[0]


REPEAT_ROWS = {
    "scanner-rows": (
        "/scanner_results",
        {"semgrep": {"status": "PASSED", "finding_count": 1}},
        "scanner_results",
    ),
    "sarif-results": ("/sarif/runs/0/results", [], "results"),
}


@pytest.mark.parametrize(
    "pointer, second, key", list(REPEAT_ROWS.values()), ids=list(REPEAT_ROWS)
)
def test_a_repeated_key_refuses_the_file_and_writes_no_report(
    tmp_path, pointer, second, key
):
    from automated_security_helper.core.exceptions import ASHValidationError

    text = json_text_with_repeated_member(valid_results_document(), pointer, second)
    results = _results(tmp_path, text)

    with pytest.raises(ASHValidationError) as excinfo:
        _report_from(tmp_path, results)

    assert "Failed to load existing results" in str(excinfo.value)
    assert f"key '{key}'" in str(excinfo.value)
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_a_cut_file_refuses_the_whole_run(tmp_path):
    from automated_security_helper.core.exceptions import ASHValidationError

    text = cut_inside(json_text(valid_results_document()), '"middle finding"')
    results = _results(tmp_path, text)

    with pytest.raises(ASHValidationError) as excinfo:
        _report_from(tmp_path, results)

    assert "Failed to load existing results" in str(excinfo.value)
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_a_scanner_row_of_the_wrong_type_refuses_the_whole_run(tmp_path):
    from automated_security_helper.core.exceptions import ASHValidationError

    document = valid_results_document()
    document["scanner_results"] = []
    results = _results(tmp_path, document)
    with pytest.raises(ASHValidationError) as excinfo:
        _report_from(tmp_path, results)

    assert "Failed to load existing results" in str(excinfo.value)
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_a_failed_input_of_an_unknown_kind_loads_as_a_tool_failure(tmp_path):
    document = valid_results_document()
    document["converter_results"]["archive"]["failed_inputs"] = [
        {"path": "n.ipynb", "reason": "did not convert", "kind": "weird"}
    ]

    yaml_text = _report_from(tmp_path, _results(tmp_path, document))

    report = _assert_every_sibling_reported(yaml_text)
    # The input is kept and its kind is the tool failure, the side that is never
    # accepted: a report that dropped the record, or kept the unknown word, fails.
    failed = report["converter_results"]["archive"]["failed_inputs"]
    assert [record["path"] for record in failed] == ["n.ipynb"]
    assert failed[0]["kind"] == FailureKind.TOOL.value
    assert "weird" not in yaml_text


def test_results_with_findings_in_the_rows_and_no_sarif_report_are_refused(tmp_path):
    from automated_security_helper.utils.inner_run_outcome import (
        ExistingResultsRefused,
    )

    document = without_member(valid_results_document(), "/sarif")
    results = _results(tmp_path, document)

    with pytest.raises(ExistingResultsRefused) as excinfo:
        _report_from(tmp_path, results)

    assert "holds no SARIF report" in str(excinfo.value)
    assert RESULTS_NAME in str(excinfo.value)
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_results_with_findings_in_the_rows_and_a_null_sarif_report_are_refused(
    tmp_path,
):
    """A `sarif` written as null is a key the file wrote that holds no report:
    the model's default report would stand in for it and the rows' findings
    would be reported as none."""
    from automated_security_helper.utils.inner_run_outcome import (
        ExistingResultsRefused,
    )

    document = valid_results_document()
    document["sarif"] = None
    results = _results(tmp_path, document)

    with pytest.raises(ExistingResultsRefused) as excinfo:
        _report_from(tmp_path, results)

    assert "holds no SARIF report" in str(excinfo.value)
    assert not (results.parent / "reports" / "ash.yaml").exists()


def test_a_null_sarif_report_is_counted_as_missing_and_a_real_one_is_not():
    """The two answers side by side on loaded results: a null report (the rows
    counting findings) is a problem, the same file with its report is not."""
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.utils.inner_run_outcome import (
        existing_results_problem,
    )

    with_report = AshAggregatedResults.model_validate(valid_results_document())
    document = valid_results_document()
    document["sarif"] = None
    with_null = AshAggregatedResults.model_validate(document)

    assert existing_results_problem(with_report) is None
    assert "holds no SARIF report" in (existing_results_problem(with_null) or "")


def test_results_with_no_findings_and_no_sarif_report_still_report(tmp_path):
    document = without_member(valid_results_document(), "/sarif")
    for row in document["scanner_results"].values():
        row["finding_count"] = 0
    document["additional_reports"] = {}

    yaml_text = _report_from(tmp_path, _results(tmp_path, document))

    # The rows are the report's own: the keys of scanner_results, not names that
    # the recorded metadata or a result would hold if every row were lost. The
    # report writes them in name order, so they are compared as sorted names.
    assert sorted(yaml.safe_load(yaml_text)["scanner_results"]) == sorted(ROWS)
