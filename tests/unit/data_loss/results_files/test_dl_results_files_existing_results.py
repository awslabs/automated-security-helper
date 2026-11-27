"""``ash scan --use-existing``: one results file, read twice, then reported on.

The file is read once to build the engine and again before the report phase. A
top-level key the model does not read, a key written twice, and results whose
rows record findings but hold no SARIF report must each be said, not dropped.
"""

from pathlib import Path

import pytest

from automated_security_helper.core.enums import ExportFormat
from automated_security_helper.core.orchestrator import ASHScanOrchestrator
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text_with_repeated_member,
    with_member,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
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


def _assert_every_sibling_reported(yaml_text: str) -> None:
    for rule in RULES:
        assert rule in yaml_text, rule
    for row in ROWS:
        assert row in yaml_text, row
    for path in REFUSED:
        assert path in yaml_text, path


def _top_level_lines(capture) -> list:
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if "top-level" in record.getMessage()
    ]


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
    lines = [m for m in ash_messages(capture) if "Dropped 1 key" in m]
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

    text = (
        write_results(tmp_path / "full.json", valid_results_document())
        .read_text("utf-8")
        .split('"middle finding"')[0]
    )
    results = _results(tmp_path, text)

    with pytest.raises(ASHValidationError) as excinfo:
        _report_from(tmp_path, results)

    assert "Failed to load existing results" in str(excinfo.value)


def test_a_scanner_row_of_the_wrong_type_refuses_the_whole_run(tmp_path):
    from automated_security_helper.core.exceptions import ASHValidationError

    document = valid_results_document()
    document["scanner_results"] = []
    with pytest.raises(ASHValidationError) as excinfo:
        _report_from(tmp_path, _results(tmp_path, document))

    assert "Failed to load existing results" in str(excinfo.value)


def test_a_failed_input_of_an_unknown_kind_loads_as_a_tool_failure(tmp_path):
    document = valid_results_document()
    document["converter_results"]["archive"]["failed_inputs"] = [
        {"path": "n.ipynb", "reason": "did not convert", "kind": "weird"}
    ]

    yaml_text = _report_from(tmp_path, _results(tmp_path, document))

    _assert_every_sibling_reported(yaml_text)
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

    for row in ROWS:
        assert row in yaml_text
