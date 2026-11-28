"""One poll of a large aggregated results file, read through both progress views.

A progress poll reads the aggregated results file more than once, and every
read refuses a repeated key, which costs a call per JSON object. These cases
read one large file the way a poll does and check what is read; the cost is the
call-phase duration of the two cases, taken from the run's report, so there is
no timing assertion here.
"""

import json

import pytest

from automated_security_helper.core.resource_management import scan_tracking

pytestmark = pytest.mark.unit

RESULTS_PER_SCANNER = {"bandit": 8000, "semgrep": 7000, "grype": 5000}
TOTAL_RESULTS = sum(RESULTS_PER_SCANNER.values())


def _document() -> dict:
    results = []
    for scanner, count in RESULTS_PER_SCANNER.items():
        for index in range(count):
            results.append(
                {
                    "ruleId": f"{scanner}-rule-{index % 50}",
                    "level": "warning",
                    "message": {"text": f"finding {index}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f"src/file_{index}.py"},
                                "region": {"startLine": index % 400 + 1},
                            }
                        }
                    ],
                    "properties": {"scanner_name": scanner},
                }
            )
    return {
        "scanner_results": {
            scanner: {"status": "PASSED", "excluded": False}
            for scanner in RESULTS_PER_SCANNER
        },
        "sarif": {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ash"}}, "results": results}],
        },
    }


@pytest.fixture(scope="module")
def large_output(tmp_path_factory):
    out = tmp_path_factory.mktemp("large_results") / "ash_output"
    out.mkdir()
    (out / "ash_aggregated_results.json").write_text(
        json.dumps(_document()), encoding="utf-8"
    )
    return out


def test_one_poll_reads_every_scanner_of_a_large_file_through_both_views(
    large_output,
):
    """One poll's two reads of the 20,000-result file. The status summary lists
    every scanner with its status and skips none. The progress view gives every
    scanner its status and its finding count, and the scan its total, as the file
    holds them."""
    summary = scan_tracking.summarize_scanner_statuses(large_output)
    scan = scan_tracking.create_scan_progress_from_files("scan-1", large_output)

    assert set(summary["scanner_statuses"]) == set(RESULTS_PER_SCANNER)
    assert all(
        row["status"] == "PASSED" for row in summary["scanner_statuses"].values()
    )
    assert summary["skipped_scanners"] == []
    assert scan.status == "completed"
    assert set(scan.scanners) == set(RESULTS_PER_SCANNER)
    for scanner, count in RESULTS_PER_SCANNER.items():
        progress = scan.scanners[scanner]["source"]
        assert progress.status.value == "completed"
        assert progress.finding_count == count
    assert scan.total_findings == TOTAL_RESULTS


def test_the_standard_library_parses_the_same_file_for_comparison(large_output):
    """The plain parse of the same text, as the baseline for the duration of the
    case above."""
    text = (large_output / "ash_aggregated_results.json").read_text(encoding="utf-8")
    document = json.loads(text)
    assert len(document["sarif"]["runs"][0]["results"]) == TOTAL_RESULTS
