"""`explain_finding` with a finding id that names more than one finding."""

import json
from unittest.mock import patch

import pytest

from automated_security_helper.cli.mcp_tools import mcp_explain_finding
from automated_security_helper.models.flat_vulnerability import FlatVulnerability
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text

pytestmark = pytest.mark.unit

AMBIGUOUS = "sample-plugin-A1"


def _finding(finding_id: str, title: str, description: str) -> FlatVulnerability:
    return FlatVulnerability(
        id=finding_id,
        title=title,
        description=description,
        severity="HIGH",
        scanner="sample-plugin",
        scanner_type="SAST",
        rule_id=title,
    )


def _three(middle_id: str = AMBIGUOUS):
    return [
        _finding(AMBIGUOUS, "first title", "first description"),
        _finding(middle_id, "second title", "second description"),
        _finding("sample-plugin-C3", "third title", "third description"),
    ]


def _explain(findings, finding_id: str, tmp_path):
    with patch(
        "automated_security_helper.cli.mcp_tools._load_flat_vulns_for_explain",
        return_value=findings,
    ):
        return mcp_explain_finding(finding_id=finding_id, results_path=str(tmp_path))


def test_an_id_that_names_two_findings_is_refused_with_the_count(tmp_path):
    result = _explain(_three(), AMBIGUOUS, tmp_path)
    assert result["success"] is False, result
    assert result["operation"] == "explain_finding"
    for needle in (AMBIGUOUS, "2 findings", "ambiguous"):
        assert needle in result["error"], result["error"]
    assert "finding" not in result


def test_a_sibling_with_its_own_id_is_explained_whole(tmp_path):
    result = _explain(_three(), "sample-plugin-C3", tmp_path)
    assert result["success"] is True, result
    assert result["finding"]["title"] == "third title"
    assert result["finding"]["description"] == "third description"


def test_an_id_that_names_one_finding_is_explained(tmp_path):
    result = _explain(_three("sample-plugin-B2"), AMBIGUOUS, tmp_path)
    assert result["success"] is True, result
    assert result["finding"]["title"] == "first title"


def test_a_results_file_holding_a_list_is_refused_as_not_loadable(tmp_path):
    write_text(tmp_path / "ash_aggregated_results.json", json.dumps([1, 2, 3]))
    result = mcp_explain_finding(finding_id=AMBIGUOUS, results_path=str(tmp_path))
    assert result["success"] is False
    assert "Failed to load scan results" in result["error"]


def test_a_truncated_results_file_is_refused_as_not_loadable(tmp_path):
    write_text(tmp_path / "ash_aggregated_results.json", '{"metadata": {"project')
    result = mcp_explain_finding(finding_id=AMBIGUOUS, results_path=str(tmp_path))
    assert result["success"] is False
    assert "Failed to load scan results" in result["error"]


def test_a_results_file_that_does_not_decode_is_refused_as_not_loadable(tmp_path):
    (tmp_path / "ash_aggregated_results.json").write_bytes(
        b'{"x": "' + bytes([0xFF, 0xFE, 0xFA]) + b'"}'
    )
    result = mcp_explain_finding(finding_id=AMBIGUOUS, results_path=str(tmp_path))
    assert result["success"] is False
    assert "Failed to load scan results" in result["error"]


def test_a_missing_results_file_is_refused_naming_the_file(tmp_path):
    result = mcp_explain_finding(finding_id=AMBIGUOUS, results_path=str(tmp_path))
    assert result["success"] is False
    assert "Results file not found" in result["error"]


def test_an_unknown_id_is_reported_as_not_found(tmp_path):
    result = _explain(_three(), "no-such-id", tmp_path)
    assert result["success"] is False
    assert "not found" in result["error"]


def test_an_id_with_a_lone_surrogate_is_answered_without_a_crash(tmp_path):
    result = _explain(_three(), AMBIGUOUS + chr(0xD800), tmp_path)
    assert result["success"] is False
    assert CANARY not in result["error"]
