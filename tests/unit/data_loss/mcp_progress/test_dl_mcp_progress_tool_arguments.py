"""The result filters and the severity threshold refuse an unknown name by name.

A filter or threshold that the server cannot match to a known scanner, severity
or level is refused with the unknown name and the valid ones, never read as
"no filter" and never silently dropped, except where the rule is documented.
"""

import asyncio
import copy
from unittest.mock import AsyncMock

import pytest

from automated_security_helper.cli import mcp_server
from automated_security_helper.core.resource_management.error_handling import (
    validate_severity_threshold,
)
from automated_security_helper.core.resource_management.result_filters import (
    ResultFilterInputError,
    apply_content_filters,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    client_texts,
    fake_context,
)

pytestmark = pytest.mark.unit

RESULTS = {
    "raw_results": {
        "scanner_results": {
            "bandit": {"status": "PASSED"},
            "semgrep": {"status": "FAILED"},
            "grype": {"status": "PASSED"},
        }
    }
}


def scanners_kept(results):
    return set(results["raw_results"]["scanner_results"])


def test_an_unknown_severity_is_refused_by_name():
    with pytest.raises(ResultFilterInputError) as refusal:
        apply_content_filters(copy.deepcopy(RESULTS), None, "high,hihg")
    assert "Unknown severity name(s) hihg" in str(refusal.value)


def test_an_unknown_scanner_is_refused_by_name_with_the_scans_own_names():
    with pytest.raises(ResultFilterInputError) as refusal:
        apply_content_filters(copy.deepcopy(RESULTS), "bandit,banditt", None)
    text = str(refusal.value)
    assert "Unknown scanner name(s) banditt" in text
    # One phrase, not a name at a time: "bandit" is inside "banditt", so a check
    # for the name alone passes on the misspelling the refusal is about.
    assert "the scan's scanners are bandit, grype, semgrep" in text


def test_a_filter_of_separators_only_is_no_filter():
    kept = apply_content_filters(copy.deepcopy(RESULTS), " , ", None)
    assert scanners_kept(kept) == {"bandit", "semgrep", "grype"}


def test_a_document_that_names_no_scanner_cannot_check_a_scanner_filter(capture):
    """The filter is recorded as asked and nothing is said: with no scanner name
    in the document there is nothing to check it against."""
    kept = apply_content_filters({"raw_results": {}}, "banditt", None)
    assert kept == {"raw_results": {}, "_content_filters": {"scanners": ["banditt"]}}
    assert_no_ash_warning(capture)


def call_tool(monkeypatch, **arguments):
    monkeypatch.delenv("ASH_MCP_TRANSPORT", raising=False)
    monkeypatch.setattr(
        mcp_server,
        "mcp_get_scan_results",
        AsyncMock(return_value=copy.deepcopy(RESULTS)),
    )
    ctx = fake_context()
    reply = asyncio.run(mcp_server.get_scan_results(ctx, output_dir="/x", **arguments))
    return ctx, reply


def test_an_unknown_filter_level_returns_the_full_results_and_says_so(monkeypatch):
    ctx, reply = call_tool(monkeypatch, filter_level="summry")
    assert reply == RESULTS
    assert any(
        "Unknown filter_level 'summry'" in text for text in client_texts(ctx, "warning")
    )


def test_the_tool_answers_a_filter_refusal_as_a_named_error(monkeypatch):
    ctx, reply = call_tool(monkeypatch, severities="hihg")
    assert reply["success"] is False
    assert reply["error_type"] == "ResultFilterInputError"
    assert "hihg" in reply["error"]
    assert len(ctx.error.await_args_list) == 1


def test_an_empty_threshold_is_refused():
    assert "Severity threshold cannot be empty" in str(validate_severity_threshold(""))


def test_a_threshold_that_is_not_text_is_refused():
    refusal = validate_severity_threshold(5)  # type: ignore[arg-type]
    assert "Severity threshold must be a string, got int" in str(refusal)


def test_an_unknown_threshold_is_refused_by_name():
    refusal = validate_severity_threshold("HIHG")
    assert "Invalid severity threshold: 'HIHG'" in str(refusal)


def test_a_lower_case_threshold_is_accepted():
    assert validate_severity_threshold("high") is None
