# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""explain_finding, diff_scan_results and suggest_suppression read a results file that
holds a notice another ASH version wrote.

Why these tests exist
---------------------
The three tools read a results file that another run wrote: an output directory's
``ash_aggregated_results.json``, or the before and after files a caller names. They read
it with the model's own ``from_json``, which validates with no context, so one support
notice that this version of ASH cannot read (a later ASH wrote a moment or a fact it does
not know) refused the whole file, and the tool answered "Failed to load scan results" or
"Failed to parse result file". ``ash report`` reads the same file with the context of
``warning_of_dropped_keys`` and drops that notice. The tools now read as it does.

The tools are called as a client calls them, with the path of the file, and the file holds
a notice this version cannot read beside one it can read. Each test states the assertion
that fails at the base. The controls hold both before and after: a file whose notices all
read says nothing of a drop, and a file that is not JSON is still refused by each tool.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.cli.mcp.profile_registry import (
    clear_all_session_state,
    clear_profile_registry,
)
from automated_security_helper.cli.mcp_tools import (
    mcp_diff_scan_results,
    mcp_explain_finding,
    mcp_suggest_suppression,
)
from tests.unit.models._support_notice_helpers import cpu_notice, sandbox_notice

pytestmark = pytest.mark.unit

FINDING_ID = "bandit-B101-assert"
TITLE = "Use of assert detected"

#: A moment, and a fact, that a later ASH could add and this version does not know.
UNKNOWN_MOMENT = "after-the-scan"
UNKNOWN_FACT = "kernel_lockdown"


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    clear_profile_registry()
    clear_all_session_state()
    yield
    clear_profile_registry()
    clear_all_session_state()


def _readable() -> dict[str, Any]:
    return sandbox_notice().model_dump(mode="json")


def _with_a_moment_this_version_does_not_know() -> dict[str, Any]:
    return {**cpu_notice().model_dump(mode="json"), "raised": UNKNOWN_MOMENT}


def _with_a_fact_this_version_does_not_declare() -> dict[str, Any]:
    notice = cpu_notice().model_dump(mode="json")
    notice["facts"] = {**notice["facts"], UNKNOWN_FACT: "integrity-mode"}
    return notice


#: Each way a notice can be one this version cannot read whole, or can read once a fact
#: of it is left out, with what the warning of the read says of it.
UNREADABLE = {
    "a moment this version does not know": (
        _with_a_moment_this_version_does_not_know(),
        "Dropped 1 support notice that this version of ASH cannot read",
    ),
    "a fact this version does not declare": (
        _with_a_fact_this_version_does_not_declare(),
        "Dropped 1 fact of a support notice that this version of ASH does not declare",
    ),
}


#: The one finding a results file holds when it holds any: a bandit report entry.
_FINDING = {
    "id": "B101-assert",
    "title": TITLE,
    "description": "Use of assert statement detected",
    "severity": "MEDIUM",
    "type": "SAST",
    "rule_id": "B101",
    "file_path": "src/app.py",
    "line_start": 42,
    "line_end": 42,
}


def _aggregated(notices: list[Any], *, finding: bool) -> dict[str, Any]:
    """A results document that holds ``notices`` and, when asked, one finding."""
    return {
        "metadata": {
            "scan_id": "test-scan",
            "scan_timestamp": "2026-01-01T00:00:00+00:00",
            "summary_stats": {
                "critical": 0,
                "high": 0,
                "medium": 1 if finding else 0,
                "low": 0,
                "info": 0,
                "suppressed": 0,
            },
            "support_notices": notices,
        },
        "sarif": {"version": "2.1.0", "runs": []},
        "additional_reports": {"bandit": [_FINDING]} if finding else {},
        "scanner_results": {},
    }


def _written(directory: Path, notices: list[Any], *, finding: bool = True) -> Path:
    """The results file of ``directory``, holding ``notices``."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "ash_aggregated_results.json"
    path.write_text(json.dumps(_aggregated(notices, finding=finding)), encoding="utf-8")
    return path


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped a support notice or a fact of one."""
    return [
        record.getMessage()
        for record in capture.records
        if "support notice" in record.getMessage()
    ]


@pytest.mark.parametrize("unreadable, said", UNREADABLE.values(), ids=list(UNREADABLE))
def test_explain_finding_answers_over_a_file_that_holds_a_notice_it_cannot_read(
    tmp_path, capture, unreadable, said
):
    path = _written(tmp_path, [unreadable, _readable()])

    result = mcp_explain_finding(FINDING_ID, results_path=str(path))

    # Red at the base: {"success": False, "error": "Failed to load scan results: ..."}.
    assert result.get("success") is True, result
    assert result["finding"]["title"] == TITLE, result
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert said in dropped[0], dropped[0]
    assert str(path) in dropped[0], dropped[0]


@pytest.mark.parametrize("unreadable, said", UNREADABLE.values(), ids=list(UNREADABLE))
def test_suggest_suppression_answers_over_a_file_that_holds_a_notice_it_cannot_read(
    tmp_path, capture, unreadable, said
):
    path = _written(tmp_path, [unreadable, _readable()])

    result = mcp_suggest_suppression(FINDING_ID, results_path=str(path))

    # Red at the base: {"success": False, "error": "Failed to parse results file: ..."}.
    assert result.get("success") is True, result
    assert result["json"]["rule_id"] == "B101", result
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert said in dropped[0], dropped[0]
    assert str(path) in dropped[0], dropped[0]


@pytest.mark.parametrize("holder", ["before", "after", "both"])
def test_diff_scan_results_reads_both_files_whichever_one_holds_the_notice(
    tmp_path, capture, holder
):
    """Each of the two reads passes the context: a tool that fixed one still fails here."""
    unreadable = _with_a_moment_this_version_does_not_know()
    before = _written(
        tmp_path / "before",
        [unreadable, _readable()] if holder != "after" else [_readable()],
    )
    after = _written(
        tmp_path / "after",
        [unreadable, _readable()] if holder != "before" else [_readable()],
        finding=False,
    )

    result = mcp_diff_scan_results(str(before), str(after))

    # Red at the base: {"success": False, "error": "Failed to parse result file: ..."}.
    assert "error" not in result, result
    assert [entry["id"] for entry in result["resolved"]] == [FINDING_ID], result
    assert result["new"] == [] and result["severity_changed"] == [], result
    dropped = _dropped(capture)
    holding = {"before": [before], "after": [after], "both": [before, after]}[holder]
    assert len(dropped) == len(holding), dropped
    for path in holding:
        assert sum(str(path) in message for message in dropped) == 1, dropped


def test_control_each_tool_answers_a_file_whose_notices_all_read_and_says_nothing(
    tmp_path, capture
):
    path = _written(tmp_path, [cpu_notice().model_dump(mode="json"), _readable()])

    explained = mcp_explain_finding(FINDING_ID, results_path=str(path))
    suggested = mcp_suggest_suppression(FINDING_ID, results_path=str(path))
    compared = mcp_diff_scan_results(str(path), str(path))

    assert explained.get("success") is True, explained
    assert suggested.get("success") is True, suggested
    assert "error" not in compared, compared
    assert _dropped(capture) == []


def test_control_a_file_that_is_not_json_is_still_refused_by_each_tool(tmp_path):
    path = tmp_path / "ash_aggregated_results.json"
    path.write_text("this is not json", encoding="utf-8")

    explained = mcp_explain_finding(FINDING_ID, results_path=str(path))
    suggested = mcp_suggest_suppression(FINDING_ID, results_path=str(path))
    compared = mcp_diff_scan_results(str(path), str(path))

    assert explained["success"] is False, explained
    assert "Failed to load scan results" in explained["error"], explained
    assert suggested["success"] is False, suggested
    assert "Failed to parse results file" in suggested["error"], suggested
    assert compared["success"] is False, compared
    assert "Failed to parse result file" in compared["error"], compared
