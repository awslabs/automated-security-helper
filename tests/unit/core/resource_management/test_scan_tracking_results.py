#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for scan_tracking's file-reading and result-assembly paths.

scan_tracking derives scan state from what is on disk rather than from events,
so its untested surface was mostly the disk shapes that are not the happy one:
a scanner directory holding a stray file, an aggregated results file that is
half-written, a results document whose scanner_results is the wrong type.

Every fixture here is a real file under tmp_path. These functions branch on
Path.exists(), Path.is_dir() and json.loads, so a mocked filesystem would be
testing the mock; and each function also has a "caller passed None" branch that
resolves against the process working directory, which only monkeypatch.chdir can
exercise honestly.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.core.resource_management.exceptions import (
    MCPResourceError,
)
from automated_security_helper.core.resource_management.scan_tracking import (
    create_scan_progress_from_files,
    find_scanner_result_files,
    get_scan_progress_info,
    get_scan_results,
    get_scan_results_with_error_handling,
    get_scanner_progress,
    parse_aggregated_results,
    parse_scanner_result_file,
    resolve_output_directory,
    summarize_scanner_statuses,
    validate_output_directory,
)
from automated_security_helper.utils.log import ASHLogger

pytestmark = pytest.mark.unit

_MODULE = "automated_security_helper.core.resource_management.scan_tracking"
_RESULTS_FILE = "ash_aggregated_results.json"
_CUT_FILE_TEXT = "does not parse as a whole document yet (still being written)"


def _aggregated_doc(**extra):
    """A results document that AshAggregatedResults accepts."""
    doc = {
        "scanner_results": {
            "bandit": {
                "status": "PASSED",
                "finding_count": 2,
                "severity_counts": {
                    "critical": 0,
                    "high": 1,
                    "medium": 1,
                    "low": 0,
                    "info": 0,
                    "suppressed": 0,
                },
            }
        }
    }
    doc.update(extra)
    return doc


def _write_results(output_dir: Path, doc) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / _RESULTS_FILE
    path.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    return path


def _write_scanner_result(output_dir: Path, scanner: str, target: str, doc) -> Path:
    target_dir = output_dir / "scanners" / scanner / target
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / "ASH.ScanResults.json"
    path.write_text(json.dumps(doc))
    return path


class TestFindScannerResultFiles:
    def test_stray_files_beside_scanner_directories_are_ignored(self, tmp_path):
        """Only directories are walked, at both the scanner and target levels."""
        out = tmp_path / "ash_output"
        _write_scanner_result(out, "bandit", "source", {"scanner_name": "bandit"})
        (out / "scanners" / "README.txt").write_text("not a scanner")
        (out / "scanners" / "bandit" / "notes.txt").write_text("not a target")

        found = find_scanner_result_files(out)

        assert set(found) == {"bandit"}
        assert set(found["bandit"]) == {"source"}

    def test_a_target_directory_without_a_result_file_is_omitted(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_scanner_result(out, "bandit", "source", {"scanner_name": "bandit"})
        (out / "scanners" / "bandit" / "converted").mkdir()

        found = find_scanner_result_files(out)

        assert set(found["bandit"]) == {"source"}

    def test_a_missing_scanners_directory_yields_nothing(self, tmp_path):
        assert find_scanner_result_files(tmp_path / "ash_output") == {}


class TestGetScannerProgress:
    def test_an_unparseable_result_file_reads_as_nothing_found_yet(self, tmp_path):
        """A file that is not a JSON object is a scanner that has not finished
        writing (_read_scanner_result_document): nothing is counted from it,
        its target is not a completed one (create_scan_progress_from_files
        reports the same file as running, and the two views used to disagree),
        and the file is named once in a warning, as the per-file reader both
        progress paths share decides. It used to be read through
        parse_scanner_result_file and warned about; patching that name no
        longer reaches the read."""
        out = tmp_path / "ash_output"
        path = _write_scanner_result(
            out, "bandit", "source", {"scanner_name": "bandit"}
        )
        path.write_text('{"scanner_name": "bandit", "finding_count": 3, "sta')

        with patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger:
            progress = get_scanner_progress(out)

        assert progress["bandit"]["findings"] == []
        assert progress["bandit"]["finding_count"] == 0
        assert progress["bandit"]["targets_completed"] == []
        assert progress["bandit"]["targets_count"] == 0
        messages = [call.args[0] for call in logger.warning.call_args_list]
        assert len(messages) == 1
        assert str(path) in messages[0]
        assert _CUT_FILE_TEXT in messages[0]

    def test_findings_from_each_target_are_accumulated(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_scanner_result(out, "bandit", "source", {"findings": [{"id": "a"}]})
        _write_scanner_result(out, "bandit", "converted", {"findings": [{"id": "b"}]})

        progress = get_scanner_progress(out)

        assert progress["bandit"]["targets_count"] == 2
        assert sorted(f["id"] for f in progress["bandit"]["findings"]) == ["a", "b"]


class TestParseScannerResultFile:
    def test_defaults_to_the_aggregated_results_file_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        with patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger:
            assert parse_scanner_result_file(None) == []

        expected = tmp_path / ".ash" / "ash_output" / _RESULTS_FILE
        assert str(expected) in logger.warning.call_args[0][0]

    def test_a_metadata_only_file_yields_no_findings(self, tmp_path):
        path = tmp_path / "ASH.ScanResults.json"
        path.write_text(json.dumps({"scanner_name": "bandit", "status": "PASSED"}))

        assert parse_scanner_result_file(path) == []

    def test_an_unrecognized_structure_is_warned_about(self, tmp_path):
        path = tmp_path / "ASH.ScanResults.json"
        path.write_text(json.dumps({"something": "else"}))

        with patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger:
            assert parse_scanner_result_file(path) == []

        assert "Unexpected result file structure" in logger.warning.call_args[0][0]


class TestSummarizeScannerStatuses:
    def test_a_missing_results_file_yields_empty_collections(self, tmp_path):
        assert summarize_scanner_statuses(tmp_path) == {
            "scanner_statuses": {},
            "skipped_scanners": [],
        }

    def test_a_half_written_file_yields_empty_collections(self, tmp_path):
        _write_results(tmp_path, '{"scanner_results": {"bandit"')

        assert summarize_scanner_statuses(tmp_path)["scanner_statuses"] == {}

    def test_a_document_that_is_not_an_object_yields_empty_collections(self, tmp_path):
        _write_results(tmp_path, ["not", "an", "object"])

        assert summarize_scanner_statuses(tmp_path) == {
            "scanner_statuses": {},
            "skipped_scanners": [],
        }

    def test_scanner_results_of_the_wrong_type_yields_empty_collections(self, tmp_path):
        _write_results(tmp_path, {"scanner_results": ["bandit", "semgrep"]})

        assert summarize_scanner_statuses(tmp_path) == {
            "scanner_statuses": {},
            "skipped_scanners": [],
        }

    @pytest.mark.parametrize(
        "info, expected_reason",
        [
            (
                {"status": "MISSING", "dependencies_satisfied": False},
                "missing_dependencies",
            ),
            (
                {"status": "SKIPPED", "dependencies_satisfied": True, "excluded": True},
                "excluded_by_configuration",
            ),
            (
                {
                    "status": "SKIPPED",
                    "dependencies_satisfied": True,
                    "excluded": False,
                },
                "skipped",
            ),
        ],
    )
    def test_each_skip_reason_is_reported_distinctly(
        self, tmp_path, info, expected_reason
    ):
        """The reason is the whole point: a missing tool is not a config exclusion."""
        _write_results(tmp_path, {"scanner_results": {"grype": info}})

        summary = summarize_scanner_statuses(tmp_path)

        assert summary["skipped_scanners"] == [
            {
                "scanner": "grype",
                "status": info["status"],
                "reason": expected_reason,
            }
        ]

    def test_a_scanner_that_ran_is_not_reported_as_skipped(self, tmp_path):
        _write_results(
            tmp_path,
            {"scanner_results": {"bandit": {"status": "FAILED"}}},
        )

        summary = summarize_scanner_statuses(tmp_path)

        assert summary["skipped_scanners"] == []
        assert summary["scanner_statuses"]["bandit"]["status"] == "FAILED"


class TestParseAggregatedResults:
    def test_defaults_to_the_ash_output_directory_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        with pytest.raises(MCPResourceError) as excinfo:
            parse_aggregated_results(None)

        expected = tmp_path / ".ash" / "ash_output" / _RESULTS_FILE
        assert str(expected) in str(excinfo.value)
        assert excinfo.value.context["error_category"] == "file_not_found"

    def test_a_malformed_file_propagates_the_format_error_with_the_output_dir(
        self, tmp_path
    ):
        out = tmp_path / "ash_output"
        _write_results(out, "{ not json")

        with pytest.raises(MCPResourceError) as excinfo:
            parse_aggregated_results(out)

        assert excinfo.value.context["error_category"] == "invalid_format"
        assert excinfo.value.context["output_dir"] == str(out)


class TestCreateScanProgressFromFiles:
    def test_defaults_to_the_ash_output_directory_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        progress = create_scan_progress_from_files("scan-1", None)

        assert progress.scan_id == "scan-1"
        assert progress.status == "in_progress"
        assert progress.total_scanners == 0

    def test_sarif_results_become_findings_attributed_to_their_tool(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_results(
            out,
            {
                "sarif": {
                    "runs": [
                        {
                            "tool": {"driver": {"name": "bandit"}},
                            "results": [
                                {"ruleId": "B105", "level": "error"},
                                {"ruleId": "B303", "level": "warning"},
                            ],
                        }
                    ]
                },
                # No severity_counts, so the findings drive the counts.
                "scanner_results": {"bandit": {"status": "PASSED"}},
            },
        )

        progress = create_scan_progress_from_files("scan-1", out)

        assert progress.status == "completed"
        assert progress.total_scanners == 1
        source = progress.scanners["bandit"]["source"]
        assert source.finding_count == 2
        assert progress.total_findings == 2
        # Each finding's severity is its ASH severity (utils.severity_ladder.
        # result_severity), error CRITICAL and warning MEDIUM, as every report
        # and the gate grade it, not the SARIF level upper-cased ("ERROR",
        # "WARNING"), which is no ASH severity and would put both findings in
        # the "unknown" bucket.
        assert set(source.severity_counts) == {
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "suppressed",
            "unknown",
        }
        assert source.severity_counts["critical"] == 1
        assert source.severity_counts["medium"] == 1
        assert source.severity_counts["unknown"] == 0
        assert sum(source.severity_counts.values()) == source.finding_count

    def test_severity_counts_on_the_scanner_take_precedence_over_findings(
        self, tmp_path
    ):
        out = tmp_path / "ash_output"
        _write_results(out, _aggregated_doc())

        progress = create_scan_progress_from_files("scan-1", out)

        source = progress.scanners["bandit"]["source"]
        assert source.severity_counts["high"] == 1
        assert source.severity_counts["medium"] == 1
        assert source.finding_count == 2

    def test_scanner_severity_counts_are_used_when_sarif_is_absent(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_results(out, _aggregated_doc())

        progress = create_scan_progress_from_files("scan-1", out)

        assert progress.severity_counts["high"] == 1
        assert progress.status == "completed"

    def test_a_malformed_aggregated_file_marks_the_scan_failed(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_results(out, "{ not json")

        with patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger:
            progress = create_scan_progress_from_files("scan-1", out)

        assert progress.status == "failed"
        assert "Error parsing aggregated results" in logger.error.call_args[0][0]

    def test_an_incomplete_scan_reads_the_per_scanner_files(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_scanner_result(
            out, "bandit", "source", {"findings": [{"severity": "HIGH"}]}
        )

        progress = create_scan_progress_from_files("scan-1", out)

        assert progress.status == "in_progress"
        assert progress.scanners["bandit"]["source"].finding_count == 1
        assert progress.severity_counts["high"] == 1

    def test_a_per_scanner_file_that_cannot_be_parsed_is_a_scanner_still_running(
        self, tmp_path
    ):
        """A file that is not a JSON object yet (empty, truncated, mid-write) is a
        scanner that has not finished writing, reported as running until a later
        poll reads a document; not one that PASSED with 0 findings. The file is
        named once in a warning. (The per-shape cases are in
        test_scan_tracking_progress_views.) It used to be read through
        parse_scanner_result_file and skipped with a warning; patching that name
        no longer reaches the read."""
        out = tmp_path / "ash_output"
        path = _write_scanner_result(out, "bandit", "source", {"findings": []})
        path.write_text('{"findings": [')

        with patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger:
            progress = create_scan_progress_from_files("scan-1", out)

        assert progress.total_scanners == 1
        assert progress.completed_scanners == 0
        assert progress.scanner_status_counts["running"] == 1
        assert progress.scanners["bandit"]["source"].finding_count == 0
        messages = [call.args[0] for call in logger.warning.call_args_list]
        assert len(messages) == 1
        assert str(path) in messages[0]
        assert _CUT_FILE_TEXT in messages[0]


class TestGetScanProgressInfo:
    def test_defaults_to_the_ash_output_directory_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        info = get_scan_progress_info(None)

        assert info["status"] == "in_progress"
        assert info["is_complete"] is False
        assert info["scanners_completed"] == []

    def test_completed_scan_reports_sarif_findings_and_scanner_names(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_results(
            out,
            {
                "sarif": {
                    "runs": [
                        {"results": [{"ruleId": "B105", "level": "error"}]},
                        {"results": [{"ruleId": "B303", "level": "note"}]},
                    ]
                },
                "scanner_results": {"bandit": {"status": "PASSED"}},
            },
        )

        info = get_scan_progress_info(out)

        assert info["status"] == "completed"
        assert info["findings_count"] == 2
        assert info["scanners_completed"] == ["bandit"]
        # No metadata.summary_stats, so the summary is derived from the findings,
        # each graded by its SARIF level (utils.severity_ladder.result_severity):
        # a SARIF result has no "severity" key to read.
        assert info["findings_summary"]["critical"] == 1
        assert info["findings_summary"]["low"] == 1
        assert info["findings_summary"]["unknown"] == 0

    def test_summary_stats_in_metadata_are_the_counts_and_are_returned_whole(
        self, tmp_path
    ):
        out = tmp_path / "ash_output"
        _write_results(
            out,
            {
                "metadata": {
                    "summary_stats": {"critical": 7},
                    "generated_at": "2024-05-05T00:00:00",
                },
                "scanner_results": {"bandit": {"status": "PASSED"}},
            },
        )

        info = get_scan_progress_info(out)

        # The same bucket shape the running view has, from the stats' counts; the
        # stats themselves come back as they were recorded.
        assert info["findings_summary"]["critical"] == 7
        assert sum(info["findings_summary"].values()) == 7
        # No total beside the buckets: the count is what they add up to, where
        # it read 0 (the SARIF has no results) beside 7 critical.
        assert info["findings_count"] == 7
        assert info["summary_stats"] == {"critical": 7}
        assert info["completion_time"] == "2024-05-05T00:00:00"

    def test_summary_stats_that_name_no_bucket_leave_the_grading_to_the_sarif(
        self, tmp_path
    ):
        """Stats with a total_findings and an actionable and no severity bucket
        gave all-zero buckets while the SARIF results sat ungraded."""
        out = tmp_path / "ash_output"
        _write_results(
            out,
            {
                "sarif": {
                    "runs": [
                        {
                            "results": [
                                {"ruleId": "B105", "level": "error"},
                                {"ruleId": "B303", "level": "note"},
                            ]
                        }
                    ]
                },
                "metadata": {
                    "summary_stats": {"total_findings": 3, "actionable": 2},
                },
                "scanner_results": {"bandit": {"status": "PASSED"}},
            },
        )

        info = get_scan_progress_info(out)

        assert info["findings_summary"]["critical"] == 1
        assert info["findings_summary"]["low"] == 1
        assert info["findings_count"] == 2

    def test_a_malformed_aggregated_file_is_reported_as_an_error_status(self, tmp_path):
        out = tmp_path / "ash_output"
        _write_results(out, "{ not json")

        info = get_scan_progress_info(out)

        assert info["status"] == "error"
        assert info["is_complete"] is True
        assert info["context"]["error_category"] == "invalid_format"


class TestValidateOutputDirectory:
    def test_a_missing_directory_is_invalid(self, tmp_path):
        is_valid, error = validate_output_directory(tmp_path / "absent")

        assert is_valid is False
        assert "Directory not found" in error

    def test_a_directory_with_neither_scanners_nor_results_is_invalid(self, tmp_path):
        is_valid, error = validate_output_directory(tmp_path)

        assert is_valid is False
        assert "missing 'scanners' directory and no aggregated results" in error

    def test_a_directory_with_only_aggregated_results_is_valid(self, tmp_path):
        _write_results(tmp_path, _aggregated_doc())

        assert validate_output_directory(tmp_path) == (True, None)

    def test_a_directory_with_only_a_scanners_tree_is_valid(self, tmp_path):
        (tmp_path / "scanners").mkdir()

        assert validate_output_directory(tmp_path) == (True, None)


class TestGetScanResults:
    def test_defaults_to_the_ash_output_directory_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        with pytest.raises(MCPResourceError) as excinfo:
            get_scan_results(None)

        assert "Directory not found" in str(excinfo.value)

    def test_an_incomplete_scan_raises_with_the_incomplete_category(self, tmp_path):
        with pytest.raises(MCPResourceError) as excinfo:
            get_scan_results(tmp_path)

        assert excinfo.value.context["error_category"] == "scan_incomplete"
        assert "Wait for the scan to complete" in excinfo.value.context["suggestions"]

    def test_a_completed_scan_reports_only_scanners_that_ran(self, tmp_path):
        doc = _aggregated_doc()
        doc["scanner_results"]["grype"] = {"status": "MISSING", "finding_count": 0}
        doc["scanner_results"]["semgrep"] = {"status": "FAILED", "finding_count": 1}
        _write_results(tmp_path, doc)

        results = get_scan_results(tmp_path)

        # grype was selected and MISSING, which is the exit code's coverage gate:
        # the scan is incomplete, not completed, and says which scanner and why.
        # This asserted "completed" while the status was a literal.
        assert results["status"] == "incomplete"
        assert results["is_complete"] is True
        assert results["coverage_complete"] is False
        assert [
            (row["scanner"], row["status"], row["reason"])
            for row in results["incomplete_scanners"]
        ] == [("grype", "MISSING", "missing_dependencies")]
        # MISSING never ran, so it is not a completed scanner; FAILED did run.
        assert results["total_scanners"] == 2
        assert results["scan_id"].startswith("scan-")
        assert "bandit" in results["raw_results"]["scanner_results"]

    def test_summary_stats_are_surfaced_as_actionable_findings(self, tmp_path):
        doc = _aggregated_doc(
            metadata={
                "summary_stats": {"actionable": 3},
                "generated_at": "2024-05-05T00:00:00",
            }
        )
        _write_results(tmp_path, doc)

        results = get_scan_results(tmp_path)

        assert results["actionable_findings"] == 3
        assert results["completion_time"] == "2024-05-05T00:00:00"

    def test_a_malformed_file_reraises_with_the_scan_id_stamped_on(self, tmp_path):
        _write_results(tmp_path, "{ not json")

        with pytest.raises(MCPResourceError) as excinfo:
            get_scan_results(tmp_path)

        assert excinfo.value.context["error_category"] == "invalid_format"
        # scan_id is added by get_scan_results' own handler. output_dir is NOT
        # asserted here: parse_aggregated_results already sets it on the way up,
        # so an assertion on it would pass without get_scan_results' handler
        # running at all. The next test covers that stamping directly.
        assert excinfo.value.context["scan_id"] is None

    def test_an_error_raised_without_context_gets_both_keys_stamped_on(self, tmp_path):
        """The re-raise handler fills in only the keys that are missing.

        Reached with an MCPResourceError carrying an empty context, because every
        error that arrives here through the normal path has already had output_dir
        set by parse_aggregated_results -- so the `if "output_dir" not in
        e.context` branch is only observable with a bare error.
        """
        _write_results(tmp_path, _aggregated_doc())
        # Built by its constructor or by model_validate, the model is refused the
        # same way.
        rejecting = MagicMock(
            side_effect=MCPResourceError("model rejected the document", context={})
        )
        rejecting.model_validate.side_effect = rejecting.side_effect

        with patch(f"{_MODULE}.AshAggregatedResults", rejecting):
            with pytest.raises(MCPResourceError) as excinfo:
                get_scan_results(tmp_path)

        assert excinfo.value.context["scan_id"] is None
        assert excinfo.value.context["output_dir"] == str(tmp_path)
        assert "model rejected the document" in str(excinfo.value)

    def test_a_structurally_wrong_document_is_an_invalid_format_error(self, tmp_path):
        """scanner_results must be a mapping, and saying so beats a pydantic error.

        This previously asserted ``unexpected_error``, because the document
        reached AshAggregatedResults construction and pydantic raised. The
        document is not unexpected, though -- it is the wrong shape, and which
        field is wrong is known. Validation now runs before construction, so the
        caller gets invalid_format and the offending field named.
        ``unexpected_error`` is reserved for failures that genuinely are not
        understood, which is what makes it useful in a log.
        """
        _write_results(tmp_path, {"scanner_results": ["bandit"]})

        with pytest.raises(MCPResourceError) as excinfo:
            get_scan_results(tmp_path)

        assert excinfo.value.context["error_category"] == "invalid_format"
        assert "scanner_results must be a dictionary" in str(excinfo.value)
        assert excinfo.value.context["output_dir"] == str(tmp_path)

    @pytest.mark.parametrize(
        "document, expected",
        [
            ({}, "Missing required fields"),
            ({"metadata": {"generated_at": "2024-05-05T00:00:00"}}, "Missing required"),
            # The shape the MCP integration tests used to write. It has never
            # been the schema, and extra="ignore" drops all of it.
            (
                {"findings": [{"id": "1"}], "scanners_completed": ["bandit"]},
                "Missing required fields",
            ),
            ({"sarif": "not a dict"}, "SARIF data must be a dictionary"),
            ({"sarif": {"version": "2.1.0"}}, "missing 'runs'"),
        ],
    )
    def test_a_document_with_no_usable_results_is_rejected(
        self, tmp_path, document, expected
    ):
        """A results file with nothing recognizable must not read as a clean scan.

        This is the regression test for the defect that made these cases return
        ``status="completed"``, ``is_complete=True``, ``total_scanners=0``.
        get_scan_results validated the AshAggregatedResults it had just built, and
        validate_result_structure's first statement returned (True, None) for that
        type -- so the check was dead on its only call path. Since every model
        field has a default and unknown keys are ignored, an empty document and a
        real scan produced the same model, and "nothing was measured" was
        indistinguishable from "nothing was found".
        """
        _write_results(tmp_path, document)

        with pytest.raises(MCPResourceError) as excinfo:
            get_scan_results(tmp_path)

        assert excinfo.value.context["error_category"] == "invalid_format"
        assert expected in str(excinfo.value)


class TestResolveOutputDirectory:
    def test_an_absolute_output_dir_wins_over_the_source_dir(self, tmp_path):
        resolved = resolve_output_directory(
            source_dir=str(tmp_path / "src"), output_dir=str(tmp_path / "out")
        )

        assert resolved == tmp_path / "out"

    def test_a_relative_output_dir_is_resolved_under_an_absolute_source_dir(
        self, tmp_path
    ):
        resolved = resolve_output_directory(
            source_dir=str(tmp_path / "src"), output_dir="build/out"
        )

        assert resolved == tmp_path / "src" / "build" / "out"

    def test_both_relative_resolve_under_the_working_directory(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        resolved = resolve_output_directory(source_dir="src", output_dir="build/out")

        assert resolved == tmp_path / "src" / "build" / "out"

    def test_an_absolute_source_dir_alone_gets_the_default_output_tree(self, tmp_path):
        resolved = resolve_output_directory(source_dir=str(tmp_path / "src"))

        assert resolved == tmp_path / "src" / ".ash" / "ash_output"

    def test_a_relative_source_dir_alone_resolves_under_the_working_directory(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        resolved = resolve_output_directory(source_dir="src")

        assert resolved == tmp_path / "src" / ".ash" / "ash_output"

    def test_a_relative_output_dir_alone_resolves_under_the_working_directory(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        resolved = resolve_output_directory(output_dir="build/out")

        assert resolved == tmp_path / "build" / "out"

    def test_neither_argument_gets_the_default_output_tree_under_cwd(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)

        assert resolve_output_directory() == tmp_path / ".ash" / "ash_output"


class TestGetScanResultsWithErrorHandling:
    def test_a_missing_directory_becomes_an_error_response(self, tmp_path):
        result = get_scan_results_with_error_handling(tmp_path / "absent")

        assert result["success"] is False
        assert result["operation"] == "get_scan_results"
        assert "Check that the output directory exists" in result["suggestions"]

    def test_an_incomplete_scan_becomes_an_error_response(self, tmp_path):
        result = get_scan_results_with_error_handling(tmp_path)

        assert result["success"] is False
        assert result["error_category"] == "scan_incomplete"
        assert "is not complete" in result["error"]
        assert "Wait for the scan to complete" in result["suggestions"]

    def test_a_completed_scan_returns_the_results_unchanged(self, tmp_path):
        """The wrapper passes the producer's payload through, success key included.

        This assertion was inverted: it read ``assert "success" not in result``,
        which pinned the defect as the contract. The key's absence was what made
        ``cli/mcp_server.py``'s ``not results.get("success")`` guard fire on every
        successful scan, so a test asserting the absence would have had to be
        deleted to fix the guard. It still measures pass-through -- the producer
        sets the key and the wrapper must not strip or overwrite it -- and the
        neighbouring error-path tests above already pin ``success is False``, so
        the two directions stay distinguishable.
        """
        _write_results(tmp_path, _aggregated_doc())

        result = get_scan_results_with_error_handling(tmp_path)

        assert result["status"] == "completed"
        assert result["is_complete"] is True
        assert result["success"] is True

    def test_a_resource_error_becomes_an_error_response(self, tmp_path):
        _write_results(tmp_path, "{ not json")

        result = get_scan_results_with_error_handling(tmp_path)

        assert result["success"] is False
        assert result["operation"] == "get_scan_results"
        assert result["error_category"] == "invalid_format"

    def test_an_unexpected_error_is_typed_and_logged(self, tmp_path):
        _write_results(tmp_path, _aggregated_doc())

        with (
            patch(
                f"{_MODULE}.get_scan_results", side_effect=RuntimeError("model blew up")
            ),
            patch(f"{_MODULE}._logger", MagicMock(spec=ASHLogger)) as logger,
        ):
            result = get_scan_results_with_error_handling(tmp_path)

        assert result["success"] is False
        assert result["error_category"] == "unexpected_error"
        assert result["context"]["error_type"] == "RuntimeError"
        assert result["context"]["output_dir"] == str(tmp_path)
        assert "cwd" in result["context"]
        assert "Unexpected error getting scan results" in logger.error.call_args[0][0]
