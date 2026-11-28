# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A result ASH left out of a scanner's report reaches the row and the reports.

When a scanner's tool wrote a report ASH could read only in part, ASH drops what
it cannot read and keeps the rest (``schemas.scanner_output_ingest``). A result
left out is not a clean result: if it was the only finding, or the only one at or
above the threshold, a row graded on what remained would read PASSED where the
tool reported something. So the executor reads the plugin's record after
``scan()`` returns, beside the inputs it did not scan, and grades like it does for
an unevaluated target:

- a PASSED or SKIPPED row becomes ERROR, with the reason ``output_left_out`` and
  the record's sentence (counts and kinds, no value, no path);
- a FAILED row stays FAILED, since its findings are real, and the line is shown;
- repairs that kept every finding change no status.

The text, Markdown and HTML reports list one line per scanner, whatever its
status, under "Scanner output ASH could not read". Repairs are not listed.

The cells drive :class:`CfnNagScanner` through the executor, as
``test_unevaluated_targets_refuse_passed.py`` does, and give the plugin a record
once its scan returns, so each count and shape of the record is chosen here. The
record a real scan writes for an unreadable result is read by the data-loss suite
(``test_unreadable_elements_are_left_out.py``).
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    ReasonCode,
)
from automated_security_helper.core.phases import scanner_executor
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.core.unified_metrics import output_left_out
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.models.scan_results_container import (
    OutputLeftOut,
    ScanResultsContainer,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    MarkdownReporter,
    MarkdownReporterConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_nag_scanner import (
    CfnNagScanner,
    CfnNagScannerConfig,
)
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from automated_security_helper.utils.normalizers import get_normalized_filename
from automated_security_helper.utils.short_reason import is_short_reason

pytestmark = pytest.mark.unit

HEADING = "Scanner output ASH could not read"

TEMPLATE = """Resources:
  MyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: placeholder-role
"""

_FINDING = {
    "ruleId": "F38",
    "level": "error",
    "message": {"text": "IAM policy allows *"},
    "locations": [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "aaa.yaml"},
                "region": {"startLine": 3},
            }
        }
    ],
}


def _sarif(results) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "cfn_nag", "rules": []}},
                    "results": results,
                }
            ],
        }
    )


CLEAN = {"stdout": _sarif([]), "stderr": "", "returncode": 0}
FOUND = {"stdout": _sarif([_FINDING]), "stderr": "", "returncode": 1}


def _record(*, left_out: int = 0, repaired: int = 0, read: int = 12) -> IngestRecord:
    """A record as the template's reader writes it, with the counts asked for."""
    record = IngestRecord()
    record.results_read = read
    for index in range(left_out):
        record.note(
            "left_out",
            "result_unreadable:missing",
            ["runs", 0, "results", index],
            rule_id="F38",
        )
    for index in range(repaired):
        record.note(
            "dropped",
            "region_line_unreadable",
            ["runs", 0, "results", index, "locations", 0, "physicalLocation", "region"],
        )
    return record


def _context(tmp_path) -> PluginContext:
    source = tmp_path / "src"
    source.mkdir()
    (source / "aaa.yaml").write_text(TEMPLATE, encoding="utf-8")
    output = tmp_path / "out"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


def _row(tmp_path, monkeypatch, response, *, record=None, plain_record=None):
    """One executor row for a cfn-nag run of one template.

    *response* is what the tool's invocation answers. With *record*, the scanner
    reports that :class:`IngestRecord` once its scan returns, as a scanner that
    isolated an unreadable result would. With *plain_record*, the plugin's
    ``output_ingest_record`` is that value as it is, for a plugin that exposes it
    in another shape.
    """
    context = _context(tmp_path)
    scanner = CfnNagScanner(context=context, config=CfnNagScannerConfig())
    if plain_record is not None:
        monkeypatch.setattr(
            CfnNagScanner,
            "output_ingest_record",
            property(lambda self: plain_record),
        )

    served = []

    def tool(command=None, **kwargs):
        parts = [str(part) for part in command or []]
        if "--input-path" in parts:
            results_dir = Path(
                parts[parts.index("--input-path") + 1]
            ).parent.parent.name
            normalized = get_normalized_filename("aaa.yaml")
            if results_dir == normalized or results_dir.endswith(f"_s{normalized}"):
                served.append("aaa.yaml")
                return dict(response)
        return {"stdout": "", "stderr": "no stand-in response", "returncode": 86}

    monkeypatch.setattr(
        "automated_security_helper.utils.subprocess_utils."
        "run_command_with_output_handling",
        tool,
    )
    with patch.object(
        CfnNagScanner, "validate_plugin_dependencies", autospec=True, return_value=True
    ):
        if record is not None:
            original = scanner.scan

            def scan_and_report(*args, **kwargs):
                report = original(*args, **kwargs)
                scanner._ingest_record = record
                return report

            monkeypatch.setattr(scanner, "scan", scan_and_report)
        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        (row,) = executor._execute_scanner(
            "cfn-nag", scanner, [{"path": context.source_dir, "type": "source"}]
        )
    assert served == ["aaa.yaml"], served
    return row


class TestTheRowIsGradedOnWhatWasLeftOut:
    def test_positive_control_a_clean_run_with_no_record_is_passed(
        self, tmp_path, monkeypatch
    ):
        row = _row(tmp_path, monkeypatch, CLEAN)

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.output_left_out is None
        assert "output_left_out" not in row.model_dump(exclude_unset=True)

    def test_a_result_left_out_turns_passed_into_error_with_its_reason(
        self, tmp_path, monkeypatch
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(left_out=1))

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason == (
            "ASH left out 1 of the 12 results its tool reported, which it could "
            "not read (a required field missing)."
        )
        assert is_short_reason(row.error_reason)
        assert row.output_left_out is not None
        assert row.output_left_out.left_out == 1
        assert row.output_left_out.results_read == 12
        assert row.output_left_out.sentence == row.error_reason

    def test_a_failed_row_stays_failed_and_keeps_the_line(self, tmp_path, monkeypatch):
        row = _row(tmp_path, monkeypatch, FOUND, record=_record(left_out=2))

        assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
        assert row.output_left_out is not None
        assert row.output_left_out.left_out == 2
        assert row.output_left_out.sentence.startswith("ASH left out 2 of the 12")
        # FAILED is not ERROR: no failure reason is filed for it.
        assert row.error_reason_code is None

    def test_repairs_alone_change_no_status(self, tmp_path, monkeypatch):
        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(repaired=3))

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.error_reason_code is None
        assert row.output_left_out is not None
        assert row.output_left_out.repaired == 3
        assert row.output_left_out.left_out == 0
        assert row.output_left_out.sentence is None

    def test_repairs_beside_a_result_left_out_are_not_in_the_sentence(
        self, tmp_path, monkeypatch
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(left_out=1, repaired=2))

        assert row.status == ScannerStatus.ERROR
        assert "repaired" not in row.error_reason
        assert row.output_left_out.repaired == 2
        assert row.output_left_out.left_out == 1

    def test_no_path_reaches_the_row(self, tmp_path, monkeypatch):
        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(left_out=1))

        # The row's own target and path fields name the scanned tree; what this
        # unit adds, the record and the reason, must not.
        dump = row.model_dump(exclude_unset=True, mode="json")
        dumped = json.dumps(
            {
                "output_left_out": dump["output_left_out"],
                "error_reason": dump["error_reason"],
                "error_reason_code": dump["error_reason_code"],
            }
        )
        assert str(tmp_path) not in dumped
        assert "/home/" not in dumped

    @pytest.mark.parametrize(
        "plain",
        [
            "not a mapping",
            ["left_out", 1],
            {"left_out": "3", "repaired": 0, "results_read": 4},
            {"left_out": 1.0, "repaired": 0, "results_read": 4},
            {"left_out": True, "repaired": 0, "results_read": 4},
            {"left_out": -1, "repaired": 0, "results_read": 4},
            {"left_out": 1, "changes": "not a list"},
            {"left_out": 1, "changes": [{"action": "left_out", "code": 5, "count": 1}]},
            MagicMock(),
        ],
    )
    def test_a_record_of_the_wrong_shape_is_ignored(self, tmp_path, monkeypatch, plain):
        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.output_left_out is None
        assert row.error_reason_code is None

    def test_a_mapping_of_the_right_shape_is_read(self, tmp_path, monkeypatch):
        plain = {
            "results_read": 5,
            "repaired": 0,
            "left_out": 1,
            "changes": [
                {"action": "left_out", "code": "result_unreadable:missing", "count": 1}
            ],
            "elements": [],
            "elements_not_listed": 0,
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR
        assert row.output_left_out.results_read == 5

    def test_a_bill_of_materials_is_told_in_components(self, tmp_path, monkeypatch):
        plain = {
            "results_read": 5,
            "repaired": 0,
            "left_out": 1,
            "format_name": "CycloneDX",
            "changes": [
                {
                    "action": "left_out",
                    "code": "component_unreadable:missing",
                    "count": 1,
                }
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR
        assert row.error_reason == (
            "ASH left out 1 of the 5 components its tool reported, which it could "
            "not read (a required field missing)."
        )
        assert row.output_left_out.format_name == "CycloneDX"

    def test_a_record_naming_another_format_is_no_record(self, tmp_path, monkeypatch):
        plain = {"results_read": 5, "left_out": 1, "format_name": "Other"}

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.output_left_out is None

    def test_control_without_the_reader_the_row_stays_passed(
        self, tmp_path, monkeypatch
    ):
        """The grading case can fail: with the record reader answering nothing,
        the same run reads PASSED and carries no field."""
        monkeypatch.setattr(
            scanner_executor, "_output_ingest_record", lambda plugin: None
        )

        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(left_out=1))

        assert row.status == ScannerStatus.PASSED
        assert row.output_left_out is None


def _two_rows(tmp_path, monkeypatch, record):
    """Two executor rows for one cfn-nag instance: source, which leaves *record*
    behind as a scanner that isolated an unreadable result would, then converted,
    whose scan returns early, as a scanner's own ``scan()`` does when it has
    nothing to audit. The scan is bound on the instance, which the class wrapper
    that starts a record for each target never saw, so the executor's own reset
    is what keeps the source's record off the converted row."""
    context = _context(tmp_path)
    scanner = CfnNagScanner(context=context, config=CfnNagScannerConfig())

    def tool(command=None, **kwargs):
        parts = [str(part) for part in command or []]
        if "--input-path" in parts:
            return dict(CLEAN)
        return {"stdout": "", "stderr": "no stand-in response", "returncode": 86}

    monkeypatch.setattr(
        "automated_security_helper.utils.subprocess_utils."
        "run_command_with_output_handling",
        tool,
    )
    original = scanner.scan
    answered: list = []

    def scan(target, target_type, *args, **kwargs):
        if target_type == "source":
            report = original(target, target_type, *args, **kwargs)
            answered.append(report)
            scanner._ingest_record = record
            return report
        scanner.targets_attempted = 1
        scanner.targets_failed = 0
        return answered[0]

    monkeypatch.setattr(scanner, "scan", scan)
    with patch.object(
        CfnNagScanner, "validate_plugin_dependencies", autospec=True, return_value=True
    ):
        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        rows = executor._execute_scanner(
            "cfn-nag",
            scanner,
            [
                {"path": context.source_dir, "type": "source"},
                {"path": context.work_dir, "type": "converted"},
            ],
        )
    return {row.target_type: row for row in rows}


class TestAScanThatReturnsEarlyLeavesNoRecordOnItsTarget:
    def test_control_the_source_row_carries_what_its_scan_recorded(
        self, tmp_path, monkeypatch
    ):
        rows = _two_rows(tmp_path, monkeypatch, _record(left_out=1))

        assert rows["source"].status == ScannerStatus.ERROR
        assert rows["source"].output_left_out is not None
        assert rows["source"].output_left_out.left_out == 1

    def test_the_converted_row_does_not_carry_the_source_targets_record(
        self, tmp_path, monkeypatch
    ):
        rows = _two_rows(tmp_path, monkeypatch, _record(left_out=1, repaired=2))

        converted = rows["converted"]
        assert converted.output_left_out is None
        assert converted.error_reason_code != ReasonCode.OUTPUT_LEFT_OUT
        assert converted.status != ScannerStatus.ERROR, converted.errors


class TestTheCodeAndTheField:
    def test_the_code_has_a_default_sentence_that_is_short(self):
        sentence = DEFAULT_SENTENCES[ReasonCode.OUTPUT_LEFT_OUT]

        assert ReasonCode.OUTPUT_LEFT_OUT == "output_left_out"
        assert is_short_reason(sentence)

    def test_the_field_is_left_out_of_a_dump_when_unset(self):
        container = ScanResultsContainer(scanner_name="x")

        assert "output_left_out" not in container.model_dump(exclude_unset=True)

    def test_the_field_is_in_the_dump_once_assigned(self):
        container = ScanResultsContainer(scanner_name="x")
        container.output_left_out = OutputLeftOut.model_validate(
            {"results_read": 3, "left_out": 1}
        )

        dumped = container.model_dump(exclude_unset=True, mode="json")
        assert dumped["output_left_out"]["left_out"] == 1

    def test_a_results_file_without_the_field_reads_none(self):
        container = ScanResultsContainer.model_validate({"scanner_name": "x"})

        assert container.output_left_out is None


def _model(
    *,
    left_out: int | object = 1,
    sentence: object = "ASH left out 1 of the 12 results its tool reported, "
    "which it could not read (a required field missing).",
    status: ScannerStatus = ScannerStatus.FAILED,
    repaired: int = 0,
) -> AshAggregatedResults:
    """A scan in which gitleaks has a per-target report that says what was left out."""
    model = AshAggregatedResults(ash_config=get_default_config())
    model.scanner_results["gitleaks"] = ScannerTargetStatusInfo(status=status)
    model.additional_reports["gitleaks"] = {
        "source": {
            "scanner_name": "gitleaks",
            "status": status.value,
            "errors": [],
            "output_left_out": {
                "results_read": 12,
                "repaired": repaired,
                "left_out": left_out,
                "sentence": sentence,
            },
        }
    }
    model._flat_cache = None
    return model


class TestTheEmitterListsWhatWasLeftOut:
    @pytest.mark.parametrize(
        "status",
        [ScannerStatus.PASSED, ScannerStatus.FAILED, ScannerStatus.ERROR],
    )
    def test_one_line_whatever_the_status_is(self, status):
        entries = ReportContentEmitter(
            _model(status=status)
        ).get_scanner_output_left_out()

        assert [entry["scanner"] for entry in entries] == ["gitleaks"]
        assert entries[0]["sentence"].startswith("ASH left out 1 of the 12 results")

    def test_repairs_alone_are_not_listed(self):
        model = _model(left_out=0, repaired=2, sentence=None)

        assert ReportContentEmitter(model).get_scanner_output_left_out() == []
        assert output_left_out(model) == []

    @pytest.mark.parametrize("count", ["1", 1.0, True, None, -1, 0])
    def test_a_count_that_is_not_a_positive_integer_is_no_claim(self, count):
        assert output_left_out(_model(left_out=count)) == []

    @pytest.mark.parametrize(
        "sentence",
        [
            "could not read /home/me/secret/results.json",
            "two\nlines",
            "y" * 400,
            "",
            None,
            5,
        ],
    )
    def test_a_sentence_that_is_not_fit_to_show_is_replaced_by_the_default(
        self, sentence
    ):
        entries = ReportContentEmitter(
            _model(sentence=sentence)
        ).get_scanner_output_left_out()

        assert entries == [
            {
                "scanner": "gitleaks",
                "sentence": DEFAULT_SENTENCES[ReasonCode.OUTPUT_LEFT_OUT],
            }
        ]


def _target(
    *, read: int, left_out: int, code: str | None = "result_unreadable:missing"
):
    """One target's record as the executor files it, with its changes."""
    record: dict = {"results_read": read, "repaired": 0, "left_out": left_out}
    if code is not None:
        changes = [{"action": "left_out", "code": code, "count": left_out}]
        record["changes"] = changes
        # As the executor writes it, from the record's counts.
        record["sentence"] = IngestRecord.from_summary(
            {"results_read": read, "changes": changes}
        ).sentence()
    return {"scanner_name": "gitleaks", "status": "error", "output_left_out": record}


def _model_of(**targets) -> AshAggregatedResults:
    """A scan in which gitleaks has one report per target, written in the order
    the keyword arguments are given."""
    model = AshAggregatedResults(ash_config=get_default_config())
    model.scanner_results["gitleaks"] = ScannerTargetStatusInfo(
        status=ScannerStatus.ERROR
    )
    model.additional_reports["gitleaks"] = dict(targets)
    model._flat_cache = None
    return model


class TestAScannerWhoseTargetsBothLeftResultsOut:
    """One line for the scanner, for its total, whichever target was written first."""

    TOTAL = (
        "ASH left out 3 of the 15 results its tool reported, which it could not "
        "read (a required field missing)."
    )

    @pytest.mark.parametrize("first", ["source", "converted"])
    def test_the_line_is_the_scanners_total_in_either_order(self, first):
        reports = {
            "source": _target(read=12, left_out=1),
            "converted": _target(read=3, left_out=2),
        }
        ordered = {first: reports[first]} | {
            key: value for key, value in reports.items() if key != first
        }

        entries = output_left_out(_model_of(**ordered))

        assert entries == [("gitleaks", self.TOTAL)]

    def test_kinds_from_both_targets_are_named(self):
        entries = output_left_out(
            _model_of(
                source=_target(read=12, left_out=1),
                converted=_target(read=3, left_out=2, code="result_unreadable:enum"),
            )
        )

        [(_, sentence)] = entries
        assert sentence.startswith("ASH left out 3 of the 15 results")
        assert "a required field missing" in sentence
        assert "a value the schema does not allow" in sentence

    def test_targets_that_carry_no_kinds_are_told_by_their_counts(self):
        entries = output_left_out(
            _model_of(
                source=_target(read=12, left_out=1, code=None),
                converted=_target(read=3, left_out=2, code=None),
            )
        )

        assert entries == [
            (
                "gitleaks",
                (
                    "ASH left out 3 of the 15 results its tool reported, which "
                    "it could not read."
                ),
            )
        ]

    def test_two_bill_of_materials_targets_are_told_in_components(self):
        def bom(read: int, left_out: int) -> dict:
            target = _target(
                read=read, left_out=left_out, code="component_unreadable:missing"
            )
            target["output_left_out"]["format_name"] = "CycloneDX"
            return target

        entries = output_left_out(_model_of(source=bom(4, 1), converted=bom(5, 2)))

        assert entries == [
            (
                "gitleaks",
                (
                    "ASH left out 3 of the 9 components its tool reported, which "
                    "it could not read (a required field missing)."
                ),
            )
        ]

    def test_control_a_target_that_left_nothing_out_adds_nothing(self):
        """A target that left nothing out is in neither count: the line is the one
        the other target gives alone, so the summing cannot fail it by adding a
        clean target's results to what was reported."""
        entries = output_left_out(
            _model_of(
                source=_target(read=12, left_out=1),
                converted=_target(read=9, left_out=0),
            )
        )

        assert entries == [
            (
                "gitleaks",
                (
                    "ASH left out 1 of the 12 results its tool reported, which "
                    "it could not read (a required field missing)."
                ),
            )
        ]

    def test_the_emitter_gives_one_line_for_the_scanner(self):
        model = _model_of(
            converted=_target(read=3, left_out=2),
            source=_target(read=12, left_out=1),
        )

        entries = ReportContentEmitter(model).get_scanner_output_left_out()

        assert [entry["scanner"] for entry in entries] == ["gitleaks"]
        assert entries[0]["sentence"] == self.TOTAL


LINE = "ASH left out 1 of the 12 results its tool reported"


class TestEveryReportShowsIt:
    def test_text(self, test_plugin_context):
        text = TextReporter(context=test_plugin_context).report(_model())

        assert HEADING in text
        assert f"- gitleaks: {LINE}" in text

    def test_text_with_the_summary_off(self, test_plugin_context):
        reporter = TextReporter(context=test_plugin_context)
        reporter.config = TextReporterConfig.model_validate(
            {"options": {"include_summary": False}}
        )

        text = reporter.report(_model())

        assert HEADING in text
        assert f"- gitleaks: {LINE}" in text

    @pytest.mark.parametrize("compact", [False, True])
    def test_markdown(self, test_plugin_context, compact):
        reporter = MarkdownReporter(context=test_plugin_context)
        reporter.config = MarkdownReporterConfig.model_validate(
            {"options": {"compact": compact}}
        )

        markdown = reporter.report(_model())

        assert f"### {HEADING}" in markdown
        assert f"- **gitleaks**: {LINE}" in markdown

    def test_html(self, test_plugin_context):
        page = HtmlReporter(context=test_plugin_context).report(_model())

        assert f"<h3>{HEADING}</h3>" in page
        assert f"<strong>gitleaks</strong>: {LINE}" in page

    def test_no_report_lists_a_planted_path(self, test_plugin_context):
        model = _model(sentence="could not read /home/me/secret/results.json")
        markdown_reporter = MarkdownReporter(context=test_plugin_context)

        shown = [
            TextReporter(context=test_plugin_context).report(model),
            markdown_reporter.report(model),
            HtmlReporter(context=test_plugin_context).report(model),
        ]

        for text in shown:
            assert "/home/me" not in text
            assert DEFAULT_SENTENCES[ReasonCode.OUTPUT_LEFT_OUT] in text

    def test_repairs_alone_add_no_section(self, test_plugin_context):
        model = _model(left_out=0, repaired=2, sentence=None)

        shown = [
            TextReporter(context=test_plugin_context).report(model),
            MarkdownReporter(context=test_plugin_context).report(model),
            HtmlReporter(context=test_plugin_context).report(model),
        ]

        for text in shown:
            assert HEADING not in text
