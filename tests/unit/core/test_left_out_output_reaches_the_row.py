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

A claim that results were left out is never read as no claim because of what sits
beside it. The count is read before the rest of the record is validated: a record
that does not validate keeps the count (and the count read, when it is one), without
its changes and elements, and a count that is not a count grades the row the same
way with the code's default sentence and keeps no record. A plugin whose record
cannot be read at all (its property raises) is graded that way too. A record may
leave out more results than it read (cdk-nag counts the results it read by violation
and those it left out by construct): it is kept like any other, and where its changes
say what was left out, its sentence counts the larger of the two as what the tool
reported. When the changes the row keeps do not add up to the count of results left
out, the sentence is the code's default one, which claims no number: it never says
fewer were lost than the record holds. The record keeps only the actions, codes,
pointers and rule ids ASH writes, so no string the plugin chose reaches the row or
its dump.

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
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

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

# What a row says for a claim that results were left out when no record can say more.
DEFAULT_SENTENCE = DEFAULT_SENTENCES[ReasonCode.OUTPUT_LEFT_OUT]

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


def _row(
    tmp_path, monkeypatch, response, *, record=None, plain_record=None, attempted=None
):
    """One executor row for a cfn-nag run of one template.

    *response* is what the tool's invocation answers. With *record*, the scanner
    reports that :class:`IngestRecord` once its scan returns, as a scanner that
    isolated an unreadable result would. With *plain_record*, the plugin's
    ``output_ingest_record`` is that value as it is, for a plugin that exposes it
    in another shape. With *attempted*, the scanner reports that many targets
    attempted once its scan returns, so 0 is a scanner that evaluated nothing.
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
        if record is not None or attempted is not None:
            original = scanner.scan

            def scan_and_report(*args, **kwargs):
                report = original(*args, **kwargs)
                if attempted is not None:
                    scanner.targets_attempted = attempted
                if record is not None:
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
        ["not a mapping", ["left_out", 1], ("left_out", 1), 7, MagicMock()],
        ids=["a-string", "a-list", "a-tuple", "a-number", "a-mock"],
    )
    def test_a_record_of_the_wrong_shape_is_ignored(self, tmp_path, monkeypatch, plain):
        """Only a mapping can claim anything; any other value is no claim."""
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

    def test_control_without_the_reader_the_row_stays_passed(
        self, tmp_path, monkeypatch
    ):
        """The grading case can fail: with the record reader answering nothing,
        the same run reads PASSED and carries no field."""
        monkeypatch.setattr(
            scanner_executor,
            "_output_ingest_record",
            lambda plugin: scanner_executor._OutputClaim(),
        )

        row = _row(tmp_path, monkeypatch, CLEAN, record=_record(left_out=1))

        assert row.status == ScannerStatus.PASSED
        assert row.output_left_out is None

    def test_control_a_claim_no_record_can_hold_grades_the_row_only_through_the_reader(
        self, tmp_path, monkeypatch
    ):
        """The claim of a count that is not a count is graded because the reader
        says so: with the reader answering nothing, the same run reads PASSED."""
        monkeypatch.setattr(
            scanner_executor,
            "_output_ingest_record",
            lambda plugin: scanner_executor._OutputClaim(),
        )

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record={"left_out": "3"})

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.output_left_out is None
        assert row.error_reason_code is None


# A count of results left out that is not a count, so no record can hold the claim.
NOT_A_COUNT = {
    "a-string": "3",
    "an-empty-string": "",
    "a-float": 1.0,
    "true": True,
    "false": False,
    "a-negative-number": -1,
    "none": None,
    "a-list": [1],
    "a-mapping": {"count": 1},
}

# One result left out of five read, and a part of the record that is not as a
# record writes it.
KEPT_COUNT = {
    "another-format": {"results_read": 5, "left_out": 1, "format_name": "Other"},
    "repairs-that-are-not-a-count": {
        "results_read": 5,
        "left_out": 1,
        "repaired": "two",
    },
    "an-unlisted-count-below-zero": {
        "results_read": 5,
        "left_out": 1,
        "elements_not_listed": -1,
    },
    "changes-that-are-not-a-list": {
        "results_read": 5,
        "left_out": 1,
        "changes": "not a list",
    },
    "a-change-with-a-code-that-is-not-text": {
        "results_read": 5,
        "left_out": 1,
        "changes": [{"action": "left_out", "code": 5, "count": 1}],
    },
    "elements-that-are-not-a-list": {
        "results_read": 5,
        "left_out": 1,
        "elements": "not a list",
    },
    "everything-else-unreadable": {
        "results_read": 5,
        "left_out": 1,
        "repaired": "x",
        "changes": [5, "six"],
        "elements": [None],
        "elements_not_listed": "y",
        "format_name": 3,
    },
}

# Nothing left out, so no claim, whether or not the rest of the record validates.
NO_CLAIM = {
    "a-zero-count-and-repairs-that-are-not-a-count": {
        "left_out": 0,
        "repaired": "two",
        "results_read": 4,
    },
    "no-count-and-a-results-read-that-is-not-a-count": {
        "repaired": 2,
        "results_read": "4",
    },
    "a-zero-count-and-another-format": {
        "left_out": 0,
        "format_name": "Other",
        "results_read": 4,
    },
}

# More left out than read, or no count of what was read to set it against: the
# plain record, what the record the row keeps holds as (left_out, results_read),
# and the sentence that record builds. The sentence is counted from the record's
# left-out changes alone (``IngestRecord.from_summary``) and gives the larger of
# the two counts as what the tool reported; a record that keeps no such change is
# told by the code's default sentence. A count of results read that is not a count
# fails the whole record, so the record of the count alone is kept, with none read.
MORE_THAN_READ = {
    "no-count-of-results-read": ({"left_out": 1}, (1, 0), DEFAULT_SENTENCE),
    "fewer-read-than-left-out": (
        {"results_read": 2, "left_out": 3},
        (3, 2),
        DEFAULT_SENTENCE,
    ),
    "fewer-read-than-its-changes-say": (
        {
            "results_read": 2,
            "left_out": 3,
            "changes": [
                {"action": "left_out", "code": "result_unreadable:missing", "count": 3}
            ],
        },
        (3, 2),
        (
            "ASH left out 3 of the 3 results its tool reported, which it could not "
            "read (a required field missing)."
        ),
    ),
    "a-count-of-results-read-that-is-not-a-count": (
        {"results_read": "5", "left_out": 1},
        (1, 0),
        DEFAULT_SENTENCE,
    ),
}


def _a_record_as_ash_writes_it() -> dict:
    """A plugin's record of one result left out of four, every part as ASH writes it."""
    return {
        "results_read": 4,
        "repaired": 0,
        "left_out": 1,
        "changes": [
            {"action": "left_out", "code": "result_unreadable:missing", "count": 1}
        ],
        "elements": [
            {
                "action": "left_out",
                "code": "result_unreadable:missing",
                "pointer": "runs/0/results/0",
                "rule_id": "F38",
            }
        ],
        "elements_not_listed": 0,
    }


def _what_the_record_added(row) -> str:
    """The parts of a row that a record writes to, as its results file holds them."""
    dump = row.model_dump(exclude_unset=True, mode="json")
    parts = ("output_left_out", "error_reason", "error_reason_code", "errors")
    return json.dumps({key: dump.get(key) for key in parts})


class TestAClaimThatResultsWereLeftOutIsNeverReadAsNoClaim:
    """The count of results left out is read before the rest of the record is
    validated, so a count that cannot be stored, or a part of the record that
    cannot, never turns a claim that results were lost into a clean row."""

    @pytest.mark.parametrize(
        "left_out", list(NOT_A_COUNT.values()), ids=list(NOT_A_COUNT)
    )
    def test_a_count_that_is_not_a_count_grades_the_row_and_keeps_no_record(
        self, tmp_path, monkeypatch, left_out
    ):
        plain = {"left_out": left_out, "repaired": 0, "results_read": 4}

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason == DEFAULT_SENTENCE
        assert row.output_left_out is None

    def test_a_failed_row_stays_failed_and_shows_the_default_line(
        self, tmp_path, monkeypatch
    ):
        row = _row(tmp_path, monkeypatch, FOUND, plain_record={"left_out": "3"})

        assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
        assert row.error_reason_code is None
        assert row.output_left_out is None
        assert any(DEFAULT_SENTENCE in str(error) for error in row.errors), row.errors

    @pytest.mark.parametrize("plain", list(KEPT_COUNT.values()), ids=list(KEPT_COUNT))
    def test_the_count_is_kept_when_the_rest_of_the_record_cannot_be(
        self, tmp_path, monkeypatch, plain
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason == DEFAULT_SENTENCE
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (1, 5)
        assert record.repaired == 0
        assert record.changes == []
        assert record.elements == []
        assert record.format_name == "SARIF"
        assert record.sentence == DEFAULT_SENTENCE

    @pytest.mark.parametrize("plain", list(NO_CLAIM.values()), ids=list(NO_CLAIM))
    def test_control_a_record_that_left_nothing_out_and_does_not_validate_is_no_claim(
        self, tmp_path, monkeypatch, plain
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
        assert row.output_left_out is None
        assert row.error_reason_code is None


class TestAPluginWhoseRecordCannotBeRead:
    """The executor reads the plugin's record after ``scan()`` returns, outside the guard
    that grades the result. A plugin whose ``output_ingest_record`` raised made every row
    of its scanner give way to one failure container, and an ``AttributeError`` raised
    inside the property was read as a plugin with no record, so a claim that results were
    lost went unsaid. Either way the row is graded as one with a claim no record can
    hold: ERROR with the code's default sentence, no record, and nothing the plugin
    raised with."""

    @pytest.mark.parametrize(
        "error",
        [RuntimeError("the record is broken"), AttributeError("no summary")],
        ids=["a-runtime-error", "an-attribute-error"],
    )
    def test_a_record_that_raises_grades_the_row_as_a_claim_no_record_can_hold(
        self, tmp_path, monkeypatch, error
    ):
        def raises(plugin):
            raise error

        monkeypatch.setattr(CfnNagScanner, "output_ingest_record", property(raises))

        row = _row(tmp_path, monkeypatch, CLEAN)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason == DEFAULT_SENTENCE
        assert row.output_left_out is None
        assert str(error) not in _what_the_record_added(row)

    @pytest.mark.parametrize(
        "plugin", [SimpleNamespace(), object()], ids=["a-namespace", "a-bare-object"]
    )
    def test_control_a_plugin_that_keeps_no_record_makes_no_claim(self, plugin):
        claim = scanner_executor._output_ingest_record(plugin)

        assert claim == scanner_executor._OutputClaim()


class TestTheSentenceNeverSaysLessThanTheRecordHolds:
    """The sentence of a row is built from the changes the executor keeps of a plugin's
    record, and the count of results left out is read apart from them, first. A change
    the executor does not keep (a count that is not a whole number, more kinds than are
    kept) left the sentence telling a smaller number than the record holds, which is the
    loss this reason exists to say. When the kept changes do not add up to the count,
    the row shows the code's default sentence, which claims no number."""

    def test_a_change_that_cannot_be_kept_leaves_the_default_sentence(
        self, tmp_path, monkeypatch
    ):
        plain = {
            "results_read": 10,
            "left_out": 5,
            "changes": [
                {"action": "left_out", "code": "result_unreadable:missing", "count": 3},
                {"action": "left_out", "code": "result_unreadable:enum", "count": 2.0},
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (5, 10)
        assert record.sentence == DEFAULT_SENTENCE
        assert row.error_reason == DEFAULT_SENTENCE

    def test_more_kinds_of_change_than_are_kept_leave_the_default_sentence(
        self, tmp_path, monkeypatch
    ):
        plain = {
            "results_read": 100,
            "left_out": 60,
            "changes": [
                {"action": "left_out", "code": f"kind_{n}", "count": 1}
                for n in range(60)
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        record = row.output_left_out
        assert record is not None
        assert (record.left_out, len(record.changes)) == (60, 50)
        assert record.sentence == DEFAULT_SENTENCE
        assert row.error_reason == DEFAULT_SENTENCE

    def test_control_changes_that_add_up_to_the_count_are_told(
        self, tmp_path, monkeypatch
    ):
        plain = {
            "results_read": 10,
            "left_out": 5,
            "changes": [
                {"action": "left_out", "code": "result_unreadable:missing", "count": 3},
                {"action": "left_out", "code": "result_unreadable:enum", "count": 2},
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.error_reason == (
            "ASH left out 5 of the 10 results its tool reported, which it could not "
            "read (a required field missing, a value the schema does not allow)."
        )


class TestARecordKeepsOnlyWhatAnIngestRecordWrites:
    """The row keeps the actions, codes, pointers and rule ids a record writes, as
    ``IngestRecord`` reads them back, and nothing a plugin chose: a string of its
    own in any of those places is dropped with the change or element that holds it,
    and reaches neither the row nor its dump."""

    @pytest.mark.parametrize(
        ("section", "field"),
        [
            ("changes", "action"),
            ("changes", "code"),
            ("elements", "action"),
            ("elements", "code"),
            ("elements", "pointer"),
            ("elements", "rule_id"),
        ],
    )
    def test_a_string_the_plugin_chose_never_reaches_the_row(
        self, tmp_path, monkeypatch, section, field
    ):
        planted = f"{tmp_path}/plugin-chose-this"
        plain = _a_record_as_ash_writes_it()
        plain[section][0][field] = planted

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (1, 4)
        assert getattr(record, section) == []
        if section == "elements":
            assert record.elements_not_listed == 1
        assert str(tmp_path) not in _what_the_record_added(row)

    def test_a_string_planted_in_every_part_leaves_none_on_the_row(
        self, tmp_path, monkeypatch
    ):
        planted = f"{tmp_path}/plugin-chose-this"
        plain = {
            "results_read": 4,
            "repaired": 0,
            "left_out": 1,
            "changes": [{"action": planted, "code": planted, "count": 1}],
            "elements": [
                {
                    "action": planted,
                    "code": planted,
                    "pointer": planted,
                    "rule_id": planted,
                }
            ],
            "sentence": planted,
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason == DEFAULT_SENTENCE
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (1, 4)
        assert record.sentence == DEFAULT_SENTENCE
        assert str(tmp_path) not in _what_the_record_added(row)

    def test_a_format_name_the_plugin_chose_never_reaches_the_row(
        self, tmp_path, monkeypatch
    ):
        planted = f"{tmp_path}/plugin-chose-this"
        plain = {"results_read": 4, "left_out": 1, "format_name": planted}

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (1, 4)
        assert record.format_name == "SARIF"
        assert str(tmp_path) not in _what_the_record_added(row)

    @pytest.mark.parametrize(
        ("plain", "sentence"),
        [
            ({"results_read": 4, "repaired": 2, "left_out": 0}, None),
            ({"results_read": 4, "left_out": 1}, DEFAULT_SENTENCE),
        ],
        ids=["repairs-alone", "a-result-left-out"],
    )
    def test_a_sentence_the_plugin_wrote_is_not_taken(
        self, tmp_path, monkeypatch, plain, sentence
    ):
        planted = f"{tmp_path}/plugin-chose-this"

        row = _row(
            tmp_path, monkeypatch, CLEAN, plain_record={**plain, "sentence": planted}
        )

        assert row.output_left_out is not None
        assert row.output_left_out.sentence == sentence
        assert str(tmp_path) not in _what_the_record_added(row)

    def test_the_kinds_of_change_are_capped_as_the_elements_are(
        self, tmp_path, monkeypatch
    ):
        plain = {
            "results_read": 100,
            "left_out": 60,
            "changes": [
                {"action": "left_out", "code": f"kind_{n}", "count": 1}
                for n in range(60)
            ],
            "elements": [
                {
                    "action": "left_out",
                    "code": f"kind_{n}",
                    "pointer": f"runs/0/results/{n}",
                    "rule_id": None,
                }
                for n in range(60)
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        record = row.output_left_out
        assert record is not None
        assert len(record.changes) == 50
        assert len(record.elements) == 50
        assert record.elements_not_listed == 10

    def test_control_what_ash_wrote_is_kept_as_it_was_written(
        self, tmp_path, monkeypatch
    ):
        written = _record(left_out=2, repaired=1)
        with written.scoped("template 2"):
            written.note(
                "left_out",
                "result_unreadable:enum",
                ["runs", 0, "results", 5],
                rule_id="F39",
            )
        summary = written.summary()

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=summary)

        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.repaired, record.results_read) == (3, 1, 12)
        assert [change.model_dump() for change in record.changes] == summary["changes"]
        assert [e.model_dump() for e in record.elements] == summary["elements"]
        assert record.elements_not_listed == 0


class TestARowNothingWasEvaluatedFor:
    """A scanner that attempted no target reads SKIPPED, and SKIPPED is no more a
    clean result than PASSED is when a result was left out."""

    def test_control_a_clean_run_that_attempted_nothing_is_skipped(
        self, tmp_path, monkeypatch
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, attempted=0)

        assert row.status == ScannerStatus.SKIPPED, (row.status, row.errors)
        assert row.output_left_out is None

    def test_a_result_left_out_turns_skipped_into_error(self, tmp_path, monkeypatch):
        row = _row(
            tmp_path, monkeypatch, CLEAN, record=_record(left_out=1), attempted=0
        )

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason.startswith("ASH left out 1 of the 12 results")

    def test_a_claim_no_record_can_hold_turns_skipped_into_error(
        self, tmp_path, monkeypatch
    ):
        row = _row(
            tmp_path,
            monkeypatch,
            CLEAN,
            plain_record={"left_out": "3"},
            attempted=0,
        )

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.error_reason == DEFAULT_SENTENCE
        assert row.output_left_out is None


class TestARecordThatLeavesOutMoreThanItReadIsKept:
    """A record that leaves out more results than it says it read, or says nothing
    of what it read, is kept, and the row is graded on it: where the record's
    changes say what was left out, its sentence counts the larger of the two as
    what the tool reported."""

    @pytest.mark.parametrize(
        ("plain", "counts", "sentence"),
        list(MORE_THAN_READ.values()),
        ids=list(MORE_THAN_READ),
    )
    def test_the_record_is_kept_and_the_row_is_graded_on_it(
        self, tmp_path, monkeypatch, plain, counts, sentence
    ):
        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == counts
        assert row.error_reason == sentence
        assert record.sentence == sentence

    def test_a_violation_read_once_with_two_constructs_left_out_is_kept(
        self, tmp_path, monkeypatch
    ):
        """cdk-nag counts a violation once among the results it read and each
        construct it cites that cannot be placed once among those left out, so one
        violation citing two such constructs leaves out more than was read. The
        record is kept, and its sentence gives the two left out as all the tool
        reported: the larger count is the total."""
        record = IngestRecord()
        record.results_read = 1
        for index in range(2):
            record.note(
                "left_out",
                "result_unreadable:missing",
                ["pluginReports", 0, "violations", 0, "violatingConstructs", index],
                rule_id="AwsSolutions-IAM5",
            )
        assert (record.results_read, record.left_out) == (1, 2)

        row = _row(tmp_path, monkeypatch, CLEAN, record=record)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        kept = row.output_left_out
        assert kept is not None
        assert (kept.left_out, kept.results_read) == (2, 1)
        assert row.error_reason == (
            "ASH left out 2 of the 2 results its tool reported, which it could not "
            "read (a required field missing)."
        )
        assert kept.sentence == row.error_reason

    def test_control_as_many_left_out_as_read_is_a_record(self, tmp_path, monkeypatch):
        plain = {
            "results_read": 3,
            "left_out": 3,
            "changes": [
                {"action": "left_out", "code": "result_unreadable:missing", "count": 3}
            ],
        }

        row = _row(tmp_path, monkeypatch, CLEAN, plain_record=plain)

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        record = row.output_left_out
        assert record is not None
        assert (record.left_out, record.results_read) == (3, 3)
        assert row.error_reason == (
            "ASH left out 3 of the 3 results its tool reported, which it could not "
            "read (a required field missing)."
        )


def _two_rows(tmp_path, monkeypatch, record, *, plain_for_source=None):
    """Two executor rows for one cfn-nag instance: source, which leaves *record*
    behind as a scanner that isolated an unreadable result would, then converted,
    whose scan returns early, as a scanner's own ``scan()`` does when it has
    nothing to audit. The scan is bound on the instance, which the class wrapper
    that starts a record for each target never saw, so the executor's own reset
    is what keeps the source's record off the converted row. With
    *plain_for_source*, the plugin's ``output_ingest_record`` is that value while
    the source is the last target scanned, and nothing once the converted one is."""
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
    scanned: list = []

    def scan(target, target_type, *args, **kwargs):
        scanned.append(target_type)
        if target_type == "source":
            report = original(target, target_type, *args, **kwargs)
            answered.append(report)
            if record is not None:
                scanner._ingest_record = record
            return report
        scanner.targets_attempted = 1
        scanner.targets_failed = 0
        return answered[0]

    monkeypatch.setattr(scanner, "scan", scan)
    if plain_for_source is not None:
        monkeypatch.setattr(
            CfnNagScanner,
            "output_ingest_record",
            property(
                lambda self: plain_for_source if scanned[-1:] == ["source"] else None
            ),
        )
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

    def test_the_converted_row_does_not_carry_the_source_targets_unusable_claim(
        self, tmp_path, monkeypatch
    ):
        """A claim no record can hold is graded on the target that made it: the
        converted row, whose scan made none, stays as its own scan left it."""
        rows = _two_rows(
            tmp_path, monkeypatch, None, plain_for_source={"left_out": "3"}
        )

        source = rows["source"]
        assert source.status == ScannerStatus.ERROR, source.errors
        assert source.error_reason == DEFAULT_SENTENCE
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


class TestAnOutputRecordMayLeaveOutMoreThanItRead:
    """The model holds a record whose count left out is above its count of results
    read, so the executor's reader can keep cdk-nag's. A count that is not a count
    still does not validate: the reader then keeps only the count it could read, or
    no record."""

    def test_a_record_that_leaves_out_more_than_it_read_validates(self):
        record = OutputLeftOut.model_validate({"results_read": 2, "left_out": 3})

        assert (record.results_read, record.left_out) == (2, 3)

    def test_a_record_that_leaves_out_a_result_with_none_read_validates(self):
        record = OutputLeftOut.model_validate({"left_out": 1})

        assert (record.results_read, record.left_out) == (0, 1)

    def test_a_container_holds_such_a_record(self):
        container = ScanResultsContainer.model_validate(
            {
                "scanner_name": "x",
                "output_left_out": {"results_read": 2, "left_out": 3},
            }
        )

        record = container.output_left_out
        assert record is not None
        assert (record.results_read, record.left_out) == (2, 3)

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("left_out", "3"),
            ("left_out", 1.0),
            ("left_out", -1),
            ("results_read", "5"),
        ],
        ids=[
            "a-left-out-that-is-a-string",
            "a-left-out-that-is-a-float",
            "a-negative-left-out",
            "a-results-read-that-is-a-string",
        ],
    )
    def test_control_a_count_that_is_not_a_count_still_does_not_validate(
        self, field, value
    ):
        """The row cell for a count of results read that is not a count rests on
        this: the whole record fails, so the record of the count alone is kept."""
        with pytest.raises(ValidationError):
            OutputLeftOut.model_validate(
                {"results_read": 5, "left_out": 1, field: value}
            )

    def test_control_as_many_left_out_as_read_validates(self):
        record = OutputLeftOut.model_validate({"results_read": 3, "left_out": 3})

        assert (record.results_read, record.left_out) == (3, 3)

    def test_control_repairs_alone_validate_with_nothing_read(self):
        record = OutputLeftOut.model_validate({"repaired": 2})

        assert (record.results_read, record.left_out, record.repaired) == (0, 0, 2)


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
