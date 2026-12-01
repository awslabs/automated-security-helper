# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The GitLab SAST ``scan`` section and vulnerability ids tell the truth about the run.

Three things the report used to get wrong:

* ``scan.status`` read ``success`` with no ``messages`` when a selected scanner
  was MISSING or at ERROR, so a run that scanned nothing was byte-identical to
  a clean scan of the same tree.
* ``scan.start_time`` and ``end_time`` were ``generated_at`` cut at the first
  ``+``: a negative offset survived (schema-invalid) and a positive one left
  local wall time labelled as the UTC the schema documents.
* ``id`` and the ASH finding-id identifier hashed the rule, file and line only,
  so two distinct findings of one rule at one line shared an id, and the id
  differed from the one every other ASH report gives the same finding.
"""

import json
import re
import sys
from datetime import datetime, timedelta, timezone

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.interactions import run_ash_scan
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerStatusInfo,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.gitlab_sast_reporter import (
    GitLabSASTReporter,
)
from automated_security_helper.schemas.sarif_schema_model import (
    ArtifactLocation,
    Kind,
    Location,
    Message,
    PhysicalLocation,
    PropertyBag,
    Region,
    Result,
)
from automated_security_helper.utils.content_db_staleness import ContentDbAgeRecord
from automated_security_helper.utils.sarif_utils import get_finding_id
from tests.utils.dropped_plugin_modules import (
    record_of_a_submodule_of_an_operator_package,
    record_of_two_modules_shown_as_value,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def reporter(test_plugin_context):
    return GitLabSASTReporter(context=test_plugin_context)


def _scanner_message(name: str, status: ScannerStatus) -> str:
    """The exact text the report gives a scanner that did not complete. An enum
    repr (``ScannerStatus.MISSING``) in the message would fail this, where a
    substring check on the status value passed it."""
    return (
        f"Scanner {name} did not complete ({status.value}); its findings are "
        "absent from this report."
    )


#: The one ``warn`` message the report gives when the scan module cannot say
#: what the scan covered (it raised, or could not be imported).
_COVERAGE_UNREAD = {
    "level": "warn",
    "value": (
        "Scanner coverage could not be determined; this report cannot say "
        "whether the scan was complete."
    ),
}


def _result(rule_id: str, text: str, kind: Kind | None = None) -> Result:
    # ``kind`` is passed only when given: the model's default is ``fail``, and
    # an explicit None would be a different result from the one every other
    # test here builds.
    extra = {"kind": kind} if kind is not None else {}
    return Result(
        ruleId=rule_id,
        message=Message(text=text),
        properties=PropertyBag(scanner_name="bandit"),
        locations=[
            Location(
                physicalLocation=PhysicalLocation(
                    artifactLocation=ArtifactLocation(uri="app/main.py"),
                    region=Region(startLine=7),
                )
            )
        ],
        **extra,
    )


def _model(*results: Result) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.sarif.runs[0].results = list(results)
    return model


class TestScanStatusReportsScannersThatDidNotComplete:
    def _with_scanner(
        self, status: ScannerStatus, *results: Result, excluded: bool = False
    ) -> AshAggregatedResults:
        model = _model(*results)
        model.ash_config = AshConfig(project_name="scan-status-test")
        model.scanner_results["bandit"] = ScannerStatusInfo(
            status=status,
            excluded=excluded,
            dependencies_satisfied=status is not ScannerStatus.MISSING,
        )
        model.additional_reports["bandit"] = {
            "source": {"scanner_name": "bandit", "status": status.value}
        }
        return model

    @pytest.mark.parametrize("status", [ScannerStatus.MISSING, ScannerStatus.ERROR])
    def test_status_is_failure_with_a_message_naming_the_scanner(
        self, reporter, status
    ):
        report = json.loads(reporter.report(self._with_scanner(status)))

        assert report["scan"]["status"] == "failure"
        values = [m["value"] for m in report["scan"]["messages"]]
        assert _scanner_message("bandit", status) in values, values
        assert all(m["level"] == "warn" for m in report["scan"]["messages"])

    def test_a_completed_scanner_keeps_a_clean_success(self, reporter):
        report = json.loads(reporter.report(self._with_scanner(ScannerStatus.PASSED)))

        assert report["scan"]["status"] == "success"
        assert "messages" not in report["scan"]

    def test_a_failed_scanner_is_one_that_ran_and_found_something(self, reporter):
        """FAILED is an outcome (the scanner ran and its findings failed the
        gate), not a coverage gap: no message says it did not complete."""
        model = self._with_scanner(ScannerStatus.FAILED, _result("B105", "x = 's'"))

        report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert not any(
            "did not complete" in m["value"] for m in report["scan"].get("messages", [])
        )

    def test_an_excluded_scanner_is_not_a_coverage_gap(self, reporter):
        """Beside a scanner that ran: a run whose every scanner is SKIPPED has
        scanned nothing at all, which is a message of its own."""
        model = self._with_scanner(ScannerStatus.PASSED)
        model.scanner_results["semgrep"] = ScannerStatusInfo(
            status=ScannerStatus.SKIPPED, excluded=True, dependencies_satisfied=True
        )
        model.additional_reports["semgrep"] = {
            "source": {"scanner_name": "semgrep", "status": ScannerStatus.SKIPPED.value}
        }

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "success"
        assert "messages" not in report["scan"]

    def test_an_error_scanner_with_findings_is_still_reported_as_a_failure(
        self, reporter
    ):
        """The masking case: a scanner at ERROR whose partial output still holds a
        finding reports the finding AND the gap, never one hiding the other."""
        model = self._with_scanner(ScannerStatus.ERROR, _result("B105", "x = 's'"))

        report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert report["scan"]["status"] == "failure"
        values = [m["value"] for m in report["scan"]["messages"]]
        assert _scanner_message("bandit", ScannerStatus.ERROR) in values, values

    @pytest.mark.parametrize("status", [ScannerStatus.MISSING, ScannerStatus.ERROR])
    def test_the_operators_gate_off_keeps_success_and_still_warns(
        self, reporter, status
    ):
        """``fail_on_incomplete_scanners: false`` is the operator accepting an
        incomplete scan: the exit code is 0, and this report said ``failure``
        beside it. The gap is still a ``warn`` message; the status follows the
        operator's gate, as the exit code does."""
        model = self._with_scanner(status)
        model.ash_config = AshConfig(
            project_name="scan-status-test", fail_on_incomplete_scanners=False
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "success"
        values = [m["value"] for m in report["scan"]["messages"]]
        assert _scanner_message("bandit", status) in values, values
        assert all(m["level"] == "warn" for m in report["scan"]["messages"])

    def test_the_gate_defaults_on_when_the_model_carries_no_config(self, reporter):
        """A results object with no config answers as the exit code's resolver
        does with no config at all: the gate is on."""
        model = self._with_scanner(ScannerStatus.MISSING)
        model.ash_config = None

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "failure"

    def test_a_scan_module_that_cannot_be_imported_keeps_the_vulnerabilities(
        self, reporter, monkeypatch
    ):
        """The import of the scan entry point sat outside the guard, so an import
        failure reached ``report()`` and became the failure artefact with no
        vulnerabilities, the very loss the guard exists to prevent."""
        model = self._with_scanner(ScannerStatus.MISSING, _result("B105", "x = 's'"))
        monkeypatch.setitem(
            sys.modules, "automated_security_helper.interactions.run_ash_scan", None
        )

        report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert report["scan"]["messages"] == [_COVERAGE_UNREAD]


def _stale_record(scanner: str, database: str) -> ContentDbAgeRecord:
    measured_at = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
    return ContentDbAgeRecord(
        name=database,
        scanner=scanner,
        built=measured_at - timedelta(days=9),
        measured_by="the scanner's own report",
        max_age=timedelta(days=7),
        measured_at=measured_at,
        policy="fail",
        bound_source="config",
        bound_is_tool_default=False,
        refresh="run the scanner's database update",
    )


#: One ``ScanIncompleteness`` per arm of the exit code that is not a scanner row,
#: with the words a reader of the report should find about it.
_OTHER_ARMS = {
    "converter-did-not-run": (
        run_ash_scan.ScanIncompleteness(
            converters=(
                run_ash_scan.IncompleteConverter("archive", "the tool crashed"),
            )
        ),
        (
            "Converter archive did not complete (the tool crashed); the inputs it "
            "would have converted were not scanned."
        ),
    ),
    "rule-not-evaluated": (
        run_ash_scan.ScanIncompleteness(unevaluated_rules=("AwsSolutions-S1",)),
        (
            "Rule AwsSolutions-S1 could not be evaluated; what it would have found "
            "is absent from this report."
        ),
    ),
    "stale-database": (
        run_ash_scan.ScanIncompleteness(
            stale_content_databases=(_stale_record("grype", "vulnerability-db"),)
        ),
        (
            "Scanner grype ran against a content database (vulnerability-db) past "
            "its declared age bound; its findings may be out of date."
        ),
    ),
    "tool-could-not-be-stopped": (
        run_ash_scan.ScanIncompleteness(could_not_stop=(("semgrep", "pid 4242"),)),
        (
            "Scanner semgrep's tool could not be stopped (pid 4242); it may still "
            "have been writing when this report was taken."
        ),
    ),
}


def _answering(facts: run_ash_scan.ScanIncompleteness):
    """A stand-in for ``scan_incompleteness`` that answers *facts* with the gate
    on and, with it off, only the arms the exit code asks with the gate off."""

    def fake(results, *, gate, **kwargs):
        if gate:
            return facts
        return run_ash_scan.ScanIncompleteness(
            unevaluated_rules=facts.unevaluated_rules,
            stale_content_databases=facts.stale_content_databases,
            could_not_stop=facts.could_not_stop,
        )

    return fake


#: The two kinds of key ``dropped_plugin_modules`` holds: a plugin module a config
#: the operator did not write named and ASH dropped, and the module that defines a
#: plugin class ASH left out of the scan. The record carries a module and a reason
#: either way, so the report says only what holds of both.
_NAMED_MODULE = ("zz_off_host_plugins", "its plugins send data off the host")
_LEFT_OUT_CLASS_MODULE = (
    "acme_ash_plugins.s3_variant",
    "its reporters send findings off the host",
)
_BOTH_KINDS_OF_KEY = pytest.mark.parametrize(
    "row",
    [_NAMED_MODULE, _LEFT_OUT_CLASS_MODULE],
    ids=["named-module", "left-out-class"],
)


class TestScanStatusReportsEveryArmOfTheExitCode:
    """``scan.status`` read two of the exit code's arms (incomplete scanners and
    no scanner having run), so a scan that exited 1 because a rule was not
    evaluated, a converter did not run, a content database was stale or a tool
    could not be stopped read ``success`` with no message: byte-identical to a
    clean scan, with every scanner PASSED."""

    @pytest.mark.parametrize("arm", list(_OTHER_ARMS), ids=list(_OTHER_ARMS))
    def test_each_arm_is_a_failure_with_its_own_message(
        self, reporter, monkeypatch, arm
    ):
        facts, expected = _OTHER_ARMS[arm]
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model(_result("B105", "x = 's'"))
        model.ash_config = AshConfig(project_name="scan-status-test")

        report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert report["scan"]["status"] == "failure"
        assert report["scan"]["messages"] == [{"level": "warn", "value": expected}]

    @pytest.mark.parametrize(
        "arm", ["rule-not-evaluated", "stale-database", "tool-could-not-be-stopped"]
    )
    def test_an_arm_the_gate_does_not_cover_fails_the_scan_with_the_gate_off(
        self, reporter, monkeypatch, arm
    ):
        """These arms exit 1 whatever ``fail_on_incomplete_scanners`` says, so
        the status follows them with the gate off too."""
        facts, expected = _OTHER_ARMS[arm]
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model()
        model.ash_config = AshConfig(
            project_name="scan-status-test", fail_on_incomplete_scanners=False
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "failure"
        assert report["scan"]["messages"] == [{"level": "warn", "value": expected}]

    def test_a_converter_behind_the_gate_keeps_success_with_the_gate_off(
        self, reporter, monkeypatch
    ):
        facts, expected = _OTHER_ARMS["converter-did-not-run"]
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model()
        model.ash_config = AshConfig(
            project_name="scan-status-test", fail_on_incomplete_scanners=False
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "success"
        assert report["scan"]["messages"] == [{"level": "warn", "value": expected}]

    @staticmethod
    def _a_dropped_plugin_module(row):
        """One ``ScanIncompleteness`` whose only cause is *row*, a (module, reason)
        pair of ``dropped_plugin_modules`` (a plugin module a config the operator did
        not write named and ASH dropped, or the module that defines a plugin class ASH
        left out of the scan), with the message the report gives it. Built in the
        test, not in ``_OTHER_ARMS``, so a tree that does not have the field fails
        this cell and not the import of the whole file."""
        module, reason = row
        facts = run_ash_scan.ScanIncompleteness(dropped_plugin_modules=(row,))
        expected = (
            f"ASH left plugins of plugin module {module} out of the scan ({reason}); "
            "those plugins may not have run, so what they would have found may be "
            "absent from this report."
        )
        return facts, expected

    @_BOTH_KINDS_OF_KEY
    def test_a_dropped_plugin_module_is_a_failure_with_its_own_message(
        self, reporter, monkeypatch, row
    ):
        """Red until the wording change: the message says the module was not loaded."""
        facts, expected = self._a_dropped_plugin_module(row)
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model(_result("B105", "x = 's'"))
        model.ash_config = AshConfig(project_name="scan-status-test")

        report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert report["scan"]["status"] == "failure"
        assert report["scan"]["messages"] == [{"level": "warn", "value": expected}]

    @_BOTH_KINDS_OF_KEY
    def test_a_dropped_plugin_module_behind_the_gate_keeps_success_with_the_gate_off(
        self, reporter, monkeypatch, row
    ):
        """It is a gated arm, as a scanner that did not run is: the status follows
        the gate, and the message is still there to say what the report lacks.
        Red until the wording change: the message says the module was not loaded."""
        facts, expected = self._a_dropped_plugin_module(row)
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model()
        model.ash_config = AshConfig(
            project_name="scan-status-test", fail_on_incomplete_scanners=False
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "success"
        assert report["scan"]["messages"] == [{"level": "warn", "value": expected}]

    def test_every_arm_at_once_lists_every_message(self, reporter, monkeypatch):
        facts = run_ash_scan.ScanIncompleteness(
            scanners=(("bandit", "MISSING"),),
            converters=(run_ash_scan.IncompleteConverter("archive", "crashed"),),
            unevaluated_rules=("AwsSolutions-S1", "AwsSolutions-S2"),
            could_not_stop=(("semgrep", "pid 4242"),),
        )
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(facts))
        model = _model()
        model.ash_config = AshConfig(project_name="scan-status-test")

        report = json.loads(reporter.report(model))

        values = [m["value"] for m in report["scan"]["messages"]]
        assert report["scan"]["status"] == "failure"
        assert len(values) == 5
        assert values[0] == (
            "Scanner bandit did not complete (MISSING); its findings are absent "
            "from this report."
        )
        assert values[1].startswith("Converter archive did not complete (crashed)")
        assert values[2].startswith("Rule AwsSolutions-S1 could not be evaluated")
        assert values[3].startswith("Rule AwsSolutions-S2 could not be evaluated")
        assert values[4].startswith("Scanner semgrep's tool could not be stopped")

    def test_the_status_is_read_from_the_exit_codes_object_not_the_messages(
        self, reporter, monkeypatch
    ):
        """A ``ScanIncompleteness`` that is truthy for a reason this reporter has
        no message for still fails the scan: the status is the object's truth
        value, so the next arm the exit code grows is not read as success."""

        class _Newer(run_ash_scan.ScanIncompleteness):
            def __bool__(self):
                return True

        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", _answering(_Newer()))
        model = _model()
        model.ash_config = AshConfig(project_name="scan-status-test")

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "failure"


class TestACoverageThatCannotBeReadIsNotVouchedFor:
    """When ``scan_incompleteness`` itself raised, the report said ``success``
    with no message, the loss logged at DEBUG: a MISSING scanner read as a
    clean scan. The vulnerabilities are kept, as before; the report now says it
    cannot vouch for coverage, and under a gate that is on the scan reads as
    incomplete."""

    @staticmethod
    def _raising(results, *, gate, **kwargs):
        raise RuntimeError("the scan module could not read this model")

    def test_a_raising_read_is_a_warning_and_a_failure_under_the_gate(
        self, reporter, monkeypatch, caplog
    ):
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", self._raising)
        model = _model(_result("B105", "x = 's'"))
        model.ash_config = AshConfig(project_name="scan-status-test")

        with caplog.at_level("WARNING"):
            report = json.loads(reporter.report(model))

        assert len(report["vulnerabilities"]) == 1
        assert report["scan"]["status"] == "failure"
        assert report["scan"]["messages"] == [
            {
                "level": "warn",
                "value": (
                    "Scanner coverage could not be determined; this report "
                    "cannot say whether the scan was complete."
                ),
            }
        ]
        assert any(
            "coverage could not be determined" in record.getMessage()
            and record.levelname == "WARNING"
            for record in caplog.records
        )

    def test_with_the_gate_off_the_warning_stays_and_the_status_is_success(
        self, reporter, monkeypatch
    ):
        monkeypatch.setattr(run_ash_scan, "scan_incompleteness", self._raising)
        model = _model()
        model.ash_config = AshConfig(
            project_name="scan-status-test", fail_on_incomplete_scanners=False
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "success"
        assert [m["level"] for m in report["scan"]["messages"]] == ["warn"]

    def test_an_unimportable_scan_module_reads_the_same_way(
        self, reporter, monkeypatch
    ):
        model = _model()
        model.ash_config = AshConfig(project_name="scan-status-test")
        monkeypatch.setitem(
            sys.modules, "automated_security_helper.interactions.run_ash_scan", None
        )

        report = json.loads(reporter.report(model))

        assert report["scan"]["status"] == "failure"
        assert report["scan"]["messages"] == [_COVERAGE_UNREAD]


class TestADroppedPluginModuleGetsOneMessageThatSaysOnlyWhatHolds:
    """The record holds a row per module, so two modules an environment entry names
    get two messages. A row can also be a module whose plugins ran (a config file
    names a submodule of a package the operator names with --ash-plugin-modules, and
    that option clears a module a config file named only under its exact name), so a
    message does not say the plugins of a listed module did not run."""

    @staticmethod
    def _messages_of(record):
        facts = run_ash_scan.ScanIncompleteness(
            dropped_plugin_modules=tuple(record.items())
        )
        return [m["value"] for m in GitLabSASTReporter._coverage_messages(facts)]

    def test_two_modules_shown_as_value_get_two_messages(self):
        """Red at the base: the two modules shared one row, so one message."""
        messages = self._messages_of(record_of_two_modules_shown_as_value())

        assert len(messages) == 2, messages
        assert messages[0].startswith(
            "ASH left plugins of plugin module <value> out of the scan ("
        ), messages
        assert messages[1].startswith(
            "ASH left plugins of plugin module <value>#2 out of the scan ("
        ), messages

    def test_a_module_the_operators_package_can_load_is_not_said_not_to_have_run(
        self,
    ):
        """Red at the base: the message says its plugins did not run."""
        (message,) = self._messages_of(record_of_a_submodule_of_an_operator_package())

        assert "plugins did not run" not in message, message
        assert message.endswith(
            "those plugins may not have run, so what they would have found may be "
            "absent from this report."
        ), message


class TestScanTimestampsAreUtc:
    @pytest.mark.parametrize(
        ("generated_at", "expected"),
        [
            ("2026-10-29T10:00:00-07:00", "2026-10-29T17:00:00"),
            ("2026-10-29T10:00:00+02:00", "2026-10-29T08:00:00"),
            ("2026-10-29T10:00:00+00:00", "2026-10-29T10:00:00"),
            ("2026-10-29T10:00:00Z", "2026-10-29T10:00:00"),
            ("2026-10-29T10:00:00", "2026-10-29T10:00:00"),
            # datetime.isoformat()'s default form; the schema pattern has no
            # fraction, so it is cut
            ("2026-10-29T10:00:00.123456+00:00", "2026-10-29T10:00:00"),
            # the UTC instant falls on the next calendar day
            ("2026-10-29T20:00:00-07:00", "2026-10-30T03:00:00"),
        ],
    )
    def test_the_scan_times_are_the_utc_instant(self, reporter, generated_at, expected):
        model = _model()
        model.metadata.generated_at = generated_at

        scan = json.loads(reporter.report(model))["scan"]

        assert scan["start_time"] == expected
        assert scan["end_time"] == expected

    @pytest.mark.parametrize("generated_at", ["", "not-a-date", "2026-13-45T99:00:00"])
    def test_a_malformed_generated_at_still_yields_a_schema_shaped_document(
        self, reporter, generated_at
    ):
        """A timestamp that will not parse falls back to the current UTC instant
        in the schema's form, on the report path and on the failure path, so a
        bad ``generated_at`` never costs the artefact."""
        model = _model()
        model.metadata.generated_at = generated_at
        pattern = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"

        report = json.loads(reporter.report(model))
        failure = json.loads(reporter._failure_report(model, "detail"))

        assert report["scan"]["status"] == "success"
        assert re.fullmatch(pattern, report["scan"]["start_time"])
        assert re.fullmatch(pattern, report["scan"]["end_time"])
        assert failure["scan"]["status"] == "failure"
        assert re.fullmatch(pattern, failure["scan"]["start_time"])

    def test_the_failure_report_uses_the_same_conversion(self, reporter):
        model = _model()
        model.metadata.generated_at = "2026-10-29T10:00:00-07:00"

        scan = json.loads(reporter._failure_report(model, "detail"))["scan"]

        assert scan["start_time"] == "2026-10-29T17:00:00"


class TestVulnerabilityIdsAreTheSharedFindingIds:
    def test_two_findings_of_one_rule_at_one_line_get_distinct_ids(self, reporter):
        model = _model(
            _result("B105", "password = 'first'"),  # pragma: allowlist secret
            _result("B105", "password = 'second'"),  # pragma: allowlist secret
        )

        first, second = json.loads(reporter.report(model))["vulnerabilities"]

        assert first["id"] != second["id"]
        first_ash = [
            i["value"] for i in first["identifiers"] if i["type"] == "ash-finding-id"
        ]
        second_ash = [
            i["value"] for i in second["identifiers"] if i["type"] == "ash-finding-id"
        ]
        assert first_ash != second_ash

    def test_those_two_findings_still_share_the_scanners_rule_identifier(
        self, reporter
    ):
        """GitLab merges vulnerabilities that share a location and any one
        identifier other than CWE. Two hits of one rule at one line share the
        scanner's rule identifier and the location, so their distinct ids do not
        by themselves keep both in GitLab."""
        model = _model(
            _result("B105", "password = 'first'"),  # pragma: allowlist secret
            _result("B105", "password = 'second'"),  # pragma: allowlist secret
        )

        first, second = json.loads(reporter.report(model))["vulnerabilities"]

        def rule_identifiers(vuln):
            return [i for i in vuln["identifiers"] if i["type"] == "bandit-rule"]

        assert rule_identifiers(first) == rule_identifiers(second) != []
        assert first["location"] == second["location"]

    def test_findings_with_no_scanner_name_are_told_apart_by_their_ids_alone(
        self, reporter
    ):
        """With no scanner name there is no rule identifier, so the ids are the
        only identifiers the two vulnerabilities carry and they differ."""
        results = [
            _result("B105", "password = 'first'"),  # pragma: allowlist secret
            _result("B105", "password = 'second'"),  # pragma: allowlist secret
        ]
        for result in results:
            result.properties = None

        first, second = json.loads(reporter.report(_model(*results)))["vulnerabilities"]

        assert [i["type"] for i in first["identifiers"]] == ["ash-finding-id"]
        assert [i["type"] for i in second["identifiers"]] == ["ash-finding-id"]
        assert first["identifiers"] != second["identifiers"]

    def test_the_id_is_the_flattened_findings_id(self, reporter):
        model = _model(_result("B105", "hardcoded password string"))

        (vuln,) = json.loads(reporter.report(model))["vulnerabilities"]

        (flat,) = model.to_flat_vulnerabilities()
        assert vuln["id"] == flat.id
        assert {
            i["value"] for i in vuln["identifiers"] if i["type"] == "ash-finding-id"
        } == {flat.id}

    def test_a_no_problem_result_between_two_findings_keeps_their_shared_ids(
        self, reporter
    ):
        """The shared ids are read by position over every result, the ``pass``,
        ``notApplicable`` and ``informational`` ones the report leaves out
        included, so the flattening has to keep a row for those too or every
        finding after one would fall back to its legacy id. cdk-nag emits them
        in ordinary scans."""
        model = _model(
            _result("B105", "first"),
            _result("AwsSolutions-S1", "not evaluated", kind=Kind.notApplicable),
            _result("B106", "second"),
        )

        vulns = json.loads(reporter.report(model))["vulnerabilities"]

        flat = model.to_flat_vulnerabilities()
        assert [row.rule_id for row in flat] == ["B105", "AwsSolutions-S1", "B106"]
        assert [v["name"] for v in vulns] == ["B105", "B106"]
        assert [v["id"] for v in vulns] == [flat[0].id, flat[2].id]

    def test_an_extra_flattened_row_takes_no_other_findings_id(
        self, reporter, monkeypatch
    ):
        """The length check used to run after the list was cut to size, so a
        flattening with an extra row passed it and every id after the extra row
        named another finding. Then a differing length made every finding keep
        its legacy id, which changed every id between two pipelines of the same
        tree for one stray row. Now an extra row is walked past: a row that
        describes no result is paired with none, and the rows that describe
        their results keep their ids."""
        model = _model(_result("B105", "one"), _result("B106", "two"))
        flat = list(model.to_flat_vulnerabilities())
        extra = flat[0].model_copy(update={"id": "an-extra-row", "rule_id": "B999"})
        monkeypatch.setattr(
            AshAggregatedResults,
            "to_flat_vulnerabilities",
            lambda self: [flat[0], extra, flat[1]],
        )

        ids = [v["id"] for v in json.loads(reporter.report(model))["vulnerabilities"]]

        assert ids == [flat[0].id, flat[1].id]

    @pytest.mark.parametrize(
        "drift",
        [{"rule_id": "B999"}, {"file_path": "elsewhere/other.py"}],
        ids=["another-rule", "another-file"],
    )
    def test_a_row_describing_another_finding_falls_back_alone(
        self, reporter, monkeypatch, drift
    ):
        """One drifted pair costs that finding its shared id and no other: the
        fallback used to be all-or-nothing, which changed every id of the report
        between two pipelines of the same tree."""
        model = _model(
            _result("B105", "one"), _result("B106", "two"), _result("B107", "three")
        )
        flat = list(model.to_flat_vulnerabilities())
        drifted = flat[1].model_copy(update={"id": "drifted-row", **drift})
        monkeypatch.setattr(
            AshAggregatedResults,
            "to_flat_vulnerabilities",
            lambda self: [flat[0], drifted, flat[2]],
        )

        first, second, third = json.loads(reporter.report(model))["vulnerabilities"]

        assert first["id"] == flat[0].id
        assert third["id"] == flat[2].id
        assert second["id"] not in {"drifted-row", flat[1].id}

    def test_two_legacy_ids_of_one_rule_at_one_line_are_told_apart(
        self, reporter, monkeypatch
    ):
        """When the flattening cannot be read every finding keeps the legacy
        rule-file-line id, and two findings of one rule at one line then shared
        both the id and the ASH finding-id identifier, so GitLab merged them.
        The first keeps the legacy id as it was; the second gets an occurrence of
        its own, as the shared ids and the OCSF fallback uids already do."""
        model = _model(
            _result("B105", "password = 'first'"),  # pragma: allowlist secret
            _result("B105", "password = 'second'"),  # pragma: allowlist secret
            _result("B106", "other"),
        )

        def _unreadable(self):
            raise RuntimeError("no flattening")

        monkeypatch.setattr(
            AshAggregatedResults, "to_flat_vulnerabilities", _unreadable
        )
        legacy = get_finding_id(
            rule_id="B105", file="app/main.py", start_line=7, end_line=7
        )

        first, second, third = json.loads(reporter.report(model))["vulnerabilities"]

        assert first["id"] == legacy
        assert second["id"] != legacy
        assert third["id"] == get_finding_id(
            rule_id="B106", file="app/main.py", start_line=7, end_line=7
        )
        ash_ids = [
            [i["value"] for i in v["identifiers"] if i["type"] == "ash-finding-id"]
            for v in (first, second)
        ]
        assert ash_ids == [[first["id"]], [second["id"]]]
        # Deterministic: the same report twice gives the same second id.
        again = json.loads(reporter.report(model))["vulnerabilities"]
        assert [v["id"] for v in again] == [first["id"], second["id"], third["id"]]
