# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One advisory npm-audit cannot convert is left out, and the rest of the report is read.

The scanner reads a report from npm, yarn or pnpm and builds SARIF from it. A part
of one advisory that is not the shape the tool writes (a number where the CWE list
is, a number where the installed copies are) used to raise while the advisory's
record was built, and every lockfile's findings were lost with it. The advisory is
now left out and counted on the scanner's record (``output_ingest_record``), and
the report's other advisories are converted.

A part that is an object or a string where the tool writes a list did not raise:
it was read as the object's keys, or as one item for each character, and the
advisory was kept. It is still kept. The part is dropped, since the advisory's
level, rule, location and message come from none of these parts, and the drop is
counted on the record as a repair, so the finding stays and the row is graded on
it.

A rule that cannot be built also takes every installed copy of its advisory with
it, and each copy is counted.
"""

from __future__ import annotations

import json
import re
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    npm_audit_scanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.npm_audit_scanner import (
    NpmAuditScanner,
    NpmAuditScannerConfig,
)
from automated_security_helper.utils.package_identity import identity_properties
from tests.utils.aws_isolation import isolate_from_aws

pytestmark = pytest.mark.unit

URL_ONE = "https://github.com/advisories/GHSA-xvch-5gv4-984h"
RULE_ONE = "GHSA-xvch-5gv4-984h"


@pytest.fixture
def scanner(tmp_path, monkeypatch) -> NpmAuditScanner:
    isolate_from_aws(monkeypatch, tmp_path)
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    context = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    return NpmAuditScanner(context=context, config=NpmAuditScannerConfig())


@pytest.fixture(autouse=True)
def _unknown_versions(monkeypatch):
    """Stand in for the lockfile index: no node has a known installed version."""

    def identity(pkg_name, node_path, lock_rel, lock_index):
        return identity_properties(pkg_name, None, node_path)

    monkeypatch.setattr(NpmAuditScanner, "_node_identity", staticmethod(identity))


def _via(url: str, source: int, rng: str = "<2.0.0") -> dict:
    return {
        "source": source,
        "name": "minimist",
        "title": f"Advisory {source}",
        "severity": "high",
        "cwe": ["CWE-1321"],
        "url": url,
        "range": rng,
    }


def _npm_report(via: dict, nodes=("node_modules/minimist",)) -> dict:
    return {
        "auditReportVersion": 2,
        "vulnerabilities": {
            "minimist": {
                "name": "minimist",
                "severity": "high",
                "via": [via],
                "range": via["range"],
                "nodes": list(nodes),
                "fixAvailable": True,
            }
        },
        "metadata": {"vulnerabilities": {"high": 1}},
    }


def _v1_advisory(advisory_id: int, **fields) -> dict:
    advisory = {
        "id": advisory_id,
        "module_name": f"package-{advisory_id}",
        "title": f"Advisory {advisory_id}",
        "url": f"https://github.com/advisories/GHSA-{advisory_id}",
        "severity": "high",
        "cwe": ["CWE-79"],
        "vulnerable_versions": "<2.0.0",
        "patched_versions": ">=2.0.0",
        "findings": [{"version": "1.0.0", "paths": [f"root>package-{advisory_id}"]}],
    }
    advisory.update(fields)
    return advisory


def _refusing_a_rule(monkeypatch, rule_id: str) -> None:
    """The scanner's own build of the one rule ``rule_id`` raises, as a rule the
    SARIF model refuses would."""
    real = npm_audit_scanner.ReportingDescriptor

    def build(**fields):
        if fields.get("id") == rule_id:
            raise ValueError("a rule the model refuses")
        return real(**fields)

    monkeypatch.setattr(npm_audit_scanner, "ReportingDescriptor", build)


def _packages(results) -> list[str]:
    """The package each result names, read from its message
    (``<title> in <package> <range>. <url>``)."""
    found = (re.search(r" in (package-\d+) ", r.message.root.text) for r in results)
    return sorted(match.group(1) for match in found if match is not None)


def _summary(scanner) -> dict:
    summary = scanner._ingest_record.summary()
    assert summary is not None, "nothing was noted"
    return summary


class TestAdvisoryOfYarnAndPnpmThatDoesNotConvert:
    @pytest.mark.parametrize(
        "damage",
        [
            {"cwe": 79},
            {"cwe": True},
            {"findings": 5},
            {"findings": True},
            {"findings": [{"version": "1.0.0", "paths": 7}]},
            {"findings": [{"version": "1.0.0", "paths": True}]},
        ],
        ids=[
            "cwe_a_number",
            "cwe_true",
            "findings_a_number",
            "findings_true",
            "paths_a_number",
            "paths_true",
        ],
    )
    def test_a_pnpm_advisory_is_left_out_and_the_others_are_kept(self, scanner, damage):
        """A number or ``true`` where the tool writes a list cannot be read as one,
        or as anything else: it raised before the advisory's results could be made."""
        report = {
            "advisories": {
                "1": _v1_advisory(1, **damage),
                "2": _v1_advisory(2),
                "3": _v1_advisory(3),
            },
            "metadata": {"vulnerabilities": {"high": 3}},
        }

        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")

        assert _packages(sarif.runs[0].results) == ["package-2", "package-3"]
        summary = _summary(scanner)
        assert (summary["left_out"], summary["results_read"]) == (1, 3)
        assert "package-1" not in json.dumps(summary)

    @pytest.mark.parametrize(
        ("damage", "code"),
        [
            ({"cwe": {"id": 79}}, "cwe_unreadable"),
            (
                {"findings": {"0": {"version": "1.0.0", "paths": ["root>package-1"]}}},
                "installed_versions_unreadable",
            ),
            ({"findings": "1.0.0"}, "installed_versions_unreadable"),
            (
                {"findings": [{"version": "1.0.0", "paths": {"0": "root>package-1"}}]},
                "dependency_paths_unreadable",
            ),
            (
                {"findings": [{"version": "1.0.0", "paths": "root>package-1"}]},
                "dependency_paths_unreadable",
            ),
        ],
        ids=[
            "cwe_an_object",
            "findings_an_object",
            "findings_a_string",
            "paths_an_object",
            "paths_a_string",
        ],
    )
    def test_a_pnpm_advisory_with_a_part_that_is_not_a_list_is_kept_with_the_part_dropped(
        self, scanner, damage, code
    ):
        """None of these parts is read for the advisory's level, rule, location or
        message, and the advisory was converted and kept before the part was
        checked, so the part is dropped and counted as a repair. The advisory has
        its result, as the npm 7 path gives it for the same cwe."""
        report = {
            "advisories": {
                "1": _v1_advisory(1, **damage),
                "2": _v1_advisory(2),
                "3": _v1_advisory(3),
            },
            "metadata": {"vulnerabilities": {"high": 3}},
        }

        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")

        assert _packages(sarif.runs[0].results) == [
            "package-1",
            "package-2",
            "package-3",
        ]
        summary = _summary(scanner)
        assert (summary["left_out"], summary["repaired"], summary["results_read"]) == (
            0,
            1,
            3,
        )
        assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]
        assert "package-1" not in json.dumps(summary)

    @pytest.mark.parametrize(
        "damage",
        [
            {"findings": "1.0.0"},
            {"findings": [{"version": "1.0.0", "paths": "root>package-1"}]},
        ],
        ids=["findings_a_string", "paths_a_string"],
    )
    def test_a_string_is_not_read_as_one_item_for_each_character(self, scanner, damage):
        report = {
            "advisories": {"1": _v1_advisory(1, **damage)},
            "metadata": {"vulnerabilities": {"high": 1}},
        }

        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")

        (result,) = sarif.runs[0].results
        extra = result.properties.model_extra
        assert extra.get("installed_version") in (None, "1.0.0")
        assert "dependency_paths" not in extra

    def test_a_repair_of_a_later_copy_of_a_yarn_1_advisory_reaches_the_merged_record(
        self, scanner
    ):
        """yarn 1 writes the advisory once for each path that reaches it, and the
        copies are merged into one record. A copy with a part dropped no longer
        marks the merged advisory unreadable: it keeps it, and the repair is
        counted once for that copy."""

        def event(advisory: dict) -> str:
            return json.dumps({"type": "auditAdvisory", "data": {"advisory": advisory}})

        stdout = "\n".join(
            [
                event(_v1_advisory(1)),
                event(_v1_advisory(1, cwe={"id": 79})),
                event(_v1_advisory(2)),
                json.dumps(
                    {
                        "type": "auditSummary",
                        "data": {"vulnerabilities": {"high": 2}},
                    }
                ),
            ]
        )

        report, reason = NpmAuditScanner._parse_yarn_audit(
            1, {"stdout": stdout, "stderr": "", "returncode": 8}
        )

        assert reason is None
        assert report is not None
        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")
        assert _packages(sarif.runs[0].results) == ["package-1", "package-2"]
        summary = _summary(scanner)
        assert (summary["left_out"], summary["repaired"], summary["results_read"]) == (
            0,
            1,
            2,
        )

    def test_control_the_same_report_undamaged_keeps_all_three(self, scanner):
        report = {
            "advisories": {str(n): _v1_advisory(n) for n in (1, 2, 3)},
            "metadata": {"vulnerabilities": {"high": 3}},
        }

        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")

        assert len(sarif.runs[0].results) == 3
        assert scanner._ingest_record.summary() is None or (
            scanner._ingest_record.summary()["left_out"] == 0
        )

    def test_a_yarn_1_advisory_that_does_not_convert_is_left_out_not_the_report(
        self, scanner
    ):
        def event(advisory: dict) -> str:
            return json.dumps({"type": "auditAdvisory", "data": {"advisory": advisory}})

        stdout = "\n".join(
            [
                event(_v1_advisory(1, cwe=79)),
                event(_v1_advisory(2)),
                json.dumps(
                    {
                        "type": "auditSummary",
                        "data": {"vulnerabilities": {"high": 2}},
                    }
                ),
            ]
        )

        report, reason = NpmAuditScanner._parse_yarn_audit(
            1, {"stdout": stdout, "stderr": "", "returncode": 8}
        )

        assert reason is None
        assert report is not None
        sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")
        assert _packages(sarif.runs[0].results) == ["package-2"]
        assert _summary(scanner)["left_out"] == 1

    def test_a_record_that_raises_while_it_is_converted_is_taken_back_whole(
        self, scanner, monkeypatch
    ):
        """An advisory that fails part of the way leaves no rule without a result
        and no result of its own; the advisories before and after it are read."""

        def record(advisory_id: int) -> dict:
            built = NpmAuditScanner._v1_advisory_record(_v1_advisory(advisory_id))
            assert built is not None
            return built

        real = npm_audit_scanner.Result

        def build(**fields):
            if fields.get("properties") is not None and "package-2" in str(
                fields["message"]
            ):
                raise ValueError("a result the model refuses")
            return real(**fields)

        monkeypatch.setattr(npm_audit_scanner, "Result", build)
        rules: dict = {}
        results: list = []

        scanner._add_yarn_results([record(1), record(2), record(3)], rules, results)

        assert _packages(results) == ["package-1", "package-3"]
        assert sorted(rules) == sorted({r.ruleId for r in results})
        summary = _summary(scanner)
        assert (summary["left_out"], summary["results_read"]) == (1, 3)


class TestTheRowOfAnAdvisoryKeptWithAPartDropped:
    """A pnpm project whose one advisory has a part that is not a list, through the
    executor: the row is graded on the advisory's finding, not on a result left out."""

    @pytest.fixture
    def context(self, tmp_path, monkeypatch) -> PluginContext:
        isolate_from_aws(monkeypatch, tmp_path)
        monkeypatch.delenv("ASH_OFFLINE", raising=False)
        monkeypatch.setattr(
            npm_audit_scanner, "find_executable", lambda name: str(tmp_path / name)
        )
        context = PluginContext(
            source_dir=tmp_path / "project",
            output_dir=tmp_path / "out",
            work_dir=tmp_path / "out" / "converted",
            config=get_default_config(),
        )
        for directory in (context.source_dir, context.output_dir, context.work_dir):
            directory.mkdir(parents=True, exist_ok=True)
        (context.source_dir / "package.json").write_text(
            json.dumps({"name": "placeholder-app", "version": "1.0.0"}),
            encoding="utf-8",
        )
        (context.source_dir / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '9.0'\n", encoding="utf-8"
        )
        return context

    def _row(self, context, advisory: dict):
        stdout = json.dumps(
            {
                "advisories": {"1": advisory},
                "metadata": {"vulnerabilities": {"high": 1}},
            }
        )

        def answer(self, command, **kwargs):
            if "--version" in command:
                return {"stdout": "10.0.0\n", "stderr": "", "returncode": 0}
            response = {"stdout": stdout, "stderr": "", "returncode": 1}
            self._process_command_response(response)
            return response

        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        with patch.object(
            NpmAuditScanner, "_run_subprocess", autospec=True, side_effect=answer
        ):
            (row,) = executor._execute_scanner(
                "npm-audit",
                NpmAuditScanner(context=context, config=NpmAuditScannerConfig()),
                [{"path": context.source_dir, "type": "source"}],
            )
        return row

    def test_the_row_is_graded_on_the_finding(self, context):
        row = self._row(context, _v1_advisory(1, cwe={"id": 79}))

        assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code != ReasonCode.OUTPUT_LEFT_OUT
        assert row.finding_count == 1
        assert row.output_left_out is not None
        assert (row.output_left_out.left_out, row.output_left_out.repaired) == (0, 1)

    def test_control_an_advisory_that_cannot_be_read_makes_the_row_an_error(
        self, context
    ):
        row = self._row(context, _v1_advisory(1, cwe=79))

        assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
        assert row.finding_count == 0
        assert row.output_left_out is not None
        assert row.output_left_out.left_out == 1


class TestARuleThatCannotBeBuiltTakesEveryCopyWithIt:
    def test_each_installed_copy_is_counted(self, scanner, monkeypatch):
        _refusing_a_rule(monkeypatch, RULE_ONE)
        nodes = (
            "node_modules/a/minimist",
            "node_modules/b/minimist",
            "node_modules/c/minimist",
        )

        sarif = scanner._convert_npm_audit_to_sarif(
            _npm_report(_via(URL_ONE, 1), nodes), "/fake"
        )

        assert not sarif.runs[0].results
        assert _summary(scanner)["left_out"] == 3

    def test_an_advisory_that_lists_no_copy_is_one_left_out(self, scanner, monkeypatch):
        _refusing_a_rule(monkeypatch, RULE_ONE)

        scanner._convert_npm_audit_to_sarif(_npm_report(_via(URL_ONE, 1), ()), "/fake")

        assert _summary(scanner)["left_out"] == 1

    def test_control_without_the_refusal_every_copy_has_its_result(self, scanner):
        nodes = (
            "node_modules/a/minimist",
            "node_modules/b/minimist",
            "node_modules/c/minimist",
        )

        sarif = scanner._convert_npm_audit_to_sarif(
            _npm_report(_via(URL_ONE, 1), nodes), "/fake"
        )

        assert len(sarif.runs[0].results) == 3
        assert scanner._ingest_record.summary() is None
