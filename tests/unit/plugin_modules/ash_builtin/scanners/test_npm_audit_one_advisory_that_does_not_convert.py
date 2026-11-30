# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""An advisory the SARIF model refuses is left out; the rest of the report is read.

The scanner reads a report from npm, yarn or pnpm and builds SARIF from it. When
the model refuses the rule or a result of one advisory (building it raises), that
advisory is left out and counted on the scanner's record (``output_ingest_record``),
and the report's other advisories are converted. Before, the raise ended the
conversion and every lockfile's findings were lost with it.

A part of an advisory that is not a list where the tool writes one (a number,
``true``, ``false``, zero, an object, a string, an empty string or an empty object)
is not such a case. The advisory's level, rule, location and message come from none
of these parts, so the part is dropped and counted on the record as a repair, the
advisory is kept, and the row is graded on its finding. A string used to be read as
one item for each character and an object as its keys. Null, an empty list and a
missing key are no items, and nothing is noted.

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


THREE = ["package-1", "package-2", "package-3"]


def _three(first: dict) -> dict:
    """A pnpm report of three advisories, *first* being the one under test."""
    return {
        "advisories": {"1": first, "2": _v1_advisory(2), "3": _v1_advisory(3)},
        "metadata": {"vulnerabilities": {"high": 3}},
    }


def _result_of(results, package: str):
    """The one result whose message names *package*."""
    (result,) = (r for r in results if f" in {package} " in r.message.root.text)
    return result


def _paths_of(value) -> dict:
    """The fields of an advisory whose one finding has *value* for its ``paths``."""
    return {"findings": [{"version": "1.0.0", "paths": value}]}


#: What each list part can hold when it is not a list, by the kind of value. The CWE
#: table has no string: that part reads a string as one id, and an empty one as none.
CWE_NOT_A_LIST = {
    "an_object": {"id": 79},
    "a_number": 79,
    "true": True,
    "false": False,
    "zero": 0,
    "an_empty_object": {},
}
FINDINGS_NOT_A_LIST = {
    "an_object": {"0": {"version": "1.0.0", "paths": ["root>package-1"]}},
    "a_string": "1.0.0",
    "a_number": 5,
    "true": True,
    "false": False,
    "zero": 0,
    "an_empty_string": "",
    "an_empty_object": {},
}
PATHS_NOT_A_LIST = {
    "an_object": {"0": "root>package-1"},
    "a_string": "root>package-1",
    "a_number": 7,
    "true": True,
    "false": False,
    "zero": 0,
    "an_empty_string": "",
    "an_empty_object": {},
}

#: Rows of (damage, the one drop the advisory's record notes for it).
NOT_A_LIST = (
    [
        pytest.param({"cwe": value}, "cwe_unreadable", id=f"cwe_{kind}")
        for kind, value in CWE_NOT_A_LIST.items()
    ]
    + [
        pytest.param(
            {"findings": value},
            "installed_versions_unreadable",
            id=f"findings_{kind}",
        )
        for kind, value in FINDINGS_NOT_A_LIST.items()
    ]
    + [
        pytest.param(
            _paths_of(value), "dependency_paths_unreadable", id=f"paths_{kind}"
        )
        for kind, value in PATHS_NOT_A_LIST.items()
    ]
)


class TestAdvisoryOfYarnAndPnpm:
    @pytest.mark.parametrize(("damage", "code"), NOT_A_LIST)
    def test_a_pnpm_advisory_with_a_part_that_is_not_a_list_is_kept_with_the_part_dropped(
        self, scanner, damage, code
    ):
        """None of these parts is read for the advisory's level, rule, location or
        message, so the advisory is converted and kept, and the part is dropped and
        counted once as a repair. Nothing the report held is named in the record."""
        sarif = scanner._convert_npm_audit_to_sarif(
            _three(_v1_advisory(1, **damage)), "/fake"
        )

        assert _packages(sarif.runs[0].results) == THREE
        summary = _summary(scanner)
        assert (summary["left_out"], summary["repaired"], summary["results_read"]) == (
            0,
            1,
            3,
        )
        assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]
        assert "package-1" not in json.dumps(summary)

    def test_control_a_cwe_that_is_one_string_is_one_id(self, scanner):
        sarif = scanner._convert_npm_audit_to_sarif(
            _three(_v1_advisory(1, cwe="CWE-79")), "/fake"
        )

        results = sarif.runs[0].results
        assert _packages(results) == THREE
        extra = _result_of(results, "package-1").properties.model_extra
        assert extra["cwe"] == ["CWE-79"]
        assert scanner._ingest_record.summary() is None

    def test_control_an_empty_cwe_string_is_no_ids_with_nothing_noted(self, scanner):
        sarif = scanner._convert_npm_audit_to_sarif(
            _three(_v1_advisory(1, cwe="")), "/fake"
        )

        results = sarif.runs[0].results
        assert _packages(results) == THREE
        extra = _result_of(results, "package-1").properties.model_extra
        assert extra["cwe"] == []
        assert scanner._ingest_record.summary() is None

    @pytest.mark.parametrize(
        ("damage", "removed"),
        [
            pytest.param({"cwe": None}, (), id="cwe_null"),
            pytest.param({"cwe": []}, (), id="cwe_empty"),
            pytest.param({}, ("cwe",), id="cwe_missing"),
            pytest.param({"findings": None}, (), id="findings_null"),
            pytest.param({"findings": []}, (), id="findings_empty"),
            pytest.param(_paths_of(None), (), id="paths_null"),
            pytest.param(_paths_of([]), (), id="paths_empty"),
            pytest.param({"findings": [{"version": "1.0.0"}]}, (), id="paths_missing"),
        ],
    )
    def test_control_a_part_that_is_null_empty_or_missing_is_no_items_with_nothing_noted(
        self, scanner, damage, removed
    ):
        advisory = _v1_advisory(1, **damage)
        for key in removed:
            del advisory[key]

        sarif = scanner._convert_npm_audit_to_sarif(_three(advisory), "/fake")

        assert _packages(sarif.runs[0].results) == THREE
        assert scanner._ingest_record.summary() is None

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
        copies are merged into one record. A copy with a part dropped marks nothing
        unreadable and leaves nothing out: the merge carries its repair into the
        record, the repair is counted once, and the merged advisory is kept."""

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

    def test_a_yarn_1_advisory_with_a_part_that_is_not_a_list_is_kept(self, scanner):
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
        assert _packages(sarif.runs[0].results) == ["package-1", "package-2"]
        summary = _summary(scanner)
        assert (summary["left_out"], summary["repaired"]) == (0, 1)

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
    executor: the row is graded on the advisory's finding, not on a result left out.
    The control is an advisory the model refuses: it is left out, and the row is an
    error."""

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

    @pytest.mark.parametrize(
        "cwe", [{"id": 79}, 79], ids=["cwe_an_object", "cwe_a_number"]
    )
    def test_the_row_is_graded_on_the_finding(self, context, cwe):
        row = self._row(context, _v1_advisory(1, cwe=cwe))

        assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
        assert row.error_reason_code != ReasonCode.OUTPUT_LEFT_OUT
        assert row.finding_count == 1
        assert row.output_left_out is not None
        assert (row.output_left_out.left_out, row.output_left_out.repaired) == (0, 1)

    def test_control_an_advisory_the_model_refuses_makes_the_row_an_error(
        self, context, monkeypatch
    ):
        """The SARIF model refuses the one result of the advisory, so building it
        raises. The advisory is left out, and a row with nothing else to grade is
        an error."""
        real = npm_audit_scanner.Result

        def build(**fields):
            if fields.get("properties") is not None and "package-1" in str(
                fields["message"]
            ):
                raise ValueError("a result the model refuses")
            return real(**fields)

        monkeypatch.setattr(npm_audit_scanner, "Result", build)

        row = self._row(context, _v1_advisory(1))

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
