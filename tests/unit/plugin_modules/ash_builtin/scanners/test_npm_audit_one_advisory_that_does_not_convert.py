"""One advisory npm-audit cannot convert is left out, and the rest of the report is read.

The scanner reads a report from npm, yarn or pnpm and builds SARIF from it. A part
of one advisory that is not the shape the tool writes (a number where the CWE list
is, a number where the installed copies are) used to raise while the advisory's
record was built, and every lockfile's findings were lost with it. The advisory is
now left out and counted on the scanner's record (``output_ingest_record``), and
the report's other advisories are converted.

A rule that cannot be built also takes every installed copy of its advisory with
it, and each copy is counted.
"""

from __future__ import annotations

import json
import re

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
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
            {"cwe": {"id": 79}},
            {"findings": 5},
            {"findings": [{"version": "1.0.0", "paths": 7}]},
        ],
        ids=["cwe_a_number", "cwe_an_object", "findings_a_number", "paths_a_number"],
    )
    def test_a_pnpm_advisory_is_left_out_and_the_others_are_kept(self, scanner, damage):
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
