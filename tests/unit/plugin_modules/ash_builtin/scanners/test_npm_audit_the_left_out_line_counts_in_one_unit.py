# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""npm-audit counts the results it read and the results it left out in one unit.

The line a scanner's row and the reports carry reads "ASH left out N of the M
results its tool reported". For an npm 7+ report a rule that cannot be built takes
every installed copy of its advisory with it, and each copy is one result left out.
The results read were counted by entry, one for each package, so a report with two
entries could say that 3 of 3 results were left out while the second entry's result
was kept.

Both numbers are now results: one for each installed copy an advisory covers, the
transitive result of each copy of an entry that is vulnerable through a dependency,
and one for each entry that is not an object.
"""

from __future__ import annotations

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
URL_TWO = "https://github.com/advisories/GHSA-p6mc-m468-83gw"
RULE_TWO = "GHSA-p6mc-m468-83gw"

MINIMIST_COPIES = (
    "node_modules/a/minimist",
    "node_modules/b/minimist",
    "node_modules/c/minimist",
)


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


def _advisory(name: str, url: str, source: int, **fields) -> dict:
    return {
        "source": source,
        "name": name,
        "title": f"Advisory {source}",
        "severity": "high",
        "cwe": ["CWE-1321"],
        "url": url,
        "range": "<2.0.0",
        **fields,
    }


def _entry(name: str, via: list, nodes) -> dict:
    return {
        "name": name,
        "severity": "high",
        "via": via,
        "range": "<2.0.0",
        "nodes": list(nodes),
        "fixAvailable": True,
    }


def _report(**entries: dict) -> dict:
    return {
        "auditReportVersion": 2,
        "vulnerabilities": entries,
        "metadata": {"vulnerabilities": {"high": len(entries)}},
    }


def _minimist(via: dict | None = None) -> dict:
    return _entry(
        "minimist", [via or _advisory("minimist", URL_ONE, 1)], MINIMIST_COPIES
    )


def _lodash() -> dict:
    return _entry("lodash", [_advisory("lodash", URL_TWO, 2)], ("node_modules/lodash",))


def _refusing_a_rule(monkeypatch, rule_id: str) -> None:
    """The scanner's own build of the one rule ``rule_id`` raises, as a rule the
    SARIF model refuses would."""
    real = npm_audit_scanner.ReportingDescriptor

    def build(**fields):
        if fields.get("id") == rule_id:
            raise ValueError("a rule the model refuses")
        return real(**fields)

    monkeypatch.setattr(npm_audit_scanner, "ReportingDescriptor", build)


def _counts(scanner) -> tuple[int, int]:
    record = scanner._ingest_record
    return record.left_out, record.results_read


def test_the_line_does_not_say_every_result_was_left_out_while_one_is_kept(
    scanner, monkeypatch
):
    """minimist's rule cannot be built, so its three copies are left out; lodash's
    one result is read and kept. Three of four, not three of three."""
    _refusing_a_rule(monkeypatch, RULE_ONE)

    sarif = scanner._convert_npm_audit_to_sarif(
        _report(minimist=_minimist(), lodash=_lodash()), "/fake"
    )

    assert [r.ruleId for r in sarif.runs[0].results] == [RULE_TWO]
    assert _counts(scanner) == (3, 4)
    sentence = scanner._ingest_record.sentence()
    assert sentence is not None
    assert "ASH left out 3 of the 4 results" in sentence
    assert "3 of the 3" not in sentence


def test_every_installed_copy_of_an_advisory_is_one_result_read(scanner):
    """Counted where nothing is left out: a title that is not text is repaired, so
    the record says what it read, and each of the three copies is a result."""
    advisory = _advisory("minimist", URL_ONE, 1, title=5)

    sarif = scanner._convert_npm_audit_to_sarif(
        _report(minimist=_minimist(advisory)), "/fake"
    )

    assert len(sarif.runs[0].results) == 3
    assert _counts(scanner) == (0, 3)


def test_a_result_that_cannot_be_built_is_one_of_the_results_read(scanner, monkeypatch):
    real = npm_audit_scanner.Result
    built: list[int] = []

    def build(**fields):
        built.append(1)
        if len(built) == 2:
            raise ValueError("a result the model refuses")
        return real(**fields)

    monkeypatch.setattr(npm_audit_scanner, "Result", build)

    sarif = scanner._convert_npm_audit_to_sarif(
        _report(minimist=_minimist(), lodash=_lodash()), "/fake"
    )

    assert len(sarif.runs[0].results) == 3
    assert _counts(scanner) == (1, 4)
    assert "ASH left out 1 of the 4 results" in scanner._ingest_record.sentence()


def test_an_entry_that_is_not_an_object_is_one_result_read_and_one_left_out(scanner):
    report = _report(minimist=_minimist())
    report["vulnerabilities"]["left-pad"] = "not an object"

    sarif = scanner._convert_npm_audit_to_sarif(report, "/fake")

    assert len(sarif.runs[0].results) == 3
    assert _counts(scanner) == (1, 4)


def test_the_transitive_result_of_each_copy_is_one_result_read(scanner, monkeypatch):
    """express is vulnerable through minimist alone, on two copies: two results.
    minimist's rule cannot be built, so its three copies are left out."""
    _refusing_a_rule(monkeypatch, RULE_ONE)
    express = _entry(
        "express",
        ["minimist"],
        ("node_modules/a/express", "node_modules/b/express"),
    )

    sarif = scanner._convert_npm_audit_to_sarif(
        _report(minimist=_minimist(), express=express), "/fake"
    )

    assert sorted(r.ruleId for r in sarif.runs[0].results) == [
        "npm-audit-transitive-express",
        "npm-audit-transitive-express",
    ]
    assert _counts(scanner) == (3, 5)


def test_control_without_a_failure_nothing_is_said(scanner):
    sarif = scanner._convert_npm_audit_to_sarif(
        _report(minimist=_minimist(), lodash=_lodash()), "/fake"
    )

    assert len(sarif.runs[0].results) == 4
    assert scanner._ingest_record.summary() is None
