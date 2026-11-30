# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One malformed list field of a yarn advisory does not fail every lockfile's audit.

yarn 4 writes ``Tree Versions`` and ``Dependents`` as lists. yarn 1, yarn 2 and 3 and
pnpm write an advisory's ``cwe``, its ``findings`` and each finding's ``paths`` as
lists. The readers looped over whatever the field held:

* a number or ``true`` raised a TypeError inside the reader, the scan recorded that as
  a failed audit and failed whole, so every lockfile's findings were lost for one
  malformed field;
* a string was read one character at a time, so ``"Tree Versions": "1.2.3"`` was the
  versions ``1``, ``.``, ``2`` and ``3``;
* an object was read one key at a time.

A part that is a string or an object is dropped and the advisory kept, with a note. A
part that is a number or ``true`` leaves that one advisory out, with a note, and every
other advisory of the report is kept.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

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
from automated_security_helper.schemas.sarif_schema_model import SarifReport

pytestmark = pytest.mark.unit

LEFT_PAD = "https://github.com/advisories/GHSA-aaaa-aaaa-aaaa"
IS_ODD = "https://github.com/advisories/GHSA-bbbb-bbbb-bbbb"
#: Stands for a result with no installed version in the lists of findings below.
NO_VERSION = "(no installed version)"

# The lockfile ``a`` holds the malformed advisory and the lockfile ``b`` a good one.
B_FINDING = ("GHSA-bbbb-bbbb-bbbb", "is-odd", "3.0.0", "b/yarn.lock")


@pytest.fixture
def plugin_context(tmp_path, monkeypatch):
    monkeypatch.setattr(
        npm_audit_scanner, "find_executable", lambda name: str(tmp_path / name)
    )
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for d in (context.source_dir, context.output_dir, context.work_dir):
        d.mkdir(parents=True)
    return context


def _project(root: Path) -> None:
    """A yarn project named after its directory, so the responder can tell ``a`` from
    ``b`` by the manifest it finds in the audit's working directory."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": root.name}) + "\n", encoding="utf-8"
    )
    (root / "yarn.lock").write_text("# yarn lockfile v1\n", encoding="utf-8")


def _yarn_4_line(package: str = "left-pad", **children: Any) -> str:
    """One line of ``yarn npm audit --json`` (yarn 4): one advisory of one package."""
    body: dict[str, Any] = {
        "ID": 1,
        "Issue": f"{package} can be tricked",
        "URL": LEFT_PAD,
        "Severity": "high",
        "Vulnerable Versions": "<1.3.0",
        "Tree Versions": ["1.1.0"],
        "Dependents": ["app@workspace:."],
    }
    body.update(children)
    return json.dumps({"value": package, "children": body}) + "\n"


def _yarn_4_b() -> str:
    """The good advisory of the lockfile ``b``: is-odd 3.0.0."""
    return _yarn_4_line("is-odd", ID=2, URL=IS_ODD, **{"Tree Versions": ["3.0.0"]})


def _yarn_1_advisory(module: str = "left-pad", **changes: Any) -> dict[str, Any]:
    """One npm v1 advisory, as yarn 1 writes it in an ``auditAdvisory`` event."""
    advisory: dict[str, Any] = {
        "findings": [{"version": "1.1.0", "paths": ["app>left-pad"]}],
        "id": 11,
        "module_name": module,
        "title": f"{module} can be tricked",
        "url": LEFT_PAD,
        "severity": "high",
        "cwe": ["CWE-79"],
        "vulnerable_versions": "<1.3.0",
        "patched_versions": ">=1.3.0",
    }
    advisory.update(changes)
    return advisory


def _yarn_1_stdout(*advisories: dict[str, Any]) -> str:
    """The output of ``yarn audit --json`` (yarn 1): an event for each advisory, then
    the summary yarn closes every report with."""
    events: list[dict[str, Any]] = [
        {
            "type": "auditAdvisory",
            "data": {
                "resolution": {"id": advisory["id"], "path": "app>left-pad"},
                "advisory": advisory,
            },
        }
        for advisory in advisories
    ]
    events.append(
        {
            "type": "auditSummary",
            "data": {
                "vulnerabilities": {
                    "info": 0,
                    "low": 0,
                    "moderate": 0,
                    "high": len(advisories),
                    "critical": 0,
                },
                "dependencies": 2,
                "devDependencies": 0,
                "optionalDependencies": 0,
                "totalDependencies": 2,
            },
        }
    )
    return "".join(json.dumps(event) + "\n" for event in events)


def _yarn_1_b() -> str:
    """The good advisory of the lockfile ``b``: is-odd 3.0.0."""
    return _yarn_1_stdout(
        _yarn_1_advisory(
            "is-odd",
            id=2,
            url=IS_ODD,
            findings=[{"version": "3.0.0", "paths": ["app>is-odd"]}],
        )
    )


def _scan(plugin_context, yarn_version: str, returncode: int, **outputs: str):
    """Scan one yarn project for each of ``outputs`` (named ``a``, ``b``), each audit
    answering with the text of its project. Returns the scanner and its report."""
    for name in outputs:
        _project(plugin_context.work_dir / name)

    def respond(self, command, **kwargs):
        if "--version" in command:
            return {"stdout": f"{yarn_version}\n", "stderr": "", "returncode": 0}
        name = json.loads((Path(kwargs["cwd"]) / "package.json").read_text())["name"]
        response = {"stdout": outputs[name], "stderr": "", "returncode": returncode}
        self._process_command_response(response)
        return response

    scanner = NpmAuditScanner(context=plugin_context, config=NpmAuditScannerConfig())
    with patch.object(
        NpmAuditScanner, "_run_subprocess", autospec=True, side_effect=respond
    ):
        report = scanner.scan(target=plugin_context.work_dir, target_type="converted")
    return scanner, report


def _scan_yarn_4(plugin_context, a: str):
    return _scan(plugin_context, "4.9.1", 1, a=a, b=_yarn_4_b())


def _scan_yarn_1(plugin_context, a: str):
    return _scan(plugin_context, "1.22.22", 8, a=a, b=_yarn_1_b())


def _findings(report: SarifReport) -> list[tuple[Any, ...]]:
    """(rule id, package, installed version, lockfile) of every result, sorted."""
    return sorted(
        (
            r.ruleId,
            r.properties.model_extra["package_name"],
            r.properties.model_extra.get("installed_version", NO_VERSION),
            r.properties.model_extra["lockfile"],
        )
        for r in report.runs[0].results
    )


def _extras_of(report: SarifReport, lockfile: str) -> list[dict[str, Any]]:
    """The properties of every result of one lockfile."""
    return [
        r.properties.model_extra
        for r in report.runs[0].results
        if r.properties.model_extra["lockfile"] == lockfile
    ]


def _notes(report: SarifReport) -> list[dict[str, Any]]:
    dumped = json.loads(report.model_dump_json(exclude_none=True))
    return [
        note
        for run in dumped["runs"]
        for invocation in run.get("invocations") or []
        for note in invocation.get("toolExecutionNotifications") or []
    ]


def _ingest_of(report: SarifReport) -> dict[str, Any] | None:
    for note in _notes(report):
        summary = (note.get("properties") or {}).get("ash_output_ingest")
        if summary is not None:
            return summary
    return None


# --------------------------------------------------------------------------- #
# yarn 4: Tree Versions and Dependents
# --------------------------------------------------------------------------- #

YARN_4_CANNOT_BE_A_LIST = [
    pytest.param({"Tree Versions": 5}, id="tree_versions_a_number"),
    pytest.param({"Tree Versions": True}, id="tree_versions_true"),
    pytest.param({"Dependents": 5}, id="dependents_a_number"),
    pytest.param({"Dependents": True}, id="dependents_true"),
]


@pytest.mark.parametrize("changes", YARN_4_CANNOT_BE_A_LIST)
def test_a_yarn_4_advisory_with_a_number_for_a_list_is_left_out_and_the_scan_goes_on(
    plugin_context, changes
):
    """A TypeError out of the reader failed this lockfile's audit, and then the scan,
    so the other lockfile's findings were lost too."""
    scanner, report = _scan_yarn_4(plugin_context, _yarn_4_line(**changes))

    assert _findings(report) == [B_FINDING]
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        0,
        1,
    )
    assert summary["changes"] == [
        {"action": "left_out", "code": "advisory_entry_unreadable", "count": 1}
    ]
    assert _ingest_of(report)["left_out"] == 1
    assert "left out 1 of the 2 results" in json.dumps(_notes(report))


YARN_4_TEXT_OR_OBJECT = [
    # (changes, installed version of the advisory's result, the code of the note)
    pytest.param(
        {"Tree Versions": "1.2.3"},
        NO_VERSION,
        "installed_versions_unreadable",
        id="tree_versions_text",
    ),
    pytest.param(
        {"Tree Versions": {"1.1.0": ["app@workspace:."]}},
        NO_VERSION,
        "installed_versions_unreadable",
        id="tree_versions_an_object",
    ),
    pytest.param(
        {"Dependents": "app@workspace:."},
        "1.1.0",
        "dependency_paths_unreadable",
        id="dependents_text",
    ),
    pytest.param(
        {"Dependents": {"app@workspace:.": 1}},
        "1.1.0",
        "dependency_paths_unreadable",
        id="dependents_an_object",
    ),
]


@pytest.mark.parametrize(("changes", "installed", "code"), YARN_4_TEXT_OR_OBJECT)
def test_a_yarn_4_list_that_is_text_or_an_object_is_dropped_and_the_advisory_kept(
    plugin_context, changes, installed, code
):
    """Text was read a character at a time, so ``1.2.3`` made the versions ``1``,
    ``.``, ``2`` and ``3``, and an object was read a key at a time."""
    scanner, report = _scan_yarn_4(plugin_context, _yarn_4_line(**changes))

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", installed, "a/yarn.lock"), B_FINDING]
    )
    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("dependents") is None
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]


def test_a_yarn_4_line_with_a_null_list_is_an_advisory_with_no_version_and_no_note(
    plugin_context,
):
    """Null is no list, not a malformed one: it was never a repair."""
    scanner, report = _scan_yarn_4(
        plugin_context, _yarn_4_line(**{"Tree Versions": None})
    )

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", NO_VERSION, "a/yarn.lock"), B_FINDING]
    )
    assert scanner.output_ingest_record is None


def test_a_well_formed_yarn_4_report_converts_as_before(plugin_context):
    a = _yarn_4_line(
        **{
            "Tree Versions": ["1.1.0", "2.0.0"],
            "Dependents": ["app@workspace:.", "lib@workspace:lib"],
        }
    )

    scanner, report = _scan_yarn_4(plugin_context, a)

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.1.0", "a/yarn.lock"),
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "2.0.0", "a/yarn.lock"),
            B_FINDING,
        ]
    )
    for extra in _extras_of(report, "a/yarn.lock"):
        assert extra["dependents"] == ["app@workspace:.", "lib@workspace:lib"]
    assert scanner.output_ingest_record is None


def test_the_yarn_4_line_of_the_report_is_an_unreadable_record_not_a_raise():
    line = json.loads(
        '{"value":"left-pad","children":{"ID":1,"Issue":"x","Severity":"high",'
        '"Vulnerable Versions":"<1","Tree Versions":5}}'
    )

    record = NpmAuditScanner._berry_advisory_record(line)

    assert record["unreadable"] is True
    assert record["versions"] == {}
    assert "repairs" not in record


def test_a_yarn_4_tree_versions_text_is_no_version_at_all():
    line = json.loads(
        '{"value":"left-pad","children":{"ID":1,"Issue":"x","Severity":"high",'
        '"Vulnerable Versions":"<1","Tree Versions":"1.2.3"}}'
    )

    record = NpmAuditScanner._berry_advisory_record(line)

    assert record["versions"] == {}
    assert record["repairs"] == ["installed_versions_unreadable"]
    assert "unreadable" not in record


# --------------------------------------------------------------------------- #
# yarn 1, yarn 2 and 3, pnpm: cwe, findings and paths
# --------------------------------------------------------------------------- #

YARN_1_CANNOT_BE_A_LIST = [
    pytest.param({"findings": 5}, id="findings_a_number"),
    pytest.param({"findings": True}, id="findings_true"),
    pytest.param({"findings": [{"version": "1.1.0", "paths": 5}]}, id="paths_a_number"),
    pytest.param({"cwe": 5}, id="cwe_a_number"),
    pytest.param({"cwe": True}, id="cwe_true"),
]


@pytest.mark.parametrize("changes", YARN_1_CANNOT_BE_A_LIST)
def test_a_yarn_1_advisory_with_a_number_for_a_list_is_left_out_and_the_scan_goes_on(
    plugin_context, changes
):
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(**changes))
    )

    assert _findings(report) == [B_FINDING]
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        0,
        1,
    )
    assert summary["changes"] == [
        {"action": "left_out", "code": "advisory_entry_unreadable", "count": 1}
    ]
    assert "left out 1 of the 2 results" in json.dumps(_notes(report))


YARN_1_TEXT_OR_OBJECT = [
    # (changes, installed version, dependency paths and CWE ids of the result, the
    # code of the note)
    pytest.param(
        {"findings": "1.1.0"},
        NO_VERSION,
        None,
        ["CWE-79"],
        "installed_versions_unreadable",
        id="findings_text",
    ),
    pytest.param(
        {"findings": {"1.1.0": ["app>left-pad"]}},
        NO_VERSION,
        None,
        ["CWE-79"],
        "installed_versions_unreadable",
        id="findings_an_object",
    ),
    pytest.param(
        {"findings": [{"version": "1.1.0", "paths": "app>left-pad"}]},
        "1.1.0",
        None,
        ["CWE-79"],
        "dependency_paths_unreadable",
        id="paths_text",
    ),
    pytest.param(
        {"findings": [{"version": "1.1.0", "paths": {"app>left-pad": 1}}]},
        "1.1.0",
        None,
        ["CWE-79"],
        "dependency_paths_unreadable",
        id="paths_an_object",
    ),
    pytest.param(
        {"cwe": {"CWE-79": 1}},
        "1.1.0",
        ["app>left-pad"],
        [],
        "cwe_unreadable",
        id="cwe_an_object",
    ),
]


@pytest.mark.parametrize(
    ("changes", "installed", "paths", "cwe", "code"), YARN_1_TEXT_OR_OBJECT
)
def test_a_yarn_1_list_that_is_text_or_an_object_is_dropped_and_the_advisory_kept(
    plugin_context, changes, installed, paths, cwe, code
):
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(**changes))
    )

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", installed, "a/yarn.lock"), B_FINDING]
    )
    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("dependency_paths") == paths
    assert extra.get("cwe", []) == cwe
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]


def test_a_yarn_1_advisory_with_null_lists_is_one_with_none_and_no_note(plugin_context):
    advisory = _yarn_1_advisory(findings=None, cwe=None)

    scanner, report = _scan_yarn_1(plugin_context, _yarn_1_stdout(advisory))

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", NO_VERSION, "a/yarn.lock"), B_FINDING]
    )
    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("cwe", []) == []
    assert scanner.output_ingest_record is None


def test_a_well_formed_yarn_1_report_converts_as_before(plugin_context):
    a = _yarn_1_stdout(
        _yarn_1_advisory(
            cwe="CWE-79",
            findings=[
                {"version": "1.1.0", "paths": ["app>left-pad", "lib>left-pad"]},
                {"version": "2.0.0", "paths": ["tool>left-pad"]},
            ],
        )
    )

    scanner, report = _scan_yarn_1(plugin_context, a)

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.1.0", "a/yarn.lock"),
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "2.0.0", "a/yarn.lock"),
            B_FINDING,
        ]
    )
    paths = {
        extra["installed_version"]: extra["dependency_paths"]
        for extra in _extras_of(report, "a/yarn.lock")
    }
    assert paths == {
        "1.1.0": ["app>left-pad", "lib>left-pad"],
        "2.0.0": ["tool>left-pad"],
    }
    assert all(
        extra["cwe"] == ["CWE-79"] for extra in _extras_of(report, "a/yarn.lock")
    )
    assert scanner.output_ingest_record is None


def test_a_yarn_1_advisory_repeated_per_path_keeps_the_note_of_each_copy():
    """yarn 1 repeats an advisory once for each dependency path that reaches it, and
    the copies are merged into one record: the drop one copy made is not lost."""
    first = _yarn_1_advisory()
    second = _yarn_1_advisory(
        findings=[{"version": "1.2.0", "paths": "app>other>left-pad"}]
    )

    report, failure = NpmAuditScanner._parse_yarn_audit(
        1, {"stdout": _yarn_1_stdout(first, second), "stderr": "", "returncode": 8}
    )

    assert failure is None
    (record,) = report["yarn_advisories"]
    assert record["versions"] == {"1.1.0": ["app>left-pad"], "1.2.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"]
    assert "unreadable" not in record


def test_a_yarn_1_advisory_repeated_per_path_is_unreadable_when_one_copy_is():
    first = _yarn_1_advisory()
    second = _yarn_1_advisory(findings=[{"version": "1.2.0", "paths": 5}])

    report, failure = NpmAuditScanner._parse_yarn_audit(
        1, {"stdout": _yarn_1_stdout(first, second), "stderr": "", "returncode": 8}
    )

    assert failure is None
    (record,) = report["yarn_advisories"]
    assert record["unreadable"] is True


def test_a_pnpm_advisory_with_findings_that_are_a_number_is_left_out(tmp_path):
    """pnpm and yarn 2 and 3 write the same advisories under ``advisories``."""
    good = _yarn_1_advisory(
        "is-odd",
        id=2,
        url=IS_ODD,
        cwe="CWE-79",
        findings=[{"version": "3.0.0", "paths": [".>is-odd"]}],
    )
    bad = _yarn_1_advisory(findings=5)
    audit = {
        "advisories": {"1": bad, "2": good},
        "metadata": {"vulnerabilities": {"high": 2}},
    }

    report = NpmAuditScanner.convert_results(audit, tmp_path)

    assert [r.ruleId for r in report.runs[0].results] == ["GHSA-bbbb-bbbb-bbbb"]
    summary = _ingest_of(report)
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        0,
        1,
    )
    assert summary["changes"] == [
        {"action": "left_out", "code": "advisory_entry_unreadable", "count": 1}
    ]
