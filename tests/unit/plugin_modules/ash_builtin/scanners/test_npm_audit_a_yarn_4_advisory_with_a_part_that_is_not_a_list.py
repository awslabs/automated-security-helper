# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A yarn 4 advisory with a part that is not a list is kept, with the part dropped.

``yarn npm audit --json`` (yarn 4) writes one line for each advisory and package.
Its ``Tree Versions`` and ``Dependents`` are lists. The record builder iterated
them as they came. A number or ``true`` raised ``TypeError`` while the report was
read, the lockfile's audit was recorded as failed, and the scan ended in ERROR with
the findings of every lockfile lost. A string was read as one installed version, or
one dependent, for each character, and the advisory came back as a result for each.

A part that is not a list is now dropped and counted once as a repair, and the
advisory is kept, as it is for the v1 builder that yarn 1, yarn 2 and 3 and pnpm
share. An object, a string, a number, ``true``, ``false``, an empty string, an
empty object and zero are all alike. Null, an empty list and a missing key are no
items, and nothing is noted. The report's other advisories and the other
lockfiles' findings are kept either way.
"""

from __future__ import annotations

import json
import tempfile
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
from automated_security_helper.utils import package_manager_child

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def yarn_runs_from_its_private_copy(monkeypatch, tmp_path):
    """The audit runs from the private copy of the lockfile's directory, whatever
    the host's layout, as ``test_npm_audit_yarn_audit.py`` stands the placement
    checks down for."""
    system_tmp = tmp_path / "system-tmp"
    system_tmp.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(system_tmp))
    monkeypatch.setattr(package_manager_child, "_untrusted_ancestor", lambda path: None)
    monkeypatch.setattr(
        package_manager_child, "_settings_file_ancestor", lambda path: None
    )


@pytest.fixture(autouse=True)
def tools_on_path(monkeypatch, tmp_path):
    monkeypatch.setattr(
        npm_audit_scanner, "find_executable", lambda name: str(tmp_path / name)
    )


@pytest.fixture
def plugin_context(tmp_path):
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    return context


def _advisory(package: str, advisory_id: int, **children: Any) -> dict:
    """One line of ``yarn npm audit --json``: advisory *advisory_id* against *package*."""
    return {
        "value": package,
        "children": {
            "ID": advisory_id,
            "Issue": f"Advisory {advisory_id}",
            "URL": f"https://github.com/advisories/GHSA-{advisory_id}",
            "Severity": "high",
            "Vulnerable Versions": "<2.0.0",
            "Tree Versions": ["1.0.0"],
            "Dependents": ["app@workspace:."],
            **children,
        },
    }


def _stdout(*lines: dict) -> str:
    return "".join(json.dumps(line) + "\n" for line in lines)


#: An advisory the reader can read, on its own line beside the one that is damaged.
READABLE = _advisory("lodash", 2, **{"Tree Versions": ["4.17.20"]})


def _damaged(**children: Any) -> dict:
    return _advisory("minimist", 1, **children)


# --------------------------------------------------------------------------- #
# The record builder
# --------------------------------------------------------------------------- #


def test_control_a_line_with_both_parts_as_lists_is_a_plain_record():
    record = NpmAuditScanner._berry_advisory_record(_damaged())

    assert record is not None
    assert record["versions"] == {"1.0.0": ["app@workspace:."]}
    assert "repairs" not in record
    assert "unreadable" not in record


#: What each part can hold when it is not a list, by the kind of value.
VERSIONS_NOT_A_LIST = {
    "a_string": "1.2.3",
    "an_object": {"1.2.3": ["x"]},
    "a_number": 5,
    "true": True,
    "a_fraction": 1.5,
    "zero": 0,
    "false": False,
    "an_empty_string": "",
    "an_empty_object": {},
}
DEPENDENTS_NOT_A_LIST = {
    "a_string": "app@workspace:.",
    "an_object": {"app@workspace:.": 1},
    "a_number": 5,
    "true": True,
    "zero": 0,
    "false": False,
    "an_empty_string": "",
    "an_empty_object": {},
}

#: Rows of (children, versions the record holds, the drop it notes). A dropped
#: ``Tree Versions`` leaves no version; a dropped ``Dependents`` leaves the one
#: installed version of the default line, with no dependent.
NOT_A_LIST = [
    pytest.param(
        {"Tree Versions": value},
        {},
        "installed_versions_unreadable",
        id=f"versions_{kind}",
    )
    for kind, value in VERSIONS_NOT_A_LIST.items()
] + [
    pytest.param(
        {"Dependents": value},
        {"1.0.0": []},
        "dependency_paths_unreadable",
        id=f"dependents_{kind}",
    )
    for kind, value in DEPENDENTS_NOT_A_LIST.items()
]


@pytest.mark.parametrize(("children", "versions", "code"), NOT_A_LIST)
def test_a_part_that_is_not_a_list_is_dropped_and_the_advisory_kept(
    children, versions, code
):
    record = NpmAuditScanner._berry_advisory_record(_damaged(**children))

    assert record is not None
    assert record["versions"] == versions
    assert record["repairs"] == [code]
    assert "unreadable" not in record


@pytest.mark.parametrize("how", ["null", "empty", "missing"])
@pytest.mark.parametrize(
    ("key", "versions"),
    [
        pytest.param("Tree Versions", {}, id="versions"),
        pytest.param("Dependents", {"1.0.0": []}, id="dependents"),
    ],
)
def test_a_part_that_is_null_empty_or_missing_is_no_items_with_nothing_noted(
    key, versions, how
):
    line = _damaged()
    if how == "missing":
        del line["children"][key]
    else:
        line["children"][key] = None if how == "null" else []

    record = NpmAuditScanner._berry_advisory_record(line)

    assert record is not None
    assert record["versions"] == versions
    assert "repairs" not in record
    assert "unreadable" not in record


def test_dependents_that_no_version_uses_are_not_read():
    """The builder never iterated them when ``Tree Versions`` was empty, so a value
    there cannot cost the advisory its place."""
    record = NpmAuditScanner._berry_advisory_record(
        _damaged(**{"Tree Versions": [], "Dependents": 5})
    )

    assert record is not None
    assert record["versions"] == {}
    assert "repairs" not in record
    assert "unreadable" not in record


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #


def test_a_report_with_one_line_whose_part_is_not_a_list_still_holds_both_lines():
    stdout = _stdout(_damaged(**{"Tree Versions": 5}), READABLE)

    report, reason = NpmAuditScanner._parse_yarn_audit(
        4, {"stdout": stdout, "stderr": "", "returncode": 1}
    )

    assert reason is None
    assert report is not None
    records = {r["package"]: r for r in report["yarn_advisories"]}
    assert sorted(records) == ["lodash", "minimist"]
    assert records["minimist"]["repairs"] == ["installed_versions_unreadable"]
    assert "repairs" not in records["lodash"]
    assert "unreadable" not in records["minimist"]
    assert "unreadable" not in records["lodash"]


# --------------------------------------------------------------------------- #
# A tree with a second lockfile that has findings
# --------------------------------------------------------------------------- #


def _npm_report() -> dict:
    return {
        "auditReportVersion": 2,
        "vulnerabilities": {
            "left-pad": {
                "name": "left-pad",
                "severity": "high",
                "isDirect": True,
                "via": [
                    {
                        "source": 1000,
                        "name": "left-pad",
                        "title": "High advisory",
                        "url": "https://github.com/advisories/GHSA-high-0000",
                        "severity": "high",
                        "cwe": [],
                        "cvss": {"score": 7.5, "vectorString": "CVSS:3.1/AV:N"},
                        "range": "<1.3.0",
                    }
                ],
                "effects": [],
                "range": "<1.3.0",
                "nodes": ["node_modules/left-pad"],
                "fixAvailable": True,
            }
        },
        "metadata": {
            "vulnerabilities": {
                "info": 0,
                "low": 0,
                "moderate": 0,
                "high": 1,
                "critical": 0,
                "total": 1,
            },
            "dependencies": {
                "prod": 3,
                "dev": 0,
                "optional": 0,
                "peer": 0,
                "peerOptional": 0,
                "total": 3,
            },
        },
    }


def _project(root: Path, lock_name: str, lock_text: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": root.name, "version": "1.0.0"}), encoding="utf-8"
    )
    (root / lock_name).write_text(lock_text, encoding="utf-8")


def _scan(context: PluginContext, yarn_stdout: str):
    """A scan of two projects: a yarn 4 one that answers *yarn_stdout*, and an npm
    one with a finding. Returns the scanner and its report."""
    _project(context.work_dir / "a", "yarn.lock", "# yarn lockfile v1\n")
    _project(context.work_dir / "b", "package-lock.json", "{}\n")
    versions = {"yarn": "4.5.0\n", "npm": "10.9.4\n"}
    answers = {
        "yarn": {"stdout": yarn_stdout, "stderr": "", "returncode": 1},
        "npm": {"stdout": json.dumps(_npm_report()), "stderr": "", "returncode": 1},
    }

    def respond(self, command, **kwargs):
        if "--version" in command:
            return {"stdout": versions[command[0]], "stderr": "", "returncode": 0}
        response = dict(answers[command[0]])
        self._process_command_response(response)
        return response

    scanner = NpmAuditScanner(context=context, config=NpmAuditScannerConfig())
    with patch.object(
        NpmAuditScanner, "_run_subprocess", autospec=True, side_effect=respond
    ):
        report = scanner.scan(target=context.work_dir, target_type="converted")
    return scanner, report


def _found(report) -> list[tuple[str, str]]:
    """The package and installed version of each result ("" for a result by name)."""
    return sorted(
        (
            r.properties.model_extra["package_name"],
            r.properties.model_extra.get("installed_version") or "",
        )
        for r in report.runs[0].results
    )


def test_a_yarn_4_line_whose_tree_versions_is_a_number_is_kept_as_a_result_by_name(
    plugin_context,
):
    stdout = _stdout(_damaged(**{"Tree Versions": 5}), READABLE)

    scanner, report = _scan(plugin_context, stdout)

    # The advisory keeps one result by name, beside the readable yarn advisory and
    # the npm lockfile's finding.
    assert _found(report) == [
        ("left-pad", ""),
        ("lodash", "4.17.20"),
        ("minimist", ""),
    ]
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (0, 1)
    assert "minimist" not in json.dumps(record.summary())


def test_a_yarn_4_line_whose_tree_versions_is_a_string_is_not_split_into_characters(
    plugin_context,
):
    stdout = _stdout(_damaged(**{"Tree Versions": "1.2.3"}), READABLE)

    scanner, report = _scan(plugin_context, stdout)

    # The advisory is kept as one result by name, with no installed copy.
    assert _found(report) == [
        ("left-pad", ""),
        ("lodash", "4.17.20"),
        ("minimist", ""),
    ]
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (0, 1)
    assert "minimist" not in json.dumps(record.summary())


@pytest.mark.parametrize(
    ("damage", "installed"),
    [
        pytest.param({"Tree Versions": True}, "", id="versions_true"),
        pytest.param({"Tree Versions": 0}, "", id="versions_zero"),
        pytest.param({"Tree Versions": ""}, "", id="versions_an_empty_string"),
        pytest.param({"Dependents": 5}, "1.0.0", id="dependents_a_number"),
        pytest.param({"Dependents": False}, "1.0.0", id="dependents_false"),
        pytest.param({"Dependents": {}}, "1.0.0", id="dependents_an_empty_object"),
    ],
)
def test_a_yarn_4_line_with_a_part_that_is_not_a_list_is_kept(
    plugin_context, damage, installed
):
    """A dropped ``Tree Versions`` leaves the advisory as a result by name. A dropped
    ``Dependents`` leaves its result for the installed version, with no dependent:
    the version is the one the default line lists."""
    stdout = _stdout(_damaged(**damage), READABLE)

    scanner, report = _scan(plugin_context, stdout)

    assert _found(report) == [
        ("left-pad", ""),
        ("lodash", "4.17.20"),
        ("minimist", installed),
    ]
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (0, 1)
    assert "minimist" not in json.dumps(record.summary())
