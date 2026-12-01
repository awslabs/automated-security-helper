# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A malformed ``nodes`` of one npm 7 audit entry does not fail every lockfile's audit.

npm 7 and later write each vulnerable package's ``nodes`` as a list of lockfile paths,
one for each installed copy. The readers took whatever the field held:

* a number or ``true`` raised a TypeError at the first loop over it, and only the
  scan's own handler caught that, so the whole npm-audit row was an error and every
  lockfile's findings were lost, a well-formed second lockfile's included;
* a string was walked a character at a time, and each character was looked up in the
  lockfile as the key of a copy and written as that result's ``package_path`` and as
  fingerprint input, so one advisory gave a dozen results for copies that are not there;
* an object was walked a key at a time, the same way;
* zero, ``false``, an empty string and an empty object were read as no copies, with no
  note.

A ``nodes`` that is not a list is dropped and noted: text, an object, a number, ``true``,
``false``, zero, an empty string and an empty object alike. The entry keeps its
advisories and gives its result by package name, as an entry with no nodes does, and
every other entry of every lockfile is kept. Null, a missing key and an empty list are no
copies, with no note. The lockfile that lists the same package is read the same way
whether the malformed value is in the first lockfile's report or in the second's.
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

#: A key the entry does not have, as against one that holds null.
MISSING = object()

ADVISORIES = {
    "lodash": "GHSA-aaaa-aaaa-aaaa",
    "is-even": "GHSA-bbbb-bbbb-bbbb",
    "is-odd": "GHSA-cccc-cccc-cccc",
    "left-pad": "GHSA-dddd-dddd-dddd",
}

#: The copies each project's lockfile lists, with their installed versions.
COPIES = {
    "lodash": "4.17.20",
    "dependent": "1.0.0",
    "is-even": "1.0.0",
    "is-odd": "3.0.0",
    "left-pad": "1.1.0",
}

#: A list of paths is the one shape npm writes. Any other value of ``nodes`` is dropped
#: with a note and the entry kept, whatever it is. These are the values that are neither
#: text nor an object: a number, ``true``, zero and ``false``.
NEITHER_TEXT_NOR_OBJECT = [
    pytest.param(5, id="a_number"),
    pytest.param(True, id="true"),
    pytest.param(0, id="zero"),
    pytest.param(False, id="false"),
]
#: Text and objects, the empty ones included. Walked a character or a key at a time,
#: each would have been read as the path of a copy.
TEXT_OR_OBJECT = [
    pytest.param("node_modules/lodash", id="text"),
    pytest.param("", id="empty_text"),
    pytest.param({"a": 1}, id="an_object"),
    pytest.param({}, id="an_empty_object"),
    pytest.param({"node_modules/lodash": {"version": "4.17.20"}}, id="a_path_object"),
]
NOT_A_LIST = [*NEITHER_TEXT_NOR_OBJECT, *TEXT_OR_OBJECT]
#: Where the malformed value is: in the first lockfile's report or in the second's.
WHERE = [
    pytest.param("first", id="in_the_first"),
    pytest.param("second", id="in_the_second"),
]
#: The entry names its own advisory only, or its own advisory and a dependency too.
DESIGNS = [
    pytest.param("advisory", id="advisory_only"),
    pytest.param("advisory_and_package", id="advisory_and_package"),
]


@pytest.fixture(autouse=True)
def _npm_is_found(tmp_path, monkeypatch):
    # Not the machine's: ASH_OFFLINE in the environment makes scan() record the lockfile
    # as missing, and a missing npm on PATH makes it a failed target.
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setattr(
        npm_audit_scanner, "find_executable", lambda name: str(tmp_path / name)
    )


def _context(root: Path) -> PluginContext:
    context = PluginContext(
        source_dir=root / "src",
        output_dir=root / "out",
        work_dir=root / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    return context


def _project(root: Path) -> None:
    """An npm project named after its directory, with a lockfile that lists ``COPIES``,
    so the responder can tell ``a`` from ``b`` by the manifest it finds in the audit's
    working directory and every copy has a version and a line."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": root.name}) + "\n", encoding="utf-8"
    )
    packages: dict[str, Any] = {"": {"name": root.name, "version": "1.0.0"}}
    for name, version in COPIES.items():
        packages[f"node_modules/{name}"] = {"version": version}
    lock = {
        "name": root.name,
        "lockfileVersion": 3,
        "requires": True,
        "packages": packages,
    }
    (root / "package-lock.json").write_text(
        json.dumps(lock, indent=2) + "\n", encoding="utf-8"
    )


def _via(name: str) -> dict[str, Any]:
    """One advisory of ``name``, as npm 7 writes it in an entry's ``via``."""
    return {
        "source": 1,
        "name": name,
        "dependency": name,
        "title": f"{name} can be tricked",
        "url": f"https://github.com/advisories/{ADVISORIES[name]}",
        "severity": "high",
        "cwe": [],
        "cvss": {
            "score": 7.5,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        },
        "range": "<4.17.21",
    }


def _entry(
    name: str, via: list[Any], nodes: Any = MISSING, effects: Any = ()
) -> dict[str, Any]:
    """One entry of an npm 7 report's ``vulnerabilities``. ``nodes`` is left out when it
    is ``MISSING``."""
    entry: dict[str, Any] = {
        "name": name,
        "severity": "high",
        "isDirect": not any(isinstance(item, str) for item in via),
        "via": via,
        "effects": list(effects),
        "range": "*",
        "fixAvailable": True,
    }
    if nodes is not MISSING:
        entry["nodes"] = nodes
    return entry


def _report(*entries: dict[str, Any]) -> dict[str, Any]:
    """The report ``npm audit --json`` writes (npm 7 and later) for ``entries``."""
    count = len(entries)
    return {
        "auditReportVersion": 2,
        "vulnerabilities": {entry["name"]: entry for entry in entries},
        "metadata": {
            "vulnerabilities": {
                "info": 0,
                "low": 0,
                "moderate": 0,
                "high": count,
                "critical": 0,
                "total": count,
            },
            "dependencies": {"prod": count, "dev": 0, "total": count},
        },
    }


def _lodash(nodes: Any, design: str) -> dict[str, Any]:
    via: list[Any] = [_via("lodash")]
    if design == "advisory_and_package":
        # The entry is vulnerable through a dependency as well as through its own
        # advisory, which is the shape the dependency-only reader looks at.
        via.append("left-pad")
    return _entry("lodash", via, nodes)


def _reports(nodes: Any, where: str, design: str = "advisory") -> dict[str, Any]:
    """The audit of the lockfile ``a`` and of the lockfile ``b``. Both list lodash, so
    the two reports merge on it, and ``where`` says which of the two holds ``nodes``;
    the other lists the one path npm writes."""
    good = ["node_modules/lodash"]
    first, second = (nodes, good) if where == "first" else (good, nodes)
    a = [
        _lodash(first, design),
        _entry("is-even", [_via("is-even")], ["node_modules/is-even"]),
    ]
    b = [
        _lodash(second, design),
        _entry("is-odd", [_via("is-odd")], ["node_modules/is-odd"]),
    ]
    if design == "advisory_and_package":
        for entries in (a, b):
            entries.append(
                _entry("left-pad", [_via("left-pad")], ["node_modules/left-pad"])
            )
    return {"a": _report(*a), "b": _report(*b)}


def _scan(tmp_path: Path, reports: dict[str, Any], run: str):
    """Scan one npm project for each of ``reports`` (named ``a``, ``b``), each audit
    answering with the report of its project. Returns the scanner and its report."""
    context = _context(tmp_path / run)
    for name in reports:
        _project(context.work_dir / name)

    def respond(self, command, **kwargs):
        if "--version" in command:
            return {"stdout": "10.9.4\n", "stderr": "", "returncode": 0}
        # npm audits a private copy of the manifest and the lockfile, both named
        # after the project, so either one says which project this audit is for.
        directory = Path(kwargs["cwd"])
        name = next(
            json.loads((directory / file).read_text())["name"]
            for file in ("package.json", "package-lock.json")
            if (directory / file).is_file()
        )
        response = {"stdout": json.dumps(reports[name]), "stderr": "", "returncode": 1}
        self._process_command_response(response)
        return response

    scanner = NpmAuditScanner(context=context, config=NpmAuditScannerConfig())
    scanner.dependencies_satisfied = True
    with patch.object(
        NpmAuditScanner, "_run_subprocess", autospec=True, side_effect=respond
    ):
        report = scanner.scan(target=context.work_dir, target_type="converted")
    assert scanner.errors == [], scanner.errors
    return scanner, report


def _results(report: SarifReport, package: str | None = None) -> list[dict[str, Any]]:
    """Every result of the report as plain data, in the order it holds them; only those
    of ``package`` when one is named."""
    dumped = [
        result.model_dump(mode="json", exclude_none=True)
        for result in report.runs[0].results or []
    ]
    if package is None:
        return dumped
    return [
        r for r in dumped if (r.get("properties") or {}).get("package_name") == package
    ]


def _packages(report: SarifReport) -> set[str]:
    return {
        (result.get("properties") or {}).get("package_name")
        for result in _results(report)
    }


def _paths(report: SarifReport, package: str) -> list[str | None]:
    """The ``package_path`` of each result of ``package``, ``None`` for a result that
    names none."""
    return sorted(
        (
            (r.get("properties") or {}).get("package_path")
            for r in _results(report, package)
        ),
        key=lambda path: path or "",
    )


def _notes(report: SarifReport) -> list[dict[str, Any]]:
    dumped = json.loads(report.model_dump_json(exclude_none=True))
    return [
        note
        for run in dumped["runs"]
        for invocation in run.get("invocations") or []
        for note in invocation.get("toolExecutionNotifications") or []
    ]


def _merged_nodes(scanner: NpmAuditScanner) -> Any:
    """The ``nodes`` of lodash in the merged results.json, the raw file the scan
    writes beside the report."""
    merged = json.loads(
        (Path(scanner.results_dir) / "converted" / "results.json").read_text()
    )
    return merged["vulnerabilities"]["lodash"].get("nodes")


# --------------------------------------------------------------------------- #
# A nodes that is not a list: dropped and noted, the entry is read by package name
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("design", DESIGNS)
@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_a_nodes_that_is_not_a_list_is_dropped_and_the_entry_is_read_by_name(
    tmp_path, nodes, where, design
):
    """A number or ``true`` raised a TypeError out of the reader, which failed this
    audit and then the scan, so every lockfile's findings were lost. Text was walked a
    character at a time and an object a key at a time, each read as a path: the
    lockfile key of a copy that is not there, its ``package_path`` and its fingerprint.
    Zero, ``false``, an empty string and an empty object were read as no copies with no
    note. The entry keeps its advisories and gives the result an entry with no
    ``nodes`` gives, and the note says what was dropped."""
    reports = _reports(nodes, where, design)
    scanner, report = _scan(tmp_path, reports, "malformed")
    null_scanner, null = _scan(tmp_path, _reports(None, where, design), "null")

    assert _results(report) == _results(null)
    assert null_scanner.output_ingest_record is None
    # One result for each lockfile, and none of them names a copy the lockfile does not
    # have: the lockfile that lists the path gives its path, the other none at all.
    paths = _paths(report, "lodash")
    assert len(paths) == 2
    assert paths.count(None) == 1
    (path,) = [p for p in paths if p is not None]
    assert path.endswith("/node_modules/lodash")
    # Every other entry of every lockfile is kept.
    assert {"is-even", "is-odd"} <= _packages(report)

    read = sum(len(entries["vulnerabilities"]) for entries in reports.values())
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        read,
        1,
        0,
    )
    assert summary["changes"] == [
        {"action": "dropped", "code": "nodes_unreadable", "count": 1}
    ]
    notes = json.dumps(_notes(report))
    assert "ASH repaired 1 part of" in notes
    assert "ASH left out" not in notes
    # The merged file keeps the one list there is.
    assert _merged_nodes(scanner) == ["node_modules/lodash"]


# --------------------------------------------------------------------------- #
# The shortest report that lost an advisory
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("nodes", NEITHER_TEXT_NOR_OBJECT)
def test_a_critical_advisory_whose_nodes_is_not_a_list_is_still_reported(
    tmp_path, nodes
):
    """One critical advisory of one package, whose ``nodes`` is a number or ``true``:
    the advisory is reported, by package name, and the report says its ``nodes`` was
    dropped. A scan that reported nothing here would read as a clean one."""
    audit = {
        "vulnerabilities": {
            "lodash": {
                "name": "lodash",
                "severity": "critical",
                "via": [
                    {
                        "source": 1,
                        "title": "t",
                        "url": "https://github.com/advisories/GHSA-x",
                        "severity": "critical",
                        "range": "<4.17.21",
                    }
                ],
                "nodes": nodes,
            }
        }
    }

    scanner, report = _scan(tmp_path, {"a": audit}, "run")

    assert len(_results(report, "lodash")) == 1
    assert _paths(report, "lodash") == [None]
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        1,
        1,
        0,
    )
    assert summary["changes"] == [
        {"action": "dropped", "code": "nodes_unreadable", "count": 1}
    ]


# --------------------------------------------------------------------------- #
# Controls: the shapes npm writes read as they did
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("design", DESIGNS)
@pytest.mark.parametrize(
    "nodes",
    [
        pytest.param(["node_modules/lodash"], id="a_list_of_paths"),
        pytest.param(None, id="null"),
        pytest.param(MISSING, id="no_key"),
        pytest.param([], id="an_empty_list"),
    ],
)
def test_a_nodes_that_npm_writes_reads_as_before_and_notes_nothing(
    tmp_path, nodes, design
):
    scanner, report = _scan(tmp_path, _reports(nodes, "first", design), "run")

    assert scanner.output_ingest_record is None
    assert {"lodash", "is-even", "is-odd"} <= _packages(report)
    first, second = _paths(report, "lodash")[0], _paths(report, "lodash")[-1]
    if nodes == ["node_modules/lodash"]:
        # The copy the entry lists is the copy the result is for.
        assert (first, second) == (
            "a/node_modules/lodash",
            "b/node_modules/lodash",
        )
    else:
        # Listing none, an entry still gives its result by package name.
        assert first is None and second == "b/node_modules/lodash"


def test_an_item_of_a_nodes_list_that_is_not_a_path_is_not_a_copy(tmp_path):
    """The per-item check is the one that was there: a list holding a path and
    something that is not one keeps the path, and the entry is read as it was."""
    scanner, report = _scan(
        tmp_path, _reports(["node_modules/lodash", 5], "first"), "run"
    )

    assert scanner.output_ingest_record is None
    assert _paths(report, "lodash") == [
        "a/node_modules/lodash",
        "b/node_modules/lodash",
    ]


# --------------------------------------------------------------------------- #
# The transitive reader: an entry that depends on the malformed one
# --------------------------------------------------------------------------- #


def _dependent_reports(nodes: Any) -> dict[str, Any]:
    """``dependent`` is vulnerable through lodash, whose ``nodes`` is ``nodes``: the
    result for ``dependent`` points at the results of lodash's advisories, so the
    reader of those entries' copies runs for it too."""
    a = _report(
        _entry("lodash", [_via("lodash")], nodes, effects=["dependent"]),
        _entry("dependent", ["lodash"], ["node_modules/dependent"]),
    )
    b = _report(_entry("is-odd", [_via("is-odd")], ["node_modules/is-odd"]))
    return {"a": a, "b": b}


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_an_entry_that_depends_on_a_malformed_nodes_is_read_as_for_a_null_one(
    tmp_path, nodes
):
    """The transitive result's references to its root's results walk the root's copies
    too. They are read by the same reader, so the root and the dependent give the
    results they give when the root lists no copy, and the scan does not fail on the
    root's value."""
    _, report = _scan(tmp_path, _dependent_reports(nodes), "malformed")
    _, null = _scan(tmp_path, _dependent_reports(None), "null")

    assert _results(report) == _results(null)
    assert len(_results(report, "lodash")) == 1
    assert len(_results(report, "dependent")) == 1
    assert {"dependent", "is-odd"} <= _packages(report)
