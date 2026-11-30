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

A part that is not a list is dropped, with a note, and the advisory is kept: the part
gives the advisory none of its level, rule, location or message. That holds for text, an
object, a number, ``true``, ``false``, zero, an empty string and an empty object alike.
Null, a missing part and an empty list are no items, with no note. A CWE id that yarn 1
writes as one string is that id, and an empty one is no ids, with no note. Every other
advisory of the report is kept as it was. The part is read the same way whether the
first lockfile's audit holds it or the second's.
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
    _listed_part,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport

pytestmark = pytest.mark.unit

LEFT_PAD = "https://github.com/advisories/GHSA-aaaa-aaaa-aaaa"
IS_ODD = "https://github.com/advisories/GHSA-bbbb-bbbb-bbbb"
#: Stands for a result with no installed version in the lists of findings below.
NO_VERSION = "(no installed version)"

# The lockfile ``a`` holds the malformed advisory and the lockfile ``b`` a good one; a
# test with WHERE can swap them. B_FINDING is the good one's result in ``b``.
B_FINDING = ("GHSA-bbbb-bbbb-bbbb", "is-odd", "3.0.0", "b/yarn.lock")

#: Values a list part can hold that are not a list and that the rows for text and for
#: an object do not cover: a number, ``true``, ``false``, zero, an empty string and an
#: empty object. Each is dropped with the part's note and the advisory is kept.
NEITHER_LIST_NOR_TEXT = (
    ("a_number", 5),
    ("true", True),
    ("zero", 0),
    ("false", False),
    ("empty_text", ""),
    ("an_empty_object", {}),
)

#: Where the malformed report is: in the first lockfile's audit (``a``) or in the
#: second's (``b``). The other lockfile holds the good advisory.
WHERE = [
    pytest.param("first", id="in_the_first"),
    pytest.param("second", id="in_the_second"),
]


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


def _yarn_4_line(
    package: str = "left-pad", omit: tuple[str, ...] = (), **children: Any
) -> str:
    """One line of ``yarn npm audit --json`` (yarn 4): one advisory of one package.
    The keys named in ``omit`` are left out of it."""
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
    for key in omit:
        del body[key]
    return json.dumps({"value": package, "children": body}) + "\n"


def _yarn_4_b() -> str:
    """The good advisory of the lockfile ``b``: is-odd 3.0.0. With the malformed report
    in ``b``, the good one answers for ``a``."""
    return _yarn_4_line("is-odd", ID=2, URL=IS_ODD, **{"Tree Versions": ["3.0.0"]})


def _yarn_1_advisory(
    module: str = "left-pad", omit: tuple[str, ...] = (), **changes: Any
) -> dict[str, Any]:
    """One npm v1 advisory, as yarn 1 writes it in an ``auditAdvisory`` event. The
    keys named in ``omit`` are left out of it."""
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
    for key in omit:
        del advisory[key]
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
    """The good advisory of the lockfile ``b``: is-odd 3.0.0. With the malformed report
    in ``b``, the good one answers for ``a``."""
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


def _reports(malformed: str, good: str, where: str) -> dict[str, str]:
    """What each lockfile's audit answers with: the malformed report in the first
    lockfile (``a``) or in the second (``b``), as ``where`` says, and the good one in
    the other."""
    first, second = (malformed, good) if where == "first" else (good, malformed)
    return {"a": first, "b": second}


def _lockfiles(where: str) -> tuple[str, str]:
    """The lockfile that holds the malformed report and the one that holds the good
    one, as ``where`` says."""
    if where == "first":
        return "a/yarn.lock", "b/yarn.lock"
    return "b/yarn.lock", "a/yarn.lock"


def _good_finding(lockfile: str) -> tuple[Any, ...]:
    """The result of the good advisory, is-odd 3.0.0, in the lockfile that holds it."""
    return (*B_FINDING[:3], lockfile)


def _scan_yarn_4(plugin_context, malformed: str, where: str = "first"):
    reports = _reports(malformed, _yarn_4_b(), where)
    return _scan(plugin_context, "4.9.1", 1, **reports)


def _scan_yarn_1(plugin_context, malformed: str, where: str = "first"):
    reports = _reports(malformed, _yarn_1_b(), where)
    return _scan(plugin_context, "1.22.22", 8, **reports)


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

# (changes, installed version of the advisory's result, the code of the note). A part
# that cannot be a list is not read as one, and the advisory is kept without it: with
# no installed version its result is the package by name, and with the versions kept
# and the dependents dropped the version's result lists no dependents.
YARN_4_CANNOT_BE_A_LIST = [
    pytest.param({part: value}, installed, code, id=f"{name}_{kind}")
    for part, name, installed, code in (
        (
            "Tree Versions",
            "tree_versions",
            NO_VERSION,
            "installed_versions_unreadable",
        ),
        ("Dependents", "dependents", "1.1.0", "dependency_paths_unreadable"),
    )
    for kind, value in NEITHER_LIST_NOR_TEXT
]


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


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize(
    ("changes", "installed", "code"),
    [*YARN_4_CANNOT_BE_A_LIST, *YARN_4_TEXT_OR_OBJECT],
)
def test_a_yarn_4_part_that_is_not_a_list_is_dropped_and_the_advisory_kept(
    plugin_context, changes, installed, code, where
):
    """A number or ``true`` raised a TypeError out of the reader, which failed this
    lockfile's audit and then the scan, so the other lockfile's findings were lost
    too. Zero, ``false``, an empty string and an empty object were emptied with no
    note. Text was read a character at a time, so ``1.2.3`` made the versions ``1``,
    ``.``, ``2`` and ``3``, and an object was read a key at a time. None of them gives
    the advisory its level, rule or message: it is kept, and the note says what was
    dropped. The audit that holds the part is the first lockfile's or the second's, and
    the other lockfile's findings are kept either way."""
    malformed_lock, good_lock = _lockfiles(where)
    scanner, report = _scan_yarn_4(plugin_context, _yarn_4_line(**changes), where)

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", installed, malformed_lock),
            _good_finding(good_lock),
        ]
    )
    (extra,) = _extras_of(report, malformed_lock)
    assert extra.get("dependents") is None
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]


@pytest.mark.parametrize(
    ("changes", "omit", "installed"),
    [
        pytest.param({"Tree Versions": None}, (), NO_VERSION, id="tree_versions_null"),
        pytest.param({"Tree Versions": []}, (), NO_VERSION, id="tree_versions_empty"),
        pytest.param({}, ("Tree Versions",), NO_VERSION, id="tree_versions_missing"),
        pytest.param({"Dependents": None}, (), "1.1.0", id="dependents_null"),
        pytest.param({"Dependents": []}, (), "1.1.0", id="dependents_empty"),
        pytest.param({}, ("Dependents",), "1.1.0", id="dependents_missing"),
    ],
)
def test_a_yarn_4_line_with_no_list_is_an_advisory_with_no_items_and_no_note(
    plugin_context, changes, omit, installed
):
    """Null, a missing part and an empty list are no items, not a malformed list: they
    were never a repair."""
    scanner, report = _scan_yarn_4(plugin_context, _yarn_4_line(omit=omit, **changes))

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", installed, "a/yarn.lock"), B_FINDING]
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


def test_a_yarn_4_tree_versions_number_is_dropped_with_a_note_not_raised():
    line = json.loads(
        '{"value":"left-pad","children":{"ID":1,"Issue":"x","Severity":"high",'
        '"Vulnerable Versions":"<1","Tree Versions":5}}'
    )

    record = NpmAuditScanner._berry_advisory_record(line)

    assert record["versions"] == {}
    assert record["repairs"] == ["installed_versions_unreadable"]
    assert "unreadable" not in record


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

# (changes, installed version of the advisory's result, its dependency paths and CWE
# ids, the code of the note). A part that cannot be a list is not read as one, and the
# advisory is kept without it. An empty ``cwe`` string is not one of these: it is no
# ids, with no note, and a ``cwe`` of one non-empty string is that id (see
# test_a_yarn_1_cwe_written_as_one_string_is_one_id_and_an_empty_one_is_none).
YARN_1_CANNOT_BE_A_LIST = [
    *[
        pytest.param(
            {"findings": value},
            NO_VERSION,
            None,
            ["CWE-79"],
            "installed_versions_unreadable",
            id=f"findings_{kind}",
        )
        for kind, value in NEITHER_LIST_NOR_TEXT
    ],
    *[
        pytest.param(
            {"findings": [{"version": "1.1.0", "paths": value}]},
            "1.1.0",
            None,
            ["CWE-79"],
            "dependency_paths_unreadable",
            id=f"paths_{kind}",
        )
        for kind, value in NEITHER_LIST_NOR_TEXT
    ],
    *[
        pytest.param(
            {"cwe": value},
            "1.1.0",
            ["app>left-pad"],
            [],
            "cwe_unreadable",
            id=f"cwe_{kind}",
        )
        for kind, value in NEITHER_LIST_NOR_TEXT
        if kind != "empty_text"
    ],
]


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


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize(
    ("changes", "installed", "paths", "cwe", "code"),
    [*YARN_1_CANNOT_BE_A_LIST, *YARN_1_TEXT_OR_OBJECT],
)
def test_a_yarn_1_part_that_is_not_a_list_is_dropped_and_the_advisory_kept(
    plugin_context, changes, installed, paths, cwe, code, where
):
    """A number or ``true`` raised a TypeError out of the reader, which failed the
    audit and then the scan, so the other lockfile's findings were lost too. Zero,
    ``false``, an empty string and an empty object were read as no items with no note;
    text was read a character at a time and an object a key at a time. None of them
    gives the advisory its level, rule or message: it is kept, and the note says what
    was dropped. The audit that holds the part is the first lockfile's or the second's,
    and the other lockfile's findings are kept either way."""
    malformed_lock, good_lock = _lockfiles(where)
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(**changes)), where
    )

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", installed, malformed_lock),
            _good_finding(good_lock),
        ]
    )
    (extra,) = _extras_of(report, malformed_lock)
    assert extra.get("dependency_paths") == paths
    assert extra.get("cwe", []) == cwe
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [{"action": "dropped", "code": code, "count": 1}]


@pytest.mark.parametrize(
    ("changes", "omit"),
    [
        pytest.param({"findings": None, "cwe": None}, (), id="null"),
        pytest.param({"findings": [], "cwe": []}, (), id="empty_lists"),
        pytest.param({}, ("findings", "cwe"), id="missing"),
    ],
)
def test_a_yarn_1_advisory_with_no_lists_is_one_with_none_and_no_note(
    plugin_context, changes, omit
):
    """Null, a missing part and an empty list are no items, not a malformed list."""
    advisory = _yarn_1_advisory(omit=omit, **changes)

    scanner, report = _scan_yarn_1(plugin_context, _yarn_1_stdout(advisory))

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", NO_VERSION, "a/yarn.lock"), B_FINDING]
    )
    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("cwe", []) == []
    assert scanner.output_ingest_record is None


@pytest.mark.parametrize(
    "finding",
    [
        pytest.param({"version": "1.1.0", "paths": None}, id="paths_null"),
        pytest.param({"version": "1.1.0", "paths": []}, id="paths_empty"),
        pytest.param({"version": "1.1.0"}, id="paths_missing"),
    ],
)
def test_a_yarn_1_finding_with_no_paths_keeps_its_version_and_notes_nothing(
    plugin_context, finding
):
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(findings=[finding]))
    )

    assert _findings(report) == sorted(
        [("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.1.0", "a/yarn.lock"), B_FINDING]
    )
    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("dependency_paths") is None
    assert scanner.output_ingest_record is None


@pytest.mark.parametrize(
    ("cwe", "ids"),
    [
        pytest.param("CWE-79", ["CWE-79"], id="one_id"),
        pytest.param("", [], id="no_id"),
    ],
)
def test_a_yarn_1_cwe_written_as_one_string_is_one_id_and_an_empty_one_is_none(
    plugin_context, cwe, ids
):
    """npm 6 writes a CWE id as one string: that is the id, as before. An empty string
    is no id, with no note."""
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(cwe=cwe))
    )

    (extra,) = _extras_of(report, "a/yarn.lock")
    assert extra.get("cwe", []) == ids
    assert scanner.output_ingest_record is None


@pytest.mark.parametrize("where", WHERE)
def test_a_yarn_1_advisory_with_true_for_cwe_is_kept_with_a_note(plugin_context, where):
    """``list(True)`` raised a TypeError out of the reader and failed the scan. The
    advisory keeps its level, rule, location and message without its CWE ids, and the
    note says the ids were dropped, whichever lockfile's audit holds the advisory."""
    malformed_lock, good_lock = _lockfiles(where)
    scanner, report = _scan_yarn_1(
        plugin_context, _yarn_1_stdout(_yarn_1_advisory(cwe=True)), where
    )

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.1.0", malformed_lock),
            _good_finding(good_lock),
        ]
    )
    (extra,) = _extras_of(report, malformed_lock)
    assert extra.get("cwe", []) == []
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [
        {"action": "dropped", "code": "cwe_unreadable", "count": 1}
    ]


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


@pytest.mark.parametrize("bad_copy_first", [True, False], ids=["bad_first", "bad_last"])
def test_a_yarn_1_advisory_repeated_per_path_keeps_each_copy_when_one_paths_is_a_number(
    bad_copy_first,
):
    """One copy whose ``paths`` is a number is dropped with a note, as it is for an
    advisory yarn does not repeat. The merged record keeps every copy's version, the
    other copy's paths included, whichever copy comes first."""
    good = _yarn_1_advisory()
    bad = _yarn_1_advisory(findings=[{"version": "1.2.0", "paths": 5}])
    copies = (bad, good) if bad_copy_first else (good, bad)

    report, failure = NpmAuditScanner._parse_yarn_audit(
        1, {"stdout": _yarn_1_stdout(*copies), "stderr": "", "returncode": 8}
    )

    assert failure is None
    (record,) = report["yarn_advisories"]
    assert record["versions"] == {"1.1.0": ["app>left-pad"], "1.2.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"]
    assert "unreadable" not in record


@pytest.mark.parametrize("where", WHERE)
def test_a_yarn_1_advisory_repeated_per_path_gives_a_result_for_each_copy(
    plugin_context, where
):
    """Through the scan, in the first lockfile's audit or in the second's: the copy
    whose paths could not be read is still a finding at its own version, the other copy
    keeps its version, and the report notes one drop."""
    good = _yarn_1_advisory()
    bad = _yarn_1_advisory(findings=[{"version": "1.2.0", "paths": 5}])
    malformed_lock, good_lock = _lockfiles(where)

    scanner, report = _scan_yarn_1(plugin_context, _yarn_1_stdout(good, bad), where)

    assert _findings(report) == sorted(
        [
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.1.0", malformed_lock),
            ("GHSA-aaaa-aaaa-aaaa", "left-pad", "1.2.0", malformed_lock),
            _good_finding(good_lock),
        ]
    )
    summary = scanner.output_ingest_record
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [
        {"action": "dropped", "code": "dependency_paths_unreadable", "count": 1}
    ]


#: The values an advisory's ``findings`` takes that are not a list: text, an object
#: and the six of NEITHER_LIST_NOR_TEXT. They are the ``findings_*`` rows of
#: YARN_1_CANNOT_BE_A_LIST and YARN_1_TEXT_OR_OBJECT, and each is dropped with the
#: same note.
FINDINGS_NOT_A_LIST = [
    pytest.param("1.1.0", id="findings_text"),
    pytest.param({"1.1.0": ["app>left-pad"]}, id="findings_an_object"),
    *[
        pytest.param(value, id=f"findings_{kind}")
        for kind, value in NEITHER_LIST_NOR_TEXT
    ],
]


@pytest.mark.parametrize("findings", FINDINGS_NOT_A_LIST)
def test_a_pnpm_advisory_with_findings_that_are_not_a_list_is_kept_with_a_note(
    tmp_path, findings
):
    """pnpm and yarn 2 and 3 write the same advisories under ``advisories``. A
    ``findings`` that is not a list, of any of the eight kinds, is dropped with the note
    it has for yarn 1: the advisory is kept with its CWE ids, and with no installed
    version and no paths."""
    good = _yarn_1_advisory(
        "is-odd",
        id=2,
        url=IS_ODD,
        cwe="CWE-79",
        findings=[{"version": "3.0.0", "paths": [".>is-odd"]}],
    )
    bad = _yarn_1_advisory(findings=findings)
    audit = {
        "advisories": {"1": bad, "2": good},
        "metadata": {"vulnerabilities": {"high": 2}},
    }

    report = NpmAuditScanner.convert_results(audit, tmp_path)

    assert sorted(r.ruleId for r in report.runs[0].results) == [
        "GHSA-aaaa-aaaa-aaaa",
        "GHSA-bbbb-bbbb-bbbb",
    ]
    (kept,) = [r for r in report.runs[0].results if r.ruleId == "GHSA-aaaa-aaaa-aaaa"]
    extra = kept.properties.model_extra
    assert extra.get("installed_version", NO_VERSION) == NO_VERSION
    assert extra.get("dependency_paths") is None
    assert extra["cwe"] == ["CWE-79"]
    summary = _ingest_of(report)
    assert (summary["results_read"], summary["repaired"], summary["left_out"]) == (
        2,
        1,
        0,
    )
    assert summary["changes"] == [
        {"action": "dropped", "code": "installed_versions_unreadable", "count": 1}
    ]


# --------------------------------------------------------------------------- #
# The one reader of a list part
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "value", [None, [], ()], ids=["null", "empty_list", "empty_tuple"]
)
def test_listed_part_reads_nothing_and_an_empty_list_as_no_items_with_no_note(value):
    repairs: list[str] = []

    assert _listed_part(value, "part_unreadable", repairs) == []
    assert repairs == []


@pytest.mark.parametrize(
    "value", [["a", 5, None], ("a", 5, None)], ids=["list", "tuple"]
)
def test_listed_part_reads_a_list_as_its_items(value):
    repairs: list[str] = []

    items = _listed_part(value, "part_unreadable", repairs)

    assert items == ["a", 5, None]
    assert isinstance(items, list)
    assert repairs == []


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("a", id="text"),
        pytest.param({"a": 1}, id="an_object"),
        *[pytest.param(value, id=kind) for kind, value in NEITHER_LIST_NOR_TEXT],
    ],
)
def test_listed_part_drops_anything_else_and_adds_its_code(value):
    """Nothing else is read as one item for each character or key, and nothing else is
    emptied without a word: it is no items and the code is added once."""
    repairs: list[str] = []

    assert _listed_part(value, "part_unreadable", repairs) == []
    assert repairs == ["part_unreadable"]
