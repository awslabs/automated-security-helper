# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""An npm 7 entry whose ``nodes`` is not a list is read as no copies and is kept.

npm 7 and later write each entry of the report's ``vulnerabilities`` map with a
``nodes`` list: the lockfile keys of the package's installed copies. Four readers took
``vuln_info.get("nodes") or []`` and checked the type of each item, never of the
container: the range exclusion (``_copies_outside_every_range``), the disagreement
check (``_disagreeing_copies``), the copies an entry's results are reported against
(``_entry_nodes``, which also places the root references a dependent carries) and the
copies an entry lists only for a dependency (``_dependency_only_copies``). The merge of
two lockfiles' reports for results.json already passed over a value that is not a list.

A number other than 0, or ``true``, raised ``TypeError`` in the range exclusion. Only
``scan()``'s outer handler caught it, so the whole row was ERROR with no reason code
and every lockfile's findings were lost, a well-formed second lockfile's included. A
non-empty string was read as one copy for each character, and a non-empty object as one
copy for each key. Each character or key was looked up as a lockfile key and written as
the result's ``package_path`` and fingerprint input: ``"node_modules/lodash"`` made 12
results for each advisory and ``{"a": 1}`` one result at the path ``a``. Nothing was
noted.

A ``nodes`` that is not a list, and not null, is now read as no copies, as ``null`` is:
the entry is kept and gives one result for each advisory, by package name, and one
``dropped`` note, ``nodes_unreadable``, is made for the entry. That holds for a number,
``true`` and ``false``, a string, an object, an empty string, an empty object and zero
alike. No entry is left out for its ``nodes`` and no warning is logged for one, and
every other entry and lockfile is converted as before.

The four readers are called on their own, then the conversion, ``scan()`` over one
lockfile, and ``scan()`` over two lockfiles with the value in either one. Controls: a
list of paths, ``null``, an absent key and ``[]`` convert as before and note nothing; an
item of the list that is not a path is still skipped with its warning; an entry that is
not an object is still left out and counted; and results.json still holds the list the
merge kept.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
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
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.package_identity import identity_properties
from tests.utils.aws_isolation import isolate_from_aws

pytestmark = pytest.mark.unit

URL_MINIMIST = "https://github.com/advisories/GHSA-xvch-5gv4-984h"
RULE_MINIMIST = "GHSA-xvch-5gv4-984h"
URL_LODASH = "https://github.com/advisories/GHSA-p6mc-m468-83gw"
RULE_LODASH = "GHSA-p6mc-m468-83gw"

#: The one copy minimist lists in the reports below.
MINIMIST_COPY = "node_modules/minimist"

#: The pointer the record prints for an entry's ``nodes``. ``vulnerabilities`` is a
#: field of the CycloneDX model, so it is kept; the package's name is the tool's own,
#: so it is written ``*``; ``nodes`` is a field of a SARIF graph, so it is kept.
NODES_POINTER = "vulnerabilities/*/nodes"

#: No ``nodes`` key at all, as against ``None``, which writes a null.
_ABSENT = object()

#: Values npm does not write for ``nodes``. None of them is a list: each is read as no
#: copies, dropped with one note, and the entry is kept. A number or ``true`` cannot be
#: iterated; a string or an object can, but only as one copy for each character or key,
#: which is not what npm meant; ``false``, zero, an empty string and an empty object
#: were read as no copies with nothing noted.
NOT_A_LIST = [
    pytest.param(5, id="a_number"),
    pytest.param(True, id="true"),
    pytest.param("node_modules/lodash", id="a_string"),
    pytest.param({"a": 1}, id="an_object"),
    pytest.param("", id="an_empty_string"),
    pytest.param({}, id="an_empty_object"),
    pytest.param(0, id="zero"),
    pytest.param(False, id="false"),
]

#: Values that are no items, with nothing noted: ``null``, an absent key and an empty
#: list.
EMPTY = [
    pytest.param(None, id="null"),
    pytest.param(_ABSENT, id="absent"),
    pytest.param([], id="an_empty_list"),
]

#: The lockfile that holds the value: the first one audited, or the second.
IN_EITHER_LOCKFILE = [
    pytest.param(True, id="in_the_first_lockfile"),
    pytest.param(False, id="in_the_second_lockfile"),
]

#: Every character of the string and the object's key, at a version outside the
#: range of lodash's advisory (``<2.0.0``): a reader that takes them for copies puts
#: each of them in its set of copies outside the range.
OUTSIDE_THE_RANGE = dict.fromkeys([*"node_modules/lodash", "a"], "3.0.0")

#: The lockfile at the scanned root of the conversion tests. ``a`` is a workspace
#: folder: the object ``{"a": 1}`` and the character ``a`` of the string were both
#: looked up under that key, and a result built from either took its version.
LOCKFILE = {
    "name": "app",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "a": {"name": "a", "version": "1.5.0"},
        "node_modules/lodash": {"version": "1.5.0"},
        "node_modules/minimist": {"version": "1.2.5"},
    },
}
LOCK_TEXT = json.dumps(LOCKFILE, indent=2) + "\n"


def _advisory(name, url, source, rng):
    return {
        "source": source,
        "name": name,
        "title": f"Advisory {source}",
        "url": url,
        "severity": "high",
        "cwe": ["CWE-1321"],
        "range": rng,
    }


def _entry(name, via, nodes):
    """An npm 7 entry with *nodes* as given: never copied into a list, and left out
    of the entry for ``_ABSENT``."""
    entry = {
        "name": name,
        "severity": "high",
        "isDirect": not any(isinstance(item, str) for item in via),
        "via": via,
        "effects": [],
        "range": "*",
        "fixAvailable": True,
    }
    if nodes is not _ABSENT:
        entry["nodes"] = nodes
    return entry


def _lodash(nodes, *dependencies):
    """lodash with its own advisory (``<2.0.0``) and *nodes*. Each name in
    *dependencies* is a package lodash is vulnerable through as well."""
    advisory = _advisory("lodash", URL_LODASH, 2, "<2.0.0")
    return _entry("lodash", [advisory, *dependencies], nodes)


def _minimist(nodes):
    """minimist with its own advisory (``<1.2.6``) and *nodes*."""
    return _entry("minimist", [_advisory("minimist", URL_MINIMIST, 1, "<1.2.6")], nodes)


def _express():
    """express, vulnerable only through lodash."""
    return _entry("express", ["lodash"], ["node_modules/express"])


def _report(**entries):
    return {
        "auditReportVersion": 2,
        "vulnerabilities": entries,
        "metadata": {"vulnerabilities": {"high": len(entries)}},
    }


def _copy_of(project):
    """The one copy of minimist a well-formed lockfile of *project* lists."""
    return f"node_modules/{project}-dep/node_modules/minimist"


@pytest.fixture
def scanner(tmp_path, monkeypatch) -> NpmAuditScanner:
    """A scanner over a tree whose root holds :data:`LOCKFILE`."""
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
    (context.source_dir / "package-lock.json").write_text(LOCK_TEXT, encoding="utf-8")
    return NpmAuditScanner(context=context, config=NpmAuditScannerConfig())


class _Messages(logging.Handler):
    """What ASH's logger was given: the level and the message, not Rich's rendering."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: list[tuple[int, str]] = []

    def emit(self, record):
        self.records.append((record.levelno, record.getMessage()))


@pytest.fixture
def messages():
    """ASH's logger at DEBUG for the test, through a handler of our own: the logger
    does not propagate, so caplog sees nothing. ``setLevel`` is used on both sides,
    never a write to ``.level``, so the logger's level cache is left as found."""
    handler = _Messages()
    saved = ASH_LOGGER.level
    ASH_LOGGER.addHandler(handler)
    ASH_LOGGER.setLevel(logging.DEBUG)
    yield handler
    ASH_LOGGER.removeHandler(handler)
    ASH_LOGGER.setLevel(saved)


def _warnings(messages, *words) -> list[str]:
    """The warnings logged that hold every one of *words*."""
    return [
        text
        for level, text in messages.records
        if level == logging.WARNING and all(word in text for word in words)
    ]


def _versions(monkeypatch, by_node):
    """Stand in for the lockfile index: each node's installed version."""

    def identity(pkg_name, node_path, lock_rel, lock_index):
        return identity_properties(pkg_name, by_node.get(node_path), node_path)

    monkeypatch.setattr(NpmAuditScanner, "_node_identity", staticmethod(identity))


def _converted(scanner, document):
    """*document* converted as the scan converts one lockfile's report: with the
    lockfile at the scanned root, so each copy is looked up in it."""
    root = scanner.context.source_dir
    return scanner._convert_npm_audit_to_sarif(
        document, root, lock_file=root / "package-lock.json"
    )


def _another(scanner) -> NpmAuditScanner:
    """A second scanner over the same tree, with a record of its own."""
    return NpmAuditScanner(context=scanner.context, config=NpmAuditScannerConfig())


def _results(report) -> list:
    """Every result as SARIF writes it: rule id, message, level, locations,
    fingerprints and properties."""
    return [
        result.model_dump(mode="json", by_alias=True, exclude_none=True)
        for result in report.runs[0].results
    ]


def _rule_ids(report) -> list:
    return [rule.id for rule in report.runs[0].tool.driver.rules]


def _of(report, package) -> list:
    """The results of *report* that name *package*."""
    return [
        result
        for result in report.runs[0].results
        if result.properties.model_extra.get("package_name") == package
    ]


def _placed(result) -> tuple:
    """A result's rule id, URI, start line, package path and installed version:
    None for no line, "" for no path or version."""
    location = result.locations[0].model_dump(by_alias=True, exclude_none=True)
    physical = location["physicalLocation"]
    extra = result.properties.model_extra
    return (
        result.ruleId,
        physical["artifactLocation"]["uri"],
        physical.get("region", {}).get("startLine"),
        extra.get("package_path", ""),
        extra.get("package_version", ""),
    )


def _where(result) -> tuple:
    """A result's rule id, URI and package path ("" for none)."""
    location = result.locations[0].model_dump(by_alias=True, exclude_none=True)
    return (
        result.ruleId,
        location["physicalLocation"]["artifactLocation"]["uri"],
        result.properties.model_extra.get("package_path", ""),
    )


def _line_of(key) -> int:
    """The line of *key* in :data:`LOCK_TEXT`, found as the lockfile index finds it:
    the first line that starts with the quoted key and a colon."""
    for number, line in enumerate(LOCK_TEXT.split("\n"), start=1):
        if line.lstrip().startswith(f'"{key}":'):
            return number
    raise AssertionError(f"{key} is not in the lockfile")


# --------------------------------------------------------------------------- #
# The four readers, called on their own
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_entry_nodes_reads_a_value_that_is_not_a_list_as_no_copies(nodes):
    """The copies an entry's results are reported against are ``[None]``, the package
    by name, as for a null ``nodes``, for every value of :data:`NOT_A_LIST`.

    Before, ``usable = [node for node in nodes if isinstance(node, str)]`` raised
    ``TypeError`` for a number or ``true``, and kept the 19 characters of the string
    and the object's key ``a``, each of them a string; ``false``, zero, an empty
    string and an empty object read as no copies before as well. It fails if the
    container is checked only in the conversion loop, so that this reader still
    iterates the value.
    """
    assert NpmAuditScanner._entry_nodes("lodash", _lodash(nodes)) == [None]


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_copies_outside_every_range_finds_no_copy_in_a_value_that_is_not_a_list(
    scanner, monkeypatch, nodes
):
    """The range exclusion finds no copy outside the advisory's range, for every value
    of :data:`NOT_A_LIST`.

    Every character of the string and the object's key are at a version the range
    excludes, so a reader that takes them for copies puts each in its set. Before,
    ``[node for node in vuln_info.get("nodes") or [] if isinstance(node, str)]`` raised
    ``TypeError`` for a number or ``true``, and gave the 12 distinct characters of the
    string and ``{"a"}`` for the object; ``false``, zero, an empty string and an empty
    object have nothing to iterate and read as no copies before as well. It fails if
    the container is checked only in the conversion loop.
    """
    _versions(monkeypatch, OUTSIDE_THE_RANGE)
    entry = _lodash(nodes)

    outside = scanner._copies_outside_every_range(
        "lodash", entry, entry["via"], None, None
    )

    assert outside == set()


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_disagreeing_copies_finds_no_copy_in_a_value_that_is_not_a_list(
    scanner, monkeypatch, nodes
):
    """The disagreement check, which also logs how many copies the entry lists, finds
    no copy npm and the lockfile disagree on, for every value of :data:`NOT_A_LIST`.

    Before, ``nodes = vuln_info.get("nodes") or []`` read the value without raising,
    and the range exclusion it then calls raised ``TypeError`` for a number or
    ``true``. For the string and the object it gave back the characters or the key,
    and its log line counted ``len(nodes)``, 19 or 1; ``false``, zero, an empty string
    and an empty object read as no copies before as well. It fails if the container is
    checked only in the conversion loop.
    """
    _versions(monkeypatch, OUTSIDE_THE_RANGE)
    entry = _lodash(nodes)

    disagreeing = scanner._disagreeing_copies("lodash", entry, entry["via"], None, None)

    assert disagreeing == set()


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_dependency_only_copies_finds_no_copy_in_a_value_that_is_not_a_list(
    scanner, monkeypatch, nodes
):
    """An entry vulnerable through a dependency as well has no copy that is listed
    only for the dependency, for every value of :data:`NOT_A_LIST`.

    Before, the range exclusion this calls raised ``TypeError`` for a number or
    ``true``, and ``for node in vuln_info.get("nodes") or []`` then listed the 19
    characters of the string, or the object's key, that the exclusion had put
    outside the range; ``false``, zero, an empty string and an empty object read as
    no copies before as well. It fails if the container is checked only in the
    conversion loop.
    """
    _versions(monkeypatch, OUTSIDE_THE_RANGE)
    entry = _lodash(nodes, "minimist")

    listed_for_the_dependency = scanner._dependency_only_copies(
        "lodash", entry, entry["via"], None, None
    )

    assert listed_for_the_dependency == []


# --------------------------------------------------------------------------- #
# The conversion
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_an_entry_whose_nodes_is_not_a_list_converts_as_null_nodes(
    scanner, messages, nodes
):
    """A value that is not a list where npm writes the list converts as a null list
    does, for every value of :data:`NOT_A_LIST`.

    Every result, lodash's and minimist's, is the one the same report with ``"nodes":
    null`` gives, rule id, message, level, location, fingerprints and properties
    alike, so no package path, lockfile key or fingerprint input comes from a
    character or a key. The record notes one dropped part, leaves nothing out and
    names no package, and no warning names lodash and its ``nodes``.

    Before, ``usable = [node for node in nodes if isinstance(node, str)]`` in
    ``_entry_nodes`` kept each character of the string and the object's key as a
    copy, and each was placed as one: the string gave 12 results for lodash's
    advisory at paths such as ``n`` and ``a`` (``a`` with the version of the
    lockfile's ``a`` entry), the object one result at ``a``. A number or ``true``
    raised ``TypeError`` in the range exclusion, and ``false``, zero, an empty string
    and an empty object were read as no copies. Nothing was noted. It fails if any of
    these values leaves the entry out (lodash then has no result), if its drop is
    not noted, or if a warning is logged for it.
    """
    report = _converted(
        scanner, _report(lodash=_lodash(nodes), minimist=_minimist([MINIMIST_COPY]))
    )
    as_null = _another(scanner)
    expected = _converted(
        as_null, _report(lodash=_lodash(None), minimist=_minimist([MINIMIST_COPY]))
    )

    assert _results(report) == _results(expected)
    assert _rule_ids(report) == _rule_ids(expected)
    assert [_placed(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "package-lock.json", None, "", "")
    ]
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (0, 1)
    assert record.results_read == as_null._ingest_record.results_read
    summary = record.summary()
    assert summary is not None
    assert summary["changes"] == [
        {"action": "dropped", "code": "nodes_unreadable", "count": 1}
    ]
    assert [
        (element["action"], element["code"], element["pointer"])
        for element in summary["elements"]
    ] == [("dropped", "nodes_unreadable", NODES_POINTER)]
    assert "lodash" not in json.dumps(summary)
    assert _warnings(messages, "lodash", "nodes") == []


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_a_dependent_refers_by_name_to_an_entry_whose_nodes_was_dropped(scanner, nodes):
    """A dependent of an entry whose ``nodes`` was dropped refers to it by name, for
    every value of :data:`NOT_A_LIST`.

    express's reference to lodash's advisory names the package and the lockfile, as it
    does for a root whose ``nodes`` is null, so it matches lodash's one result by name.

    Before, ``_root_advisories`` took lodash's copies from ``_entry_nodes``, which
    kept the characters or the key: the string gave references at paths built from
    its characters and the object one at the path ``a``, and a number or ``true``
    raised ``TypeError`` there. It fails if the references are built from the
    characters or the key, or if the entry is left out and express carries no
    reference to it.
    """
    report = _converted(scanner, _report(lodash=_lodash(nodes), express=_express()))
    expected = _converted(
        _another(scanner), _report(lodash=_lodash(None), express=_express())
    )

    assert _results(report) == _results(expected)
    (transitive,) = _of(report, "express")
    assert transitive.properties.model_extra["root_advisories"] == [
        {"rule_id": RULE_LODASH, "package_name": "lodash", "uri": "package-lock.json"}
    ]


# --------------------------------------------------------------------------- #
# Controls of the conversion
# --------------------------------------------------------------------------- #


def test_control_a_list_of_paths_converts_as_before(scanner):
    """A list of paths converts as before: lodash's result is at its lockfile entry,
    with its line, path and version, and nothing is noted. It fails if the container
    check reads a list as unreadable or drops it."""
    report = _converted(
        scanner,
        _report(
            lodash=_lodash(["node_modules/lodash"]),
            minimist=_minimist([MINIMIST_COPY]),
        ),
    )

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (
            RULE_LODASH,
            "package-lock.json",
            _line_of("node_modules/lodash"),
            "node_modules/lodash",
            "1.5.0",
        )
    ]
    assert scanner._ingest_record.is_empty


@pytest.mark.parametrize("nodes", EMPTY)
def test_control_an_empty_or_absent_nodes_converts_to_one_result_by_name(
    scanner, nodes
):
    """``null``, an absent key and ``[]`` give one result by name, at the lockfile with
    no line, as before, and nothing is noted. The other four values that read as
    empty before, ``false``, zero, an empty string and an empty object, are not here
    any more: they are noted now, and are in :data:`NOT_A_LIST`. It fails if the
    container check notes a null, an absent key or an empty list."""
    report = _converted(
        scanner, _report(lodash=_lodash(nodes), minimist=_minimist([MINIMIST_COPY]))
    )

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "package-lock.json", None, "", "")
    ]
    assert scanner._ingest_record.is_empty


def test_control_an_item_that_is_not_a_path_is_still_skipped_with_a_warning(
    scanner, messages
):
    """An item of the list that is not a path is still skipped with its warning, and
    the path beside it still gives the result. It fails if the per-item check or its
    warning is dropped, or if the skipped item is noted on the record."""
    nodes = [{"path": "node_modules/lodash"}, "node_modules/lodash"]

    report = _converted(
        scanner, _report(lodash=_lodash(nodes), minimist=_minimist([MINIMIST_COPY]))
    )

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (
            RULE_LODASH,
            "package-lock.json",
            _line_of("node_modules/lodash"),
            "node_modules/lodash",
            "1.5.0",
        )
    ]
    assert len(_warnings(messages, "lodash", "not a path")) == 1, messages.records
    assert scanner._ingest_record.is_empty


def test_the_drop_is_noted_once_for_each_entry(scanner):
    """Each entry whose ``nodes`` is not a list is kept, and its drop is noted once.

    lodash's ``nodes`` is a number and minimist's is ``true``. Each gives its one
    result by name, at the lockfile with no line, nothing is left out, and the record
    counts two dropped parts under the one code and names neither package.

    Before, the range exclusion raised ``TypeError`` for either value and failed the
    conversion. It fails if one note stands for both entries, if either entry is
    left out, or if the drop is noted under a code of its own for each package.
    """
    report = _converted(scanner, _report(lodash=_lodash(5), minimist=_minimist(True)))

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "package-lock.json", None, "", "")
    ]
    assert [_placed(result) for result in _of(report, "minimist")] == [
        (RULE_MINIMIST, "package-lock.json", None, "", "")
    ]
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (0, 2)
    summary = record.summary()
    assert summary is not None
    assert summary["changes"] == [
        {"action": "dropped", "code": "nodes_unreadable", "count": 2}
    ]
    assert "lodash" not in json.dumps(summary)
    assert "minimist" not in json.dumps(summary)


def test_an_entry_that_is_not_an_object_is_left_out_and_its_neighbor_is_kept(scanner):
    """An entry that is not an object is left out and counted, and the entry beside
    it, whose ``nodes`` is not a list, is kept.

    npm writes one object for each package, so ``"not an entry"`` has no advisory to
    read. It is one result read and one left out, noted by the place in the map and
    not by the package's name. lodash keeps its one result by name, and its dropped
    part is noted beside the left-out entry, under a code of its own.

    Before, lodash was left out with it: two entries left out and no repair noted. It
    fails if an entry that is not an object is kept or not counted, or if the entry
    whose ``nodes`` is not a list is left out with it.
    """
    report = _converted(scanner, _report(lodash=_lodash(5), minimist="not an entry"))

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "package-lock.json", None, "", "")
    ]
    assert _of(report, "minimist") == []
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (1, 1)
    assert record.results_read == 2
    summary = record.summary()
    assert summary is not None
    assert summary["changes"] == [
        {"action": "dropped", "code": "nodes_unreadable", "count": 1},
        {"action": "left_out", "code": "result_unreadable:model_type", "count": 1},
    ]
    assert sorted(
        (element["action"], element["code"], element["pointer"])
        for element in summary["elements"]
    ) == [
        ("dropped", "nodes_unreadable", NODES_POINTER),
        ("left_out", "result_unreadable:model_type", "vulnerabilities/*"),
    ]
    assert "lodash" not in json.dumps(summary)
    assert "minimist" not in json.dumps(summary)
    assert "not an entry" not in json.dumps(summary)


def test_control_an_entry_that_is_not_an_object_is_still_left_out(scanner):
    """An entry that is not an object is still left out and counted, and the entry
    beside it, whose ``nodes`` is a list, converts as before.

    npm writes one object for each package, so ``"not an entry"`` has no advisory to
    read. It is one result read and one left out, noted by the place in the map and
    not by the package's name, and nothing else is noted. lodash keeps its result at
    its lockfile entry.

    It passes on the code before the container check and on the code after it. It
    fails if an entry that is not an object is kept or not counted, or if the entry
    beside it is left out or noted.
    """
    report = _converted(
        scanner,
        _report(lodash=_lodash(["node_modules/lodash"]), minimist="not an entry"),
    )

    assert [_placed(result) for result in _of(report, "lodash")] == [
        (
            RULE_LODASH,
            "package-lock.json",
            _line_of("node_modules/lodash"),
            "node_modules/lodash",
            "1.5.0",
        )
    ]
    assert _of(report, "minimist") == []
    record = scanner._ingest_record
    assert (record.left_out, record.repaired) == (1, 0)
    assert record.results_read == 2
    summary = record.summary()
    assert summary is not None
    assert summary["changes"] == [
        {"action": "left_out", "code": "result_unreadable:model_type", "count": 1}
    ]
    assert [
        (element["action"], element["code"], element["pointer"])
        for element in summary["elements"]
    ] == [("left_out", "result_unreadable:model_type", "vulnerabilities/*")]
    assert "lodash" not in json.dumps(summary)
    assert "minimist" not in json.dumps(summary)
    assert "not an entry" not in json.dumps(summary)


# --------------------------------------------------------------------------- #
# Through scan(), one lockfile
# --------------------------------------------------------------------------- #


@pytest.fixture
def one_lockfile(tmp_path, monkeypatch):
    """A converted tree with one npm project, ``app``, whose lockfile is empty."""
    # Not the machine's: ASH_OFFLINE set in the environment makes scan() record the
    # lockfile as MISSING, and a missing npm on PATH makes it a failed target.
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setattr(
        npm_audit_scanner, "find_executable", lambda name: str(tmp_path / name)
    )
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    app = context.work_dir / "app"
    app.mkdir()
    (app / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    (app / "package-lock.json").write_text("{}\n", encoding="utf-8")
    return context


def _scanned(context, document):
    """``scan()`` over *context*, the audit answering *document*. Returns the scanner
    and the report."""

    def answer(self, command, **kwargs):
        if "--version" in command:
            return {"stdout": "10.9.4\n", "stderr": "", "returncode": 0}
        response = {"stdout": json.dumps(document), "stderr": "", "returncode": 1}
        self._process_command_response(response)
        return response

    scanner = NpmAuditScanner(context=context, config=NpmAuditScannerConfig())
    scanner.dependencies_satisfied = True
    with patch.object(
        NpmAuditScanner, "_run_subprocess", autospec=True, side_effect=answer
    ):
        report = scanner.scan(target=context.work_dir, target_type="converted")
    assert scanner.errors == [], scanner.errors
    return scanner, report


@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_a_scan_reports_by_name_an_entry_whose_nodes_is_not_a_list(one_lockfile, nodes):
    """Through ``scan()``, a value that is not a list gives lodash one result by name,
    at the lockfile, and the drop is noted, for every value of :data:`NOT_A_LIST`.

    Before, ``_entry_nodes`` kept the characters or the key as copies, and
    ``install_path(lock_rel, str(node_path))`` in ``_node_identity`` placed each one
    under the lockfile's directory: the scan returned lodash's results at ``app/n``,
    ``app/o`` and the rest (12 results for the advisory), or at ``app/a`` for the
    object, with nothing noted. A number or ``true`` raised ``TypeError`` in the
    conversion, which reached ``scan()``'s outer handler and lost minimist's result
    with it, and ``false``, zero, an empty string and an empty object were read as no
    copies with nothing noted. It fails if the characters or the key are still placed
    as copies, if lodash is left out, or if the drop is not noted.
    """
    scanner, report = _scanned(
        one_lockfile,
        _report(lodash=_lodash(nodes), minimist=_minimist([MINIMIST_COPY])),
    )

    assert [_where(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "app/package-lock.json", "")
    ]
    assert [_where(result) for result in _of(report, "minimist")] == [
        (RULE_MINIMIST, "app/package-lock.json", "app/node_modules/minimist")
    ]
    assert (scanner._ingest_record.left_out, scanner._ingest_record.repaired) == (0, 1)


@pytest.mark.parametrize(
    ("nodes", "package_path"),
    [
        pytest.param(
            ["node_modules/lodash"], "app/node_modules/lodash", id="a_list_of_paths"
        ),
        pytest.param(None, "", id="null"),
        pytest.param(_ABSENT, "", id="absent"),
        pytest.param([], "", id="an_empty_list"),
    ],
)
def test_control_a_scan_reads_the_nodes_npm_writes_as_before(
    one_lockfile, nodes, package_path
):
    """Through ``scan()``, a list of paths, ``null``, an absent key and ``[]`` read as
    before: the result at its path, or by name, and nothing noted. It fails if the
    container check changes any of them."""
    scanner, report = _scanned(
        one_lockfile,
        _report(lodash=_lodash(nodes), minimist=_minimist([MINIMIST_COPY])),
    )

    assert [_where(result) for result in _of(report, "lodash")] == [
        (RULE_LODASH, "app/package-lock.json", package_path)
    ]
    assert scanner._ingest_record.is_empty


# --------------------------------------------------------------------------- #
# Through scan(), two lockfiles with minimist in both
# --------------------------------------------------------------------------- #


@pytest.fixture
def two_lockfiles(tmp_path, monkeypatch):
    """A source tree with two npm projects, ``app`` and ``lib``, whose lockfiles are
    empty, and npm installed."""
    isolate_from_aws(monkeypatch, tmp_path)
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setattr(
        npm_audit_scanner, "find_executable", lambda name: f"/usr/local/bin/{name}"
    )
    monkeypatch.setattr(
        NpmAuditScanner, "validate_plugin_dependencies", lambda self: True
    )
    context = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    for project in ("app", "lib"):
        root = context.source_dir / project
        root.mkdir()
        (root / "package.json").write_text(
            json.dumps({"name": project}), encoding="utf-8"
        )
        (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    return context


def _audit_two(context, monkeypatch, nodes, malformed_first):
    """A scanner whose audits report minimist in each lockfile: the first one audited,
    or the second, with *nodes*, the other with one path of its own. Returns the
    scanner and the project names in the order they were audited."""
    audited: list[str] = []

    def fake_run(self, command, **kwargs):
        if "--version" in command:
            return {"stdout": "10.9.4\n", "returncode": 0}
        manifest = Path(kwargs["cwd"]) / "package.json"
        project = json.loads(manifest.read_text(encoding="utf-8"))["name"]
        audited.append(project)
        malformed = (len(audited) == 1) == malformed_first
        listed = nodes if malformed else [_copy_of(project)]
        document = _report(minimist=_minimist(listed))
        response = {"stdout": json.dumps(document), "stderr": "", "returncode": 1}
        self._process_command_response(response)
        return response

    monkeypatch.setattr(NpmAuditScanner, "_run_subprocess", fake_run)
    scanner = NpmAuditScanner(context=context, config=NpmAuditScannerConfig())
    scanner.dependencies_satisfied = True
    return scanner, audited


@pytest.mark.parametrize("malformed_first", IN_EITHER_LOCKFILE)
@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_two_lockfiles_report_by_name_where_nodes_is_not_a_list(
    two_lockfiles, monkeypatch, nodes, malformed_first
):
    """Two lockfiles, minimist in both, its ``nodes`` a value that is not a list in
    one, for every value of :data:`NOT_A_LIST`: that lockfile gives minimist's result
    by name, the other its result at its path.

    Before, the malformed lockfile's results were placed at the characters or at the
    key (``app/n`` or ``lib/a``, say), beside the other lockfile's result. The
    lockfiles' reports were converted after the audits, in one call outside the
    per-lockfile guard, so the ``TypeError`` that a number or ``true`` raised in
    either lockfile's conversion ended the scan in ``ScannerError`` and both
    lockfiles' findings were lost. It fails if the characters or the key are still
    placed as copies in either lockfile, or if the package is left out of the
    malformed one.
    """
    scanner, audited = _audit_two(two_lockfiles, monkeypatch, nodes, malformed_first)

    report = scanner.scan(target=two_lockfiles.source_dir, target_type="source")

    assert sorted(audited) == ["app", "lib"]
    malformed = audited[0 if malformed_first else 1]
    well_formed = audited[1 if malformed_first else 0]
    assert sorted(_where(result) for result in _of(report, "minimist")) == sorted(
        [
            (RULE_MINIMIST, f"{malformed}/package-lock.json", ""),
            (
                RULE_MINIMIST,
                f"{well_formed}/package-lock.json",
                f"{well_formed}/{_copy_of(well_formed)}",
            ),
        ]
    )


@pytest.mark.parametrize("malformed_first", IN_EITHER_LOCKFILE)
@pytest.mark.parametrize("nodes", NOT_A_LIST)
def test_control_results_json_keeps_the_list_the_merge_kept(
    two_lockfiles, monkeypatch, nodes, malformed_first
):
    """results.json, the merged report written beside the SARIF, holds minimist once,
    with the well-formed lockfile's list, wherever the other value came from and
    whichever value of :data:`NOT_A_LIST` it is.

    The merge passes over a value that is not a list: from the second lockfile it is
    skipped and the first lockfile's list stays, and in the first it is replaced by
    the second lockfile's list. The file is written before the conversion, so this
    held before the change as well, when the conversion of a number or ``true``
    raised after it. The scan raises for none of these values now, so it is called
    plainly, and its own outcome is pinned by the test above. It fails if the merge
    starts to read such a value as a list, or to keep it over a list, or if the scan
    raises.
    """
    scanner, audited = _audit_two(two_lockfiles, monkeypatch, nodes, malformed_first)

    scanner.scan(target=two_lockfiles.source_dir, target_type="source")

    well_formed = audited[1 if malformed_first else 0]
    written = json.loads(
        (scanner.results_dir / "source" / "results.json").read_text(encoding="utf-8")
    )
    assert list(written["vulnerabilities"]) == ["minimist"]
    assert written["vulnerabilities"]["minimist"]["nodes"] == [_copy_of(well_formed)]
