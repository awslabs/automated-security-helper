# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One reader decides what a list part of an audit advisory is, whatever it holds.

npm, yarn and pnpm write some parts of an advisory as lists: the CWE ids, the
installed copies and the paths to a copy of the v1 advisory (yarn 1, yarn 2 and 3,
pnpm), ``Tree Versions`` and ``Dependents`` of a yarn 4 line, and ``nodes`` of an
npm 7 entry. ``_listed_part`` reads every one of them, and ``_entry_node_items``
reads ``nodes`` through it, so a part means the same thing wherever it sits.

What it returns for a value:

- a list is its own items, as a new list;
- ``null`` and a part that is not there are no items, and nothing is noted;
- anything else (a number, ``true``, ``false``, zero, a string, an empty string, an
  object, an empty object) is no items, and the part's code is added to the
  record's repairs, so the advisory is kept and the drop is counted once.

The CWE ids differ in one way: a string there is one id, and an empty string is no
ids.

Before, a number or ``true`` made the whole advisory unreadable and it was left out
of the report. ``false``, zero, an empty string and an empty object were read as no
items with no note, so the part was lost without a count.
"""

from __future__ import annotations

from typing import Any

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.npm_audit_scanner import (
    NpmAuditScanner,
    _entry_node_items,
    _listed_part,
)

pytestmark = pytest.mark.unit

#: A part the tool did not write at all.
MISSING = object()

#: Each value that is not a list, by the kind of value it is.
NOT_LISTS = [
    pytest.param(5, id="a_number"),
    pytest.param(1.5, id="a_fraction"),
    pytest.param(0, id="zero"),
    pytest.param(True, id="true"),
    pytest.param(False, id="false"),
    pytest.param("x", id="a_string"),
    pytest.param("", id="an_empty_string"),
    pytest.param({"a": 1}, id="an_object"),
    pytest.param({}, id="an_empty_object"),
]

#: The same without the two strings: the CWE ids read a string as one id or none.
NOT_LISTS_NOR_STRINGS = [p for p in NOT_LISTS if not isinstance(p.values[0], str)]

#: Values that are lists.
LISTS = [
    pytest.param([], id="an_empty_list"),
    pytest.param(["a", 1], id="two_items"),
    pytest.param(("a",), id="a_tuple"),
]

NULL = pytest.param(None, id="null")

#: Where there is nothing to read: null, a list with no items, or no part at all.
NO_ITEMS = [
    NULL,
    pytest.param([], id="empty"),
    pytest.param(MISSING, id="missing"),
]


# --------------------------------------------------------------------------- #
# The reader
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("value", LISTS)
def test_a_list_is_its_own_items(value):
    repairs: list[str] = []

    items = _listed_part(value, "code", repairs)

    assert isinstance(items, list)
    assert items == list(value)
    assert repairs == []
    # A new list, so a reader that changes its items cannot change the report's.
    assert items is not value


def test_null_is_no_items_with_nothing_noted():
    repairs: list[str] = []

    assert _listed_part(None, "code", repairs) == []
    assert repairs == []


@pytest.mark.parametrize("value", NOT_LISTS)
def test_any_other_value_is_no_items_and_noted_once(value):
    repairs: list[str] = []

    assert _listed_part(value, "code", repairs) == []
    assert repairs == ["code"]


def test_each_drop_is_added_to_the_same_list():
    repairs: list[str] = []

    _listed_part(5, "first", repairs)
    _listed_part({"a": 1}, "second", repairs)

    assert repairs == ["first", "second"]


@pytest.mark.parametrize("value", [*LISTS, NULL, *NOT_LISTS])
def test_an_entry_reads_its_nodes_the_same_way(value):
    """A list is its own items, and null and every other value are no items. The
    note of a ``nodes`` that is not a list is made where the report is filtered."""
    expected = list(value) if isinstance(value, (list, tuple)) else []

    assert _entry_node_items({"nodes": value}) == expected


def test_an_entry_with_no_nodes_has_no_items():
    assert _entry_node_items({}) == []


# --------------------------------------------------------------------------- #
# The v1 advisory record (yarn 1, yarn 2 and 3, pnpm)
# --------------------------------------------------------------------------- #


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


def _v1_record(part: str, value: Any) -> dict:
    """The record of an advisory whose *part* is *value*; ``MISSING`` leaves it out.

    *part* is ``cwe``, ``findings``, or ``paths``, the paths of the one finding.
    A record is always built, and nothing marks it unreadable.
    """
    advisory = _v1_advisory(1)
    if part == "paths":
        finding: dict[str, Any] = {"version": "1.0.0"}
        if value is not MISSING:
            finding["paths"] = value
        advisory["findings"] = [finding]
    elif value is MISSING:
        del advisory[part]
    else:
        advisory[part] = value
    record = NpmAuditScanner._v1_advisory_record(advisory)
    assert record is not None
    assert "unreadable" not in record
    return record


@pytest.mark.parametrize("value", NO_ITEMS)
@pytest.mark.parametrize(
    ("part", "field", "nothing"),
    [
        pytest.param("cwe", "cwe", [], id="cwe"),
        pytest.param("findings", "versions", {}, id="findings"),
        pytest.param("paths", "versions", {"1.0.0": []}, id="paths"),
    ],
)
def test_a_v1_part_that_is_null_empty_or_missing_is_no_items_with_nothing_noted(
    part, field, nothing, value
):
    record = _v1_record(part, value)

    assert record[field] == nothing
    assert "repairs" not in record


def test_a_cwe_that_is_one_string_is_one_id():
    record = _v1_record("cwe", "CWE-79")

    assert record["cwe"] == ["CWE-79"]
    assert "repairs" not in record


def test_an_empty_cwe_string_is_no_ids_with_nothing_noted():
    record = _v1_record("cwe", "")

    assert record["cwe"] == []
    assert "repairs" not in record


@pytest.mark.parametrize("value", NOT_LISTS_NOR_STRINGS)
def test_a_cwe_that_is_not_a_list_is_dropped_and_noted_once(value):
    record = _v1_record("cwe", value)

    assert record["cwe"] == []
    assert record["repairs"] == ["cwe_unreadable"]


@pytest.mark.parametrize("value", NOT_LISTS)
def test_findings_that_are_not_a_list_are_dropped_and_noted_once(value):
    record = _v1_record("findings", value)

    assert record["versions"] == {}
    assert record["repairs"] == ["installed_versions_unreadable"]


@pytest.mark.parametrize("value", NOT_LISTS)
def test_paths_that_are_not_a_list_are_dropped_and_noted_once(value):
    record = _v1_record("paths", value)

    # The finding is kept with no path: its copy is still an installed version.
    assert record["versions"] == {"1.0.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"]


def test_two_findings_with_paths_that_are_not_lists_give_two_repairs():
    findings = [
        {"version": "1.0.0", "paths": 5},
        {"version": "2.0.0", "paths": True},
    ]

    record = NpmAuditScanner._v1_advisory_record(_v1_advisory(1, findings=findings))

    assert record is not None
    assert record["versions"] == {"1.0.0": [], "2.0.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"] * 2


def test_repairs_are_added_in_the_order_the_parts_are_read():
    findings = [{"version": "1.0.0", "paths": 5}, {"version": "2.0.0", "paths": {}}]

    record = NpmAuditScanner._v1_advisory_record(
        _v1_advisory(1, cwe=79, findings=findings)
    )

    assert record is not None
    assert record["repairs"] == [
        "cwe_unreadable",
        "dependency_paths_unreadable",
        "dependency_paths_unreadable",
    ]


# --------------------------------------------------------------------------- #
# The yarn 4 record
# --------------------------------------------------------------------------- #


def _berry_record(children: dict[str, Any]) -> dict:
    """The record of a yarn 4 line whose children are the defaults with *children*
    set over them; ``MISSING`` removes one. The default line has one installed
    version and one dependent."""
    line = {
        "value": "minimist",
        "children": {
            "ID": 1,
            "Issue": "Advisory 1",
            "URL": "https://github.com/advisories/GHSA-1",
            "Severity": "high",
            "Vulnerable Versions": "<2.0.0",
            "Tree Versions": ["1.0.0"],
            "Dependents": ["app@workspace:."],
        },
    }
    for key, value in children.items():
        if value is MISSING:
            del line["children"][key]
        else:
            line["children"][key] = value
    record = NpmAuditScanner._berry_advisory_record(line)
    assert record is not None
    assert "unreadable" not in record
    return record


@pytest.mark.parametrize("value", NO_ITEMS)
@pytest.mark.parametrize(
    ("part", "versions"),
    [
        pytest.param("Tree Versions", {}, id="tree_versions"),
        pytest.param("Dependents", {"1.0.0": []}, id="dependents"),
    ],
)
def test_a_yarn_4_part_that_is_null_empty_or_missing_is_no_items_with_nothing_noted(
    part, versions, value
):
    record = _berry_record({part: value})

    assert record["versions"] == versions
    assert "repairs" not in record


@pytest.mark.parametrize("value", NOT_LISTS)
def test_yarn_4_tree_versions_that_are_not_a_list_are_dropped_and_noted_once(value):
    record = _berry_record({"Tree Versions": value})

    assert record["versions"] == {}
    assert record["repairs"] == ["installed_versions_unreadable"]


@pytest.mark.parametrize("value", NOT_LISTS)
def test_yarn_4_dependents_that_are_not_a_list_are_dropped_and_noted_once(value):
    record = _berry_record({"Dependents": value})

    assert record["versions"] == {"1.0.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"]


def test_yarn_4_dependents_that_are_not_a_list_are_noted_once_for_every_version():
    record = _berry_record({"Tree Versions": ["1.0.0", "2.0.0"], "Dependents": 5})

    assert record["versions"] == {"1.0.0": [], "2.0.0": []}
    assert record["repairs"] == ["dependency_paths_unreadable"]


@pytest.mark.parametrize("tree_versions", NO_ITEMS)
def test_yarn_4_dependents_are_not_read_when_no_version_uses_them(tree_versions):
    record = _berry_record({"Tree Versions": tree_versions, "Dependents": 5})

    assert record["versions"] == {}
    assert "repairs" not in record
