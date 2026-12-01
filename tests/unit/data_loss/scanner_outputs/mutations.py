# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One out-of-spec element at a time, and what each owes the report it sits in.

Every case here takes a report a scanner wrote, changes ONE part of it so that it
falls outside what SARIF (or CycloneDX) allows, and says what the scanner's own
reading entry point owes in return. Two things are asserted for every case:

1. Every other finding survives: the findings read are the report's own, less the
   one that holds the bad element only when the case's outcome leaves it out.
2. The bad element is reported and never dropped silently: the scanner's record
   names its place and the kind of change, and a refusal says what it refused.

A case has one of four outcomes.

``repaired``
    The finding stays and only the part goes (or is written as the text it should
    have been). The record names the part.
``kept``
    The model reads the value as it stands, so nothing changes and nothing is
    noted.
``left_out``
    The result cannot be read without guessing a level, a kind, a suppression, a
    message or a location. The reader leaves such a result out, counts it and
    names it, and every other result is read. ``catalog.LEAVES_A_RESULT_OUT``
    names these cases in one place.
``refused``
    A part ASH reads or resolves through is out of spec, so the report is refused
    whole on purpose, and the refusal names the format.

A bad value of a text field carries :data:`BAD` where it can, and no record,
notification or error may repeat it: what a report says about a repair is counted
and placed, never quoted.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from hypothesis import HealthCheck, settings

#: The seed of every ``@seed`` in these suites. With ``derandomize=True`` the
#: examples a run draws are the same on every machine.
SUITE_SEED = 20261126

SUITE_SETTINGS = settings(
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=40,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

#: The property under which every finding carries the identity the suites read it
#: by, beside the same identity in ``correlationGuid``.
MARK = "ash-suite-id"

#: A text no record, notification or error may repeat.
BAD = "ASH-SUITE-BAD-VALUE"

#: What a record keeps as a rule id: a plain identifier. Written out here so the
#: suites do not read the rule from the code they check.
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

DROPPED = "dropped"
REWRITTEN = "rewritten"

#: The most results a start fixture keeps and the fewest it is padded to, so a case
#: always has a result in the middle with others on both sides.
MAX_RESULTS = 8
MIN_RESULTS = 4

#: The size of the message the oversized case plants.
BIG_MESSAGE = 5 * 1024 * 1024


@dataclass(frozen=True)
class Expect:
    """What a case owes: see the module docstring for the four outcomes."""

    kind: str
    action: str = ""
    code: str = ""


def repaired(action: str, code: str) -> Expect:
    return Expect("repaired", action, code)


KEPT = Expect("kept")
LEFT_OUT = Expect("left_out", "left_out", "result_unreadable")
#: The code a CycloneDX component the ingest cannot read is left out under: the SARIF
#: reader writes ``result_unreadable:<kind>``, the CycloneDX reader its own prefix.
LEFT_OUT_COMPONENT = Expect("left_out", "left_out", "component_unreadable")
REFUSED = Expect("refused")

Build = Callable[[dict[str, Any], int], str]


@dataclass(frozen=True)
class Case:
    """One mutation: what it does to a document and what that owes."""

    id: str
    klass: str
    #: Changes the document in place (planting any valid part it needs first) and
    #: returns the place of the one bad element as a record writes it, without
    #: any scope prefix.
    build: Build
    expect: Expect
    #: What the same case owes where the reader replaces undecodable bytes before
    #: it parses (a tool's output read from its stdout), when that differs.
    expect_replaced: Optional[Expect] = None
    #: What the same case owes where the reader resolves the report's base id table
    #: itself, before the ingest step, and drops it whole (ferret-scan's reader), so
    #: a part of that table is never read and nothing is noted about it.
    expect_resolved: Optional[Expect] = None
    #: The text the bad value carries, which no output may repeat.
    bad: str = ""
    #: Where the finding's identity is read from. A case that breaks the
    #: ``correlationGuid`` of a result reads the other copy.
    identity: str = "correlationGuid"
    #: How the document becomes the bytes the tool wrote, for the cases that
    #: break the bytes and not the document.
    encode: Optional[Callable[[dict[str, Any]], bytes]] = None
    #: A check of the report read, for a value that must come through unchanged.
    after: Optional[Callable[[dict[str, Any], int], None]] = None

    def expect_for(self, reading: str) -> Expect:
        if reading == "replaced" and self.expect_replaced is not None:
            return self.expect_replaced
        if reading == "resolved" and self.expect_resolved is not None:
            return self.expect_resolved
        return self.expect

    def to_bytes(self, document: dict[str, Any]) -> bytes:
        if self.encode is not None:
            return self.encode(document)
        return json.dumps(document).encode("utf-8")


@dataclass
class Outcome:
    """What reading one document through a scanner's own entry point gave."""

    #: The report as plain JSON, or ``None`` when the read raised.
    report: Optional[dict[str, Any]]
    refused: bool = False
    error: str = ""
    #: The scanner's record of what the read repaired.
    record: Optional[dict[str, Any]] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def identities(self, key: str = "correlationGuid") -> list[str]:
        found: list[str] = []
        for run in (self.report or {}).get("runs") or []:
            for result in run.get("results") or []:
                if key == "correlationGuid":
                    value = result.get("correlationGuid")
                else:
                    value = (result.get("properties") or {}).get(MARK)
                if isinstance(value, str):
                    found.append(value)
        return found

    def warnings(self) -> list[str]:
        texts: list[str] = []
        for run in (self.report or {}).get("runs") or []:
            for invocation in run.get("invocations") or []:
                for note in invocation.get("toolExecutionNotifications") or []:
                    if note.get("level") == "warning":
                        texts.append((note.get("message") or {}).get("text", ""))
        return texts

    def describe(self) -> str:
        return (
            f"refused={self.refused} error={self.error!r} "
            f"findings={len(self.identities())} record={self.record}"
        )


# --------------------------------------------------------------------------- #
# Places in a SARIF document
# --------------------------------------------------------------------------- #

_FIRST = ("locations", 0, "physicalLocation")


def _run(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["runs"][0]


def _driver(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["runs"][0]["tool"]["driver"]


def _result(doc: dict[str, Any], k: int) -> dict[str, Any]:
    return doc["runs"][0]["results"][k]


def _under(*tail: str | int) -> str:
    """The place of a part of run 0, as a record writes it."""
    return "/".join(["runs", "0", *map(str, tail)])


def _at(k: int, *tail: str | int) -> str:
    """The place of a part of result *k*, as a record writes it."""
    return _under("results", k, *tail)


# --------------------------------------------------------------------------- #
# Valid parts a case plants before it breaks one
# --------------------------------------------------------------------------- #


def _physical(doc: dict[str, Any], k: int) -> dict[str, Any]:
    locations = _result(doc, k).setdefault("locations", [])
    if not locations:
        locations.append({})
    physical = locations[0].setdefault("physicalLocation", {})
    physical.setdefault("artifactLocation", {"uri": "suite/file.txt"})
    return physical


def _region(doc: dict[str, Any], k: int) -> dict[str, Any]:
    region = _physical(doc, k).setdefault("region", {})
    region.setdefault("startLine", 1)
    region.setdefault("startColumn", 1)
    return region


def _plant_rule(doc: dict[str, Any]) -> int:
    """A rule no result refers to, at the end of the driver's rules."""
    rules = _driver(doc).setdefault("rules", [])
    rules.append({"id": "SUITE-RULE", "shortDescription": {"text": "suite rule"}})
    return len(rules) - 1


def _plant_artifact(doc: dict[str, Any]) -> int:
    artifacts = _run(doc).setdefault("artifacts", [])
    artifacts.append({"location": {"uri": "suite/artifact.txt"}})
    return len(artifacts) - 1


def _plant_invocation(doc: dict[str, Any]) -> int:
    invocations = _run(doc).setdefault("invocations", [])
    invocations.append({"executionSuccessful": True})
    return len(invocations) - 1


def _plant_related(doc: dict[str, Any], k: int) -> int:
    related = _result(doc, k).setdefault("relatedLocations", [])
    related.append(
        {
            "id": 100 + len(related),
            "physicalLocation": {
                "artifactLocation": {"uri": "suite/related.txt"},
                "region": {"startLine": 3},
            },
        }
    )
    return len(related) - 1


def _plant_fix(doc: dict[str, Any], k: int) -> int:
    fixes = _result(doc, k).setdefault("fixes", [])
    fixes.append(
        {
            "artifactChanges": [
                {
                    "artifactLocation": {"uri": "suite/fix.txt"},
                    "replacements": [{"deletedRegion": {"startLine": 2}}],
                }
            ]
        }
    )
    return len(fixes) - 1


def _plant_flow(doc: dict[str, Any], k: int) -> int:
    flows = _result(doc, k).setdefault("codeFlows", [])
    flows.append(
        {
            "threadFlows": [
                {
                    "locations": [
                        {
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "suite/flow.txt"},
                                    "region": {"startLine": 4},
                                }
                            }
                        }
                    ]
                }
            ]
        }
    )
    return len(flows) - 1


def _plant_provenance(doc: dict[str, Any]) -> int:
    entries = _run(doc).setdefault("versionControlProvenance", [])
    entries.append({"repositoryUri": "https://example.com/team/repo.git"})
    return len(entries) - 1


# --------------------------------------------------------------------------- #
# Builders for the cases
# --------------------------------------------------------------------------- #


def _region_field(name: str, value: Any, *, whole: bool = False) -> Build:
    """Break one field of the first location's region. A bad ``startLine`` costs
    the region (``whole``); any other field costs only itself."""

    def build(doc: dict[str, Any], k: int) -> str:
        _region(doc, k)[name] = copy.deepcopy(value)
        return _at(k, *_FIRST, "region", *(() if whole else (name,)))

    return build


def _region_replaced(value: Any) -> Build:
    """The whole region replaced by *value*."""

    def build(doc: dict[str, Any], k: int) -> str:
        _physical(doc, k)["region"] = copy.deepcopy(value)
        return _at(k, *_FIRST, "region")

    return build


def _result_field(name: str, value: Any) -> Build:
    """Break a field of the result that the record can drop or rewrite by itself."""

    def build(doc: dict[str, Any], k: int) -> str:
        _result(doc, k)[name] = copy.deepcopy(value)
        return _at(k, name)

    return build


def _result_unreadable(name: str, value: Any) -> Build:
    """Break a field the result cannot be read without, so the result is the bad
    element."""

    def build(doc: dict[str, Any], k: int) -> str:
        _result(doc, k)[name] = copy.deepcopy(value)
        return _at(k)

    return build


def _result_without(name: str) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        del _result(doc, k)[name]
        return _at(k)

    return build


def _rule_field(name: str, value: Any) -> Build:
    """Break one field of a planted rule."""

    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_rule(doc)
        _driver(doc)["rules"][index][name] = copy.deepcopy(value)
        return _under("tool", "driver", "rules", index, name)

    return build


def _driver_field(name: str, value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _driver(doc)[name] = copy.deepcopy(value)
        return _under("tool", "driver", name)

    return build


def _run_field(name: str, value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _run(doc)[name] = copy.deepcopy(value)
        return _under(name)

    return build


def _artifact_field(name: str, value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_artifact(doc)
        _run(doc)["artifacts"][index][name] = copy.deepcopy(value)
        return _under("artifacts", index, name)

    return build


def _invocation_field(name: str, value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_invocation(doc)
        _run(doc)["invocations"][index][name] = copy.deepcopy(value)
        return _under("invocations", index, name)

    return build


def _artifact_uri(value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _physical(doc, k)["artifactLocation"]["uri"] = value
        return _at(k, *_FIRST, "artifactLocation", "uri")

    return build


def _flow_entry(change: Callable[[dict[str, Any]], None]) -> Build:
    """A code flow with one bad part, which costs that flow."""

    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_flow(doc, k)
        change(_result(doc, k)["codeFlows"][index])
        return _at(k, "codeFlows", index)

    return build


def _fix_entry(change: Callable[[dict[str, Any]], None]) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_fix(doc, k)
        change(_result(doc, k)["fixes"][index])
        return _at(k, "fixes", index)

    return build


def _flow_importance(flow: dict[str, Any]) -> None:
    flow["threadFlows"][0]["locations"][0]["importance"] = "high"


def _flow_nesting(flow: dict[str, Any]) -> None:
    flow["threadFlows"][0]["locations"][0]["nestingLevel"] = -1


def _flow_without_locations(flow: dict[str, Any]) -> None:
    flow["threadFlows"] = []


def _fix_without_changes(fix: dict[str, Any]) -> None:
    fix["artifactChanges"] = []


def _fix_without_replacements(fix: dict[str, Any]) -> None:
    fix["artifactChanges"][0]["replacements"] = []


def _flow_region_line_zero(doc: dict[str, Any], k: int) -> str:
    index = _plant_flow(doc, k)
    flow = _result(doc, k)["codeFlows"][index]
    location = flow["threadFlows"][0]["locations"][0]["location"]
    location["physicalLocation"]["region"]["startLine"] = 0
    return _at(
        k,
        "codeFlows",
        index,
        "threadFlows",
        0,
        "locations",
        0,
        "location",
        "physicalLocation",
        "region",
    )


def _related_region_line_zero(doc: dict[str, Any], k: int) -> str:
    index = _plant_related(doc, k)
    related = _result(doc, k)["relatedLocations"][index]
    related["physicalLocation"]["region"]["startLine"] = 0
    return _at(k, "relatedLocations", index, "physicalLocation", "region")


def _fix_region_line_zero(doc: dict[str, Any], k: int) -> str:
    index = _plant_fix(doc, k)
    fix = _result(doc, k)["fixes"][index]
    fix["artifactChanges"][0]["replacements"][0]["deletedRegion"]["startLine"] = 0
    return _at(k, "fixes", index)


def _related_entry_bad(doc: dict[str, Any], k: int) -> str:
    related = _result(doc, k).setdefault("relatedLocations", [])
    related.append(5)
    return _at(k, "relatedLocations", len(related) - 1)


def _stack_entry_empty(doc: dict[str, Any], k: int) -> str:
    stacks = _result(doc, k).setdefault("stacks", [])
    stacks.append({})
    return _at(k, "stacks", len(stacks) - 1)


def _relationships_entry_empty(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["relationships"] = [{}]
    return _under("tool", "driver", "rules", index, "relationships", 0)


def _rule_tags(value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        index = _plant_rule(doc)
        _driver(doc)["rules"][index]["properties"] = {"tags": copy.deepcopy(value)}
        return _under("tool", "driver", "rules", index, "properties", "tags")

    return build


def _rule_security_severity(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["properties"] = {"security-severity": 7.5}
    return _under("tool", "driver", "rules", index, "properties")


def _rule_help_text_null(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["help"] = {"text": None}
    return _under("tool", "driver", "rules", index, "help")


def _rule_id_gone(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    del _driver(doc)["rules"][index]["id"]
    return _under("tool", "driver", "rules", index)


def _rule_id_null(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["id"] = None
    return _under("tool", "driver", "rules", index)


def _rule_default_level(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["defaultConfiguration"] = {"level": "info"}
    return _under("tool", "driver", "rules", index, "defaultConfiguration")


def _driver_name_gone(doc: dict[str, Any], k: int) -> str:
    del _driver(doc)["name"]
    return _under("tool", "driver", "name")


def _driver_name_null(doc: dict[str, Any], k: int) -> str:
    _driver(doc)["name"] = None
    return _under("tool", "driver", "name")


def _run_tool_gone(doc: dict[str, Any], k: int) -> str:
    del _run(doc)["tool"]
    return _under("tool")


def _invocation_success_gone(doc: dict[str, Any], k: int) -> str:
    index = _plant_invocation(doc)
    del _run(doc)["invocations"][index]["executionSuccessful"]
    return _under("invocations", index)


def _notification_without_message(doc: dict[str, Any], k: int) -> str:
    index = _plant_invocation(doc)
    _run(doc)["invocations"][index]["toolExecutionNotifications"] = [{"level": "note"}]
    return _under("invocations", index, "toolExecutionNotifications", 0)


def _notification_level_info(doc: dict[str, Any], k: int) -> str:
    index = _plant_invocation(doc)
    _run(doc)["invocations"][index]["toolExecutionNotifications"] = [
        {"level": "info", "message": {"text": "suite note"}}
    ]
    return _under("invocations", index, "toolExecutionNotifications", 0)


def _log_version(value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        doc["version"] = value
        return "version"

    return build


def _log_version_gone(doc: dict[str, Any], k: int) -> str:
    del doc["version"]
    return "version"


def _log_schema_not_a_url(doc: dict[str, Any], k: int) -> str:
    doc["$schema"] = "not a url"
    return "$schema"


def _hash_value_number(doc: dict[str, Any], k: int) -> str:
    index = _plant_artifact(doc)
    _run(doc)["artifacts"][index]["hashes"] = {"sha-256": 5}
    return _under("artifacts", index, "hashes", "*")


def _environment_value_number(doc: dict[str, Any], k: int) -> str:
    index = _plant_invocation(doc)
    _run(doc)["invocations"][index]["environmentVariables"] = {"SUITE": 1}
    return _under("invocations", index, "environmentVariables", "*")


def _provenance_bad_uri(doc: dict[str, Any], k: int) -> str:
    index = _plant_provenance(doc)
    _run(doc)["versionControlProvenance"][index]["repositoryUri"] = "git@host:a/b.git"
    return _under("versionControlProvenance", index)


def _provenance_bad_date(doc: dict[str, Any], k: int) -> str:
    index = _plant_provenance(doc)
    _run(doc)["versionControlProvenance"][index]["asOfTimeUtc"] = "yesterday"
    return _under("versionControlProvenance", index)


def _work_item_not_a_url(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["workItemUris"] = ["TICKET-1"]
    return _at(k, "workItemUris", 0)


def _properties_tag_entry(value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _result(doc, k).setdefault("properties", {})["tags"] = [value]
        return _at(k, "properties", "tags", 0)

    return build


def _properties_tags(value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _result(doc, k).setdefault("properties", {})["tags"] = copy.deepcopy(value)
        return _at(k, "properties", "tags")

    return build


def _fingerprint(bag: str, value: Any) -> Build:
    def build(doc: dict[str, Any], k: int) -> str:
        _result(doc, k)[bag] = {"suite/v1": copy.deepcopy(value)}
        return _at(k, bag, "*")

    return build


def _message_arguments(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["message"]["arguments"] = [1]
    return _at(k, "message", "arguments", 0)


def _message_markdown_only(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["message"] = {"markdown": "suite"}
    return _at(k)


def _message_text_number(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["message"]["text"] = 5
    return _at(k, "message", "text")


def _plant_text(doc: dict[str, Any], k: int, text: str) -> None:
    message = _result(doc, k).get("message")
    if not isinstance(message, dict):
        message = _result(doc, k)["message"] = {}
    message["text"] = text


def _big_message(doc: dict[str, Any], k: int) -> str:
    _plant_text(doc, k, "x" * BIG_MESSAGE)
    return _at(k, "message", "text")


def _big_message_kept(report: dict[str, Any], k: int) -> None:
    text = report["runs"][0]["results"][k]["message"]["text"]
    assert len(text) == BIG_MESSAGE, f"the message came back {len(text)} long"


def _suppression_without_kind(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["suppressions"] = [{}]
    return _at(k)


def _suppression_kind_inline(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["suppressions"] = [{"kind": "inline"}]
    return _at(k)


def _suppression_status_approved(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["suppressions"] = [{"kind": "inSource", "status": "approved"}]
    return _at(k)


def _physical_without_artifact(doc: dict[str, Any], k: int) -> str:
    del _physical(doc, k)["artifactLocation"]
    return _at(k)


def _location_id_negative(doc: dict[str, Any], k: int) -> str:
    _physical(doc, k)
    _result(doc, k)["locations"][0]["id"] = -2
    return _at(k)


def _artifact_index_negative(doc: dict[str, Any], k: int) -> str:
    _physical(doc, k)["artifactLocation"]["index"] = -2
    return _at(k)


def _result_not_an_object(doc: dict[str, Any], k: int) -> str:
    _run(doc)["results"][k] = "suite"
    return _at(k)


def _location_not_an_object(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["locations"] = [5]
    return _at(k)


def _physical_not_an_object(doc: dict[str, Any], k: int) -> str:
    _physical(doc, k)
    _result(doc, k)["locations"][0]["physicalLocation"] = 5
    return _at(k)


def _run_not_an_object(doc: dict[str, Any], k: int) -> str:
    doc["runs"] = ["suite"]
    return _under()


def _tool_not_an_object(doc: dict[str, Any], k: int) -> str:
    _run(doc)["tool"] = []
    return _under("tool")


def _driver_not_an_object(doc: dict[str, Any], k: int) -> str:
    _run(doc)["tool"]["driver"] = 5
    return _under("tool", "driver")


def _rules_not_a_list(doc: dict[str, Any], k: int) -> str:
    _driver(doc)["rules"] = {}
    return _under("tool", "driver", "rules")


def _rule_not_an_object(doc: dict[str, Any], k: int) -> str:
    rules = _driver(doc).setdefault("rules", [])
    rules.append("suite")
    return _under("tool", "driver", "rules", len(rules) - 1)


def _invocation_not_an_object(doc: dict[str, Any], k: int) -> str:
    invocations = _run(doc).setdefault("invocations", [])
    invocations.append(5)
    return _under("invocations", len(invocations) - 1)


def _artifact_not_an_object(doc: dict[str, Any], k: int) -> str:
    artifacts = _run(doc).setdefault("artifacts", [])
    artifacts.append(5)
    return _under("artifacts", len(artifacts) - 1)


def _results_not_a_list(doc: dict[str, Any], k: int) -> str:
    _run(doc)["results"] = {}
    return _under("results")


def _runs_not_a_list(doc: dict[str, Any], k: int) -> str:
    doc["runs"] = {}
    return "runs"


def _flows_not_a_list(doc: dict[str, Any], k: int) -> str:
    _result(doc, k)["codeFlows"] = {}
    return _at(k, "codeFlows")


def _flow_not_an_object(doc: dict[str, Any], k: int) -> str:
    flows = _result(doc, k).setdefault("codeFlows", [])
    flows.append("suite")
    return _at(k, "codeFlows", len(flows) - 1)


def _fix_not_an_object(doc: dict[str, Any], k: int) -> str:
    fixes = _result(doc, k).setdefault("fixes", [])
    fixes.append("suite")
    return _at(k, "fixes", len(fixes) - 1)


def _unknown_key(
    where: Callable[[dict[str, Any], int], tuple[dict[str, Any], str]],
) -> Build:
    """An unknown key on the object *where* finds, which a record writes ``*``."""

    def build(doc: dict[str, Any], k: int) -> str:
        target, place = where(doc, k)
        target["suite_unknown_key"] = 1
        return f"{place}/*" if place else "*"

    return build


def _unknown_on_result(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    return _result(doc, k), _at(k)


def _unknown_on_region(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    return _region(doc, k), _at(k, *_FIRST, "region")


def _unknown_on_artifact_location(
    doc: dict[str, Any], k: int
) -> tuple[dict[str, Any], str]:
    location = _physical(doc, k)["artifactLocation"]
    return location, _at(k, *_FIRST, "artifactLocation")


def _unknown_on_driver(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    return _driver(doc), _under("tool", "driver")


def _unknown_on_rule(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    index = _plant_rule(doc)
    return _driver(doc)["rules"][index], _under("tool", "driver", "rules", index)


def _unknown_on_run(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    return _run(doc), _under()


def _unknown_on_log(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    return doc, ""


def _unknown_on_base_id(doc: dict[str, Any], k: int) -> tuple[dict[str, Any], str]:
    entries = _run(doc).setdefault("originalUriBaseIds", {})
    entries["SUITEBASE"] = {"uri": "file:///suite/"}
    return entries["SUITEBASE"], _under("originalUriBaseIds", "*")


def _surrogate_text(code_point: int = 0xDC80) -> str:
    return "a name with " + chr(code_point) + " in it"


def _lone_surrogate_message(doc: dict[str, Any], k: int) -> str:
    _plant_text(doc, k, _surrogate_text())
    return _at(k, "message", "text")


def _lone_surrogate_property_key(doc: dict[str, Any], k: int) -> str:
    properties = _result(doc, k).setdefault("properties", {})
    properties[chr(0xDC80) + "suite"] = 1
    return _at(k, "properties", "*")


def _lone_surrogate_help_uri(doc: dict[str, Any], k: int) -> str:
    index = _plant_rule(doc)
    _driver(doc)["rules"][index]["helpUri"] = "https://example.com/" + chr(0xDC80)
    return _under("tool", "driver", "rules", index, "helpUri")


def _nothing_changed(doc: dict[str, Any], k: int) -> str:
    """For a case that breaks the bytes of the file and not the document."""
    return "(document)"


def _text_with(word: str) -> Build:
    """A message holding *word*, for a case that breaks the bytes around it."""

    def build(doc: dict[str, Any], k: int) -> str:
        _plant_text(doc, k, f"a {word} name")
        return "(document)"

    return build


def _with_bom(document: dict[str, Any]) -> bytes:
    return b"\xef\xbb\xbf" + json.dumps(document).encode("utf-8")


def _with_byte(document: dict[str, Any]) -> bytes:
    return json.dumps(document).encode("utf-8").replace(b"SUITE-BYTE", b"\xe9")


def _with_tab(document: dict[str, Any]) -> bytes:
    return json.dumps(document).encode("utf-8").replace(b"SUITE-TAB", b"\t")


def _rows(klass: str, rows: tuple[tuple[Any, ...], ...]) -> tuple[Case, ...]:
    """Cases from ``(name, build, expect[, more])`` rows; ``more`` is a dict of the
    case's optional fields."""
    cases = []
    for name, build, expect, *more in rows:
        extra = more[0] if more else {}
        cases.append(Case(f"{klass}-{name}", klass, build, expect, **extra))
    return tuple(cases)


_REGION_LINE = repaired(DROPPED, "region_line_unreadable")
_REGION_FIELD = repaired(DROPPED, "region_field_unreadable")
_UNKNOWN_KEY = repaired(DROPPED, "unknown_key")
_AS_TEXT = repaired(REWRITTEN, "number_as_text")
_PROPERTY = repaired(DROPPED, "property_unreadable")
_FINGERPRINT = repaired(DROPPED, "fingerprint_unreadable")
_RULE_FIELD = repaired(DROPPED, "rule_field_unreadable")
_TOOL_FIELD = repaired(DROPPED, "tool_field_unreadable")
_RUN_FIELD = repaired(DROPPED, "run_field_unreadable")
_INDEXED = repaired(DROPPED, "indexed_field_unreadable")
_INVOCATION_FIELD = repaired(DROPPED, "invocation_field_unreadable")
_FLOW_ENTRY = repaired(DROPPED, "codeFlows_entry_unreadable")
_FIX_ENTRY = repaired(DROPPED, "fixes_entry_unreadable")
_TAG_NOT_TEXT = repaired(DROPPED, "tag_not_text")


def _part(name: str) -> Expect:
    """The result field *name* dropped."""
    return repaired(DROPPED, f"{name}_unreadable")


# R: a region, a line or a number out of range.
_R = _rows(
    "R",
    (
        ("startLine-0", _region_field("startLine", 0, whole=True), _REGION_LINE),
        ("startLine--1", _region_field("startLine", -1, whole=True), _REGION_LINE),
        ("startLine-text", _region_field("startLine", "x", whole=True), _REGION_LINE),
        (
            "startLine-fraction",
            _region_field("startLine", 1.5, whole=True),
            _REGION_LINE,
        ),
        ("startColumn-0", _region_field("startColumn", 0), _REGION_FIELD),
        ("endLine-0", _region_field("endLine", 0), _REGION_FIELD),
        ("endColumn-0", _region_field("endColumn", 0), _REGION_FIELD),
        ("charOffset--2", _region_field("charOffset", -2), _REGION_FIELD),
        ("byteLength--1", _region_field("byteLength", -1), _REGION_FIELD),
        ("region-as-list", _region_replaced([]), _REGION_FIELD),
        ("related-region-line-0", _related_region_line_zero, _REGION_LINE),
        ("code-flow-region-line-0", _flow_region_line_zero, _REGION_LINE),
        (
            "fix-region-line-0",
            _fix_region_line_zero,
            repaired(DROPPED, "fix_unreadable"),
        ),
        ("rank-101", _result_field("rank", 101), _part("rank")),
        ("rank--2", _result_field("rank", -2), _part("rank")),
        ("rank-nan", _result_field("rank", float("nan")), _part("rank")),
        (
            "occurrenceCount-0",
            _result_field("occurrenceCount", 0),
            _part("occurrenceCount"),
        ),
        ("ruleIndex--2", _result_unreadable("ruleIndex", -2), LEFT_OUT),
        ("location-id--2", _location_id_negative, LEFT_OUT),
        ("artifactLocation-index--2", _artifact_index_negative, LEFT_OUT),
        ("artifact-length--2", _artifact_field("length", -2), _INDEXED),
        ("thread-flow-nesting--1", _flow_entry(_flow_nesting), _FLOW_ENTRY),
        # What the model reads as it stands.
        ("startLine-digits", _region_field("startLine", "5"), KEPT),
        ("startLine-whole-float", _region_field("startLine", 2.0), KEPT),
        ("startLine-huge", _region_field("startLine", 2**70), KEPT),
        ("endLine-before-startLine", _region_field("endLine", 1), KEPT),
        ("region-empty", _region_replaced({}), KEPT),
    ),
)

# M: a required field missing or empty.
_M = _rows(
    "M",
    (
        ("message-missing", _result_without("message"), LEFT_OUT),
        ("message-empty-object", _result_unreadable("message", {}), LEFT_OUT),
        ("message-markdown-only", _message_markdown_only, LEFT_OUT),
        (
            "message-text-null",
            _result_unreadable("message", {"text": None}),
            LEFT_OUT,
        ),
        ("location-without-artifact", _physical_without_artifact, LEFT_OUT),
        ("suppression-without-kind", _suppression_without_kind, LEFT_OUT),
        ("driver-name-missing", _driver_name_gone, REFUSED),
        ("driver-name-null", _driver_name_null, REFUSED),
        ("rule-id-missing", _rule_id_gone, REFUSED),
        ("rule-id-null", _rule_id_null, REFUSED),
        ("run-without-tool", _run_tool_gone, REFUSED),
        ("invocation-without-success-flag", _invocation_success_gone, REFUSED),
        ("notification-without-message", _notification_without_message, REFUSED),
        (
            "code-flow-without-locations",
            _flow_entry(_flow_without_locations),
            _FLOW_ENTRY,
        ),
        ("fix-without-changes", _fix_entry(_fix_without_changes), _FIX_ENTRY),
        (
            "fix-without-replacements",
            _fix_entry(_fix_without_replacements),
            _FIX_ENTRY,
        ),
        (
            "stack-without-frames",
            _stack_entry_empty,
            repaired(DROPPED, "stacks_entry_unreadable"),
        ),
        ("rule-relationship-empty", _relationships_entry_empty, _RULE_FIELD),
        ("rule-help-text-null", _rule_help_text_null, _RULE_FIELD),
        # What the model reads as it stands.
        ("artifact-uri-empty", _artifact_uri(""), KEPT),
        ("log-version-missing", _log_version_gone, KEPT),
        ("level-null", _result_field("level", None), KEPT),
        ("tags-null", _properties_tags(None), KEPT),
    ),
)

# E: a value outside an enum or a pattern.
_E = _rows(
    "E",
    (
        ("level-info", _result_unreadable("level", "info"), LEFT_OUT),
        ("level-ERROR", _result_unreadable("level", "ERROR"), LEFT_OUT),
        ("level-high", _result_unreadable("level", "high"), LEFT_OUT),
        ("kind-issue", _result_unreadable("kind", "issue"), LEFT_OUT),
        (
            "baselineState-fixed",
            _result_field("baselineState", "fixed"),
            _part("baselineState"),
        ),
        ("suppression-kind-inline", _suppression_kind_inline, LEFT_OUT),
        ("suppression-status-approved", _suppression_status_approved, LEFT_OUT),
        ("thread-flow-importance-high", _flow_entry(_flow_importance), _FLOW_ENTRY),
        ("default-level-info", _rule_default_level, REFUSED),
        ("notification-level-info", _notification_level_info, REFUSED),
        ("artifact-role-unknown", _artifact_field("roles", ["suite"]), _INDEXED),
        ("columnKind-bytes", _run_field("columnKind", "bytes"), _RUN_FIELD),
        ("driver-contents-other", _driver_field("contents", ["other"]), _TOOL_FIELD),
        ("log-version-2.1", _log_version("2.1"), REFUSED),
        ("guid-not-a-guid", _result_field("guid", "not-a-guid"), _part("guid")),
        (
            "guid-version-7",
            _result_field("guid", "01890a5d-ac96-774b-bcce-b302099a8057"),
            _part("guid"),
        ),
        (
            "guid-nil",
            _result_field("guid", "00000000-0000-0000-0000-000000000000"),
            _part("guid"),
        ),
        (
            "correlationGuid-not-a-guid",
            _result_field("correlationGuid", "not-a-guid"),
            _part("correlationGuid"),
            {"identity": "properties"},
        ),
        ("driver-guid-not-a-guid", _driver_field("guid", "x"), _TOOL_FIELD),
        (
            "automation-guid-not-a-guid",
            _run_field("automationDetails", {"guid": "x"}),
            _RUN_FIELD,
        ),
        ("rule-deprecated-guids", _rule_field("deprecatedGuids", ["x"]), _RULE_FIELD),
        ("driver-language-C", _driver_field("language", "C"), _TOOL_FIELD),
        ("driver-language-empty", _driver_field("language", ""), _TOOL_FIELD),
        ("run-language-x_", _run_field("language", "x_"), _RUN_FIELD),
        (
            "driver-file-version-1.2",
            _driver_field("dottedQuadFileVersion", "1.2"),
            _TOOL_FIELD,
        ),
        ("artifact-mime-type-text", _artifact_field("mimeType", "text"), _INDEXED),
        (
            "invocation-start-time-text",
            _invocation_field("startTimeUtc", "yesterday"),
            _INVOCATION_FIELD,
        ),
        (
            "invocation-end-time-go-form",
            _invocation_field("endTimeUtc", "2026-11-26 21:00:00.1 +0000 UTC m=+1.5"),
            _INVOCATION_FIELD,
        ),
        ("provenance-date-text", _provenance_bad_date, _RUN_FIELD),
        (
            "artifact-modified-time-text",
            _artifact_field("lastModifiedTimeUtc", "x"),
            _INDEXED,
        ),
    ),
)

# T: a value of the wrong type.
_T = _rows(
    "T",
    (
        ("ruleId-5", _result_field("ruleId", 5), _AS_TEXT),
        ("ruleId-fraction", _result_unreadable("ruleId", 1.5), LEFT_OUT),
        ("ruleId-true", _result_unreadable("ruleId", True), LEFT_OUT),
        ("ruleId-list", _result_unreadable("ruleId", ["suite"]), LEFT_OUT),
        ("message-text-5", _message_text_number, _AS_TEXT),
        ("message-arguments-5", _message_arguments, _AS_TEXT),
        (
            "message-as-text",
            _result_unreadable("message", BAD),
            LEFT_OUT,
            {"bad": BAD},
        ),
        ("partial-fingerprint-5", _fingerprint("partialFingerprints", 1), _AS_TEXT),
        (
            "partial-fingerprint-null",
            _fingerprint("partialFingerprints", None),
            _FINGERPRINT,
        ),
        ("fingerprint-list", _fingerprint("fingerprints", ["x"]), _FINGERPRINT),
        (
            "properties-as-text",
            _result_field("properties", BAD),
            _PROPERTY,
            {"bad": BAD},
        ),
        ("tags-as-text", _properties_tags("a"), _PROPERTY),
        ("tags-entry-5", _properties_tag_entry(1), _AS_TEXT),
        ("tags-entry-null", _properties_tag_entry(None), _TAG_NOT_TEXT),
        ("rule-tags-as-text", _rule_tags("a"), _RULE_FIELD),
        (
            "rule-description-as-text",
            _rule_field("fullDescription", BAD),
            _RULE_FIELD,
            {"bad": BAD},
        ),
        ("driver-version-8", _driver_field("version", 8), _AS_TEXT),
        ("artifact-uri-123", _artifact_uri(123), _AS_TEXT),
        ("locations-as-object", _result_unreadable("locations", {}), LEFT_OUT),
        ("results-as-object", _results_not_a_list, REFUSED),
        ("runs-as-object", _runs_not_a_list, REFUSED),
        ("environment-value-5", _environment_value_number, _AS_TEXT),
        ("artifact-hash-5", _hash_value_number, _AS_TEXT),
        # What the model reads as it stands.
        ("exit-code-text", _invocation_field("exitCode", "0"), KEPT),
        ("rule-security-severity-number", _rule_security_severity, KEPT),
    ),
)

# U: a link that is not one.
_U = _rows(
    "U",
    (
        ("help-uri-empty", _rule_field("helpUri", ""), _RULE_FIELD),
        ("help-uri-relative", _rule_field("helpUri", "docs/rule.md"), _RULE_FIELD),
        ("help-uri-text", _rule_field("helpUri", "N/A"), _RULE_FIELD),
        ("help-uri-bad-host", _rule_field("helpUri", "https://[bad"), _RULE_FIELD),
        (
            "information-uri-no-scheme",
            _driver_field("informationUri", "github.com/x"),
            _TOOL_FIELD,
        ),
        ("information-uri-empty", _driver_field("informationUri", ""), _TOOL_FIELD),
        ("download-uri-relative", _driver_field("downloadUri", "./bin"), _TOOL_FIELD),
        (
            "hosted-viewer-uri-relative",
            _result_field("hostedViewerUri", "relative/x"),
            _part("hostedViewerUri"),
        ),
        (
            "hosted-viewer-uri-empty",
            _result_field("hostedViewerUri", ""),
            _part("hostedViewerUri"),
        ),
        (
            "work-item-uri-not-a-url",
            _work_item_not_a_url,
            repaired(DROPPED, "workItemUris_entry_unreadable"),
        ),
        ("repository-uri-scp-form", _provenance_bad_uri, _RUN_FIELD),
        # What the model reads as it stands.
        (
            "help-uri-with-space",
            _rule_field("helpUri", "https://example.com/a b"),
            KEPT,
        ),
        ("artifact-uri-http", _artifact_uri("https://example.com/f"), KEPT),
        ("artifact-uri-nul", _artifact_uri("a" + chr(0) + "b"), KEPT),
        ("log-schema-not-a-url", _log_schema_not_a_url, KEPT),
    ),
)

# O: an oversized value. A file over the read limit is a case of its own.
_O = _rows(
    "O",
    (("message-5-mib", _big_message, KEPT, {"after": _big_message_kept}),),
)

# S: text that is not valid Unicode. The bytes of the file are in SARIF_BYTE_CASES.
_S = _rows(
    "S",
    (
        ("lone-surrogate-message", _lone_surrogate_message, KEPT),
        ("lone-surrogate-rule-id", _result_field("ruleId", "r" + chr(0xDC80)), KEPT),
        ("lone-surrogate-uri", _artifact_uri("a" + chr(0xDC80)), KEPT),
        ("lone-surrogate-property-key", _lone_surrogate_property_key, _PROPERTY),
        ("lone-surrogate-help-uri", _lone_surrogate_help_uri, _RULE_FIELD),
    ),
)

# N: a nested object that is not the object it should be, or has a key it should
# not.
_N = _rows(
    "N",
    (
        ("result-not-an-object", _result_not_an_object, LEFT_OUT),
        ("location-not-an-object", _location_not_an_object, LEFT_OUT),
        ("physical-location-not-an-object", _physical_not_an_object, LEFT_OUT),
        ("run-not-an-object", _run_not_an_object, REFUSED),
        ("tool-not-an-object", _tool_not_an_object, REFUSED),
        ("driver-not-an-object", _driver_not_an_object, REFUSED),
        ("rules-not-a-list", _rules_not_a_list, REFUSED),
        ("rule-not-an-object", _rule_not_an_object, REFUSED),
        ("invocation-not-an-object", _invocation_not_an_object, REFUSED),
        ("artifact-not-an-object", _artifact_not_an_object, REFUSED),
        (
            "code-flows-not-a-list",
            _flows_not_a_list,
            repaired(DROPPED, "codeFlows_unreadable"),
        ),
        ("code-flow-not-an-object", _flow_not_an_object, _FLOW_ENTRY),
        ("fix-not-an-object", _fix_not_an_object, _FIX_ENTRY),
        (
            "related-location-not-an-object",
            _related_entry_bad,
            repaired(DROPPED, "relatedLocations_entry_unreadable"),
        ),
        ("unknown-key-on-result", _unknown_key(_unknown_on_result), _UNKNOWN_KEY),
        ("unknown-key-on-region", _unknown_key(_unknown_on_region), _UNKNOWN_KEY),
        (
            "unknown-key-on-artifact-location",
            _unknown_key(_unknown_on_artifact_location),
            _UNKNOWN_KEY,
        ),
        ("unknown-key-on-driver", _unknown_key(_unknown_on_driver), _UNKNOWN_KEY),
        ("unknown-key-on-rule", _unknown_key(_unknown_on_rule), _UNKNOWN_KEY),
        ("unknown-key-on-run", _unknown_key(_unknown_on_run), _UNKNOWN_KEY),
        ("unknown-key-on-log", _unknown_key(_unknown_on_log), _UNKNOWN_KEY),
        (
            "unknown-key-on-base-id",
            _unknown_key(_unknown_on_base_id),
            _UNKNOWN_KEY,
            {"expect_resolved": KEPT},
        ),
    ),
)

#: Every mutation of the SARIF document itself, in the order of the classes.
SARIF_CASES: tuple[Case, ...] = _R + _M + _E + _T + _U + _O + _S + _N

#: The mutations of the bytes of the file. A tool whose output ASH reads from its
#: stdout has undecodable bytes replaced before the parse, so a byte that is not
#: UTF-8 is read as a replacement character there and costs nothing.
SARIF_BYTE_CASES: tuple[Case, ...] = _rows(
    "S",
    (
        ("bom", _nothing_changed, repaired(REWRITTEN, "bom"), {"encode": _with_bom}),
        (
            "byte-not-utf8",
            _text_with("SUITE-BYTE"),
            repaired(REWRITTEN, "bytes_not_utf8"),
            {"encode": _with_byte, "expect_replaced": KEPT},
        ),
        (
            "raw-tab-in-text",
            _text_with("SUITE-TAB"),
            repaired(REWRITTEN, "control_character"),
            {"encode": _with_tab},
        ),
    ),
)


def line_case(value: Any, expect: Expect) -> Case:
    """A region that starts on *value*, for a property over a range of lines."""
    build = _region_field("startLine", value, whole=True)
    return Case(f"R-startLine-{value}", "R", build, expect)


def surrogate_text_case(code_point: int) -> Case:
    """A message holding the lone surrogate *code_point*: text the model keeps."""

    def build(doc: dict[str, Any], k: int) -> str:
        _plant_text(doc, k, _surrogate_text(code_point))
        return _at(k, "message", "text")

    return Case(f"S-lone-surrogate-message-{code_point:04x}", "S", build, KEPT)


def surrogate_key_case(code_point: int) -> Case:
    """A property named with the lone surrogate *code_point*: the one property goes."""

    def build(doc: dict[str, Any], k: int) -> str:
        properties = _result(doc, k).setdefault("properties", {})
        properties[chr(code_point) + "suite"] = 1
        return _at(k, "properties", "*")

    return Case(f"S-lone-surrogate-key-{code_point:04x}", "S", build, _PROPERTY)


# --------------------------------------------------------------------------- #
# What a trial owes, and the checks
# --------------------------------------------------------------------------- #


@dataclass
class Trial:
    """One case run against one format, with everything a check reads."""

    case: Case
    #: The document as it was written to the tool's file, after the mutation.
    document: dict[str, Any]
    #: Which result of the unit was mutated, and where the bad element sits.
    k: int
    pointer: str
    #: The identities of the unit's findings before the mutation, and of the
    #: findings in units the mutation did not touch (a per-template reader's other
    #: templates).
    ids: list[str]
    others: list[str]
    #: What a per-unit reader puts before a pointer (``template 1: ``).
    scope: str
    reading: str
    outcome: Outcome

    @property
    def expect(self) -> Expect:
        return self.case.expect_for(self.reading)

    def rule_id(self) -> Optional[str]:
        """The rule id the record keeps for the element, when it sits in a result."""
        place = f"runs/0/results/{self.k}"
        if self.pointer != place and not self.pointer.startswith(place + "/"):
            return None
        try:
            rule = self.document["runs"][0]["results"][self.k].get("ruleId")
        except (KeyError, IndexError, TypeError, AttributeError):
            return None
        if isinstance(rule, str) and _RULE_ID.fullmatch(rule):
            return rule
        return None

    def findings_owed(self, *, left_out_here: bool) -> list[str]:
        """The findings the read owes, sorted. *left_out_here* says the branch
        leaves a result out; without it a left-out case refuses its unit."""
        kind = self.expect.kind
        if kind in ("repaired", "kept"):
            mine = list(self.ids)
        elif kind == "left_out" and left_out_here:
            mine = [i for n, i in enumerate(self.ids) if n != self.k]
        else:
            mine = []
        return sorted(self.others + mine)


def _leaks(trial: Trial) -> list[str]:
    bad = trial.case.bad
    if not bad:
        return []
    outcome = trial.outcome
    places = {
        "error": outcome.error,
        "record": json.dumps(outcome.record),
        "notifications": "\n".join(outcome.warnings()),
    }
    return [name for name, text in places.items() if bad in text]


def _elements(record: Optional[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return [
        (e["action"], e["code"], e["pointer"], e["rule_id"])
        for e in (record or {}).get("elements", [])
    ]


def check_costs_only_itself(trial: Trial) -> None:
    """Assertions 1 and 2 for a case that keeps every finding."""
    outcome, expect = trial.outcome, trial.expect
    case = trial.case
    assert not outcome.refused, (
        f"{case.id}: the read was refused, and every finding with it: "
        f"{outcome.describe()}"
    )
    found = sorted(outcome.identities(case.identity))
    assert found == trial.findings_owed(left_out_here=False), (
        f"{case.id}: findings differ: read {found}, "
        f"owed {trial.findings_owed(left_out_here=False)}"
    )
    if expect.kind == "kept":
        assert outcome.record is None, (
            f"{case.id}: the model reads this value as it stands, yet the "
            f"record says something: {outcome.record}"
        )
    else:
        record = outcome.record
        assert record is not None, f"{case.id}: nothing was reported"
        owed = [
            (expect.action, expect.code, trial.scope + trial.pointer, trial.rule_id())
        ]
        assert _elements(record) == owed, (
            f"{case.id}: the record names {_elements(record)}, owed {owed}"
        )
        assert (record["repaired"], record["left_out"]) == (1, 0), (
            f"{case.id}: counts {record['repaired']}/{record['left_out']}, owed 1/0"
        )
        said = [w for w in outcome.warnings() if "ASH repaired" in w]
        assert len(said) == 1, f"{case.id}: the report carries {len(said)} sentences"
    if case.after is not None and outcome.report is not None:
        case.after(outcome.report, trial.k)
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"


def check_refused_and_named(trial: Trial, words: str) -> None:
    """A case that this branch refuses: loudly, with words that name the refusal,
    and without costing the units it did not touch."""
    outcome, case = trial.outcome, trial.case
    assert outcome.refused, (
        f"{case.id}: this branch has no way to read the element, so the report "
        f"must be refused, and it was not: {outcome.describe()}"
    )
    assert words in outcome.error, (
        f"{case.id}: the refusal does not say what it is: {outcome.error!r}"
    )
    found = sorted(outcome.identities(case.identity))
    assert found == trial.findings_owed(left_out_here=False), (
        f"{case.id}: the findings of the untouched units differ: read {found}, "
        f"owed {trial.findings_owed(left_out_here=False)}"
    )
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"


def check_left_out(trial: Trial) -> None:
    """The case where the branch leaves the unreadable result out: every other
    finding survives, and the record counts the result and names it."""
    outcome, case = trial.outcome, trial.case
    assert not outcome.refused, (
        f"{case.id}: one unreadable result cost the whole read: {outcome.describe()}"
    )
    found = sorted(outcome.identities(case.identity))
    assert found == trial.findings_owed(left_out_here=True), (
        f"{case.id}: findings differ: read {found}, "
        f"owed {trial.findings_owed(left_out_here=True)}"
    )
    record = outcome.record
    assert record is not None, f"{case.id}: nothing was reported"
    assert record["left_out"] == 1, f"{case.id}: left out {record['left_out']}, owed 1"
    elements = _elements(record)
    assert len(elements) == 1, f"{case.id}: the record names {elements}"
    action, code, pointer, _ = elements[0]
    assert action == "left_out" and code.startswith("result_unreadable"), elements
    assert pointer == f"{trial.scope}runs/0/results/{trial.k}", (
        f"{case.id}: the record names {pointer!r}"
    )
    assert not _leaks(trial), f"{case.id}: the bad value reached {_leaks(trial)}"
