# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A finding both gitleaks runs report the same way is in the report once.

When the scanned tree's ``.gitleaksignore`` names a file, ASH re-scans that file and
adds what the first run lacks. A result is the same finding when its file, rule and
region are the same, and the first run's findings are not added twice
(``_rescan_key``).

A part of a result that is empty, of any type (a region written ``[]`` or ``""`` or
``0`` or ``false``, a ``locations`` written ``""``), is read as absent, so the same
finding in both runs has the same key whatever the reading step later does with that
part. It was given no key, so the re-scan's copy was added beside the first run's, and
one finding was reported twice.

A part that cannot be read as anything (a non-empty list or a string with text where an
object is written, a number or text where a list is written) still has no key, and
neither has a result that is not an object. Such a result was added as it is, so when
the re-scan reported one the first run had reported too, the document held it twice: it
was reported twice, or left out twice. It is now compared by its text, the result
written as JSON with its keys sorted, and each copy of a text the first run holds
cancels one identical copy the re-scan reports. So a result both runs report is in the
document once, and the re-scan's other copies are added. Two matches of one rule in one
file differ only in their region, so two matches written with the same region the key
cannot read are one text, and the second one the re-scan reports is added. A different
result with no key is added too, and a result whose text cannot be made does not stop
the add-back. The reading step then reads each as it reads any other result.

Copies cancel only when their whole texts are the same. A copy that differs in any part
of its text is a different result and is added beside the first run's, so a finding
with no key can be in the document twice. The re-scan of a converted target can write
such a copy: ASH rewrites the file's spelling in the artifact uri of a re-scan result,
where it can reach it, and in no other part of it. These tests scan the source target,
where the two runs spell every path alike.
"""

from __future__ import annotations

import copy
import inspect
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    LEAKS_EXIT_CODE,
    _rescan_key,
)
from automated_security_helper.schemas.scanner_output_ingest import (
    IngestRecord,
    ingest_sarif,
)
from automated_security_helper.utils import subprocess_utils
from tests.unit.plugin_modules.ash_builtin.test_gitleaks_scanner import (
    _report,
    _result,
    _scanner,
    _write,
)
from tests.unit.plugin_modules.override_scanner_runs import row_of

pytestmark = pytest.mark.unit

#: Whether the reading step of this branch can leave out one result it cannot read.
_CAN_ISOLATE = "isolate" in inspect.signature(ingest_sarif).parameters

#: The empty values a part of a result can hold, and what each part is called in a
#: result: ``(part, value)``, the part's place named by ``_with_the_part``.
_EMPTY_PARTS = [
    pytest.param(("region", []), id="region_a_list"),
    pytest.param(("region", ""), id="region_a_string"),
    pytest.param(("region", 0), id="region_zero"),
    pytest.param(("region", False), id="region_false"),
    pytest.param(("artifactLocation", []), id="artifact_location_a_list"),
    pytest.param(("artifactLocation", ""), id="artifact_location_a_string"),
    pytest.param(("artifactLocation", 0), id="artifact_location_zero"),
    pytest.param(("artifactLocation", False), id="artifact_location_false"),
    pytest.param(("locations", ""), id="locations_a_string"),
    pytest.param(("locations", 0), id="locations_zero"),
    pytest.param(("locations", False), id="locations_false"),
    pytest.param(("locations", {}), id="locations_an_object"),
]

#: The values a part of a result can hold that cannot be read as anything, so the result
#: has no key: ``(part, value)``, the part's place named by ``_with_the_part``.
_UNREADABLE_PARTS = [
    pytest.param(("region", [1]), id="region_a_list_with_items"),
    pytest.param(("region", "x"), id="region_a_string_with_text"),
    pytest.param(("artifactLocation", ["a"]), id="artifact_location_a_list"),
    pytest.param(("locations", "app/x.py"), id="locations_a_string_with_text"),
    pytest.param(("locations", 5), id="locations_a_number"),
    pytest.param(("locations", [5]), id="locations_a_list_of_a_number"),
]


def _with_the_part(result: dict, part: str, value: Any) -> dict:
    """*result* with *part* set to *value*, as a copy."""
    result = copy.deepcopy(result)
    if part == "locations":
        result["locations"] = value
    else:
        result["locations"][0]["physicalLocation"][part] = value
    return result


def _without_the_part(result: dict, part: str) -> dict:
    """*result* with *part* absent, as a copy."""
    result = copy.deepcopy(result)
    if part == "locations":
        del result["locations"]
    else:
        del result["locations"][0]["physicalLocation"][part]
    return result


FINDING = _result("app/x.py", "aws-access-token", 5)
HIDDEN = _result("app/x.py", "github-pat", 4)


@pytest.mark.parametrize("empty", _EMPTY_PARTS)
def test_an_empty_part_is_keyed_as_an_absent_one(empty):
    part, value = empty

    empty_key = _rescan_key(_with_the_part(FINDING, part, value))
    absent_key = _rescan_key(_without_the_part(FINDING, part))

    assert absent_key is not None
    assert empty_key == absent_key


@pytest.mark.parametrize("unreadable", _UNREADABLE_PARTS)
def test_control_a_part_that_cannot_be_read_has_no_key(unreadable):
    part, value = unreadable

    assert _rescan_key(_with_the_part(FINDING, part, value)) is None


def _rescan_reporting(tmp_path, monkeypatch, found: list):
    """A scanner over a tree whose ``.gitleaksignore`` names ``app/x.py``, whose
    re-scan reports *found*, as gitleaks would write the document."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:4\n")

    def writing(command, results_dir=None, timeout=None, cwd=None, **kwargs):
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        Path(report).write_text(json.dumps(_report(*found)))
        return {"returncode": 0}

    monkeypatch.setattr(scanner, "_run_subprocess", writing)
    return scanner, source


def _add_back_results(scanner, source: Path, raw: dict, tmp_path: Path) -> list:
    """Run the add-back for *raw*; the results of the document after it."""
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir(exist_ok=True)
    scanner._add_back_gitleaksignore_drops(
        raw, source, scanner._build_arguments(source, results_file), results_file
    )
    return raw["runs"][0]["results"]


def _add_back(scanner, source: Path, raw: dict, tmp_path: Path) -> list[str]:
    """Run the add-back for *raw*; the rule of each result of the document after it."""
    return sorted(
        r["ruleId"] for r in _add_back_results(scanner, source, raw, tmp_path)
    )


@pytest.mark.parametrize("empty", _EMPTY_PARTS)
def test_a_finding_both_runs_report_is_in_the_document_once(
    tmp_path, monkeypatch, empty
):
    """The first run reports the finding with an empty part, and so does the re-scan,
    beside the finding the ignore file hid. The hidden one is added, the other is
    the one the first run reported."""
    part, value = empty
    finding = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(finding), copy.deepcopy(HIDDEN)]
    )

    rules = _add_back(scanner, source, _report(copy.deepcopy(finding)), tmp_path)

    assert rules == ["aws-access-token", "github-pat"]


def test_control_a_finding_only_the_re_scan_reports_is_added(tmp_path, monkeypatch):
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(FINDING), copy.deepcopy(HIDDEN)]
    )

    rules = _add_back(scanner, source, _report(), tmp_path)

    assert rules == ["aws-access-token", "github-pat"]


@pytest.mark.parametrize(
    "empty",
    [
        pytest.param(("region", []), id="region_a_list"),
        pytest.param(("region", ""), id="region_a_string"),
        pytest.param(("region", 0), id="region_zero"),
        pytest.param(("region", False), id="region_false"),
    ],
)
def test_a_finding_with_an_empty_region_is_reported_once(tmp_path, monkeypatch, empty):
    """The whole path: the reading step drops a region that is not an object and
    keeps the finding, so the finding both runs report is one result of the report."""
    part, value = empty
    finding = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(finding), copy.deepcopy(HIDDEN)]
    )
    raw = _report(copy.deepcopy(finding))
    _add_back(scanner, source, raw, tmp_path)

    record = IngestRecord()
    report = ingest_sarif(raw, record)

    assert sorted(r.ruleId for r in report.runs[0].results) == [
        "aws-access-token",
        "github-pat",
    ]
    assert record.left_out == 0


@pytest.mark.skipif(
    not _CAN_ISOLATE, reason="the reading step has no isolation on this branch"
)
@pytest.mark.parametrize(
    "empty",
    [
        pytest.param(("locations", ""), id="locations_a_string"),
        pytest.param(("locations", 0), id="locations_zero"),
    ],
)
def test_a_finding_the_reading_step_cannot_read_is_left_out_once(
    tmp_path, monkeypatch, empty
):
    """Reported once or left out once, never twice: with the reading step that
    isolates a result it cannot read, the one result of the finding is left out and
    counted once."""
    part, value = empty
    finding = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(finding), copy.deepcopy(HIDDEN)]
    )
    raw = _report(copy.deepcopy(finding))
    _add_back(scanner, source, raw, tmp_path)

    record = IngestRecord()
    report = ingest_sarif(raw, record, isolate=True)

    assert sorted(r.ruleId for r in report.runs[0].results) == ["github-pat"]
    assert record.left_out == 1


@pytest.mark.parametrize("unreadable", _UNREADABLE_PARTS)
def test_a_finding_with_a_part_that_cannot_be_keyed_is_in_the_document_once(
    tmp_path, monkeypatch, unreadable
):
    """The first run reports the finding with a part the key cannot read, and so does
    the re-scan, beside the finding the ignore file hid. With no key the finding is
    compared by its whole text, so the re-scan's copy is not added. It was added, and
    the document held the finding twice."""
    part, value = unreadable
    finding = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(finding), copy.deepcopy(HIDDEN)]
    )

    rules = _add_back(scanner, source, _report(copy.deepcopy(finding)), tmp_path)

    assert rules == ["aws-access-token", "github-pat"]


def test_a_result_that_is_not_an_object_both_runs_report_is_in_the_document_once(
    tmp_path, monkeypatch
):
    """A result that is not an object has no key either. Both runs report it, and the
    document holds it once, beside the finding the ignore file hid. A string has no
    rule, so the results themselves are compared."""
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, ["not an object", copy.deepcopy(HIDDEN)]
    )

    results = _add_back_results(scanner, source, _report("not an object"), tmp_path)

    assert results == ["not an object", HIDDEN]


#: Parts the key cannot read whose finding the reading step keeps: it drops a region
#: that is not an object. ``[3]`` is a region written as a list.
_REGIONS_THE_READING_STEP_DROPS = [
    pytest.param(("region", [3]), id="region_a_list_of_a_number"),
    pytest.param(("region", "x"), id="region_a_string_with_text"),
]


@pytest.mark.skipif(
    not _CAN_ISOLATE, reason="the reading step has no isolation on this branch"
)
@pytest.mark.parametrize("unreadable", _REGIONS_THE_READING_STEP_DROPS)
def test_a_finding_whose_region_cannot_be_keyed_is_reported_once(
    tmp_path, monkeypatch, unreadable
):
    """The whole path, read as the scan reads it. The reading step drops a region that
    is not an object and keeps the finding, so the finding both runs report is one
    result of the report, one region is dropped and nothing is left out. It was two
    results, each with its region dropped."""
    part, value = unreadable
    finding = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(finding), copy.deepcopy(HIDDEN)]
    )
    raw = _report(copy.deepcopy(finding))
    _add_back(scanner, source, raw, tmp_path)

    record = IngestRecord()
    report = ingest_sarif(raw, record, isolate=True)

    assert sorted(r.ruleId for r in report.runs[0].results) == [
        "aws-access-token",
        "github-pat",
    ]
    assert record.repaired == 1
    assert record.left_out == 0


#: Results with no key that the reading step cannot repair, so it leaves each one out
#: whole: a part holds something other than the object, or the list of objects, that
#: SARIF writes there, or the result is not an object.
_LEFT_OUT_BY_THE_READING_STEP = [
    pytest.param(
        _with_the_part(FINDING, "artifactLocation", ["a"]),
        id="artifact_location_a_list",
    ),
    pytest.param(
        _with_the_part(FINDING, "locations", "app/x.py"),
        id="locations_a_string_with_text",
    ),
    pytest.param(_with_the_part(FINDING, "locations", 5), id="locations_a_number"),
    pytest.param(
        _with_the_part(FINDING, "locations", [5]), id="locations_a_list_of_a_number"
    ),
    pytest.param("not an object", id="a_result_that_is_not_an_object"),
]


@pytest.mark.skipif(
    not _CAN_ISOLATE, reason="the reading step has no isolation on this branch"
)
@pytest.mark.parametrize("result", _LEFT_OUT_BY_THE_READING_STEP)
def test_a_result_with_no_key_the_reading_step_leaves_out_is_left_out_once(
    tmp_path, monkeypatch, result
):
    """Left out once, never twice. Both runs report the result and the document holds
    it once, so the reading step leaves it out and counts it once; the finding the
    ignore file hid is the report's one result. It was in the document twice, and was
    left out and counted twice."""
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(result), copy.deepcopy(HIDDEN)]
    )
    raw = _report(copy.deepcopy(result))
    _add_back_results(scanner, source, raw, tmp_path)

    record = IngestRecord()
    report = ingest_sarif(raw, record, isolate=True)

    assert sorted(r.ruleId for r in report.runs[0].results) == ["github-pat"]
    assert record.left_out == 1


def _row(tmp_path, monkeypatch, first_found: list, rescan_found: list):
    """The row for a scan whose first run reports *first_found*, in a tree whose
    ``.gitleaksignore`` names ``app/x.py``, and whose re-scan of that file reports
    *rescan_found*. Each run exits as gitleaks does: ``LEAKS_EXIT_CODE`` when it
    reports a finding, 0 when it reports none."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:4\n")
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    runs = []

    def launch(command, **kwargs):
        report = Path(
            next(a.split("=", 1)[1] for a in command if a.startswith("--report-path="))
        )
        report.parent.mkdir(parents=True, exist_ok=True)
        found = rescan_found if runs else first_found
        report.write_text(json.dumps(_report(*found)), encoding="utf-8")
        runs.append(list(command))
        return {"returncode": LEAKS_EXIT_CODE if found else 0}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    row = row_of(scanner, source, "gitleaks", monkeypatch)
    assert len(runs) == 2, f"the first run and the re-scan were expected, got {runs}"
    return row


@pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths")
def test_the_row_counts_a_finding_with_no_key_both_runs_report_once(
    tmp_path, monkeypatch
):
    """The whole scan for a finding whose region is a list: the first run reports it,
    the ignore file hides another, and the re-scan reports both. The scanner rates each
    finding CRITICAL, so the row is ``FAILED`` on the two, counted once each. It counted
    three: the first finding twice."""
    finding = _with_the_part(FINDING, "region", [3])

    row = _row(
        tmp_path,
        monkeypatch,
        [copy.deepcopy(finding)],
        [copy.deepcopy(finding), copy.deepcopy(HIDDEN)],
    )

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 2, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def _in_the_reverse_order(value: Any) -> Any:
    """*value* with the keys of each object in it written in the reverse order."""
    if isinstance(value, dict):
        return {
            key: _in_the_reverse_order(item)
            for key, item in reversed(list(value.items()))
        }
    if isinstance(value, list):
        return [_in_the_reverse_order(item) for item in value]
    return value


def test_a_copy_with_its_keys_in_another_order_is_in_the_document_once(
    tmp_path, monkeypatch
):
    """The re-scan writes the finding with the keys of each object in the reverse order
    of the first run's. It is the same result, since its text is made with the keys
    sorted, so the copy is not added. It fails if the text were made in the order the
    keys were written."""
    finding = _with_the_part(FINDING, "region", [3])
    reordered = _in_the_reverse_order(finding)
    assert json.dumps(reordered) != json.dumps(finding)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [reordered, copy.deepcopy(HIDDEN)]
    )

    rules = _add_back(scanner, source, _report(copy.deepcopy(finding)), tmp_path)

    assert rules == ["aws-access-token", "github-pat"]


def test_control_two_different_results_with_no_key_are_both_kept(tmp_path, monkeypatch):
    """The first run reports one result with no key, and the re-scan reports a
    different one with no key (another rule), then the first again. The different one
    is added, once. It was added before the change too, as everything with no key was,
    so this passes either way; the copy of the first one is what the tests above pin.
    It fails if every result with no key had one text: the different one, which the
    re-scan reports first, would be taken for the first run's copy and not be added."""
    first = _with_the_part(FINDING, "region", [3])
    other = _with_the_part(HIDDEN, "region", [3])
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(other), copy.deepcopy(first)]
    )

    results = _add_back_results(
        scanner, source, _report(copy.deepcopy(first)), tmp_path
    )

    assert results[0] == first
    assert results.count(other) == 1, results


def _two_results_with_no_key_and_a_third():
    """Three results of one file whose region is a list, which the key cannot read,
    so each is compared by its text. They differ in their rule: two of one rule in
    one file would be one text."""
    first = _with_the_part(FINDING, "region", [3])
    second = _with_the_part(_result("app/x.py", "slack-bot-token", 7), "region", [3])
    third = _with_the_part(_result("app/x.py", "generic-api-key", 8), "region", [3])
    return first, second, third


def test_control_a_re_scan_that_reports_nothing_leaves_the_first_runs_two_results(
    tmp_path, monkeypatch
):
    """The add-back never removes or replaces a result of the first run: when the
    re-scan reports nothing, the document is the first run's two results with no
    key. It passes at the old code as well, which added only what the re-scan
    reported. It fails if the document's results were replaced by the re-scan's."""
    first, second, _ = _two_results_with_no_key_and_a_third()
    scanner, source = _rescan_reporting(tmp_path, monkeypatch, [])

    results = _add_back_results(
        scanner, source, _report(copy.deepcopy(first), copy.deepcopy(second)), tmp_path
    )

    assert results == [first, second], results


def test_a_re_scan_that_repeats_the_first_runs_two_results_adds_only_its_two_more(
    tmp_path, monkeypatch
):
    """The re-scan reports the first run's two results with no key again, and two
    more: a third result with no key and the finding the ignore file hid. The
    document keeps the first run's two first and adds the two, in the re-scan's order.

    It fails at the old code, which appended every re-scan copy with no key, so the
    first run's two were in the document twice. It also fails if every result with no
    key had one text: the third comes between the copies of the first run's two in the
    re-scan's report, so whether the earliest two of the three copies or the latest
    two take the first run's two, the one left over to be added is not the third."""
    first, second, third = _two_results_with_no_key_and_a_third()
    reported = [first, third, second, HIDDEN]
    scanner, source = _rescan_reporting(tmp_path, monkeypatch, copy.deepcopy(reported))

    results = _add_back_results(
        scanner, source, _report(copy.deepcopy(first), copy.deepcopy(second)), tmp_path
    )

    assert results == [first, second, third, HIDDEN], results


#: The finding with its region written as a list: a result with no key whose text can be
#: made. Each copy has the same region, so copies of two matches of its rule in its file
#: are one text.
NO_KEY = _with_the_part(FINDING, "region", [3])

#: How many copies of ``NO_KEY`` the first run reports and the re-scan reports:
#: ``(first, re-scan)``. After the add-back the document holds the larger number.
_COPIES_IN_EACH_RUN = [
    pytest.param(0, 1, id="0_first_1_re_scan"),
    pytest.param(0, 2, id="0_first_2_re_scan"),
    pytest.param(1, 1, id="1_first_1_re_scan"),
    pytest.param(1, 2, id="1_first_2_re_scan"),
    pytest.param(2, 1, id="2_first_1_re_scan"),
    pytest.param(2, 2, id="2_first_2_re_scan"),
    pytest.param(1, 3, id="1_first_3_re_scan"),
]


@pytest.mark.parametrize(("first_copies", "re_scan_copies"), _COPIES_IN_EACH_RUN)
def test_the_document_holds_as_many_copies_of_a_text_as_the_run_with_more(
    tmp_path, monkeypatch, first_copies, re_scan_copies
):
    """The first run reports *first_copies* copies of a result with no key, and the
    re-scan *re_scan_copies* copies of it: matches of one rule in one file whose region
    the key cannot read, so each copy can be a finding of its own. Each copy the first
    run holds takes one copy the re-scan reports and the rest are added, so the document
    holds the larger number of copies, the first run's where they were.

    Every id with a copy in each run fails if every re-scan copy with no key were
    appended: the document would hold the sum. Every id whose re-scan reports two or
    more copies, more than the first run, fails if a text the document held were never
    added again: it would hold one copy, or the first run's. The id with no copy first
    and one in the re-scan passes under both; it fails if a re-scan result with no key
    were never added."""
    first_run = [copy.deepcopy(NO_KEY) for _ in range(first_copies)]
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(NO_KEY) for _ in range(re_scan_copies)]
    )

    results = _add_back_results(scanner, source, _report(*first_run), tmp_path)

    assert results == [NO_KEY] * max(first_copies, re_scan_copies), results
    assert all(results[i] is first_run[i] for i in range(first_copies)), results


#: Two copies of a result with no key in the re-scan, beside one copy in the first run
#: or none: the document holds two either way.
_TWO_RE_SCAN_COPIES = [
    pytest.param(1, 2, id="1_first_2_re_scan"),
    pytest.param(0, 2, id="0_first_2_re_scan"),
]


@pytest.mark.parametrize("unreadable", _UNREADABLE_PARTS)
@pytest.mark.parametrize(("first_copies", "re_scan_copies"), _TWO_RE_SCAN_COPIES)
def test_two_re_scan_copies_with_a_part_that_cannot_be_keyed_are_two_results(
    tmp_path, monkeypatch, first_copies, re_scan_copies, unreadable
):
    """The test above, for each part the key cannot read: the re-scan reports two copies
    of the finding with that part, and the document holds two, whether the first run
    reported one copy or none. Both ids fail if a text the document held were never
    added again: the document would hold one. The id with one copy first also fails if
    every re-scan copy with no key were appended: the document would hold three."""
    part, value = unreadable
    result = _with_the_part(FINDING, part, value)
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(result) for _ in range(re_scan_copies)]
    )
    raw = _report(*[copy.deepcopy(result) for _ in range(first_copies)])

    results = _add_back_results(scanner, source, raw, tmp_path)

    assert results == [result, result], results


@pytest.mark.parametrize(("first_copies", "re_scan_copies"), _TWO_RE_SCAN_COPIES)
def test_two_re_scan_copies_of_a_result_that_is_not_an_object_are_two_results(
    tmp_path, monkeypatch, first_copies, re_scan_copies
):
    """A result that is not an object has no key, and a string has no rule, so its
    copies are compared as results too: the re-scan reports two, and the document holds
    two, whether the first run reported one or none. Both ids fail if a text the document
    held were never added again: the document would hold one. The id with one copy first
    also fails if every re-scan copy with no key were appended: the document would hold
    three."""
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, ["not an object"] * re_scan_copies
    )
    raw = _report(*["not an object"] * first_copies)

    results = _add_back_results(scanner, source, raw, tmp_path)

    assert results == ["not an object", "not an object"], results


@pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths")
@pytest.mark.parametrize(
    "first_found",
    [
        pytest.param([NO_KEY], id="the_first_run_reports_one_of_them"),
        pytest.param([], id="the_first_run_reports_neither"),
    ],
)
def test_the_row_counts_two_matches_with_one_text_as_two_findings(
    tmp_path, monkeypatch, first_found
):
    """The whole scan for two matches of one rule in one file, both written with the
    region the key cannot read, so both are one text: the ignore file hides one of them
    or both, and the re-scan reports both. The scanner rates each finding CRITICAL, so
    the row is ``FAILED`` on the two, counted once each. Both ids fail if a text the
    document held were never added again: the row would count one. The id where the
    first run reports one also fails if every re-scan copy with no key were appended: the
    row would count three."""
    row = _row(
        tmp_path,
        monkeypatch,
        copy.deepcopy(first_found),
        [copy.deepcopy(NO_KEY), copy.deepcopy(NO_KEY)],
    )

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.finding_count == 2, row.finding_count
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)


def _a_result_with_a_number_key_beside_text_keys() -> dict:
    """A result whose keys cannot be sorted: an integer beside text."""
    return {"locations": "x", 1: "a", "b": 2}


def _a_result_nested_deeper_than_json_writes() -> dict:
    """A result whose locations are nested deeper than the JSON encoder goes."""
    nested: list = []
    for _ in range(100_000):
        nested = [nested]
    return {"ruleId": "aws-access-token", "locations": nested}


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(
            _a_result_with_a_number_key_beside_text_keys,
            id="a_number_key_beside_text_keys",
        ),
        pytest.param(
            _a_result_nested_deeper_than_json_writes,
            id="nested_deeper_than_json_writes",
        ),
    ],
)
def test_control_a_result_whose_text_cannot_be_made_does_not_stop_the_add_back(
    tmp_path, monkeypatch, make
):
    """A JSON document cannot hold such a result (its keys are text, and the reader
    refuses a document nested this deep), so the test builds it in memory. The first
    run reports it; the re-scan reports the finding the ignore file hid and a result
    with no key, which is compared by its text. Both are added, and the first run's
    result stays where it was. It fails if the text were made with no guard: sorting
    the keys raises a TypeError, and writing the nesting raises a RecursionError."""
    unwritable = make()
    no_key = _with_the_part(FINDING, "region", [3])
    scanner, source = _rescan_reporting(
        tmp_path, monkeypatch, [copy.deepcopy(HIDDEN), copy.deepcopy(no_key)]
    )

    results = _add_back_results(scanner, source, _report(unwritable), tmp_path)

    assert results[0] is unwritable
    assert sorted(r.get("ruleId") for r in results[1:]) == [
        "aws-access-token",
        "github-pat",
    ]


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(
            _a_result_with_a_number_key_beside_text_keys,
            id="a_number_key_beside_text_keys",
        ),
        pytest.param(
            _a_result_nested_deeper_than_json_writes,
            id="nested_deeper_than_json_writes",
        ),
    ],
)
def test_control_a_re_scan_result_whose_text_cannot_be_made_is_added(
    tmp_path, monkeypatch, make
):
    """The re-scan's side of the test above. A JSON report cannot hold such a result:
    its object keys are text, and a document nested this deep is refused when it is
    read. So the re-scan's run is a stand-in that returns the document in memory, as
    the real run returns the report it read: the finding the ignore file hid, written
    with a region the key cannot read so that its text is made and compared, and a
    result whose text cannot be made. The tree names one file, so the re-scan runs
    once, over the copies' directory. Both are added after the first run's result, the
    one whose text cannot be made as it is, before the change as after it. It fails if
    a re-scan result whose text cannot be made were dropped."""
    unwritable = make()
    hidden_with_no_key = _with_the_part(HIDDEN, "region", [3])
    first = copy.deepcopy(FINDING)
    scanner, source = _rescan_reporting(tmp_path, monkeypatch, [])
    scanned = []

    def returning(final_args, cwd, scan_arg, report, rescan_dir, timeout):
        scanned.append(scan_arg)
        return _report(copy.deepcopy(hidden_with_no_key), unwritable)

    monkeypatch.setattr(scanner, "_run_rescan", returning)

    results = _add_back_results(scanner, source, _report(first), tmp_path)

    assert scanned == ["."], scanned
    assert len(results) == 3, len(results)
    assert results[0] is first
    assert sum(r is unwritable for r in results) == 1
    assert [r for r in results[1:] if r is not unwritable] == [hidden_with_no_key]
