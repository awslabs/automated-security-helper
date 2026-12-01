# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The shared SARIF read path costs a scan only the element that is out of spec.

Nine scanners (bandit, checkov, gitleaks, betterleaks, grype, semgrep, opengrep,
trivy and zizmor) hand their SARIF to one reader, the scan template: it reads the
results file, validates the document and grades what it holds. One value the SARIF
model refuses used to refuse the whole file, and every finding of the run with it.

Each case here changes one part of a captured report and reads the result through
the real scanner's own ``scan()``, with the tool's run stubbed. Assertion 1 is that
every other finding is read. Assertion 2 is that the element is reported: the
scanner's record names its place and the kind of change, or the refusal says that
the report is not SARIF ASH can read.
"""

from __future__ import annotations

import importlib
import json
from typing import Callable

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from automated_security_helper.base import scanner_plugin
from tests.unit.data_loss.scanner_outputs import sarif_checks as checks
from tests.unit.data_loss.scanner_outputs.formats import (
    BASE_PATH_FORMATS,
    BUILTIN,
    TEST_DATA,
    Format,
    grid,
    load,
    read_unmutated,
    scan_through_the_template,
    start_document,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    DROPPED,
    SUITE_SEED,
    SUITE_SETTINGS,
    Case,
)

pytestmark = pytest.mark.unit

_RESULT = st.sampled_from(checks.RESULTS)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
def test_the_start_document_reads_clean(fmt: Format, work: Callable) -> None:
    checks.the_start_document_reads_clean(fmt, work)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
def test_every_case_builds_on_the_start_document(fmt: Format) -> None:
    checks.every_case_builds_on_the_start_document(fmt)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(BASE_PATH_FORMATS, checks.ALL_CASES, {"repaired", "kept"})
)
def test_one_bad_element_costs_only_itself(fmt: Format, case: Case, work: Callable):
    checks.one_bad_element_costs_only_itself(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(BASE_PATH_FORMATS, checks.ALL_CASES, {"refused"})
)
def test_a_part_ash_reads_through_is_refused_and_says_so(
    fmt: Format, case: Case, work: Callable
):
    checks.a_report_that_is_refused_on_purpose_says_so(fmt, case, work)


@pytest.mark.parametrize(
    ("fmt", "case"), grid(BASE_PATH_FORMATS, checks.ALL_CASES, {"left_out"})
)
def test_one_unreadable_result_costs_only_itself(
    fmt: Format, case: Case, work: Callable
):
    checks.one_unreadable_result_costs_only_itself(fmt, case, work)


# --------------------------------------------------------------------------- #
# Ranges
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=-(10**6), max_value=0), k=_RESULT)
def test_any_line_below_one_costs_only_the_region(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_below_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=st.integers(min_value=1, max_value=2**40), k=_RESULT)
def test_any_line_from_one_is_read_as_it_stands(
    fmt: Format, work: Callable, line: int, k: int
):
    checks.any_line_from_one(fmt, work, line, k)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_message_is_read_as_it_stands(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_message(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(code_point=st.integers(min_value=0xD800, max_value=0xDFFF), k=_RESULT)
def test_a_lone_surrogate_in_a_property_name_costs_only_the_property(
    fmt: Format, work: Callable, code_point: int, k: int
):
    checks.a_lone_surrogate_in_a_property_name(fmt, work, code_point, k)


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(k=_RESULT, case_id=st.sampled_from(checks.sampled_case_ids()))
def test_the_result_a_case_breaks_does_not_change_what_the_others_cost(
    fmt: Format, work: Callable, k: int, case_id: str
):
    checks.the_result_a_case_breaks_does_not_change_what_the_others_cost(
        fmt, work, k, case_id
    )


# --------------------------------------------------------------------------- #
# A file over the limit is refused on purpose, and says so
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fmt", BASE_PATH_FORMATS, ids=checks.label)
def test_a_file_over_the_read_limit_is_refused_and_says_so(
    fmt: Format, work: Callable, monkeypatch: pytest.MonkeyPatch
):
    document, _ = start_document(fmt)
    assert len(json.dumps(document)) > 1024, "the start document must exceed the limit"
    monkeypatch.setattr(scanner_plugin, "_RESULTS_FILE_READ_LIMIT", 1024)

    _, outcome = read_unmutated(fmt, work)

    assert outcome.refused, outcome.describe()
    assert "larger than 1024 bytes" in outcome.error, outcome.error
    assert outcome.identities() == []


# --------------------------------------------------------------------------- #
# checkov's JSON side report (F03): the SARIF does not depend on it
# --------------------------------------------------------------------------- #

_CHECKOV = f"{BUILTIN}.checkov_scanner"
_SIDE_FIXTURE = "scanners/checkov/captured/checkov-3.4.6-insecure-s3.json"


class _Log:
    """Stands in for the module's logger and keeps what it was told."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def warning(self, message: str, *args: object, **kwargs: object) -> None:
        self.lines.append(str(message))

    def __getattr__(self, name: str) -> Callable[..., None]:
        return lambda *args, **kwargs: None


def _read_checkov(work: Callable, side: bytes) -> tuple[list[str], object]:
    fmt = next(f for f in BASE_PATH_FORMATS if f.scanner == "checkov")
    document, ids = start_document(fmt)
    outcome = scan_through_the_template(
        load(_CHECKOV, "CheckovScanner"),
        load(_CHECKOV, "CheckovScannerConfig"),
        work(),
        json.dumps(document).encode("utf-8"),
        side={"results_json.json": side},
    )
    return ids, outcome


def _side_report(value: object) -> tuple[bytes, str]:
    """checkov's JSON report with ``results`` replaced by *value*, and where a
    record names that."""
    document = json.loads((TEST_DATA / _SIDE_FIXTURE).read_text(encoding="utf-8"))
    if isinstance(document, list):
        document[0]["results"] = value
        pointer = "0/results"
    else:
        document["results"] = value
        pointer = "results"
    return json.dumps(document).encode("utf-8"), pointer


@pytest.mark.parametrize(
    "value",
    [["suite"], "suite", 5],
    ids=["a-list", "text", "a-number"],
)
def test_a_side_report_whose_results_are_not_an_object_costs_the_sarif_nothing(
    value: object, work: Callable
):
    side, pointer = _side_report(value)

    ids, outcome = _read_checkov(work, side)

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(ids)
    assert outcome.record is not None, (
        "the side report that was passed over is not reported"
    )
    assert [
        (e["action"], e["code"], e["pointer"]) for e in outcome.record["elements"]
    ] == [(DROPPED, "side_report_unreadable", pointer)], outcome.record


@pytest.mark.parametrize(
    "side",
    [b"{this is not json", b'{"results": {"a": "\xe9"}}'],
    ids=["a-syntax-error", "a-byte-that-is-not-utf8"],
)
def test_a_side_report_checkov_cannot_read_costs_the_sarif_nothing_and_is_logged(
    side: bytes, work: Callable, monkeypatch: pytest.MonkeyPatch
):
    log = _Log()
    monkeypatch.setattr(importlib.import_module(_CHECKOV), "ASH_LOGGER", log)

    ids, outcome = _read_checkov(work, side)

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(ids)
    assert [line for line in log.lines if "results_json.json" in line], log.lines
