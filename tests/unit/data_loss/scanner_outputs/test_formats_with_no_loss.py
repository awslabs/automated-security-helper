# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Formats whose reader already costs only the part that is out of place.

Five formats were measured on the base of this branch. Four of them were lossless, so
no case of theirs is red there; F05 is the exception, noted in its own bullet. They
are pinned so that a later change that makes one of them lose a finding fails.

* F05, the re-scan gitleaks makes of the files its ignore file names: the results of
  the re-scan join the first run's before the shared read, so an element of them that
  is out of spec is repaired with the others (the cases of F04). What the re-scan
  reader refuses on its own is a report with no content, a report that is not UTF-8
  text, is not JSON or is nested deeper than the decoder reads, a report with no run
  (or whose runs are not a list), and a run that is not an object or whose results
  are not a list, deliberately and with words that say so. A run with no results
  found nothing, and is read as it was. On the base the merge read ``runs`` and each
  run's ``results`` with ``or []``: a value of the wrong type raised, so the row was
  ``ERROR`` with no reason, and an empty ``results`` that was not a list was skipped,
  so the row graded on the first run's findings alone. The cases that refuse them are
  red there.
* F11 (trivy) and F16 (cfn-lint), the second report each tool is run for to learn the
  resource of a finding. One entry that cannot be read costs the resource id of the one
  finding it names. A second report that cannot be read costs the resource ids and
  nothing else, and cfn-lint says so.
* F30, the pass that reads hadolint's levels from its JSON report. An entry that
  cannot be read costs the level of its own code; a report that cannot be read costs
  the table, and the scanner says so.
* F33, mcp-config, which writes its own SARIF from the client config files it reads.
  A file it cannot read costs that file and is named in a note that quotes nothing; a
  server entry whose fields have the wrong type costs no other server's findings.
"""

from __future__ import annotations

import importlib
import json
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Optional
from unittest.mock import patch

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from automated_security_helper.core.exceptions import (
    FailureReason,
    ReasonCode,
    ScannerError,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners._trivy_scanner_base import (
    attach_trivy_resources,
    trivy_misconfig_resources,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_lint_scanner import (
    attach_cfn_lint_resources,
    cfn_lint_resources,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.mcp_config.readers import MAX_CONFIG_BYTES
from tests.unit.data_loss.scanner_outputs.formats import (
    BUILTIN,
    TEMPLATE_FORMATS,
    TEST_DATA,
    Format,
    _context,
    _trusted_context,
    read_cfn_lint_beside,
    start_document,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    BAD,
    SUITE_SEED,
    SUITE_SETTINGS,
)

pytestmark = pytest.mark.unit

#: Every value of JSON that is not an integer, whatever it is spelled as.
_NOT_AN_INTEGER = st.one_of(
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=8),
    st.none(),
    st.booleans(),
    st.lists(st.integers(), max_size=2),
)


def _bag(result: Any) -> dict[str, Any]:
    return result.properties.model_dump(exclude_none=True) if result.properties else {}


def _resource_ids(report: SarifReport) -> list[Optional[str]]:
    """The resource id each result carries, in the report's order."""
    return [_bag(result).get("ash_resource_id") for result in report.runs[0].results]


# --------------------------------------------------------------------------- #
# F11: trivy's JSON report of the misconfigurations
# --------------------------------------------------------------------------- #

_TRIVY_DIR = TEST_DATA / "scanners" / "trivy" / "captured"
_TRIVY_STEM = "trivy-0.76.2-misconfig-terraform"
_TRIVY_RESOURCE = "aws_s3_bucket.m0_fixture_bucket"
#: The record the cases change: AWS-0090, the fourth of the eight in the capture.
_TRIVY_AT = 3


def _trivy_json() -> Any:
    return json.loads((_TRIVY_DIR / f"{_TRIVY_STEM}.json").read_text(encoding="utf-8"))


def _trivy_sarif() -> SarifReport:
    return SarifReport.model_validate(
        json.loads((_TRIVY_DIR / f"{_TRIVY_STEM}.sarif").read_text(encoding="utf-8"))
    )


def _trivy_records(document: Any) -> list[Any]:
    return document["Results"][1]["Misconfigurations"]


def _record_is(value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        _trivy_records(document)[_TRIVY_AT] = value

    return mutate


def _in_record(field: str, value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        _trivy_records(document)[_TRIVY_AT][field] = value

    return mutate


def _in_cause(field: str, value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        _trivy_records(document)[_TRIVY_AT]["CauseMetadata"][field] = value

    return mutate


_TRIVY_RECORD_CASES = [
    ("record-number", _record_is(5)),
    ("record-null", _record_is(None)),
    ("record-text", _record_is("x")),
    ("record-list", _record_is([])),
    ("id-number", _in_record("ID", 5)),
    ("id-null", _in_record("ID", None)),
    ("status-number", _in_record("Status", 5)),
    ("status-null", _in_record("Status", None)),
    ("message-number", _in_record("Message", 5)),
    ("message-list", _in_record("Message", ["x"])),
    ("cause-text", _in_record("CauseMetadata", "x")),
    ("cause-null", _in_record("CauseMetadata", None)),
    ("start-line-text", _in_cause("StartLine", "6")),
    ("start-line-float", _in_cause("StartLine", 6.5)),
    ("start-line-null", _in_cause("StartLine", None)),
    ("end-line-text", _in_cause("EndLine", "8")),
    ("resource-number", _in_cause("Resource", 5)),
    ("resource-list", _in_cause("Resource", ["x"])),
    ("resource-null", _in_cause("Resource", None)),
]


def test_the_trivy_pair_names_the_resource_of_every_result() -> None:
    """The control of the cases below: the capture, unchanged, names all eight."""
    report = _trivy_sarif()

    attached = attach_trivy_resources(report, trivy_misconfig_resources(_trivy_json()))

    assert attached == 8
    assert _resource_ids(report) == [_TRIVY_RESOURCE] * 8


@pytest.mark.parametrize(
    ("name", "mutate"),
    _TRIVY_RECORD_CASES,
    ids=[name for name, _ in _TRIVY_RECORD_CASES],
)
def test_one_bad_trivy_record_costs_the_resource_of_its_own_result(
    name: str, mutate: Callable[[Any], None]
) -> None:
    document = _trivy_json()
    mutate(document)
    report = _trivy_sarif()
    rules = [result.ruleId for result in report.runs[0].results]

    attached = attach_trivy_resources(report, trivy_misconfig_resources(document))

    assert [result.ruleId for result in report.runs[0].results] == rules, name
    assert _resource_ids(report) == [
        None if index == _TRIVY_AT else _TRIVY_RESOURCE for index in range(8)
    ], name
    assert attached == 7, name


@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=_NOT_AN_INTEGER)
def test_any_trivy_start_line_that_is_not_an_integer_costs_only_its_own_result(
    line: Any,
) -> None:
    document = _trivy_json()
    _in_cause("StartLine", line)(document)
    report = _trivy_sarif()

    attached = attach_trivy_resources(report, trivy_misconfig_resources(document))

    assert _resource_ids(report) == [
        None if index == _TRIVY_AT else _TRIVY_RESOURCE for index in range(8)
    ]
    assert attached == 7


@pytest.mark.parametrize(
    "document",
    [
        None,
        [],
        {},
        "x",
        5,
        {"Results": None},
        {"Results": 5},
        {"Results": ["x"]},
        {"Results": [None, 5]},
    ],
    ids=lambda value: json.dumps(value),
)
def test_a_trivy_report_of_another_shape_costs_the_resource_ids_and_no_finding(
    document: Any,
) -> None:
    report = _trivy_sarif()
    rules = [result.ruleId for result in report.runs[0].results]

    attached = attach_trivy_resources(report, trivy_misconfig_resources(document))

    assert attached == 0
    assert _resource_ids(report) == [None] * 8
    assert [result.ruleId for result in report.runs[0].results] == rules


@pytest.mark.parametrize(
    ("field", "value"), [("Target", 5), ("Type", 5), ("Misconfigurations", "x")]
)
def test_a_trivy_result_entry_that_cannot_be_read_costs_the_resources_it_names(
    field: str, value: Any
) -> None:
    """The entry names all eight findings, so all eight lose their resource id and
    none loses anything else."""
    document = _trivy_json()
    document["Results"][1][field] = value
    report = _trivy_sarif()
    rules = [result.ruleId for result in report.runs[0].results]

    attached = attach_trivy_resources(report, trivy_misconfig_resources(document))

    assert attached == 0
    assert _resource_ids(report) == [None] * 8
    assert [result.ruleId for result in report.runs[0].results] == rules


# --------------------------------------------------------------------------- #
# F16: cfn-lint's JSON report of the findings
# --------------------------------------------------------------------------- #

_CFN_DIR = TEST_DATA / "scanners" / "cfn_lint_guard" / "captured"
_CFN_STEM = "cfn-lint-1.57.2-m0-two-bad-properties"
#: The entry the cases change: bucket A's, the third of the four in the capture.
_CFN_AT = 2
#: What the capture names, by the line of each result: two findings in no resource
#: and one in each of two buckets.
_CFN_BY_LINE = {8: None, 9: None, 14: "M0FixtureBucketA", 18: "M0FixtureBucketB"}


def _cfn_json() -> Any:
    return json.loads((_CFN_DIR / f"{_CFN_STEM}.json").read_text(encoding="utf-8"))


def _cfn_sarif() -> SarifReport:
    return SarifReport.model_validate(
        json.loads((_CFN_DIR / f"{_CFN_STEM}.sarif").read_text(encoding="utf-8"))
    )


def _by_line(report: SarifReport) -> dict[int, Optional[str]]:
    return {
        result.locations[0].physicalLocation.root.region.startLine: _bag(result).get(
            "ash_resource_id"
        )
        for result in report.runs[0].results
    }


def _entry_is(value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        document[_CFN_AT] = value

    return mutate


def _in_entry(field: str, value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        document[_CFN_AT][field] = value

    return mutate


def _in_location(*route: str, value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        part = document[_CFN_AT]["Location"]
        for name in route[:-1]:
            part = part[name]
        part[route[-1]] = value

    return mutate


_CFN_ENTRY_CASES = [
    ("entry-number", _entry_is(5)),
    ("entry-null", _entry_is(None)),
    ("entry-text", _entry_is("x")),
    ("entry-list", _entry_is([])),
    ("rule-text", _in_entry("Rule", "x")),
    ("rule-null", _in_entry("Rule", None)),
    ("rule-id-number", _in_entry("Rule", {"Id": 5})),
    ("location-text", _in_entry("Location", "x")),
    ("location-null", _in_entry("Location", None)),
    ("start-text", _in_location("Start", value="x")),
    ("start-line-text", _in_location("Start", "LineNumber", value="14")),
    ("start-line-float", _in_location("Start", "LineNumber", value=14.5)),
    ("start-column-null", _in_location("Start", "ColumnNumber", value=None)),
    ("end-line-text", _in_location("End", "LineNumber", value="14")),
    ("path-text", _in_location("Path", value="x")),
    ("path-empty", _in_location("Path", value=[])),
    ("path-resource-number", _in_location("Path", value=["Resources", 5])),
    ("filename-number", _in_entry("Filename", 5)),
    ("message-number", _in_entry("Message", 5)),
    ("message-null", _in_entry("Message", None)),
]


def test_the_cfn_lint_pair_names_the_two_buckets_and_nothing_for_the_parameter() -> (
    None
):
    """The control of the cases below."""
    report = _cfn_sarif()

    attached = attach_cfn_lint_resources(report, cfn_lint_resources(_cfn_json()))

    assert attached == 2
    assert _by_line(report) == _CFN_BY_LINE


@pytest.mark.parametrize(
    ("name", "mutate"), _CFN_ENTRY_CASES, ids=[name for name, _ in _CFN_ENTRY_CASES]
)
def test_one_bad_cfn_lint_entry_costs_the_resource_of_its_own_finding(
    name: str, mutate: Callable[[Any], None]
) -> None:
    document = _cfn_json()
    mutate(document)
    report = _cfn_sarif()

    attached = attach_cfn_lint_resources(report, cfn_lint_resources(document))

    assert len(report.runs[0].results) == 4, name
    assert _by_line(report) == {**_CFN_BY_LINE, 14: None}, name
    assert attached == 1, name


@seed(SUITE_SEED)
@SUITE_SETTINGS
@given(line=_NOT_AN_INTEGER)
def test_any_cfn_lint_line_that_is_not_an_integer_costs_only_its_own_finding(
    line: Any,
) -> None:
    document = _cfn_json()
    _in_location("Start", "LineNumber", value=line)(document)
    report = _cfn_sarif()

    attached = attach_cfn_lint_resources(report, cfn_lint_resources(document))

    assert _by_line(report) == {**_CFN_BY_LINE, 14: None}
    assert attached == 1


@pytest.mark.parametrize(
    "document",
    [None, {}, "x", 5, [], [None, 5, "x", []], [{}]],
    ids=lambda value: json.dumps(value),
)
def test_a_cfn_lint_report_of_another_shape_costs_the_resource_ids_and_no_finding(
    document: Any,
) -> None:
    report = _cfn_sarif()

    attached = attach_cfn_lint_resources(report, cfn_lint_resources(document))

    assert attached == 0
    assert _by_line(report) == dict.fromkeys(_CFN_BY_LINE)


_F15: Format = next(fmt for fmt in TEMPLATE_FORMATS if fmt.id == "F15")
_SKIPPED = "cfn-lint's resources report was skipped: the report could not be read"


_UNREADABLE_SIDE_REPORTS = [
    ("not-json", b"not json"),
    ("empty", b""),
    ("truncated", b'[{"Rule": {"Id": "E3002"'),
    ("not-utf-8", b"\xff\xfe\x00"),
]


@pytest.mark.parametrize(
    ("name", "side"),
    _UNREADABLE_SIDE_REPORTS,
    ids=[name for name, _ in _UNREADABLE_SIDE_REPORTS],
)
def test_a_resource_report_that_cannot_be_read_costs_the_resource_ids_and_says_so(
    name: str, side: bytes, work: Callable[[], Path]
) -> None:
    document, ids = start_document(_F15)

    outcome = read_cfn_lint_beside(side)(
        work(), json.dumps(document).encode("utf-8"), []
    )

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(ids), name
    assert outcome.extra["side_warnings"] == [_SKIPPED], name


@pytest.mark.parametrize("side", [b"[]", b"[5, null, {}]"], ids=["empty-list", "junk"])
def test_a_resource_report_that_names_nothing_is_not_a_skip(
    side: bytes, work: Callable[[], Path]
) -> None:
    """The control of the case above: a second report that reads and names no
    resource is not reported as one that was skipped."""
    document, ids = start_document(_F15)

    outcome = read_cfn_lint_beside(side)(
        work(), json.dumps(document).encode("utf-8"), []
    )

    assert not outcome.refused, outcome.describe()
    assert sorted(outcome.identities()) == sorted(ids)
    assert outcome.extra["side_warnings"] == []


# --------------------------------------------------------------------------- #
# F30: hadolint's JSON report, read for the level of each code
# --------------------------------------------------------------------------- #

_HADOLINT_JSON = TEST_DATA / "scanners" / "hadolint" / "captured" / "positive.json"
#: The entry the cases change: SC2086, an info finding, the sixth of the thirteen.
_HADOLINT_AT = 5
_HADOLINT_MODULE = (
    "automated_security_helper.plugin_modules.ash_hadolint_plugins.hadolint_scanner"
)
_NO_TABLE = "every SARIF 'note' is reported as LOW"


def _hadolint_entries() -> list[Any]:
    return json.loads(_HADOLINT_JSON.read_text(encoding="utf-8"))


def _hadolint_levels(work: Path, outputs: list[str]) -> tuple[Any, list[str]]:
    """The table the levels pass gives for one JSON run per element of *outputs*,
    and the warnings it logged."""
    module = importlib.import_module(_HADOLINT_MODULE)
    source, output = work / "src", work / "out"
    for directory in (source, output):
        directory.mkdir()
    scanner = module.HadolintScanner(
        context=_trusted_context(source, output, output / "converted"),
        config=module.HadolintScannerConfig(
            enabled=True, options=module.HadolintScannerConfigOptions()
        ),
    )
    scanner.exit_code = 0
    answers = list(outputs)

    def run(argv: list[str], results_dir: Any, deadline: Any) -> dict[str, Any]:
        return {"stdout": answers.pop(0)}

    with ExitStack() as stack:
        stack.enter_context(patch.object(scanner, "_run_until", side_effect=run))
        log = stack.enter_context(patch.object(scanner, "_plugin_log"))
        table = scanner._hadolint_levels(
            ["hadolint"], [["Dockerfile"] for _ in outputs], work / "res", None
        )
    return table, [str(call.args[0]) for call in log.call_args_list]


def _the_levels_of(entries: list[Any]) -> dict[str, str]:
    return {entry["code"]: entry["level"] for entry in entries}


def test_the_hadolint_capture_gives_a_level_for_every_code(
    work: Callable[[], Path],
) -> None:
    """The control of the cases below: thirteen entries, thirteen codes, no warning."""
    entries = _hadolint_entries()

    table, warnings = _hadolint_levels(work(), [json.dumps(entries)])

    assert table == _the_levels_of(entries)
    assert len(table) == 13
    assert warnings == []


_HADOLINT_ENTRY_CASES = [
    ("entry-number", 5),
    ("entry-null", None),
    ("entry-text", "x"),
    ("entry-list", []),
    ("code-number", {"code": 5, "level": "info"}),
    ("code-null", {"code": None, "level": "info"}),
    ("level-number", {"code": "SC2086", "level": 5}),
    ("level-null", {"code": "SC2086", "level": None}),
]


@pytest.mark.parametrize(
    ("name", "bad"),
    _HADOLINT_ENTRY_CASES,
    ids=[name for name, _ in _HADOLINT_ENTRY_CASES],
)
def test_one_bad_hadolint_entry_costs_only_the_level_of_its_own_code(
    name: str, bad: Any, work: Callable[[], Path]
) -> None:
    entries = _hadolint_entries()
    owed = _the_levels_of(entries)
    del owed["SC2086"]
    entries[_HADOLINT_AT] = bad

    table, warnings = _hadolint_levels(work(), [json.dumps(entries)])

    assert table == owed, name
    assert warnings == [], name


_HADOLINT_REPORT_CASES = [
    ("not-a-list", "{}", "its output was not a list"),
    ("null", "null", "its output was not a list"),
    ("text", '"x"', "its output was not a list"),
    ("not-json", "not json " + BAD, "its output could not be read"),
    (
        "truncated",
        '[{"code": "' + BAD + '", "level": ',
        "its output could not be read",
    ),
]


@pytest.mark.parametrize(
    ("name", "stdout", "reason"),
    _HADOLINT_REPORT_CASES,
    ids=[name for name, _, _ in _HADOLINT_REPORT_CASES],
)
def test_a_hadolint_report_that_cannot_be_read_costs_the_table_and_says_so(
    name: str, stdout: str, reason: str, work: Callable[[], Path]
) -> None:
    table, warnings = _hadolint_levels(work(), [stdout])

    assert table is None, name
    assert len(warnings) == 1, name
    assert reason in warnings[0], name
    assert _NO_TABLE in warnings[0], name
    assert BAD not in warnings[0], name


def test_a_second_run_that_cannot_be_read_costs_the_table_of_the_first_too(
    work: Callable[[], Path],
) -> None:
    """One table is built from every chunk's run; a run that fails to read leaves no
    table, and every note stays LOW. The findings are not part of this pass."""
    good = json.dumps(_hadolint_entries())

    table, warnings = _hadolint_levels(work(), [good, "not json"])

    assert table is None
    assert len(warnings) == 1
    assert _NO_TABLE in warnings[0]


def test_an_empty_hadolint_report_is_an_empty_table_and_no_warning(
    work: Callable[[], Path],
) -> None:
    table, warnings = _hadolint_levels(work(), [""])

    assert table == {}
    assert warnings == []


# --------------------------------------------------------------------------- #
# F05: gitleaks's re-scan report
# --------------------------------------------------------------------------- #

_GITLEAKS_SARIF = TEST_DATA / "scanners" / "gitleaks" / "gitleaks-8.30.1.sarif"

#: The sentence of ``results_unreadable`` for a re-scan report: it names that report,
#: not the first run's results file, which was read.
_RESCAN_UNREADABLE = (
    "its re-scan report is not SARIF ASH can read, so its findings could not be graded"
)


def _rescan_by(work: Path, text: Optional[bytes]) -> tuple[Any, Any]:
    """The scanner and what its re-scan reader gives for a report file holding *text*,
    or for a re-scan that leaves no report when *text* is None."""
    module = importlib.import_module(f"{BUILTIN}.gitleaks_scanner")
    scanner = module.GitleaksScanner(
        context=_context(work), config=module.GitleaksScannerConfig()
    )
    report = work / "rescan.sarif"
    rescan_dir = work / "rescan"
    rescan_dir.mkdir()

    def run(**kwargs: Any) -> dict[str, Any]:
        if text is not None:
            report.write_bytes(text)
        return {"returncode": 0}

    command = ["gitleaks", "dir", f"--report-path={report.as_posix()}", "."]
    with patch.object(scanner, "_run_subprocess", side_effect=run):
        data = scanner._run_rescan(command, work, ".", report, rescan_dir, None)
    return scanner, data


def _rescan(work: Path, text: Optional[bytes]) -> Any:
    """What the re-scan reader gives for a report file holding *text*, or for a re-scan
    that leaves no report when *text* is None."""
    return _rescan_by(work, text)[1]


def test_a_rescan_report_with_results_is_read_whole(work: Callable[[], Path]) -> None:
    text = _GITLEAKS_SARIF.read_bytes()

    data = _rescan(work(), text)

    assert data == json.loads(text)
    assert data["runs"][0]["results"]


@pytest.mark.parametrize(
    "text", [b"", b" \n\t ", b"null"], ids=["empty", "blank", "null"]
)
def test_an_empty_rescan_report_is_refused_and_says_so(
    text: bytes, work: Callable[[], Path]
) -> None:
    """``null`` holds nothing, as the template reads a file of it."""
    with pytest.raises(ScannerError, match="empty report") as refusal:
        _rescan(work(), text)

    assert refusal.value.reason is not None
    assert refusal.value.reason.code == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize("text", [b"{}", b'{"runs": []}'], ids=["object", "no-runs"])
def test_a_rescan_report_with_no_run_is_refused_and_says_so(
    text: bytes, work: Callable[[], Path]
) -> None:
    with pytest.raises(ScannerError, match="holds no SARIF run") as refusal:
        _rescan(work(), text)

    assert refusal.value.reason is not None
    assert refusal.value.reason.code == ReasonCode.RESULTS_NO_RUN


@pytest.mark.parametrize(
    "text",
    [
        b"[]",
        b'"x"',
        b"5",
        b'{"runs": null}',
        b'{"runs": "x"}',
        b'{"runs": 1}',
        b'{"runs": {"a": 1}}',
    ],
    ids=[
        "list",
        "text",
        "number",
        "runs-null",
        "runs-text",
        "runs-number",
        "runs-object",
    ],
)
def test_a_rescan_report_that_is_not_a_sarif_log_is_refused_and_says_so(
    text: bytes, work: Callable[[], Path]
) -> None:
    """The template says ``results_unreadable`` for each. These were reports with no
    run here, so the same bytes had two reasons."""
    with pytest.raises(ScannerError, match="is not SARIF ASH can read") as refusal:
        _rescan(work(), text)

    assert refusal.value.reason == FailureReason(
        ReasonCode.RESULTS_UNREADABLE, _RESCAN_UNREADABLE
    )


def test_a_rescan_report_that_is_not_json_is_refused_and_quotes_nothing(
    work: Callable[[], Path],
) -> None:
    with pytest.raises(ScannerError, match="is not valid JSON") as refusal:
        _rescan(work(), b"{not json " + BAD.encode("utf-8"))

    assert BAD not in str(refusal.value)
    assert refusal.value.reason == FailureReason(
        ReasonCode.RESULTS_UNREADABLE, _RESCAN_UNREADABLE
    )


def test_a_rescan_report_that_is_not_utf8_is_read_and_the_repair_is_noted(
    work: Callable[[], Path],
) -> None:
    """The template reads such a file, as the tool meant it, and notes that it did. The
    re-scan refused it, so the one finding that report held was lost for bytes ASH
    reads in every other report."""
    report = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "gitleaks"}},
                "properties": {"note": "@@BAD@@"},
                "results": [],
            }
        ],
    }
    document = json.dumps(report).encode("utf-8").replace(b"@@BAD@@", b"\x80")

    scanner, data = _rescan_by(work(), document)

    assert data["runs"][0]["results"] == []
    noted = scanner.output_ingest_record
    assert noted is not None
    assert [change["code"] for change in noted["changes"]] == ["bytes_not_utf8"]


def test_a_rescan_report_that_begins_with_a_byte_order_mark_is_read(
    work: Callable[[], Path],
) -> None:
    """json refuses the mark, so a report the template reads was ``not valid JSON``."""
    text = _GITLEAKS_SARIF.read_bytes()

    data = _rescan(work(), b"\xef\xbb\xbf" + text)

    assert data == json.loads(text)


def test_a_rescan_report_nested_deeper_than_the_decoder_reads_is_not_called_invalid(
    work: Callable[[], Path],
) -> None:
    """The document is valid JSON, so the refusal does not say it is not."""
    with pytest.raises(ScannerError, match="nested deeper than ASH reads") as refusal:
        _rescan(work(), b"[" * 100_000 + b"]" * 100_000)

    assert "not valid JSON" not in str(refusal.value)
    assert refusal.value.reason == FailureReason(
        ReasonCode.RESULTS_UNREADABLE, _RESCAN_UNREADABLE
    )


_A_TOOL = '"tool": {"driver": {"name": "gitleaks"}}'


@pytest.mark.parametrize(
    "text",
    [
        b'{"runs": [1]}',
        b'{"runs": ["x"]}',
        b'{"runs": [null]}',
        b'{"runs": [[]]}',
        b'{"runs": [{"results": []}, 1]}',
        b'{"runs": [{"results": 5}]}',
        b'{"runs": [{"results": "x"}]}',
        b'{"runs": [{"results": {}}]}',
        b'{"runs": [{"results": false}]}',
        b'{"runs": [{"results": []}, {"results": 5}]}',
        ('{"runs": [{' + _A_TOOL + ', "results": 5}]}').encode(),
        ('{"runs": [{' + _A_TOOL + ', "results": {}}]}').encode(),
    ],
    ids=[
        "run-number",
        "run-text",
        "run-null",
        "run-list",
        "run-number-after-a-run",
        "results-number",
        "results-text",
        "results-empty-object",
        "results-false",
        "results-number-after-a-run",
        "results-number-in-a-run-with-a-tool",
        "results-empty-object-in-a-run-with-a-tool",
    ],
)
def test_a_rescan_report_with_a_run_the_merge_cannot_read_is_refused_and_says_so(
    text: bytes, work: Callable[[], Path]
) -> None:
    """The merge raised on most of these (the row was ``ERROR`` with no reason) and
    skipped an empty ``results`` with nothing said, so the findings the ignore file
    hides went unreported and the row graded on the first run's alone. The refusal is
    the template's for the same document: not SARIF ASH can read."""
    with pytest.raises(ScannerError, match="is not SARIF ASH can read") as refusal:
        _rescan(work(), text)

    assert refusal.value.reason == FailureReason(
        ReasonCode.RESULTS_UNREADABLE, _RESCAN_UNREADABLE
    )


@pytest.mark.parametrize(
    "text",
    [
        b'{"runs": [{"results": []}]}',
        b'{"runs": [{"tool": {}, "results": []}]}',
    ],
    ids=["no-tool", "no-driver"],
)
def test_a_rescan_report_with_a_run_that_names_no_tool_is_refused(
    text: bytes, work: Callable[[], Path]
) -> None:
    """gitleaks writes the tool into every run, and the template refuses a run without
    one as not SARIF ASH can read."""
    with pytest.raises(ScannerError, match="is not SARIF ASH can read") as refusal:
        _rescan(work(), text)

    assert refusal.value.reason == FailureReason(
        ReasonCode.RESULTS_UNREADABLE, _RESCAN_UNREADABLE
    )


@pytest.mark.parametrize(
    "text",
    [
        ('{"runs": [{' + _A_TOOL + "}]}").encode(),
        ('{"runs": [{' + _A_TOOL + ', "results": null}]}').encode(),
        ('{"runs": [{' + _A_TOOL + ', "results": []}]}').encode(),
    ],
    ids=["no-results", "results-null", "results-empty"],
)
def test_a_rescan_report_with_a_run_that_found_nothing_is_read_whole(
    text: bytes, work: Callable[[], Path]
) -> None:
    assert _rescan(work(), text) == json.loads(text)


def test_a_rescan_report_larger_than_ash_reads_is_refused_and_quotes_nothing(
    work: Callable[[], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The template refuses a results file past its limit rather than read it without
    bound, and so does the re-scan, which read a report of any size."""
    from automated_security_helper.base import scanner_plugin

    monkeypatch.setattr(scanner_plugin, "_RESULTS_FILE_READ_LIMIT", 256)
    padded = {"runs": [{"tool": {"driver": {"name": BAD}}, "padding": "x" * 1024}]}

    with pytest.raises(ScannerError, match="larger than ASH reads") as refusal:
        _rescan(work(), json.dumps(padded).encode("utf-8"))

    assert BAD not in str(refusal.value)
    assert refusal.value.reason is not None
    assert refusal.value.reason.code == ReasonCode.RESULTS_TOO_LARGE


def test_a_rescan_that_leaves_no_report_is_still_a_failed_rescan(
    work: Callable[[], Path],
) -> None:
    with pytest.raises(ScannerError, match="it wrote no report") as refusal:
        _rescan(work(), None)

    assert refusal.value.reason is not None
    assert refusal.value.reason.code == ReasonCode.RESCAN_FAILED


# --------------------------------------------------------------------------- #
# F33: the MCP client config files mcp-config reads
# --------------------------------------------------------------------------- #

_MCP_DIR = TEST_DATA / "mcp_config"
#: The files of one scan: the violating fixture of four of the ten clients.
_MCP_FILES = {
    ".mcp.json": _MCP_DIR / "claude_code" / "violating" / ".mcp.json",
    ".cursor/mcp.json": _MCP_DIR / "cursor" / "violating" / ".cursor" / "mcp.json",
    ".vscode/mcp.json": _MCP_DIR / "vscode" / "violating" / ".vscode" / "mcp.json",
    ".codex/config.toml": _MCP_DIR / "codex" / "violating" / ".codex" / "config.toml",
}

#: What replaces one of those files: the file, the bytes, and the reason the note
#: must give when it is not the same for every client.
_MCP_UNREADABLE = [
    (
        "json-truncated",
        ".vscode/mcp.json",
        b'{"servers": {"s": {"command": "' + BAD.encode("utf-8") + b'", "args": [',
    ),
    ("json-not-json", ".mcp.json", b"this is not json " + BAD.encode("utf-8")),
    ("json-not-utf-8", ".cursor/mcp.json", b'\xff\xfe{"mcpServers": {}}'),
    ("json-too-large", ".vscode/mcp.json", b" " * (MAX_CONFIG_BYTES + 1)),
    ("json-too-deep", ".mcp.json", b"[" * 200 + b"]" * 200),
    (
        "toml-unterminated",
        ".codex/config.toml",
        b'[mcp_servers.s\ncommand = "' + BAD.encode("utf-8") + b'"\n',
    ),
    ("toml-not-utf-8", ".codex/config.toml", b"\xff\xfe[mcp_servers.s]\n"),
]


def _mcp_scan(
    work: Path, replace: Optional[tuple[str, bytes]] = None, odd: Any = None
) -> tuple[SarifReport, list[str]]:
    """Scan the four files, with one of them replaced by *replace*'s bytes, or with a
    server *odd* added to the first. Returns the report and the notes it carries."""
    module = importlib.import_module(f"{BUILTIN}.mcp_config_scanner")
    context = _context(work)
    paths: list[str] = []
    for display, fixture in _MCP_FILES.items():
        target = context.source_dir / display
        target.parent.mkdir(parents=True, exist_ok=True)
        data = fixture.read_bytes()
        if replace is not None and replace[0] == display:
            data = replace[1]
        if display == ".mcp.json" and odd is not None:
            document = json.loads(data.decode("utf-8"))
            document["mcpServers"]["odd"] = odd
            data = json.dumps(document, indent=2).encode("utf-8")
        target.write_bytes(data)
        paths.append(str(target))
    scanner = module.McpConfigScanner(
        context=context,
        config=module.McpConfigScannerConfig(
            options=module.McpConfigScannerConfigOptions(require_local=True)
        ),
    )
    with patch.object(module, "scan_set", lambda **kwargs: list(paths)):
        report = scanner.scan(target=context.source_dir, target_type="source")
    assert isinstance(report, SarifReport), f"the scan returned {report!r}"
    description = report.runs[0].invocations[0].exitCodeDescription or ""
    return report, [line for line in description.split("\n") if line]


def _found(report: SarifReport) -> list[tuple[str, str, str]]:
    """What the scan found, as (file, rule, server) for each result."""
    found = []
    for result in report.runs[0].results:
        location = result.locations[0].physicalLocation.root
        found.append(
            (
                str(location.artifactLocation.uri),
                str(result.ruleId),
                str(getattr(result.properties, "mcp_server_pointer", "")),
            )
        )
    return sorted(found)


def test_the_mcp_fixtures_are_read_whole_and_noted_as_nothing(
    work: Callable[[], Path],
) -> None:
    """The control of the cases below: every file reads, and each holds findings."""
    report, notes = _mcp_scan(work())

    assert notes == []
    assert {uri for uri, _, _ in _found(report)} == set(_MCP_FILES)


@pytest.mark.parametrize(
    ("name", "display", "data"),
    _MCP_UNREADABLE,
    ids=[name for name, _, _ in _MCP_UNREADABLE],
)
def test_a_config_file_that_cannot_be_read_costs_that_file_and_is_named(
    name: str, display: str, data: bytes, work: Callable[[], Path]
) -> None:
    whole, _ = _mcp_scan(work())
    owed = [found for found in _found(whole) if found[0] != display]

    report, notes = _mcp_scan(work(), replace=(display, data))

    assert _found(report) == owed, name
    assert len(owed) < len(_found(whole)), name
    assert len(notes) == 1, notes
    assert notes[0].startswith(f"{display}: skipped, "), notes
    assert BAD not in notes[0], notes
    assert BAD not in report.model_dump_json(), name


_ODD_SERVERS = [
    ("args-number", {"command": "npx", "args": 5}),
    ("args-object", {"command": "npx", "args": {"a": 1}}),
    # The bad value sits in a member that is not text; the member that is text is an
    # argument the report may name, like any other.
    ("args-members-not-text", {"command": "npx", "args": [{"a": BAD}, None, "-y"]}),
    ("env-list", {"command": "/x", "env": ["A=1"]}),
    ("env-value-object", {"command": "/x", "env": {"API_KEY": {"a": BAD}}}),
    ("command-number", {"command": 5, "args": [BAD]}),
    ("command-list", {"command": ["sudo", BAD]}),
    ("url-number", {"url": 5}),
    ("url-list", {"url": ["http://x.example.com", BAD]}),
    ("headers-text", {"url": "http://x.example.com", "headers": BAD}),
    ("type-number", {"url": "http://x.example.com", "type": 5}),
    ("entry-number", 5),
    ("entry-null", None),
    ("entry-text", BAD),
    ("entry-list", [BAD]),
]


@pytest.mark.parametrize(
    ("name", "odd"), _ODD_SERVERS, ids=[name for name, _ in _ODD_SERVERS]
)
def test_one_server_with_a_field_of_the_wrong_type_costs_no_other_server(
    name: str, odd: Any, work: Callable[[], Path]
) -> None:
    """The scan reads the same servers it read before, whatever the odd server holds,
    and no value of the odd server is written into the report."""
    base, base_notes = _mcp_scan(work(), odd={"command": "/bin/true"})
    owed = [
        found for found in _found(base) if not found[2].endswith("/odd")
    ]  # the servers every case shares

    report, notes = _mcp_scan(work(), odd=odd)

    others = [found for found in _found(report) if not found[2].endswith("/odd")]
    assert others == owed, name
    assert notes == base_notes == [], name
    assert BAD not in report.model_dump_json(), name
