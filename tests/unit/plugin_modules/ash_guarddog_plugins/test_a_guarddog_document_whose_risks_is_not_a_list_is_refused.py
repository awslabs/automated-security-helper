# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A GuardDog document whose risks is not a list is a failed target, not a regraded one.

GuardDog's ``risks`` are the matches it correlated into a threat, each with the severity
it graded; its ``results`` object holds every match, the ones a risk used and the ones
none did. The converter took any ``risks`` that is not a list (an object, a string, a
number, ``false``, zero, an empty string, an empty object) as an empty one. It noted a
repair for the values that are not empty and nothing for the others, and then reported
every match a risk would have graded again as an uncorrelated one, at LOW, where the
risk gave it its own level.

Such a document is now refused where the scanner reads it, as the other output it cannot
use already is (output that is not JSON, JSON that is not an object, JSON with no
results object): the invocation is a failed target, and the scan raises once its report
is written. The refusal comes before the branch that keeps a document reporting errors,
so the converter is never handed one, and it raises if a caller hands it one anyway.
``verify`` prints a list of entries, each holding a ``result`` document of the same
shape: an entry whose ``risks`` is not a list fails the manifest's target and is not
converted, and the other entries' findings are still in the report. GuardDog reads
standard output, so none of the codes for a results file applies, and the failures reach
the row as one ``targets_failed`` reason built from the list of failed targets. A
``risks`` that is null, an empty list or missing is no risks, and the document is read as
it always was.

Each case drives GuardDog's own ``scan()`` through the scan phase's executor, with only
the tool's runner replaced by one that prints the given text. The captured document of a
suspicious package holds risks and the matches they correlate, so a refused document is
told from a regraded one by its findings: none, against the matches at LOW.
"""

from __future__ import annotations

import copy
import json
import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
    guarddog_scanner as guarddog_module,
)
from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
    GuardDogScanner,
    GuardDogScannerConfig,
    GuardDogScannerConfigOptions,
    convert_guarddog_scan_result,
)
from tests.unit.plugin_modules.override_scanner_runs import row_of

pytestmark = pytest.mark.unit

PluginContext.model_rebuild()

DATA = Path(__file__).resolve().parents[3] / "test_data" / "scanners" / "guarddog"
NPM_CLEAN_PACKAGE = DATA / "fixture_repo" / "npm_clean"

#: A scan of a suspicious package: its risks hold the severity GuardDog graded, and its
#: results hold the matches they correlate.
CAPTURE = json.loads(
    (DATA / "captured" / "scan_pypi_pypi_suspicious.json").read_text(encoding="utf-8")
)

#: What the row says when one of one target failed.
ONE_OF_ONE = "it failed on 1 of its 1 targets"

#: Why the scanner refuses such a document.
REASON = "printed JSON whose risks is not a list, so its matches cannot be graded"

#: What a document's ``risks`` can hold that is not a list.
RISKS_NOT_A_LIST = {
    "an_object": {"a": 1},
    "a_string": "text",
    "a_number": 5,
    "zero": 0,
    "true": True,
    "false": False,
    "an_empty_string": "",
    "an_empty_object": {},
}

#: A document with no risks to grade: null, an empty list, or no ``risks`` key at all.
NO_RISKS = {
    "null": {"risks": None},
    "an_empty_list": {"risks": []},
    "left_out": {},
}


class _HostPlatform:
    """The ``platform`` module as GuardDog's scanner sees it, with ``system`` pinned."""

    def __init__(self, system: str) -> None:
        self._system = system

    def system(self) -> str:
        return self._system

    def __getattr__(self, name: str) -> Any:
        return getattr(platform, name)


@pytest.fixture(autouse=True)
def _no_real_version_probe(monkeypatch):
    # The dependency check asks uv for GuardDog's version, which would download it;
    # construction only records the probe.
    monkeypatch.setattr(
        GuardDogScanner,
        "_get_uv_tool_version",
        lambda self, name, package_name=None: "3.2.0",
    )


@pytest.fixture(autouse=True)
def _a_supported_host(monkeypatch):
    """Run these tests as on Linux, whatever the host: GuardDog is not installed on
    Windows, and the scanner reports SKIPPED there."""
    monkeypatch.setattr(guarddog_module, "platform", _HostPlatform("Linux"))


def _npm_package(tmp_path: Path) -> Path:
    """A tree holding one npm package: one ``scan`` invocation."""
    source = tmp_path / "src"
    shutil.copytree(NPM_CLEAN_PACKAGE, source)
    return source


def _manifest(tmp_path: Path) -> Path:
    """A tree holding one pypi manifest and no package: one ``verify`` invocation."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    return source


def _row(tmp_path, monkeypatch, source, printed, **options):
    """The executor's row for a GuardDog run, and the scanner that made it.

    *printed* maps a mode (``scan`` or ``verify``) to the text GuardDog prints for it,
    on a run that exits 0. The runner stands in for ``_run_subprocess`` and leaves the
    text where the real one leaves a run's standard output.
    """
    output = tmp_path / "out"
    output.mkdir()
    scanner = GuardDogScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GuardDogScannerConfig(
            enabled=True, options=GuardDogScannerConfigOptions(**options)
        ),
    )

    def run(self, command, results_dir=None, **kwargs):
        mode = command[2]
        (Path(results_dir) / "GuardDogScanner.stdout.log").write_text(
            printed[mode], encoding="utf-8"
        )
        self.exit_code = max(self.exit_code or 0, 0)
        return {"returncode": 0}

    monkeypatch.setattr(GuardDogScanner, "_run_subprocess", run)
    monkeypatch.setattr(
        GuardDogScanner, "validate_plugin_dependencies", lambda self: True
    )
    return row_of(scanner, source, "guarddog", monkeypatch), scanner


def _verify_entry(result: dict) -> str:
    return json.dumps([{"dependency": "six", "result": result}])


def _says_one_target_failed(row) -> bool:
    return (row.error_reason_code, row.error_reason) == (
        ReasonCode.TARGETS_FAILED,
        ONE_OF_ONE,
    )


def _capture_with_risks(risks: Any) -> dict[str, Any]:
    """The captured document, copied, with its ``risks`` replaced."""
    document = copy.deepcopy(CAPTURE)
    document["risks"] = risks
    return document


def _written_results(scanner: GuardDogScanner) -> list[dict[str, Any]]:
    """The results of the report a scan wrote, which it does before a failed target
    raises. A failed target's row holds its failure and no findings, so the findings a
    scan kept are read from here."""
    report = (scanner.results_dir / "source" / "guarddog.sarif").read_text(
        encoding="utf-8"
    )
    return json.loads(report)["runs"][0]["results"]


@pytest.mark.parametrize("kind", sorted(RISKS_NOT_A_LIST))
def test_a_scan_document_whose_risks_is_not_a_list_fails_its_target(
    kind, tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps(_capture_with_risks(RISKS_NOT_A_LIST[kind]))},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        "npm scan of" in error and REASON in error for error in scanner.errors
    ), scanner.errors
    # The refused document is not converted: none of its matches is reported, at LOW or
    # at any other level.
    assert row.finding_count == 0, row.finding_count


@pytest.mark.parametrize("kind", sorted(RISKS_NOT_A_LIST))
def test_a_verify_entry_whose_risks_is_not_a_list_fails_its_manifest(
    kind, tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": _verify_entry(_capture_with_risks(RISKS_NOT_A_LIST[kind]))},
        verify=True,
        ecosystems=["pypi"],
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        "pypi verify of requirements.txt" in error and f"six: {REASON}" in error
        for error in scanner.errors
    ), scanner.errors
    assert row.finding_count == 0, row.finding_count


def test_a_verify_manifest_keeps_the_other_dependency_when_one_entry_is_refused(
    tmp_path, monkeypatch
):
    """The refused dependency is the manifest's one problem, it adds no finding, and the
    other dependency's findings are in the written report as they are when it is the
    only entry."""
    refused = {"dependency": "six", "result": _capture_with_risks({"a": 1})}
    kept = {"dependency": "requests", "result": CAPTURE}
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": json.dumps([refused, kept])},
        verify=True,
        ecosystems=["pypi"],
    )
    written = _written_results(scanner)

    alone = tmp_path / "alone"
    alone.mkdir()
    _, reference = _row(
        alone,
        monkeypatch,
        _manifest(alone),
        {"verify": json.dumps([kept])},
        verify=True,
        ecosystems=["pypi"],
    )
    expected = _written_results(reference)

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert any(
        "pypi verify of requirements.txt" in error and f"six: {REASON}" in error
        for error in scanner.errors
    ), scanner.errors
    assert len(expected) > 0, "the control run reported nothing for the kept entry"
    assert len(written) == len(expected), (len(written), len(expected))
    assert {result["properties"]["package_name"] for result in written} == {"requests"}


def test_a_document_that_reports_errors_and_has_bad_risks_is_refused_not_converted(
    tmp_path, monkeypatch
):
    """A document that reports errors is kept and converted by the reading step, so the
    refusal has to come before that branch: the failure names the risks and not the
    errors."""
    document = {"results": {}, "errors": {"rule-x": "yara failed"}, "risks": {"a": 1}}

    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps(document)},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert any(REASON in error for error in scanner.errors), scanner.errors
    assert not any("some rules did not run" in error for error in scanner.errors), (
        scanner.errors
    )


def test_control_the_capture_with_its_risks_as_a_list_is_not_refused(
    tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps(CAPTURE)},
    )

    assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)
    assert row.finding_count > 0, row.finding_count


@pytest.mark.parametrize("kind", sorted(NO_RISKS))
def test_control_a_document_whose_risks_is_null_or_empty_is_not_refused(
    kind, tmp_path, monkeypatch
):
    document = {"results": {}, "errors": {}, **NO_RISKS[kind]}

    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps(document)},
    )

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)


def test_control_a_verify_entry_whose_risks_is_a_list_is_not_refused(
    tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": _verify_entry(CAPTURE)},
        verify=True,
        ecosystems=["pypi"],
    )

    assert row.status != ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)
    assert row.finding_count > 0, row.finding_count


@pytest.mark.parametrize("kind", sorted(RISKS_NOT_A_LIST))
def test_the_converter_raises_for_a_document_it_is_handed_whose_risks_is_not_a_list(
    kind,
):
    """The reading step is what refuses such a document. A caller that skips it gets
    the refusal here, not a report whose correlated matches are graded lower."""
    with pytest.raises(ValueError, match="risks is not a list"):
        convert_guarddog_scan_result(
            _capture_with_risks(RISKS_NOT_A_LIST[kind]),
            uri_prefix="",
            ecosystem="pypi",
            include_capabilities=True,
            dependency=("six", "1.16.0"),
            manifest_uri="requirements.txt",
            manifest_line=3,
        )
