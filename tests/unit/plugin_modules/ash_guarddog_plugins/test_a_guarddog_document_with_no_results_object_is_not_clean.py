# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A GuardDog document with no results object is a failed target, not a clean one.

GuardDog prints one JSON document for a package. Its ``results`` object maps each rule
to what the rule matched (``{}`` for a rule that matched nothing), beside ``errors`` and
``issues``, so the document of a clean package holds every rule with nothing in it. The
scanner read ``results`` with ``document.get("results") or {}`` and took any value that
is not an object as ``{}``. A document with no ``results`` at all (``{}``), or with a
list, a string or ``null`` there, therefore read as a package with nothing in it, and a
scan whose every document was one of those was ``PASSED``.

Such a document is now refused as the other output the scanner cannot use already is
(output that is not JSON, JSON that is not an object): the invocation is a failed
target, and the scan raises once its report is written. GuardDog reads standard output,
so none of the codes for a results file applies to it, and its failures reach the row as
one ``targets_failed`` reason built from the list of failed targets, not one code for
each failure. ``verify`` prints a list of entries, each holding a ``result`` document of
the same shape: an entry whose ``result`` has no results object is a dependency GuardDog
did not check, and fails the manifest's target the same way. (An entry that is not an
object, or whose ``result`` is not one, is a separate case this file does not pin.)

Each case drives GuardDog's own ``scan()`` through the scan phase's executor, with only
the tool's runner replaced by one that prints the given text. Controls: a document with
an empty results object is still clean, and so are the captured clean document and an
empty list from ``verify``; a document that reports errors keeps the failure that names
them.
"""

from __future__ import annotations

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
)
from tests.unit.plugin_modules.override_scanner_runs import row_of

pytestmark = pytest.mark.unit

PluginContext.model_rebuild()

DATA = Path(__file__).resolve().parents[3] / "test_data" / "scanners" / "guarddog"
NPM_CLEAN_PACKAGE = DATA / "fixture_repo" / "npm_clean"
CLEAN_CAPTURE = DATA / "captured" / "scan_npm_npm_clean.json"

#: What the row says when one of one target failed.
ONE_OF_ONE = "it failed on 1 of its 1 targets"

#: What GuardDog could print for a package that holds no results object.
SCAN_NO_RESULTS_OBJECT = {
    "an empty object": {},
    "a list in place of the results": {"results": [], "errors": {}},
    "a list that holds a value": {"results": [{"rule": "x"}], "errors": {}},
    "a string in place of the results": {"results": "x", "errors": {}},
    "null in place of the results": {"results": None, "errors": {}},
}

#: One dependency's ``verify`` entry, with a ``result`` that holds no results object.
VERIFY_NO_RESULTS_OBJECT = {
    "an empty result": {},
    "a list in place of the results": {"results": [], "errors": {}},
    "a string in place of the results": {"results": "x", "errors": {}},
    "null in place of the results": {"results": None, "errors": {}},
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


@pytest.mark.parametrize("kind", sorted(SCAN_NO_RESULTS_OBJECT))
def test_a_scan_document_with_no_results_object_fails_its_target(
    kind, tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps(SCAN_NO_RESULTS_OBJECT[kind])},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        "npm scan of" in error and "holds no results object" in error
        for error in scanner.errors
    ), scanner.errors


@pytest.mark.parametrize("kind", sorted(VERIFY_NO_RESULTS_OBJECT))
def test_a_verify_entry_with_no_results_object_fails_its_manifest(
    kind, tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": _verify_entry(VERIFY_NO_RESULTS_OBJECT[kind])},
        verify=True,
        ecosystems=["pypi"],
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 1)
    assert any(
        "pypi verify of requirements.txt" in error
        and "six: printed JSON that holds no results object" in error
        for error in scanner.errors
    ), scanner.errors


def test_the_control_a_document_with_an_empty_results_object_is_still_clean(
    tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps({"results": {}, "errors": {}})},
    )

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)


def test_the_control_the_captured_clean_document_is_still_clean(tmp_path, monkeypatch):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": CLEAN_CAPTURE.read_text(encoding="utf-8")},
    )

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)


def test_the_control_a_verify_entry_with_an_empty_results_object_is_still_clean(
    tmp_path, monkeypatch
):
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": _verify_entry({"errors": {}, "issues": 0, "results": {}})},
        verify=True,
        ecosystems=["pypi"],
    )

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)


def test_the_control_a_manifest_with_no_dependency_to_check_is_still_clean(
    tmp_path, monkeypatch
):
    """``verify`` prints an empty list for a manifest that lists nothing: no entry, so
    no result document that could lack a results object."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _manifest(tmp_path),
        {"verify": "[]"},
        verify=True,
        ecosystems=["pypi"],
    )

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.error_reason_code is None, (row.error_reason_code, row.error_reason)
    assert (scanner.targets_attempted, scanner.targets_failed) == (1, 0)


def test_the_control_a_document_that_reports_errors_keeps_the_failure_that_names_them(
    tmp_path, monkeypatch
):
    """The errors a document reports are the more useful words, and the document is
    already a failure, so its missing results object adds none of its own."""
    row, scanner = _row(
        tmp_path,
        monkeypatch,
        _npm_package(tmp_path),
        {"scan": json.dumps({"errors": {"rule-x": "yara failed"}})},
    )

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert _says_one_target_failed(row), (row.error_reason_code, row.error_reason)
    assert any("some rules did not run" in error for error in scanner.errors), (
        scanner.errors
    )
    assert not any("holds no results object" in error for error in scanner.errors), (
        scanner.errors
    )
