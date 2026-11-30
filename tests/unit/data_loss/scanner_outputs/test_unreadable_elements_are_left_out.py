# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One unreadable result is left out and every other result is kept.

A report that holds one result a scanner cannot read without guessing used to cost the
whole report: the SARIF model refused the one result and the scan ended in ERROR with
every finding of the run lost. Each scanner now reads its tool's report with isolation
on, and the scanners that build SARIF from the tool's own JSON isolate one element at a
time, so the result (or the component) that cannot be read is left out, counted and
named on the scanner's record, and the rest is read.

What this file owes, beside the format suites it extends:

1. A report with one unreadable result gives back every other result, for every SARIF
   format, and the record counts exactly one result left out at the place it was.
2. A part outside the results (the tool, the driver, the run) still refuses the report:
   isolation is for results and components only.
3. A run that left a result out is not a clean run: the invocation says it did not
   execute successfully, and the executor grades a PASSED row ERROR with the record's
   sentence while a FAILED row stays FAILED.
4. The converters that build SARIF from a tool's JSON (GuardDog, detect-secrets and
   cdk-nag's child answer) leave one unreadable finding out and keep the others.

Nothing here reads a value from the bad result: the record names a place and the kind of
error, never the text.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable
from unittest.mock import MagicMock, patch

import pytest
from pydantic import TypeAdapter, ValidationError

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_nag_scanner import (
    CfnNagScanner,
    CfnNagScannerConfig,
)
from automated_security_helper.utils.normalizers import get_normalized_filename
from tests.unit.data_loss.scanner_outputs.converters import (
    _GUARDDOG,
    _load,
    _read_guarddog,
)
from tests.unit.data_loss.scanner_outputs.formats import (
    FORMATS,
    Format,
    grid,
    read_unmutated,
    run_case,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    SARIF_CASES,
    Case,
    check_left_out,
    check_refused_and_named,
)

pytestmark = pytest.mark.unit

_BY_ID = {case.id: case for case in SARIF_CASES}

#: The result a SARIF level that is not one of the four the model knows breaks.
_LEVEL_INFO = _BY_ID["E-level-info"]

#: A driver with no name: a part outside the results, which no isolation answers.
_DRIVER_NAME_GONE = _BY_ID["M-driver-name-missing"]


def _executed_successfully(outcome: Any) -> list[Any]:
    """The ``executionSuccessful`` flag of every invocation of the report that sets it."""
    flags: list[Any] = []
    for run in (outcome.report or {}).get("runs") or []:
        for invocation in run.get("invocations") or []:
            if "executionSuccessful" in invocation:
                flags.append(invocation["executionSuccessful"])
    return flags


# --------------------------------------------------------------------------- #
# 1. Isolation drops exactly the unreadable result
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("fmt", "case"), grid(FORMATS, tuple(SARIF_CASES), {"left_out"})
)
def test_every_class_the_part_table_cannot_answer_leaves_one_result_out(
    fmt: Format, case: Case, work: Callable
):
    """Each case the shared table has no repair for (a level, a kind, a suppression, a
    required field, a type) loses its own result and no other, on every SARIF format."""
    check_left_out(run_case(fmt, case, work))


@pytest.mark.parametrize(("fmt", "case"), grid(FORMATS, (_LEVEL_INFO,), {"left_out"}))
def test_a_level_the_model_does_not_know_is_left_out_not_guessed(
    fmt: Format, case: Case, work: Callable
):
    """``info`` is not a SARIF level. A reader that mapped it to ``note`` would be
    guessing what the tool meant; the result is left out and counted instead."""
    trial = run_case(fmt, case, work)

    check_left_out(trial)
    assert trial.outcome.record is not None
    assert trial.outcome.record["left_out"] == 1
    assert trial.outcome.record["repaired"] == 0


@pytest.mark.parametrize(
    ("fmt", "case"), grid(FORMATS, (_DRIVER_NAME_GONE,), {"refused"})
)
def test_a_part_outside_the_results_still_refuses_the_report(
    fmt: Format, case: Case, work: Callable
):
    """Isolation is for the results of a run and the components of an SBOM. A driver
    with no name is not one of them, so the report is refused whole, with words that
    name the refusal and no result left out."""
    trial = run_case(fmt, case, work)

    check_refused_and_named(trial, fmt.refusal_for(trial.document))
    assert trial.outcome.record is None or trial.outcome.record["left_out"] == 0


# --------------------------------------------------------------------------- #
# 3a. A run that left a result out did not execute successfully
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(("fmt", "case"), grid(FORMATS, (_LEVEL_INFO,), {"left_out"}))
def test_a_run_that_left_a_result_out_does_not_say_it_succeeded(
    fmt: Format, case: Case, work: Callable
):
    _, clean = read_unmutated(fmt, work)
    assert True in _executed_successfully(clean), (
        "the control: the unmutated report is a successful run: "
        f"{_executed_successfully(clean)}"
    )

    trial = run_case(fmt, case, work)

    flags = _executed_successfully(trial.outcome)
    assert False in flags, f"{fmt.label}: no invocation says the run did not succeed"
    assert True not in flags, f"{fmt.label}: an invocation still says it succeeded"


# --------------------------------------------------------------------------- #
# 3b. The executor grades the row on what was left out
# --------------------------------------------------------------------------- #

_TEMPLATE = """Resources:
  MyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: placeholder-role
"""

_LOCATION = [
    {
        "physicalLocation": {
            "artifactLocation": {"uri": "aaa.yaml"},
            "region": {"startLine": 3},
        }
    }
]

_FINDING = {
    "ruleId": "F38",
    "level": "error",
    "message": {"text": "IAM policy allows *"},
    "locations": _LOCATION,
}

#: A result whose level the SARIF model does not know: the one result left out.
_UNREADABLE = {
    "ruleId": "F39",
    "level": "info",
    "message": {"text": "a note"},
    "locations": _LOCATION,
}


def _sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    document = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "cfn_nag", "rules": []}},
                "results": results,
            }
        ],
    }
    return {"stdout": json.dumps(document), "stderr": "", "returncode": 0}


def _row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: dict[str, Any]):
    """One executor row for a cfn-nag run of one template whose tool answers *response*.

    The record of what was left out is written by the scanner's own read of the answer;
    nothing here stands in for it.
    """
    source = tmp_path / "src"
    source.mkdir()
    (source / "aaa.yaml").write_text(_TEMPLATE, encoding="utf-8")
    output = tmp_path / "out"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )
    scanner = CfnNagScanner(context=context, config=CfnNagScannerConfig())
    served: list[str] = []

    def tool(command=None, **kwargs):
        parts = [str(part) for part in command or []]
        if "--input-path" in parts:
            results_dir = Path(
                parts[parts.index("--input-path") + 1]
            ).parent.parent.name
            normalized = get_normalized_filename("aaa.yaml")
            if results_dir == normalized or results_dir.endswith(f"_s{normalized}"):
                served.append("aaa.yaml")
                return dict(response)
        return {"stdout": "", "stderr": "no stand-in response", "returncode": 86}

    monkeypatch.setattr(
        "automated_security_helper.utils.subprocess_utils."
        "run_command_with_output_handling",
        tool,
    )
    with patch.object(
        CfnNagScanner, "validate_plugin_dependencies", autospec=True, return_value=True
    ):
        executor = ScannerExecutor(
            plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
        )
        (row,) = executor._execute_scanner(
            "cfn-nag", scanner, [{"path": context.source_dir, "type": "source"}]
        )
    assert served == ["aaa.yaml"], served
    return row


def test_the_control_a_clean_report_is_passed(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _sarif([]))

    assert row.status == ScannerStatus.PASSED, (row.status, row.errors)
    assert row.output_left_out is None


def test_a_result_left_out_of_an_otherwise_clean_report_is_not_passed(
    tmp_path, monkeypatch
):
    row = _row(tmp_path, monkeypatch, _sarif([_UNREADABLE]))

    assert row.status == ScannerStatus.ERROR, (row.status, row.errors)
    assert row.error_reason_code == ReasonCode.OUTPUT_LEFT_OUT
    assert row.output_left_out is not None
    assert row.output_left_out.left_out == 1
    assert row.error_reason == row.output_left_out.sentence
    assert row.error_reason.startswith("ASH left out 1 of the")


def test_a_failed_row_stays_failed_and_the_other_result_is_kept(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _sarif([_FINDING, _UNREADABLE]))

    assert row.status == ScannerStatus.FAILED, (row.status, row.errors)
    assert row.output_left_out is not None
    assert row.output_left_out.left_out == 1
    assert row.error_reason_code is None


def test_no_path_and_no_value_reaches_the_row(tmp_path, monkeypatch):
    row = _row(tmp_path, monkeypatch, _sarif([_UNREADABLE]))

    said = json.dumps(
        [
            row.error_reason,
            row.errors,
            row.output_left_out.model_dump(mode="json"),
        ]
    )
    assert str(tmp_path) not in said
    assert "a note" not in said
    assert "F39" in said, "the control: the record names the rule it left out"


# --------------------------------------------------------------------------- #
# 4. The converters that build SARIF from a tool's JSON
# --------------------------------------------------------------------------- #


def _a_validation_error() -> ValidationError:
    try:
        TypeAdapter(int).validate_python("not a number")
    except ValidationError as error:
        return error
    raise AssertionError("the planted error was not raised")


def test_guarddog_leaves_out_the_finding_the_model_refuses_and_keeps_the_rest(
    work: Callable, monkeypatch: pytest.MonkeyPatch
):
    from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
        guarddog_scanner,
    )

    read = _read_guarddog(verify=False)
    baseline = read(_load(*_GUARDDOG), work)
    assert not baseline.refused and baseline.record is None, baseline.describe()
    assert len(baseline.findings) >= 2, "the capture changed under this suite"

    real = guarddog_scanner._make_result
    calls = {"count": 0}

    def refuse_the_first(**fields: Any):
        calls["count"] += 1
        if calls["count"] == 1:
            raise _a_validation_error()
        return real(**fields)

    monkeypatch.setattr(guarddog_scanner, "_make_result", refuse_the_first)

    outcome = read(_load(*_GUARDDOG), work)

    assert not outcome.refused, outcome.describe()
    assert len(outcome.findings) == len(baseline.findings) - 1, outcome.describe()
    assert outcome.record is not None
    assert outcome.record["left_out"] == 1, outcome.record
    (element,) = outcome.record["elements"]
    assert element["action"] == "left_out"
    assert element["code"].startswith("result_unreadable"), element
    assert "not a number" not in json.dumps(outcome.record)


def test_the_cdk_nag_child_answer_leaves_out_the_one_item_the_model_refuses():
    from automated_security_helper.utils.cdk_nag_worker import _response_from

    good = {"ruleId": "AwsSolutions-S1", "message": {"text": "a finding"}}
    bad = {"ruleId": "AwsSolutions-S2", "message": {"text": "x"}, "level": "info"}

    response = _response_from({"results": {"AwsSolutions": [good, bad, good]}})

    kept = response.results["AwsSolutions"]
    assert len(kept) == 2
    assert response.ingest is not None
    assert response.ingest.left_out == 1
    (element,) = response.ingest.summary()["elements"]
    assert element["action"] == "left_out"
    assert element["pointer"] == "results/*/1", element


def _detect_secrets_scanner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from automated_security_helper.plugin_modules.ash_builtin.scanners import (
        detect_secrets_scanner as module,
    )
    from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
        DetectSecretsScanner,
        DetectSecretsScannerConfig,
    )

    monkeypatch.chdir(tmp_path)
    for name in ("source", "output", "work"):
        (tmp_path / name).mkdir()
    (tmp_path / "source" / "app.py").write_text("x = 1\n", encoding="utf-8")
    context = PluginContext(
        source_dir=tmp_path / "source",
        output_dir=tmp_path / "output",
        work_dir=tmp_path / "work",
        config=AshConfig(project_name="left-out"),
    )
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    scanner.dependencies_satisfied = True
    monkeypatch.setattr(scanner, "_pre_scan", lambda **_kwargs: True)
    secrets_collection_cls, _, _ = module._detect_secrets_api()
    scanner._secrets_collection = secrets_collection_cls()
    scanner._secrets_collection.root = context.source_dir
    work_dir = tmp_path / "results" / "source"
    work_dir.mkdir(parents=True)
    return scanner, context, module, work_dir


def _worker_answers(monkeypatch, module, work_dir: Path, answer: Any) -> None:
    from automated_security_helper.utils import subprocess_utils

    output = work_dir / module.WORKER_OUTPUT_FILE_NAME

    def _worker(**kwargs):
        output.write_text(json.dumps(answer), encoding="utf-8")
        return {"returncode": 0}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", _worker)


def _secrets_read(collection: Any) -> int:
    return sum(len(secrets) for secrets in collection.data.values())


def test_detect_secrets_leaves_out_the_entry_the_library_cannot_load(
    tmp_path, monkeypatch
):
    captured = _load("detect_secrets", "captured", "detect-secrets-worker-m0.json")
    kept = sum(len(secrets) for _, secrets in captured)
    assert kept >= 1, "the capture changed under this suite"

    def scan(base: Path, answer: Any):
        scanner, context, module, work_dir = _detect_secrets_scanner(base, monkeypatch)
        _worker_answers(monkeypatch, module, work_dir, answer)
        collection = scanner._scan_in_worker(
            baseline=None,
            scan_paths=[str(context.source_dir / "app.py")],
            scan_settings_dict={"plugins_used": [{"name": "AWSKeyDetector"}]},
            work_dir=work_dir,
            scan_timeout=60,
        )
        return scanner, collection

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    clean_scanner, clean = scan(clean_dir, captured)
    assert _secrets_read(clean) == kept
    assert clean_scanner._ingest_record.left_out == 0

    broken = json.loads(json.dumps(captured))
    broken[0][1].insert(0, "this entry is not a secret")
    broken_dir = tmp_path / "broken"
    broken_dir.mkdir()
    scanner, collection = scan(broken_dir, broken)

    assert _secrets_read(collection) == kept
    assert scanner._ingest_record.left_out == 1
    summary = scanner._ingest_record.summary()
    (element,) = summary["elements"]
    assert element["action"] == "left_out"
    assert element["code"].startswith("result_unreadable")
    assert "this entry is not a secret" not in json.dumps(summary)
