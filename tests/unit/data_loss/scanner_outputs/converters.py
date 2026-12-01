# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The tools whose JSON ASH converts into SARIF itself.

npm audit, GuardDog, detect-secrets, actionlint and cdk-nag write JSON that is not
SARIF, and each scanner turns it into SARIF where it reads it. The one field the SARIF
model refuses (an advisory title that is null, a link that is "N/A", a line that is 0,
a file name that is not Unicode) used to cost the scanner every finding of the run.

Each format here starts from the tool's captured JSON (an authored report for cdk-nag,
whose report has no capture) and is read through the function the scanner converts it
with. The finding of a converter is identified by a key the cases of its format do not
change: the level for npm, the rule for GuardDog and actionlint, and the construct's
path for cdk-nag, where every finding of a validation report is ``Non-Compliant`` and a
rule's name is what the cases of the format rewrite. A key that many findings share
cannot say which finding a case lost, so a case of such a format that leaves an entry
out is held to the place its record names and the code it gives; one of cdk-nag is held
to the finding as well (``DocCase.lost``).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Optional

from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners.actionlint_scanner import (
    build_sarif,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    DetectSecretsScanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.npm_audit_scanner import (
    NpmAuditScanner,
)
from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
    convert_guarddog_scan_result,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.cdk_nag_wrapper import (
    _violations_from_validation_report,
)
from tests.unit.data_loss.scanner_outputs.documents import (
    AT_LEAST,
    DocCase,
    DocFormat,
    DocOutcome,
    Mutate,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    BAD,
    DROPPED,
    KEPT,
    LEFT_OUT,
    REFUSED,
    REWRITTEN,
    repaired,
)

TEST_DATA = Path(__file__).resolve().parents[3] / "test_data" / "scanners"


def _load(*parts: str) -> Any:
    return json.loads(TEST_DATA.joinpath(*parts).read_text(encoding="utf-8"))


def _new_record() -> Any:
    """An empty record of what a read repaired. Imported here and not at the top, so
    that a branch without the repair step still collects the suite and every case
    fails by its own assertion."""
    from automated_security_helper.schemas.scanner_output_ingest import IngestRecord

    return IngestRecord()


def _summary_on(report: SarifReport) -> Optional[dict[str, Any]]:
    """What a report says its scanner repaired: the summary on the invocation's
    notification, as it is written to the results file, or ``None``."""
    dumped = json.loads(report.model_dump_json(exclude_none=True))
    for run in dumped["runs"]:
        for invocation in run.get("invocations") or []:
            for note in invocation.get("toolExecutionNotifications") or []:
                summary = (note.get("properties") or {}).get("ash_output_ingest")
                if summary is not None:
                    return summary
    return None


def _setter(
    path: Callable[[Any], dict[str, Any]], field: str, value: Any, at: str
) -> Mutate:
    """A mutation that sets *field* of the part *path* finds to *value*, and says
    where it is as a record writes it."""

    def mutate(document: Any) -> str:
        path(document)[field] = value
        return at

    return mutate


def _deleter(path: Callable[[Any], dict[str, Any]], field: str, at: str) -> Mutate:
    def mutate(document: Any) -> str:
        del path(document)[field]
        return at

    return mutate


# --------------------------------------------------------------------------- #
# npm audit (F21 npm, F22 pnpm, F24 yarn 2+)
# --------------------------------------------------------------------------- #

_PACKAGE = "bootstrap"
_ADVISORY_ID = "GHSA-vc8w-jr9v-vj7f"


def _npm_via(document: Any) -> dict[str, Any]:
    via = document["vulnerabilities"][_PACKAGE]["via"][0]
    assert via["url"].endswith(_ADVISORY_ID), "the capture changed under this suite"
    return via


def _npm_entry_not_an_object(document: Any) -> str:
    document["vulnerabilities"][_PACKAGE] = BAD
    return "vulnerabilities/*"


_NPM_VIA = "vulnerabilities/*/via/0"


def _npm_cases() -> tuple[DocCase, ...]:
    cases = []
    for name, value in (("null", None), ("number", 5), ("list", ["a", "list"])):
        cases.append(
            DocCase(
                f"T-title-{name}",
                "T",
                _setter(_npm_via, "title", value, f"{_NPM_VIA}/title"),
                repaired(REWRITTEN, "title_not_text"),
                rule_id=_ADVISORY_ID,
            )
        )
    cases.append(
        DocCase(
            "M-title-missing",
            "M",
            _deleter(_npm_via, "title", f"{_NPM_VIA}/title"),
            KEPT,
        )
    )
    for name, value in (
        ("not-available", "N/A"),
        ("relative", "/advisories/GHSA-vc8w"),
        ("number", 5),
        ("list", ["https://a.example"]),
    ):
        cases.append(
            DocCase(
                f"U-url-{name}",
                "U",
                _setter(_npm_via, "url", value, f"{_NPM_VIA}/url"),
                repaired(DROPPED, "url_not_absolute"),
            )
        )
    cases.append(
        DocCase(
            "N-vulnerability-entry-not-an-object",
            "N",
            _npm_entry_not_an_object,
            LEFT_OUT,
            bad=BAD,
        )
    )
    return tuple(cases)


def _read_npm(document: Any, work: Callable[[], Path]) -> DocOutcome:
    try:
        report = NpmAuditScanner.convert_results(document, work())
    except ScannerError as error:
        return DocOutcome(refused=True, error=str(error))
    results = report.runs[0].results or []
    return DocOutcome(
        findings=[str(getattr(r.level, "value", r.level)) for r in results],
        record=_summary_on(report),
    )


def _advisories_of(raw: dict[str, Any]) -> Any:
    """The v1 ``advisories`` report a pnpm or yarn audit answers on stdout."""
    return json.loads(raw["stdout"])


def _first_advisory(document: Any) -> dict[str, Any]:
    return next(iter(document["advisories"].values()))


def _advisory_cases() -> tuple[DocCase, ...]:
    return (
        DocCase(
            "T-title-number",
            "T",
            _setter(_first_advisory, "title", 5, "advisories/*/title"),
            repaired(REWRITTEN, "title_not_text"),
        ),
        DocCase(
            "U-url-not-available",
            "U",
            _setter(_first_advisory, "url", "N/A", "advisories/*/url"),
            repaired(DROPPED, "url_not_absolute"),
        ),
    )


# --------------------------------------------------------------------------- #
# GuardDog (F27 scan, F28 verify)
# --------------------------------------------------------------------------- #

_GUARDDOG = ("guarddog", "captured", "scan_pypi_pypi_suspicious.json")
_HIT = "capability-network-lolbas"


def _risk(document: Any) -> dict[str, Any]:
    return document["risks"][0]


def _hit(document: Any) -> dict[str, Any]:
    return document["results"][_HIT][0]


def _risk_replaced(**fields: Any) -> Callable[[Any], dict[str, Any]]:
    def path(document: Any) -> dict[str, Any]:
        _risk(document).update(fields)
        return _risk(document)

    return path


def _file_path_instead_of_location(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        _risk(document).update(threat_location=None, file_path=value)
        return "risks/0/file_path"

    return mutate


def _risks_replaced(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        document["risks"] = value
        return "risks"

    return mutate


def _guarddog_risk_cases() -> tuple[DocCase, ...]:
    cases: list[DocCase] = []
    for name, value in (
        ("list", ["exec", "base64"]),
        ("object", {"a": 1}),
        ("fraction", 1.5),
        ("true", True),
    ):
        cases.append(
            DocCase(
                f"T-threat-code-{name}",
                "T",
                _setter(_risk, "threat_code", value, "risks/0/threat_code"),
                repaired(REWRITTEN, "field_not_text"),
                findings=AT_LEAST,
            )
        )
    cases.append(
        DocCase(
            "T-threat-code-integer",
            "T",
            _setter(_risk, "threat_code", 7, "risks/0/threat_code"),
            repaired(REWRITTEN, "number_as_text"),
            findings=AT_LEAST,
        )
    )
    for name, value in (("list", ["a"]), ("object", {"a": 1}), ("fraction", 2.5)):
        cases.append(
            DocCase(
                f"T-threat-description-{name}",
                "T",
                _setter(
                    _risk, "threat_description", value, "risks/0/threat_description"
                ),
                repaired(REWRITTEN, "field_not_text"),
                findings=AT_LEAST,
            )
        )
    cases.append(
        DocCase(
            "T-threat-description-false",
            "T",
            _setter(_risk, "threat_description", False, "risks/0/threat_description"),
            KEPT,
            findings=AT_LEAST,
        )
    )
    for name, value in (("integer", 5), ("list", ["setup.py"]), ("object", {"a": 1})):
        cases.append(
            DocCase(
                f"T-file-path-{name}",
                "T",
                _file_path_instead_of_location(value),
                repaired(REWRITTEN, "field_not_text"),
                findings=AT_LEAST,
            )
        )
    for name, value in (("integer", 5), ("text", "execution"), ("object", {"a": 1})):
        cases.append(
            DocCase(
                f"T-mitre-tactics-{name}",
                "T",
                _setter(_risk, "mitre_tactics", value, "risks/0/mitre_tactics"),
                repaired(DROPPED, "mitre_tactics_unreadable"),
                findings=AT_LEAST,
            )
        )
    # A risks value that is not a list cannot be graded: read as an empty list, every
    # match GuardDog correlated into a risk would be reported again at LOW.
    for name, value in (
        ("integer", 5),
        ("text", "text"),
        ("object", {"a": 1}),
        ("zero", 0),
        ("false", False),
        ("empty-text", ""),
        ("empty-object", {}),
    ):
        cases.append(
            DocCase(
                f"T-risks-{name}",
                "T",
                _risks_replaced(value),
                REFUSED,
                words="risks is not a list",
            )
        )
    cases.append(
        DocCase(
            "S-threat-location-lone-surrogate",
            "S",
            _setter(
                _risk,
                "threat_location",
                "setup" + chr(0xDCE9) + ".py:17",
                "risks/0",
            ),
            repaired(REWRITTEN, "text_not_unicode"),
            findings=AT_LEAST,
        )
    )
    return tuple(cases)


def _guarddog_hit_cases() -> tuple[DocCase, ...]:
    return (
        DocCase(
            "T-hit-message-object",
            "T",
            _setter(_hit, "message", {"x": 1}, "results/*/0/message"),
            repaired(REWRITTEN, "field_not_text"),
            findings=AT_LEAST,
        ),
        DocCase(
            "T-hit-code-list",
            "T",
            _setter(_hit, "code", ["a"], "results/*/0/code"),
            repaired(REWRITTEN, "field_not_text"),
            findings=AT_LEAST,
        ),
    )


def _read_guarddog(*, verify: bool) -> Callable[[Any, Callable[[], Path]], DocOutcome]:
    def read(document: Any, work: Callable[[], Path]) -> DocOutcome:
        record = _new_record()
        extra: dict[str, Any] = {}
        if verify:
            extra = {
                "dependency": ("six", "1.16.0"),
                "manifest_uri": "requirements.txt",
                "manifest_line": 3,
            }
        try:
            converted = convert_guarddog_scan_result(
                document,
                uri_prefix="pkg",
                ecosystem="pypi",
                include_capabilities=True,
                record=record,
                **extra,
            )
        except Exception as error:  # noqa: BLE001 -- a refusal is an outcome here
            return DocOutcome(refused=True, error=f"{type(error).__name__}: {error}")
        return DocOutcome(
            findings=[(result.ruleId,) for result in converted.results],
            record=record.summary(),
        )

    return read


# --------------------------------------------------------------------------- #
# detect-secrets (F20)
# --------------------------------------------------------------------------- #

_WORKER = ("detect_secrets", "captured", "detect-secrets-worker-m0.json")


def _secret_of(document: Any) -> dict[str, Any]:
    return document[0][1][0]


def _detect_secrets_cases() -> tuple[DocCase, ...]:
    cases: list[DocCase] = []
    for name, value in (("zero", 0), ("negative", -4), ("very-negative", -(10**6))):
        cases.append(
            DocCase(
                f"R-line-number-{name}",
                "R",
                _setter(_secret_of, "line_number", value, "line_number"),
                repaired(DROPPED, "region_line_unreadable"),
            )
        )
    for name, value in (("one", 1), ("seven", 7), ("huge", 2**40)):
        cases.append(
            DocCase(
                f"R-line-number-{name}",
                "R",
                _setter(_secret_of, "line_number", value, "line_number"),
                KEPT,
            )
        )
    return tuple(cases)


def _read_detect_secrets(document: Any, work: Callable[[], Path]) -> DocOutcome:
    record = _new_record()
    results = []
    for key, secrets in document:
        for secret in secrets:
            results.append(
                DetectSecretsScanner.build_secret_result(
                    finding_type=secret["type"],
                    uri=key,
                    line_number=secret["line_number"],
                    start_column=secret.get("ash_start_column"),
                    record=record,
                    pointer=("line_number",),
                )
            )
    return DocOutcome(
        findings=[(result.ruleId,) for result in results], record=record.summary()
    )


# --------------------------------------------------------------------------- #
# actionlint (F13)
# --------------------------------------------------------------------------- #

_ERROR = 3


def _lint_error(document: Any) -> dict[str, Any]:
    return document["errors"][_ERROR]


def _lint_errors_replaced(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        document["errors"] = value
        return "errors"

    return mutate


def _lint_error_replaced(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        document["errors"][_ERROR] = value
        return f"errors/{_ERROR}"

    return mutate


def _lint_errors_dropped(document: Any) -> str:
    del document["errors"]
    return "errors"


def _lint_without_the_path(document: Any) -> str:
    error = _lint_error(document)
    error["message"] = BAD
    del error["filepath"]
    return f"errors/{_ERROR}"


_LINE = f"errors/{_ERROR}/line"


def _actionlint_cases() -> tuple[DocCase, ...]:
    return (
        DocCase(
            "T-line-digits-as-text",
            "T",
            _setter(_lint_error, "line", "3", _LINE),
            repaired(REWRITTEN, "text_as_number"),
        ),
        DocCase(
            "R-line-negative",
            "R",
            _setter(_lint_error, "line", -1, _LINE),
            repaired(DROPPED, "region_line_unreadable"),
        ),
        DocCase("R-line-zero", "R", _setter(_lint_error, "line", 0, _LINE), KEPT),
        DocCase(
            "T-line-word",
            "T",
            _setter(_lint_error, "line", BAD, _LINE),
            REFUSED,
            words="has no integer line",
            bad=BAD,
        ),
        DocCase(
            "T-line-null",
            "T",
            _setter(_lint_error, "line", None, _LINE),
            REFUSED,
            words="has no integer line",
        ),
        DocCase(
            "M-line-missing",
            "M",
            _deleter(_lint_error, "line", _LINE),
            REFUSED,
            words="has no integer line",
        ),
        DocCase(
            "M-filepath-missing",
            "M",
            _lint_without_the_path,
            LEFT_OUT,
            bad=BAD,
        ),
        DocCase(
            "N-error-not-an-object",
            "N",
            _lint_error_replaced(BAD),
            LEFT_OUT,
            bad=BAD,
        ),
        DocCase(
            "N-errors-not-a-list",
            "N",
            _lint_errors_replaced({"a": BAD}),
            REFUSED,
            words="is not a JSON array",
            bad=BAD,
        ),
        DocCase(
            "M-errors-missing",
            "M",
            _lint_errors_dropped,
            REFUSED,
            words="'errors' key",
        ),
        DocCase(
            "M-errors-empty-on-exit-1",
            "M",
            _lint_errors_replaced([]),
            REFUSED,
            words="reported none",
        ),
    )


def _read_actionlint(document: Any, work: Callable[[], Path]) -> DocOutcome:
    record = _new_record()
    try:
        sarif = build_sarif(document, 1, record=record)
    except ScannerError as error:
        return DocOutcome(refused=True, error=str(error))
    results = sarif["runs"][0]["results"]
    return DocOutcome(
        findings=[(result["ruleId"],) for result in results], record=record.summary()
    )


# --------------------------------------------------------------------------- #
# cdk-nag (F18)
# --------------------------------------------------------------------------- #

_VIOLATIONS = 5
_VIOLATION = 2


def _violation(index: int) -> dict[str, Any]:
    return {
        "ruleName": f"AwsSolutions-S{index}",
        "description": f"a finding of rule {index}",
        "severity": "error",
        "violatingConstructs": [
            {"constructPath": f"Stack/Template/Resource{index}", "constructFqn": "x"}
        ],
    }


def _validation_report() -> dict[str, Any]:
    return {
        "version": "54.0.0",
        "title": "Validation Report",
        "pluginReports": [
            {
                "pluginName": "AwsSolutions",
                "conclusion": "failure",
                "violations": [_violation(index) for index in range(_VIOLATIONS)],
            }
        ],
    }


def _cdk_violation(document: Any) -> dict[str, Any]:
    return document["pluginReports"][0]["violations"][_VIOLATION]


def _cdk_at(field: str) -> str:
    return f"pluginReports/0/violations/{_VIOLATION}/{field}"


#: The key of the one finding the broken violation holds: its only construct's path,
#: which no case changes (a case that rewrites a rule's name or description changes the
#: rule). Every finding of a validation report is ``Non-Compliant``, so that is no key.
_CDK_LOST = (f"Stack/Template/Resource{_VIOLATION}",)


def _cdk_violation_replaced(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        document["pluginReports"][0]["violations"][_VIOLATION] = value
        return f"pluginReports/0/violations/{_VIOLATION}"

    return mutate


def _cdk_construct_replaced(value: Any) -> Mutate:
    def mutate(document: Any) -> str:
        _cdk_violation(document)["violatingConstructs"][0] = value
        # The record writes ``violatingConstructs`` as ``*``: the SARIF and CycloneDX
        # models define no such field, and a name the models do not define is written
        # as the tool's own key would be (scanner_output_ingest._TOOL_FIELDS lists
        # ``pluginReports``, ``violations`` and ``ruleName`` for cdk-nag, not this).
        return _cdk_at("*/0")

    return mutate


def _cdk_nag_cases() -> tuple[DocCase, ...]:
    return (
        DocCase(
            "T-rule-name-number",
            "T",
            _setter(_cdk_violation, "ruleName", 5, _cdk_at("ruleName")),
            repaired(REWRITTEN, "number_as_text"),
        ),
        DocCase(
            "T-rule-name-object",
            "T",
            _setter(_cdk_violation, "ruleName", {"a": 1}, _cdk_at("ruleName")),
            repaired(REWRITTEN, "field_not_text"),
        ),
        DocCase(
            "T-description-number",
            "T",
            _setter(_cdk_violation, "description", 7, _cdk_at("description")),
            repaired(REWRITTEN, "number_as_text"),
        ),
        DocCase(
            "T-description-list",
            "T",
            _setter(
                _cdk_violation, "description", ["a", "list"], _cdk_at("description")
            ),
            repaired(REWRITTEN, "field_not_text"),
        ),
        DocCase(
            "T-description-object",
            "T",
            _setter(_cdk_violation, "description", {"a": 1}, _cdk_at("description")),
            repaired(REWRITTEN, "field_not_text"),
        ),
        DocCase(
            "N-violation-not-an-object",
            "N",
            _cdk_violation_replaced(BAD),
            LEFT_OUT,
            bad=BAD,
            lost=_CDK_LOST,
        ),
        DocCase(
            "N-construct-not-an-object",
            "N",
            _cdk_construct_replaced(BAD),
            LEFT_OUT,
            bad=BAD,
            lost=_CDK_LOST,
        ),
        DocCase(
            "M-construct-path-missing",
            "M",
            _cdk_construct_replaced({"constructFqn": BAD}),
            LEFT_OUT,
            bad=BAD,
            lost=_CDK_LOST,
        ),
    )


def _read_cdk_nag(document: Any, work: Callable[[], Path]) -> DocOutcome:
    path = work() / "validation-report.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    record = _new_record()
    per_pack, failure = _violations_from_validation_report(path, record=record)
    if failure is not None:
        return DocOutcome(refused=True, error=str(failure))
    findings = [
        (finding.resource_id,) for pack in per_pack.values() for finding in pack
    ]
    return DocOutcome(findings=findings, record=record.summary())


# --------------------------------------------------------------------------- #
# The rows
# --------------------------------------------------------------------------- #

CONVERTER_FORMATS: tuple[DocFormat, ...] = (
    DocFormat(
        id="F13",
        name="actionlint",
        what="actionlint JSON on stdout, converted to SARIF",
        start=lambda: _load("actionlint", "actionlint-1.7.12-default.json"),
        read=_read_actionlint,
        cases=_actionlint_cases(),
    ),
    DocFormat(
        id="F18",
        name="cdk-nag",
        what="the CDK policy validation report of one template",
        start=_validation_report,
        read=_read_cdk_nag,
        cases=_cdk_nag_cases(),
    ),
    DocFormat(
        id="F20",
        name="detect-secrets",
        what="the detect-secrets worker's answer",
        start=lambda: _load(*_WORKER),
        read=_read_detect_secrets,
        cases=_detect_secrets_cases(),
    ),
    DocFormat(
        id="F21",
        name="npm-audit",
        what="npm audit JSON (npm 7+ vulnerabilities)",
        start=lambda: _load("npmaudit", "npm.json"),
        read=_read_npm,
        cases=_npm_cases(),
    ),
    DocFormat(
        id="F22",
        name="pnpm-audit",
        what="pnpm audit JSON (the v1 advisories shape)",
        start=lambda: _advisories_of(_load("npmaudit", "pnpm", "vuln.json")),
        read=_read_npm,
        cases=_advisory_cases(),
    ),
    DocFormat(
        id="F24",
        name="yarn-berry-audit",
        what="yarn 2+ audit JSON (the v1 advisories shape)",
        start=lambda: _advisories_of(_load("npmaudit", "yarn", "berry3-vuln.json")),
        read=_read_npm,
        cases=_advisory_cases(),
    ),
    DocFormat(
        id="F27",
        name="guarddog-scan",
        what="guarddog scan JSON",
        start=lambda: copy.deepcopy(_load(*_GUARDDOG)),
        read=_read_guarddog(verify=False),
        cases=_guarddog_risk_cases() + _guarddog_hit_cases(),
    ),
    DocFormat(
        id="F28",
        name="guarddog-verify",
        what="guarddog verify entry, placed on its manifest line",
        start=lambda: copy.deepcopy(_load(*_GUARDDOG)),
        read=_read_guarddog(verify=True),
        cases=_guarddog_risk_cases() + _guarddog_hit_cases(),
    ),
)
