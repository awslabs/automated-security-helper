"""Fixture builders shared by the suppression data-loss tests (plain functions)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.schemas.sarif_schema_model import (
    ArtifactLocation,
    Location,
    Message,
    PhysicalLocation2,
    Region,
    Result,
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)
from automated_security_helper.utils import ash_lock
from automated_security_helper.utils.unknown_keys import TOLERATE_STORED_CONFIG


def stored_config_document() -> Dict[str, Any]:
    """A results-file config: three ignore paths and three exclusions."""
    return {
        "project_name": "stored",
        "global_settings": {
            "ignore_paths": [
                {"path": "build/", "reason": "build output"},
                {"path": "vendor/", "reason": "vendored code", "expires": "2099-12-31"},
                {"path": "docs/", "reason": "documentation", "expires": "2099-12-31"},
            ],
            "exclusions": [
                {"rule_id": "B101", "path": "tests/", "reason": "tests assert"},
                {"rule_id": "B602", "path": "tools/", "reason": "tool scripts"},
                {"rule_id": "B603", "path": "scripts/", "reason": "maintainer scripts"},
            ],
        },
    }


def stored_config(document: Dict[str, Any]) -> Tuple[AshConfig, List[str]]:
    """Validate ``document`` the way a stored config is read back."""
    notes: List[str] = []
    config = AshConfig.model_validate(document, context={TOLERATE_STORED_CONFIG: notes})
    return config, notes


def sarif_report(findings: Iterable[Tuple[str, str]]) -> SarifReport:
    """A report with one result per (rule id, uri)."""
    results = [
        Result(
            ruleId=rule_id,
            message=Message(text="finding"),
            locations=[
                Location(
                    physicalLocation=PhysicalLocation2(
                        artifactLocation=ArtifactLocation(uri=uri),
                        region=Region(startLine=2, endLine=2),
                    )
                )
            ],
        )
        for rule_id, uri in findings
    ]
    return SarifReport(
        version="2.1.0",
        runs=[
            Run(
                tool=Tool(driver=ToolComponent(name="Test Scanner", version="1.0")),
                results=results,
            )
        ],
    )


def plugin_context(tmp_path: Path, config: Optional[AshConfig] = None) -> PluginContext:
    source = tmp_path / "source"
    source.mkdir(exist_ok=True)
    output = tmp_path / "output"
    output.mkdir(exist_ok=True)
    if config is None:
        config = AshConfig(project_name="dl")
    return PluginContext(source_dir=source, output_dir=output, config=config)


def forget_warnings_already_said() -> None:
    """Start every warn-once receipt of the suppression pass empty, as a new process
    would have them. The reset is called, not looked for: if ash_lock no longer has
    it, the call raises and the test that asked for it fails."""
    ash_lock.forget_scan_receipts()


def remaining_uris(report: SarifReport) -> List[str]:
    """The artifact URIs of the results still in the report."""
    uris: List[str] = []
    for run in report.runs:
        for result in run.results or []:
            for location in result.locations or []:
                uris.append(location.physicalLocation.root.artifactLocation.uri)
    return uris
