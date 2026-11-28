"""The per-target results file ASH writes, and which count keys it carries.

The progress views read ``severity_counts``, ``finding_count`` and ``status`` from
each scanner's ``scanners/<name>/<target>/ASH.ScanResults.json``. ASH writes that
file in ``ScanResultProcessor.process_container``, from the container a scan fills
in, and dumps only the fields the scan set. These cases build the containers a scan
builds, write the file through the processor and read back which keys it holds, so
what a reader can rely on is measured, not assumed: a SARIF container carries all
three counts, an SBOM container carries a finding count and a status and no
severity_counts, and a container that only has a status carries no count at all.
"""

import json
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.phases.scan_result_processor import (
    ScanResultProcessor,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerSeverityCount,
)
from automated_security_helper.models.scan_results_container import (
    ScanResultsContainer,
)
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import (
    CycloneDXReport,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "semgrep"}},
            "results": [
                {
                    "ruleId": "R1",
                    "level": "error",
                    "message": {"text": "a finding"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.py"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {"scanner_name": "semgrep"},
                }
            ],
        }
    ],
}

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {
            "type": "library",
            "name": "requests",
            "version": "2.19.1",
            "purl": "pkg:pypi/requests@2.19.1",
        }
    ],
}


@pytest.fixture
def context(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


def written_report(context, container, target):
    """Write *container* through the processor and read back its results file."""
    aggregated = AshAggregatedResults()
    aggregated.ash_config = context.config
    processor = ScanResultProcessor(plugin_context=context)
    processor.process_container(container, aggregated)
    path = (
        Path(context.output_dir)
        / "scanners"
        / container.scanner_name
        / target
        / "ASH.ScanResults.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))


def test_a_sarif_container_writes_its_counts_and_its_status(context):
    container = ScanResultsContainer(
        scanner_name="semgrep",
        target=context.source_dir,
        target_type="source",
        raw_results=SarifReport.model_validate(SARIF),
    )
    # What the executor assigns once it has graded the report.
    container.severity_counts = ScannerSeverityCount(high=1)
    container.finding_count = 1
    container.status = ScannerStatus.FAILED
    report = written_report(context, container, "source")
    assert set(report) == {
        "scanner_name",
        "target",
        "target_type",
        "finding_count",
        "severity_counts",
        "status",
    }
    assert report["finding_count"] == 1
    assert report["severity_counts"].get("high") == 1
    assert report["status"] == "FAILED"


def test_a_cyclonedx_container_writes_its_finding_count_and_status_only(context):
    container = ScanResultsContainer(
        scanner_name="syft",
        target=context.source_dir,
        target_type="source",
        raw_results=CycloneDXReport.model_validate(SBOM),
    )
    container.finding_count = 4
    container.status = ScannerStatus.FAILED
    report = written_report(context, container, "source")
    assert set(report) == {
        "scanner_name",
        "target",
        "target_type",
        "finding_count",
        "status",
    }
    assert "severity_counts" not in report
    assert report["finding_count"] == 4
    assert report["status"] == "FAILED"


def test_a_container_with_only_a_status_writes_no_count_at_all(context):
    # The shape of the container a run files when a scanner's run raised: no
    # target and no results, and a status.
    container = ScanResultsContainer(scanner_name="semgrep")
    container.status = ScannerStatus.ERROR
    report = written_report(context, container, "None")
    assert set(report) == {"scanner_name", "status", "raw_results"}
    assert report["status"] == "ERROR"
    assert report["raw_results"] is None
    assert "severity_counts" not in report
    assert "finding_count" not in report
