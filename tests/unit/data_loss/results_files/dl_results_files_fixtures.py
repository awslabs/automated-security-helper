"""A valid results document for the results-file read tests, and nothing that asserts.

The document holds three siblings of every kind a read can lose: findings in one
SARIF run, scanner rows, refused-input records and plugin report entries. Import
by dotted path:

    from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
        valid_results_document,
    )
"""

import copy
import json
from pathlib import Path
from typing import Any, Union

from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    with_value_at,
    write_bytes,
    write_text,
)

RESULTS_NAME = "ash_aggregated_results.json"
RULES = ["B101", "B105", "B602"]
ROWS = ["bandit", "semgrep", "checkov"]
REFUSED = ["lib/a.tar", "lib/b.tar", "lib/c.tar"]
PLUGIN = "example-plugin"
PLUGIN_IDS = [f"{PLUGIN}-p-1", f"{PLUGIN}-p-2", f"{PLUGIN}-p-3"]
NULL_RUN_TOOL = "semgrep"
URIS = ["a.py", "b.py", "c.py"]
LINES = [3, 7, 11]
MESSAGES = ["first finding", "middle finding", "last finding"]


def _result(index: int) -> dict:
    return {
        "ruleId": RULES[index],
        "level": "warning",
        "message": {"text": MESSAGES[index]},
        "properties": {"scanner_name": "bandit"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": URIS[index]},
                    "region": {"startLine": LINES[index]},
                }
            }
        ],
    }


def valid_results_document() -> dict:
    """A fresh results document that validates, with no warning."""
    document = json.loads(AshAggregatedResults().model_dump_json(by_alias=True))
    document["metadata"].update(
        {
            "project_name": "demo",
            "scan_source": ".",
            "changed_files_only": False,
            "expected_scanners": list(ROWS),
        }
    )
    document["scanner_results"] = {
        name: {"status": "PASSED", "finding_count": 1} for name in ROWS
    }
    document["converter_results"] = {
        "archive": {
            "refused_inputs": [
                {"path": path, "member": f"{path[4]}.js", "reason": "it is a link"}
                for path in REFUSED
            ]
        }
    }
    document["sarif"] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "bandit"}},
                "results": [_result(index) for index in range(3)],
            }
        ],
    }
    document["additional_reports"] = {
        PLUGIN: [
            {
                "id": "p-1",
                "title": "weak hash",
                "severity": "HIGH",
                "file_path": "a.py",
            },
            {
                "id": "p-2",
                "title": "plain text",
                "severity": "MEDIUM",
                "file_path": "b.py",
            },
            {
                "id": "p-3",
                "title": "old library",
                "severity": "LOW",
                "file_path": "c.py",
            },
        ]
    }
    return document


def with_a_run_whose_results_are(results: Any) -> dict:
    """The valid document with one more SARIF run in front of the findings' own,
    whose ``results`` member is *results*: None writes a null, [] an empty list.

    The findings, the scanner rows and the refused inputs are the valid document's,
    so a reader that keeps them has them to keep. The run in front carries a value
    in its properties that a message about it must not repeat."""
    document = valid_results_document()
    document["sarif"]["runs"].insert(
        0,
        {
            "tool": {"driver": {"name": NULL_RUN_TOOL}},
            "results": results,
            "properties": {"note": CANARY},
        },
    )
    return document


def null_and_empty_documents() -> tuple:
    """Two documents that differ in one member: the first run's ``results`` is
    null in the first and an empty list in the second."""
    null = with_a_run_whose_results_are(None)
    return null, with_value_at(null, "/sarif/runs/0/results", [])


def a_copy(document: Any) -> Any:
    return copy.deepcopy(document)


def write_results(path: Path, content: Union[dict, str, bytes]) -> Path:
    """Write *content* (a document, text or bytes) to *path*, making its folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        return write_bytes(path, content)
    if isinstance(content, str):
        return write_text(path, content)
    return write_text(path, json.dumps(content, indent=2) + "\n")


def sarif_results(model: AshAggregatedResults) -> list:
    """The first run's results as the plain JSON the model writes."""
    dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")
    return dumped["sarif"]["runs"][0]["results"]


def rule_ids(model: AshAggregatedResults) -> list:
    return [result["ruleId"] for result in sarif_results(model)]


def results_of_every_run(model: AshAggregatedResults) -> list:
    """Every SARIF result of the model, run after run, as the plain JSON the model
    writes. A run whose ``results`` is null holds none: ``exclude_none`` leaves the
    member out of the dump."""
    dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")
    return [
        result for run in dumped["sarif"]["runs"] for result in run.get("results", [])
    ]


def rule_ids_of_every_run(model: AshAggregatedResults) -> list:
    return [result["ruleId"] for result in results_of_every_run(model)]


def counts_of(model: AshAggregatedResults) -> dict:
    """What a reader counts from loaded results: the SARIF results over every run,
    the flat findings, the scanner rows and the refused inputs."""
    return {
        "results": len(results_of_every_run(model)),
        "findings": len(model.to_flat_vulnerabilities()),
        "rows": len(model.scanner_results),
        "refused": len(refused_paths(model)),
    }


def messages(model: AshAggregatedResults) -> list:
    return [result["message"]["text"] for result in sarif_results(model)]


def uris(model: AshAggregatedResults) -> list:
    return [
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in sarif_results(model)
    ]


def start_lines(model: AshAggregatedResults) -> list:
    return [
        result["locations"][0]["physicalLocation"]["region"]["startLine"]
        for result in sarif_results(model)
    ]


def row_names(model: AshAggregatedResults) -> list:
    return list(model.scanner_results)


def row_summary(model: AshAggregatedResults) -> list:
    return [
        (name, str(row.status.value), row.finding_count)
        for name, row in model.scanner_results.items()
    ]


def refused_paths(model: AshAggregatedResults) -> list:
    return [record.path for record in model.converter_results["archive"].refused_inputs]


def refused_summary(model: AshAggregatedResults) -> list:
    return [
        (record.path, record.member, record.reason)
        for record in model.converter_results["archive"].refused_inputs
    ]


def plugin_ids(flat: list) -> list:
    return [item.id for item in flat if getattr(item, "scanner", None) == PLUGIN]
