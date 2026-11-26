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
from tests.unit.data_loss.dl_kit.dl_mutations import write_bytes, write_text

RESULTS_NAME = "ash_aggregated_results.json"
RULES = ["B101", "B105", "B602"]
ROWS = ["bandit", "semgrep", "checkov"]
REFUSED = ["lib/a.tar", "lib/b.tar", "lib/c.tar"]
PLUGIN = "example-plugin"
PLUGIN_IDS = [f"{PLUGIN}-p-1", f"{PLUGIN}-p-2", f"{PLUGIN}-p-3"]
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
