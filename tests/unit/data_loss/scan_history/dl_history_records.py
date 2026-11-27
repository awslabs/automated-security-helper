"""Builders for the scan-history data-loss suites.

Records are plain dicts shaped as ``scan_history.build_run_record`` writes them;
nothing here starts a process or reaches the network. Import by dotted path:

    from tests.unit.data_loss.scan_history.dl_history_records import run_record
"""

import json
from pathlib import Path
from typing import Any, Optional

from tests.unit.data_loss.dl_kit.dl_mutations import json_text, write_bytes, write_text


def record_id(second: int, token: str = "0123456789ab") -> str:
    """A report id whose start second is *second* after 2026-11-01 00:00:00."""
    return f"ASH-2026110100{second:04d}-{token}"


FUTURE_ID = "ASH-20991231235959-0123456789ab"


def finding_row(index: int) -> dict:
    """A finding row ``scan_history`` admits, with an id distinct per *index*."""
    base = json.dumps(
        {"file": f"src/f{index}.py", "rule": f"B10{index}", "scanner": "bandit"},
        sort_keys=True,
        separators=(",", ":"),
    )
    return {
        "id": f"bandit-B10{index}-{index:012x}",
        "scanner": "bandit",
        "rule_id": f"B10{index}",
        "severity": "LOW",
        "is_suppressed": False,
        "file_path": f"src/f{index}.py",
        "line_start": 3 + index,
        "line_end": 3 + index,
        "has_identity": True,
        "has_fingerprint_identity": False,
        "identity_base": base,
        "identity_message": f"finding {index}",
        "source_report": None,
    }


def run_record(
    second: int,
    rows: int = 3,
    *,
    project_name: Optional[str] = "demo",
    workspace_project: Optional[str] = None,
    report_id: Optional[str] = None,
) -> dict:
    """A valid run record started *second* seconds into the fixture's day."""
    return {
        "record_version": 1,
        "report_id": report_id if report_id is not None else record_id(second),
        "generated_at": f"2026-11-01T00:{second // 60:02d}:{second % 60:02d}Z",
        "project_name": project_name,
        "workspace_project": workspace_project,
        "tool_version": "3.0.0",
        "coverage": {
            "expected_scanners": ["bandit"],
            "evaluated_scanners": ["bandit"],
            "ignore_file_exclusions": None,
            "incomplete": False,
            "scanner_results_recorded": True,
            "inputs_not_scanned": False,
        },
        "findings": [finding_row(index) for index in range(rows)],
    }


def history_dir(tmp_path: Path) -> Path:
    """``tmp_path / "history"``, made if missing."""
    directory = tmp_path / "history"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def write_record(
    directory: Path,
    record: Optional[dict] = None,
    *,
    text: Optional[str] = None,
    data: Optional[bytes] = None,
    name: Optional[str] = None,
) -> Path:
    """Write one record file: *data*, else *text*, else the JSON of *record*.
    The name defaults to the record's report id."""
    directory.mkdir(parents=True, exist_ok=True)
    if name is None:
        if record is None:
            raise ValueError("a name or a record is needed")
        name = f"{record['report_id']}.json"
    path = directory / name
    if data is not None:
        return write_bytes(path, data)
    return write_text(path, text if text is not None else json_text(record))


def write_history(tmp_path: Any, records: list) -> Path:
    """Write each record under ``tmp_path / "history"``; the history directory."""
    directory = history_dir(Path(tmp_path))
    for record in records:
        write_record(directory, record)
    return directory


DEEP_TEXT = "[" * 5000 + "]" * 5000
"""Text nested far past what a JSON parser reads before it gives up."""


def parse_overflows_on_deep_text(monkeypatch) -> str:
    """Make ``json.loads`` raise RecursionError for ``DEEP_TEXT``; return it.

    CPython 3.10 to 3.13 raise it for text nested that deep, and 3.14's
    stack-sized guard reads far deeper, so a row about that refusal would depend
    on the interpreter. Every other text is parsed as before.
    """
    real_loads = json.loads

    def loads(text, *args, **kwargs):
        if isinstance(text, str) and text == DEEP_TEXT:
            raise RecursionError("maximum recursion depth exceeded")
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", loads)
    return DEEP_TEXT


def new_run_results(report_id: str) -> Any:
    """The parsed results of a scan that ``scan_history.record_run`` records
    under *report_id*: one bandit finding, no filter, a comparable scan."""
    from automated_security_helper.utils.scan_results_file import (
        parse_full_scan_results,
    )

    payload = {
        "metadata": {
            "report_id": report_id,
            "project_name": "project",
            "changed_files_only": False,
            "expected_scanners": ["bandit"],
        },
        "scanner_results": {"bandit": {"status": "PASSED"}},
        "sarif": {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "bandit"}},
                    "results": [
                        {
                            "ruleId": "B101",
                            "message": {"text": "message for B101"},
                            "properties": {"issue_severity": "HIGH"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.py"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        },
    }
    return parse_full_scan_results(json.dumps(payload).encode("utf-8"))
