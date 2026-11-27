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
