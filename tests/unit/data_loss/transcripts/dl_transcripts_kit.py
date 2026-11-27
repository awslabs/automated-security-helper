"""Builders for the transcript-file suites: valid recordings made from the one
committed fixture recording, so no digest is written into a test source.

Import by dotted path:

    from tests.unit.data_loss.transcripts.dl_transcripts_kit import transcript
"""

import copy
import json
from pathlib import Path
from typing import Any


def fixture_transcripts_dir() -> Path:
    """The committed fixture plugin's transcript directory (read only)."""
    return (
        Path(__file__).resolve().parents[2]
        / "plugin_conformance"
        / "fixture_plugin"
        / "transcripts"
    )


def donor_transcript() -> dict[str, Any]:
    """The one transcript of the committed fixture file."""
    document = json.loads(
        (fixture_transcripts_dir() / "transcripts.json").read_text(encoding="utf-8")
    )
    return document["transcripts"][0]


def transcript(id_: str, **changes: Any) -> dict[str, Any]:
    """A deep copy of the donor with this id and these changes."""
    result = copy.deepcopy(donor_transcript())
    result["id"] = id_
    result.update(copy.deepcopy(changes))
    return result


def transcript_file(*transcripts: dict[str, Any]) -> dict[str, Any]:
    """A whole transcript file document holding these transcripts."""
    return {
        "schema_version": 1,
        "transcripts": [copy.deepcopy(item) for item in transcripts],
        "unrecorded": [],
    }
