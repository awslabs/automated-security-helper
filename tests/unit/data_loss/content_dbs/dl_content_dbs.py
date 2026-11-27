"""Fixtures shared by the content-database data-loss modules.

Nothing here starts a process: the status probe is a function that answers with
the text the case gives it, and the caches are files written under tmp_path.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from automated_security_helper.utils import content_databases as cdb
from automated_security_helper.utils import content_db_staleness as staleness
from automated_security_helper.utils.content_databases import StalenessPolicy

UTC = timezone.utc
NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)


def ts(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def fresh() -> datetime:
    return NOW - timedelta(hours=1)


def stale(name: str) -> datetime:
    return NOW - cdb.get(name).max_age - timedelta(days=1)


def grype_status(db_file: Path) -> dict[str, Any]:
    return {
        "schemaVersion": "v6.1.9",
        "built": ts(fresh()),
        "path": str(db_file),
        "valid": True,
    }


TRIVY_VERSION: dict[str, Any] = {
    "Version": "0.69.3",
    "VulnerabilityDB": {
        "Version": 2,
        "NextUpdate": ts(fresh() + timedelta(days=1)),
        "UpdatedAt": ts(fresh()),
        "DownloadedAt": ts(fresh()),
    },
}

TRIVY_METADATA: dict[str, Any] = {
    "Version": 2,
    "NextUpdate": ts(fresh() + timedelta(days=1)),
    "UpdatedAt": ts(fresh()),
    "DownloadedAt": ts(fresh()),
}


class StubScanner:
    """The two hooks the assessment calls, and nothing else a mock could fake past."""

    def __init__(self, name: str, ctx: staleness.ProbeContext, entries: list):
        self.config = type("Config", (), {"name": name})()
        self._ctx = ctx
        self._entries = entries

    def content_databases_in_use(self):
        return self._entries

    def content_database_probe_context(self):
        return self._ctx


class _ProbeStandIn:
    """The process boundary replaced by a function that answers two commands.

    A command holding ``db`` is answered with the grype text and one holding
    ``version`` with the trivy text. Any other command is refused: it is kept in
    ``unknown`` and the call raises. The staleness measurer records every
    exception as the record's error, so ``assess`` also asserts ``unknown`` empty
    once the call is over.
    """

    def __init__(self, grype_text: str, trivy_text: str) -> None:
        self._grype_text = grype_text
        self._trivy_text = trivy_text
        self.seen: list[list[str]] = []
        self.unknown: list[list[str]] = []

    def __call__(self, command, **kwargs):
        self.seen.append(list(command))
        if "db" in command:
            text = self._grype_text
        elif "version" in command:
            text = self._trivy_text
        else:
            self.unknown.append(list(command))
            raise AssertionError(f"the probe stand-in does not know {list(command)}")
        return SimpleNamespace(returncode=0, stdout=text, stderr="")


def probe_answering(
    grype_text: str, trivy_text: str
) -> tuple[list[list[str]], Callable[..., Any]]:
    """A stand-in for the process boundary: ``(commands seen, function)``.

    ``grype db status`` is answered with *grype_text* and ``trivy version`` with
    *trivy_text*; nothing is started, and any other command is refused.
    """
    probe = _ProbeStandIn(grype_text, trivy_text)
    return probe.seen, probe


def build_scene(tmp_path: Path) -> tuple[staleness.ProbeContext, Path]:
    """A grype database file and a rules directory with a fresh fetch time.

    Returns the probe context and the grype database file.
    """
    grype_cache = tmp_path / "grype-cache" / "6"
    grype_cache.mkdir(parents=True)
    db_file = grype_cache / "vulnerability.db"
    db_file.write_bytes(b"database bytes")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "ci.yml").write_text("rules: []\n", encoding="utf-8")
    (rules / cdb.RULESET_FETCHED_AT_FILE).write_text(ts(fresh()), encoding="utf-8")
    ctx = staleness.ProbeContext(
        env={},
        executable="fake-tool",
        cache_dir=str(rules),
        cwd=str(tmp_path),
    )
    return ctx, db_file


def assess(ctx: staleness.ProbeContext, names: list[str], monkeypatch, probe):
    """Assess the named databases, in that order, through the stub scanner."""
    from automated_security_helper.schemas.sarif_schema_model import SarifReport

    monkeypatch.setattr(staleness, "spawn_run", probe)
    scanner = StubScanner("stub", ctx, [cdb.get(name) for name in names])
    records = staleness.assess_scanner(
        scanner,
        SarifReport(version="2.1.0", runs=[]),
        StalenessPolicy.FAIL,
        now=NOW,
    )
    unknown = getattr(probe, "unknown", [])
    assert not unknown, f"the probe was run with commands it does not know: {unknown}"
    return {record.name: record for record in records}


def stale_record(name: str) -> staleness.ContentDbAgeRecord:
    entry = cdb.get(name)
    return staleness.ContentDbAgeRecord(
        name=entry.name,
        scanner=entry.scanner,
        built=stale(name),
        measured_by=entry.age_source,
        max_age=entry.max_age,
        measured_at=NOW,
        policy=StalenessPolicy.FAIL,
        bound_source=entry.bound_source,
        bound_is_tool_default=entry.bound_is_tool_default,
        refresh=entry.refresh,
        timestamp_label=entry.timestamp_label,
    )


def write_grype_cache(root: Path, built: datetime) -> Path:
    """A grype schema-6 database holding one metadata row; returns its directory."""
    directory = root / "6"
    directory.mkdir(parents=True)
    connection = sqlite3.connect(str(directory / "vulnerability.db"))
    try:
        connection.execute(
            "CREATE TABLE db_metadata (build_timestamp TEXT, model INTEGER)"
        )
        connection.execute("INSERT INTO db_metadata VALUES (?, ?)", (ts(built), 6))
        connection.commit()
    finally:
        connection.close()
    return directory


def write_trivy_cache(root: Path, metadata_text: str | bytes | None) -> Path:
    """A trivy cache: a non-empty database and, unless None, the metadata text."""
    directory = root / "db"
    directory.mkdir(parents=True)
    (directory / "trivy.db").write_text("trivy database bytes", encoding="utf-8")
    if metadata_text is not None:
        target = directory / "metadata.json"
        if isinstance(metadata_text, bytes):
            target.write_bytes(metadata_text)
        else:
            target.write_text(metadata_text, encoding="utf-8", newline="")
    return directory
