"""Grype's offline-mode validator reads names and modification times and says what it finds.

No file content is read. Each row builds a cache of the test's own and points the
tool's cache variable at it.
"""

from __future__ import annotations

import os
import time

import pytest

from automated_security_helper.utils import content_databases as cdb
from automated_security_helper.utils import offline_mode_validator as omv
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

_DAY = 24 * 3600


def _cache(tmp_path, monkeypatch, *, newest_age_seconds=0):
    """A schema-5 database 30 days old, a schema-6 database of the given age, and a non-database file."""
    root = tmp_path / "grype-cache"
    for schema, age in (("5", 30 * _DAY), ("6", newest_age_seconds)):
        directory = root / schema
        directory.mkdir(parents=True)
        database = directory / omv.GRYPE_DATABASE_FILE
        database.write_bytes(b"database bytes")
        stamp = time.time() - age
        os.utime(database, (stamp, stamp))
    (root / "6" / "import.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(root))
    return root


def test_a_fresh_cache_validates_and_counts_its_database_files(
    tmp_path, monkeypatch, capture
):
    _cache(tmp_path, monkeypatch)

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is True
    assert messages[-1] == "Found 2 database files, newest is 0 days old"
    assert_no_ash_warning(capture)


def test_a_cache_directory_that_does_not_exist_is_invalid_and_named(
    tmp_path, monkeypatch, capture
):
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "nothing-here"))

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is False
    assert any("Cache directory does not exist" in m for m in messages)
    assert_ash_warning_naming(capture, "Cache directory does not exist")


def test_a_cache_with_no_database_file_is_invalid_and_named(
    tmp_path, monkeypatch, capture
):
    root = tmp_path / "grype-cache"
    (root / "6").mkdir(parents=True)
    (root / "6" / "import.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(root))

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is False
    assert any("No database files found in cache directory" in m for m in messages)
    assert_ash_warning_naming(capture, "No database files found in cache directory")


def test_a_database_past_the_bound_is_valid_with_a_warning(
    tmp_path, monkeypatch, capture
):
    bound = cdb.get("grype-db").max_age
    _cache(
        tmp_path,
        monkeypatch,
        newest_age_seconds=int(bound.total_seconds()) + _DAY,
    )

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is True
    assert any("past the" in m for m in messages)
    assert_ash_warning_naming(capture, "past the")


def test_a_database_dated_a_day_ahead_reads_as_zero_days_old(
    tmp_path, monkeypatch, capture
):
    _cache(tmp_path, monkeypatch, newest_age_seconds=-_DAY)

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is True
    assert messages[-1] == "Found 2 database files, newest is 0 days old"
    assert_no_ash_warning(capture)


def test_a_filesystem_error_while_reading_is_a_failed_validation_not_a_crash(
    tmp_path, monkeypatch, capture
):
    _cache(tmp_path, monkeypatch)

    def refuse(_newest):
        raise OSError("planted")

    monkeypatch.setattr(omv, "_database_age", refuse)

    valid, messages = omv.validate_grype_offline_mode()

    assert valid is False
    assert messages == [
        "Grype offline mode: the cache could not be validated: OSError: planted"
    ]
    assert_ash_warning_naming(
        capture, "the cache could not be validated: OSError: planted"
    )
