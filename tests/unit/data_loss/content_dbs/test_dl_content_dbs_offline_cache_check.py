"""The offline cache check refuses one tool's bad metadata and still answers for the other.

Both caches are built under tmp_path and pointed at through the tools' own cache
variables. Trivy's metadata is read as JSON; grype's as one SQLite row.
"""

from __future__ import annotations

import sys
from datetime import timedelta

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.utils import offline_cache_check as occ
from automated_security_helper.utils.content_databases import parse_timestamp
from automated_security_helper.utils.offline_cache_check import (
    CacheState,
    OfflineCacheTool,
    check_offline_cache,
)
from tests.unit.data_loss.content_dbs.dl_content_dbs import (
    NOW,
    TRIVY_METADATA,
    fresh,
    stale,
    ts,
    write_grype_cache,
    write_trivy_cache,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_bytes,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import ash_messages, assert_not_echoed

pytestmark = pytest.mark.unit

_CONFIG = AshConfig(project_name="dl")

#: The longest build time the check reads; a longer one is refused without being read.
_TIMESTAMP_BOUND = 64


def _fresh_build_time_of_length(length: int) -> str:
    """The fresh build time written with as many zeros in its fraction as it takes."""
    head = ts(fresh())[:-1] + "."
    text = head + "0" * (length - len(head) - 1) + "Z"
    assert len(text) == length
    return text


def _scene(tmp_path, monkeypatch, metadata_text):
    """A fresh grype cache and a trivy cache holding *metadata_text*."""
    write_grype_cache(tmp_path / "grype-cache", fresh())
    write_trivy_cache(tmp_path / "trivy-cache", metadata_text)
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "grype-cache"))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy-cache"))


def _both():
    return (
        check_offline_cache(OfflineCacheTool.TRIVY, _CONFIG, now=NOW),
        check_offline_cache(OfflineCacheTool.GRYPE, _CONFIG, now=NOW),
    )


def _grype_fresh(result) -> None:
    assert result.state == CacheState.FRESH
    assert result.detail is None
    assert result.built is not None and ts(result.built) == ts(fresh())


def test_both_caches_are_fresh_as_written(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, json_text(TRIVY_METADATA))

    trivy, grype = _both()

    assert trivy.state == CacheState.FRESH and trivy.detail is None
    assert trivy.built is not None and ts(trivy.built) == ts(fresh())
    _grype_fresh(grype)


# ---------------------------------------------------------- a key written twice


def test_a_repeated_build_time_in_trivys_metadata_is_refused_by_name(
    tmp_path, monkeypatch
):
    metadata = with_value_at(TRIVY_METADATA, "/UpdatedAt", ts(stale("trivy-db")))
    text = json_text_with_repeated_member(metadata, "/UpdatedAt", ts(fresh()))
    _scene(tmp_path, monkeypatch, text)

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert trivy.blocks
    assert trivy.detail == (
        "Trivy metadata writes a key more than once "
        "(key 'UpdatedAt' appears more than once at the top level)"
    )
    assert_not_echoed([trivy.detail], ts(fresh()))
    assert_not_echoed([trivy.detail], ts(stale("trivy-db")))
    _grype_fresh(grype)


def test_a_repeated_schema_version_in_trivys_metadata_is_refused_by_name(
    tmp_path, monkeypatch
):
    metadata = with_value_at(TRIVY_METADATA, "/Version", 1)
    text = json_text_with_repeated_member(metadata, "/Version", 2)
    _scene(tmp_path, monkeypatch, text)

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "key 'Version'" in (trivy.detail or "")
    _grype_fresh(grype)


# ------------------------------------------------- metadata refused already, pinned


@pytest.mark.parametrize(
    ("metadata", "state", "needle"),
    [
        pytest.param(
            with_value_at(TRIVY_METADATA, "/Version", "2"),
            CacheState.INVALID,
            "does not identify schema 2",
            id="wrong-type",
        ),
        pytest.param(
            with_value_at(TRIVY_METADATA, "/UpdatedAt", 5),
            CacheState.INVALID,
            "no valid build timestamp",
            id="wrong-type-updated-at",
        ),
        pytest.param(
            without_member(TRIVY_METADATA, "/UpdatedAt"),
            CacheState.INVALID,
            "no valid build timestamp",
            id="missing-field-updated-at",
        ),
        pytest.param(
            with_value_at(TRIVY_METADATA, "/UpdatedAt", "0001-01-01T00:00:00Z"),
            CacheState.INVALID,
            "no valid build timestamp",
            id="out-of-range-zero-time",
        ),
        pytest.param(
            with_value_at(
                TRIVY_METADATA,
                "/UpdatedAt",
                _fresh_build_time_of_length(_TIMESTAMP_BOUND + 1),
            ),
            CacheState.INVALID,
            "no valid build timestamp",
            id="oversized-timestamp",
        ),
    ],
)
def test_metadata_out_of_spec_is_invalid_for_trivy_and_grype_is_unaffected(
    tmp_path, monkeypatch, metadata, state, needle
):
    _scene(tmp_path, monkeypatch, json_text(metadata))

    trivy, grype = _both()

    assert trivy.state == state
    assert needle in (trivy.detail or "")
    _grype_fresh(grype)


def test_the_build_time_past_the_bound_is_well_formed_apart_from_its_length():
    text = _fresh_build_time_of_length(_TIMESTAMP_BOUND + 1)

    assert len(text) == _TIMESTAMP_BOUND + 1
    assert parse_timestamp(text) == fresh()


def test_a_build_time_ahead_of_the_clock_is_stale_and_says_so(tmp_path, monkeypatch):
    ahead = with_value_at(TRIVY_METADATA, "/UpdatedAt", ts(NOW + timedelta(days=1)))
    _scene(tmp_path, monkeypatch, json_text(ahead))

    trivy, grype = _both()

    assert trivy.state == CacheState.STALE
    assert "ahead of this host's clock" in (trivy.detail or "")
    _grype_fresh(grype)


def test_missing_metadata_is_missing_and_named(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, None)

    trivy, grype = _both()

    assert trivy.state == CacheState.MISSING
    assert "metadata.json is missing" in (trivy.detail or "")
    _grype_fresh(grype)


def test_empty_metadata_is_invalid(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, b"")

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "is not a nonempty regular file" in (trivy.detail or "")
    _grype_fresh(grype)


def test_metadata_past_the_size_bound_is_invalid(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, oversized_bytes(occ._MAX_METADATA_BYTES))

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "too large" in (trivy.detail or "")
    _grype_fresh(grype)


def test_a_lone_surrogate_in_the_build_time_is_invalid(tmp_path, monkeypatch):
    _scene(
        tmp_path,
        monkeypatch,
        json_text_with_lone_surrogate_at(TRIVY_METADATA, "/UpdatedAt"),
    )

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "no valid build timestamp" in (trivy.detail or "")
    _grype_fresh(grype)


def test_undecodable_bytes_in_the_metadata_are_invalid(tmp_path, monkeypatch):
    marked = with_value_at(TRIVY_METADATA, "/DownloadedAt", "dl-marker")
    data = (
        json_text(marked)
        .encode("utf-8")
        .replace(b"dl-marker", b"dl-" + UNDECODABLE_UTF8 + b"marker")
    )
    _scene(tmp_path, monkeypatch, data)

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "not a valid JSON document" in (trivy.detail or "")
    _grype_fresh(grype)


def test_truncated_metadata_is_invalid(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, cut_inside(json_text(TRIVY_METADATA), '"UpdatedAt"'))

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "not a valid JSON document" in (trivy.detail or "")
    _grype_fresh(grype)


def test_a_key_the_metadata_does_not_define_is_ignored(tmp_path, monkeypatch, capture):
    _scene(
        tmp_path,
        monkeypatch,
        json_text(with_member(TRIVY_METADATA, "", "note", CANARY)),
    )

    trivy, grype = _both()

    assert trivy.state == CacheState.FRESH
    assert trivy.detail is None
    _grype_fresh(grype)
    assert_not_echoed([trivy.detail or "", grype.detail or "", *ash_messages(capture)])


@pytest.mark.skipif(sys.platform == "win32", reason="the error class differs there")
def test_a_cache_path_that_is_a_file_is_invalid(tmp_path, monkeypatch):
    write_grype_cache(tmp_path / "grype-cache", fresh())
    blocker = tmp_path / "trivy-cache"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "grype-cache"))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(blocker))

    trivy, grype = _both()

    assert trivy.state == CacheState.INVALID
    assert "could not be read" in (trivy.detail or "")
    _grype_fresh(grype)


# ------------------------------------------------------------- grype's SQLite metadata


def _trivy_fresh(result) -> None:
    assert result.state == CacheState.FRESH
    assert result.detail is None


def test_a_grype_database_with_a_transaction_sidecar_is_refused(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, json_text(TRIVY_METADATA))
    (tmp_path / "grype-cache" / "6" / "vulnerability.db-wal").write_bytes(b"pending")

    trivy, grype = _both()

    assert grype.state == CacheState.INVALID
    assert "transaction sidecar" in (grype.detail or "")
    _trivy_fresh(trivy)


def test_a_file_that_is_not_a_grype_database_is_refused(tmp_path, monkeypatch):
    _scene(tmp_path, monkeypatch, json_text(TRIVY_METADATA))
    (tmp_path / "grype-cache" / "6" / "vulnerability.db").write_text(
        "not a database", encoding="utf-8"
    )

    trivy, grype = _both()

    assert grype.state == CacheState.INVALID
    assert "could not read Grype's SQLite metadata" in (grype.detail or "")
    _trivy_fresh(trivy)
