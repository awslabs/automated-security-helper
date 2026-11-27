"""The CI cache-age command refuses a build time it cannot use, without printing it.

The value comes from a database's own metadata and CI prints this command's
output into a step log, so a refused value is never echoed.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from automated_security_helper.utils import content_databases as cdb
from tests.unit.data_loss.content_dbs.dl_content_dbs import ts
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    oversized_text,
)

pytestmark = pytest.mark.unit

_CACHEABLE = [entry.name for entry in cdb.CONTENT_DATABASES if entry.cacheable]


def _check(capsys, name: str, built: str, purpose: str = "use"):
    code = cdb.main(["check-age", name, "--built", built, "--for", purpose])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _hour_old() -> str:
    return ts(datetime.now(timezone.utc) - timedelta(hours=1))


def test_every_cacheable_database_with_a_recent_build_time_is_allowed(capsys):
    assert _CACHEABLE, "no database is declared cacheable"

    for name in _CACHEABLE:
        code, out, err = _check(capsys, name, _hour_old())

        assert code == 0, (name, out, err)
        assert "use allowed" in out, (name, out)
        assert err == ""


@pytest.mark.parametrize(
    ("built", "needle"),
    [
        pytest.param("12345", "12345", id="wrong-type"),
        pytest.param("2026-09-30T00:00:00", "2026-09-30", id="missing-field"),
        pytest.param("", "", id="empty-field"),
        pytest.param("2026-13-01T00:00:00Z", "2026-13-01", id="out-of-range-month"),
        pytest.param(oversized_text(4096), "xxxxxxxx", id="oversized"),
        pytest.param("2026-09-30T00:0", "2026-09-30T00:0", id="truncated"),
    ],
)
def test_a_build_time_that_is_not_a_timestamp_is_refused_without_being_printed(
    capsys, built, needle
):
    code, out, err = _check(capsys, _CACHEABLE[0], built)

    assert code == 2
    assert "--built is not an RFC 3339 timestamp with a timezone" in err
    if needle:
        assert needle not in out + err


def test_a_build_time_with_a_lone_surrogate_is_refused_without_being_printed(capsys):
    code, out, err = _check(
        capsys, _CACHEABLE[0], "2026-09-30T00:00:00Z" + LONE_SURROGATE
    )

    assert code == 2
    assert "--built is not an RFC 3339 timestamp with a timezone" in err
    assert LONE_SURROGATE not in out + err


def test_a_database_name_that_is_not_declared_is_refused_by_name(capsys):
    code, out, err = _check(capsys, "no-such-db", _hour_old())

    assert code == 2
    assert "no-such-db" in err


def test_a_build_time_a_day_ahead_is_refused_for_use(capsys):
    ahead = ts(datetime.now(timezone.utc) + timedelta(days=1))

    code, out, err = _check(capsys, _CACHEABLE[0], ahead)

    assert code == 1
    assert "use REFUSED" in out


def test_a_refused_value_cannot_forge_a_workflow_command(capsys):
    hostile = "2026-09-30T00:00:00Z::" + CANARY + "##[x"

    code, out, err = _check(capsys, _CACHEABLE[0], hostile)

    assert code == 2
    shown = out + err
    assert CANARY not in shown
    assert "::" not in shown
    assert "##[" not in shown
