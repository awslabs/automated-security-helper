"""Stale-database records read back from a results file survive one bad entry.

A results file can hold a stale notification with no record, or a record
property that is not a list. Neither may take the other databases out of the
reports or the exit-code gate.
"""

from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

from automated_security_helper.utils import content_db_staleness as staleness
from tests.unit.data_loss.content_dbs.dl_content_dbs import NOW, fresh, stale_record
from tests.unit.data_loss.dl_kit.dl_mutations import (
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

_NAMES = ["grype-db", "trivy-db", "semgrep-offline-rules"]


def _notification(properties):
    return SimpleNamespace(
        descriptor=SimpleNamespace(
            root=SimpleNamespace(id=staleness.STALE_NOTIFICATION_ID)
        ),
        level="error",
        timeUtc=NOW,
        properties=properties,
    )


def _notified_results(properties_by_notification):
    """One run, one invocation, one stale notification per entry."""
    notifications = [_notification(p) for p in properties_by_notification]
    return SimpleNamespace(
        sarif=SimpleNamespace(
            runs=[
                SimpleNamespace(
                    invocations=[
                        SimpleNamespace(toolConfigurationNotifications=notifications)
                    ]
                )
            ]
        )
    )


def _recorded_results(properties_by_run):
    """One run per entry, each with one invocation carrying that property mapping."""
    return SimpleNamespace(
        sarif=SimpleNamespace(
            runs=[
                SimpleNamespace(invocations=[SimpleNamespace(properties=p)])
                for p in properties_by_run
            ]
        )
    )


def _record_dicts() -> list[dict]:
    return [stale_record(name).to_dict() for name in _NAMES]


def _as_records(dicts):
    return [{staleness.INVOCATION_PROPERTY: [d]} for d in dicts]


def _as_notifications(dicts):
    return [{"content_database": d} for d in dicts]


def _siblings(records, bad_name: str | None) -> None:
    by_name = {record.name: record for record in records}
    for name in _NAMES:
        if name == bad_name:
            continue
        assert name in by_name, f"{name} is missing from {sorted(by_name)}"
        assert by_name[name].stale
        assert by_name[name].built == stale_record(name).built


def test_three_records_read_back_each_equal_with_no_warning(capture):
    dicts = _record_dicts()

    records = staleness.content_db_records(_recorded_results(_as_records(dicts)))
    notified = staleness.stale_content_databases(
        _notified_results(_as_notifications(dicts)), enforced_only=True
    )

    assert sorted(r.name for r in records) == sorted(_NAMES)
    assert sorted(r.name for r in notified) == sorted(_NAMES)
    _siblings(records, None)
    _siblings(notified, None)
    assert_no_ash_warning(capture)


def test_a_record_property_that_is_not_a_list_is_one_database_of_unknown_age(
    capture,
):
    properties = _as_records(_record_dicts())
    properties[1] = {staleness.INVOCATION_PROPERTY: 5}

    records = staleness.content_db_records(_recorded_results(properties))

    names = sorted(r.name for r in records)
    assert names == ["grype-db", "semgrep-offline-rules", "unknown"]
    stand_in = [r for r in records if r.name == "unknown"][0]
    assert stand_in.stale
    assert stand_in.bound_unknown
    _siblings(records, "trivy-db")
    assert_ash_warning_naming(capture, "runs[1].invocations[0]", "not a list")


def test_a_record_with_a_field_of_the_wrong_type_is_kept_as_unknown_age(capture):
    dicts = _record_dicts()
    dicts[1] = with_value_at(dicts[1], "/max_age_seconds", "abc")

    records = staleness.content_db_records(_recorded_results(_as_records(dicts)))

    assert sorted(r.name for r in records) == sorted(_NAMES)
    middle = [r for r in records if r.name == "trivy-db"][0]
    assert middle.stale
    assert middle.bound_unknown
    _siblings(records, "trivy-db")
    assert_ash_warning_naming(capture, "Unreadable content database record")


def test_a_record_without_its_measured_time_is_kept_as_unknown_age(capture):
    dicts = _record_dicts()
    del dicts[1]["measured_at"]

    records = staleness.content_db_records(_recorded_results(_as_records(dicts)))

    assert sorted(r.name for r in records) == sorted(_NAMES)
    middle = [r for r in records if r.name == "trivy-db"][0]
    assert middle.stale
    _siblings(records, "trivy-db")
    assert_ash_warning_naming(capture, "Unreadable content database record")


@pytest.mark.parametrize(
    "order",
    [
        pytest.param(("fresh", "stale"), id="repeated-key-fresh-then-stale"),
        pytest.param(("stale", "fresh"), id="repeated-key-stale-then-fresh"),
    ],
)
def test_a_stale_record_wins_over_a_fresh_one_for_the_same_database_in_either_order(
    capture, order
):
    # A rule that keeps the last record fails the order that lists the fresh one
    # last, and one that keeps the first fails the order that lists it first.
    listed = {
        "stale": stale_record("trivy-db").to_dict(),
        "fresh": dataclasses.replace(stale_record("trivy-db"), built=fresh()).to_dict(),
    }
    properties = [{staleness.INVOCATION_PROPERTY: [listed[kind] for kind in order]}]

    records = staleness.content_db_records(_recorded_results(properties))

    assert [r.name for r in records] == ["trivy-db"]
    assert records[0].stale
    assert records[0].built == stale_record("trivy-db").built
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "properties",
    [
        pytest.param(None, id="missing-field-notification-record"),
        pytest.param({"content_database": {}}, id="empty-field-notification-record"),
    ],
)
def test_a_stale_notification_with_no_record_still_counts_against_the_scan(
    capture, properties
):
    entries = _as_notifications(_record_dicts())
    entries[1] = properties

    for enforced_only in (False, True):
        records = staleness.stale_content_databases(
            _notified_results(entries), enforced_only=enforced_only
        )

        assert sorted(r.name for r in records) == [
            "grype-db",
            "semgrep-offline-rules",
            "unknown",
        ]
        stand_in = [r for r in records if r.name == "unknown"][0]
        assert stand_in.stale
        assert stand_in.enforced
        _siblings(records, "trivy-db")
    assert_ash_warning_naming(
        capture,
        "toolConfigurationNotifications[1]",
        "carries no content_database record",
    )


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(
            lambda record: with_value_at(record, "/max_age_seconds", "abc"),
            id="wrong-type-max-age",
        ),
        pytest.param(
            lambda record: without_member(record, "/measured_at"),
            id="missing-field-measured-at",
        ),
    ],
)
def test_a_stale_notification_with_an_unreadable_record_still_counts_against_the_scan(
    capture, damage
):
    dicts = _record_dicts()
    dicts[1] = damage(dicts[1])
    notified = _notified_results(_as_notifications(dicts))

    for enforced_only in (False, True):
        records = staleness.stale_content_databases(
            notified, enforced_only=enforced_only
        )

        assert sorted(r.name for r in records) == sorted(_NAMES)
        middle = [r for r in records if r.name == "trivy-db"][0]
        assert middle.scanner == stale_record("trivy-db").scanner
        assert middle.stale
        assert middle.enforced
        _siblings(records, "trivy-db")
    assert_ash_warning_naming(capture, "Unreadable stale-database record")


def test_a_record_with_a_key_the_schema_does_not_define_reads_back_as_written(
    capture,
):
    dicts = _record_dicts()
    dicts[1] = with_member(dicts[1], "", "note", "kept")

    records = staleness.content_db_records(_recorded_results(_as_records(dicts)))

    assert sorted(r.name for r in records) == sorted(_NAMES)
    _siblings(records, None)
    assert_no_ash_warning(capture)
