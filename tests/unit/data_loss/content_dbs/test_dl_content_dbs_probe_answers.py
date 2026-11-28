"""A content database probe answer that is out of spec names the database and spares the others.

Three databases are assessed together (the bad one in the middle). The status
probe is a function answering with the case's text; nothing is started.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from automated_security_helper.utils import content_databases as cdb
from automated_security_helper.utils import content_db_staleness as staleness
from tests.unit.data_loss.content_dbs.dl_content_dbs import (
    NOW,
    TRIVY_VERSION,
    assess,
    build_scene,
    fresh,
    grype_status,
    probe_answering,
    stale,
    ts,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

_GRYPE_MIDDLE = ["trivy-db", "grype-db", "semgrep-offline-rules"]
_TRIVY_MIDDLE = ["grype-db", "trivy-db", "semgrep-offline-rules"]
_RULES_MIDDLE = ["grype-db", "semgrep-offline-rules", "trivy-db"]

# The repeated member's second value in the cases below: a time inside every
# bound that no database in the scene carries (each healthy one is built at
# fresh()), so a message that holds it took it from the answer that repeats it.
_REPEATED_SECOND = fresh() + timedelta(minutes=30)


def _siblings_unchanged(records: dict, bad: str) -> None:
    """Every database but *bad* is read as its fixture says: fresh, built as given."""
    for name, record in records.items():
        if name == bad:
            continue
        assert record.error is None, (name, record.error)
        assert record.stale is False, name
        assert record.built is not None and ts(record.built) == ts(fresh()), name


def _grype_case(tmp_path, monkeypatch, grype_text, trivy_text=None):
    ctx, db_file = build_scene(tmp_path)
    seen, probe = probe_answering(
        grype_text if grype_text is not None else json_text(grype_status(db_file)),
        trivy_text if trivy_text is not None else json_text(TRIVY_VERSION),
    )
    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)
    return records, seen, db_file


def test_three_fresh_databases_are_fresh_with_no_warning(
    tmp_path, monkeypatch, capture
):
    records, _, _ = _grype_case(tmp_path, monkeypatch, None)

    assert sorted(records) == ["grype-db", "semgrep-offline-rules", "trivy-db"]
    _siblings_unchanged(records, bad="")
    assert_no_ash_warning(capture)


# ---------------------------------------------------- a key the answer writes twice


def test_a_repeated_build_time_in_grypes_answer_is_named_not_resolved(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    status = with_value_at(grype_status(db_file), "/built", ts(stale("grype-db")))
    text = json_text_with_repeated_member(status, "/built", ts(_REPEATED_SECOND))
    _, probe = probe_answering(text, json_text(TRIVY_VERSION))

    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    grype = records["grype-db"]
    assert grype.built is None
    assert grype.stale
    assert grype.error == (
        "RepeatedKeyError: key 'built' appears more than once at the top level"
    )
    _siblings_unchanged(records, bad="grype-db")
    assert_ash_warning_naming(
        capture, "grype-db", "key 'built' appears more than once at the top level"
    )
    messages = ash_messages(capture)
    assert_not_echoed(messages, ts(stale("grype-db")))
    assert_not_echoed(messages, ts(_REPEATED_SECOND))


def test_a_repeated_build_time_in_trivys_answer_is_named_not_resolved(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    version = with_value_at(
        TRIVY_VERSION, "/VulnerabilityDB/UpdatedAt", ts(stale("trivy-db"))
    )
    text = json_text_with_repeated_member(
        version, "/VulnerabilityDB/UpdatedAt", ts(_REPEATED_SECOND)
    )
    _, probe = probe_answering(json_text(grype_status(db_file)), text)

    records = assess(ctx, _TRIVY_MIDDLE, monkeypatch, probe)

    trivy = records["trivy-db"]
    assert trivy.stale
    assert trivy.error is not None
    assert (
        "key 'UpdatedAt' appears more than once in the object at /VulnerabilityDB"
        in trivy.error
    )
    _siblings_unchanged(records, bad="trivy-db")
    assert_ash_warning_naming(
        capture,
        "trivy-db",
        "key 'UpdatedAt' appears more than once in the object at /VulnerabilityDB",
    )
    messages = ash_messages(capture)
    assert_not_echoed(messages, ts(stale("trivy-db")))
    assert_not_echoed(messages, ts(_REPEATED_SECOND))


def test_control_grypes_status_line_at_the_planted_time_is_flagged(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    status = with_value_at(grype_status(db_file), "/built", ts(_REPEATED_SECOND))
    _, probe = probe_answering(json_text(status), json_text(TRIVY_VERSION))

    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    assert records["grype-db"].stale is False
    assert ts(records["grype-db"].built) == ts(_REPEATED_SECOND)
    with pytest.raises(AssertionError, match="is echoed"):
        assert_not_echoed(ash_messages(capture), ts(_REPEATED_SECOND))


def test_control_trivys_status_line_at_the_planted_time_is_flagged(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    version = with_value_at(
        TRIVY_VERSION, "/VulnerabilityDB/UpdatedAt", ts(_REPEATED_SECOND)
    )
    _, probe = probe_answering(json_text(grype_status(db_file)), json_text(version))

    records = assess(ctx, _TRIVY_MIDDLE, monkeypatch, probe)

    assert records["trivy-db"].stale is False
    assert ts(records["trivy-db"].built) == ts(_REPEATED_SECOND)
    with pytest.raises(AssertionError, match="is echoed"):
        assert_not_echoed(ash_messages(capture), ts(_REPEATED_SECOND))


# ------------------------------------------------ answers that were refused already


@pytest.mark.parametrize(
    ("build_text", "needle"),
    [
        pytest.param(
            lambda status: json_text(with_value_at(status, "/built", 12345)),
            "ValueError",
            id="wrong-type",
        ),
        pytest.param(
            lambda status: json_text(without_member(status, "/built")),
            "reported no build time",
            id="missing-field",
        ),
        pytest.param(
            lambda status: json_text(with_value_at(status, "/built", "")),
            "reported no build time",
            id="empty-field",
        ),
        pytest.param(
            lambda status: json_text_with_lone_surrogate_at(status, "/built"),
            "ValueError",
            id="lone-surrogate",
        ),
        pytest.param(
            lambda status: cut_inside(json_text(status), '"built"'),
            "JSONDecodeError",
            id="truncated",
        ),
    ],
)
def test_a_grype_answer_out_of_spec_makes_one_record_of_unknown_age(
    tmp_path, monkeypatch, capture, build_text, needle
):
    ctx, db_file = build_scene(tmp_path)
    text = build_text(grype_status(db_file))
    _, probe = probe_answering(text, json_text(TRIVY_VERSION))

    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    grype = records["grype-db"]
    assert grype.built is None
    assert grype.stale
    assert needle in (grype.error or "")
    _siblings_unchanged(records, bad="grype-db")
    assert_ash_warning_naming(capture, "grype-db")


def test_a_build_time_in_the_future_is_stale_and_kept_as_given(
    tmp_path, monkeypatch, capture
):
    from datetime import timedelta

    ctx, db_file = build_scene(tmp_path)
    status = with_value_at(grype_status(db_file), "/built", ts(NOW + timedelta(days=1)))
    _, probe = probe_answering(json_text(status), json_text(TRIVY_VERSION))

    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    grype = records["grype-db"]
    assert grype.stale
    assert grype.built is not None and ts(grype.built) == ts(NOW + timedelta(days=1))
    _siblings_unchanged(records, bad="grype-db")
    assert_ash_warning_naming(capture, "grype-db")


def test_an_oversized_fetch_time_file_is_refused_without_being_quoted_whole(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    (tmp_path / "rules" / cdb.RULESET_FETCHED_AT_FILE).write_text(
        oversized_text(staleness._TIMESTAMP_TEXT_LIMIT), encoding="utf-8"
    )
    _, probe = probe_answering(
        json_text(grype_status(db_file)), json_text(TRIVY_VERSION)
    )

    records = assess(ctx, _RULES_MIDDLE, monkeypatch, probe)

    rules = records["semgrep-offline-rules"]
    assert rules.stale
    assert "holds no timestamp" in (rules.error or "")
    assert len(rules.error or "") < 200
    _siblings_unchanged(records, bad="semgrep-offline-rules")
    assert_ash_warning_naming(capture, "semgrep-offline-rules")


def test_a_fetch_time_file_of_undecodable_bytes_is_one_record_of_unknown_age(
    tmp_path, monkeypatch, capture
):
    ctx, db_file = build_scene(tmp_path)
    (tmp_path / "rules" / cdb.RULESET_FETCHED_AT_FILE).write_bytes(
        ts(fresh()).encode() + UNDECODABLE_UTF8
    )
    _, probe = probe_answering(
        json_text(grype_status(db_file)), json_text(TRIVY_VERSION)
    )

    records = assess(ctx, _RULES_MIDDLE, monkeypatch, probe)

    rules = records["semgrep-offline-rules"]
    assert rules.stale
    assert (rules.error or "").startswith("UnicodeDecodeError")
    _siblings_unchanged(records, bad="semgrep-offline-rules")
    assert_ash_warning_naming(capture, "semgrep-offline-rules")


def test_a_key_the_answer_does_not_define_is_ignored(tmp_path, monkeypatch, capture):
    ctx, db_file = build_scene(tmp_path)
    status = with_member(grype_status(db_file), "", "note", CANARY)
    _, probe = probe_answering(json_text(status), json_text(TRIVY_VERSION))

    records = assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    _siblings_unchanged(records, bad="")
    assert_no_ash_warning(capture)
    assert_not_echoed(
        [*ash_messages(capture), *(record.error or "" for record in records.values())]
    )


def test_the_probes_run_with_ashs_empty_tool_config(tmp_path, monkeypatch, capture):
    """A repository's own grype or trivy config cannot steer the probe."""
    ctx, db_file = build_scene(tmp_path)
    seen, probe = probe_answering(
        json_text(grype_status(db_file)), json_text(TRIVY_VERSION)
    )

    assess(ctx, _GRYPE_MIDDLE, monkeypatch, probe)

    empty = staleness.EMPTY_TOOL_CONFIG.as_posix()
    grypes = [command for command in seen if "db" in command]
    trivies = [command for command in seen if "version" in command]
    assert grypes, f"no grype status command was run; the commands seen: {seen}"
    assert trivies, f"no trivy version command was run; the commands seen: {seen}"
    grype, trivy = grypes[0], trivies[0]
    assert "-c" in grype and grype[grype.index("-c") + 1] == empty, grype
    assert "--config" in trivy and trivy[trivy.index("--config") + 1] == empty, trivy
