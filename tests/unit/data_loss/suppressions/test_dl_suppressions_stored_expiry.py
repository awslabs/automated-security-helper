"""A stored ignore path or exclusion with an empty expiry is not applied, and is named."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.models.core import AshSuppression
from automated_security_helper.plugin_modules.ash_builtin.event_handlers.suppression_expiration_checker import (
    _expired_since,
)
from automated_security_helper.utils.sarif_utils import apply_suppressions_to_sarif
from automated_security_helper.utils.suppression_matcher import (
    accepting_unconverted_input,
    active_ignore_paths,
    check_for_expiring_ignore_paths,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    dl_settings,
    oversized_text,
    with_member,
    with_value_at as with_existing_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import (
    plugin_context,
    remaining_uris,
    sarif_report,
    stored_config,
    stored_config_document,
)

pytestmark = pytest.mark.unit

IGNORE = "/global_settings/ignore_paths/1"
EXCLUSION = "/global_settings/exclusions/1"


def with_value_at(document, entry_pointer, value):
    """The document with the entry's expires member set (added when absent)."""
    try:
        return with_existing_value_at(document, entry_pointer + "/expires", value)
    except KeyError:
        return with_member(document, entry_pointer, "expires", value)


FINDINGS = [
    ("B101", "build/out.py"),
    ("B101", "vendor/x.py"),
    ("B101", "docs/y.py"),
    ("B101", "src/app.py"),
    ("B101", "tests/t.py"),
    ("B602", "tools/u.py"),
    ("B603", "scripts/v.py"),
    ("B602", "src/w.py"),
]


def _paths(entries):
    return [entry.path for entry in entries]


def test_control_applies_every_entry(capture):
    config, notes = stored_config(stored_config_document())
    assert notes == []
    settings = config.global_settings
    assert _paths(active_ignore_paths(settings.ignore_paths)) == [
        "build/",
        "vendor/",
        "docs/",
    ]
    assert _paths(
        active_ignore_paths(settings.exclusions, where="global_settings.exclusions")
    ) == ["tests/", "tools/", "scripts/"]
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("empty", ["", "   "], ids=["empty-field", "blank-field"])
def test_an_empty_ignore_path_expiry_is_not_applied_and_named(capture, empty):
    config, _ = stored_config(with_value_at(stored_config_document(), IGNORE, empty))
    active = active_ignore_paths(config.global_settings.ignore_paths)
    assert _paths(active) == ["build/", "docs/"]
    assert_ash_warning_naming(
        capture, "global_settings.ignore_paths[1]", "Invalid expiration date format"
    )


@pytest.mark.parametrize("empty", ["", "   "], ids=["empty-field", "blank-field"])
def test_an_empty_exclusion_expiry_is_not_applied_and_named(capture, empty):
    config, _ = stored_config(with_value_at(stored_config_document(), EXCLUSION, empty))
    active = active_ignore_paths(
        config.global_settings.exclusions, where="global_settings.exclusions"
    )
    assert [entry.rule_id for entry in active] == ["B101", "B603"]
    assert_ash_warning_naming(
        capture, "global_settings.exclusions[1]", "Invalid expiration date format"
    )


def test_the_pass_keeps_findings_the_empty_expiry_entries_would_hide(tmp_path, capture):
    document = with_value_at(stored_config_document(), IGNORE, "")
    document = with_value_at(document, EXCLUSION, "")
    config, _ = stored_config(document)
    report = apply_suppressions_to_sarif(
        sarif_report(FINDINGS), plugin_context(tmp_path, config)
    )
    kept = remaining_uris(report)
    assert "vendor/x.py" in kept
    assert "tools/u.py" in kept
    assert "build/out.py" not in kept
    assert "docs/y.py" not in kept
    assert "tests/t.py" not in kept
    assert "scripts/v.py" not in kept
    assert "src/app.py" in kept
    assert "src/w.py" in kept


def test_the_expiring_check_names_an_empty_expiry(capture):
    config, _ = stored_config(with_value_at(stored_config_document(), IGNORE, ""))
    check_for_expiring_ignore_paths(config.global_settings.ignore_paths)
    assert_ash_warning_naming(capture, "global_settings.ignore_paths[1]")


def test_the_expiry_checker_reports_an_empty_expiry():
    config, _ = stored_config(with_value_at(stored_config_document(), IGNORE, ""))
    entries = config.global_settings.ignore_paths
    assert _expired_since(entries[0]) == ""
    assert "not YYYY-MM-DD" in _expired_since(entries[1])
    assert _expired_since(entries[2]) == ""


def test_an_unconverted_input_suppression_with_an_empty_expiry_accepts_nothing(
    capture,
):
    suppressions = [
        AshSuppression(rule_id="ash-unconverted-input", path="a.zip", reason="r"),
        AshSuppression(rule_id="ash-unconverted-input", path="archive.zip", reason="r"),
        AshSuppression(rule_id="ash-unconverted-input", path="c.zip", reason="r"),
    ]
    suppressions[1] = suppressions[1].model_copy(update={"expires": ""})
    assert accepting_unconverted_input("archive.zip", suppressions) is None
    assert accepting_unconverted_input("a.zip", suppressions) is suppressions[0]
    assert accepting_unconverted_input("c.zip", suppressions) is suppressions[2]
    assert_ash_warning_naming(capture, "global_settings.suppressions[1]")


def test_a_malformed_expiry_is_named_not_applied(capture):
    config, notes = stored_config(
        with_value_at(stored_config_document(), IGNORE, "TBD")
    )
    assert notes
    assert _paths(active_ignore_paths(config.global_settings.ignore_paths)) == [
        "build/",
        "docs/",
    ]
    assert_ash_warning_naming(capture, "global_settings.ignore_paths[1]")


def test_an_impossible_date_is_named_not_applied(capture):
    config, _ = stored_config(
        with_value_at(stored_config_document(), IGNORE, "2099-02-30")
    )
    assert _paths(active_ignore_paths(config.global_settings.ignore_paths)) == [
        "build/",
        "docs/",
    ]
    assert_ash_warning_naming(capture, "global_settings.ignore_paths[1]")


def test_a_number_for_the_expiry_is_kept_as_text_not_applied(capture):
    config, _ = stored_config(with_value_at(stored_config_document(), IGNORE, 20991231))
    assert _paths(active_ignore_paths(config.global_settings.ignore_paths)) == [
        "build/",
        "docs/",
    ]
    assert_ash_warning_naming(capture, "global_settings.ignore_paths[1]")


def test_an_oversized_reason_still_applies(capture):
    document = with_existing_value_at(
        stored_config_document(),
        "/global_settings/ignore_paths/1/reason",
        oversized_text(1024 * 1024),
    )
    config, _ = stored_config(document)
    assert _paths(active_ignore_paths(config.global_settings.ignore_paths)) == [
        "build/",
        "vendor/",
        "docs/",
    ]
    assert_no_ash_warning(capture)


def test_a_client_supplied_ignore_path_never_skips_scanning():
    from automated_security_helper.models.core import (
        ignore_paths_that_skip_scanning,
    )

    config, _ = stored_config(stored_config_document())
    entries = [
        entry.model_copy(update={"client_supplied": True})
        for entry in config.global_settings.ignore_paths
    ]
    assert (
        list(ignore_paths_that_skip_scanning(entries, ignore_suppressions=False)) == []
    )


@given(
    st.lists(
        st.sampled_from(["build/", "vendor/", "docs/", "lib/", "dist/", "out/"]),
        min_size=3,
        max_size=6,
        unique=True,
    ),
    st.data(),
)
@dl_settings(uses_tmp_path=False)
def test_only_the_empty_expiry_entry_is_left_out(paths, data):
    from automated_security_helper.utils import suppression_matcher

    bad = data.draw(st.integers(min_value=0, max_value=len(paths) - 1))
    document = {
        "project_name": "stored",
        "global_settings": {
            "ignore_paths": [
                {"path": p, "reason": "r", "expires": "2099-12-31"} for p in paths
            ]
        },
    }
    document = with_value_at(document, f"/global_settings/ignore_paths/{bad}", "")
    config, _ = stored_config(document)
    suppression_matcher._WARNED_UNREADABLE_EXPIRATION.clear()
    active = active_ignore_paths(config.global_settings.ignore_paths)
    assert _paths(active) == [p for i, p in enumerate(paths) if i != bad]
