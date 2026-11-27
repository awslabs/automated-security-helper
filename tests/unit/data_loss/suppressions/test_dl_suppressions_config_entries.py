"""Suppression and exclusion entries in a config: a bad one is located, the rest survive."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.models.core import AshSuppression
from automated_security_helper.utils.suppression_matcher import active_ignore_paths
from automated_security_helper.utils.unknown_keys import WARN_UNKNOWN_KEYS
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    dl_settings,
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
    assert_refusal,
)

pytestmark = pytest.mark.unit


def _document():
    return {
        "project_name": "data-loss-suppressions",
        "global_settings": {
            "suppressions": [
                {"rule_id": "B101", "path": "src/a.py", "reason": "test asserts"},
                {"rule_id": "B602", "path": "src/b.py", "reason": "constant command"},
                {
                    "rule_id": "B603",
                    "path": "src/c.py",
                    "reason": "fixed argument list",
                },
            ],
            "exclusions": [
                {"rule_id": "B101", "path": "tests/", "reason": "tests assert"},
                {"rule_id": "B602", "path": "tools/", "reason": "tool scripts"},
                {"rule_id": "B603", "path": "scripts/", "reason": "maintainer scripts"},
            ],
        },
    }


def _validate(document, *, located=True, fail=False):
    warned = []
    context = {"strict_file_load": True, WARN_UNKNOWN_KEYS: warned}
    if located:
        # Read here, so a tree without the name fails this case alone.
        from automated_security_helper.utils.unknown_keys import ENTRY_DOCUMENT

        context[ENTRY_DOCUMENT] = document
    config = AshConfig.model_validate(document, strict=True, context=context)
    return config, warned


def _signature(entries):
    return [(e.rule_id, e.path, e.reason, e.expires) for e in entries]


def test_control_loads_every_entry_quietly(capture):
    document = _document()
    config, warned = _validate(document)
    entries = config.global_settings.suppressions
    assert _signature(entries) == [
        (s["rule_id"], s["path"], s["reason"], None)
        for s in document["global_settings"]["suppressions"]
    ]
    assert not any(e.has_unknown_keys for e in entries)
    assert warned == []
    assert_no_ash_warning(capture)


def test_a_wrong_type_refuses_the_whole_config_naming_the_entry():
    document = with_value_at(
        _document(), "/global_settings/suppressions/1/rule_id", 1234
    )
    with pytest.raises(ValidationError) as excinfo:
        _validate(document)
    assert_refusal(excinfo, ValidationError, "suppressions.1")


def test_a_missing_reason_refuses_the_whole_config_naming_the_entry():
    document = without_member(_document(), "/global_settings/suppressions/1/reason")
    with pytest.raises(ValidationError) as excinfo:
        _validate(document)
    assert_refusal(excinfo, ValidationError, "suppressions.1", "reason")


@pytest.mark.parametrize(
    "document",
    [
        with_value_at(_document(), "/global_settings/suppressions/1/rule_id", ""),
        with_member(_document(), "/global_settings/suppressions/1", "scope", {}),
        with_member(_document(), "/global_settings/suppressions/1", "line_start", 10),
    ],
    ids=["empty-field", "empty-scope", "out-of-range"],
)
def test_an_empty_or_inconsistent_entry_refuses_the_whole_config(document):
    if document["global_settings"]["suppressions"][1].get("line_start") == 10:
        document["global_settings"]["suppressions"][1]["line_end"] = 5
    with pytest.raises(ValidationError) as excinfo:
        _validate(document)
    assert_refusal(excinfo, ValidationError, "suppressions.1")


def test_two_spellings_of_one_expiry_refuse_the_config():
    document = _document()
    entry = document["global_settings"]["suppressions"][1]
    entry["expires"] = "2099-01-31"
    entry["expiration"] = "2099-02-28"
    with pytest.raises(ValidationError) as excinfo:
        _validate(document)
    assert_refusal(
        excinfo, ValidationError, "suppressions.1", "two spellings of one field"
    )


def test_an_oversized_reason_loads_whole(capture):
    big = oversized_text(1024 * 1024)
    document = with_value_at(_document(), "/global_settings/suppressions/1/reason", big)
    config, _ = _validate(document)
    assert config.global_settings.suppressions[1].reason == big
    assert_no_ash_warning(capture)


def test_a_lone_surrogate_in_a_reason_loads_as_written(capture):
    text = "constant command" + LONE_SURROGATE
    document = with_value_at(
        _document(), "/global_settings/suppressions/1/reason", text
    )
    config, _ = _validate(document)
    assert config.global_settings.suppressions[1].reason == text
    assert_no_ash_warning(capture)


def test_unknown_keys_on_two_entries_are_each_located():
    document = _document()
    for index in (1, 2):
        document = with_member(
            document,
            f"/global_settings/suppressions/{index}",
            "expiry",
            CANARY + "-2099-01-31",
        )
    config, warned = _validate(document)
    entries = config.global_settings.suppressions
    assert [e.has_unknown_keys for e in entries] == [False, True, True]
    assert len(warned) == 2
    assert len(set(warned)) == 2
    assert "in a suppression at global_settings.suppressions[1]" in warned[0]
    assert "in a suppression at global_settings.suppressions[2]" in warned[1]
    assert_not_echoed(warned)


def test_an_unknown_key_on_an_exclusion_is_located():
    document = with_member(
        _document(), "/global_settings/exclusions/1", "expiry", "2099-01-31"
    )
    _, warned = _validate(document)
    assert len(warned) == 1
    assert "global_settings.exclusions[1]" in warned[0]


def test_the_unlocated_text_is_kept_without_the_document():
    document = with_member(
        _document(), "/global_settings/suppressions/1", "expiry", "2099-01-31"
    )
    _, warned = _validate(document, located=False)
    assert len(warned) == 1
    assert " at global_settings" not in warned[0]
    assert "in a suppression." in warned[0]


def test_the_entry_validator_names_its_place_directly():
    document = _document()
    entry = dict(document["global_settings"]["suppressions"][1], expiry="2099-01-31")
    document["global_settings"]["suppressions"][1] = entry
    warned = []
    from automated_security_helper.utils.unknown_keys import ENTRY_DOCUMENT

    AshSuppression.model_validate(
        entry, context={WARN_UNKNOWN_KEYS: warned, ENTRY_DOCUMENT: document}
    )
    assert len(warned) == 1
    assert "global_settings.suppressions[1]" in warned[0]


def test_the_expiration_spelling_warning_names_each_entry():
    document = _document()
    for index in (1, 2):
        document = with_member(
            document,
            f"/global_settings/suppressions/{index}",
            "expiration",
            "2099-01-31",
        )
    _, warned = _validate(document)
    assert len(warned) == 2
    assert len(set(warned)) == 2
    assert "global_settings.suppressions[1]" in warned[0]
    assert "global_settings.suppressions[2]" in warned[1]


def test_unknown_keys_refuse_under_fail_on_unknown_keys():
    document = with_member(
        _document(), "/global_settings/suppressions/1", "expiry", "2099-01-31"
    )
    with pytest.raises(ValidationError) as excinfo:
        AshConfig.model_validate(
            document, strict=True, context={"strict_file_load": True}
        )
    assert_refusal(excinfo, ValidationError, "Unknown key 'expiry'", "in a suppression")


@pytest.mark.parametrize(
    "path", ["", ".", "./", "/"], ids=["empty", "dot", "dot-slash", "root"]
)
def test_an_exclusion_whose_path_names_no_file_is_kept_and_named(capture, path):
    document = with_value_at(_document(), "/global_settings/exclusions/1/path", path)
    config, _ = _validate(document)
    entries = config.global_settings.exclusions
    active = active_ignore_paths(entries, where="global_settings.exclusions")
    assert [e.path for e in active] == ["tests/", path, "scripts/"]
    assert_ash_warning_naming(capture, "global_settings.exclusions[1]", "names no file")
    assert_not_echoed(ash_messages(capture))


@given(
    st.lists(
        st.sampled_from(
            [
                ("B101", "src/a.py"),
                ("B602", "src/b.py"),
                ("B603", "src/c.py"),
                ("B105", "src/d.py"),
            ]
        ),
        min_size=3,
        max_size=6,
    ),
    st.sets(st.integers(min_value=0, max_value=5), min_size=1, max_size=2),
)
@dl_settings(uses_tmp_path=False)
def test_every_bad_entry_is_located_and_the_others_survive(pairs, picks):
    bad = sorted(i for i in picks if i < len(pairs))
    if not bad:
        return
    document = {
        "project_name": "p",
        "global_settings": {
            "suppressions": [{"rule_id": r, "path": p, "reason": "r"} for r, p in pairs]
        },
    }
    for index in bad:
        document = with_member(
            document, f"/global_settings/suppressions/{index}", "expiry", "2099-01-31"
        )
    config, warned = _validate(document)
    entries = config.global_settings.suppressions
    assert [e.has_unknown_keys for e in entries] == [
        i in bad for i in range(len(pairs))
    ]
    assert len(warned) == len(bad)
    for text, index in zip(warned, bad):
        assert f"global_settings.suppressions[{index}]" in text
    for index, (rule, path) in enumerate(pairs):
        assert (entries[index].rule_id, entries[index].path) == (rule, path)
