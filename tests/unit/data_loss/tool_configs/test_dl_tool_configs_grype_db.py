"""The operator's grype db settings: an unread or mis-shaped file is named."""

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
    _declared_grype_db_bound,
)
from automated_security_helper.utils.content_databases import get
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file

pytestmark = [pytest.mark.unit]

_FIXTURE = (
    "db:\n  max-allowed-built-age: 24h\n  validate-age: true\n  auto-update: false\n"
    "check-for-app-update: false\n"
)


def _both() -> set:
    return set(get("grype-db").bound_env)


def _bound(tmp_path, content) -> dict:
    return _declared_grype_db_bound(
        {}, operator_file(tmp_path, "operator-grype.yaml", content)
    )


def test_control_the_operators_own_bounds_are_not_exported(tmp_path, capture):
    assert _bound(tmp_path, _FIXTURE) == {}
    assert_no_ash_warning(capture)


def test_a_db_list_is_named_and_both_bounds_are_exported(tmp_path, capture):
    assert set(_bound(tmp_path, "db: [max-allowed-built-age]\n")) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "db", "not a mapping")


@pytest.mark.parametrize("text", ["db: {}\n", "db:\n"])
def test_an_empty_db_exports_both_without_a_warning(tmp_path, capture, text):
    assert set(_bound(tmp_path, text)) == _both()
    assert_no_ash_warning(capture)


def test_a_missing_validate_age_exports_that_bound_only(tmp_path):
    text = "db:\n  max-allowed-built-age: 24h\n"
    assert set(_bound(tmp_path, text)) == {
        n for n in _both() if n.endswith("VALIDATE_AGE")
    }


def test_a_date_no_calendar_has_is_named(tmp_path, capture):
    assert set(_bound(tmp_path, _FIXTURE + "note: 2001-13-45\n")) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "names no day")


def test_a_directory_is_named(tmp_path, capture):
    path = tmp_path / "operator" / "operator-grype.yaml"
    path.mkdir(parents=True)
    assert set(_declared_grype_db_bound({}, path)) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "cannot be opened")


def test_undecodable_bytes_are_named_without_echo(tmp_path, capture):
    data = ("# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + _FIXTURE.encode()
    assert set(_bound(tmp_path, data)) == _both()
    assert_ash_warning_naming(capture, "not UTF-8", "line 1")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_db_key_is_named_and_the_last_wins(tmp_path, capture):
    text = "db:\n  max-allowed-built-age: 24h\ndb:\n  validate-age: true\n"
    bound = _bound(tmp_path, text)
    assert set(bound) == {n for n in _both() if n.endswith("MAX_ALLOWED_BUILT_AGE")}
    assert_ash_warning_naming(capture, "'db'", "more than once")


def test_a_truncated_file_is_named_with_a_line(tmp_path, capture):
    quoted = 'db:\n  max-allowed-built-age: "24h"\n  validate-age: "true"\n'
    assert set(_bound(tmp_path, cut_inside(quoted, '"true"'))) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "line ")


def test_a_flat_dotted_key_is_named(tmp_path, capture):
    assert set(_bound(tmp_path, "db.max-allowed-built-age: 24h\n")) == _both()
    assert_ash_warning_naming(capture, "'db.max-allowed-built-age'")


def test_a_differently_cased_key_is_the_same_setting(tmp_path, capture):
    text = "DB:\n  Max-Allowed-Built-Age: 24h\n"
    bound = _bound(tmp_path, text)
    assert not any(n.endswith("MAX_ALLOWED_BUILT_AGE") for n in bound)
    assert_no_ash_warning(capture)


def test_a_file_nested_past_the_reader_is_named(tmp_path, capture):
    text = _FIXTURE + "deep: " + "[" * 3000 + "]" * 3000 + "\n"
    assert set(_bound(tmp_path, text)) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "nests deeper")
