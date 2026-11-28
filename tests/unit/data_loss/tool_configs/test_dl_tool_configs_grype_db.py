"""The operator's grype db settings: a bound they set is kept, a bad file is named."""

import pytest
import yaml

from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
    _declared_grype_db_bound,
)
from automated_security_helper.utils import repeated_keys
from automated_security_helper.utils.content_databases import get
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file

pytestmark = [pytest.mark.unit]

# The two variable names, written out once. The other rows compare with the
# registry's entry, which would move with it if a name were changed or dropped.
_MAX_AGE = "GRYPE_DB_MAX_ALLOWED_BUILT_AGE"
_VALIDATE_AGE = "GRYPE_DB_VALIDATE_AGE"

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


def _export_claims(capture, tmp_path) -> list:
    """The ASH messages that speak of an export, with the temporary directory the
    file sits in taken out of each so that its name cannot count."""
    return [
        message
        for message in captured_messages(capture)
        if "export" in message.replace(str(tmp_path), "")
    ]


def test_control_the_operators_own_bounds_are_not_exported(tmp_path, capture):
    assert _both() == {_MAX_AGE, _VALIDATE_AGE}
    assert _bound(tmp_path, _FIXTURE) == {}
    assert_no_ash_warning(capture)


def test_with_no_file_both_bounds_are_set_as_the_registry_declares_them():
    assert _declared_grype_db_bound({}, None) == get("grype-db").bound_env


@pytest.mark.parametrize(
    ("environ", "exported"),
    [
        pytest.param({_MAX_AGE: "48h"}, {_VALIDATE_AGE}, id="max-allowed-built-age"),
        pytest.param({_VALIDATE_AGE: "false"}, {_MAX_AGE}, id="validate-age"),
        pytest.param({_MAX_AGE: "48h", _VALIDATE_AGE: "false"}, set(), id="both"),
    ],
)
def test_a_bound_the_environment_sets_is_left_to_the_environment(
    tmp_path, capture, environ, exported
):
    path = operator_file(
        tmp_path, "operator-grype.yaml", "check-for-app-update: false\n"
    )
    assert set(_declared_grype_db_bound(environ, path)) == exported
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


def test_a_missing_max_allowed_built_age_exports_that_bound_only(tmp_path):
    assert set(_bound(tmp_path, "db:\n  validate-age: true\n")) == {_MAX_AGE}


@pytest.mark.parametrize(
    ("text", "key", "exported"),
    [
        pytest.param(
            "db.max-allowed-built-age: 24h\n",
            "db.max-allowed-built-age",
            {_VALIDATE_AGE},
            id="max-allowed-built-age",
        ),
        pytest.param(
            "db.validate-age: true\n",
            "db.validate-age",
            {_MAX_AGE},
            id="validate-age",
        ),
        pytest.param(
            "DB.Max-Allowed-Built-Age: 24h\n",
            "db.max-allowed-built-age",
            {_VALIDATE_AGE},
            id="letter-case",
        ),
    ],
)
def test_a_flat_bound_key_is_the_operators_own_and_is_named(
    tmp_path, capture, text, key, exported
):
    # grype reads db.<key> at the top level as the setting nested under db, so
    # the bound it sets is not replaced by one of ASH's own.
    assert set(_bound(tmp_path, text)) == exported
    assert_ash_warning_naming(
        capture, "operator-grype.yaml", f"'{key}'", "at the top level", "reads it as"
    )
    assert _export_claims(capture, tmp_path) == []


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "db.max-allowed-built-age: 24h\ndb.validate-age: true\n", id="both-flat"
        ),
        pytest.param(
            "db.max-allowed-built-age: 24h\ndb:\n  validate-age: true\n",
            id="flat-max-nested-validate",
        ),
        pytest.param(
            "db.validate-age: true\ndb:\n  max-allowed-built-age: 24h\n",
            id="flat-validate-nested-max",
        ),
    ],
)
def test_bounds_written_flat_and_nested_are_all_the_operators_own(tmp_path, text):
    assert _bound(tmp_path, text) == {}


def test_an_unrelated_flat_db_key_is_named_and_both_bounds_are_set(tmp_path, capture):
    assert set(_bound(tmp_path, "db.cache-dir: elsewhere\n")) == _both()
    assert_ash_warning_naming(
        capture,
        "operator-grype.yaml",
        "'db.cache-dir'",
        "does not read as a db setting",
    )
    assert _export_claims(capture, tmp_path) == []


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


@pytest.mark.parametrize(
    "error",
    [RecursionError, ValueError, yaml.YAMLError],
    ids=lambda error: error.__name__,
)
def test_an_error_in_the_repeat_check_does_not_discard_the_db_section(
    tmp_path, capture, monkeypatch, error
):
    # The file loaded and its db section was read. A walk over the same text that
    # then fails must not undo that: the operator's bounds are still theirs.
    def refuse(node):
        raise error("refused")

    monkeypatch.setattr(repeated_keys, "repeated_yaml_key", refuse)
    assert _bound(tmp_path, _FIXTURE) == {}
    assert_no_ash_warning(capture)


def test_a_truncated_file_is_named_with_its_line(tmp_path, capture):
    quoted = 'db:\n  max-allowed-built-age: "24h"\n  validate-age: "true"\n'
    cut = cut_inside(quoted, '"true"')
    with pytest.raises(yaml.YAMLError) as caught:
        yaml.safe_load(cut)
    line = caught.value.problem_mark.line + 1
    assert set(_bound(tmp_path, cut)) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", f"line {line},")


def test_a_differently_cased_key_is_the_same_setting(tmp_path, capture):
    text = "DB:\n  Max-Allowed-Built-Age: 24h\n"
    assert set(_bound(tmp_path, text)) == {_VALIDATE_AGE}
    assert_no_ash_warning(capture)


def test_a_file_nested_past_the_reader_is_named(tmp_path, capture):
    text = _FIXTURE + "deep: " + "[" * 3000 + "]" * 3000 + "\n"
    assert set(_bound(tmp_path, text)) == _both()
    assert_ash_warning_naming(capture, "operator-grype.yaml", "nests deeper")
