"""actionlint ignore patterns: one bad element is left out or the file is named."""

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.actionlint_scanner import (
    IgnorePatternsUnlisted,
    config_ignore_patterns,
)
from tests.unit.data_loss.dl_kit.dl_mutations import UNDECODABLE_UTF8, cut_inside
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file

pytestmark = [pytest.mark.unit]

_PATTERNS = [
    'label ".+" is unknown',
    "shellcheck reported issue in this script",
    'property ".+" is not defined',
]


def _text(patterns=None, extra="") -> str:
    entries = "".join(f"      - '{p}'\n" for p in (patterns or _PATTERNS))
    return "paths:\n  .github/workflows/**/*.yml:\n    ignore:\n" + entries + extra


def _read(tmp_path, content):
    return config_ignore_patterns(operator_file(tmp_path, "actionlint.yaml", content))


def test_control_the_three_patterns_are_listed_sorted(tmp_path):
    assert _read(tmp_path, _text()) == sorted(_PATTERNS)


def test_a_mapping_entry_is_left_out(tmp_path):
    text = "paths:\n  a/*.yml:\n    ignore:\n      - 'one'\n      - {x: y}\n      - 'two'\n"
    assert _read(tmp_path, text) == ["one", "two"]


def test_a_null_entry_is_listed_as_the_empty_string(tmp_path):
    text = "paths:\n  a/*.yml:\n    ignore:\n      - 'one'\n      -\n      - 'two'\n"
    assert _read(tmp_path, text) == ["", "one", "two"]


def test_a_missing_paths_key_and_an_empty_list_give_nothing(tmp_path):
    assert _read(tmp_path, "self-hosted-runner:\n  labels: [a]\n") == []
    assert _read(tmp_path / "b", "paths:\n  a/*.yml:\n    ignore: []\n") == []


def test_other_top_level_keys_do_not_change_the_list(tmp_path):
    assert _read(
        tmp_path, _text(extra="self-hosted-runner:\n  labels: [a]\n")
    ) == sorted(_PATTERNS)


def test_a_byte_that_is_not_utf8_is_read_as_replacement(tmp_path):
    data = b"# " + UNDECODABLE_UTF8 + b"\n" + _text().encode()
    assert _read(tmp_path, data) == sorted(_PATTERNS)


def test_a_date_no_calendar_has_is_named(tmp_path):
    with pytest.raises(IgnorePatternsUnlisted):
        _read(tmp_path, _text(extra="note: 2001-13-45\n"))


def test_a_directory_is_named(tmp_path):
    path = tmp_path / "operator" / "actionlint.yaml"
    path.mkdir(parents=True)
    with pytest.raises(IgnorePatternsUnlisted):
        config_ignore_patterns(path)


def test_a_truncated_file_is_named(tmp_path):
    quoted = 'paths:\n  a/*.yml:\n    ignore:\n      - "one"\n      - "two"\n'
    with pytest.raises(IgnorePatternsUnlisted):
        _read(tmp_path, cut_inside(quoted, '"two"'))


def test_a_file_nested_past_the_reader_is_named(tmp_path):
    with pytest.raises(IgnorePatternsUnlisted):
        _read(tmp_path, _text(extra="deep: " + "[" * 3000 + "]" * 3000 + "\n"))
