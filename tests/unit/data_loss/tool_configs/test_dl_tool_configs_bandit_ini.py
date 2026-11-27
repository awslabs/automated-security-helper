"""One bad line of the operator's .bandit file must not drop its other excludes."""

import sys
from pathlib import Path

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.bandit_scanner import (
    BanditScanner,
    BanditScannerConfig,
    BanditScannerConfigOptions,
    bandit_excluded_path_globs,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    SURROGATE_AS_UTF8,
    UNDECODABLE_UTF8,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file, scan_context

pytestmark = [
    pytest.mark.unit,
    pytest.mark.usefixtures("no_tool_probes"),
    pytest.mark.skipif(
        sys.platform == "win32", reason="bandit exclude entries are POSIX paths here"
    ),
]

_HEAD = "[bandit]\nskips = B101\n"
_EXCLUDE = "exclude = vendored/,generated/,examples/\n"
_ENTRIES = ("vendored/", "generated/", "examples/")


def _globs(source: Path, entries=_ENTRIES) -> list:
    anchor = source.as_posix()
    return [g for entry in entries for g in bandit_excluded_path_globs(anchor, entry)]


def _build(tmp_path: Path, content):
    ini = operator_file(tmp_path, ".bandit", content)
    context = scan_context(tmp_path)
    scanner = BanditScanner(
        context=context,
        config=BanditScannerConfig(
            options=BanditScannerConfigOptions(config_file=str(ini))
        ),
    )
    assert scanner._ini_file == ini
    return scanner, context.source_dir


def test_control_the_fixture_reads_all_three_entries(tmp_path, capture):
    scanner, source = _build(tmp_path, _HEAD + _EXCLUDE)
    capture.clear()
    assert scanner._ini_excludes(source) == _globs(source)
    assert_no_ash_warning(capture)


def test_a_line_with_no_delimiter_is_named_and_no_entry_is_applied(tmp_path, capture):
    # An exclude list narrows the scan: after a parse error the file's entries
    # stay unapplied, as before, and the bad line is named.
    scanner, source = _build(tmp_path, _HEAD + CANARY + "\n" + _EXCLUDE)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(
        capture, ".bandit", "line 3", "none of its exclude entries are applied"
    )
    assert_not_echoed(ash_messages(capture))


def test_every_bad_line_is_named(tmp_path, capture):
    text = _HEAD + CANARY + "\n" + _EXCLUDE + CANARY + "x\n"
    scanner, source = _build(tmp_path, text)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, ".bandit", "lines 3, 5")
    assert_not_echoed(ash_messages(capture))


def test_a_missing_section_header_is_named(tmp_path, capture):
    scanner, source = _build(tmp_path, "skips = B101\n" + _EXCLUDE)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, ".bandit", "line 1", "section")


def test_an_empty_entry_names_no_path_and_the_rest_stay(tmp_path, capture):
    scanner, source = _build(tmp_path, _HEAD + "exclude = vendored/,,examples/\n")
    capture.clear()
    assert scanner._ini_excludes(source) == _globs(source, ("vendored/", "examples/"))


def test_an_entry_holding_a_nul_is_left_out_and_named(tmp_path, capture):
    scanner, source = _build(
        tmp_path, _HEAD + "exclude = vendored/,gen" + chr(0) + "erated/,examples/\n"
    )
    capture.clear()
    assert scanner._ini_excludes(source) == _globs(source, ("vendored/", "examples/"))
    assert_ash_warning_naming(capture, "exclude entries", "NUL")


def test_a_surrogate_byte_sequence_is_named_not_swallowed(tmp_path, capture):
    scanner, source = _build(
        tmp_path,
        (_HEAD + "# note ").encode() + SURROGATE_AS_UTF8 + b"\n" + _EXCLUDE.encode(),
    )
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, ".bandit", "not UTF-8", "line 3")


def test_undecodable_bytes_are_named_without_echo(tmp_path, capture):
    data = (
        (_HEAD + "# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + _EXCLUDE.encode()
    )
    scanner, source = _build(tmp_path, data)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, ".bandit", "not UTF-8", "line 3")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_option_is_named(tmp_path, capture):
    text = (
        _HEAD
        + "exclude = vendored/,generated/\n"
        + "exclude = examples/,"
        + CANARY
        + "\n"
    )
    scanner, source = _build(tmp_path, text)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, "'exclude'", "[bandit]", "line 4")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_section_is_named(tmp_path, capture):
    text = _HEAD + "[bandit]\n" + _EXCLUDE
    scanner, source = _build(tmp_path, text)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, "[bandit]", "line 3")


def test_a_percent_sign_in_a_value_is_named_without_echo(tmp_path, capture):
    text = _HEAD + "exclude = vendored/,gen%" + CANARY + "/,examples/\n"
    scanner, source = _build(tmp_path, text)
    capture.clear()
    assert scanner._ini_excludes(source) == []
    assert_ash_warning_naming(capture, "'exclude'", "[bandit]", "'%'")
    assert_not_echoed(ash_messages(capture))


def test_keys_bandit_reads_itself_draw_no_warning(tmp_path, capture):
    text = _HEAD + _EXCLUDE + "excludes = x\n[other]\na = b\n"
    scanner, source = _build(tmp_path, text)
    capture.clear()
    assert scanner._ini_excludes(source) == _globs(source)
    assert_no_ash_warning(capture)


def test_a_bandit_file_in_the_tree_is_not_read(tmp_path):
    context = scan_context(tmp_path)
    (context.source_dir / ".bandit").write_text(
        "[bandit]\nexclude = tests/\n", encoding="utf-8"
    )
    scanner = BanditScanner(context=context, config=BanditScannerConfig())
    assert scanner._ini_file is None
    assert scanner._ini_excludes(context.source_dir) == []
