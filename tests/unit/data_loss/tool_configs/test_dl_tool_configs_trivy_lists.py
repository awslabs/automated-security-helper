"""One bad element of the operator's trivy config must not drop the other entries."""

import sys
from pathlib import Path

import pytest
import yaml

from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
    TrivyScannerConfigOptions,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    yaml_text,
    yaml_text_with_lone_surrogate_at,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file, scan_context

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

_DIRS = ["vendored", "generated", "examples"]
_FILES = ["notes.txt", "draft.txt", "scratch.txt"]
_DOC = {"scan": {"skip-dirs": _DIRS, "skip-files": _FILES}}


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in (
        "TRIVY_SKIP_DIRS",
        "TRIVY_SKIP_FILES",
        "TRIVY_SCANNERS",
        "ASH_OFFLINE",
    ):
        monkeypatch.delenv(name, raising=False)


def _scanner(tmp_path: Path) -> TrivyScanner:
    return TrivyScanner(
        context=scan_context(tmp_path),
        config=TrivyScannerConfig(options=TrivyScannerConfigOptions(offline=False)),
    )


def _read(tmp_path: Path, content, capture, section="scan", key="skip-dirs"):
    """The list read from the file; the warnings of the read are in ``capture``."""
    path = operator_file(tmp_path, "operator-trivy.yaml", content)
    scanner = _scanner(tmp_path)
    capture.clear()
    return scanner._config_file_list([f"--config={path}"], section, key)


def test_control_the_fixture_gives_the_lists_as_written(tmp_path, capture):
    assert _read(tmp_path, yaml_text(_DOC), capture) == _DIRS
    assert_no_ash_warning(capture)
    files = _read(tmp_path / "b", yaml_text(_DOC), capture, key="skip-files")
    assert files == _FILES
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("~", id="null"),
        pytest.param("yes", id="yes-word"),
        pytest.param("010", id="octal"),
        pytest.param("2001-01-01", id="date"),
    ],
)
def test_a_non_text_entry_is_left_out_and_named(tmp_path, capture, token):
    text = "scan:\n  skip-dirs:\n    - vendored\n    - " + token + "\n    - examples\n"
    assert _read(tmp_path, text, capture) == ["vendored", "examples"]
    assert_ash_warning_naming(
        capture, "operator-trivy.yaml", "scan.skip-dirs", "Entry 2"
    )


def test_a_mapping_value_is_named(tmp_path, capture):
    assert _read(tmp_path, "scan:\n  skip-dirs:\n    vendored: 1\n", capture) == []
    assert_ash_warning_naming(capture, "scan.skip-dirs", "neither a list nor a string")


def test_a_list_section_is_named(tmp_path, capture):
    assert _read(tmp_path, "scan:\n  - vendored\n", capture) == []
    assert_ash_warning_naming(capture, "'scan'", "not a mapping")


def test_a_missing_key_reads_as_nothing_without_a_warning(tmp_path, capture):
    assert _read(tmp_path, "scan: {}\n", capture) == []
    assert_no_ash_warning(capture)


def test_an_empty_entry_of_a_string_list_names_nothing(tmp_path, capture):
    text = 'scan:\n  skip-dirs: "vendored,,examples"\n'
    assert _read(tmp_path, text, capture) == ["vendored", "examples"]


def test_a_date_no_calendar_has_is_named(tmp_path, capture):
    text = yaml_text(_DOC) + "report-note: 2001-13-45\n"
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "names no day")


def test_a_directory_is_named(tmp_path, capture):
    path = tmp_path / "operator" / "operator-trivy.yaml"
    path.mkdir(parents=True)
    scanner = _scanner(tmp_path)
    capture.clear()
    assert scanner._config_file_list([f"--config={path}"], "scan", "skip-dirs") == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "cannot be opened")


def test_undecodable_bytes_are_named_without_echo(tmp_path, capture):
    data = (
        ("# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + yaml_text(_DOC).encode()
    )
    assert _read(tmp_path, data, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "not UTF-8", "line 1")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_section_is_named_and_the_last_wins(tmp_path, capture):
    text = yaml_text_with_repeated_key(_DOC, "/scan", {"skip-files": _FILES})
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "'scan'", "more than once")


def test_a_truncated_file_is_named_with_its_line(tmp_path, capture):
    quoted = (
        'scan:\n  skip-dirs:\n    - "vendored"\n    - "generated"\n    - "examples"\n'
    )
    cut = cut_inside(quoted, '"generated"')
    with pytest.raises(yaml.YAMLError) as caught:
        yaml.safe_load(cut)
    assert _read(tmp_path, cut, capture) == []
    assert_ash_warning_naming(capture, f"line {caught.value.problem_mark.line + 1}")


def test_a_file_nested_past_the_reader_is_named(tmp_path, capture):
    text = yaml_text(_DOC) + "deep: " + "[" * 3000 + "]" * 3000 + "\n"
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "nests deeper")


def test_one_warning_per_file_and_subject(tmp_path, capture):
    path = operator_file(tmp_path, "operator-trivy.yaml", "scan: [x]\n")
    scanner = _scanner(tmp_path)
    capture.clear()
    for _ in range(3):
        scanner._config_file_list([f"--config={path}"], "scan", "skip-dirs")
    assert (
        len([w for w in ash_warnings(capture) if "not a mapping" in w.getMessage()])
        == 1
    )


@pytest.mark.skipif(
    sys.platform == "win32", reason="a lone surrogate encodes on Windows"
)
def test_an_entry_no_argument_can_carry_is_left_out_and_named(tmp_path, capture):
    text = yaml_text_with_lone_surrogate_at(_DOC, "/scan/skip-dirs/1")
    listed = _read(tmp_path, text, capture)
    assert listed == ["vendored", "examples"]
    assert_ash_warning_naming(
        capture, "Entry 2", "scan.skip-dirs", "no command-line argument can carry"
    )


def test_a_letter_case_spelling_is_named_and_not_read(tmp_path, capture):
    text = "Scan:\n  Skip-Dirs:\n    - vendored\n"
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "'Scan'")


def test_a_letter_case_key_under_the_section_is_named(tmp_path, capture):
    text = "scan:\n  Skip-Dirs:\n    - vendored\n"
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "'Skip-Dirs'")


def test_a_dotted_key_is_named_and_not_read(tmp_path, capture):
    text = "scan.skip-dirs:\n  - vendored\n"
    assert _read(tmp_path, text, capture) == []
    assert_ash_warning_naming(capture, "operator-trivy.yaml", "'scan.skip-dirs'")
