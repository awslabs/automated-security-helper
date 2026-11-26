"""One bad element of the operator's trivy config must not drop the other entries."""

from pathlib import Path
from unittest.mock import patch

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
    yaml_text_with_repeated_key,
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


def _read(tmp_path: Path, content, section="scan", key="skip-dirs"):
    path = operator_file(tmp_path, "operator-trivy.yaml", content)
    scanner = TrivyScanner(
        context=scan_context(tmp_path),
        config=TrivyScannerConfig(options=TrivyScannerConfigOptions(offline=False)),
    )
    messages: list = []
    with patch.object(
        scanner, "_plugin_log", side_effect=lambda m, **k: messages.append(str(m))
    ):
        listed = scanner._config_file_list([f"--config={path}"], section, key)
    return listed, messages


def _named(messages, *needles) -> bool:
    return any(all(n in m for n in needles) for m in messages)


def test_control_the_fixture_gives_the_lists_as_written(tmp_path):
    listed, messages = _read(tmp_path, yaml_text(_DOC))
    assert listed == _DIRS
    assert messages == []
    files, _ = _read(tmp_path / "b", yaml_text(_DOC), key="skip-files")
    assert files == _FILES


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("~", id="null"),
        pytest.param("yes", id="yes-word"),
        pytest.param("010", id="octal"),
        pytest.param("2001-01-01", id="date"),
    ],
)
def test_a_non_text_entry_is_left_out_and_named(tmp_path, token):
    text = "scan:\n  skip-dirs:\n    - vendored\n    - " + token + "\n    - examples\n"
    listed, messages = _read(tmp_path, text)
    assert listed == ["vendored", "examples"]
    assert _named(messages, "operator-trivy.yaml", "scan.skip-dirs", "Entry 2")


def test_a_mapping_value_is_named(tmp_path):
    listed, messages = _read(tmp_path, "scan:\n  skip-dirs:\n    vendored: 1\n")
    assert listed == []
    assert _named(messages, "scan.skip-dirs", "neither a list nor a string")


def test_a_list_section_is_named(tmp_path):
    listed, messages = _read(tmp_path, "scan:\n  - vendored\n")
    assert listed == []
    assert _named(messages, "'scan'", "not a mapping")


def test_a_missing_key_reads_as_nothing_without_a_warning(tmp_path):
    listed, messages = _read(tmp_path, "scan: {}\n")
    assert listed == [] and messages == []


def test_an_empty_entry_of_a_string_list_names_nothing(tmp_path):
    listed, _ = _read(tmp_path, 'scan:\n  skip-dirs: "vendored,,examples"\n')
    assert listed == ["vendored", "examples"]


def test_a_date_no_calendar_has_is_named(tmp_path):
    listed, messages = _read(tmp_path, yaml_text(_DOC) + "report-note: 2001-13-45\n")
    assert listed == []
    assert _named(messages, "operator-trivy.yaml", "names no day")


def test_a_directory_is_named(tmp_path):
    path = tmp_path / "operator" / "operator-trivy.yaml"
    path.mkdir(parents=True)
    scanner = TrivyScanner(
        context=scan_context(tmp_path),
        config=TrivyScannerConfig(options=TrivyScannerConfigOptions(offline=False)),
    )
    messages: list = []
    with patch.object(
        scanner, "_plugin_log", side_effect=lambda m, **k: messages.append(str(m))
    ):
        assert (
            scanner._config_file_list([f"--config={path}"], "scan", "skip-dirs") == []
        )
    assert _named(messages, "operator-trivy.yaml", "cannot be opened")


def test_undecodable_bytes_are_named_without_echo(tmp_path):
    data = (
        ("# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + yaml_text(_DOC).encode()
    )
    listed, messages = _read(tmp_path, data)
    assert listed == []
    assert _named(messages, "operator-trivy.yaml", "not UTF-8", "line 1")
    assert not any(CANARY in m for m in messages)


def test_a_repeated_section_is_named_and_the_last_wins(tmp_path):
    text = yaml_text_with_repeated_key(_DOC, "/scan", {"skip-files": _FILES})
    listed, messages = _read(tmp_path, text)
    assert listed == []
    assert _named(messages, "'scan'", "more than once")


def test_a_truncated_file_is_named_with_its_line(tmp_path):
    quoted = (
        'scan:\n  skip-dirs:\n    - "vendored"\n    - "generated"\n    - "examples"\n'
    )
    cut = cut_inside(quoted, '"generated"')
    with pytest.raises(yaml.YAMLError) as caught:
        yaml.safe_load(cut)
    listed, messages = _read(tmp_path, cut)
    assert listed == []
    assert _named(messages, f"line {caught.value.problem_mark.line + 1}")


def test_a_file_nested_past_the_reader_is_named(tmp_path):
    text = yaml_text(_DOC) + "deep: " + "[" * 3000 + "]" * 3000 + "\n"
    listed, messages = _read(tmp_path, text)
    assert listed == []
    assert _named(messages, "operator-trivy.yaml", "nests deeper")


def test_one_warning_per_file_and_subject(tmp_path):
    path = operator_file(tmp_path, "operator-trivy.yaml", "scan: [x]\n")
    scanner = TrivyScanner(
        context=scan_context(tmp_path),
        config=TrivyScannerConfig(options=TrivyScannerConfigOptions(offline=False)),
    )
    messages: list = []
    with patch.object(
        scanner, "_plugin_log", side_effect=lambda m, **k: messages.append(str(m))
    ):
        for _ in range(3):
            scanner._config_file_list([f"--config={path}"], "scan", "skip-dirs")
    assert len([m for m in messages if "not a mapping" in m]) == 1
