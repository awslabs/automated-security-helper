"""actionlint ignore patterns: one bad element is left out or the file is named."""

import datetime
import shutil
from pathlib import Path

import pytest
import yaml

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    actionlint_scanner as module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.actionlint_scanner import (
    ActionlintScanner,
    ActionlintScannerConfig,
    ActionlintScannerConfigOptions,
    IgnorePatternsUnlisted,
    config_ignore_patterns,
)
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file, scan_context

pytestmark = [pytest.mark.unit]

_PATTERNS = [
    'label ".+" is unknown',
    "shellcheck reported issue in this script",
    'property ".+" is not defined',
]

_FIXTURE_REPO = (
    Path(__file__).resolve().parents[3]
    / "test_data"
    / "scanners"
    / "actionlint"
    / "repo"
)
_FAKE_ACTIONLINT = "/opt/fake/bin/actionlint"
_CONFIG = "ci/actionlint.yaml"


def _text(patterns=None, extra="") -> str:
    entries = "".join(f"      - '{p}'\n" for p in (patterns or _PATTERNS))
    return "paths:\n  .github/workflows/**/*.yml:\n    ignore:\n" + entries + extra


def _read(tmp_path, content):
    return config_ignore_patterns(operator_file(tmp_path, "actionlint.yaml", content))


def _refusal(tmp_path, content) -> str:
    """The text of the refusal ``config_ignore_patterns`` raises for *content*."""
    with pytest.raises(IgnorePatternsUnlisted) as raised:
        _read(tmp_path, content)
    return str(raised.value)


def _error_line(text: str) -> int:
    """The 1-based line PyYAML's own error gives for *text*."""
    try:
        yaml.safe_load(text)
    except yaml.YAMLError as error:
        return error.problem_mark.line + 1
    raise AssertionError("the text parses")


def _date_error_text() -> str:
    """Python's own text for the date PyYAML's constructor refuses."""
    try:
        datetime.date(2001, 13, 45)
    except ValueError as error:
        return str(error)
    raise AssertionError("the date is valid")


# The second entry is cut inside its quotes after the canary, so the error
# sits on the line that holds it: a text built with str(error) would show it.
_QUOTED = 'paths:\n  a/*.yml:\n    ignore:\n      - "one"\n      - "' + CANARY + '"\n'
_TRUNCATED = _QUOTED[: _QUOTED.index(CANARY) + len(CANARY)]
_DATE = _text(extra=f"note: 2001-13-45\nother: {CANARY}\n")
_NESTED = _text(extra="deep: " + "[" * 3000 + "]" * 3000 + f"\nother: {CANARY}\n")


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
    # The cause is the date constructor's own text. A refusal that kept only the
    # exception's class name, or a fixed sentence, would not hold it.
    text = _refusal(tmp_path, _DATE)
    assert _date_error_text() in text, text
    assert_not_echoed([text])


def test_a_directory_is_named(tmp_path):
    # The cause is the operating system's text for the open that failed, which
    # holds the path. A refusal that kept only the class name would not.
    path = tmp_path / "operator" / "actionlint.yaml"
    path.mkdir(parents=True)
    with pytest.raises(IgnorePatternsUnlisted) as raised:
        config_ignore_patterns(path)
    assert path.name in str(raised.value), str(raised.value)


def test_a_truncated_file_is_named(tmp_path):
    # The line is the one PyYAML's own error gives for the same text. A refusal
    # that dropped the line from its text would not hold it.
    text = _refusal(tmp_path, _TRUNCATED)
    assert f"line {_error_line(_TRUNCATED)}" in text, text
    assert_not_echoed([text])


def test_a_file_nested_past_the_reader_is_named(tmp_path):
    # The cause is the recursion error's own text. A refusal that kept only the
    # exception's class name (RecursionError) would not hold it in lowercase.
    text = _refusal(tmp_path, _NESTED)
    assert "recursion" in text, text
    assert_not_echoed([text])


def _scan(tmp_path, monkeypatch, config_text: str) -> list:
    """Scan a copy of a fixture repository in process with the operator's
    actionlint config at ci/actionlint.yaml. actionlint is not started: its
    path is a stand-in and the runner that would start it is replaced, so the
    argv of each run it would have made is what comes back."""
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig(), config_overrides=[])
    context = scan_context(tmp_path, config=config)
    source = Path(context.source_dir)
    shutil.copytree(_FIXTURE_REPO, source, dirs_exist_ok=True)
    (source / "ci").mkdir()
    write_text(source / _CONFIG, config_text)
    scanner = ActionlintScanner(
        context=context,
        config=ActionlintScannerConfig(
            enabled=True, options=ActionlintScannerConfigOptions(config_file=_CONFIG)
        ),
    )
    monkeypatch.setattr(
        module,
        "find_absolute_executable",
        lambda name: _FAKE_ACTIONLINT if name == "actionlint" else None,
    )
    runs: list = []

    def run(command, **kwargs):
        runs.append(list(command))
        scanner.exit_code = 0
        return {"returncode": 0, "stdout": '{"version":"1","errors":[]}'}

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    scanner.scan(target=source, target_type="source")
    return runs


@pytest.mark.parametrize(
    ("config_text", "cause"),
    [
        pytest.param(_DATE, _date_error_text(), id="date"),
        pytest.param(_TRUNCATED, f"line {_error_line(_TRUNCATED)}", id="truncated"),
        pytest.param(_NESTED, "recursion", id="nested"),
    ],
)
def test_the_scan_warns_with_the_config_file_and_the_cause(
    tmp_path, monkeypatch, capture, config_text, cause
):
    # The refusal carries the cause only; the file is named by the scan's own
    # warning, which is what the operator reads.
    runs = _scan(tmp_path, monkeypatch, config_text)
    assert runs, "the scan stopped before it reached the stand-in for actionlint"
    assert_ash_warning_naming(
        capture, _CONFIG, "could not list the findings", "ignores", cause
    )
    assert_not_echoed(ash_messages(capture))


def test_the_scan_lists_a_null_entry_as_an_empty_pattern(
    tmp_path, monkeypatch, capture
):
    text = "paths:\n  a/*.yml:\n    ignore:\n      - 'one'\n      -\n      - 'two'\n"
    _scan(tmp_path, monkeypatch, text)
    assert_ash_warning_naming(capture, _CONFIG, "findings matching '', 'one', 'two'")
