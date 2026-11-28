"""A lock file or an unused report nested past the parser's depth is refused by name.

The shared JSON reader lets the parser's RecursionError through. Two readers of
ASH's own files never caught it: the suppression lock that `ash suppress` reads
and the unused suppressions report that `ash config lint --fix-unused` reads.
The command ended in the runner's last-resort failure instead of its own
refusal, and what it had done before that (the lint output, the fix the
operator had confirmed) was lost with it.

Each row drives the command through the runner with its default exception
handling. A RecursionError that escapes the command then shows as the runner's
caught exception, and also as exit code 1, which is the code a refused lock
gives, so each row checks the exception as well as the code.
"""

import json

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.config import config_app
from automated_security_helper.cli.main import app
from automated_security_helper.utils.ash_lock import LOCK_RELATIVE_PATH
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_bytes_unchanged,
    assert_not_echoed,
)
from tests.utils.unused_report_layout import lay_out

pytestmark = pytest.mark.unit

#: Levels of nesting: far past the parser's depth, whatever the interpreter's limit.
NESTING = 100_000

#: `ash suppress` ends a lock it cannot use with `Error: <reason>` and exit 1
#: (cli/suppress.py `_load_lock` calls `_fail`, whose default code is 1).
LOCK_REFUSAL_EXIT_CODE = 1

#: `ash config lint --fix-unused` says why it comments nothing out of a report it
#: cannot read, and exits 0 (`unused_report_blocker` gives the reason; the same
#: code is pinned for a report that is not JSON by
#: tests/unit/cli/test_config_fix_unused_unreadable_and_unevaluated_reports.py).
REPORT_UNREADABLE_EXIT_CODE = 0


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch):
    for name in ("ASH_CONFIG", "ASH_SOURCE_DIR", "ASH_PLUGIN_MODULES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")


def _nested_too_deep(before, after):
    """A well-formed JSON document: `before`, the canary inside NESTING arrays, `after`."""
    return before + "[" * NESTING + json.dumps(CANARY) + "]" * NESTING + after


def _lock_text():
    return _nested_too_deep('{"files": ', ', "version": 1}')


def _report_text():
    return _nested_too_deep('{"unused_suppressions": ', "}")


def _verify(root):
    args = ["suppress", "verify", "--source-dir", str(root)]
    return CliRunner().invoke(app, args)


def _lint_fix_unused(config):
    args = ["lint", "--config", str(config), "--fix-unused"]
    return CliRunner().invoke(config_app, args, input="")


def _ended_by_its_own_exit(result):
    """True unless an error escaped the command.

    CliRunner reports an exception that escaped as exit code 1, so a command that
    crashes passes a check of the code alone when the code it gives is 1. A
    refusal raises typer.Exit, which the runner records as a SystemExit.
    """
    return result.exception is None or isinstance(result.exception, SystemExit)


def _output(result):
    return result.stdout + result.stderr


def _what_happened(result):
    """What the runner saw, as the message of a failed assertion."""
    escaped = ""
    if not _ended_by_its_own_exit(result):
        escaped = f" The runner caught {result.exception!r}."
    shown = _output(result)[:300]
    return f"exit code {result.exit_code}.{escaped} Output: {shown!r}"


def test_a_lock_nested_too_deep_is_refused_by_name_and_left_alone(tmp_path):
    lock = write_text(tmp_path / LOCK_RELATIVE_PATH, _lock_text())
    before = lock.read_bytes()

    result = _verify(tmp_path)
    seen = _what_happened(result)
    output = _output(result)

    assert result.exit_code == LOCK_REFUSAL_EXIT_CODE, seen
    assert _ended_by_its_own_exit(result), seen
    assert f"Error: {LOCK_RELATIVE_PATH}" in output, seen
    assert "Traceback" not in output, seen
    assert "RecursionError" not in output, seen
    assert_not_echoed([output])
    assert_bytes_unchanged(lock, before)
    assert "nests too deeply to read" in output, seen


def test_a_report_nested_too_deep_is_named_unreadable_and_edits_nothing(tmp_path):
    config, report = lay_out(tmp_path, _report_text())
    config_before = config.read_bytes()
    report_before = report.read_bytes()

    result = _lint_fix_unused(config)
    seen = _what_happened(result)
    output = _output(result)

    assert result.exit_code == REPORT_UNREADABLE_EXIT_CODE, seen
    assert _ended_by_its_own_exit(result), seen
    assert "unused suppressions report could not be read" in output, seen
    assert "Traceback" not in output, seen
    assert "RecursionError" not in output, seen
    assert_not_echoed([output])
    assert_bytes_unchanged(config, config_before)
    assert_bytes_unchanged(report, report_before)
    assert "nests too deeply to read" in output, seen


def test_control_a_lock_that_is_not_json_keeps_its_refusal(tmp_path):
    lock = write_text(tmp_path / LOCK_RELATIVE_PATH, "this is not json " + CANARY)
    before = lock.read_bytes()

    result = _verify(tmp_path)
    seen = _what_happened(result)
    output = _output(result)

    assert result.exit_code == LOCK_REFUSAL_EXIT_CODE, seen
    assert _ended_by_its_own_exit(result), seen
    assert f"Error: {LOCK_RELATIVE_PATH} is not valid JSON" in output, seen
    assert "Traceback" not in output, seen
    assert "nests too deeply" not in output, seen
    assert_not_echoed([output])
    assert_bytes_unchanged(lock, before)


def test_control_a_report_that_is_not_json_keeps_its_reason(tmp_path):
    config, report = lay_out(tmp_path, "this is not json " + CANARY)
    config_before = config.read_bytes()
    report_before = report.read_bytes()

    result = _lint_fix_unused(config)
    seen = _what_happened(result)
    output = _output(result)

    assert result.exit_code == REPORT_UNREADABLE_EXIT_CODE, seen
    assert _ended_by_its_own_exit(result), seen
    assert "unused suppressions report could not be read" in output, seen
    assert "Traceback" not in output, seen
    assert "nests too deeply" not in output, seen
    assert_not_echoed([output])
    assert_bytes_unchanged(config, config_before)
    assert_bytes_unchanged(report, report_before)
