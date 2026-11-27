"""The workspace overlay's list replaces the project's list: the rule holds and
the entries it leaves out are named, once."""

import json

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

#: A key the operator's overlay reads from the environment: its resolved value
#: is what a message must not print.
PLANTED_KEY = "dl-planted-key-value"

#: A key holding a newline. YAML reads one from a double-quoted scalar's escape
#: (a newline written inside the quotes is folded to a space), and the warning
#: shows it as that escape's hex form, a backslash then x0a.
NEWLINE_KEY = "dl" + chr(10) + "key"
NEWLINE_KEY_SHOWN = "dl" + chr(92) + "x0akey"

PROJECT = """\
global_settings:
  severity_threshold: LOW
  suppressions:
    - {rule_id: B101, path: "tests/**", reason: "project"}
    - {rule_id: B105, path: "src/settings.py", reason: "project"}
    - {rule_id: B603, path: "scripts/**", reason: "project"}
scanners:
  bandit:
    options:
      confidence_level: high
"""

OPERATOR = """\
global_settings:
  suppressions:
    - {rule_id: B602, path: "tools/**", reason: operator}
"""


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    return write_text(path, text)


def _resolve(tmp_path, project_text, operator_text):
    project = _put(tmp_path / "repo" / ".ash.yaml", project_text)
    operator = _put(tmp_path / "operator" / "ash.yaml", operator_text)
    return resolve_config(
        config_path=project,
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )


def _mentions(capture, pointer):
    return [r for r in ash_warnings(capture) if pointer in r.getMessage()]


def test_control_an_overlay_without_the_list_keeps_the_project_list(tmp_path, capture):
    config = _resolve(
        tmp_path,
        PROJECT,
        "global_settings:\n  severity_threshold: HIGH\n",
    )

    assert [s.rule_id for s in config.global_settings.suppressions] == [
        "B101",
        "B105",
        "B603",
    ]
    assert config.global_settings.severity_threshold == "HIGH"
    assert_no_ash_warning(capture)


def test_repeated_key_the_overlay_list_replaces_the_project_list_and_says_so(
    tmp_path, capture
):
    config = _resolve(tmp_path, PROJECT, OPERATOR)

    assert [s.rule_id for s in config.global_settings.suppressions] == ["B602"]
    assert config.global_settings.severity_threshold == "LOW"
    assert config.scanners.bandit.options.confidence_level == "high"
    assert_ash_warning_naming(
        capture,
        "The overlay config",
        "/global_settings/suppressions",
        "3 of the 3 entries",
        "positions 0, 1 and 2",
    )
    assert len(_mentions(capture, "/global_settings/suppressions")) == 1


def test_empty_field_an_empty_overlay_list_is_the_rule_and_is_reported_once(
    tmp_path, capture
):
    config = _resolve(tmp_path, PROJECT, "global_settings:\n  suppressions: []\n")

    assert [s.rule_id for s in config.global_settings.suppressions] == []
    assert_ash_warning_naming(
        capture,
        "The overlay config",
        "/global_settings/suppressions",
        "3 of the 3 entries",
        "positions 0, 1 and 2",
    )
    assert len(_mentions(capture, "/global_settings/suppressions")) == 1


def test_wrong_type_a_string_over_the_project_list_is_refused(tmp_path):
    with pytest.raises((ASHConfigValidationError, ASHConfigSourceError)) as excinfo:
        _resolve(tmp_path, PROJECT, "global_settings:\n  suppressions: B602\n")

    assert "suppressions" in str(excinfo.value)


def test_unknown_field_a_list_under_a_key_the_model_does_not_read_is_reported(
    tmp_path, capture
):
    _resolve(
        tmp_path,
        "scanners:\n  not-loaded:\n    options:\n      paths: [a, b, c]\n",
        "scanners:\n  not-loaded:\n    options:\n      paths: [d]\n",
    )

    assert_ash_warning_naming(
        capture, "/scanners/not-loaded/options/paths", "3 of the 3 entries"
    )


def test_unknown_field_a_key_holding_a_newline_is_named_on_one_line(tmp_path, capture):
    quoted = json.dumps(NEWLINE_KEY)

    _resolve(
        tmp_path,
        f"scanners:\n  not-loaded:\n    options:\n      {quoted}: [a, b, c]\n",
        f"scanners:\n  not-loaded:\n    options:\n      {quoted}: [d]\n",
    )

    record = assert_ash_warning_naming(
        capture,
        "/scanners/not-loaded/options/" + NEWLINE_KEY_SHOWN,
        "3 of the 3 entries",
    )
    assert chr(10) not in record.getMessage()


def test_unknown_field_a_key_the_overlay_read_from_the_environment_is_not_printed(
    tmp_path, capture, monkeypatch
):
    # The name must be one a config file may read: a name ending in KEY, TOKEN
    # and the like is a credential's and is left as written.
    monkeypatch.setenv("ASH_DL_OVERLAY_LABEL", PLANTED_KEY)

    _resolve(
        tmp_path,
        f"scanners:\n  not-loaded:\n    options:\n      {PLANTED_KEY}: [a, b, c]\n",
        "scanners:\n  not-loaded:\n    options:\n      ${ASH_DL_OVERLAY_LABEL}: [d]\n",
    )

    record = assert_ash_warning_naming(
        capture, "/scanners/not-loaded/options/<value>", "3 of the 3 entries"
    )
    assert PLANTED_KEY not in record.getMessage()
    assert_not_echoed(ash_messages(capture), PLANTED_KEY)


def test_unknown_field_a_slashed_key_read_from_the_environment_is_not_printed_in_a_pointer(
    tmp_path, capture, monkeypatch
):
    # A pointer writes "/" in a key as "~1": a value held there is a value the
    # message must not print in either spelling.
    slashed = "dl-planted/slashed~value"
    monkeypatch.setenv("ASH_DL_OVERLAY_LABEL", slashed)

    _resolve(
        tmp_path,
        f'scanners:\n  not-loaded:\n    options:\n      "{slashed}": [a, b, c]\n',
        "scanners:\n  not-loaded:\n    options:\n      ${ASH_DL_OVERLAY_LABEL}: [d]\n",
    )

    record = assert_ash_warning_naming(capture, "3 of the 3 entries")
    for spelling in (slashed, "dl-planted~1slashed~0value"):
        assert spelling not in record.getMessage()
        assert_not_echoed(ash_messages(capture), spelling)


def test_control_an_overlay_alone_has_nothing_to_replace(tmp_path, capture):
    operator = _put(tmp_path / "operator" / "ash.yaml", OPERATOR)
    (tmp_path / "empty").mkdir()

    config = resolve_config(
        source_dir=tmp_path / "empty",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    assert [s.rule_id for s in config.global_settings.suppressions] == ["B602"]
    assert _mentions(capture, "/global_settings/suppressions") == []
