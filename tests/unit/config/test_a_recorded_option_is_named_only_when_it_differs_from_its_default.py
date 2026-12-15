"""A config a shard recorded names a scanner option only when it holds a choice.

A results file records every option of every scanner, the ones nobody wrote at
their options models' own defaults, so a field's being present in a recorded
config says nothing about whether anyone wrote it. ``ash merge`` holds that
config to the rules for a repository's config (``SHARD_RECORDED``), and its
"Ignoring ..." warning has to name what a shard chose, not what the models fill
in: a shard that wrote nothing of its own gets no warning, and one that chose a
value gets the same warning whether or not the value is the operator's, so the
warning does not tell a guess from the answer.

Five options have a default other than nothing: opengrep's ``config``,
``metrics`` and ``patterns`` and semgrep's ``config`` and ``metrics``. A recorded
config that holds one of them at the model's default reads the same whether the
shard wrote it or left it out, so it is not named. A config file inside the
scanned tree is another source: its parsed model says which fields it wrote, so a
file that writes the default itself is still named.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.tool_config_trust import (
    confine_scanner_config_files,
)
from automated_security_helper.config.untrusted_source import SHARD_RECORDED
from automated_security_helper.utils.log import ASH_LOGGER

pytestmark = pytest.mark.unit

#: The options whose models default to something other than nothing, with that
#: default: what a results file records for them when no one wrote a value.
MODEL_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "opengrep": {"config": "p/ci", "metrics": "auto", "patterns": []},
    "semgrep": {"config": "p/ci", "metrics": "auto"},
}

ALL_FIVE: Set[str] = {
    f"scanners.{scanner}.options.{option}"
    for scanner, defaults in MODEL_DEFAULTS.items()
    for option in defaults
}

#: Each option with a value that is not its default, and another such value.
CHANGED = {
    "opengrep-config": ("opengrep", "config", "shard-rules", "operator-rules"),
    "opengrep-metrics": ("opengrep", "metrics", "on", "auto"),
    "opengrep-patterns": ("opengrep", "patterns", ["shard-pat"], ["operator-pat"]),
    "semgrep-config": ("semgrep", "config", "shard-rules", "operator-rules"),
    "semgrep-metrics": ("semgrep", "metrics", "on", "auto"),
}

RESULTS_FILE = "ash_aggregated_results.json"


@pytest.fixture
def ash_log():
    """ASH_LOGGER's records; it does not propagate, so caplog would see nothing."""
    records: List[logging.LogRecord] = []

    class _Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    handler = _Collect(level=logging.DEBUG)
    previous_level = ASH_LOGGER.level
    ASH_LOGGER.addHandler(handler)
    ASH_LOGGER.setLevel(logging.DEBUG)
    try:
        yield records
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(previous_level)


def _warnings(records: List[logging.LogRecord]) -> List[str]:
    return [r.getMessage() for r in records if r.levelno == logging.WARNING]


def _named(records: List[logging.LogRecord]) -> Set[str]:
    """The scanner options the "Ignoring ..." warnings name."""
    return {
        key
        for message in _warnings(records)
        if message.startswith("Ignoring")
        for key in re.findall(r"scanners\.[\w-]+\.options\.\w+", message)
    }


def _holding(changes: Optional[Dict[str, Dict[str, Any]]] = None) -> AshConfig:
    """A config that holds all five options as written fields.

    Each is at its model's default unless ``changes`` gives another value. That is
    what a results file holds: every field its models have, written or not.
    """
    changes = changes or {}
    return AshConfig.model_validate(
        {
            "scanners": {
                scanner: {"options": {**defaults, **changes.get(scanner, {})}}
                for scanner, defaults in MODEL_DEFAULTS.items()
            }
        }
    )


def _operators(changes: Dict[str, Dict[str, Any]]) -> AshConfig:
    """The operator's config: the options in ``changes`` set, every other at its default."""
    return AshConfig.model_validate(
        {
            "scanners": {
                scanner: {"options": options} for scanner, options in changes.items()
            }
        }
    )


def _value(config: AshConfig, scanner: str, option: str) -> Any:
    return getattr(getattr(config.scanners, scanner).options, option)


def test_a_file_that_writes_an_options_default_is_named_all_the_same(
    tmp_path: Path, ash_log: List[logging.LogRecord]
) -> None:
    """Control: a config file inside the tree says which fields it wrote.

    Its parsed model records them, so a default the file writes itself is the
    file's own choice, and the default source names it, as it did before.
    """
    config = _holding()

    confine_scanner_config_files(config, AshConfig(), [], [tmp_path / ".ash.yaml"])

    assert _named(ash_log) == ALL_FIVE


def test_a_recorded_config_holding_the_defaults_names_nothing(
    tmp_path: Path, ash_log: List[logging.LogRecord]
) -> None:
    """A shard that wrote nothing of its own gets no warning.

    A recorded config that holds a default reads the same whether the shard wrote
    it or left it out, so a shard that wrote the default itself is not named
    either.
    """
    config = _holding()

    confine_scanner_config_files(
        config,
        AshConfig(),
        [],
        [tmp_path / RESULTS_FILE],
        source=SHARD_RECORDED,
    )

    assert _warnings(ash_log) == []


@pytest.mark.parametrize(
    ("scanner", "option", "value"),
    [values[:3] for values in CHANGED.values()],
    ids=list(CHANGED),
)
def test_a_recorded_default_is_not_named_whatever_the_operator_chose(
    tmp_path: Path,
    ash_log: List[logging.LogRecord],
    scanner: str,
    option: str,
    value: Any,
) -> None:
    """The shard's value is the model's default, so nothing the shard chose is replaced.

    The operator's own value is what the merged config holds, named or not.
    """
    config = _holding()

    confine_scanner_config_files(
        config,
        _operators({scanner: {option: value}}),
        [],
        [tmp_path / RESULTS_FILE],
        source=SHARD_RECORDED,
    )

    assert _warnings(ash_log) == []
    assert _value(config, scanner, option) == value


@pytest.mark.parametrize(
    "operator_agrees", [True, False], ids=["operator-agrees", "operator-differs"]
)
@pytest.mark.parametrize(
    ("scanner", "option", "value", "other"),
    list(CHANGED.values()),
    ids=list(CHANGED),
)
def test_a_recorded_option_that_differs_from_its_default_is_named_all_the_same(
    tmp_path: Path,
    ash_log: List[logging.LogRecord],
    scanner: str,
    option: str,
    value: Any,
    other: Any,
    operator_agrees: bool,
) -> None:
    """A value the shard changed is named, and only it, whatever the operator's is.

    The warning does not depend on the operator's value, so it does not tell a
    shard whose value matches from one whose value does not.
    """
    config = _holding({scanner: {option: value}})
    chosen = value if operator_agrees else other

    confine_scanner_config_files(
        config,
        _operators({scanner: {option: chosen}}),
        [],
        [tmp_path / RESULTS_FILE],
        source=SHARD_RECORDED,
    )

    assert _named(ash_log) == {f"scanners.{scanner}.options.{option}"}
    assert _value(config, scanner, option) == chosen
