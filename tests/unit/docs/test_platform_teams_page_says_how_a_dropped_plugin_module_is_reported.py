"""The platform teams page says how ASH reports a plugin module it dropped.

The page said ASH logs the drop of a plugin module "only to `ash.log`". The warning is
logged, and it says how to keep the setting, but the scan does more for a plugin
module:

* the scan phase records each dropped module on the results
  (``metadata.dropped_plugin_modules``), where ``scan_incompleteness`` reads it;
* while ``fail_on_incomplete_scanners`` is on, which is the default, the exit-code arm
  logs an error that names the module, and the scan exits 1.

The recording and the exit code are claimed for a plugin module alone.

The page has a template twin that the version tooling renders into the page, so each
page-side test runs over both files, and one test holds the paragraph equal in both.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
PAGE = REPO_ROOT / "docs" / "content" / "getting-started" / "platform-teams.md"
TEMPLATE = PAGE.with_name("platform-teams.md.template")
PAGES = [pytest.param(PAGE, id="page"), pytest.param(TEMPLATE, id="template")]

#: Where the paragraph on the operator config starts.
OPENING = "The operator config is the one file whose settings apply to every scan."
#: What the paragraph said of the drop, and what it says now.
OLD_CLAIM = "only to `ash.log`"
KEEP_THE_SETTING = (
    "ASH logs each of these as a warning that says how to keep the setting: put it "
    "in a config file outside every git checkout and the scanned directory, or pass "
    "it with `--config-overrides`"
)
TRUST_MODEL_LINK = "(../concepts/trust-model.md#how-the-tier-is-decided)"
RECORDED_AND_FAILS = (
    "A plugin module that ASH drops is also recorded in the scan's results, and "
    "while `fail_on_incomplete_scanners` is on, as it is by default and in the "
    "config below, the scan prints an error that names the module and exits 1."
)
#: What the exit-code arm logs for a dropped plugin module, up to the module's name.
DROPPED_ERROR = (
    "Scan incomplete: ASH left plugins of 1 plugin module(s) out of the scan, so "
    "those plugins may not have run: "
)


class _Records(logging.Handler):
    """Keeps every record ASH's logger emits."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def ash_log() -> Iterator[list[logging.LogRecord]]:
    """The records ASH's logger emits while the test runs, at every level."""
    from automated_security_helper.utils.log import ASH_LOGGER

    handler = _Records()
    level = ASH_LOGGER.level
    ASH_LOGGER.setLevel(logging.DEBUG)
    ASH_LOGGER.addHandler(handler)
    try:
        yield handler.records
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(level)


@pytest.fixture(autouse=True)
def _private_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A home of each test's own and no config named by the environment, so resolving
    a tree's config reads nothing of the machine's."""
    home = tmp_path_factory.mktemp("home")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("ASH_CONFIG", "ASH_PLUGIN_MODULES"):
        monkeypatch.delenv(name, raising=False)


def _operator_config_paragraph(path: Path) -> str:
    """The page's paragraph on the operator config, its whitespace collapsed."""
    for paragraph in re.split(r"\n\s*\n", path.read_text(encoding="utf-8")):
        if paragraph.lstrip().startswith(OPENING):
            return " ".join(paragraph.split())
    raise AssertionError(f"{path.name} has no paragraph that starts {OPENING!r}")


def _error_lines(records: Iterable[logging.LogRecord]) -> list[str]:
    """The error messages among ``records``, each with its whitespace collapsed."""
    return [
        " ".join(record.getMessage().split())
        for record in records
        if record.levelno == logging.ERROR
    ]


def test_the_page_and_its_template_carry_the_same_paragraph() -> None:
    assert _operator_config_paragraph(PAGE) == _operator_config_paragraph(TEMPLATE)


@pytest.mark.parametrize("path", PAGES)
def test_the_page_does_not_say_the_drop_is_logged_only_to_ash_log(path: Path) -> None:
    paragraph = _operator_config_paragraph(path)
    assert OLD_CLAIM not in paragraph, f"{path.name} still says it"


@pytest.mark.parametrize("path", PAGES)
def test_the_page_says_each_warning_says_how_to_keep_the_setting(path: Path) -> None:
    from automated_security_helper.config.confinement_remedy import KEEP_A_SETTING
    from automated_security_helper.config.untrusted_source import IN_TREE_OR_DELIVERED

    paragraph = _operator_config_paragraph(path)
    assert KEEP_THE_SETTING in paragraph, f"{path.name} does not say it"
    assert TRUST_MODEL_LINK in paragraph, f"{path.name} lost the trust model link"
    # The advice the warning gives, which the page puts in its own words: move the
    # file out of every checkout (and out of the scanned directory), or pass the
    # setting with --config-overrides. A dropped plugin module's warning gives it too.
    assert "move the file outside every git checkout" in KEEP_A_SETTING
    assert "--config-overrides" in KEEP_A_SETTING
    assert "inside the scanned directory has to move out" in KEEP_A_SETTING
    assert IN_TREE_OR_DELIVERED.modules_remedy.startswith(KEEP_A_SETTING)


@pytest.mark.parametrize("path", PAGES)
def test_the_page_says_a_dropped_plugin_module_is_recorded_and_fails_a_gated_scan(
    path: Path,
) -> None:
    paragraph = _operator_config_paragraph(path)
    assert RECORDED_AND_FAILS in paragraph, f"{path.name} does not say it"
    text = path.read_text(encoding="utf-8")
    gate = re.search(r"^fail_on_incomplete_scanners: true$", text, re.MULTILINE)
    assert gate, f"{path.name} does not set the gate in its operator config"


def test_a_dropped_plugin_module_is_recorded_and_exits_one_only_with_the_gate_on(
    tmp_path: Path, ash_log: list[logging.LogRecord]
) -> None:
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.config.plugin_module_trust import (
        OFF_HOST_PLUGIN_SENDS,
    )
    from automated_security_helper.interactions.run_ash_scan import (
        _compute_exit_code,
        _resolve_fail_on_incomplete_scanners,
    )
    from tests.unit.core.phases.test_scan_phase_expected_scanner_roster import (
        OFF_HOST_MODULE,
        _options_of,
        _scan_of_a_tree_whose_config_names,
    )

    # On by default: in the config model, and where a run names no source for it.
    assert AshConfig().fail_on_incomplete_scanners is True
    unset = SimpleNamespace(fail_on_incomplete_scanners=None)
    assert _resolve_fail_on_incomplete_scanners(None, unset, None) is True
    reason = OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
    dropped = _scan_of_a_tree_whose_config_names(tmp_path, [OFF_HOST_MODULE])
    assert dropped.metadata.dropped_plugin_modules == {OFF_HOST_MODULE: reason}

    ash_log.clear()
    assert _compute_exit_code(dropped, _options_of(tmp_path, gate=True)) == 1
    named = [
        line
        for line in _error_lines(ash_log)
        if line.startswith(DROPPED_ERROR) and OFF_HOST_MODULE in line
    ]
    assert named, _error_lines(ash_log)

    ash_log.clear()
    assert _compute_exit_code(dropped, _options_of(tmp_path, gate=False)) == 0
    left = [line for line in _error_lines(ash_log) if line.startswith(DROPPED_ERROR)]
    assert not left, left
