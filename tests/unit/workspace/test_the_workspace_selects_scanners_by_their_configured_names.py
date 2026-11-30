"""A workspace selects a renamed scanner by the name each project runs it by.

Why this file exists
--------------------
A scanner's config section can give it a name other than the one its class
declares (``scanners.<declared name>.name``). Each project's engine selects such a
scanner by the configured name, and a single-directory scan folds the selection
over those names. The workspace folded over the declared names and handed every
project the result as an explicit list. So, with a renamed scanner:

- an operator ``default_scanners`` exclusion of another scanner made the list name
  the declared name, which no project's engine matches, and every project left the
  renamed scanner out although nothing excluded it;
- the pre-check refused ``--only-scanners <configured name>`` as matching no
  scanner, a selection a single-directory scan of the same config accepts;
- a scanner class that declares no name and is named by its section was left out
  of the fold, and so out of every project's list.

The workspace's universe and its pre-check now read the name each project's engine
selects by: the scanner section's configured ``name``, else the declared name. The
renames here are planted on every config, so every project names its scanners alike
and one fold serves them all. Each test compares the workspace with the local run of
the same config: the list the settle hands every project equals the allowlist a
single-directory scan's engine holds. Projects whose configs name a scanner
differently are covered by
tests/unit/workspace/test_each_project_selects_by_its_own_scanner_names.py.

The renames are planted on ``AshConfig.get_plugin_config``, as
tests/unit/core/test_execution_engine_run_records_and_lifecycle.py plants its own,
and the stub scanners of tests/utils/stub_scanner_registry.py stand in for a
third-party plugin: no shipped scanner can be renamed, as each declares its name.
No test here starts a scan or a scanner. The settle and the pre-check are called
directly, and a local run stops at the probe's recorder.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import pytest

from automated_security_helper.core.exceptions import ScannerSelectionError

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: The config key of the stub that declares no name: its lowercased class name.
NAMELESS_CONFIG_NAME = "_namelessstubscanner"

#: An operator config that excludes one scanner, which the others' list follows.
EXCLUDE_GAMMA = "default_scanners:\n  exclude: [stub-gamma]\n"


def _plant_renames(monkeypatch, renames: Dict[str, str]) -> None:
    """Give each scanner config key in *renames* a section that names it."""
    from automated_security_helper.config.ash_config import AshConfig

    real = AshConfig.get_plugin_config

    def with_renames(self, plugin_type, plugin_name):
        kind = str(getattr(plugin_type, "value", plugin_type))
        if kind == "scanner" and plugin_name in renames:
            return {"name": renames[plugin_name]}
        return real(self, plugin_type, plugin_name)

    monkeypatch.setattr(AshConfig, "get_plugin_config", with_renames)


@pytest.fixture
def probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE) as installed:
        yield installed


@pytest.fixture
def nameless_probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE, nameless=True) as installed:
        yield installed


def _workspace(root, config: Optional[str] = None):
    """Two projects, api and web, with no config of their own and no policy."""
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.workspace.resolver import resolve_workspace

    AshConfig.model_rebuild()
    for name in ("api", "web"):
        (root / name / "src").mkdir(parents=True, exist_ok=True)
        (root / name / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    path = root / "dev.code-workspace"
    path.write_text(
        json.dumps({"folders": [{"path": "api"}, {"path": "web"}]}), encoding="utf-8"
    )
    return resolve_workspace(path, default_config=config)


def _settings(root, plan, config: Optional[str] = None, **options: Any):
    """The settings a workspace run of *options* builds for its projects."""
    from automated_security_helper.interactions.run_ash_scan import (
        ScanOptions,
        build_project_scan_settings,
    )

    (root / "out").mkdir(exist_ok=True)
    return build_project_scan_settings(
        ScanOptions(
            source_dir=root,
            output_dir=root / "out",
            config=config,
            workspace_plan=plan,
            phases=[],
            **options,
        )
    )


def _handed_to_every_project(root, plan, config: Optional[str] = None, **options):
    """The allowlist the workspace settles for every project, lowercased."""
    from automated_security_helper.workspace.execution import (
        settled_scanner_selection,
    )
    from tests.utils.stub_scanner_registry import keys

    settled = settled_scanner_selection(plan, _settings(root, plan, config, **options))
    return keys(settled.enabled_scanners or ())


def _workspace_root(probe):
    root = probe.tmp_path / "ws"
    root.mkdir()
    return root


class TestTheWorkspaceListNamesWhatEachProjectRuns:
    def test_an_operator_exclusion_keeps_a_renamed_scanner(self, probe, monkeypatch):
        """With stub-beta renamed my-beta and stub-gamma excluded by the operator,
        every project is handed stub-alpha and my-beta, the allowlist a local run's
        engine holds, so my-beta runs in each."""
        _plant_renames(monkeypatch, {"stub-beta": "my-beta"})
        config = probe.config(EXCLUDE_GAMMA)
        probe.local(config=config)
        local = set(probe.allowlist())
        root = _workspace_root(probe)
        plan = _workspace(root, config)

        assert local == {"stub-alpha", "my-beta"}
        assert _handed_to_every_project(root, plan, config) == local

    def test_a_class_named_only_by_its_section_is_kept(
        self, nameless_probe, monkeypatch
    ):
        """A class that declares no name and is named stub-named by its section is
        in every project's list, as it is in a local run's allowlist."""
        _plant_renames(monkeypatch, {NAMELESS_CONFIG_NAME: "stub-named"})
        config = nameless_probe.config(EXCLUDE_GAMMA)
        nameless_probe.local(config=config)
        local = set(nameless_probe.allowlist())
        root = _workspace_root(nameless_probe)
        plan = _workspace(root, config)

        assert local == {"stub-alpha", "stub-beta", "stub-named"}
        assert _handed_to_every_project(root, plan, config) == local

    def test_control_with_no_rename_the_lists_agree(self, probe):
        """Control: with no rename, every project is handed stub-alpha and
        stub-beta, the local run's allowlist."""
        config = probe.config(EXCLUDE_GAMMA)
        probe.local(config=config)
        local = set(probe.allowlist())
        root = _workspace_root(probe)
        plan = _workspace(root, config)

        assert local == {"stub-alpha", "stub-beta"}
        assert _handed_to_every_project(root, plan, config) == local


class TestThePreCheckJudgesTheConfiguredNames:
    def test_only_scanners_naming_a_configured_name_is_accepted(
        self, probe, monkeypatch
    ):
        """``--only-scanners my-beta`` for stub-beta renamed my-beta: a local run
        selects it, so the pre-check accepts it and every project is handed it."""
        from automated_security_helper.workspace.execution import (
            refuse_unresolvable_scanner_selection,
        )

        _plant_renames(monkeypatch, {"stub-beta": "my-beta"})
        probe.local(only_scanners=["my-beta"])
        root = _workspace_root(probe)
        plan = _workspace(root)

        assert probe.allowlist() == ["my-beta"]
        refuse_unresolvable_scanner_selection(
            plan, _settings(root, plan, only_scanners=["my-beta"])
        )
        assert _handed_to_every_project(root, plan, only_scanners=["my-beta"]) == {
            "my-beta"
        }

    def test_control_a_name_no_scanner_goes_by_is_refused(self, probe, monkeypatch):
        """Control: ``--only-scanners stub-delta``, a name no scanner goes by, is
        refused by the pre-check before any project starts."""
        from automated_security_helper.workspace.execution import (
            refuse_unresolvable_scanner_selection,
        )

        _plant_renames(monkeypatch, {"stub-beta": "my-beta"})
        root = _workspace_root(probe)
        plan = _workspace(root)

        with pytest.raises(ScannerSelectionError) as raised:
            refuse_unresolvable_scanner_selection(
                plan, _settings(root, plan, only_scanners=["stub-delta"])
            )

        assert "stub-delta" in str(raised.value)
