"""Each project of a workspace selects what a scan of that project alone selects.

Why this file exists
--------------------
A scanner's config section can give it another name (``scanners.<declared
name>.name``), and each project's engine selects such a scanner by the name that
project's own config gives it. The workspace folded the selection once, over the
names the first active project's config gives, and handed every project the
result. So when two projects' configs name one scanner differently:

- an operator ``default_scanners`` exclusion of the scanner's declared name matched
  nothing among the first project's names, every project was handed no narrowing,
  and the scanner ran in a project whose config keeps the declared name, where a
  scan of that project alone leaves it out;
- ``--only-scanners`` with a name only the first project gives passed the
  pre-check and the dry run, and a later project's engine refused it after the
  earlier projects had been scanned, where the workspace refuses such a selection
  once, before it scans any project.

Now each project folds the selection over its own names, as a scan of it alone
does, and the pre-check judges every project's fold before any project starts.

Only a scanner of a plugin module ASH does not ship can be renamed: every scanner
ASH ships declares a fixed name. The stub scanners of
tests/utils/stub_scanner_registry.py stand in for such a plugin. The renames are
planted per project: a config is a project's when the workspace resolved it for
that project (``_project_config_with_policy``), and a config no project resolved,
a local run's, takes the renames under ``LOCAL``. No test here starts a scanner:
the workspace runs with a recording orchestrator, as
tests/unit/workspace/test_policy_wiring.py records its own, and a local run stops
at the probe's recorder.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional

import pytest

from automated_security_helper.core.exceptions import ScannerSelectionError

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: api's config names stub-beta my-beta; web's names nothing.
RENAMES = {"api": {"stub-beta": "my-beta"}}

#: Where the renames of a config no workspace project resolved are kept.
LOCAL = ""

#: An operator config that excludes stub-beta by its declared name.
EXCLUDE_BETA = "default_scanners:\n  exclude: [stub-beta]\n"


def _plant_project_renames(monkeypatch, renames: Dict[str, Dict[str, str]]) -> None:
    """Give each project in *renames* scanner sections that name a scanner.

    *renames* maps a project's key (``LOCAL`` for a config no project resolved) to
    {config key: name}. A config is a project's when the workspace resolved it for
    that project, so a project's renames reach the settle, the pre-check and that
    project's scan, and no other project's.
    """
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.workspace import execution

    owners: Dict[int, Any] = {}
    resolve = execution._project_config_with_policy

    def resolved_for(project, settings):
        config = resolve(project, settings)
        # Kept with its owner, so no later config can take its id.
        owners[id(config)] = (config, project.key)
        return config

    section = AshConfig.get_plugin_config

    def with_renames(self, plugin_type, plugin_name):
        owner = owners.get(id(self))
        names = renames.get(owner[1] if owner else LOCAL, {})
        kind = str(getattr(plugin_type, "value", plugin_type))
        if kind == "scanner" and plugin_name in names:
            return {"name": names[plugin_name]}
        return section(self, plugin_type, plugin_name)

    monkeypatch.setattr(execution, "_project_config_with_policy", resolved_for)
    monkeypatch.setattr(AshConfig, "get_plugin_config", with_renames)


class RecordingOrchestrator:
    """Records what the workspace hands each project's orchestrator; scans nothing."""

    built: ClassVar[List[RecordingOrchestrator]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.key = Path(kwargs["source_dir"]).name
        RecordingOrchestrator.built.append(self)

    @classmethod
    def create(cls, **kwargs: Any) -> RecordingOrchestrator:
        return cls(**kwargs)

    def execute_scan(self, phases=None):
        from automated_security_helper.models.asharp_model import AshAggregatedResults

        return AshAggregatedResults()


@pytest.fixture(autouse=True)
def _reset_recorder():
    RecordingOrchestrator.built = []
    yield
    RecordingOrchestrator.built = []


@pytest.fixture
def probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE) as installed:
        yield installed


def _workspace(root: Path, config: Optional[str] = None):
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


def _settings(root: Path, plan, config: Optional[str] = None, **options: Any):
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


def _run(root: Path, plan, config: Optional[str] = None, **options: Any):
    """The workspace run of *options*, one project at a time, scanning nothing."""
    from automated_security_helper.core.enums import ExecutionPhase
    from automated_security_helper.workspace.execution import execute_workspace

    settings = replace(
        _settings(root, plan, config, **options),
        phases=(ExecutionPhase.SCAN,),
        max_parallel_projects=1,
    )
    return execute_workspace(
        plan, settings, orchestrator_factory=RecordingOrchestrator.create
    )


def _handed() -> Dict[str, List[str]]:
    """The allowlist each project's orchestrator was handed, lowercased and sorted."""
    from tests.utils.stub_scanner_registry import key

    return {
        built.key: sorted(key(name) for name in built.kwargs["enabled_scanners"])
        for built in RecordingOrchestrator.built
    }


def _workspace_root(probe) -> Path:
    root = probe.tmp_path / "ws"
    root.mkdir()
    return root


class TestEachProjectRunsWhatAScanOfItAloneRuns:
    def test_an_operator_exclusion_holds_in_a_project_that_keeps_the_declared_name(
        self, probe, monkeypatch
    ):
        """The operator excludes stub-beta, and api's config names it my-beta.

        web keeps the declared name, so a scan of web alone leaves stub-beta out:
        its engine holds stub-alpha and stub-gamma, and web is handed the same.
        """
        _plant_project_renames(monkeypatch, RENAMES)
        config = probe.config(EXCLUDE_BETA)
        probe.local(config=config)
        local = sorted(probe.allowlist())
        root = _workspace_root(probe)
        plan = _workspace(root, config)

        _run(root, plan, config)

        assert local == ["stub-alpha", "stub-gamma"]
        assert _handed()["web"] == local

    def test_control_the_project_that_renames_it_runs_its_own_fold(
        self, probe, monkeypatch
    ):
        """Control: in api, which names the scanner my-beta, the exclusion of
        stub-beta matches nothing, as in a scan of api alone, whose engine holds no
        narrowing; api is handed none either."""
        renames = dict(RENAMES)
        _plant_project_renames(monkeypatch, renames)
        config = probe.config(EXCLUDE_BETA)
        renames[LOCAL] = RENAMES["api"]
        probe.local(config=config)
        local = sorted(probe.allowlist())
        del renames[LOCAL]
        root = _workspace_root(probe)
        plan = _workspace(root, config)

        _run(root, plan, config)

        assert local == []
        assert _handed()["api"] == local


class TestASelectionOneProjectCannotRunIsRefusedBeforeAnyProject:
    def test_the_pre_check_judges_each_projects_names(self, probe, monkeypatch):
        """``--only-scanners my-beta``: api's config gives that name, web's does not,
        and a scan of web alone refuses it, so the pre-check refuses it."""
        from automated_security_helper.workspace.execution import (
            refuse_unresolvable_scanner_selection,
        )
        from tests.utils.stub_scanner_registry import refusal_text, words

        _plant_project_renames(monkeypatch, RENAMES)
        root = _workspace_root(probe)
        plan = _workspace(root)

        with pytest.raises(ScannerSelectionError) as raised:
            refuse_unresolvable_scanner_selection(
                plan, _settings(root, plan, only_scanners=["my-beta"])
            )

        assert "my-beta" in str(raised.value)
        refused = probe.local_refusal(only_scanners=["my-beta"])
        assert "my-beta" in words(refusal_text(refused))

    def test_the_run_starts_no_project(self, probe, monkeypatch):
        """The run refuses it before any project's orchestrator is built."""
        _plant_project_renames(monkeypatch, RENAMES)
        root = _workspace_root(probe)
        plan = _workspace(root)

        with pytest.raises(ScannerSelectionError):
            _run(root, plan, only_scanners=["my-beta"])

        assert RecordingOrchestrator.built == []

    def test_the_dry_run_exits_with_the_usage_error_code(self, probe, monkeypatch):
        """``ash scan workspace ... --dry-run`` refuses it too, with exit 5."""
        from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
        from tests.utils.stub_scanner_registry import (
            clean_command_line,
            invoke_scan,
            words,
        )

        _plant_project_renames(monkeypatch, RENAMES)
        root = _workspace_root(probe)
        _workspace(root)
        clean_command_line(monkeypatch, root)

        result = invoke_scan(
            "workspace",
            "dev.code-workspace",
            "--output-dir",
            "out",
            "--dry-run",
            "--only-scanners",
            "my-beta",
        )

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "my-beta" in words(result.output), result.output

    def test_control_a_name_every_project_runs_is_accepted(self, probe, monkeypatch):
        """Control: ``--only-scanners stub-alpha``, which no config renames, is
        accepted, and both projects are handed stub-alpha alone."""
        from automated_security_helper.workspace.execution import (
            refuse_unresolvable_scanner_selection,
        )

        _plant_project_renames(monkeypatch, RENAMES)
        root = _workspace_root(probe)
        plan = _workspace(root)

        refuse_unresolvable_scanner_selection(
            plan, _settings(root, plan, only_scanners=["stub-alpha"])
        )
        _run(root, plan, only_scanners=["stub-alpha"])

        assert _handed() == {"api": ["stub-alpha"], "web": ["stub-alpha"]}


class TestAProjectWhoseConfigCannotBeReadFailsAlone:
    def test_control_the_other_project_is_still_scanned(self, probe, monkeypatch):
        """Control: web's config cannot be resolved. However early the run reads the
        projects' names, web's failure stays web's: api is scanned with its
        selection, and web is recorded failed."""
        from automated_security_helper.core.exceptions import ASHConfigValidationError
        from automated_security_helper.workspace import execution

        real = execution._project_config_with_policy

        def refuse_web(project, settings):
            if project.key == "web":
                raise ASHConfigValidationError("fixture: the config is invalid")
            return real(project, settings)

        monkeypatch.setattr(execution, "_project_config_with_policy", refuse_web)
        root = _workspace_root(probe)
        plan = _workspace(root)

        outcome = _run(root, plan, only_scanners=["stub-alpha"])

        statuses = {p.project: p.status.value for p in outcome.payload.projects}
        assert statuses["web"] == "failed", statuses
        assert _handed() == {"api": ["stub-alpha"]}
