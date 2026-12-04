# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A scan's SKIPPED rows and selection refusals name the flag the run used.

``--only-scanners`` states the whole selection, ``--add-scanners`` adds to the mode's
or the operator's default set, and the deprecated ``--scanners`` (and
``ASH_SCANNERS``, which click reads as that option) adds the same way. A scanner the
selection leaves out is SKIPPED with ``not named by <flag>``, and a selection its
exclusions cancel, or that names no scanner, is refused naming the flag. Every CLI run
was named ``--scanners`` there, whichever flag it was given.

Five groups of cells:

* the names each origin's messages use, read where the scan phase and the refusals
  read them;
* the hops, driving the CLI's real chain (``run_ash_scan_cli_command`` ->
  ``run_ash_scan`` -> ``ASHScanOrchestrator`` -> ``ScanExecutionEngine`` ->
  ``ScanPhase``) with only ``ScanPhase._execute_phase`` replaced, reading the origin
  it was called with, alone and beside the operator's ``default_scanners``;
* the SKIPPED row a real scan phase writes with the origin a hop handed it;
* the workspace's refusal, from the settings ``build_project_scan_settings`` makes;
* the ``skipped_reason`` field's description, in the model and in the committed
  schema generated from it, which says what a row may name.

The controls are ``--scanners``, alone and beside ``--add-scanners``, which keep
today's wording.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List
from unittest.mock import MagicMock, patch

import pytest
import typer

import automated_security_helper
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import ExecutionPhase, ScannerStatus
from automated_security_helper.core.exceptions import ScannerSelectionError
from automated_security_helper.core.phases.scan_phase import ScanPhase
from automated_security_helper.core.scanner_selection import (
    refuse_selection_matching_no_scanner,
    selection_after_exclusions,
    selection_names,
)
from automated_security_helper.core.unified_metrics import (
    populate_metrics_from_unified_source,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.schemas.sarif_schema_model import (
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()


@pytest.fixture
def no_selection_variables(monkeypatch):
    """The host's ASH_CONFIG would add its own default_scanners to every hop."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)


# ---------------------------------------------------------------------------
# The names each origin's messages use
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("origin", "allowlist"),
    [
        pytest.param("cli-only", "--only-scanners", id="only-scanners"),
        pytest.param("cli-add", "--add-scanners", id="add-scanners"),
        pytest.param(
            "cli-add+config",
            "--add-scanners and default_scanners in the ASH config",
            id="add-scanners-and-the-operators-default",
        ),
        pytest.param("cli", "--scanners", id="control-scanners"),
        pytest.param(
            "cli+config",
            "--scanners and default_scanners in the ASH config",
            id="control-scanners-and-the-operators-default",
        ),
    ],
)
def test_each_cli_origin_names_its_own_flag(origin, allowlist):
    names = selection_names(origin)

    assert names.allowlist == allowlist, names
    assert names.exclusion == "--exclude-scanners", names
    with pytest.raises(ScannerSelectionError) as named_nothing:
        refuse_selection_matching_no_scanner(["no-such-scanner"], ["bandit"], origin)
    assert f"drop {allowlist} to run them all." in str(named_nothing.value)
    with pytest.raises(ScannerSelectionError) as cancelled:
        selection_after_exclusions(["bandit"], ["bandit"], origin)
    assert (
        f"Every scanner named by {allowlist} is also named by --exclude-scanners"
        in str(cancelled.value)
    ), str(cancelled.value)


# ---------------------------------------------------------------------------
# The hops
# ---------------------------------------------------------------------------


class _PhaseSpy:
    """Records the keyword arguments ``ScanPhase._execute_phase`` receives.

    The replacement returns ``aggregated_results`` unchanged and sets
    ``_completed_scanners``, which the engine reads straight after the phase.
    """

    def __init__(self) -> None:
        self.calls: List[dict] = []

    def as_method(self):
        spy = self

        def _execute_phase(phase_self, aggregated_results, **kwargs):
            spy.calls.append(kwargs)
            phase_self._completed_scanners = []
            return aggregated_results

        return _execute_phase


def _cli_scan_origins(tmp_path: Path, **options) -> List[str]:
    """The origin the CLI's own chain hands the scan phase, once per phase run."""
    from automated_security_helper.cli.scan import run_ash_scan_cli_command

    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    ctx = MagicMock()
    ctx.resilient_parsing = False
    ctx.invoked_subcommand = None
    ctx.args = []
    spy = _PhaseSpy()
    with patch.object(ScanPhase, "_execute_phase", spy.as_method()):
        try:
            run_ash_scan_cli_command(
                ctx,
                source_dir=str(source),
                output_dir=str(tmp_path / "out"),
                phases=[ExecutionPhase.SCAN],
                progress=False,
                show_summary=False,
                quiet=True,
                **options,
            )
        except (typer.Exit, SystemExit):
            # The exit code is the scan's: the phase it was handed was replaced, so
            # the scanners it selected never ran. What the phase was handed is read.
            pass
    return [call.get("selection_origin") for call in spy.calls]


@pytest.mark.parametrize(
    ("selection", "allowlist"),
    [
        pytest.param(
            {"only_scanners": ["bandit"]}, "--only-scanners", id="only-scanners"
        ),
        pytest.param({"add_scanners": ["bandit"]}, "--add-scanners", id="add-scanners"),
        pytest.param({"scanners": ["bandit"]}, "--scanners", id="control-scanners"),
        pytest.param(
            {"scanners": ["bandit"], "add_scanners": ["checkov"]},
            "--scanners",
            id="control-scanners-beside-add-scanners",
        ),
    ],
)
def test_a_cli_scan_hands_the_scan_phase_the_flag_it_used(
    tmp_path, no_selection_variables, selection, allowlist
):
    origins = _cli_scan_origins(tmp_path, **selection)

    assert [selection_names(origin).allowlist for origin in origins] == [allowlist], (
        origins
    )


@pytest.mark.parametrize(
    ("selection", "allowlist"),
    [
        pytest.param(
            {"add_scanners": ["checkov"]},
            "--add-scanners and default_scanners in the ASH config",
            id="add-scanners",
        ),
        pytest.param(
            {"scanners": ["checkov"]},
            "--scanners and default_scanners in the ASH config",
            id="control-scanners",
        ),
    ],
)
def test_an_additive_flag_beside_the_operators_default_names_both(
    tmp_path, no_selection_variables, selection, allowlist
):
    """The operator's config, outside the scanned tree, gives default_scanners.only,
    and the additive flag's names join it: the row names both inputs."""
    config = tmp_path / "operator" / "ash.yaml"
    config.parent.mkdir()
    config.write_text(
        "project_name: t\ndefault_scanners:\n  only: [bandit]\n", encoding="utf-8"
    )

    origins = _cli_scan_origins(tmp_path, config=str(config), **selection)

    assert [selection_names(origin).allowlist for origin in origins] == [allowlist], (
        origins
    )


# ---------------------------------------------------------------------------
# The row a real scan phase writes
# ---------------------------------------------------------------------------


def _scanner_class(name: str):
    """A scanner whose tool is present and whose scan finds nothing."""

    class _Config(ScannerPluginConfigBase):
        pass

    class _Scanner(ScannerPluginBase):
        def model_post_init(self, context):
            if self.config is None:
                self.config = _Config(name=name)
            self.command = f"{name}-tool"
            super().model_post_init(context)

        def validate_plugin_dependencies(self) -> bool:
            return True

        def _execute_scan(self, target, target_type, global_ignore_paths):
            raise NotImplementedError

        def scan(self, target, target_type, global_ignore_paths=None, config=None):
            return SarifReport(
                version="2.1.0",
                runs=[Run(tool=Tool(driver=ToolComponent(name=name)), results=[])],
            )

    _Scanner.__name__ = f"{name.replace('-', '_')}_scanner"
    return _Scanner


@pytest.fixture
def context(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    (output / ASH_WORK_DIR_NAME).mkdir(parents=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=get_default_config(),
    )


def _skipped_reason(context, origin: str) -> str:
    """tool-b's row when the selection names tool-a alone, from a real scan phase."""
    aggregated = AshAggregatedResults()
    phase = ScanPhase(
        plugin_context=context,
        plugins=[_scanner_class("tool-a"), _scanner_class("tool-b")],
        progress_display=MagicMock(),
        asharp_model=aggregated,
    )
    results = phase._execute_phase(
        aggregated_results=aggregated,
        parallel=False,
        enabled_scanners=["tool-a"],
        selection_origin=origin,
    )
    rebuilt = populate_metrics_from_unified_source(aggregated_results=results)
    skipped = rebuilt.scanner_results["tool-b"]
    assert skipped.status == ScannerStatus.SKIPPED, skipped
    return skipped.skipped_reason


@pytest.mark.parametrize(
    ("selection", "reason"),
    [
        pytest.param(
            {"only_scanners": ["bandit"]},
            "not named by --only-scanners",
            id="only-scanners",
        ),
        pytest.param(
            {"add_scanners": ["bandit"]},
            "not named by --add-scanners",
            id="add-scanners",
        ),
        pytest.param(
            {"scanners": ["bandit"]}, "not named by --scanners", id="control-scanners"
        ),
    ],
)
def test_the_skipped_row_of_a_cli_scan_names_the_flag_it_used(
    tmp_path, context, no_selection_variables, selection, reason
):
    """The origin the CLI's chain hands the phase, then the row a real scan phase
    writes with it for a scanner the selection leaves out."""
    origins = _cli_scan_origins(tmp_path, **selection)
    assert len(origins) == 1, origins

    assert _skipped_reason(context, origins[0]) == reason


# ---------------------------------------------------------------------------
# The workspace's refusal
# ---------------------------------------------------------------------------


def _no_orchestrator(**kwargs):
    raise AssertionError("a refused selection must not start a project")


@pytest.mark.parametrize(
    ("flag", "allowlist"),
    [
        pytest.param("only_scanners", "--only-scanners", id="only-scanners"),
        pytest.param("add_scanners", "--add-scanners", id="add-scanners"),
        pytest.param("scanners", "--scanners", id="control-scanners"),
    ],
)
def test_a_cli_workspace_refusal_names_the_flag_it_used(
    tmp_path, no_selection_variables, flag, allowlist
):
    """A workspace scan's selection, refused before any project starts, from the
    settings the CLI's workspace run (and the MCP tool's) is built with."""
    from automated_security_helper.interactions.run_ash_scan import (
        ScanOptions,
        build_project_scan_settings,
    )
    from automated_security_helper.workspace.execution import execute_workspace
    from automated_security_helper.workspace.resolver import resolve_workspace

    root = tmp_path / "work"
    (root / "api").mkdir(parents=True)
    workspace_file = root / "dev.code-workspace"
    workspace_file.write_text(
        json.dumps({"folders": [{"path": "api"}]}), encoding="utf-8"
    )
    output = tmp_path / "out"
    output.mkdir()
    settings = build_project_scan_settings(
        ScanOptions(source_dir=root, output_dir=output, **{flag: ["no-such-scanner"]})
    )

    with pytest.raises(ScannerSelectionError) as refused:
        execute_workspace(
            resolve_workspace(workspace_file),
            settings,
            orchestrator_factory=_no_orchestrator,
        )

    assert f"drop {allowlist} to run them all." in str(refused.value), str(
        refused.value
    )


# ---------------------------------------------------------------------------
# The field's description
# ---------------------------------------------------------------------------


def _model_skipped_reason() -> str:
    return ScannerTargetStatusInfo.model_fields["skipped_reason"].description or ""


def _schema_skipped_reason() -> str:
    """Read from the package the code is imported from, as the schema tests read it."""
    schema_file = Path(automated_security_helper.__file__).parent.joinpath(
        "schemas", "AshAggregatedResults.json"
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    properties = schema["$defs"]["ScannerTargetStatusInfo"]["properties"]
    return properties["skipped_reason"]["description"]


SKIPPED_REASON_DESCRIPTIONS = {
    "model-description": _model_skipped_reason,
    "committed-schema": _schema_skipped_reason,
}


@pytest.mark.parametrize("source", sorted(SKIPPED_REASON_DESCRIPTIONS))
@pytest.mark.parametrize(
    "flag",
    ["--only-scanners", "--add-scanners", "--scanners"],
    ids=lambda flag: flag.lstrip("-"),
)
def test_the_skipped_reason_field_names_every_flag_a_row_may_name(flag, source):
    """``--scanners`` is the control; the other two are the flags a CLI scan is
    given today, which its rows now name."""
    text = SKIPPED_REASON_DESCRIPTIONS[source]()

    assert re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", text), text


def test_the_committed_schema_carries_the_skipped_reason_description():
    """The schema is written from the model, so a description that differs is a
    schema that was not generated again."""
    assert _schema_skipped_reason() == _model_skipped_reason()
