# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A plugin module that failed to import in any shard or project fails the merged run.

Each scan records the plugin modules it could not import in
``metadata.plugin_load_errors``, and ``.github/scripts/assert_scanners_completed.py``
fails a results file that records any: the scanners that did load still write
healthy rows, so nothing else says a group of plugins is missing.

Two outputs combine several runs. ``ash merge`` builds its metadata from the
lowest-indexed shard, and the workspace results file writes metadata of its own.
Neither carried the other runs' load errors, so a failure in shard 1, or in the
second project of a workspace, left a merged file the gate passed. Each now
records every run's: a module listed once when the runs agree on its error, and
with each distinct error when they do not.

The controls are the same outputs with no load error anywhere, which the gate
passes, so a gate or merge that failed every file would fail them.

The plugin modules a config file in the scanned tree named and ASH dropped
(``metadata.dropped_plugin_modules``) are carried the same way, in the last part of
the file: every shard's and every project's record reaches the merged and the
workspace results, so the verdict read from the combined file names the drop.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from automated_security_helper.cli.merge import merge_shard_results
from automated_security_helper.workspace.execution import execute_workspace
from tests.unit.cli.test_merge import as_loaded, build_shards
from tests.unit.test_scanners_completed_gate import _run as run_gate
from tests.unit.workspace.test_execution import _make_workspace, _sarif, _settings

pytestmark = pytest.mark.unit

MODULE = "automated_security_helper.plugin_modules.ash_builtin.reporters"
ERROR = "ImportError: No module named 'zz_missing_dependency'"
OTHER_ERROR = "ImportError: cannot import name 'zz_gone' from 'zz_missing_dependency'"


def _write_merged(tmp_path: Path, shards) -> Dict[str, Any]:
    """Merge *shards*, write the merged results as ``ash merge`` does, return them."""
    merged = merge_shard_results(as_loaded(shards))
    path = tmp_path / "ash_aggregated_results.json"
    path.write_text(merged.model_dump_json(indent=2), encoding="utf-8")
    return {"model": merged, "path": path}


class TestAshMergeKeepsEveryShardsLoadErrors:
    def test_a_load_error_in_a_later_shard_is_recorded(self, tmp_path):
        shards = build_shards(3)
        shards[1].metadata.plugin_load_errors = {MODULE: ERROR}

        merged = _write_merged(tmp_path, shards)

        assert merged["model"].metadata.plugin_load_errors == {MODULE: ERROR}

    def test_the_completeness_gate_fails_the_merged_file(self, tmp_path, capsys):
        shards = build_shards(3)
        shards[2].metadata.plugin_load_errors = {MODULE: ERROR}

        merged = _write_merged(tmp_path, shards)

        assert run_gate(merged["path"]) == 1
        assert MODULE in capsys.readouterr().out

    def test_an_error_two_shards_agree_on_is_listed_once(self, tmp_path):
        shards = build_shards(3)
        shards[0].metadata.plugin_load_errors = {MODULE: ERROR}
        shards[2].metadata.plugin_load_errors = {MODULE: ERROR}

        merged = _write_merged(tmp_path, shards)

        assert merged["model"].metadata.plugin_load_errors == {MODULE: ERROR}

    def test_each_distinct_error_is_kept_in_shard_order(self, tmp_path):
        shards = build_shards(3)
        shards[2].metadata.plugin_load_errors = {MODULE: OTHER_ERROR}
        shards[1].metadata.plugin_load_errors = {MODULE: ERROR}

        # Passed in reverse, so the order kept is the shard index, not the
        # argument order.
        merged = merge_shard_results(list(reversed(as_loaded(shards))))

        assert merged.metadata.plugin_load_errors == {MODULE: f"{ERROR}; {OTHER_ERROR}"}

    def test_control_no_load_error_anywhere(self, tmp_path):
        merged = _write_merged(tmp_path, build_shards(3))

        assert merged["model"].metadata.plugin_load_errors == {}
        assert run_gate(merged["path"]) == 0


class _Orchestrator:
    """A project scan that ran bandit; a project in ``load_errors`` lost a plugin group,
    and one in ``dropped`` named a plugin module that ASH dropped from its config."""

    load_errors: Dict[str, Dict[str, str]] = {}
    dropped: Dict[str, Dict[str, str]] = {}

    def __init__(self, **kwargs: Any) -> None:
        self.key = Path(kwargs["source_dir"]).name

    @classmethod
    def create(cls, **kwargs: Any) -> "_Orchestrator":
        return cls(**kwargs)

    def execute_scan(self, phases=None):
        from automated_security_helper.models.asharp_model import (
            AshAggregatedResults,
            ScannerTargetStatusInfo,
        )
        from automated_security_helper.schemas.sarif_schema_model import SarifReport

        model = AshAggregatedResults()
        model.sarif = SarifReport.model_validate(_sarif(count=0))
        model.scanner_results["bandit"] = ScannerTargetStatusInfo(
            status="PASSED", excluded=False, dependencies_satisfied=True
        )
        model.metadata.plugin_load_errors = dict(self.load_errors.get(self.key, {}))
        model.metadata.dropped_plugin_modules = dict(self.dropped.get(self.key, {}))
        return model


def _workspace(
    tmp_path: Path,
    load_errors: Optional[Dict[str, Dict[str, str]]],
    dropped: Optional[Dict[str, Dict[str, str]]] = None,
):
    _, plan = _make_workspace(tmp_path, ("api", "MEDIUM"), ("web", "MEDIUM"))
    _Orchestrator.load_errors = load_errors or {}
    _Orchestrator.dropped = dropped or {}
    try:
        return execute_workspace(
            plan, _settings(tmp_path), orchestrator_factory=_Orchestrator.create
        )
    finally:
        _Orchestrator.load_errors = {}
        _Orchestrator.dropped = {}


@pytest.fixture
def web_lost_a_group(tmp_path):
    return _workspace(tmp_path, {"web": {MODULE: ERROR}})


class TestTheWorkspaceResultsKeepEveryProjectsLoadErrors:
    def test_the_unified_results_file_records_it(self, web_lost_a_group):
        document = json.loads(web_lost_a_group.results_path.read_text("utf-8"))

        assert document["metadata"].get("plugin_load_errors") == {MODULE: ERROR}

    def test_the_model_reads_it_back(self, web_lost_a_group):
        from automated_security_helper.models.asharp_model import AshAggregatedResults

        model = AshAggregatedResults.model_validate_json(
            web_lost_a_group.results_path.read_text("utf-8")
        )

        assert model.metadata.plugin_load_errors == {MODULE: ERROR}

    def test_the_completeness_gate_fails_the_workspace_file(
        self, web_lost_a_group, capsys
    ):
        assert run_gate(web_lost_a_group.results_path) == 1
        assert MODULE in capsys.readouterr().out

    def test_control_no_load_error_in_any_project(self, tmp_path):
        result = _workspace(tmp_path, None)
        document = json.loads(result.results_path.read_text("utf-8"))

        assert not document["metadata"].get("plugin_load_errors")
        assert run_gate(result.results_path) == 0


# --------------------------------------------------------------------------- #
# The plugin modules a config named and ASH dropped
# --------------------------------------------------------------------------- #
#
# ``metadata.dropped_plugin_modules`` records each ``ash_plugin_modules`` entry that
# ``confine_plugin_modules`` dropped from a config file in the scanned tree, with the
# reason. It is built the way ``plugin_load_errors`` is: set where the results are
# built, carried by ``ash merge`` and by the workspace results, written to and read
# back from a results file. Unlike ``plugin_load_errors`` it is written only when a
# module was dropped, so every results file a scan that dropped nothing writes keeps
# the keys it has always had.

DROPPED = "zz_off_host_plugins"
DROPPED_REASON = "its plugins send data off the host"
OTHER_DROPPED_REASON = "installed inside the scanned tree"


class TestTheDroppedModulesAreADeclaredMetadataField:
    def test_the_field_is_declared_and_empty_by_default(self):
        """Red at the base: nothing declared the field, so it could only ride on
        ``ReportMetadata``'s ``extra="allow"``, undocumented and untyped."""
        from automated_security_helper.models.asharp_model import ReportMetadata

        assert "dropped_plugin_modules" in ReportMetadata.model_fields
        assert ReportMetadata().dropped_plugin_modules == {}

    def test_a_run_that_dropped_nothing_writes_no_key(self, tmp_path):
        """Guard, green at the base and after: a key that was never written stays
        unwritten, so no results file or snapshot of a clean scan changes."""
        from automated_security_helper.models.asharp_model import (
            AshAggregatedResults,
            ReportMetadata,
        )

        assert "dropped_plugin_modules" not in ReportMetadata().model_dump(mode="json")
        AshAggregatedResults().save_model(tmp_path)
        written = json.loads(
            (tmp_path / "ash_aggregated_results.json").read_text(encoding="utf-8")
        )["metadata"]
        assert "dropped_plugin_modules" not in written, sorted(written)

    def test_a_recorded_drop_is_written_and_read_back(self, tmp_path):
        """Guard: the declared field keeps what the extra key kept."""
        from automated_security_helper.models.asharp_model import AshAggregatedResults

        model = AshAggregatedResults()
        model.metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}
        model.save_model(tmp_path)
        path = tmp_path / "ash_aggregated_results.json"

        written = json.loads(path.read_text(encoding="utf-8"))["metadata"]
        loaded = AshAggregatedResults.load_model(path)

        assert written["dropped_plugin_modules"] == {DROPPED: DROPPED_REASON}
        assert loaded is not None
        assert loaded.metadata.dropped_plugin_modules == {DROPPED: DROPPED_REASON}

    def test_a_malformed_value_is_refused(self):
        """A list is no map of module to reason; an extra key took it."""
        from pydantic import ValidationError

        from automated_security_helper.models.asharp_model import ReportMetadata

        with pytest.raises(ValidationError):
            ReportMetadata.model_validate({"dropped_plugin_modules": [DROPPED]})

    def test_the_field_is_declared_in_the_committed_schema(self):
        """Read from the package the code is imported from, and parsed: the name in
        a description would not count, only the property of the metadata model."""
        import automated_security_helper

        schema_file = Path(automated_security_helper.__file__).parent.joinpath(
            "schemas", "AshAggregatedResults.json"
        )
        schema = json.loads(schema_file.read_text(encoding="utf-8"))

        properties = schema["$defs"]["ReportMetadata"]["properties"]
        assert "dropped_plugin_modules" in properties, sorted(properties)
        assert properties["dropped_plugin_modules"]["type"] == "object"
        assert properties["dropped_plugin_modules"]["additionalProperties"] == {
            "type": "string"
        }

    def test_a_workspace_project_declares_it_as_well(self):
        """The project block carries the drop beside the other coverage facts
        (``unevaluated_rules``, ``unstoppable_tools``), so the workspace results
        file says which project's config named the module."""
        import automated_security_helper
        from automated_security_helper.models.workspace import WorkspaceProjectResult

        assert "dropped_plugin_modules" in WorkspaceProjectResult.model_fields
        schema_file = Path(automated_security_helper.__file__).parent.joinpath(
            "schemas", "AshAggregatedResults.json"
        )
        schema = json.loads(schema_file.read_text(encoding="utf-8"))

        properties = schema["$defs"]["WorkspaceProjectResult"]["properties"]
        assert "dropped_plugin_modules" in properties, sorted(properties)


class TestAshMergeKeepsEveryShardsDroppedModules:
    def test_a_drop_in_a_later_shard_is_recorded(self, tmp_path):
        shards = build_shards(3)
        shards[1].metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}

        merged = _write_merged(tmp_path, shards)

        assert merged["model"].metadata.dropped_plugin_modules == {
            DROPPED: DROPPED_REASON
        }
        written = json.loads(merged["path"].read_text("utf-8"))["metadata"]
        assert written["dropped_plugin_modules"] == {DROPPED: DROPPED_REASON}

    def test_the_merged_file_reads_incomplete_on_it(self, tmp_path):
        """The merge's own exit code reads the merged model, so a drop only a later
        shard recorded has to be in it for the merged scan to fail."""
        from automated_security_helper.interactions.run_ash_scan import (
            scan_incompleteness,
        )

        shards = build_shards(3)
        shards[2].metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}

        merged = _write_merged(tmp_path, shards)["model"]

        found = scan_incompleteness(merged, gate=True)
        assert found.dropped_plugin_modules == ((DROPPED, DROPPED_REASON),)

    def test_a_drop_two_shards_agree_on_is_listed_once(self, tmp_path):
        shards = build_shards(3)
        shards[1].metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}
        shards[2].metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}

        merged = _write_merged(tmp_path, shards)

        assert merged["model"].metadata.dropped_plugin_modules == {
            DROPPED: DROPPED_REASON
        }

    def test_each_distinct_reason_is_kept_in_shard_order(self, tmp_path):
        shards = build_shards(3)
        shards[2].metadata.dropped_plugin_modules = {DROPPED: OTHER_DROPPED_REASON}
        shards[1].metadata.dropped_plugin_modules = {DROPPED: DROPPED_REASON}

        # Passed in reverse, so the order kept is the shard index, not the
        # argument order.
        merged = merge_shard_results(list(reversed(as_loaded(shards))))

        assert merged.metadata.dropped_plugin_modules == {
            DROPPED: f"{DROPPED_REASON}; {OTHER_DROPPED_REASON}"
        }

    def test_control_no_drop_anywhere_writes_no_key(self, tmp_path):
        """Green at the base and after: the merged file of a scan that dropped
        nothing keeps the keys it has always had."""
        merged = _write_merged(tmp_path, build_shards(3))

        assert not getattr(merged["model"].metadata, "dropped_plugin_modules", {})
        written = json.loads(merged["path"].read_text("utf-8"))["metadata"]
        assert "dropped_plugin_modules" not in written


@pytest.fixture
def web_dropped_a_module(tmp_path):
    return _workspace(tmp_path, None, dropped={"web": {DROPPED: DROPPED_REASON}})


class TestTheWorkspaceResultsKeepEveryProjectsDroppedModules:
    def test_the_unified_results_file_records_it(self, web_dropped_a_module):
        document = json.loads(web_dropped_a_module.results_path.read_text("utf-8"))

        assert document["metadata"].get("dropped_plugin_modules") == {
            DROPPED: DROPPED_REASON
        }

    def test_the_model_reads_it_back(self, web_dropped_a_module):
        from automated_security_helper.models.asharp_model import AshAggregatedResults

        model = AshAggregatedResults.model_validate_json(
            web_dropped_a_module.results_path.read_text("utf-8")
        )

        assert model.metadata.dropped_plugin_modules == {DROPPED: DROPPED_REASON}

    def test_the_project_that_named_it_is_the_incomplete_one(
        self, web_dropped_a_module
    ):
        projects = {
            entry.project: entry for entry in web_dropped_a_module.payload.projects
        }

        assert projects["web"].dropped_plugin_modules == {DROPPED: DROPPED_REASON}
        assert projects["web"].scan_incomplete is True
        # Control: the project whose config named nothing the scan dropped.
        assert not getattr(projects["api"], "dropped_plugin_modules", {})
        assert projects["api"].scan_incomplete is False

    def test_control_no_drop_in_any_project(self, tmp_path):
        result = _workspace(tmp_path, None)
        document = json.loads(result.results_path.read_text("utf-8"))

        assert not document["metadata"].get("dropped_plugin_modules")
        assert "dropped_plugin_modules" not in document["metadata"]
