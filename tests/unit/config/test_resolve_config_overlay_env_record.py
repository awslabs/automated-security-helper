# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The workspace overlay's environment reads are recorded like the chain's own.

``resolve_config(overlay_config_path=...)`` merges the operator's config over a
project's own before the model is built, and takes it alone where the project
has no config file, so a value the overlay read with ``!ENV`` is in the
configuration. The results file's ``ash_config`` record (record_of_config), the
payload an off-host reporter sends and the free-text redaction read
``_written_references`` and ``_environment_values``; a load that put the
overlay's reads only in ``_environment_references`` left the record and the
redaction with the resolved values.

The overlay is also merged over a project's own document after the project's
chain placed its references. A project reference at a place the overlay writes
leaves the record and the displayed set, as a base's reference under a later
file of the chain does: the configuration holds the operator's value there, and
the record keeps it as the operator wrote it, whatever the project's variable
holds. The project's reads still mask their values. The project name the
results' metadata carries, which the reports print and which a scan sets from
the configuration's field, is recorded the same way as the field.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from automated_security_helper.config.config_validator import (
    REDACTED,
    record_of_config,
    redact_values,
)
from automated_security_helper.config.environment_record import (
    environment_marker,
    record_environment_references,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.models.asharp_model import AshAggregatedResults

pytestmark = pytest.mark.unit

VARIABLE = "ASH_OVERLAY_RECORD_CANARY"
#: Long enough to be redacted wherever it appears, and unlike any other text.
VALUE = "qzoverlay-reason-7731"
PLACE = ("global_settings", "ignore_paths", 0, "reason")


@pytest.fixture(autouse=True)
def _environment(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv(VARIABLE, VALUE)


def _project(tmp_path: Path, document) -> Path:
    path = tmp_path / "repo" / ".ash.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return path


def _operator(tmp_path: Path) -> Path:
    """The operator's file, outside the scanned tree, reading one ignore
    path's reason from the environment."""
    path = tmp_path / "operator" / "ash.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "global_settings:\n"
        "  ignore_paths:\n"
        "    - path: vendor/**\n"
        f"      reason: !ENV ${{{VARIABLE}}}\n",
        encoding="utf-8",
    )
    return path


def _resolve(tmp_path: Path, project, operator: Path):
    return resolve_config(
        config_path=project,
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )


def _reason_rewrites(config):
    return [
        rewrite
        for rewrite in config._written_references
        if tuple(rewrite.path) == PLACE
    ]


def test_the_overlays_read_joins_the_values_and_the_rewrites(tmp_path):
    project = _project(tmp_path, {"project_name": "api"})

    config = _resolve(tmp_path, project, _operator(tmp_path))

    assert config.global_settings.ignore_paths[0].reason == VALUE
    assert VALUE in config._environment_values
    (rewrite,) = _reason_rewrites(config)
    assert rewrite.kind == "value"
    assert rewrite.resolved == VALUE
    assert f"${{{VARIABLE}}}" in rewrite.written


def test_the_record_keeps_the_overlays_reference_not_its_value(tmp_path):
    project = _project(tmp_path, {"project_name": "api"})
    config = _resolve(tmp_path, project, _operator(tmp_path))

    record = record_of_config(config, config.model_dump(mode="json"))

    reason = record["global_settings"]["ignore_paths"][0]["reason"]
    assert f"${{{VARIABLE}}}" in reason, reason
    assert VALUE not in json.dumps(record, default=str)


def test_free_text_redaction_hides_the_overlays_value(tmp_path):
    project = _project(tmp_path, {"project_name": "api"})
    config = _resolve(tmp_path, project, _operator(tmp_path))

    shown = redact_values(f"the reason {VALUE} was refused", config._environment_values)

    assert VALUE not in shown
    assert REDACTED in shown


def test_the_overlays_references_still_join_the_configs(tmp_path):
    """What the load recorded before: the references the views read."""
    project = _project(tmp_path, {"project_name": "api"})

    config = _resolve(tmp_path, project, _operator(tmp_path))

    places = [tuple(reference.path) for reference in config._environment_references]
    assert PLACE in places, places


def test_a_project_with_no_config_takes_the_overlay_alone_with_its_reads(
    tmp_path,
):
    """The overlay stands in for the default config where discovery finds no
    file; its reads are recorded the same way."""
    (tmp_path / "repo").mkdir()
    operator = _operator(tmp_path)

    config = resolve_config(
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    assert config.global_settings.ignore_paths[0].reason == VALUE
    assert VALUE in config._environment_values
    assert len(_reason_rewrites(config)) == 1
    record = record_of_config(config, config.model_dump(mode="json"))
    assert VALUE not in json.dumps(record, default=str)


# ---------------------------------------------------------------------------
# A project's reference at a place the operator's file writes
# ---------------------------------------------------------------------------


def _workspace(root: Path, project: str, operator: str) -> dict[str, Path]:
    """A workspace at ``root/ws`` with one project, ``repo``, whose own config is
    ``.ash.yaml``, and the operator's file outside the workspace."""
    repo = root / "ws" / "repo"
    repo.mkdir(parents=True)
    (repo / ".ash.yaml").write_text(project, encoding="utf-8")
    operator_file = root / "operator" / "ash.yaml"
    operator_file.parent.mkdir(parents=True)
    operator_file.write_text(operator, encoding="utf-8")
    return {
        "project": repo / ".ash.yaml",
        "repo": repo,
        "workspace": root / "ws",
        "operator": operator_file,
    }


def _resolve_in_a_workspace(where: dict[str, Path]):
    """The resolve a workspace scan makes for a project with its own config, with
    the operator's file as the trusted base and the overlay."""
    return resolve_config(
        config_path=where["project"],
        source_dir=where["repo"],
        fallback_to_default=True,
        config_overrides=[],
        scanned_root=where["workspace"],
        trusted_config_path=where["operator"],
        overlay_config_path=where["operator"],
    )


def _recorded(config) -> dict[str, Any]:
    """The configuration as the results file holds it."""
    return json.loads(
        AshAggregatedResults(ash_config=config).model_dump_json(by_alias=True)
    )["ash_config"]


def _metadata_project_names(config) -> dict[str, str]:
    """The project name the results carry in their metadata once a scan has named
    the project after the configuration (ScanExecutionEngine sets
    ``metadata.project_name`` from ``config.project_name``): as the results file
    holds it and as the payload an off-host reporter sends holds it. Both record
    the metadata through ``config_validator.record_of_metadata``."""
    results = AshAggregatedResults(ash_config=config)
    results.metadata.project_name = config.project_name
    in_the_file = json.loads(results.model_dump_json(by_alias=True))
    return {
        "file": in_the_file["metadata"]["project_name"],
        "payload": results.to_simple_dict()["metadata"]["project_name"],
    }


def _view(config) -> dict[str, Any]:
    """The configuration as the get_config view writes it: the view function
    over the config's displayed references, with no route that layers an
    overlay."""
    return record_environment_references(
        config.model_dump(),
        tuple(getattr(config, "_displayed_environment_references", ()) or ()),
        mark=environment_marker,
        exact_indices=True,
    )


def _read_its_own_value(config, value: str, place) -> None:
    """The resolve read ``value`` at ``place``: one of the project's reads there
    resolved to it, and the redaction masks it. The read stays among the
    configuration's references when the operator's file writes over its place;
    only the record's placement and the displayed set leave it."""
    read = [
        reference.resolved
        for reference in (config._environment_references or ())
        if not reference.key and tuple(reference.path) == place
    ]
    assert value in read, ("no read resolved to this resolve's value", place, read)
    assert value in (config._environment_values or []), (
        "the redaction does not mask the value read",
        place,
    )


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("sarif,html", id="whole"),
        pytest.param("sarif", id="prefix"),
        pytest.param("markdown", id="control"),
    ],
)
def test_a_projects_list_the_operators_file_writes_over_is_recorded_as_the_operator_wrote_it(
    tmp_path, monkeypatch, held
):
    """A project reads ``output_formats`` from a variable and the operator's file,
    which a workspace scan layers over the project's own, writes its own list
    there. The scan runs with the operator's list, so the record, the payload
    and the displayed set hold it as written and no reference of the project,
    whatever the variable holds (``whole``: the names the operator's list holds;
    ``prefix``: the first of them; ``control``: neither)."""
    monkeypatch.setenv("ASH_PROBE_S2_FMT", held)
    where = _workspace(
        tmp_path,
        "project_name: api\noutput_formats: ${ASH_PROBE_S2_FMT}\n",
        "output_formats:\n  - sarif\n  - html\n",
    )

    config = _resolve_in_a_workspace(where)

    # The controls: the resolve read its own value at the place, and the scan
    # holds the operator's list.
    _read_its_own_value(config, held, ("output_formats",))
    held_formats = [getattr(entry, "value", entry) for entry in config.output_formats]
    assert held_formats == ["sarif", "html"], held_formats
    assert _recorded(config)["output_formats"] == ["sarif", "html"]
    payload = AshAggregatedResults(ash_config=config).to_simple_dict()["ash_config"]
    assert payload["output_formats"] == ["sarif", "html"]
    shown = [
        getattr(entry, "value", entry) for entry in _view(config)["output_formats"]
    ]
    assert shown == ["sarif", "html"], shown


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("acme-prod-7c1e", id="equal"),
        pytest.param("prod-7c1e", id="inside"),
        pytest.param("other-7c1e", id="control"),
    ],
)
def test_a_projects_text_the_operators_file_writes_over_is_recorded_as_the_operator_wrote_it(
    tmp_path, monkeypatch, held
):
    """A project reads ``project_name`` from a variable and the operator's file
    writes ``acme-prod-7c1e`` there. The record, the payload, the displayed set
    and the project name the results' metadata carries hold that text as written,
    whatever the variable holds (``equal``: it is that text; ``inside``: it is
    part of it; ``control``: it is neither), never ``${...}`` or
    ``acme-${...}``."""
    monkeypatch.setenv("ASH_PROBE_S2_PN", held)
    where = _workspace(
        tmp_path,
        "project_name: ${ASH_PROBE_S2_PN}\n",
        "project_name: acme-prod-7c1e\n",
    )

    config = _resolve_in_a_workspace(where)

    # The controls: the resolve read its own value at the place, and the scan
    # holds the operator's text.
    _read_its_own_value(config, held, ("project_name",))
    assert config.project_name == "acme-prod-7c1e"
    assert _recorded(config)["project_name"] == "acme-prod-7c1e"
    payload = AshAggregatedResults(ash_config=config).to_simple_dict()["ash_config"]
    assert payload["project_name"] == "acme-prod-7c1e"
    # The view marks a place by the references the displayed set holds there, and
    # the project's reference left it, so the name shows as the operator wrote it:
    # no marker for the variable, and none inside the operator's text.
    shown = _view(config)["project_name"]
    assert shown == "acme-prod-7c1e", shown
    # The reports print the name from the metadata, which a scan sets from the
    # configuration's field: the results file and the payload record it as they
    # record the field.
    assert _metadata_project_names(config) == {
        "file": "acme-prod-7c1e",
        "payload": "acme-prod-7c1e",
    }


def test_a_projects_reference_the_operators_file_leaves_alone_is_still_recorded(
    tmp_path, monkeypatch
):
    """The control against leaving out too much: the operator's file writes
    another setting, so the project's own reference is the configuration's and
    the record still holds it as written."""
    monkeypatch.setenv("ASH_PROBE_S2_PN", "api-7c1e")
    where = _workspace(
        tmp_path,
        "project_name: ${ASH_PROBE_S2_PN}\n",
        "output_formats:\n  - sarif\n",
    )

    config = _resolve_in_a_workspace(where)

    assert _recorded(config)["project_name"] == "${ASH_PROBE_S2_PN}"


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("3b1e", id="inside"),
        pytest.param("op-3b1e", id="equal"),
        pytest.param("limit-5b2c", id="control"),
    ],
)
def test_a_projects_reference_beside_its_own_keys_twin_the_operators_file_writes_is_recorded(
    tmp_path, monkeypatch, held
):
    """A project reads ``rule-set.limit`` of a plugin's options from a variable and
    also writes ``rule_set``, the ``-``/``_`` twin of ``rule-set``, and the
    operator's file writes ``rule_set.limit``. The workspace merge takes the
    operator's ``rule_set`` to the project's own ``rule_set``, its exact spelling,
    so ``rule-set.limit`` keeps the project's value: the record holds the project's
    reference there and the operator's text under ``rule_set``, whatever the
    variable holds (``inside``: its value is part of the operator's text;
    ``equal``: it is that text; ``control``: it is neither). The displayed set
    keeps the project's reference at ``rule-set`` alone, so the view marks that
    place and shows the operator's text under ``rule_set`` as written."""
    monkeypatch.setenv("ASH_PROBE_S2_LIMIT", held)
    where = _workspace(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n"
        "      rule-set:\n        limit: ${ASH_PROBE_S2_LIMIT}\n"
        "      rule_set:\n        other: 1\n",
        "scanners:\n  my-scanner:\n    options:\n"
        "      rule_set:\n        limit: op-3b1e\n",
    )

    config = _resolve_in_a_workspace(where)

    # The control: the resolve read its own value at the place.
    _read_its_own_value(
        config, held, ("scanners", "my-scanner", "options", "rule-set", "limit")
    )
    options = _recorded(config)["scanners"]["my-scanner"]["options"]
    assert options["rule-set"]["limit"] == "${ASH_PROBE_S2_LIMIT}", options
    assert options["rule_set"] == {"other": 1, "limit": "op-3b1e"}, options
    # The view reads the reference into its own key only, as the record does:
    # ``rule-set.limit`` shows the marker for the variable, and the operator's
    # text under its twin shows as written, whatever the variable holds.
    shown = _view(config)["scanners"]["my-scanner"]["options"]
    marker = environment_marker("${ASH_PROBE_S2_LIMIT}")
    assert shown["rule-set"]["limit"] == marker, shown
    assert shown["rule_set"] == {"other": 1, "limit": "op-3b1e"}, shown
