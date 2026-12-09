"""The ``dropped_plugin_modules`` field says what its keys and a non-empty record are.

A key is not always a module that sends data off the host. A config's entry is dropped
for lying inside the scanned tree or for not being installed as well, and the record
keeps a module that the operator's package can load when only the package is named,
because the match is on the exact module name. So a non-empty record says the run may
be missing plugins, not that it is.

The committed results schema carries the field's description as the model gives it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import automated_security_helper
from automated_security_helper.models.asharp_model import ReportMetadata
from automated_security_helper.models.workspace import WorkspaceProjectResult

pytestmark = pytest.mark.unit


def _description() -> str:
    description = ReportMetadata.model_fields["dropped_plugin_modules"].description
    assert description, "the field has no description"
    return description


def test_a_non_empty_record_is_not_said_to_mean_the_run_is_missing_plugins():
    """Red at the base: the description says the run is missing plugins, which is not
    so for a module whose plugins ran under the operator's package."""
    text = _description()

    assert "Non-empty means the run is missing plugins" not in text, text
    assert "Non-empty means the run may be missing plugins" in text, text


def test_the_keys_are_not_all_said_to_be_off_host_packages():
    """Red at the base: the description names one cause, a package that sends data off
    the host, and the config's entries are dropped for others too."""
    text = _description()

    assert "that it lies inside the scanned tree" in text, text
    assert "that it is not installed" in text, text


def test_a_submodule_of_a_package_the_operator_names_is_said_to_stay_recorded():
    """Red at the base: the description says the operator's module is not recorded
    because its plugins ran, and leaves out that only the exact name is matched."""
    text = _description()

    assert "The match is on the module's exact name" in text, text
    assert "a submodule of a package the operator names stays recorded" in text, text


#: How both descriptions open their account of the operator's own names: a module a
#: config file named is not recorded when the operator also names it with the two
#: options that clear it. The rest of that sentence is as each description had it.
_A_MODULE_A_CONFIG_FILE_NAMED = (
    "A module that a config file named is not recorded when the operator also names "
    "it with `--ash-plugin-modules` or `ASH_PLUGIN_MODULES`, because the scan imports "
    "it as the operator's"
)

#: What both say after it: the exact name is the rule of that match, and the module of
#: a plugin class ASH left out is cleared by naming it or a package around it.
_THE_EXACT_NAME_AND_THE_LEFT_OUT_CLASS = (
    "The match is on the module's exact name, so a submodule of a package the "
    "operator names stays recorded although the package's own import can run its "
    "plugins. The module that defines a plugin class ASH left out is not recorded "
    "when the operator names that module or a package around it."
)


@pytest.mark.parametrize(
    "model", [ReportMetadata, WorkspaceProjectResult], ids=["results", "workspace"]
)
def test_the_exact_name_match_is_said_only_of_a_module_a_config_file_named(model):
    """Red at the base: the descriptions said that a module the operator also names is
    not recorded, and that the match is on the exact name, of every key. A module that
    defines a plugin class ASH left out is kept once the operator names that module or
    a package around it, so the exact name is the rule of a module a config file named
    and of the two options that clear it."""
    text = model.model_fields["dropped_plugin_modules"].description

    assert _A_MODULE_A_CONFIG_FILE_NAMED in text, text
    assert _THE_EXACT_NAME_AND_THE_LEFT_OUT_CLASS in text, text
    assert "A module the operator also names" not in text, text


def test_the_numbered_keys_of_modules_shown_as_value_are_described():
    """Red at the base: several modules shown as ``<value>`` shared one key, and the
    description says nothing of how they are told apart now."""
    assert "`<value>#2`" in _description()


def test_the_committed_schema_carries_the_description_the_model_gives():
    """Guard, green at the base and after: the schema file is generated from the
    model, so a description changed in one place and not the other fails the gate that
    regenerates it. Read from the package the code is imported from, and parsed."""
    schema_file = Path(automated_security_helper.__file__).parent.joinpath(
        "schemas", "AshAggregatedResults.json"
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))

    properties = schema["$defs"]["ReportMetadata"]["properties"]

    assert properties["dropped_plugin_modules"]["description"] == _description()


def test_the_committed_schema_carries_the_workspace_description_the_model_gives():
    """Guard, green at the base and after: the workspace project's description reaches
    the schema as the results' does, so one changed in a place and not in the other
    fails the gate that regenerates the schema."""
    schema_file = Path(automated_security_helper.__file__).parent.joinpath(
        "schemas", "AshAggregatedResults.json"
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))

    properties = schema["$defs"]["WorkspaceProjectResult"]["properties"]

    assert (
        properties["dropped_plugin_modules"]["description"]
        == WorkspaceProjectResult.model_fields["dropped_plugin_modules"].description
    )
