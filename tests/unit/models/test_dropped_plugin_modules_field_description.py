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
