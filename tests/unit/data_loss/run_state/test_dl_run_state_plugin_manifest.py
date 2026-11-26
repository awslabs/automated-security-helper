"""Every manifest refusal locates the field it refuses.

The manifest parser is fail-closed, and a refusal is only useful if it says which
field. One field of a valid manifest is made wrong at a time; the refusal names
that field (or its stated reason), and a valid manifest still parses.
"""

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from automated_security_helper.base.plugin_manifest import (
    MANIFEST_SCHEMA_VERSION,
    ManifestSchemaError,
    parse_scanner_manifest,
)
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

PACKAGE = "automated_security_helper.plugin_modules.ash_demo_plugins"

GOOD: dict[str, Any] = {
    "schema_version": MANIFEST_SCHEMA_VERSION,
    "name": "demo-scan",
    "version": "bundled",
    "aliases": ["demo"],
    "tier": "alpha",
    "default_enabled": False,
    "plugin_module": PACKAGE,
    "superseded_by": None,
    "entry_points": {"scanner": f"{PACKAGE}.demo_scanner:DemoScanner"},
    "options_model": f"{PACKAGE}.demo_scanner:DemoScannerConfigOptions",
    "file_ownership": ["automated_security_helper/plugin_modules/ash_demo_plugins"],
}


def _changed(**changes: Any) -> dict[str, Any]:
    data = copy.deepcopy(GOOD)
    data.update(changes)
    return data


def test_the_control_manifest_is_accepted():
    assert parse_scanner_manifest(GOOD).aliases == ("demo",)


def _without(field: str) -> dict[str, Any]:
    data = copy.deepcopy(GOOD)
    del data[field]
    return data


CASES = [
    pytest.param(
        _changed(default_enabled="maybe"),
        ValidationError,
        ["default_enabled"],
        id="wrong-type",
    ),
    pytest.param(_without("name"), ValidationError, ["name"], id="missing-field"),
    pytest.param(
        _changed(name=""),
        ValidationError,
        ["is not a scanner name"],
        id="empty-field",
    ),
    pytest.param(_changed(tier="beta"), ValidationError, ["tier"], id="bad-enum"),
    pytest.param(
        _changed(schema_version=MANIFEST_SCHEMA_VERSION + 1),
        ManifestSchemaError,
        ["demo-scan", "upgrade ASH"],
        id="out-of-range",
    ),
    pytest.param(
        _changed(file_ownership=["a/../b"]),
        ValidationError,
        ["file_ownership", "without '..'"],
        id="bad-path",
    ),
    pytest.param(
        _changed(name="demo" + LONE_SURROGATE),
        ValidationError,
        ["is not a scanner name"],
        id="lone-surrogate",
    ),
    pytest.param(
        _changed(aliases=["demo", "demo"]),
        ValidationError,
        ["aliases lists a name twice"],
        id="repeated-key",
    ),
    pytest.param(
        _changed(homepage="x"), ValidationError, ["homepage"], id="unknown-field"
    ),
]


@pytest.mark.parametrize("data, kind, needles", CASES)
def test_a_refusal_names_the_field_it_refuses(data, kind, needles):
    with pytest.raises((ValidationError, ManifestSchemaError)) as excinfo:
        parse_scanner_manifest(data)
    assert_refusal(excinfo, kind, *needles)
