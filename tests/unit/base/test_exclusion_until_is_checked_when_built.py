# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``Exclusion.until`` is checked when the exclusion is built.

``base/plugin_provisioning.py`` records, for a pin held out of the ``alpha`` extra, the
date a cooldown ends (``Exclusion.until``). A dataclass does not enforce its
annotations, so ``until=date(2026, 12, 1)`` used to build without error. The registry
check, which runs when the module is imported, then called ``.strip()`` on the date and
failed with an ``AttributeError`` that named no scanner and no pin. The import of the
module stopped there, and the image build's pin loading with it.

An exclusion now refuses an ``until`` that is not text, and the text of a cooldown that
is not an ISO 8601 date, as it is built. What needs the scanner and the pin to be named
stays with ``check_registry``: a cooldown with no date and a date on another reason.
These rows pin both halves of that split, and the registry check's own refusal of a
value that was changed after the exclusion was built.

The last rows load a copy of the module with a bad value planted in one of its real
entries, because the failure that mattered was an import that stopped.
"""

from __future__ import annotations

import importlib.util
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from automated_security_helper.base import plugin_provisioning as prov

pytestmark = pytest.mark.unit

_PACKAGE = Path(__file__).resolve().parents[3] / "automated_security_helper"
_MODULE_PATH = _PACKAGE / "base" / "plugin_provisioning.py"


def _exclusion(reason="COOLDOWN", **fields):
    return prov.Exclusion(
        reason=prov.ExclusionReason[reason],
        detail="a detail",
        measured="a measurement",
        **fields,
    )


def _registry_holding(excluded):
    pin = prov.PypiPin(
        distribution="alpha-tool",
        specifier="==1.0.0",
        runtime="uv-tool",
        excluded=excluded,
    )
    return {"alpha-scanner": prov.Provisioning(pypi_pins=(pin,))}


# ---------------------------------------------------------------------------
# What is refused when the exclusion is built
# ---------------------------------------------------------------------------

#: A value an ``until`` must not be, with the name of its type as the refusal says it.
_NOT_TEXT = {
    "a date": (date(2026, 12, 1), "date"),
    "a datetime": (datetime(2026, 12, 1, 9, 30), "datetime"),
    "an aware datetime": (datetime(2026, 12, 1, tzinfo=timezone.utc), "datetime"),
    "an integer": (20261201, "int"),
    "none": (None, "NoneType"),
    "bytes": (b"2026-12-01", "bytes"),
}


@pytest.mark.parametrize("reason", ["COOLDOWN", "OWNER_HOLD"])
@pytest.mark.parametrize(
    ("value", "type_name"), list(_NOT_TEXT.values()), ids=list(_NOT_TEXT)
)
def test_an_until_that_is_not_text_is_refused_when_the_exclusion_is_built(
    reason, value, type_name
) -> None:
    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        _exclusion(reason, until=value)

    message = str(excinfo.value)
    assert "'until'" in message
    assert f"not a {type_name} " in message
    assert "ISO 8601" in message


def test_a_date_object_meets_a_named_refusal_and_not_an_attribute_error() -> None:
    """The case that stopped the import: a date written for the ``until`` of a
    cooldown, built, and then handed to the registry check."""
    with pytest.raises(prov.ProvisioningRegistryError, match="'until'"):
        excluded = _exclusion("COOLDOWN", until=date(2026, 12, 1))
        prov.check_registry(_registry_holding(excluded))


#: What ``date.fromisoformat`` does not read as a date, by what is wrong with it. The
#: timestamp is here because the cooldown report reads one by its date and the register
#: does not.
_NOT_A_DATE = {
    "a word": "soon",
    "month thirteen": "2026-13-01",
    "february thirty": "2026-02-30",
    "day first": "01-12-2026",
    "a trailing space": "2026-12-01 ",
    "a timestamp": "2026-12-01T00:00:00Z",
}


@pytest.mark.parametrize("until", list(_NOT_A_DATE.values()), ids=list(_NOT_A_DATE))
def test_a_cooldown_until_that_is_not_a_date_is_refused_when_built(until) -> None:
    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        _exclusion("COOLDOWN", until=until)

    expected = f"carries the 'until' value {until!r}, which is not an ISO 8601 date"
    assert expected in str(excinfo.value)


@pytest.mark.parametrize("until", ["2026-12-01", "2028-02-29"])
def test_a_cooldown_until_that_is_a_date_is_kept_as_written(until) -> None:
    excluded = _exclusion("COOLDOWN", until=until)

    assert excluded.until == until
    prov.check_registry(_registry_holding(excluded))


# ---------------------------------------------------------------------------
# What stays with the registry check, because its messages name the scanner and the pin
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("until", ["", "   "], ids=["empty", "blank"])
def test_a_blank_cooldown_date_is_left_to_the_registry_check(until) -> None:
    excluded = _exclusion("COOLDOWN", until=until)

    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        prov.check_registry(_registry_holding(excluded))

    message = str(excinfo.value)
    assert "'alpha-scanner'" in message
    assert "cooldown exclusion of 'alpha-tool' carries no 'until' date" in message


@pytest.mark.parametrize("until", ["2026-12-01", "soon"], ids=["a date", "no date"])
def test_a_date_on_another_reason_is_left_to_the_registry_check(until) -> None:
    excluded = _exclusion("NEEDS_BUILD", until=until)

    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        prov.check_registry(_registry_holding(excluded))

    message = str(excinfo.value)
    assert "'alpha-scanner'" in message
    assert "the 'needs_build' exclusion of 'alpha-tool'" in message
    assert "carries an 'until' date; only a cooldown exclusion has one" in message


def test_the_registry_still_refuses_a_bad_date_changed_after_building() -> None:
    """The refusal at construction does not replace the registry check. A value put in
    afterwards, past the constructor, is still refused, with the scanner and the pin."""
    excluded = _exclusion("COOLDOWN", until="2026-12-01")
    object.__setattr__(excluded, "until", "soon")

    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        prov.check_registry(_registry_holding(excluded))

    message = str(excinfo.value)
    assert "'alpha-scanner'" in message and "'alpha-tool'" in message
    assert "carries the 'until' value 'soon', which is not an ISO 8601 date" in message


def test_the_registry_names_a_date_object_set_after_building() -> None:
    excluded = _exclusion("COOLDOWN", until="2026-12-01")
    object.__setattr__(excluded, "until", date(2026, 12, 1))

    with pytest.raises(prov.ProvisioningRegistryError) as excinfo:
        prov.check_registry(_registry_holding(excluded))

    message = str(excinfo.value)
    assert "'alpha-scanner'" in message and "'alpha-tool'" in message
    assert "which is not text" in message


# ---------------------------------------------------------------------------
# The real register, and a copy of its module with a value planted in a real entry
# ---------------------------------------------------------------------------

_REAL_SOURCE = _MODULE_PATH.read_text(encoding="utf-8")

#: The reason line of the first exclusion the real register declares. A planted value
#: replaces it, so the entry becomes a cooldown that carries an ``until``.
_FIRST_REASON = "reason=ExclusionReason.OWNER_HOLD,"


def _load_copy(tmp_path, monkeypatch, source, name):
    """Run *source* as a module named *name*, the way a by-path loader runs the
    register: put in ``sys.modules`` first, so the dataclasses in it can resolve their
    annotations."""
    path = tmp_path / f"{name}.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return module


def _source_with_the_first_exclusion_planted(replacement):
    assert _FIRST_REASON in _REAL_SOURCE, "the first real exclusion moved"
    return _REAL_SOURCE.replace(_FIRST_REASON, replacement, 1)


def test_the_real_register_still_passes_its_own_check() -> None:
    prov.check_registry()


def test_every_real_exclusion_holds_its_until_as_text() -> None:
    held = [
        pin.excluded
        for block in prov.PROVISIONING.values()
        for pin in block.pypi_pins
        if pin.excluded is not None
    ]

    assert held, "no pin is excluded, so this checks nothing"
    assert all(isinstance(excluded.until, str) for excluded in held)


def test_a_copy_of_the_module_loads_and_passes_its_own_check(
    tmp_path, monkeypatch
) -> None:
    """Control for the rows below: the same text, with nothing planted, imports."""
    module = _load_copy(tmp_path, monkeypatch, _REAL_SOURCE, "ash_register_control")

    module.check_registry()
    assert set(module.PROVISIONING) == set(prov.PROVISIONING)


def test_a_valid_date_planted_in_a_real_entry_loads(tmp_path, monkeypatch) -> None:
    """Control for the next row: the planted entry is a cooldown with a real date and
    the module takes it, so only the type of the value differs there."""
    source = _source_with_the_first_exclusion_planted(
        'reason=ExclusionReason.COOLDOWN, until="2026-12-01",'
    )

    module = _load_copy(tmp_path, monkeypatch, source, "ash_register_valid_plant")

    held = [
        pin.excluded
        for block in module.PROVISIONING.values()
        for pin in block.pypi_pins
        if pin.excluded is not None and pin.excluded.until
    ]
    assert [excluded.until for excluded in held] == ["2026-12-01"]


@pytest.mark.parametrize(
    "expression",
    [
        '__import__("datetime").date(2026, 12, 1)',
        '__import__("datetime").datetime(2026, 12, 1)',
    ],
    ids=["a date", "a datetime"],
)
def test_a_date_object_planted_in_a_real_entry_stops_the_import(
    tmp_path, monkeypatch, expression
) -> None:
    """The failure that mattered: the module could not be imported at all.

    The exclusion used to be built, and the registry check at the end of the module
    then failed with an ``AttributeError`` that named no scanner. Now the line that
    wrote the value is refused. The copy has a refusal class of its own, so the class
    is compared by name. That the class exists before the first exclusion is built is
    part of what this row holds: a missing name would be a ``NameError`` here.
    """
    source = _source_with_the_first_exclusion_planted(
        f"reason=ExclusionReason.COOLDOWN, until={expression},"
    )

    with pytest.raises(ValueError, match="'until'") as excinfo:
        _load_copy(tmp_path, monkeypatch, source, "ash_register_date_plant")

    assert type(excinfo.value).__name__ == "ProvisioningRegistryError"
