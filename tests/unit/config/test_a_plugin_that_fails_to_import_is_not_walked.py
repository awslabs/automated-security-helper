"""A scanner section whose plugin cannot be read is not walked, whatever its import raises.

The spelling code reads the section of a scanner ASH ships whose manifest gives no
typed section (guarddog's) as the scanner's own config class, which it finds by
importing the plugin's module. That is best-effort enrichment: a plugin whose
classes do not import is not walked, so an old spelling in its section is left to
the plugin's own model and nothing else changes.

A plugin's import fails in more ways than a missing name. A ``SyntaxError``, a
``TypeError`` (pydantic's ``PydanticUserError`` is one), a ``RuntimeError`` or an
``OSError`` from probing the platform must each leave the section unread too: none
of them may fail the load of a configuration that names the scanner, an
``ash config lint`` of any configuration, or an override.

The failure is read once for each scanner, as a success is. The tests hold no
plugin in this process: the manifest's references are answered by a function that
raises, or by a module that raises when it is imported.
"""

import sys
from pathlib import Path
from typing import Any, List

import pytest
from pydantic import BaseModel, PydanticUserError

from automated_security_helper import plugin_manifests
from automated_security_helper.base import plugin_manifest
from automated_security_helper.config import spellings
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.models.core import IgnorePathWithReason

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

_EXCLUDED = {"path": "tests/", "reason": "vendored", "expiration": "2099-01-01"}

_FAILURES = [
    pytest.param(RuntimeError("the platform probe failed"), id="runtime-error"),
    pytest.param(TypeError("a class body used a name wrongly"), id="type-error"),
    pytest.param(OSError(19, "No such device"), id="os-error"),
    pytest.param(SyntaxError("invalid syntax"), id="syntax-error"),
    pytest.param(
        PydanticUserError("the model cannot be built", code=None),
        id="pydantic-user-error",
    ),
]


def _the_import_raises(monkeypatch: pytest.MonkeyPatch, error: Exception) -> List[str]:
    """Make every manifest reference resolve by raising ``error``, read against a
    spelling index of this test's own, and return the references asked for.

    The index is the one place a section read is kept, so a new one means nothing
    read before this test is reused and nothing read here outlives it."""
    asked: List[str] = []

    def resolve_ref(ref: str) -> Any:
        asked.append(ref)
        raise error

    monkeypatch.setattr(spellings, "_INDEX", None)
    monkeypatch.setattr(plugin_manifest, "resolve_ref", resolve_ref)
    return asked


def _scanners_segment() -> "type[BaseModel]":
    """The model of the ``scanners`` segment of the configuration."""
    shape = spellings.child_model(AshConfig, "scanners")
    assert shape is not None
    return shape.model


@pytest.mark.parametrize("error", _FAILURES)
def test_a_scanner_whose_import_raises_has_no_section(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """The lookup answers that no field names the key, under the manifest's name
    and under a case variant of it, and it asks the plugin once: the failure is
    kept for the name as a success is."""
    asked = _the_import_raises(monkeypatch, error)
    segment = _scanners_segment()

    assert spellings.field_at(segment, "guarddog", known_plugins=True) is None
    assert spellings.field_at(segment, "GuardDog", known_plugins=True) is None
    assert len(asked) == 1, asked


@pytest.mark.parametrize("error", _FAILURES)
def test_the_fold_of_a_config_naming_that_scanner_does_not_fail(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """The section is not walked, so its old spelling stays as the file wrote it
    and nothing is said; the load goes on."""
    _the_import_raises(monkeypatch, error)
    document = {"scanners": {"guarddog": {"options": {"excluded_paths": [_EXCLUDED]}}}}

    folded = spellings.fold_spellings(document, "cfg.yaml", version="3.99.0")

    assert folded.document == document
    assert folded.warnings == ()


@pytest.mark.parametrize("error", _FAILURES)
def test_the_places_lint_reads_are_listed_whatever_a_plugin_raises(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Every place that holds an entry is found but the unreadable section's, so
    lint of any configuration reports the others."""
    _the_import_raises(monkeypatch, error)

    paths = spellings.entry_paths(IgnorePathWithReason)

    assert ("global_settings", "suppressions") in paths
    assert not [keys for keys in paths if keys[:2] == ("scanners", "guarddog")]


def test_a_plugin_module_that_raises_when_imported_is_not_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scanner ASH ships whose manifest names a module that raises a
    ``RuntimeError`` when it is imported: the real import, not an answer made up
    for it. The section has no field, and the module is not left imported."""
    (tmp_path / "planted_raising_plugin.py").write_text(
        "raise RuntimeError('planted: this module raises when it is imported')\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "planted_raising_plugin", raising=False)
    shipped = plugin_manifests.scanner_manifests()
    template = plugin_manifests.manifest_for("guarddog")
    assert template is not None
    planted = template.model_copy(
        update={
            "name": "planted-raiser",
            "options_model": "planted_raising_plugin:Options",
            "entry_points": template.entry_points.model_copy(
                update={"scanner": "planted_raising_plugin:Scanner"}
            ),
        }
    )
    monkeypatch.setattr(
        plugin_manifests, "scanner_manifests", lambda: (*shipped, planted)
    )
    monkeypatch.setattr(spellings, "_INDEX", None)

    found = spellings.field_at(
        _scanners_segment(), "planted-raiser", known_plugins=True
    )

    assert found is None
    assert "planted_raising_plugin" not in sys.modules
