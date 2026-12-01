"""A key written as the twin of an old spelling is folded as that old spelling.

The loader reads a key and its ``-``/``_`` twin as one (a file that extends a base
writing ``severity_floor`` can write ``severity-floor``), and the fold reads each
key of a mapping as the field it names the way the loader does (``field_at``).
A pointer segment that was the twin of an old spelling was respelled, said, and
refused at the removal release. The same twin written as a key was walked as the
field and left as it stood: never renamed, never said, never refused, so the
loader took it for a key no field reads, and the setting was lost.

One rule now holds for the key and for the pointer: a key or segment whose lookup
matches an old spelling of a row is that old spelling, wherever the loader reads a
twin: a key or a pointer segment in a file merged over another document (one that
extends a base, a later base of a list, a base of a layered file, the operator's
overlay) and in a document the removal check reads. In a file merged over nothing
the twin key is one the model drops, and the fold leaves it, and a pointer through
it, as they stand. A message names it as the file wrote it, the twin, and not as the
field spells it.

No shipped row has a separator in its old spelling, so the cases plant a row on the
global settings: ``severity_floor`` is the old spelling of ``severity_threshold``.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from automated_security_helper.config import spellings
from tests.unit.config._spelling_rows_helpers import plant_row

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

SOURCE = "cfg.yaml"

GLOBAL_SETTINGS = (
    "automated_security_helper.config.ash_config.AshConfigGlobalSettingsSection"
)

IGNORED = {"path": "build/", "reason": "generated"}


@pytest.fixture
def live_row(monkeypatch: pytest.MonkeyPatch) -> spellings.SpellingRow:
    return plant_row(
        monkeypatch,
        model=GLOBAL_SETTINGS,
        canonical="severity_threshold",
        old=("severity_floor",),
    )


@pytest.fixture
def removed_row(monkeypatch: pytest.MonkeyPatch) -> spellings.SpellingRow:
    return plant_row(
        monkeypatch,
        model=GLOBAL_SETTINGS,
        canonical="severity_threshold",
        old=("severity_floor",),
        removed_in="4.0",
    )


def _settings(*, extends: bool = True, **keys: Any) -> Dict[str, Any]:
    """The global settings with ``keys``, and a list after them to see the order.

    A file that extends a base is the one in which the loader reads a twin key."""
    document: Dict[str, Any] = {
        "global_settings": {**keys, "ignore_paths": [dict(IGNORED)]}
    }
    return {"extends": "base.yaml", **document} if extends else document


def _patching(path: str, *, extends: bool) -> Dict[str, Any]:
    """One ``replace`` operation. The loader reads a twin segment of a pointer where
    it reads a twin key, in a file that extends a base and not in one that extends
    nothing."""
    operation = {"op": "replace", "path": path, "value": "HIGH"}
    document: Dict[str, Any] = {"patch": [operation]}
    return {"extends": "base.yaml", **document} if extends else document


def test_the_fold_renames_a_key_written_as_the_twin_of_an_old_spelling(
    live_row: spellings.SpellingRow,
) -> None:
    folded = spellings.fold_spellings(_settings(**{"severity-floor": "HIGH"}), SOURCE)

    settings = folded.document["global_settings"]
    assert list(settings) == ["severity_threshold", "ignore_paths"]
    assert settings["severity_threshold"] == "HIGH"
    (line,) = folded.warnings
    assert line.startswith(f"Config {SOURCE}: ")
    assert "'severity-floor'" in line
    assert "'severity_threshold'" in line
    (record,) = folded.renamed
    assert record.path == ("global_settings",)
    assert record.canonical == "severity_threshold"
    assert record.written == "severity-floor"


def test_the_written_view_renames_the_twin_alike(
    live_row: spellings.SpellingRow,
) -> None:
    """The as-written copy of a file pairs with the folded data key for key."""
    written = spellings.fold_written_spellings(
        _settings(**{"severity-floor": "${LEVEL}"})
    )

    assert written == _settings(severity_threshold="${LEVEL}")


def test_the_twin_is_refused_at_the_removal_release_as_the_file_wrote_it(
    removed_row: spellings.SpellingRow,
) -> None:
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.fold_spellings(
            _settings(**{"severity-floor": "HIGH"}), SOURCE, version="4.0.0"
        )

    message = str(refused.value)
    assert SOURCE in message
    assert "global_settings" in message
    assert "'severity-floor'" in message
    assert "'severity_threshold'" in message
    # Never a value: it can be read from the environment.
    assert "HIGH" not in message


def test_the_twin_beside_the_canonical_spelling_is_dropped_when_equal(
    live_row: spellings.SpellingRow,
) -> None:
    folded = spellings.fold_spellings(
        _settings(severity_threshold="HIGH", **{"severity-floor": "HIGH"}), SOURCE
    )

    assert folded.document == _settings(severity_threshold="HIGH")
    assert folded.renamed == ()


def test_the_twin_beside_the_canonical_spelling_is_refused_when_it_differs(
    live_row: spellings.SpellingRow,
) -> None:
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.fold_spellings(
            _settings(severity_threshold="LOW", **{"severity-floor": "HIGH"}), SOURCE
        )

    message = str(refused.value)
    assert spellings.disagreement_message(live_row, "severity-floor") in message
    assert "HIGH" not in message
    assert "LOW" not in message


def test_the_old_spelling_and_its_twin_in_one_mapping_are_one_setting(
    live_row: spellings.SpellingRow,
) -> None:
    folded = spellings.fold_spellings(
        _settings(severity_floor="HIGH", **{"severity-floor": "HIGH"}), SOURCE
    )

    assert folded.document == _settings(severity_threshold="HIGH")

    with pytest.raises(spellings.SpellingRefused):
        spellings.fold_spellings(
            _settings(severity_floor="HIGH", **{"severity-floor": "LOW"}), SOURCE
        )


def test_a_pointer_through_the_twin_names_it_as_the_file_wrote_it(
    live_row: spellings.SpellingRow,
) -> None:
    folded = spellings.fold_spellings(
        _patching("/global_settings/severity-floor", extends=True), SOURCE
    )

    (op,) = folded.document["patch"]
    assert op["path"] == "/global_settings/severity_threshold"
    (line,) = folded.warnings
    assert "'severity-floor'" in line
    assert "'severity_floor'" not in line


def test_a_pointer_through_the_twin_is_refused_as_the_file_wrote_it(
    removed_row: spellings.SpellingRow,
) -> None:
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.fold_spellings(
            _patching("/global_settings/severity-floor", extends=True),
            SOURCE,
            version="4.0.0",
        )

    message = str(refused.value)
    assert "patch[0].path" in message
    assert "'severity-floor'" in message


def test_a_pointer_through_the_twin_is_left_as_written_in_a_file_that_extends_nothing(
    live_row: spellings.SpellingRow,
) -> None:
    """The loader merges a file only over another, so in a file with no ``extends`` the
    twin key is one the model drops; a pointer through it names the entry beside it as
    written, and the fold respells and says nothing."""
    document = _patching("/global_settings/severity-floor", extends=False)

    folded = spellings.fold_spellings(document, SOURCE)

    assert folded.document == document
    assert folded.warnings == ()


def test_a_pointer_through_the_twin_is_not_refused_in_a_file_that_extends_nothing(
    removed_row: spellings.SpellingRow,
) -> None:
    document = _patching("/global_settings/severity-floor", extends=False)

    folded = spellings.fold_spellings(document, SOURCE, version="4.0.0")

    assert folded.document == document
    assert folded.warnings == ()


def test_the_old_spelling_itself_is_folded_and_named_as_it_was(
    live_row: spellings.SpellingRow,
) -> None:
    """The control: the exact old spelling, as a key and in a pointer."""
    as_key = spellings.fold_spellings(_settings(severity_floor="HIGH"), SOURCE)
    as_pointer = spellings.fold_spellings(
        _patching("/global_settings/severity_floor", extends=False), SOURCE
    )

    assert as_key.document == _settings(severity_threshold="HIGH")
    assert "'severity_floor'" in as_key.warnings[0]
    assert as_pointer.document["patch"][0]["path"] == (
        "/global_settings/severity_threshold"
    )
    assert "'severity_floor'" in as_pointer.warnings[0]


def test_a_twin_key_in_a_file_that_extends_nothing_is_left_as_it_stands(
    live_row: spellings.SpellingRow,
) -> None:
    """The loader merges a file only over another, so in a file with no ``extends``
    the twin is a key the model drops: the fold renames and says nothing."""
    document = _settings(extends=False, **{"severity-floor": "HIGH"})

    folded = spellings.fold_spellings(document, SOURCE)

    assert folded.document == document
    assert folded.warnings == ()
    assert folded.renamed == ()


def test_the_removal_check_refuses_a_twin_key_in_a_document_that_extends_nothing(
    removed_row: spellings.SpellingRow,
) -> None:
    """A document an override or a patch is applied to is merged over a
    configuration that holds every field, so the removal check reads the twin."""
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.refuse_removed_spellings(
            _settings(extends=False, **{"severity-floor": "HIGH"}),
            "override_yaml",
            version="4.0.0",
        )

    message = str(refused.value)
    assert "'severity-floor'" in message
    assert "'severity_threshold'" in message
    assert "HIGH" not in message
