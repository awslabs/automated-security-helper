"""The rows of a model are found without importing any row's model.

The table sits with the models "so that a model reads the table without importing
the config package" (models/spelling_table.py). ``rows_for`` is the model's own
reader: it runs when an entry is validated and when a pointer is walked, and a row
names its model by a dotted path, since the models import the table to declare
their fields. Matching a model against the rows by importing each row's model
holds only while every row names a model that imports early and cheaply. A row on
a model of the config package, or of a plugin, would import that module from inside
a validator, with the module half built when the entry validated is one of its own
imports, and every walk of a pointer would import the plugin.

The rows are matched by name: a row holds the model whose dotted path is the
module and qualified name of the model or of one of its bases. Lint, which needs
the class a row names, imports it (``row_model``).
"""

from __future__ import annotations

import sys

import pytest
from pydantic import BaseModel

from automated_security_helper.models import spelling_table
from automated_security_helper.models.core import AshSuppression, IgnorePathWithReason
from tests.unit.config._spelling_rows_helpers import plant_row

pytestmark = pytest.mark.unit

#: A module no process imports: a row that names it reads as one the models never
#: touched.
ABSENT_MODULE = "spelling_rows_test_absent_package"


class BaseOfARow(BaseModel):
    """The model a planted row names."""


class ChildOfARow(BaseOfARow):
    """A model that holds the row of its base."""


class AlongsideARow(BaseModel):
    """A model that is no subclass of the row's model."""


def test_the_rows_of_a_model_are_found_without_importing_a_row_that_is_not_its(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plant_row(
        monkeypatch,
        model=f"{ABSENT_MODULE}.models.Planted",
        canonical="planted",
        old=("planted_old",),
    )

    rows = spelling_table.rows_for(IgnorePathWithReason)

    assert [row.canonical for row in rows] == ["expires"]
    assert ABSENT_MODULE not in sys.modules


def test_a_row_reaches_the_subclasses_of_its_model_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = plant_row(
        monkeypatch,
        model=f"{__name__}.BaseOfARow",
        canonical="planted",
        old=("planted_old",),
    )

    assert spelling_table.rows_for(BaseOfARow) == (row,)
    assert spelling_table.rows_for(ChildOfARow) == (row,)
    assert spelling_table.rows_for(AlongsideARow) == ()


@pytest.mark.parametrize("row", spelling_table.ROWS, ids=lambda row: row.canonical)
def test_every_rows_model_path_is_the_module_and_qualified_name_of_its_class(
    row: spelling_table.SpellingRow,
) -> None:
    """The match is by that path, so a row that names its model another way (a
    name it is re-exported under) would reach none of the model's subclasses."""
    model = spelling_table.row_model(row)

    assert row.model == f"{model.__module__}.{model.__qualname__}"


def test_the_shipped_row_reaches_a_subclass_defined_elsewhere() -> None:
    assert spelling_table.rows_for(AshSuppression) == (
        spelling_table.rows_for(IgnorePathWithReason)
    )
    assert [row.canonical for row in spelling_table.rows_for(AshSuppression)] == [
        "expires"
    ]
