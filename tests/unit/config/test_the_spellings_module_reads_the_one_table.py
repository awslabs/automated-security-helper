"""``config.spellings`` and ``models.spelling_table`` read one table of rows.

``spellings`` re-exports the names of the table, where callers have always imported
them from, and a name bound by an import is a copy of the object at the moment of
the import. Every reader looks the rows up in ``spelling_table.ROWS`` when it
reads, so a test that replaces the table there reaches them all, and a ``ROWS``
bound at import into ``spellings`` is a second table that goes stale: the rows a
test adds are in the readers and not in it, and a test that replaces it there
changes nothing a reader reads.

``spellings.ROWS`` is therefore not a copy but the table itself, looked up when it
is asked for.
"""

from __future__ import annotations

import pytest

from automated_security_helper.config import spellings
from automated_security_helper.models import spelling_table
from tests.unit.config._spelling_rows_helpers import plant_row

pytestmark = pytest.mark.unit


def test_the_table_of_the_spellings_module_is_the_table_every_reader_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = plant_row(
        monkeypatch,
        model="automated_security_helper.config.ash_config.AshConfig",
        canonical="project_name",
        old=("projectname",),
    )

    assert spellings.ROWS is spelling_table.ROWS
    assert row in spellings.ROWS


def test_a_name_imported_from_the_spellings_module_is_the_table_of_that_moment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from automated_security_helper.config.spellings import ROWS as before

    plant_row(
        monkeypatch,
        model="automated_security_helper.config.ash_config.AshConfig",
        canonical="project_name",
        old=("projectname",),
    )
    from automated_security_helper.config.spellings import ROWS as during

    assert before is not during
    assert during is spelling_table.ROWS


def test_the_shipped_table_is_one_object_under_both_names() -> None:
    """The control: with nothing replaced, the two names are one table, the
    shipped one."""
    assert spellings.ROWS is spelling_table.ROWS
    assert "expires" in [row.canonical for row in spellings.ROWS]
