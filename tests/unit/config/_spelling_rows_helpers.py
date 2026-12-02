"""A row for one test: the table's rows plus one, which every reader reads."""

from __future__ import annotations

from typing import Any

import pytest

from automated_security_helper.models import spelling_table
from automated_security_helper.models.spelling_table import SpellingRow


def plant_row(monkeypatch: pytest.MonkeyPatch, **fields: Any) -> SpellingRow:
    """Add a row to the table for one test.

    ``removed_in`` is None unless the test gives one. Only ``spelling_table.ROWS``
    is replaced: it is the table every reader reads, and each reader that keeps an
    index of it makes a new one for the new tuple.
    """
    fields.setdefault("removed_in", None)
    row = SpellingRow(
        kind="key", introduced="3.8.0", note="a row added by a test", **fields
    )
    monkeypatch.setattr(spelling_table, "ROWS", (*spelling_table.ROWS, row))
    return row
