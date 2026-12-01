"""A field renamed twice reads its old spellings as one setting.

A row's ``old`` is a tuple, and a field declared through ``renamed_field`` reads
the canonical spelling and each old one. A model built from a mapping applies the
rule of one spelling per field through ``check_spellings``: an old key equal to
the canonical one is dropped, and one that differs is refused, or recorded as a
note when a stored config is read. The loader's fold of a file reads the same row
and does the same.

Two old spellings and no canonical one made no comparison in the model. The field
reads both, so nothing was renamed; pydantic took the first and left the second as
an extra. On an entry model, which allows extras, the entry then counted as one
with an unknown key and was never applied, whether the two values were equal or
not: the silently inert entry the rule exists to prevent. The loader's fold of the
same document renamed the first old spelling and compared the second with it.

Both readers now compare each old spelling with the one the field reads, the
canonical spelling when the mapping writes it and else the first old spelling it
writes, and say the same words.
"""

from __future__ import annotations

from typing import Any, List, Optional

import pytest
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    model_validator,
)

from automated_security_helper.config import spellings
from automated_security_helper.models.spelling_table import (
    SpellingRow,
    check_spellings,
    disagreement_message,
    disagreement_note,
)
from automated_security_helper.utils.unknown_keys import TOLERATE_STORED_CONFIG
from tests.unit.config._spelling_rows_helpers import plant_row

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]


class ResizedEntry(BaseModel):
    """An entry whose ``size`` was renamed twice: ``old_size`` first and then
    ``older_size``, the two old spellings the planted row gives it."""

    model_config = ConfigDict(extra="allow")

    size: Optional[int] = Field(
        None, validation_alias=AliasChoices("size", "old_size", "older_size")
    )

    @model_validator(mode="before")
    @classmethod
    def _one_spelling(cls, data: Any, info: ValidationInfo) -> Any:
        return check_spellings(cls, data, info)


@pytest.fixture
def row(monkeypatch: pytest.MonkeyPatch) -> SpellingRow:
    return plant_row(
        monkeypatch,
        model=f"{__name__}.ResizedEntry",
        canonical="size",
        old=("old_size", "older_size"),
    )


#: Both orders a mapping can hold the two old spellings in: the row's order
#: decides which one the field reads.
ORDERS = pytest.mark.parametrize(
    "keys",
    [("old_size", "older_size"), ("older_size", "old_size")],
    ids=["row-order", "reverse"],
)


def _written(keys: tuple, values: dict) -> dict:
    return {key: values[key] for key in keys}


@ORDERS
def test_two_old_spellings_with_one_value_are_one_setting(
    row: SpellingRow, keys: tuple
) -> None:
    entry = ResizedEntry.model_validate(
        _written(keys, {"old_size": 3, "older_size": 3})
    )

    assert entry.size == 3
    assert entry.model_extra == {}


@ORDERS
def test_two_old_spellings_with_two_values_are_refused(
    row: SpellingRow, keys: tuple
) -> None:
    with pytest.raises(ValidationError) as refused:
        ResizedEntry.model_validate(_written(keys, {"old_size": 3, "older_size": 4}))

    assert disagreement_message(row, "older_size") in str(refused.value)


@ORDERS
def test_a_stored_entry_keeps_two_disagreeing_old_spellings_as_a_note(
    row: SpellingRow, keys: tuple
) -> None:
    notes: List[str] = []

    entry = ResizedEntry.model_validate(
        _written(keys, {"old_size": 3, "older_size": 4}),
        context={TOLERATE_STORED_CONFIG: notes},
    )

    assert notes == [disagreement_note(row, "older_size")]
    # Kept as written, and never applied: the second spelling is left an extra.
    assert entry.size == 3
    assert entry.model_extra == {"older_size": 4}


@ORDERS
def test_a_stored_entry_drops_the_second_of_two_equal_old_spellings(
    row: SpellingRow, keys: tuple
) -> None:
    notes: List[str] = []

    entry = ResizedEntry.model_validate(
        _written(keys, {"old_size": 3, "older_size": 3}),
        context={TOLERATE_STORED_CONFIG: notes},
    )

    assert notes == []
    assert entry.size == 3
    assert entry.model_extra == {}


def test_the_loader_refuses_the_document_in_the_words_the_model_does(
    row: SpellingRow,
) -> None:
    document = {"old_size": 3, "older_size": 4}

    with pytest.raises(spellings.SpellingRefused) as folded:
        spellings.fold_spellings(document, "cfg.yaml", model=ResizedEntry)
    with pytest.raises(ValidationError) as built:
        ResizedEntry.model_validate(document)

    assert folded.value.detail == disagreement_message(row, "older_size")
    assert folded.value.detail in str(built.value)


def test_the_loader_reads_two_equal_old_spellings_as_the_model_does(
    row: SpellingRow,
) -> None:
    document = {"old_size": 3, "older_size": 3}

    folded = spellings.fold_spellings(document, "cfg.yaml", model=ResizedEntry)

    assert folded.document == {"size": 3}
    assert ResizedEntry.model_validate(document).model_dump() == {"size": 3}


def test_the_canonical_spelling_beside_two_old_ones_is_compared_with_each(
    row: SpellingRow,
) -> None:
    """The control: with the canonical spelling written, each old one is
    compared with it, as it was."""
    equal = ResizedEntry.model_validate({"size": 3, "old_size": 3, "older_size": 3})
    assert equal.size == 3
    assert equal.model_extra == {}

    with pytest.raises(ValidationError) as refused:
        ResizedEntry.model_validate({"size": 3, "old_size": 3, "older_size": 4})
    assert disagreement_message(row, "older_size") in str(refused.value)
