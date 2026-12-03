# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The results field for unmatched scanner names names the flags that fill it.

``metadata.requested_scanners_not_run`` holds the names a scan was asked for that
matched no registered scanner. ``--only-scanners`` fills it, and so does
``--add-scanners``: the scan phase records the names of the folded selection, so a
shard run with ``--add-scanners detect-secrets,nosuchA`` records ``nosuchA``. The
deprecated ``--scanners`` and ``ASH_SCANNERS`` fill it the same way. The field's
description, in the model and in the committed schema generated from it, named only
the deprecated pair and called the merge command ``ash merge``, its retired spelling.
The output files page's entry for the field named only the deprecated pair.

Each of the three is read for the four spellings, and for the merge command's
spelling. The deprecated pair is the control, named before and after, and so is the
page's ``ash results merge``.
"""

import json
import re
from pathlib import Path
from typing import Callable, Dict

import pytest

import automated_security_helper
from automated_security_helper.models.asharp_model import ReportMetadata

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
FIELD = "requested_scanners_not_run"

#: Every spelling whose names the field records: the two options a scan is given
#: today, then the deprecated option and the variable click reads as that option.
RECORDING_SPELLINGS = (
    "--only-scanners",
    "--add-scanners",
    "--scanners",
    "ASH_SCANNERS",
)


def _model_description() -> str:
    return ReportMetadata.model_fields[FIELD].description or ""


def _schema_description() -> str:
    """Read from the package the code is imported from, as the schema tests read it."""
    schema_file = Path(automated_security_helper.__file__).parent.joinpath(
        "schemas", "AshAggregatedResults.json"
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    return schema["$defs"]["ReportMetadata"]["properties"][FIELD]["description"]


def _entry_in(text: str) -> str:
    """The parenthesis on the field in ``text``, through the ``)`` that matches its
    ``(``. A nested parenthesis is counted, so the entry does not end at the first
    ``)``. ``text`` has every run of whitespace as one space. A parenthesis that
    never closes raises ``ValueError``."""
    start = text.index(f"`{FIELD}` (")
    depth = 0
    for position, character in enumerate(text[start:], start=start):
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return text[start : position + 1]
    raise ValueError(f"the parenthesis after `{FIELD}` never closes")


def _page_entry() -> str:
    """output-files.md's parenthesis on the field, every run of whitespace one space."""
    page = REPO_ROOT / "docs" / "content" / "reference" / "output-files.md"
    text = " ".join(page.read_text(encoding="utf-8").split())
    return _entry_in(text)


SOURCES: Dict[str, Callable[[], str]] = {
    "model-description": _model_description,
    "committed-schema": _schema_description,
    "output-files-page": _page_entry,
}


def _names(spelling: str, text: str) -> bool:
    """Whether ``text`` names ``spelling`` as a whole word: ``--scanners`` is not
    named by ``--only-scanners``, nor ``ASH_SCANNERS`` by a longer variable."""
    return re.search(rf"(?<![\w-]){re.escape(spelling)}(?![\w-])", text) is not None


@pytest.mark.parametrize("source", sorted(SOURCES))
@pytest.mark.parametrize(
    "spelling", RECORDING_SPELLINGS, ids=lambda spelling: spelling.lstrip("-")
)
def test_the_field_names_every_spelling_whose_names_it_records(spelling, source):
    text = SOURCES[source]()

    assert _names(spelling, text), text


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_the_field_names_the_merge_command_by_its_spelling(source):
    """``ash results merge`` unites the shards' names; ``ash merge`` is retired."""
    text = SOURCES[source]()

    assert "`ash results merge`" in text, text
    assert re.search(r"(?<![\w-])ash merge(?![\w-])", text) is None, text


def test_the_committed_schema_carries_the_models_description():
    """The schema is written from the model, so a description that differs is a
    schema that was not generated again."""
    assert _schema_description() == _model_description()


def test_a_nested_parenthesis_does_not_end_the_page_entry():
    """The entry runs to the ``)`` that matches its own ``(``, so a retired spelling
    after a nested parenthesis is read, and the check for it can find it."""
    entry = (
        f"`{FIELD}` (the names in `--only-scanners` or `--add-scanners`, or in the "
        "deprecated `--scanners` (or `ASH_SCANNERS`), that matched no scanner; "
        "`ash merge` records the names of all the shards)"
    )
    text = f"`expected_scanners`, {entry}, `plugin_load_errors` (plugin groups)"

    found = _entry_in(text)

    assert found == entry, found
    assert "ASH_SCANNERS" in found, found
    assert "ash merge" in found, found
    assert re.search(r"(?<![\w-])ash merge(?![\w-])", found) is not None, found


def test_a_page_entry_whose_parenthesis_never_closes_is_refused():
    """A nested pair that closes is not the entry's own ``)``: an entry left open is
    refused, not cut at the inner pair."""
    text = f"`{FIELD}` (the names in `--only-scanners` (or `ASH_SCANNERS`), or `null`"

    with pytest.raises(ValueError, match=f"`{FIELD}` never closes"):
        _entry_in(text)
