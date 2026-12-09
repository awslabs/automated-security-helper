# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A client's add at a list index inserts, so a followed list moves with its entry.

``_ReferencesThroughPatch`` follows a list a field made of one reference's text
(``output_formats: ${VAR}``) by the place the dump holds it at, and drops the
rewrite when an op writes at or above that place: the list is the client's text
from then on. RFC 6902 reads an ``add`` at a list index as an insert and not as a
write. The entry that stood there moves to the next index with everything after
it, and the list inside it is still in the document. The drop took the insert for
a write over that entry, so the list lost its rewrite one index early. The record
then held the list as its names, a ``test`` op at its new place compared with the
names and told the names the variable gave from other names, and a session copy
wrote the names as text.

No field of the shipped schema holds such a list under a list entry, so the cells
put one in a plugin section's free-form options and give the config the rewrite
its load would record for it. The tracker cells read both trackers (the strict one
refuses ops, the lenient one follows the references a configuration keeps for its
views and its session copies), and the patch cells read what a client is told.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from automated_security_helper.config.ash_config import (
    AshConfig,
    RuntimeOverridesConfig,
)
from automated_security_helper.config.config_validator import EnvironmentRewrite
from automated_security_helper.config.runtime_patch import (
    RuntimePatchDeniedError,
    _ReferencesThroughPatch,
    apply_runtime_patch,
)

pytestmark = pytest.mark.unit

REFERENCE = "${ASH_PROBE_LIST}"
ENTRIES = "/scanners/customx/options/items"
ENTRIES_PATH = ("scanners", "customx", "options", "items")
PROFILE = (
    "scanners:\n"
    "  customx:\n"
    "    enabled: true\n"
    "    options:\n"
    "      items:\n"
    "        - formats: [sarif, html]\n"
    "          kept: y\n"
    "        - kept: z\n"
)
ALLOWLIST = RuntimeOverridesConfig(
    enabled=True, allowed_paths=["/scanners/**"], denied_paths=[]
)


def _rewrite(path: Tuple[Any, ...]) -> EnvironmentRewrite:
    """The rewrite the load records for a list its file wrote as the reference
    ``${ASH_PROBE_LIST}``, which the variable's text made two names of."""
    return EnvironmentRewrite(
        kind="value",
        path=path,
        resolved="sarif,html",
        written=REFERENCE,
        environment_part="sarif,html",
        reference=REFERENCE,
    )


def _document() -> Dict[str, Any]:
    return {"entries": [{"formats": ["sarif", "html"], "kept": "y"}, {"kept": "z"}]}


def _places_after(op: Dict[str, Any], strict: bool) -> List[Tuple[Any, ...]]:
    """The places the tracker follows after ``op``, as a patch runs it: refused
    first where the tracker refuses, then followed."""
    document = _document()
    tracker = _ReferencesThroughPatch(
        AshConfig(),
        document,
        items=[_rewrite(("entries", 0, "formats"))],
        strict=strict,
    )
    tracker.refuse_a_write_over(op)
    tracker.follow(op, document)
    return [rewrite.path for rewrite in tracker.rewrites or []]


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "lenient"])
@pytest.mark.parametrize(
    "op, places",
    [
        pytest.param(
            {"op": "add", "path": "/entries/0", "value": {"kept": "w"}},
            [("entries", 1, "formats")],
            id="insert-at-its-entry",
        ),
        pytest.param(
            {"op": "add", "path": "/entries/1", "value": {"kept": "w"}},
            [("entries", 0, "formats")],
            id="insert-after-its-entry",
        ),
        pytest.param(
            {"op": "add", "path": "/entries/-", "value": {"kept": "w"}},
            [("entries", 0, "formats")],
            id="append",
        ),
        pytest.param(
            {"op": "remove", "path": "/entries/1"},
            [("entries", 0, "formats")],
            id="remove-the-entry-after-it",
        ),
        pytest.param({"op": "remove", "path": "/entries/0"}, [], id="remove-its-entry"),
        pytest.param(
            {"op": "replace", "path": "/entries/0", "value": {"kept": "w"}},
            [],
            id="replace-its-entry",
        ),
        pytest.param(
            {"op": "replace", "path": "/entries", "value": []},
            [],
            id="replace-the-entries",
        ),
        pytest.param(
            {"op": "add", "path": "/entries", "value": []},
            [],
            id="add-over-the-entries",
        ),
    ],
)
def test_a_followed_list_moves_with_its_entry_or_is_dropped_with_it(
    strict: bool, op: Dict[str, Any], places: List[Tuple[Any, ...]]
) -> None:
    """An op that inserts before or after the entry, or appends, leaves the list
    in the document, so the rewrite stays with it, at the next index where the
    insert moved it. An op that removes the entry, or writes it or the entries
    whole, writes the list over, and the rewrite goes."""
    assert _places_after(op, strict) == places


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AshConfig:
    """A profile whose first entry holds the list, with the rewrite its load
    would record for it."""
    from automated_security_helper.config.resolve_config import load_config_file_for_run

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    path = tmp_path / ".ash.yaml"
    path.write_text(PROFILE, encoding="utf-8")
    _, config = load_config_file_for_run(path)
    config._written_references = [_rewrite((*ENTRIES_PATH, 0, "formats"))]
    return config


INSERT = {"op": "add", "path": f"{ENTRIES}/0", "value": {"kept": "w"}}


def _rule(config: AshConfig, ops: List[Dict[str, Any]]) -> Optional[str]:
    try:
        apply_runtime_patch(config, ops, allowlist=ALLOWLIST)
    except RuntimePatchDeniedError as refused:
        return refused.rule
    return None


def test_the_patched_config_keeps_the_rewrite_at_the_entrys_new_index(base) -> None:
    patched = apply_runtime_patch(base, [INSERT], allowlist=ALLOWLIST)

    places = [rewrite.path for rewrite in patched._written_references]
    assert places == [(*ENTRIES_PATH, 1, "formats")]


def test_a_test_op_at_the_moved_list_answers_the_same_for_any_guess(base) -> None:
    """The list is the reference where it stands now, so the right names and
    other names are refused alike."""

    def ops_for(names: List[str]) -> List[Dict[str, Any]]:
        return [
            INSERT,
            {"op": "test", "path": f"{ENTRIES}/1/formats", "value": names},
        ]

    right = _rule(base, ops_for(["sarif", "html"]))
    wrong = _rule(base, ops_for(["sarif", "csv"]))

    # Booleans, so a failure does not print the names.
    refused = right is not None
    same = right == wrong
    assert refused, "the names the variable gave bound the patch"
    assert same, "the refusal tells the names the variable gave from other names"


def test_a_test_op_for_the_reference_at_the_moved_list_binds(base) -> None:
    """The control: the document a test op reads holds the reference where the
    list stands now."""
    ops = [
        INSERT,
        {"op": "test", "path": f"{ENTRIES}/1/formats", "value": [REFERENCE]},
    ]

    assert _rule(base, ops) is None
