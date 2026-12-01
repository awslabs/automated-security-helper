# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A list a reference was read for is followed by its shape, never by its value.

``_ReferencesThroughPatch`` follows a list a field made of one reference's text
(``output_formats: ${VAR}``) by the place the dump holds it at: an op that writes
the list drops the rewrite, so the list is the client's text from then on. Which
places count as such a list was judged by the base's own list, by whether it
started with the names the variable's text splits into
(``ash_config.list_made_of``). A base reads the field from a variable and a later
file writes the list itself: the configuration keeps the base's reference among
its reads (it still masks the variable's value), its list is the later file's, and
that test failed for it. A client's op that wrote the list then left the reference
standing, and a writer that reads such a reference by the list's value wrote the
reference where the client's list was the variable's names and the client's own
list for any other. The copy told a right guess from a wrong one.

An op at one of the list's entries is the same case a step down. The strict tracker
refuses it where it holds the list as the reference's value. The lenient one, which
also holds the reference of a list a later file wrote, refused nothing and kept the
reference after it, so a client who wrote the list entry by entry got the same copy
as one who replaced it.

The copy of a profile a client patched does not read that reference today: its
writer leaves out a reference a later file wrote over (``written_over``). That is
one guard, and the tracker's own drop is another, and each holds alone.

The tracker cells read both trackers with a list the variable's text did and did
not make. The patch cells read the copy a client's patch writes, over a profile
whose base reads ``output_formats`` and whose later file writes it: once as the
load leaves it (``as-loaded``), and once with the base's reference read as one
nothing wrote over (``read-as-live``), where only the tracker's drop stands
between the client's list and the reference.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.config_validator import EnvironmentRewrite
from automated_security_helper.config.runtime_patch import (
    LIST_READ_FROM_THE_ENVIRONMENT_REFUSAL,
    RuntimePatchDeniedError,
    _ReferencesThroughPatch,
    apply_runtime_patch,
)

pytestmark = pytest.mark.unit

VARIABLE = "${ASH_PROBE_FMT}"


def _rewrite() -> EnvironmentRewrite:
    """The rewrite of ``output_formats: ${ASH_PROBE_FMT}`` where the variable
    holds ``html,csv``."""
    return EnvironmentRewrite(
        kind="value",
        path=("output_formats",),
        resolved="html,csv",
        written=VARIABLE,
        environment_part="html,csv",
        reference=VARIABLE,
    )


def _tracker(held: List[str], strict: bool) -> _ReferencesThroughPatch:
    return _ReferencesThroughPatch(
        AshConfig(), {"output_formats": list(held)}, items=[_rewrite()], strict=strict
    )


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "lenient"])
@pytest.mark.parametrize(
    "held",
    [
        pytest.param(["html", "csv"], id="the-variables-names"),
        pytest.param(["html", "csv", "sarif"], id="the-names-and-a-later-entry"),
        pytest.param(["sarif"], id="the-list-a-later-file-wrote"),
        pytest.param(["csv", "html"], id="the-names-in-another-order"),
        pytest.param([], id="no-entries"),
    ],
)
@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["html", "csv"], id="right-guess"),
        pytest.param(["sarif", "csv"], id="wrong-guess"),
    ],
)
def test_a_replace_of_the_list_drops_its_rewrite_whatever_the_list_held(
    held: List[str], names: List[str], strict: bool
) -> None:
    """The place holds a list, so the rewrite follows it: the client's list
    replaces it, for the names the variable gave and for others alike, and the
    rewrite goes with the list it was read for."""
    tracker = _tracker(held, strict)
    op = {"op": "replace", "path": "/output_formats", "value": names}

    tracker.refuse_a_write_over(op)
    tracker.follow(op, {"output_formats": list(held)})

    assert tracker.rewrites == []


@pytest.mark.parametrize("held", [["html", "csv"], ["sarif"]], ids=["names", "other"])
def test_an_op_beside_the_list_leaves_its_rewrite(held: List[str]) -> None:
    """The control: an op that writes another setting is not at or above the
    list, so the rewrite stays."""
    tracker = _tracker(held, strict=False)
    op = {"op": "replace", "path": "/project_name", "value": "other"}

    tracker.follow(op, {"output_formats": list(held), "project_name": "kept"})

    assert [rewrite.path for rewrite in tracker.rewrites or []] == [("output_formats",)]


#: The ops that write one entry of ``output_formats``, an append and an insert
#: included.
ENTRY_OPS = [
    pytest.param(
        {"op": "replace", "path": "/output_formats/0", "value": "csv"},
        id="replace-an-entry",
    ),
    pytest.param(
        {"op": "add", "path": "/output_formats/-", "value": "csv"}, id="append"
    ),
    pytest.param(
        {"op": "add", "path": "/output_formats/0", "value": "csv"}, id="insert"
    ),
    pytest.param({"op": "remove", "path": "/output_formats/0"}, id="remove"),
]


@pytest.mark.parametrize("op", ENTRY_OPS)
def test_the_strict_tracker_refuses_an_op_at_an_entry_of_a_list_made_of_the_text(
    op: Dict[str, Any],
) -> None:
    """The control: where the strict tracker holds the list as the reference's
    value, an op at one of its entries is refused, whatever the op writes."""
    tracker = _tracker(["html", "csv"], strict=True)

    with pytest.raises(RuntimePatchDeniedError) as refused:
        tracker.refuse_a_write_over(op)

    assert refused.value.rule == LIST_READ_FROM_THE_ENVIRONMENT_REFUSAL


@pytest.mark.parametrize("op", ENTRY_OPS)
def test_the_lenient_tracker_drops_the_reference_of_a_list_a_later_file_wrote_at_an_entry_op(
    op: Dict[str, Any],
) -> None:
    """The lenient tracker follows the references a configuration keeps for its
    views and its session copies, among them the base's reference for a list a
    later file wrote over it. No rule of the strict tracker names that list, so
    an op at one of its entries passes. The list is the client's text from the
    first entry the client writes, as it is from an op at the list, so the
    reference goes."""
    tracker = _tracker(["sarif"], strict=False)

    tracker.follow(op, {"output_formats": ["sarif"]})

    assert tracker.rewrites == []


#: A base that reads ``output_formats`` from a variable, and a profile that
#: extends it, writes the list itself and lets a client's patch write it.
BASE = "output_formats: ${ASH_PROBE_FMT}\n"
PROFILE = (
    "extends: base.yaml\n"
    "output_formats: [sarif]\n"
    "global_settings:\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /output_formats\n"
    "        - /output_formats/**\n"
    "      denied_paths: []\n"
    "      replace_default_denied_paths: true\n"
)


def _formats(config: AshConfig) -> List[str]:
    """The names ``output_formats`` holds."""
    return [getattr(entry, "value", entry) for entry in config.output_formats]


@pytest.fixture(
    params=[
        pytest.param(False, id="as-loaded"),
        pytest.param(True, id="read-as-live"),
    ]
)
def config(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AshConfig:
    """The profile loaded as a run loads it, with the variable holding names the
    profile's own list does not.

    ``read-as-live`` turns the copy writer's guard off: it reads the base's
    reference as one no later file wrote over, as a consumer that does not check
    the mark would. Then only the follow of the client's ops keeps the reference
    out of the client's copy."""
    from automated_security_helper.config.resolve_config import load_config_file_for_run

    monkeypatch.setenv("ASH_PROBE_FMT", "html,csv")
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    monkeypatch.setenv("ASH_MCP_TRANSPORT", "stdio")
    (tmp_path / "base.yaml").write_text(BASE, encoding="utf-8")
    (tmp_path / ".ash.yaml").write_text(PROFILE, encoding="utf-8")
    _, loaded = load_config_file_for_run(tmp_path / ".ash.yaml")
    assert _formats(loaded) == ["sarif"], "the control: the later file's list"
    kept = [
        reference
        for reference in loaded._environment_references
        if tuple(reference.path) == ("output_formats",)
    ]
    assert kept, "the control: the load kept the base's reference among its reads"
    written_over = all(reference.written_over for reference in kept)
    assert written_over, "the control: the load marked the reference written over"
    if request.param:
        loaded._environment_references = tuple(
            replace(reference, written_over=False)
            for reference in loaded._environment_references
        )
    return loaded


def _session_copy(config: AshConfig, ops: List[Dict[str, Any]]) -> str | None:
    """The text of the client's session copy after ``ops``, or None where the
    patch is refused."""
    from automated_security_helper.config.session_profiles import (
        materialize_session_config,
    )

    try:
        patched = apply_runtime_patch(
            config, ops, allowlist=config.global_settings.mcp.runtime_overrides
        )
    except RuntimePatchDeniedError:
        return None
    written = materialize_session_config("session-fmt", patched, client_patched=True)
    return Path(written).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["html", "csv"], id="the-variables-names"),
        pytest.param(["sarif", "csv"], id="other-names-control"),
    ],
)
def test_a_client_list_over_a_list_a_later_file_wrote_is_written_to_a_session_as_the_client_wrote_it(
    config: AshConfig, names: List[str]
) -> None:
    """The variable holds ``html,csv`` and the profile's own list is ``sarif``. A
    client's patch replaces the whole list. The list is the client's text from
    then on, so the client's copy holds it as the client wrote it and no
    reference, whether it holds the names the variable gave
    (``the-variables-names``) or others (``other-names-control``). Written as the
    reference where the list was the variable's names, the copy told the client
    which list was the right guess; that is what ``read-as-live`` measures."""
    text = _session_copy(
        config, [{"op": "replace", "path": "/output_formats", "value": names}]
    )

    assert text is not None, "the patch was refused"
    # Booleans, so a failure does not print the copy.
    referenced = VARIABLE in text
    assert not referenced, "the client's copy holds the profile's reference"
    held = yaml.safe_load(text)["output_formats"] == names
    assert held, "the client's copy does not hold the list as the client wrote it"


@pytest.mark.parametrize(
    "ops",
    [
        pytest.param(
            [
                {"op": "replace", "path": "/output_formats/0", "value": "html"},
                {"op": "add", "path": "/output_formats/-", "value": "csv"},
            ],
            id="the-variables-names-entry-by-entry",
        ),
        pytest.param(
            [{"op": "replace", "path": "/output_formats/0", "value": "csv"}],
            id="other-names-control",
        ),
    ],
)
def test_a_client_list_written_entry_by_entry_over_a_list_a_later_file_wrote_holds_no_reference(
    config: AshConfig, ops: List[Dict[str, Any]]
) -> None:
    """The ops write the list one entry at a time, so the strict tracker, which
    holds no list there, does not refuse them. The first set of ops leaves the
    names the variable gave. The copy holds no reference for either set, or the
    patch is refused: written as the reference for the first only, the copy told
    the client which entries were the right guess."""
    text = _session_copy(config, ops)

    # A boolean, so a failure does not print the copy.
    referenced = text is not None and VARIABLE in text
    assert not referenced, "the client's copy holds the profile's reference"
