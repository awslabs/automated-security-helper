# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the restrict-only check of a delivered ``sandbox`` section refuses.

* ``network_scanners: null`` gives each scanner the network its own declaration
  asks for, which is more than a server list that names some scanners. It is
  refused beside a delivered list that names a scanner the server's does not.
* The reason for a replaced sandbox mode is returned to the client, so it does
  not quote a mode the trusted config read from the environment.
* With ``network_scanners`` unset, a scanner's declared need decides whether a
  delivered list may name it. When two classes declare one scanner name, the
  answer does not depend on the order they are found in.
* Every reason is returned to the client, so it names each refused entry of
  ``network_scanners``, ``extra_read_paths``, ``read_path_scanners``,
  ``env_scanners`` and ``ash_plugin_modules`` by its place in the list alone
  (``entry number 2``) and never by its text, whatever the text is: an entry
  that has the shape of a variable name is not returned either. A
  ``sandbox.environment`` entry is named by the variable name it starts with, or
  by its place when it starts with none.
* A client's patched copy of the operator's profile holds a value the profile
  read from the environment as the reference text, and the load fills the
  operator's value in. Each ``extra_read_paths`` entry of the copy is judged by
  its text against the trusted list, wherever it sits in the copy, so a value
  the load changed after reading it is refused (a relative path is taken from
  the profile's directory, so the trusted config holds the anchored path and the
  copy holds the value as the environment gave it). The reason names each
  refused entry by its place, so it does not return the operator's value, even
  one that is also a bare name.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import List, Tuple

import pytest

from automated_security_helper.base import scanner_plugin
from automated_security_helper.config import client_config_policy as ccp
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.operator_paths import not_delivered_by_a_client
from automated_security_helper.config.resolve_config import load_config_file_for_run
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

pytestmark = pytest.mark.unit


def _refusals(document: dict, rules: ccp.ClientConfigRules, tmp_path: Path) -> list:
    found = ccp.client_file_denials(
        {tmp_path / "delivered.yaml": document},
        rules,
        scanned_root=tmp_path,
        all_delivered=True,
    )
    return [(denial.key, denial.reason) for _, denials in found for denial in denials]


def test_a_null_network_scanners_widens_a_list_the_server_set(tmp_path: Path) -> None:
    base = AshConfig.model_validate(
        {"sandbox": {"mode": "auto", "network_scanners": ["bandit"]}}
    )

    refusals = _refusals(
        {"sandbox": {"network_scanners": None}}, ccp.rules_from(base), tmp_path
    )

    assert [key for key, _ in refusals] == ["sandbox.network_scanners"], refusals


def test_control_a_null_network_scanners_matches_a_server_that_set_none(
    tmp_path: Path,
) -> None:
    rules = ccp.rules_from(AshConfig())
    assert rules.base.sandbox.network_scanners is None

    assert _refusals({"sandbox": {"network_scanners": None}}, rules, tmp_path) == []


def test_control_a_section_without_network_scanners_is_not_a_null(
    tmp_path: Path,
) -> None:
    base = AshConfig.model_validate(
        {"sandbox": {"mode": "auto", "network_scanners": ["bandit"]}}
    )
    rules = ccp.rules_from(base)

    assert _refusals({"sandbox": {"extra_read_paths": []}}, rules, tmp_path) == []


def _mode_refusal(base: AshConfig, tmp_path: Path) -> str:
    [(key, reason)] = _refusals(
        {"sandbox": {"mode": "off"}}, ccp.rules_from(base), tmp_path
    )
    assert key == "sandbox.mode"
    return reason


def test_the_mode_reason_does_not_quote_a_mode_read_from_the_environment(
    tmp_path: Path,
) -> None:
    base = AshConfig.model_validate({"sandbox": {"mode": "bwrap"}})
    base._environment_values = ["bwrap"]

    reason = _mode_refusal(base, tmp_path)

    assert reason.startswith("replaces the server's sandbox mode"), reason
    assert "bwrap" not in reason, reason


def test_control_the_mode_reason_names_a_mode_that_was_not_read_from_it(
    tmp_path: Path,
) -> None:
    base = AshConfig.model_validate({"sandbox": {"mode": "bwrap"}})

    assert "'bwrap'" in _mode_refusal(base, tmp_path)


def _twin_scanner(network: bool) -> type:
    """A scanner class that declares the name ``zz-twin-scanner`` and a need."""
    config_class = type(
        "TwinConfig",
        (),
        {"model_fields": {"name": SimpleNamespace(default="zz-twin-scanner")}},
    )
    return type(
        "TwinScanner",
        (),
        {
            "model_fields": {"config": SimpleNamespace(annotation=config_class)},
            "sandbox_requirements": SandboxRequirements(network=network),
        },
    )


def _found_in_this_order(monkeypatch, classes: List[type]) -> None:
    """Make ``classes`` the scanner classes the check walks, in this order."""
    stand_in = SimpleNamespace(__subclasses__=lambda: list(classes))
    monkeypatch.setattr(scanner_plugin, "ScannerPluginBase", stand_in)


@pytest.mark.parametrize(
    "needs,gets_a_network",
    [
        ([False, True], False),
        ([True, False], False),
        ([True], True),
        ([False], False),
        ([], False),
    ],
    ids=[
        "no-network-found-first",
        "network-found-first",
        "one-class-with-a-network",
        "one-class-without",
        "no-class",
    ],
)
def test_two_classes_with_one_scanner_name_give_one_answer(
    monkeypatch, needs: List[bool], gets_a_network: bool
) -> None:
    _found_in_this_order(monkeypatch, [_twin_scanner(need) for need in needs])
    server = SimpleNamespace(network_scanners=None)

    assert ccp._scanner_gets_network("zz-twin-scanner", server) is gets_a_network


# ---------------------------------------------------------------------------
# What a reason names
# ---------------------------------------------------------------------------

#: A value the server's config read from the environment, which a client can
#: write as an entry of any list a reason names.
_ENVIRONMENT_VALUE = "ash-canary-w4k7-widen"

#: Two entries a client can write into those lists: one that starts with a
#: variable name and one that starts with none. Each holds a marker after its
#: name, which no reason may return, and a reason names neither entry by its text.
_NAMED_ENTRY = "ASH_WIDEN_NAME=marker-widen-value-one"
_UNNAMED_ENTRY = "marker-widen-not-a-name=marker-widen-value-two"

#: The lists whose refused entries a reason names: the denial each draws, and what
#: the reason says before the entries.
_LISTS = [
    pytest.param(
        "sandbox.network_scanners",
        "gives a network to ",
        id="network_scanners",
    ),
    pytest.param(
        "sandbox.extra_read_paths",
        "lets scanners read ",
        id="extra_read_paths",
    ),
    pytest.param(
        "sandbox.read_path_scanners",
        "lets ",
        id="read_path_scanners",
    ),
    pytest.param(
        "sandbox.env_scanners",
        "passes ",
        id="env_scanners",
    ),
    pytest.param(
        "ash_plugin_modules",
        "adds ",
        id="ash_plugin_modules",
    ),
]


def _listing(key: str, entries: list) -> dict:
    """A delivered file whose list ``key`` (the key of the denial it draws) holds
    ``entries``."""
    section, _, field = key.rpartition(".")
    return {section: {field: entries}} if section else {field: entries}


def _server_that_read(value: str) -> ccp.ClientConfigRules:
    """Rules whose trusted config read ``value`` from the environment and gives
    ``bandit`` a network."""
    base = AshConfig.model_validate(
        {"sandbox": {"mode": "auto", "network_scanners": ["bandit"]}}
    )
    base._environment_values = [value]
    return ccp.rules_from(base)


@pytest.mark.parametrize(("key", "opening"), _LISTS)
def test_a_reason_names_each_refused_entry_by_its_label(
    key: str, opening: str, tmp_path: Path
) -> None:
    """The reason goes back to the client, so it names an entry by its place in the
    list, whether or not the entry starts with a variable name, and never by its
    text, which can hold a value."""
    refusals = _refusals(
        _listing(key, [_NAMED_ENTRY, _UNNAMED_ENTRY]),
        _server_that_read("an-unrelated-value-q3zz"),
        tmp_path,
    )

    assert [refused for refused, _ in refusals] == [key], refusals
    reason = refusals[0][1]
    assert reason.startswith(opening), reason
    assert "entry number 1" in reason, reason
    assert "entry number 2" in reason, reason
    assert "ASH_WIDEN_NAME" not in reason, reason
    assert "marker-widen" not in reason, reason


@pytest.mark.parametrize(("key", "opening"), _LISTS)
def test_a_reason_does_not_return_an_entry_that_is_a_value_read_from_the_environment(
    key: str, opening: str, tmp_path: Path
) -> None:
    """The reason goes back to the client, as the one for the mode does. An entry
    that equals a value the server's config read is named by its label like any
    other, so the value is not returned."""
    refusals = _refusals(
        _listing(key, [_ENVIRONMENT_VALUE]),
        _server_that_read(_ENVIRONMENT_VALUE),
        tmp_path,
    )

    assert [refused for refused, _ in refusals] == [key], refusals
    reason = refusals[0][1]
    assert reason.startswith(opening), reason
    assert _ENVIRONMENT_VALUE not in reason, reason


# ---------------------------------------------------------------------------
# A client's patched copy of an operator's profile
# ---------------------------------------------------------------------------

#: The variable an operator's profile reads a read grant from, the reference the
#: profile writes for it, and a relative value for it, which the load takes from
#: the profile's directory.
_GRANT_VARIABLE = "ASH_WIDEN_GRANT"
_GRANT_REFERENCE = "${ASH_WIDEN_GRANT}"
_RELATIVE_GRANT = "ash-canary-w4k7-grants/dir"
#: An entry a client adds to the list beside the operator's.
_ADDED_ENTRY = "/srv/client-added-q7x9/data"
#: A relative value for the same variable that is also a bare name: it has the
#: shape of a variable name, which a label used to show as the entry's own text.
_BARE_NAME_GRANT = "grantsq7w4"


def _the_operators_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> Tuple[AshConfig, str]:
    """The trusted config of a profile whose one read grant is ``_GRANT_REFERENCE``,
    read as ``value``, and the entry that config holds for it.

    The profile is read as the MCP server reads a registered profile: it sits
    outside the workspace root, so it is the operator's and its relative paths are
    taken from its directory. A relative ``value`` is held as that anchored path.
    The config recorded the reference it read, which the check of a patched copy
    fills the copy's reference from.
    """
    monkeypatch.setenv(_GRANT_VARIABLE, value)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "ash-mcp"))
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    profile = tmp_path / "operator" / "profile.yaml"
    profile.parent.mkdir()
    profile.write_text(
        "sandbox:\n  extra_read_paths:\n    - " + _GRANT_REFERENCE + "\n",
        encoding="utf-8",
    )
    _, config = load_config_file_for_run(
        profile, anchor_relative_paths=not_delivered_by_a_client
    )
    held = (
        value if Path(value).is_absolute() else str((profile.parent / value).resolve())
    )
    assert config.sandbox.extra_read_paths == [held], "the control: the load's entry"
    assert len(config._environment_references) == 1, (
        "the control: it read the reference"
    )
    return config, held


def _the_copy_path(tmp_path: Path) -> Path:
    """Where the server writes a session's copy of a profile a client patched:
    ``client-config/ash.yaml`` in the session's directory below the workspace root."""
    return tmp_path / "ash-mcp" / "session-a" / "client-config" / "ash.yaml"


def _denials_for_the_copy(
    base: AshConfig, tmp_path: Path, entries: List[str]
) -> List[Tuple[Path, list]]:
    """What ``client_file_denials`` finds in a copy of the profile whose read grants
    are ``entries``, read as the check made before a scan reads it: the copy holds
    the references as text, and the check fills them from ``base``."""
    return ccp.client_file_denials(
        {_the_copy_path(tmp_path): {"sandbox": {"extra_read_paths": entries}}},
        ccp.rules_from(base),
        scanned_root=tmp_path,
        all_delivered=True,
    )


def test_a_relative_grant_in_a_patched_copy_is_judged_by_its_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The trusted config holds the grant taken from the profile's directory. The
    copy holds the reference where the profile read it, and the fill puts the
    value as the environment gave it, which is not that entry as a string. The
    entry is judged by its text like any other, so the copy is refused, and the
    reason names the entry by its label, not by the value."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _RELATIVE_GRANT)

    found = _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE])

    assert [denial.key for _, denials in found for denial in denials] == [
        "sandbox.extra_read_paths"
    ], found
    [(refused, denials)] = found
    reason = denials[0].reason
    assert "entry number 1" in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _RELATIVE_GRANT not in message, message


def test_a_bare_name_grant_in_a_patched_copy_is_not_returned_by_the_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator's profile reads a read grant from a variable whose value is a
    relative path that is also a bare name. The copy holds the reference, the check
    fills the value in as the environment gave it, and the entry it judges is that
    name, which is not the anchored path the trusted config holds, so the copy is
    refused. The reason names the entry by its place, like any other entry, and does
    not return the value, though the value is also a valid variable name."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _BARE_NAME_GRANT)

    found = _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE])

    [(refused, denials)] = found
    assert [denial.key for denial in denials] == ["sandbox.extra_read_paths"], found
    reason = denials[0].reason
    assert _BARE_NAME_GRANT not in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _BARE_NAME_GRANT not in message, message


def test_control_the_operators_own_absolute_grant_is_not_a_widening_in_a_patched_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An absolute value is not changed by the load, so the filled entry equals the
    trusted one."""
    base, _ = _the_operators_grant(
        tmp_path, monkeypatch, str(tmp_path / "operator-grants")
    )

    assert _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE]) == []


def test_a_refusal_beside_the_operators_relative_grant_does_not_return_its_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client adds an entry beside the operator's relative grant. Both are
    judged by their text and the refusal names each by its label, so neither its
    reason nor the message the client gets holds the entry the client added or the
    value the operator's profile read from the environment."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _RELATIVE_GRANT)

    found = _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE, _ADDED_ENTRY])

    [(refused, denials)] = found
    assert [denial.key for denial in denials] == ["sandbox.extra_read_paths"], found
    reason = denials[0].reason
    assert "entry number 1, entry number 2" in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _ADDED_ENTRY not in message, message
    assert _RELATIVE_GRANT not in message, message


def test_control_a_refusal_beside_the_operators_own_absolute_grant_names_the_added_entry_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    value = str(tmp_path / "operator-grants")
    base, _ = _the_operators_grant(tmp_path, monkeypatch, value)

    found = _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE, _ADDED_ENTRY])

    [(refused, denials)] = found
    assert [denial.key for denial in denials] == ["sandbox.extra_read_paths"], found
    reason = denials[0].reason
    assert "lets scanners read entry number 2, which" in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _ADDED_ENTRY not in message, message
    assert value not in message, message


def test_control_the_grant_written_out_where_the_profile_read_it_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A copy that writes the value itself holds no reference of the operator's at
    that place, so the fill reads nothing, the entry is not the trusted one and it
    is refused. The absence of a refusal never tells a client that its guess was
    right."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _RELATIVE_GRANT)

    found = _denials_for_the_copy(base, tmp_path, [_RELATIVE_GRANT])

    assert [denial.key for _, denials in found for denial in denials] == [
        "sandbox.extra_read_paths"
    ], found


def test_an_entry_ahead_of_the_operators_own_grant_is_judged_by_its_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An entry a client puts ahead of the operator's moves the operator's reference
    to another place than the one the profile read it at. Both entries are judged
    by their text there, as at any place: the refusal names both by their labels,
    and returns neither the client's entry nor the operator's value."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _RELATIVE_GRANT)

    found = _denials_for_the_copy(base, tmp_path, [_ADDED_ENTRY, _GRANT_REFERENCE])

    [(refused, denials)] = found
    assert [denial.key for denial in denials] == ["sandbox.extra_read_paths"], found
    reason = denials[0].reason
    assert "entry number 1, entry number 2" in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _ADDED_ENTRY not in message, message
    assert _RELATIVE_GRANT not in message, message


def test_the_entries_a_documents_patch_ops_put_in_a_list_are_judged_by_their_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check reads a document with its own ``patch`` ops applied, and an op can
    put an entry where the operator's own reference was. Each entry of the patched
    document is judged by its text: the refusal names each entry by its label, and
    returns neither the entry the ops put there nor the operator's value."""
    base, _ = _the_operators_grant(tmp_path, monkeypatch, _RELATIVE_GRANT)
    patched = {"sandbox": {"extra_read_paths": [_ADDED_ENTRY, _RELATIVE_GRANT]}}
    monkeypatch.setattr(ccp, "_with_own_patch", lambda _document, _base: patched)

    found = _denials_for_the_copy(base, tmp_path, [_GRANT_REFERENCE])

    [(refused, denials)] = found
    assert [denial.key for denial in denials] == ["sandbox.extra_read_paths"], found
    reason = denials[0].reason
    assert "entry number 1, entry number 2" in reason, reason
    message = ccp.denied_fields_message(refused, denials)
    assert _ADDED_ENTRY not in message, message
    assert _RELATIVE_GRANT not in message, message


def test_control_a_real_absolute_widening_is_refused_by_label_beside_a_trusted_entry(
    tmp_path: Path,
) -> None:
    trusted = "/srv/operator-grants/ca"
    rules = ccp.rules_from(
        AshConfig.model_validate({"sandbox": {"extra_read_paths": [trusted]}})
    )

    refusals = _refusals(
        {"sandbox": {"extra_read_paths": [trusted, _ADDED_ENTRY]}}, rules, tmp_path
    )

    assert [key for key, _ in refusals] == ["sandbox.extra_read_paths"], refusals
    reason = refusals[0][1]
    assert "lets scanners read entry number 2, which" in reason, reason
    assert _ADDED_ENTRY not in reason, reason
    assert trusted not in reason, reason
