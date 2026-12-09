# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""get_config marks a value the load reshapes after it was read from the environment.

get_config's resolved config of an operator's file shows a value read from the
environment as its reference also where the load reshapes the value. A list made
of the variable's text (``output_formats: ${VAR}`` holding ``html,sarif``) shows
the reference once, followed by any entry a later step appended, so the length of
the answer does not tell how many names the variable holds. A relative path the
load anchors at the file's directory and normalizes (``../shared/bandit.yaml``,
``./conf/bandit.yaml``) shows that directory and the reference, never the value.
A relative path that a ``patch`` operation sets or appends, or that the file's own
``patch`` moves, is shown the same way. The cells run both routes to an operator's
file (the call names it, or ``ASH_CONFIG`` does) and keep the controls that must
not change: a list the file wrote as text, a relative path the anchoring keeps
whole, and a text field read from a variable.

A scanner's own config file is the operator's choice, so the config of a file in a
checkout takes the operator's value there when ASH_CONFIG names the operator's
file. The answer shows the operator's reference at that place too, with the
operator's directory, whether or not the checkout's own value equals the
operator's. Those cells run the checkout the server searches and a file named in
another checkout.

``tool_version`` is the operator's choice the same way, for every scanner and
converter section, so the config of a file in a checkout takes the operator's
value there too, and the answer shows the operator's reference at that place, in a
built-in scanner's section, in a plugin's and in a converter's, whether the
checkout wrote nothing there, the operator's own value or another.

A base that an ``extends`` entry read from the environment chose is in a directory
that holds what the variable gave. A relative path the load takes from that
directory is shown as ``<value>`` and then the path: the reference where the base
read it from a variable, and the text the base wrote where it wrote the path
itself, in the settings or in a ``patch`` operation, and in a list the root's own
``patch`` moves, whether the base read the entry from a variable or wrote it. A
base the file's own text names keeps its directory in the answer, and a later
document's value over the base's path is shown as it was written.

A field whose own validation respells what it reads holds a text that is neither
the variable's nor holds it: a reporter's ``output_format`` lowercases it, and a
``tool_version`` takes the option's default for a text that is no specifier set.
The answer shows the reference there as well, whatever spelling the variable
holds. A ``tool_version`` the field would give back in another spelling of a
specifier set is refused at the field by name instead: the load's reference guard
reads the field's own validation and refuses such a text, so no answer holds that
spelling.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from automated_security_helper.cli.mcp_tools import mcp_get_config
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit


def _named_operator_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> Dict[str, Any]:
    """get_config of ``operator/ash.yaml``, which holds *body*, in no git checkout
    and in a directory ASH_MCP_ALLOWED_CONFIG_ROOTS names, named from a directory
    elsewhere."""
    named = tmp_path / "operator" / "ash.yaml"
    named.parent.mkdir(parents=True, exist_ok=True)
    named.write_text(body, encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", str(tmp_path))
    return mcp_get_config(config_path=str(named))


def _ash_config_operator_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> Dict[str, Any]:
    """get_config with no file named: ASH_CONFIG names ``operator/ash.yaml``, which
    holds *body*, in no git checkout, and the process sits in a checkout of its own."""
    named = tmp_path / "operator" / "ash.yaml"
    named.parent.mkdir(parents=True, exist_ok=True)
    named.write_text(body, encoding="utf-8")
    checkout = tmp_path / "checkout"
    mark_git_checkout(checkout)
    monkeypatch.setenv("ASH_CONFIG", str(named))
    monkeypatch.chdir(checkout)
    return mcp_get_config(search_dir=str(checkout))


_ROUTES = pytest.mark.parametrize(
    "answer",
    [
        pytest.param(_named_operator_file, id="named-operator-file"),
        pytest.param(_ash_config_operator_file, id="ash-config-operator-file"),
    ],
)

_RELATIVE_PATHS = pytest.mark.parametrize(
    "held, canary",
    [
        pytest.param("../shared-6d0a/x-6d0a.yaml", "shared-6d0a", id="parent-dir"),
        pytest.param("./conf-8e2b/x.yaml", "conf-8e2b", id="dot-dir"),
        pytest.param("conf-1f4c/x.yaml", "conf-1f4c", id="kept-whole"),
    ],
)


def _searched_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operators_body: str,
    own_body: str,
) -> Dict[str, Any]:
    """get_config of the checkout the server searches: ``checkout/.ash.yaml`` holds
    *own_body* and the process sits in the checkout, while ASH_CONFIG names
    ``operator/ash.yaml``, which holds *operators_body*, in no checkout. The
    checkout's file is confined to the operator's for a scanner's config file."""
    operators_file = tmp_path / "operator" / "ash.yaml"
    operators_file.parent.mkdir(parents=True)
    operators_file.write_text(operators_body, encoding="utf-8")
    checkout = tmp_path / "checkout"
    mark_git_checkout(checkout)
    (checkout / ".ash.yaml").write_text(own_body, encoding="utf-8")
    monkeypatch.setenv("ASH_CONFIG", str(operators_file))
    monkeypatch.chdir(checkout)
    return mcp_get_config(search_dir=str(checkout))


def _another_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operators_body: str,
    own_body: str,
) -> Dict[str, Any]:
    """get_config of ``checkout/.ash.yaml``, which holds *own_body*, named from a
    working directory elsewhere, while ASH_CONFIG names ``operator/ash.yaml``,
    which holds *operators_body*, in a plain directory outside every checkout."""
    operators_file = tmp_path / "operator" / "ash.yaml"
    operators_file.parent.mkdir(parents=True)
    operators_file.write_text(operators_body, encoding="utf-8")
    checkout = tmp_path / "checkout"
    mark_git_checkout(checkout)
    named = checkout / ".ash.yaml"
    named.write_text(own_body, encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv("ASH_CONFIG", str(operators_file))
    monkeypatch.setenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", str(tmp_path))
    return mcp_get_config(config_path=str(named))


_CONFINED_ROUTES = pytest.mark.parametrize(
    "confined",
    [
        pytest.param(_searched_checkout, id="searched-checkout"),
        pytest.param(_another_checkout, id="another-checkout"),
    ],
)

_OPERATOR_READS_CONFIG_FILE = (
    "scanners:\n  bandit:\n    options:\n      config_file: ${ASH_TEST_BANDIT_CFG}\n"
)

#: A checkout's file that writes bandit's ``config_file`` itself, as a JSON string.
_CHECKOUT_WRITES_CONFIG_FILE = (
    "scanners:\n  bandit:\n    options:\n      config_file: {}\n"
)


@_ROUTES
def test_a_list_the_load_makes_of_a_variables_text_shows_the_reference_once(
    tmp_path, monkeypatch, answer
):
    """The field's validator splits ``html,sarif`` into two names after the
    reference is recorded at the list's own place, so the answer shows the
    reference once and no name. No later step appends an entry here; one would
    follow the reference."""
    monkeypatch.setenv("ASH_TEST_FMT", "html,sarif")

    result = answer(tmp_path, monkeypatch, "output_formats: ${ASH_TEST_FMT}\n")

    assert result["output_formats"] == ["<from ${ASH_TEST_FMT}>"], result


@_ROUTES
@pytest.mark.parametrize(
    "text",
    [
        pytest.param("html", id="one-name"),
        pytest.param("html,sarif,csv", id="three-names"),
    ],
)
def test_a_list_the_load_makes_of_a_variables_text_has_one_answer_whatever_its_length(
    tmp_path, monkeypatch, answer, text
):
    """How many names the variable holds is the operator's, and an answer whose
    length followed it would tell a client that number: one reference for ``html``
    and three for ``html,sarif,csv`` would tell the two apart. The answer is the
    same one reference for a text of one name and for one of three, as it is for
    the two of ``html,sarif`` (the cell above)."""
    monkeypatch.setenv("ASH_TEST_FMT", text)

    result = answer(tmp_path, monkeypatch, "output_formats: ${ASH_TEST_FMT}\n")

    assert result["output_formats"] == ["<from ${ASH_TEST_FMT}>"], result


@_ROUTES
def test_a_list_the_file_wrote_is_shown_as_its_names(tmp_path, monkeypatch, answer):
    """The control: the same text written in the file itself reads from no
    variable, so the entries stay the names the field splits it into."""
    result = answer(tmp_path, monkeypatch, "output_formats: html,sarif\n")

    assert result["output_formats"] == ["html", "sarif"], result


@_ROUTES
@pytest.mark.parametrize(
    "held, canary",
    [
        pytest.param("../shared-7f3a/bandit-7f3a.yaml", "shared-7f3a", id="parent-dir"),
        pytest.param("./conf-5b9c/bandit.yaml", "conf-5b9c", id="dot-dir"),
        pytest.param("conf-9d2e/bandit.yaml", "conf-9d2e", id="kept-whole"),
    ],
)
def test_a_relative_path_from_a_variable_shows_the_directory_and_the_reference(
    tmp_path, monkeypatch, answer, held, canary
):
    """The anchoring takes a relative path from the file's directory and folds a
    ``..`` or a ``./`` out of it (``parent-dir``, ``dot-dir``) or keeps it whole
    (``kept-whole``); either way the answer shows that directory and the
    reference, and none of the text the variable held."""
    monkeypatch.setenv("ASH_TEST_BANDIT_CFG", held)
    body = "scanners:\n  bandit:\n    options:\n      config_file: ${ASH_TEST_BANDIT_CFG}\n"

    result = answer(tmp_path, monkeypatch, body)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    expected = (
        os.path.join(os.path.realpath(tmp_path / "operator"), "")
        + "<from ${ASH_TEST_BANDIT_CFG}>"
    )
    assert shown == expected, shown
    assert canary not in json.dumps(result, default=str)


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_a_patch_operation_sets_shows_the_directory_and_the_reference(
    tmp_path, monkeypatch, answer, held, canary
):
    """A ``patch`` operation's value is anchored at the file's directory like any
    other relative path, and its reference follows it to the place the operation
    sets; the answer shows that directory and the reference, and none of the text
    the variable held."""
    monkeypatch.setenv("ASH_TEST_PATCH_CFG", held)
    body = (
        "scanners:\n"
        "  bandit:\n"
        "    options: {}\n"
        "patch:\n"
        "  - op: add\n"
        "    path: /scanners/bandit/options/config_file\n"
        "    value: ${ASH_TEST_PATCH_CFG}\n"
    )

    result = answer(tmp_path, monkeypatch, body)

    base = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["bandit"]["options"]["config_file"]
    expected = os.path.join(base, "") + "<from ${ASH_TEST_PATCH_CFG}>"
    assert shown == expected, shown
    assert canary not in json.dumps(result, default=str)


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_the_files_patch_moves_shows_the_directory_and_the_reference(
    tmp_path, monkeypatch, answer, held, canary
):
    """The file's own ``patch`` inserts an entry ahead of the one the variable
    wrote, so the entry moves to index 1; the answer shows the inserted entry as a
    path and the moved one as the file's directory and the reference, and none of
    the text the variable held."""
    monkeypatch.setenv("ASH_TEST_GUARD_RULES", held)
    body = (
        "scanners:\n"
        "  cfn-guard:\n"
        "    options:\n"
        "      rules_paths:\n"
        "        - ${ASH_TEST_GUARD_RULES}\n"
        "patch:\n"
        "  - op: add\n"
        "    path: /scanners/cfn-guard/options/rules_paths/0\n"
        "    value: literal-first.guard\n"
    )

    result = answer(tmp_path, monkeypatch, body)

    base = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["cfn_guard"]["options"]["rules_paths"]
    expected = [
        os.path.join(base, "literal-first.guard"),
        os.path.join(base, "") + "<from ${ASH_TEST_GUARD_RULES}>",
    ]
    assert shown == expected, shown
    assert canary not in json.dumps(result, default=str)


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_a_patch_operation_appends_shows_the_directory_and_the_reference(
    tmp_path, monkeypatch, answer, held, canary
):
    """A ``patch`` operation appends the variable's path to a list (``/-``) and the
    anchoring takes it from the file's directory; the answer shows the file's own
    entry as a path and the appended one as that directory and the reference, and
    none of the text the variable held."""
    monkeypatch.setenv("ASH_TEST_GUARD_RULES", held)
    body = (
        "scanners:\n"
        "  cfn-guard:\n"
        "    options:\n"
        "      rules_paths:\n"
        "        - literal-first.guard\n"
        "patch:\n"
        "  - op: add\n"
        "    path: /scanners/cfn-guard/options/rules_paths/-\n"
        "    value: ${ASH_TEST_GUARD_RULES}\n"
    )

    result = answer(tmp_path, monkeypatch, body)

    base = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["cfn_guard"]["options"]["rules_paths"]
    expected = [
        os.path.join(base, "literal-first.guard"),
        os.path.join(base, "") + "<from ${ASH_TEST_GUARD_RULES}>",
    ]
    assert shown == expected, shown
    assert canary not in json.dumps(result, default=str)


@_ROUTES
def test_a_text_field_from_a_variable_shows_the_reference(
    tmp_path, monkeypatch, answer
):
    """The control: a field the load leaves as text is shown as the reference, and
    none of the text the variable held is in the answer."""
    monkeypatch.setenv("ASH_TEST_PN", "probe-name-3e1c")

    result = answer(tmp_path, monkeypatch, "project_name: ${ASH_TEST_PN}\n")

    assert result["project_name"] == "<from ${ASH_TEST_PN}>", result
    assert "probe-name-3e1c" not in json.dumps(result, default=str)


@_ROUTES
def test_a_mixed_case_text_field_from_a_variable_shows_the_reference(
    tmp_path, monkeypatch, answer
):
    """The control: a field the load leaves as text shows the reference whatever
    case the variable's value is in, and none of the text the variable held is in
    the answer. Only a field that respells what it reads is described another way
    (the cells at the end of this file)."""
    monkeypatch.setenv("ASH_TEST_PN", "Probe-Name-3E1C")

    result = answer(tmp_path, monkeypatch, "project_name: ${ASH_TEST_PN}\n")

    assert result["project_name"] == "<from ${ASH_TEST_PN}>", result
    assert "Probe-Name-3E1C" not in json.dumps(result, default=str)


@_CONFINED_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_the_operators_file_reads_shows_the_directory_and_the_reference_in_a_checkouts_config(
    tmp_path, monkeypatch, confined, held, canary
):
    """The operator's file reads bandit's ``config_file`` from a variable, and the
    file in a checkout sets nothing there. The load gives the checkout's config
    the operator's path, anchored at the operator's directory, so the answer shows
    that directory and the operator's reference, and none of the text the
    variable held."""
    monkeypatch.setenv("ASH_TEST_BANDIT_CFG", held)

    result = confined(
        tmp_path,
        monkeypatch,
        _OPERATOR_READS_CONFIG_FILE,
        "project_name: checkout-own-6a2f\n",
    )

    directory = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.join(directory, "") + "<from ${ASH_TEST_BANDIT_CFG}>", shown
    assert canary not in json.dumps(result, default=str)


@_CONFINED_ROUTES
@pytest.mark.parametrize(
    "equal",
    [
        pytest.param(True, id="the-operators-path"),
        pytest.param(False, id="another-path"),
    ],
)
def test_a_checkouts_literal_does_not_tell_whether_it_equals_the_operators_relative_path(
    tmp_path, monkeypatch, confined, equal
):
    """The file in a checkout writes its own ``config_file``: the path the
    operator's variable gives (``the-operators-path``) or another (``another-path``).
    The load gives the checkout's config the operator's either way, so the answer
    is the operator's directory and reference in both, and shows nothing of the
    checkout's text."""
    monkeypatch.setenv("ASH_TEST_BANDIT_CFG", "conf-1f4c/x.yaml")
    directory = os.path.realpath(tmp_path / "operator")
    written = (
        os.path.normpath(os.path.join(directory, "conf-1f4c/x.yaml"))
        if equal
        else "checkout-own-9c4d.yaml"
    )
    own = _CHECKOUT_WRITES_CONFIG_FILE.format(json.dumps(written))

    result = confined(tmp_path, monkeypatch, _OPERATOR_READS_CONFIG_FILE, own)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.join(directory, "") + "<from ${ASH_TEST_BANDIT_CFG}>", shown
    dumped = json.dumps(result, default=str)
    assert "conf-1f4c" not in dumped
    assert written not in dumped


@_CONFINED_ROUTES
def test_a_literal_relative_path_the_operators_file_writes_is_shown_anchored_in_a_checkouts_config(
    tmp_path, monkeypatch, confined
):
    """The control: where the operator's file writes the relative path itself,
    there is no reference to show, and the answer is the path the operator's
    file anchors it to."""
    operators_body = (
        "scanners:\n"
        "  bandit:\n"
        "    options:\n"
        "      config_file: conf-lit-5e2a/bandit.yaml\n"
    )

    result = confined(
        tmp_path, monkeypatch, operators_body, "project_name: checkout-own-6a2f\n"
    )

    directory = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.normpath(
        os.path.join(directory, "conf-lit-5e2a/bandit.yaml")
    )


#: A checkout's file that writes the ``tool_version`` of one section of ``scanners``
#: or ``converters`` itself, as a quoted string.
_CHECKOUT_WRITES_TOOL_VERSION = (
    "{kind}:\n  {section}:\n    options:\n      tool_version: '{version}'\n"
)


def _operators_tool_version(section: str, written: str, kind: str = "scanners") -> str:
    """The operator's file, which gives the section *section* of *kind* (``scanners``
    or ``converters``) the ``tool_version`` *written*: a reference, or a quoted
    specifier set."""
    return f"{kind}:\n  {section}:\n    options:\n      tool_version: {written}\n"


def _checkouts_own(kind: str, section: str, written: Optional[str]) -> str:
    """The file in a checkout: it writes nothing of *section* when *written* is
    None, and otherwise writes the quoted ``tool_version`` *written* there."""
    if written is None:
        return "project_name: checkout-own-4b1e\n"
    return _CHECKOUT_WRITES_TOOL_VERSION.format(
        kind=kind, section=section, version=written
    )


#: The sections the ``tool_version`` cells run, one for each way the configuration
#: holds a section the operator pins: a built-in scanner's, a plugin scanner's and
#: a converter's. ferret-scan's section is a plugin's, which the configuration
#: holds as an extra that keeps the loader's mark, so a ``tool_version`` read from
#: a variable could be shown by the reference from the operator's file or from the
#: mark. What the checkout writes of its own carries no mark, so only the
#: operator's reference describes it.
_TOOL_VERSION_SECTIONS = pytest.mark.parametrize(
    "kind, section",
    [
        pytest.param("scanners", "bandit", id="built-in-scanner"),
        pytest.param("scanners", "ferret-scan", id="plugin-scanner"),
        pytest.param("converters", "jupyter", id="converter"),
    ],
)


@_CONFINED_ROUTES
@_TOOL_VERSION_SECTIONS
@pytest.mark.parametrize(
    "written",
    [
        pytest.param(None, id="written-nowhere"),
        pytest.param(">=1.7.8,<1.7.97", id="the-operators-value"),
        pytest.param(">=1.7.8,<1.7.95", id="another-value"),
    ],
)
def test_a_tool_version_the_operators_file_reads_is_shown_by_its_reference_in_a_checkouts_config(
    tmp_path, monkeypatch, confined, kind, section, written
):
    """The operator's file reads a section's ``tool_version`` from a variable. The
    load gives the checkout's config the operator's value, whether the checkout
    wrote none, the operator's value or another, so the answer shows the
    operator's reference in all three, and none of the text the variable held or
    the checkout wrote. A checkout's value equal to the operator's is no mark
    either: if it were shown as written, the answer would hold the version only
    when a guess of it was right."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", ">=1.7.8,<1.7.97")

    result = confined(
        tmp_path,
        monkeypatch,
        _operators_tool_version(section, "${ASH_TEST_TOOL_RANGE}", kind),
        _checkouts_own(kind, section, written),
    )

    shown = result[kind][section]["options"]["tool_version"]
    assert shown == "<from ${ASH_TEST_TOOL_RANGE}>", shown
    dumped = json.dumps(result, default=str)
    assert "1.7.97" not in dumped
    assert "1.7.95" not in dumped


@_CONFINED_ROUTES
def test_a_literal_tool_version_the_operators_file_writes_is_shown_as_written_in_a_checkouts_config(
    tmp_path, monkeypatch, confined
):
    """The control: where the operator's file writes the specifier set itself,
    there is no reference to show, and the answer is that set."""
    result = confined(
        tmp_path,
        monkeypatch,
        _operators_tool_version("bandit", "'>=1.7.8,<1.7.96'"),
        "project_name: checkout-own-4b1e\n",
    )

    shown = result["scanners"]["bandit"]["options"]["tool_version"]
    assert shown == ">=1.7.8,<1.7.96", shown


#: What ``ASH_TEST_TEAM_BASE`` holds: the operator's file extends this base through
#: a variable, so the base's directory holds part of what the variable gave.
_TEAM_BASE = "teams-4c7e/base.yaml"

_EXTENDS_THE_TEAM_BASE = "extends: ${ASH_TEST_TEAM_BASE}\n"

#: The base writes bandit's ``config_file`` as a relative path of its own.
_BASE_WRITES_CONFIG_FILE = (
    "scanners:\n  bandit:\n    options:\n      config_file: lit-2a9f/bandit.yaml\n"
)

#: The base's own ``patch`` sets bandit's ``config_file`` from a variable.
_BASE_PATCHES_IN_A_VARIABLE = (
    "scanners:\n  bandit:\n    options: {}\npatch:\n  - op: add\n"
    "    path: /scanners/bandit/options/config_file\n"
    "    value: ${ASH_TEST_PATCH_CFG}\n"
)

#: The base's own ``patch`` sets bandit's ``config_file`` to a relative path.
_BASE_PATCHES_IN_A_LITERAL = (
    "scanners:\n  bandit:\n    options: {}\npatch:\n  - op: add\n"
    "    path: /scanners/bandit/options/config_file\n"
    "    value: lit-2a9f/bandit.yaml\n"
)

#: The base writes a list of relative paths, and the root's ``patch`` adds one in
#: front of it.
_BASE_WRITES_A_RULES_LIST = (
    "scanners:\n  cfn-guard:\n    options:\n      rules_paths:\n"
    "        - lit-guard-1d3c.guard\n"
)
_EXTENDS_THE_TEAM_BASE_AND_ADDS_A_RULE = (
    "extends: ${ASH_TEST_TEAM_BASE}\n"
    "patch:\n  - op: add\n    path: /scanners/cfn-guard/options/rules_paths/0\n"
    "    value: first.guard\n"
)

#: The same base, reading its one rules path from a variable instead of writing it.
_BASE_READS_A_RULES_LIST = (
    "scanners:\n  cfn-guard:\n    options:\n      rules_paths:\n"
    "        - ${ASH_TEST_GUARD_RULES}\n"
)


def _base(tmp_path: Path, directory: str, body: str) -> None:
    """Write ``operator/<directory>/base.yaml``, holding *body*, which the file a
    route writes at ``operator/ash.yaml`` extends."""
    base = tmp_path / "operator" / directory / "base.yaml"
    base.parent.mkdir(parents=True)
    base.write_text(body, encoding="utf-8")


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_from_a_variable_in_a_base_a_variable_chose_shows_no_directory(
    tmp_path, monkeypatch, answer, held, canary
):
    """The operator's file extends a base that a variable names, and the base reads
    bandit's ``config_file`` from another variable. The load takes the path from
    the base's directory, which holds what the first variable gave, so the answer
    shows ``<value>`` there and the reference after it, and none of the text either
    variable held."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    monkeypatch.setenv("ASH_TEST_BANDIT_CFG", held)
    _base(tmp_path, "teams-4c7e", _OPERATOR_READS_CONFIG_FILE)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    expected = os.path.join("<value>", "") + "<from ${ASH_TEST_BANDIT_CFG}>"
    assert shown == expected, shown
    dumped = json.dumps(result, default=str)
    assert "teams-4c7e" not in dumped
    assert canary not in dumped


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_a_patch_in_a_base_a_variable_chose_sets_shows_no_directory(
    tmp_path, monkeypatch, answer, held, canary
):
    """The base's own ``patch`` sets bandit's ``config_file`` from a variable. The
    value lands anchored at the base's directory, so the answer shows ``<value>``
    there and the reference after it, as it does for the base's own setting."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    monkeypatch.setenv("ASH_TEST_PATCH_CFG", held)
    _base(tmp_path, "teams-4c7e", _BASE_PATCHES_IN_A_VARIABLE)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    expected = os.path.join("<value>", "") + "<from ${ASH_TEST_PATCH_CFG}>"
    assert shown == expected, shown
    dumped = json.dumps(result, default=str)
    assert "teams-4c7e" not in dumped
    assert canary not in dumped


@_ROUTES
def test_a_relative_path_a_base_a_variable_chose_writes_shows_no_directory(
    tmp_path, monkeypatch, answer
):
    """The base the variable names writes ``config_file`` as a relative path of its
    own. Nothing was read from the environment at its place, but the directory
    the load took it from holds what the variable gave, so the answer shows
    ``<value>`` and then the path as the base wrote it."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    _base(tmp_path, "teams-4c7e", _BASE_WRITES_CONFIG_FILE)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.join("<value>", "") + "lit-2a9f/bandit.yaml", shown
    assert "teams-4c7e" not in json.dumps(result, default=str)


@_ROUTES
def test_a_relative_path_a_patch_in_a_base_a_variable_chose_writes_shows_no_directory(
    tmp_path, monkeypatch, answer
):
    """As the base's own setting, for a relative path the base's ``patch`` writes."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    _base(tmp_path, "teams-4c7e", _BASE_PATCHES_IN_A_LITERAL)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.join("<value>", "") + "lit-2a9f/bandit.yaml", shown
    assert "teams-4c7e" not in json.dumps(result, default=str)


@_ROUTES
def test_a_relative_path_a_base_a_variable_chose_writes_follows_the_roots_patch(
    tmp_path, monkeypatch, answer
):
    """The root's ``patch`` adds an entry in front of the list of relative paths the
    base wrote. The base's path is still shown after ``<value>`` at the index the
    patch moved it to, and the entry the patch added is shown as it is, anchored
    at the operator's directory."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    _base(tmp_path, "teams-4c7e", _BASE_WRITES_A_RULES_LIST)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE_AND_ADDS_A_RULE)

    directory = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["cfn_guard"]["options"]["rules_paths"]
    assert shown == [
        os.path.join(directory, "first.guard"),
        os.path.join("<value>", "") + "lit-guard-1d3c.guard",
    ], shown
    assert "teams-4c7e" not in json.dumps(result, default=str)


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_a_variable_in_a_base_a_variable_chose_reads_follows_the_roots_patch(
    tmp_path, monkeypatch, answer, held, canary
):
    """The base the first variable names reads its rules path from another
    variable, and the root's ``patch`` adds an entry in front of it. The entry's
    list position is no longer the one the base wrote it at, but its directory is
    still the base's, which holds what the first variable gave: the answer shows
    ``<value>`` and the reference at the index the patch moved it to, and the entry
    the patch added anchored at the operator's directory, with none of the text
    either variable held."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    monkeypatch.setenv("ASH_TEST_GUARD_RULES", held)
    _base(tmp_path, "teams-4c7e", _BASE_READS_A_RULES_LIST)

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE_AND_ADDS_A_RULE)

    directory = os.path.realpath(tmp_path / "operator")
    shown = result["scanners"]["cfn_guard"]["options"]["rules_paths"]
    assert shown == [
        os.path.join(directory, "first.guard"),
        os.path.join("<value>", "") + "<from ${ASH_TEST_GUARD_RULES}>",
    ], shown
    dumped = json.dumps(result, default=str)
    assert "teams-4c7e" not in dumped
    assert canary not in dumped


@_ROUTES
@_RELATIVE_PATHS
def test_a_relative_path_from_a_variable_in_an_extends_base_shows_the_bases_directory_and_the_reference(
    tmp_path, monkeypatch, answer, held, canary
):
    """The control: a base the file's own text names (``extends: team-8d1b/base.yaml``)
    is no value read from the environment, so the answer keeps showing its
    directory, with the reference after it."""
    monkeypatch.setenv("ASH_TEST_BANDIT_CFG", held)
    _base(tmp_path, "team-8d1b", _OPERATOR_READS_CONFIG_FILE)

    result = answer(tmp_path, monkeypatch, "extends: team-8d1b/base.yaml\n")

    directory = os.path.realpath(tmp_path / "operator" / "team-8d1b")
    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.join(directory, "") + "<from ${ASH_TEST_BANDIT_CFG}>", shown
    assert canary not in json.dumps(result, default=str)


@_ROUTES
def test_a_relative_path_an_extends_base_writes_shows_the_bases_directory(
    tmp_path, monkeypatch, answer
):
    """The control: a relative path a base the file's own text names writes is shown
    anchored at that base's directory, as the file's own is."""
    _base(tmp_path, "team-8d1b", _BASE_WRITES_CONFIG_FILE)

    result = answer(tmp_path, monkeypatch, "extends: team-8d1b/base.yaml\n")

    directory = os.path.realpath(tmp_path / "operator" / "team-8d1b")
    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == os.path.normpath(os.path.join(directory, "lit-2a9f/bandit.yaml"))


@_ROUTES
def test_a_roots_literal_over_a_chosen_bases_literal_is_shown_as_the_root_wrote_it(
    tmp_path, monkeypatch, answer
):
    """The root writes ``config_file`` as the absolute path the base's relative path
    comes to, so the place holds the same text either way. The root wrote it last,
    so the answer shows the root's text, and the base's entry, which the root's
    value wrote over, is not read into it."""
    monkeypatch.setenv("ASH_TEST_TEAM_BASE", _TEAM_BASE)
    _base(tmp_path, "teams-4c7e", _BASE_WRITES_CONFIG_FILE)
    directory = os.path.realpath(tmp_path / "operator" / "teams-4c7e")
    written = os.path.normpath(os.path.join(directory, "lit-2a9f/bandit.yaml"))
    roots_own = _CHECKOUT_WRITES_CONFIG_FILE.format(json.dumps(written))

    result = answer(tmp_path, monkeypatch, _EXTENDS_THE_TEAM_BASE + roots_own)

    shown = result["scanners"]["bandit"]["options"]["config_file"]
    assert shown == written, shown


# ---------------------------------------------------------------------------
# A value the field's own validation respells
# ---------------------------------------------------------------------------


def _unused_options(result: Dict[str, Any]) -> Dict[str, Any]:
    """The options of the unused-suppressions reporter in an answer, under the
    spelling of the section the answer keys it by."""
    reporters = result["reporters"]
    section = reporters.get("unused_suppressions") or reporters["unused-suppressions"]
    return section["options"]


_UNUSED_FORMAT_FROM_A_VARIABLE = (
    "reporters:\n"
    "  unused-suppressions:\n"
    "    options:\n"
    "      output_format: ${ASH_TEST_UNUSED_FORMAT}\n"
)


@_ROUTES
@pytest.mark.parametrize(
    "held",
    [
        pytest.param("Markdown", id="respelled"),
        pytest.param("markdown", id="as-held-control"),
    ],
)
def test_a_value_its_field_respells_shows_the_reference(
    tmp_path, monkeypatch, answer, held
):
    """The unused-suppressions reporter's ``output_format`` lowercases the text it
    reads, so ``Markdown`` is held as ``markdown``, which is neither the variable's
    text nor holds it. The answer shows the reference there, as it does where the
    field holds the text as it was (``as-held-control``), so it does not change
    with how the variable spells its value. The exact value is the assertion: the
    ``markdown`` reporter's own key is in every answer, so no ``markdown`` absent
    from it could stand for the text."""
    monkeypatch.setenv("ASH_TEST_UNUSED_FORMAT", held)

    result = answer(tmp_path, monkeypatch, _UNUSED_FORMAT_FROM_A_VARIABLE)

    shown = _unused_options(result)["output_format"]
    assert shown == "<from ${ASH_TEST_UNUSED_FORMAT}>", shown


@_ROUTES
def test_a_respelled_literal_is_shown_as_the_field_holds_it(
    tmp_path, monkeypatch, answer
):
    """The control: a text the file writes itself reads from no variable, so the
    answer shows what the field holds, the lowercase text, and no reference. A
    rule that marked a place by the text it holds would mark this one too."""
    body = (
        "reporters:\n"
        "  unused-suppressions:\n"
        "    options:\n"
        "      output_format: Markdown\n"
    )

    result = answer(tmp_path, monkeypatch, body)

    assert _unused_options(result)["output_format"] == "markdown", result


@_ROUTES
def test_a_tool_version_the_field_would_respell_is_refused_by_name(
    tmp_path, monkeypatch, answer
):
    """A ``tool_version`` takes the canonical form of a specifier set, so a text
    the variable gives in another spelling (``>= 1.7.8, <1.7.97``) would be held
    as ``>=1.7.8,<1.7.97``, which is neither the text nor holds it, and which the
    redaction would not match where something other than a view prints it. The
    load refuses the reference at the field instead, naming the field and the
    variable, so the answer holds no configuration and neither spelling of the
    set."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", ">= 1.7.8, <1.7.97")

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version("bandit", "${ASH_TEST_TOOL_RANGE}"),
    )

    assert result.get("success") is False, sorted(result)
    assert "scanners" not in result
    error = str(result.get("error", ""))
    assert "ASH_TEST_TOOL_RANGE" in error, error
    assert "tool_version" in error, error
    assert "1.7.97" not in json.dumps(result, default=str)


@_ROUTES
def test_a_tool_version_in_the_canonical_spelling_is_shown_by_its_reference(
    tmp_path, monkeypatch, answer
):
    """The control: the same set in its canonical spelling is held as the variable
    gave it, so the load keeps it and the answer shows the reference."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", ">=1.7.8,<1.7.97")

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version("bandit", "${ASH_TEST_TOOL_RANGE}"),
    )

    shown = result["scanners"]["bandit"]["options"]["tool_version"]
    assert shown == "<from ${ASH_TEST_TOOL_RANGE}>", shown
    assert "1.7.97" not in json.dumps(result, default=str)


@_ROUTES
def test_a_tool_version_the_field_refuses_shows_the_reference_not_the_default(
    tmp_path, monkeypatch, answer
):
    """A text the field refuses (``not-a-constraint``) is replaced by the option's
    default, which is what the field makes of it. The answer shows the reference
    there, as it does for a text the field accepts: showing the default for one and
    the reference for the other would change the answer with the variable's value.
    The text the variable held is not in the answer either."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", "not-a-constraint")

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version("bandit", "${ASH_TEST_TOOL_RANGE}"),
    )

    shown = result["scanners"]["bandit"]["options"]["tool_version"]
    assert shown == "<from ${ASH_TEST_TOOL_RANGE}>", shown
    assert "not-a-constraint" not in json.dumps(result, default=str)


@_ROUTES
@pytest.mark.parametrize("section", ["checkov", "semgrep"])
def test_a_tool_version_with_no_default_constraint_is_refused_by_name_for_a_text_it_refuses(
    tmp_path, monkeypatch, answer, section
):
    """checkov's and semgrep's ``tool_version`` has no default constraint of its
    own, so a text the field refuses (``not-a-constraint``) would leave it None,
    which no answer could show by the reference: ``null`` there, and the
    reference where the variable holds a specifier set, would tell the two
    apart. The load refuses the reference at the field instead, naming the field
    and the variable, as it refuses another spelling of a specifier set, so the
    answer holds no configuration and not the text."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", "not-a-constraint")

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version(section, "${ASH_TEST_TOOL_RANGE}"),
    )

    assert result.get("success") is False, sorted(result)
    assert "scanners" not in result
    error = str(result.get("error", ""))
    assert "ASH_TEST_TOOL_RANGE" in error, error
    assert "tool_version" in error, error
    assert "not-a-constraint" not in json.dumps(result, default=str)


@_ROUTES
def test_a_tool_version_with_no_default_constraint_in_the_canonical_spelling_is_shown_by_its_reference(
    tmp_path, monkeypatch, answer
):
    """The control: a specifier set the field keeps as the variable gave it loads
    at checkov's ``tool_version`` too, and the answer shows the reference, so the
    refusal above is the text's and not the section's."""
    monkeypatch.setenv("ASH_TEST_TOOL_RANGE", ">=3.2.7,<3.2.98")

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version("checkov", "${ASH_TEST_TOOL_RANGE}"),
    )

    shown = result["scanners"]["checkov"]["options"]["tool_version"]
    assert shown == "<from ${ASH_TEST_TOOL_RANGE}>", shown
    assert "3.2.98" not in json.dumps(result, default=str)


@_ROUTES
def test_a_tool_version_with_no_default_constraint_from_its_own_default_text_loads(
    tmp_path, monkeypatch, answer
):
    """The control: with the variable unset, the reference reads the default the
    file wrote, which is the file's own text and no value, so the load keeps the
    configuration and the field takes its own default, None, as it does for that
    text written plainly."""
    monkeypatch.delenv("ASH_TEST_TOOL_RANGE", raising=False)

    result = answer(
        tmp_path,
        monkeypatch,
        _operators_tool_version("checkov", "${ASH_TEST_TOOL_RANGE:not-a-constraint}"),
    )

    assert result["scanners"]["checkov"]["options"]["tool_version"] is None, result
