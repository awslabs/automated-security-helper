# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The help of the subject and policy options names what its commands have.

``--image``, ``--image-archive``, ``--image-layout`` and ``--source-git`` are declared
once, in the signature of the scan engine, and bare ``ash``, ``ash scan`` with no
subject and ``ash scan fs`` print the same help for them. ``ash scan workspace`` takes
none of the four. The directory of ``ash scan fs`` is its PATH argument, which an image
or a clone is refused beside, and it has no ``--workspace`` option. The help used to name
``--source-dir`` alone as what each excludes, and ``--workspace`` beside the clone.

``--workspace-config`` is printed by the commands that take a workspace policy. The
variable ``ASH_WORKSPACE_CONFIG`` also fills it, and ``ash scan workspace`` prints a
deprecation line for a policy file named only by that variable, so the help says so.

What is asserted:

* The declared help of each image option, on every command that has it, says it is
  exclusive with the PATH argument and ``--source-dir`` and then with the other two image
  options.
* The declared help of ``--source-git`` says the same of the PATH argument and
  ``--source-dir``, and names no ``--workspace`` option, which ``ash scan fs`` has not.
* The help ``ash scan workspace --help`` prints for ``--workspace-config`` says its
  variable is deprecated.
"""

from __future__ import annotations

import re

import pytest
import typer.main
from typer.testing import CliRunner

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

#: The commands that take the options that name a subject, as the words after ``ash``.
SUBJECT_COMMANDS = [
    pytest.param([], id="ash"),
    pytest.param(["scan"], id="ash-scan"),
    pytest.param(["scan", "fs"], id="ash-scan-fs"),
]

#: The side borders of the panels that hold the options in ``--help``, and the styling a
#: console forced to a terminal writes. Both stand inside a help that wraps onto several
#: lines, so a phrase of it is looked for with them cut out.
_PANEL_BORDER = re.compile(r"[│|]")
_ANSI_STYLE = re.compile(r"\x1b\[[0-9;]*m")


def _command_of(words: list[str]):
    """The click command that ``ash <words>`` runs, and that prints the help."""
    command = typer.main.get_command(app)
    for word in words:
        command = command.commands[word]
    if words == ["scan"]:
        # With no subject the scan runs the group's legacy command, which takes every
        # option of the engine, and `ash scan --help` prints its help.
        return command.legacy_command()
    return command


def _declared_help(words: list[str], option: str) -> str:
    """The help *option* is declared with on ``ash <words>``, on one line."""
    (declared,) = [p for p in _command_of(words).params if option in p.opts]
    return " ".join(declared.help.split())


def _printed_help(words: list[str]) -> str:
    """What ``ash <words> --help`` prints, on one line and without panel borders."""
    result = CliRunner().invoke(app, [*words, "--help"], prog_name="ash")
    assert result.exit_code == 0, result.output
    plain = _PANEL_BORDER.sub(" ", _ANSI_STYLE.sub("", result.output))
    return " ".join(plain.split())


@pytest.mark.parametrize("words", SUBJECT_COMMANDS)
@pytest.mark.parametrize(
    ("option", "others"),
    [
        pytest.param("--image", "--image-archive and --image-layout", id="image"),
        pytest.param("--image-archive", "--image and --image-layout", id="archive"),
        pytest.param("--image-layout", "--image and --image-archive", id="layout"),
    ],
)
def test_an_image_option_names_the_directory_argument_it_is_refused_beside(
    words, option, others
):
    text = _declared_help(words, option)

    assert f"Exclusive with the PATH argument, --source-dir, {others}" in text, text


@pytest.mark.parametrize("words", SUBJECT_COMMANDS)
def test_the_clone_option_names_the_directory_argument_and_no_workspace_option(words):
    text = _declared_help(words, "--source-git")

    assert "Exclusive with the PATH argument, --source-dir, a workspace," in text, text
    assert "--workspace" not in text, text


def test_the_directory_subject_has_no_workspace_option_to_name():
    """The row above is right for ``ash scan fs`` because the command has no
    ``--workspace`` for the clone's help to send a reader to."""
    declared = {opt for p in _command_of(["scan", "fs"]).params for opt in p.opts}

    assert "--workspace" not in declared
    assert "--source-dir" in declared


def test_the_help_of_the_policy_option_says_its_variable_is_deprecated():
    sentence = (
        "ASH_WORKSPACE_CONFIG also names it; that variable is deprecated and will be "
        "removed in ASH v4.0."
    )

    assert sentence in _declared_help(["scan", "workspace"], "--workspace-config")
    assert sentence in _printed_help(["scan", "workspace"])
