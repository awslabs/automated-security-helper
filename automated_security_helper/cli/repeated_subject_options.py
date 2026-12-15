# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A single-value subject option of the scan command given more than once is refused.

``--source-git``, ``--git-ref``, ``--git-depth``, ``--image-archive`` and
``--image-layout`` each take one value, and the parser stores only the last value it
reads for such an option: once a command line is parsed, the parameter no longer shows
that the option was given again. The check here reads the command line as the parser
does, with each of the five collecting every value it is given, and refuses a repeat
with a usage error that names the option and every value in the order typed.

The scan is registered twice, so two places call it: the root group in cli/main.py,
which reads the options typed before a subcommand (or, with none, the whole command
line as the scan's), and the scan command in cli/json_input.py, which also receives
the root's options re-spelled in front of its own. An eager option on the line
(``--help``, ``--generate-cli-skeleton``) and shell completion are left to behave as
they always have.
"""

from __future__ import annotations

from copy import copy as shallow_copy
from typing import Any

from typer._click.exceptions import UsageError
from typer.core import TyperGroup

from automated_security_helper.utils.terminal_text import shown_on_one_line

#: The options checked, by parameter name: the long spelling the parser reads, and
#: what a scan takes one of.
_SUBJECT_OPTIONS: dict[str, tuple[str, str]] = {
    "source_git": ("--source-git", "clone"),
    "git_ref": ("--git-ref", "ref"),
    "git_depth": ("--git-depth", "depth"),
    "image_archive": ("--image-archive", "image archive"),
    "image_layout": ("--image-layout", "image layout"),
}

#: The parameter names of the eager options, which print and exit before any value
#: is used: ``--help`` and ``--generate-cli-skeleton``.
_EAGER = ("help", "generate_cli_skeleton")


def refuse_a_repeated_subject_option(command: Any, ctx: Any, args: list[str]) -> None:
    """Raise a usage error when *args* give one of the subject options more than once.

    *command* is the scan command, or the root group whose own options are the scan's.
    A command line that gives each option once, or none, is left as it was.
    """
    if ctx.resilient_parsing:
        return
    declared = _subject_options_of(command, ctx)
    if not declared:
        return
    opts, rest, order = _collect(command, ctx, args)
    if _eager(opts):
        return
    name = _first_repeated(order, declared)
    if name is None:
        return
    values = list(opts[name])
    if isinstance(command, TyperGroup) and rest:
        # The group's own options end where its subcommand starts. Only the scan
        # takes these options; its tokens are read the same way, so a help or
        # skeleton request there is left alone and a value it adds is named too.
        scan = command.get_command(ctx, rest[0])
        if scan is None or not _subject_options_of(scan, ctx):
            return
        try:
            scan_opts, _, _ = _collect(scan, ctx, rest[1:], interspersed=True)
        except UsageError:
            # The scan's own parse reports it, as it did before this check.
            return
        if _eager(scan_opts):
            return
        values += scan_opts.get(name, [])
    raise _refusal(ctx, name, values)


def _subject_options_of(command: Any, ctx: Any) -> dict[str, Any]:
    """The parameters of *command* that are the subject options, by name."""
    found: dict[str, Any] = {}
    for param in command.get_params(ctx):
        spelling = _SUBJECT_OPTIONS.get(param.name or "", ("", ""))[0]
        if spelling and spelling in getattr(param, "opts", ()):
            found[param.name] = param
    return found


def _collect(
    command: Any, ctx: Any, args: list[str], *, interspersed: bool | None = None
) -> tuple[dict[str, Any], list[str], list[Any]]:
    """Parse *args* as *command* does, each subject option collecting every value.

    The parser is the command's own, so a token that is another option's value is not
    an occurrence, ``--opt=value`` and ``--opt value`` both count, and a usage error
    is the one the real parse raises for the same tokens. Only the five subject
    options are registered again, on copies that keep every value they are given.
    """
    parser = command.make_parser(ctx)
    if interspersed is not None:
        parser.allow_interspersed_args = interspersed
    for param in _subject_options_of(command, ctx).values():
        collecting = shallow_copy(param)
        collecting.multiple = True
        collecting.add_to_parser(parser, ctx)
    return parser.parse_args(args=list(args))


def _eager(opts: dict[str, Any]) -> bool:
    return any(opts.get(name) for name in _EAGER)


def _first_repeated(order: list[Any], names: Any) -> str | None:
    """The subject option whose second occurrence comes first on the line, if any."""
    seen: set[str] = set()
    for param in order:
        name = getattr(param, "name", None)
        if name not in names or not isinstance(name, str):
            continue
        if name in seen:
            return name
        seen.add(name)
    return None


def _refusal(ctx: Any, name: str, values: list[str]) -> UsageError:
    option, noun = _SUBJECT_OPTIONS[name]
    named = [_named(option, value) for value in values]
    if len(named) == 2:
        times = "twice"
        listed = " and ".join(named)
    else:
        times = f"{len(named)} times"
        listed = f"{', '.join(named[:-1])}, and {named[-1]}"
    message = (
        f"{option} is given {times}, as {listed}. "
        f"A scan takes one {noun}, so name it once."
    )
    # Shown here, whole and once, on one line: each value is the operator's text.
    return UsageError(shown_on_one_line(message), ctx=ctx)


def _named(option: str, value: str) -> str:
    """*value* as the refusal shows it: quoted, so an empty one reads as empty."""
    if option == "--source-git":
        # A clone URL can carry a credential: user info, or a token in the query.
        from automated_security_helper.interactions.run_ash_nix import shown_flake_ref

        value = shown_flake_ref(value)
    if not value:
        return "'' (empty)"
    return f"'{value}'"
