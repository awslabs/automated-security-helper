# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the two host wrappers must agree with the ``ash`` CLI about.

``./ash`` (bash) and ``utils/ash_helpers.ps1`` (``Invoke-ASH``) exist for hosts with no
Python, so neither can ask the CLI anything at run time. Each carries written-out
tables of the CLI's own surface: the subcommand names, which root options take a
value, which subcommands take the options the wrapper adds, which commands read stdin
and, for a command that reads it in some runs only, which runs (`./ash` only:
`Invoke-ASH` never keeps the container's stdin open), the order in which OCI runners are
looked for, the CI runner markers passed into the container, the image
build targets, the image-name pattern and the refusal and usage-error exit codes.
Those tables are the part of the two wrappers that drifts when the CLI changes.
Every field of the contract is rendered into a block of at least one wrapper and read
by that wrapper's own control flow; a field no block renders does not belong here.

This module is the one place that computes them. It reads the real typer app and the
constants container mode itself uses, never a hand-kept copy, and
``scripts/generate_wrapper_tables.py`` renders the result into marked blocks inside
the two wrappers. It is data only: importing it, or calling :func:`contract`, changes
no behavior anywhere.

What stays hand-written in the wrappers is control flow (mount assembly, refusal
order, the checkout judgment); the agreement suites under ``tests/unit`` hold those
to the Python implementation.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

# The directory refusals both wrappers quote. ``directory_refusals`` owns the texts and
# the codes that name each refusal; they are re-exported here so the wrapper contract
# has one import for everything the wrappers must agree on, and nothing is copied.
from automated_security_helper.utils.directory_refusals import (  # noqa: F401
    REFUSED_CANNOT_BE_CREATED,
    REFUSED_CANNOT_BE_ENTERED,
    REFUSED_CANNOT_BE_WRITTEN,
    REFUSED_NOT_A_DIRECTORY,
    REFUSED_NOT_A_VALID_PATH,
    output_dir_invalid_path,
    output_dir_refusal,
    output_dir_unmakeable,
    output_dir_unwritable,
    source_dir_refusal,
)


#: The options a wrapper adds, or reads, in front of the subcommand's own arguments,
#: in the order the wrappers list them. Which subcommands take each is read from the
#: real commands; this list says only which options the wrappers care about. An option
#: a wrapper must NOT forward is deliberately absent.
WRAPPER_FORWARDED_OPTIONS: tuple[str, ...] = (
    "--quiet",
    "--no-color",
    "--progress",
    "--no-progress",
    "--show-summary",
    "--no-show-summary",
    "--fail-on-findings",
    "--no-fail-on-findings",
    "--verbose",
    "--debug",
    "--offline",
    "--config",
    "--scanners",
    "--exclude-scanners",
    "--ignore-suppressions",
)

#: The subcommands whose own ``-o`` is not the container runtime's. ``scan`` and
#: ``build-image`` are the container-mode commands, where the wrapper reads ``-o`` as
#: the runner; every other command's ``-o`` is its own and is forwarded.
CONTAINER_MODE_SUBCOMMANDS: tuple[str, ...] = ("scan", "build-image", "container")

#: The subcommands that are groups handing the options typed before them to one of
#: their commands (AshTyperGroup._options_for_subcommand), so `./ash --quiet container
#: build` passes `--quiet` on to `build`: such a group takes what that command takes.
OPTION_ROUTING_GROUPS: dict[str, str] = {"container": "build"}

#: The parameters of the scan's subjects that name where the source is instead of the
#: directory a wrapper mounts: a clone and the three image options, and the structured
#: input, whose document can name any of them where a wrapper cannot read it. A wrapper
#: gives `scan fs` its directory as the PATH argument, and the CLI refuses a PATH beside
#: a clone, so a scan that carries one of these is left to the variable that told it
#: its directory before. The first four are the ones the CLI itself leaves out when it
#: decides that the variable alone names the directory (`from_variable_alone` in
#: cli/scan_group.py); tests/unit/test_wrapper_contract_spec.py holds them to that list.
SCAN_OTHER_SOURCE_PARAMETERS: tuple[str, ...] = (
    "source_git",
    "image",
    "image_archive",
    "image_layout",
    "cli_json_input",
)


#: The commands that read the caller's stdin, each as the words that name it from the
#: root down (`config`, `lint`). A wrapper keeps the container's stdin open for a run of
#: one of these (only the runs STDIN_CONDITIONS names, for a command that has a
#: condition) and for a run given `--cli-json-input -`, and for no other run: -i on a
#: command that reads nothing makes the container take the caller's input, so a
#: `while read` loop that runs `./ash` ended after one line. Every entry is a command,
#: never a group, because a group holds commands that read and commands that do not:
#: `ash config lint` and `ash config wizard` ask before they change a file and the rest
#: of `config` never reads stdin, and `ash results inspect findings` is a terminal app
#: while `ash results report` reads nothing. One command mounted at two paths, as the
#: findings view is (the deprecated top-level `inspect` and `results inspect`), is one
#: entry per path. Whether a command reads stdin is a property of its code, so the list
#: is written out, and `_stdin_readers` refuses a path that names no command or names
#: a group. tests/unit/test_ash_bash_entrypoint_subcommand_args.py reads each command's
#: code and fails when a command reads stdin and is not listed here, or is listed and
#: does not.
STDIN_READING_COMMANDS: tuple[tuple[str, ...], ...] = (
    ("config", "lint"),
    ("config", "wizard"),
    ("inspect", "findings"),
    ("mcp",),
    ("results", "inspect", "findings"),
)


@dataclass(frozen=True)
class StdinCondition:
    """When a command that reads stdin reads it in some of its runs only.

    A wrapper keeps the container's stdin open for a run of ``command`` when one of the
    options in ``needs_one_of`` is among the words after the command's own and none of
    the options in ``unless_any_of`` is. ``value_options`` is not declared: the contract
    fills it in from the real command, the spellings of its options that take a value.
    The word after one of them is its value whatever it looks like (``--config --fix``
    names a config file called ``--fix``), so the wrapper passes over it, as the CLI's
    parser does, and does not read it as an option of the condition.
    """

    command: tuple[str, ...]
    needs_one_of: tuple[str, ...]
    unless_any_of: tuple[str, ...]
    value_options: tuple[str, ...] = ()


#: The stdin readers that read it in some runs only. `ash config lint` asks "Apply these
#: fixes?" under `--fix` and "Comment out these unused suppressions?" under `--fix-unused`
#: before it writes the file, unless it is given `--non-interactive` (also spelled
#: `--yes` and `-y`). With no fix option it asks nothing, so a lint in CI or in a
#: `while read` loop over config files must leave the caller's stdin alone. Every option
#: named here must be a flag of the real command, and the command must not take
#: `--cli-json-input`, whose document could set the options the condition reads;
#: `_stdin_conditions` refuses both.
STDIN_CONDITIONS: tuple[StdinCondition, ...] = (
    StdinCondition(
        command=("config", "lint"),
        needs_one_of=("--fix", "--fix-unused"),
        unless_any_of=("--non-interactive", "--yes", "-y"),
    ),
)


def _options(command: Any) -> set[str]:
    """The options a command declares itself, not those of commands nested under it."""
    found: set[str] = set()
    for param in command.params:
        found.update(getattr(param, "opts", None) or [])
        found.update(getattr(param, "secondary_opts", None) or [])
    return found


def _value_options(command: Any) -> list[str]:
    """The spellings of the command's options that take a value, sorted: the word after
    one of them is its value, whatever that word looks like."""
    return sorted(
        spelling
        for param in command.params
        if param.param_type_name == "option" and not param.is_flag and not param.count
        for spelling in param.opts
    )


def _taken_options(name: str, command: Any) -> set[str]:
    """The options the subcommand *name* takes when the wrapper hands it one: its own,
    or for a group in OPTION_ROUTING_GROUPS those of the command the options go to."""
    leaf = OPTION_ROUTING_GROUPS.get(name)
    if leaf is not None:
        return _options(command.commands[leaf])
    return _options(command)


def _tree_options(command: Any) -> set[str]:
    """The options of a command and of every command nested under it."""
    found = _options(command)
    for sub in (getattr(command, "commands", None) or {}).values():
        found |= _tree_options(sub)
    return found


def _stdin_readers(
    root: Any, declared: tuple[tuple[str, ...], ...]
) -> tuple[tuple[str, ...], ...]:
    """The declared stdin-reading commands, sorted, each checked against the real tree.

    A path that names no command (a renamed or removed one) or names a group is an
    error here, so a stale entry stops the generator and the contract's own users
    instead of being rendered into a wrapper."""
    for words in declared:
        command = root
        for word in words:
            subcommands = getattr(command, "commands", None) or {}
            if word not in subcommands:
                raise ValueError(
                    f"STDIN_READING_COMMANDS lists `ash {' '.join(words)}`, but the "
                    f"ash CLI has no command `{word}` there"
                )
            command = subcommands[word]
        if getattr(command, "commands", None):
            raise ValueError(
                f"STDIN_READING_COMMANDS lists `ash {' '.join(words)}`, which is a "
                "group: list the commands under it that read stdin"
            )
    return tuple(sorted(declared))


def _stdin_conditions(
    root: Any,
    readers: tuple[tuple[str, ...], ...],
    declared: tuple[StdinCondition, ...],
) -> tuple[StdinCondition, ...]:
    """The declared conditions, in the order declared, each checked against the real
    command and given the command's own options that take a value.

    A condition for a command that is not one of the stdin readers, one that names an
    option the command lacks or one that takes a value (the wrapper reads each name as a
    flag), one that needs no option at all (it would never keep stdin open), and one on
    a command that takes ``--cli-json-input`` (its document can set the options the
    condition reads, which the words do not show) is an error here, so a renamed option
    stops the generator instead of being rendered into a wrapper that keeps stdin open
    for the wrong runs."""
    from automated_security_helper.core.constants import CLI_JSON_INPUT_FLAG

    filled = []
    for condition in declared:
        shown = f"ash {' '.join(condition.command)}"
        if condition.command not in readers:
            raise ValueError(
                f"STDIN_CONDITIONS gives `{shown}` a condition, but "
                "STDIN_READING_COMMANDS does not list it as a command that reads stdin"
            )
        command = root
        for word in condition.command:
            command = command.commands[word]
        taken = _options(command)
        if CLI_JSON_INPUT_FLAG in taken:
            raise ValueError(
                f"STDIN_CONDITIONS gives `{shown}` a condition, but it takes "
                f"{CLI_JSON_INPUT_FLAG}, whose document can set the options the "
                "condition reads, so the words do not say whether it asks"
            )
        if not condition.needs_one_of:
            raise ValueError(
                f"STDIN_CONDITIONS gives `{shown}` no option that makes it ask "
                "(needs_one_of is empty), so it would never keep stdin open"
            )
        value_options = _value_options(command)
        for option in (*condition.needs_one_of, *condition.unless_any_of):
            if option not in taken:
                raise ValueError(
                    f"STDIN_CONDITIONS names `{option}` for `{shown}`, which has no "
                    "such option"
                )
            if option in value_options:
                raise ValueError(
                    f"STDIN_CONDITIONS names `{option}` for `{shown}`, which takes a "
                    "value: name a flag"
                )
        filled.append(replace(condition, value_options=tuple(value_options)))
    return tuple(filled)


@dataclass(frozen=True)
class WrapperContract:
    """The tables the wrappers carry, as the CLI and container mode define them."""

    #: Every subcommand of the root command, in the CLI's own order.
    subcommands: tuple[str, ...]
    #: The subcommands that take ``--sandbox``.
    sandbox_subcommands: tuple[str, ...]
    #: The subjects of ``scan`` (``ash scan <subject>``), in the CLI's own order.
    scan_subjects: tuple[str, ...]
    #: The options a subject of ``scan`` takes a value for that the root does not.
    scan_subject_value_options: tuple[str, ...]
    #: The long options of the scan's subjects that name a source other than the
    #: directory, or carry a document that can (:data:`SCAN_OTHER_SOURCE_PARAMETERS`),
    #: sorted. A scan with one is not given the directory as its PATH argument.
    scan_other_source_options: tuple[str, ...]
    #: Every long option of the root and of the scan's subjects, sorted: what a
    #: shell completion offers after a dash.
    root_options: tuple[str, ...]
    #: The root options that take a value, long spellings then short, sorted.
    root_value_options: tuple[str, ...]
    #: For each wrapper-forwarded option, the commands that declare it, in order: the
    #: subcommands, then the commands of a group that have no top-level spelling
    #: (``results diff``), by their own names.
    option_subcommands: tuple[tuple[str, tuple[str, ...]], ...]
    #: Subcommands whose own ``-o`` is forwarded instead of read as the runner.
    dash_o_subcommands: tuple[str, ...]
    #: The commands that read the caller's stdin, each as the words that name it, sorted.
    stdin_readers: tuple[tuple[str, ...], ...]
    #: For the readers that read it in some runs only, the condition, with the real
    #: command's options that take a value, in the order declared.
    stdin_conditions: tuple[StdinCondition, ...]
    #: The order OCI runners are looked for when none is named.
    runner_order: tuple[str, ...]
    #: The image stages a wrapper accepts for its build-target parameter.
    build_targets: tuple[str, ...]
    #: The characters an image name may hold, as a regular expression.
    image_name_pattern: str
    #: Exit codes: refusal (also the code for no runner found), and usage error.
    refusal_exit: int
    usage_error_exit: int
    #: The runner markers that are passed into the container by name.
    ci_runner_markers: tuple[str, ...]
    #: ``group:leaf=taker`` for each command under a group whose options the wrapper
    #: places after the leaf (``results:report=report``, ``results:diff=diff``,
    #: ``container:build=container``). ``taker`` is the name the option tables list for
    #: what the leaf takes.
    group_leaf_takers: tuple[str, ...]

    @property
    def option_groups(self) -> tuple[str, ...]:
        """The groups in :attr:`group_leaf_takers`, in order."""
        seen: list[str] = []
        for pair in self.group_leaf_takers:
            group = pair.split(":", 1)[0]
            if group not in seen:
                seen.append(group)
        return tuple(seen)

    def takers(self, option: str) -> tuple[str, ...]:
        for name, subcommands in self.option_subcommands:
            if name == option:
                return subcommands
        raise KeyError(option)


@lru_cache(maxsize=1)
def contract() -> WrapperContract:
    """Compute the contract from the real typer app and container-mode constants."""
    import typer.main

    from automated_security_helper.cli.main import app
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
    from automated_security_helper.core.enums import BuildTarget
    from automated_security_helper.interactions import run_ash_container as rac

    root: Any = typer.main.get_command(app)
    commands = dict(root.commands)
    subcommands = tuple(commands)

    # `scan` is a group of subjects, and the scan's options are declared on each
    # subject; every other command's own options are the ones read, as before.
    def options_of(name: str, command: Any) -> set[str]:
        return (
            _tree_options(command) if name == "scan" else _taken_options(name, command)
        )

    scan_subjects = tuple(getattr(commands["scan"], "commands", {}))
    subject_params = [
        param
        for subject in getattr(commands["scan"], "commands", {}).values()
        for param in subject.params
    ]

    # The commands the wrapper decides the options it adds for: every subcommand, and the
    # commands of a group that have no top-level spelling (`results diff`), by their own
    # names, since the group's pairs name each of them as its taker.
    taker_commands = {**commands, **_own_leaf_commands(commands)}
    forwarded = []
    for option in WRAPPER_FORWARDED_OPTIONS:
        takers = tuple(
            name
            for name, command in taker_commands.items()
            if option in options_of(name, command)
        )
        forwarded.append((option, takers))

    def value_options_of(params: list[Any]) -> set[str]:
        return {
            spelling
            for param in params
            if param.param_type_name == "option"
            and not param.is_flag
            and not param.count
            for spelling in param.opts
        }

    value_options = sorted(value_options_of(list(root.params)))
    # Options a subject takes with a value that the root does not (the structured
    # input file), so the word after one is not read as the directory or a subject.
    subject_value_options = sorted(
        value_options_of(subject_params) - set(value_options)
    )
    # Options that name the source somewhere other than the directory, and the document
    # option that can: a scan that has one keeps the variable as the name of its
    # directory instead of being given a PATH argument.
    other_source_options = sorted(
        {
            spelling
            for param in subject_params
            if param.param_type_name == "option"
            and param.name in SCAN_OTHER_SOURCE_PARAMETERS
            for spelling in param.opts
        }
    )
    all_options = sorted(
        {
            spelling
            for param in [*root.params, *subject_params]
            if param.param_type_name == "option"
            for spelling in (*param.opts, *param.secondary_opts)
            if spelling.startswith("--")
            # The wrapper has no shell of its own to install into: forwarded, this
            # one would run in a throwaway container.
            and spelling != "--install-completion"
        }
    )
    stdin_readers = _stdin_readers(root, STDIN_READING_COMMANDS)

    return WrapperContract(
        subcommands=subcommands,
        scan_subjects=scan_subjects,
        scan_subject_value_options=tuple(subject_value_options),
        scan_other_source_options=tuple(other_source_options),
        root_options=tuple(all_options),
        sandbox_subcommands=tuple(
            name
            for name, command in commands.items()
            if "--sandbox" in options_of(name, command)
        ),
        root_value_options=tuple(_value_options(root)),
        option_subcommands=tuple(forwarded),
        dash_o_subcommands=tuple(
            name
            for name, command in commands.items()
            if name not in CONTAINER_MODE_SUBCOMMANDS and "-o" in _tree_options(command)
        ),
        stdin_readers=stdin_readers,
        stdin_conditions=_stdin_conditions(root, stdin_readers, STDIN_CONDITIONS),
        runner_order=tuple(rac._OCI_RUNNER_CANDIDATES),
        build_targets=tuple(sorted(target.value for target in BuildTarget)),
        image_name_pattern=rac._IMAGE_NAME_PATTERN.pattern,
        refusal_exit=rac._WRAPPER_REFUSAL_EXIT,
        usage_error_exit=ASH_EXIT_USAGE_ERROR,
        ci_runner_markers=tuple(rac.RUNNER_MARKERS_ON_ARGV),
        group_leaf_takers=_group_leaf_takers(commands),
    )


def _leaves(command: Any) -> dict[str, Any]:
    """The commands registered under *command*, none for a command that is no group."""
    return getattr(command, "commands", None) or {}


def _is_spelling_group(group: str, command: Any, commands: dict[str, Any]) -> bool:
    """Whether *group* is a noun that has top-level spellings among its commands.

    ``results`` is one: ``results report``, ``results merge`` and ``results inspect``
    are also commands of the top level, and ``results diff`` and ``results trend``
    stand beside them with no top-level spelling. ``scan`` is not (its subjects are
    never commands of the top level), nor is a group in :data:`OPTION_ROUTING_GROUPS`,
    which takes what its one command takes, nor a group none of whose commands is also
    a top-level command (``config``).
    """
    return (
        group != "scan"
        and group not in OPTION_ROUTING_GROUPS
        and any(leaf in commands for leaf in _leaves(command))
    )


def _own_leaf_commands(commands: dict[str, Any]) -> dict[str, Any]:
    """The commands of the groups with top-level spellings that have none themselves.

    ``results diff`` and ``results trend``, by their own names (``diff``, ``trend``):
    no release had them at the top level, so no top-level command carries what they
    take, and the option tables list them under their own leaf. A taker is named by its
    leaf alone, so two different commands of two groups under one leaf would be read as
    one command: that is a ValueError, not a silent merge.
    """
    found: dict[str, Any] = {}
    for group, command in commands.items():
        if not _is_spelling_group(group, command, commands):
            continue
        for leaf, leaf_command in _leaves(command).items():
            if leaf in commands:
                continue
            if leaf in found and found[leaf] is not leaf_command:
                raise ValueError(
                    f"two groups each have a command named {leaf!r} that is not at "
                    "the top level, and the wrapper tables name a taker by its leaf "
                    "alone"
                )
            found[leaf] = leaf_command
    return found


def _group_leaf_takers(commands: dict[str, Any]) -> tuple[str, ...]:
    """``group:leaf=taker`` for every command under a group that has a taker.

    A group in :data:`OPTION_ROUTING_GROUPS` takes what its one command takes, and
    its table name is the group's own. A group with top-level spellings among its
    commands (``results``) has a taker for each command of its own, named by the
    command's leaf: ``results report`` takes what ``report`` takes, and ``results
    diff``, which has no top-level spelling, is listed in the option tables under
    ``diff`` (:func:`_own_leaf_commands`). A group none of whose commands has a taker
    is left out: the tables give it no options, and the wrapper puts nothing after it.
    """
    pairs: list[str] = []
    for group, command in commands.items():
        if group in OPTION_ROUTING_GROUPS:
            leaf = OPTION_ROUTING_GROUPS[group]
            if leaf in _leaves(command):
                pairs.append(f"{group}:{leaf}={group}")
        elif _is_spelling_group(group, command, commands):
            pairs.extend(f"{group}:{leaf}={leaf}" for leaf in _leaves(command))
    return tuple(pairs)
