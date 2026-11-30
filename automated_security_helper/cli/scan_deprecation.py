# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The deprecation lines for the scan spellings that the scan subjects replace.

Three spellings run the same scan as ``ash scan fs <path>`` and are removed in ASH
v4.0: bare ``ash [options]``, ``ash scan [options]`` with no subject, and
``--source-dir`` as the way to name the directory, on the command line or as the
``source_dir`` key of a ``--cli-json-input`` document. A workspace scan reached
without its subject (``ash --workspace <file>``, ``ash scan --workspace <file>``) is
the same kind of spelling and is told ``ash scan workspace <file>`` instead. Each
prints one line to stderr, as ``ash dependencies install --tool <old name>`` does, so
a script that parses stdout is not handed a line it has never seen, and the exit
code is unchanged.

The variables that name what a subject scans when no argument does (``ASH_SOURCE_DIR``
for ``fs``, ``ASH_WORKSPACE`` and ``ASH_WORKSPACE_CONFIG`` for ``workspace``) are told
the same way, once for each variable the scan reads. A scan that was given the
argument prints none, and neither does a form with no subject, whose own line already
names the subject. ``ASH_SOURCE_DIR`` is not told when a ``--cli-json-input`` document
is named either: a caller that cannot give a PATH beside a document (the container run
of ``./ash``) hands the directory over in the variable. ``ash config`` reads
``ASH_SOURCE_DIR`` for its own option and is not touched.

A deprecated option spelling (``--scanners``, or ``ASH_SCANNERS`` for it) is told
by :func:`warn_deprecated_option`, with its row's line from
``cli.list_parameters.DEPRECATED_OPTION_SPELLINGS``, once per invocation however
many times the scan reads the spelling.

Kept apart from ``cli.scan`` and ``cli.scan_group`` because both need it and
neither may import the other's heavy parts; this module imports nothing at module
scope beyond the standard library.
"""

from __future__ import annotations

from typing import Any

#: ``ctx.meta`` key set to the subject (``"fs"``) when the scan was reached by name.
SCAN_NOUN_META = "ash.scan_noun"
#: ``ctx.meta`` key set to ``"scan"`` when ``ash scan`` was given with no subject.
SCAN_FORM_META = "ash.scan_form"
#: ``ctx.meta`` key holding the deprecated option lines this invocation printed.
WARNED_OPTIONS_META = "ash.warned_option_lines"

REMOVAL = "ASH v4.0"

BARE_ASH_LINE = (
    "`ash` without a subcommand runs a scan; that form is deprecated and will be "
    f"removed in {REMOVAL}. Use `ash scan fs <path>`."
)
SCAN_WITHOUT_SUBJECT_LINE = (
    "`ash scan` without a subject is deprecated and will be removed in "
    f"{REMOVAL}. Use `ash scan fs <path>`."
)
SOURCE_DIR_LINE = (
    "`--source-dir` is deprecated and will be removed in "
    f"{REMOVAL}. Give the directory as the argument: `ash scan fs <path>`."
)
#: ``--source-dir`` given by a ``--cli-json-input`` document, whose keys are the
#: parameters' names and long flags: the replacement there is the ``path`` key.
SOURCE_DIR_KEY_LINE = (
    "`source_dir` in a --cli-json-input document is deprecated and will be removed "
    f"in {REMOVAL}, as `--source-dir` is. Name the directory with the `path` key, "
    "the argument of `ash scan fs <path>`."
)
#: A workspace scan reached with no subject: ``ash --workspace <file>`` and ``ash scan
#: --workspace <file>``. The form is named, not the option, because the workspace file
#: can come from ASH_WORKSPACE as well, and every spelling is replaced by the subject.
WORKSPACE_WITHOUT_SUBJECT_LINE = (
    "A workspace scan without the `workspace` subject is deprecated and will be "
    f"removed in {REMOVAL}. Use `ash scan workspace <file>`."
)
#: ``ASH_SOURCE_DIR`` naming the directory of an ``ash scan fs`` that was given no PATH
#: argument and no ``--cli-json-input`` document. Scoped to the scan: ``ash config``
#: keeps reading the variable.
SOURCE_DIR_VARIABLE_LINE = (
    "`ASH_SOURCE_DIR` as the directory of a scan is deprecated and will be removed in "
    f"{REMOVAL}. Give the directory as the argument: `ash scan fs <path>`."
)
#: ``ASH_WORKSPACE`` naming the file of an ``ash scan workspace`` given no FILE.
WORKSPACE_VARIABLE_LINE = (
    "`ASH_WORKSPACE` as the workspace file of a scan is deprecated and will be removed "
    f"in {REMOVAL}. Give the file as the argument: `ash scan workspace <file>`."
)
#: ``ASH_WORKSPACE_CONFIG`` naming the policy file of an ``ash scan workspace`` that was
#: given no ``--workspace-config``.
WORKSPACE_CONFIG_VARIABLE_LINE = (
    "`ASH_WORKSPACE_CONFIG` is deprecated and will be removed in "
    f"{REMOVAL}. Give the policy file with `--workspace-config <path>`."
)


def warn_deprecated(message: str) -> None:
    """Print ``Deprecated: <message>`` to stderr, once per call."""
    from automated_security_helper.utils.console import ash_console
    from automated_security_helper.utils.log import escape_markup
    from automated_security_helper.utils.ui_theme import rich_theme

    ash_console(stderr=True, theme=rich_theme()).print(
        f"[bold yellow]Deprecated:[/bold yellow] {escape_markup(message)}",
        highlight=False,
    )


def warn_deprecated_option(ctx: Any, line: str) -> None:
    """Print ``Deprecated: <line>`` once per invocation.

    *line* is the ``line`` of a row of
    ``cli.list_parameters.DEPRECATED_OPTION_SPELLINGS``. However many times the
    scan reads the spelling, the line prints once: the lines already printed are
    kept in ``ctx.meta`` under :data:`WARNED_OPTIONS_META`. click shares that dict
    with every context nested in one invocation, so a second read in the same
    command prints nothing more, and the next invocation starts with none
    printed. A module-level set would last as long as the process, across the
    CliRunner invocations of one test session and the calls the MCP server
    handles. The scan body that calls this never runs under ``--help``, shell
    completion or ``--generate-cli-skeleton``, so none of them prints the line.
    """
    printed = ctx.meta.setdefault(WARNED_OPTIONS_META, set())
    if line in printed:
        return
    printed.add(line)
    warn_deprecated(line)


def warn_if_legacy_scan_form(ctx: Any, workspace: str | None = None) -> None:
    """Warn when the scan about to run was not reached through ``ash scan <subject>``.

    *workspace* is the workspace file the scan was given, from ``--workspace`` or from
    ASH_WORKSPACE. A scan that has one is a workspace scan, whichever of the two
    subject-less forms reached it, and the one line it prints names the subject that
    replaces both.
    """
    if ctx.meta.get(SCAN_NOUN_META) is not None:
        return
    if workspace is not None:
        warn_deprecated(WORKSPACE_WITHOUT_SUBJECT_LINE)
    elif ctx.meta.get(SCAN_FORM_META) == "scan":
        warn_deprecated(SCAN_WITHOUT_SUBJECT_LINE)
    else:
        warn_deprecated(BARE_ASH_LINE)
