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
code is unchanged. A scan with no subject and an option that names an image or a
remote repository (``--image``, ``--image-archive``, ``--image-layout``,
``--source-git``) prints nothing, by ``ash scan [options]`` or by bare
``ash [options]``: an image or a clone is a subject of its own, and either line's
``ash scan fs <path>`` would scan a directory instead.

The variables that name what a subject scans when no argument does (``ASH_SOURCE_DIR``
for ``fs``, ``ASH_WORKSPACE`` and ``ASH_WORKSPACE_CONFIG`` for ``workspace``) are told
the same way, once for each variable the scan reads. A scan that was given the
argument prints none, and neither does a form with no subject, whose own line already
names the subject. ``ASH_SOURCE_DIR`` is not told when a ``--cli-json-input`` document
is named either: a caller that cannot give a PATH beside a document (the container run
of ``./ash``) hands the directory over in the variable. ``ash config`` reads
``ASH_SOURCE_DIR`` for its own option and is not touched.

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


def warn_if_legacy_scan_form(
    ctx: Any, workspace: str | None = None, *, other_subject: bool = False
) -> None:
    """Warn when the scan about to run was not reached through ``ash scan <subject>``.

    *workspace* is the workspace file the scan was given, from ``--workspace`` or from
    ASH_WORKSPACE. A scan that has one is a workspace scan, whichever of the two
    subject-less forms reached it, and the one line it prints names the subject that
    replaces both.

    *other_subject* is true when an option names what is scanned in place of a
    directory: an image (``--image``, ``--image-archive``, ``--image-layout``) or a
    remote repository (``--source-git``). Such a scan prints nothing, reached by
    ``ash scan`` or by bare ``ash``, since either line's ``ash scan fs <path>`` would
    scan a directory instead.
    """
    if ctx.meta.get(SCAN_NOUN_META) is not None:
        return
    if workspace is not None:
        warn_deprecated(WORKSPACE_WITHOUT_SUBJECT_LINE)
    elif other_subject:
        return
    elif ctx.meta.get(SCAN_FORM_META) == "scan":
        warn_deprecated(SCAN_WITHOUT_SUBJECT_LINE)
    else:
        warn_deprecated(BARE_ASH_LINE)
