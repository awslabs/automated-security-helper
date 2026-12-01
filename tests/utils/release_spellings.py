# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What a page, a template or a plugin names that ASH 3.8 does not read, and since when.

Four tests hold the docs and the agent plugins to the command spellings of the release
they pin (tests/unit/test_version_template_release_spellings.py,
test_docs_pinned_pages_spelling.py, test_docs_site_release_spellings.py and
test_agent_plugin_scan_spellings.py), and a fifth reads the deprecated ones
(test_docs_no_legacy_spellings.py). Each used to carry its own copy of the pattern, the
release threshold and the verb list, so a verb added to one copy never reached the
others. They import this module, and test_version_template_release_spellings.py holds
it to scripts/version_template_manager.py, which keeps its own list of what to rewrite.
The spellings 3.9 adds for choosing the scanners (``SELECTION_SPELLINGS_ADDED``) are
listed here once too, for the check that no page pinned to an earlier release names
one, in prose or in code.

The patterns read a command the way a shell and a list of arguments write it:
``ash scan fs .``; ``ash \\`` with ``scan fs .`` on the next line; and
``["ash", "scan", "fs", "."]``, which may put each item on a line of its own.
"""

from __future__ import annotations

import re

from automated_security_helper.interactions.wrapper_contract import contract

#: The first release whose CLI reads the spellings below: ``ash scan fs``,
#: ``ash results <verb>``, ``ash container build``, and the scanner options
#: ``--only-scanners`` and ``--add-scanners``.
SUBJECTS_RELEASE = (3, 9, 0)

#: The tables the wrappers carry, read from this tree's CLI. The subjects and the
#: options that take a value below come from it, so one that a later change adds is
#: read as soon as the CLI has it, and no list here can drift from the command it
#: describes.
_CLI = contract()

#: What ``ash scan`` takes as a subject in this tree, in the CLI's own order: ``fs`` and
#: ``workspace``. 3.9 routes the scan to a subject wherever the options stand (``ash
#: scan --mode container fs``). ``workspace`` is no subject in 3.8, so a page pinned to
#: 3.8 must not name it as one. A workspace is ``ash scan --workspace FILE`` there, and
#: a render for 3.8 writes it that way (scripts/version_template_manager.py).
SCAN_SUBJECTS = _CLI.scan_subjects

#: What ``ash scan`` will take once the image and remote-repository scans have a
#: subject (``image``, ``git``). No release registers either, and ``ash scan image`` is
#: refused as no subject, so a text that names one gives its reader a command that is
#: not there, whatever release it pins. NEWER_SPELLING reads them beside the subjects,
#: and SUBJECTLESS_SCAN, which counts a scan with no subject the CLI registers, counts a
#: scan that names one.
PLANNED_SCAN_SUBJECTS = ("image", "git")

#: The commands 3.9 moved under ``ash results`` that 3.8.0 has as top-level commands
#: (``ash report``, ``ash merge``, ``ash inspect``). A page that pins 3.8 spells them that
#: way, and a render for 3.8 writes it.
RESULTS_VERBS_MOVED = ("report", "merge", "inspect")

#: The commands 3.9 added under ``ash results``. 3.8.0 has neither of them, and no
#: release has had either as a top-level command (``ash diff``, ``ash trend``), so there
#: is no older spelling to write. A page that pins a release before 3.9 cannot name them
#: at all, in either form, and the render leaves them as they are.
RESULTS_VERBS_ADDED = ("diff", "trend")

#: Every command under ``ash results`` in 3.9.
RESULTS_VERBS = (*RESULTS_VERBS_MOVED, *RESULTS_VERBS_ADDED)

#: What separates two words of one command: blanks, a backslash that ends a line (a
#: blank must still stand beside it: ``ash\`` and ``scan`` on the next line are one
#: word), or the quotes and comma between two items of a list of arguments, which may
#: put each item on a line of its own.
WORD_GAP = r"""(?:(?:\\\r?\n)*[ \t](?:[ \t]|\\\r?\n)*|["'][ \t]*,\s*["'])"""

_SUBJECTS = "|".join(map(re.escape, (*SCAN_SUBJECTS, *PLANNED_SCAN_SUBJECTS)))
_REGISTERED_SUBJECTS = "|".join(map(re.escape, SCAN_SUBJECTS))
_VERBS = "|".join(RESULTS_VERBS)
_ADDED_VERBS = "|".join(RESULTS_VERBS_ADDED)

#: How a command names ASH: ``ash``, ``ashv3`` (the name the pre-commit hooks install),
#: or ``./ash``, the container wrapper at the root of a checkout, which passes the rest
#: of the command to the ASH inside the container and so takes the spellings of the
#: release it ships with. Not the end of a longer name (``dash``, ``flash``), and not
#: another path that ends in ``ash`` (``../ash``, ``/usr/local/bin/ash``). The manager
#: reads the same words (``_ASH_COMMAND`` in scripts/version_template_manager.py), and
#: tests/unit/test_version_template_release_spellings.py holds the two together. The
#: group captures nothing, so ``findall`` on a pattern built with it still returns
#: whole matches (tests/unit/test_docs_site_release_spellings.py reads one that way).
_ASH_WORD = r"(?<![\w./-])(?:\./ash|ash(?:v3)?)"

#: What can stand in a word of a command: not a blank, a quote, a shell operator, a
#: backslash or the backtick that closes a code span.
_WORD_CHARACTER = r"""[^\s"'`;&|()<>\\]"""

#: The spellings of the options that take a value, as the CLI declares them. The word
#: after one of them is its value, whatever that word looks like (``--source-dir fs``
#: scans a directory named ``fs``), and the word after any other option is not.
_VALUE_OPTIONS = sorted({*_CLI.root_value_options, *_CLI.scan_subject_value_options})
_VALUE_OPTION = "|".join(map(re.escape, _VALUE_OPTIONS))

#: The value of an option that is typed with a gap after it: a quoted string, or a word.
_OPTION_VALUE = rf"""(?:"[^"\n]*"|'[^'\n]*'|{_WORD_CHARACTER}+)"""

#: One option of an ``ash scan`` command, with its value when it takes one and has it
#: after a gap: ``--mode container``, ``--mode=container``, ``--offline``. An option
#: that takes a value and is typed bare is read together with its value, so the word
#: after it is never taken for a subject.
_SCAN_OPTION = (
    rf"(?:(?:{_VALUE_OPTION})(?![\w=-]){WORD_GAP}{_OPTION_VALUE}"
    rf"|(?!(?:{_VALUE_OPTION})(?![\w=-]))-{_WORD_CHARACTER}+)"
)

#: The options between ``scan`` and its subject, each after a gap. 3.9 routes the scan
#: to the first word that is neither an option nor an option's value (``ash scan --mode
#: container fs``).
_SCAN_OPTIONS = rf"(?:{WORD_GAP}{_SCAN_OPTION})*"


def _command_step(ends_at: str) -> str:
    """The pattern for one step along the rest of a command: a backslash that ends a
    line, the quotes and comma between two items of a list of arguments (which may put
    each item on a line of its own), or a character that is none of ``ends_at``. Each
    position reads as exactly one of the three, so a search along the command never
    reads the same text two ways."""
    gap = r"""["'][ \t]*,\s*["']"""
    return rf"(?:\\\r?\n|{gap}|(?!\\\r?\n)(?!{gap})[^{ends_at}])"


#: A step along a command that ends at a newline, or at the backtick that closes the
#: code span around it.
_STEP_OF_THE_COMMAND = _command_step(r"\n`")

#: The same, ending at a shell operator that starts another command as well.
_STEP_OF_THE_SHELL_COMMAND = _command_step(r"\n;&|`)\]")

#: A spelling that ASH 3.8 does not read. ``ash diff`` and ``ash trend`` are in it
#: although no release has them: a page beside a pin before 3.9 that names one gives
#: its reader a command that is not there, and the older spelling of ``ash results
#: diff`` that a render could write instead does not exist. The subject of a scan is
#: read after the options of the scan as it is right after ``scan``.
NEWER_SPELLING = re.compile(
    rf"{_ASH_WORD}{WORD_GAP}(?:"
    rf"scan{_SCAN_OPTIONS}{WORD_GAP}(?:{_SUBJECTS})(?![\w-])"
    rf"|results{WORD_GAP}(?:{_VERBS})(?![\w-])"
    rf"|(?:{_ADDED_VERBS})(?![\w-])"
    rf"|container{WORD_GAP}build(?![\w-])"
    r")"
)

#: The scanner-selection options ASH 3.8 does not read. It has ``--scanners``, which 3.9
#: deprecates in favor of these two.
NEWER_OPTION = re.compile(r"(?<![\w-])--(?:only|add)-scanners(?![\w-])")

#: The same two options, inside an ``ash scan`` command: where a sentence that names a
#: flag says the flag, whatever release the page pins, only a command is a spelling. The
#: command goes on after a backslash at the end of a line, with either kind of line end,
#: and from one item of a list of arguments to the next, which may be on a line of its
#: own.
NEWER_SCANNER_FLAG = re.compile(
    rf"{_ASH_WORD}{WORD_GAP}scan(?![\w-]){_STEP_OF_THE_SHELL_COMMAND}*?"
    r"(?<![\w-])--(?:only|add)-scanners(?![\w-])"
)

#: Every spelling ASH 3.9 adds for choosing the scanners, which 3.8 does not read: the
#: two options above; the option container mode hands the operator's selection to the
#: scan inside with; and the config keys, ``precommit.only_scanners`` and
#: ``precommit.add_scanners`` (a YAML example writes them bare, under ``precommit:``)
#: and the operator's ``default_scanners``. A page pinned to a release before 3.9 names
#: none of them: a template gives the text that does to 3.9 and later with a release
#: section, which a render for an earlier release leaves out
#: (scripts/version_template_manager.py). Measured at the v3.8.0 tag: ``git grep -c -E``
#: with these spellings over automated_security_helper finds nothing there, and the
#: same command for ``exclude_scanners`` finds it in three files.
#: tests/unit/test_version_template_release_sections.py holds each entry to an option
#: or a config key of this tree, so the list cannot name what the code does not have.
SELECTION_SPELLINGS_ADDED = (
    "--only-scanners",
    "--add-scanners",
    "--require-scanner-selection",
    "precommit.only_scanners",
    "precommit.add_scanners",
    "only_scanners",
    "add_scanners",
    "default_scanners",
)

#: Any of them, in prose and in code alike, the dotted names code reads them by
#: included: ``cfg.precommit.only_scanners`` and ``settings.default_scanners`` name a
#: key 3.8 does not have as much as the bare key does, and 3.8 has no attribute of
#: these names that a dot could mark. Not after a word character or a hyphen, so not
#: the end of a longer name (``my_only_scanners``), and not before one, so not the start
#: of one (``--add-scanners-file``); not the link anchor ``#default-scanners``, which is
#: written with a hyphen. A dotted key such as ``precommit.only_scanners`` is one match
#: because a search takes the leftmost one, which starts at ``precommit``. No spelling
#: is the start of another, so the order of the alternatives changes no match today;
#: they are tried longest first so that one added later as the start of another
#: (``precommit`` beside ``precommit.only_scanners``) cannot cut the longer one short.
_ADDED_LONGEST_FIRST = sorted(SELECTION_SPELLINGS_ADDED, key=len, reverse=True)
NEWER_SELECTION_SPELLING = re.compile(
    r"(?<![\w-])(?:" + "|".join(map(re.escape, _ADDED_LONGEST_FIRST)) + r")(?![\w-])"
)

#: ``ash scan`` with no subject the CLI registers: the spelling 3.9 deprecates. That
#: includes ``ash scan --workspace FILE``, and a scan that names another workspace
#: option (``--workspace-config``): 3.9 has the workspace subject, ``ash scan workspace
#: FILE``. A subject after the options is still the scan's subject (``ash scan --mode
#: container fs``), and a scan that names a subject no release has yet (``ash scan
#: image``) has none. The image and remote-repository forms keep their option spellings
#: until their subjects exist, so a command that names one of their options
#: (``--image``, the ``--image-archive`` and ``--image-layout`` that start with it, or
#: ``--source-git``) is not this, however many lines the command takes. 3.8 has no
#: workspace subject, so a text pinned to 3.8 is read with NEWER_SPELLING instead, which
#: takes ``ash scan --workspace FILE``.
SUBJECTLESS_SCAN = re.compile(
    rf"{_ASH_WORD}{WORD_GAP}scan(?![\w-])"
    rf"(?!{_SCAN_OPTIONS}{WORD_GAP}(?:{_REGISTERED_SUBJECTS})(?![\w-]))"
    rf"(?!{_STEP_OF_THE_COMMAND}*--(?:image|source-git))"
)


def release_tuple(version: str) -> tuple[int, int, int]:
    """``3.8.0`` or ``v3.8.0`` as ``(3, 8, 0)``."""
    major, minor, patch = (int(part) for part in version.lstrip("v").split(".")[:3])
    return major, minor, patch
