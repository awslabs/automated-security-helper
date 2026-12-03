# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``Invoke-ASH`` matches the words of ``-AshArgs`` as ``./ash`` does.

PowerShell's comparison operators (``-eq``, ``-ne``, ``-in``, ``-notin``,
``-contains`` and ``-notcontains``, each also with a ``c`` or ``i`` prefix) compare
strings with the culture. The culture ignores control and format characters, so
``scan`` followed by U+200B equals ``scan`` and ``--sandbox`` followed by ESC equals
``--sandbox``: a word typed with a hidden character in it would be read as a command,
a scan subject or an option that it is not. ``./ash`` compares those words byte for
byte, so such a word names nothing there. ``Invoke-ASH`` matches every word of
``-AshArgs`` that names a command, a scan subject or an option through
``Test-AshWordIn``, which compares ordinally, and compares none of them with an
operator.

These tests read ``utils/ash_helpers.ps1`` as text, outside the blocks the table
generator writes, and need no PowerShell. The tests that run the wrapper are in
``test_powershell_wrapper_matches_ash.py``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPERS = REPO_ROOT / "utils" / "ash_helpers.ps1"

#: The lines that open and close a block the table generator writes.
_BEGIN_GENERATED = re.compile(r"\s*# BEGIN generated:")
_END_GENERATED = re.compile(r"\s*# END generated:")

#: PowerShell's operators that compare strings with the culture: -eq, -ne, -in,
#: -notin, -contains and -notcontains, each also with a ``c`` or ``i`` prefix. The
#: ``c`` forms are case-sensitive and still compare with the culture. The pattern
#: operators (-like, -match, -replace) are not among them.
_CULTURE_OPERATOR = re.compile(
    r"(?<![\w-])-[ci]?(?:eq|ne|in|notin|contains|notcontains)(?![\w-])", re.IGNORECASE
)

#: The operands that stand for a word of -AshArgs, or for the words themselves: the
#: variable of each walk over the words; the list of them, or one of them by its
#: index; a word of the arguments handed on; a word with the text from its ``=`` on
#: cut off; and a dash with a letter of a word.
_WORD_OPERANDS = (
    r"\$(?:word|argWord|letter)",
    r"\$(?:ashArgWords|forwardedAshArgs)(?:\[[^\]]*\])?",
    r"@\(\$ashArguments\)\[[^\]]*\]",
    r"\(\$word\s+-[ci]?replace\s[^()]*\)",
    r"\('-'\s*\+\s*\$word\[[^\]]*\]\)",
)
_A_WORD = "(?:" + "|".join(_WORD_OPERANDS) + ")"

#: A pipeline of the words into a script block, whose ``$_`` is one of them.
_PIPED_WORDS = re.compile(
    r"\$(?:ashArgWords|forwardedAshArgs)\s*\|\s*"
    r"(?:Where|ForEach)-Object\s*\{([^{}]*)\}",
    re.IGNORECASE,
)

#: A test against $null compares no string.
_NULL_BEFORE = re.compile(r"\$null\s*$", re.IGNORECASE)
_NULL_AFTER = re.compile(r"\s*\$null\b", re.IGNORECASE)


def _helpers_text() -> str:
    return HELPERS.read_text(encoding="utf-8")


def _hand_written_lines(text: str) -> list[tuple[int, str]]:
    """The lines of ``text`` outside the generated blocks, each with its number.

    A block runs from the line with ``# BEGIN generated:`` to the one with
    ``# END generated:``, both included.
    """
    kept: list[tuple[int, str]] = []
    generated = False
    for number, line in enumerate(text.splitlines(), start=1):
        if _BEGIN_GENERATED.match(line):
            generated = True
        if not generated:
            kept.append((number, line))
        if _END_GENERATED.match(line):
            generated = False
    assert not generated, "a generated block is not closed"
    return kept


def _compares(text: str, operand: str) -> bool:
    """Whether a culture operator in ``text`` has an operand that matches ``operand``.

    A test against ``$null`` compares no string. An operand that goes on with ``.``,
    ``[`` or ``(`` is a property, an element or a call, such as the length of a word,
    and is not the word.
    """
    ends_with = re.compile(operand + r"\s*$", re.IGNORECASE)
    starts_with = re.compile(r"\s*" + operand + r"(?![\w.\[(])", re.IGNORECASE)
    for operator in _CULTURE_OPERATOR.finditer(text):
        before, after = text[: operator.start()], text[operator.end() :]
        if _NULL_BEFORE.search(before) or _NULL_AFTER.match(after):
            continue
        if ends_with.search(before) or starts_with.match(after):
            return True
    return False


def _compares_a_word(line: str) -> bool:
    """Whether a culture operator in ``line`` has a word of -AshArgs as an operand.

    The words are the ones ``_WORD_OPERANDS`` names, and ``$_`` in a script block the
    words are piped into.
    """
    if _compares(line, _A_WORD):
        return True
    return any(
        _compares(piped.group(1), r"\$_") for piped in _PIPED_WORDS.finditer(line)
    )


def _culture_compares_of_words(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """The lines of code that compare a word of -AshArgs with a culture operator.

    A comment compares nothing, the check reads one line at a time, and a word held
    under a name that ``_WORD_OPERANDS`` does not list is not found.
    """
    return [
        (number, line)
        for number, line in lines
        if not line.lstrip().startswith("#") and _compares_a_word(line)
    ]


def test_no_word_of_ash_args_is_compared_with_the_culture():
    """No line of the wrapper compares a word of -AshArgs with a culture operator.

    -ceq, -cin and the others still compare with the culture, so a word with a
    control or format character after it was equal to the word without it.
    """
    lines = _hand_written_lines(_helpers_text())
    # The wrapper's own lines, so a read that dropped them all cannot pass for clean.
    assert len(lines) > 1000, len(lines)
    found = _culture_compares_of_words(lines)
    assert found == [], found


#: Lines that compare a word of -AshArgs, or the words themselves, with a culture
#: operator, in each form the wrapper has used and in other spellings of an operator.
_CULTURE_COMPARES = (
    "if ($word -cin $ashSubcommands) {",
    "if ($argWord -cin @('--workspace', '--workspace-config')) {",
    "if ($letter -cin $ashRootValueOptions) {",
    "if ($word -ceq '--archive' -or $word -clike '--archive=*') {",
    "$noColor = ($ashArgWords -ccontains '--no-color')",
    "if ($ashArgWords[$i] -ceq '--sandbox') {",
    "if ($forwardedAshArgs[$i] -cne '--archive') {",
    "if ($ashSubcommands -ccontains $word) {",
    "if ('--force' -cin $ashArgWords) {",
    "if (($word -creplace '=.*$', '') -cin $ashScanNoMountedPathOptions) {",
    "if (('-' + $word[$at]) -cin $ashRootValueOptions) {",
    "$forwardedAshArgs = @($ashArgWords | Where-Object { $_ -cnotin $wrapperWords })",
    "if ($ok -and @($ashArguments)[$sandboxOffAt] -cin $ashScanSubjects) {",
    "if ($word -eq 'scan') {",
    "if ($word -IN $ashSubcommands) {",
)

#: Lines that do not: a call of the helper, a variable that is not a word of
#: -AshArgs, a pattern operator, a test against $null, a property of a word, a
#: variable that only starts with the name of one, the items of another list, and a
#: comment.
_NOT_CULTURE_COMPARES = (
    "if (Test-AshWordIn $word $ashSubcommands) {",
    "if ($subcommand -cin $ashOptionGroups) {",
    "if ($word -cmatch '^-[^-].') {",
    "if ($word -clike '--archive=*') {",
    "$head = $word -creplace '=.*$', ''",
    "if ($null -ne $word) {",
    "if ($word -ne $null) {",
    "$skipValue = ($at + 1 -eq $word.Length)",
    "if ($token.Start -eq $wordEnd) {",
    "if ($tokenType -in @('NewLine', 'LineContinuation')) {",
    "return @($e | Where-Object { -not (& $isTypedArgument $_) }).Count -eq 0",
    "@($line -split ',' | Where-Object { $_ -ne '' })",
    "if ([string]::Equals($word, 'scan', [System.StringComparison]::Ordinal)) {",
    "# if ($word -cin $ashSubcommands) {",
)


def test_the_check_finds_a_culture_compare_and_passes_the_helper():
    """Each form of comparison the wrapper has used is found, and a call of the
    helper and the lines that compare no word are not. The generated blocks are left
    out of what the check reads, and the lines keep their numbers."""
    for line in _CULTURE_COMPARES:
        assert _culture_compares_of_words([(1, line)]) == [(1, line)], line
    for line in _NOT_CULTURE_COMPARES:
        assert _culture_compares_of_words([(1, line)]) == [], line
    text = (
        "if ($word -cin $ashSubcommands) {\n"
        "    # BEGIN generated: ps1-completion (scripts/generate_wrapper_tables.py)\n"
        "    if ($word -cin $valueOptions) {\n"
        "    # END generated: ps1-completion\n"
        "if ($word -cin $ashRootValueOptions) {\n"
    )
    outside = _hand_written_lines(text)
    assert [number for number, _ in outside] == [1, 5], outside
    assert [number for number, _ in _culture_compares_of_words(outside)] == [1, 5]


def test_the_words_are_matched_through_one_helper():
    """``Test-AshWordIn`` is defined once, and the lines that match a word call it."""
    lines = _hand_written_lines(_helpers_text())
    definitions = [
        number for number, line in lines if "function Test-AshWordIn(" in line
    ]
    assert len(definitions) == 1, definitions
    calls = []
    for number, line in lines:
        code = line.lstrip()
        if "Test-AshWordIn " in code and not code.startswith(("#", "function ")):
            calls.append(number)
    # The wrapper matches a word of -AshArgs against a table or an option name on at
    # least 16 lines: the sandbox, workspace and wrapper-word passes, the walks for the
    # subcommand and for the scan subject, and the splice of --sandbox off.
    assert len(calls) >= 16, calls
