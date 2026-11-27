# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Utility functions for matching findings against suppression rules."""

import bisect
import codecs
import fnmatch
import re
import weakref
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, TypeVar

from automated_security_helper.models.core import (
    PACKAGE_SUPPRESSION_FIELDS,
    AshSuppression,
    IgnorePathWithReason,
    current_date,
    expiration_has_passed,
)
from automated_security_helper.utils.path_matching import (
    _path_pattern_matches,
    ignore_path_pattern,
    names_no_path,
)
from automated_security_helper.models.flat_vulnerability import FlatVulnerability
from automated_security_helper.utils.ash_lock import scan_receipts
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    open_in_scanned_tree,
)
from automated_security_helper.utils.suppression_frame import first_match
from automated_security_helper.utils.symbol_spans import SymbolResolver

# Regex patterns for inline suppression comments.
# Supported formats (hash-style for Python/Ruby/YAML/Shell):
#   # ash-ignore: RULE-ID [reason]
#   # ash-ignore-next-line: RULE-ID [reason]
# Supported formats (slash-style for JS/TS/Java/C#/Go):
#   // ash-ignore: RULE-ID [reason]
#   // ash-ignore-next-line: RULE-ID [reason]
# The blanks after the marker and after the rule id are spaces and tabs only,
# not ``\s``: ``\s`` matches a carriage return, and under the line-feed-only
# count a lone CR is inside the line, so ``# ash-ignore: R1\r...`` had its
# reason start after the CR (the text of the next CR-line, which ``_reason``
# then could not cut) and ``# ash-ignore:\rR1`` took ``R1`` from the next
# CR-line as its rule id. A directive ends at the CR either way, and the blank
# between the comment marker and the word is the same class: ``#\rash-ignore:``
# is a bare ``#`` on one CR-line and a directive-shaped text on the next, not a
# comment that holds a directive.
_HASH_INLINE_PATTERN = re.compile(
    r"#[ \t]*ash-ignore:[ \t]*(\S+)[ \t]*(.*)?$", re.IGNORECASE
)
_HASH_NEXT_LINE_PATTERN = re.compile(
    r"#[ \t]*ash-ignore-next-line:[ \t]*(\S+)[ \t]*(.*)?$", re.IGNORECASE
)
_SLASH_INLINE_PATTERN = re.compile(
    r"//[ \t]*ash-ignore:[ \t]*(\S+)[ \t]*(.*)?$", re.IGNORECASE
)
_SLASH_NEXT_LINE_PATTERN = re.compile(
    r"//[ \t]*ash-ignore-next-line:[ \t]*(\S+)[ \t]*(.*)?$", re.IGNORECASE
)

_INLINE_PATTERNS = [_HASH_INLINE_PATTERN, _SLASH_INLINE_PATTERN]
_NEXT_LINE_PATTERNS = [_HASH_NEXT_LINE_PATTERN, _SLASH_NEXT_LINE_PATTERN]

# The part of each pattern up to the rule id: where a directive can begin. The
# patterns end in ``(.*)?$``, so one match attempt reads to the end of the line,
# and an attempt per marker inside a string cost the line's length each. A
# marker is found with these, and the full pattern is tried only at a marker
# that lies outside every string (``_search_comment``).
_MARKER_OF = {
    _HASH_INLINE_PATTERN: re.compile(r"#[ \t]*ash-ignore:", re.IGNORECASE),
    _HASH_NEXT_LINE_PATTERN: re.compile(r"#[ \t]*ash-ignore-next-line:", re.IGNORECASE),
    _SLASH_INLINE_PATTERN: re.compile(r"//[ \t]*ash-ignore:", re.IGNORECASE),
    _SLASH_NEXT_LINE_PATTERN: re.compile(
        r"//[ \t]*ash-ignore-next-line:", re.IGNORECASE
    ),
}

# The characters that open and close a quoted string on one line: double, single
# or backtick quotes, a backslash escaping the next character. A quote that never
# closes on its line (an apostrophe in prose, say) is no string, so it hides
# nothing; nor does a quote glued to the word before it (``Bob's``, ``isn't``),
# unless that word is a string prefix (``f"..."``, ``rb'...'``).
_QUOTE_CHARACTERS = ('"', "'", "`")
_STRING_PREFIX_LETTERS = frozenset("rRbBfFuU")


def _is_word_character(character: str) -> bool:
    """What ``\\w`` matches in a ``str`` pattern: a letter, a digit or ``_``."""
    return character.isalnum() or character == "_"


def _opens_a_string(line: str, index: int) -> bool:
    """Whether the quote at ``index`` can open a string.

    A quote glued to the end of a word is an apostrophe, not a delimiter: in
    ``Description: Bob's bucket  # ash-ignore: X logging isn't needed`` (a YAML
    plain scalar with a comment) the two apostrophes once opened and closed a
    "string" that held the marker, and the directive, which the plain search
    found, went unseen with no warning: an existing suppression stopped working.
    So a quote preceded by a word character opens nothing, with one exception:
    the word is a string prefix of one or two letters from ``rRbBfFuU`` (Python's
    ``f"..."``, ``b'...'``, ``rb"..."`` and their spellings), itself at a word
    start, so ``f"# ash-ignore: X"`` is still a string and hides its marker.
    Three or more word characters before the quote, or a letter outside the set,
    is a word (``Bob``, ``isn``, ``it``), never a prefix. The walk back is at most
    three characters, so the check is constant per quote.
    """
    start = index
    while start > 0 and index - start < 3 and _is_word_character(line[start - 1]):
        start -= 1
    prefix = line[start:index]
    if not prefix:
        return True
    return len(prefix) <= 2 and all(c in _STRING_PREFIX_LETTERS for c in prefix)


def _is_between_word_characters(line: str, index: int) -> bool:
    """Whether the character at ``index`` has a word character on both sides.

    A quote there is an apostrophe inside a word (``it's``), which cannot end a
    string any more than it can open one (``_opens_a_string``): ``it's`` in a
    directive's reason closed a string opened before the marker, and hid it.

    A closer is the exception where a keyword or a ``_`` follows it
    (``_is_followed_by_what_follows_a_string``): ``"x"in env`` ends its string,
    and a quote read as an apostrophe there left the string open until a quote
    in the directive's reason, which put the marker inside it.
    """
    return (
        0 < index < len(line) - 1
        and _is_word_character(line[index - 1])
        and _is_word_character(line[index + 1])
    )


#: Words that follow a string literal directly in common languages (Python,
#: JavaScript, SQL and Visual Basic among them: ``"x"in env``,
#: ``'a'if cond else 'b'``, ``'a'or 'b'``, ``"a"As Text``), and so tell a closing
#: quote from an apostrophe: a word of prose rarely continues an apostrophe
#: with one of these (``it's``, ``don't``, ``rock'n'roll``). They are compared
#: without regard to case, since SQL and Visual Basic keywords are written in
#: any (``'x'OR 1=1``, ``"a"And b``). The list is not every language's: a
#: keyword missing from it leaves the quote read as an apostrophe. The same
#: case-blind compare reads a capitalized particle before a name (``d'Or``,
#: ``d'If``, ``l'As``) as a closer: the string ends there, and a marker later in
#: the same literal is read as a directive. That is the recorded trade-off of
#: matching SQL and Visual Basic keywords in any case.
_WORDS_AFTER_A_STRING = frozenset(
    {
        "in",
        "is",
        "or",
        "and",
        "not",
        "if",
        "else",
        "for",
        "of",
        "instanceof",
        "as",
        "then",
        "unless",
        "do",
    }
)
#: The longest of them, so the walk to the end of a word stops there.
_LONGEST_WORD_AFTER_A_STRING = max(map(len, _WORDS_AFTER_A_STRING))


def _is_followed_by_what_follows_a_string(line: str, index: int) -> bool:
    """Whether the text after the quote at ``index`` can follow a string literal.

    A keyword (``_WORDS_AFTER_A_STRING``, in any case) that ends at a non-word
    character or at the end of the line, or a ``_``: the suffix of a
    user-defined literal (``"abc"_s``). Called for a quote between two word
    characters, so
    ``line[index + 1]`` exists; the walk is at most one character past the
    longest keyword, so the check is constant per quote.
    """
    start = index + 1
    if line[start] == "_":
        return True
    end = start
    while (
        end < len(line)
        and end - start <= _LONGEST_WORD_AFTER_A_STRING
        and _is_word_character(line[end])
    ):
        end += 1
    return line[start:end].lower() in _WORDS_AFTER_A_STRING


def _quoted_spans(line: str) -> List[Tuple[int, int]]:
    """The ``[start, end)`` spans of the quoted strings in ``line``, left to right.

    A string opens at a quote character that ``_opens_a_string`` admits and
    closes at the next quote character of the same kind that no odd run of
    backslashes precedes and that is not between two word characters
    (``_is_between_word_characters``), unless what follows it is what follows a
    string (``_is_followed_by_what_follows_a_string``: ``"x"in env``,
    ``'a'or 'b'``, ``"abc"_s``); a quote with no such closer on the line
    opens nothing, and the scan goes on from the next character. That is what the regular
    expression this replaced found (the word-character rule added), but the
    expression was tried afresh at every quote in the line, and each attempt
    from a quote that never closes ran to the end of the line: a line of many
    escaped quotes (a scanned tree holds whatever its author wrote, and under
    the line-feed count a CR-only or minified file is one line) took time
    quadratic in its length. Here the closers of each kind are listed in one
    pass and the opener's scan consumes each one at most once, so the work is
    linear in the line.
    """
    # The positions at which a string of each kind can close: a quote that an
    # even run of backslashes precedes (within the string, a backslash escapes
    # the character after it, and the run cannot reach back past the opener,
    # which is a quote and not a backslash).
    closers: Dict[str, List[int]] = {quote: [] for quote in _QUOTE_CHARACTERS}
    backslashes = 0
    for index, character in enumerate(line):
        if character == "\\":
            backslashes += 1
            continue
        if (
            character in closers
            and backslashes % 2 == 0
            and (
                not _is_between_word_characters(line, index)
                or _is_followed_by_what_follows_a_string(line, index)
            )
        ):
            closers[character].append(index)
        backslashes = 0
    spans: List[Tuple[int, int]] = []
    next_closer = dict.fromkeys(_QUOTE_CHARACTERS, 0)
    index = 0
    while index < len(line):
        character = line[index]
        if character not in closers or not _opens_a_string(line, index):
            index += 1
            continue
        candidates = closers[character]
        pointer = next_closer[character]
        while pointer < len(candidates) and candidates[pointer] <= index:
            pointer += 1
        next_closer[character] = pointer
        if pointer == len(candidates):
            # No closer of this kind follows: the quote opens nothing.
            index += 1
            continue
        end = candidates[pointer] + 1
        spans.append((index, end))
        index = end
    return spans


def _search_comment(pattern: "re.Pattern[str]", line: str) -> Optional["re.Match[str]"]:
    """The first match of ``pattern`` in ``line`` that begins outside a quoted string.

    Every pattern starts with the comment marker (``#`` or ``//``), so a match
    inside a string literal is text that looks like a directive, not a comment:
    ``x = "# ash-ignore: B101"`` suppresses nothing. A marker inside a string
    never ends the search: the next one, if there is one, is looked at in turn.
    The spans are found once per line (``_quoted_spans``) and each marker is
    placed among them by bisection. Markers are found with the pattern's marker
    alone (``_MARKER_OF``), which stops where the marker does, and the full
    pattern, which reads to the end of the line, is tried only at a marker
    outside every string: a line of many markers inside many strings costs the
    line's length once, not once per marker.
    """
    marker = _MARKER_OF.get(pattern, pattern)
    starts: Optional[List[int]] = None
    ends: List[int] = []
    position = 0
    while True:
        candidate = marker.search(line, position)
        if candidate is None:
            return None
        if starts is None:
            spans = _quoted_spans(line)
            starts = [begin for begin, _ in spans]
            ends = [end for _, end in spans]
        start = candidate.start()
        # The spans are in order and do not overlap, so the only span that can
        # hold ``start`` is the last one that begins at or before it.
        within = bisect.bisect_right(starts, start) - 1
        if within < 0 or start >= ends[within]:
            match = pattern.match(line, start)
            if match is not None:
                return match
        position = start + 1


def _reason(match: "re.Match[str]") -> str:
    r"""The directive's reason: the text after its rule id, up to the line's end
    or the first carriage return, whichever comes first.

    Lines are split at line feeds alone (``find_inline_suppressions``), so a
    lone CR is inside a line, and the reason group (``(.*)?$``) ran past it: on
    a CR-only file the reason was the rest of the file, and the reason is copied
    into the SARIF justification of every finding the directive suppresses, so
    source text (a secret among it, say) landed in the results. The reason is
    cut at the first CR whatever the line numbering decides about it. The
    patterns' blanks after the rule id are spaces and tabs only, so a CR right
    after the rule id is the first character of the reason group and the cut
    leaves the default reason; with ``\s*`` there the CR was consumed before
    the group began and the next CR-line's text was the reason.
    """
    return (match.group(2) or "").split("\r", 1)[0].strip()


def _decode_source(data: bytes) -> str:
    """``data`` as text: UTF-32 or UTF-16 when it starts with that encoding's byte
    order mark, else UTF-8, with anything undecodable replaced.

    A source file saved as UTF-16 (a Windows editor's "Unicode") read as UTF-8
    is a NUL between every two characters, so no directive in it was ever found.
    A file with no byte order mark is read as UTF-8, as before: its encoding
    cannot be told from its bytes.
    """
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class InlineSuppression:
    """A suppression directive parsed from an inline source comment."""

    line_number: int
    """The source line that the suppression applies to."""
    rule_id: str
    reason: str


def matches_suppression(
    finding: FlatVulnerability,
    suppression: AshSuppression,
    symbol_resolver: Optional[SymbolResolver] = None,
    warned_engines: Optional[Set[str]] = None,
) -> bool:
    """Thin wrapper around ``AshSuppression.matches`` kept for backward compatibility.

    Prefer ``suppression.matches(finding)`` in new code. ``warned_engines`` is
    the scan's engine-owned warn-once set
    (``PluginContext.warned_unmatched_engines``).
    """
    return suppression.matches(finding, symbol_resolver, warned_engines)


def _rule_id_matches(finding_rule_id: Optional[str], suppression_rule_id: str) -> bool:
    """Check if the finding's rule ID matches the suppression rule ID."""
    if finding_rule_id is None:
        return False

    # Normalize to lowercase for OS-independent case-insensitive matching.
    # fnmatch.fnmatch is case-insensitive on macOS/Windows but case-sensitive
    # on Linux, so we force lowercase on both sides for consistent behavior.
    return fnmatch.fnmatch(finding_rule_id.lower(), suppression_rule_id.lower())


def file_path_matches(
    finding_file_path: Optional[str], suppression_file_path: str
) -> bool:
    """Check if the finding's file path matches the suppression file path pattern.

    Supports ``**`` as a recursive glob that matches zero or more directories,
    e.g. ``tests/**/*.py`` matches both ``tests/test_foo.py`` and
    ``tests/sub/test_bar.py``.

    The matcher ``AshSuppression.matches`` and ``IgnorePathWithReason`` use
    (``path_matching._path_pattern_matches``), so every reader of a pattern gives
    the same answer: case-sensitive, a backslash in the pattern a separator and
    one in the path part of a name, and ``""``, ``.``, ``./`` and ``.\\`` matching
    nothing.

    A pattern containing ``**`` goes to ``_recursive_glob_match``, which matches
    whole path components. Any other glob goes to ``fnmatchcase``, whose ``*`` is
    not stopped by a separator: ``fnmatch.translate("*")`` is ``(?s:.*)``, so
    ``src/*.py`` also matches ``src/sub/deep/a.py`` and a suppression written that
    way covers subdirectories too.

    A pattern with no glob character names a path, and (the bare-directory
    rule, issue #894) also the directory of that name: ``tests`` and ``tests/``
    both match every finding below ``tests/``, anchored at the start of the
    path, so a bare-directory suppression or ignore path no longer silently
    matches nothing.
    """
    return _path_pattern_matches(finding_file_path, suppression_file_path)


def ignore_path_matches(file_path: Optional[str], ignore_path: str) -> bool:
    """Whether ``file_path`` is under the global ignore path ``ignore_path``.

    ``file_path_matches``, with the pattern read as ``path_matching.
    ignore_path_pattern`` reads it: one ending in ``/`` names the directory and
    matches every path below it. Every place ASH matches an ignore path calls this,
    so they agree: dropping findings, the converters, detect-secrets, the
    exclusions the tree-walking scanners are given, and snyk-code's refusal.
    """
    return file_path_matches(file_path, ignore_path_pattern(ignore_path))


def _line_range_matches(
    finding: FlatVulnerability, suppression: AshSuppression
) -> bool:
    """Check if the finding's line range overlaps with the suppression line range.

    A suppression with ``line_start`` and no ``line_end`` is open-ended on
    purpose: it matches every finding from that line to the end of the file,
    including findings that do not exist yet. It does not mean "just this
    line". That is the documented contract; narrowing it would stop existing
    single-line suppressions from covering the range they cover today
    (tests/unit/config/test_open_ended_suppression_range.py pins it).
    """
    return suppression._line_range_matches(finding)


def should_suppress_finding(
    finding: FlatVulnerability,
    suppressions: List[AshSuppression],
    symbol_resolver: Optional[SymbolResolver] = None,
    where: str = "global_settings.suppressions",
    warned_engines: Optional[Set[str]] = None,
) -> Tuple[bool, Optional[AshSuppression]]:
    """
    Determine if a finding should be suppressed based on the suppression rules.

    Args:
        finding: The finding to check
        suppressions: List of suppression rules to check against
        symbol_resolver: Resolves ``symbol`` on a suppression to source spans.
            Without it, a suppression that sets ``symbol`` matches nothing.
        where: The list's location, which names an entry in a message
            (_has_expired).
        warned_engines: The scan's engine-owned warn-once set for fail-closed
            engine blocks (``PluginContext.warned_unmatched_engines``); without
            one the registry's no-engine fallback applies.

    Returns:
        A tuple of (should_suppress, matching_suppression)
    """

    def skip(index: int, suppression: AshSuppression) -> bool:
        location = f"{where}[{index}]"
        return _has_expired(suppression, location) or _has_unknown_keys(
            suppression, location
        )

    entries = list(suppressions)
    hit = first_match(
        finding,
        entries,
        symbol_resolver=symbol_resolver,
        warned_engines=warned_engines,
        skip=skip,
    )
    return (False, None) if hit is None else (True, entries[hit])


#: The entries _has_expired has warned about, by ``id()``. Weak, so the id a
#: collected entry leaves behind is never read as a later entry's.
_WARNED_UNREADABLE_EXPIRATION: "weakref.WeakValueDictionary[int, Any]" = (
    weakref.WeakValueDictionary()
)


def _has_expired(entry: IgnorePathWithReason, where: str) -> bool:
    """Whether ``entry`` no longer applies because its ``expiration`` has passed.

    The one rule for suppressions and ignore paths alike. ``expiration`` is a
    YYYY-MM-DD date compared with ``current_date()``, the host's local date, and
    the entry stops applying at the start of that day: on the expiration date
    itself it is already expired.

    A date that does not parse counts as expired, with a warning. A config file
    with one is refused when it loads, but a configuration kept from a results
    file keeps the date as written (utils/unknown_keys.py), and ``ash merge``
    applies that configuration to the shards' findings. For such an entry the
    safe reading is that it does not apply: an unapplied ignore path means more
    is scanned, not less.

    The messages name the entry by ``where``, its location, and not by its
    values: the date and the path are the file's data, and either can be a
    value read from the environment where the scan ran.

    Args:
        entry: The suppression or ignore path.
        where: Its location, such as ``global_settings.ignore_paths[0]``.
    """
    # Only None is "no expiry". An empty string kept from a results file is an
    # unreadable date (the load warns that the entry does not apply), so it goes
    # to the parse below and is left out with its warning.
    if entry.expires is None:
        return False
    try:
        expired = expiration_has_passed(entry.expires)
    except ValueError:
        # Once for an entry: should_suppress_finding asks about every entry for
        # every finding, so a warning per call wrote one line per finding for one
        # bad date. An entry of a configuration loaded again is a new object and
        # is warned about again.
        if _WARNED_UNREADABLE_EXPIRATION.get(id(entry)) is not entry:
            try:
                _WARNED_UNREADABLE_EXPIRATION[id(entry)] = entry
            except TypeError:
                pass  # not weak-referenceable: warned about on every call
            ASH_LOGGER.warning(
                f"Invalid expiration date format for {where}. Use YYYY-MM-DD; "
                "the entry is not applied."
            )
        return True
    if expired:
        ASH_LOGGER.debug(f"{where} has expired")
    return expired


def _has_unknown_keys(entry: IgnorePathWithReason, where: str) -> bool:
    """Whether ``entry`` came from a results file with a key it does not declare.

    A config file with such a key is refused when it loads, so only an entry
    kept from a stored config (utils/unknown_keys.py) gets here. It is never
    applied; the warning was logged when the results were loaded. Named by
    ``where``, its location, as in _has_expired.
    """
    if entry.has_unknown_keys:
        ASH_LOGGER.debug(
            f"Not applying {where}: it has keys this version of ASH does not know"
        )
        return True
    return False


#: The rule_id of a suppression that accepts an input a converter could not
#: convert (a FailedInputInfo whose kind is "input").
UNCONVERTED_INPUT_RULE = "ash-unconverted-input"


def accepting_unconverted_input(
    path: str,
    suppressions: Optional[Sequence[AshSuppression]],
    where: str = "global_settings.suppressions",
) -> Optional[AshSuppression]:
    """The suppression that accepts ``path`` as an unconverted input, or None.

    An entry accepts when its ``rule_id`` is :data:`UNCONVERTED_INPUT_RULE`
    exactly (case-insensitive; a glob written for finding suppressions grants
    nothing here, because this acceptance waives scan coverage rather than one
    finding) and its ``path`` pattern matches, read as
    ``AshSuppression.matches_path`` reads it. Only ``path``, ``reason`` and
    ``expiration`` take part: an expired entry, or one kept from a results file
    with unknown keys, accepts nothing (_has_expired, _has_unknown_keys).

    Only the operator's entries accept. An entry a delivered tree's own config
    or a workspace policy file supplied (``client_supplied``) is left to the
    finding step, where it marks results suppressed and the results show what
    the client's config hid; it never waives scan coverage, as a client-supplied
    ignore path never skips scanning (``ignore_paths_that_skip_scanning``).
    Without this a tree could carry a suppression that waives the completeness
    gate for an archive or notebook the tree itself made unreadable.

    Consulted only for an input error, the record of a file that is not one the
    converter could hand to its tool. A tool failure never reaches this, so a
    broken tool cannot be suppressed into a complete scan.
    """
    for index, suppression in enumerate(suppressions or []):
        rule_id = suppression.rule_id
        if rule_id is None or rule_id.lower() != UNCONVERTED_INPUT_RULE:
            continue
        # Read with getattr: a record built outside this model carries no flag.
        if getattr(suppression, "client_supplied", False) is True:
            continue
        location = f"{where}[{index}]"
        if _has_expired(suppression, location) or _has_unknown_keys(
            suppression, location
        ):
            continue
        if suppression.matches_path(path):
            return suppression
    return None


def active_ignore_paths(
    ignore_paths: Optional[Sequence[IgnorePathWithReason]],
    where: str = "global_settings.ignore_paths",
) -> List[IgnorePathWithReason]:
    """The entries of ``ignore_paths`` that still apply today.

    Every place that applies a list of ignore-path entries filters it through
    this first: for ``global_settings.ignore_paths``, the list the orchestrator
    hands the scanners, the archive and Jupyter converters, and the SARIF step
    that drops findings after the scan; and the scanner options of the same type
    (bandit ``excluded_paths``, checkov ``skip_path``, syft ``exclude``) where
    they become tool arguments. The config itself keeps every entry, so the
    aggregated results still report an expired one; only its effect stops.

    ``where`` is the list's location, which names an entry in a message
    (_has_expired): pass it for a list other than ``global_settings.ignore_paths``.
    """
    active = [
        (index, entry)
        for index, entry in enumerate(ignore_paths or [])
        if not _has_expired(entry, f"{where}[{index}]")
        and not _has_unknown_keys(entry, f"{where}[{index}]")
    ]
    for index, entry in active:
        _warn_if_names_no_file(entry, f"{where}[{index}]")
    return [entry for _, entry in active]


#: The entries _warn_if_names_no_file has warned about, by ``id()`` (weak, as
#: _WARNED_UNREADABLE_EXPIRATION).
_WARNED_NO_FILE: "weakref.WeakValueDictionary[int, Any]" = weakref.WeakValueDictionary()


def _warn_if_names_no_file(entry: IgnorePathWithReason, where: str) -> None:
    """Warn once that an entry's path names no file, so it matches nothing.

    ``""``, ``"."``, ``"./"`` and a path of separators only match no path. The
    entry is kept as written and its matching is unchanged; the message names the
    place, never the path.
    """
    path = entry.path
    if not isinstance(path, str):
        return
    if not (names_no_path(path) or names_no_path(path.rstrip("/\\"))):
        return
    if _WARNED_NO_FILE.get(id(entry)) is entry:
        return
    try:
        _WARNED_NO_FILE[id(entry)] = entry
    except TypeError:
        pass
    ASH_LOGGER.warning(
        f"{where} has a path that names no file ('', '.', './' or only "
        "separators), so it matches nothing; write the directory or the pattern "
        "it is meant to cover."
    )


_Entry = TypeVar("_Entry", bound=IgnorePathWithReason)


def _expiring_within(
    entries: Sequence[_Entry], days_threshold: int, where: str
) -> List[_Entry]:
    """Entries whose expiration is today or within ``days_threshold`` days.

    One whose date does not parse is named by its location in ``where``, the
    list's location, as in _has_expired. One kept from a results file with a key
    it does not declare is left out: it is never applied (_has_unknown_keys), so
    it does not expire.
    """
    expiring = []
    today = current_date()

    for index, entry in enumerate(entries):
        # ``is True``: a record built outside the model carries no such flag.
        if getattr(entry, "has_unknown_keys", False) is True:
            continue
        if entry.expires is not None:
            try:
                expiration_date = datetime.strptime(entry.expires, "%Y-%m-%d").date()
                days_until_expiration = (expiration_date - today).days

                if 0 <= days_until_expiration <= days_threshold:
                    expiring.append(entry)
            except ValueError:
                ASH_LOGGER.warning(
                    f"Invalid expiration date format for {where}[{index}]. "
                    "Use YYYY-MM-DD."
                )

    return expiring


#: The fields of a suppression that the reports and warnings quoting it show.
#: Flat fields only: resource_id is the entry-level sugar, whose written form
#: covers the folded scope.resource_id too. The canonical scope's value keys
#: ride along as a nested ``scope`` dict (recorded_suppressions), for the id
#: path only (written_suppression_id); the reports keep reading these flat
#: names.
SHOWN_SUPPRESSION_FIELDS = (
    "path",
    "rule_id",
    "line_start",
    "line_end",
    "reason",
    "expires",
    *PACKAGE_SUPPRESSION_FIELDS,
    "symbol",
    "image",
    "resource_id",
)


def _expiry_under_both_spellings(shown: List[Dict[str, Any]]) -> None:
    """Each of ``shown``'s entries with its expiry under the ``expiration``
    alias too, before ``record_environment_references`` runs.

    The record keys a reference by the key the FILE wrote the value at, and the
    file may write the expiry under ``expires`` (canonical) or ``expiration``
    (the deprecated alias, accepted until ASH v4). With only one key in the
    dict, a reference written at the other spelling found no position and the
    warning quoted the resolved environment value. Both keys hold the resolved
    value here; ``_expiry_folded_to_expires`` keeps whichever the rewrite
    replaced."""
    for entry in shown:
        entry["expiration"] = entry.get("expires")


def _expiry_folded_to_expires(
    entries: Sequence[Any], shown: List[Dict[str, Any]]
) -> None:
    """Drop the ``expiration`` alias key ``_expiry_under_both_spellings`` added,
    keeping a reference the rewrite put under it as the ``expires`` value.

    At most one of the two keys was rewritten: the loader accepts one spelling
    per entry (an equal duplicate drops the alias before the record is made)."""
    for model, entry in zip(entries, shown):
        alias = entry.pop("expiration", None)
        resolved = getattr(model, "expires", None)
        if entry.get("expires") == resolved and alias != resolved:
            entry["expires"] = alias


def recorded_suppressions(config: Any) -> Dict[int, Dict[str, Any]]:
    """Each of ``config``'s suppressions, keyed by its ``id()``, as a dict of its
    shown fields (``SHOWN_SUPPRESSION_FIELDS``) in which each field the config
    file read from the environment is the reference as the file wrote it
    (``${VAR}``, ``!ENV`` and any text after the reference included). The
    rewrite is value-based: a literal field whose text happens to equal an
    environment-read value is recorded as the reference too, not as the
    literal the file wrote at that spot.

    What quotes a suppression's fields (its SARIF justification, which the results
    file and every report carry, the unused-suppressions report, the expiry
    warning) quotes one read from the environment by its reference, as the results
    file's ``ash_config`` records it, and never the value. The suppressions are the
    config's ``global_settings.suppressions``, where its record places the
    references.
    """
    settings = getattr(config, "global_settings", None)
    suppressions = list(getattr(settings, "suppressions", None) or [])
    if not suppressions:
        return {}
    shown: List[Dict[str, Any]] = [
        {name: getattr(s, name, None) for name in SHOWN_SUPPRESSION_FIELDS}
        for s in suppressions
    ]
    # The canonical scope's value keys, nested as the config dump nests them,
    # so a reference read at scope.resource_id or scope.resource_type is
    # recorded too. Without this, an entry written in the canonical spelling
    # alone put the RESOLVED value into its id (written_suppression_id), which
    # used_suppressions writes to the results file. The engines map rides along
    # for its keys: an engine name can be read from the environment, and the
    # record renames such a key to the reference the file wrote. Consumers of
    # this record read named flat keys, so the extra keys are invisible to them.
    for s, entry in zip(suppressions, shown):
        scope = getattr(s, "scope", None)
        if scope is not None:
            entry["scope"] = {
                "resource_id": getattr(scope, "resource_id", None),
                "resource_type": getattr(scope, "resource_type", None),
                "engines": getattr(scope, "engines", None),
            }
    references = getattr(config, "_environment_references", ()) or ()
    if references:
        from automated_security_helper.config.environment_record import (
            record_environment_references,
        )

        _expiry_under_both_spellings(shown)
        shown = record_environment_references(
            shown, references, at=("global_settings", "suppressions")
        )
        _expiry_folded_to_expires(suppressions, shown)
    return {id(s): entry for s, entry in zip(suppressions, shown)}


def written_suppression_reasons(
    config: Any, recorded: Optional[Dict[int, Dict[str, Any]]] = None
) -> Dict[int, str]:
    """The reason of each of ``config``'s suppressions that its config file read
    from the environment, as the file wrote it, keyed by the suppression's
    ``id()`` (``recorded_suppressions``). A caller that already holds
    ``recorded_suppressions(config)`` passes it as ``recorded``, so the
    environment record is not built a second time."""
    settings = getattr(config, "global_settings", None)
    suppressions = list(getattr(settings, "suppressions", None) or [])
    if recorded is None:
        recorded = recorded_suppressions(config)
    return {
        id(s): recorded[id(s)]["reason"]
        for s in suppressions
        if isinstance(recorded[id(s)].get("reason"), str)
        and recorded[id(s)]["reason"] != getattr(s, "reason", None)
    }


def written_suppression_id(
    suppression: AshSuppression, recorded: Dict[int, Dict[str, Any]]
) -> str:
    """``suppression``'s id over its written form: each field the config file
    read from the environment is the reference as the file wrote it
    (``recorded_suppressions``). ``used_suppressions`` records this id, so the
    results file names a used entry the way its own config record does and
    never by a resolved value. The written form's id is one of the ids the
    unused-suppressions check matches a report entry by
    (``ConfigLinter._suppression_ids``).

    The two forms share one text namespace, so this reduces collisions rather
    than ruling them out: an entry the file writes as quoted text that only
    looks like a reference (``path: '${VAR}'``) has that text as its id, the
    same id an env-read ``path: ${VAR}`` entry is recorded by, and a use of
    either reads as a use of both.

    The record's nested ``scope`` dict covers the canonical spelling: a
    ``scope.resource_id`` or ``scope.resource_type`` the file read from the
    environment is rewritten in a copied scope, so the id carries the
    reference whether the entry wrote the sugar or the canonical key."""
    written = (recorded or {}).get(id(suppression))
    if not written:
        return suppression.id
    changed = {
        name: value
        for name, value in written.items()
        if name != "scope" and value != getattr(suppression, name, None)
    }
    written_scope = written.get("scope")
    scope = getattr(suppression, "scope", None)
    if isinstance(written_scope, dict) and scope is not None:
        scope_changed = {
            name: value
            for name, value in written_scope.items()
            if value != getattr(scope, name, None)
        }
        if scope_changed:
            changed["scope"] = scope.model_copy(update=scope_changed)
    if not changed:
        return suppression.id
    return suppression.model_copy(update=changed).id


#: The fields of an ignore path that the warnings naming it show.
SHOWN_IGNORE_PATH_FIELDS = ("path", "reason", "expires")


def recorded_ignore_paths(
    config: Any, entries: Sequence[Any], at: Sequence[str]
) -> Dict[int, Dict[str, Any]]:
    """Each of ``entries``, the ignore paths at ``at`` in ``config`` (its global
    ``ignore_paths``, or a scanner option that takes the same entries), keyed by
    its ``id()``, as a dict of its shown fields (``SHOWN_IGNORE_PATH_FIELDS``) in
    which each field the config file read from the environment is the reference
    as the file wrote it, as ``recorded_suppressions`` gives a suppression's."""
    entries = list(entries or [])
    if not entries:
        return {}
    shown: List[Dict[str, Any]] = [
        {name: getattr(entry, name, None) for name in SHOWN_IGNORE_PATH_FIELDS}
        for entry in entries
    ]
    references = getattr(config, "_environment_references", ()) or ()
    if references:
        from automated_security_helper.config.environment_record import (
            record_environment_references,
        )

        _expiry_under_both_spellings(shown)
        shown = record_environment_references(shown, references, at=tuple(at))
        _expiry_folded_to_expires(entries, shown)
    return {id(entry): fields for entry, fields in zip(entries, shown)}


def check_for_expiring_suppressions(
    suppressions: List[AshSuppression],
    days_threshold: int = 30,
    where: str = "global_settings.suppressions",
) -> List[AshSuppression]:
    """
    Check for suppressions that will expire within the specified number of days.

    Args:
        suppressions: List of suppression rules to check
        days_threshold: Number of days threshold for warning
        where: The list's location, which names an entry in a message.

    Returns:
        List of suppressions that will expire within the threshold
    """
    return _expiring_within(suppressions, days_threshold, where)


def check_for_expiring_ignore_paths(
    ignore_paths: List[IgnorePathWithReason],
    days_threshold: int = 30,
    where: str = "global_settings.ignore_paths",
) -> List[IgnorePathWithReason]:
    """The ignore paths that will expire within ``days_threshold`` days.

    The same window ``check_for_expiring_suppressions`` uses, so the scan-start
    warning gives an ignore path the same notice a suppression gets. ``where``
    is the list's location, which names an entry in a message.
    """
    return _expiring_within(ignore_paths, days_threshold, where)


def find_inline_suppressions(
    file_path: Path, scan_root: Optional[Path] = None
) -> List[InlineSuppression]:
    """Scan a source file for inline suppression comments.

    Recognised directives (both ``#`` and ``//`` comment styles):

    * ``# ash-ignore: <rule-id> [reason]``  --  suppresses same line.
    * ``# ash-ignore-next-line: <rule-id> [reason]``  --  suppresses next line.
    * ``// ash-ignore: <rule-id> [reason]``  --  same (JS/TS/Java/C#/Go).
    * ``// ash-ignore-next-line: <rule-id> [reason]``  --  same.

    A directive is a comment: the marker must begin outside a quoted string on
    its line, so ``x = "# ash-ignore: B101"`` suppresses nothing. A file that
    starts with a UTF-16 or UTF-32 byte order mark is read in that encoding, any
    other as UTF-8.

    Lines are counted by line feed, as a scanner's SARIF ``startLine`` counts
    them (a CRLF file's carriage return belongs to the line before it; a lone
    CR is not a line break). That is the contract for a file with no line feed
    at all (classic Mac CR-only line endings): it is one line here, so at most
    one directive is found, the first on the line, it names line 1 (line 2 for
    ``ash-ignore-next-line``), and its reason ends at the first carriage return
    after it (``_reason``), not at the end of the file; a scanner that numbers
    such a file by CR reports lines these directives never match.

    Args:
        file_path: Path to the source file to scan.
        scan_root: The scanned tree. When given, the file is read under the
            scanned-tree rule (``utils/scanned_tree.py``): a reason found here is
            copied into the SARIF justification, so a link must not make it read a
            file outside the tree. A link whose target is inside the tree is
            followed, because the finding was reported under the link's path and
            the file behind it is tree content. A refused file has no inline
            suppressions.

    Returns:
        List of ``InlineSuppression`` instances, one per directive found.
    """
    suppressions: List[InlineSuppression] = []
    try:
        # Both paths read the bytes as they are, so the two number lines the
        # same way (read_text's universal newlines would have folded CR and
        # CRLF on one path only).
        if scan_root is None:
            data = file_path.read_bytes()
        else:
            with open_in_scanned_tree(
                file_path, scan_root, follow_links_inside=True
            ) as handle:
                data = handle.read()
        text = _decode_source(data)
    except TreeInputRefused as refused:
        ASH_LOGGER.warning(
            f"Inline suppressions in '{refused.path}' were not read: {refused.reason}"
        )
        return suppressions
    except (OSError, ValueError) as exc:
        # ValueError covers UnicodeDecodeError, and the two refusals the OS
        # layer gives a path before opening it: an embedded NUL, and a lone
        # surrogate the file-system encoding cannot encode (UnicodeEncodeError).
        # Either is one unreadable file, not a reason to drop every other
        # file's suppressions with it. The inline suppressions in it are not
        # applied, which shows as findings, so the file is named once.
        shown = _shown_name(file_path)
        if isinstance(exc, FileNotFoundError):
            # A file that is not there holds no directive to lose (a collector
            # merging shards has no source tree at all).
            ASH_LOGGER.debug(f"Could not read {shown} for inline suppressions: {exc}")
            return suppressions
        if scan_receipts().first_time(_UNREAD_SOURCE, shown):
            why = (
                exc.strerror
                if isinstance(exc, OSError) and exc.strerror
                else type(exc).__name__
            )
            ASH_LOGGER.warning(
                f"Could not read {shown} for inline suppressions ({why}); "
                "the inline suppressions in it are not applied.",
                extra=NO_MARKUP,
            )
        return suppressions

    # Lines are counted as a scanner's SARIF startLine counts them: by line
    # feed, with a CRLF file's carriage return belonging to the line before
    # it. A lone CR is not a line break here (the scanners whose results these
    # suppressions match are not all Python, and they count LF), and neither
    # is anything str.splitlines would also break at (a form feed, a vertical
    # tab, NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR, the \x1c-\x1e
    # separators), which once attached every later directive to a line number
    # the SARIF results never carry.
    text = text.replace("\r\n", "\n")
    shown_file = _shown_name(file_path)
    left_out = 0
    for line_num_0, line in enumerate(text.split("\n")):
        line_num = line_num_0 + 1  # 1-based

        applied_rule: Optional[str] = None
        applied_at: Optional[int] = None
        matched = False
        for pattern in _INLINE_PATTERNS:
            match = _search_comment(pattern, line)
            if match:
                rule_id = match.group(1)
                reason = _reason(match)
                suppressions.append(
                    InlineSuppression(
                        line_number=line_num,
                        rule_id=rule_id,
                        reason=reason or "Inline suppression",
                    )
                )
                applied_rule = rule_id
                applied_at = match.start()
                matched = True
                break
        if not matched:
            for pattern in _NEXT_LINE_PATTERNS:
                match = _search_comment(pattern, line)
                if match:
                    rule_id = match.group(1)
                    reason = _reason(match)
                    suppressions.append(
                        InlineSuppression(
                            line_number=line_num + 1,
                            rule_id=rule_id,
                            reason=reason or "Inline suppression (next-line)",
                        )
                    )
                    applied_rule = rule_id
                    applied_at = match.start()
                    break
        left_out += _warn_unread_directives(
            shown_file, line_num, line, applied_rule, applied_at
        )
    _report_directive_problems_left_out(shown_file, left_out)

    return suppressions


#: The kinds of warning this module keeps scan receipts for
#: (``ash_lock.ScanReceipts``): a file reported as unreadable for inline
#: suppressions, by shown name, and what each file has been told about its
#: directives (``_DirectiveRecord``), by shown name. Each is said once per scan,
#: so a file read for every finding in it, and by every pass of the scan, says
#: each once, and a later scan in the same process says each again.
_UNREAD_SOURCE = "inline-source-unread"
_DIRECTIVE_FILES = "inline-directive-problems"

#: The most directive problems one file is told about. A file with more is told
#: how many were left out (``_report_directive_problems_left_out``), so nothing is
#: dropped silently, and a file whose directives are all wrong cannot fill the log:
#: a scanned tree holds whatever its author wrote, and a warning per problem on a
#: file of a million lines is a million warnings.
MAX_DIRECTIVE_WARNINGS_PER_FILE = 20


@dataclass
class _DirectiveRecord:
    """What the reader of one file has been told about its directives."""

    #: The (line, reason) of each problem reported: at most
    #: ``MAX_DIRECTIVE_WARNINGS_PER_FILE`` of them.
    told: Set[Tuple[int, str]] = field(default_factory=set)
    #: How many problems the last "and N more" line said were left out.
    left_out_told: int = 0


#: Any ``ash-ignore`` marker, whatever follows the word: where a directive was
#: meant to begin.
_ANY_DIRECTIVE_MARKER = re.compile(
    r"(?:#|//)[ \t]*(ash-ignore[\w-]*)[ \t]*:", re.IGNORECASE
)

_DIRECTIVE_WORDS = ("ash-ignore", "ash-ignore-next-line")

#: A directive as far as its rule id begins: the marker, the word, the colon and
#: the first character of the rule id. The four patterns end in ``(.*)?$``, which
#: matches whatever follows that character, so a marker is well formed (there is a
#: rule id) exactly when one of them matches at it, and this decides the same
#: question without reading to the end of the line, which each match attempt of a
#: full pattern does (see ``_MARKER_OF``).
_WELL_FORMED_DIRECTIVE = re.compile(
    r"(?:#|//)[ \t]*ash-ignore(?:-next-line)?:[ \t]*\S", re.IGNORECASE
)


def _shown_name(file_path: Any) -> str:
    """A file name that any log handler can write: a lone surrogate is escaped."""
    return str(file_path).encode("utf-8", "backslashreplace").decode("utf-8")


def _which_directive_is_read(
    readable: List["re.Match[str]"], applied_at: Optional[int]
) -> str:
    """Say which directive of a line that holds several is read, and which are not.

    ``readable`` are the directives on the line that name a rule id and lie outside
    every string, in line order. ``find_inline_suppressions`` reads one of them,
    the one that begins at ``applied_at``: a same-line directive before a
    next-line one, a ``#`` one before a ``//`` one, then the first written. So the
    directive that is not read is not always the second one written, and the text
    names the two kinds, ``ash-ignore`` and ``ash-ignore-next-line``, and says
    "first" only where that is true. The words are the two fixed ones, in lower
    case: no rule id, reason or spelling from the line is in the text.
    """
    applied = next((m for m in readable if m.start() == applied_at), None)
    if applied is None:
        return "only one directive on the line is read, not the others"
    word = applied.group(1).lower()
    unread = [m for m in readable if m is not applied]
    others = "the other" if len(unread) == 1 else "the others"
    if all(m.group(1).lower() != word for m in unread):
        other_word = next(w for w in _DIRECTIVE_WORDS if w != word)
        return (
            f"only the {word} directive on the line is read, not the {other_word} one"
        )
    first = min(m.start() for m in readable if m.group(1).lower() == word)
    if applied.start() == first:
        return f"only the first {word} directive on the line is read, not {others}"
    return (
        f"only one {word} directive on the line is read (a # directive is read "
        f"before a // one), not {others}"
    )


def _warn_unread_directives(
    shown_file: str,
    line_number: int,
    line: str,
    applied_rule: Optional[str],
    applied_at: Optional[int] = None,
) -> int:
    """Report a directive on ``line`` that is not applied, or not as written.

    The returned suppressions are not changed; this only says why a comment
    that looks like a directive does nothing (or less than it says). The rule id,
    the reason and the directive word are never put in a message. A marker
    inside a quoted string is not a directive and draws nothing. ``applied_rule``
    and ``applied_at`` are the rule id and the start of the directive that was
    read on the line, if one was.

    A file is told about at most ``MAX_DIRECTIVE_WARNINGS_PER_FILE`` problems.
    The result is how many problems of this line the limit left out; the caller
    adds them up and reports the total once it has read the file
    (``_report_directive_problems_left_out``).

    The cost is the line's length once, not once per marker, which is the rule
    ``_search_comment`` states: each marker is placed among the quoted strings by
    bisection, and whether it names a rule id is read from
    ``_WELL_FORMED_DIRECTIVE``, which stops at the rule id's first character.
    """
    if "#" not in line and "//" not in line:
        return 0
    markers = list(_ANY_DIRECTIVE_MARKER.finditer(line))
    if not markers:
        return 0
    spans = _quoted_spans(line)
    starts = [begin for begin, _ in spans]
    ends = [end for _, end in spans]
    # The spans are in order and do not overlap, so the only span that can hold a
    # marker is the last one that begins at or before it.
    outside = []
    for m in markers:
        within = bisect.bisect_right(starts, m.start()) - 1
        if within < 0 or m.start() >= ends[within]:
            outside.append(m)
    reasons: List[str] = []
    readable: List["re.Match[str]"] = []
    for m in outside:
        if m.group(1).lower() not in _DIRECTIVE_WORDS:
            reasons.append(
                "the directive word is not ash-ignore or ash-ignore-next-line"
            )
        elif _WELL_FORMED_DIRECTIVE.match(line, m.start()):
            readable.append(m)
        elif m.group(0).endswith((" :", "\t:")):
            reasons.append(
                "it has a blank before the colon, so it is not read; write "
                "the colon right after the directive word"
            )
        else:
            reasons.append("it names no rule id")
    if len(readable) > 1:
        reasons.insert(
            0,
            _which_directive_is_read(readable, applied_at)
            + "; put each directive on its own line",
        )
    if applied_rule is not None:
        if any(c in applied_rule for c in ",*?"):
            reasons.append(
                "its rule id holds ',', '*' or '?', and rule ids are matched "
                "exactly; write one directive per rule id"
            )
        if chr(0xFFFD) in applied_rule:
            reasons.append("its rule id holds bytes that are not UTF-8")
    left_out = 0
    for why in dict.fromkeys(reasons):
        record = scan_receipts().record(_DIRECTIVE_FILES, shown_file, _DirectiveRecord)
        if (line_number, why) in record.told:
            continue
        if len(record.told) >= MAX_DIRECTIVE_WARNINGS_PER_FILE:
            left_out += 1
            continue
        record.told.add((line_number, why))
        ASH_LOGGER.warning(
            f"Inline suppression in {shown_file} line {line_number} is not "
            f"applied: {why}.",
            extra=NO_MARKUP,
        )
    return left_out


def _report_directive_problems_left_out(shown_file: str, left_out: int) -> None:
    """Say how many directive problems of ``shown_file`` the per-file limit left out.

    A count is said once: a file read again (once per suppression pass of a scan)
    finds the same problems left out and has nothing new to say.
    """
    if not left_out:
        return
    record = scan_receipts().record(_DIRECTIVE_FILES, shown_file, _DirectiveRecord)
    if record.left_out_told == left_out:
        return
    record.left_out_told = left_out
    verb = "is" if left_out == 1 else "are"
    ASH_LOGGER.warning(
        f"Inline suppression problems in {shown_file}: the first "
        f"{MAX_DIRECTIVE_WARNINGS_PER_FILE} are reported, and {left_out} more "
        f"{verb} not reported.",
        extra=NO_MARKUP,
    )
