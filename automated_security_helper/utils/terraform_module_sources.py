# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Find the Terraform module sources checkov would follow out of a repository.

checkov reads the ``.tf`` and ``.hcl`` files of the directory a top-level
``module`` block's ``source`` names, and follows the module sources in those, with
no ``--skip-path`` applied inside a module directory. A source that climbs out of
the repository therefore makes checkov read files the scan was never pointed at.
``module_source_refusal`` reads the same sources before checkov starts and names
the first one that leads outside the repository's top level.

The reader is modeled on checkov 3.3.26 and on the HCL grammar its parser uses
(bc-python-hcl2 0.4.3). It does not parse HCL as a whole. A scanner makes the
grammar's tokens (strings with their interpolations, heredocs and comments), a
small structure reader finds the top-level ``module`` blocks and attributes, and
each source is resolved as checkov's parser and local module loader resolve it,
except that a few forms checkov does not load are resolved as local too (a bare
``..``, and on Windows ``.\\``, ``..\\`` and a leading ``\\``), so it reads more
there. Where it and checkov can disagree it reads more, not less: a file it cannot
tokenize that holds the word ``module`` is refused rather than skipped. The one
thing it does not read is a module checkov downloads during its own run. What an
earlier run downloaded is read, below the external modules folder
(``.external_modules``, or the folder the environment or checkov's config file
names). A link to a directory below that folder is followed when it leads inside
the repository and refused when it leads outside it.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from collections import deque
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from automated_security_helper.utils.scanned_tree import (
    relative_display,
    resolves_inside,
)

#: The file names whose ``module`` blocks checkov follows: ``.tf`` and ``.hcl`` are
#: what checkov 3.3.26 loads, ``.tf.json`` is read in case a version loads it.
TERRAFORM_SOURCE_SUFFIXES = (".tf", ".hcl", ".tf.json")
#: A superset of the names checkov reads from a module directory: ``.tf``,
#: ``.hcl``, ``terraform.tfvars``, ``terraform.tfvars.json``, ``*.auto.tfvars`` and
#: ``*.auto.tfvars.json``. A link to a file with one of these endings is judged.
MODULE_DIRECTORY_FILE_SUFFIXES = (
    ".tf",
    ".hcl",
    ".tf.json",
    ".tfvars",
    ".tfvars.json",
)
#: The largest file this reader reads. A larger one is refused, not read.
MAX_FILE_BYTES = 50_000_000
#: More module directories than this, or a chain of module sources longer than
#: ``MAX_MODULE_DEPTH``, is refused instead of followed: it also ends a cycle
#: through a link that spells a new path each time.
MAX_MODULE_DIRECTORIES = 10_000
MAX_MODULE_DEPTH = 32

#: A name or text taken from the scanned tree is shown at most this long.
_SHOWN_LIMIT = 300
_MANAGED_MODULES_VARIABLE = "CHECKOV_EXPERIMENTAL_TERRAFORM_MANAGED_MODULES"
#: The folder below a scanned directory where checkov keeps the modules it
#: downloads, unless ``--external-modules-download-path`` (or the environment
#: variable below) names another.
_EXTERNAL_MODULES_FOLDER = ".external_modules"
_EXTERNAL_MODULES_VARIABLE = "EXTERNAL_MODULES_DIR"
_MODULE_WORD = re.compile(r"\bmodule\b")
#: What ``stat`` reports for a link whose name goes through a file, or round in a
#: loop. Such a link leads nowhere, and ``Path.is_dir`` reads both as no directory;
#: any other failure to type an entry is not read that way.
_LEADS_NOWHERE = (errno.ENOTDIR, errno.ELOOP)

#: A token: its kind (``STRING``, ``HEREDOC``, ``IDENT``, ``NUMBER``, or the
#: operator or bracket itself) and its text. A string's text is what lies between
#: its quotes, escapes kept; a heredoc's is the value checkov's transformer gives.
#: A string ends at its first quote outside an interpolation, and a heredoc right
#: after its closing delimiter, whatever else its line holds.
Token = Tuple[str, str]
#: A module source taken from a file, and whether it is HCL string text that
#: escapes can be decoded in.
Candidate = Tuple[str, bool]


class _Unreadable(Exception):
    """A file ASH cannot read the module sources of; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Refused(Exception):
    """The first problem found; ``detail`` is its text for the refusal."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class _Malformed(Exception):
    """The tokens are not a body of attributes and blocks."""


def _shown(text: str) -> str:
    """``text`` from the scanned tree, quoted, and cut when it is long."""
    if len(text) <= _SHOWN_LIMIT:
        return repr(text)
    return (
        f"{text[:_SHOWN_LIMIT]!r} (the first {_SHOWN_LIMIT} of {len(text)} characters)"
    )


def _could_not_read(error: OSError) -> str:
    return f"it could not be read: {error.strerror or type(error).__name__}"


def _read_text(path: str) -> Optional[str]:
    """The text of the file at ``path`` as checkov hands it to the HCL parser.

    Decoded as ``utf-8-sig``, line breaks made ``\\n``, and ``\\n`` appended, as
    ``hcl2.loads`` does. checkov opens the file with strict decoding and reads
    nothing from one that does not decode; here the bytes that do not decode are
    replaced and the file is read anyway, which reads more than checkov does. None
    when it is not a regular file, as checkov's ``is_file`` is false for it. The
    file is opened without blocking and its type is read from the open descriptor,
    so a FIFO put in the place of a file is not waited on.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise _Unreadable(_could_not_read(error)) from error
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            return None
        if status.st_size > MAX_FILE_BYTES:
            raise _Unreadable(f"it is larger than {MAX_FILE_BYTES} bytes")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            data = handle.read()
    except OSError as error:
        raise _Unreadable(_could_not_read(error)) from error
    finally:
        os.close(descriptor)
    if len(data) > MAX_FILE_BYTES:
        raise _Unreadable(f"it is larger than {MAX_FILE_BYTES} bytes")
    text = data.decode("utf-8-sig", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n") + "\n"


_WHITESPACE = re.compile(r"\s+")
_IDENTIFIER = re.compile(r"[a-zA-Z_][a-zA-Z0-9_-]*")
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_HEREDOC_OPENING = re.compile(r"<<(-?)([a-zA-Z][a-zA-Z0-9._-]+)\n")
_STRING_RUN = re.compile(r'[^"\\$]+')
_INTERPOLATION_RUN = re.compile(r'[^}"$]+')
_TWO_CHARACTER_OPERATORS = frozenset(("==", "!=", "<=", ">=", "&&", "||", "=>", "::"))


def _tokens(text: str) -> List[Token]:
    """The tokens of ``text`` as the HCL grammar's lexer makes them.

    Spaces and comments are dropped. A string ends at its first quote outside an
    interpolation (``_string_end``), a heredoc at the first delimiter that comes
    after a body character and white space holding a line break, whatever follows
    the delimiter on its line (``_heredoc_at``), and a ``/*`` comment at the first
    ``*/``. Raises ``_Unreadable`` where the grammar cannot match the text: an
    unterminated string, interpolation, heredoc or ``/*`` comment, or a backslash
    before a line break inside a string.
    """
    tokens: List[Token] = []
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if char.isspace():
            blank = _WHITESPACE.match(text, position)
            position = blank.end() if blank is not None else position + 1
        elif char == "#" or text.startswith("//", position):
            newline = text.find("\n", position)
            position = length if newline < 0 else newline
        elif text.startswith("/*", position):
            close = text.find("*/", position + 2)
            if close < 0:
                raise _Unreadable("an unterminated /* comment")
            position = close + 2
        elif char == '"':
            end = _string_end(text, position)
            tokens.append(("STRING", text[position + 1 : end - 1]))
            position = end
        else:
            heredoc = _heredoc_at(text, position) if char == "<" else None
            if heredoc is not None:
                tokens.append(("HEREDOC", heredoc[0]))
                position = heredoc[1]
            else:
                position = _word_or_operator(text, position, tokens)
    return tokens


def _word_or_operator(text: str, position: int, tokens: List[Token]) -> int:
    """Add the identifier, number or operator at ``position``; the index after it."""
    for pattern, kind in ((_IDENTIFIER, "IDENT"), (_NUMBER, "NUMBER")):
        match = pattern.match(text, position)
        if match is not None:
            tokens.append((kind, match.group()))
            return match.end()
    pair = text[position : position + 2]
    if pair in _TWO_CHARACTER_OPERATORS:
        tokens.append((pair, pair))
        return position + 2
    tokens.append((text[position], text[position]))
    return position + 1


def _string_end(text: str, start: int) -> int:
    """The index after the string whose opening quote is at ``start``.

    The string ends at the first quote outside an interpolation. A backslash takes
    the next character, unless that is a line break, which the grammar does not
    match. ``${`` opens an interpolation (``_interpolation_end``).
    """
    position = start + 1
    length = len(text)
    while position < length:
        run = _STRING_RUN.match(text, position)
        if run is not None:
            position = run.end()
            continue
        char = text[position]
        if char == '"':
            return position + 1
        if char == "\\":
            if text.startswith("\n", position + 1):
                raise _Unreadable("a backslash at the end of a line inside a string")
            position += 2
        elif text.startswith("{", position + 1):
            position = _interpolation_end(text, position + 2)
        else:
            position += 1
    raise _Unreadable("an unterminated string")


def _interpolation_end(text: str, position: int) -> int:
    """The index after the ``}`` that closes the interpolation whose body starts at
    ``position``.

    The body holds one or more items, as the grammar's INTERPOLATION does: a run of
    characters other than ``}`` and a quote that starts no ``${``; a quoted span
    (``_quoted_end``); or a nested ``${``, one or more characters other than ``}``
    (quotes and line breaks included) and the first ``}``.
    """
    if text.startswith("}", position):
        raise _Unreadable("an empty interpolation")
    length = len(text)
    while position < length:
        run = _INTERPOLATION_RUN.match(text, position)
        if run is not None:
            position = run.end()
            continue
        char = text[position]
        if char == "}":
            return position + 1
        if char == '"':
            position = _quoted_end(text, position)
        elif text.startswith("{", position + 1):
            close = text.find("}", position + 2)
            if close < 0:
                break
            if close == position + 2:
                raise _Unreadable("an empty interpolation")
            position = close + 1
        else:
            position += 1
    raise _Unreadable("an unterminated interpolation")


def _quoted_end(text: str, start: int) -> int:
    """The index after the quoted span inside an interpolation that opens at ``start``.

    The grammar's span is a quote, any characters other than a quote, and the next
    quote. It has no escape: a backslash is an ordinary character in it, so
    ``"\\"`` is a whole span, and a ``}`` in it does not close the interpolation.
    """
    close = text.find('"', start + 1)
    if close < 0:
        raise _Unreadable("an unterminated interpolation")
    return close + 1


def _heredoc_at(text: str, position: int) -> Optional[Tuple[str, int]]:
    """The value of the heredoc that starts at ``position`` and the index after it.

    None when ``<<`` or ``<<-`` is not followed by a delimiter and a line break:
    the ``<`` is then an operator. The heredoc ends at the first delimiter that
    comes after at least one body character and a run of white space holding a
    line break, whatever follows the delimiter on its line: ``EOT module ...``,
    ``EOT)`` and ``EOTX`` all end it right after ``EOT``, and the rest of the line
    is HCL. Its value is checkov's: the text from the line after the opening to the
    last line break before the closing delimiter, with ``<<-`` trimmed by the
    fewest leading spaces of any line.
    """
    opening = _HEREDOC_OPENING.match(text, position)
    if opening is None:
        return None
    delimiter = opening.group(2)
    body_start = opening.end()
    search = body_start
    while True:
        found = text.find(delimiter, search)
        if found < 0:
            raise _Unreadable("an unterminated heredoc")
        run_start = found
        while run_start > body_start + 1 and text[run_start - 1].isspace():
            run_start -= 1
        last_newline = text.rfind("\n", run_start, found)
        if last_newline >= 0:
            break
        search = found + 1
    value = text[body_start:last_newline]
    if opening.group(1):
        value = _trimmed_heredoc(value)
    return value, found + len(delimiter)


def _trimmed_heredoc(text: str) -> str:
    lines = text.split("\n")
    fewest = len(text)
    for line in lines:
        fewest = min(fewest, len(line) - len(line.lstrip(" ")))
    return "\n".join(line[fewest:] for line in lines)


_CLOSERS = {"{": "}", "[": "]", "(": ")"}
_CLOSING = frozenset(_CLOSERS.values())
_BINARY_OPERATORS = frozenset(
    ("+", "-", "*", "/", "%", "<", ">", "==", "!=", "<=", ">=", "&&", "||", "?", ":")
)
_SIMPLE_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t"}
_HCL_ESCAPE = re.compile(r'\\(?:(u[0-9a-fA-F]{4})|(U[0-9a-fA-F]{8})|(["\\nrt]))')


@dataclass(frozen=True)
class _Item:
    """An attribute or a block of a body, by the tokens that hold its value or body."""

    name: str
    is_block: bool
    labels: Tuple[Token, ...]
    start: int
    stop: int


def _matching(tokens: Sequence[Token]) -> List[int]:
    """For each bracket token the index of its partner, and -1 for any other."""
    partner = [-1] * len(tokens)
    opened: List[int] = []
    for index, (kind, _text) in enumerate(tokens):
        if kind in _CLOSERS:
            opened.append(index)
        elif kind in _CLOSING:
            if not opened or _CLOSERS[tokens[opened[-1]][0]] != kind:
                raise _Malformed("an unbalanced bracket")
            start = opened.pop()
            partner[start] = index
            partner[index] = start
    if opened:
        raise _Malformed("an unbalanced bracket")
    return partner


def _expression_end(
    tokens: Sequence[Token], partner: Sequence[int], start: int, stop: int
) -> int:
    """The index after the expression that starts at ``start``.

    An expression is prefix ``-`` and ``!``, a term, its trailers (``.name``,
    ``.0``, ``.*``, ``[...]``), and goes on only after a binary operator, ``?`` or
    ``:``. Bracketed groups are skipped whole, by their partner.
    """
    index = start
    while True:
        while index < stop and tokens[index][0] in ("-", "!"):
            index += 1
        if index >= stop:
            raise _Malformed("an expression with no term")
        kind = tokens[index][0]
        if kind in ("STRING", "HEREDOC", "NUMBER"):
            index += 1
        elif kind == "IDENT":
            index += 1
            while (
                index + 1 < stop
                and tokens[index][0] == "::"
                and tokens[index + 1][0] == "IDENT"
            ):
                index += 2
            if index < stop and tokens[index][0] == "(":
                index = partner[index] + 1
        elif kind in _CLOSERS:
            index = partner[index] + 1
        else:
            raise _Malformed("an expression that starts with an operator")
        while index < stop:
            kind = tokens[index][0]
            if kind == "[":
                index = partner[index] + 1
            elif (
                kind == "."
                and index + 1 < stop
                and tokens[index + 1][0] in ("IDENT", "NUMBER", "*")
            ):
                index += 2
            else:
                break
        if index < stop and tokens[index][0] in _BINARY_OPERATORS:
            index += 1
            continue
        return index


def _body_items(
    tokens: Sequence[Token], partner: Sequence[int], start: int, stop: int
) -> List[_Item]:
    """The attributes and blocks of the body held by ``tokens[start:stop]``.

    An attribute is ``name = expression``. A block is ``name``, labels (names or
    strings), and a braced body, which is skipped whole by its partner.
    """
    items: List[_Item] = []
    index = start
    while index < stop:
        kind, name = tokens[index]
        if kind != "IDENT":
            raise _Malformed("an item that does not start with a name")
        index += 1
        if index < stop and tokens[index][0] == "=":
            value_stop = _expression_end(tokens, partner, index + 1, stop)
            items.append(_Item(name, False, (), index + 1, value_stop))
            index = value_stop
            continue
        labels: List[Token] = []
        while index < stop and tokens[index][0] in ("IDENT", "STRING"):
            labels.append(tokens[index])
            index += 1
        if index >= stop or tokens[index][0] != "{":
            raise _Malformed("an item that is neither an attribute nor a block")
        items.append(_Item(name, True, tuple(labels), index + 1, partner[index]))
        index = partner[index] + 1
    return items


def _strings_in(tokens: Sequence[Token], start: int, stop: int) -> List[Candidate]:
    """Every string and heredoc in ``tokens[start:stop]``."""
    return [
        (text, kind == "STRING")
        for kind, text in tokens[start:stop]
        if kind in ("STRING", "HEREDOC")
    ]


def _first_value(tokens: Sequence[Token], start: int, stop: int) -> List[Candidate]:
    """The first token of a value, past any ``(``, when it is a string or heredoc."""
    while start < stop and tokens[start][0] == "(":
        start += 1
    if start < stop and tokens[start][0] in ("STRING", "HEREDOC"):
        kind, text = tokens[start]
        return [(text, kind == "STRING")]
    return []


def _native_candidates(tokens: Sequence[Token]) -> List[Candidate]:
    """The module sources checkov can follow in a file of HCL tokens.

    A top-level ``module`` block with exactly one label gives the value of each of
    its body's ``source`` attributes, when that value starts with a string or a
    heredoc. A top-level ``module`` attribute gives every string in its value:
    checkov reads ``module = {name = {source = ...}}`` as a module too. Raises
    ``_Malformed`` when the tokens are not a body of attributes and blocks.
    """
    partner = _matching(tokens)
    found: List[Candidate] = []
    for item in _body_items(tokens, partner, 0, len(tokens)):
        if item.name != "module":
            continue
        if not item.is_block:
            found.extend(_strings_in(tokens, item.start, item.stop))
        elif len(item.labels) == 1:
            for attribute in _body_items(tokens, partner, item.start, item.stop):
                if attribute.name == "source" and not attribute.is_block:
                    found.extend(_first_value(tokens, attribute.start, attribute.stop))
    return found


def _coarse_candidates(tokens: Sequence[Token]) -> List[Candidate]:
    """The module sources the tokens of a file the structure reader refused can hold.

    Every ``source =`` gives its first value when that is a string or heredoc, and
    a ``module =`` makes every string and heredoc in the file a candidate. That is
    every source checkov can follow in a file it accepts.
    """
    found: List[Candidate] = []
    for index, (kind, text) in enumerate(tokens[:-1]):
        if kind != "IDENT" or tokens[index + 1][0] != "=":
            continue
        if text == "module":
            return _strings_in(tokens, 0, len(tokens))
        if text == "source":
            found.extend(_first_value(tokens, index + 2, len(tokens)))
    return found


class _Object(List[Tuple[str, object]]):
    """A JSON object read with every pair kept, a repeated key included."""


def _json_candidates(text: str) -> List[Candidate]:
    """Every string under a ``source`` key below a top-level ``module`` key.

    ``.tf.json`` is always decoded, since a key can spell ``module`` with unicode
    escapes. Terraform's object form and checkov's list form are both covered. A
    text that is not JSON gives nothing: checkov reads it with the same decoder.
    """
    try:
        document = json.loads(text, object_pairs_hook=_Object)
    except (ValueError, RecursionError):
        return []
    pending: List[Tuple[object, bool]] = []
    if isinstance(document, _Object):
        pending.extend(
            (value, False) for key, value in reversed(document) if key == "module"
        )
    found: List[Candidate] = []
    while pending:
        node, under_source = pending.pop()
        if isinstance(node, str):
            if under_source:
                found.append((node, False))
        elif isinstance(node, _Object):
            pending.extend(
                (value, under_source or key == "source")
                for key, value in reversed(node)
            )
        elif isinstance(node, list):
            pending.extend((value, under_source) for value in reversed(node))
    return found


def _hcl_unescaped(text: str) -> str:
    """``text`` with the backslash escapes of an HCL string decoded.

    The two-letter forms for a backslash, a quote, a line feed, a carriage return
    and a tab, and the four- and eight-digit unicode forms. An escape that names no
    character stays as written.
    """

    def decoded(match: re.Match[str]) -> str:
        digits = match.group(1) or match.group(2)
        if digits is None:
            return _SIMPLE_ESCAPES[match.group(3)]
        try:
            return chr(int(digits[1:], 16))
        except (ValueError, OverflowError):
            return match.group(0)

    return _HCL_ESCAPE.sub(decoded, text)


def _candidates(path: str, text: str) -> List[Candidate]:
    """The module sources in the file at ``path``, which holds ``text``.

    For a file of HCL: nothing when the text ``module`` is not anywhere in it (the
    test is for that text, not for the word); the sources the structure reader
    finds when the tokens are a body; every source the tokens can hold when they
    are not; and a refusal, by ``_Unreadable``, when they cannot be made and the
    file holds the word ``module``.
    """
    if path.lower().endswith(".tf.json"):
        return _json_candidates(text)
    if "module" not in text:
        return []
    try:
        tokens = _tokens(text)
    except _Unreadable:
        if _MODULE_WORD.search(text):
            raise
        return []
    try:
        return _native_candidates(tokens)
    except _Malformed:
        return _coarse_candidates(tokens)


_RELATIVE_PREFIXES = ("./", "../") + ((".\\", "..\\") if os.name == "nt" else ())
_LOCAL_PREFIXES = ("./", "../", "/")
_SCP_HOST = re.compile(r"[^/\\:]{2,}:")
_DRIVE = re.compile(r"[a-zA-Z]:\\")
_TRUE_WORDS = frozenset(("y", "yes", "t", "true", "on", "1"))
_DEFAULT_IGNORED_DIRECTORIES = "node_modules,.terraform,.serverless"


def _module_path(value: str, path: str, current: str) -> Optional[str]:
    """Where checkov looks for the module a source names, or None when it is not local.

    ``path`` is the file holding the source and ``current`` the directory checkov is
    loading it for, both as checkov spells them. A source that starts ``./`` or
    ``../`` is joined to the file's directory (cut of a ``[...#...]`` module
    dependency suffix, as checkov's parser cuts it) and normalized lexically. A
    local source that starts with ``current`` is used as written, so the operating
    system resolves each ``..`` after following the link before it; any other is
    joined to ``current`` and normalized. The caller resolves what this returns
    with ``os.path.realpath``.

    A few forms checkov does not load are local here too, so this reads more than
    checkov does: a bare ``..``, and on Windows a source that starts ``.\\``,
    ``..\\`` or ``\\``.
    """
    anchor = re.sub(r"\[.+\#.+\]", "", path) if "#" in path else path
    if value.startswith(_RELATIVE_PREFIXES) or value == "..":
        source = os.path.normpath(os.path.join(os.path.dirname(anchor), value))
    else:
        source = value
    if not source.startswith((*_LOCAL_PREFIXES, current)):
        windows_local = os.name == "nt" and (
            source.startswith("\\") or _DRIVE.match(source) is not None
        )
        if not windows_local:
            return None
    if source.startswith(current):
        return source
    return os.path.normpath(os.path.join(current, source))


def _local_git_source(rest: str) -> bool:
    """Whether git reads what follows the first ``git::`` of a source as a path on
    this host.

    checkov's git loader removes every ``git::`` from the source, not only the
    first, so ``git::git::../x`` reaches git as ``../x``. ``rest`` is judged after
    the others are removed the same way. A ``file:`` URL is a path. So is anything
    with no ``://`` that is not the scp form (a host name of two or more characters
    before a colon): an absolute or relative path, or a host name written with no
    scheme, which git takes as a relative path.
    """
    rest = rest.replace("git::", "")
    if rest[:5].lower() == "file:":
        return True
    if "://" in rest:
        return False
    return _SCP_HOST.match(rest) is None


def _inside(path: str, boundary: Path) -> bool:
    """Whether ``path``, with every link in it followed, is at or below ``boundary``."""
    if resolves_inside(path, boundary):
        return True
    real = os.path.realpath(path)
    if real == os.path.realpath(boundary):
        return True
    try:
        return os.path.samefile(real, boundary)
    except OSError:
        return False


def _starts_inside(path: str, boundary: Path) -> bool:
    """Whether the name ``path`` starts inside ``boundary``.

    True when ``path``, or a directory above it, resolves at or below ``boundary``.
    The name is normalized first, so a ``..`` in it climbs as written. The test is
    a walk up the name, not a comparison of text, because ``boundary`` is a real
    path and the name may reach it through a link.

    A name that does not start inside is written outside ``boundary``, whatever it
    leads to: the operator's own choice. One that does, and that ``_inside`` does
    not admit, is taken out by a link on its way, and the repository holds the
    link.
    """
    current = os.path.abspath(path)
    while True:
        if _inside(current, boundary):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


class _CheckovSkipPaths:
    """checkov's ``--skip-path`` test, compiled once.

    checkov drops an entry when a value, compiled as a regular expression (escaped
    first when it starts with a dot and a character other than a dot), is found in
    the entry's path, or when the value is a substring of it. A value that does not
    compile counts as a substring only. The values with no ``(`` that compile hold
    no group, flag or backreference, so one alternation of them answers as they do
    one by one; each value with a ``(`` is compiled alone, and one alternation of
    every value escaped answers the substring half.
    """

    def __init__(self, values: Sequence[str]) -> None:
        plain: List[str] = []
        self._grouped: List[re.Pattern[str]] = []
        for value in values:
            text = re.escape(value) if re.match(r"^\.[^\.]", value) else value
            try:
                compiled = re.compile(text)
            except re.error:
                continue
            if "(" in text:
                self._grouped.append(compiled)
            else:
                plain.append(f"(?:{text})")
        self._plain = re.compile("|".join(plain)) if plain else None
        literal = [f"(?:{re.escape(value)})" for value in values]
        self._literal = re.compile("|".join(literal)) if literal else None

    def skips(self, path: str) -> bool:
        if self._literal is not None and self._literal.search(path):
            return True
        if self._plain is not None and self._plain.search(path):
            return True
        return any(pattern.search(path) for pattern in self._grouped)


@dataclass(frozen=True)
class _LegacyFilter:
    """checkov's name filter: ``CKV_IGNORED_DIRECTORIES`` and hidden names."""

    names: frozenset[str]
    hidden: bool

    def drops(self, name: str) -> bool:
        return name in self.names or (self.hidden and name.startswith("."))


def _legacy_filter(environment: Mapping[str, str]) -> _LegacyFilter:
    """The name filter checkov builds from the environment it is started with.

    A ``CKV_IGNORE_HIDDEN_DIRECTORIES`` value outside checkov's truth table makes
    checkov fail when it starts and read nothing, so it reads here as not hiding.
    """
    listed = environment.get("CKV_IGNORED_DIRECTORIES", _DEFAULT_IGNORED_DIRECTORIES)
    hidden = environment.get("CKV_IGNORE_HIDDEN_DIRECTORIES", "True")
    return _LegacyFilter(frozenset(listed.split(",")), hidden.lower() in _TRUE_WORDS)


def _is_terraform_name(name: str) -> bool:
    return name.lower().endswith(TERRAFORM_SOURCE_SUFFIXES)


def _unlisted(error: OSError) -> None:
    """``os.walk``'s ``onerror``: checkov reads nothing in a directory it cannot list."""


def _root_files(
    target: str, skip_paths: _CheckovSkipPaths, legacy: _LegacyFilter
) -> List[str]:
    """The Terraform files checkov loads when it walks ``target``, sorted.

    The walk does not enter a link to a directory. ``legacy`` drops names, and the
    ``--skip-path`` values drop a file, or a directory with everything below it.
    The skip test is asked only for a Terraform file and the directories above it,
    each directory once.
    """
    found: List[str] = []
    skipped_directories: Dict[str, bool] = {}

    def below_skipped_directory(directory: str) -> bool:
        pending: List[str] = []
        while len(directory) > len(target) and directory not in skipped_directories:
            pending.append(directory)
            directory = os.path.dirname(directory)
        skipped = skipped_directories.get(directory, False)
        for name in reversed(pending):
            skipped = skipped or skip_paths.skips(name)
            skipped_directories[name] = skipped
        return skipped

    for directory, directory_names, file_names in os.walk(target, onerror=_unlisted):
        directory_names[:] = [
            name for name in directory_names if not legacy.drops(name)
        ]
        for name in file_names:
            if legacy.drops(name) or not _is_terraform_name(name):
                continue
            path = os.path.join(directory, name)
            if not os.path.isfile(path):
                continue
            if skip_paths.skips(path) or below_skipped_directory(directory):
                continue
            found.append(path)
    return sorted(found)


def _managed_module_dirs(target: str, environment: Mapping[str, str]) -> List[str]:
    """The ``Dir`` of each module in ``<target>/.terraform/modules/modules.json``.

    Only when ``CHECKOV_EXPERIMENTAL_TERRAFORM_MANAGED_MODULES`` is set for checkov
    to something other than empty, ``false`` or ``"false"`` (any case): then checkov
    loads the entries that have a non-empty ``Key`` and a ``Dir`` that does not start
    with ``./``, ``../`` or ``/``. Every string ``Dir`` is returned here, a superset
    of those, joined to the target as checkov joins it. A file that is not there
    gives nothing. Raises ``_Unreadable`` for one that cannot be read or is not a
    modules list.
    """
    switch = environment.get(_MANAGED_MODULES_VARIABLE, "")
    if not switch or switch.lower() in ("false", '"false"'):
        return []
    listing = os.path.join(target, ".terraform", "modules", "modules.json")
    if not os.path.lexists(listing):
        return []
    text = _read_text(listing)
    if text is None:
        raise _Unreadable("it is not JSON")
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise _Unreadable("it is not JSON") from None
    modules = document.get("Modules") if isinstance(document, dict) else None
    if not isinstance(modules, list):
        raise _Unreadable("it holds no Modules list")
    directories: List[str] = []
    for module in modules:
        directory = module.get("Dir") if isinstance(module, dict) else None
        if isinstance(directory, str):
            if not directory.startswith(target):
                directory = os.path.normpath(os.path.join(target, directory))
            directories.append(directory)
    return directories


def _external_modules_folders(
    target: str, environment: Mapping[str, str], configured: Sequence[str]
) -> List[Tuple[str, bool]]:
    """The external modules folders joined to ``target``, and whether each stays inside.

    checkov keeps the modules it downloads in a folder it names by joining a name to
    the directory it scans, and with module downloads on it uses a module that is
    already there as it is, reading its Terraform files and following their local
    sources. The name is ``.external_modules`` unless ``--external-modules-download-path``
    gives another. ASH never passes that option, but the environment
    (``EXTERNAL_MODULES_DIR``) and the checkov config file ASH passes (``configured``
    holds the names it gives) can set it, and ASH cannot always tell which of the
    three checkov uses, so each one is returned that joins to an existing directory,
    in the order given and joined as checkov joins it, with whether it stays inside
    ``target`` once its links are followed. A name written outside ``target`` is the
    operator's own choice and is not returned. A name that starts inside it and that
    a link takes out is returned as leaving: the repository holds the link, and
    checkov follows it.
    """
    names = (
        _EXTERNAL_MODULES_FOLDER,
        environment.get(_EXTERNAL_MODULES_VARIABLE, ""),
        *configured,
    )
    folders: List[Tuple[str, bool]] = []
    for name in names:
        if not name:
            continue
        folder = os.path.join(target, name)
        try:
            if not os.path.isdir(folder):
                continue
            stays = _inside(folder, Path(target))
            if not stays and not _starts_inside(folder, Path(target)):
                continue
        except ValueError:
            continue
        if all(folder != known for known, _ in folders):
            folders.append((folder, stays))
    return folders


def _entries(directory: str) -> List[os.DirEntry[str]]:
    """The entries of ``directory`` sorted by name.

    ``OSError`` when it cannot be listed, which ``_listing`` reads as None.
    """
    with os.scandir(directory) as listing:
        return sorted(listing, key=attrgetter("name"))


def _listing(directory: str) -> Optional[List[os.DirEntry[str]]]:
    """The entries of ``directory`` sorted by name, or None when it cannot be listed."""
    try:
        return _entries(directory)
    except OSError:
        return None


def _is_directory(entry: os.DirEntry[str]) -> bool:
    """``entry`` is a directory itself: a link to one does not count.

    ``OSError`` when its type cannot be read: the listing gave none, and the
    directory cannot be searched.
    """
    return entry.is_dir(follow_symlinks=False)


def _is_directory_link(entry: os.DirEntry[str]) -> bool:
    """``entry`` is a link to a directory; a link that leads nowhere is not.

    A loop, a name that goes through a file and a vanished target (which ``entry``
    itself reads as no directory) lead nowhere: no path through them resolves, for
    ASH or for checkov, so there is nothing below them to read. ``OSError`` for any
    other failure to read the type of ``entry``, or of what it names.
    """
    try:
        return entry.is_symlink() and entry.is_dir()
    except OSError as error:
        if error.errno in _LEADS_NOWHERE:
            return False
        raise


def _csv(values: Sequence[str]) -> List[str]:
    """``values`` with each split on commas, as checkov reads a repeated flag."""
    return [part.strip() for value in values for part in value.split(",")]


def _names_a_sast_language(chosen: Sequence[str], skipped: Sequence[str]) -> bool:
    """Whether checkov finds a SAST language for the frameworks ``chosen``.

    ``chosen`` is a list with no ``all``. checkov's ``get_sast_languages`` finds none
    when ``sast`` is skipped, and otherwise one for each ``sast`` or ``sast_*`` name
    and for ``cdk``.
    """
    if "sast" in skipped:
        return False
    return any(name == "cdk" or name.startswith("sast") for name in chosen)


def _terraform_runs(frameworks: Sequence[str], skip_frameworks: Sequence[str]) -> bool:
    """Whether checkov's Terraform runner runs, and so loads module sources.

    No ``--framework`` means ``all``. With ``all`` checkov keeps its runner list less
    the skipped names, and whether the skips empty that list is not known here, so
    ``all`` counts as running Terraform even when ``terraform`` is skipped. For an
    explicit list the set is worked out as checkov's ``RunnerFilter`` works it out:
    the names less the skipped ones, then, when no SAST language is left, every
    ``sast*`` name and ``cdk`` dropped. checkov keeps every runner when that set is
    empty, so Terraform runs then, as it does when the set holds ``terraform``.

    The ``terraform_json`` and plan frameworks alone load no module directory, so
    they do not count here. That is true of those frameworks alone: the plan
    enrichment directories are read whatever the frameworks
    (``module_source_refusal``).
    """
    chosen = _csv(frameworks) or ["all"]
    if "all" in chosen:
        return True
    skipped = _csv(skip_frameworks)
    remaining = set(chosen) - set(skipped)
    if _names_a_sast_language(chosen, skipped):
        if any(name.startswith("sast") for name in remaining):
            remaining = {name for name in remaining if not name.startswith("sast")}
            remaining.add("sast")
    else:
        remaining = {
            name for name in remaining if not name.startswith("sast") and name != "cdk"
        }
    return not remaining or "terraform" in remaining


def _is_file(entry: os.DirEntry[str]) -> bool:
    """``entry.is_file()`` with a link loop or a vanished file read as not a file."""
    try:
        return entry.is_file()
    except OSError:
        return False


class _Reader:
    """The module sources of one scan: the files checked and the directories to read.

    Module directories are read breadth first. A directory is known by the exact
    string checkov loads it under, because the relative sources below it resolve
    from that string, and one seen before is not read again.
    """

    def __init__(self, target: str, boundary: Path, boundary_text: str) -> None:
        self._target = target
        self._boundary = boundary
        self._boundary_text = boundary_text
        self._queue: deque[Tuple[str, int, str]] = deque()
        #: The real paths of the directories the external modules folder walk has
        #: read, for every folder of this reader: a directory that several links
        #: reach is read once.
        self._walked: Set[str] = set()

    def _where(self, path: str) -> str:
        """``path`` as the refusals name a place: below the target, relative; quoted."""
        return _shown(relative_display(path, self._target))

    def check_sources(
        self,
        staged_files: Optional[Sequence[Path]],
        skip_values: Sequence[str],
        environment: Mapping[str, str],
        external_modules_names: Sequence[str] = (),
    ) -> None:
        """Check every module source checkov would follow; raise for the first problem.

        After the files of the walk come the Terraform files below each external
        modules folder (``_external_modules_folders``, with ``external_modules_names``
        the names the checkov config file gives; one that a link takes out of the
        target is refused), then the module directories the sources reach.
        """
        self._queue_managed_directories(environment)
        if staged_files:
            files = sorted(
                os.path.abspath(staged)
                for staged in staged_files
                if _is_terraform_name(staged.name)
            )
        else:
            files = _root_files(
                self._target,
                _CheckovSkipPaths(skip_values),
                _legacy_filter(environment),
            )
        for path in files:
            self.check_file(path, os.path.dirname(path), 0)
        for folder, stays in _external_modules_folders(
            self._target, environment, external_modules_names
        ):
            if not stays:
                raise self._folder_leaves(folder)
            self._read_external_modules_folder(folder)
        seen = set()
        while self._queue:
            directory, depth, via = self._queue.popleft()
            if directory in seen:
                continue
            seen.add(directory)
            if len(seen) > MAX_MODULE_DIRECTORIES:
                raise _Refused(
                    f"the module sources reach more than {MAX_MODULE_DIRECTORIES} "
                    "module directories, more than ASH checks, and checkov reads the "
                    "Terraform files of each."
                )
            self.scan_directory(directory, depth, via)

    def _queue_managed_directories(self, environment: Mapping[str, str]) -> None:
        listing = os.path.join(self._target, ".terraform", "modules", "modules.json")
        try:
            directories = _managed_module_dirs(self._target, environment)
        except _Unreadable as unreadable:
            raise _Refused(
                f"{self._where(listing)}: ASH could not read it ({unreadable.reason}), "
                f"and with {_MANAGED_MODULES_VARIABLE} set checkov reads the "
                "directories it names as module directories."
            ) from None
        for directory in directories:
            try:
                if not _inside(directory, self._boundary):
                    raise _Refused(
                        f"{self._where(listing)}: an entry names "
                        f"{_shown(os.path.realpath(directory))}, outside "
                        f"{self._boundary_text}, and with {_MANAGED_MODULES_VARIABLE} "
                        "set checkov reads it as a module directory."
                    )
                if os.path.isdir(directory):
                    self._queue.append((directory.replace("//", "/"), 1, listing))
            except ValueError:
                continue

    def check_file(self, path: str, current: str, depth: int) -> None:
        """Follow the module sources in the file at ``path``, loaded for ``current``."""
        try:
            text = _read_text(path)
            candidates = [] if text is None else _candidates(path, text)
        except _Unreadable as unreadable:
            raise _Refused(
                f"{self._where(path)}: ASH could not read the module sources in it "
                f"({unreadable.reason}), and checkov reads the Terraform files of "
                "the directory a module source names."
            ) from None
        for value, is_hcl_string in candidates:
            forms = [value, _hcl_unescaped(value)] if is_hcl_string else [value]
            for form in dict.fromkeys(forms):
                self._follow(form, value, path, current, depth)

    def _follow(
        self, form: str, source: str, path: str, current: str, depth: int
    ) -> None:
        """Check one module source, as written (``source``) or decoded (``form``)."""
        if form in ("./", ".") or "\x00" in form:
            return
        if form.startswith("git::") and _local_git_source(form.removeprefix("git::")):
            raise _Refused(
                f"{self._where(path)}: the module source {_shown(source)} is a git "
                "source that git reads as a path on this host, and checkov's git "
                "loader clones it when its module downloads are on. Use a path "
                f"source inside {self._boundary_text}, or write a remote repository "
                "with its URL scheme, such as git::https://github.com/org/repo.git."
            )
        module_path = _module_path(form, path, current)
        if module_path is None:
            return
        try:
            if not _inside(module_path, self._boundary):
                raise _Refused(
                    f"{self._where(path)}: the module source {_shown(source)} names "
                    f"{_shown(os.path.realpath(module_path))}, outside "
                    f"{self._boundary_text}, and checkov reads the Terraform files "
                    "of the directory a module source names. Use a source inside "
                    f"{self._boundary_text}."
                )
            is_directory = os.path.isdir(module_path)
        except ValueError:
            return
        if is_directory:
            self._queue.append((module_path.replace("//", "/"), depth + 1, path))

    def _read_external_modules_folder(self, folder: str) -> None:
        """Check every Terraform file below ``folder``, as a module directory's files.

        The walk takes every name and applies no ``--skip-path`` value. A link to a
        directory is entered when it leads inside the boundary and refused when it
        leads outside it, and a directory that more than one link reaches is read
        once, by its real path. A directory that cannot be listed is refused:
        checkov reaches the modules below the folder by their paths, which takes only
        search permission, so ASH cannot tell which files it would read. So is an
        entry whose type cannot be read, which may be a directory or a link to one;
        a link that leads nowhere (a loop, a name through a file, a vanished target)
        is no directory, for nothing below it resolves. Each
        directory is read as a module directory is (its links are judged and its
        Terraform files checked, with the directory as ``current`` and at depth 1),
        whether or not any source names it.
        """
        pending = [folder]
        while pending:
            directory = pending.pop()
            real = os.path.realpath(directory)
            if real in self._walked:
                continue
            self._walked.add(real)
            try:
                entries = _entries(directory)
            except OSError as error:
                raise self._cannot_list(directory, folder, error) from None
            self._check_entries(directory, entries, 1, folder)
            below: List[str] = []
            for entry in entries:
                path = os.path.join(directory, entry.name)
                try:
                    is_directory = _is_directory(entry)
                    is_link = not is_directory and _is_directory_link(entry)
                except OSError as error:
                    raise self._cannot_read_type(path, folder, error) from None
                if is_link and not _inside(path, self._boundary):
                    raise self._link_leaves(path, folder)
                if is_directory or is_link:
                    below.append(path)
            pending.extend(reversed(below))

    def _folder_leaves(self, folder: str) -> _Refused:
        """The refusal for an external modules folder a link leads out of the target."""
        return _Refused(
            f"{self._where(folder)}: the external modules folder resolves to "
            f"{_shown(os.path.realpath(folder))}, outside {_shown(self._target)}, "
            "the directory checkov joins its name to; checkov reads the Terraform "
            "files of the modules below the folder it names, so it would read what "
            "the link points at. Replace the link with a directory inside "
            f"{_shown(self._target)}."
        )

    def _link_leaves(self, path: str, folder: str) -> _Refused:
        """The refusal for a link below ``folder`` that leaves the boundary."""
        return _Refused(
            f"{self._where(path)}: a link to a directory outside "
            f"{self._boundary_text}, in the external modules folder "
            f"{self._where(folder)}; checkov reaches the modules below the folder by "
            "their paths and reads the Terraform files of a module directory with no "
            "--skip-path applied, so it would read the files the link points at."
        )

    def _cannot_list(self, directory: str, folder: str, error: OSError) -> _Refused:
        """The refusal for ``directory``, in or at ``folder``, that cannot be listed."""
        reason = error.strerror or type(error).__name__
        what = "the external modules folder" if directory == folder else "it"
        return _Refused(
            f"{self._where(directory)}: {what} cannot be listed ({reason}), and "
            "checkov reaches the modules below the external modules folder "
            f"{self._where(folder)} by their paths and reads their Terraform files "
            "with no --skip-path applied, so ASH cannot tell which files it would read."
        )

    def _cannot_read_type(self, path: str, folder: str, error: OSError) -> _Refused:
        """The refusal for an entry of ``folder`` whose type cannot be read."""
        reason = error.strerror or type(error).__name__
        return _Refused(
            f"{self._where(path)}: its type cannot be read ({reason}), and checkov "
            "reaches the modules below the external modules folder "
            f"{self._where(folder)} by their paths and reads their Terraform files "
            "with no --skip-path applied, so ASH cannot tell whether it is, or "
            "leads to, a directory checkov would read."
        )

    def scan_directory(self, directory: str, depth: int, via: str) -> None:
        """Read the Terraform files of a module directory, and check its links."""
        if depth > MAX_MODULE_DEPTH:
            raise _Refused(
                f"{self._where(via)}: the chain of module sources that reaches "
                f"{self._where(directory)} is longer than {MAX_MODULE_DEPTH}, more "
                "than ASH checks, and checkov reads the Terraform files of each "
                "directory in it."
            )
        entries = _listing(directory)
        if entries is not None:
            self._check_entries(directory, entries, depth, via)

    def _check_entries(
        self, directory: str, entries: Sequence[os.DirEntry[str]], depth: int, via: str
    ) -> None:
        """Judge the links among ``entries``, the listing of a module directory, and
        check its Terraform files."""
        for entry in entries:
            name = entry.name.lower()
            path = os.path.join(directory, entry.name)
            if name.endswith(MODULE_DIRECTORY_FILE_SUFFIXES) and self._leaves(
                entry, path
            ):
                raise _Refused(
                    f"{self._where(path)}: a link to a file outside "
                    f"{self._boundary_text}, in the module directory "
                    f"{self._where(directory)} that {self._where(via)} names; checkov "
                    "reads the Terraform files of a module directory with no "
                    "--skip-path applied, so it would read the file the link points at."
                )
            if name.endswith(TERRAFORM_SOURCE_SUFFIXES) and _is_file(entry):
                self.check_file(path, directory, depth)

    def _leaves(self, entry: os.DirEntry[str], path: str) -> bool:
        """Whether ``entry`` is a link to a regular file outside the boundary.

        An entry whose type cannot be read (``is_symlink`` raises when the listing
        gave no type and the directory cannot be searched) is not a link here:
        checkov skips such an entry too.
        """
        try:
            is_link = entry.is_symlink()
        except OSError:
            return False
        if not is_link or not _is_file(entry):
            return False
        try:
            return not _inside(path, self._boundary)
        except ValueError:
            return False


def _plan_enrichment_refusal(
    directory: str,
    boundary: Path,
    boundary_text: str,
    environment: Mapping[str, str],
    external_modules_folders: Sequence[str],
) -> Optional[str]:
    """Why checkov must not be run because of ``directory``, a plan enrichment
    directory, or None.

    A directory that does not exist is not read, and neither is one whose own name
    places it outside ``boundary``: the operator named it. One that starts inside
    ``boundary`` and that a link takes out is refused: the repository holds the
    link, and checkov parses where it leads. Any other is read as a scanned
    directory of its own, as checkov's Terraform parser reads it: with no
    ``--skip-path`` value, with the ignored and hidden names that ``environment``
    gives checkov still dropping what they name, and with its external modules
    folders.
    """
    try:
        if not os.path.isdir(directory):
            return None
        if not _inside(directory, boundary):
            if not _starts_inside(directory, boundary):
                return None
            return (
                f"{_shown(directory)} is a plan enrichment directory (the checkov "
                "config file's repo-root-for-plan-enrichment), and checkov reads it "
                "with its Terraform parser: the name leads through a link, and it "
                f"resolves to {_shown(os.path.realpath(directory))}, outside "
                f"{boundary_text}, where checkov would read the Terraform files. "
                f"Name a directory inside {boundary_text}."
            )
    except ValueError:
        return None
    reader = _Reader(os.path.abspath(directory), boundary, boundary_text)
    try:
        reader.check_sources(None, [], environment, external_modules_folders)
    except _Refused as refused:
        return (
            f"{_shown(directory)} is a plan enrichment directory (the checkov config "
            "file's repo-root-for-plan-enrichment), and checkov reads it with its "
            f"Terraform parser: {refused.detail}"
        )
    return None


def module_source_refusal(
    target: Path,
    *,
    boundary: Path,
    boundary_text: str,
    skip_values: Sequence[str],
    staged_files: Optional[Sequence[Path]],
    environment: Mapping[str, str],
    frameworks: Sequence[str],
    skip_frameworks: Sequence[str],
    external_modules_folders: Sequence[str] = (),
    plan_enrichment_directories: Sequence[str] = (),
) -> Optional[str]:
    """Why checkov must not be run on ``target`` because of a Terraform module source, or None.

    checkov reads the ``.tf`` and ``.hcl`` files of the directory a top-level
    ``module`` block's ``source`` names, and the module sources in those, with no
    ``--skip-path`` applied there (``_load_modules`` in checkov 3.3.26's
    ``terraform/tf_parser.py``). This reads the files checkov would, resolves each
    source as checkov does, and names the first source that leads outside
    ``boundary``, that git reads as a path on this host, or that reaches a module
    directory holding a link to a file outside ``boundary``, or a file whose module
    sources it cannot read.

    Where it and checkov can disagree it reads more, not less. It resolves a few
    forms checkov does not load as local ones too (a bare ``..``, and on Windows
    ``.\\``, ``..\\`` and a leading ``\\``), and it reads a file whose bytes do not
    decode. The exception is a module checkov downloads during its own run: it is
    not read. A module an earlier run downloaded is, below the external modules
    folder: with module downloads on, checkov uses a module that is already below
    ``<target>/.external_modules`` (or the folder ``EXTERNAL_MODULES_DIR`` in
    ``environment`` names, or one of ``external_modules_folders``, the names the
    checkov config file gives ``external-modules-download-path``) and follows the
    local sources in its files. Every Terraform file below each such folder is
    checked, whatever the download setting and whatever name filter or
    ``--skip-path`` value would drop it. A folder that a link takes out of
    ``target`` is refused, as is a link to a directory below it that leads outside
    ``boundary``; one that leads inside ``boundary`` is followed, and a directory
    that more than one link reaches is read once. The folder, or a directory below
    it, that cannot be listed is refused, since checkov reaches the modules below it
    by their paths. So is an entry below the folder whose type cannot be read: it
    may be a directory, or a link to one.

    ``plan_enrichment_directories`` are the directories checkov's
    ``repo-root-for-plan-enrichment`` option names, as absolute paths (the option is
    set by the checkov config file, since ASH passes none). With ``--file`` the
    runner registry, and with ``--deep-analysis`` the plan runner, parse each with
    checkov's Terraform parser, which follows local module sources and applies no
    ``--skip-path``, whichever frameworks run. Each one inside ``boundary`` is read
    as a scanned directory of its own, with no skip value and with its external
    modules folders. One whose own name places it outside ``boundary`` is the
    operator's own choice and is not read; one that starts inside ``boundary`` and
    that a link takes out is refused.

    ``boundary_text`` names the boundary in the text. ``skip_values`` are the
    ``--skip-path`` values checkov is started with, ``staged_files`` the files it is
    handed with ``--file`` (or None), ``environment`` the environment it is started
    with, and ``frameworks`` and ``skip_frameworks`` its ``--framework`` and
    ``--skip-framework`` values. ``target`` is read only when checkov's Terraform
    runner runs.
    """
    if _terraform_runs(frameworks, skip_frameworks):
        reader = _Reader(os.path.abspath(target), boundary, boundary_text)
        try:
            reader.check_sources(
                staged_files, skip_values, environment, external_modules_folders
            )
        except _Refused as refused:
            return refused.detail
    for directory in plan_enrichment_directories:
        refusal = _plan_enrichment_refusal(
            directory, boundary, boundary_text, environment, external_modules_folders
        )
        if refusal is not None:
            return refusal
    return None
