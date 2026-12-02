# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support notice holds no path on the machine that wrote it, and no command.

Why this exists
---------------
Results are shared: they are uploaded as CI artifacts, sent to CloudWatch Logs and S3,
attached to tickets and merged across machines. A notice is built from what ASH read on
the host, and a path under the user's home names the user, the interpreter and the
layout of the machine. So a notice carries tokens, ids and public sentences only, and
the command ASH builds for an upgrade path (which names the interpreter by its path)
stays on the terminal: the record has no field for it, and a key that tries to carry
one is dropped.

A text that holds a path is refused, not rewritten: a notice that quietly changed a
sentence would hide the writer's mistake from the test that should catch it.

The guard reads a path where a token starts, and a token starts after any character
that no word and no path is made of, not only after a space. A text read from the
host can put a path behind a bracket, a quote, an equals sign, a colon, a comma or a
semicolon as well as behind a space, so each shape is tried after each of those
characters too, and so is ordinary text that only looks like a path. A guard that
read a path only at the start of a text, after a space or after an equals sign would
pass every test that puts a path there and still let a path through behind any other
character.

The tests are in three groups. A path in any text field of a notice or of an upgrade
path is refused, whichever kind of path it is and whatever stands before it (the
must-flag side). Ordinary text, the register's own sentences among it, is accepted
(the must-not-flag side, so a guard that refused everything would fail). And a key a
record does not declare is not kept.

A refusal counts only when it is the guard's, at the field's own place: a text that
some other check refused would pass a test that asked for any error at all, so each
case reads where the error is and what it says. An accepted text counts only when it is
kept as it was written. Every field of a notice and of an upgrade path is either planted
with text here or holds a word from a fixed list, and a test says so, so a field added
later is tried by the must-flag tests or that test fails. What the guard accepts and a
reader might take for a path is listed with its reason (the known passes), so a change
that refuses it fails a test that says why.
"""

import json
from dataclasses import dataclass
from typing import Literal, get_args, get_origin

import pytest
from pydantic import ValidationError

from automated_security_helper.base.support_register import REGISTER, VOCABULARY
from automated_security_helper.models.asharp_model import (
    SupportNotice,
    UpgradePathNotice,
)
from tests.unit.models._support_notice_helpers import cpu_notice, upgrade_path

pytestmark = pytest.mark.unit

#: A backslash, named by its code point so the unicode escape below is spelled out
#: without writing a backslash and a ``u`` in a row in this file.
BACKSLASH = chr(0x5C)

LOCAL_PATHS = {
    "an absolute path": "/home/alice/.local/share/uv/tools/ash/bin/python",
    "a macOS home": "/Users/alice/Library/Caches/uv",
    "a root path": "/root/.cache",
    "a home shorthand": "~/.cache/uv",
    "another user's home": "~alice/bin",
    "a drive path": "C:\\Users\\alice\\AppData\\Local\\uv",
    "a drive path with slashes": "c:/work/repo",
    "a network share": "\\\\fileserver\\share\\ash",
    # The shapes a Windows run reads that the three above do not cover: a path from
    # the root of the current drive, and the two prefixes that put \\?\ or \\.\ in
    # front of a drive or a share. The drive in \\?\C:\ follows a backslash, so it is
    # not the start of a token and the drive rule alone never sees it.
    "a path from the root of the drive": "\\Users\\alice\\AppData\\Local\\uv",
    "an extended-length path": "\\\\?\\C:\\Users\\alice\\AppData\\Local\\uv",
    "an extended-length path with slashes": "\\\\?\\c:/work/alice/repo",
    "an extended-length network share": "\\\\?\\UNC\\fileserver\\share\\ash",
    "a device path": "\\\\.\\C:\\Users\\alice\\AppData",
    "a file URI": "file:///home/alice/ash",
    "a file URI in capitals": "FILE:///home/alice/ash",
    "a file URI in mixed case": "File:///home/alice/ash",
    "a file URI with a drive": "file:///c:/users/alice",
    # A scheme with a word and a plus sign before ``file``: the form pip and npm give a
    # checkout on the machine (git+file:, hg+file:, svn+file:). The prefix makes it no
    # URL of another host, so it is read as the file URI it ends in.
    "a file URI behind a scheme prefix": "git+file:///home/alice/ash",
    # The shapes the rules above still pass. A network share the way
    # PureWindowsPath(r"\\fileserver\share").as_posix() writes it, and a POSIX path
    # whose leading slash is doubled: the second slash follows a slash, which is
    # never the start of a token, so the rule for an absolute path never reaches it.
    # And a drive with a path that is relative to the drive's own current directory:
    # the colon is followed by a name, not by a separator.
    "a network share in forward slashes": "//fileserver/share/alice/ash",
    "a path with a doubled leading slash": "//home/alice/.venv/bin/python",
    "a drive-relative path": "C:Users\\alice\\AppData",
    # The same two shapes with the separators written another way. Two separators in a
    # row start a share or a doubled root whatever they are and however many: a third
    # slash, a share that mixes a slash and a backslash in either order, and the share
    # as repr() or json.dumps() spells it, with every backslash doubled.
    "a path with a tripled leading slash": "///home/alice/.venv/bin/python",
    "a share with a slash and a backslash": "/\\fileserver\\share\\alice",
    "a share with a backslash and a slash": "\\/fileserver/share/alice",
    "a share with its backslashes doubled": "\\\\\\\\fileserver\\\\share\\\\alice",
    # What the guard refuses still, now that it leaves a URL's own text and an escape
    # alone. The text after a URL is not the URL's; a flag's or a key's value is a path
    # whatever stands before it; a root of the drive is one unless a single letter
    # follows its backslash, as an escape's does (\n), so a segment of two letters, one
    # that starts like an escape (\U) too, is refused; and a drive written with two
    # slashes is no URL, whose scheme is two characters or more.
    "a path after a URL": "https://host/x and /home/alice/.venv",
    "a path that is the value of a flag": "--prefix=/home/alice/.venv",
    "a path that is the value of a key": "root=/Users/alice/work",
    # A short option takes its value glued on, with no equals sign and no space, and the
    # slash then follows the option's letter, which is a word character.
    "a path glued to a short option": "-I/home/alice/.venv/include",
    "a drive root with a short first segment": "\\tmp\\alice\\work",
    "a drive root starting like an escape": "\\Uploads\\alice\\work",
    "a drive path with doubled slashes": "C://Users/alice/AppData",
    # The shapes a reviewer showed the guard refuses today, kept so that a change to
    # where a token starts cannot stop refusing them with no test to say so. A file URI
    # with a host part: what PureWindowsPath(r"\\fileserver\share\alice").as_uri()
    # writes, and the form RFC 8089 allows for the local host. And a path as repr(),
    # json.dumps(), a Markdown code span or a parenthesis writes it, with a quote, a
    # backtick or a bracket right before it.
    "a file URI with a host": "file://fileserver/share/alice",
    "a file URI for the local host": "file://localhost/home/alice",
    "a path in single quotes": "'/home/alice/.venv/bin/python'",
    "a path in the repr of a path object": "PosixPath('/home/alice')",
    "a path in a JSON string": '"C:\\\\Users\\\\alice"',
    "a path in a code span": "`~/.cache/uv`",
    "a path in parentheses": "(/root/.cache)",
}

#: Ordinary text a notice holds, each in a spelling a path guard could get wrong.
PLAIN_TEXT = {
    "an os and architecture pair": "ASH has no trivy 0.67.2 build for windows/arm64.",
    "a version and flags": "avx2, bmi2 and fma are missing (polars-runtime-32 1.44.2).",
    "a version range": "Python 3.15.0; ASH declares >=3.11,<3.15",
    "a URL": "See https://docs.pola.rs/user-guide/installation/ for the runtime.",
    "a docs link": "how-to/supported-configurations.md#host-cpu-below-polars-runtime",
    "slashes inside words": "Linux/macOS, TCP/IP, and/or and n/a are words.",
    "spaced punctuation": "a / b, 3 ~ 4, about ~5 minutes, and Section C: the processor.",
    "a relative path": "Run ./scripts/check or ../tool/check from the project.",
    "backslashes that start no path": "a\\b, a lone \\ and 5 \\ 3 are not paths.",
    "words that are not a file URI": (
        "Set it aside: the file: prefix, a FILE: label and profile: are words."
    ),
    # Doubled slashes and colons that start no path. The "//" of a URL follows the
    # colon of its scheme, and a letter before a colon is a drive only when it stands
    # alone, not when it ends a word.
    "a URL with a host and a path": "https://host/path",
    "a URL of another scheme": "s3://bucket/prefix/key",
    "a URL with credentials": "ssh://git@host/owner/repo.git",
    "a URL with a doubled slash in its path": "https://host//path/to/file",
    "an image tag": "ubuntu:22.04",
    "a runtime and its build": "polars:runtime-32",
    "a time": "20:54",
    "a ratio": "3:1",
    "all of them in a sentence": (
        "ubuntu:22.04 started at 20:54, the ratio was 3:1 and s3://bucket/key held "
        "polars:runtime-32."
    ),
    # A URL's path is the URL's. GitLab's "/-/" and a path in a query start a token by
    # the character before them, and are no path on the machine that wrote the notice.
    "a GitLab URL": "https://gitlab.com/gitlab-org/gitlab/-/issues/1",
    "a GitLab URL in a sentence": (
        "Tracked at https://gitlab.com/group/project/-/merge_requests/3 for details."
    ),
    "a URL with a path in its query": "https://example.com/login?next=/docs",
    "a URL with a port and a dash segment": "http://localhost:8080/-/health",
    "a URL of another scheme with a dash segment": "s3://bucket/-/key",
    "a host and a path with a dash segment": "gitlab.com/group/project/-/wikis/home",
    # Escaped text read from the host or written by repr(): an escape at the start of
    # a token is not the start of a path from the root of a drive.
    "an issue banner": "Debian GNU/Linux 12 \\n \\l",
    "a carriage return and a line feed": "(\\r\\n)",
    "a tab escape": "one \\t two",
    "a hex escape": "value \\x41",
    "a unicode escape": f"name {BACKSLASH}u00e9",
}

#: What the guard accepts although a reader might take it for a path, each with the
#: reason it is accepted. A text here is no ordinary text, so it is not in PLAIN_TEXT, and
#: no path the guard reads, so it is not in LOCAL_PATHS. The test that holds it fails
#: when a change makes the guard refuse it, so the change is made on purpose and the
#: entry moves to LOCAL_PATHS.
KNOWN_PASSES = {
    # What is left of a CI runner's Windows workspace (D:\a\repo\repo, or D:\a\1\s) once
    # its drive letter is taken off. A backslash and one letter read as an escape (\a is
    # the bell, as \n, \r, \t and \l are), and the guard must not refuse an escape: the
    # issue banner and the line break in PLAIN_TEXT are escapes. A segment of two
    # letters or more it does refuse, so \tmp is a path and \a is not.
    "a CI runner's workspace without its drive": "\\a\\alice\\repo",
}

#: What a text read from the host can put around a path: the character right before it
#: and the one that closes it, as in ``(/opt/x/bin/python)`` and
#: ``--python=/opt/x/bin/python``. None of them needs a space in front of the path: it
#: starts a token because the character before it is none of a word, a slash, a dot, a
#: backslash, a tilde or a dash. The word before the colon, the comma and the semicolon
#: makes each of them read as the label of a value.
SURROUNDINGS = {
    "after an opening parenthesis": ("(", ")"),
    "after an opening bracket": ("[", "]"),
    "after an opening brace": ("{", "}"),
    "after a less-than sign": ("<", ">"),
    "after a greater-than sign": (">", ""),
    "after an equals sign": ("--python=", ""),
    "after a single quote": ("'", "'"),
    "after a double quote": ('"', '"'),
    "after a backtick": ("`", "`"),
    "after a colon": ("interpreter:", ""),
    "after a comma": ("interpreter,", ""),
    "after a semicolon": ("interpreter;", ""),
}

#: The shapes tried after each of those characters, by their names in LOCAL_PATHS: a
#: path from the root, from a home, from a drive or from a drive's own directory, a
#: share written with forward slashes, with backslashes or with a mix of both, a path
#: from the root of the current drive, an extended-length path, a file URI, a file URI
#: behind a scheme prefix and a path glued to a short option. Between them they use
#: every rule of the guard that starts a path.
EMBEDDED_SHAPES = (
    "an absolute path",
    "a home shorthand",
    "a drive path",
    "a drive-relative path",
    "a network share",
    "a network share in forward slashes",
    "a share with a slash and a backslash",
    "a share with a backslash and a slash",
    "a share with its backslashes doubled",
    "a path from the root of the drive",
    "an extended-length path",
    "a file URI",
    "a file URI behind a scheme prefix",
    "a path glued to a short option",
)

#: Every shape after every character, as the text a field would hold. Two forward
#: slashes right after a colon are the ``//`` of a URL, and what follows is the URL's,
#: so a share written with forward slashes is tried after every character but a colon.
#: Every other shape is no URL and is tried after a colon too.
EMBEDDED_LOCAL_PATHS = {
    f"{shape} {where}": before + LOCAL_PATHS[shape] + after
    for where, (before, after) in SURROUNDINGS.items()
    for shape in EMBEDDED_SHAPES
    if not (before.endswith(":") and LOCAL_PATHS[shape].startswith("//"))
}

#: Text that has the look of a path and is none, by what it is. A guard that took the
#: first slash, tilde or colon it met after one of those characters for the start of a
#: path would refuse these. The last two have a short option in front of a slash that
#: starts no path: two spellings of one option, and an option with a relative path.
LOOKALIKES = {
    "an os and architecture pair": "windows/arm64",
    "a ratio": "1/2",
    "an alternative": "and/or",
    "a relative path": "./check",
    "a bare tilde": "~",
    "a URL": "https://host/path",
    "a pair of option spellings": "-v/--verbose",
    "a short option and a relative path": "-I./include",
}

#: Each of those after each of the characters above, as the text a field would hold.
EMBEDDED_LOOKALIKES = {
    f"{name} {where}": before + text + after
    for where, (before, after) in SURROUNDINGS.items()
    for name, text in LOOKALIKES.items()
}

#: Ordinary text with a character of a path in it and no path: the value after an
#: equals sign, a version, a package and its version in parentheses, a list of flags
#: and a file name with no directory. The lookalikes after every character follow.
EMBEDDED_PLAIN_TEXT = {
    "a key and its value": "key=value",
    "a flag and its value": "--python=python3.12",
    "a version": "1.44.2",
    "a package and its version in parentheses": "(polars-runtime-32 1.44.2)",
    "a list of flags": "avx2, bmi2 and fma",
    "a file name without a directory": "check.py",
    "a file name that starts with a dot": ".ash.yaml",
    **EMBEDDED_LOOKALIKES,
}


def _fields_of_a_notice(text: str) -> dict:
    """Each text field of a notice, with ``text`` in it and the rest left right."""
    notice = cpu_notice().model_dump(mode="json")
    path = notice["paths"][0]
    return {
        "id": {**notice, "id": text},
        "scope": {**notice, "scope": text},
        "dimension": {**notice, "dimension": text},
        "message": {**notice, "message": text},
        "polyfill": {**notice, "polyfill": text},
        "found": {**notice, "found": text},
        "facts value": {**notice, "facts": {"arch": text}},
        "facts name": {**notice, "facts": {text: "amd64"}},
        "docs": {**notice, "docs": text},
        "docs url": {**notice, "docs_url": text},
        "path id": {**notice, "paths": [{**path, "id": text}]},
        "path summary": {**notice, "paths": [{**path, "summary": text}]},
        "path docs": {**notice, "paths": [{**path, "docs": text}]},
        "path docs url": {**notice, "paths": [{**path, "docs_url": text}]},
    }


@dataclass(frozen=True)
class Place:
    """Where a case plants its text, and what the refusal of that text looks like."""

    #: The model that holds the field, and the field's name in it.
    model: type
    field: str
    #: Where the error is located: the field, or an upgrade path's place and field.
    loc: tuple
    #: What the guard calls the text it refuses. None for a fact's name, which the
    #: register's closed list refuses and the guard for a path never sees.
    named: str | None


TEXT_FIELDS = {
    "id": Place(SupportNotice, "id", ("id",), "id"),
    "scope": Place(SupportNotice, "scope", ("scope",), "scope"),
    "dimension": Place(SupportNotice, "dimension", ("dimension",), "dimension"),
    "message": Place(SupportNotice, "message", ("message",), "message"),
    "polyfill": Place(SupportNotice, "polyfill", ("polyfill",), "polyfill"),
    "found": Place(SupportNotice, "found", ("found",), "found"),
    "facts value": Place(SupportNotice, "facts", ("facts",), "a fact"),
    "facts name": Place(SupportNotice, "facts", ("facts",), None),
    "docs": Place(SupportNotice, "docs", ("docs",), "docs"),
    "docs url": Place(SupportNotice, "docs_url", ("docs_url",), "docs_url"),
    "path id": Place(UpgradePathNotice, "id", ("paths", 0, "id"), "id"),
    "path summary": Place(
        UpgradePathNotice, "summary", ("paths", 0, "summary"), "summary"
    ),
    "path docs": Place(UpgradePathNotice, "docs", ("paths", 0, "docs"), "docs"),
    "path docs url": Place(
        UpgradePathNotice, "docs_url", ("paths", 0, "docs_url"), "docs_url"
    ),
}

FIELDS = list(_fields_of_a_notice("x"))

#: The fields an ordinary text can be in. The name of a fact is one of the register's,
#: so no ordinary text is a name: the closed list refuses it, whatever it holds.
FREE_TEXT_FIELDS = [field for field in FIELDS if field != "facts name"]

#: What the guard says when it refuses a path, after the name of the text, and what the
#: closed list of fact names says.
PATH_REFUSAL = "holds a path on the machine that wrote the notice"
FACT_NAME_REFUSAL = "a fact has a name the support register does not declare"

#: The fields of each model that no case plants a text in: each holds a word from a fixed
#: list, so there is no text to plant. The ``paths`` of a notice is the list of upgrade
#: paths, whose own fields are the cases that begin with "path".
FIXED_WORDS = {
    SupportNotice: {"level", "behavior", "raised"},
    UpgradePathNotice: {"group", "kind"},
}


def _the_refusal_of(field: str, text: str) -> ValidationError:
    """The error a notice with ``text`` in ``field`` is refused with."""
    with pytest.raises(ValidationError) as refused:
        SupportNotice.model_validate(_fields_of_a_notice(text)[field])
    return refused.value


def _assert_the_guard_refused(field: str, text: str) -> None:
    """``text`` in ``field`` is refused by the guard of that field, at the field's own
    place, and the refusal quotes nothing it was given."""
    error = _the_refusal_of(field, text)
    place = TEXT_FIELDS[field]
    errors = error.errors(include_input=False)

    assert [entry["loc"] for entry in errors] == [place.loc], errors
    assert errors[0]["type"] == "value_error", errors
    if place.named is None:
        head = f"Value error, {FACT_NAME_REFUSAL}"
    else:
        head = f"Value error, {place.named} {PATH_REFUSAL}"
    assert errors[0]["msg"].startswith(head), errors
    # The refusal names the field and quotes nothing it was given.
    assert text not in str(error)
    assert "alice" not in str(error)
    assert "fileserver" not in str(error)


def _assert_kept_as_written(field: str, text: str) -> None:
    """``text`` in ``field`` is accepted and kept as it was written: the notice dumps to
    the record it was read from, so no text was rewritten on the way."""
    record = _fields_of_a_notice(text)[field]

    notice = SupportNotice.model_validate(record)

    assert notice.model_dump(mode="json") == record


@pytest.mark.parametrize("path", LOCAL_PATHS.values(), ids=list(LOCAL_PATHS))
@pytest.mark.parametrize("field", FIELDS)
def test_a_local_path_in_any_text_field_is_refused(field, path):
    for text in (path, f"Python runs at {path}."):
        _assert_the_guard_refused(field, text)


@pytest.mark.parametrize("text", PLAIN_TEXT.values(), ids=list(PLAIN_TEXT))
@pytest.mark.parametrize("field", FREE_TEXT_FIELDS)
def test_control_ordinary_text_is_accepted(field, text):
    _assert_kept_as_written(field, text)


@pytest.mark.parametrize("text", PLAIN_TEXT.values(), ids=list(PLAIN_TEXT))
def test_a_fact_name_is_one_of_the_registers_whatever_the_text_is(text):
    """The reason the control above leaves the name of a fact out: the names are a closed
    list, so ordinary text is refused as a name, by the list and not by the guard."""
    errors = _the_refusal_of("facts name", text).errors(include_input=False)

    assert [entry["loc"] for entry in errors] == [("facts",)], errors
    assert errors[0]["msg"].startswith(f"Value error, {FACT_NAME_REFUSAL}"), errors


@pytest.mark.parametrize("text", KNOWN_PASSES.values(), ids=list(KNOWN_PASSES))
@pytest.mark.parametrize("field", FREE_TEXT_FIELDS)
def test_a_known_pass_is_accepted_for_the_reason_its_entry_gives(field, text):
    for each in (text, f"Python runs at {text}."):
        _assert_kept_as_written(field, each)


@pytest.mark.parametrize(
    "embedded", EMBEDDED_LOCAL_PATHS.values(), ids=list(EMBEDDED_LOCAL_PATHS)
)
@pytest.mark.parametrize("field", FIELDS)
def test_an_embedded_local_path_is_refused_in_any_text_field(field, embedded):
    """A path is refused behind a bracket, a quote, an equals sign, a colon, a comma
    or a semicolon as it is behind a space, alone in a text and in a sentence."""
    for text in (embedded, f"ASH found {embedded} on this host."):
        _assert_the_guard_refused(field, text)


@pytest.mark.parametrize(
    "plain", EMBEDDED_PLAIN_TEXT.values(), ids=list(EMBEDDED_PLAIN_TEXT)
)
@pytest.mark.parametrize("field", FREE_TEXT_FIELDS)
def test_control_embedded_ordinary_text_is_accepted(field, plain):
    for text in (plain, f"ASH found {plain} on this host."):
        _assert_kept_as_written(field, text)


def test_the_cases_plant_a_text_in_every_field_they_name():
    assert list(TEXT_FIELDS) == FIELDS


@pytest.mark.parametrize(
    "model",
    [SupportNotice, UpgradePathNotice],
    ids=["SupportNotice", "UpgradePathNotice"],
)
def test_every_field_of_a_notice_is_planted_with_text_or_holds_a_fixed_word(model):
    """A field added to a notice or to an upgrade path is tried by the must-flag tests,
    or is a word from a fixed list, or this test fails and names it."""
    planted = {place.field for place in TEXT_FIELDS.values() if place.model is model}
    fixed = FIXED_WORDS[model]
    containers = {"paths"} if model is SupportNotice else set()

    assert planted | fixed | containers == set(model.model_fields)
    assert not planted & (fixed | containers)
    # A field in the fixed set holds a word from a list, so no text of a case fits it.
    for name in fixed:
        assert get_origin(model.model_fields[name].annotation) is Literal, name
    # The container holds upgrade paths, whose own fields are the cases "path ...".
    for name in containers:
        annotation = model.model_fields[name].annotation
        assert get_args(annotation) == (UpgradePathNotice,), name


def test_control_every_sentence_the_register_declares_is_accepted():
    """The guard must not refuse a word of what the register says: its reasons, its
    losses, what each stand-in replaces and each upgrade path's sentence. A sentence
    the register gained with a path in it would fail here, where it can be fixed."""
    texts: list[str] = []
    for row in REGISTER.rows:
        texts.append(row.reason)
        if row.lost is not None:
            texts.append(row.lost)
    for polyfill in REGISTER.polyfills:
        texts.append(polyfill.stands_in_for)
        if polyfill.difference is not None:
            texts.append(polyfill.difference)
    for path in REGISTER.paths:
        texts.append(path.summary)

    assert len(texts) > 40
    for text in texts:
        assert cpu_notice(message=text).message == text
        assert upgrade_path("probe", "same-os", text).summary == text


def test_control_every_id_and_token_the_register_declares_is_accepted():
    """The names a notice carries are the register's: the ids of its rows, stand-ins
    and paths, and the tokens its facts take. None of them holds a colon today, so the
    colon controls above are written out by hand; a name the register gains in a
    spelling the guard reads as a path would fail here, where it can be fixed."""
    names = [row.id for row in REGISTER.rows]
    names.extend(polyfill.id for polyfill in REGISTER.polyfills)
    names.extend(path.id for path in REGISTER.paths)
    for tokens in VOCABULARY.values():
        names.extend(tokens)

    assert len(names) > 40
    for name in names:
        notice = cpu_notice(id=name, polyfill=name, found=name, facts={"arch": name})
        assert (notice.id, notice.polyfill, notice.found) == (name, name, name)
        assert notice.facts == {"arch": name}
        assert upgrade_path(name, "same-os", "One sentence.").id == name


def test_a_command_attached_to_a_notice_or_a_path_is_not_kept():
    record = cpu_notice().model_dump(mode="json")
    command = "python -m uv pip install --python /home/alice/.venv/bin/python polars"
    record["command"] = command
    record["paths"][0]["command"] = command

    notice = SupportNotice.model_validate(record)
    dumped = notice.model_dump(mode="json")

    assert "command" not in dumped
    assert all("command" not in path for path in dumped["paths"])
    assert "alice" not in json.dumps(dumped)
    assert notice == cpu_notice()


def test_a_key_a_later_version_adds_is_dropped_and_the_record_still_loads():
    """The same rule from the reading side: a results file written by a newer ASH
    loads, and what the older one does not know is not carried on."""
    record = cpu_notice().model_dump(mode="json")
    record["severity_hint"] = "high"
    record["paths"][0]["rank"] = 3

    notice = SupportNotice.model_validate(record)

    assert notice == cpu_notice()
