# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Render the README's contributors list from docs/data/contributors.json.

README.md and README.md.template each carry one generated block, ``contributors``,
between these two lines::

    <!-- BEGIN generated: contributors (scripts/_contributors_block.py) -->
    <!-- END generated: contributors -->

The block is an HTML table of profile pictures and names, eight to a row, each cell
linked to the person's GitHub profile. This script writes it from the data file and
from nothing else: it reads no network, no git history and no clock, so a run gives the
same bytes everywhere, and the pre-commit hook and the docs gate can run it offline.
scripts/refresh_contributors.py is the one script that reads GitHub and writes the
data file; the workflow that runs it opens a pull request when the list changes.

    python scripts/_contributors_block.py --check   report drift, write nothing
    python scripts/_contributors_block.py --fix     rewrite the block in both files

With neither flag it checks. The exit status is 0 when the block is current (or was
just written), 1 when it drifted, and 2 when the data file or a page is refused. A
refusal writes nothing.

Why the list is data and the block is a function of it
------------------------------------------------------
A list typed into the README goes stale the day someone merges, and a list read from
GitHub while rendering would tie every commit, and the docs gate, to the network and to
what the API says that minute. So the people live in a committed file, refreshed after
each release and once a week, and the block is whatever that file renders to. A commit
that changes either one fails the gate until the other agrees.

Why HTML, and why these pictures
--------------------------------
Markdown has no way to size a picture or lay pictures out in a grid, and the README is
read on GitHub, which renders the table below. The pictures use the numeric form,
``avatars.githubusercontent.com/u/<id>``, and not ``github.com/<login>.png``: the id
does not change when a person renames their account, and it is one request to the
picture host where the login form is a redirect first.

A block holds no blank line. A blank line ends an HTML block, and the indented rows
after it would be read as code.

What the data file may hold
---------------------------
One object with a ``contributors`` list, a ``repository`` name and, only for a file
seeded from the git log when GitHub could not be read, ``seeded``. Each person has
exactly ``login``, ``id``, ``name``, ``avatar_url``, ``profile_url`` and
``contributions``, and the two URLs are the ones the id and the login give, so a
mistyped or foreign URL is refused and never reaches the page. A bot is dropped here
as well as at refresh time. A file that lists nobody is refused, because rendering it
would erase the section.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from _generated_blocks import (
    WRITTEN,
    Drift,
    MarkerError,
    check_blocks,
    twin_files,
    write_blocks,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

#: The committed data, relative to the repository root.
DATA_FILE = "docs/data/contributors.json"
#: The page that carries the block; its template, when it has one, is filled with it.
PAGE = "README.md"
#: The block's name, and the script its begin marker names.
BLOCK = "contributors"
GENERATOR = "scripts/_contributors_block.py"
#: The repository the list is of, as scripts/refresh_contributors.py writes it.
REPOSITORY = "awslabs/automated-security-helper"
#: What a file seeded from the git log says about itself.
SEEDED = "partial-from-git-log"
#: What a person who wants a stale block repaired runs. ``--no-project``, so a run
#: does not sync the project environment; the script needs only the standard library.
FIX_COMMAND = (
    "uv run --no-project --python 3.13 python scripts/_contributors_block.py --fix"
)

#: The keys of the file, and of each person in it.
TOP_KEYS = ("contributors", "repository", "seeded")
PERSON_KEYS = ("login", "id", "name", "avatar_url", "profile_url", "contributions")

#: The two URLs a person's entry must carry, which the id and the login give.
AVATAR_URL = "https://avatars.githubusercontent.com/u/{github_id}?v=4"
PROFILE_URL = "https://github.com/{login}"
#: How the picture is asked for on the page: 64 pixels square.
PICTURE_SIZE = 64
#: Cells to a row, and the share of the row each one takes.
PER_ROW = 8
CELL_WIDTH = f"{100 / PER_ROW:g}%"
#: How many lines of a diff the report shows before it says how many it left out.
DIFF_LINES = 80

#: GitHub user names are letters, digits and hyphens, at most 39 long. Underscores are
#: allowed too, because enterprise-managed accounts carry one.
LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,38}")
#: The characters in a name that would break a line of the page.
_LINE_BREAKING = frozenset({"Cc", "Zl", "Zp"})


class DataError(Exception):
    """The data file cannot be used; the message says why in plain words."""


@dataclass(frozen=True)
class Person:
    """One entry of the data file, checked."""

    login: str
    github_id: int
    name: str | None
    avatar_url: str
    profile_url: str
    contributions: int

    @property
    def label(self) -> str:
        """What the page shows under the picture: the name, else the login."""
        return self.name or self.login


# --- the data file ---------------------------------------------------------------------


def _problem(position: int, who: str | None, what: str) -> DataError:
    where = f"entry {position}" if who is None else f"entry {position} ({who})"
    return DataError(f"{DATA_FILE}: {where}: {what}")


def is_count(value: object) -> bool:
    """A whole number above zero; ``True`` is a number to Python and not to the file."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def is_name(value: object) -> bool:
    """Text with a word in it, no space at either end, no double space, no control."""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    if "  " in value:
        return False
    return not any(unicodedata.category(char) in _LINE_BREAKING for char in value)


def _person(position: int, raw: object) -> Person | None:
    """The person an entry describes, or None for a bot, or DataError for a bad entry."""
    if not isinstance(raw, dict):
        raise _problem(position, None, "must be a JSON object")
    login = raw.get("login")
    if isinstance(login, str) and login.lower().endswith("[bot]"):
        return None
    shown = login if isinstance(login, str) and LOGIN.fullmatch(login) else None
    missing = [key for key in PERSON_KEYS if key not in raw]
    if missing:
        names = ", ".join(f"`{key}`" for key in missing)
        raise _problem(position, shown, f"{names} is missing")
    extra = sorted(set(raw) - set(PERSON_KEYS))
    if extra:
        raise _problem(
            position, shown, f"has keys the file does not use: {', '.join(extra)}"
        )
    if shown is None:
        raise _problem(
            position,
            None,
            "login must be a GitHub user name: letters, digits, `-` and `_`, "
            "at most 39 characters",
        )
    github_id = raw["id"]
    if not is_count(github_id):
        raise _problem(position, shown, "id must be a whole number above zero")
    name = raw["name"]
    if name is not None and not is_name(name):
        raise _problem(
            position,
            shown,
            "name must be text with no space at either end, no double space and no "
            "control character, or null for a person who has set none",
        )
    avatar_url = AVATAR_URL.format(github_id=github_id)
    if raw["avatar_url"] != avatar_url:
        raise _problem(position, shown, f"avatar_url must be {avatar_url}")
    profile_url = PROFILE_URL.format(login=shown)
    if raw["profile_url"] != profile_url:
        raise _problem(position, shown, f"profile_url must be {profile_url}")
    contributions = raw["contributions"]
    if not is_count(contributions):
        raise _problem(
            position, shown, "contributions must be a whole number above zero"
        )
    return Person(shown, github_id, name, avatar_url, profile_url, contributions)


def parse_contributors(text: str) -> list[Person]:
    """The people the data file lists, bots left out, in the order the page shows them.

    Most contributions first, then by login without regard to case. Raises DataError,
    with a message that names the file, for a file that is empty, is not JSON, has the
    wrong shape, holds an entry that is not what the refresh writes, lists a person
    twice, or lists nobody.
    """
    if not text.strip():
        raise DataError(
            f"{DATA_FILE} is empty; run scripts/refresh_contributors.py to fill it"
        )
    try:
        document = json.loads(text)
    except ValueError as error:
        raise DataError(f"{DATA_FILE} is not valid JSON ({error})") from None
    if not isinstance(document, dict) or not isinstance(
        document.get("contributors"), list
    ):
        raise DataError(f"{DATA_FILE} must be a JSON object with a `contributors` list")
    extra = sorted(set(document) - set(TOP_KEYS))
    if extra:
        raise DataError(
            f"{DATA_FILE} has keys the file does not use: {', '.join(extra)}"
        )
    if "repository" in document and not isinstance(document["repository"], str):
        raise DataError(f"{DATA_FILE}: `repository` must be text")
    if "seeded" in document and document["seeded"] != SEEDED:
        raise DataError(f'{DATA_FILE}: `seeded` must be "{SEEDED}", or left out')
    people: list[Person] = []
    by_login: dict[str, int] = {}
    by_id: dict[int, int] = {}
    for position, raw in enumerate(document["contributors"], start=1):
        person = _person(position, raw)
        if person is None:
            continue
        earlier = by_login.get(person.login.lower()) or by_id.get(person.github_id)
        if earlier is not None:
            raise _problem(
                position,
                person.login,
                f"is listed twice (entry {earlier} has the same login or id)",
            )
        by_login[person.login.lower()] = position
        by_id[person.github_id] = position
        people.append(person)
    if not people:
        raise DataError(
            f"{DATA_FILE} lists no contributors once bots are left out, and rendering "
            "it would erase the section; run scripts/refresh_contributors.py"
        )
    return sorted(people, key=lambda p: (-p.contributions, p.login.lower(), p.login))


def read_contributors(root: Path) -> list[Person]:
    """``parse_contributors`` of the data file under ``root``."""
    try:
        raw = (root / DATA_FILE).read_bytes()
    except FileNotFoundError:
        raise DataError(
            f"{DATA_FILE} does not exist; run scripts/refresh_contributors.py to "
            "create it"
        ) from None
    except OSError as error:
        raise DataError(f"{DATA_FILE} cannot be read: {error.strerror}") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DataError(f"{DATA_FILE} is not valid UTF-8") from None
    return parse_contributors(text)


# --- the block -------------------------------------------------------------------------


def _text(value: str) -> str:
    """``value`` as HTML text and attribute text.

    A brace is written as a character reference too: ``{{VERSION}}`` in a name would
    make the blocks library refuse the page, and a browser shows both forms alike.
    """
    escaped = html.escape(value, quote=True)
    return escaped.replace("{", "&#123;").replace("}", "&#125;")


def _cell(person: Person) -> str:
    label = _text(person.label)
    picture = f"{person.avatar_url}&s={PICTURE_SIZE}"
    return (
        f'<td align="center" valign="top" width="{CELL_WIDTH}">'
        f'<a href="{person.profile_url}">'
        f'<img src="{picture}" width="{PICTURE_SIZE}" height="{PICTURE_SIZE}" '
        f'alt="{label}"></a>'
        f"<br><sub><b>{label}</b></sub></td>"
    )


def render_block(people: Sequence[Person]) -> list[str]:
    """The lines of the block for ``people``, in the order given; no blank line."""
    lines = ["<table>"]
    for start in range(0, len(people), PER_ROW):
        row = people[start : start + PER_ROW]
        lines.append("  <tr>")
        lines.extend(f"    {_cell(person)}" for person in row)
        lines.append("  </tr>")
    lines.append("</table>")
    return lines


# --- checking and writing the pages ----------------------------------------------------


def find_drift(root: Path) -> list[Drift]:
    """The pages whose block is not what the data renders to; writes nothing."""
    body = {BLOCK: render_block(read_contributors(root))}
    return check_blocks(root, PAGE, body, GENERATOR)


def findings(root: Path) -> list[str]:
    """One line per problem, for the docs gate: a stale block, or a refusal.

    A stale block's line names the page and the command that repairs it. A refusal
    (an empty data file, a page that lost its markers) is a finding too, and is not
    followed by that command, which would not repair it.
    """
    try:
        drifts = find_drift(root)
    except (DataError, MarkerError) as error:
        return [str(error)]
    return [
        f"{drift.file}: block `{drift.block}` differs from what {DATA_FILE} renders "
        f"to; run: {FIX_COMMAND}"
        for drift in drifts
    ]


def _shown(diff: str) -> str:
    lines = diff.splitlines()
    if len(lines) <= DIFF_LINES:
        return diff
    left = len(lines) - DIFF_LINES
    return "\n".join([*lines[:DIFF_LINES], f"... and {left} more lines"])


def _named(root: Path) -> str:
    return " and ".join(twin_files(root, PAGE))


def main(argv: Sequence[str] | None = None, *, root: Path | None = None) -> int:
    """Check or fix the block; ``root`` is the tree to work in, the repository's by
    default. Returns 0 when the block is current, 1 on drift, 2 on a refusal."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="report a block that differs from the data and write nothing (default)",
    )
    mode.add_argument(
        "--fix",
        action="store_true",
        help="rewrite the block in the page and in its template",
    )
    args = parser.parse_args(argv)
    tree = REPO_ROOT if root is None else root
    try:
        people = read_contributors(tree)
        body = {BLOCK: render_block(people)}
        written: list[str] = []
        if args.fix:
            results = write_blocks(tree, PAGE, body, GENERATOR)
            written = [result.file for result in results if result.status == WRITTEN]
        drifts = check_blocks(tree, PAGE, body, GENERATOR)
    except (DataError, MarkerError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    for file in written:
        print(f"fixed: {file}: block `{BLOCK}` rewritten from {DATA_FILE}")
    if drifts:
        for drift in drifts:
            print(
                f"drift: {drift.file}: block `{drift.block}` differs from what "
                f"{DATA_FILE} renders to",
                file=sys.stderr,
            )
            print(_shown(drift.diff), file=sys.stderr)
        print(f"repair it with: {FIX_COMMAND}", file=sys.stderr)
        return 1
    if not written:
        count = len(people)
        print(
            f"ok: {_named(tree)} carry the `{BLOCK}` block that {DATA_FILE} renders "
            f"to ({count} contributor{'' if count == 1 else 's'})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
