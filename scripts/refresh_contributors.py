# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Refresh docs/data/contributors.json from GitHub.

This is the one script that reads GitHub for the README's contributors list. It asks the
GitHub CLI for the repository's contributors and for each person's display name, leaves
the bots out, and writes the data file in one fixed form. The README block is then drawn
from that file by scripts/_contributors_block.py, which reads no network at all.

    python scripts/refresh_contributors.py [--repo OWNER/NAME]

The CLI finds its own credentials: in the contributors workflow the job's token, on a
laptop the user's own login. This script neither reads nor prints one. It reaches GitHub
only through ``gh``, started with an argument list and never through a shell, and every
call has a time limit.

The exit status is 0 when the file was written or was already current, and 2 when the
refresh is refused. A refusal writes nothing and says why.

Why the count is read twice
---------------------------
A listing that lost a page looks exactly like a repository with fewer people, and
writing it would remove real contributors from the README with nothing red. So the
script reads the number of contributors a second way, with a request of another shape
(one row to a page, and the page number of the last page from the ``Link`` header), and
refuses a listing that does not match it. Both reads see the raw list, bots included,
so a bot is no reason for them to disagree. The count is checked before any name is
read, and before anything is written.

What goes in the file
---------------------
For each person who is not a bot: the login, the numeric id, the display name (null for
a person who has set none), the picture and profile addresses the id and the login give,
and the number of contributions, in the order the page shows them. A bot is a row whose
type GitHub reports as ``Bot``, or whose login ends in ``[bot]``; a bot is never asked
for a name. Nothing in the file says when it was written or by which run, so a run that
finds the same people writes nothing and the weekly run is silent in the common case.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Sequence
from pathlib import Path

from _contributors_block import (
    AVATAR_URL,
    DATA_FILE,
    LOGIN,
    PROFILE_URL,
    REPO_ROOT,
    REPOSITORY,
    DataError,
    is_count,
    parse_contributors,
    read_contributors,
)

#: What the script hands ``gh``: the arguments after the program's own name. A test hands
#: in a stand-in that answers from planted rows.
Runner = Callable[[Sequence[str]], str]

#: Seconds one ``gh`` call may take before the refresh gives up on it.
GH_TIMEOUT_SECONDS = 120
#: The contributors endpoint, read in pages of 100 for the listing and in pages of one
#: for the count.
LISTING = "repos/{repo}/contributors?per_page=100"
COUNTING = "repos/{repo}/contributors?per_page=1"
#: A repository name as GitHub spells one: an owner and a name, nothing else.
REPO_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
#: Row types that are not people. Anonymous rows carry an email and no account.
NOT_PEOPLE = ("Bot", "Anonymous")
#: The page number of the last page, in the one ``Link`` header value that names it.
_LAST_PAGE = re.compile(r'<[^>]*[?&]page=(\d+)[^>]*>\s*;\s*rel="last"')


class RefreshError(Exception):
    """The refresh is refused; the message says why, and nothing was written."""


# --- gh ------------------------------------------------------------------------------


def make_runner(gh: str = "gh") -> Runner:
    """A runner that starts ``gh`` with the arguments it is given and returns its output.

    Each failure comes back as a RefreshError in plain words: a ``gh`` that is not
    installed, one that does not answer in time, one that exits non-zero (with its own
    message, which names a rate limit or a missing login when that is the cause).
    """

    def run(args: Sequence[str]) -> str:
        command = [gh, *args]
        shown = " ".join(command)
        try:
            done = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                stdin=subprocess.DEVNULL,
                timeout=GH_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError:
            raise RefreshError(
                f"the GitHub CLI (`{gh}`) was not found; install it or put it on PATH"
            ) from None
        except subprocess.TimeoutExpired:
            raise RefreshError(
                f"`{shown}` did not answer within {GH_TIMEOUT_SECONDS} seconds"
            ) from None
        if done.returncode != 0:
            detail = " ".join(done.stderr.split()) or "no message"
            raise RefreshError(f"`{shown}` failed (exit {done.returncode}): {detail}")
        return done.stdout

    return run


# --- reading the listing and the count -----------------------------------------------


def _pages(text: str, what: str) -> list:
    """Every row of ``text``: one JSON list, or several lists one after another.

    ``gh api --paginate`` joins the pages of a list into one list. Older and newer
    builds can print them one after the other instead, and both read the same here.
    """
    decoder = json.JSONDecoder()
    rows: list = []
    position = 0
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position >= len(text):
            return rows
        try:
            value, position = decoder.raw_decode(text, position)
        except ValueError as error:
            raise RefreshError(
                f"{what} is not JSON ({error}); nothing was written"
            ) from None
        if not isinstance(value, list):
            raise RefreshError(
                f"{what} is not a list of contributors (GitHub sent "
                f"{type(value).__name__}); nothing was written"
            )
        rows.extend(value)


def read_rows(runner: Runner, repo: str) -> list:
    """The repository's contributors, every page of the listing, bots included."""
    text = runner(["api", "--paginate", LISTING.format(repo=repo)])
    return _pages(text, "the contributor listing")


def count_rows(runner: Runner, repo: str) -> int:
    """How many contributors the repository has, read with a request of its own shape.

    One row to a page, so the last page's number is the count. A repository with one
    contributor (or none) has no ``Link`` header, and its one page is counted instead.
    """
    text = runner(["api", "-i", COUNTING.format(repo=repo)]).replace("\r\n", "\n")
    head, separator, body = text.partition("\n\n")
    first, _, headers = head.partition("\n")
    if not separator or not first.startswith("HTTP/"):
        raise RefreshError(
            "could not read the contributor count: the answer to the count request "
            "was not an HTTP response; nothing was written"
        )
    status = first.split()[1] if len(first.split()) > 1 else ""
    if not status.startswith("2"):
        raise RefreshError(
            f"could not read the contributor count: GitHub answered `{first}`; "
            "nothing was written"
        )
    for line in headers.splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() == "link":
            last = _LAST_PAGE.search(value)
            if last is not None:
                return int(last.group(1))
    return len(_pages(body, "the contributor count"))


# --- turning rows into the file ------------------------------------------------------


def clean_name(raw: str) -> str | None:
    """A display name as the data file holds it, or None when nothing is left.

    Control characters go, and every run of white space (a newline, a tab, two spaces)
    becomes one space, with none at either end. The text is otherwise as the person
    wrote it; the page escapes it for HTML, and the file writes it as JSON.
    """
    kept = "".join(
        char for char in raw if char.isspace() or unicodedata.category(char) != "Cc"
    )
    return " ".join(kept.split()) or None


def _is_person(row: dict) -> bool:
    login = row.get("login")
    if row.get("type") in NOT_PEOPLE:
        return False
    return not (isinstance(login, str) and login.lower().endswith("[bot]"))


def _kept_rows(rows: Sequence[object]) -> list[dict]:
    """The rows that are people, each checked; the first bad row is refused by name."""
    kept: list[dict] = []
    for position, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise RefreshError(
                f"row {position} of the listing is not an object; nothing was written"
            )
        if not _is_person(row):
            continue
        login = row.get("login")
        if not isinstance(login, str) or not LOGIN.fullmatch(login):
            raise RefreshError(
                f"row {position} of the listing has no usable login ({login!r}); a "
                "login must be a GitHub user name; nothing was written"
            )
        for field in ("id", "contributions"):
            if not is_count(row.get(field)):
                raise RefreshError(
                    f"row {position} of the listing ({login}): {field} must be a "
                    "whole number above zero; nothing was written"
                )
        kept.append(row)
    return kept


def read_name(runner: Runner, login: str) -> str | None:
    """The display name on ``login``'s profile, cleaned; None for a person with none."""
    try:
        text = runner(["api", f"users/{login}"])
    except RefreshError as error:
        raise RefreshError(
            f"could not read the name of {login}: {error}; nothing was written"
        ) from None
    try:
        profile = json.loads(text)
    except ValueError:
        profile = None
    if not isinstance(profile, dict):
        raise RefreshError(
            f"the profile of {login} is not an object; nothing was written"
        )
    name = profile.get("name")
    if name is None:
        return None
    if not isinstance(name, str):
        raise RefreshError(
            f"the name on the profile of {login} is not text; nothing was written"
        )
    return clean_name(name)


def _document(repo: str, rows: Sequence[dict], names: dict[str, str | None]) -> dict:
    """The file's content: the people in the order the page shows them."""
    ordered = sorted(
        rows, key=lambda r: (-r["contributions"], r["login"].lower(), r["login"])
    )
    people = [
        {
            "avatar_url": AVATAR_URL.format(github_id=row["id"]),
            "contributions": row["contributions"],
            "id": row["id"],
            "login": row["login"],
            "name": names[row["login"]],
            "profile_url": PROFILE_URL.format(login=row["login"]),
        }
        for row in ordered
    ]
    return {"contributors": people, "repository": repo}


def _text(document: dict) -> str:
    """The file's bytes, as the repository's JSON formatter hook leaves them."""
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def refresh(root: Path, runner: Runner, repo: str) -> bool:
    """Read GitHub and write the data file under ``root``; True when its bytes changed.

    Nothing is written unless every read agrees: the listing matches the count, every
    kept row is sound, every name was read, and the renderer accepts the result. The
    file is replaced in one step, so a run cut short leaves the old file.
    """
    rows = read_rows(runner, repo)
    counted = count_rows(runner, repo)
    if len(rows) != counted:
        raise RefreshError(
            f"the contributor listing holds {len(rows)} rows but the count read says "
            f"{counted}; that is a partial read (a page was lost, or someone "
            "contributed between the two reads), so nothing was written; run it again"
        )
    kept = _kept_rows(rows)
    if not kept:
        raise RefreshError(
            f"{repo} lists no contributors once bots are left out; nothing was written"
        )
    names = {row["login"]: read_name(runner, row["login"]) for row in kept}
    text = _text(_document(repo, kept, names))
    try:
        parse_contributors(text)
    except DataError as error:
        raise RefreshError(f"{error}; nothing was written") from None
    target = root / DATA_FILE
    new = text.encode("utf-8")
    if target.is_file() and target.read_bytes() == new:
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_name(f".{target.name}.new")
    staging.write_bytes(new)
    staging.replace(target)
    return True


def main(
    argv: Sequence[str] | None = None,
    *,
    root: Path | None = None,
    runner: Runner | None = None,
) -> int:
    """Refresh the data file; ``root`` and ``runner`` are for tests."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--repo",
        default=REPOSITORY,
        help=f"the repository to read, OWNER/NAME (default: {REPOSITORY})",
    )
    args = parser.parse_args(argv)
    tree = REPO_ROOT if root is None else root
    try:
        if not REPO_NAME.fullmatch(args.repo):
            raise RefreshError(
                f"{args.repo!r} is not a repository name; use OWNER/NAME"
            )
        changed = refresh(tree, make_runner() if runner is None else runner, args.repo)
        count = len(read_contributors(tree))
    except (RefreshError, DataError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    people = f"{count} contributor{'' if count == 1 else 's'}"
    if changed:
        print(f"refreshed: {DATA_FILE} ({people} of {args.repo})")
    else:
        print(f"current: {DATA_FILE} ({people} of {args.repo}); nothing to write")
    return 0


if __name__ == "__main__":
    sys.exit(main())
