# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Page claims about the scan subjects that the command line decides.

Most tests follow the pattern of test_page_claims.py: ``assert_on_page`` checks that a
sentence is still on its page, and the test then runs the real command to see that the
sentence is true, so a change to either half fails here.

The tests of scale-large-repos.md read their page the other way round. The page is
rendered for the release it pins, and the render respells the commands in its code, so a
sentence of the page can be about another command than the same sentence in its
template. Those tests read every clause of the committed page that names a workspace
scan and an option. Each such clause is run as the command line it names, spelled as
the page spells it, or it is reported, and a reported clause fails the tests: one that
names two workspace scans, or one in a spelling the reader does not know; one that
gives a code its prose does not state as an exit; one that states neither an exit nor
that the command takes none of the options; and one that states an exit but says, in
words the reader does not read, that the command does not take an option.

What is pinned:

- scale-large-repos.md: what the page says a workspace scan given ``--source-dir`` or a
  shard option exits, and which of those options it says the command does not take.
- reference/exit-codes.md: where an option typed before a subcommand goes, and the
  example the page gives of one that is refused; the options that belong to a workspace
  scan, which ``ash scan fs`` refuses; what ``ash scan workspace`` refuses; and the
  workspace file that the page's example names.
- how-to/migrate-to-scan-subjects.md: the workspace scan without its subject, the three
  variables that name what a scan scans, the ``--scanners`` row, which moves it to
  ``--add-scanners`` because ``--only-scanners`` would replace the default set, what
  that row says ``--add-scanners`` adds to and ``--only-scanners`` refuses to be
  combined with, and the command a container scan gives its image whatever spelling
  started it, with the pin a scan refuses for it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli import scan_group
from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from automated_security_helper.models.workspace import WorkspaceExitCode
from tests.unit.docs.test_page_claims import (
    EXIT_CODES,
    SCALE_LARGE_REPOS,
    _page_text,
    assert_on_page,
)

pytestmark = pytest.mark.unit

MIGRATE = "how-to/migrate-to-scan-subjects.md"

#: How a page names a workspace scan, and the start of its command line: the deprecated
#: option, alone, after ``ash scan`` or given to ``ash`` with no subcommand, and the
#: subject 3.9 gives a workspace scan.
_WORKSPACE_COMMANDS = {
    "--workspace": ("scan", "--workspace"),
    "ash --workspace": ("--workspace",),
    "ash scan --workspace": ("scan", "--workspace"),
    "ash scan workspace": ("scan", "workspace"),
}
#: A code span with one of these among its words names a workspace scan, in whatever
#: spelling: one whose words start with none of the spellings above is reported.
_WORKSPACE_WORDS = {"--workspace", "workspace"}
#: The options whose claims scale-large-repos.md is read for, each with the value a
#: command line gives it.
_DIRECTORY = {"--source-dir": "."}
_SHARDS = {"--shard-index": "0", "--shard-count": "2"}

_FENCE_LINE = re.compile(r"^\s*(```|~~~)")
_SPAN = re.compile(r"`([^`\n]+)`")
#: Where a clause ends: a full stop, a semicolon or a colon, then the next sentence, a
#: list item or a code span. The full stop of "e.g." or "i.e." ends no clause.
_CLAUSE_END = re.compile(r"(?<=[.;:])(?<!e\.g\.)(?<!i\.e\.)\s+(?=[A-Z`-])")
#: A table row, and the first line of a list item: each starts a paragraph of its own,
#: so that two rows, or two items, are never read as one clause.
_TABLE_ROW = re.compile(r"^\s*\|")
_LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
#: The code cell a table row starts with (``| 4 |``, ``| `4` |``): the exit it states.
_ROW_EXIT = re.compile(r"^\|\s*`?(\d)`?\s*\|")
#: The exit a clause states: "exit 4", "exits 5", "exit code 3", "exits with 5", "is
#: refused with 5", "refuses each of ... with 5", "refuses the option with 5".
_STATED_EXIT = re.compile(
    r"\b(?:exits?|refus(?:es|ed|e))"
    r"(?:\s+(?:each|of|and|or|it|them|either|both|the|one|option|options))*"
    r"\s+(?:with\s+)?(?:(?:exit\s+)?code\s+)?(\d)\b",
    re.IGNORECASE,
)
#: A code in a clause's prose: a digit on its own, not part of a word, version or
#: number.
_A_CODE = re.compile(r"(?<![\w.])\d(?!\w|\.\d)")
#: That a clause says the command takes none of the options it names: "takes no",
#: "does not take", "has no", "takes none of", "has none of", "takes neither" or
#: "has neither".
_TAKES_NONE = re.compile(
    r"\b(?:takes no|does not take|has no|(?:takes|has) (?:none|neither))\b"
)
#: Words that say a command does not take an option in a form ``_TAKES_NONE`` does not
#: read ("doesn't take", "accepts neither"). A clause that has them and states an exit
#: is reported: only its exit would be held to the command line.
_UNREAD_NONE = re.compile(r"\b(?:\w+n't|neither|nor|none)\b", re.IGNORECASE)

#: exit-codes.md (the usage-error paragraph): where an option typed before a subcommand
#: goes, and an example of one that is refused.
_AN_OPTION_BEFORE_A_SUBCOMMAND = (
    "An option given to `ash` before a subcommand goes to the command that the words "
    "after it name, as though it were typed after that command: to `get` in "
    "`ash config get`, and to `report` in `ash results report`. It is a usage error "
    "when that command does not take the option: `ash --source-dir . results report` "
    "exits 5, because `ash results report` has no `--source-dir`, while "
    "`ash --source-dir . config get` works, because `ash config get` takes it."
)

#: exit-codes.md (`ash scan`, code 4): a workspace option given with no workspace.
_THE_WORKSPACE_OPTIONS_WITHOUT_A_WORKSPACE = (
    "| 4 | A workspace error (see [Workspace mode](#workspace)); or, with the deprecated "
    "`ash scan` with no subject or `ash` with no subcommand, `--dry-run`, "
    "`--allow-missing-projects`, or `--workspace-config` given without `--workspace`. "
    "`ash scan fs` has none of the three and refuses each with 5 |"
)

#: exit-codes.md (`ash scan`, examples): the workspace file that the example names.
_A_MISSING_WORKSPACE_FILE = (
    "A workspace file that does not exist is a workspace error, 4:"
)
_THE_EXAMPLE_COMMAND = "ash scan workspace no-such.code-workspace"

#: exit-codes.md (`ash scan`, code 0, and Workspace mode, codes 4 and 5).
_A_WORKSPACE_DRY_RUN_EXITS_0 = (
    "Also `--version`, and `ash scan workspace` with `--dry-run`."
)
_THE_DIRECTORY_AND_THE_WORKSPACE = (
    "the deprecated `--workspace` is given with `--source-dir` or `ASH_SOURCE_DIR`, "
    "which `ash scan workspace` does not take (it refuses the option with 5 and does "
    "not read the variable)"
)
_THE_WORKSPACE_SUBJECT_REFUSES = (
    "`ash scan workspace` also exits 5 when it is given no file and `ASH_WORKSPACE` is "
    "not set, or an option it does not define, such as `--source-dir` or a shard "
    "option."
)

#: migrate-to-scan-subjects.md: the workspace scan, and the deprecated forms of it.
_THE_WORKSPACE_ROW = (
    "| `ash scan --workspace project.code-workspace` | "
    "`ash scan workspace project.code-workspace` | "
    "`ash --workspace project.code-workspace` moves the same way. "
    "`--workspace-config`, `--allow-missing-projects` and `--dry-run` go with the "
    "subject: `ash scan fs` does not take them. |"
)
_A_WORKSPACE_SCAN_WITHOUT_ITS_SUBJECT = (
    "A workspace scan reached without its subject, `ash scan --workspace "
    "project.code-workspace` or `ash --workspace project.code-workspace`, still runs "
    "in 3.9 and prints one deprecation line that names `ash scan workspace <file>`."
)

#: migrate-to-scan-subjects.md: the variables that name what a scan scans.
_THE_VARIABLES = (
    "`ASH_SOURCE_DIR` still names the directory to scan when you give no path "
    "argument, and `ASH_WORKSPACE` and `ASH_WORKSPACE_CONFIG` still name the file and "
    "the policy file of a workspace scan when you give no file argument and no "
    "`--workspace-config`."
)
_THE_VARIABLES_ARE_TOLD = (
    "A scan that reads one of them that way prints one deprecation line for it, as "
    "`--source-dir` does, and ASH 4.0 stops reading them for a scan. The argument, or "
    "`--workspace-config`, takes its place and prints no line."
)

#: migrate-to-scan-subjects.md: what `--add-scanners` adds to. A default set exists only
#: in `--mode precommit` or as the operator's `default_scanners.only`; elsewhere the
#: names the flag gives are the whole selection.
_THE_ADD_SCANNERS_SENTENCE = (
    "`--add-scanners` selects what `--scanners` did: it adds scanners to the default "
    "set of `--mode precommit`, or to the operator's `default_scanners.only`; with "
    "neither, the scanners it names are the whole selection."
)
#: migrate-to-scan-subjects.md: what `--only-scanners` does instead.
_THE_ONLY_SCANNERS_SENTENCE = (
    "`--only-scanners` states the whole selection instead: it replaces that default "
    "set and `default_scanners.only`, and it cannot be combined with "
    "`--add-scanners`, `--scanners` or `ASH_SCANNERS`."
)
#: migrate-to-scan-subjects.md: `--scanners`, whose line names no removal release.
_THE_SCANNERS_ROW = (
    "| `ash scan fs --scanners bandit,semgrep` | "
    "`ash scan fs --add-scanners bandit,semgrep` | "
    + _THE_ADD_SCANNERS_SENTENCE
    + " "
    + _THE_ONLY_SCANNERS_SENTENCE
    + " `ASH_SCANNERS` is deprecated with `--scanners`. `--scanners` keeps its behavior "
    "and prints one `DeprecationWarning:` line that names no removal release. |"
)

#: migrate-to-scan-subjects.md: the command a 3.9 `ash` gives the image, and the pin it
#: refuses for that.
_THE_IMAGE_IS_GIVEN_THE_3_9_COMMAND = (
    "In container mode a 3.9 `ash` starts `ash scan fs` inside the image, or "
    "`ash scan workspace` for a workspace scan, whatever spelling you type, so the "
    "image has to hold ASH 3.9 or later too."
)
_AN_OLDER_RELEASE_TAG_IS_REFUSED = (
    "Give `--ash-revision-to-install` a revision from 3.9 or later, or leave it out to "
    "build the image from the `ash` you run: a release tag before 3.9 is refused with "
    "exit code 3 before anything is built."
)

ORCHESTRATOR_CREATE = (
    "automated_security_helper.core.orchestrator.ASHScanOrchestrator.create"
)
_THE_SCANNERS_LINE_NAMES_NO_RELEASE = (
    "ASH 4.0 removes the old spellings, and their deprecation lines say so, except the "
    "line for `--scanners` and `ASH_SCANNERS`, which names no removal release."
)


def _invoke(args: list[str]):
    return CliRunner().invoke(app, args, prog_name="ash")


#: The color codes the console writes around a styled message.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _deprecation_lines(text: str) -> list[str]:
    prefixes = ("Deprecated:", "DeprecationWarning:")
    return [line for line in text.splitlines() if line.startswith(prefixes)]


@pytest.fixture(autouse=True)
def _in_an_empty_directory(tmp_path, monkeypatch):
    """The working directory holds nothing, and no variable of the host names a file,
    a directory, a shard, a policy or a scanner selection."""
    monkeypatch.chdir(tmp_path)
    for name in (
        "ASH_SOURCE_DIR",
        "ASH_OUTPUT_DIR",
        "ASH_CONFIG",
        "ASH_WORKSPACE",
        "ASH_WORKSPACE_CONFIG",
        "ASH_SHARD_INDEX",
        "ASH_SHARD_COUNT",
        "ASH_SCANNERS",
        "ASH_EXCLUDED_SCANNERS",
        "ASH_MODE",
        "ASH_IN_CONTAINER",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def engine(monkeypatch):
    """Stands in for the engine behind the subjects, so that no scan can start, and
    records what it was handed."""
    calls: list[dict] = []
    monkeypatch.setattr(
        scan_group,
        "run_ash_scan_cli_command",
        lambda *args, **kwargs: calls.append(kwargs),
    )
    return calls


@pytest.fixture
def no_scan(monkeypatch):
    """Replace the scan entry point with a recorder, so reaching it is visible."""
    calls: list[dict] = []
    monkeypatch.setattr(
        "automated_security_helper.cli.scan.run_ash_scan",
        lambda **kwargs: calls.append(kwargs),
        raising=True,
    )
    return calls


def _workspace(root: Path) -> Path:
    (root / "api").mkdir()
    path = root / "dev.code-workspace"
    path.write_text(json.dumps({"folders": [{"path": "api"}]}), encoding="utf-8")
    return path


class _Claim(NamedTuple):
    """One clause of a page about a workspace scan: the command line it names, the
    options it names, the exits it states, and whether it says the command takes none
    of the options."""

    command: tuple[str, ...]
    options: tuple[str, ...]
    exits: frozenset[int]
    takes_none: bool
    clause: str


def _prose_paragraphs(text: str) -> list[str]:
    """The paragraphs of a page outside its fenced blocks, each on one line. A table
    row is a paragraph of its own, and a list item starts one."""
    paragraphs: list[str] = []
    lines: list[str] = []

    def end() -> None:
        if lines:
            paragraphs.append(_one_line(" ".join(lines)))
            lines.clear()

    fenced = False
    for line in text.splitlines():
        if _FENCE_LINE.match(line):
            fenced = not fenced
            end()
        elif fenced:
            continue
        elif not line.strip():
            end()
        elif _TABLE_ROW.match(line):
            end()
            paragraphs.append(_one_line(line))
        else:
            if _LIST_ITEM.match(line):
                end()
            lines.append(line)
    end()
    return paragraphs


def _clauses(paragraph: str) -> list[str]:
    """``paragraph`` cut where each of its clauses ends, never inside a code span."""
    masked = _SPAN.sub(lambda span: f"`{'x' * len(span[1])}`", paragraph)
    cuts = list(_CLAUSE_END.finditer(masked))
    starts = [0, *(cut.end() for cut in cuts)]
    ends = [*(cut.start() for cut in cuts), len(paragraph)]
    return [paragraph[start:end] for start, end in zip(starts, ends, strict=True)]


def _named(clause: str, options: dict[str, str]):
    """The options, the workspace scans, and the spans that name a workspace scan in a
    spelling the reader does not know, that the code spans of ``clause`` name.

    A span names a workspace scan when its words start with one of the spellings in
    ``_WORKSPACE_COMMANDS``, so a file or an option after them does not hide it
    (`ash scan workspace dev.code-workspace --shard-index 0`), and a value after ``=``
    is set aside (`ash scan --workspace=dev.code-workspace`). A span that has one of
    ``_WORKSPACE_WORDS`` among its words, and does not start with such a spelling, is
    one the reader does not know (`ash --shard-index 0 scan workspace FILE`). A span
    names an option when one of its words is one, with ``=value`` or without
    (`--shard-index=0`).
    """
    named: dict[str, None] = {}
    commands: set[tuple[str, ...]] = set()
    unknown: list[str] = []
    for span in _SPAN.findall(clause):
        words = [word.partition("=")[0] for word in span.split()]
        for spelling in sorted(_WORKSPACE_COMMANDS, key=len, reverse=True):
            if words[: len(spelling.split())] == spelling.split():
                commands.add(_WORKSPACE_COMMANDS[spelling])
                break
        else:
            if _WORKSPACE_WORDS.intersection(words):
                unknown.append(span)
        for word in words:
            if word in options:
                named.setdefault(word)
    return tuple(named), commands, unknown


def _read_clauses(paragraph: str, options: dict[str, str]):
    """Each clause of ``paragraph`` that names a workspace scan and one of ``options``,
    as the clause, the options it names, the workspace scans it names, the spans that
    name one in a spelling the reader does not know, the exits it states, its prose and
    the exits its prose states.

    The prose is the clause without its code spans, except a span that holds only a
    code, which stays as that code: "exits `5`" states 5 as "exits 5" does. The exits
    it states are the prose's and, in a table row, the code that the row starts with.
    """
    row = _ROW_EXIT.match(paragraph)
    row_exits = [int(row[1])] if row else []
    for clause in _clauses(paragraph[row.end() :] if row else paragraph):
        named, commands, unknown = _named(clause, options)
        if named and (commands or unknown):
            prose = _SPAN.sub(lambda span: span[1] if span[1].isdigit() else "", clause)
            stated = [int(code) for code in _STATED_EXIT.findall(prose)]
            exits = frozenset([*row_exits, *stated])
            yield clause, named, commands, unknown, exits, prose, stated


def _paragraph_claims(paragraph: str, options: dict[str, str]) -> list[_Claim]:
    """The claims ``paragraph`` makes about a workspace scan given one of ``options``.

    A clause makes one when it names one workspace scan and one of the options in code
    spans. Its exits are the codes its prose states (``exit 4``, ``exits with 5``,
    ``is refused with 5``) and, in a table row, the code that the row starts with, and
    it says that the command takes none of the options it names when its prose says
    ``takes no``, ``does not take``, ``has no``, ``takes none of``, ``has none of``,
    ``takes neither`` or ``has neither``.

    A clause that names two workspace scans makes no claim: its verdict cannot be
    split between them. Nor does one that names a workspace scan in a spelling the
    reader does not know (``_unread_clauses`` reports both).
    """
    claims: list[_Claim] = []
    for clause, named, commands, unknown, exits, prose, _stated in _read_clauses(
        paragraph, options
    ):
        if len(commands) == 1 and not unknown:
            takes_none = _TAKES_NONE.search(prose) is not None
            claims.append(
                _Claim(next(iter(commands)), named, exits, takes_none, clause)
            )
    return claims


def _unread_clauses(paragraph: str, options: dict[str, str]) -> list[str]:
    """Each clause of ``paragraph`` that the page tests cannot hold to the command line,
    with the reason.

    A clause that names a workspace scan and one of ``options`` is reported when it
    names one in a spelling the reader does not know, when it names more than one, when
    its prose gives a code that it does not state as an exit, when it states no exit
    and does not say that the command takes none of the options, and when it states an
    exit but says in other words (``doesn't take``, ``accepts neither``) that the
    command does not take an option. Such a clause would otherwise be skipped, or be
    run and check nothing, or check its exit alone.
    """
    unread: list[str] = []
    for clause, _options, commands, unknown, exits, prose, stated in _read_clauses(
        paragraph, options
    ):
        if unknown:
            unread.append(
                f"{clause!r} names a workspace scan the reader does not know: "
                f"{', '.join(unknown)}"
            )
        elif len(commands) > 1:
            unread.append(f"{clause!r} names more than one workspace scan")
        elif len(_A_CODE.findall(prose)) > len(stated):
            unread.append(f"{clause!r} gives a code it does not state as an exit")
        elif not exits and _TAKES_NONE.search(prose) is None:
            unread.append(
                f"{clause!r} states no exit and no option the command does not take"
            )
        elif _TAKES_NONE.search(prose) is None and _UNREAD_NONE.search(prose):
            unread.append(
                f"{clause!r} says the command does not take an option in words the "
                "reader does not read"
            )
    return unread


def _page_claims(page: str, options: dict[str, str]) -> list[_Claim]:
    """Every claim the committed ``docs/content/<page>`` makes about a workspace scan
    given one of ``options``.

    The page is read as it is committed, rendered for the release it pins, so each
    command is named as that release spells it. The claims are not copied from its
    template and respelled: a respelling can turn a sentence about one command into a
    sentence about another, and the copy would be held to the first.
    """
    return [
        claim
        for paragraph in _prose_paragraphs(_page_text(page))
        for claim in _paragraph_claims(paragraph, options)
    ]


def _page_unread(page: str, options: dict[str, str]) -> list[str]:
    """Every clause of the committed ``docs/content/<page>`` that names a workspace
    scan and one of ``options`` and that the page tests cannot hold to the command
    line, each with the reason (see ``_unread_clauses``).

    A clause that the reader cannot read is reported and not skipped: a page that
    states an exit in words the reader does not know, or in a clause about two
    commands, would otherwise pass with nothing run for it.
    """
    return [
        problem
        for paragraph in _prose_paragraphs(_page_text(page))
        for problem in _unread_clauses(paragraph, options)
    ]


def _held_to_the_cli(
    claims: list[_Claim], options: dict[str, str], workspace: Path
) -> list[str]:
    """What is false in ``claims``, each run as the command lines it is about.

    Those are the command line with each option the claim names, alone, and with all of
    them, when it names more than one. Each has to exit with the code the claim states.
    A claim that the command takes none of the options holds only when the command
    refuses each of them, alone, as an option it does not define, with 5. No command
    line may be given two exits, by one claim or by two.
    """
    problems: list[str] = []
    stated: dict[tuple[str, ...], set[int]] = {}
    for claim in claims:
        command = " ".join(["ash", *claim.command])
        option_sets = [(option,) for option in claim.options]
        if len(claim.options) > 1:
            option_sets.append(claim.options)
        for given in option_sets:
            argv = [*claim.command, str(workspace)]
            for option in given:
                argv += [option, options[option]]
            stated.setdefault(tuple(argv), set()).update(claim.exits)
            result = _invoke(argv)
            output = _one_line(result.output)
            for code in sorted(claim.exits - {result.exit_code}):
                problems.append(
                    f"{claim.clause!r}: `{command}` with {' '.join(given)} exits "
                    f"{result.exit_code}, not {code}: {output}"
                )
            undefined = (
                result.exit_code == ASH_EXIT_USAGE_ERROR
                and "No such option" in output
                and given[0] in output
            )
            if claim.takes_none and len(given) == 1 and not undefined:
                problems.append(
                    f"{claim.clause!r}: `{command}` takes {given[0]}, and with it "
                    f"exits {result.exit_code}: {output}"
                )
    for argv, exits in stated.items():
        if len(exits) > 1:
            problems.append(
                f"the page gives `ash {' '.join(argv)}` two exits, {sorted(exits)}"
            )
    return problems


def test_the_page_says_what_a_sharded_workspace_scan_exits(tmp_path, no_scan):
    """scale-large-repos.md (What sharding does not do).

    Every clause of the page, as committed, that names a workspace scan and a shard
    option is run as the command line it names. A workspace scan with ``--shard-index``
    or ``--shard-count`` exits 5 in either spelling, for two reasons: the subject has no
    shard options, while the deprecated ``--workspace`` has both and refuses either
    beside it (``_validate_shard_options`` in cli/scan.py, in 3.8.0 as in this tree).
    So a page that names the deprecated form cannot say that it takes neither. The
    workspace holds a project that a scan would read, so an exit of 5 is the refusal and
    not a scan. A clause that the reader cannot hold to the command line fails the test
    instead of being skipped.
    """
    claims = _page_claims(SCALE_LARGE_REPOS, _SHARDS)
    workspace = _workspace(tmp_path)

    problems = [
        *_page_unread(SCALE_LARGE_REPOS, _SHARDS),
        *_held_to_the_cli(claims, _SHARDS, workspace),
    ]

    assert not problems, "\n".join(problems)
    assert claims and all(claim.exits or claim.takes_none for claim in claims), claims
    assert no_scan == [], no_scan


def test_the_page_says_what_a_workspace_scan_given_a_directory_exits(tmp_path, no_scan):
    """scale-large-repos.md (Scan a multi-project workspace, the exit code).

    Every clause of the page, as committed, that names a workspace scan and
    ``--source-dir`` is run as the command line it names. The deprecated ``--workspace``
    takes ``--source-dir`` and refuses the pair as the workspace error, 4
    (``_handle_workspace_mode`` in cli/scan.py, in 3.8.0 as in this tree), and the page
    has to say that and give the command line no other exit. The subject has no
    ``--source-dir`` and refuses it with 5, and a page that names the subject is held to
    that instead. A clause that the reader cannot hold to the command line fails the
    test instead of being skipped.
    """
    claims = _page_claims(SCALE_LARGE_REPOS, _DIRECTORY)
    workspace = _workspace(tmp_path)

    problems = [
        *_page_unread(SCALE_LARGE_REPOS, _DIRECTORY),
        *_held_to_the_cli(claims, _DIRECTORY, workspace),
    ]

    assert not problems, "\n".join(problems)
    assert claims and all(claim.exits or claim.takes_none for claim in claims), claims
    deprecated = {
        code
        for claim in claims
        if claim.command == ("scan", "--workspace")
        for code in claim.exits
    }
    assert deprecated == {WorkspaceExitCode.WORKSPACE_ERROR}, claims
    assert no_scan == [], no_scan


def test_the_page_reader_reads_one_claim_from_each_clause():
    """The reader of the two tests above.

    A paragraph is cut into its clauses outside its code spans, and a clause that names
    a workspace scan and one of the options is a claim: its command line, the options,
    the exits it states, and whether it says the command takes none of them. Read so, a
    sentence that gives the deprecated option and ``--source-dir`` exit 4 and then says
    that ``ash scan --workspace`` takes no ``--source-dir``, so it exits 5, gives one
    command line two exits. The text of a fenced block is not read.
    """
    deprecated = ("scan", "--workspace")
    first = "The `--workspace` option and `--source-dir` together also exit 4"
    second = "`ash scan --workspace` takes no `--source-dir`, so it exits 5 instead."
    sharded = "`ash scan workspace` with `--shard-index` or `--shard-count` exits 5."

    def read(paragraph: str, options: dict[str, str]) -> list[tuple]:
        return [
            (claim.command, claim.options, claim.exits, claim.takes_none)
            for claim in _paragraph_claims(paragraph, options)
        ]

    assert read(f"{first}; {second}", _DIRECTORY) == [
        (deprecated, ("--source-dir",), {4}, False),
        (deprecated, ("--source-dir",), {5}, True),
    ]
    assert read(f"{first}.", _DIRECTORY) == [
        (deprecated, ("--source-dir",), {4}, False)
    ]
    assert read(sharded, _SHARDS) == [
        (("scan", "workspace"), ("--shard-index", "--shard-count"), {5}, False)
    ]
    assert _prose_paragraphs(f"```text\n{second}\n```\n\n{first}.\n") == [f"{first}."]


@pytest.mark.parametrize(
    ("clause", "command", "exits"),
    [
        pytest.param(
            "`ash scan workspace` with `--shard-index` is refused with 5.",
            ("scan", "workspace"),
            {5},
            id="is-refused-with",
        ),
        pytest.param(
            "`ash scan workspace` with `--shard-index` exits with 5.",
            ("scan", "workspace"),
            {5},
            id="exits-with",
        ),
        pytest.param(
            "`ash scan workspace` refuses each of `--shard-index` and `--shard-count` "
            "with 5.",
            ("scan", "workspace"),
            {5},
            id="refuses-each-of-two-options-with",
        ),
        pytest.param(
            "`ash scan workspace dev.code-workspace --shard-index 0` exits 5.",
            ("scan", "workspace"),
            {5},
            id="a-file-and-an-option-in-one-span",
        ),
        pytest.param(
            "`ash scan workspace` with `--shard-index=0` exits 5.",
            ("scan", "workspace"),
            {5},
            id="an-option-given-its-value-with-an-equals-sign",
        ),
        pytest.param(
            "`ash --workspace` with `--shard-index` exits 5.",
            ("--workspace",),
            {5},
            id="the-deprecated-option-given-to-ash",
        ),
        pytest.param(
            "`ash scan --workspace=dev.code-workspace` with `--shard-index` exits 5.",
            ("scan", "--workspace"),
            {5},
            id="the-deprecated-option-given-its-file-with-an-equals-sign",
        ),
        pytest.param(
            "`ash scan workspace` with a shard option (e.g. `--shard-index`) exits 5.",
            ("scan", "workspace"),
            {5},
            id="a-code-span-after-e-g",
        ),
        pytest.param(
            "`ash scan --workspace FILE` with `--shard-index` exits 1.",
            ("scan", "--workspace"),
            {1},
            id="the-deprecated-option-given-a-file",
        ),
        pytest.param(
            "`ash scan workspace` with `--shard-index` exits `5`.",
            ("scan", "workspace"),
            {5},
            id="an-exit-in-a-code-span-of-its-own",
        ),
    ],
)
def test_the_page_reader_reads_each_way_a_page_states_an_exit(clause, command, exits):
    """The reader reads one claim, with its command line and its exit, from each of
    these clauses.

    The exit is stated as ``exits 5``, ``exits with 5``, ``is refused with 5`` or
    ``refuses each of ... with 5``, and a code that a code span holds alone is read as
    that code. A code span names a workspace scan when its words start with one of the
    spellings in ``_WORKSPACE_COMMANDS``, whatever follows them (a file, an option and
    its value), and an option when one of its words is it, with ``=value`` or without.
    The full stop of ``e.g.`` ends no clause. A clause whose deprecated option is given
    a file is read too, so the exit it states is held to the command line like any
    other.
    """
    (claim,) = _paragraph_claims(clause, {**_DIRECTORY, **_SHARDS})

    assert (claim.command, claim.exits) == (command, exits), claim


@pytest.mark.parametrize(
    "clause",
    [
        pytest.param(
            "`ash scan workspace` has none of `--shard-index` and `--shard-count`.",
            id="has-none-of",
        ),
        pytest.param(
            "`ash scan workspace` takes none of `--shard-index` and `--shard-count`.",
            id="takes-none-of",
        ),
        pytest.param(
            "`ash scan workspace` takes neither `--shard-index` nor `--shard-count`.",
            id="takes-neither",
        ),
        pytest.param(
            "`ash scan workspace` has neither `--shard-index` nor `--shard-count`.",
            id="has-neither",
        ),
    ],
)
def test_the_page_reader_reads_each_way_a_page_says_the_command_takes_none(clause):
    """The reader reads, from each of these clauses, that the command takes none of the
    options it names, so the claim is held to the command line's refusal of each one
    as an option it does not define, and the clause is not reported."""
    (claim,) = _paragraph_claims(clause, _SHARDS)

    assert claim.command == ("scan", "workspace"), claim
    assert claim.options == ("--shard-index", "--shard-count"), claim
    assert claim.takes_none, claim
    assert _unread_clauses(clause, _SHARDS) == []


@pytest.mark.parametrize(
    ("paragraph", "reason", "claims"),
    [
        pytest.param(
            "Unlike `ash scan --workspace`, `ash scan workspace` does not take "
            "`--source-dir`.",
            "names more than one workspace scan",
            0,
            id="two-workspace-scans-and-takes-none",
        ),
        pytest.param(
            "`ash scan workspace` with `--source-dir` gives 5.",
            "gives a code it does not state as an exit",
            1,
            id="a-code-that-no-exit-states",
        ),
        pytest.param(
            "`ash scan --workspace` with `--source-dir` exits 4 or 5.",
            "gives a code it does not state as an exit",
            1,
            id="a-second-code-after-the-exit",
        ),
        pytest.param(
            "`ash scan --workspace` with `--source-dir` exits 4, and "
            "`ash scan workspace` with it exits 5.",
            "names more than one workspace scan",
            0,
            id="two-workspace-scans-with-an-exit-each",
        ),
        pytest.param(
            "`ash scan workspace` with `--shard-index` is a usage error, 5.",
            "gives a code it does not state as an exit",
            1,
            id="a-usage-error-with-its-code",
        ),
        pytest.param(
            "`ash scan workspace` with `--shard-index` has exit status 5.",
            "gives a code it does not state as an exit",
            1,
            id="an-exit-status",
        ),
        pytest.param(
            "`ash scan workspace` doesn't take `--shard-index`.",
            "states no exit and no option the command does not take",
            1,
            id="a-contraction-of-takes-none",
        ),
        pytest.param(
            "`ash --shard-index 0 scan workspace dev.code-workspace` exits 5.",
            "names a workspace scan the reader does not know",
            0,
            id="a-workspace-scan-in-a-spelling-the-reader-does-not-know",
        ),
        pytest.param(
            "`ash scan --workspace` doesn't take `--shard-index`, and exits 5.",
            "says the command does not take an option in words the reader",
            1,
            id="a-contraction-of-takes-none-beside-an-exit",
        ),
        pytest.param(
            "`ash scan --workspace` accepts neither `--shard-index` nor "
            "`--shard-count`, and exits 5.",
            "says the command does not take an option in words the reader",
            1,
            id="another-verb-for-takes-none-beside-an-exit",
        ),
    ],
)
def test_the_page_reader_reports_a_clause_it_cannot_hold_to_the_cli(
    paragraph, reason, claims
):
    """A clause that names a workspace scan and an option, and that the reader cannot
    hold to the command line, is reported and not skipped.

    That is a clause that names two workspace scans, whose exit cannot be told from the
    scan it is about, or one in a spelling the reader does not know (an option before
    the subcommand), so that no claim is read from it; a clause whose prose gives a
    code that it does not state as an exit (``gives 5``, ``exits 4 or 5``,
    ``a usage error, 5``, ``has exit status 5``); a clause that states no exit and does
    not say that the command takes none of the options (``doesn't take``); and a clause
    that states an exit but says in words the reader does not read (``doesn't take``,
    ``accepts neither``) that the command does not take an option, which would hold its
    exit alone. Each is reported once, with its reason, and ``claims`` is how many
    claims the reader reads from it.
    """
    options = {**_DIRECTORY, **_SHARDS}

    unread = _unread_clauses(paragraph, options)

    assert len(unread) == 1, unread
    assert reason in unread[0], unread
    assert len(_paragraph_claims(paragraph, options)) == claims, paragraph


@pytest.mark.parametrize(
    ("paragraph", "read"),
    [
        pytest.param(
            "`ash scan --workspace` with `--source-dir` exits 4.",
            True,
            id="a-clause-with-an-exit",
        ),
        pytest.param(
            "It does not combine with workspace scans: `ash scan --workspace` with "
            "`--shard-index` or `--shard-count` exits 5.",
            True,
            id="a-sentence-after-a-colon",
        ),
        pytest.param(
            "The `--workspace` option and `--source-dir` together also exit 4.",
            True,
            id="the-deprecated-option-by-its-own-name",
        ),
        pytest.param(
            "`ash scan --workspace` takes no `--source-dir`, so it exits 5 instead.",
            True,
            id="takes-no-and-an-exit",
        ),
        pytest.param(
            "`--workspace-config` with `--source-dir` exits 5.",
            False,
            id="an-option-that-names-no-workspace-scan",
        ),
        pytest.param(
            "`ash scan workspace` has none of `--shard-index` and `--shard-count`, "
            "and refuses each with 5.",
            True,
            id="has-none-of-and-an-exit",
        ),
    ],
)
def test_the_page_reader_reports_nothing_for_a_clause_it_holds(paragraph, read):
    """Control for the test above: a clause that the reader holds to the command line
    is reported as nothing.

    A clause is held when it names one workspace scan and one of the options, and
    states one exit or says that the command takes none of the options. The second and
    third are clauses of scale-large-repos.md, and the third names the deprecated scan
    by ``--workspace`` alone. ``--workspace-config`` is no workspace scan, so a clause
    about it is not read at all. The last says, in words the reader reads
    (``has none of``), that the command takes none of the options, beside its exit.
    """
    options = {**_DIRECTORY, **_SHARDS}

    assert _unread_clauses(paragraph, options) == []
    assert bool(_paragraph_claims(paragraph, options)) is read


def test_the_page_reader_reads_each_row_and_each_item_on_its_own():
    """A table row and each item of a list is a paragraph of its own, so two rows or
    two items are never read as one clause, and the code that a row starts with is the
    exit it states."""
    text = (
        "| 4 | `ash scan --workspace` with `--source-dir` |\n"
        "| 5 | `ash scan workspace` with `--source-dir` |\n"
        "\n"
        "- `ash scan --workspace` with `--shard-index` exits 5\n"
        "- `ash scan workspace` with `--shard-index` exits 5\n"
    )
    options = {**_DIRECTORY, **_SHARDS}

    paragraphs = _prose_paragraphs(text)

    assert len(paragraphs) == 4, paragraphs
    read = [
        (claim.command, claim.exits)
        for paragraph in paragraphs
        for claim in _paragraph_claims(paragraph, options)
    ]
    assert read == [
        (("scan", "--workspace"), {4}),
        (("scan", "workspace"), {5}),
        (("scan", "--workspace"), {5}),
        (("scan", "workspace"), {5}),
    ], read


def test_the_cli_check_reports_a_false_claim_and_a_line_given_two_exits(
    tmp_path, no_scan
):
    """The check that holds the claims of a page to the command line.

    The deprecated form takes ``--source-dir`` and refuses the pair as the workspace
    error, 4. A page that says so and then says that ``ash scan --workspace`` takes no
    ``--source-dir`` and exits 5 makes two claims about one command line. The check
    reports the second as false, since the command takes the option, and the command
    line as given two exits. Neither claim reaches a scan.
    """
    first = "The `--workspace` option and `--source-dir` together also exit 4"
    second = "`ash scan --workspace` takes no `--source-dir`, so it exits 5 instead."
    claims = _paragraph_claims(f"{first}; {second}", _DIRECTORY)

    problems = _held_to_the_cli(claims, _DIRECTORY, _workspace(tmp_path))

    assert any(
        "`ash scan --workspace` takes --source-dir" in problem for problem in problems
    ), problems
    assert any("two exits, [4, 5]" in problem for problem in problems), problems
    assert no_scan == [], no_scan


def test_an_option_before_a_subcommand_goes_to_the_command_it_names(tmp_path):
    """exit-codes.md (the usage-error paragraph).

    ``ash --source-dir . results report`` exits 5 and names the command the option was
    judged against, because ``report`` has no ``--source-dir``. The same option before
    ``config get``, which takes it, is not refused, and it reaches that command as
    though it were typed after it: the config ``get`` prints is the one in the
    directory the option names, whichever side of ``config get`` the option is on.
    """
    assert_on_page(EXIT_CODES, _AN_OPTION_BEFORE_A_SUBCOMMAND)
    refusal = "'ash results report' does not take --source-dir, given before it"
    project = tmp_path / "proj"
    project.mkdir()
    config = project / ".ash.yaml"
    config.write_text("project_name: payments-api\n", encoding="utf-8")

    refused = _invoke(["--source-dir", ".", "results", "report"])
    taken = _invoke(["--source-dir", ".", "config", "get"])
    before = _invoke(["--source-dir", "proj", "config", "get"])
    after = _invoke(["config", "get", "--source-dir", "proj"])

    assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
    assert refusal in _one_line(refused.output), refused.output
    assert taken.exit_code == 0, taken.output
    assert before.exit_code == after.exit_code == 0, (before.output, after.output)
    assert "payments-api" in before.output, before.output
    assert "payments-api" in after.output, after.output


@pytest.mark.parametrize(
    "given",
    [
        pytest.param(["--dry-run"], id="dry-run"),
        pytest.param(["--allow-missing-projects"], id="allow-missing-projects"),
        pytest.param(["--workspace-config", "policy.yaml"], id="workspace-config"),
    ],
)
@pytest.mark.parametrize(
    "prefix",
    [pytest.param(["scan"], id="scan"), pytest.param([], id="bare-ash")],
)
def test_the_options_of_a_workspace_scan_need_a_workspace(given, prefix, no_scan):
    """exit-codes.md (`ash scan`, code 4).

    Given to the deprecated form with no subject, ``ash scan`` or ``ash`` with no
    subcommand, which has no workspace, each option is the workspace error, 4.
    ``ash scan fs`` has none of the three, so it refuses each as a usage error, 5, and
    runs nothing.
    """
    assert_on_page(EXIT_CODES, _THE_WORKSPACE_OPTIONS_WITHOUT_A_WORKSPACE)

    deprecated = _invoke([*prefix, *given])
    on_fs = _invoke(["scan", "fs", ".", *given])

    assert deprecated.exit_code == WorkspaceExitCode.WORKSPACE_ERROR, deprecated.output
    assert "only applies in workspace mode" in _one_line(deprecated.output)
    assert on_fs.exit_code == ASH_EXIT_USAGE_ERROR, on_fs.output
    text = _one_line(on_fs.output)
    assert "No such option" in text, text
    assert given[0] in text, text
    assert no_scan == [], no_scan


def test_a_workspace_file_that_does_not_exist_is_the_workspace_error(no_scan):
    """exit-codes.md (`ash scan`, examples): the command the page runs.

    The file is refused as the workspace error before any scan starts.
    """
    assert_on_page(EXIT_CODES, _A_MISSING_WORKSPACE_FILE)
    assert_on_page(EXIT_CODES, _THE_EXAMPLE_COMMAND)

    result = _invoke(["scan", "workspace", "no-such.code-workspace"])

    assert result.exit_code == WorkspaceExitCode.WORKSPACE_ERROR, result.output
    assert no_scan == [], no_scan


def test_the_workspace_subject_takes_no_directory(tmp_path, monkeypatch, no_scan):
    """exit-codes.md (`ash scan`, code 0; Workspace mode, codes 4 and 5).

    ``ash scan workspace`` refuses ``--source-dir``, a shard option and a missing file
    with 5, unless ``ASH_WORKSPACE`` names the file: then the scan runs, as the
    migration page says it still does, and prints the deprecation line for the
    variable. It does not read ``ASH_SOURCE_DIR``, so a dry run with that variable set
    still exits 0, while the deprecated ``--workspace`` refuses the same variable with 4.
    The refusals and the dry runs end before a scan starts.
    """
    assert_on_page(EXIT_CODES, _A_WORKSPACE_DRY_RUN_EXITS_0)
    assert_on_page(EXIT_CODES, _THE_DIRECTORY_AND_THE_WORKSPACE)
    assert_on_page(EXIT_CODES, _THE_WORKSPACE_SUBJECT_REFUSES)
    workspace = _workspace(tmp_path)

    refused = _invoke(["scan", "workspace", str(workspace), "--source-dir", "."])
    sharded = _invoke(["scan", "workspace", str(workspace), "--shard-index", "0"])
    no_file = _invoke(["scan", "workspace"])
    monkeypatch.setenv("ASH_SOURCE_DIR", str(tmp_path))
    dry_run = _invoke(["scan", "workspace", str(workspace), "--dry-run"])
    deprecated = _invoke(["scan", "--workspace", str(workspace), "--dry-run"])
    monkeypatch.setenv("ASH_WORKSPACE", str(workspace))
    from_the_variable = _invoke(["scan", "workspace", "--dry-run"])

    assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
    assert "--source-dir" in _one_line(refused.output), refused.output
    assert sharded.exit_code == ASH_EXIT_USAGE_ERROR, sharded.output
    assert "No such option" in _one_line(sharded.output), sharded.output
    assert "--shard-index" in _one_line(sharded.output), sharded.output
    assert no_file.exit_code == ASH_EXIT_USAGE_ERROR, no_file.output
    assert dry_run.exit_code == WorkspaceExitCode.SUCCESS, dry_run.output
    assert deprecated.exit_code == WorkspaceExitCode.WORKSPACE_ERROR, deprecated.output
    assert "ASH_SOURCE_DIR" in deprecated.output, deprecated.output
    # With ASH_WORKSPACE exported the file is the variable's, so no file is no error.
    assert from_the_variable.exit_code == WorkspaceExitCode.SUCCESS, (
        from_the_variable.output
    )
    assert any(
        "ASH_WORKSPACE" in line for line in _deprecation_lines(from_the_variable.stderr)
    ), from_the_variable.stderr
    assert no_scan == [], no_scan


@pytest.mark.parametrize(
    "prefix",
    [pytest.param(["scan"], id="scan"), pytest.param([], id="bare-ash")],
)
def test_a_workspace_scan_without_its_subject_names_the_subject(
    tmp_path, prefix, no_scan
):
    """migrate-to-scan-subjects.md (Old and new spellings).

    ``ash scan --workspace FILE`` and ``ash --workspace FILE`` still run, each printing
    one deprecation line that names ``ash scan workspace <file>``, and the subject
    prints none. A dry run shows the plan and scans nothing.
    """
    assert_on_page(MIGRATE, _THE_WORKSPACE_ROW)
    assert_on_page(MIGRATE, _A_WORKSPACE_SCAN_WITHOUT_ITS_SUBJECT)
    workspace = _workspace(tmp_path)

    deprecated = _invoke([*prefix, "--workspace", str(workspace), "--dry-run"])
    subject = _invoke(["scan", "workspace", str(workspace), "--dry-run"])

    assert deprecated.exit_code == WorkspaceExitCode.SUCCESS, deprecated.output
    assert subject.exit_code == WorkspaceExitCode.SUCCESS, subject.output
    (line,) = _deprecation_lines(deprecated.stderr)
    assert "ash scan workspace <file>" in line, line
    assert _deprecation_lines(subject.stderr) == [], subject.stderr
    assert no_scan == [], no_scan


def test_the_variables_that_name_what_to_scan_are_told_once_each(engine, monkeypatch):
    """migrate-to-scan-subjects.md (below the table).

    A scan that reads ``ASH_SOURCE_DIR``, ``ASH_WORKSPACE`` or ``ASH_WORKSPACE_CONFIG``
    for what the command line left out prints one line for each variable it reads. A
    scan that is given the path, the file or the option prints none.
    """
    assert_on_page(MIGRATE, _THE_VARIABLES)
    assert_on_page(MIGRATE, _THE_VARIABLES_ARE_TOLD)
    monkeypatch.setenv("ASH_SOURCE_DIR", "/from/env")
    monkeypatch.setenv("ASH_WORKSPACE", "dev.code-workspace")
    monkeypatch.setenv("ASH_WORKSPACE_CONFIG", "policy.yaml")

    directory = _invoke(["scan", "fs"])
    workspace = _invoke(["scan", "workspace"])
    given = [
        _invoke(["scan", "fs", "given"]),
        _invoke(
            [
                "scan",
                "workspace",
                "given.code-workspace",
                "--workspace-config",
                "given.yaml",
            ]
        ),
    ]

    (directory_line,) = _deprecation_lines(directory.stderr)
    assert "ASH_SOURCE_DIR" in directory_line, directory_line
    file_line, policy_line = _deprecation_lines(workspace.stderr)
    assert "`ASH_WORKSPACE` " in file_line, file_line
    assert "`ASH_WORKSPACE_CONFIG` " in policy_line, policy_line
    assert directory.exit_code == 0, directory.output
    assert workspace.exit_code == 0, workspace.output
    handed = [
        (call.get("source_dir"), call.get("workspace"), call.get("workspace_config"))
        for call in engine
    ]
    assert handed == [
        ("/from/env", None, None),
        (None, "dev.code-workspace", "policy.yaml"),
        ("given", None, None),
        (None, "given.code-workspace", "given.yaml"),
    ], engine
    for result in given:
        assert result.exit_code == 0, result.output
        assert _deprecation_lines(result.stderr) == [], result.stderr


@pytest.mark.parametrize(
    ("given", "environment"),
    [
        pytest.param(["--scanners", "bandit"], {}, id="the-option"),
        pytest.param([], {"ASH_SCANNERS": "bandit"}, id="the-variable"),
    ],
)
def test_the_scanners_option_prints_one_line_that_names_no_removal_release(
    tmp_path, monkeypatch, given, environment
):
    """migrate-to-scan-subjects.md (the introduction and the ``--scanners`` row).

    ``--scanners`` and ``ASH_SCANNERS`` still select what they did and print one
    ``DeprecationWarning:`` line that names ``--only-scanners`` and ``--add-scanners``
    and no release. The line is the same for the option and for the variable, and it
    names the variable as well as the option.
    """
    from automated_security_helper.cli import scan as scan_module
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    assert_on_page(MIGRATE, _THE_SCANNERS_ROW)
    assert_on_page(MIGRATE, _THE_SCANNERS_LINE_NAMES_NO_RELEASE)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    forwarded: dict = {}

    def fake_run_ash_scan(**kwargs):
        forwarded.update(kwargs)
        return AshAggregatedResults()

    monkeypatch.setattr(scan_module, "run_ash_scan", fake_run_ash_scan)
    source = tmp_path / "src"
    source.mkdir()

    result = _invoke(
        [
            "scan",
            "fs",
            str(source),
            "--output-dir",
            str(tmp_path / "out"),
            "--no-progress",
            *given,
        ]
    )

    lines = [
        line
        for line in result.output.splitlines()
        if line.startswith("DeprecationWarning:")
    ]
    assert len(lines) == 1, result.output
    assert "--only-scanners" in lines[0] and "--add-scanners" in lines[0], lines[0]
    assert "ASH_SCANNERS" in lines[0], lines[0]
    assert not re.search(r"\bv?\d+\.\d+", lines[0]), lines[0]
    assert "remov" not in lines[0].lower(), lines[0]
    assert forwarded["scanners"] == ["bandit"], forwarded


def _selection_handed_to_the_orchestrator(
    monkeypatch, root: Path, *options: str
) -> dict:
    """What ``ash scan fs`` with *options* hands ``ASHScanOrchestrator.create``, which
    stops the run there, so no scanner starts."""
    # Besides the fixture's: each of these, exported, can stop the run before the
    # orchestrator is asked, with no defect in the selection.
    for name in (
        "ASH_STAGED",
        "ASH_CHANGED_FILES_ONLY",
        "ASH_BASE_REF",
        "ASH_BASELINE",
        "ASH_PLUGIN_MODULES",
    ):
        monkeypatch.delenv(name, raising=False)
    source = root / "src"
    source.mkdir(parents=True)
    with patch(ORCHESTRATOR_CREATE, side_effect=RuntimeError("stop")) as create:
        result = _invoke(
            [
                "scan",
                "fs",
                str(source),
                "--output-dir",
                str(root / "out"),
                "--no-progress",
                *options,
            ]
        )
    assert create.call_count == 1, result.output
    return create.call_args.kwargs


def test_add_scanners_adds_to_a_default_set_and_is_the_whole_selection_without_one(
    tmp_path, monkeypatch
):
    """migrate-to-scan-subjects.md (the ``--scanners`` row, on ``--add-scanners``).

    Outside ``--mode precommit``, with no ``default_scanners.only`` from the operator,
    the scanners ``--add-scanners`` names are the whole selection. In precommit mode
    they join the mode's default set, and beside the operator's ``only`` list they
    join that list. The page said the flag adds to the mode's default set in every
    mode. The command runs before the page is read, so a red at the page is the
    page's alone.
    """
    from automated_security_helper.interactions.run_ash_scan import (
        PRECOMMIT_MODE_SCANNERS,
    )

    local = _selection_handed_to_the_orchestrator(
        monkeypatch, tmp_path / "local", "--add-scanners", "bandit"
    )
    layers = local["selection_layers"]
    # The local mode has no default set, and no config gives one here.
    assert list(layers.mode_default) == [], layers
    assert local["enabled_scanners"] == ["bandit"], local["enabled_scanners"]
    # The orchestrator folds in the operator's default_scanners: empty, the flag is
    # still the whole selection; an only list, and the flag adds to it.
    assert layers.fold([], []).names == ["bandit"], layers
    assert set(layers.fold(["checkov"], []).names) == {"bandit", "checkov"}, layers

    precommit = _selection_handed_to_the_orchestrator(
        monkeypatch,
        tmp_path / "precommit",
        "--mode",
        "precommit",
        "--add-scanners",
        "grype",
    )
    assert set(precommit["enabled_scanners"]) == {"grype", *PRECOMMIT_MODE_SCANNERS}

    assert_on_page(MIGRATE, _THE_ADD_SCANNERS_SENTENCE)


def test_the_row_moves_scanners_to_add_scanners_and_only_scanners_replaces_the_set(
    tmp_path, monkeypatch
):
    """migrate-to-scan-subjects.md (the ``--scanners`` row, its new spelling).

    ``--add-scanners`` selects what ``--scanners`` did, in precommit mode and beside
    the operator's ``default_scanners.only``. ``--only-scanners`` replaces both, so a
    hook moved from ``--scanners semgrep`` to ``--only-scanners semgrep`` stopped
    running the other five scanners without a word. ``--only-scanners`` is refused
    beside either additive spelling and beside ``ASH_SCANNERS``. The commands run
    before the page is read, so a red at the page is the page's alone.
    """
    from automated_security_helper.interactions.run_ash_scan import (
        PRECOMMIT_MODE_SCANNERS,
    )

    handed = {
        flag: _selection_handed_to_the_orchestrator(
            monkeypatch,
            tmp_path / flag.lstrip("-"),
            "--mode",
            "precommit",
            flag,
            "semgrep",
        )
        for flag in ("--scanners", "--add-scanners", "--only-scanners")
    }
    with_the_default_set = {"semgrep", *PRECOMMIT_MODE_SCANNERS}
    assert set(handed["--scanners"]["enabled_scanners"]) == with_the_default_set
    assert set(handed["--add-scanners"]["enabled_scanners"]) == with_the_default_set
    assert list(handed["--only-scanners"]["enabled_scanners"]) == ["semgrep"]
    # Beside the operator's default_scanners.only, which the orchestrator folds in
    # after the CLI hands over its layers.
    operator_only = ["checkov"]
    beside_it = {
        flag: handed[flag]["selection_layers"].fold(operator_only, []).names
        for flag in handed
    }
    assert set(beside_it["--scanners"]) == {"semgrep", "checkov"}, beside_it
    assert set(beside_it["--add-scanners"]) == {"semgrep", "checkov"}, beside_it
    assert beside_it["--only-scanners"] == ["semgrep"], beside_it

    source = tmp_path / "refused-src"
    source.mkdir()
    for extra, environment in (
        (("--add-scanners", "grype"), {}),
        (("--scanners", "grype"), {}),
        ((), {"ASH_SCANNERS": "grype"}),
    ):
        with monkeypatch.context() as scoped:
            for name, value in environment.items():
                scoped.setenv(name, value)
            with patch(ORCHESTRATOR_CREATE, side_effect=RuntimeError("stop")) as create:
                refused = _invoke(
                    [
                        "scan",
                        "fs",
                        str(source),
                        "--output-dir",
                        str(tmp_path / "refused-out"),
                        "--no-progress",
                        "--only-scanners",
                        "bandit",
                        *extra,
                    ]
                )
        assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
        assert create.call_count == 0, refused.output

    assert_on_page(MIGRATE, _THE_ADD_SCANNERS_SENTENCE)
    assert_on_page(MIGRATE, _THE_ONLY_SCANNERS_SENTENCE)
    assert_on_page(MIGRATE, _THE_SCANNERS_ROW)


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param(["scan", "fs", "src"], id="scan-fs"),
        pytest.param(["scan", "--source-dir", "src"], id="scan-without-a-subject"),
        pytest.param(["--source-dir", "src"], id="bare-ash"),
    ],
)
def test_a_container_scan_gives_the_image_the_3_9_command_whatever_is_typed(
    tmp_path, monkeypatch, spelling
):
    """migrate-to-scan-subjects.md (the paragraph after the note on pinning 3.8).

    Every spelling of a container scan gives the container ``ash scan fs /src``, a
    command an ASH before 3.9 does not have, so a ``--ash-revision-to-install``
    release tag before 3.9 is refused with exit 3 and no runner command is started:
    neither the build nor the run. The refusal names the pin, and a release tag from
    3.9 on is built with it: the build is given ``INSTALL_ASH_REVISION=<tag>``.
    """
    from automated_security_helper.interactions import run_ash_container as rac
    from automated_security_helper.utils import subprocess_utils
    from automated_security_helper.utils.subprocess_utils import (
        create_completed_process,
    )

    assert_on_page(MIGRATE, _THE_IMAGE_IS_GIVEN_THE_3_9_COMMAND)
    assert_on_page(MIGRATE, _AN_OLDER_RELEASE_TAG_IS_REFUSED)
    started: list[list[str]] = []

    def start(cmd, *_args, **_kwargs):
        started.append([str(word) for word in cmd if word is not None])
        return create_completed_process(
            args=list(cmd), returncode=0, stdout="", stderr=""
        )

    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "Dockerfile").write_text("FROM scratch AS non-root\n", encoding="utf-8")
    monkeypatch.setattr(rac, "ASH_ASSETS_DIR", assets)
    monkeypatch.setattr(rac, "_runner_supports_buildx", lambda _runner: False)
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: "/nonexistent/ash-test/docker"
    )
    monkeypatch.setattr(rac, "_host_is_windows", lambda: False)
    monkeypatch.setattr(rac, "run_cmd_direct", start)
    monkeypatch.setattr(rac, "_execute_container", start)
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    for name in (
        "CI",
        "IsCI",
        "ISCI",
        "CODEBUILD_BUILD_ID",
        "ASH_IMAGE_NAME",
        "OCI_RUNNER",
        "OCI_RUNNER_WRAPPER",
    ):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "src").mkdir()
    options = [
        "--mode",
        "container",
        "--no-progress",
        "--output-dir",
        str(tmp_path / "out"),
    ]

    _invoke([*spelling, *options, "--no-build"])

    (run,) = started
    given = [run[i : i + 4] for i in range(len(run))]
    assert ["ash", "scan", "fs", "/src"] in given, run

    started.clear()
    pinned = _invoke([*spelling, *options, "--ash-revision-to-install", "v3.8.0"])

    assert pinned.exit_code == 3, pinned.output
    assert started == [], started
    # The refusal is the pin's, not some other exit-3 refusal before the build.
    assert "--ash-revision-to-install v3.8.0 installs an ASH older than 3.9" in (
        _one_line(_ANSI.sub("", pinned.output))
    ), pinned.output
    # A release from 3.9 on is built with its pin, so the refusal judges the tag, not
    # every pin, and v3.10.0 reads as a later minor than 3.9. The stand-in run writes no
    # results file, so the exit of these runs says nothing about the pin.
    for revision in ("v3.9.0", "v3.10.0"):
        started.clear()
        built = _invoke([*spelling, *options, "--ash-revision-to-install", revision])
        text = _one_line(_ANSI.sub("", built.output))
        assert "installs an ASH older than" not in text, built.output
        assert any(f"INSTALL_ASH_REVISION={revision}" in run for run in started), (
            started,
            built.output,
        )
