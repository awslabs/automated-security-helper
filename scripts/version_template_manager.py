#!/usr/bin/env python3
"""
Version Template Manager for Automated Security Helper.

This script manages template-based documentation where version numbers
are replaced with placeholders and then dynamically generated.
"""

import enum
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Iterator, List, NamedTuple, Optional, Tuple
import argparse

# Add the project root to the path so we can import our version management
sys.path.insert(0, str(Path(__file__).parent.parent))

# Every form in which a command names the ASH ref it installs: the text in front of the
# `v` of a release tag, and the same form naming a branch instead. `@` covers git URLs
# (`git+https://...@v`, `uvx --from=git+...@v`) and `uses: ...@v`. The repository name is
# interpolated for the reason the flake entry of ASH_PIN_PATTERNS gives.
#
# One list for three readers: scripts/docs_versions.py check reads which release a built
# page pins (release_pins) and requires the main version to pin the current release in
# every form the newest release's page uses (forms_pinning_a_release);
# scripts/docs_checks.py refuses {{RELEASE}} in any of these forms in a template
# (release_in_install_ref), and its install-commands check reads each form's branch
# rendering too (the third column), so a `refs/heads/<branch>` ref is read where a
# `refs/tags/v<version>` pin would be. Whether a `v<version>` after
# one of these prefixes is ASH's pin is decided once, by ASH_PIN_PATTERNS below, which
# `convert` and the two readers of a built page's pins (release_pins and
# forms_pinning_a_release) all use: a prefix such as `--branch ` or `rev: ` is written by
# every project, and read alone it called another project's tag an ASH pin.
_REPO_NAME = "automated-security-" + "helper"
INSTALL_REF_FORMS = (
    # (name, the text before `v<version>`, the form naming a branch, with {branch})
    ("@ (git URL, uses:)", r"@", r"@{branch}"),
    ("--branch", r"--branch ", r"--branch {branch}"),
    ("rev:", r"rev: ", r"rev: {branch}"),
    ("refs/tags/ (git ls-remote)", r"refs/tags/", r"refs/heads/{branch}"),
    (
        "flake ref",
        rf"github:[\w.-]+/{_REPO_NAME}/",
        rf"github:[\w.-]+/{_REPO_NAME}/{{branch}}",
    ),
    (
        "--ash-revision-to-install",
        r"--ash-revision-to-install ",
        r"--ash-revision-to-install {branch}",
    ),
    ("ash-version:", r"ash-version: ", r"ash-version: {branch}"),
)
_SEMVER = r"\d+\.\d+\.\d+"
# The rest of one shell command: any text up to a newline that is not escaped, or to a
# separator that starts another command. A backtick, `)` or `]` ends it too: in prose,
# several inline code spans and links share a line, and a command in one span is not
# the command of the repository named in the next. ASH_PIN_PATTERNS uses it to tell a
# `--branch v<version>` that belongs to a clone of this repository from one that
# belongs to another project.
_SAME_COMMAND = r"(?:\\\n|[^\n;&|`)\]])*"
# This repository's name where it is a whole name, with its optional `.git`: not the
# end of another name (`fork-<name>`, `my.<name>`) and not the start of one
# (`<name>-plugins`). Every anchor below is built from it.
_ASH_NAME = rf"(?<![\w.-]){_REPO_NAME}(?:\.git)?(?![\w.-])"
# This repository as a URL or a path names it.
_ASH_REPOSITORY = rf"[/:]{_ASH_NAME}"


def _in_an_ash_command(prefix: str) -> Tuple[str, str]:
    """The two shapes of `<prefix>v<version>` that belong to a command naming ASH.

    The repository can come before the prefix or after it, in the same command (see
    _SAME_COMMAND). Each pattern has one group, the text up to and including the `v`;
    the version number is the rest of the match.
    """
    return (
        rf"({_ASH_REPOSITORY}{_SAME_COMMAND}{prefix}v){_SEMVER}",
        rf"({prefix}v){_SEMVER}(?={_SAME_COMMAND}{_ASH_REPOSITORY})",
    )


_FORM_PREFIX = {name: prefix for name, prefix, _branch in INSTALL_REF_FORMS}

# What unrecognized_pins looks for where the install form has more spellings than the
# anchored patterns read: a YAML value may follow `rev:` or `ash-version:` after any
# run of blanks and be quoted, and a clone takes its tag as `--branch v1`,
# `--branch=v1`, `-b v1` or `-bv1`, with a run of blanks after the flag, as does the
# build flag with `=`. The safety net has to be looser than the anchors, or a pin in a
# spelling nobody anchored is never seen. A quote sits inside the prefix, in front of
# the `v` that unrecognized_pins appends.
_SELF_NAMING_FORMS = frozenset({"--ash-revision-to-install", "ash-version:"})
_LOOSE_PREFIX = {
    "--branch": r"(?:--branch(?:[ \t]+|=)|(?<![\w-])-b[ \t]*)[\"']?",
    "rev:": r"(?<![\w-])rev:[ \t]+[\"']?",
    "--ash-revision-to-install": r"--ash-revision-to-install(?:[ \t]+|=)[\"']?",
    "ash-version:": r"ash-version:[ \t]+[\"']?",
}

# For every form of INSTALL_REF_FORMS, the patterns that match a release pin of ASH in
# it, and no other project's. Each pattern has one group, the text up to and including
# the `v` that starts the version, and ends with the version number, so `convert`
# replaces the number with a placeholder (`\g<1>{{VERSION}}`) and the readers of a
# built page read it (`_ash_pins`) from the same match.
#
# The forms that name ASH by themselves (a flake ref, the build flag, the action input)
# need no more than their prefix. The others are written by every project and are
# anchored on ASH: `@` bare, or after this repository's name and an optional path (the
# reusable-workflow form); `--branch` and `refs/tags/` in a command that names this
# repository; `rev:` in the pre-commit entry whose `repo:` is this repository. Only
# blank and comment lines may sit between the `repo:` line and its `rev:` line, so the
# match cannot reach into the next entry. The reason for each anchor is with its entry.
ASH_PIN_PATTERNS = {
    # `@v<version>` in inline text (a page's "pinned versions (`@v3.4.0`)"), and the
    # forms naming this repository: `git+<url>[.git]@v<version>`, the action
    # `<owner>/<this repository>@v<version>`, and the reusable workflow
    # `<owner>/<this repository>/.github/workflows/<file>.yml@v<version>`, which is the
    # form the CI pages document. The repository name is interpolated, not written out,
    # for the reason the flake entry gives: the tree walk in
    # tests/unit/test_agent_plugin_ash_version.py reads a literal
    # `<repository>@v<something>` in a comment as an install pin.
    # Bare means not glued to a preceding path or name: unanchored, the pattern also
    # templatized third-party pins such as a `uses: actions/checkout@v4.1.2` line in a
    # CI example, and `generate` then stamped ASH's version into another project's
    # reference. Anchored on the repository name followed directly by `@v`, it missed
    # the reusable-workflow form, whose `@v` follows the workflow's path, so `convert`
    # wrote that pin into the template as a literal and `generate` never moved it
    # again. The optional path after the repository name admits that form; a
    # third-party workflow has another repository name in front of its path and is
    # still left alone.
    "@ (git URL, uses:)": (
        # The ellipsis form is prose for "the workflow of this repository":
        # `uses: ...@v<version>`. It stands alone: after a path or a name it is a
        # shortened reference to another project (`actions/...@v4.1.2`).
        rf"((?<![\w./-])@v|(?<![\w./-])\.\.\.@v|{_ASH_NAME}(?:/[\w./-]+)?@v){_SEMVER}",
    ),
    # `--branch v<version>`, in a command that names this repository. Unanchored, the
    # pattern also templatized the tag of any other project cloned in a page's example
    # (`git clone --branch v1.2.3 <another repository>`), and `generate` then stamped
    # ASH's version into that command. The repository can come before the flag or
    # after it, in the same command. The name must end where the repository's does: a
    # sibling such as `<this repository>-plugins` is another project.
    "--branch": _in_an_ash_command(_FORM_PREFIX["--branch"]),
    # `rev: v<version>` (pre-commit config), in the entry whose `repo:` is this
    # repository. A pre-commit config pins every hook repository with a `rev:`, so
    # unanchored the pattern also templatized the pin of each other repository a
    # page's example lists.
    "rev:": (
        (
            rf"(repo:[ \t]*\S*{_ASH_REPOSITORY}/?[\"']?[ \t]*(?:#[^\n]*)?\n"
            rf"(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]*rev:[ \t]+v){_SEMVER}"
        ),
    ),
    # The tag lookup, `git ls-remote <this repository> refs/tags/v<version>`, in a
    # command that names this repository, as `--branch` does. The reader of a built
    # page counts it as a pin, so `convert` has to move it too.
    "refs/tags/ (git ls-remote)": _in_an_ash_command(
        _FORM_PREFIX["refs/tags/ (git ls-remote)"]
    ),
    # A Nix flake reference, `github:<owner>/<repo>/v<version>`.
    #
    # Every entry above keys on `@v`, `--branch v` or `rev: v`, because every install
    # reference this repository had first carried used one of them. A flake ref
    # separates the ref from the repository with a SLASH, so it was invisible to all of
    # them -- and to `[tool.commitizen] version_files`, and to the three `@v`-anchored
    # patterns in tests/unit/test_agent_plugin_ash_version.py. Five mechanisms with one
    # blind spot, because all five had encoded the same incidental delimiter as though
    # it were part of what a reference is.
    #
    # It was not hypothetical. docs/content/docs/installation-guide.md documented an
    # ASH_NIX_FLAKE_REF override in the flake form, under a heading reading "Override
    # it with:", as a runnable copy-paste. It sat two minor releases behind the
    # shipped version and no mechanism could see it. `nix develop` resolves a git ref
    # like every other consumer here, so it succeeded and supplied an old ASH with an
    # old scanner set.
    #
    # The offending value is described rather than quoted. This file is read by the
    # tree walk in tests/unit/test_agent_plugin_ash_version.py, so pasting the stale
    # literal into this comment would be reported as a real stale pin -- the comment
    # explaining the hazard would BE the hazard. The same applies to the `/v` prefix
    # with nothing after it, which that walk reads as a truncated ref, which is why
    # the repository name is interpolated instead of written inline.
    #
    # The OWNER is deliberately unanchored: `resolve_flake_ref()` builds its ref from
    # `ASH_REPO_URL`, so a fork's docs carry a fork's owner. The repository NAME is
    # anchored, because without it a flake ref to an unrelated project -- nixpkgs,
    # say -- would be rewritten to ASH's version.
    "flake ref": (rf"({_FORM_PREFIX['flake ref']}v){_SEMVER}",),
    # The build flag and the action input name this repository by themselves. The
    # reader of a built page counts a pin in either, so leaving them out meant
    # `convert` wrote the stale literal into a template that the check would then
    # report as a pin it never moved.
    "--ash-revision-to-install": (
        rf"({_FORM_PREFIX['--ash-revision-to-install']}v){_SEMVER}",
    ),
    "ash-version:": (rf"({_FORM_PREFIX['ash-version:']}v){_SEMVER}",),
}

# The first release whose CLI spells a scan of a directory `ash scan fs [PATH]`, a scan
# of a workspace file `ash scan workspace FILE`, groups the commands that read stored
# results under `ash results`, and names the image build `ash container build`. A page
# that pins an earlier release has to show that release's spellings: a reader copies its
# install command and then its other commands, and an earlier `ash` refuses all of them
# (its `scan` takes no path argument and no subcommand). The templates hold the newest
# spellings, and `render` writes the older ones in the code of a page when it renders for
# a release before this one (markdown_for_release, which uses spellings_for_release); the
# prose around the code is never rewritten. A render for this release or a later one
# leaves them, so the bump that cuts it moves every page at once.
SUBJECTS_RELEASE = (3, 9, 0)

# `ash`, `ashv3` or `./ash` as a command word: not the end of a longer name (`dash`,
# `flash`) and not another path that ends in `ash` (`../ash`, `/usr/local/bin/ash`).
# `./ash` is the container wrapper at the root of a checkout. It reads its own options
# and passes the rest of the command to the ASH inside the container, so it takes the
# spellings of the release it ships with: `./ash scan fs --offline` is `./ash scan
# --offline` for 3.8. The spelling detectors read the same command words
# (tests/utils/release_spellings.py).
_ASH_COMMAND = r"(?<![\w./-])(?P<ash>\./ash|ash|ashv3)"
# What separates two words of one command: blanks, a backslash that ends a line (the
# next line goes on with the command, and a blank must still stand between the words:
# `ash\` and `scan` on the next line are one word), or the quotes and comma between two
# items of a list of arguments (`["ash", "scan", "fs", "."]`), which may put each item on
# a line of its own.
_WORD_GAP = r"""(?:(?:\\\r?\n)*[ \t](?:[ \t]|\\\r?\n)*|["'][ \t]*,\s*["'])"""
# The word after `fs` that is its path argument: a quoted string, a `<placeholder>`, or
# a word that starts no option (`-`), continues no line (`\`), and is not a shell
# operator, a comment, the end of a code span or of quoted text, a redirection (`2>&1`),
# a usage placeholder (`[OPTIONS]`) or an ellipsis (`...`). The word after `workspace`
# that is its file reads the same way (_SCAN_WORKSPACE).
_FS_PATH = (
    r"(?P<path>\"[^\"\n]*\"|'[^'\n]*'|<[A-Za-z][\w-]*>"
    r"|(?!\d+[<>]|\[|\.\.\.)[^\s`'\"\\|;&()<>#-][^\s`'\"|;&()<>]*)"
)
# `fs` ends where a word ends; a `.` after it ends a sentence, but `fs.py` is a name. The
# usage line of the subject, `ash scan fs [OPTIONS] [PATH]`, names the path argument as a
# placeholder. 3.8's `scan` takes no path argument, so no respelling keeps those words:
# `fs` stays, and the checks refuse the command, as they refuse `ash scan workspace
# [OPTIONS] FILE` (_SCAN_WORKSPACE).
_SCAN_FS = re.compile(
    rf"{_ASH_COMMAND}(?P<before_scan>{_WORD_GAP})scan{_WORD_GAP}fs(?![\w/-])(?!\.\w)"
    rf"(?!{_WORD_GAP}(?:\[OPTIONS\]{_WORD_GAP})?\[PATH\])"
    rf"(?:(?P<before_path>{_WORD_GAP}){_FS_PATH})?"
)
# `ash scan workspace`, as far as the subject: `workspace` ends where a word ends, as `fs`
# does. 3.8's `--workspace` takes the next word as its value, so the subject is
# respelled only where its file is the next word (_FS_PATH), or where nothing is: at the
# end of an inline code span, where a sentence names the command. An option after it is
# not the file (3.9 lets the file follow the options), and neither is a placeholder, an
# ellipsis, a redirection, a shell operator, the end of a line in a block or the end of a
# list of arguments. `ash scan workspace --dry-run FILE`, `ash scan workspace 2>&1` and
# `["ash", "scan", "workspace"]` have no respelling that keeps their words in place, so
# they are left for the checks to refuse. The file itself is not part of the match: it
# stays where it is.
_SCAN_WORKSPACE = re.compile(
    rf"{_ASH_COMMAND}(?P<before_scan>{_WORD_GAP})scan(?P<before_subject>{_WORD_GAP})"
    rf"workspace(?![\w/-])(?!\.\w)(?={_WORD_GAP}{_FS_PATH}|`|\Z)"
)
# The verbs of `ash results` that 3.8.0 has as top-level commands. `diff` and `trend` are
# not here: 3.8.0 has neither (it registers `scan`, `build-image`, `report`, `merge`,
# `mcp`, `get-genai-guide`, `config`, `dependencies`, `inspect` and `plugin`), and no
# release has had a top-level `ash diff` or `ash trend`, so `ash results diff` has no
# older spelling to be written as. It is left as it is, and the checks refuse it beside
# a pin before SUBJECTS_RELEASE (tests/utils/release_spellings.py). The verbs are held
# to that module's RESULTS_VERBS_MOVED by
# tests/unit/test_version_template_release_spellings.py.
_RESULTS_VERB = re.compile(
    rf"{_ASH_COMMAND}(?P<blank>{_WORD_GAP})results{_WORD_GAP}"
    r"(?P<verb>report|merge|inspect)(?![\w-])"
)
_CONTAINER_BUILD = re.compile(
    rf"{_ASH_COMMAND}(?P<blank>{_WORD_GAP})container{_WORD_GAP}build(?![\w-])"
)
# The gap between two items of a list of arguments, which may put each item on a line of
# its own: the quote that ends one, a comma, and the quote that starts the next. It is
# the list alternative of _WORD_GAP, on its own.
_LIST_ITEM_GAP = r"""["'][ \t]*,\s*["']"""
# One `ash scan` command: up to a newline that is not escaped, or a separator that starts
# another command, as _SAME_COMMAND reads a command, and across the gap between two items
# of a list of arguments, newline included, so `["ash", "scan", "fs", "--only-scanners",
# "bandit"]` is one command whether its items share a line or stand one to a line. The
# flags below are rewritten only inside it: a page that names a flag in a sentence says
# the flag, whatever release the page pins. _SAME_COMMAND stays as it is, since the pin
# patterns of ASH_PIN_PATTERNS share it.
_SCAN_COMMAND = re.compile(
    rf"{_ASH_COMMAND}{_WORD_GAP}scan(?![\w-])(?:{_LIST_ITEM_GAP}|\\\n|[^\n;&|`)\]])*"
)
# The flags of 3.9 that name the scanners to run: `--only-scanners` for the whole
# selection and `--add-scanners` for the scanners added to it. 3.8 has `--scanners` for
# both, which 3.9 still reads and warns about. In precommit mode over one directory 3.8
# runs the five scanners of the mode and every scanner `--scanners` names beside them,
# where `--only-scanners` replaces the five, so no spelling of 3.8 means the same there:
# `--only-scanners` stays, for the checks to refuse. A workspace scan is the exception:
# in 3.8 the mode changes only its output and applies none of its scanners (the
# `precommit` field of its ProjectScanSettings is read by nothing), so `--scanners` is
# the whole selection of a workspace scan in every mode and `--only-scanners` is
# respelled. `--add-scanners` adds in every mode and is respelled.
_SCANNER_SELECTION_FLAG = re.compile(r"(?<![\w-])--(?:only|add)-scanners(?![\w-])")
_PRECOMMIT_MODE = re.compile(
    rf"""(?<![\w-])--mode(?:=|{_WORD_GAP})["']?precommit(?![\w-])"""
)
# A mode the command names, whatever it is: the CLI takes it over the one in the
# environment. A workspace scan names its file with `--workspace`, which the render has
# written by the time the flags are read (_SCAN_WORKSPACE).
_MODE_OPTION = re.compile(r"(?<![\w-])--mode(?![\w-])")
_WORKSPACE_OPTION = re.compile(r"(?<![\w-])--workspace(?![\w-])")
# The mode in the environment of a command, which the CLI reads when the command line
# names none: `ASH_MODE=precommit ash scan ...`.
_PRECOMMIT_MODE_ASSIGNMENT = re.compile(
    r"""(?<![\w-])ASH_MODE=["']?precommit(?![\w-])"""
)
_RELEASE_NUMBER = re.compile(r"(\d+)\.(\d+)\.(\d+)(?!\d)")

# What the `entry:` of a hook in `.pre-commit-hooks.yaml` runs, as that file ships it
# for SUBJECTS_RELEASE and as the release before it shipped it. A page that says what a
# hook runs quotes the entry, so it has to say what the manifest of the release it pins
# says: the entry is not a command a reader types, and its older form is not the
# `ash scan` that the general rewrite below would write (`ashv3 scan --mode=precommit
# --staged`, which neither manifest holds). The 3.9 hooks also pass `--staged`, which
# 3.8.0 lacks, so the earlier entry is not a respelling of the later one and is listed
# whole. Keyed by the newer entry; tests/unit/test_pre_commit_hooks_manifest.py holds the
# keys to the manifest, and the values to the entries `git show v3.8.0:.pre-commit-
# hooks.yaml` prints.
HOOK_ENTRIES_BEFORE_THE_SUBJECTS = {
    "ashv3 scan fs --mode=precommit --staged": "ashv3 --mode=precommit",
    "ashv3 scan fs --mode=container --simple": "ashv3 --mode=container --simple",
}
_HOOK_ENTRY = re.compile(
    rf"(?<![\w./-])({'|'.join(map(re.escape, HOOK_ENTRIES_BEFORE_THE_SUBJECTS))})"
    r"(?![\w-])"
)


def _scan_before_the_subjects(found: "re.Match[str]") -> str:
    """`ash scan fs [PATH]` as a release before SUBJECTS_RELEASE spells it.

    The words keep the gaps they had, so a command that continues on the next line
    still does, and a list of arguments (`["ash", "scan", "fs", "."]`) gets the flag
    and its path as two items (`"--source-dir", "."`), not one.
    """
    command = f"{found['ash']}{found['before_scan']}scan"
    if found["path"] is None:
        return command
    gap = found["before_path"]
    flag_gap = gap if "," in gap else " "
    return f"{command}{gap}--source-dir{flag_gap}{found['path']}"


def _workspace_before_the_subjects(found: "re.Match[str]") -> str:
    """`ash scan workspace [FILE]` as a release before SUBJECTS_RELEASE spells it.

    That release scans a workspace file with the option ``--workspace``, where 3.9 names
    the subject and takes the file as its argument. The subject word becomes the option
    and the file after it stays where it was, so ``ash scan workspace FILE`` is ``ash
    scan --workspace FILE``. The words keep the gaps they had, so a command that
    continues on the next line still does, and a list of arguments (``["ash", "scan",
    "workspace", "f.code-workspace"]``) gets the option and its file as two items. With
    no file after it, the option is written alone only at the end of an inline code
    span, where a sentence names the command (_SCAN_WORKSPACE).
    """
    return (
        f"{found['ash']}{found['before_scan']}scan{found['before_subject']}--workspace"
    )


def _logical_line_start(text: str, start: int) -> int:
    """Where the line of ``text`` that holds ``start`` begins, taking each line that ends
    in a backslash as one with the line after it."""
    begin = text.rfind("\n", 0, start) + 1
    while text.endswith(("\\\n", "\\\r\n"), 0, begin):
        begin = text.rfind("\n", 0, begin - 1) + 1
    return begin


def _precommit_scan(command: "re.Match[str]") -> bool:
    """Whether an `ash scan` command runs in precommit mode over one directory, which
    is where 3.8 adds the scanners of the mode to the ones it is given.

    The mode is the one the command names (``--mode precommit``, ``--mode=precommit``,
    or the two items of a list of arguments) and, when it names none, the one in its
    environment: an ``ASH_MODE=precommit`` assignment before the command on its line, or
    on a line that a backslash joins to it (``ASH_MODE=precommit ash scan ...``,
    ``export ASH_MODE=precommit && ash scan ...``). An assignment that belongs to an
    earlier command of the line reads as this command's too, so the flag stays and the
    checks refuse it. A workspace scan is never one (_WORKSPACE_OPTION).
    """
    text = command[0]
    if _WORKSPACE_OPTION.search(text):
        return False
    if _MODE_OPTION.search(text):
        return _PRECOMMIT_MODE.search(text) is not None
    source, start = command.string, command.start()
    line_start = _logical_line_start(source, start)
    return _PRECOMMIT_MODE_ASSIGNMENT.search(source, line_start, start) is not None


def _scanner_flags_before_the_subjects(command: "re.Match[str]") -> str:
    """The scanner-selection flags of one `ash scan` command as a release before
    SUBJECTS_RELEASE spells them: ``--scanners``, the one flag it has for both. In
    precommit mode over one directory ``--only-scanners`` stays as it is
    (_precommit_scan, _SCANNER_SELECTION_FLAG).
    """
    text = command[0]
    keep = "--only-scanners" if _precommit_scan(command) else None
    return _SCANNER_SELECTION_FLAG.sub(
        lambda flag: flag[0] if flag[0] == keep else "--scanners", text
    )


def spellings_for_release(text: str, version: str) -> str:
    """``text`` with ASH's commands spelled as release ``version`` reads them.

    For a release before SUBJECTS_RELEASE, ``ash scan fs PATH`` becomes
    ``ash scan --source-dir PATH`` and ``ash scan fs`` with no path ``ash scan``,
    ``ash scan workspace FILE`` becomes ``ash scan --workspace FILE``,
    ``ash results <verb>`` becomes ``ash <verb>`` for ``report``, ``merge`` and
    ``inspect``, and ``ash container build`` becomes ``ash build-image``; ``ashv3``
    and ``./ash``, the container wrapper, are read as ``ash``. ``ash results diff`` and
    ``ash results trend`` stay as they are:
    that release has neither command, so there is nothing to write them as. Inside an
    ``ash scan`` command, ``--only-scanners`` and ``--add-scanners`` become
    ``--scanners``, the one flag that release has for both, except that
    ``--only-scanners`` stays in precommit mode over a directory (``--mode precommit``,
    or ``ASH_MODE=precommit`` in front of a command that names no mode), where that
    release's ``--scanners`` adds to the five scanners of the mode and does not replace
    them. A workspace scan applies none of those scanners, so it takes ``--scanners`` in
    every mode. The entries of the hooks in ``.pre-commit-hooks.yaml``
    (HOOK_ENTRIES_BEFORE_THE_SUBJECTS) become the entries that release ships, whole.
    Text for SUBJECTS_RELEASE or a later release comes back unchanged, as does text for
    a version that does not start with a release number (a branch name, a placeholder).

    A command is read as a shell writes it, with its words on one line or on lines
    joined by a backslash, and as a list of arguments (``["ash", "scan", "fs", "."]``).
    The flags of an ``ash scan`` command are read across the items of a list of
    arguments that stand on a line each. What follows ``fs`` is its path only when it
    can be one: not an option, a redirection (``2>&1``), a placeholder such as
    ``[OPTIONS]``, or ``...``. ``fs`` followed by the ``[PATH]`` placeholder of its
    usage line (``ash scan fs [OPTIONS] [PATH]``) is not rewritten, since that
    release's ``scan`` takes no path argument.
    ``workspace`` is rewritten where its file follows it, or at the end of an inline
    code span. After it, 3.8's ``--workspace`` would take an option as its value, or
    would have none when a placeholder, a redirection, a shell operator or the end of a
    line or of a list of arguments follows: the command stays as the template has it,
    for the checks to refuse.

    Every command in ``text`` is rewritten, so ``text`` is a command or a text made of
    commands (a snippet of the docs site). A document that has prose around its code
    goes through markdown_for_release.
    """
    if not _is_before_the_subjects(version):
        return text
    text = _swap_hook_entries(text)
    text = _SCAN_FS.sub(_scan_before_the_subjects, text)
    text = _SCAN_WORKSPACE.sub(_workspace_before_the_subjects, text)
    text = _SCAN_COMMAND.sub(_scanner_flags_before_the_subjects, text)
    text = _RESULTS_VERB.sub(
        lambda verb: f"{verb['ash']}{verb['blank']}{verb['verb']}", text
    )
    return _CONTAINER_BUILD.sub(
        lambda build: f"{build['ash']}{build['blank']}build-image", text
    )


def _is_before_the_subjects(version: str) -> bool:
    """Whether ``version`` names a release before SUBJECTS_RELEASE.

    A version that does not start with a release number (a branch name, a placeholder)
    names none, so there are no older spellings to write for it.
    """
    found = _RELEASE_NUMBER.match(version.strip())
    if found is None:
        return False
    return tuple(int(part) for part in found.groups()) < SUBJECTS_RELEASE


def _swap_hook_entries(text: str) -> str:
    """The entries of this repository's hooks, each as the earlier release ships it."""
    return _HOOK_ENTRY.sub(
        lambda entry: HOOK_ENTRIES_BEFORE_THE_SUBJECTS[entry[1]], text
    )


# A fence opens a block of code: three or more backticks (with no backtick after them on
# the line, or it is an inline span) or tildes, at any indent. The fence that closes it
# is of the same kind, at least as long, and alone on its line.
_FENCE_OPEN = re.compile(r"^[ \t]*(?:(?P<ticks>`{3,})[^`]*|(?P<tildes>~{3,}).*)$")
_FENCE_CLOSE = re.compile(r"^[ \t]*(?P<mark>`{3,}|~{3,})[ \t]*\r?$")
# Where a line stands against the fenced blocks of a Markdown text (_fenced_lines).
_PROSE, _OPENS, _BODY, _CLOSES = "prose", "opens", "body", "closes"


def _fenced_lines(text: str) -> Iterator[Tuple[int, str, str]]:
    """Each line of ``text`` as its number, the line with its newline, and where it
    stands against the fenced blocks: prose, the line that opens a block, a line of its
    body, or the line that closes it.

    A block is closed by a fence of the same kind, at least as long, alone on its line
    (_FENCE_CLOSE); one that is never closed holds the rest of the text. The empty piece
    after a final newline is not a line, and a last line with no newline comes without
    one.
    """
    pieces = text.split("\n")
    last = len(pieces) - 1
    opener = ""  # the mark of the fence that is open, or "" outside one
    for index, piece in enumerate(pieces):
        if index == last and not piece:
            return
        line = piece if index == last else piece + "\n"
        if opener:
            closing = _FENCE_CLOSE.match(piece)
            if (
                closing is not None
                and closing["mark"][0] == opener[0]
                and len(closing["mark"]) >= len(opener)
            ):
                opener = ""
                yield index + 1, line, _CLOSES
            else:
                yield index + 1, line, _BODY
            continue
        opening = _FENCE_OPEN.match(piece)
        if opening is not None:
            opener = opening["ticks"] or opening["tildes"]
            yield index + 1, line, _OPENS
        else:
            yield index + 1, line, _PROSE


# An inline code span: a run of backticks, the code, and the next run of as many. The
# code may wrap onto the next line.
_CODE_SPAN = re.compile(
    r"(?<!`)(?P<ticks>`+)(?!`)(?P<code>.+?)(?<!`)(?P=ticks)(?!`)", re.DOTALL
)
# A blank line ends a paragraph, and a backtick left open there is only a backtick.
_BLANK_LINE = re.compile(r"\n[ \t]*\r?\n")


def _inline_code(text: str, start: int, end: int) -> List[Tuple[int, int]]:
    """Where the inline code spans of ``text[start:end]`` hold their code."""
    prose = text[start:end]
    found = []
    paragraph_from = 0
    for gap in [*_BLANK_LINE.finditer(prose), None]:
        paragraph_to = len(prose) if gap is None else gap.start()
        for span in _CODE_SPAN.finditer(prose[paragraph_from:paragraph_to]):
            found.append(
                (
                    start + paragraph_from + span.start("code"),
                    start + paragraph_from + span.end("code"),
                )
            )
        if gap is not None:
            paragraph_from = gap.end()
    return found


def _code_ranges(text: str) -> List[Tuple[int, int]]:
    """Where the code of a Markdown text is: the lines inside each fenced block and the
    code inside each inline span, in order.

    A fence that is never closed holds the rest of the text, as in CommonMark.
    """
    ranges: List[Tuple[int, int]] = []
    still_open = False  # whether the last line read is in a block that is not closed
    prose_from = 0  # where the prose before the next fence starts
    body_from = 0  # where the body of the open fence starts
    position = 0  # where the line being read starts
    for _number, line, kind in _fenced_lines(text):
        following = position + len(line)
        if kind == _OPENS:
            ranges.extend(_inline_code(text, prose_from, position))
            body_from = following
        elif kind == _CLOSES:
            ranges.append((body_from, position))
            prose_from = following
        still_open = kind in (_OPENS, _BODY)
        position = following
    if still_open:
        ranges.append((body_from, len(text)))
    else:
        ranges.extend(_inline_code(text, prose_from, len(text)))
    return ranges


def markdown_for_release(text: str, version: str) -> str:
    """``text``, a Markdown document, with the commands in its code spelled as release
    ``version`` reads them (spellings_for_release).

    Only code is rewritten: the lines inside a fenced block and the text inside an
    inline code span. The prose around it is left as it is, because a sentence that
    names a spelling says what it says whatever release the page pins, and a rewrite
    of it can make it false: a page that says an older ASH has no ``fs`` subject would
    say, for that older release, that the subject is gone. The one exception is the
    entry of one of this repository's hooks (HOOK_ENTRIES_BEFORE_THE_SUBJECTS), which
    is swapped wherever it stands, since it is a quoted line of the manifest of the
    release the page pins and not a spelling. Prose that is true for some releases
    only, such as a sentence that calls an option deprecated, goes in a release
    section, since nothing here rewrites it.

    A template that is not Markdown has no code spans to find, so none of its commands
    is rewritten; test_version_template_release_spellings.py fails when one holds a
    spelling its release lacks.
    """
    if not _is_before_the_subjects(version):
        return text
    text = _swap_hook_entries(text)
    pieces = []
    last = 0
    for begin, end in _code_ranges(text):
        pieces.append(text[last:begin])
        pieces.append(spellings_for_release(text[begin:end], version))
        last = end
    pieces.append(text[last:])
    return "".join(pieces)


# A release section: text in a template that is true for some releases only. A template
# opens one with a marker line naming the first release it holds for, or the release it
# holds until, and closes it with an end marker:
#
#     <!-- release: since 3.9.0 -->
#     text for 3.9.0 and every later release
#     <!-- release: end -->
#     <!-- release: before 3.9.0 -->
#     text for every release before 3.9.0
#     <!-- release: end -->
#
# A render keeps the text of a section its release is in and leaves out the text of
# every other section, and it leaves out every marker line, so no page carries one. The
# prose of a page is never rewritten (markdown_for_release), so a sentence that names an
# option a release lacks is given to the releases that have it this way. A marker line
# inside a fenced block is code and stays, as the block's other lines do. A page holds
# the text of one release only, so `convert --overwrite` never replaces a template that
# holds a marker (_release_marker_line).
_RELEASE_COMMENT = re.compile(r"<!--[ \t]*release\b", re.IGNORECASE)
_RELEASE_LINE = re.compile(
    r"^[ \t]*<!--[ \t]*release:[ \t]*"
    r"(?:(?P<edge>since|before)[ \t]+(?P<version>\d+\.\d+\.\d+)|(?P<end>end))"
    r"[ \t]*-->[ \t]*\r?$"
)


class ReleaseSectionError(ValueError):
    """A template whose release sections cannot be read. The message starts with the
    number of the line to fix."""


def _in_section(version: str, edge: str, bound: str) -> bool:
    """Whether a render for ``version`` keeps a section that holds ``since`` or
    ``before`` release ``bound``. A version that does not start with a release number
    (a branch name, a placeholder) reads the newest text, as spellings_for_release
    writes the newest spellings for it: a ``since`` section is kept for it, and a
    ``before`` section is not."""
    found = _RELEASE_NUMBER.match(version.strip())
    if found is None:
        return edge == "since"
    release = tuple(int(part) for part in found.groups())
    threshold = tuple(int(part) for part in bound.split("."))
    return release >= threshold if edge == "since" else release < threshold


def sections_for_release(text: str, version: str) -> str:
    """``text`` with the text of each release section ``version`` is not in left out,
    and every marker line with it.

    Raises ReleaseSectionError, naming the line, for a line that starts an HTML comment
    with the word ``release`` but is not one of the three markers alone on its line, a
    section opened inside another, an end marker with no section open, and a section
    never closed. A marker inside a fenced block is code: it is kept, and it neither
    opens nor closes a section.
    """
    kept: List[str] = []
    keep = True
    opened: Optional[int] = None  # the line the open section starts on
    for number, line, kind in _fenced_lines(text):
        if kind in (_BODY, _CLOSES):
            if keep:
                kept.append(line)
            continue
        bare = line.rstrip("\n")
        marker = _RELEASE_LINE.match(bare)
        if marker is None:
            if _RELEASE_COMMENT.search(bare):
                raise ReleaseSectionError(
                    f"line {number}: a release marker is a line of its own, one of "
                    "<!-- release: since X.Y.Z -->, <!-- release: before X.Y.Z --> "
                    f"and <!-- release: end -->: {bare.strip()}"
                )
            if keep:
                kept.append(line)
            continue
        if marker["end"]:
            if opened is None:
                raise ReleaseSectionError(
                    f"line {number}: an end marker with no release section open"
                )
            opened, keep = None, True
            continue
        if opened is not None:
            raise ReleaseSectionError(
                f"line {number}: a release section opens inside the one opened on "
                f"line {opened}; close that one first"
            )
        opened = number
        keep = _in_section(version, marker["edge"], marker["version"])
    if opened is not None:
        raise ReleaseSectionError(
            f"line {opened}: the release section opened here is never closed (an end "
            "marker inside a fenced block is code, and closes nothing)"
        )
    return "".join(kept)


def _release_marker_line(text: str) -> Optional[Tuple[int, str]]:
    """The first line of ``text`` that sections_for_release reads as a release marker,
    as its number and the line without the blanks around it; None when no line is one.

    That is a line outside a fenced block that starts an HTML comment with the word
    ``release``: one of the three markers, or a line sections_for_release refuses. A
    marker inside a fenced block is code, which a render keeps on the page.
    """
    for number, line, kind in _fenced_lines(text):
        if kind in (_BODY, _CLOSES):
            continue
        bare = line.rstrip("\n")
        if _RELEASE_COMMENT.search(bare):
            return number, bare.strip()
    return None


def _ash_pins(text: str) -> List[Tuple[str, str, int]]:
    """(form name, release number, where the number starts) of every ASH pin in text."""
    found = []
    for form, patterns in ASH_PIN_PATTERNS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                found.append(
                    (form, match.string[match.end(1) : match.end()], match.end(1))
                )
    return found


class UnrecognizedPin(NamedTuple):
    """A pin ASH_PIN_PATTERNS rejects: the form, the version, and where it sits."""

    form: str
    version: str
    line: str  # the line that holds the version
    entry: str  # the entry or command around it (see _entry_around)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


# What ends one shell command and starts another inside a line, or inside a run of
# `\`-continued lines: the separators _SAME_COMMAND stops at, and the backtick that
# opens or closes a code span. _entry_around cuts at the nearest one on each side of
# the pin.
_COMMAND_BREAKS = ";&|`"

# A YAML list item whose first line opens a block scalar: `- run: |`, `- |`, `- run: >-`.
# The lines under it are a script, one command per line, and not keys of the item.
_BLOCK_SCALAR = re.compile(
    r"^(?P<dash>[ \t]*-[ \t]+)(?P<key>[\w.\"'-]+:[ \t]+)?[|>][-+0-9]*[ \t]*(?:#.*)?$"
)


def _block_scalar_floor(line: str) -> Optional[int]:
    """The indent a line must exceed to be inside the block scalar that `line` opens.

    None when line is not a list item that opens one.
    """
    found = _BLOCK_SCALAR.match(line.rstrip())
    if found is None:
        return None
    return len(found.group("dash")) if found.group("key") else _indent(line)


def _entry_around(lines: List[str], index: int, begin: int, finish: int) -> str:
    """The YAML list entry or the shell command that holds the pin on lines[index].

    begin and finish are where the pin starts and ends in that line. A command
    continued with a trailing backslash is whole. A line of a YAML list entry is read
    up to the `- ` line that starts the entry and down through the lines indented
    deeper than it, so a pre-commit `rev:` comes with the `repo:` line above it, and a
    `- rev:` with the `repo:` below it. A list item nested deeper than the `rev:` (the
    `- id:` lines under a `hooks:` key) belongs to a sibling key and is walked past, so
    the `repo:` line above it is still found. Blank lines inside an entry are crossed,
    as the anchored `rev:` pattern crosses them between `repo:` and `rev:`: the entry
    ends at the first line, after any blank ones, that is indented no deeper than its
    `- `. Prose and other text stay one line.

    Whatever the entry is, it is cut at the nearest `;`, `&`, `|` or backtick on each
    side of the pin (see _COMMAND_BREAKS): `git clone <another project> && \\` and the
    clone on the next line are two commands, and a project named in the first must not
    excuse the pin of the second.

    A pin on a line of a script under a list item that opens a block scalar (`- run: |`)
    is read alone, with its own `\\`-continued lines: each line of such a script is a
    command of its own, and the line with the `|` is no part of any of them.
    """
    run_start = index
    while run_start > 0 and lines[run_start - 1].rstrip().endswith("\\"):
        run_start -= 1
    start = run_start
    if not lines[start].lstrip().startswith("- "):
        base = _indent(lines[start])
        above = start - 1
        while above >= 0:
            if not lines[above].strip():
                above -= 1  # a blank line is no end: the line above it decides
                continue
            if lines[above].lstrip().startswith("- "):
                if _indent(lines[above]) < base:
                    start = above
                    break
                if _indent(lines[above]) == base:
                    break
            elif _indent(lines[above]) < base:
                break
            above -= 1
    end = index
    while end + 1 < len(lines) and lines[end].rstrip().endswith("\\"):
        end += 1
    in_script = False
    if start < run_start:
        floor = _block_scalar_floor(lines[start])
        if floor is not None and _indent(lines[run_start]) > floor:
            start = run_start
            in_script = True
    if not in_script and lines[start].lstrip().startswith("- "):
        entry_indent = _indent(lines[start])
        while True:
            following = end + 1
            while following < len(lines) and not lines[following].strip():
                following += 1
            if following >= len(lines) or _indent(lines[following]) <= entry_indent:
                break
            end = following
    entry = "\n".join(lines[start : end + 1])
    where = sum(len(line) + 1 for line in lines[start:index])
    before = max(entry.rfind(mark, 0, where + begin) for mark in _COMMAND_BREAKS)
    after = [entry.find(mark, where + finish) for mark in _COMMAND_BREAKS]
    until = min((found for found in after if found >= 0), default=len(entry))
    return entry[before + 1 : until]


def _first_difference(page: str, rendered: str) -> Tuple[int, str, str]:
    """Where two texts first differ: the line number, and that line of each text."""
    offset = next(
        (index for index, pair in enumerate(zip(page, rendered)) if pair[0] != pair[1]),
        min(len(page), len(rendered)),
    )
    # Up to ``offset`` the texts are the same, so the line is the same in both.
    number = page.count("\n", 0, offset)
    return number + 1, page.split("\n")[number], rendered.split("\n")[number]


class FileResult(enum.Enum):
    """What convert_file or generate_file did with one file.

    A bare True or False cannot tell a file that was left alone for a reason that is
    not an error (a template kept, no version reference) from one that failed.
    """

    DONE = "done"  # the template or the page was written
    SKIPPED = "skipped"  # left alone, and that is not an error
    FAILED = "failed"  # an error, already printed; the *_all methods list the file


class VersionTemplateManager:
    """Manages version templating for documentation files."""

    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.template_suffix = ".template"
        # The files the last convert_all_to_templates or generate_all_from_templates
        # could not process: a read or write that failed, a version that could not be
        # determined, a listed target with no template (generate) or no page
        # (convert). Both return only a count, so without this a caller cannot tell a
        # skipped file from a failed one. Each run replaces the list; a convert or
        # generate of one file called directly does not touch it.
        self.failures: List[Path] = []
        # The version generate_all_from_templates read for the run in progress, so
        # each template does not read it again; None outside such a run.
        self._run_version: Optional[str] = None
        # The ref an install command uses. Every build that renders a template
        # renders it as the release being built (docs/hooks/install_refs.py), and the
        # committed pages carry the current release: a reader of any docs version,
        # the site's main version included, installs a release.
        self.version_placeholder = "{{VERSION}}"
        # The current release number, on every build: what `ash --version` prints, the
        # release this repository's generated files pin, a release named in a table.
        # Never in an install command, whose ref is written with the version
        # placeholder, the one `convert` writes and the pin readers key on;
        # scripts/docs_checks.py enforces that with release_in_install_ref.
        self.release_placeholder = "{{RELEASE}}"

        # Files to process (relative to project root). Every page with a
        # `.template` sibling is listed, because `generate` renders only what is
        # named here and the round-trip test reads this list: a template with no
        # entry is never rendered, so its page keeps the pin of the release it was
        # written at. The tutorials pages were replaced by the getting-started and
        # how-to pages (docs/redirects.yml), so their entries went with them.
        self.target_files = [
            "README.md",
            "docs/content/docs/advanced-usage.md",
            "docs/content/getting-started/agents.md",
            "docs/content/getting-started/ci.md",
            "docs/content/getting-started/local.md",
            "docs/content/getting-started/platform-teams.md",
            "docs/content/how-to/agent-plugins.md",
            "docs/content/how-to/ci/github-actions.md",
            "docs/content/how-to/ci/gitlab-ci.md",
            "docs/content/how-to/ci/other-ci.md",
            "docs/content/how-to/install.md",
            "docs/content/how-to/mcp-server.md",
            "docs/content/how-to/pre-commit.md",
            "docs/content/how-to/run-in-a-container.md",
            "docs/content/how-to/scale-large-repos.md",
            "docs/content/how-to/suppress-findings.md",
            "examples/GitHubActions/ash-repo-scan.yml",
            "examples/streamlit_ui/README.md",
        ]

    def find_version_references(self, content: str) -> List[Tuple[str, str]]:
        """
        Find all version references in content.

        Matches ANY v3.x.y version string (not just the current version) so that
        templates stay correct even when docs are edited between releases.

        Returns list of (old_pattern, new_pattern) tuples.
        """
        # Every pattern of every form of INSTALL_REF_FORMS, ASH_PIN_PATTERNS' own: the
        # same ones the readers of a built page's pins use, so what `convert` leaves
        # alone is not read as a pin. Each ends in the version number after the `v`
        # and has one group before it, so the replacement keeps what the pattern
        # anchored on and swaps only the number. The reason for each anchor is with
        # its entry in ASH_PIN_PATTERNS.
        replacement = rf"\g<1>{self.version_placeholder}"
        return [
            (pattern, replacement)
            for form_patterns in ASH_PIN_PATTERNS.values()
            for pattern in form_patterns
            if re.search(pattern, content)
        ]

    def render(self, content: str, version: str) -> str:
        """A template rendered for a release: the release sections that release is not
        in are left out (sections_for_release), both placeholders become the version,
        and the commands in its code take the spellings that release reads
        (markdown_for_release), since the page pins that release's install command.
        The prose around the code is rendered as the template writes it.

        Raises ReleaseSectionError, naming the line, for a template whose release
        sections cannot be read."""
        return markdown_for_release(self._sectioned(content, version), version)

    def _sectioned(self, content: str, version: str) -> str:
        """``content`` as a render for ``version`` leaves it before the commands in its
        code are spelled for that release: the release sections ``version`` is not in
        left out, and both placeholders written as ``version``."""
        return (
            sections_for_release(content, version)
            .replace(self.version_placeholder, version)
            .replace(self.release_placeholder, version)
        )

    def _respells_for(self, template: str, release: str) -> bool:
        """Whether a render of ``template`` for ``release`` writes some command in an
        older spelling than the template holds (markdown_for_release). A page rendered
        that way holds the older spelling, so a template written from the page holds it
        too and has lost the newer one."""
        sectioned = self._sectioned(template, release)
        return markdown_for_release(sectioned, release) != sectioned

    def packaged_release(self) -> str:
        """The current release number: `[tool.commitizen] version` in pyproject.toml.

        That is the field commitizen bumps, and the one the committed pages were
        rendered for. Read from the file rather than with get_version(), which imports
        ASH.
        """
        if sys.version_info >= (3, 11):
            import tomllib
        else:
            import tomli as tomllib

        with (self.project_root / "pyproject.toml").open("rb") as handle:
            return tomllib.load(handle)["tool"]["commitizen"]["version"]

    @staticmethod
    def release_pins(text: str) -> set:
        """The release numbers that ASH install commands in text pin, in any form.

        Another project's `rev:`, `--branch` or `@v` pin is not one: a pin counts when
        ASH_PIN_PATTERNS matches it, the same test `convert` applies.
        """
        return {version for _form, version, _start in _ash_pins(text)}

    @staticmethod
    def forms_pinning_a_release(text: str) -> List[str]:
        """The names of the install-command forms that pin an ASH release in text."""
        pinned = {form for form, _version, _start in _ash_pins(text)}
        return [name for name, _prefix, _branch in INSTALL_REF_FORMS if name in pinned]

    @staticmethod
    def names_this_repository(text: str) -> bool:
        """Whether text names this repository, as a URL or a path (_ASH_REPOSITORY).

        An allowance for another project's pin must never excuse an entry that names
        this repository: the pin in it is ASH's, in a shape no anchor reads.
        """
        return re.search(_ASH_REPOSITORY, text) is not None

    @staticmethod
    def form_names_this_repository(form: str) -> bool:
        """Whether an install form names this repository by itself.

        ``--ash-revision-to-install`` and ``ash-version:`` are ASH's own options, so a
        pin in one is ASH's whatever else is around it: no allowance can excuse it,
        and the only remedy for one the anchors miss is to widen the form's prefix.
        """
        return form in _SELF_NAMING_FORMS

    @staticmethod
    def unrecognized_pins(text: str) -> List[UnrecognizedPin]:
        """Every pin ASH_PIN_PATTERNS rejects, with the line and entry that hold it.

        The readers above take only what ASH_PIN_PATTERNS anchors on this repository,
        so another project's tag is not counted as ASH's. The same rule hides a pin of
        ASH written in a shape no anchor knows (a `rev:` before its `repo:`, a
        flow-style `{repo: ..., rev: ...}` entry, a clone of a URL held in a variable),
        which then renders stale on every build and passes the checks that read pins.
        This lists every `<install-ref prefix>v<version>` that no pattern accepted, so
        a check can name it: the pin is either another project's, to be allowed
        explicitly, or ASH's, and needs its shape added to ASH_PIN_PATTERNS. The entry
        is what an allowance is matched against: the project's name sits on the `repo:`
        line above a block-style `rev:` or in the URL of a clone, not always on the line
        of the pin.
        """
        recognized = {start for _form, _version, start in _ash_pins(text)}
        lines = text.split("\n")
        found = []
        for name, install_prefix, _branch in INSTALL_REF_FORMS:
            prefix = _LOOSE_PREFIX.get(name, install_prefix)
            for match in re.finditer(rf"(?:{prefix})v(?P<version>{_SEMVER})", text):
                if match.start("version") in recognized:
                    continue
                index = text.count("\n", 0, match.start())
                line_start = text.rfind("\n", 0, match.start()) + 1
                found.append(
                    UnrecognizedPin(
                        name,
                        match.group("version"),
                        lines[index].strip(),
                        _entry_around(
                            lines,
                            index,
                            match.start() - line_start,
                            match.end() - line_start,
                        ),
                    )
                )
        return found

    def release_in_install_ref(self) -> "re.Pattern[str]":
        """The release placeholder written as the ref of an install command."""
        prefixes = "|".join(prefix for _name, prefix, _branch in INSTALL_REF_FORMS)
        return re.compile(f"(?:{prefixes})v?" + re.escape(self.release_placeholder))

    def convert_to_template(self, file_path: Path, overwrite: bool = False) -> bool:
        """
        Convert a file to template format by replacing version numbers with placeholders.

        An existing template is kept unless ``overwrite`` is set. A template is
        hand-maintained once it exists: it carries placeholders (``{{RELEASE}}`` in a
        table, say) that the rendered doc holds only as plain numbers, which the
        patterns here do not recognize, so a convert from the doc wrote a template
        with those placeholders gone and the next generate stamped the stale doc
        over every edit made to the template.

        With ``overwrite`` the template is replaced only by one that renders back to
        the doc: rendered for the release the doc pins, it has to give the doc itself.
        A doc that pins two releases, that names a placeholder in its text, or that
        holds a spelling its release does not read (a command of a newer ASH on a page
        pinned to an older one) comes back different, and replacing the template with
        what was written from it would change the next generate. What that check cannot
        see is what a doc never held: a page rendered for a release before 3.9 holds
        that release's spellings, so the template written from it holds them too, and
        loses the newer ones its predecessor had. So a template whose render for the
        release the doc pins writes older spellings of some of its commands is not
        replaced either (_respells_for): it is kept, with a note, when it already
        renders to the doc, and refused when it does not.

        A template that holds a release marker is never replaced: a page holds the
        text of one release only (sections_for_release), so the template written from
        it would lose the text of every other release, though it renders back to the
        page. convert_file names the template and the line of its first marker
        (_release_marker_line).

        Nor is a template that holds a placeholder the template written from the doc
        would lack. The doc holds ``{{RELEASE}}`` as a plain number, and
        ``{{VERSION}}`` as one wherever no pin pattern reads it (a version named in a
        sentence), so the template written from it renders back to the doc and has
        lost those placeholders, and the next generate writes the numbers where they
        stood. Each placeholder is counted, so one held twice where the written
        template holds it once is refused too. convert_file names the placeholder and
        the first line of the template that holds one the written template lacks
        (_placeholder_the_page_cannot_give_back).

        Args:
            file_path: Path to the file to convert.
            overwrite: Replace an existing template instead of keeping it, when the
                template written from the doc renders back to the doc and the
                existing one holds no release marker, writes no older spellings
                of its commands for the release the doc pins, and holds no
                placeholder the written template lacks.

        Returns:
            True if conversion was successful and changes were made. False for a skip
            and for a failure alike; convert_file tells them apart. A call made
            directly does not touch ``failures``, which describes one
            convert_all_to_templates run.
        """
        return self.convert_file(file_path, overwrite) is FileResult.DONE

    def convert_file(self, file_path: Path, overwrite: bool = False) -> FileResult:
        """convert_to_template, telling a failure from a skip.

        DONE when a template was written; SKIPPED for a reason that is not an error (a
        template kept, a template that already renders to the page in older spellings of
        its commands, no version reference, no change); FAILED for an error, which it
        has already printed, a listed page that does not exist included, a template
        that holds a release marker (_release_marker_line), a template that renders to
        something other than the page in older spellings of its commands (_respells_for),
        a template that ``overwrite`` would have replaced with one that does not render
        back to the doc (_why_it_does_not_render_back), and one that holds a placeholder
        the template written from the doc would lack
        (_placeholder_the_page_cannot_give_back). A template it refuses is left as it
        was.
        """
        if not file_path.exists():
            # A listed target with no page is the convert-side twin of a target with no
            # template, which generate reports as a failure: the list names a file that
            # was renamed or deleted, and a run that exits 0 over it hides that.
            print(f"Error: File {file_path} does not exist.")
            return FileResult.FAILED

        template_path = self.template_beside(file_path)
        replacing = template_path.exists()
        if replacing and not overwrite:
            print(
                f"Template {template_path} exists; keeping it (convert replaces an "
                "existing template only with --overwrite)"
            )
            return FileResult.SKIPPED

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            original_content = content
            patterns = self.find_version_references(content)

            if not patterns:
                print(f"No version references found in {file_path}")
                return FileResult.SKIPPED

            # Apply all patterns
            for old_pattern, new_pattern in patterns:
                content = re.sub(old_pattern, new_pattern, content)

            if content == original_content:
                print(f"No changes made to {file_path}")
                return FileResult.SKIPPED

            if replacing:
                kept = template_path.read_text(encoding="utf-8")
                marker = _release_marker_line(kept)
                if marker is not None:
                    number, line = marker
                    print(
                        f"Error: not replacing {template_path}: line {number} of it "
                        f"is a release marker ({line}). A page holds the text of one "
                        "release only, so a template written from "
                        f"{file_path} would lose the text of every other release. "
                        "Edit the template instead."
                    )
                    return FileResult.FAILED
                pins = self.release_pins(original_content)
                release = next(iter(pins)) if len(pins) == 1 else None
                if release is not None and self._respells_for(kept, release):
                    if self.render(kept, release) == original_content:
                        print(
                            f"Template {template_path} already renders to {file_path}; "
                            f"keeping it ({release} reads older spellings of some of "
                            "its commands, so a template written from the page would "
                            "lose the newer ones)"
                        )
                        return FileResult.SKIPPED
                    print(
                        f"Error: not replacing {template_path}: rendered for "
                        f"{release}, it writes older spellings of some of its "
                        f"commands, so a template written from {file_path} would hold "
                        "those and lose the newer ones. Edit the template instead."
                    )
                    return FileResult.FAILED
                why_not = self._why_it_does_not_render_back(original_content, content)
                if why_not is not None:
                    print(
                        f"Error: not replacing {template_path}: the template written "
                        f"from {file_path} would not give it back. {why_not}"
                    )
                    return FileResult.FAILED
                lost = self._placeholder_the_page_cannot_give_back(kept, content)
                if lost is not None:
                    placeholder, number = lost
                    given_back = content.count(placeholder)
                    total = kept.count(placeholder)
                    print(
                        f"Error: not replacing {template_path}: line {number} of it "
                        f"holds {placeholder}, which {file_path} holds as a plain "
                        "number that no pattern turns back into a placeholder. A "
                        "template written from the page would hold "
                        f"{given_back} of the {total} {placeholder} this one holds, "
                        "so the number would not follow the release. Edit the "
                        "template instead."
                    )
                    return FileResult.FAILED

            # Create template file
            with open(template_path, "w", encoding="utf-8") as f:
                f.write(content)

            print(f"Created template: {template_path}")
            return FileResult.DONE

        except Exception as e:
            print(f"Error converting {file_path} to template: {e}")
            return FileResult.FAILED

    def _why_it_does_not_render_back(self, page: str, template: str) -> Optional[str]:
        """Why ``template``, written from ``page``, renders to something else; None if
        it renders back to ``page``.

        A template renders for one release, so a page that pins two cannot come back
        from it. For the one release the page pins, the render writes the placeholders
        in and the spellings of that release, so a placeholder the page names in its
        text, or a spelling its release does not read, comes back changed.
        """
        pins = self.release_pins(page)
        if len(pins) != 1:
            return (
                f"The page pins {len(pins)} releases ({', '.join(sorted(pins))}) and "
                "a template renders for one."
            )
        (release,) = pins
        rendered = self.render(template, release)
        if rendered == page:
            return None
        number, wanted, written = _first_difference(page, rendered)
        return (
            f"Rendered for {release}, line {number} of the page is {wanted!r} and the "
            f"template writes {written!r}."
        )

    def _placeholder_the_page_cannot_give_back(
        self, kept: str, written: str
    ) -> Optional[Tuple[str, int]]:
        """A placeholder the template ``kept`` holds more often than ``written``, the
        template written from the page, and the number of the line of ``kept`` that
        holds one ``written`` lacks; None when ``written`` holds each placeholder as
        often as ``kept`` does.

        The page holds ``{{RELEASE}}`` as a plain number, and ``{{VERSION}}`` as one
        wherever no pin pattern reads it, and convert writes a placeholder only where a
        pin pattern matches. So a template written from the page renders back to it and
        has lost those placeholders, which _why_it_does_not_render_back cannot see. Each
        placeholder is counted, so a template that holds two where the written one
        holds one is refused as well.

        The line is the first line of ``kept`` that holds the placeholder and has no
        identical line left in ``written``: a line both templates hold is one the page
        gives back (an install pin, written again as it stood), so it is not the one
        named. When both placeholders are short, the one on the earlier line is named.
        """
        written_lines = Counter(written.split("\n"))
        found = []
        for placeholder in (self.release_placeholder, self.version_placeholder):
            if kept.count(placeholder) <= written.count(placeholder):
                continue
            seen: "Counter[str]" = Counter()
            for number, line in enumerate(kept.split("\n"), start=1):
                if placeholder not in line:
                    continue
                seen[line] += 1
                if seen[line] > written_lines[line]:
                    found.append((number, placeholder))
                    break
        if not found:
            return None
        number, placeholder = min(found)
        return placeholder, number

    def _version_to_render(self) -> str:
        """The version of the checkout the templates belong to, never "unknown"."""
        # Imported here rather than at the top, so loading this module (as the
        # mkdocs hook docs/hooks/install_refs.py does) does not import ASH.
        from automated_security_helper.utils.version_management import get_version

        # Read from the checkout's pyproject.toml: the installed distribution's
        # metadata lags a `version_bump.py set` until the next install, and rendered
        # the old version into every doc.
        version = get_version(self.project_root)
        if version == "unknown":
            # get_version's last resort when neither the checkout's pyproject.toml
            # nor installed metadata names a version. Rendered, it would replace
            # every pin in every doc with the word "unknown".
            raise ValueError(
                f"no version could be determined for {self.project_root}; "
                "not rendering the docs with a placeholder version"
            )
        return version

    def generate_from_template(self, template_path: Path) -> bool:
        """
        Generate final file from template by replacing placeholders with actual version.

        Args:
            template_path: Path to the template file.

        Returns:
            True if generation was successful. False is always a failure here: a
            template is never skipped. A call made directly does not touch
            ``failures``, which describes one generate_all_from_templates run.
        """
        return self.generate_file(template_path) is FileResult.DONE

    def generate_file(self, template_path: Path) -> FileResult:
        """generate_from_template as a FileResult: DONE or FAILED, never SKIPPED."""
        if not template_path.exists():
            # The same words as a convert target with no page: both are failures.
            print(f"Error: Template {template_path} does not exist.")
            return FileResult.FAILED

        try:
            with open(template_path, "r", encoding="utf-8") as f:
                content = f.read()

            # generate_all_from_templates reads the version once for its whole run.
            version = self._run_version or self._version_to_render()
            content = self.render(content, version)

            # Generate output file (remove .template suffix)
            output_path = template_path.with_suffix("")
            if template_path.suffix == self.template_suffix:
                # Remove the .template part, keep the original extension
                name_without_template = template_path.name[: -len(self.template_suffix)]
                output_path = template_path.parent / name_without_template

            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)

            print(f"Generated {output_path} from template")
            return FileResult.DONE

        except Exception as e:
            print(f"Error generating from template {template_path}: {e}")
            return FileResult.FAILED

    def convert_all_to_templates(self, overwrite: bool = False) -> int:
        """
        Convert all target files to templates.

        Args:
            overwrite: Replace existing templates instead of keeping them.

        Returns:
            Number of files successfully converted. A file that failed with an
            error, or that is listed in ``target_files`` and does not exist, is
            listed in ``failures``; a file skipped for a reason that is not an
            error (a template kept, no version reference) is not.
        """
        self.failures = []
        converted_count = 0

        for file_path_str in self.target_files:
            file_path = self.project_root / file_path_str
            result = self.convert_file(file_path, overwrite)
            if result is FileResult.FAILED:
                self.failures.append(file_path)
            elif result is FileResult.DONE:
                converted_count += 1

        return converted_count

    def template_beside(self, page: Path) -> Path:
        """The template of a page: beside it, the template suffix appended to its name.

        The one place that rule is written. ``convert_file`` is handed the page itself,
        which can be any path, and asks here; ``template_path_for`` asks here for a
        ``target_files`` entry.
        """
        return page.with_name(page.name + self.template_suffix)

    def template_path_for(self, target: str) -> Path:
        """The template that ``generate`` renders into the ``target_files`` entry.

        One rule for everything that walks the ``target_files`` list (generate, list,
        and the version checker): the template sits beside its target with the
        template suffix appended to the name (``template_beside``).
        """
        return self.template_beside(self.project_root / target)

    def generate_all_from_templates(self) -> int:
        """
        Generate all files from their templates.

        The version is read once, before the first template: when it cannot be
        determined that is one error for the run, with every target listed in
        ``failures``, not one error per template.

        Returns:
            Number of files successfully generated. Every target that is not
            generated is listed in ``failures``.
        """
        self.failures = []
        generated_count = 0
        templates = [
            self.template_path_for(file_path_str) for file_path_str in self.target_files
        ]

        try:
            self._run_version = self._version_to_render()
        except Exception as e:
            print(f"Error generating from templates: {e}")
            self.failures.extend(templates)
            return 0

        try:
            for template_path in templates:
                if self.generate_from_template(template_path):
                    generated_count += 1
                else:
                    self.failures.append(template_path)
        finally:
            self._run_version = None

        return generated_count

    def list_templates(self) -> List[Path]:
        """List all existing template files."""
        templates = []
        for file_path_str in self.target_files:
            template_path = self.template_path_for(file_path_str)
            if template_path.exists():
                templates.append(template_path)
        return templates


def _report_failures(manager: VersionTemplateManager, what: str) -> int:
    """Name the files that failed on stderr and return the exit status for them."""
    names = ", ".join(str(path) for path in manager.failures)
    print(
        f"Error: {len(manager.failures)} file(s) were not {what}: {names}",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    """Main entry point. Returns the exit status: 1 when a file failed."""
    parser = argparse.ArgumentParser(
        description="Manage version templates for documentation"
    )
    parser.add_argument(
        "action",
        choices=["convert", "generate", "list"],
        help="Action to perform: convert files to templates, generate from templates, or list templates",
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).parent.parent,
        help="Path to project root directory",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help=(
            "convert: replace an existing .template instead of keeping it, when the "
            "template written from the page renders back to the page and the existing "
            "template holds no release marker and no placeholder that the template "
            "written from the page would lack"
        ),
    )

    args = parser.parse_args()

    manager = VersionTemplateManager(args.project_root)

    if args.action == "convert":
        print("Converting files to templates...")
        count = manager.convert_all_to_templates(overwrite=args.overwrite)
        if manager.failures:
            return _report_failures(manager, "converted to templates")
        print(f"Successfully converted {count} files to templates.")

    elif args.action == "generate":
        print("Generating files from templates...")
        count = manager.generate_all_from_templates()
        if manager.failures:
            return _report_failures(manager, "generated from templates")
        print(f"Successfully generated {count} files from templates.")

    elif args.action == "list":
        templates = manager.list_templates()
        if templates:
            print("Existing template files:")
            for template in templates:
                print(f"  {template}")
        else:
            print("No template files found.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
