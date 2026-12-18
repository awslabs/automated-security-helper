# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What keeps a tree-walking scanner off links leaving its target.

ASH's scan set leaves out every link to a file whose target, with every link
resolved, leaves the scanned tree. Scanners that walk the directory they are given
do not read the scan set, so each is kept off such a link in the way its tool
allows (``get_scan_set.file_links_leaving_tree`` is the walk they share):

* grype, syft and trivy are given, in their own exclusion option, every such link
  under their target (``syft_excludes``, ``trivy_skip_files``). They follow none
  (measured with grype 0.120.1, syft 1.54.1 and trivy 0.75.0), so the values are a
  second guard: a link that cannot be written exactly is left out of the option
  rather than the target refused, because a pattern that also matched other paths
  would hide files the scan should read.
* bandit, checkov and ferret-scan read such a link, so their scanners build their
  values themselves and refuse a target whose link cannot be written.
* semgrep and opengrep get no such value: they follow no link either, and their
  ``--exclude`` cannot name one path (see ``_grep_scanner_base._execute_scan``).
* snyk-code uploads what it reads and has no option that names one path, so it
  refuses a target holding any such link (``links_leaving_refusal``).
* kics reads any link and has no option that names one, so it is run on a copy of its
  target that holds no link (``KicsScanner._stage_target``), and each link, file or
  directory the copy leaves out is recorded in the scanner's ``inputs_not_scanned``.
* credsweeper, dependency-check, ggshield, gosec, kingfisher, polaris and
  secretlint are kept off a link by what their tool does with it. Each scanner
  module states its tool's rule and cites the tool's source at the pinned version
  (file and line). That is a reading of the source, not a measurement of a run. A
  tool that cannot reach a link gets nothing and refuses nothing; one whose option
  names exactly that path is given it; for any other link the target is refused,
  for that tool only, before the tool starts (``reachable_link_refusal``). A link
  under a directory the tool is itself told to skip is not put to the rule at its
  own path (``links_leaving_target``), since the tool never opens what is in that
  directory.
  Three of those tools follow a link to a directory inside the tree: gosec through
  the go command's import paths, dependency-check through the paths its npm
  analyzers build, and kingfisher through a ``.git`` link its search for
  repositories tests. The walk does not enter such a link, so a link leaving the
  tree in a directory that one of them leads to is read under the name of that link
  as well. For those three the tool's rule is put to the link at every path
  it can be reached by (``reachable_link_refusal`` with
  ``through_directory_links``, built on ``inside_tree_directory_links``). That
  includes a link under a skipped directory: the tool's option for skipping reaches
  its walk and not a path it builds, so a link outside that directory which leads
  into it gives the link another name, and that name is put to the rule unless it
  too lies under the skipped directory. A name under the skipped directory is not
  put to the rule, but the search goes on from it: a link outside the directory that
  leads into it gives that name a further name, and that one is put to the rule. A
  link that writes its destination in another case than the walk lists the directory
  in, on a volume that ignores case, leads to that directory all the same, and its
  paths are built from the name the walk lists. The search ends on a link loop and is
  bounded by ``MAX_LINK_DEPTH`` and ``MAX_REACHING_PATHS``: a tree over either bound
  is refused for that tool, with the bound named.
  On Windows two of the tools that follow no link elsewhere can enter one: a junction
  is a link to a directory that ``os.path.islink`` does not call a link, and the walks
  of credsweeper (``os.walk``, Python 3.10 and 3.11) and ggshield (pathlib's
  ``rglob``, 3.9 to 3.11) enter it. ggshield's exclusion of a link to a file also
  cannot match a Windows path. So there ggshield refuses a target holding any link
  that leaves it, and credsweeper one holding a link to a directory that leaves it.
  The platform is read in one place for those two rules, ``windows_host``, which a
  test replaces to make another host act as Windows.
  The shared walks take a junction for a link to a directory (``get_scan_set``). So
  the search through links inside the tree lists a junction that stays inside the
  tree and never enters one, and the tools that follow a link to a directory inside
  the tree are asked about a link reached through a junction on Windows as they are
  about one reached through a symlink.

The same goes for the operator's ``global_settings.ignore_paths``
(``ignored_entries``): ASH drops the findings in those paths after the scan, but a
scanner that walks the tree still reads the files unless its own option leaves
them out.

A directory the shared walks cannot list (the user ASH runs as may not read it) is in
nothing they return, so a link in it is not found, and they log nothing of it. Each
takes an optional ``unlisted`` list and fills it with the path of every such
directory, and of every entry whose type it could not read, so a scanner that copies
the tree, or judges the links in it, can record and name what it did not see: kics
does, in its ``inputs_not_scanned``. What a walk returns, and so every refusal here,
is the same with or without the list.
"""

from __future__ import annotations

import os
import sys
from bisect import bisect_left
from pathlib import Path
from typing import (
    Callable,
    Collection,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Sequence,
    Tuple,
)

from automated_security_helper.utils.get_scan_set import (
    _entry_is_link_to_directory,
    file_links_leaving_tree,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.output_dir_links import same_by_identity
from automated_security_helper.utils.scanned_tree import (
    REASON_LINK_LEAVES_TREE,
    resolves_inside,
)
from automated_security_helper.utils.suppression_matcher import ignore_path_matches

#: The characters doublestar (the glob library syft, grype and trivy match with)
#: reads as pattern syntax, each escaped with a backslash to stand for itself.
_DOUBLESTAR_SPECIAL = frozenset("\\*?[]{}")

#: The characters trivy's ``--skip-files`` cannot carry: its value is read as one
#: line of CSV, so a comma splits it and a quote or a line break changes it.
_TRIVY_UNSAFE = frozenset(',"\r\n')


def doublestar_literal(text: str) -> str:
    """``text`` as a doublestar pattern that matches ``text`` and nothing else."""
    return "".join(
        f"\\{character}" if character in _DOUBLESTAR_SPECIAL else character
        for character in text
    )


def syft_excludes(
    target: str | Path,
    source_dir: str | Path | None = None,
    ignore_paths: Iterable[object] | None = None,
) -> List[str]:
    """``--exclude`` values for syft and grype: the links leaving ``target``, and
    the paths ``ignore_paths`` ignore.

    syft 1.54.1 and grype 0.120.1 list no file behind a link to a file or a
    directory whose target leaves the directory they scan (measured). Each value is
    ``./`` and the path below ``target``, glob characters escaped: syft anchors a
    ``./`` pattern at the scanned directory, whatever ``--base-path`` says, and
    matches the whole path, so ``./x/requirements.txt`` left out that file and not
    ``sub/x/requirements.txt`` (measured, with brackets, braces, ``*``, ``?``, a
    backslash, a space and a comma in the path). A directory whose every file is
    ignored is ``./<dir>/**``. None on Windows, where the paths it matches are not
    ``/``-joined.
    """
    if os.sep != "/":
        return []
    files, links = walked_files(target)
    values = [f"./{doublestar_literal(relative)}" for relative in links]
    # syft follows a link to a directory inside the tree, which the walk does not
    # enter. A directory holding a link to scanned files is never written as
    # ``./<dir>/**``, which would hide what syft reaches through the link; a link
    # to a directory whose every file is ignored is written as ``./<link>/**``
    # itself, since syft would otherwise catalog the ignored files under the
    # link's name (``ignored_entries``).
    directory_links = (
        inside_tree_directory_links(target)
        if source_dir is not None and ignore_paths
        else {}
    )
    for entry in _ignore_entries(
        target, source_dir, ignore_paths, files, directory_links=directory_links
    ):
        if entry.endswith("/"):
            values.append(f"./{doublestar_literal(entry[:-1])}/**")
        else:
            values.append(f"./{doublestar_literal(entry)}")
    return values


def trivy_skip_dirs(
    target: str | Path,
    source_dir: str | Path | None = None,
    ignore_paths: Iterable[object] | None = None,
) -> List[str]:
    """``--skip-dirs`` values for trivy: each directory whose every file is ignored.

    The directory's path below ``target``, glob characters escaped, which trivy
    matches against the whole path, as for ``--skip-files``. One with a comma, a
    double quote or a line break is left out, since trivy reads the value as CSV;
    trivy then reads its files and ASH drops their findings. None on Windows.
    """
    if os.sep != "/":
        return []
    files, _ = walked_files(target)
    values = []
    for entry in _ignore_entries(target, source_dir, ignore_paths, files):
        if entry.endswith("/") and not any(c in _TRIVY_UNSAFE for c in entry):
            values.append(doublestar_literal(entry[:-1]))
    return values


def trivy_skip_files(
    target: str | Path,
    source_dir: str | Path | None = None,
    ignore_paths: Iterable[object] | None = None,
) -> List[str]:
    """``--skip-files`` values for trivy: the links leaving ``target``, and the
    files ``ignore_paths`` ignore outside the directories ``trivy_skip_dirs`` names.

    trivy 0.75.0 skips every link, inside the tree or not (measured). A value is the
    path below ``target`` with glob characters escaped, which trivy matches against
    the whole path: ``x.txt`` left out ``x.txt`` and not ``sub/x.txt`` (measured). A
    link with a comma, a double quote or a line break is left out of the option,
    since trivy reads the value as CSV, and named in one debug record; an ignored
    file with one is left out too, and ASH drops its findings. None on Windows.
    """
    if os.sep != "/":
        return []
    files, links = walked_files(target)
    values: List[str] = []
    left_out: List[str] = []
    for relative in links:
        if any(character in _TRIVY_UNSAFE for character in relative):
            left_out.append(relative)
        else:
            values.append(doublestar_literal(relative))
    for entry in _ignore_entries(target, source_dir, ignore_paths, files):
        if not entry.endswith("/") and not any(c in _TRIVY_UNSAFE for c in entry):
            values.append(doublestar_literal(entry))
    if left_out:
        ASH_LOGGER.debug(
            "trivy: %d link(s) leaving %s not given in --skip-files, since a comma, "
            "a double quote or a line break would change the value (trivy skips "
            "every link itself): %s",
            len(left_out),
            target,
            ", ".join(repr(relative) for relative in left_out),
        )
    return values


class LinkLeavingTree(NamedTuple):
    """A link below a target whose target, every link resolved, leaves it."""

    #: The link's own path below the target, ``/``-joined.
    path: str
    #: True for a link to a directory, which the walk does not enter. False for
    #: every other link: to a file, to a special file, or one that dangles.
    is_directory: bool

    @property
    def name(self) -> str:
        """The link's own name: the last part of its path."""
        return self.path.rsplit("/", 1)[-1]

    @property
    def parents(self) -> Tuple[str, ...]:
        """The names of the directories above the link, from the target down."""
        return tuple(self.path.split("/")[:-1])


#: What a scanner says of its tool: whether it reads this link (``True``), given the
#: link and the directory the tool is given. A tool that cannot reach the link
#: answers False, and ASH passes it nothing and refuses nothing.
LinkReader = Callable[[LinkLeavingTree, Path], bool]


#: The most links inside the tree that one path to a link leaving it may pass through
#: (``reachable_link_refusal`` with ``through_directory_links``). A chain that would
#: pass through one more is not followed, and the tool refuses the target.
MAX_LINK_DEPTH = 16

#: The most paths, over one target, that ``reachable_link_refusal`` builds beyond the
#: one where the walk found each link: those it puts to a tool and those under a
#: skipped directory, which it builds to follow a chain through them and puts to
#: none. The one past it is not followed, and the tool refuses the target.
MAX_REACHING_PATHS = 20000


def _relative_posix(path: str | Path) -> str:
    """``path``, below the target, as ``/``-joined text; empty for the target itself."""
    text = Path(path).as_posix()
    return "" if text == "." else text.strip("/")


def _skipped_directories(skip_directories: Iterable[str | Path]) -> List[str]:
    """``skip_directories`` as ``/``-joined paths below the target, the target left out."""
    return [
        text for text in (_relative_posix(path) for path in skip_directories) if text
    ]


def _under_a_directory(path: str, directories: Sequence[str]) -> bool:
    """Whether ``path`` is below one of ``directories``, and not one of them itself."""
    return any(path.startswith(f"{directory}/") for directory in directories)


def links_leaving_target(
    target: str | Path,
    skip_directories: Iterable[str | Path] = (),
    unlisted: List[str] | None = None,
) -> List[LinkLeavingTree]:
    """Every link below ``target`` whose target leaves it, sorted by path.

    The walk ``file_links_leaving_tree`` makes, which does not enter a link to a
    directory and reads no ignore file, with each link's kind recorded: a link to a
    directory is told from the rest.

    ``skip_directories`` are directories below ``target`` (relative paths) that the
    tool is itself given as exclusions and keeps out, ASH's own output directory
    for dependency-check. A link under one is left out of the answer, since the
    tool's walk never opens what is in it and so never reads the link at that path.
    That is the one path it leaves out: a tool that follows links to directories
    inside the tree can read the link under the name of a link outside the skipped
    directory that leads into it, and ``reachable_link_refusal`` looks for that from
    the walk that leaves nothing out. A directory the tool is not told to skip stays
    in the walk. A link at the path of a skipped directory is kept: whether the
    tool's option keeps a link out is the caller's to know, and the tools here match
    what they are given by the identity of what it names.

    ``unlisted`` is filled, when given, with the directories the walk could not list
    (``file_links_leaving_tree``), those below a ``skip_directories`` one included. A
    link in one is not in the answer, and it is for the caller to say so.
    """
    directory_links: List[str] = []
    file_links = file_links_leaving_tree(
        target, directory_links=directory_links, unlisted=unlisted
    )
    skipped = _skipped_directories(skip_directories)
    found = [LinkLeavingTree(path, False) for path in file_links]
    found += [LinkLeavingTree(path, True) for path in directory_links]
    return sorted(link for link in found if not _under_a_directory(link.path, skipped))


def link_refusal_text(
    target: str | Path,
    tool: str,
    path: str,
    because: str,
    reached_as: str | None = None,
) -> str:
    """``Not running <tool> on <target>: <path>: link leaves the scanned tree, and <because>``.

    The one wording every refusal for a link has, snyk-code's included. ``path`` is
    the link's path below ``target``, written with ``repr`` so a name with a
    control character is read as one. When the tool reads the link only under
    another path, through links inside the tree, ``reached_as`` is that path and the
    text says so after ``tree``.
    """
    reached = (
        ""
        if reached_as is None
        else f" (reached as {reached_as!r} through links inside the tree)"
    )
    return (
        f"Not running {tool} on {Path(target).as_posix()}: "
        f"{path!r}: {REASON_LINK_LEAVES_TREE}{reached}, and {because}"
    )


def windows_host() -> bool:
    """Whether ASH runs on Windows, where ggshield and credsweeper need a rule.

    A Windows junction is a link to a directory that ``os.path.islink`` does not call a
    link, and the walks of credsweeper (``os.walk`` of Python 3.10 and 3.11) and
    ggshield (pathlib's ``rglob`` of 3.9 to 3.11) enter it, where they enter no
    symlink. ggshield's ``--exclude`` pattern for a link to a file cannot match a
    Windows path either. So on Windows ggshield refuses a target that holds any link
    leaving it, and credsweeper one that holds a link to a directory leaving it (see
    each scanner module).

    This is the one place those rules read the platform. A test makes a host that is
    not Windows act as one by replacing this function, and both scanners call it as
    ``link_exclusions.windows_host()``, not by a name they imported, so one
    replacement reaches each.

    The search through links inside the tree (``inside_tree_directory_links``) is not
    one of those rules and does not call this function. It takes a junction for a link
    to a directory by the test ``get_scan_set`` makes of each directory entry
    (``os.path.isjunction``, or the reparse tag where Python has no such function, on
    Windows alone). So on Windows gosec, dependency-check and kingfisher judge a
    link reached through a junction inside the tree as they judge one reached through
    a symlink, and kics lists a junction that stays inside the tree as it lists a
    symlink to a directory.
    """
    return sys.platform == "win32"


class ReachingPathsLimit(Exception):
    """The links inside a tree lead to a link leaving it by more than ASH follows."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        #: What went over its bound, written to finish "lead to it by ...".
        self.reason = reason


class _PathsThroughLinks:
    """The paths by which a tool that follows links to directories reaches a path.

    Built from ``inside_tree_directory_links``: each link inside the tree and the
    directory it leads to. A path below a directory a link leads to is reached under
    the link's name as well (``a/b`` is ``l/b`` when ``l`` leads to ``a``), and the
    link may itself sit in a directory another link leads to, so the paths are found
    chain by chain, the shortest first. A chain enters each link at most once, which
    is what ends a loop. The bounds are ``MAX_LINK_DEPTH`` for one chain and
    ``MAX_REACHING_PATHS`` for the paths over every path asked about (one instance
    serves one target).
    """

    def __init__(self, directory_links: Mapping[str, str]) -> None:
        self._links_to: Dict[str, List[str]] = {}
        for link, leads_to in directory_links.items():
            self._links_to.setdefault(leads_to, []).append(link)
        self._left = MAX_REACHING_PATHS

    def to(self, path: str, skipped: Sequence[str] = ()) -> Iterator[str]:
        """Every other path ``path`` is reached by, the paths of fewer links first.

        A path under one of ``skipped`` is not returned, since the tool never opens it,
        but the chain goes on through it: the path is built, counted against both
        bounds and followed like any other, and a link outside ``skipped`` that leads
        into a directory above it gives the path the tool reads.

        Raises:
            ReachingPathsLimit: A chain would pass through more than
                ``MAX_LINK_DEPTH`` links, or the paths over this instance's lifetime
                would be more than ``MAX_REACHING_PATHS``.
        """
        seen = {path}
        frontier: List[Tuple[str, FrozenSet[str]]] = [(path, frozenset())]
        while frontier:
            following: List[Tuple[str, FrozenSet[str]]] = []
            for current, entered in frontier:
                parts = current.split("/")
                for depth in range(1, len(parts)):
                    below = "/".join(parts[depth:])
                    for link in self._links_to.get("/".join(parts[:depth]), ()):
                        reached = f"{link}/{below}"
                        if link in entered or reached in seen:
                            continue
                        if len(entered) >= MAX_LINK_DEPTH:
                            raise ReachingPathsLimit(
                                "a chain of more links than ASH follows "
                                f"(over {MAX_LINK_DEPTH})"
                            )
                        self._left -= 1
                        if self._left < 0:
                            raise ReachingPathsLimit(
                                "more paths than ASH follows "
                                f"(over {MAX_REACHING_PATHS})"
                            )
                        seen.add(reached)
                        following.append((reached, entered | {link}))
                        # A path under a skipped directory is not one the tool
                        # reads, but a link outside the directory can lead into it,
                        # so the chain goes on through the path.
                        if not _under_a_directory(reached, skipped):
                            yield reached
            frontier = following


def _over_the_bound(tool: str, reason: str) -> str:
    """The ``because`` for a link the search through links inside the tree gave up on."""
    return (
        f"links inside the tree lead to it by {reason}, so ASH cannot tell whether "
        f"{tool} reads it. Remove or rename the links inside the tree, or use "
        f"--exclude-scanners {tool}."
    )


def reachable_link_refusal(
    target: str | Path,
    tool: str,
    because: str,
    reaches: LinkReader,
    skip_directories: Iterable[str | Path] = (),
    through_directory_links: bool = False,
    unlisted: List[str] | None = None,
) -> str | None:
    """The text that refuses ``target`` for the first link its tool can read, or None.

    For a scanner whose tool follows some links and not others. Each link leaving
    ``target`` (``links_leaving_target``, in path order) is put to ``reaches``,
    the scanner's own statement of its tool's rule, and the first the tool reads is
    named. A link the tool cannot reach does not stop the scan. The caller raises
    the scanner's error with the text, so this module imports nothing from
    ``core``.

    A tool that follows a link to a directory inside the tree reads a link leaving it
    under the name of that link too, and the walk does not enter one. With
    ``through_directory_links`` each link is put to ``reaches`` at every path the tool
    can reach it by after the one where the walk found it: the paths formed by
    entering links inside the tree on the way down (``inside_tree_directory_links``,
    the shortest chains first, a link entered once in a chain). The link is named
    by its own path, with the path the tool reads it by when that is another. A link
    the search cannot finish (a chain over ``MAX_LINK_DEPTH`` links, or paths over
    ``MAX_REACHING_PATHS`` for the target) is refused, with the bound named: ASH
    cannot tell whether the tool reads it. A link under a skipped directory is
    searched in the same way, in its place in path order, and put to ``reaches`` at
    those other paths alone.

    Args:
        target: The directory the tool would be given.
        tool: What is not run, as the message words it (``kics``).
        because: Why a link of that kind stops it, finishing the sentence after
            ``and``: the tool's rule, and what the user can do.
        reaches: ``(link, target) -> bool``: whether the tool reads that link. For a
            path reached through links, ``link`` holds that path, in the kind of the
            link found.
        skip_directories: Directories below ``target`` the tool is told to skip. No
            path under one is put to ``reaches``, whether the walk found the link
            there or a link inside the tree builds the path. The tool's option
            reaches its walk and not a path it builds, so a link under one is still
            searched for through ``through_directory_links``: a link outside the
            directory that leads into it gives the link another path, and that path
            is put to ``reaches``. A path under one is built all the same, counted
            against both bounds and followed, since a link outside the skipped
            directory can lead into it: with ``skipped/hop`` leading to ``real`` and
            ``alias`` to ``skipped``, the link ``real/leak`` is read as
            ``alias/hop/leak``.
        through_directory_links: Whether the tool follows links to directories
            inside ``target``.
        unlisted: Filled, when given, with the directories the walk could not list
            (``file_links_leaving_tree``). A link in one is not found, so the answer
            is the one it would be without this, and no refusal is made for it: the
            caller records and names what it is given.
    """
    root = Path(target)
    skipped = _skipped_directories(skip_directories)
    paths: _PathsThroughLinks | None = None
    # Every link leaving the tree, the ones under a skipped directory too: the tool
    # never opens such a link where the walk found it, but a link inside the tree can
    # lead into the directory, and the tool then reads the link under that name. The
    # search through links inside the tree walks the same directories again, and
    # says nothing of the ones it cannot list: this walk has said it.
    for link in links_leaving_target(root, unlisted=unlisted):
        if not _under_a_directory(link.path, skipped) and reaches(link, root):
            return link_refusal_text(root, tool, link.path, because)
        if not through_directory_links:
            continue
        if paths is None:
            paths = _PathsThroughLinks(inside_tree_directory_links(root))
        try:
            for reached in paths.to(link.path, skipped):
                if reaches(LinkLeavingTree(reached, link.is_directory), root):
                    return link_refusal_text(
                        root, tool, link.path, because, reached_as=reached
                    )
        except ReachingPathsLimit as limit:
            return link_refusal_text(
                root, tool, link.path, _over_the_bound(tool, limit.reason)
            )
    return None


def links_leaving_refusal(
    target: str | Path,
    tool: str,
    because: str,
    unlisted: List[str] | None = None,
) -> str | None:
    """The text that refuses ``target`` for holding a link whose target leaves it.

    For a scanner that does not run on such a target whatever the link is
    (snyk-code, which uploads what it reads and has no option that names one path;
    ``reachable_link_refusal`` is for a tool that follows only some links). Every
    link counts, to a file or to a directory, and no ignore file is read
    (``file_links_leaving_tree``). The first link, sorted, is named. None when the
    target holds none. The caller raises the scanner's error with the text, so this
    module imports nothing from ``core``.

    Args:
        target: The directory the tool would be given.
        tool: What is not run, as the message words it (``snyk code test``).
        because: Why a link stops it, finishing the sentence after ``and``.
        unlisted: Filled, when given, with the directories the walk could not list
            (``file_links_leaving_tree``). A link in one is not found, so the answer
            is the one it would be without this: the caller records and names them.
    """
    directory_links: List[str] = []
    file_links = file_links_leaving_tree(
        target, directory_links=directory_links, unlisted=unlisted
    )
    links = sorted(file_links + directory_links)
    if not links:
        return None
    return link_refusal_text(target, tool, links[0], because)


def walked_files(
    target: str | Path, unlisted: List[str] | None = None
) -> tuple[List[str], List[str]]:
    """Every file below ``target`` as the tree-walking tools list it, and the links
    among them whose target leaves it, both relative to ``target`` and sorted.

    One walk (``file_links_leaving_tree``): links to directories are not entered,
    and ignore files are not read, as the tools do not read them. ``unlisted`` is
    filled, when given, with the directories it could not list: no file below one is
    among the files.
    """
    files: List[str] = []
    links = file_links_leaving_tree(target, all_files=files, unlisted=unlisted)
    return sorted(files), links


def _spelled_as_the_walk_lists(
    target: str | Path, found: Dict[str, str], walked: Collection[str]
) -> Dict[str, str]:
    """``found`` with each destination spelled as the walk lists its directory.

    ``walked`` is every directory the walk entered, below ``target``. A destination
    that is one of them is left as it is. Any other is looked for among the walked
    directories that differ from it in letter case alone, and takes the spelling of
    the one the link opens, by device and inode (``same_by_identity``, which is False
    for a path that does not exist and on a file system that reports no inode
    numbers). It stays as the link writes it when the link opens none of them, as when
    the walk could not list the directory it leads into.
    """
    unlisted = [link for link, leads_to in found.items() if leads_to not in walked]
    if not unlisted:
        return found
    by_letters: Dict[str, List[str]] = {}
    for directory in walked:
        by_letters.setdefault(directory.casefold(), []).append(directory)
    root = os.fspath(target)
    spelled = dict(found)
    for link in unlisted:
        here = os.path.join(root, link)
        for directory in by_letters.get(found[link].casefold(), ()):
            if same_by_identity(here, os.path.join(root, directory)):
                spelled[link] = directory
                break
    return spelled


def inside_tree_directory_links(
    target: str | Path, unlisted: List[str] | None = None
) -> Dict[str, str]:
    """Every link to a directory below ``target`` whose target stays inside it, and
    where each leads, sorted by the link.

    The same walk as ``walked_files`` makes (links to directories are not entered,
    ignore files are not read), listing what that walk steps over: the links a
    tool that follows inside-tree directory links (syft) reads files behind. Each
    key is the link and its value the directory it leads to, with every link
    resolved; both relative to ``target`` and ``/``-joined.

    The directory is spelled as the walk lists it. ``os.path.realpath`` resolves a
    link by the text it was written with, so on a volume that ignores case (the macOS
    default) a link written ``LIB`` leads to the directory listed as ``lib`` and
    comes back as ``LIB``, which no path the walk builds (``_PathsThroughLinks``) and
    no name the walk lists (``ignored_entries``) has. A destination the walk did not
    list is spelled as the listed directory that differs from it in letter case
    alone and that the link opens, by device and inode (``same_by_identity``); it
    stays as the link writes it when there is none, and on a file system that
    reports no inode numbers.

    A Windows junction is a link to a directory here, as it is to that walk
    (``get_scan_set._entry_is_link_to_directory``, which asks ``os.path.isjunction``
    where Python has it and the reparse tag where not). One that stays inside the tree
    is listed like a symlink to a directory, and none is entered. A walk that took a
    junction for a directory would enter it on Python 3.10 and 3.11, where a junction
    to an ancestor loops until the path is too long and one that leaves the tree has
    the directory outside walked; on 3.12 and later it would find a junction neither a
    link nor a directory, and a path through one would never be judged. A junction
    that leaves the tree is neither listed nor entered, and ``links_leaving_target``
    reports it, through the shared walk.

    ``unlisted`` is filled, when given, with the directories this walk could not list,
    and the entries whose type it could not read, as ``file_links_leaving_tree`` fills
    it: the links in one are not listed.
    """
    real_target = os.path.realpath(target)
    found: Dict[str, str] = {}
    walked: set[str] = set()
    pending = [(os.fspath(target), "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as entries:
                listed = list(entries)
        except OSError:
            if unlisted is not None:
                unlisted.append(prefix[:-1] or ".")
            continue
        for entry in listed:
            relative = f"{prefix}{entry.name}"
            try:
                if _entry_is_link_to_directory(entry):
                    if os.path.isdir(entry.path) and resolves_inside(
                        entry.path, target
                    ):
                        leads_to = os.path.relpath(
                            os.path.realpath(entry.path), real_target
                        )
                        found[relative] = leads_to.replace(os.sep, "/")
                elif entry.is_dir(follow_symlinks=False):
                    pending.append((entry.path, f"{relative}/"))
                    walked.add(relative)
            except OSError:
                if unlisted is not None:
                    unlisted.append(relative)
                continue
    return dict(sorted(_spelled_as_the_walk_lists(target, found, walked).items()))


def ignored_entries(
    target: str | Path,
    source_dir: str | Path,
    ignore_paths: Iterable[object],
    files: Sequence[str],
    matches: Callable[[str, str], bool] = ignore_path_matches,
    directory_links: Mapping[str, str] | None = None,
) -> List[str]:
    """The paths below ``target`` that ``ignore_paths`` ignore, as few as possible.

    Each ignore path's pattern is matched as ASH matches it when it drops findings
    (``matches``, by default ``ignore_path_matches``), against each file's path below
    ``source_dir``. A directory whose every walked file is ignored is returned once,
    with a trailing ``/``, and the files below it are not; any other ignored file is
    returned itself. Paths are relative to ``target`` and ``/``-joined.

    ``directory_links`` are the links to directories the walk did not enter, each
    with the directory it leads to (``inside_tree_directory_links``), relative to
    ``target``; none when omitted. The files behind such a link are not among
    ``files`` under the link's name, and a tool that follows the link (syft) reads
    them there. A link
    leading to a directory that holds a walked file the patterns do not ignore
    keeps every directory holding the link, at any depth, from being returned
    whole, since ``./<dir>/**`` would tell the tool to skip those files with the
    rest; the ignored files there are returned one by one instead. So does a link
    leading to a directory the walk found no file in: nothing behind it is proven
    ignored, and such a directory can hold a further link to scanned files, which
    the walk does not enter. A link leading to a directory whose walked files are
    all ignored (a pnpm ``node_modules/foo`` leading into ``node_modules/.pnpm``)
    is itself returned with a trailing ``/``, unless a directory holding it is, so
    the tool skips the ignored files under the link's name as well as under their
    own. A link that is not returned whole still leads to the ignored files and
    directories in its destination, which the tool reads under the link's name
    too; each is returned under that name as well (``_names_behind_links``), so
    the link is not hidden and its ignored entries are.

    Empty when ``target`` is not ``source_dir`` or a directory below it (ASH's work
    directory for converted files): the patterns name paths below the source
    directory, and a converted file's path there is not its path in the work
    directory. ASH still drops such a file's findings after the scan.

    Args:
        target: The directory the tool is given.
        source_dir: The scan's source directory.
        ignore_paths: The scan's ``global_settings.ignore_paths`` entries (each with
            a ``path``).
        files: ``target``'s walked files, from ``walked_files``.
        matches: ``(path, pattern) -> bool``.
    """
    patterns = [
        str(getattr(entry, "path", "") or "")
        for entry in ignore_paths or []
        if getattr(entry, "path", None)
    ]
    if not patterns or not files:
        return []
    try:
        below = Path(os.path.realpath(target)).relative_to(
            Path(os.path.realpath(source_dir))
        )
    except ValueError:
        return []
    prefix = "" if below.as_posix() in ("", ".") else f"{below.as_posix()}/"

    ignored = {
        relative
        for relative in files
        if any(matches(f"{prefix}{relative}", pattern) for pattern in patterns)
    }
    if not ignored:
        return []
    total: dict[str, int] = {}
    hit: dict[str, int] = {}
    for relative in files:
        parts = relative.split("/")
        for depth in range(1, len(parts)):
            directory = "/".join(parts[:depth])
            total[directory] = total.get(directory, 0) + 1
            if relative in ignored:
                hit[directory] = hit.get(directory, 0) + 1
    whole = {
        directory for directory, count in total.items() if hit.get(directory) == count
    }
    # A link whose destination is not whole (it holds a walked file that is not
    # ignored, or no walked file at all: nothing proven ignored, and a nested link
    # to scanned files may sit there, unentered) unmakes every directory holding
    # the link. That can unmake another link's destination, so the discard runs
    # to a fixpoint: a chain of links (src/vendored -> third_party/lib, which holds
    # bridge -> third_party/hub, which holds a link on to scanned files) is
    # followed back link by link, where one pass judged each link by its
    # destination's own counts and left the first link's name hiding files
    # reached three hops down. The links are indexed by destination once, so a
    # directory that stops being whole queues the links that lead to it and no
    # others: a scan of every link per discarded link was P x L steps.
    links = dict(directory_links or {})
    by_destination: dict[str, list[str]] = {}
    for link, leads_to in links.items():
        by_destination.setdefault(leads_to, []).append(link)
    pending = [link for link, leads_to in links.items() if leads_to not in whole]
    queued = set(pending)
    while pending:
        link = pending.pop()
        parts = link.split("/")
        for depth in range(1, len(parts)):
            discarded = "/".join(parts[:depth])
            if discarded not in whole:
                continue
            whole.discard(discarded)
            for other in by_destination.get(discarded, ()):
                if other not in queued:
                    queued.add(other)
                    pending.append(other)

    def _under_whole(relative: str) -> bool:
        parts = relative.split("/")
        return any("/".join(parts[:depth]) in whole for depth in range(1, len(parts)))

    # A link whose destination is still whole is skipped under its own name.
    links_to_ignored = [link for link, leads_to in links.items() if leads_to in whole]
    entries = [f"{directory}/" for directory in whole if not _under_whole(directory)]
    entries += [f"{link}/" for link in links_to_ignored if not _under_whole(link)]
    entries += [relative for relative in ignored if not _under_whole(relative)]
    # A link that is not returned whole still leads to the ignored entries behind
    # it, and a tool that follows it reads them under the link's name.
    entries += [
        alias
        for alias in _names_behind_links(entries, links, whole)
        if not _under_whole(alias.rstrip("/"))
    ]
    return sorted(entries)


#: How many links deep ``_names_behind_links`` follows an ignored entry, which
#: also ends a chain of links that leads back to itself.
_LINK_HOPS = 4

#: The most names ``_names_behind_links`` adds. Past it the rest are left out:
#: the tool then reads them, and ASH drops their findings, as before.
_MAX_NAMES_BEHIND_LINKS = 10000


def _names_behind_links(
    entries: Sequence[str], links: Mapping[str, str], whole: Collection[str]
) -> List[str]:
    """The names, under links, of *entries* that sit in a link's destination.

    A link to a directory inside the tree is followed by syft, so an ignored file
    under the link's destination is also read as ``<link>/<rest>``. A link whose
    destination is hidden whole is returned itself and needs none. For the rest
    (*links* whose destination is not in *whole*, because it holds a link to
    scanned files and so cannot be hidden whole) each entry under the destination
    is repeated under the link's name, directories keeping their trailing ``/``.
    A name is itself repeated under any link whose destination holds it (a link
    to a directory holding a link), up to ``_LINK_HOPS`` links deep.
    """
    open_links = {
        link: leads_to for link, leads_to in links.items() if leads_to not in whole
    }
    known = set(entries)
    frontier = sorted(known)
    found: List[str] = []
    for _ in range(_LINK_HOPS):
        added: List[str] = []
        for link, leads_to in open_links.items():
            low = bisect_left(frontier, f"{leads_to}/")
            high = bisect_left(frontier, f"{leads_to}0")
            for entry in frontier[low:high]:
                alias = f"{link}/{entry[len(leads_to) + 1 :]}"
                if alias not in known:
                    known.add(alias)
                    added.append(alias)
                    if len(found) + len(added) >= _MAX_NAMES_BEHIND_LINKS:
                        return found + added
        if not added:
            break
        found += added
        frontier = sorted(known)
    return found


def _ignore_entries(
    target: str | Path,
    source_dir: str | Path | None,
    ignore_paths: Iterable[object] | None,
    files: Sequence[str],
    directory_links: Mapping[str, str] | None = None,
) -> List[str]:
    """``ignored_entries``, or none when no source directory or ignore path is given."""
    if source_dir is None or not ignore_paths:
        return []
    return ignored_entries(
        target, source_dir, ignore_paths, files, directory_links=directory_links
    )


#: Characters a semgrep or opengrep ``--exclude`` reads as pattern syntax.
_GREP_PATTERN_CHARACTERS = frozenset("*?[]{}!\\")


def grep_ignore_names(
    target: str | Path,
    source_dir: str | Path | None,
    ignore_paths: Iterable[object] | None,
) -> List[str]:
    """``--exclude`` names for semgrep and opengrep that leave out only ignored paths.

    Their ``--exclude`` cannot name one path: semgrep matches a pattern against
    paths below the git work tree's root, and opengrep a name at every depth. A bare
    name leaves out every file or directory of that name at any depth. So the name
    of an ignored file, or of a directory whose every file is ignored, is passed
    only when nothing else could match it: no path below ``target`` that is not
    ignored has a part of that name, ``target``'s own path has none in either
    spelling, as given or with its links resolved (a part above it could be below
    the work tree's root, and then the name would leave out the whole target), and
    it holds no pattern character. Any other
    ignored path is still read, and ASH drops its findings. None on Windows.
    """
    if os.sep != "/":
        return []
    files, _ = walked_files(target)
    entries = _ignore_entries(target, source_dir, ignore_paths, files)
    if not entries:
        return []
    ignored_dirs = [entry for entry in entries if entry.endswith("/")]
    ignored_files = {entry for entry in entries if not entry.endswith("/")}

    def _ignored(relative: str) -> bool:
        return relative in ignored_files or any(
            relative.startswith(directory) for directory in ignored_dirs
        )

    taken = {
        part
        for relative in files
        if not _ignored(relative)
        for part in relative.split("/")
    }
    # Both spellings of the target's own path: a bare --exclude name is matched at
    # every depth of the path the tool sees, and semgrep's is the real one below the
    # git work tree's root, so a component of either spelling leaves out the
    # whole target.
    taken.update(Path(os.path.abspath(target)).parts)
    taken.update(Path(os.path.realpath(target)).parts)
    names = []
    for entry in entries:
        name = entry.rstrip("/").rsplit("/", 1)[-1]
        if (
            name
            and name not in taken
            and name not in names
            and not any(character in _GREP_PATTERN_CHARACTERS for character in name)
            and not any(character in name for character in "\r\n")
        ):
            names.append(name)
    return names


def ignoring_patterns(
    paths: Iterable[str | Path],
    source_dir: str | Path,
    ignore_paths: Iterable[object] | None,
    matches: Callable[[str, str], bool] = ignore_path_matches,
) -> dict[str, str]:
    """``{path: pattern}`` for each of ``paths`` an ignore path ignores, with the
    first pattern that matches it.

    Each path is matched as ASH matches it when it drops findings: its path below
    ``source_dir`` against each pattern. A path not below ``source_dir`` is not
    ignored.

    ``source_dir`` is tried as spelled first and with its links resolved second,
    in that order: a path below both (the source directory spelled through a
    link to its own parent, say) is matched below the spelling the scan set
    uses. The two roots were a set, iterated in hash order, so which relative
    path such a path was matched by, and so whether it was ignored, varied from
    one process to the next.
    """
    patterns = [
        str(getattr(entry, "path", "") or "")
        for entry in ignore_paths or []
        if getattr(entry, "path", None)
    ]
    if not patterns:
        return {}
    roots = list(
        dict.fromkeys(
            (Path(os.path.abspath(source_dir)), Path(os.path.realpath(source_dir)))
        )
    )

    def _below(path: str) -> str | None:
        for root in roots:
            try:
                return Path(os.path.abspath(path)).relative_to(root).as_posix()
            except ValueError:
                continue
        return None

    ignored: dict[str, str] = {}
    for path in (str(path) for path in paths):
        relative = _below(path)
        if relative is None:
            continue
        for pattern in patterns:
            if matches(relative, pattern):
                ignored[path] = pattern
                break
    return ignored


def drop_ignored(
    paths: Iterable[str | Path],
    source_dir: str | Path,
    ignore_paths: Iterable[object] | None,
    matches: Callable[[str, str], bool] = ignore_path_matches,
) -> List[str]:
    """``paths`` without the ones ``ignore_paths`` ignore, for a scan-set reader.

    Matched as ``ignoring_patterns`` matches them; a path not below
    ``source_dir`` is kept.
    """
    kept = [str(path) for path in paths]
    ignored = ignoring_patterns(kept, source_dir, ignore_paths, matches)
    return [path for path in kept if path not in ignored]
