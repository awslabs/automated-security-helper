# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""GosecScanner: Go source security analysis with gosec.

What it runs
    ``gosec -fmt=sarif -out=<report> -nosec=true -stdout=true -verbose=json -- ./...``
    from the source directory, over a project with a ``go.mod``. gosec writes SARIF
    itself, so this is the template scan flow (``_execute_scan`` plus
    ``_post_process_sarif``), the same shape as the betterleaks plugin.

Flags, read from gosec v2.30.0 ``cmd/gosec/main.go`` (the pinned version)
    ``-fmt=sarif`` and ``-out=<file>`` select SARIF and the report file.
    ``-nosec=true`` makes gosec ignore ``#nosec`` comments, so every finding reaches
    ASH, where suppressions are reported and counted. Left off, a comment in the
    scanned tree could drop a finding before ASH sees it.
    ``-conf`` is never passed and gosec reads no config from the scanned tree.
    ``-tests`` is passed only when ``options.include_tests`` is on.
    ``--`` ends the flags, so no scan path is read as one.
    ``-no-fail`` is not passed: gosec exits 0 for a clean scan and 1 for "at least
    one unsuppressed finding or processing error", so exit 1 with no result left in
    the scanned tree (an empty report, or one whose results are all in files ASH
    wrote under its own output directory and drops) means gosec could not process the
    code (for instance packages that did not load), and the scan fails instead of
    passing as clean. An empty report fails with the remedies for packages that did
    not load (``go mod download``, ``go mod vendor``). A report whose results were all
    in files ASH wrote fails with another message, since those remedies cannot clear
    it: it names the directories those results were in and, when one is this run's
    own output directory, says to run with ``--output-dir`` set to a directory outside
    the tree. When only an earlier run's directory held them, it says to remove that
    output or move it out of the tree. The same message is given when gosec reported
    no result in the tree and its map of load errors (see "Offline") lists only files
    ASH wrote there: the directories of those files are named like those of dropped
    results. An entry of that map for a file of the tree is not hidden behind it, and
    the scan is refused for it as for any package that did not load. Whether a
    directory is this run's own is the output-directory classifier's answer
    (``GosecScanner._own_output_dirs_inside``): the host's output directory in a
    container scan, a workspace's output directory, and a link or case spelling of
    this run's directory count as this run's, which a comparison of
    ``context.output_dir`` as given missed.

Severity
    gosec's SARIF result level comes from the issue severity only: LOW is
    ``warning``, MEDIUM and HIGH are ``error``. Results carry no severity property;
    the severity is in the rule's ``tags`` (``["security", "<SEVERITY>"]``), taken
    from the first issue of that rule. ASH rates each result and sets the SARIF level
    to agree: LOW -> LOW/``note``, MEDIUM -> MEDIUM/``warning``, HIGH ->
    HIGH/``error``. HIGH, not CRITICAL, because these are static-analysis findings
    whose exploitability depends on context. A result that gosec rated ``error``
    (MEDIUM or HIGH) whose rule tag cannot tell which is rated HIGH, the more severe
    reading.

Links leaving the tree
    gosec walks ``./...`` itself and then has the Go toolchain read, so a link
    matters in the ways below, and ``_refuse_links_leaving`` refuses a target holding
    any of them, naming the link, before gosec starts. Read from gosec v2.30.0 (commit
    5eb1d104) and Go go1.26.0 (the walk and go/build re-read at go1.27.3, which builds
    the release binary), not run. Paths below are in those repositories, and
    ``cmd/go`` is Go's.

    * gosec's walk is ``filepath.Walk`` (``helpers.go`` L517-532 in gosec), which
      does not follow a link (``path/filepath/path.go`` L345-346 and L419): a link to
      a directory is not entered, and a link to a file is handed on by its own path.
      gosec records the directory of each entry named ``*.go``, and go/build opens
      every source file of that directory except one whose name begins with ``_`` or
      ``.`` (``go/build/build.go`` L1451-1453), reading its header, and a package
      file whole. It opens through ``os.Open``, which follows a link (``build.go``
      L216, L890-893 and L1477). The sources are Go and the C, C++,
      Objective-C, header, Fortran, assembly and SWIG files (extension list at
      ``build.go`` L1085-1105, ``.syso`` listed and never read). The go command
      also opens ``vendor/modules.txt`` with ``os.ReadFile``
      (``cmd/go/internal/modload/vendor.go`` L46-47), and ``go.mod``, ``go.sum``,
      ``go.work`` and ``go.work.sum`` by name the same way, which the source read for
      this did not check line by line. go/build and the go command open no other link
      to a file. A name the go command looks up is compared without regard to case,
      since a case-insensitive volume opens ``GO.MOD`` or ``Vendor/modules.txt`` for
      it. A source suffix is matched against the name as the directory lists it, so it
      is compared as written (``x.GO`` is no Go source). The C compiler that cgo runs
      reads a header a cgo file includes under any name, and ASH does not cover that.
      go/build also leaves a file unopened when its name carries a GOOS or GOARCH
      suffix that does not match the build (``x_windows.go`` on Linux); ASH does not
      evaluate that, so such a link is refused as well.
    * The go command builds every package a scanned package imports, and an import
      path is joined to a directory with no test of what is on the way
      (``cmd/go/internal/modload/import.go`` L730-731, ``load/pkg.go`` L934-941), so
      it reads through a link to a directory that an import crosses. Vendor mode, the
      default when ``vendor/`` is a directory by ``Stat``, which follows links
      (``modload/init.go`` L1597-1622), reads imports from under ``vendor/`` the same
      way. ``-exclude-dir`` only filters gosec's own list of root packages
      (``helpers.go`` L525-529), so nothing gosec offers stops that read, and ASH
      cannot tell which packages are imported. An import path is joined to the
      directory of the module that provides the package, the module root, and not to
      the directory gosec is given. For a link ASH takes the root to be the directory
      of the nearest ``go.mod`` at or above the link's own directory: the module that
      would provide a package whose import path reaches the link. A directory link is
      therefore refused unless an element of its path below its module root cannot be
      part of an import path:
      one with a character outside ``A-Z a-z 0-9 - . _ ~ +``, or ending in a dot (an
      element of only dots ends in one too), which ``module.CheckImportPath`` refuses
      (``x/mod`` ``module.go`` L270 and L421-428, called at ``import.go`` L295-296).
      ASH applies only those two tests, so a name that fails another test of that
      function is refused as well. A directory such as ``.x``, ``_x`` or ``testdata``
      is importable, and one in the path does not exempt the link. ASH looks for the
      nearest ``go.mod`` from the link's own directory up to the target, and counts
      the elements below it. With none there the root is at or above the target, and
      every element below the target counts, which never exempts a link the true root
      would not.
    * The go command is the tool here that follows a link to a directory inside the
      tree: an import path is joined to a directory with no test of what is on the
      way, so a package is reached through such a link as through any directory. gosec's
      own walk enters none. A link leaving the tree in a directory that a link inside
      the tree leads to is therefore read under that link's name too: with
      ``pkg/alias`` leading to ``my files``, a link ``my files/x`` is read as
      ``pkg/alias/x``, and an import of ``<module>/pkg/alias/x`` reaches it though no
      import path holds ``my files``. ``_refuse_links_leaving`` puts each link to the
      rule above at every path an import can take to it
      (``through_directory_links``).
    * A ``use`` line in a ``go.work`` names a module directory by file path, and so
      does the right side of a ``replace`` in a ``go.mod`` when it is one: it starts
      with ``./``, ``../`` or ``/``, or the same with a backslash, or with a drive
      such as ``C:`` (the test ``modfile.IsDirectoryPath`` makes), after an optional
      ``"`` or backquote. The go command reads the directory the path names, so a
      link to a directory leaving the tree is read under any name once a directive
      names it: ``use ./x@v1`` or ``replace m => ./x@v1`` reads a link ``x@v1``,
      which no import path can spell. ASH does not follow the paths. When the target
      holds, at any depth, a file named ``go.work`` (compared without regard to case,
      as the other names are) or a ``go.mod`` with such a ``replace`` (a one-line
      directive or a line of a ``replace (`` block, after a ``//`` comment is cut
      off), it refuses every link to a directory that leaves the tree, whatever its
      path (``_names_module_directories``). So it does when the target has no
      ``go.mod`` at its root and the nearest ``go.mod`` above it, whose module the
      target's packages then belong to, holds such a ``replace``
      (``_enclosing_go_mod``); the refusal then names that file. A ``go.work`` above
      the target is not used at all, with ``--sandbox`` or without (see "Offline"). A
      ``go.mod`` is read as text, only
      where it is a regular file and not a link, and up to ``_GO_MOD_READ_LIMIT``
      bytes; one that cannot be read, is longer, is not UTF-8 or is a link counts as
      holding such a ``replace``, since ASH refuses rather than guesses (a ``go.mod``
      link that leaves the tree is refused by name in any case). The files are found
      with the walk the links come from, which follows no link, and ASH's own output
      directories are left out (``_ash_output_dirs_inside``: this run's output
      directory whole when git lists no file the repository committed under it, and
      ASH's own directories in it otherwise, so a go.work or a go.mod committed there
      is looked at like any other). A link to a file is judged by its name as before.
      Read from Go's module reference (go.dev/ref/mod), not run. What it does not
      cover: a ``use`` line or a ``replace`` in a ``go.work``, or a local ``replace``
      in a ``go.mod``, whose path leaves the tree with no link at all, relative or
      absolute (``use ../elsewhere``, ``replace m => ../elsewhere``), makes the go
      command read outside the tree, and no link rule can see it.

    gosec has no option that names one path (``-exclude-dir`` names a directory by
    regular expression and drops its whole package), so a link it reads cannot be
    kept out. This is a reading of the source at those versions, not a run of the
    tool.

Offline
    gosec makes no network call itself, but it loads packages through the Go
    toolchain, and the go command fetches: modules from ``GOPROXY``, and from the
    version control repository a module path names for a module that ``GONOPROXY``
    matches (``GOPRIVATE`` sets it by default) whatever ``GOPROXY`` says; their
    checksums from ``GOSUMDB``; and a newer toolchain than the installed one when
    ``GOTOOLCHAIN`` allows it. It also reads the settings ``go env -w`` saved
    (``GOENV``), and ``$GOROOT/go.env`` whatever ``GOENV`` says, from which it takes a
    variable that is unset or empty in its environment. In a run without
    ``--sandbox``, ASH starts gosec with the environment ``gosec_environment``
    builds, as it does for KICS: ``GOPROXY=off``, ``GOSUMDB=off``,
    ``GOTOOLCHAIN=local`` and ``GOENV=off``, with ``GOPRIVATE`` and ``GONOPROXY`` set
    to ``none``, a pattern no module path matches, so that neither list is taken from
    ``$GOROOT/go.env``, every other variable kept, and names compared in upper case.
    A sandboxed run is covered under "Sandbox" below: by default it is passed no
    network and no Go environment variable except ``GOWORK=off``, and in an
    ``--offline`` run ``GOPROXY=off`` and ``GOTOOLCHAIN=local`` as well. So either way
    a scan downloads nothing, online or offline. ``gosec_go_work`` then keeps the go
    command from using a ``go.work`` above the target, whose ``use`` lines name
    directories outside it, with ``--sandbox`` or without: when the target has no
    ``go.work`` of its own and a directory above it holds one, ``GOWORK=off`` is set,
    and an operator's ``GOWORK`` is removed unless it is ``off``.

    The module dependencies have to be in the local module cache already (run
    ``go mod download`` in the module before the scan; a ``--sandbox`` run does not use
    that cache, because by default it is passed neither ``GOMODCACHE`` nor ``GOPATH``
    and does not see your home directory) or vendored
    (``go mod vendor``); ASH runs neither. Where they are not, the packages fail to
    load and the scan fails with a message that names both remedies; it is never a
    clean scan. gosec scans the packages that did load and its SARIF does not say which
    it skipped, so ASH runs it with ``-stdout=true`` and ``-verbose=json`` too: gosec
    then prints its report as JSON on stdout as well, and that report's
    ``"Golang errors"`` key maps each file, package directory or unnamed package (an
    empty key) that gosec recorded errors for while it loaded or checked packages to
    those errors (``golang_errors``). ASH writes the whole map to
    ``gosec.golang-errors.json`` beside the SARIF report
    (``GOLANG_ERRORS_FILE_NAME``). The scan fails when the map has an entry other
    than one ASH leaves out as its own (below), or when ASH cannot read the report,
    whether or not gosec reported findings (``load_errors_refusal``,
    ``UNREADABLE_GOLANG_REPORT``). A file ASH wrote under an output directory inside
    the tree fails to load by construction: the archive converter writes the Go
    files of an archive under the output directory and never a go.mod, and an
    earlier run's ``.ash/ash_output`` holds copies of them. An entry for such a file,
    or for a package directory there, is left out the way the drop leaves out a
    result in it (``_split_golang_errors``): its key is joined to the target and
    normalized like a result's URI, a file the repository committed there counts,
    and so does a package directory that holds one directly, and the empty key,
    which cannot be placed, counts. The
    directories that held an entry left out join those of the dropped results in the
    refusal for an exit 1 (see the paragraph on exit 1 above). The report quotes
    source, so it is kept out of the logs, the output and the errors: the message
    counts the entries that count and names the map file, and names no entry and
    quotes no error, which the map file holds. A ``go`` line newer than the installed
    Go needs that Go installed. In a run without ``--sandbox``, ``go env -w`` settings
    are not read, so a ``GOMODCACHE`` or ``GOPATH`` set only that way has to be set in
    the environment instead.

    Go's own telemetry upload runs only when the operator has turned it on with
    ``go telemetry on``; no environment variable turns it off, and ASH leaves that
    setting to the operator.

Sandbox
    The strict default (no network, the baseline read-only paths and environment) and
    one name beside it, ``GOWORK``, which needs no grant. ``gosec_go_work`` leaves
    ``GOWORK`` unset or ``off`` in the environment ASH builds, so the only value the
    sandbox passes for it is ``GOWORK=off``: set when the target has no ``go.work``
    of its own and a directory above it holds one, or by the operator. Some backends
    show the go command the directories above the target, so a sandboxed run is told
    to leave such a ``go.work`` unused, as a run without ``--sandbox`` is. The
    sandbox's environment allowlist passes no other Go variable, so an operator's
    ``GOPATH`` and ``GOMODCACHE`` are not passed on, and the sandboxed run does not
    see the home directory: the module cache a ``go mod download`` filled is not the
    one it reads. Grants for ``GOPATH``, ``GOMODCACHE`` and the Go toolchain wait for
    the sandbox grant gates.

    In an offline run (``--offline``, ``ASH_OFFLINE``, or the scanner's own
    ``offline`` option) the spawn also sets the variables that keep each scanner tool
    off the network (``utils/offline_tool_env.py``) over the environment the sandbox
    planned, and every backend starts the child from the environment of the process it
    starts. The same variables go to every tool. Two of them are Go variables,
    ``GOPROXY=off`` and ``GOTOOLCHAIN=local``, which grype and syft declare for the Go
    toolchain they run, so a sandboxed gosec gets them too; the spawn adds no other Go
    variable.
"""

from __future__ import annotations

import json
import logging
import os
import re
import string
from pathlib import Path
from typing import (
    Any,
    ClassVar,
    Dict,
    List,
    Literal,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from typing import Annotated

from pydantic import Field, PrivateAttr, model_validator

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
from automated_security_helper.models.vocab import TargetType
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.schemas.sarif_schema_model import (
    Kind,
    Level,
    PropertyBag,
    SarifReport,
)
from automated_security_helper.utils.download_utils import (
    pinned_tool_install_commands,
)
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    reachable_link_refusal,
    walked_files,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import (
    open_for_write_bytes,
    read_bytes_at_most,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scan_output_dirs import at_or_below
from automated_security_helper.utils.subprocess_utils import (
    OutputPreference,
    find_executable,
)
from automated_security_helper.utils.tool_downloads import downloadable_tools

#: The tool's key in ``utils/tool_downloads.py`` and its executable name.
GOSEC_TOOL_NAME = "gosec"

#: gosec exits 1 when it finds anything or cannot process the code, 0 otherwise.
SUCCESS_EXIT_CODES = {0, 1}

#: ASH severity -> SARIF level, set on every result so the two agree.
GOSEC_LEVEL_MAP: Dict[str, Level] = {
    "HIGH": Level.error,
    "MEDIUM": Level.warning,
    "LOW": Level.note,
}

#: The extensions go/build opens in a package directory (``go/build/build.go``
#: L1085-1105, ``fileListForExt``, with ``.go``): Go and the C, C++, Objective-C,
#: header, Fortran, assembly and SWIG sources. ``.syso`` is in that list too and is
#: never read, so it is not here. The match is on the name as the directory lists it,
#: so it is case-sensitive.
GO_BUILD_SOURCE_SUFFIXES = (
    ".go",
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".m",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".f",
    ".F",
    ".for",
    ".f90",
    ".s",
    ".S",
    ".sx",
    ".swig",
    ".swigcxx",
)

#: Files the go command opens by name, wherever a module or workspace has its root.
GO_COMMAND_FILES = frozenset({"go.mod", "go.sum", "go.work", "go.work.sum"})

#: The characters an import path element may hold (``module.CheckImportPath``).
_IMPORT_PATH_CHARACTERS = frozenset(string.ascii_letters + string.digits + "-._~+")


def _can_be_an_import_path_element(element: str) -> bool:
    """Whether a directory of this name can be part of an import path.

    An element holds only ``A-Z a-z 0-9 - . _ ~ +`` and does not end in a dot, which
    also refuses one made of dots. A leading dot or underscore is allowed.
    """
    return (
        bool(element)
        and all(character in _IMPORT_PATH_CHARACTERS for character in element)
        and not element.endswith(".")
    )


#: The file the go command takes as the mark of a module's root.
GO_MOD = "go.mod"

#: The file the go command takes as a workspace: its ``use`` lines name module
#: directories by file path.
GO_WORK = "go.work"

#: The directory the go command reads vendored imports from, and the file in it that
#: it opens by name.
VENDOR_DIRECTORY = "vendor"
VENDOR_MODULES_FILE = "modules.txt"


def _holds_go_mod(directory: Path) -> bool:
    """Whether ``directory`` lists an entry named ``go.mod``, in any case (a link counts).

    The go command looks the name up, and a case-insensitive volume opens ``GO.MOD`` for
    it, so ASH takes it for the mark of a module's root.
    """
    try:
        with os.scandir(directory) as entries:
            return any(entry.name.casefold() == GO_MOD for entry in entries)
    except OSError:
        return False


def _elements_below_the_module_root(
    link: LinkLeavingTree, target: Path
) -> Tuple[str, ...]:
    """The elements of the link's path that an import path would hold.

    The go command joins an import path to the module root, the directory of the
    module that provides the package, and not to the directory gosec is given, so a
    directory above that root is no part of an import path. For a link the root is
    the nearest directory from the link's own up to ``target`` that holds a
    ``go.mod``, the module that would provide a package whose import path reaches
    the link, and the elements are the ones below it. With no ``go.mod`` there
    the root is at or above ``target``, and ASH counts every element below
    ``target``, which exempts a link no more often than the true root would.
    """
    directories = [Path(target)]
    for parent in link.parents:
        directories.append(directories[-1] / parent)
    for depth in range(len(directories) - 1, 0, -1):
        if _holds_go_mod(directories[depth]):
            return (*link.parents[depth:], link.name)
    return (*link.parents, link.name)


def gosec_reads_link(link: LinkLeavingTree, target: Path) -> bool:
    """Whether gosec's toolchain reads ``link``, a link leaving ``target``.

    A link to a file is read when go/build opens it, as a source whose name does not
    begin with ``_`` or ``.``, or when the go command opens it by name
    (``go.mod``, ``go.sum``, ``go.work``, ``go.work.sum`` and
    ``vendor/modules.txt``, compared without regard to case). Neither opens any other
    file link. A link to a directory is read when an import can cross it: unless an
    element of its path below its module root cannot be part of an import path, as
    ASH cannot tell which packages are imported (see "Links leaving the tree" in the
    module docstring).
    """
    if link.is_directory:
        elements = _elements_below_the_module_root(link, target)
        return all(_can_be_an_import_path_element(element) for element in elements)
    name = link.name
    # The names the go command looks up are compared without regard to case: a
    # case-insensitive volume opens ``GO.MOD`` and ``Vendor/modules.txt`` for them.
    folded = name.casefold()
    if folded in GO_COMMAND_FILES:
        return True
    if folded == VENDOR_MODULES_FILE and [
        parent.casefold() for parent in link.parents[-1:]
    ] == [VENDOR_DIRECTORY]:
        return True
    if name.startswith(("_", ".")):
        return False
    # go/build matches a source suffix against the name as the directory lists it, so
    # it is compared as written: ``x.GO`` is no Go source.
    return name.endswith(GO_BUILD_SOURCE_SUFFIXES)


#: The most of a ``go.mod`` that ``_names_module_directories`` reads to look for a local
#: ``replace``. No real module file comes near it, and a longer one is taken for one that
#: holds a local ``replace``: ASH refuses rather than guesses.
_GO_MOD_READ_LIMIT = 1 << 20

#: The arrow of a ``replace`` directive and a right side that is a file path: after an
#: optional opening quote or backquote it starts with ``./``, ``../``, ``/`` or the same
#: with a backslash, or with a drive such as ``C:``. The go command takes such a path
#: for a module directory and anything else for a module path (the test
#: ``modfile.IsDirectoryPath`` makes).
_LOCAL_REPLACE = re.compile(
    r"=>"  # the arrow, which only a replace directive holds
    r"\s*[\"`]?"  # an opening quote or backquote
    r"(?:\.{1,2}[/\\]|[/\\]|[A-Za-z]:)"  # ./  ../  .\  ..\  /  \  or a drive
)


def _without_comment(line: str) -> str:
    """``line`` up to a ``//`` comment, which the go command reads to the line's end.

    A ``//`` inside a quoted string (``"..."``, where a backslash escapes the next
    character) or a raw string (backquotes) is no comment.
    """
    quote = ""
    index = 0
    while index < len(line):
        character = line[index]
        if quote:
            if character == quote:
                quote = ""
            elif character == "\\" and quote == '"':
                index += 1
        elif character in '"`':
            quote = character
        elif line.startswith("//", index):
            return line[:index]
        index += 1
    return line


def _holds_a_local_replace(text: str) -> bool:
    """Whether the go.mod ``text`` has a ``replace`` whose right side is a file path.

    The arrow and what follows it are looked for on each line once its comment is cut
    off, which finds a one-line directive and each line of a ``replace (`` block alike,
    and finds none in a comment.
    """
    return any(
        _LOCAL_REPLACE.search(_without_comment(line)) for line in text.split("\n")
    )


def _go_mod_holds_a_local_replace(path: Path) -> bool:
    """Whether the go.mod at ``path`` holds a local ``replace``; True when ASH cannot tell.

    The file is read as UTF-8 text through ``read_bytes_at_most``, which opens no link at
    the name and refuses anything but a regular file, for up to ``_GO_MOD_READ_LIMIT``
    bytes. One that cannot be read, is longer or is not UTF-8 counts as holding one,
    since ASH refuses rather than guesses.
    """
    try:
        raw = read_bytes_at_most(path, _GO_MOD_READ_LIMIT + 1)
        if len(raw) > _GO_MOD_READ_LIMIT:
            return True
        text = raw.decode("utf-8")
    except (OSError, ValueError):
        return True
    return _holds_a_local_replace(text)


def _enclosing_go_mod(target: Path) -> Optional[Path]:
    """The ``go.mod`` above ``target`` that its packages belong to, when it has none.

    The go command finds a package's module by walking up from the package's directory
    to the nearest ``go.mod``, so a tree with no ``go.mod`` at its root is in the
    module of the nearest one above it, and that file's ``replace`` lines name module
    directories for it too. The parents are read under the path as given and under the
    path with its links resolved, as ``_go_work_above`` reads them. None when
    ``target`` has a ``go.mod`` of its own at its root, or none is found above it.
    """
    if (Path(target) / GO_MOD).is_file():
        return None
    for start in (Path(target).absolute(), Path(target).resolve()):
        for parent in start.parents:
            candidate = parent / GO_MOD
            if candidate.is_file():
                return candidate
    return None


def _names_module_directories(
    target: Path, skip_directories: Sequence[Path] = ()
) -> Optional[str]:
    """What names module directories by file path for ``target``, or None.

    That is a file named ``go.work`` in the tree, whose ``use`` lines do, at any depth
    and in any case; a ``go.mod`` in the tree with a local ``replace``; or, when the
    tree has no ``go.mod`` at its root, the ``go.mod`` above it that its packages
    belong to (``_enclosing_go_mod``), when that one has a local ``replace``. Each lets
    the go command read a link to a directory under any name (see "Links leaving the
    tree" in the module docstring). The answer is a clause for the refusal, naming
    which was found. The files in the tree are those the link walk finds
    (``walked_files``), which follows no link and reads no ignore file; what is under
    ``skip_directories``, ASH's own output directories, relative to ``target``, is left
    out, as it is not the tree's own.
    """
    skipped = [Path(directory).as_posix() for directory in skip_directories]
    files, _links = walked_files(target)
    for relative in files:
        if any(relative.startswith(f"{directory}/") for directory in skipped):
            continue
        name = relative.rsplit("/", 1)[-1].casefold()
        if name == GO_WORK:
            return "this tree holds a go.work"
        if name == GO_MOD and _go_mod_holds_a_local_replace(Path(target) / relative):
            return "this tree holds a go.mod with a local replace"
    enclosing = _enclosing_go_mod(target)
    if enclosing is not None and _go_mod_holds_a_local_replace(enclosing):
        return (
            "the tree has no go.mod at its root, and the go.mod above it that its "
            f"packages belong to ({enclosing.as_posix()}) holds a local replace"
        )
    return None


#: What ``gosec_environment`` sets for the go command gosec starts: no proxy, no
#: checksum database, no toolchain download and no saved ``go env -w`` settings, and
#: ``none``, a pattern no module path matches, for the two lists of modules the go
#: command fetches from their version control repository whatever ``GOPROXY`` says:
#: ``GONOPROXY``, which ``GOPRIVATE`` sets by default. The go command reads
#: ``$GOROOT/go.env`` whatever ``GOENV`` says and takes a variable that is unset or
#: empty in its environment from that file, so both lists are set and neither is
#: taken from it.
GOSEC_ENVIRONMENT: Dict[str, str] = {
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOTOOLCHAIN": "local",
    "GOENV": "off",
    "GOPRIVATE": "none",
    "GONOPROXY": "none",
}


def gosec_environment(parent: Mapping[str, str]) -> Dict[str, str]:
    """The environment gosec runs with: ``parent``'s, with the go command's fetches off.

    Every name that is one of ``GOSEC_ENVIRONMENT``'s in upper case is removed first,
    and then ``GOPROXY=off``, ``GOSUMDB=off``, ``GOTOOLCHAIN=local``, ``GOENV=off``,
    ``GOPRIVATE=none`` and ``GONOPROXY=none`` are set. ``none`` is a pattern no module
    path matches, so no module is fetched from its version control repository ahead of
    ``GOPROXY``. The two lists are set because the go command reads ``$GOROOT/go.env``
    whatever ``GOENV`` says and takes a variable that is unset or empty in its
    environment from that file. Names are compared in upper case, because Windows folds
    the case of a variable's name. ``parent`` is not changed.
    """
    env = {
        name: value
        for name, value in parent.items()
        if name.upper() not in GOSEC_ENVIRONMENT
    }
    env.update(GOSEC_ENVIRONMENT)
    return env


#: The variable that names the go.work the go command uses, or turns workspaces off.
GOWORK = "GOWORK"


def _go_work_above(target: Path) -> bool:
    """Whether a directory above ``target`` holds a ``go.work`` the go command would use.

    The go command looks for a ``go.work`` in its working directory and in each
    directory above it. The parents are read under the path as given and under the
    path with its links resolved, since either can be the one the go command walks.
    True when a parent cannot be read, since ASH refuses rather than guesses.
    """
    try:
        starts = (Path(target).absolute(), Path(target).resolve())
    except (OSError, RuntimeError):
        return True
    for start in starts:
        for parent in start.parents:
            try:
                if (parent / GO_WORK).is_file():
                    return True
            except OSError:
                return True
    return False


def gosec_go_work(env: Mapping[str, str], target: Path) -> Dict[str, str]:
    """``env`` with ``GOWORK`` set so that no go.work above ``target`` is used.

    A ``go.work`` in a directory above the scanned tree names module directories
    outside it, and the go command uses the nearest one it finds walking up from its
    working directory. So when ``target`` has no ``go.work`` of its own and a
    directory above it holds one, ``GOWORK=off`` is set, and the go command reads the
    modules the tree's ``go.mod`` files name. An operator's ``GOWORK`` is removed
    unless it is ``off``, since it can name a go.work anywhere. Names are compared in
    upper case, as ``gosec_environment`` compares them. ``env`` is not changed.
    """
    out = {
        name: value
        for name, value in env.items()
        if name.upper() != GOWORK or value == "off"
    }
    if not (Path(target) / GO_WORK).is_file() and _go_work_above(target):
        out = {name: value for name, value in out.items() if name.upper() != GOWORK}
        out[GOWORK] = "off"
    return out


#: The key of gosec's JSON report that maps each file, package directory or unnamed
#: package gosec recorded errors for to the errors met there (``ReportInfo.Errors`` in
#: gosec v2.30.0). gosec makes the map empty and fills it as it loads and checks
#: packages, so a run that met none prints ``{}``. A key is the part of an error's
#: position before its first colon, or the path of the package gosec was loading when
#: it failed as a whole, so it is not always a file and can be empty.
GOLANG_ERRORS_KEY = "Golang errors"

#: Where a scan writes the whole map, beside the SARIF report. gosec's stdout is never
#: logged, so the map is the one record of what gosec could not load.
GOLANG_ERRORS_FILE_NAME = "gosec.golang-errors.json"

#: What a run whose packages did not load needs: named by both refusals that say so.
LOAD_REMEDIES = (
    "In a run without --sandbox, ASH runs the go command with GOPROXY=off and "
    "GOTOOLCHAIN=local and reads no `go env -w` settings (GOENV=off); by default, a "
    "--sandbox run gets no network and no Go environment variable except the "
    "GOWORK=off that keeps a go.work above the scanned tree out of use, and in an "
    "--offline run GOPROXY=off and GOTOOLCHAIN=local as well. Either way the "
    "module dependencies must already be in the module cache (run `go mod "
    "download` in the module before the scan; a --sandbox run does not use that "
    "cache, because by default it is passed neither GOMODCACHE nor GOPATH and does "
    "not see your home directory) or vendored (`go mod vendor`). A `go` line in "
    "go.mod that is newer than the installed Go needs that Go installed. In a run "
    "without --sandbox, a GOMODCACHE or GOPATH set only with `go env -w` must be "
    "set in the environment instead. With --sandbox or without, a go.work above "
    "the scanned tree is not used (GOWORK=off), so a module only that go.work names "
    "loads only when ASH scans the directory that holds it"
)


#: The refusal for a report ASH cannot read as gosec's: a scan whose loading ASH cannot
#: check is not a complete one.
UNREADABLE_GOLANG_REPORT = (
    "ASH could not read gosec's record of the packages it could not load (the "
    "JSON report gosec prints on stdout), so it cannot tell whether every package "
    "was scanned, and the scan is not treated as complete"
)


def golang_errors(report: Any) -> Optional[Dict[str, Any]]:
    """gosec's ``"Golang errors"`` map, read from what it printed on stdout.

    ``report`` is what gosec printed on stdout: with ``-stdout=true`` and
    ``-verbose=json`` that is its report as JSON, beside the SARIF it writes to
    ``-out``. The answer is the map (each key with the errors met there), ``{}`` when
    the map is empty or ``null``, and None for a report ASH cannot read: not text, not
    JSON, not an object, no such key, or a value that is neither a map nor ``null``.
    None is the caller's refusal to make (``UNREADABLE_GOLANG_REPORT``), since a scan
    whose loading ASH cannot check is not a complete one.
    """
    if not isinstance(report, str):
        return None
    try:
        parsed = json.loads(report)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or GOLANG_ERRORS_KEY not in parsed:
        return None
    errors = parsed[GOLANG_ERRORS_KEY]
    if errors is None:
        return {}
    if not isinstance(errors, dict):
        return None
    return errors


def load_errors_refusal(count: int, map_file: Optional[Path]) -> str:
    """The refusal for a map with ``count`` entries that count.

    A key of the map is a file, a package directory or nothing (an unnamed package),
    and what gosec recorded is an error in loading or checking it, so the message says
    what an entry can be and does not call each a file gosec did not scan. ``map_file``
    is where ``GosecScanner`` wrote the whole map, named so that the entries and their
    errors can be read; it is None when the map could not be written, and the message
    says so instead of naming a file that is not there. The message names no entry and
    quotes no error, since both come from the scanned code.
    """
    noun = "entry" if count == 1 else "entries"
    where = (
        f"The map of every entry, with its errors, is in {map_file.as_posix()}."
        if map_file is not None
        else (
            "ASH could not write that map to a file, so the entries and their "
            "errors are not kept."
        )
    )
    return (
        f"gosec recorded errors for {count} {noun} while it loaded or checked "
        "packages, not counting files ASH wrote under one of its output directories "
        "inside the scanned tree. Each is a file, a package directory or an unnamed "
        f"package, and the scan is not treated as complete. {where} {LOAD_REMEDIES}"
    )


class GolangErrorsRead(NamedTuple):
    """What one run's ``"Golang errors"`` map came to, held while the run is graded."""

    #: gosec's stdout could not be read as its report (``golang_errors`` gave None).
    unreadable: bool
    #: The entries that count: every one but those for a file ASH wrote under one of
    #: its output directories inside the tree, and for a package directory there that
    #: holds no file the repository committed. An entry for a file the repository
    #: committed there, one for a package directory that holds such a file directly,
    #: and one with no name, are kept.
    kept: Dict[str, Any]
    #: The entries of ``_output_dirs_inside_target`` that held a key left out, each
    #: once, in that list's order: the directories the exit 1 refusal names, as it
    #: names those of dropped results.
    ash_own_dirs: List[Path]
    #: Where the whole map was written. None when it was empty or could not be written.
    map_file: Optional[Path]


class GosecScannerConfigOptions(ScannerOptionsBase):
    include_tests: Annotated[
        bool,
        Field(
            description=(
                "Also scan Go test files (gosec -tests). Off by default, as in gosec."
            ),
        ),
    ] = False


class GosecScannerConfig(ScannerPluginConfigBase):
    name: Literal["gosec"] = "gosec"
    enabled: bool = True
    options: Annotated[
        GosecScannerConfigOptions,
        Field(description="Configure the gosec scanner"),
    ] = GosecScannerConfigOptions()


def _rule_severities(sarif_report: SarifReport) -> Dict[str, str]:
    """rule id -> severity word from the rule's ``tags``, for every rule in the report."""
    found: Dict[str, str] = {}
    for run in sarif_report.runs or []:
        driver = run.tool.driver if run.tool else None
        for rule in (driver.rules if driver else None) or []:
            tags = getattr(rule.properties, "tags", None) or []
            for tag in tags:
                if str(tag).upper() in GOSEC_LEVEL_MAP:
                    found[str(rule.id)] = str(tag).upper()
    return found


def severity_for(level: Any, rule_severity: Optional[str]) -> str:
    """The ASH severity of one gosec result.

    ``level`` is gosec's SARIF level (warning is LOW; error is MEDIUM or HIGH; anything
    else is below LOW). ``rule_severity`` is the severity tag of the result's rule.
    """
    value = getattr(level, "value", level)
    if value == "warning":
        return "LOW"
    if value == "error":
        return "MEDIUM" if rule_severity == "MEDIUM" else "HIGH"
    return "LOW"


@ash_scanner_plugin
class GosecScanner(ScannerPluginBase[GosecScannerConfig]):
    """Go source security analysis over the scan target using gosec."""

    #: A native binary installed from its pinned release asset.
    python_only: ClassVar[bool | None] = False

    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. Native fields name gosec's own SARIF (fixture
    #: tests/test_data/scanners/gosec/captured/positive.sarif, gosec v2.30.0).
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "ruleId" (G101 ... G7xx)',
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "level" (warning is LOW; error is MEDIUM or HIGH) '
            'and rule properties "tags" (LOW|MEDIUM|HIGH); the adapter sets the '
            'level and properties "issue_severity" from them',
        ),
        file_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field="locations[].physicalLocation.artifactLocation.uri",
        ),
        line_range=FacetDecl(
            state=FacetState.MAPPED,
            native_field="region.startLine / region.endLine",
        ),
        column=FacetDecl(
            state=FacetState.MAPPED,
            native_field="region.startColumn / region.endColumn",
        ),
        message=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "message.text"',
        ),
        resource_id=FacetDecl(
            state=FacetState.NA,
            reason="Go source findings name a file location, not a deployable "
            "resource; the SARIF carries a rule id and a region only",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="Go source findings name a file location, not a deployable resource",
        ),
        package_name=FacetDecl(
            state=FacetState.NA,
            reason="gosec reads the project's own source; findings carry no "
            "dependency package",
        ),
        package_version=FacetDecl(
            state=FacetState.NA,
            reason="gosec findings carry no dependency package",
        ),
        package_path=FacetDecl(
            state=FacetState.NA,
            reason="gosec findings carry no dependency package",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="gosec rules are code patterns and carry no CVE taxonomy",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.DROPPED,
            native_field='rules[].relationships[].target (CWE "id") and the '
            "run's taxonomies[] CWE taxa",
            reason="the CWE sits in rule relationships, not in the rule tags the "
            "shared pipeline reads (the tags are only security and the severity)",
        ),
        fingerprints=FacetDecl(
            state=FacetState.NA,
            reason="gosec SARIF results carry no fingerprints or "
            "partialFingerprints (none in the captured report); finding identity "
            "keys on scanner, rule and file",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="gosec findings carry no fix or fixed-version data",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason="the rule help text repeats the description with the severity "
            "and confidence; gosec publishes no remediation field",
        ),
        snippet=FacetDecl(
            state=FacetState.MAPPED,
            native_field="region.snippet.text",
        ),
        references=FacetDecl(
            state=FacetState.NA,
            reason="the SARIF rules carry no helpUri; the only URLs are the "
            "tool's informationUri and the CWE taxonomy's own",
        ),
        tags=FacetDecl(
            state=FacetState.MAPPED,
            native_field='rules[].properties "tags" (security, <SEVERITY>), read '
            "into the flat tags when the result carries none of its own",
            reason="gosec writes the tags on the rule, not the result; the "
            "severity tag is also read to rate each result, and the adapter "
            "appends security and sast to the result itself, which then take "
            "precedence over the rule's tags in a scan",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result properties "issue_severity" written by the adapter',
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="gosec",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.NONE,
                fetches=(),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.UNCHANGED,
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.NONE,
                source=(
                    "gosec_scanner.py gosec_environment, offline_strategy, "
                    "sandbox_requirements; module header (Offline): gosec makes no "
                    "network call, ASH passes no -ai-api-* flag and never runs `go "
                    "mod download`, and in a run without --sandbox the go command "
                    "gosec starts runs with the environment gosec_environment builds "
                    "(GOPROXY=off, GOSUMDB=off, GOTOOLCHAIN=local, GOENV=off, "
                    "GOPRIVATE=none and GONOPROXY=none, a pattern no module path "
                    "matches, set because the go command reads $GOROOT/go.env "
                    "whatever GOENV says), so it fetches no module, checksum or "
                    "toolchain; the module dependencies must already be in the "
                    "local module cache or a vendor directory. Go's own telemetry "
                    "upload runs only when the operator has turned it on with `go "
                    "telemetry on`; no environment variable turns it off, and ASH "
                    "leaves that setting to the operator"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=(),
                non_finding_artifacts=(),
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.SOURCE_CODE,),
                tool_type=ScannerToolType.SAST,
                selection="`gosec ./...` from the source directory over the module's "
                "packages; test files only when options.include_tests is on",
                covers_note=(
                    "the community scanners declare no covers display string; "
                    "Go source only"
                ),
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.PINNED_BINARY,
                external_programs=("go",),
                invocations=opsf.Invocations.ONE,
                tool_versions_key=GOSEC_TOOL_NAME,
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=opsf.PLATFORMS_ALL,
                note="the v2.30.0 release publishes darwin, linux and windows "
                "archives for amd64 and arm64 (plus linux ppc64le and s390x, which "
                "ASH does not install); derived from tool_downloads once the pin "
                "is registered",
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.RELEASE_ASSET,
                tool="gosec",
                version_check=("gosec", "--version"),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.NATIVE,
                note="the rule's LOW, MEDIUM or HIGH tag, with the SARIF level "
                "(warning LOW, error MEDIUM or HIGH); HIGH is the more severe "
                "reading when the tag cannot be read",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.INLINE_COMMENT,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.NO,
                        surface="#nosec comments in the scanned Go source",
                        cite="gosec_scanner.py module header (Flags): ASH passes "
                        "-nosec=true, which makes gosec ignore #nosec comments",
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.POSITIONAL_ONLY,
                note="the SARIF results carry no fingerprints (captured/positive.sarif); "
                "identity is rule, file and line",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="options.include_tests only; ASH passes no -conf, "
                "-include or -exclude, so no gosec config or rule selection is read",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 1),
                semantics="0 for a clean scan, 1 for at least one finding or a "
                "processing error; exit 1 with no findings is refused as a failed run",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PINNED_RELEASE_BINARY,
                selection_surfaces=(
                    "ash_gosec_plugins in ash_plugin_modules",
                    "options.include_tests",
                ),
                upstream_license=(
                    "Apache-2.0 (source: LICENSE.txt in gosec_2.30.0_linux_amd64.tar.gz, "
                    "sha256 2be0a81f30d2b73cb3b5182b969175245042158735fcc8af133929212c772e78)"
                ),
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.MANIFEST,),
                note="a Go module (go.mod) and the Go toolchain on PATH",
            ),
        )
    )

    success_exit_codes: ClassVar[Set[int]] = SUCCESS_EXIT_CODES
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        # How a sandboxed go command is told to leave a go.work above the scanned
        # tree unused, as in a run without --sandbox: gosec_go_work leaves GOWORK
        # unset or off in the environment ASH builds, and some backends show the go
        # command the directories above the tree. The declaration names no other Go
        # variable (see "Sandbox" in the module docstring).
        env_names=(GOWORK,),
    )

    # gosec's stderr can quote the scanned source, and the scanner executor copies
    # errors into the scan's results: the base class keeps the stream out of both and
    # out of the failure text, which names the log instead. It stays in the log file.
    quote_tool_stderr: ClassVar[bool] = False
    unquoted_failure_tool_name: ClassVar[Optional[str]] = "gosec"

    #: What the run being graded made of gosec's "Golang errors" map. ``_graded_results``
    #: sets it before the template grades the run, since ``_post_process_sarif`` never
    #: sees the response, and clears it when grading ends; None between runs.
    _golang_errors_read: Optional[GolangErrorsRead] = PrivateAttr(default=None)

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = GosecScannerConfig()
        self.command = "gosec"
        self.tool_type = ScannerToolType.SAST
        # The argv is assembled in _execute_scan; nothing from the base resolver
        # may add a token gosec would misread.
        self.args = ToolArgs(extra_args=[])
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "GosecScanner":
        """Install from the pinned release asset in ``utils/tool_downloads.py``.

        The pin (version, six asset names, archive and executable digests, license
        entry) lives in that shared table, which this module does not edit. Until
        the pin is registered there, ``pinned_tool_install_commands`` raises for an
        unknown tool and would make the scanner impossible to construct, so the
        install table stays empty instead: no install command is offered, and
        ``validate_plugin_dependencies`` says so. The unpinned install path is never
        a ``curl | sh`` or an unverified download.
        """
        if GOSEC_TOOL_NAME in downloadable_tools():
            self.custom_install_commands.update(
                pinned_tool_install_commands(GOSEC_TOOL_NAME)
            )
        return self

    def _options(self) -> GosecScannerConfigOptions:
        options = getattr(self.config, "options", None)
        if isinstance(options, GosecScannerConfigOptions):
            return options
        return GosecScannerConfigOptions.model_validate(
            options.model_dump() if options is not None else {}
        )

    def _source_dir(self) -> Path:
        if self.context is None:
            raise ScannerError("GosecScanner has no plugin context")
        return Path(self.context.source_dir)

    def _scan_path(self, target: Path) -> str:
        """``./...`` for the source target (the working directory), else ``<abs>/...``."""
        if Path(target).absolute() == self._source_dir().absolute():
            return "./..."
        return Path(target).absolute().as_posix().rstrip("/") + "/..."

    def _build_arguments(self, target: Path, results_file: Path) -> List[str]:
        """The full gosec argv; every option is one ``-flag=value`` token.

        ``-stdout=true`` with ``-verbose=json`` makes gosec print its report as JSON on
        stdout as well, which ``golang_errors`` reads (see "Offline" in the module
        docstring).
        """
        args: List[str] = [
            self.command or "gosec",
            "-fmt=sarif",
            f"-out={results_file.as_posix()}",
            "-nosec=true",
            "-stdout=true",
            "-verbose=json",
        ]
        if self._options().include_tests:
            args.append("-tests=true")
        args.extend(["--", self._scan_path(target)])
        return args

    def _refuse_links_leaving(self, target: Path) -> None:
        """Refuse a target holding a link leaving it that gosec's toolchain reads.

        gosec walks ``target`` without following a link, then has go/build and the go
        command read: a source file, ``go.mod``, ``go.sum``, ``go.work``,
        ``go.work.sum`` or ``vendor/modules.txt`` through a link to a file, and an
        imported package through a link to a directory. gosec has no option that
        leaves one out (see "Links leaving the tree" in the module docstring). The
        links come from ``links_leaving_target``, which reads no ignore file and finds
        a link to a file or to a directory at any depth.

        A link to a directory that no import path can spell is read all the same when
        a ``go.work`` or a ``go.mod`` with a local ``replace`` names module
        directories by file path. So it is when the target has no ``go.mod`` at its
        root and the ``go.mod`` above it that its packages belong to has a local
        ``replace`` (``_enclosing_go_mod``). That is looked for only when the first
        pass met a link to a directory leaving the tree and let it go, since the tree
        is walked again to find the files (``_names_module_directories``); then every
        link to a directory leaving the tree is refused, whatever its path. A file
        under ASH's own output directories is left out, since ASH wrote it, and one the
        repository committed there is not (``_ash_output_dirs_inside``, which names
        ASH's own directories in an output directory that holds a committed file, not
        the whole of it): that file is the tree's own and is looked at like the same
        file anywhere else.

        Raises:
            ScannerError: Naming the first such link. gosec is then not run on
                ``target``.
        """
        met_a_directory_link = False

        def reads(link: LinkLeavingTree, root: Path) -> bool:
            nonlocal met_a_directory_link
            met_a_directory_link = met_a_directory_link or link.is_directory
            return gosec_reads_link(link, root)

        refusal = reachable_link_refusal(
            target,
            "gosec",
            "gosec loads packages through the go command, which opens a link to a "
            "build source file, to go.mod, go.sum, go.work, go.work.sum or "
            "vendor/modules.txt, and builds an imported package through a link to a "
            "directory. gosec has no option that leaves one out. Remove or rename the "
            "link, or use --exclude-scanners gosec.",
            reads,
            through_directory_links=True,
        )
        named = None
        if refusal is None and met_a_directory_link:
            named = _names_module_directories(
                target, self._ash_output_dirs_inside(target)
            )
        if named is not None:
            refusal = reachable_link_refusal(
                target,
                "gosec",
                f"gosec loads packages through the go command, and {named}, which "
                "names module directories by file path (a use line, or the right side "
                "of a replace), so the go command reads a link to a directory under "
                "any name. gosec has no option that leaves one out. Remove or rename "
                "the link, or use --exclude-scanners gosec.",
                lambda link, root: link.is_directory,
            )
        if refusal is not None:
            raise ScannerError(refusal)

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        """Resolve the argv and results path for one gosec run.

        ``global_ignore_paths`` is applied to every scanner's SARIF by
        ``apply_suppressions_to_sarif``, not translated into gosec flags.

        A target holding a link that leaves it and that gosec's toolchain reads is
        refused before anything else, with no exit code (``_refuse_links_leaving``).
        A link the toolchain does not read does not stop the scan.

        The third element is the environment gosec starts with, and the go command it
        starts: ``gosec_environment`` over a snapshot of the operator's, then
        ``gosec_go_work``, which the template takes for the child's whole environment,
        not an addition to the parent's.
        """
        self._refuse_links_leaving(target)
        if self.results_dir is None:
            raise ScannerError("GosecScanner has no results directory")
        # The executor runs this instance over the source and then the converted
        # target and keeps the worst exit code; start each run clean.
        self.exit_code = 0
        results_file = (
            Path(self.results_dir).absolute().joinpath(target_type, "gosec.sarif")
        )
        results_file.parent.mkdir(exist_ok=True, parents=True)
        # A report left by an earlier run must not be read as this run's. Nor must its
        # map of load errors beside it: this run writes one only when gosec prints a map
        # with an entry in it, and a leftover would name errors of another run.
        results_file.unlink(missing_ok=True)
        results_file.with_name(GOLANG_ERRORS_FILE_NAME).unlink(missing_ok=True)
        final_args = self._build_arguments(target, results_file)
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        environment = gosec_go_work(gosec_environment(snapshot_environ()), target)
        return final_args, results_file, environment

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse a run gosec did not finish."""
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"gosec exited {self.exit_code}; it exits 0 for a clean scan and 1 "
                "when it finds issues, so this run failed"
            )
        return super()._read_results_file(results_file)

    @staticmethod
    def _named_output_dirs(directories: Sequence[Path]) -> str:
        """The directories the drop removed results from, each in quotes.

        For a refusal. Each is a path relative to the scanned tree. One that lies
        inside another in the list is left out: when the output directory holds a
        file the repository committed, the base class lists ASH's own directories in
        it beside it, and a result in one of them is in the other too.
        """
        outermost = [
            directory
            for directory in directories
            if all(
                directory == other or not directory.is_relative_to(other)
                for other in directories
            )
        ]
        return ", ".join(f"'{directory.as_posix()}'" for directory in outermost)

    def _own_output_dirs_inside(self, target: "Path") -> Optional[List["Path"]]:
        """This run's own output directories inside ``target``, relative to it.

        Which of ASH's output directories are this run's is the output-directory
        classifier's ``owned`` flag, read through ``own_output_dirs_inside`` in
        ``utils/scan_output_dirs.py`` for the run this context belongs to: this run's
        output directory, in a workspace scan the workspace's output directory, and
        inside ASH's container the host's output directory as the tree holds it, each
        under any link or case spelling of the same directory. An earlier run's
        ``.ash/ash_output`` is on the list only when it is the same directory as one
        of those; otherwise it is nobody's own. A directory is placed inside
        ``target`` under any link or case spelling of ``target`` too, the way the
        directories the drop names are.

        ``_output_dir_inside`` compares ``context.output_dir`` as given, so it misses
        this run's directory wherever that path is not the tree's own spelling of it:
        the container's ``/out``, whose directory the tree holds under the host's
        relative path, and a workspace project's output directory inside the
        workspace's. This scanner's refusal, which tells the operator what to do about
        a directory ASH wrote (``--output-dir`` for this run's output, removing it for
        an earlier run's), reads this and not that.

        None when ownership cannot be read: the scanner has no context, or the
        classifier raised an error of the kinds ``_ash_output_dirs_inside`` also
        answers for, logged by type. That is not an empty list, which says none of this
        run's output directories is inside ``target``; a caller treats None as not
        knowing and keeps the advice that deletes nothing.
        """
        from automated_security_helper.utils import scan_output_dirs

        context = getattr(self, "context", None)
        if context is None:
            return None
        try:
            return scan_output_dirs.own_output_dirs_inside(
                context.source_dir,
                getattr(context, "output_dir", None),
                getattr(context, "workspace_output_dir", None),
                target,
            )
        except (OSError, TypeError, ValueError) as unreadable:
            # Logged by type only: the error's text can quote a path.
            self._plugin_log(
                "ASH's output directories could not be worked out for this scan "
                f"({type(unreadable).__name__}); which of them is this run's is not "
                "known.",
                level=logging.WARNING,
            )
            return None

    def _names_this_runs_own_output(
        self, target: Path, dropped_from: Sequence[Path]
    ) -> bool:
        """Whether a directory in ``dropped_from`` is this run's own output.

        The output-directory classifier says which of ASH's output directories inside
        ``target`` are this run's (``_own_output_dirs_inside``). Comparing
        ``context.output_dir`` as given (``_output_dir_inside``) misses this run's
        output wherever that path is not the tree's own spelling of the directory: the
        container's host output directory, a workspace's output directory, and a link
        or case spelling of either. A directory counts when it is at or below one of
        this run's, each name compared as the filesystem compares it: when the output
        directory holds a file the repository committed, the drop lists ASH's own
        subdirectories of it (``reports`` and the like) and not the directory whole.
        A dropped directory that holds one of this run's own names this run's output
        too: with this run's output directory at ``.ash/ash_output/mine``, a result
        in an earlier run's ``.ash/ash_output/other`` is dropped from
        ``.ash/ash_output``, which holds this run's reports.

        True when ownership cannot be read, and when ``_output_dir_inside`` is itself
        one of the directories. Both fail toward the advice to run with
        ``--output-dir`` outside the tree, which deletes nothing, and away from the
        advice to remove the output, which deletes this run's reports when it is wrong.
        """
        own = self._own_output_dirs_inside(target)
        if own is None or self._output_dir_inside(target) in dropped_from:
            return True
        return any(
            at_or_below(directory, mine) or at_or_below(mine, directory)
            for directory in dropped_from
            for mine in own
        )

    def _refuse_exit_one_with_no_findings(
        self, sarif_report: SarifReport, target: Path, dropped_from: Sequence[Path]
    ) -> None:
        """Refuse an exit 1 with no result left in the scanned tree.

        gosec exits 1 for "at least one unsuppressed finding or processing error", so
        a run that exited 1 and left no result has shown no finding and may not have
        processed the code at all. It is read after the drop of ASH's own files, so a
        run whose only results were in files ASH wrote is not taken for a clean scan.

        ``dropped_from`` is the directories the drop removed results from, relative to
        ``target`` (``_drop_results_naming_dirs``), and the directories that held an
        entry of gosec's "Golang errors" map left out for being a file ASH wrote
        (``_post_process_sarif``). The refusals, in this order:

        * The report could not be read (``GolangErrorsRead.unreadable``): the refusal
          for an unreadable report (``UNREADABLE_GOLANG_REPORT``). Nothing it says
          about load errors is known, so no message below may claim them.
        * The map holds an entry that counts (``GolangErrorsRead.kept``): the count
          refusal (``load_errors_refusal``). A load error in the tree is real, and the
          advice about an output directory must not hide it.
        * ``dropped_from`` is not empty: everything gosec reported is in a file ASH
          wrote under one of those directories. The remedies for packages that did not
          load cannot clear that, so the message names the directories. The
          ``--output-dir`` that gets this run's output out of the tree is advised when
          one of them is this run's own (``_names_this_runs_own_output``, which reads
          ownership from the output-directory classifier and keeps the advice when it
          cannot). Only when every one is shown not to be this run's is the advice to
          remove that output or move it out of the tree, since ``--output-dir`` would
          change nothing there. The message claims every load error as well as every
          result only when the map was read; a call that came through no
          ``_graded_results`` has no record of it, and the message claims the results
          alone.
        * Otherwise gosec reported nothing, and the message gives the remedies for
          packages that did not load.
        """
        if self.exit_code != 1:
            return
        if any(run.results for run in sarif_report.runs or []):
            return
        read = getattr(self, "_golang_errors_read", None)
        if read is not None and read.unreadable:
            raise ScannerError(UNREADABLE_GOLANG_REPORT)
        if read is not None and read.kept:
            raise ScannerError(load_errors_refusal(len(read.kept), read.map_file))
        if dropped_from:
            named = self._named_output_dirs(dropped_from)
            reported = (
                "every result and every load error it reported"
                if read is not None
                else "every result it reported"
            )
            if self._names_this_runs_own_output(target, dropped_from):
                raise ScannerError(
                    f"gosec exited 1, and {reported} is in a file ASH wrote under its "
                    "own output directory inside the scanned tree "
                    f"({named}). ASH leaves those out, and "
                    "gosec exits 1 for a processing error as well as for a finding, "
                    "so with nothing left in the tree its exit 1 cannot be read and "
                    "the scan is not treated as clean. Run ASH with --output-dir set "
                    "to a directory outside the scanned tree, and remove the output "
                    "an earlier run left in the tree."
                )
            raise ScannerError(
                f"gosec exited 1, and {reported} is in a file an earlier ASH run "
                f"wrote under {named}, inside the "
                "scanned tree. ASH leaves those out, and gosec exits 1 for a "
                "processing error as well as for a finding, so with nothing left in "
                "the tree its exit 1 cannot be read and the scan is not treated as "
                "clean. Remove the output an earlier run left in the tree, or move "
                "it out of the scanned tree."
            )
        raise ScannerError(
            "gosec exited 1 but reported no findings in the scanned tree: it exits 1 "
            "for a processing error too (for example packages that did not load "
            "because of missing module dependencies), so the scan is not treated as "
            f"clean. {LOAD_REMEDIES}"
        )

    def _run_subprocess(
        self,
        command: List[str],
        results_dir: str | Path | None = None,
        stdout_preference: OutputPreference = "write",
        stderr_preference: OutputPreference = "write",
        cwd: Path | str | None = None,
        env: Dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """Run gosec with its stdout handed back to ASH, not written to a log.

        gosec prints its JSON report there (``-stdout=true -verbose=json``), and
        ``_graded_results`` reads its "Golang errors" map from it and writes the map
        to ``gosec.golang-errors.json``. The report quotes source, so it is never
        written to the stdout log, and the stdout preference the caller passed is not
        used.
        """
        return super()._run_subprocess(
            command,
            results_dir=results_dir,
            stdout_preference="return",
            stderr_preference=stderr_preference,
            cwd=cwd,
            env=env,
            timeout=timeout,
        )

    def _write_golang_errors(
        self, errors: Dict[str, Any], results_file: Path
    ) -> Optional[Path]:
        """Write ``errors``, the map and nothing else of gosec's report, beside the SARIF.

        The file is ``gosec.golang-errors.json`` in ``results_file``'s directory, and
        the one record of the paths and errors, which come from the scanned code and
        are kept out of the logs, the output and the failure text. It is written
        through ``open_for_write_bytes``, as the scanner's other files under the
        output directory are. The file, or None when it could not be written: the
        refusal then says so and does not name a file that is not there.
        """
        map_file = results_file.with_name(GOLANG_ERRORS_FILE_NAME)
        text = json.dumps(errors, indent=2, sort_keys=True) + "\n"
        try:
            with open_for_write_bytes(map_file) as handle:
                handle.write(text.encode("utf-8"))
        except OSError as unwritten:
            # Only the error's type: its text can quote a path.
            self._plugin_log(
                "The map of gosec's load errors could not be written "
                f"({type(unwritten).__name__}).",
                level=logging.DEBUG,
            )
            return None
        return map_file

    def _split_golang_errors(
        self, errors: Dict[str, Any], target: Path
    ) -> Tuple[Dict[str, Any], List[Path]]:
        """The entries of ``errors`` that count, and the directories of those left out.

        An entry is left out when its key is a file ASH wrote under one of its output
        directories inside ``target`` (``_output_dirs_inside_target``), or a package
        directory there, which is how gosec keys the error of a package that failed to
        load as a whole. Such a file fails to load by construction: the archive
        converter writes the Go files of an archive there and never a go.mod, and an
        earlier run's ``.ash/ash_output`` holds copies of them. The key is placed as
        the drop places a result's URI, joined to ``target`` and normalized without
        resolving links, and compared with the same roots; a file the repository
        committed there stays (``_committed_path_test``), as a result in it does, and
        so does a package directory that holds one directly. The empty key names
        nothing and cannot be placed, so it stays too.

        The second answer is the entries of ``_output_dirs_inside_target`` that held a
        key left out, each once, in that list's order, as ``_drop_results_naming_dirs``
        answers for the results it drops.
        """
        outputs_inside = self._output_dirs_inside_target(target)
        if not outputs_inside:
            return dict(errors), []
        target_abs = Path(target).absolute()
        roots = [
            Path(os.path.normpath(target_abs / inside)) for inside in outputs_inside
        ]
        committed = self._committed_path_test(directories=True)
        kept: Dict[str, Any] = {}
        held: Set[int] = set()
        for key, entries in errors.items():
            if key:
                path = Path(os.path.normpath(target_abs / key))
                under = [
                    index
                    for index, root in enumerate(roots)
                    if path.is_relative_to(root)
                ]
                if under and not committed(path):
                    held.update(under)
                    continue
            kept[key] = entries
        return kept, [outputs_inside[index] for index in sorted(held)]

    def _read_golang_errors(
        self, stdout: Any, results_file: Path, target: Path
    ) -> GolangErrorsRead:
        """What gosec's "Golang errors" map, read from ``stdout``, comes to.

        A map with an entry is written whole to ``gosec.golang-errors.json`` beside
        ``results_file`` (``_write_golang_errors``) before the run is graded, so the
        record exists whichever refusal fires. Its entries are then split into those
        that count and those for files ASH wrote (``_split_golang_errors``). An empty
        map writes no file, and an unreadable report (``golang_errors`` gave None) is
        for the caller to refuse.
        """
        errors = golang_errors(stdout)
        if errors is None:
            return GolangErrorsRead(True, {}, [], None)
        if not errors:
            return GolangErrorsRead(False, {}, [], None)
        map_file = self._write_golang_errors(errors, results_file)
        kept, ash_own_dirs = self._split_golang_errors(errors, target)
        return GolangErrorsRead(False, kept, ash_own_dirs, map_file)

    def _graded_results(
        self,
        response: Any,
        results_file: Path,
        final_args: List[str],
        target: Path,
        effective_timeout: float | None,
    ) -> Any | SarifReport:
        """Grade the run as the template does, then refuse one whose load errors count.

        gosec's JSON report is the response's ``stdout``, and its "Golang errors" map
        is read before the template grades the run (``_read_golang_errors``): the map
        file is then written whichever refusal fires, and ``_post_process_sarif``, which
        never sees the response, can read which entries were for files ASH wrote.

        The template grades first for what it refuses (an exit code other than 0 or 1,
        no report, an exit 1 with no finding left), and keeps its own message for those.
        A run it accepts is refused when the map has an entry that counts
        (``load_errors_refusal``) or the report cannot be read
        (``UNREADABLE_GOLANG_REPORT``).
        """
        stdout = response.get("stdout") if isinstance(response, dict) else None
        read = self._read_golang_errors(stdout, results_file, target)
        self._golang_errors_read = read
        try:
            graded = super()._graded_results(
                response, results_file, final_args, target, effective_timeout
            )
        finally:
            # Nothing of this run is left for the next one, or for a call that never
            # came through here, to read.
            self._golang_errors_read = None
        if read.unreadable:
            raise ScannerError(UNREADABLE_GOLANG_REPORT)
        if read.kept:
            raise ScannerError(load_errors_refusal(len(read.kept), read.map_file))
        return graded

    def _process_command_response(self, response: Dict[str, Any]) -> None:
        """Count the exit code; keep gosec's stdout and stderr (both quote source) out.

        stdout holds gosec's JSON report (``-stdout=true -verbose=json``), which only
        ``_graded_results`` reads. The failure message keeps stderr out too:
        ``quote_tool_stderr`` is False, so the message names the stderr log and does
        not quote it.
        """
        super()._process_command_response(
            {
                key: value
                for key, value in response.items()
                if key not in ("stdout", "stderr")
            }
        )

    def _with_dirs_of_left_out_errors(
        self, dropped_from: Sequence[Path], target: Path
    ) -> List[Path]:
        """``dropped_from`` and the directories that held an entry of the map left out.

        Both are entries of ``_output_dirs_inside_target``, so the answer keeps that
        list's order and names each directory once. The directories of an entry left
        out for being a file ASH wrote (``_split_golang_errors``) join those of the
        results the drop removed, so an exit 1 that only files ASH wrote explain gets
        the same refusal, with the same way out. ``_graded_results`` sets the record
        this reads; a call that did not come through it has none, and nothing joins.
        """
        read = getattr(self, "_golang_errors_read", None)
        if read is None or not read.ash_own_dirs:
            return list(dropped_from)
        wanted = [*dropped_from, *read.ash_own_dirs]
        merged: List[Path] = []
        for directory in [*self._output_dirs_inside_target(target), *wanted]:
            if directory in wanted and directory not in merged:
                merged.append(directory)
        return merged

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
    ) -> SarifReport:
        """Drop ASH's own files, then rate every result; see "Severity" above.

        The exit 1 check reads what the drop leaves, so a run whose only results were
        in files ASH wrote is not taken for a clean scan. The directories the drop
        removed results from are passed to it, with those that held an entry of gosec's
        "Golang errors" map left out for being a file ASH wrote, so that run is refused
        with the way out of it for the directory that held them, and not with the
        advice for a run that reported nothing.
        """
        dropped_from = self._drop_results_naming_dirs(sarif_report, target)
        dropped_from = self._with_dirs_of_left_out_errors(dropped_from, target)
        self._refuse_exit_one_with_no_findings(sarif_report, target, dropped_from)
        rule_severities = _rule_severities(sarif_report)
        for result in sarif_report.get_all_results():
            severity = severity_for(
                result.level, rule_severities.get(str(result.ruleId))
            )
            result.level = GOSEC_LEVEL_MAP[severity]
            result.kind = Kind.fail
            tags = list(getattr(result.properties, "tags", None) or [])
            for tag in ("security", "sast"):
                if tag not in tags:
                    tags.append(tag)
            if result.properties is None:
                result.properties = PropertyBag(tags=tags)
            else:
                result.properties.tags = tags
            setattr(result.properties, "issue_severity", severity)  # noqa: B010
        return sarif_report

    def validate_plugin_dependencies(self) -> bool:
        if self.dependency_unavailable_reason:
            return False
        found = find_executable(self.command or "gosec")
        if not found:
            if GOSEC_TOOL_NAME in downloadable_tools():
                ASH_LOGGER.warning(
                    "gosec executable not found in PATH. Install it with "
                    "`ash dependencies install --config-overrides "
                    "'ash_plugin_modules+=[\"automated_security_helper.plugin_modules."
                    "ash_gosec_plugins\"]' --tool gosec`."
                )
            else:
                ASH_LOGGER.warning(
                    "gosec executable not found in PATH, and this ASH build pins no "
                    "gosec release to install. Install gosec "
                    "(https://github.com/securego/gosec/releases) so `gosec` is on PATH."
                )
            return False
        if not find_executable("go"):
            ASH_LOGGER.warning(
                "gosec found, but the Go toolchain (`go`) is not in PATH. gosec loads "
                "packages through it and fails without it."
            )
            return False
        return True


__all__ = [
    "GOSEC_LEVEL_MAP",
    "GO_BUILD_SOURCE_SUFFIXES",
    "GO_COMMAND_FILES",
    "GosecScanner",
    "GosecScannerConfig",
    "GosecScannerConfigOptions",
    "SUCCESS_EXIT_CODES",
    "gosec_environment",
    "gosec_reads_link",
    "severity_for",
]
