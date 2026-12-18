# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""ggshield: secret detection through the GitGuardian API.

ggshield (https://github.com/GitGuardian/ggshield, MIT) is GitGuardian's command
line client. ``ggshield secret scan path`` sends the content of each file to the
GitGuardian API, which returns the secrets it detects. This plugin runs it and
reads the SARIF it writes.

This scanner sends the scanned files to a third-party service
---------------------------------------------------------------
Unlike gitleaks, detect-secrets or betterleaks, the detection runs on
GitGuardian's servers. The content of every file ggshield reads leaves the host
(GitGuardian states it stores only call metadata, not file content; that is their
statement, not something ASH checks). Because of that:

* The scanner is OFF by default (``enabled: false``). Listing the module in
  ``ash_plugin_modules`` makes it available; ``scanners.ggshield.enabled: true``
  turns it on.
* It fails closed without ``GITGUARDIAN_API_KEY``: the dependency check records a
  reason that names the variable and the scanner is reported as unavailable, so a
  scan never reads as clean because nothing was checked. Only the environment
  variable is accepted; credentials that ``ggshield auth login`` stores in the
  user's configuration are not read, so the opt-in is always explicit.
* It is skipped under ``ASH_OFFLINE`` (``OfflineStrategy.SKIP_OFFLINE``).
* It refuses a target that holds this run's output directory, and a run
  that has ``global_settings.ignore_paths`` set, also under ``--ignore-suppressions``,
  which hands a scan no ignore path but does not change which files leave the host
  (``_upload_ignore_paths``). The files ggshield is given are those of ASH's scan
  set (see "What ggshield is given"), which the ignore paths do not narrow: ASH
  applies them to the findings after the scan, so a file under one would be
  uploaded all the same.
* The refusal for the output directory exists because ggshield would upload it with
  the rest of the tree. It compares the target with this run's output directory.
  An earlier run's output directory is another case. ASH leaves it out of its scan
  set, and so out of what ggshield is given, only when git lists the index of a
  repository above it (``utils/scan_output_dirs.py``, ``classified_output_dirs``).
  Outside a checkout, or where git gives no list, ASH scans it with a warning, so a
  run whose files to send hold a file under it is refused, naming the directory,
  and ggshield is not started. A directory git does name is looked at again when the
  copy is made (``earlier_output_upload_refusal``): a scan set built while git did
  not answer holds an earlier run's untracked files, and git has answered by then. A
  run whose files to send hold a file under it that git does not list as tracked is
  refused too, naming the directory and the first such file. When git gives no list
  then, every file to send under it is held, and the error carries git's. Only
  ``.ash/ash_output`` under the scanned root and under the working directory is
  recognized as an earlier run's output: a directory with another name is sent like
  any other. Remove the directory, or name it in an ignore file the scan set honors,
  to run ggshield on the tree; for a directory git names, running the scan again
  reads git's answer when it builds the scan set.

What ggshield is given
----------------------
For a source target ggshield is always given a copy of the files ASH may send, in a
new directory outside the tree, so it holds no link and no ``.git`` entry, and the
paths in its report are mapped back to the tree's (``_files_to_send``,
``_copy_files``). It is never given the tree itself, even when every file in the
tree is in the scan set: what leaves the host then rests on ASH's scan set, not on
ggshield skipping ``.git`` or a link by its own defaults.

* Whole run: the files of the run's scan set, so a file that a ``.gitignore`` or
  ``.ignore`` file leaves out is not copied. An entry of the recorded list that is
  not a file below the source, once it is resolved, is dropped (``_scan_set_names``).
  An entry that ASH cannot inspect (its link check or its resolve fails, with a
  permission error, say) is not dropped: ASH cannot tell what it names, so when it
  is in the run's scope (any file of a whole run, a staged file under ``--staged``)
  it is recorded as not evaluated, which makes the row ``ERROR`` naming it
  (``_files_to_send``).
* ``--mode precommit --staged``: the staged files the scan set keeps, and no
  other. The copy holds the working-tree copy of each staged file the scan set
  keeps. Under the pre-commit framework, which stashes unstaged changes around the
  hooks, that is the staged content. An untracked file is not copied, and nor is a
  staged file the scan set leaves out (an ignored file added by force).
* The converted target is not copied: ASH wrote it, and no ignore file applies to
  it. ggshield is given the directory itself, with the link rules below.
* A copy holds regular files. A link is never copied: the file it leads to is
  copied under its own name when the scan set keeps it. A file that cannot be read
  (``open_in_scanned_tree`` refuses a file that is not regular, or that it cannot
  open) is not copied and is recorded as not evaluated, which makes the row
  ``ERROR`` naming it. If the copy cannot be written the run is refused, so
  ggshield never scans part of the tree and reports it complete.
* When no file is left to send (the scan set leaves every file out or holds none,
  or under ``--staged`` none of the staged files is kept, or every file left is a
  link), ggshield is not started and the row is graded SKIPPED, as snyk-code's is.
  A file that was refused or could not be copied is another case: when none could
  be copied the run is refused, naming the cause, since a partial scan must not
  read as a complete one. So is a scan set entry that could not be inspected: when
  no file is left to send and at least one entry in the run's scope could not be
  inspected, the run is refused, naming the number of entries, and the row is not
  graded SKIPPED.
* The copy is made in the scanner run's own directory (``utils/tool_config_dir``),
  which the sandbox lets ggshield read and which is removed when the run ends. The
  run is refused when that directory is inside the scanned tree or the output
  directory, because a copy there would be read and sent with the tree or uploaded
  with ASH's output: set ``TMPDIR`` to a directory outside both that only this
  account can write. The run holds a lock on the copy while it lasts (``_hold``),
  and a run that is killed leaves its copy behind: each later run removes the
  copies in the temporary directory that no process holds and that were last
  modified longer ago than the scan timeout (``_sweep_abandoned_copies``). On
  Windows, which has no ``flock``, nothing is swept.
* The invocation the result records names the scanned directory, in place of the
  copy that is removed when the run ends (``_inject_invocation``).

What ASH runs
-------------
::

    ggshield -c <empty config file> --no-check-for-updates
        secret scan path --recursive --yes --all-secrets
        --format=sarif --output=<results>/<target_type>/ggshield.sarif
        [--exclude=//<link path>]...
        -- <absolute scan path>

``<absolute scan path>`` is the copy of the files ASH may send for a source target,
and the target itself for another (see "What ggshield is given").

The flags were read from ggshield's sources on its main branch
(``ggshield/cmd/secret/scan/path.py``, ``secret_scan_common_options.py``,
``cmd/utils/common_options.py``); the real CLI could not be run while this plugin
was written (no API key), see "Not measured" below.

* ``-c <file>`` and ``--no-check-for-updates`` are options of ggshield itself, so
  they come before ``secret``. ``-c`` names an empty YAML file ASH wrote outside the
  scanned tree, and ggshield then reads no other configuration file.
  ``--no-check-for-updates`` keeps it from asking api.github.com for its latest
  release when it exits. See "Working directory".
* ``--recursive`` and ``--yes``: a directory is refused without the first, and a
  scan of more than one file asks for confirmation without the second.
* ``--all-secrets``: "Do not ignore any secret", so findings ggshield would
  discard by its own ignore reasons reach ASH, where suppressions are reported
  and counted.
* ``--format=sarif`` and ``--output``: SARIF 2.1.0 (supported since 1.30.1) is
  written to a file, so nothing is read from stdout.
* Never passed: ``--ignore-known-secrets`` (hides findings the dashboard knows),
  ``--exit-zero`` (the exit code is read), ``--show-secrets`` (secrets stay
  masked), ``--use-gitignore`` (would hide files),
  ``--banlist-detector``, ``--source-uuid`` and ``--with-incident-details``
  (create or read dashboard incidents), ``--insecure``, ``--allow-self-signed``.
* ``--exclude=//<path>``: for a non-source target only, one for each link to a file
  that leaves the target, and for nothing else (see "Links leaving the tree").

Working directory
-----------------
ggshield reads two kinds of file from where it runs, and either can change where it
sends the scanned files and the API key, or hide findings. This is a reading of
ggshield 1.56.1 (commit 4cccd600fd3890a7aba07fd0a45e483f3099fe70), not a run of the
tool. Paths are in ggshield.

* A ``.env`` file: ``GITGUARDIAN_DOTENV_PATH``, else ``./.env``, else the ``.env``
  at the git root of the working directory. It is loaded over the environment
  (``override=True``) and can set any variable, ``GITGUARDIAN_INSTANCE``,
  ``GITGUARDIAN_API_URL`` and ``GITGUARDIAN_API_KEY`` included, unless
  ``GITGUARDIAN_DONT_LOAD_ENV`` is set to anything but ``false`` or ``0``
  (``__main__.py`` L79-80, ``core/env_utils.py`` L25-46 and L55-68,
  ``utils/os.py`` L121).
* A YAML file. With ``-c/--config-path`` that file only (``__main__.py`` L52-58,
  ``core/config/user_config.py`` L148-153). Otherwise ``.gitguardian.yaml`` (or
  ``.yml``, or no extension) in the home directory and then at the project root of
  the working directory, the local one over the global one (``user_config.py``
  L155-167, ``core/constants.py`` L19, ``core/config/utils.py`` L115). It can set
  ``instance`` (the address), ``insecure`` (no certificate checks), ``exit_zero``
  and the ignore lists (``ignored-paths``, ``ignored-matches``,
  ``ignored-detectors``). It has no key for the API key.
* The address and the key: the address is ``--instance``, then
  ``GITGUARDIAN_INSTANCE``, ``GITGUARDIAN_API_URL``, the YAML ``instance`` and the
  default, in that order; the key is ``GITGUARDIAN_API_KEY``, else the token in
  ggshield's own authentication file (``core/config/config.py`` L85-140 and
  L182-207).

So ASH takes the address and the key from the operator's environment alone:

* ``GITGUARDIAN_DONT_LOAD_ENV=1`` is set in the environment ggshield runs with
  (``ggshield_environment``), so no ``.env`` file is loaded from anywhere. The
  operator's own variables are passed as they are: the key, and
  ``GITGUARDIAN_INSTANCE`` or ``GITGUARDIAN_API_URL`` for a self-hosted or EU
  instance.
* ``-c`` names an empty file ASH wrote (``empty_tool_config``), so no
  ``.gitguardian.yaml`` of the scanned tree, of the working directory's git root or
  of the home directory is read.
* The subprocess runs in a new empty directory outside the scanned tree and is
  given the scan path as an absolute path; the SARIF locations ggshield writes are
  mapped back to source-relative paths in ``_post_process_sarif``. When no private
  directory outside the scanned tree can be made, the scanner run's directory is
  made inside it, and the target is refused rather than run from there
  (``_new_working_dir``).
* ``--no-check-for-updates``: ggshield would otherwise call api.github.com when it
  exits, at most once a day (``core/check_updates.py`` L23-25 and L58-74).

Links leaving the tree
----------------------
A source target is given a copy that holds no link (see "What ggshield is given"), so
what follows applies to a non-source target only, the converted one, which ggshield
walks itself. Off Windows, ggshield reads a link to a file and sends what it leads to,
and enters no link to a directory. ``--exclude`` names a link exactly, so ASH passes
one for each link to a file, and refuses a target only when a pattern cannot be
written. On Windows neither holds, and ASH refuses a target that holds any link
leaving it (see below). This is a reading of ggshield 1.56.1 (commit
4cccd600fd3890a7aba07fd0a45e483f3099fe70) and of CPython, not a run of the tool, and
nothing here was run on Windows. Paths are in ggshield unless named.

* The walk for a directory is ``list_files`` in mode ALL, which is what ASH gets by
  not passing ``--use-gitignore`` (``cmd/secret/scan/path.py`` L83-88). It takes
  ``path.rglob("*")`` (``utils/files.py`` L121) and keeps each entry for which
  ``is_dir()``, which follows a link, is false and no exclusion pattern matches
  (L124-127). A link to a file is kept, opened by its path at scan time, which
  follows it (``core/scan/file.py`` L34), and what it leads to is sent under the
  link's own path (``verticals/secret/secret_scanner.py`` L110-111,
  ``core/scan/file.py`` L23). A symlink to a directory is not entered: ``**`` does
  not recurse through one in CPython 3.9 to 3.14 and ggshield passes no
  ``recurse_symlinks`` (``pathlib`` of each version), and the link's own entry is
  dropped by ``is_dir()``. A Windows junction is another matter (see below).
  ggshield has no option about links.
* ``--exclude`` takes ggshield's own glob dialect, turned into a regular expression
  (``core/filter.py`` L63-86) and searched in the absolute path of each walked entry,
  as the walk yields it, so the link's own path and not its target's
  (``utils/files.py`` L83-86 and L123-125). That happens before any file is opened
  (``core/scan/file.py`` L62-77). Each ``--exclude`` is one pattern, not split on
  commas (``cmd/secret/scan/secret_scan_common_options.py`` L76-77). ggshield escapes
  every regular expression character itself except ``*``, which is a wildcard that
  cannot be escaped, and a pattern with ``**`` where the dialect does not allow it is
  a usage error (``filter.py`` L14-20, L70-72 and L104). One leading ``/`` is replaced
  by ``^`` (L77-78), so ``//<absolute path>`` is the spelling that names a path and
  no other: the absolute path with one extra slash. ggshield resolves the path it is
  given first (``utils/files.py`` L51), so it is spelled from the resolved root. The
  pattern ends in ``$``, which also matches before a trailing newline, so a sibling
  whose name is the link's plus a newline would be left out as well (derived from the
  code, not run).

ASH therefore passes ``--exclude=//<resolved scan root>/<link path>`` for each link
to a file that leaves the target, a dangling link included, after ``--output`` and
before ``--``, and nothing for a link to a directory. It refuses the target, naming
the link, when the pattern would hold a ``*`` (no pattern can then name the path
exactly) or when a sibling named like the link plus a newline exists (the pattern
would hide it from the scan). ASH does not rely on ggshield's own list of paths it
skips (``.venv``, ``vendor``, ``node_modules`` and others,
``secret_scan_common_options.py`` L32-45), since ``options.tool_version`` can select
another release, so a link under one is named too. ggshield tests every pattern
against every file it walks, so a tree with a great many such links makes a slow
scan.

On Windows ASH passes no ``--exclude`` and refuses the target for any link that leaves
it, to a file or to a directory, naming the first (``_link_exclusions``). Two things
rule the exclusions out there, read from the source and not run. The ``**`` of
``rglob`` recurses through a directory whose ``entry.is_symlink()`` is false, which a
junction's is, in CPython 3.9 to 3.11 (``pathlib`` of each version), and ASH gives
ggshield no ``--python``, so uv may pick one of those; ASH's own walk takes junctions
out of its scan set for the same reason (``utils/get_scan_set.py``,
``_walk_without_link_directories``). And ``--exclude`` is matched against
``str(PurePosixPath(path))`` of each walked entry (``utils/files.py`` L83-86), which
for a Windows path on those versions reads ``C:\\/...``, so the ``//<absolute path>``
pattern written from ``Path.as_posix()`` matches nothing. A junction can then be
entered and a link to a file cannot be left out,
and ggshield sends every file it reads. A link that stays inside the tree is no more
refused on Windows than elsewhere. The platform is read in one place,
``link_exclusions.windows_host``, which a test replaces to make another host act as
Windows.

Exit status
-----------
``core/errors.ExitCode``: 0 success, 1 "scan was successful, and found problems",
2 usage error, 3 authentication error, 4 server unavailable, 128 unexpected
error. 0 and 1 are the only success codes; 3 and 4 fail the scan with a message
that names the cause. ggshield's stderr is not copied into the scan's errors: it
can quote a path or a line of the scanned tree.

Severity
--------
Every result is CRITICAL with SARIF level ``error`` and kind ``fail``. The
SARIF writer (``SecretSARIFOutputHandler``) gives every result level ``error``
and ggshield's results have no severity of their own: each one says "a secret
of this detector's kind is present", the same reading ASH gives gitleaks and
betterleaks. ``issue_severity`` and ``level`` agree.

The SARIF holds no secret value: only the detector name, the match types and
positions, and a hash fingerprint (``partialFingerprints["secret/v1"]``). If a
future release adds snippet text, ``_post_process_sarif`` overwrites a
``region.snippet`` with ``REDACTED``, and the report-wide secret masking
(``utils/secret_masking.py``) masks any other snippet text, a ``contextRegion``
snippet included, whole before results are saved or any reporter runs.

Measured, and what is not
-------------------------
The SARIF shape above was captured from ggshield 1.56.1's own CLI with only the
GitGuardian HTTP calls stubbed (tests/test_data/scanners/ggshield/captured/README.md):
``--output`` writes a report with an empty ``results`` list when nothing is found, the
location URI is ``file://`` plus the absolute scan path, and exits 0, 1 and 3 are as
described. Not measured: a scan against the live service, which needs an API key, so
the detector names, ``extensions[0].version`` and the service-side error cases are
unobserved. A missing report still fails the scan rather than reading as clean, and
the URI is accepted as an absolute path, a ``file://`` URI or a ``./`` path
(``_relative_uri``).

The rest is a reading of ggshield's source, as "Links leaving the tree" and "Working
directory" say: which entries its walk lists, what ``--exclude=//<path>`` names, and
which ``.env`` and configuration files it loads. None of it needs a real key to
observe. A dummy key and a network namespace that holds only loopback are enough, and
``tests/integration/scanners/test_ggshield_walk_and_config_offline.py`` measures it
that way where ``unshare -rn`` is allowed.
"""

from __future__ import annotations

import logging
import os
import shutil
import stat
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from pydantic import Field, PrivateAttr

from automated_security_helper.base.options import (
    ScannerOptionsBase,
    tool_version_constraint,
)
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.tool_config_trust import (
    empty_tool_config,
    empty_tool_directory,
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
from automated_security_helper.utils import link_exclusions
from automated_security_helper.utils.display_text import escape_controls
from automated_security_helper.utils.link_exclusions import (
    link_refusal_text,
    links_leaving_target,
)
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import open_for_write_bytes
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scan_output_dirs import (
    earlier_output_upload_refusal,
)
from automated_security_helper.utils.scanned_tree import (
    REASON_SYMLINK,
    TreeInputRefused,
    open_in_scanned_tree,
    resolves_inside,
)
from automated_security_helper.utils.tool_config_dir import TOOL_CONFIG_DIR_PREFIX
from automated_security_helper.utils.uv_tool_runner import get_uv_tool_command

#: The environment variable that opts the scanner in. ggshield reads it itself.
API_KEY_ENV = "GITGUARDIAN_API_KEY"

#: The ggshield release the SARIF reader was written against (PyPI 1.56.1).
#: ``options.tool_version`` overrides it.
GGSHIELD_DEFAULT_VERSION_CONSTRAINT = "==1.56.1"

#: The upstream license of record for the register (opsf requires a source citation).
LICENSE_CITATION = (
    "MIT (source: the ggshield 1.56.1 distribution's licenses/LICENSE, sha256 "
    "c6e6d1dbc34c4a7908f1b40fb6b487e946d4db9a7cd9386550f8fc39f2ccbdc4)"
)

#: The text written in place of any snippet a report carries.
REDACTED = "REDACTED"

#: ggshield's exit codes (``ggshield/core/errors.py``, ``ExitCode``).
FOUND_PROBLEMS_EXIT_CODE = 1
AUTHENTICATION_ERROR_EXIT_CODE = 3
SERVER_UNAVAILABLE_EXIT_CODE = 4

_EXIT_CODE_MEANINGS = {
    2: "a usage error",
    AUTHENTICATION_ERROR_EXIT_CODE: (
        f"an authentication error; check that {API_KEY_ENV} holds a valid key"
    ),
    SERVER_UNAVAILABLE_EXIT_CODE: "the GitGuardian server did not respond",
    128: "an unexpected error",
}

_COMMAND = "ggshield"

#: The variable that keeps ggshield from loading a ``.env`` file: any value but
#: ``false`` or ``0`` is true (``core/env_utils.py`` L55, ``utils/os.py`` L121). See
#: "Working directory" in the module docstring.
DONT_LOAD_ENV = "GITGUARDIAN_DONT_LOAD_ENV"

#: The name of the empty configuration file ``-c`` is given. The tool reads its
#: format from the extension of a name it is given, so it ends in ``.yaml``.
EMPTY_CONFIG_NAME = "ggshield-empty.yaml"

#: The name of the new empty directory ggshield runs in.
WORKING_DIR_NAME = "ash-ggshield-cwd"

#: The name of the new directory that holds the copy of the files ggshield is given
#: for a source target. See "What ggshield is given" in the module docstring.
COPY_DIR_NAME = "ash-ggshield-scan"

#: How many bytes one read of a file being copied asks for.
_COPY_CHUNK_BYTES = 1024 * 1024

#: How old an unheld copy has to be before a sweep removes it, when the scan has no
#: timeout to go by.
_UNBOUNDED_SWEEP_AGE_SECONDS = 3600

#: Why a link that leaves the tree stops ggshield on Windows, finishing the sentence
#: after ``and`` in the refusal. See "Links leaving the tree" in the module docstring.
_WINDOWS_BECAUSE = (
    "on Windows ggshield's walk can enter a junction, which is a link to a directory, "
    "though it enters no symlink to one, and the pattern ASH would pass to leave out "
    "a link to a file does not match a Windows path. ggshield sends every file it "
    "reads to GitGuardian, so the file or directory the link leads to could be "
    "uploaded. Rename or remove the link, or use --exclude-scanners ggshield."
)

#: Why ggshield does not run offline; see GgshieldScanner.validate_plugin_dependencies.
_OFFLINE_REASON = (
    "ggshield does not run offline: every scan sends the files it reads to the "
    "GitGuardian API. Scan online, or leave scanners.ggshield disabled."
)


def ggshield_environment(parent: Mapping[str, str]) -> Dict[str, str]:
    """The environment ggshield runs with: ``parent``'s, with ``.env`` loading off.

    ``GITGUARDIAN_DONT_LOAD_ENV`` is set to ``1``, so no ``.env`` file, in the scanned
    tree or anywhere else, is loaded over the operator's variables. They are passed
    as they are, ``GITGUARDIAN_API_KEY``, ``GITGUARDIAN_INSTANCE`` and
    ``GITGUARDIAN_API_URL`` included. A copy of the name in another case is dropped
    first, because Windows folds the case of a variable's name. ``parent`` is not
    changed.
    """
    env = {
        name: value for name, value in parent.items() if name.upper() != DONT_LOAD_ENV
    }
    env[DONT_LOAD_ENV] = "1"
    return env


def link_exclusion_pattern(root: Path, link_path: str) -> str:
    """The ``--exclude`` pattern that names the link at ``link_path`` and no other path.

    ``//<absolute path>``: ggshield replaces one leading ``/`` with ``^`` and ends
    the pattern with ``$``, and it escapes every regular expression character but
    ``*``. ``root`` is the scan root as ggshield resolves it, and ``link_path`` is
    the link's own path below it, ``/``-joined. See "Links leaving the tree" in the
    module docstring.
    """
    return "/" + (Path(root) / link_path).as_posix()


def _copy_stream(source: Any, destination: Any) -> bool:
    """Copy ``source`` to ``destination``; True when reading the source failed.

    A failed read is the source's problem and leaves the file out of the copy; a
    failed write is raised to the caller, which refuses the run.
    """
    while True:
        try:
            chunk = source.read(_COPY_CHUNK_BYTES)
        except OSError:
            return True
        if not chunk:
            return False
        destination.write(chunk)


def _hold(directory: Path) -> int | None:
    """Lock ``directory`` for as long as this process keeps the returned descriptor.

    The kernel drops the lock when the process ends, however it ends, which is what
    tells a later run's sweep that the copy is abandoned. None where flock is not
    available (Windows) or the filesystem refuses it; such a copy is never swept.
    """
    try:
        import fcntl
    except ImportError:
        return None
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        # The directory cannot be opened for the lock (a filesystem that refuses the
        # open, a directory gone already): unlocked, like one flock refuses, rather
        # than raised before the copy's removal is registered.
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _own_directory(path: str | os.PathLike[str], uid: int) -> bool:
    """Whether ``path`` is a directory, not a link to one, that ``uid`` owns."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == uid


def _copy_places(run_dir: str, uid: int) -> List[str]:
    """The places ``run_dir`` can hold a run's copy of the files it was given.

    The copy is made with ``empty_tool_directory``, which names it ``COPY_DIR_NAME``
    directly in the run's directory, or one directory lower (``tmpXXXXXXXX``) when the
    run made another directory of that name first. The directories on the way are
    this user's own and are not links.
    """
    places = [os.path.join(run_dir, COPY_DIR_NAME)]
    try:
        with os.scandir(run_dir) as entries:
            places.extend(
                os.path.join(entry.path, COPY_DIR_NAME)
                for entry in entries
                if entry.name.startswith("tmp") and _own_directory(entry.path, uid)
            )
    except OSError:
        pass
    return places


def _sweep_abandoned_copies(
    temp_root: Path, older_than: float, *, keep: Iterable[Path] = ()
) -> None:
    """Remove the copies a killed run left in the run directories of ``temp_root``.

    The removal in ``_release_copy`` does not happen when the process is killed
    (SIGKILL, or a SIGTERM with Python's default handling), and a full copy of the
    files ggshield was given stays behind. A copy is removed here only when it is
    in a run directory of this user's (``TOOL_CONFIG_DIR_PREFIX``), is a real
    directory this user owns, was last modified more than ``older_than`` seconds
    ago, and no process holds its lock (``_hold``). Age alone would not do: a run
    copying a large tree, then waiting for ggshield up to the scan timeout, keeps a
    copy longer than either.

    A directory in ``keep``, one inside it and one that holds it are never removed,
    whatever their names: the scan's own source and output directories can sit
    under the temporary directory and hold a directory named like a copy, and the
    name alone does not make it one.
    """
    try:
        import fcntl
    except ImportError:
        return
    kept = [Path(os.path.realpath(path)) for path in keep]
    now = time.time()
    uid = os.getuid()
    try:
        with os.scandir(temp_root) as entries:
            run_dirs = [
                entry.path
                for entry in entries
                if entry.name.startswith(TOOL_CONFIG_DIR_PREFIX)
                and _own_directory(entry.path, uid)
            ]
    except OSError:
        return
    for run_dir in run_dirs:
        for place in _copy_places(run_dir, uid):
            real = Path(os.path.realpath(place))
            if any(
                real == held or real in held.parents or held in real.parents
                for held in kept
            ):
                continue
            try:
                fd = os.open(place, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                # Not there, not a directory, a link, or not readable by us.
                continue
            try:
                info = os.fstat(fd)
                if info.st_uid != uid or now - info.st_mtime < older_than:
                    continue
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue
                shutil.rmtree(place, ignore_errors=True)
            finally:
                os.close(fd)


class GgshieldScannerConfigOptions(ScannerOptionsBase):
    tool_version: Annotated[
        str | None,
        tool_version_constraint("scanners.ggshield.options.tool_version"),
        Field(
            description=(
                "Version constraint for ggshield installation, in pip requirement "
                "syntax. Leave unset to use the scanner's own default constraint, "
                "the ggshield release the report reader was written against. A "
                "value that is not a version constraint is ignored with a warning."
            )
        ),
    ] = None
    install_timeout: Annotated[
        int,
        Field(description="Timeout in seconds for tool installation"),
    ] = 300


class GgshieldScannerConfig(ScannerPluginConfigBase):
    name: Literal["ggshield"] = "ggshield"
    # Off until the operator turns it on: the scan sends file content to GitGuardian.
    enabled: bool = False
    options: Annotated[
        GgshieldScannerConfigOptions,
        Field(description="Configure the ggshield scanner"),
    ] = GgshieldScannerConfigOptions()


def _relative_uri(uri: str, target: Path) -> str:
    """``uri`` as a path relative to ``target``, when it names a file below it.

    ggshield writes the path of each file as the scan saw it. The scan path is
    absolute (see "Working directory"), so the location is accepted as an absolute
    path, a ``file://`` URI or a ``./`` path, and anything else is returned
    unchanged.
    """
    text = uri
    text = text.removeprefix("file://")
    base = Path(target).absolute().as_posix().rstrip("/")
    normalized = text.replace("\\", "/") if os.sep == "\\" else text
    if normalized == base:
        return "."
    if normalized.startswith(base + "/"):
        return normalized[len(base) + 1 :]
    if normalized.startswith("./"):
        return normalized[2:]
    return uri


@ash_scanner_plugin
class GgshieldScanner(ScannerPluginBase[GgshieldScannerConfig]):
    """Secret detection through the GitGuardian API, using ggshield."""

    #: ggshield is a Python package run through uv, but the scan needs GitGuardian's
    #: servers and a key, so it is not part of a Python-only scan.
    python_only: ClassVar[bool | None] = False

    #: Every scan calls the GitGuardian API.
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.SKIP_OFFLINE

    #: ggshield reads any file, and the pattern ``*`` says so. It also turns the staged
    #: scope on for a scanner that takes no file targets on its command line: under
    #: ``--mode precommit --staged`` the template skips a source scan whose staged files
    #: the scan set leaves all out, and ``_files_to_send`` gives ggshield a copy of the
    #: staged files that remain, never the tree (see "What ggshield is given").
    staged_scope_patterns: ClassVar[Optional[Tuple[str, ...]]] = ("*",)

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. Native fields name ggshield's SARIF as its
    #: ``SecretSARIFOutputHandler`` writes it; the shape is generated by that
    #: writer (tests/test_data/scanners/ggshield/captured/README.md), not
    #: captured from a run against the GitGuardian API, which needs a key.
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "ruleId" (the detector display name)',
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(no native severity) constant level error plus "
            'properties "issue_severity" CRITICAL, both set by _post_process_sarif',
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
            reason="secret findings name a file location, not a deployable "
            "resource; the SARIF carries a detector name and a region only",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="secret findings name a file location, not a deployable resource",
        ),
        package_name=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no package",
        ),
        package_version=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no package",
        ),
        package_path=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no package",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no CVE taxonomy",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.NA,
            reason="ggshield's SARIF writer emits no CWE taxonomy",
        ),
        fingerprints=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "partialFingerprints" key "secret/v1" (a hash of '
            "the secret; _post_process_sarif drops empty values only)",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason="ggshield's SARIF writer emits no remediation text",
        ),
        snippet=FacetDecl(
            state=FacetState.NA,
            reason="the SARIF writer never writes the secret value; if a future "
            "release adds snippet text, _post_process_sarif overwrites a "
            "region.snippet with REDACTED and the report-wide secret masking masks "
            "any other snippet (a contextRegion snippet included) whole",
        ),
        references=FacetDecl(
            state=FacetState.MAPPED,
            native_field="relatedLocations[].physicalLocation.artifactLocation.uri "
            "(the match locations; ASH reads their URIs as references, made "
            "source-relative by _post_process_sarif)",
        ),
        tags=FacetDecl(
            state=FacetState.NA,
            reason="ggshield's SARIF writer emits no result properties and so no "
            "tags; the adapter adds the constant tags secret and security "
            "(_post_process_sarif), which come from ASH, not from the tool's output",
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
            scanner_name="ggshield",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.SERVICE_UPLOAD,
                fetches=(opsf.Fetched.SOURCE_UPLOAD,),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.NOT_RUN,
                offline_reason=(
                    "detection runs on GitGuardian's servers, so there is nothing "
                    "to run without the network"
                ),
                offline_strategy=OfflineStrategy.SKIP_OFFLINE,
                sandbox_network=opsf.SandboxNetwork.ONLINE,
                source=(
                    "ggshield_scanner.py offline_strategy, sandbox_requirements "
                    "and the module header: the content of every file ggshield "
                    "reads is sent to the GitGuardian API"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=(),
                non_finding_artifacts=(),
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.SECRETS_CONTENTS,),
                tool_type=ScannerToolType.SECRETS,
                selection="`ggshield secret scan path --recursive` over the absolute scan path; contents, not history",
                covers_note="a community scanner; it declares no covers display string",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.UV_PYTHON,
                external_programs=(),
                invocations=opsf.Invocations.ONE,
                python_only=False,
                use_uv_tool=True,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="a PyPI package run through uv; it is not installable offline and the scanner is skipped offline",
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.DEPENDENCIES_INSTALL,
                version_check=("ggshield", "--version"),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.CONSTANT,
                note="every finding is CRITICAL; ggshield's SARIF writer gives every result level error",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.IGNORE_FILE,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.NO,
                        surface=".gitguardian.yaml (ignored-paths, ignored-matches, ignored-detectors) in the project root of the working directory",
                        cite="ggshield_scanner.py module header (Working directory): the subprocess runs in an empty directory outside the tree, so the tree's file is never read",
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.STABLE_NATIVE,
                note="partialFingerprints 'secret/v1', a hash of the secret",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=("GITGUARDIAN_",),
                options_surface="typed options (tool_version, install_timeout) only; detectors are the service's",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 1),
                semantics="ggshield core/errors.ExitCode: 0 clean, 1 secrets found; 2 usage, 3 authentication, 4 server unavailable and 128 unexpected fail the scan",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PYPI_VIA_UV,
                selection_surfaces=(
                    "ash_ggshield_plugins in ash_plugin_modules",
                    "scanners.ggshield.enabled (off by default)",
                    "GITGUARDIAN_API_KEY in the environment",
                ),
                upstream_license=LICENSE_CITATION,
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.AUTH_TOKEN,),
                note="GITGUARDIAN_API_KEY in the environment; the scanner reports itself unavailable without it",
            ),
        )
    )

    # 0 clean, 1 secrets found; 3 (authentication) and 4 (server) must fail the scan.
    success_exit_codes: ClassVar[Set[int]] = {0, FOUND_PROBLEMS_EXIT_CODE}

    # Needs the network and the key. The key is passed by name, plus the other
    # GITGUARDIAN_ variables ggshield reads (its instance and API URL).
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        network=True,
        env_prefixes=("GITGUARDIAN_",),
        env_names=(API_KEY_ENV,),
    )

    #: The new empty directory ggshield runs in, made by ``_execute_scan`` for the run
    #: and handed to it by ``_subprocess_cwd``.
    _working_dir: Optional[Path] = PrivateAttr(default=None)

    #: The directory ggshield was given in place of the target for this run, a copy of
    #: the files it may send made by ``_execute_scan``, or None when it was given the
    #: target itself. The report's locations are made relative to it.
    _sent_root: Optional[Path] = PrivateAttr(default=None)

    #: The copy this run made (``_copy_files``) and the descriptor that holds the lock
    #: on it (``_hold``), both released by ``_release_copy`` when ``scan`` ends. Kept
    #: apart from ``_sent_root``, which is set only when ggshield is ready to start:
    #: a copy made before a refusal has to be removed as well.
    _copy_root: Optional[Path] = PrivateAttr(default=None)
    _copy_lock: Optional[int] = PrivateAttr(default=None)

    #: Whether ``_execute_scan`` found no file to send. It stops the template by
    #: raising, and the template wraps what it is given, so ``scan`` reads this to
    #: tell that stop from a failure.
    _nothing_to_send: bool = PrivateAttr(default=False)

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = GgshieldScannerConfig()
        self.command = _COMMAND
        self.subcommands = ["secret", "scan", "path"]
        self.tool_type = ScannerToolType.SECRETS
        self.use_uv_tool = True
        self._setup_uv_tool_install_commands()
        # Recorded here and run once by the dependency check: construction starts
        # nothing (see GuardDogScanner).
        self.tool_version = None
        self._deferred_tool_version_probe = (_COMMAND, self._uv_from_spec())
        self.description = (
            "ggshield detects secrets through the GitGuardian API. It sends the "
            "scanned files to GitGuardian and needs GITGUARDIAN_API_KEY."
        )
        # The argv is assembled in _execute_scan.
        self.args = ToolArgs(extra_args=[])
        super().model_post_init(context)

    # ------------------------------------------------------------------
    # Inputs
    # ------------------------------------------------------------------

    def _options(self) -> GgshieldScannerConfigOptions:
        """The options, typed. ``config`` is a union on the base class."""
        options = getattr(self.config, "options", None)
        if isinstance(options, GgshieldScannerConfigOptions):
            return options
        return GgshieldScannerConfigOptions.model_validate(
            options.model_dump() if options is not None else {}
        )

    def _source_dir(self) -> Path:
        if self.context is None:
            raise ScannerError("GgshieldScanner has no plugin context")
        return Path(self.context.source_dir)

    def _get_tool_version_constraint(self) -> str | None:
        return self._options().tool_version or GGSHIELD_DEFAULT_VERSION_CONSTRAINT

    def _environment_values(self) -> Tuple[str, ...]:
        """The config's environment values plus the API key, so no log line shows it."""
        values = tuple(super()._environment_values())
        key = snapshot_environ().get(API_KEY_ENV)
        if key and key not in values:
            values = (*values, key)
        return values

    def nothing_to_scan_reason(self) -> Optional[str]:
        """None: for a non-source target ASH cannot tell what ggshield reads.

        ggshield walks the converted target itself. A source target is given a copy
        of the files ASH may send, and a run with none of them is graded SKIPPED by
        ``scan``, which records its own reason for it, unless a scan set entry in the
        run's scope could not be inspected: that run is refused (``_files_to_send``).
        """
        return None

    # ------------------------------------------------------------------
    # Dependencies, and the opt-in gate
    # ------------------------------------------------------------------

    def _api_key_missing_reason(self) -> Optional[str]:
        """Why the scanner cannot run for want of a key, or None when one is set."""
        if snapshot_environ().get(API_KEY_ENV, "").strip():
            return None
        return (
            f"ggshield is not run: {API_KEY_ENV} is not set. ggshield sends the "
            "scanned files to the GitGuardian API and ASH only runs it when the "
            "key is in the environment. Create an API key in the GitGuardian "
            f"dashboard and export {API_KEY_ENV}, or leave scanners.ggshield "
            "disabled."
        )

    def _forced_binary_precluded_reason(self) -> Optional[str]:
        """Offline or without its key, a forced ggshield must not satisfy validation.

        A ``--binary-path`` record answers only where ggshield is. The offline
        refusal and the key check in ``validate_plugin_dependencies`` are other
        verdicts, and ggshield sends every file it reads to the GitGuardian API, so a
        record that outvoted either one would run an offline scan, or a scan without
        the key. The same two reasons that method records, read from the same
        predicates.
        """
        if self._is_offline_mode():
            return _OFFLINE_REASON
        return self._api_key_missing_reason()

    def validate_plugin_dependencies(self) -> bool:
        """Offline first, then the key, then uv tool, pre-installed, install.

        The last three are the order guarddog uses.
        """
        if self.dependency_unavailable_reason:
            return False
        if self._is_offline_mode():
            self.dependency_unavailable_reason = _OFFLINE_REASON
            self._plugin_log(_OFFLINE_REASON, level=logging.ERROR)
            self.dependencies_satisfied = False
            return False
        reason = self._api_key_missing_reason()
        if reason is not None:
            self.dependency_unavailable_reason = reason
            self._plugin_log(reason, level=logging.ERROR)
            self.dependencies_satisfied = False
            return False
        self.resolve_deferred_tool_version()
        if not self._validate_uv_tool_availability():
            if get_uv_tool_command(_COMMAND) is not None:
                self.use_uv_tool = False
                self.dependencies_satisfied = True
                return True
            self._record_missing_reason()
            return False

        if self.use_uv_tool:
            installation_info = self._get_tool_installation_info()
            if installation_info.get("available"):
                return self._select_tool_execution(installation_info)
            self._plugin_log(
                "ggshield not found via UV tool, attempting explicit installation...",
                level=logging.INFO,
            )
            if self._install_uv_tool(timeout=self._options().install_timeout):
                self.dependencies_satisfied = True
                return True
        if get_uv_tool_command(_COMMAND) is not None:
            return True
        self._record_missing_reason()
        return False

    def _record_missing_reason(self) -> None:
        requirement = f"ggshield{self._get_tool_version_constraint() or ''}"
        install = f"uv tool install '{requirement}'"
        reason = (
            f"ggshield could not be installed or found on PATH. Install it with "
            f"`{install}`, or see the log above for uv's error. Run "
            "`ash dependencies install --config-overrides "
            "'ash_plugin_modules+=[\"automated_security_helper.plugin_modules."
            "ash_ggshield_plugins\"]' --tool ggshield`."
        )
        self.dependency_unavailable_reason = reason
        self._plugin_log(reason, level=logging.ERROR)

    # ------------------------------------------------------------------
    # The scan
    # ------------------------------------------------------------------

    def _scan_root(self) -> Path:
        """The tree ASH scans: the wider root the config records, else the source."""
        config = getattr(self.context, "config", None)
        return Path(getattr(config, "_scanned_root", None) or self._source_dir())

    def _new_working_dir(self, target: Path) -> Path:
        """A new empty directory for ggshield to run in, never inside the scanned tree.

        ggshield loads a ``.env`` file and a ``.gitguardian.yaml`` from where it runs,
        and either can change where its files and key are sent (see "Working
        directory" in the module docstring). ASH turns both off and does not rely on
        that alone. When no private directory outside the scanned tree is available
        the scanner run's directory is made inside it (``utils/tool_config_dir``),
        and ggshield is not run from there.

        Raises:
            ScannerError: The directory is inside ``target`` or the scan's root.
        """
        directory = Path(empty_tool_directory(WORKING_DIR_NAME, context=self.context))
        for root in (Path(target), self._scan_root()):
            if resolves_inside(directory, root):
                raise ScannerError(
                    f"Not running ggshield on {Path(target).as_posix()}: the "
                    f"directory it would run in, '{directory.as_posix()}', is inside "
                    "the scanned tree, because no private directory outside it is "
                    "available. ggshield reads a .env file and a .gitguardian.yaml "
                    "from the directory it runs in, and either can change where its "
                    "files and API key are sent. ASH turns both off, but does not run "
                    "ggshield from inside the scanned tree. Set TMPDIR to a "
                    "directory only this account can write, or pass --output-dir "
                    "with a directory outside the scanned tree."
                )
        return directory

    def _subprocess_cwd(self, results_dir: Path) -> Path | None:
        """The new empty directory ``_execute_scan`` made, outside the scanned tree."""
        if self._working_dir is None:
            raise ScannerError("GgshieldScanner has no working directory for this run")
        return self._working_dir

    def _refuse_upload_of_output_dir(self, target: Path) -> None:
        """Refuse a target that holds ASH's own output directory.

        ggshield would upload it with the rest: an earlier run's reports and logs.
        """
        inside = self._output_dir_inside(Path(target))
        if inside is None:
            return
        raise ScannerError(
            f"Not running ggshield on {Path(target).as_posix()}: ASH's output "
            f"directory '{inside.as_posix()}' is inside it, and ggshield sends "
            "every file it reads to GitGuardian, so it would upload ASH's own "
            "output. Pass --output-dir with a directory outside the scanned tree "
            "to run ggshield on it (ggshield was not started)."
        )

    def _refuse_upload_of_ignored_paths(
        self, global_ignore_paths: List[IgnorePathWithReason]
    ) -> None:
        """Refuse a run that has ignore paths: ggshield would upload those files.

        ASH drops the findings in an ignored path after the scan, which for an
        upload is too late.
        """
        if not global_ignore_paths:
            return
        raise ScannerError(
            "Not running ggshield: global_settings.ignore_paths is set, and "
            "ggshield sends every file it reads to GitGuardian, so a file ASH "
            "was told to ignore would still be uploaded. Remove the ignore paths "
            "for this scan or leave scanners.ggshield disabled (ggshield was "
            "not started)."
        )

    def _link_exclusions(self, target: Path) -> List[str]:
        """The ``--exclude`` argument for each link to a file that leaves ``target``.

        ggshield reads a link to a file and sends what it leads to, enters no link to
        a directory, and has an exclusion that names one path (see "Links leaving the
        tree" in the module docstring). The links come from ``links_leaving_target``,
        which reads no ignore file and finds a link to a file or to a directory at
        any depth. Each pattern is spelled from the scan root as ggshield resolves it.

        On Windows no pattern is passed: ggshield's walk can enter a junction, and the
        pattern cannot match a Windows path (see "Links leaving the tree" in the module
        docstring), so any link that leaves ``target`` refuses it. The platform is read
        as ``link_exclusions.windows_host()``.

        Raises:
            ScannerError: Naming the first link no pattern can name exactly, because
                its path holds a ``*``, or whose pattern would also leave out a file
                named like the link plus a newline, or, on Windows, the first link
                that leaves ``target`` at all. ggshield is then not run on
                ``target``.
        """
        root = Path(target).resolve()
        windows = link_exclusions.windows_host()
        arguments: List[str] = []
        for link in links_leaving_target(target):
            if windows:
                raise ScannerError(
                    link_refusal_text(target, "ggshield", link.path, _WINDOWS_BECAUSE)
                )
            if link.is_directory:
                continue
            pattern = link_exclusion_pattern(root, link.path)
            if "*" in pattern:
                raise ScannerError(
                    link_refusal_text(
                        target,
                        "ggshield",
                        link.path,
                        "ggshield leaves a path out only through --exclude, whose "
                        "pattern cannot name a path with a * in it exactly, and it "
                        "sends every file it reads to GitGuardian, so it would "
                        "upload the file the link points at. Rename or remove the "
                        "link, or use --exclude-scanners ggshield.",
                    )
                )
            twin = f"{link.name}\n"
            if os.path.lexists(os.path.join(root, *link.parents, twin)):
                raise ScannerError(
                    link_refusal_text(
                        target,
                        "ggshield",
                        link.path,
                        f"a file named {twin!r} sits beside it, and the pattern "
                        "that leaves the link out would leave that file out of the "
                        "scan too, since ggshield's patterns end where a name "
                        "ending in a newline also ends. Rename or remove one of "
                        "them, or use --exclude-scanners ggshield.",
                    )
                )
            arguments.append(f"--exclude={pattern}")
        return arguments

    def _scan_set_names(self, root: Path) -> Tuple[Set[str], List[str]]:
        """The files of the run's scan set below ``root``, as ``/``-joined names below it.

        The list is read as the template reads it for a staged scope
        (``_staged_targets_in_scan_set``): the run's recorded one, or one built from the
        tree when the run recorded none. Each entry is rebased onto the resolved source
        directory and resolved, and kept only when it is below the resolved ``root``, so
        a checkout reached through a link is read as the same tree. An entry that is
        not a file of the tree is dropped, and so is not copied: one outside it (the
        recorded list is read back as it was written, and a lexical comparison read
        ``../outside`` as below the root) and one that ``os.path.relpath`` cannot make
        relative (another drive on Windows, an empty name). Neither is a file ASH could
        send, so neither is recorded.

        An entry that is itself a link is left out before it is resolved: resolving it
        names the file it leads to, and that file is copied under its own name only when
        the scan set keeps it, so a link to a file an ignore file leaves out does not
        carry that file into the copy.

        An entry that cannot be inspected is another case: its link check or its resolve
        raised an ``OSError`` (a permission error, say) or a ``RuntimeError`` (a link
        loop, on the Pythons that raise it from ``resolve``). The scan set says ASH
        scans it and ASH could not tell what it names, so it is not dropped unseen: its
        name is returned beside the names, and ``_files_to_send`` records it as not
        evaluated when it is in the run's scope, which makes the row ``ERROR`` naming
        it. It is kept apart from the entries that are dropped.

        Returns:
            The names of the files of the tree that the scan set holds, and the names of
            the entries that could not be inspected, in the order the scan set lists
            them. An entry that could not be inspected is named by its path below the
            source directory, ``/``-joined, which is how the staged list spells a staged
            file for a source target: the target is the source directory, and a staged
            path is the target with the staged name below it.

        Raises:
            ScanSetUnreadableError: The list could not be read or built. ggshield is not
                started on a guess about what to leave out.
        """
        from automated_security_helper.utils.scan_output_dirs import scan_set_of

        source_text = os.fspath(self._source_dir())
        resolved_source = Path(source_text).resolve()
        resolved_root = Path(root).resolve()
        names: Set[str] = set()
        uninspected: List[str] = []
        dropped = 0
        for entry in scan_set_of(self.context):
            relative: Optional[str] = None
            try:
                relative = os.path.relpath(entry, source_text)
                rebased = resolved_source / relative
                if rebased.is_symlink():
                    # Resolving a link would name the file it leads to, which is
                    # sent under its own name only when the scan set keeps it.
                    continue
                resolved = rebased.resolve()
                names.add(resolved.relative_to(resolved_root).as_posix())
            except ValueError:
                # Not a file of the tree: outside the root, on another drive, or no
                # name at all. ASH has no file to send under such a name, so nothing
                # is recorded for it.
                dropped += 1
            except (OSError, RuntimeError):
                # RuntimeError: a link loop, on the Pythons that raise it from
                # ``resolve``. The scan set says ASH scans this entry and ASH could
                # not tell what it is, so it is returned and not dropped. Only when
                # ``os.path.relpath`` itself failed is there no name to give it.
                if relative is None:
                    dropped += 1
                else:
                    uninspected.append(Path(relative).as_posix())
        if dropped:
            self._plugin_log(
                "Not copied: scan set entries that are not files below the scanned "
                f"directory ({dropped}).",
                level=logging.DEBUG,
            )
        return names, uninspected

    def _files_to_send(
        self, target: Path, target_type: TargetType
    ) -> Optional[List[str]]:
        """The files ggshield may be given, as sorted names below ``target``, or None.

        None means ggshield is given ``target`` itself: it is not a source target, so
        it is the converted one, which ASH wrote and no ignore file applies to. A
        source target is always given a copy of the names returned (``_copy_files``),
        so a file the scan set leaves out, a link and ``.git`` are not on disk where
        ggshield reads, whatever the tree holds:

        * under ``--mode precommit --staged``, the staged files the scan set keeps
          (``_staged_scope_paths``), and no other. Each is read from the working
          tree, which under the pre-commit framework holds the staged content, and
          an untracked file is not among them;
        * otherwise the files of the scan set.

        The list can be empty: nothing is left to send, and the run is graded SKIPPED
        (``scan``), unless a scan set entry in the run's scope could not be inspected
        (``_scan_set_names``). The scope is every file of the scan set for a whole run,
        and the staged files under ``--staged``: an entry that failed and is not staged
        is no file of this run, so it is neither recorded nor a reason to refuse. One in
        the scope is recorded as not evaluated, which makes the row ``ERROR`` naming
        it, and when no file is left to send because of it the run is refused.

        Raises:
            ScanSetUnreadableError: The scan set could not be read.
            ScannerError: No file is left to send and at least one entry in the run's
                scope could not be inspected. ggshield is not started, and the run is
                not graded SKIPPED as one that held no file is.
        """
        if target_type != TargetType.SOURCE:
            return None
        root = Path(target)
        staged = self._staged_scope_paths(root, target_type)
        allowed, uninspected = self._scan_set_names(root)
        names: List[str]
        in_scope: List[str]
        if staged is None:
            names = sorted(allowed)
            in_scope = uninspected
        else:
            # The template drops a staged file the scan set leaves out, but reads a scan
            # set it cannot read as leaving nothing out. The list is read here too, and
            # a list that cannot be read refuses the run, so no staged file is given
            # on a guess about what ASH was told to leave out.
            staged_names = [path.relative_to(root).as_posix() for path in staged]
            names = sorted(name for name in staged_names if name in allowed)
            # The scope is the staged files. An entry that failed is named by its path
            # below the source directory, and a staged path is the target, which is the
            # source directory, with the staged name below it, so one file has one name
            # on both sides.
            is_staged = set(staged_names)
            in_scope = [name for name in uninspected if name in is_staged]
        for name in in_scope:
            self.record_unevaluated_target(name)
        if in_scope:
            self._plugin_log(
                "Not copied: scan set entries that could not be inspected, each "
                f"recorded as not evaluated ({len(in_scope)}).",
                level=logging.WARNING,
            )
        if len(in_scope) < len(uninspected):
            self._plugin_log(
                "Not recorded: scan set entries that could not be inspected and are "
                "not staged, so are not files of this run "
                f"({len(uninspected) - len(in_scope)}).",
                level=logging.DEBUG,
            )
        if not names and in_scope:
            noun = "entry" if len(in_scope) == 1 else "entries"
            raise ScannerError(
                f"Not running ggshield on {escape_controls(root.as_posix())}: "
                f"{len(in_scope)} scan set {noun} could not be inspected and no file "
                "is left to send (ggshield was not started)."
            )
        return names

    def _make_copy_root(self, target: Path) -> Path:
        """A new empty directory for the copy, held for this run, outside the tree.

        It is made in the scanner run's own directory (``empty_tool_directory``): in the
        temporary directory, else in the output directory, and with a warning inside the
        scanned tree when neither can be used. The copy is read and sent with the tree
        in the last case, and in the second it is uploaded with ASH's output when a
        killed run leaves it there, so the run is refused when the directory made is
        inside the scanned tree or the output directory. The paths are compared as they
        really are, and the empty directory is removed first.

        The copies earlier runs left and no process holds are removed before this
        one is made (``_sweep_abandoned_copies``), and the new one is locked
        (``_hold``) until ``_release_copy`` removes it.

        Raises:
            ScannerError: The directory is inside the scanned tree or the output
                directory. ggshield is not started.
        """
        root = Path(target)
        output = getattr(self.context, "output_dir", None)
        places = [("scanned tree", root), ("scanned tree", self._scan_root())]
        if output is not None:
            places.append(("output directory", Path(output)))
        try:
            temp_root: Optional[Path] = Path(os.path.realpath(tempfile.gettempdir()))
        except OSError:
            # No temporary directory to sweep; the directory below is made elsewhere.
            temp_root = None
        if temp_root is not None:
            _sweep_abandoned_copies(
                temp_root,
                older_than=(
                    self._effective_scan_timeout() or _UNBOUNDED_SWEEP_AGE_SECONDS
                ),
                # Never the scan's own directories, whatever they are named.
                keep=[directory for _, directory in places],
            )
        copy_root = Path(empty_tool_directory(COPY_DIR_NAME, context=self.context))
        for label, directory in places:
            if resolves_inside(copy_root, directory):
                try:
                    os.rmdir(copy_root)
                except OSError:
                    pass
                raise ScannerError(
                    f"Not running ggshield on {root.as_posix()}: the copy of the files "
                    f"it would send would be made in '{copy_root.as_posix()}', inside "
                    f"the {label} '{Path(directory).as_posix()}', because no private "
                    "directory outside the scanned tree and the output directory is "
                    "available. A copy there is read and sent with the tree, or "
                    "uploaded with ASH's output when a killed run leaves it. Set "
                    "TMPDIR to a directory outside both that only this account can "
                    "write (ggshield was not started)."
                )
        self._copy_root = copy_root
        self._copy_lock = _hold(copy_root)
        return copy_root

    def _copy_files(self, target: Path, names: Sequence[str]) -> Optional[Path]:
        """Copy the files ``names`` of ``target`` into a new directory and return it.

        The directory is made outside the scanned tree and the output directory
        (``_make_copy_root``), and is removed when the run ends (``_release_copy``).
        Each file is read through ``open_in_scanned_tree``, which refuses a link and a
        file that is not regular, and the copy holds the same names below its root, so
        a report's locations map back to the tree's. A link is left out without a record
        (the file it leads to is copied under its own name when it is in ``names``);
        any other file that cannot be copied is recorded as not evaluated, which makes
        the row ``ERROR`` naming it.

        Returns:
            The copy, or None when no file is left to send: ``names`` is empty or holds
            only links, and no file was refused or failed to copy. Nothing is made for
            an empty ``names``.

        Raises:
            ScannerError: The copy could not be written, or it could not be made in a
                place outside the tree, or at least one file was refused or failed to
                copy and none could be copied. ggshield is not started on a partial tree.
        """
        root = Path(target)
        if not names:
            return None
        copy_root = self._make_copy_root(root)
        copied = refused = 0
        for name in names:
            parts = PurePosixPath(name).parts
            try:
                source = open_in_scanned_tree(
                    root.joinpath(*parts), root, allow_hardlinks=True
                )
            except TreeInputRefused as refusal:
                if refusal.reason != REASON_SYMLINK:
                    self.record_unevaluated_target(name)
                    refused += 1
                continue
            except OSError:
                self.record_unevaluated_target(name)
                refused += 1
                continue
            destination = copy_root.joinpath(*parts)
            with source:
                try:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with open_for_write_bytes(destination) as handle:
                        unreadable = _copy_stream(source, handle)
                except OSError as error:
                    raise ScannerError(
                        "Not running ggshield: ASH could not write its copy of the "
                        f"files to send ({error.strerror or type(error).__name__}), "
                        "so ggshield was not run on a partial tree (ggshield was not "
                        "started)."
                    ) from error
            if unreadable:
                destination.unlink(missing_ok=True)
                self.record_unevaluated_target(name)
                refused += 1
                continue
            copied += 1
        if not copied:
            if refused:
                raise ScannerError(
                    f"Not running ggshield on {root.as_posix()}: no file is left to "
                    "send. Every file in the scan set, or every staged file, is left "
                    "out or could not be copied (ggshield was not started)."
                )
            return None
        return copy_root

    def _build_arguments(
        self,
        target: Path,
        results_file: Path,
        config_file: Path,
        exclusions: Sequence[str] = (),
        scan_path: Path | None = None,
    ) -> List[str]:
        """The full ggshield argv for one target; the scan path follows ``--``.

        ``config_file`` is the empty file ``-c`` names, and ``-c`` and
        ``--no-check-for-updates`` are options of ggshield itself, so they come before
        the subcommands. ``exclusions`` are the ``--exclude`` arguments
        ``_link_exclusions`` made; they belong to ``path``, so they go before ``--``,
        after which every word is a path. ``scan_path`` is the directory ggshield is
        given in place of ``target``: the copy ``_copy_files`` made.
        """
        return [
            self.command or _COMMAND,
            "-c",
            Path(config_file).as_posix(),
            "--no-check-for-updates",
            *self.subcommands,
            "--recursive",
            "--yes",
            "--all-secrets",
            "--format=sarif",
            f"--output={results_file.as_posix()}",
            *exclusions,
            "--",
            Path(scan_path if scan_path is not None else target).absolute().as_posix(),
        ]

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        if self.results_dir is None:
            raise ScannerError("GgshieldScanner has no results directory")
        # A refusal leaves no directory of an earlier target to be handed to the run.
        self._working_dir = None
        self._sent_root = None
        # The two refusals that take no walk come first, then the directory ggshield
        # runs in, then what ggshield is given: a copy of the files ASH may send for a
        # source target, which holds no link, or the converted target itself, with the
        # walk for its links. The ignore paths are the ones that keep a file from being
        # uploaded, which ``--ignore-suppressions`` does not lift.
        self._refuse_upload_of_output_dir(target)
        self._refuse_upload_of_ignored_paths(
            self._upload_ignore_paths(global_ignore_paths)
        )
        working_dir = self._new_working_dir(target)
        names = self._files_to_send(target, target_type)
        if names is None:
            exclusions = self._link_exclusions(target)
            scan_path = Path(target)
        else:
            earlier_output_refusal = earlier_output_upload_refusal(
                target,
                names,
                output_dir=getattr(self.context, "output_dir", None),
                workspace_output_dir=getattr(
                    self.context, "workspace_output_dir", None
                ),
                tool="ggshield",
                service="GitGuardian",
            )
            if earlier_output_refusal is not None:
                raise ScannerError(earlier_output_refusal)
            exclusions = []
            copied = self._copy_files(target, names)
            if copied is None:
                raise self._nothing_to_send_stop(target_type)
            scan_path = copied
        config_file = empty_tool_config(EMPTY_CONFIG_NAME, "", context=self.context)
        results_file = (
            Path(self.results_dir).absolute().joinpath(target_type, "ggshield.sarif")
        )
        results_file.parent.mkdir(exist_ok=True, parents=True)
        # A report left by an earlier run must not be read as this run's.
        results_file.unlink(missing_ok=True)
        final_args = self._build_arguments(
            target, results_file, config_file, exclusions, scan_path
        )
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        self._working_dir = working_dir
        # The report's locations are made relative to the directory ggshield was
        # given, which is the copy and not the target when it was given a copy.
        self._sent_root = scan_path if names is not None else None
        return final_args, results_file, ggshield_environment(snapshot_environ())

    def _nothing_to_send_stop(self, target_type: TargetType) -> ScannerError:
        """The error that stops a run with no file left to send, for ``scan`` to read.

        ``_execute_scan`` has to raise to stop the template before ggshield starts, and
        the template wraps whatever it is given into a failure. ``_nothing_to_send``
        tells ``scan`` that this one is not: nothing was evaluated and no file failed to
        be, so the row is SKIPPED with this reason, as snyk-code's is for the same case.
        A run in which a file was refused or could not be copied, or a scan set entry
        in the run's scope could not be inspected, never gets here.
        """
        reason = (
            f"{self.__class__.__name__} was skipped: no file is left to send, because "
            "the run's scan set (under --staged, the staged files it keeps) holds no "
            "regular file"
        )
        self._nothing_to_send = True
        self._nothing_scanned_reason = reason
        self._plugin_log(
            f"{reason}. Not running ggshield on {target_type}.",
            target_type=target_type,
            level=logging.INFO,
        )
        return ScannerError(reason)

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: Any | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """The template's scan, with the copy released at its end and an empty run SKIPPED.

        The copy of the files ASH may send (``_copy_files``) is removed when the scan
        ends, however it ends, and the lock that marks it in use is let go
        (``_release_copy``). A run that attempted nothing records
        ``targets_attempted = 0``, which the executor grades SKIPPED and not PASSED for
        a tool that never ran, as it does snyk-code's. That is a run with no file left
        to send (``_nothing_to_send_stop``), and one the template skips under
        ``--staged`` because no staged file is left to scan.
        """
        # No claim until this target's run makes one, and nothing carried over from the
        # target the instance scanned before: it scans the source and then the
        # converted target.
        self.targets_attempted = None
        self._nothing_scanned_reason = None
        self._nothing_to_send = False
        try:
            try:
                result = super().scan(
                    target, target_type, global_ignore_paths, config, *args, **kwargs
                )
            except ScannerError:
                if not self._nothing_to_send:
                    raise
                # ggshield was not started and nothing failed: the template ended the
                # timing as it does for a failure, and the row is not one.
                self._post_scan(target=target, target_type=target_type)
                result = True
            if self._nothing_scanned_reason is not None:
                self.targets_attempted = 0
            return result
        finally:
            self._release_copy()

    def _release_copy(self) -> None:
        """Remove the copy this run made, then let go of the lock that marked it in use.

        The copy goes first, while the lock still says it is in use, so another run's
        sweep never finds it half removed and unheld. Run when ``scan`` ends: left to
        the end of the scanner run's directory, or of the process, a full copy of the
        files would outlive the scan that needed it.
        """
        copy, self._copy_root = self._copy_root, None
        held, self._copy_lock = self._copy_lock, None
        self._sent_root = None
        if copy is not None:
            shutil.rmtree(copy, ignore_errors=True)
        if held is not None:
            os.close(held)

    def _inject_invocation(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
        success_codes: Optional[Set[int]] = None,
    ) -> None:
        """Record the directory that was scanned, not the copy removed when the run ends.

        The argument list ggshield ran with ends in the copy's path. The invocation
        the result keeps would then name a directory that is gone, and a report
        that read as a scan of a temporary directory the target never was.
        """
        if self._sent_root is not None:
            sent = Path(self._sent_root).absolute().as_posix()
            scanned = Path(target).absolute().as_posix()
            final_args = [scanned if arg == sent else arg for arg in final_args]
        super()._inject_invocation(sarif_report, final_args, target, success_codes)

    def _process_command_response(self, response: Dict[str, Any]) -> None:
        """Count the exit code and keep ggshield's stderr out of ``self.errors``."""
        super()._process_command_response(
            {key: value for key, value in response.items() if key != "stderr"}
        )

    def _describe_scan_failure(
        self,
        exc: Exception,
        results_file: Optional[Path],
        tool_started: bool = True,
    ) -> str:
        """The failure, the exit code's meaning and where the log is; no log text."""
        detail = f"{self.__class__.__name__} scan failed: {exc}"
        if not tool_started or results_file is None:
            return f"{detail} (ggshield was not started)"
        log_path = Path(results_file).parent / f"{self.__class__.__name__}.stderr.log"
        if self.scan_could_not_stop is not None:
            # No code was returned: ggshield may still be running, and the code the
            # timeout recorded is not one it returned.
            return (
                f"{detail} (no exit code: ASH could not stop ggshield). "
                f"ggshield's log is not quoted here; see {log_path.as_posix()}"
            )
        meaning = _EXIT_CODE_MEANINGS.get(self.exit_code)  # type: ignore[arg-type]
        said = f" ({meaning})" if meaning else ""
        return (
            f"{detail} (exit code {self.exit_code}{said}; accepted codes are "
            f"{sorted(self.success_exit_codes)}). ggshield's log is not quoted "
            f"here; see {log_path.as_posix()}"
        )

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse a run that ended with a code ggshield does not use for success."""
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"ggshield exited {self.exit_code}; it exits 0 when it finds nothing "
                f"and {FOUND_PROBLEMS_EXIT_CODE} when it finds secrets, so this run "
                "failed"
            )
        return super()._read_results_file(results_file)

    # ------------------------------------------------------------------
    # The report
    # ------------------------------------------------------------------

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
    ) -> SarifReport:
        """Rate every result CRITICAL, make locations source-relative, drop empties."""
        # ggshield names each file below the directory it was given, the target or
        # the copy of the files ASH may send (``_sent_root``).
        scanned = self._sent_root if self._sent_root is not None else target
        for result in sarif_report.get_all_results():
            # See "Severity" in the module docstring.
            result.level = Level.error
            result.kind = Kind.fail

            tags = list(getattr(result.properties, "tags", None) or [])
            for tag in ("secret", "security"):
                if tag not in tags:
                    tags.append(tag)
            if result.properties is None:
                result.properties = PropertyBag(tags=tags)
            else:
                result.properties.tags = tags
            setattr(result.properties, "issue_severity", "CRITICAL")  # noqa: B010

            # relatedLocations holds one entry per match, with the same absolute
            # file:// URI; the flat row reads their URIs as the finding's references,
            # so they are made source-relative like the primary location.
            for location in [
                *(result.locations or []),
                *(result.relatedLocations or []),
            ]:
                physical = location.physicalLocation
                if physical is None:
                    continue
                artifact = physical.root.artifactLocation
                if artifact is not None and artifact.uri:
                    artifact.uri = _relative_uri(artifact.uri, scanned)
                region = physical.root.region
                snippet = region.snippet if region else None
                if snippet is not None and snippet.text not in (None, REDACTED):
                    snippet.text = REDACTED

            fingerprints = result.partialFingerprints
            if fingerprints:
                kept = {k: v for k, v in fingerprints.items() if v not in ("", None)}
                result.partialFingerprints = kept or None
        return sarif_report


__all__ = [
    "API_KEY_ENV",
    "COPY_DIR_NAME",
    "DONT_LOAD_ENV",
    "EMPTY_CONFIG_NAME",
    "GGSHIELD_DEFAULT_VERSION_CONSTRAINT",
    "GgshieldScanner",
    "GgshieldScannerConfig",
    "GgshieldScannerConfigOptions",
    "WORKING_DIR_NAME",
    "ggshield_environment",
    "link_exclusion_pattern",
]
