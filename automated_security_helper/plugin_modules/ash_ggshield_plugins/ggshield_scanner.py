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
  that has ``global_settings.ignore_paths`` set. The files ggshield is given are
  those of ASH's scan set (see "What ggshield is given"), which the ignore paths do
  not narrow: ASH applies them to the findings after the scan, so a file under one
  would be uploaded all the same.
* The refusal for the output directory exists because ggshield would upload it with
  the rest of the tree. It compares the target with this run's output directory
  only: an earlier run's ``.ash/ash_output`` left in the tree, with this run's output
  directory elsewhere, does not refuse the run.

What ggshield is given
----------------------
ggshield is given the scanned tree itself when the tree holds nothing ASH leaves
out. Otherwise it is given a copy of the files ASH may send, in a new directory
outside the tree, and the paths in its report are mapped back to the tree's
(``_files_to_send``, ``_copy_files``). ``.git`` is not counted as a file left out:
ggshield skips it by its own defaults, as "What is scanned" in the page says.

* Whole run: the files of the run's scan set, so a file that a ``.gitignore`` or
  ``.ignore`` file leaves out is not copied. The tree is handed over as it is when
  every file in it is in that set.
* ``--mode precommit --staged``: the staged files the scan set keeps, and no
  other. An unstaged edit and an untracked file are not copied, and nor is a
  staged file the scan set leaves out (an ignored file added by force). When none
  is left, ggshield is not started.
* The converted target is not copied: ASH wrote it, and no ignore file applies to
  it.
* A copy holds regular files. A link is never copied: the file it leads to is
  copied under its own name when the scan set keeps it. A file that cannot be read
  (``open_in_scanned_tree`` refuses a file that is not regular, or that it cannot
  open) is not copied and is recorded as not evaluated, which makes the row
  ``ERROR`` naming it. If the copy cannot be written the run is refused, so
  ggshield never scans part of the tree and reports it complete.
* The copy is made in the scanner run's own directory (``utils/tool_config_dir``),
  which the sandbox lets ggshield read and which is removed when the run ends.

What ASH runs
-------------
::

    ggshield -c <empty config file> --no-check-for-updates
        secret scan path --recursive --yes --all-secrets
        --format=sarif --output=<results>/<target_type>/ggshield.sarif
        [--exclude=//<link path>]...
        -- <absolute scan path>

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
* ``--exclude=//<path>``: one for each link to a file that leaves the target, and
  for nothing else (see "Links leaving the tree").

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
Off Windows, ggshield reads a link to a file and sends what it leads to, and enters no
link to a directory. ``--exclude`` names a link exactly, so ASH passes one for each
link to a file, and refuses a target only when a pattern cannot be written. On Windows
neither holds, and ASH refuses a target that holds any link leaving it (see below).
This is a reading of ggshield 1.56.1 (commit 4cccd600fd3890a7aba07fd0a45e483f3099fe70)
and of CPython, not a run of the tool, and nothing here was run on Windows. Paths are
in ggshield unless named.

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
from pathlib import Path, PurePosixPath
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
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
from automated_security_helper.utils.link_exclusions import (
    link_refusal_text,
    links_leaving_target,
    walked_files,
)
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import open_for_write_bytes
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scanned_tree import (
    REASON_SYMLINK,
    TreeInputRefused,
    open_in_scanned_tree,
    resolves_inside,
)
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

#: The name of the new directory that holds the copy of the files ggshield is given,
#: when it is not given the scanned tree itself. See "What ggshield is given" in the
#: module docstring.
COPY_DIR_NAME = "ash-ggshield-scan"

#: How many bytes one read of a file being copied asks for.
_COPY_CHUNK_BYTES = 1024 * 1024

#: The directory ggshield skips by its own defaults, in every tree, so a tree that
#: holds one is not read as holding files ASH left out. See "What is scanned" in the
#: ggshield page.
_SKIPPED_BY_GGSHIELD = ".git"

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
    """Copy ``source`` to ``destination``; False when reading the source failed.

    A failed read leaves the file out of the copy; a failed write is raised to the
    caller, which refuses the run.
    """
    while True:
        try:
            chunk = source.read(_COPY_CHUNK_BYTES)
        except OSError:
            return False
        if not chunk:
            return True
        destination.write(chunk)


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
        """None: ggshield walks the target itself and ASH cannot tell what it reads."""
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

    def _scan_set_names(self, root: Path) -> Set[str]:
        """The files of the run's scan set below ``root``, as ``/``-joined names below it.

        The list is read as the template reads it for a staged scope
        (``_staged_targets_in_scan_set``): the run's recorded one, or one built from the
        tree when the run recorded none. Each entry is rebased onto the resolved source
        directory and compared with the resolved ``root``, so a checkout reached through
        a link is read as the same tree.

        Raises:
            ScanSetUnreadableError: The list could not be read or built. ggshield is not
                started on a guess about what to leave out.
        """
        from automated_security_helper.utils.scan_output_dirs import scan_set_of

        source_text = os.fspath(self._source_dir())
        resolved_source = Path(source_text).resolve()
        resolved_root = Path(root).resolve()
        names: Set[str] = set()
        for entry in scan_set_of(self.context):
            candidate = resolved_source / os.path.relpath(entry, source_text)
            try:
                names.add(candidate.relative_to(resolved_root).as_posix())
            except ValueError:
                continue
        return names

    @staticmethod
    def _holds_files_outside(root: Path, allowed: Set[str]) -> bool:
        """Whether ``root`` holds a file that is not in ``allowed``, which ggshield would read.

        The walk is the one the tree-walking tools make (``walked_files``), which
        enters no link to a directory and reads no ignore file. ``.git`` is not counted,
        wherever it is (``_SKIPPED_BY_GGSHIELD``), and neither is a link: ggshield reaches
        a link only by a path ``--exclude`` can name (``_link_exclusions``), and what a
        link leads to is judged under its own name.
        """
        files, _ = walked_files(root)
        for name in files:
            if name in allowed:
                continue
            if _SKIPPED_BY_GGSHIELD in PurePosixPath(name).parts:
                continue
            if os.path.islink(os.path.join(root, *PurePosixPath(name).parts)):
                continue
            return True
        return False

    def _files_to_send(
        self, target: Path, target_type: TargetType
    ) -> Optional[List[str]]:
        """The files ggshield may be given, as sorted names below ``target``, or None.

        None means ggshield is given ``target`` itself: it is the converted target, which
        ASH wrote and no ignore file applies to, or a source tree in which every file is
        in the run's scan set. Otherwise it is given a copy of the names returned
        (``_copy_files``), so a file the scan set leaves out is not on disk where it
        reads:

        * under ``--mode precommit --staged``, the staged files the scan set keeps
          (``_staged_scope_paths``), and no other: not an unstaged edit, not an
          untracked file;
        * otherwise the files of the scan set, when the tree holds a file outside it.

        Raises:
            ScanSetUnreadableError: The scan set could not be read.
        """
        if target_type != TargetType.SOURCE:
            return None
        root = Path(target)
        staged = self._staged_scope_paths(root, target_type)
        allowed = self._scan_set_names(root)
        if staged is not None:
            # The template drops a staged file the scan set leaves out, but reads a scan
            # set it cannot read as leaving nothing out. The list is read here too, and
            # a list that cannot be read refuses the run, so no staged file is given
            # on a guess about what ASH was told to leave out.
            return sorted(
                name
                for name in (path.relative_to(root).as_posix() for path in staged)
                if name in allowed
            )
        if not self._holds_files_outside(root, allowed):
            return None
        return sorted(allowed)

    def _copy_files(self, target: Path, names: Sequence[str]) -> Path:
        """Copy the files ``names`` of ``target`` into a new directory and return it.

        The directory is made in the scanner run's own directory
        (``empty_tool_directory``), outside the scanned tree, and is removed when the
        run ends. Each file is read through ``open_in_scanned_tree``, which refuses a
        link and a file that is not regular, and the copy holds the same names below its
        root, so a report's locations map back to the tree's. A link is left out without
        a record (the file it leads to is copied under its own name when it is in
        ``names``); any other file that cannot be copied is recorded as not evaluated,
        which makes the row ``ERROR`` naming it.

        Raises:
            ScannerError: The copy could not be written, or none of the files could be
                copied. ggshield is not started on a partial tree.
        """
        root = Path(target)
        copy_root = Path(empty_tool_directory(COPY_DIR_NAME, context=self.context))
        copied = 0
        for name in names:
            parts = PurePosixPath(name).parts
            try:
                source = open_in_scanned_tree(
                    root.joinpath(*parts), root, allow_hardlinks=True
                )
            except TreeInputRefused as refusal:
                if refusal.reason != REASON_SYMLINK:
                    self.record_unevaluated_target(name)
                continue
            except OSError:
                self.record_unevaluated_target(name)
                continue
            destination = copy_root.joinpath(*parts)
            with source:
                try:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with open_for_write_bytes(destination) as handle:
                        readable = _copy_stream(source, handle)
                except OSError as error:
                    raise ScannerError(
                        "Not running ggshield: ASH could not write its copy of the "
                        f"files to send ({error.strerror or type(error).__name__}), "
                        "so ggshield was not run on a partial tree (ggshield was not "
                        "started)."
                    ) from error
            if not readable:
                destination.unlink(missing_ok=True)
                self.record_unevaluated_target(name)
                continue
            copied += 1
        if not copied:
            raise ScannerError(
                f"Not running ggshield on {root.as_posix()}: no file is left to "
                "send. Every file in the scan set, or every staged file, is left "
                "out or could not be copied (ggshield was not started)."
            )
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
        # runs in, then what ggshield is given: the target, with the walk for its
        # links, or a copy of the files ASH may send, which holds no link.
        self._refuse_upload_of_output_dir(target)
        self._refuse_upload_of_ignored_paths(global_ignore_paths)
        working_dir = self._new_working_dir(target)
        names = self._files_to_send(target, target_type)
        if names is None:
            exclusions = self._link_exclusions(target)
            scan_path = Path(target)
        else:
            exclusions = []
            scan_path = self._copy_files(target, names)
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
