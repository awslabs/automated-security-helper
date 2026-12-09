# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""DependencyCheckScanner: OWASP Dependency-Check as a community scanner plugin.

What it runs
------------
``dependency-check`` (https://github.com/dependency-check/DependencyCheck, Apache-2.0)
over the scan target. It identifies third-party libraries (Java and .NET archives and
npm files) and reports the known vulnerabilities, mostly from the NVD, that match them.
ASH leaves the tool's experimental analyzers off (see Invocation), so it reads neither
``requirements.txt`` nor ``go.mod``, and it does not resolve the dependencies a
standalone ``pom.xml`` declares. It also turns off the analyzers that start a program
of their own and the MSBuild analyzer (see Invocation), so it does not audit
``yarn.lock``, pnpm lock files or ``Gemfile.lock``, does not run the assembly analyzer
over ``.dll`` and ``.exe`` files, and does not read ``.csproj`` or ``.vbproj`` files.
It is a Java program: a Java runtime must be installed. The plugin is off until its
module is listed in ``ash_plugin_modules``.

This is the template scan flow (as betterleaks): ``_execute_scan`` builds the argv
and the report path, the base ``scan()`` runs the tool and reads the report. The
tool writes one SARIF file, so no second pass or own ``scan()`` is needed.

What was read, not measured
---------------------------
The flags and the report shape below come from the tool's documentation and source
at release v13.0.0, not from a run on a host with Java (none was available when
this plugin was written):

* CLI arguments: https://dependency-check.github.io/DependencyCheck/dependency-check-cli/arguments.html
* ``cli/src/main/java/org/owasp/dependencycheck/CliParser.java``: the parser is
  commons-cli's ``DefaultParser``, so ``--flag=value`` and ``--`` work; the
  ``--format`` values include ``SARIF``.
* ``core/.../reporting/ReportGenerator.java``: with ``--format=SARIF`` and an
  ``--out`` directory the report is ``<out>/dependency-check-report.sarif``.
* ``core/src/main/resources/templates/sarifReport.vsl``: the SARIF template.
* ``cli/.../App.java``: the exit codes.

Invocation
----------
Every option is one ``--flag=value`` token. The scan path is ``--scan=<path>``,
because ``--scan`` takes its value and has no ``--`` form; the ``=`` keeps a path
that starts with ``-`` from being read as a flag. The run starts in the source
directory and the source target is ``.``.

* ``--format=SARIF`` and ``--out=<dir>``: the report.
* ``--disableOssIndex``: OSS Index sends package coordinates to a third party and
  needs an account; the NVD data is what ASH relies on.
* ``--disableMSBuild``: the MSBuild project analyzer is on by default. For each
  ``.csproj`` and ``.vbproj`` file it looks for ``Directory.Build.props`` and
  ``Directory.Packages.props`` in the file's directory and in every parent directory up
  to the filesystem root, and follows the relative ``<Import>`` paths it finds in them
  (Dependency-Check v13.0.0,
  core/src/main/java/org/owasp/dependencycheck/analyzer/MSBuildProjectAnalyzer.java:253-258,
  :302-307, :320). That search reads above the scan root and ASH cannot bound it, so
  the analyzer is off, and .NET project files (``.csproj`` and ``.vbproj``) are not
  analyzed.
* ``--disableYarnAudit``, ``--disablePnpmAudit``, ``--disableBundleAudit``,
  ``--disableMixAudit``, ``--disableGolangMod`` and ``--disableAssembly``:
  dependency-check starts none of ``yarn``, ``pnpm``, ``bundle-audit``, ``mix_audit``,
  ``go`` and ``dotnet``, the programs those six analyzers run. The six start a program
  of their own, and they are the only analyzers that do (Dependency-Check v13.0.0, the
  ``ProcessBuilder`` calls under
  core/src/main/java/org/owasp/dependencycheck/analyzer/). ASH runs the tool from the
  source directory, so the tool's working directory, named below, is the source
  directory:

  - ``YarnAuditAnalyzer``: ``yarn --version`` in the tool's working directory, then
    ``yarn audit`` (``yarn npm audit`` from yarn 2) in the directory of each
    ``yarn.lock``. On by default.
  - ``PnpmAuditAnalyzer``: ``pnpm --help`` in the tool's working directory, then
    ``pnpm audit`` in the directory of each pnpm lock file. On by default.
  - ``RubyBundleAuditAnalyzer``: ``bundle-audit version`` in the tool's temporary
    directory, then ``bundle-audit check`` in the directory of each ``Gemfile.lock``.
    On by default.
  - ``ElixirMixAuditAnalyzer``: ``mix_audit --version`` in the tool's temporary
    directory, then ``mix_audit`` in the directory of each ``mix.lock``. Experimental.
  - ``GolangModAnalyzer``: ``go mod edit`` in the tool's temporary directory, then
    ``go list -json -m -mod=readonly all`` in the directory of each ``go.mod``.
    Experimental.
  - ``AssemblyAnalyzer``: ``dotnet --info`` (only when no dotnet path is set), then
    ``dotnet`` on the tool's GrokAssembly helper, once on its own and then over each
    ``.dll`` and ``.exe``, all in the tool's working directory. On by default.

  Each of those programs reads its settings and project files from the scanned
  directory, and ASH cannot bound what they ask of it, so the six analyzers are off. The
  two experimental ones are off in the tool until ``--enableExperimental``, which ASH
  never passes; their flags are passed anyway, so a change to that default cannot turn
  them on. The yarn audit, pnpm audit and Bundler audit analyzers, which audit
  ``yarn.lock``, pnpm lock files and ``Gemfile.lock``, and the assembly analyzer, which
  analyzes ``.dll`` and ``.exe`` files, are among the six, so those audits and that
  analysis do not run. NodeAudit stays on, and ``--disableNodeAudit`` is never passed:
  it starts no program, and its request is listed under Sends. The other analyzers keep
  the tool's defaults.
* ``--exclude=**/<dir>/**``: ASH's own output directory when it is inside the
  target, so the converted copies ASH writes there are not analyzed. Where git lists
  a file the repository committed under it, only ASH's own directories in it that hold
  no committed file are excluded, and the committed file is analyzed like any other.
* ``--propertyfile=<file>``: only when ``NVD_API_KEY`` is set. The key goes in a
  mode 0600 properties file (``nvd.api.key``, the key ``dependencycheck.properties``
  declares) in a directory that is removed with the run, never on the argv, which
  is logged and visible in the process table.

Never passed: ``--failOnCVSS`` (ASH rates the findings), ``--noupdate`` (an online
run must refresh the database), ``--purge``, ``--updateonly``, ``--suppression``
and ``--hints`` (they read files or URLs the tree could name), and ``--symLink`` (the
walk would then follow every link; see "Links leaving the tree"). ``--enableExperimental``
is never passed either, so the tool's experimental analyzers, the Python and Go ones
among them, stay off.

Severity
--------
Every result the tool writes has ``"level": "warning"``, whatever the CVSS score. The
rule the result points at carries ``security-severity`` (the CVSS v3 or v4 base
score) and, for a v2-only entry, ``cvssv2_severity``. ASH rates each result from its
rule, and sets the SARIF level to agree:

====================  ================  ============
CVSS score            issue_severity    SARIF level
====================  ================  ============
9.0 to 10.0           CRITICAL          error
7.0 to 8.9            HIGH              error
4.0 to 6.9            MEDIUM            warning
0.1 to 3.9            LOW               note
0.0                   INFO              note
====================  ================  ============

With no v3/v4 score, the CVSS v2 severity names the rating (HIGH, MEDIUM, LOW). With
neither, the result is MEDIUM / warning: the level the tool itself wrote.

Exit status
-----------
Without ``--failOnCVSS`` the tool exits 0 whether or not it found anything. Other
codes are failures (App.java): 1 and 2 are argument errors, 4 a bad properties file,
11 a database error, 12 a report error, 13 a fatal analysis error, 14 a non-fatal
analysis error (the report is written, but an analyzer did not finish). Only 0
succeeds, so a report beside a 14 is not read as a complete scan.

Sends
-----
What follows is read from the tool's v13.0.0 source. It was not measured: no run was
captured on a host with Java, and the tool's traffic was not observed.

ASH turns off four of the tool's sends:

* Telemetry. Unless ``SCARF_NO_ANALYTICS`` or ``DO_NOT_TRACK`` is ``true`` in its
  environment, the tool makes a call to ``https://dependency-check.gateway.scarf.sh/scan/``
  (Dependency-Check v13.0.0,
  utils/src/main/java/org/owasp/dependencycheck/utils/scarf/TelemetryCollector.java:37,
  :54-61, called at cli/src/main/java/org/owasp/dependencycheck/App.java:197).
  ``dependency_check_environment`` sets both to ``true`` whatever the operator's
  environment holds, and ``sandbox_requirements.env_names`` names them so the sandbox
  passes them on.
* OSS Index, by ``--disableOssIndex`` (see Invocation).
* The yarn audit request, by ``--disableYarnAudit`` (see Invocation): the analyzer
  asks the package registry about the packages in a ``yarn.lock``
  (YarnAuditAnalyzer.java:260-271, in the same directory as NodeAuditAnalyzer.java).
* The pnpm audit request, by ``--disablePnpmAudit`` (see Invocation): the analyzer
  asks the package registry about the packages in a pnpm lock file
  (PnpmAuditAnalyzer.java:215-216).

The MSBuild search above the scan root is a read, not a send, and is off too, by
``--disableMSBuild`` (see Invocation). So are the other four analyzers that start a
program; what their programs would fetch is not counted above.

The other sends stay on. They run whenever the module is loaded, which only the operator
can do: a config file in the scanned tree or any git checkout, or one a client
delivers, cannot add it (config/plugin_module_trust.py), and a client's runtime
override cannot touch ``/scanners/dependency-check/**``.

* The vulnerability data. The tool updates its database before any analyzer runs, and
  ASH passes neither ``--noupdate`` nor ``--data`` (see Offline).
* The Maven Central lookups. The central analyzer is on by default
  (``analyzer.central.enabled=true`` in the tool's ``dependencycheck.properties``).
  What a lookup carries was not read.
* The npm audit request. For a ``package-lock.json``, the NodeAudit analyzer sends a
  payload built from it and the ``package.json`` beside it to
  ``https://registry.npmjs.org/-/npm/v1/security/audits``
  (core/src/main/java/org/owasp/dependencycheck/analyzer/NodeAuditAnalyzer.java:187-191).

Links leaving the tree
----------------------
The tool's walk reaches no link, but some of its analyzers open paths they build, and
``_refuse_links_leaving`` refuses a target holding a link at one of those, naming the
link, before the tool starts. This is a reading of the v13.0.0 source
(dependency-check/DependencyCheck, commit 4aacdb10707fe88a55b873dd8f7235ad4ad3555f)
and of Apache Ant 1.10.17, not a run of the tool. Paths are in the CLI and core
modules unless named.

* The walk is Ant's ``DirectoryScanner``. ``--symLink`` defaults to 0 and ASH never
  passes it, so the walk follows no link (``cli/.../App.java`` L408-411,
  ``CliParser.java`` L619-622): Ant drops every entry that is a link, to a file, to a
  directory or dangling, from the listing before the include test (Ant
  ``DirectoryScanner.java`` L1223-1229), and only a listed file reaches the engine
  (``App.java`` L271 and L420-423). ``--exclude`` is the only control over the walk, and
  ASH gives it its own output directories only.
* Some analyzers open paths of their own, and no option reaches them (``--symLink``
  reaches only the walk, ``App.java`` L268). For a walked ``package-lock.json``,
  ``npm-shrinkwrap.json`` or ``package.json``, the npm package analyzer requires
  ``node_modules`` to be a directory, which a link to one is, and reads
  ``node_modules/<name>/package.json`` for each package
  (``analyzer/NodePackageAnalyzer.java`` L251-252, L374, L387 and L434). The npm audit
  analyzer reads the ``package.json`` beside a walked ``package-lock.json`` and sends a
  payload built from it to the npm audit service (``NodeAuditAnalyzer.java`` L143,
  L179 and L187-191). The yarn audit analyzer reads the one beside a walked
  ``yarn.lock`` (``YarnAuditAnalyzer.java`` L321), and the pnpm audit analyzer runs
  ``pnpm audit`` in the directory of a walked ``pnpm-lock.yaml``
  (``PnpmAuditAnalyzer.java`` L215-216). The first three are on by default
  (``dependencycheck.properties`` L106-108), and so is the pnpm one (L109). ASH turns
  the yarn audit and pnpm audit analyzers off (see Invocation). The names these
  analyzers look up (``package.json``, ``node_modules`` and the lock file names) are
  compared without regard to case, since a case-insensitive volume opens
  ``PACKAGE.JSON`` or ``Node_Modules`` for them.
* The npm package analyzer also joins each key of a lock file's ``packages`` object to
  the directory holding the lock and reads the ``package.json`` there
  (``NodePackageAnalyzer.java`` L369-372), so a key reaches whatever path it names: with
  a ``..`` segment, through a link anywhere in the path, or at a ``package.json`` that
  is itself a link. For a lock of ``lockfileVersion`` below 2 it joins each name in the
  ``dependencies`` object to ``node_modules`` below that directory (L374). The source
  was not read for whether it also follows the names a package lists under its own
  ``dependencies``, so ASH judges those as packages nested under that package's
  ``node_modules``, and judges the names of every lock whatever its version. The npm
  analyzers refuse a file whose canonical path holds ``/node_modules/`` or
  ``/bower_components/`` (``AbstractNpmAnalyzer.java`` L129-131), so a lock below one
  is not read.
* Those analyzers open the paths they build through any link to a directory inside the
  tree: the operating system follows it, and the analyzers do not look at what is on
  the way. So a link leaving the tree in a directory that a link inside the tree leads
  to is read under the name of that link as well. With ``web/node_modules`` leading to
  ``vendor_nm``, the link ``vendor_nm/left-pad`` is read as
  ``web/node_modules/left-pad``. ``_refuse_links_leaving`` puts each link to the rule
  below at every path an analyzer can build to it (``through_directory_links``). That
  holds under ASH's own output directory as well: ``--exclude`` keeps the walk out of
  it, so no analyzer is given a path there, but an analyzer opens a path it builds
  through a link outside it. With ``web/node_modules`` leading to
  ``.ash/ash_output/nm``, the link ``.ash/ash_output/nm/left-pad`` is read as
  ``web/node_modules/left-pad``. A link there is not put to the rule at its own path,
  which no analyzer opens.

A link leaving the target is therefore refused when it is a ``package.json`` beside a
regular ``package-lock.json``, ``npm-shrinkwrap.json``, ``yarn.lock`` or
``pnpm-lock.yaml``; or when it leads to a directory and is named ``node_modules``,
``node_modules/<name>`` or ``node_modules/@<scope>/<name>``, or is the ``package.json``
inside one of those packages, below a directory that holds a regular ``package.json``
or npm lock file. ``yarn.lock`` and ``pnpm-lock.yaml`` stay in the list although ASH
turns off the analyzers that read them, because the source was not read for what the
tool's other analyzers open beside a file (see Not covered). Every other link is left
alone, since the walk never reaches it.

A target is also refused, by ``_lock_refusal``, when a regular npm lock file holds a
``packages`` key or a ``dependencies`` name (read as a package under ``node_modules``)
that, joined to the lock's directory and resolved with every link on the way, leaves
the target, or whose directory stays inside while the ``package.json`` in it is a link
that leaves. Every key is resolved, not only a key with a ``..`` segment, since a link
in the middle of a path leads out as well. A path such as ``../shared`` that stays
inside reads tree content and is left alone. A lock ASH cannot read (a file that is not
a regular file, a read the operating system refuses) or cannot parse is refused by
name, since its paths cannot be listed and the tool's parser is not ASH's. A lock that
parses and holds neither object holds no name to join, and is left alone. A lock over
``_LOCK_READ_LIMIT`` (256 MiB) is refused too. A path a lock names under ASH's own
output directory is checked like any other: ``--exclude`` reaches the tool's walk, not
a path an analyzer opens. A lock located in a directory ASH excludes is not read,
since the walk never gives the analyzer one; a lock the repository committed under
the output directory is read like any other.

Not covered. The ``resolved`` paths of a lock's link entries and the other fields of an
entry were not read for what the analyzer opens, so no rule covers them. The MSBuild
analyzer looks for ``Directory.Build.props`` and
``Directory.Packages.props`` in the project directory and in every parent up to the
filesystem root, and follows relative ``<Import>`` paths
(``MSBuildProjectAnalyzer.java`` L253-258, L302-307 and L320); ``--disableMSBuild``
turns it off (see Invocation), so no rule is written for it. The six analyzers that
start a program are off too, so no rule is written for the reads of the programs they
would start. The analyzers other than the npm package, npm audit, yarn audit, pnpm
audit, MSBuild, RetireJS and archive analyzers were not read for sibling or parent
reads, so no rule covers what they open.

Offline
-------
The tool needs its vulnerability database, which the first online run downloads from
the NVD (a long download without an API key, which is rate limited). ASH does not
pass ``--noupdate`` or ``--data``, so it cannot use a database prepared elsewhere;
under ``--offline`` the scanner is skipped (``SKIP_OFFLINE``) and recorded SKIPPED.

Sandbox
-------
The scan needs the network (the NVD data and the lookups listed under Sends).
``JAVA_*`` variables, ``NVD_API_KEY`` and the two telemetry opt-outs
(``SCARF_NO_ANALYTICS`` and ``DO_NOT_TRACK``) are passed through; the sandbox passes
only the variables it lists, so ``sandbox_requirements.env_names`` names the last
three. Where the sandbox keeps the database between runs was not measured.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
    Iterator,
    List,
    Literal,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from pydantic import Field, model_validator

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
from automated_security_helper.config.tool_config_trust import empty_tool_directory
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.base.plugin_base import CustomCommand
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
from automated_security_helper.models.vocab import TargetType
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.download_utils import (
    NO_BIN_DIRECTORY,
    current_bin_path,
    refusing_install_command,
)
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    reachable_link_refusal,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import open_for_write
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    open_in_scanned_tree,
)
from automated_security_helper.utils.subprocess_utils import find_executable

#: The release this plugin installs. Not a prerelease.
DEPENDENCY_CHECK_VERSION = "13.0.0"

#: The release asset: platform independent (jars and launcher scripts).
DEPENDENCY_CHECK_URL = (
    "https://github.com/dependency-check/DependencyCheck/releases/download/"
    f"v{DEPENDENCY_CHECK_VERSION}/dependency-check-{DEPENDENCY_CHECK_VERSION}-release.zip"
)

#: SHA-256 of that asset, as GitHub lists it for the release asset.
DEPENDENCY_CHECK_SHA256 = "44d920d1ec03e948df862a253f0912782a31b9beee8a7c8895b9cb95760176ed"  # pragma: allowlist secret

#: The report file name the tool writes for ``--format=SARIF``.
REPORT_NAME = "dependency-check-report.sarif"

#: The environment variable that carries the optional NVD API key.
NVD_API_KEY_ENV = "NVD_API_KEY"

#: The two variables that turn the tool's telemetry call off when either is ``true``.
#: Without one the tool makes a call to a Scarf gateway (Dependency-Check v13.0.0,
#: utils/src/main/java/org/owasp/dependencycheck/utils/scarf/TelemetryCollector.java:37,
#: :54-61, called at cli/src/main/java/org/owasp/dependencycheck/App.java:197).
SCARF_NO_ANALYTICS_ENV = "SCARF_NO_ANALYTICS"
DO_NOT_TRACK_ENV = "DO_NOT_TRACK"

#: The variables ``dependency_check_environment`` sets. The scanner sandbox passes only
#: the variables it lists, so ``DependencyCheckScanner.sandbox_requirements`` names these.
TELEMETRY_ENV_NAMES = (SCARF_NO_ANALYTICS_ENV, DO_NOT_TRACK_ENV)

_ERROR = "error"
_WARNING = "warning"
_NOTE = "note"

# The install script, run as ``python -c SCRIPT url sha256 bin_dir``. Standard
# library only. It downloads the pinned asset, refuses a digest mismatch, unpacks it
# beside the bin directory (refusing any member that leaves the target) and writes a
# ``dependency-check`` launcher that runs the unpacked ``bin/dependency-check.sh``.
_INSTALL_SCRIPT = r"""
import hashlib, os, stat, sys, urllib.request, zipfile
url, digest, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
if not url.startswith("https://"):
    sys.exit("refusing a non-https url")
archive = os.path.abspath("dependency-check-release.zip")
sha = hashlib.sha256()
with urllib.request.urlopen(url) as src, open(archive, "wb") as out:
    while True:
        chunk = src.read(1 << 20)
        if not chunk:
            break
        sha.update(chunk)
        out.write(chunk)
if sha.hexdigest() != digest:
    sys.exit("sha256 mismatch for the Dependency-Check release asset: got " + sha.hexdigest())
home = os.path.join(bin_dir, ".dependency-check")
os.makedirs(home, exist_ok=True)
root = os.path.realpath(home)
with zipfile.ZipFile(archive) as z:
    for name in z.namelist():
        dest = os.path.realpath(os.path.join(root, name))
        if dest != root and not dest.startswith(root + os.sep):
            sys.exit("refusing an archive member outside the install directory: " + name)
    z.extractall(root)
script = os.path.join(root, "dependency-check", "bin", "dependency-check.sh")
if not os.path.isfile(script):
    sys.exit("the release asset holds no dependency-check/bin/dependency-check.sh")
os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
launcher = os.path.join(bin_dir, "dependency-check")
with open(launcher, "w") as f:
    f.write('#!/bin/sh\nexec "' + script + '" "$@"\n')
os.chmod(launcher, 0o755)
print("installed dependency-check to " + launcher)
"""


def _install_commands() -> Dict[str, Dict[str, List[CustomCommand]]]:
    """One install command per platform the launcher script runs on.

    The release asset holds no native binary, so it is the same for every
    architecture; Windows ships a ``.bat`` launcher this plugin does not install.
    """
    bin_dir = current_bin_path()
    if bin_dir is None:
        command = refusing_install_command(NO_BIN_DIRECTORY)
    else:
        command = CustomCommand(
            args=[
                sys.executable,
                "-c",
                _INSTALL_SCRIPT,
                DEPENDENCY_CHECK_URL,
                DEPENDENCY_CHECK_SHA256,
                Path(bin_dir).absolute().as_posix(),
            ],
            shell=False,
        )
    return {
        platform: {arch: [command] for arch in ("amd64", "arm64")}
        for platform in ("linux", "darwin")
    }


def severity_for_score(score: float) -> Tuple[str, str]:
    """``(issue_severity, SARIF level)`` for a CVSS base score."""
    if score >= 9.0:
        return "CRITICAL", _ERROR
    if score >= 7.0:
        return "HIGH", _ERROR
    if score >= 4.0:
        return "MEDIUM", _WARNING
    if score > 0.0:
        return "LOW", _NOTE
    return "INFO", _NOTE


#: The tool's own CVSS v2 words, for a rule with no v3/v4 score.
_V2_SEVERITY = {
    "HIGH": ("HIGH", _ERROR),
    "MEDIUM": ("MEDIUM", _WARNING),
    "LOW": ("LOW", _NOTE),
}

#: A result whose rule carries no usable score: the level the tool wrote.
_UNRATED = ("MEDIUM", _WARNING)


def rate_rule(properties: Any) -> Tuple[str, str]:
    """``(issue_severity, SARIF level)`` for one rule's ``properties`` object."""
    if isinstance(properties, dict):
        raw: Any = properties.get("security-severity")
        try:
            return severity_for_score(float(raw))
        except (TypeError, ValueError):
            pass
        v2 = properties.get("cvssv2_severity")
        if isinstance(v2, str) and v2.strip().upper() in _V2_SEVERITY:
            return _V2_SEVERITY[v2.strip().upper()]
    return _UNRATED


def dependency_check_environment(parent: Mapping[str, str]) -> Dict[str, str]:
    """The environment Dependency-Check runs with: ``parent``'s, with telemetry off.

    ``SCARF_NO_ANALYTICS`` and ``DO_NOT_TRACK`` are set to ``true`` whatever ``parent``
    holds for them (``false``, ``0``, empty), because the tool makes its telemetry call
    unless one of them is ``true``. A name that differs from one of them only in case
    is dropped first, because Windows folds the case of a variable's name. ``parent``
    is not changed.
    """
    env = {
        name: value
        for name, value in parent.items()
        if name.upper() not in TELEMETRY_ENV_NAMES
    }
    env.update(dict.fromkeys(TELEMETRY_ENV_NAMES, "true"))
    return env


#: The lock files whose ``packages`` keys the npm package analyzer joins to the
#: directory holding the lock (dependency-check v13.0.0, ``NodePackageAnalyzer.java``
#: L369-372).
NPM_LOCK_FILES = ("package-lock.json", "npm-shrinkwrap.json")

#: The lock files beside which a ``package.json`` link is refused. The NodeAudit
#: analyzer reads ``package.json`` beside the npm lock files. ``yarn.lock`` and
#: ``pnpm-lock.yaml`` stay although ASH turns off the YarnAudit and PnpmAudit analyzers
#: that read them: the source was not read for what the tool's other analyzers open
#: beside a file (see "Links leaving the tree").
NODE_LOCK_FILES = (*NPM_LOCK_FILES, "yarn.lock", "pnpm-lock.yaml")

#: The manifest the npm analyzers read for a package, and the directory they read it
#: under.
PACKAGE_MANIFEST = "package.json"
NODE_MODULES = "node_modules"

#: Directories whose files the npm analyzers refuse (``AbstractNpmAnalyzer.java``
#: L129-131: a canonical path holding ``/node_modules/`` or ``/bower_components/``).
_NPM_SKIPPED_DIRECTORIES = (NODE_MODULES, "bower_components")

#: The most of a lock file ASH reads to look at the paths in its ``packages`` and
#: ``dependencies`` objects.
_LOCK_READ_LIMIT = 256 * 1024 * 1024


def _holds_a_file(directory: Path, names: Tuple[str, ...]) -> bool:
    """Whether ``directory`` lists a file that is not a link, named one of ``names``.

    A file that is not a link is what Ant's walk lists. ``names`` are lower case and a
    listed name is compared without regard to case: a case-insensitive volume opens
    ``PACKAGE-LOCK.JSON`` for ``package-lock.json``.
    """
    try:
        with os.scandir(directory) as entries:
            return any(
                entry.name.casefold() in names and entry.is_file(follow_symlinks=False)
                for entry in entries
            )
    except OSError:
        return False


def _is_package_path(below: Tuple[str, ...], is_directory: bool) -> bool:
    """Whether ``below`` (the names after a ``node_modules``) is a path DC builds.

    The analyzer opens ``<name>/package.json`` and ``@<scope>/<name>/package.json``
    under ``node_modules``, and needs ``node_modules`` and each package directory to
    be directories, which a link to one is. ``package.json`` is compared without
    regard to case.
    """
    scoped = bool(below) and below[0].startswith("@")
    if is_directory:
        return len(below) <= 1 or (scoped and len(below) == 2)
    return [name.casefold() for name in below[-1:]] == [PACKAGE_MANIFEST] and (
        len(below) == 2 or (scoped and len(below) == 3)
    )


def dependency_check_reads_link(link: LinkLeavingTree, target: Path) -> bool:
    """Whether dependency-check opens ``link``, a link leaving ``target``.

    Its walk follows no link, so only a path an analyzer builds from a walked file
    can be read through one: the ``package.json`` beside a regular lock file, and
    ``node_modules``, ``node_modules/<name>``, ``node_modules/@<scope>/<name>`` and
    the ``package.json`` inside a package, at any depth, below a directory that holds
    a regular ``package.json`` or npm lock file. The chain starts at the first
    ``node_modules``, in any case, whose parent directory holds one and has no
    ``node_modules`` or ``bower_components`` in its path, as written, and a
    ``node_modules`` above it, in a directory that holds none, starts no chain. The
    names the analyzers look up (``package.json``, ``node_modules`` and the lock file
    names) are compared without regard to case, since a case-insensitive volume opens
    ``PACKAGE.JSON`` or ``Node_Modules`` for them. See "Links leaving the tree" in the
    module docstring.
    """
    root = Path(target)
    if link.name.casefold() == PACKAGE_MANIFEST and not link.is_directory:
        if _holds_a_file(root.joinpath(*link.parents), NODE_LOCK_FILES):
            return True
    elements = (*link.parents, link.name)
    folded = [element.casefold() for element in elements]
    nodes = [index for index, element in enumerate(folded) if element == NODE_MODULES]
    holders = (*NPM_LOCK_FILES, PACKAGE_MANIFEST)
    # The chain starts at the first node_modules whose parent holds a manifest or lock.
    # A manifest inside a node_modules or bower_components as written is refused by the
    # analyzers, so the node_modules beside it starts no chain.
    head = next(
        (
            index
            for index in nodes
            if not any(name in _NPM_SKIPPED_DIRECTORIES for name in elements[:index])
            and _holds_a_file(root.joinpath(*elements[:index]), holders)
        ),
        None,
    )
    if head is None:
        return False
    return any(
        _is_package_path(elements[index + 1 :], link.is_directory)
        for index in nodes
        if index >= head
    )


def _npm_lock_files(root: Path, skip_directories: List[Path]) -> List[Path]:
    """The regular npm lock files the walk lists below ``root``, sorted by path.

    Without a link entered, below no ``node_modules`` or ``bower_components`` and none
    of ``skip_directories`` (relative to ``root``), which the tool is told to leave out.
    A lock file name is compared without regard to case, since a case-insensitive
    volume opens ``PACKAGE-LOCK.JSON`` for it. The two directory names are compared as
    written, because the analyzers refuse a canonical path holding ``/node_modules/``
    as written: a lock below ``Node_Modules`` is read, so it is looked at.
    """
    skipped = {root / directory for directory in skip_directories}
    found: List[Path] = []
    for directory, subdirectories, files in os.walk(root):
        here = Path(directory)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in _NPM_SKIPPED_DIRECTORIES and here / name not in skipped
        )
        found.extend(
            here / name
            for name in files
            if name.casefold() in NPM_LOCK_FILES and not os.path.islink(here / name)
        )
    return sorted(found, key=lambda path: path.relative_to(root).as_posix())


#: What is wrong with a path a lock names, worded to follow ``names '<name>',``.
_PATH_LEAVES = "which leaves the scanned tree"
_MANIFEST_LEAVES = "whose package.json leaves the scanned tree"
_PATH_UNRESOLVED = "which ASH cannot resolve"

#: What dependency-check does with a name in a lock, said at the end of a refusal.
_JOINS_PACKAGES = (
    "dependency-check joins each name to the directory holding the lock and reads "
    "package.json there. Remove the entry, or use --exclude-scanners dependency-check."
)
_JOINS_DEPENDENCIES = (
    "dependency-check joins each name to node_modules below the directory holding "
    "the lock and reads package.json there. Remove the entry, or use "
    "--exclude-scanners dependency-check."
)

#: Why a lock ASH cannot read or parse is refused, said at the end of its refusal.
_CANNOT_CHECK = (
    'so it cannot check the paths its "packages" and "dependencies" objects name, and '
    "dependency-check joins each of them to the directory holding the lock and reads "
    "package.json there. Fix or remove the lock, or use --exclude-scanners "
    "dependency-check."
)


def _where_a_path_leads(base: str, name: str, real_root: Path) -> Optional[str]:
    """Why ``name``, joined to ``base`` as the analyzer joins it, is not tree content.

    The analyzer opens the directory the path names and reads the ``package.json`` in
    it. The path is resolved the way the operating system will, links included, and so
    is that ``package.json`` when it is a link; each is compared with ``real_root``, the
    scanned tree resolved. The manifest is looked up by that name, so a link the volume
    matches in another case is found too. A path with no ``..`` segment is resolved
    like any other: a link in the middle of it leads out as well.

    Returns:
        None when both stay inside, else ``_PATH_LEAVES``, ``_MANIFEST_LEAVES`` or
        ``_PATH_UNRESOLVED`` (a NUL names no file, and what the tool would do with it
        is not known).
    """
    joined = os.path.join(base, name.lstrip("/"))
    if "\0" in joined:
        return _PATH_UNRESOLVED
    try:
        directory = Path(os.path.realpath(joined))
        if not directory.is_relative_to(real_root):
            return _PATH_LEAVES
        manifest = directory / PACKAGE_MANIFEST
        if manifest.is_symlink() and not Path(
            os.path.realpath(manifest)
        ).is_relative_to(real_root):
            return _MANIFEST_LEAVES
    except (ValueError, OSError):
        return _PATH_UNRESOLVED
    return None


def _dependency_paths(document: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    """``(name, path below the lock's directory)`` for each name in ``dependencies``.

    The analyzer reads a name in a lock of ``lockfileVersion`` below 2 as a package
    directory under ``node_modules`` (``NodePackageAnalyzer.java`` L374). The names a
    package lists under its own ``dependencies`` are packages nested under its own
    ``node_modules``. The source was not read for whether the analyzer follows those, so
    they are yielded too, and the names of any lock are judged, whatever its version.
    """
    pending = [("node_modules", document.get("dependencies"))]
    while pending:
        prefix, names = pending.pop()
        if not isinstance(names, dict):
            continue
        for name, entry in names.items():
            path = f"{prefix}/{name}"
            yield name, path
            if isinstance(entry, dict):
                pending.append((f"{path}/node_modules", entry.get("dependencies")))


def _lock_refusal(lock: Path, root: Path) -> Optional[str]:
    """Why dependency-check must not run on ``root`` because of ``lock``, or None.

    The npm package analyzer joins each key of the lock's ``packages`` object, and each
    name in its ``dependencies`` object under ``node_modules``, to the directory holding
    the lock and reads the ``package.json`` in the directory that path names. Every
    path is resolved, with or without a ``..`` segment (see ``_where_a_path_leads``),
    and the first one that does not stay inside ``root`` is named. A path that stays
    inside reads tree content and is not named. A lock ASH cannot read or parse has
    paths ASH cannot list, and the tool's parser is not ASH's, so the lock is refused
    too, by name. A lock that parses but holds no ``packages`` or ``dependencies``
    object holds no name to join.

    Returns:
        The refusal text, or None when the lock holds no path that leaves the tree.

    Raises:
        ScannerError: The lock is too large to read, so its keys cannot be checked.
    """
    named = lock.relative_to(root).as_posix()
    start = f"Not running dependency-check on {root.as_posix()}: {named!r}: "
    try:
        with open_in_scanned_tree(lock, root, allow_hardlinks=True) as handle:
            raw = handle.read(_LOCK_READ_LIMIT + 1)
    except TreeInputRefused as refused:
        return f"{start}ASH cannot read it ({refused.reason}), {_CANNOT_CHECK}"
    except OSError as error:
        why = error.strerror or type(error).__name__
        return f"{start}ASH cannot read it ({why}), {_CANNOT_CHECK}"
    if len(raw) > _LOCK_READ_LIMIT:
        raise ScannerError(
            f"Not running dependency-check on {root.as_posix()}: "
            f"{lock.relative_to(root).as_posix()!r} is larger than the "
            f"{_LOCK_READ_LIMIT // (1024 * 1024)} MiB ASH reads to check the paths in "
            'its "packages" object, and dependency-check joins each of them to the '
            "directory holding the lock. Use --exclude-scanners dependency-check."
        )
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        return f"{start}ASH cannot parse it, {_CANNOT_CHECK}"
    if not isinstance(document, dict):
        return None
    real_root = Path(os.path.realpath(root))
    base = str(lock.parent)
    packages = document.get("packages")
    if isinstance(packages, dict):
        for key in packages:
            problem = _where_a_path_leads(base, key, real_root)
            if problem is not None:
                return (
                    f'{start}its "packages" object names {key!r}, {problem}, and '
                    f"{_JOINS_PACKAGES}"
                )
    for name, under in _dependency_paths(document):
        problem = _where_a_path_leads(base, under, real_root)
        if problem is not None:
            return (
                f'{start}its "dependencies" object names {name!r}, {problem} as '
                f"{under!r}, and {_JOINS_DEPENDENCIES}"
            )
    return None


class DependencyCheckScannerConfigOptions(ScannerOptionsBase):
    """No tool-specific options: severity_threshold, scan_timeout and offline
    come from the base. Nothing here can point the tool at a file or hide findings,
    so nothing is trust-gated."""


class DependencyCheckScannerConfig(ScannerPluginConfigBase):
    name: Literal["dependency-check"] = "dependency-check"
    enabled: bool = True
    options: Annotated[
        DependencyCheckScannerConfigOptions,
        Field(description="Configure the dependency-check scanner"),
    ] = DependencyCheckScannerConfigOptions()


#: Why every dependency-check cell the tool's own output would settle is unconfirmed.
_UNCONFIRMED_NO_CAPTURE = (
    "UNCONFIRMED: no SARIF from a real dependency-check run is committed, and "
    "captured/template-shaped.sarif is written by hand to the shape of the tool's "
    "sarifReport.vsl template at v13.0.0, which is not a read of the tool; a "
    "`dependency-check --format=SARIF` capture under dependency-check/captured/ "
    "settles it"
)

#: Why dependency-check does not run offline. ``nothing_to_scan_reason`` gives it, so
#: the scan phase records the scanner SKIPPED, not MISSING. See "Offline" in the module
#: docstring.
_OFFLINE_REASON = (
    "offline: dependency-check downloads its vulnerability database from the NVD, "
    "so ASH does not run it. Scan online to run it"
)


@ash_scanner_plugin
class DependencyCheckScanner(ScannerPluginBase[DependencyCheckScannerConfig]):
    """Known-vulnerability analysis of third-party dependencies with Dependency-Check."""

    #: Not Python-only: a Java program.
    python_only: ClassVar[bool | None] = False

    # The vulnerability database is downloaded from the NVD, so an offline run is
    # skipped. See "Offline" in the module docstring.
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.SKIP_OFFLINE

    # Without --failOnCVSS the tool exits 0 on a run that finished. 14 is a run an
    # analyzer did not finish.
    success_exit_codes: ClassVar[Set[int]] = {0}

    #: The facets register row (base/scanner_facets.py). Declaration only. The
    #: report shape is read from the tool's sarifReport.vsl template at v13.0.0,
    #: not from a run (no Java host was available): captured/template-shaped.sarif
    #: is written by hand to that template, so it is not a read of the tool and
    #: the corpus gate does not observe it. Every cell the tool's own output would
    #: settle is UNCONFIRMED, with the template's field as the candidate, and a
    #: `dependency-check --format=SARIF` capture under dependency-check/captured/
    #: settles them. The cells that follow from a finding naming a dependency file
    #: (no line, column, snippet or deployable resource) stay N/A.
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + ' (candidate field: result "ruleId", the CVE id)',
        ),
        severity=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (candidate fields: rule properties security-severity, the CVSS "
            "v3/v4 base score, else cvssv2_severity; every result level in the "
            "authored shape is warning, so the adapter rates the report)",
        ),
        file_path=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (candidate field: locations[].physicalLocation.artifactLocation.uri, "
            "an absolute file:// URI in the authored shape)",
        ),
        line_range=FacetDecl(
            state=FacetState.NA,
            reason="findings name an analyzed dependency file, not a line in it",
        ),
        column=FacetDecl(
            state=FacetState.NA,
            reason="findings name an analyzed dependency file, not a position",
        ),
        message=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + ' (candidate field: result "message.text")',
        ),
        resource_id=FacetDecl(
            state=FacetState.NA,
            reason="findings name a dependency, not a deployable resource",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="findings name a dependency, not a deployable resource",
        ),
        package_name=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no package name; a capture shows "
            "whether the real report names the analyzed dependency)",
        ),
        package_version=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no package version; a capture shows "
            "whether the real report gives the analyzed dependency's version)",
        ),
        package_path=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no package path beyond the analyzed "
            "file's uri; a capture shows whether the real report gives one)",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + ' (candidate field: result "ruleId", the CVE id)',
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no CWE; a capture shows whether the "
            "real report names one on a rule)",
        ),
        fingerprints=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + ' (candidate field: partialFingerprints["vulnerabilityHash"], which '
            "the template writes; the authored values are placeholders)",
        ),
        fix_available=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no fix or fixed-version field; a "
            "capture shows whether the real report does)",
        ),
        remediation_text=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no remediation text beyond a rule's "
            "fullDescription; a capture shows whether the real report has a "
            "separate one)",
        ),
        snippet=FacetDecl(
            state=FacetState.NA,
            reason="findings name a file, not a source region",
        ),
        references=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason=_UNCONFIRMED_NO_CAPTURE
            + " (the authored shape carries no helpUri or related location; a "
            "capture shows whether the real report links the advisory)",
        ),
        tags=FacetDecl(
            state=FacetState.NA,
            reason="the template writes no tags; the adapter adds sca, "
            "vulnerability and security while rating the report, after the "
            "native read this register describes",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field="result PropertyBag issue_severity, written by the adapter",
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py).
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="dependency-check",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                # PACKAGE_METADATA: the npm audit payload and the Maven Central
                # lookups, which stay on. VENDOR_REPORT: the telemetry call, which
                # ASH turns off by environment and which is declared because what
                # it carries was not read.
                fetches=(
                    opsf.Fetched.VULN_DB,
                    opsf.Fetched.PACKAGE_METADATA,
                    opsf.Fetched.VENDOR_REPORT,
                ),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.NOT_RUN,
                offline_reason=(
                    "the vulnerability database is downloaded from the NVD and ASH "
                    "passes no --noupdate or --data, so the scanner is skipped"
                ),
                offline_strategy=OfflineStrategy.SKIP_OFFLINE,
                sandbox_network=opsf.SandboxNetwork.ONLINE,
                source="dependency_check_scanner.py offline_strategy, "
                "sandbox_requirements, dependency_check_environment and "
                "_build_arguments; module header (Sends, Offline, Sandbox). Left as "
                "it ships the tool would make a telemetry call to a Scarf gateway "
                "(declared as a vendor report), send package coordinates to OSS "
                "Index, and have its yarn audit and pnpm audit analyzers ask the "
                "package registry; ASH turns all of them off "
                "(SCARF_NO_ANALYTICS and DO_NOT_TRACK set to true, "
                "--disableOssIndex, --disableYarnAudit and --disablePnpmAudit). "
                "The vulnerability data downloads, the Maven Central lookups and the "
                "npm audit request stay on, and only the operator can load the "
                "module",
                unconfirmed="the telemetry opt-out, the analyzers turned off and the "
                "sends that stay follow the v13.0.0 source, read as text; no run was "
                "captured and the tool's traffic was not observed, so what the "
                "telemetry call and the Maven Central lookups carry, and whether "
                "the call goes out with neither variable set, are open",
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=(),
                non_finding_artifacts=(),
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.DEPENDENCY_LOCKFILES,),
                tool_type=ScannerToolType.SCA,
                selection="--scan over the whole target; the tool's analyzers pick "
                "the files that identify a dependency",
                covers_note="a community scanner; it declares no covers display string",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.USER_INSTALLED_CLI,
                external_programs=("java",),
                invocations=opsf.Invocations.ONE,
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="a platform-independent release zip installed by a module-local "
                "script on linux and darwin; not in tool_downloads, and Windows is "
                "not installed",
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.NOT_IN_IMAGE,
                reason=(
                    "it is a Java program and the image build installs no Java "
                    "runtime, so the image does not carry it"
                ),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.DERIVED,
                note="rated from the rule's CVSS score; the native result level is "
                "always warning",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(),
                none_reason="ASH passes no --suppression or --hints file; the tool's "
                "own suppression surfaces were not surveyed",
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.UNCONFIRMED,
                note="the template writes partialFingerprints; not read from a real run",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=("JAVA_",),
                options_surface="base scanner options only; no rules path",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0,),
                semantics="0 when the run finished (no --failOnCVSS); 14 is a "
                "non-fatal analysis error and is a failure here",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.USER_INSTALLED,
                selection_surfaces=(
                    "ash_dependency_check_plugins in ash_plugin_modules",
                ),
                upstream_license="Apache-2.0 (source: the scanner popularity "
                "license check's dependency-check row)",
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.NONE,),
                note="the tool decides which files hold a dependency; a Java runtime "
                "is required",
            ),
        )
    )

    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        network=True,
        env_prefixes=("JAVA_",),
        env_names=(NVD_API_KEY_ENV, *TELEMETRY_ENV_NAMES),
    )

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = DependencyCheckScannerConfig()
        self.command = "dependency-check"
        self.tool_type = ScannerToolType.SCA
        # The argv is assembled in _execute_scan.
        self.args = ToolArgs(extra_args=[])
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "DependencyCheckScanner":
        """Install the pinned release asset (see ``_INSTALL_SCRIPT``)."""
        self.custom_install_commands.update(_install_commands())
        return self

    def _source_dir(self) -> Path:
        if self.context is None:
            raise ScannerError("DependencyCheckScanner has no plugin context")
        return Path(self.context.source_dir)

    def nothing_to_scan_reason(self) -> Optional[str]:
        """Why the scan phase may record this scanner SKIPPED, or None.

        Online, None: the tool decides which files hold a dependency, so no file
        selection says there is nothing to scan, and a missing tool or Java runtime
        stays MISSING. Offline, the reason: the scanner does not run because its
        vulnerability database is downloaded from the NVD. That is the operator's
        choice and no install supplies what is missing, so the scan phase, which asks
        this once the dependency check has failed, records SKIPPED, and the
        completeness gate does not fail the scan for it. See "Offline" in the module
        docstring.
        """
        if self._is_offline_mode():
            return _OFFLINE_REASON
        return None

    # ------------------------------------------------------------------
    # The run
    # ------------------------------------------------------------------

    def _scan_path(self, target: Path) -> str:
        if Path(target).absolute() == self._source_dir().absolute():
            return "."
        return Path(target).absolute().as_posix()

    def _output_dirs_to_skip(self, target: Path) -> List[Path]:
        """ASH's output directories inside ``target``, relative to it.

        The directories ``_ash_output_dirs_inside`` names: this run's output directory
        whole when git lists no committed file under it, and ASH's own directories in
        it otherwise. A file the repository committed under the output directory is
        analyzed like any other, and the lock file check reads it too.

        Asking works the directories out from git each time, and an ask that cannot
        reads as an empty list, so two asks of one scan can differ. ``_execute_scan``
        asks once and gives the answer to ``_refuse_links_leaving`` and to
        ``_build_arguments``, so the tool is told to skip the directories the check
        skipped and no others.
        """
        return self._ash_output_dirs_inside(target)

    def _excluded_output_dirs(self, skipped: List[Path]) -> List[str]:
        """Ant patterns for the output directories a scan skips, ``--exclude`` values.

        *skipped* is ``_output_dirs_to_skip``'s answer, relative to the target.
        """
        return [f"**/{Path(rel).as_posix().strip('/')}/**" for rel in skipped]

    def _property_file(self) -> Optional[Path]:
        """A mode 0600 properties file holding ``NVD_API_KEY``, or None without one."""
        key = snapshot_environ().get(NVD_API_KEY_ENV, "").strip()
        if not key:
            return None
        directory = empty_tool_directory(
            "ash-dependency-check-properties", context=self.context
        ).resolve()
        path = directory / "dependency-check.properties"
        # Properties files treat backslash and newline as syntax.
        escaped = key.replace("\\", "\\\\").replace("\n", "").replace("\r", "")
        with open_for_write(path, encoding="utf-8", mode=0o600) as handle:
            handle.write(f"nvd.api.key={escaped}\n")
        return path

    def _build_arguments(
        self,
        target: Path,
        results_file: Path,
        skipped: Optional[List[Path]] = None,
    ) -> List[str]:
        """The command line, with an ``--exclude`` for each directory in *skipped*.

        *skipped* is the list ``_refuse_links_leaving`` was given, so the tool leaves
        out the directories the check left out. A call that passes none asks
        ``_output_dirs_to_skip`` itself.
        """
        if skipped is None:
            skipped = self._output_dirs_to_skip(target)
        args: List[str] = [
            self.command or "dependency-check",
            "--format=SARIF",
            f"--out={results_file.parent.as_posix()}",
            "--disableOssIndex",
            "--disableMSBuild",
            # The six analyzers that start a program of their own (see the module
            # header, Invocation). Mix audit and Go modules are experimental, so the
            # tool leaves them off until --enableExperimental, which ASH never passes;
            # their flags are passed all the same, so a change to that default cannot
            # turn them on. NodeAudit and the analyzers that start no program stay on.
            "--disableYarnAudit",
            "--disablePnpmAudit",
            "--disableBundleAudit",
            "--disableMixAudit",
            "--disableGolangMod",
            "--disableAssembly",
            f"--scan={self._scan_path(target)}",
        ]
        args.extend(f"--exclude={p}" for p in self._excluded_output_dirs(skipped))
        properties = self._property_file()
        if properties is not None:
            args.append(f"--propertyfile={properties.as_posix()}")
        return args

    def _refuse_links_leaving(
        self, target: Path, skipped: Optional[List[Path]] = None
    ) -> None:
        """Refuse a target in which dependency-check would read outside the tree.

        Two things stop the scan, each naming what it found (see "Links leaving the
        tree" in the module docstring): a link leaving ``target`` at a path an analyzer
        builds from a walked file (``dependency_check_reads_link``), and a regular npm
        lock file that names a path leaving ``target`` or that ASH cannot read or
        parse (``_lock_refusal``). The tool's walk is not told to skip any directory
        but those ``_output_dirs_to_skip`` names, so a lock below one of them is not
        looked at, and a link below one is not put to the rule at its own path. Every
        other directory is looked at, and so is a file the repository committed under
        ASH's own output directory. A link below ASH's own output directory is still
        put to the rule at the paths a link inside the tree gives it, and a path a
        lock names under that directory is checked all the same: the exclusion reaches
        the walk, not a path an analyzer opens.

        *skipped* is the directories to leave out, as ``_output_dirs_to_skip`` answers
        for ``target``. ``_execute_scan`` asks once and gives the same list to
        ``_build_arguments``; a call that passes none asks itself.

        Raises:
            ScannerError: Naming the first link, or else the first lock file and key.
                dependency-check is then not run on ``target``.
        """
        if skipped is None:
            skipped = self._output_dirs_to_skip(target)
        refusal = reachable_link_refusal(
            target,
            "dependency-check",
            "dependency-check does not follow a link while it walks, but some of "
            "its analyzers open the package.json beside a lock file and the "
            "packages under node_modules through a link, and it has no option "
            "that leaves one out. Remove the link, or use --exclude-scanners "
            "dependency-check.",
            dependency_check_reads_link,
            skipped,
            through_directory_links=True,
        )
        if refusal is not None:
            raise ScannerError(refusal)
        root = Path(target)
        for lock in _npm_lock_files(root, skipped):
            refusal = _lock_refusal(lock, root)
            if refusal is not None:
                raise ScannerError(refusal)

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        # ASH's output directories are worked out once for the scan. The link and lock
        # check skips them and --exclude names them, so the tool leaves out the
        # directories the check left out; asking twice could answer differently.
        skipped = self._output_dirs_to_skip(target)
        # A target in which dependency-check would read outside the tree is refused
        # first, with no exit code. The --exclude for ASH's output directories below
        # is passed as before.
        self._refuse_links_leaving(target, skipped)
        if self.results_dir is None:
            raise ScannerError("DependencyCheckScanner has no results directory")
        results_file = (
            Path(self.results_dir).absolute().joinpath(target_type, REPORT_NAME)
        )
        results_file.parent.mkdir(exist_ok=True, parents=True)
        # A report left by an earlier run must not be read as this run's.
        results_file.unlink(missing_ok=True)
        final_args = self._build_arguments(target, results_file, skipped)
        # The key is in the properties file, not in this line.
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        # The operator's environment with the tool's telemetry call turned off. It is
        # the environment the tool starts from. With the sandbox on, only the
        # variables the sandbox lists reach the tool, those sandbox_requirements
        # declares among them (see the _execute_scan docstring in
        # base/scanner_plugin.py).
        env = dependency_check_environment(snapshot_environ())
        return final_args, results_file, env

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse an unfinished run, then rate and relocate the report's results.

        Done on the parsed JSON, before the SARIF model reads it: the tool writes the
        severity on each rule, not on the result.
        """
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"dependency-check exited {self.exit_code}; it exits 0 when it "
                "finished, so this run failed and its report, if any, is not read"
            )
        document = super()._read_results_file(results_file)
        if document is None:
            return None
        if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
            raise ScannerError("its report is not a SARIF document with a runs list")
        for run in document["runs"]:
            if isinstance(run, dict):
                self._rate_run(run)
        return document

    def _rate_run(self, run: Dict[str, Any]) -> None:
        driver = (run.get("tool") or {}).get("driver") or {}
        by_rule: Dict[str, Tuple[str, str]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                by_rule[rule["id"]] = rate_rule(rule.get("properties"))
        source = Path(self._source_dir()).absolute().as_posix().rstrip("/")
        for artifact in run.get("artifacts") or []:
            location = artifact.get("location") if isinstance(artifact, dict) else None
            if isinstance(location, dict):
                location["uri"] = self._relative_uri(location.get("uri"), source)
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id: Any = result.get("ruleId")
            severity, level = by_rule.get(rule_id, _UNRATED)
            result["level"] = level
            result["kind"] = "fail"
            properties = result.get("properties")
            if not isinstance(properties, dict):
                properties = {}
            tags = list(properties.get("tags") or [])
            for tag in ("sca", "vulnerability", "security"):
                if tag not in tags:
                    tags.append(tag)
            properties["tags"] = tags
            properties["issue_severity"] = severity
            result["properties"] = properties
            for location in result.get("locations") or []:
                physical = location.get("physicalLocation") if location else None
                artifact = physical.get("artifactLocation") if physical else None
                if isinstance(artifact, dict):
                    artifact["uri"] = self._relative_uri(artifact.get("uri"), source)

    @staticmethod
    def _relative_uri(uri: Any, source: str) -> Any:
        """``file:///src/lib/a.jar`` as ``lib/a.jar`` when under the source dir.

        The tool writes absolute ``file://`` URIs. A path outside the source
        directory keeps its absolute form.
        """
        if not isinstance(uri, str):
            return uri
        path = uri.removeprefix("file://")
        if path.startswith(source + "/"):
            return path[len(source) + 1 :]
        return uri

    def _process_command_response(self, response: Dict[str, Any]) -> None:
        """Count the exit code; keep the tool's stderr out of ``self.errors``.

        The stderr names the files the tool analyzed and the settings it read.
        """
        super()._process_command_response(
            {key: value for key, value in response.items() if key != "stderr"}
        )

    def _describe_scan_failure(
        self,
        exc: Exception,
        results_file: Optional[Path],
        tool_started: bool = True,
    ) -> str:
        detail = f"{self.__class__.__name__} scan failed: {exc}"
        if not tool_started or results_file is None:
            return f"{detail} (dependency-check was not started)"
        log_path = Path(results_file).parent / f"{self.__class__.__name__}.stderr.log"
        if self.scan_could_not_stop is not None:
            # No code was returned: dependency-check may still be running, and the
            # code the timeout recorded is not one it returned.
            return (
                f"{detail} (no exit code: ASH could not stop dependency-check). "
                "dependency-check's log is not quoted here; see "
                f"{log_path.as_posix()}"
            )
        return (
            f"{detail} (exit code {self.exit_code}; success_exit_codes="
            f"{sorted(self.success_exit_codes)}). dependency-check's log is not "
            f"quoted here; see {log_path.as_posix()}"
        )

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
    ) -> SarifReport:
        """The results were rated while the report was still JSON."""
        return sarif_report

    def _forced_binary_precluded_reason(self) -> Optional[str]:
        """Offline, a forced dependency-check must not satisfy validation.

        dependency-check downloads its vulnerability database from the NVD, so the
        offline refusal below is a semantic verdict a ``--binary-path`` record has no
        say in. The Java check after it asks only whether a second executable is
        present, so it is not mirrored here.
        """
        if self._is_offline_mode():
            return (
                "dependency-check does not run offline: its vulnerability database "
                "is downloaded from the NVD"
            )
        return None

    def validate_plugin_dependencies(self) -> bool:
        if self.dependency_unavailable_reason:
            return False
        if self._is_offline_mode():
            self._plugin_log(
                f"Offline mode detected. Skipping {self.__class__.__name__}: its "
                "vulnerability database is downloaded from the NVD."
            )
            return False
        if not snapshot_environ().get(NVD_API_KEY_ENV, "").strip():
            self._plugin_log(
                "NVD_API_KEY is not set or is blank. dependency-check works without "
                "it, but the first database download is slow and rate limited.",
                level=logging.WARNING,
            )
        if not find_executable("java"):
            ASH_LOGGER.warning(
                "java was not found in PATH. dependency-check needs a Java runtime."
            )
            return False
        found = find_executable(self.command or "dependency-check")
        if not found:
            ASH_LOGGER.warning(
                "dependency-check executable not found in PATH. Install it with "
                "`ash dependencies install --config-overrides "
                "'ash_plugin_modules+=[\"automated_security_helper.plugin_modules."
                "ash_dependency_check_plugins\"]' --tool dependency-check`."
            )
        return found is not None


__all__ = [
    "DEPENDENCY_CHECK_SHA256",
    "DEPENDENCY_CHECK_URL",
    "DEPENDENCY_CHECK_VERSION",
    "DO_NOT_TRACK_ENV",
    "DependencyCheckScanner",
    "DependencyCheckScannerConfig",
    "DependencyCheckScannerConfigOptions",
    "NODE_LOCK_FILES",
    "NODE_MODULES",
    "NPM_LOCK_FILES",
    "PACKAGE_MANIFEST",
    "REPORT_NAME",
    "SCARF_NO_ANALYTICS_ENV",
    "TELEMETRY_ENV_NAMES",
    "dependency_check_environment",
    "dependency_check_reads_link",
    "rate_rule",
    "severity_for_score",
]
