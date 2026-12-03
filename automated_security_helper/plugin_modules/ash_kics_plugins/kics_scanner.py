# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""KICS (Keeping Infrastructure as Code Secure) as an ASH community scanner.

What it runs
------------
``kics scan`` over the scan target. KICS reads infrastructure-as-code of sixteen
platforms (Terraform, CloudFormation, Kubernetes, Ansible, OpenAPI, Pulumi, Azure
Resource Manager, Google Deployment Manager, Dockerfile, Docker Compose, Crossplane,
Knative, Serverless Framework, Buildah, gRPC and CI/CD files) and evaluates its Rego
queries over them. It overlaps checkov and the other IaC scanners ASH ships; it is
the only one that reads OpenAPI, Pulumi, ARM and Bicep-style inputs among them. A
scan that does not list this plugin module is unchanged.

This is the template-scanner shape (``_execute_scan``): one invocation per target
that writes its report files, which the base ``scan()`` then reads.

Invocation (the pin is deferred)
--------------------------------
The captures under tests/test_data/scanners/kics/captured were made on KICS v2.1.20
with the argument list below minus ``--disable-full-descriptions``, and the behaviors
marked "measured" were measured on that release. ``--disable-full-descriptions`` and
the environment ``kics_environment`` builds were added after the captures, from KICS'
source; no run of KICS used them.

``kics scan --no-progress --no-color --silent --disable-secrets
--disable-full-descriptions --ignore-on-exit=results --exclude-gitignore
--report-formats=json,sarif --output-name=kics --output-path=<dir>
--config=<empty stub> --queries-path=<assets>/queries
--libraries-path=<assets>/libraries --path=.``

It runs from inside a copy of the target that holds no link (see "The copy"), with
the environment ``kics_environment`` builds (see "What KICS sends"):
the operator's, without ``SENTRY_DSN`` and every ``KICS_*`` name, and with
``DISABLE_CRASH_REPORT=false`` and ``KICS_DESCRIPTIONS_ENDPOINT=http://127.0.0.1:9``.

Every option is one ``--flag=value`` token, so no path is read as a flag.

* ``--report-formats=json,sarif``: the SARIF report puts the severity on the RULE
  (``defaultConfiguration.level``) and not on the result, and maps both CRITICAL and
  HIGH to ``error``, INFO to ``none``. The JSON report beside it names every query's
  exact severity (``queries[].severity``), which is what ASH rates a result by. See
  "Severity".
* ``--ignore-on-exit=results``: without it KICS exits 60/50/40/30/20 for the worst
  severity it found (CRITICAL/HIGH/MEDIUM/LOW/INFO) and 126 for an engine error,
  70 for a remediation error and 130 for an interrupt. With it a scan that found
  things exits 0 and only an engine error exits non-zero, so ``success_exit_codes``
  is ``{0}`` and any other code fails the scan, whatever report is on disk.
* ``--disable-secrets``: KICS' own secret detection is a different scanner's job
  (ASH has gitleaks and detect-secrets) and would print matches into KICS' logs.
* ``--disable-full-descriptions``: turns off the request KICS makes after every scan
  for the full text of the queries that fired (see "What KICS sends").
* ``--exclude-gitignore``: by default KICS skips every path a ``.gitignore`` in the
  scanned tree names. The tree would then decide what is scanned, so the flag is
  always passed. (Measured: a ``.gitignore`` naming ``main.tf`` gave 0 results
  without it and 5 with it.)
* ``--config=<stub>``: KICS loads a ``kics.config`` from the scanned directory on its
  own (measured: a ``kics.config`` with ``exclude-paths`` dropped every finding).
  ASH always passes an explicit, empty ``{}`` config it writes outside the tree, which
  takes precedence (measured: 5 results with the stub, 0 without it).
* ``--queries-path`` and ``--libraries-path``: the release archive holds only the
  binary. The queries and libraries come from the same release's ``assets``
  directory, installed next to the binary (see "Install"). Without them KICS exits
  126 with "unable to find queries".
* ``--path=.``: KICS scans its working directory, which is the copy of the target
  (see "The copy"). The captures were made the same way, from inside the scanned
  directory, and their report paths are relative to it, so the paths KICS writes are
  relative to the copy's root, which is the target's own. ASH's own output directory
  inside the tree is not copied, so no ``--exclude-paths`` is passed.

What KICS sends
---------------
KICS makes no network call that ASH depends on. Run as it ships, v2.1.20 makes three
of its own, and ASH turns each off. The citations are source lines of the v2.1.20 tag
(Checkmarx/kics, commit e1f23cad9640f55b963f22a116b04906b8c16ac6).

1. Error reports to Sentry. KICS starts Sentry for every command, ``scan`` included,
   with a DSN set when the release is built. It reports the errors it handles: a
   scanned file that fails to parse, a Terraform conversion error, a query error or
   timeout, a CLI error. A report carries every flag's value, the file and query
   names, the error text and the hostname (KICS v2.1.20,
   internal/constants/constants.go:15-16; internal/sentry/sentry.go:13-24, :30-34;
   pkg/engine/provider/filesystem.go:194-201;
   pkg/parser/terraform/converter/default.go:35-40;
   pkg/engine/inspector.go:310-315, :380-389, :440-446;
   internal/console/kics.go:96-101). The only switch is the environment variable
   ``DISABLE_CRASH_REPORT``, read as "crash reporting enabled": ``false`` or ``0``
   turns the reporter off, and ``1`` or ``true`` leaves it on (KICS v2.1.20,
   internal/console/kics.go:83, :108-115). Off, it only blanks KICS' own DSN, and the
   Sentry SDK then reads ``SENTRY_DSN`` from the environment
   (internal/console/kics.go:119-123; sentry-go client.go:281-283). ASH sets
   ``DISABLE_CRASH_REPORT=false`` and removes ``SENTRY_DSN``.
2. The full-descriptions request. After every scan, before the reports are written,
   even when nothing was found, KICS sends its descriptions service a GET, then a
   POST with the description ids of the queries that fired and the KICS version
   (KICS v2.1.20, pkg/scan/post_scan.go:39-47, :99-121;
   pkg/descriptions/client.go:130-186). ASH passes ``--disable-full-descriptions``
   (internal/console/assets/scan-flags.json:15-20), which a ``KICS_*`` variable or a
   ``kics.config`` cannot undo (internal/console/flags/flags_utils.go:49-56).
3. The version check. On every ``kics scan``, before it reads a file, KICS sends the
   same service a GET, then a POST with the KICS version (KICS v2.1.20,
   pkg/scan/client.go:74; pkg/descriptions/version.go:10-27;
   pkg/descriptions/client.go:82-127). ``--disable-full-descriptions`` does not stop
   it, and it has no switch. Both requests go to the address in
   ``KICS_DESCRIPTIONS_ENDPOINT`` when that is set, read on every request, and to a
   URL fixed at build time otherwise (pkg/descriptions/client.go:193-206). ASH sets
   it to ``CLOSED_DESCRIPTIONS_ENDPOINT``, ``http://127.0.0.1:9``: the loopback
   address, port 9, which is closed on an ordinary host, so the request is refused on
   this machine and reaches no other.

KICS also fetches from a remote address (go-getter, certificate checks off) when
``--path``, ``--queries-path`` or ``--libraries-path`` holds one, or a ``kics.config``
in the scanned directory or a ``KICS_QUERIES_PATH`` or ``KICS_LIBRARIES_PATH``
variable supplies one (KICS v2.1.20, pkg/engine/provider/extract.go:74-128;
pkg/scan/utils.go:119-167; internal/console/pre_scan.go:57-85). ASH's explicit
``--config`` stub and local ``--queries-path`` and ``--libraries-path`` close the
routes through the files and the arguments, and ``kics_environment`` closes the one
through the environment by removing every ``KICS_*`` name before it sets its own.
KICS makes no other network use: Rego's ``http.send`` and ``opa.runtime`` are blocked
(pkg/engine/inspector.go:109-112, :703-710), and it has no telemetry library among
its direct dependencies and starts no process.

Not measured: whether the published v2.1.20 binary carries a DSN and a descriptions
URL at all (KICS prints ``KICS crash report disabled``, internal/console/kics.go:120,
and a warning at pkg/scan/post_scan.go:44, when they are unset), and what a run does
when its request to the closed port is refused. The tests read the argument list and
the environment ASH passes, not KICS' traffic.

The sandbox passes only the variables it lists, so the two ASH sets are named in
``sandbox_requirements.env_names``. With the sandbox on, KICS also has no network;
the sandbox is off by default, so the flag and the environment are what turn the
three sends off in a default run. The denial of ``/scanners/kics/**`` to an MCP client
and the refusal of this module in a delivered config's ``ash_plugin_modules``
(config/plugin_module_trust.py) stay as defense in depth.

Not controllable (limits)
-------------------------
KICS honors inline ``# kics-scan ignore`` and ``# kics-scan disable=<query-id>``
comments in the scanned files (measured: ``# kics-scan ignore`` at the top of a
Terraform file dropped all five findings). KICS 2.1.20 has no flag that turns this
off, so a scanned repository can hide its own findings from this scanner. ASH
suppressions are the reported route; the docs page says so.

The copy
--------
KICS is not given the scanned directory. ``_stage_target`` copies the target's regular
files into a new directory under the system temporary directory, and KICS is run from
inside it with ``--path=.`` (``_subprocess_cwd``). The source target and the converted
target each get a copy of their own, removed when the run ends, however it ends (the
``finally`` of ``scan()``). The cost is a copy of the target's regular files on each
run.

* Copied: every regular file below the target except ASH's own output directories
  inside it (``_ash_output_dirs_inside``, the directories KICS was once told to
  exclude by path), at its own path. Each file is read through
  ``open_in_scanned_tree``, which refuses a file that has a second hard link or is not
  a regular file, so such a file is left out. A file that a link inside the tree leads
  to is copied at its own path, which is where the walk finds it.
* Not copied: a link of any kind, so KICS never sees one. Each is recorded in
  ``inputs_not_scanned`` with its path below the target and a reason: a link that
  leaves the target, to a file or to a directory, at any depth and under ASH's output
  directory too, and a link that stays inside it (outside ASH's output directory),
  with whether what it leads to is in the copy, where KICS scans it at its own path.
  A file the copy refuses is recorded the same way, and so is a JSON or YAML file that
  names a path outside the target (see "What the copy leaves open"), and a directory
  the walk cannot list (the user ASH runs as may not read it), wherever it is, ASH's
  output directory included: nothing below it is copied, so nothing below it is
  scanned. The record does not change the scanner's status.
* One warning per run (``_left_out_warning``) names each input KICS did not scan and
  why, up to fifty of them and a count of the rest, every one of which is in
  ``inputs_not_scanned``, and says how many links inside the tree were scanned at
  their targets' paths. A virtual environment's interpreter link, a Nix ``result`` link
  and a Bazel ``bazel-*`` link are described plainly: they are not what KICS scans and
  nothing needs to change (``_plain_link_kind``).
* Paths in the reports are the real tree's. KICS is run from inside the copy with
  ``--path=.``, so the paths it writes in its SARIF and JSON reports are relative to
  the copy's root, which is the target's own, and no temporary-directory path is in
  them. The converted target's results are made absolute under the real converted
  directory, as ASH reads them, and any path in the SARIF that names the copy is
  mapped back to the target's (``_restore_paths``).
* The copy follows snyk-code's (``_stage_source``): it is refused when the temporary
  directory is inside the scanned directory or the output directory; the copies that
  killed runs left are removed first, when they are this user's, older than the scan
  timeout (an hour when there is none) and held by no process; the run holds a lock
  on its own copy for as long as it lives; and a copy that cannot be written (a full
  disk) is a ``ScannerError``, never a partial scan reported complete. With the
  sandbox on, the scope that is active while KICS runs names the copy as its scan
  target, so KICS can read it under the sandbox.

Links leaving the tree
----------------------
KICS can read any link that leaves the target, which is why the copy holds none. This
is a reading of the v2.1.20 source (Checkmarx/kics, commit
e1f23cad9640f55b963f22a116b04906b8c16ac6), of Go go1.25.0 and of Helm v3.19.4, not a
run of the tool. Paths are in KICS unless named.

* The scan walk is ``filepath.Walk`` (``pkg/engine/provider/filesystem.go`` L156),
  which does not follow a link (Go ``path/filepath/path.go`` L363 and L418): a link,
  to a file or to a directory, reaches the callback once, as a non-directory, and is
  not entered. The callback asks ``utils.GetExtension`` for the name's extension
  (``filesystem.go`` L263-266). That call follows the link with ``os.Stat``
  (``pkg/utils/get_extension.go`` L20) and gives no extension for a directory (L25-26),
  so a link to a directory is ignored. A link to a file is opened with ``os.Open``,
  which follows it (``filesystem.go`` L185), when its extension is one a parser lists:
  ``.json``, ``.yaml``, ``.yml``, ``.tf``, ``.tfvars``, ``.bicep``, ``.dockerfile``,
  ``.ubi8``, ``.debian``, ``.proto``, ``.sh``, ``.cfg``, ``.conf`` and ``.ini`` (each
  parser's ``SupportedExtensions``: ``pkg/parser/json/parser.go`` L63,
  ``yaml/parser.go`` L103, ``terraform/terraform.go`` L200, ``bicep/parser.go`` L881,
  ``docker/parser.go`` L136, ``grpc/parser.go`` L49, ``buildah/parser.go`` L203,
  ``ansible/ini/config/parser.go`` L77 and ``ansible/ini/hosts/parser.go`` L106). A
  name with no extension (Go's ``filepath.Ext`` is the suffix from the last dot) is
  read whole through the link, to tell whether it holds a Dockerfile
  (``get_extension.go`` L36-46 and L93), unless its name is ``Dockerfile`` or
  ``tfvars``, which are opened as they are (L17 and L33-34). A link to a file with any
  other extension is only ``stat``ed.
* The analyzer's walk, which picks the platforms before the scan
  (``pkg/analyzer/analyzer.go`` L346), reads through links too. It calls
  ``GetExtension`` on every entry (L351) before it looks at its exclude list (L361), so
  a name with no extension is read whole even when excluded, and it reads each file it
  keeps (L434). It prunes no directory (L365).
* A directory that holds ``Chart.yaml`` is rendered as a Helm chart
  (``pkg/resolver/resolver.go`` L73-75, ``filesystem.go`` L166-180). Helm's loader
  walks it with ``sympath.Walk``, which follows links to files and to directories
  (Helm ``pkg/chart/loader/directory.go`` L108 and L118, ``internal/sympath/walk.go``
  L36 and L69-70), so every link below such a directory is read, whatever its name.
  Helm leaves out what the chart's ``.helmignore`` names (``directory.go`` L55-64),
  which ASH does not evaluate. Because Helm follows a link to a directory, a link
  leaving the tree in a directory that a link below a chart leads to is read under
  that link's name: with ``chart/files`` leading to ``shared``, the link
  ``shared/key.pem`` is read as ``chart/files/key.pem``. The scan walk follows no
  link (above), so it is Helm's loader that does this.
* A path a file names is opened too. The file resolver joins a JSON or YAML string
  value to the directory of the file that holds it and opens the result (``file.go``
  L402, L478 and L483-485). A value such as ``creds/config.json``, in ``t.yaml`` beside
  a link ``creds`` to a directory, therefore reads ``config.json`` through the link,
  and a value may name a link to a file of any name or extension. That read does not
  go by the walk's list of extensions, and the scanned tree chooses its values.
* No option keeps one link out. KICS has no flag about links
  (``internal/console/assets/scan-flags.json``). ``--exclude-paths`` stats each value,
  which follows a link, and keeps the result under the value's base name
  (``filesystem.go`` L64 and L80). The walk skips an entry only when it is the same
  file as one of those, by device and inode (``filesystem.go`` L259 and L273, Go
  ``os/types_unix.go`` L29), and a walked link has its own inode, so naming a link
  does not exclude it, and naming its target does not either. The analyzer's own
  match of a path (``analyzer.go`` L792) comes after the read ``GetExtension`` makes.

A link leaving the target is therefore left out of the copy whatever it is: to a file
or to a directory, of any name or extension, at any depth, in a chart or outside one.
ASH cannot tell by a link which file a value will name, and the walk's list of
extensions (first bullet) does not bound what the resolver opens, so the copy does
not depend on that list or on how KICS compares an extension, and a ``.helmignore``
that would leave a link out of a chart does not excuse it. No option leaves one link
out (last bullet), which is why the links are left out of what KICS is given and not
named to it. The copy holds no link at all, one that stays inside the target
included, so Helm's loader follows none and a value such as ``creds/config.json``
finds no link ``creds``; what such a link leads to inside the target is copied at its
own path.

What the copy leaves open
-------------------------
A path a value names needs no link. The file resolver (fourth bullet above) joins a
JSON or YAML string value to the directory of the file that holds it, and a value with
enough ``..`` components then reaches a file outside the copy, which sits among the
other directories of the temporary directory. ``_names_a_path_outside`` closes what
ASH can read of this. Before a file whose name ends in ``.json``, ``.yaml`` or
``.yml`` (compared without regard to case, from the last dot as Go's ``filepath.Ext``
does) is copied, it is read, and it is left out and listed when a string value in it
names a path that exists outside the target: the value is joined to the file's
directory and normalized, once where the file is in the real tree and once where it
would be in the copy, because KICS opens it in the copy. A value written as an
absolute path is joined under the directory, as KICS joins it, and so stays inside:
it is no reason to leave a file out. A key is not a value and is not read. A file
that ASH cannot parse is copied as it is, and KICS reads it as text and reports its
own parse error. A file that holds no ``..``, no backslash (a ``.`` escape is
written with one) and no zero byte is not parsed, since no value in it can climb, and
a file over 16 MiB is not read at all: it is left out and listed as unchecked. This
is ASH's reading of the files, not KICS's, so a file KICS parses and ASH does not is
not covered.

Severity
--------
CRITICAL -> CRITICAL / ``error``; HIGH -> HIGH / ``error``; MEDIUM -> MEDIUM /
``warning``; LOW -> LOW / ``note``; INFO and TRACE -> INFO / ``none``. HIGH is not
rated CRITICAL: these are misconfigurations, and KICS itself distinguishes the two.
The exact severity is read from the JSON report by query id. If that report cannot be
read, each result is rated from its rule's SARIF level instead (``error`` ->
CRITICAL, ``warning`` -> MEDIUM, ``note`` -> LOW, ``none`` -> INFO): the level cannot
tell CRITICAL from HIGH, and the more severe reading is the one used. A warning says so.

Install
-------
The user installs KICS: ASH has no download rows for it yet, and the pin is deferred
(the register row's ``platforms`` note says why). The release archive holds the
``kics`` binary only. The ``assets`` directory (queries and libraries) comes from the
same release and goes in ``assets`` beside the binary (or ``../share/kics/assets``);
ASH looks in those two places. v2.1.20 is the newest KICS release that publishes
binary archives (v2.1.21 to v2.2.1 publish none), so it is the release this module
was measured on and the one a pin would name.

Sandbox
-------
The strict default: no network, and the baseline environment, plus the two variables
``kics_environment`` sets (``DISABLE_CRASH_REPORT`` and
``KICS_DESCRIPTIONS_ENDPOINT``), which ``env_names`` names so the sandbox's allowlist
passes them. No inherited ``KICS_*`` variable and no ``SENTRY_DSN`` is passed. KICS
runs in the copy, so the scope active while it runs names the copy as its scan target
(see "The copy").
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import posixpath
import re
import shutil
import tempfile
import time
from contextlib import ExitStack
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
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import yaml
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
from automated_security_helper.core.exceptions import (
    ScannerError,
    ToolNotProvisionableError,
)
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
from automated_security_helper.utils.get_scan_set import file_links_leaving_tree
from automated_security_helper.utils.link_exclusions import inside_tree_directory_links
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import (
    open_for_write,
    open_for_write_bytes,
    read_bytes_at_most,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scanned_tree import (
    REASON_LINK_LEAVES_TREE,
    REASON_SYMLINK,
    TreeInputRefused,
    open_in_scanned_tree,
)
from automated_security_helper.utils.subprocess_utils import find_executable

#: Name of the report files KICS writes (``kics.sarif`` and ``kics.json``).
REPORT_NAME = "kics"

#: The most of the JSON report ASH reads for its severities.
_JSON_READ_LIMIT = 256 * 1024 * 1024

#: KICS severity -> (ASH severity, SARIF level, SARIF kind).
KICS_SEVERITY_MAP: Dict[str, Tuple[str, Level, Kind]] = {
    "CRITICAL": ("CRITICAL", Level.error, Kind.fail),
    "HIGH": ("HIGH", Level.error, Kind.fail),
    "MEDIUM": ("MEDIUM", Level.warning, Kind.fail),
    "LOW": ("LOW", Level.note, Kind.fail),
    "INFO": ("INFO", Level.none, Kind.informational),
    "TRACE": ("INFO", Level.none, Kind.informational),
}

#: Used only when the JSON report cannot be read: the rule's SARIF level to a KICS
#: severity. ``error`` covers CRITICAL and HIGH, so it takes the more severe one.
RULE_LEVEL_FALLBACK: Dict[str, str] = {
    "error": "CRITICAL",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "INFO",
}

#: Where, relative to the directory of the ``kics`` executable, the ``assets``
#: directory (holding ``queries`` and ``libraries``) is looked for.
ASSET_DIR_CANDIDATES = (
    Path("assets"),
    Path("..") / "share" / "kics" / "assets",
)

#: The variable that switches KICS' Sentry reporter. It is read as "crash reporting
#: enabled": ``false`` or ``0`` turns the reporter off and ``1`` or ``true`` leaves it
#: on (KICS v2.1.20, internal/console/kics.go:83, :108-115).
CRASH_REPORT_ENV = "DISABLE_CRASH_REPORT"

#: The variable the Sentry SDK reads its DSN from. KICS blanks its own DSN when the
#: reporter is off, and the SDK then falls back to this one (KICS v2.1.20,
#: internal/console/kics.go:119-123), so it is never passed to KICS.
SENTRY_DSN_ENV = "SENTRY_DSN"

#: KICS reads each flag from ``KICS_<FLAG>``, and a ``KICS_QUERIES_PATH`` or
#: ``KICS_LIBRARIES_PATH`` holding a remote address makes it fetch from there (KICS
#: v2.1.20, pkg/engine/provider/extract.go:74-128). No name with this prefix is passed
#: on, except the one ``kics_environment`` sets.
KICS_ENV_PREFIX = "KICS_"

#: The variable that sets the base address of KICS' descriptions service, for its
#: full-descriptions request and its version check, read on every request (KICS
#: v2.1.20, pkg/descriptions/client.go:193-206).
DESCRIPTIONS_ENDPOINT_ENV = "KICS_DESCRIPTIONS_ENDPOINT"

#: Where ASH points the descriptions service: the loopback address on port 9, the
#: discard service's, which is closed on an ordinary host. A request to it is refused
#: on this machine and reaches no other. It stays an IP literal on a loopback address
#: (a unit test reads it), and this is the one place that names it.
CLOSED_DESCRIPTIONS_ENDPOINT = "http://127.0.0.1:9"

#: The variables ``kics_environment`` sets. The scanner sandbox passes only the
#: variables it lists, so ``KicsScanner.sandbox_requirements`` names these.
KICS_ENV_NAMES = (CRASH_REPORT_ENV, DESCRIPTIONS_ENDPOINT_ENV)


def kics_environment(parent: Mapping[str, str]) -> Dict[str, str]:
    """The environment KICS runs with: ``parent``'s, with its three sends turned off.

    ``SENTRY_DSN``, ``DISABLE_CRASH_REPORT`` and every name starting ``KICS_`` are
    removed first, in every spelling of their case, and then ``DISABLE_CRASH_REPORT``
    and ``KICS_DESCRIPTIONS_ENDPOINT`` are set, so the endpoint is not removed with the
    rest of its prefix and a parent's own value, in whatever case it was written, never
    stands beside ASH's or replaces it. Names are compared in upper case, because
    Windows folds the case of a variable's name. ``parent`` is not changed.
    """
    env = {
        name: value
        for name, value in parent.items()
        if name.upper() not in (SENTRY_DSN_ENV, CRASH_REPORT_ENV)
        and not name.upper().startswith(KICS_ENV_PREFIX)
    }
    env[CRASH_REPORT_ENV] = "false"
    env[DESCRIPTIONS_ENDPOINT_ENV] = CLOSED_DESCRIPTIONS_ENDPOINT
    return env


#: The name a copy's directory under the temporary directory starts with once this
#: process holds its lock, which is what a later run's sweep matches on.
_COPY_PREFIX = "ash-kics-"

#: The name a copy's directory is made under, and keeps when no lock is held on it. It
#: does not start with ``_COPY_PREFIX``, so no sweep matches it: to a sweep, a copy with
#: no lock looks the same whether its run is still scanning or was killed.
_UNSWEPT_COPY_PREFIX = "ash-unswept-kics-"

#: How old an unheld copy has to be before a sweep removes it, when the scan has no
#: timeout to go by.
_UNBOUNDED_SWEEP_AGE_SECONDS = 3600

#: The most of a JSON or YAML file ASH reads to look for a value that names a path
#: outside the target. A larger file is left out of the copy, listed as unchecked.
_VALUE_CHECK_LIMIT = 16 * 1024 * 1024

#: The suffixes of the files whose string values KICS' file resolver may join to a
#: path (see "What the copy leaves open" in the module docstring).
_VALUE_SUFFIXES = (".json", ".yaml", ".yml")

#: The most inputs the one warning of a run names. The rest are counted there, and
#: every one is in ``inputs_not_scanned``, which the summary and the reports carry.
_NAMES_SHOWN = 50

#: A virtual environment's interpreter link: the name of a ``bin`` entry.
_INTERPRETER_NAME = re.compile(r"(python|pypy)\d*(\.\d+)*")

#: A URI that is not a relative path: it names a scheme or a drive, or starts at the
#: root.
_ABSOLUTE_URI = re.compile(r"^(/|[A-Za-z][A-Za-z0-9+.-]*:)")


class _LeftOut(NamedTuple):
    """One input the copy leaves out, as ``inputs_not_scanned`` records it."""

    path: str
    reason: str
    #: True for a link that stays inside the target and leads to a file or a
    #: directory the run scans at its own path: nothing is lost, and the warning
    #: counts these instead of naming them.
    scanned_at_its_own_path: bool = False


@dataclasses.dataclass(frozen=True)
class _Copy:
    """The copy one run of KICS is given, and the target it stands for."""

    #: The copy's directory, where KICS is run.
    root: Path
    #: The target the copy was made of, as an absolute path.
    real: Path
    #: Whether a finding's path is made absolute under ``real``, as ASH reads the
    #: results of the converted target.
    absolute_uris: bool


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _plain_link_kind(path: str) -> Optional[str]:
    """What a link that leaves the target is, when it is one of three known kinds.

    A virtual environment's interpreter (``python``, ``python3.12`` or ``pypy3`` in a
    ``bin`` directory, at any depth), a Nix ``result`` link and a Bazel ``bazel-*``
    link, the last two at the top of the target, where ``nix build`` and ``bazel`` make
    them. They lead to an interpreter or to a build's outputs, which is not what KICS
    scans, so the text for one says that nothing needs to change.
    """
    parts = path.split("/")
    name = parts[-1]
    if len(parts) >= 2 and parts[-2] == "bin" and _INTERPRETER_NAME.fullmatch(name):
        return "a virtual environment's interpreter"
    if len(parts) == 1 and (name == "result" or name.startswith("result-")):
        return "a Nix result link"
    if len(parts) == 1 and name.startswith("bazel-"):
        return "a Bazel output link"
    return None


def _leaving_link(path: str, is_directory: bool) -> _LeftOut:
    """A link that leaves the target, and why it is not in the copy."""
    plain = _plain_link_kind(path)
    if plain is not None:
        reason = (
            f"{REASON_LINK_LEAVES_TREE}; it is {plain}, which is not what KICS "
            "scans, and nothing needs to change"
        )
    elif is_directory:
        reason = (
            f"{REASON_LINK_LEAVES_TREE} (a link to a directory); KICS can read any "
            "link, so it was left out of the copy, and nothing below it was scanned"
        )
    else:
        reason = (
            f"{REASON_LINK_LEAVES_TREE}; KICS can read any link, so it was left out "
            "of the copy, and what it leads to was not scanned"
        )
    return _LeftOut(path, reason)


def _link_inside(path: str, leads_to_a_directory: bool, scanned: bool) -> _LeftOut:
    """A link that stays inside the target, and what became of what it leads to."""
    if scanned and leads_to_a_directory:
        reason = (
            "a link to a directory inside the scanned directory; KICS scans the "
            "files below that directory at their own paths, not under this name"
        )
    elif scanned:
        reason = (
            "a link inside the scanned directory; KICS scans the file it leads to at "
            "its own path, not under this name"
        )
    else:
        reason = (
            "a link inside the scanned directory that leads to nothing in the copy, "
            "so nothing was scanned through it"
        )
    return _LeftOut(path, reason, scanned_at_its_own_path=scanned)


def _file_left_out(path: str, why: str) -> _LeftOut:
    """A file that is not in the copy, with ``why`` it is not."""
    return _LeftOut(path, f"{why}, so it was left out of the copy KICS scans")


def _unlisted_left_out(path: str) -> _LeftOut:
    """A directory the walk could not list, or an entry whose type it could not read.

    The walk cannot say what is in it, so nothing below it is copied, and the one
    record stands for all of it.
    """
    return _LeftOut(
        path,
        "it could not be listed, so it and everything below it were left out of the "
        "copy KICS scans",
    )


def _left_out_warning(left_out: Sequence[_LeftOut]) -> Optional[str]:
    """The one warning of a run, or None when nothing was left out unscanned.

    It names each input the copy left out and KICS did not scan, with the reason, up to
    ``_NAMES_SHOWN`` of them and a count of the rest, and says how many links inside the
    target were scanned at their targets' paths. Every input is in
    ``inputs_not_scanned`` whatever this line shows. Paths are written with ``repr``,
    so a name holding a control character is read as one.
    """
    named = [item for item in left_out if not item.scanned_at_its_own_path]
    if not named:
        return None
    shown = "; ".join(f"{item.path!r}: {item.reason}" for item in named[:_NAMES_SHOWN])
    text = (
        "kics was run on a copy of the scanned directory that holds no link. "
        f"{_count(len(named), 'input')} of the directory "
        f"{'was' if len(named) == 1 else 'were'} left out of the copy and not "
        f"scanned: {shown}"
    )
    if len(named) > _NAMES_SHOWN:
        text += (
            f"; and {len(named) - _NAMES_SHOWN} more, each of them in the scan's "
            "inputs_not_scanned"
        )
    text += "."
    followed = len(left_out) - len(named)
    if followed == 1:
        text += " One link inside the directory was scanned at its target's path."
    elif followed:
        text += (
            f" {followed} links inside the directory were scanned at their targets' "
            "paths."
        )
    return text


def _hold(directory: Path) -> int | None:
    """Lock ``directory`` for as long as this process keeps the returned descriptor.

    The kernel drops the lock when the process ends, however it ends, which is what
    tells a later run's sweep that the copy is abandoned. None where flock is not
    available (Windows) or the filesystem refuses it. ``_stage_target`` leaves such a
    copy under a name no sweep matches, so it is never swept.
    """
    try:
        import fcntl
    except ImportError:
        return None
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        # A directory that cannot be opened for the lock is unlocked, like one flock
        # refuses, and not raised out of the staging before the copy's removal is
        # registered, which left the directory behind.
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _sweep_abandoned_copies(
    temp_root: Path, older_than: float, *, keep: Sequence[Path] = ()
) -> None:
    """Remove the copies a killed run left in ``temp_root``.

    The ``finally`` that removes a copy does not run when the process is killed
    (SIGKILL, or a SIGTERM with Python's default handling). A copy is removed here only
    when it is this user's, is a real directory whose name starts with
    ``_COPY_PREFIX``, was last modified more than ``older_than`` seconds ago, and no
    process holds its lock (``_hold``). Age alone would not do: a run copying a large
    tree, then scanning it for up to the scan timeout, keeps a copy longer than either.

    A directory in ``keep``, or one holding a directory in ``keep``, is never removed
    whatever its name: the scan's own source and output directories can sit under the
    temporary directory with a name that starts like a copy's, and the name alone does
    not make them one.
    """
    try:
        import fcntl
    except ImportError:
        return
    kept = [Path(os.path.realpath(path)) for path in keep]
    now = time.time()
    try:
        entries = [e for e in os.scandir(temp_root) if e.name.startswith(_COPY_PREFIX)]
    except OSError:
        return
    for entry in entries:
        real = Path(os.path.realpath(entry.path))
        if any(real == held or real in held.parents for held in kept):
            continue
        try:
            fd = os.open(entry.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            # Not a directory, a symlink, already gone, or not readable by us.
            continue
        try:
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or now - st.st_mtime < older_than:
                continue
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue
            shutil.rmtree(entry.path, ignore_errors=True)
        finally:
            os.close(fd)


def _copy_stream(source: Any, destination: Any) -> bool:
    """Copy ``source`` to ``destination``; True when reading the source failed.

    A failed read is the source's problem and leaves the file out; a failed write is
    raised to the caller.
    """
    while True:
        try:
            chunk = source.read(1024 * 1024)
        except OSError:
            return True
        if not chunk:
            return False
        destination.write(chunk)


def _extension(name: str) -> str:
    """The suffix of ``name`` from its last dot, in lower case, as Go's ``filepath.Ext``
    has it (``.json`` for a file named ``.json``); empty when there is no dot."""
    index = name.rfind(".")
    return name[index:].lower() if index >= 0 else ""


def _may_climb(data: bytes) -> bool:
    """Whether a string value in ``data`` could hold a ``..`` component.

    It can only if the file holds two dots in a row, or a backslash (a double-quoted
    YAML scalar and a JSON string write a dot as an escape), or a zero byte (a UTF-16
    or UTF-32 file writes every character with one). A file with none of the three is
    not parsed.
    """
    return b".." in data or b"\\" in data or b"\x00" in data


def _json_strings(data: bytes) -> Iterator[str]:
    """Every string value in the JSON document ``data``, keys left out."""
    stack: List[Any] = [json.loads(data)]
    seen: Set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, (dict, list)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            stack.extend(item.values() if isinstance(item, dict) else item)


def _yaml_strings(data: bytes) -> Iterator[str]:
    """Every scalar value in the YAML documents ``data``, keys left out.

    The documents are composed, not constructed: a tag such as CloudFormation's
    ``!Ref`` does not stop the read, and an alias leads to the node it names, which is
    read once however many times it is named in its document.

    Each document is read on its own. A node is known by its id, and only objects alive
    at the same time have ids of their own. The composer lets go of a document once it
    has yielded it, so a later document can be given the ids of an earlier one's
    nodes, and ids kept from one document to the next would take such a node for one
    already read and skip it with everything below it. ``root`` holds the document
    being read, and every node of it, until the next document replaces it.
    """
    for root in yaml.compose_all(data, Loader=yaml.SafeLoader):
        seen: Set[int] = set()
        stack: List[Any] = [root]
        while stack:
            node = stack.pop()
            if node is None or id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, yaml.ScalarNode):
                yield str(node.value)
            elif isinstance(node, yaml.SequenceNode):
                stack.extend(node.value)
            elif isinstance(node, yaml.MappingNode):
                stack.extend(value for _key, value in node.value)


def _climbs_out(value: str, directory: str, root: str) -> bool:
    """Whether ``value``, joined to ``directory`` and normalized, is a path outside
    ``root`` that exists.

    The join is Go's ``filepath.Join``: a value written as an absolute path is joined
    under the directory, and ``..`` is resolved by the text before the path is opened.
    """
    joined = os.path.normpath(directory + os.sep + value)
    inside = joined == root or joined.startswith(root.rstrip(os.sep) + os.sep)
    return not inside and os.path.exists(joined)


def _names_a_path_outside(data: bytes, relative: str, roots: Sequence[str]) -> bool:
    """Whether a string value in the JSON or YAML file ``data`` names a path that
    exists outside the target.

    ``relative`` is the file's path below the target, and ``roots`` are the
    directories it can be below: the target, and the copy KICS opens it in. A file
    ASH cannot parse is not judged: it is copied as it is. See "What the copy leaves
    open" in the module docstring.
    """
    if not _may_climb(data):
        return False
    directory = posixpath.dirname(relative)
    try:
        values = (
            _json_strings(data)
            if _extension(posixpath.basename(relative)) == ".json"
            else _yaml_strings(data)
        )
        for value in values:
            if ".." not in value:
                continue
            for root in roots:
                here = os.path.join(root, *directory.split("/")) if directory else root
                if _climbs_out(value, here, root):
                    return True
    except (yaml.YAMLError, ValueError, RecursionError):
        return False
    return False


def _copy_file(
    source: Any, destination: Path, relative: str, roots: Sequence[str]
) -> Optional[str]:
    """Copy the open file ``source`` to ``destination``, unless it must be left out.

    Returns None once the file is copied, or the reason it was left out: it names a
    path outside the target (``_names_a_path_outside``), it is too large to check for
    that, or it could not be read. A JSON or YAML file is read whole to be checked, up
    to ``_VALUE_CHECK_LIMIT``; any other file is streamed.

    Raises:
        OSError: ``destination`` could not be written, a full disk for one. The caller
            fails the scan: KICS must not report a partial tree as a complete one.
    """
    if _extension(posixpath.basename(relative)) in _VALUE_SUFFIXES:
        try:
            data = source.read(_VALUE_CHECK_LIMIT + 1)
        except OSError:
            return "it could not be read"
        if len(data) > _VALUE_CHECK_LIMIT:
            return (
                f"it is over {_VALUE_CHECK_LIMIT // (1024 * 1024)} MiB, so ASH did "
                "not check whether it names a path outside the scanned directory"
            )
        if _names_a_path_outside(data, relative, roots):
            return "it names a path outside the scanned directory"
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open_for_write_bytes(destination) as handle:
            handle.write(data)
        return None
    destination.parent.mkdir(parents=True, exist_ok=True)
    with open_for_write_bytes(destination) as handle:
        unreadable = _copy_stream(source, handle)
    if unreadable:
        destination.unlink(missing_ok=True)
        return "it could not be read"
    return None


def _map_strings(document: Any, replace: Any) -> None:
    """Replace each string in ``document``, a parsed JSON value, by ``replace(string)``.

    In place and without recursion, so a deeply nested report cannot exhaust the stack.
    """
    stack: List[Any] = [document]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, str):
                    item[key] = replace(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(item, list):
            for index, value in enumerate(item):
                if isinstance(value, str):
                    item[index] = replace(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)


def _restore_paths(document: Dict[str, Any], copy: _Copy) -> None:
    """Give a parsed KICS SARIF report the paths of the real tree.

    KICS runs from inside the copy with ``--path=.``, so the paths it writes are
    relative to the copy's root, which is the target's own, and name no temporary
    directory. A string that does name the copy, written either way the copy's
    directory can be spelled, is changed to name the target all the same. A spelling
    is changed only where it is a whole path, not inside a longer one and not as the
    start of a longer name: the as-made spelling can be a part of the resolved one
    (``/var/...`` in ``/private/var/...`` on macOS), and a string that names the
    resolved copy then names the target, with nothing of the resolved spelling left
    before it. A run of periods after the spelling starts a longer name only when a
    name character follows it (``<copy>.tf``, ``<copy>.old``, ``<copy>..old``);
    periods with none after them end a sentence, as in a message that ends on the
    path or on an ellipsis, and the path is the copy's own. The converted target's
    locations are then made absolute under its directory, as ASH reads them.
    """
    real = copy.real.as_posix()
    spellings = tuple(
        dict.fromkeys(
            (copy.root.as_posix(), Path(os.path.realpath(copy.root)).as_posix())
        )
    )
    # A spelling names the copy only as a whole path: the character before it is not
    # one a name holds (else it is the tail of a longer path), and what comes after it
    # does not go on with a name. That is a name character, or a run of periods and
    # then one (``<copy>.tf`` and ``<copy>..old`` are file names). Periods with no
    # name character after them end a sentence, as in a message that ends on the path
    # or on an ellipsis, so the path before them is the copy's own. The longer
    # spelling is tried first, so one that holds the other is read whole.
    name_character = r"[\w.~+@%-]"
    goes_on_with_a_name = r"[\w~+@%-]"
    alternatives = "|".join(
        re.escape(spelling) for spelling in sorted(spellings, key=len, reverse=True)
    )
    names_the_copy = re.compile(
        f"(?<!{name_character})(?:{alternatives})"
        rf"(?!{goes_on_with_a_name}|\.+{goes_on_with_a_name})"
    )

    def name_the_target(text: str) -> str:
        return names_the_copy.sub(lambda _match: real, text)

    _map_strings(document, name_the_target)
    if copy.absolute_uris:
        _make_locations_absolute(document, real)


def _make_locations_absolute(document: Dict[str, Any], real: str) -> None:
    """Join the target's directory to each result location's relative path.

    The converted target's results are read by ASH as absolute paths under its work
    directory (``place_converted_results``), where a relative path would read as one
    in the source tree.
    """
    for run in document.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            for key in ("locations", "relatedLocations"):
                for location in result.get(key) or []:
                    physical = (
                        location.get("physicalLocation")
                        if isinstance(location, dict)
                        else None
                    )
                    artifact = (
                        physical.get("artifactLocation")
                        if isinstance(physical, dict)
                        else None
                    )
                    uri = artifact.get("uri") if isinstance(artifact, dict) else None
                    if (
                        isinstance(artifact, dict)
                        and isinstance(uri, str)
                        and uri
                        and not _ABSOLUTE_URI.match(uri)
                    ):
                        artifact["uri"] = posixpath.normpath(posixpath.join(real, uri))


class KicsScannerConfigOptions(ScannerOptionsBase):
    """KICS has no options beyond the ones every scanner has.

    The queries, the config and the ignore handling are fixed by ASH so the scanned
    tree cannot choose them; there is nothing here for the tree to set.
    """


class KicsScannerConfig(ScannerPluginConfigBase):
    name: Literal["kics"] = "kics"
    enabled: bool = True
    options: Annotated[
        KicsScannerConfigOptions,
        Field(description="Configure the kics scanner"),
    ] = KicsScannerConfigOptions()


@ash_scanner_plugin
class KicsScanner(ScannerPluginBase[KicsScannerConfig]):
    """Infrastructure-as-code misconfiguration scanning using KICS."""

    #: Not Python-only: KICS is a native binary.
    python_only: ClassVar[bool | None] = False

    # The queries are installed with the binary and ``kics scan`` makes no network
    # call that its results depend on. The three it makes of its own (Sentry error
    # reports, a full-descriptions request and a version check) are turned off, so an
    # offline run is the same run; see "What KICS sends" in the module docstring.
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED
    # ``--ignore-on-exit=results`` makes "found something" exit 0. Anything else
    # (126 engine error, 70, 130) is a run that did not finish.
    success_exit_codes: ClassVar[Set[int]] = {0}

    #: The facets register row (base/scanner_facets.py). Declaration only. The
    #: native fields name KICS v2.1.20's SARIF and JSON reports as captured in
    #: tests/test_data/scanners/kics/captured (see its README.md); the SARIF is
    #: what the shared pipeline reads, the JSON beside it is read for severity.
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF result ruleId (the KICS query id, a UUID)",
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field="JSON report queries[].severity (CRITICAL..TRACE), joined "
            "to the SARIF result by query_id; the SARIF carries only a rule-level "
            "defaultConfiguration.level",
        ),
        file_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF result locations[].physicalLocation."
            "artifactLocation.uri, a path relative to the copy KICS ran in, whose "
            "root is the target's own; the converted target's are made absolute "
            "under its directory (_restore_paths)",
        ),
        line_range=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF result locations[].physicalLocation.region."
            "startLine (no endLine is written)",
        ),
        column=FacetDecl(
            state=FacetState.NA,
            reason="KICS regions carry startLine only (captured positive.sarif)",
        ),
        message=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF result message.text (the actual value, e.g. "
            "'acl' is equal 'public-read')",
        ),
        resource_id=FacetDecl(
            state=FacetState.DROPPED,
            native_field="JSON report queries[].files[].search_key "
            "(e.g. aws_s3_bucket[b].acl=public-read)",
            reason="the JSON report is read for severity only; search_key is a "
            "query-specific locator that includes an attribute path, and "
            "resource_name is the name attribute for some queries and 'n/a' "
            "for others, so neither is a stable resource id as it stands",
        ),
        resource_type=FacetDecl(
            state=FacetState.DROPPED,
            native_field="JSON report queries[].files[].resource_type "
            "(e.g. aws_s3_bucket)",
            reason="the JSON report is read for severity only; the value is "
            "'n/a' for queries that report an absent resource",
        ),
        package_name=FacetDecl(
            state=FacetState.NA,
            reason="infrastructure-as-code findings name no package",
        ),
        package_version=FacetDecl(
            state=FacetState.NA,
            reason="infrastructure-as-code findings name no package",
        ),
        package_path=FacetDecl(
            state=FacetState.NA,
            reason="infrastructure-as-code findings name no package",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="misconfiguration queries carry no CVE taxonomy",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.DROPPED,
            native_field='JSON report queries[].cwe (e.g. "732")',
            reason="the JSON report is read for severity only; the SARIF "
            "relationships point at KICS' own category taxonomy, not at CWE",
        ),
        fingerprints=FacetDecl(
            state=FacetState.DROPPED,
            native_field="JSON report queries[].files[].similarity_id (a sha256)",
            reason="the JSON report is read for severity only; the SARIF "
            "results carry no partialFingerprints",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="KICS reports expected and actual values, not a fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.DROPPED,
            native_field="JSON report queries[].files[].expected_value "
            "(e.g. 'acl' should equal to 'private')",
            reason="the JSON report is read for severity only",
        ),
        snippet=FacetDecl(
            state=FacetState.NA,
            reason="KICS regions carry no snippet in either report "
            "(captured positive.sarif and positive.json)",
        ),
        references=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF rule helpUri (the provider documentation page "
            "for the resource the query checks), read into the flat references "
            "when the result carries no relatedLocations",
        ),
        tags=FacetDecl(
            state=FacetState.NA,
            reason="KICS writes no tags in either report; the adapter adds the "
            "'iac' tag after the read, so the raw output carries none",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field="SARIF result message.properties (platform, riskScore) "
            "and rule properties.riskScore; the adapter adds issue_severity",
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="kics",
            network=opsf.NetworkFacet(
                # The row declares what the tool sends to its own vendor, which ASH
                # turns off; the three switches follow KICS v2.1.20's source, so
                # the send stays declared (see ``unconfirmed``) and the package
                # stays in the off-host table of config/plugin_module_trust.py.
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                fetches=(opsf.Fetched.VENDOR_REPORT,),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.UNCHANGED,
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.NONE,
                sandbox_tension="the tool's own sends need a network and the "
                "sandbox declaration grants none, but ASH turns each send off "
                "whether the sandbox is on or not, and the sandbox is off by "
                "default, so a run sends nothing under either setting",
                source="kics_scanner.py offline_strategy, sandbox_requirements, "
                "kics_environment and _build_arguments; the queries are "
                "installed beside the binary. Left as it ships KICS would send "
                "error reports to Sentry, ask its descriptions service for the "
                "full text of the queries that fired, and send that service its "
                "version (module docstring, What KICS sends). ASH turns each off: "
                "DISABLE_CRASH_REPORT=false with SENTRY_DSN removed, "
                "--disable-full-descriptions, and KICS_DESCRIPTIONS_ENDPOINT at "
                "a closed loopback port (127.0.0.1:9), so nothing is sent",
                unconfirmed="the three switches follow KICS v2.1.20's source, "
                "read as text; the binary was not run under a packet capture, so "
                "whether the release carries a Sentry DSN and a descriptions URL "
                "at all, and what a run does when its request to the closed port "
                "is refused, are open. The sandbox, when it is on, grants no "
                "network as well, and is off by default",
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=("kics.json",),
                non_finding_artifacts=(),
                note="the JSON report beside the SARIF is read for the per-query "
                "severity join",
            ),
            targets=opsf.TargetsFacet(
                kinds=(
                    opsf.TargetKind.IAC_TERRAFORM,
                    opsf.TargetKind.IAC_CLOUDFORMATION,
                    opsf.TargetKind.IAC_KUBERNETES,
                    opsf.TargetKind.IAC_OTHER,
                    opsf.TargetKind.DOCKERFILES,
                ),
                tool_type=ScannerToolType.IAC,
                selection="KICS walks a copy of the target that holds no link "
                "(_stage_target) and picks the files of the platforms it reads "
                "(Terraform, CloudFormation, Kubernetes, Ansible, OpenAPI, "
                "Pulumi, ARM, Dockerfile, Compose and others); every link and "
                "file the copy leaves out is named in inputs_not_scanned; "
                "nothing_to_scan_reason is None",
                covers_note="a community scanner; it declares no covers display string",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.USER_INSTALLED_CLI,
                external_programs=("kics",),
                invocations=opsf.Invocations.PER_TARGET,
                invocation_note="one kics scan per target (source, converted)",
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="the user's installed kics, absent from TOOL_VERSIONS, so "
                "ASH provisions no platform. The pin is deferred: the change "
                "that pinned gosec, kingfisher, credsweeper and ggshield left "
                'kics out because "its pinned queries/libraries assets need a '
                "tree-unpack install step the download table cannot express "
                'yet"',
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.NOT_IN_IMAGE,
                reason=(
                    "the user installs it: ASH has no download rows for kics yet, "
                    "because its queries and libraries assets need a tree-unpack "
                    "install step the download table cannot express, so the image "
                    "does not carry it"
                ),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.NATIVE,
                note="the exact per-query severity is joined in from the JSON "
                "report; the SARIF level alone cannot tell CRITICAL from HIGH",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.INLINE_COMMENT,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.YES,
                        surface="# kics-scan ignore and # kics-scan "
                        "disable=<query-id> comments in the scanned files; "
                        "v2.1.20 has no flag that turns them off",
                        cite="kics_scanner.py module header, Not controllable",
                    ),
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.IGNORE_FILE,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.NO,
                        surface="a kics.config in the scanned directory and the "
                        ".gitignore paths: ASH passes an explicit empty --config "
                        "and --exclude-gitignore",
                        cite="kics_scanner.py module header, Invocation",
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.POSITIONAL_ONLY,
                note="the JSON report carries a similarity_id per finding that "
                "ASH does not read; the SARIF has none, so identity is file and "
                "line through the shared floor",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="no options: the queries, config and ignore "
                "handling are fixed by ASH so the scanned tree cannot choose "
                "them",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0,),
                semantics="with --ignore-on-exit=results a completed run exits "
                "0 whatever it found; 126 (engine error), 70 and 130 fail the "
                "scan",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.USER_INSTALLED,
                selection_surfaces=("ash_kics_plugins in ash_plugin_modules",),
                upstream_license="Apache-2.0 (source: the KICS v2.1.20 LICENSE, "
                "read in the release archive; pin deferred)",
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.NONE,),
                note="infrastructure-as-code files in the scan set; the queries "
                "must sit beside the binary",
            ),
        )
    )

    # No network and no extra path. The sandbox passes only the variables it lists,
    # and ASH sets two for KICS (``kics_environment``), so they are named here; see
    # "Sandbox" in the module docstring.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        env_names=KICS_ENV_NAMES
    )

    #: The copy the run in progress is given (``_stage_target``); None between runs.
    _staged: Optional[_Copy] = PrivateAttr(default=None)
    #: What removes the copy: its directory, the lock on it and the sandbox grant for
    #: it (``_release_copy``).
    _copy_cleanup: ExitStack = PrivateAttr(default_factory=ExitStack)

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = KicsScannerConfig()
        self.command = "kics"
        self.subcommands = ["scan"]
        self.tool_type = ScannerToolType.IAC
        # The argv is assembled in _execute_scan; ToolArgs stays empty so nothing
        # from the base resolver can add a token KICS would misread.
        self.args = ToolArgs(extra_args=[])
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "KicsScanner":
        """Install from the ``kics`` rows of the download table, once it has them.

        ``utils/tool_downloads.py`` has none yet, so today ``ash dependencies install
        --tool kics`` installs nothing and the user installs KICS. The rows are a
        central edit the integration lane makes (see the plugin's README). Until they
        exist the scanner still constructs, with no install command: a missing row
        must not make the scanner unconstructible, because that breaks discovery for
        every scan that lists the module.
        """
        try:
            self.custom_install_commands.update(pinned_tool_install_commands("kics"))
        except ToolNotProvisionableError:
            ASH_LOGGER.debug(
                "kics has no pinned download rows yet; `ash dependencies install "
                "--tool kics` has nothing to install"
            )
        return self

    # ------------------------------------------------------------------
    # Inputs
    # ------------------------------------------------------------------

    def _source_dir(self) -> Path:
        if self.context is None:
            raise ScannerError("KicsScanner has no plugin context")
        return Path(self.context.source_dir)

    def nothing_to_scan_reason(self) -> Optional[str]:
        """None: KICS walks the target itself and picks the files it understands."""
        return None

    def _assets_dir(self) -> Path:
        """The directory holding ``queries`` and ``libraries``, next to the binary.

        Raises:
            ScannerError: KICS is not found, or none of ``ASSET_DIR_CANDIDATES``
                holds both directories.
        """
        found = find_executable(self.command or "kics")
        if not found:
            raise ScannerError("kics executable not found in PATH")
        binary_dir = Path(os.path.realpath(found)).parent
        tried: List[str] = []
        for candidate in ASSET_DIR_CANDIDATES:
            assets = Path(os.path.normpath(binary_dir / candidate))
            tried.append(assets.as_posix())
            if (assets / "queries").is_dir() and (assets / "libraries").is_dir():
                return assets
        raise ScannerError(
            "kics was found but its queries were not: the release archive holds only "
            "the binary, and ASH looks for the assets directory (with queries and "
            f"libraries in it) at {', '.join(tried)}. ASH does not install KICS yet: "
            "put the release's assets directory in one of those places."
        )

    def _empty_config(self, output_dir: Path) -> Path:
        """An empty KICS config written outside the tree, passed with ``--config``.

        KICS loads a ``kics.config`` from the scanned directory when it is given
        none, and that file can drop paths and queries. ``{}`` is valid and
        overrides it (measured).
        """
        stub = output_dir / "kics-no-config.json"
        stub.parent.mkdir(parents=True, exist_ok=True)
        with open_for_write(stub) as handle:
            handle.write("{}\n")
        return Path(os.path.abspath(stub))

    def _build_arguments(
        self, target: Path, output_dir: Path, config_stub: Path, assets: Path
    ) -> List[str]:
        """The full KICS argv for one target. Every option is one token.

        KICS is run from inside the copy of ``target`` (``_stage_target``) and told to
        scan ``.``, so ``target`` is not in the argument list: the copy's root is the
        target's own, and no temporary directory is named in the argv, in the
        invocation record or in a report. ASH's output directory inside ``target`` is
        not in the copy, so no ``--exclude-paths`` is passed.
        """
        return [
            self.command or "kics",
            *self.subcommands,
            "--no-progress",
            "--no-color",
            "--silent",
            "--disable-secrets",
            # The second of KICS' three sends; the other two are turned off in the
            # environment (``kics_environment``). See "What KICS sends".
            "--disable-full-descriptions",
            "--ignore-on-exit=results",
            "--exclude-gitignore",
            "--report-formats=json,sarif",
            f"--output-name={REPORT_NAME}",
            f"--output-path={output_dir.as_posix()}",
            f"--config={config_stub.as_posix()}",
            f"--queries-path={(assets / 'queries').as_posix()}",
            f"--libraries-path={(assets / 'libraries').as_posix()}",
            "--path=.",
        ]

    # ------------------------------------------------------------------
    # The copy
    # ------------------------------------------------------------------

    def _stage_target(self, target: Path, target_type: TargetType) -> _Copy:
        """Copy the regular files of ``target`` into a new directory, and return it.

        KICS can read any link that leaves the target and has no option that leaves one
        out (see "Links leaving the tree" in the module docstring), so it is not given
        the target but a copy that holds no link, the way snyk-code is given one
        (``SnykCodeScanner._stage_source``).

        What the walk finds, the same walk the other scanners make (it enters no link to
        a directory):

        * a regular file is copied at its own path, ASH's own output directories inside
          the target (``_ash_output_dirs_inside``) left out, and read through
          ``open_in_scanned_tree``, so a file with a second hard link or one that is not
          a regular file is not copied. A JSON or YAML file that names a path outside
          the target is not copied either (``_names_a_path_outside``), and none is read
          over ``_VALUE_CHECK_LIMIT``. Each of these is recorded;
        * a link that leaves the target, to a file or to a directory, is recorded,
          wherever it is, ASH's output directory included;
        * a link that stays inside the target, or leads to the target itself, is
          recorded outside ASH's output directory, with whether what it leads to is in
          the copy, where KICS scans it at its own path.
        * a directory the walk cannot list, and an entry whose type it cannot read, is
          recorded wherever it is, ASH's output directory included: nothing below it
          is copied. The walk logs nothing of it (it fills ``unlisted``), and the scan
          set's walk, which warns of one, covers the source directory and not the
          converted one.

        The records are ``inputs_not_scanned``, and the one warning of a run names each
        input KICS did not scan (``_left_out_warning``).

        The copy lives under the system temporary directory, outside the scanned
        directory, the output directory and the scan's source directory (on a converted
        run the scanned directory is the converted one, under the output directory),
        as snyk-code's does for the first two. ``_copy_cleanup`` removes it, releases
        its lock and, under a sandbox, drops the grant that lets KICS read it. A
        killed run skips that, so each run first removes the copies killed runs left
        (``_sweep_abandoned_copies``), never one of those three directories.

        Raises:
            ScannerError: The temporary directory is inside the scanned directory, the
                output directory or the scan's source directory, or the copy could not
                be written (a full disk, say). KICS would otherwise scan part of the
                tree and report a complete scan.
        """
        from automated_security_helper.utils.sandbox.scope import (
            SandboxScope,
            active_scope,
            sandbox_scope,
        )

        real = Path(os.path.abspath(target))
        if self.context is None:
            raise ScannerError("KicsScanner has no plugin context")
        output = Path(self.context.output_dir)
        source = Path(self.context.source_dir)
        temp_root = Path(os.path.realpath(tempfile.gettempdir()))
        # The scan's source directory on every run: on a converted run the target is a
        # directory under the output directory and says nothing of it.
        for name, directory in (
            ("scanned directory", real),
            ("output directory", output),
            ("source directory", source),
        ):
            inside = Path(os.path.realpath(directory))
            if temp_root == inside or inside in temp_root.parents:
                raise ScannerError(
                    "kics makes its copy of the scanned directory under the temporary "
                    f"directory {temp_root}, which is inside the {name}. Set TMPDIR "
                    "to a directory outside both."
                )
        _sweep_abandoned_copies(
            temp_root,
            older_than=self._effective_scan_timeout() or _UNBOUNDED_SWEEP_AGE_SECONDS,
            # Never the scan's own directories, whatever they are named: this run's
            # target, the output directory and the scan's source directory.
            keep=(real, output, source),
        )
        # Made under a name no sweep matches: a later run's sweep removes a directory
        # that starts with ``_COPY_PREFIX``, is old enough and holds no lock, so a copy
        # takes that name only once this process holds its lock.
        root = Path(tempfile.mkdtemp(prefix=_UNSWEPT_COPY_PREFIX))
        held = _hold(root)
        if held is not None:
            # The lock stays with the directory through the rename. A copy with no lock,
            # or one that cannot be renamed, keeps the name it was made under and is
            # never swept.
            sweepable = root.with_name(
                _COPY_PREFIX + root.name.removeprefix(_UNSWEPT_COPY_PREFIX)
            )
            try:
                os.rename(root, sweepable)
            except OSError:
                pass
            else:
                root = sweepable
        # Registered first, so it is released last: the copy is removed while the lock
        # still says it is in use.
        if held is not None:
            self._copy_cleanup.callback(os.close, held)
        self._copy_cleanup.callback(shutil.rmtree, root, ignore_errors=True)

        files: List[str] = []
        leaving_directory_links: List[str] = []
        unlisted: List[str] = []
        leaving_file_links = set(
            file_links_leaving_tree(
                real,
                all_files=files,
                directory_links=leaving_directory_links,
                unlisted=unlisted,
            )
        )
        # The walk counts a link to a directory as leaving the tree unless the link
        # leads strictly below the directory. One that leads to the directory itself
        # leaves nothing out: every file below the directory is in the copy, at its own
        # path. It is recorded with the links inside the tree, below.
        real_resolved = Path(os.path.realpath(real))

        def leads_to_the_directory(name: str) -> bool:
            # By device and inode: a second path to the directory (a bind mount, as
            # container mode makes) and its name in another case on a case-insensitive
            # volume are the directory, though their real paths are not its own. The
            # real paths decide where the identity cannot: a link or directory that
            # cannot be read, or a file system with no inode numbers, which gives every
            # directory on it one identity. A link they do not unify stays among the
            # links that leave the tree, which names it.
            try:
                if os.stat(real).st_ino:
                    return os.path.samefile(real / name, real)
            except (OSError, ValueError):
                pass
            return Path(os.path.realpath(real / name)) == real_resolved

        links_to_the_directory = {
            name for name in leaving_directory_links if leads_to_the_directory(name)
        }
        output_directories = [
            relative.as_posix() for relative in self._ash_output_dirs_inside(real)
        ]

        def in_output_directory(name: str) -> bool:
            return any(
                name == directory or name.startswith(f"{directory}/")
                for directory in output_directories
            )

        left_out: List[_LeftOut] = []
        left_out.extend(
            _leaving_link(name, True)
            for name in leaving_directory_links
            if name not in links_to_the_directory
        )
        inside_file_links: List[str] = []
        copied: Set[str] = set()
        roots = (os.fspath(real), os.fspath(root))
        for name in sorted(files):
            if name in leaving_file_links:
                left_out.append(_leaving_link(name, False))
                continue
            if in_output_directory(name):
                continue
            try:
                handle = open_in_scanned_tree(real / name, real)
            except TreeInputRefused as refusal:
                if refusal.reason == REASON_SYMLINK:
                    inside_file_links.append(name)
                else:
                    left_out.append(_file_left_out(name, refusal.reason))
                continue
            except OSError as error:
                left_out.append(
                    _file_left_out(
                        name, f"it could not be opened ({type(error).__name__})"
                    )
                )
                continue
            with handle:
                try:
                    why = _copy_file(handle, root / name, name, roots)
                except OSError as error:
                    # Said without the error's own text: it names the copy's path.
                    raise ScannerError(
                        "kics could not write its copy of the scanned directory "
                        f"({error.strerror or type(error).__name__}), so KICS was "
                        "not run on a partial tree"
                    ) from error
            if why is None:
                copied.add(name)
            else:
                left_out.append(_file_left_out(name, why))

        # Links inside the target are judged against the files the copy holds: KICS
        # scans what one leads to at its own path only if that is in the copy.
        copied_directories: Set[str] = set()
        for name in copied:
            parent = posixpath.dirname(name)
            while parent and parent not in copied_directories:
                copied_directories.add(parent)
                parent = posixpath.dirname(parent)
        for name in inside_file_links:
            try:
                leads_to = (
                    Path(os.path.realpath(real / name))
                    .relative_to(real_resolved)
                    .as_posix()
                )
            except (OSError, ValueError):
                leads_to = ""
            left_out.append(_link_inside(name, False, leads_to in copied))
        inside_directory_links = inside_tree_directory_links(real, unlisted=unlisted)
        for name, leads_to in inside_directory_links.items():
            if not in_output_directory(name):
                left_out.append(
                    _link_inside(name, True, leads_to in copied_directories)
                )
        # A link to the scanned directory leads to everything the copy holds.
        for name in links_to_the_directory:
            if not in_output_directory(name):
                left_out.append(_link_inside(name, True, bool(copied)))
        # Both walks meet each directory, so each is in ``unlisted`` twice. Nothing
        # below one is in ``files``, and no link below it was found, so it is recorded
        # here: one input for what the copy lacks under it.
        left_out.extend(_unlisted_left_out(name) for name in sorted(set(unlisted)))

        left_out.sort()
        self.inputs_not_scanned = [
            {"path": item.path, "reason": item.reason} for item in left_out
        ]
        warning = _left_out_warning(left_out)
        if warning is not None:
            self._plugin_log(warning, target_type=target_type, level=logging.WARNING)
        self._plugin_log(
            f"Scanning a copy of {_count(len(copied), 'file')} of the {target_type} "
            f"directory; {_count(len(left_out), 'input')} in inputs_not_scanned.",
            target_type=target_type,
            level=logging.DEBUG,
        )

        scope = active_scope()
        if isinstance(scope, SandboxScope):
            # Under a sandbox KICS may read its scan target; make that the copy.
            self._copy_cleanup.enter_context(
                sandbox_scope(dataclasses.replace(scope, scan_target=root))
            )
        self._staged = _Copy(
            root=root, real=real, absolute_uris=target_type == "converted"
        )
        return self._staged

    def _release_copy(self) -> None:
        """Remove the copy, release its lock and drop its sandbox grant, if there is one.

        Safe to call again. A failure to remove is logged, and it must not replace the
        scan's own result or error. A copy that is not removed stays in the temporary
        directory. One staged with its lock takes the name a later run's sweep matches,
        and the sweep removes it once this process has ended and the copy is old
        enough. One staged without the lock, one that could not take that name, and
        every copy where flock is not available (Windows) are never swept and stay
        until they are removed by hand.
        """
        self._staged = None
        try:
            self._copy_cleanup.close()
        except Exception as error:
            self._plugin_log(
                "kics could not remove its copy of the scanned directory "
                f"({type(error).__name__}); it may stay in the temporary directory.",
                level=logging.WARNING,
            )

    # ------------------------------------------------------------------
    # The scan
    # ------------------------------------------------------------------

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: Any = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """The template scan, with the copy KICS ran on removed however the scan ends.

        ``_execute_scan`` makes the copy (``_stage_target``), and the template has no
        hook that runs after the report is read, so the removal is here, where a
        finding, a failure and a raise all pass. ``inputs_not_scanned`` is reset first,
        per target: one instance scans the source and then the converted target, and a
        run that returns before it makes a copy (an empty tree, a missing dependency)
        must not report the last target's inputs as its own.
        """
        self.inputs_not_scanned = []
        try:
            return super().scan(
                target, target_type, global_ignore_paths, config, *args, **kwargs
            )
        finally:
            self._release_copy()

    def _subprocess_cwd(self, results_dir: Path) -> Path | None:
        """The copy: KICS scans its working directory (``--path=.``).

        Raises:
            ScannerError: There is no copy. KICS then runs nowhere, and never in the
                scanned directory with ``--path=.``, which would give it the links.
        """
        if self._staged is None:
            raise ScannerError("kics has no copy of the scanned directory to run in")
        return self._staged.root

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        """Resolve the argv, the environment and the SARIF report path for one KICS run.

        KICS is run on a copy of ``target`` that holds no link (``_stage_target``),
        from inside it (``_subprocess_cwd``). No target is refused for its links: the
        ones the copy leaves out are recorded in ``inputs_not_scanned``. The copy is
        made last, after the binary and its assets are found and the report paths are
        set, the one step here that costs anything; ``scan()`` removes it.

        The environment is the operator's with KICS' own sends turned off
        (``kics_environment``). It is the environment the tool starts from. With the
        sandbox on, only the variables the sandbox lists reach the tool (see the
        ``_execute_scan`` docstring in ``base/scanner_plugin.py``).

        ``global_ignore_paths`` is not translated into KICS options: it is applied to
        every scanner's SARIF by ``apply_suppressions_to_sarif``.
        """
        if self.results_dir is None:
            raise ScannerError("KicsScanner has no results directory")
        assets = self._assets_dir()
        # Absolute: the output path names the real output directory.
        output_dir = Path(self.results_dir).absolute().joinpath(target_type)
        output_dir.mkdir(exist_ok=True, parents=True)
        results_file = output_dir / f"{REPORT_NAME}.sarif"
        # A report left by an earlier run must not be read as this run's.
        results_file.unlink(missing_ok=True)
        (output_dir / f"{REPORT_NAME}.json").unlink(missing_ok=True)
        stub = self._empty_config(output_dir)
        self._stage_target(target, target_type)
        final_args = self._build_arguments(target, output_dir, stub, assets)
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        return final_args, results_file, kics_environment(snapshot_environ())

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse the report of a run KICS did not finish (any exit but 0).

        The report of a run that finished is given the real tree's paths
        (``_restore_paths``) before anything else reads it.
        """
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"kics exited {self.exit_code}; with --ignore-on-exit=results it "
                "exits 0 when it ran to completion (whatever it found), so this run "
                "failed"
            )
        report = super()._read_results_file(results_file)
        if isinstance(report, dict) and self._staged is not None:
            _restore_paths(report, self._staged)
        return report

    def _describe_scan_failure(
        self,
        exc: Exception,
        results_file: Optional[Path],
        tool_started: bool = True,
    ) -> str:
        """The failure and where KICS' log is, without quoting it.

        KICS' output can quote the scanned files, so it stays in the log file.
        """
        detail = f"{self.__class__.__name__} scan failed: {exc}"
        if not tool_started or results_file is None:
            return f"{detail} (kics was not started)"
        log_path = Path(results_file).parent / f"{self.__class__.__name__}.stderr.log"
        if self.scan_could_not_stop is not None:
            # No code was returned: KICS may still be running, and the code the
            # timeout recorded is not one it returned.
            return (
                f"{detail} (no exit code: ASH could not stop kics). kics' log is not "
                f"quoted here; see {log_path.as_posix()}"
            )
        return (
            f"{detail} (exit code {self.exit_code}). kics' log is not quoted here; "
            f"see {log_path.as_posix()}"
        )

    def _process_command_response(self, response: Dict[str, Any]) -> None:
        """Count the exit code, and keep KICS' stderr out of ``self.errors``."""
        super()._process_command_response(
            {key: value for key, value in response.items() if key != "stderr"}
        )

    # ------------------------------------------------------------------
    # The report
    # ------------------------------------------------------------------

    @staticmethod
    def _output_dir_of(final_args: List[str]) -> Optional[Path]:
        for token in final_args:
            if token.startswith("--output-path="):
                return Path(token.split("=", 1)[1])
        return None

    def _query_severities(self, final_args: List[str]) -> Optional[Dict[str, str]]:
        """``query id -> KICS severity`` from the JSON report, or None."""
        output_dir = self._output_dir_of(final_args)
        reason = None
        if output_dir is None:
            reason = "its report directory is unknown"
        else:
            try:
                raw = read_bytes_at_most(
                    output_dir / f"{REPORT_NAME}.json", _JSON_READ_LIMIT + 1
                )
                if len(raw) > _JSON_READ_LIMIT:
                    raise ValueError("the JSON report is too large")
                document = json.loads(raw.decode("utf-8"))
                if not isinstance(document, dict):
                    raise ValueError("the JSON report is not an object")
                table: Dict[str, str] = {}
                for query in document.get("queries") or []:
                    if not isinstance(query, dict):
                        continue
                    query_id, severity = query.get("query_id"), query.get("severity")
                    if isinstance(query_id, str) and isinstance(severity, str):
                        table[query_id] = severity.upper()
                return table
            except (OSError, ValueError) as exc:
                reason = f"it could not be read ({type(exc).__name__})"
        self._plugin_log(
            f"Could not read KICS' JSON report because {reason}; each result is "
            "rated from its rule's SARIF level, which cannot tell CRITICAL from HIGH, "
            "so the more severe one is used.",
            level=logging.WARNING,
        )
        return None

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
    ) -> SarifReport:
        """Rate every result by its query's KICS severity, level and kind agreeing."""
        severities = self._query_severities(final_args)
        for run in sarif_report.runs or []:
            rule_levels: Dict[str, str] = {}
            driver = run.tool.driver if run.tool else None
            for rule in (driver.rules if driver and driver.rules else []) or []:
                config = rule.defaultConfiguration
                if rule.id and config is not None and config.level is not None:
                    rule_levels[rule.id] = getattr(config.level, "value", config.level)
            for result in run.results or []:
                kics_severity = (severities or {}).get(result.ruleId or "")
                if kics_severity not in KICS_SEVERITY_MAP:
                    level_name = rule_levels.get(result.ruleId or "", "error")
                    kics_severity = RULE_LEVEL_FALLBACK.get(level_name, "CRITICAL")
                ash_severity, level, kind = KICS_SEVERITY_MAP[kics_severity]
                result.level = level
                result.kind = kind
                tags = list(getattr(result.properties, "tags", None) or [])
                if "iac" not in tags:
                    tags.append("iac")
                if result.properties is None:
                    result.properties = PropertyBag(tags=tags)
                else:
                    result.properties.tags = tags
                setattr(result.properties, "issue_severity", ash_severity)  # noqa: B010
        return sarif_report

    def validate_plugin_dependencies(self) -> bool:
        if self.dependency_unavailable_reason:
            return False
        found = find_executable(self.command or "kics")
        if not found:
            ASH_LOGGER.warning(
                "kics executable not found in PATH. ASH does not install KICS yet: "
                "install it from a KICS release, with its assets directory (queries "
                "and libraries) beside the executable or in ../share/kics/assets."
            )
        return found is not None


__all__ = [
    "ASSET_DIR_CANDIDATES",
    "CLOSED_DESCRIPTIONS_ENDPOINT",
    "CRASH_REPORT_ENV",
    "DESCRIPTIONS_ENDPOINT_ENV",
    "KICS_ENV_NAMES",
    "KICS_SEVERITY_MAP",
    "KicsScanner",
    "KicsScannerConfig",
    "KicsScannerConfigOptions",
    "REPORT_NAME",
    "RULE_LEVEL_FALLBACK",
    "SENTRY_DSN_ENV",
    "kics_environment",
]
