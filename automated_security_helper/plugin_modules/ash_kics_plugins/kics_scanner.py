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
--libraries-path=<assets>/libraries [--exclude-paths=<ASH output dir>]
--path=<target>``

It runs with the environment ``kics_environment`` builds (see "What KICS sends"):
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
* ``--exclude-paths=<dir>``: KICS walks the whole target, so ASH's own output
  directory inside the source tree is excluded by absolute path (measured to match).
* ``--path`` is the target. The working directory is the source directory, so report
  URIs come out source-relative.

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

Links leaving the tree
----------------------
KICS reads through some links and not others, and ``_refuse_links_leaving`` refuses a
target holding one it reads, naming the link, before KICS starts. This is a reading of
the v2.1.20 source (Checkmarx/kics, commit e1f23cad9640f55b963f22a116b04906b8c16ac6),
of Go go1.25.0 and of Helm v3.19.4, not a run of the tool. Paths are in KICS unless
named.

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
  link (above), so it is Helm's loader that does this, and ``_refuse_links_leaving``
  puts each link to the rule below at every path Helm can reach it by
  (``through_directory_links``).
* No option keeps one link out. KICS has no flag about links
  (``internal/console/assets/scan-flags.json``). ``--exclude-paths`` stats each value,
  which follows a link, and keeps the result under the value's base name
  (``filesystem.go`` L64 and L80). The walk skips an entry only when it is the same
  file as one of those, by device and inode (``filesystem.go`` L259 and L273, Go
  ``os/types_unix.go`` L29), and a walked link has its own inode, so naming a link
  does not exclude it, and naming its target does not either. The analyzer's own
  match of a path (``analyzer.go`` L792) comes after the read ``GetExtension`` makes.

A link is therefore refused when it is below a chart, or when it is a link to a file
whose name has no extension or has one of those above. The extension is compared
without regard to case, since KICS's own comparison was not read. Every other link, to
a file with another extension and to a directory outside a chart, is left alone. Not
covered: the analyzer's own list of extensions was not read, and is taken to be the
parsers'; and a ``.helmignore`` that would leave a link out of a chart does not excuse
it. A file a JSON or YAML value, or a Terraform sibling, names is opened only when it
has a parser's extension, which the rule above covers.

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
passes them. No inherited ``KICS_*`` variable and no ``SENTRY_DSN`` is passed.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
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
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import (
    ScannerError,
    ToolNotProvisionableError,
)
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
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
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.fs_guard import (
    open_for_write,
    read_bytes_at_most,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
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

    ``SENTRY_DSN`` and every name starting ``KICS_`` are removed first, and then
    ``DISABLE_CRASH_REPORT`` and ``KICS_DESCRIPTIONS_ENDPOINT`` are set, so the
    endpoint is not removed with the rest of its prefix. Names are compared in upper
    case, because Windows folds the case of a variable's name. ``parent`` is not
    changed.
    """
    env = {
        name: value
        for name, value in parent.items()
        if name.upper() != SENTRY_DSN_ENV
        and not name.upper().startswith(KICS_ENV_PREFIX)
    }
    env[CRASH_REPORT_ENV] = "false"
    env[DESCRIPTIONS_ENDPOINT_ENV] = CLOSED_DESCRIPTIONS_ENDPOINT
    return env


#: The extensions KICS opens a link to a file for (KICS v2.1.20, the parsers'
#: ``SupportedExtensions``; see "Links leaving the tree" in the module docstring), in
#: lower case. ``Dockerfile`` and ``tfvars`` are opened by their whole name, and a
#: name with no extension at all is read to tell whether it is a Dockerfile, so
#: ``kics_reads_link`` also takes both.
KICS_FILE_EXTENSIONS = (
    ".json",
    ".yaml",
    ".yml",
    ".tf",
    ".tfvars",
    ".bicep",
    ".dockerfile",
    ".ubi8",
    ".debian",
    ".proto",
    ".sh",
    ".cfg",
    ".conf",
    ".ini",
)

#: A directory holding this file is rendered as a Helm chart, which follows every
#: link below it.
HELM_CHART_FILE = "Chart.yaml"


def _extension(name: str) -> str:
    """Go's ``filepath.Ext``, in lower case: the suffix from the last dot, else empty."""
    dot = name.rfind(".")
    return name[dot:].lower() if dot >= 0 else ""


def _inside_a_helm_chart(link: LinkLeavingTree, target: Path) -> bool:
    """Whether a directory from ``target`` down to the link's own holds ``Chart.yaml``."""
    directory = Path(target)
    for parent in ("", *link.parents):
        directory = directory / parent
        if os.path.lexists(directory / HELM_CHART_FILE):
            return True
    return False


def kics_reads_link(link: LinkLeavingTree, target: Path) -> bool:
    """Whether KICS reads ``link``, a link leaving ``target``.

    A link below a Helm chart is read, to a file or to a directory, whatever its name:
    the chart's loader follows links. Outside a chart, a link to a directory is not
    entered or opened, and a link to a file is read when its name has no extension,
    which KICS reads whole to tell whether it holds a Dockerfile, or has one that a
    parser lists. The extension is compared without regard to case, which is the safe
    side of a comparison KICS's own source was not read for. See "Links leaving the
    tree" in the module docstring.
    """
    if _inside_a_helm_chart(link, target):
        return True
    if link.is_directory:
        return False
    extension = _extension(link.name)
    return extension == "" or extension in KICS_FILE_EXTENSIONS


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
            "artifactLocation.uri",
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
                selection="KICS walks the whole target itself and picks the "
                "files of the platforms it reads (Terraform, CloudFormation, "
                "Kubernetes, Ansible, OpenAPI, Pulumi, ARM, Dockerfile, Compose "
                "and others); nothing_to_scan_reason is None",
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
                upstream_license="Apache-2.0 (source: the pinned KICS v2.1.20 "
                "LICENSE, read in the release archive)",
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
        """The full KICS argv for one target. Every option is one token."""
        args: List[str] = [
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
        ]
        target_abs = Path(os.path.abspath(target))
        for relative in self._ash_output_dirs_inside(target):
            excluded = Path(os.path.normpath(target_abs / relative))
            # A comma would split the value into two paths.
            if "," not in excluded.as_posix():
                args.append(f"--exclude-paths={excluded.as_posix()}")
        args.append(f"--path={self._scan_path(target)}")
        return args

    def _scan_path(self, target: Path) -> str:
        """``.`` for the source (the subprocess's working directory), else absolute."""
        if Path(target).absolute() == self._source_dir().absolute():
            return "."
        return Path(target).absolute().as_posix()

    # ------------------------------------------------------------------
    # The scan
    # ------------------------------------------------------------------

    def _refuse_links_leaving(self, target: Path) -> None:
        """Refuse a target holding a link leaving it that KICS reads.

        KICS reads a link to a file whose name has no extension or one a parser
        lists, and every link below a Helm chart, and it has no option that leaves
        one out (see "Links leaving the tree" in the module docstring). The links
        come from ``links_leaving_target``, which reads no ignore file and finds a
        link to a file or to a directory at any depth. ``--exclude-paths`` for ASH's
        output directory is passed as before, and does not excuse a link inside it,
        since KICS's analyzer reads through links under an excluded directory.

        Raises:
            ScannerError: Naming the first such link. KICS is then not run on
                ``target``.
        """
        refusal = reachable_link_refusal(
            target,
            "kics",
            "kics opens a link whose name ends in a file type it scans, reads one "
            "whose name has no extension, and follows every link inside a Helm chart. "
            "It has no option that leaves one out. Rename or remove the link, or use "
            "--exclude-scanners kics.",
            kics_reads_link,
            through_directory_links=True,
        )
        if refusal is not None:
            raise ScannerError(refusal)

    def _execute_scan(
        self,
        target: Path,
        target_type: Literal["source", "converted"],
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        """Resolve the argv, the environment and the SARIF report path for one KICS run.

        The environment is the operator's with KICS' own sends turned off
        (``kics_environment``). The base ``scan()`` passes it as the whole environment
        of the child, which the sandbox then filters to the names it lists.

        ``global_ignore_paths`` is not translated into KICS options: it is applied to
        every scanner's SARIF by ``apply_suppressions_to_sarif``.

        A target holding a link that leaves it and that KICS reads is refused first,
        before the binary and its assets are looked for, with no exit code
        (``_refuse_links_leaving``). A link KICS does not read does not stop the scan.
        """
        self._refuse_links_leaving(target)
        if self.results_dir is None:
            raise ScannerError("KicsScanner has no results directory")
        # The base keeps the worst exit code across the source and converted runs.
        self.exit_code = 0
        assets = self._assets_dir()
        # Absolute: the working directory is the source directory.
        output_dir = Path(self.results_dir).absolute().joinpath(target_type)
        output_dir.mkdir(exist_ok=True, parents=True)
        results_file = output_dir / f"{REPORT_NAME}.sarif"
        # A report left by an earlier run must not be read as this run's.
        results_file.unlink(missing_ok=True)
        (output_dir / f"{REPORT_NAME}.json").unlink(missing_ok=True)
        stub = self._empty_config(output_dir)
        final_args = self._build_arguments(target, output_dir, stub, assets)
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        return final_args, results_file, kics_environment(snapshot_environ())

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse the report of a run KICS did not finish (any exit but 0)."""
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"kics exited {self.exit_code}; with --ignore-on-exit=results it "
                "exits 0 when it ran to completion (whatever it found), so this run "
                "failed"
            )
        return super()._read_results_file(results_file)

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
    "HELM_CHART_FILE",
    "KICS_ENV_NAMES",
    "KICS_FILE_EXTENSIONS",
    "KICS_SEVERITY_MAP",
    "KicsScanner",
    "KicsScannerConfig",
    "KicsScannerConfigOptions",
    "REPORT_NAME",
    "RULE_LEVEL_FALLBACK",
    "SENTRY_DSN_ENV",
    "kics_environment",
    "kics_reads_link",
]
