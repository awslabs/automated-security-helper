# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Kingfisher: MongoDB's secret scanner, as a community scanner plugin.

What it runs
------------
``kingfisher scan`` over the scan target: the files as they are on disk. Kingfisher
can also scan git history, remote platforms and archives; ASH asks for none of that
(``--git-history=none``), so it reads what ASH's builtin ``gitleaks`` and
detect-secrets scanners read. Kingfisher is Apache-2.0 licensed and maintained by
MongoDB (https://github.com/mongodb/kingfisher).

Kingfisher is a community plugin: it is loaded only when ``ash_kingfisher_plugins``
is listed in ``ash_plugin_modules`` (or passed with ``--ash-plugin-modules``), so a
scan that does not list the module is unchanged by its existence. It runs beside the
builtin secret scanners, not instead of them, so a secret more than one finds is
reported by each.

Scan flow
---------
Template flow: ``_execute_scan`` builds the argv and the base ``scan()`` runs it. One
invocation writes one SARIF file with ``--output``, so no second pass or own ``scan()``
is needed.

Invocation
----------
Every run carries these flags. Each is from Kingfisher's own documentation or source
(``src/cli/commands/scan.rs``, ``src/cli/global.rs``, ``docs/USAGE.md``, read for
2.19.1); the ones marked "measured" were also run against 2.19.1.

* ``--no-validate``: Kingfisher validates every finding it can against the provider's
  live API by default, which sends the candidate credential to a third party. ASH
  passes ``--no-validate`` unless the operator turns on
  ``options.validate_credentials`` and the scan is not offline (see "Validation" and
  "Offline").
* ``--no-update-check``: Kingfisher otherwise checks for a newer release itself.
* ``--quiet``: no progress output.
* ``--redact``: report values are hashed ("Redact findings values using a secure
  hash"). Measured: the SARIF snippet reads ``[REDACTED:<hash>]``.
  ``_post_process_sarif`` also overwrites a ``region.snippet`` that is not in that
  form; any other snippet (a ``contextRegion`` snippet included) is masked whole by
  the report-wide secret masking (``utils/secret_masking.py``).
* ``--no-ignore``: "Disable inline ignore directives entirely". Without it a
  comment in the scanned file can hide a finding from ASH, which is where
  suppressions are reported and counted.
* ``--git-history=none``: scan the working tree only.
* ``--format=sarif`` and ``--output=<file>``: SARIF 2.1.0 written to a file. The
  format is marked "experimental" in Kingfisher's own help text.

None of the config flags is passed: Kingfisher does not auto-discover
``kingfisher.yaml`` (its docs say it is "never auto-discovered"), so the scanned tree
cannot supply one. No baseline flag is passed either.

Every option is one ``--flag=value`` token and the scan path follows ``--``, so no path
is read as a flag. The subprocess working directory is the source directory, so
reported paths are source-relative. Kingfisher writes them with a leading ``./``,
which ``_post_process_sarif`` removes.

Links leaving the tree
----------------------
Kingfisher follows no link while it walks, to a file or to a directory, except that
its repository audit opens what a ``.git`` link leads to, and reads a repository's
HEAD and shallow state through links. Read from v2.19.1 (commit
0b57b812; paths are in Kingfisher's repository unless noted) and the ``ignore`` crate
it walks with (0.4.34). Following links is off in code and no option turns it on
(``src/input.rs`` L168, L181). A link entry reaches the visitor with its own metadata
and is dropped (``src/input.rs`` L128-144), a link to a directory is visited and not
entered (``crates/ignore/src/walk.rs`` of the ``ignore`` crate, L1777-1779), and the
search for repositories that runs before the walk skips links too
(``src/scanner/roots.rs`` L108-110). So ASH gives Kingfisher no exclusion for a link
and refuses a target for none, except a ``.git`` link and a link inside a ``.git``
directory.

A directory is a repository when ``.git`` exists in it, tested through links
(``roots.rs`` L131-133). The search tests the scan root and, with
``--scan-nested-repos`` (on by default, ``src/cli/commands/inputs.rs`` L425-426), each
real directory below it (``roots.rs`` L116). Each repository it finds is opened with
gix for the audit record, whatever ``--git-history`` says (``src/scanner/runner.rs``
L731-732; ``src/scan_audit.rs`` L478, which reads its HEAD at L530 and its shallow
state at L571-573). A ``.git`` link that leaves the scanned tree therefore has
Kingfisher open the repository it leads to. No option keeps it off one: ``--exclude``
is tested on the walk's entries, and the search joins ``.git`` to a directory instead
of listing it, so a pattern naming the link does not stop it (``roots.rs`` L104, L116,
L133). gix reads the repository's HEAD and its shallow state through links, so a link
that leaves the tree from inside a real ``.git`` directory is read as well, whatever
its name. What else gix opens in a ``.git`` directory was not read, so ASH refuses
every link in one. A ``.git`` link that stays inside the tree has Kingfisher open the
directory it leads to in the same way, and that directory can hold a link that leaves
the tree: with ``.git`` leading to ``gitdata``, the link ``gitdata/HEAD`` is read as
``.git/HEAD``, though the walk lists only ``gitdata/HEAD``. ``_refuse_links_leaving``
refuses a target that holds a link leaving it that is named ``.git`` or has a ``.git``
directory anywhere above it, at any depth, naming the link, before Kingfisher starts
(``kingfisher_reads_link``). It puts each link to that rule at the path where the walk
found it and at every path a link to a directory inside the tree gives it
(``through_directory_links``), so ``gitdata/HEAD`` is refused, and the error names the
path Kingfisher reads it by as well as the link. The search is bounded as it is for
the other tools that follow such a link (``MAX_LINK_DEPTH`` and
``MAX_REACHING_PATHS`` in ``utils/link_exclusions.py``): a target over either bound is
refused, with the bound named. The ``.git`` component is compared without regard to
case. A ``.git`` file whose ``gitdir:`` line names a directory outside the tree, as a
``git worktree`` checkout has, is a file and no link, and ASH does not refuse it. This
is a reading of the source at that version, not a run of the tool.

Severity
--------
Every finding is CRITICAL, SARIF level ``error``, kind ``fail``, as every finding of
ASH's other secret scanners is: each rule says "a credential of this kind is present".
Kingfisher's own SARIF level follows its confidence setting (low is ``note``, medium
``warning``, high ``error``); that is a statement about how sure the rule is, not
about the harm of an exposed credential, and ASH does not let it lower the rating.
``issue_severity`` and the SARIF level agree on every result.

Exit status and output
----------------------
Kingfisher exits 0 when it finds nothing, 200 when it finds anything and 205 when it
finds a credential that live validation confirmed (``determine_exit_code`` in
``src/main.rs``); 3 means it was given nothing to scan. So 0, 200 and 205 are success
and every other code fails the scan, even with a report on disk. A report left by an
earlier run is removed before each run.

Offline
-------
With ``--no-validate`` and ``--no-update-check`` Kingfisher's rules are compiled into
the binary and a local scan sends nothing anywhere ("Local checkout scans remain
offline" is the documented behaviour for the repository-ID lookup; no rule download is
documented). Validation sends the candidate credentials to each provider, so it is
never combined with an offline run: in an offline scan Kingfisher never validates, and
ASH passes ``--no-validate`` whatever ``options.validate_credentials`` says
(``_validate_credentials``). A scan is offline under ``--offline``, with
``ASH_OFFLINE=YES`` or another true value, or with this scanner's own
``options.offline`` on (``_is_offline_mode``). When the operator had turned validation
on, one INFO line in the scan log says the option was not used.

Validation
----------
``options.validate_credentials`` is off, and only the operator can turn it on: the
way ``snyk-code`` keeps its network-using options out of the scanned tree's reach,
through ``SET_BY_THE_OPERATOR``. A setting from a config inside a git checkout or the
scanned directory, or from an MCP client, is ignored with a warning
(``_validate_credentials``). The client denial of ``/scanners/kingfisher/**``
(``config/ash_config.py``, ``ALWAYS_DENIED_PATHS``) refuses a client's setting before
it gets here, so for a client that clause is defense in depth. The strict sandbox
below grants no network when it is on, unless the operator's
``sandbox.network_scanners`` names ``kingfisher``, and ``sandbox.mode`` is off by
default, so validation requests go out only when the operator has turned validation
on, the scan is online, and either the sandbox is off or ``sandbox.network_scanners``
names ``kingfisher`` (``build_scanner_policy``). In an offline scan Kingfisher never
validates (see "Offline").

Sandbox
-------
The strict default (``SandboxRequirements()``): no network, baseline environment only.
Kingfisher reads no environment variable of its own for the flags ASH passes.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import (
    Annotated,
    Any,
    Callable,
    ClassVar,
    Dict,
    List,
    Literal,
    Optional,
    Set,
    Tuple,
)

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
from automated_security_helper.config.confinement_remedy import (
    KEEP_A_SETTING,
    SET_BY_THE_OPERATOR,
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
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    reachable_link_refusal,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scan_output_dirs import committed_output_files
from automated_security_helper.utils.subprocess_utils import find_executable
from automated_security_helper.utils.tool_downloads import downloadable_tools

#: What a snippet reads after ``--redact``: ``[REDACTED:<hash>]``. Measured on 2.19.1.
_REDACTED_SNIPPET = re.compile(r"^\[REDACTED:[0-9A-Za-z]+\]$")

#: What a snippet reads when it is not in the form above.
REDACTED = "REDACTED"

#: Exit codes that mean Kingfisher ran to completion: nothing found, something found,
#: a live-validated credential found. See "Exit status and output" above.
NOTHING_FOUND_EXIT_CODE = 0
FINDINGS_EXIT_CODE = 200
VALIDATED_EXIT_CODE = 205

#: The option path ``_operator_gated`` is asked about.
_VALIDATE_OPTION_PATH = "scanners.kingfisher.options.validate_credentials"

#: The entry Kingfisher's search for repositories joins to each directory it visits.
_GIT_ENTRY = ".git"


def kingfisher_reads_link(link: LinkLeavingTree, target: Path) -> bool:
    """Whether Kingfisher opens ``link``, a link leaving ``target``.

    A link named ``.git`` is opened by its search for repositories, and gix, which
    audits each repository found, reads its HEAD and its shallow state through
    links, so a link anywhere below a ``.git`` directory is opened too, whatever its
    name. Every other link is dropped by its walk and by its search for repositories,
    a link to a file and a link to a directory alike (see "Links leaving the tree" in
    the module docstring). ``.git`` is compared without regard to case wherever it
    stands in the path: a case-insensitive filesystem opens ``.GIT`` as ``.git``, and
    ASH does not ask which kind this is. A link to a file counts as well, since gix
    reads a ``.git`` file as the pointer to the repository. ``link`` is put to this
    rule at every path a link to a directory inside the tree gives it, so the path may
    be one the walk did not list: ``gitdata/HEAD`` is read as ``.git/HEAD`` when
    ``.git`` leads to ``gitdata``.
    """
    return any(part.casefold() == _GIT_ENTRY for part in (*link.parents, link.name))


class KingfisherScannerConfigOptions(ScannerOptionsBase):
    validate_credentials: Annotated[
        bool,
        Field(
            description=(
                "Let Kingfisher validate each finding against the provider's live "
                "API. Off by default: ASH runs `kingfisher scan --no-validate`, "
                "because validation sends the candidate credential to a third party. "
                "The scanner sandbox grants no network when it is on, unless the "
                "operator's `sandbox.network_scanners` names `kingfisher`, and "
                "`sandbox.mode` is off by default, so validation requests go out "
                "only when the operator turns validation on, the scan is online, "
                "and either the sandbox is off or `sandbox.network_scanners` names "
                "`kingfisher`. In an offline scan Kingfisher never validates: ASH "
                "passes `kingfisher scan --no-validate` whatever this option says. "
                f"{SET_BY_THE_OPERATOR} Set by such a config, it is ignored with a "
                "warning."
            ),
        ),
    ] = False


class KingfisherScannerConfig(ScannerPluginConfigBase):
    name: Literal["kingfisher"] = "kingfisher"
    enabled: bool = True
    options: Annotated[
        KingfisherScannerConfigOptions,
        Field(description="Configure the kingfisher scanner"),
    ] = KingfisherScannerConfigOptions()


@ash_scanner_plugin
class KingfisherScanner(ScannerPluginBase[KingfisherScannerConfig]):
    """Secret detection over the scan target's files using Kingfisher."""

    #: Not Python-only: Kingfisher is a native binary, installed from its pinned
    #: release asset, so a Python-only scan does not run it.
    python_only: ClassVar[bool | None] = False

    # With --no-validate and --no-update-check a local scan makes no network calls,
    # and ASH passes --no-validate in every offline scan (_validate_credentials).
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED
    success_exit_codes: ClassVar[Set[int]] = {
        NOTHING_FOUND_EXIT_CODE,
        FINDINGS_EXIT_CODE,
        VALIDATED_EXIT_CODE,
    }
    # The strict default; see "Sandbox" in the module docstring. Live validation
    # would need network, which waits for a sandbox grant gate.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements()

    # Kingfisher's log can name files and rules from the scanned tree, and the
    # scanner executor copies errors into the scan's results: the base class keeps
    # the stream out of both and out of the failure text. It stays in the log file.
    quote_tool_stderr: ClassVar[bool] = False
    unquoted_failure_tool_name: ClassVar[Optional[str]] = "kingfisher"

    #: Whether the line saying an offline scan did not use ``validate_credentials``
    #: was given already. One instance builds the argv for the source and then for the
    #: converted target, and the line is given once between them.
    _offline_validation_noted: bool = PrivateAttr(default=False)

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. Native fields name Kingfisher's own SARIF (fixture
    #: tests/test_data/scanners/kingfisher/captured/positive.sarif).
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "ruleId"',
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(constant) level error plus properties "
            '"issue_severity" CRITICAL, both set by _post_process_sarif; the '
            'native result "level" follows the confidence setting and is '
            "overwritten (see the module docstring, Severity)",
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
            "resource; the SARIF carries a rule id and a region only",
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
            reason="Kingfisher rules carry no CWE taxonomy in the SARIF",
        ),
        fingerprints=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "partialFingerprints.fingerprint"',
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason='the SARIF rules carry an empty "help" text; no remediation '
            "guidance is emitted",
        ),
        snippet=FacetDecl(
            state=FacetState.MAPPED,
            native_field="region.snippet.text ([REDACTED:<hash>] under --redact), "
            "forced to REDACTED by _post_process_sarif when it is not in that form",
        ),
        references=FacetDecl(
            state=FacetState.NA,
            reason="the SARIF rules carry descriptions only; no reference URLs "
            "per rule or result",
        ),
        tags=FacetDecl(
            state=FacetState.NA,
            reason="the native SARIF carries no per-result or per-rule tags; "
            "the adapter appends secret and security afterwards",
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
            scanner_name="kingfisher",
            network=opsf.NetworkFacet(
                # Validation is off unless the operator turns it on, and then it
                # sends each candidate credential to the provider that issued it:
                # the declaration names that send, as detect-secrets' declares its
                # own verification. An offline scan never validates, so the
                # outcome is degraded, as for detect-secrets' verification and
                # GuardDog's verify, which are not run offline either.
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                fetches=(opsf.Fetched.ISSUER_VERIFICATION,),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.DEGRADED,
                offline_reason=(
                    "the scan is unchanged (the rules are compiled into the "
                    "binary); the opt-in validation is not run: ASH passes "
                    "--no-validate whatever options.validate_credentials says, and "
                    "one INFO line says so when the operator had turned it on"
                ),
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.NONE,
                sandbox_tension=(
                    "the validation requests need a network and the sandbox "
                    "declaration grants none, so they go out only when the operator "
                    "has turned options.validate_credentials on, the scan is not "
                    "offline, and either sandbox.mode is off, its default, or the "
                    "operator's sandbox.network_scanners names kingfisher; a run "
                    "that leaves validation off, or is offline, sends nothing under "
                    "either sandbox setting"
                ),
                source=(
                    "kingfisher_scanner.py offline_strategy, sandbox_requirements, "
                    "_validate_credentials; module header (Offline): ASH passes "
                    "--no-validate and --no-update-check, and the rules are compiled "
                    "into the binary"
                ),
                unconfirmed=(
                    "options.validate_credentials, operator-only, sends candidate "
                    "credentials to each provider; the strict sandbox grants no "
                    "network when it is on, and sandbox.mode is off by default, so "
                    "the requests go out once the operator turns validation on in a "
                    "scan that is not offline"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=(),
                non_finding_artifacts=(),
                note="--format=sarif is marked experimental in Kingfisher's own help",
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.SECRETS_CONTENTS,),
                tool_type=ScannerToolType.SECRETS,
                selection="`kingfisher scan --git-history=none` over the target; "
                "contents, not history (module header)",
                covers_note=(
                    "the community scanners declare no covers display string; no "
                    "scanner claims git-history secrets (UNCLAIMED_TARGET_KINDS)"
                ),
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.PINNED_BINARY,
                external_programs=(),
                invocations=opsf.Invocations.ONE,
                tool_versions_key="kingfisher",
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=opsf.PLATFORMS_ALL,
                note="the v2.19.1 release publishes darwin, linux and windows "
                "archives for both amd64 and arm64; derived from "
                "tool_downloads.supported_platforms",
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.RELEASE_ASSET,
                tool="kingfisher",
                version_check=("kingfisher", "--version"),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.DEGRADED,
                note="every finding is CRITICAL, as for ASH's other secret scanners; "
                "Kingfisher's own level follows its confidence setting and is "
                "overwritten",
                dropped_native='result "level" (low is note, medium warning, '
                "high error)",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.INLINE_COMMENT,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.NO,
                        surface="Kingfisher's inline ignore directives in scanned "
                        "files",
                        cite="kingfisher_scanner.py module header (Invocation): "
                        "ASH passes --no-ignore",
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.UNCONFIRMED,
                note="the capture carries partialFingerprints.fingerprint and ASH "
                "keys identity by it; whether it stays stable across an edit above "
                "the finding is not measured",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="options.validate_credentials only, operator-set; "
                "no config, rules or baseline flag is passed and the tree cannot "
                "supply a kingfisher.yaml",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 200, 205),
                semantics="0 nothing found, 200 findings, 205 a live-validated "
                "credential; 3 means nothing to scan and fails the scan",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PINNED_RELEASE_BINARY,
                selection_surfaces=(
                    "ash_kingfisher_plugins in ash_plugin_modules",
                    "options.validate_credentials",
                ),
                upstream_license=(
                    "Apache-2.0 (source: mongodb/kingfisher LICENSE at tag v2.19.1)"
                ),
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.NONE,),
                note="no git repository is required and no history is read",
            ),
        )
    )

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = KingfisherScannerConfig()
        self.command = "kingfisher"
        self.subcommands = ["scan"]
        self.tool_type = ScannerToolType.SECRETS
        # The argv is assembled in _execute_scan; ToolArgs stays empty so nothing
        # from the base resolver can add a token Kingfisher would misread.
        self.args = ToolArgs(extra_args=[])
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "KingfisherScanner":
        """Install from the pinned release asset in ``utils/tool_downloads.py``.

        Until that table has a ``kingfisher`` entry there is nothing to install from;
        the scanner still loads, finds the binary on PATH if one is there, and says
        so when it is missing.
        """
        try:
            self.custom_install_commands.update(
                pinned_tool_install_commands("kingfisher")
            )
        except ToolNotProvisionableError:
            ASH_LOGGER.debug(
                "kingfisher has no pinned release table; install it yourself and "
                "put it on PATH"
            )
        return self

    # ------------------------------------------------------------------
    # Inputs
    # ------------------------------------------------------------------

    def _options(self) -> KingfisherScannerConfigOptions:
        """The options, typed. ``config`` is a union on the base class."""
        options = getattr(self.config, "options", None)
        if isinstance(options, KingfisherScannerConfigOptions):
            return options
        return KingfisherScannerConfigOptions.model_validate(
            options.model_dump() if options is not None else {}
        )

    def _source_dir(self) -> Path:
        if self.context is None:
            raise ScannerError("KingfisherScanner has no plugin context")
        return Path(self.context.source_dir)

    def nothing_to_scan_reason(self) -> Optional[str]:
        """None: ASH cannot tell before Kingfisher runs whether it reads any file.

        Kingfisher is handed the whole target and walks it itself, so ASH makes no
        selection of its own that could come up empty.
        """
        return None

    def _validate_credentials(self) -> bool:
        """Whether Kingfisher may validate findings against provider APIs.

        Never in an offline scan, whatever the option says: validation sends each
        candidate credential to the provider that issued it, which an offline scan
        does not do (see "Offline" in the module docstring). The scan is offline
        when ``_is_offline_mode`` says so, which is how GuardDog reads it for its
        ``verify``. When the operator had turned validation on, one INFO line says
        the option was not used, as detect-secrets says of its verification.

        A true setting from a config inside a git checkout or the scanned directory,
        or from an MCP client, is ignored with a warning. The client half is defense
        in depth: ``/scanners/kingfisher/**`` is denied to every client
        (``ALWAYS_DENIED_PATHS``), which refuses a client's setting first.
        """
        if not self._options().validate_credentials:
            return False
        if not self._operator_gated(
            _VALIDATE_OPTION_PATH,
            True,
            False,
            f"{_VALIDATE_OPTION_PATH} is true in a config inside a git checkout "
            "or the scanned directory, or from an MCP client, so it is ignored: "
            "Kingfisher runs with --no-validate and sends no credential "
            f"anywhere. {KEEP_A_SETTING}",
        ):
            return False
        if self._is_offline_mode():
            if not self._offline_validation_noted:
                self._offline_validation_noted = True
                self._plugin_log(
                    f"{_VALIDATE_OPTION_PATH} is true, but this scan is offline, so "
                    "it is not used: Kingfisher runs with --no-validate and sends no "
                    "credential anywhere. Validation runs only in an online scan.",
                    level=logging.INFO,
                )
            return False
        return True

    def _scan_path(self, target: Path) -> str:
        """The path Kingfisher is given: ``.`` for the source, absolute otherwise.

        The source target as "." from the source directory (the subprocess's working
        directory), so reported paths are source-relative.
        """
        if Path(target).absolute() == self._source_dir().absolute():
            return "."
        return Path(target).absolute().as_posix()

    def _build_arguments(self, target: Path, results_file: Path) -> List[str]:
        """The full Kingfisher argv for one target.

        Every option is one ``--flag=value`` token and the scan path follows ``--``.
        ``--no-validate`` is there unless ``_validate_credentials`` allows validation,
        which it never does in an offline scan.
        """
        args: List[str] = [
            self.command or "kingfisher",
            *self.subcommands,
            "--no-update-check",
            "--quiet",
            "--redact",
            "--no-ignore",
            "--git-history=none",
            "--format=sarif",
            f"--output={results_file.as_posix()}",
        ]
        if not self._validate_credentials():
            args.insert(len(self.subcommands) + 1, "--no-validate")
        args.extend(["--", self._scan_path(target)])
        return args

    # ------------------------------------------------------------------
    # The scan
    # ------------------------------------------------------------------

    def _refuse_links_leaving(self, target: Path) -> None:
        """Refuse a target holding a link that leaves it and is a ``.git`` link or is
        inside a ``.git`` directory, at the path where the walk found it or at one a
        link to a directory inside the tree gives it. A link whose search through the
        links inside the tree goes over ``MAX_LINK_DEPTH`` or ``MAX_REACHING_PATHS`` is
        refused too, whatever its name, with the bound named: ASH cannot tell whether
        Kingfisher reads it, so it fails closed. No other link counts.

        Kingfisher follows no link while it walks, but its repository audit opens
        what a ``.git`` link leads to, and reads a repository's HEAD and shallow state
        through links (see "Links leaving the tree" in the module docstring). A
        ``.git`` link that stays inside the tree leads to a directory that can hold a
        link leaving it, so each link is put to the rule at every path such links give
        it (``through_directory_links``), and the error then names the link and the
        path Kingfisher reads it by. The links come from ``links_leaving_target``,
        which reads no ignore file and finds a link at any depth.

        Raises:
            ScannerError: Naming the first such link. Kingfisher is then not run on
                ``target``.
        """
        refusal = reachable_link_refusal(
            target,
            "kingfisher",
            "kingfisher's repository audit opens what a .git link leads to and reads "
            "a repository's HEAD and shallow state through links, even with "
            "--git-history=none; ASH also refuses a link inside a .git directory, as "
            "a precaution. Remove the link, or use --exclude-scanners kingfisher.",
            kingfisher_reads_link,
            through_directory_links=True,
        )
        if refusal is not None:
            raise ScannerError(refusal)

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[Dict[str, str]]]:
        """Resolve the argv and results path for one Kingfisher run.

        ``global_ignore_paths`` is not translated into Kingfisher flags: it is applied
        to every scanner's SARIF by ``apply_suppressions_to_sarif``.

        A target holding a ``.git`` link that leaves it, or a link that leaves it from
        inside a ``.git`` directory, at its own path or through a link inside the
        tree, is refused before anything else, with no exit code
        (``_refuse_links_leaving``). Every other link is left alone: Kingfisher
        follows none.
        """
        self._refuse_links_leaving(target)
        if self.results_dir is None:
            raise ScannerError("KingfisherScanner has no results directory")
        # Absolute: the run's working directory is the source directory, and a
        # relative output directory would have the report written there.
        results_file = (
            Path(self.results_dir).absolute().joinpath(target_type, "kingfisher.sarif")
        )
        results_file.parent.mkdir(exist_ok=True, parents=True)
        # A report left by an earlier run must not be read as this run's.
        results_file.unlink(missing_ok=True)
        final_args = self._build_arguments(target, results_file)
        self._plugin_log(
            f"Running: {' '.join(final_args)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        return final_args, results_file, None

    def _read_results_file(self, results_file: Path) -> Optional[Dict[str, Any]]:
        """Refuse the report of a run Kingfisher did not finish."""
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"kingfisher exited {self.exit_code}; it exits "
                f"{NOTHING_FOUND_EXIT_CODE} when it finds nothing, "
                f"{FINDINGS_EXIT_CODE} when it finds secrets and "
                f"{VALIDATED_EXIT_CODE} when it finds validated ones, so this run "
                "failed"
            )
        return super()._read_results_file(results_file)

    # ------------------------------------------------------------------
    # The report
    # ------------------------------------------------------------------

    def _committed_file_test(self) -> Callable[[Path], bool]:
        """A test, of a path, for a file the repository committed under ASH's output."""
        committed: Optional[Set[Path]] = None

        def is_committed(path: Path) -> bool:
            nonlocal committed
            if committed is None:
                committed = committed_output_files(self.context)
            try:
                return path.resolve() in committed
            except (OSError, RuntimeError, ValueError):
                return False

        return is_committed

    def _output_dirs_inside_target(self, target: Path) -> List[Path]:
        """ASH's output directories inside ``target``, relative to it."""
        found: List[Path] = []
        own = self._output_dir_inside(target)
        if own is not None:
            found.append(own)
        for relative in self._ash_output_dirs_inside(target):
            if relative not in found:
                found.append(relative)
        return found

    def _drop_results_under_output_dir(
        self, sarif_report: SarifReport, target: Path
    ) -> None:
        """Remove the results located under ASH's output directory inside ``target``.

        Kingfisher is given the whole target, so when the output directory is inside
        it (the default ``.ash/ash_output``) it reads ASH's own files. A result in a
        file the repository committed there is kept: in a git checkout, a file git
        tracks (``_committed_file_test``). Where git cannot list the files it tracks,
        because the scan is outside a git checkout or git could not read the
        repository, no file there reads as committed and every result under the
        directory is dropped.
        """
        if self.context is None:
            return
        outputs_inside = self._output_dirs_inside_target(target)
        if not outputs_inside:
            return
        target_abs = Path(target).absolute()
        output_roots = [Path(os.path.normpath(target_abs / o)) for o in outputs_inside]
        committed = self._committed_file_test()

        def under_output_dir(result: Any) -> bool:
            for location in result.locations or []:
                physical = location.physicalLocation
                artifact = physical.root.artifactLocation if physical else None
                uri = artifact.uri if artifact else None
                if not uri:
                    continue
                if os.sep == "\\":
                    uri = uri.replace("\\", "/")
                path = Path(os.path.normpath(target_abs / uri))
                if any(path.is_relative_to(root) for root in output_roots) and (
                    not committed(path)
                ):
                    return True
            return False

        dropped = 0
        for run in sarif_report.runs or []:
            if not run.results:
                continue
            kept = [result for result in run.results if not under_output_dir(result)]
            dropped += len(run.results) - len(kept)
            run.results = kept
        if dropped:
            self._plugin_log(
                f"Dropped {dropped} finding(s) under ASH's output directory: copies "
                "of the files ASH converted, or files ASH wrote.",
                level=logging.DEBUG,
            )

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: Path,
    ) -> SarifReport:
        """Drop ASH's own files, rate every result, keep snippets redacted."""
        self._drop_results_under_output_dir(sarif_report, target)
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

            for location in result.locations or []:
                physical = location.physicalLocation
                if physical is None:
                    continue
                artifact = physical.root.artifactLocation
                if artifact is not None and artifact.uri:
                    # Kingfisher writes "./creds.txt" for a "." scan path.
                    artifact.uri = artifact.uri.removeprefix("./")
                region = physical.root.region
                snippet = region.snippet if region else None
                if (
                    snippet is not None
                    and snippet.text is not None
                    and not _REDACTED_SNIPPET.match(snippet.text)
                ):
                    snippet.text = REDACTED

        for run in sarif_report.runs or []:
            # Kingfisher's run properties hold a repository audit with the absolute
            # path of the scanned directory and timings; nothing in ASH reads it.
            run.properties = None
        return sarif_report

    def validate_plugin_dependencies(self) -> bool:
        if self.dependency_unavailable_reason:
            return False
        found = find_executable(self.command or "kingfisher")
        if not found:
            # ASH installs only tools with a pinned release table. Until
            # utils/tool_downloads has a kingfisher entry, the operator installs it.
            hint = (
                "Install it from https://github.com/mongodb/kingfisher and put it "
                "on PATH (ASH has no pinned release for it)."
            )
            if "kingfisher" in downloadable_tools():
                hint = (
                    "Install it with `ash dependencies install --config-overrides "
                    "'ash_plugin_modules+=[\"automated_security_helper.plugin_modules."
                    "ash_kingfisher_plugins\"]' --tool kingfisher`."
                )
            ASH_LOGGER.warning(f"kingfisher executable not found in PATH. {hint}")
        return found is not None


__all__ = [
    "FINDINGS_EXIT_CODE",
    "KingfisherScanner",
    "KingfisherScannerConfig",
    "KingfisherScannerConfigOptions",
    "NOTHING_FOUND_EXIT_CODE",
    "VALIDATED_EXIT_CODE",
    "kingfisher_reads_link",
]
