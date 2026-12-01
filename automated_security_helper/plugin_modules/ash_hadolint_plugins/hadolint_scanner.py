# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""hadolint: a Dockerfile linter, as an alpha scanner plugin.

What it does
------------
Finds every Dockerfile in the scan set (``Dockerfile``, ``*.Dockerfile``,
``Dockerfile.*`` and ``Containerfile``, after ASH's ignore files and
``global_settings.ignore_paths`` have had their say), passes them to one
``hadolint --format sarif`` invocation by name, and turns hadolint's report into
ASH results. hadolint runs its own DL rules and the ShellCheck (SC) rules over
each ``RUN`` instruction.

hadolint is an alpha plugin: it is loaded only when ``ash_hadolint_plugins`` is
listed in ``ash_plugin_modules`` (or passed with ``--ash-plugin-modules``), so a
scan that does not list the module is unchanged by its existence.

Severity mapping
----------------
hadolint has four levels and ASH has five severities. The mapping, and the
SARIF level each result is rewritten to so that level-reading consumers agree
with the severity:

=========  ==============  ===========
hadolint   ASH severity    SARIF level
=========  ==============  ===========
error      HIGH            error
warning    MEDIUM          warning
info       LOW             note
style      INFO            none
=========  ==============  ===========

``error`` is HIGH rather than the CRITICAL that ASH's generic ``error`` level
maps to: hadolint's errors are build-correctness and deprecation problems (a
Dockerfile that does not parse, ``MAINTAINER``, a relative ``WORKDIR``), which
are serious lint and not exploitable vulnerabilities.

Why a second, JSON-format invocation
------------------------------------
hadolint's SARIF presenter writes ``note`` for both ``info`` and ``style``, so
the SARIF report alone cannot say which of LOW and INFO a ``note`` is. Measured
on 2.15.1: with ``--style DL3003`` the DL3003 result is ``"level": "note"`` in
SARIF and ``"level": "style"`` in JSON. hadolint's level is a function of the
rule code and the configuration (``override`` in ``.hadolint.yaml``), so the
JSON pass is read only for a ``code -> level`` table, and only when the SARIF
report contains a ``note`` at all. The SARIF report stays the source of every
result; the JSON pass can only refine a ``note`` into LOW or INFO.

If that pass fails or a code maps to two levels, the ``note`` stays LOW -- the
more severe of the two possibilities -- and the scan log says why.

Targets and unparseable Dockerfiles
-----------------------------------
``targets_attempted`` is the number of Dockerfiles passed, so a tree with none
reports SKIPPED rather than PASSED.

A Dockerfile hadolint cannot parse was not evaluated: hadolint stops at the
parse error and applies none of its rules to that file. hadolint reports that as
rule ``DL1000`` at ``error`` level, which would make an unevaluated file look
like a file with one finding. By maintainer decision it is reported as what it
is: an unevaluated target. Each such file is a failed target
(``targets_failed``), named in the scanner's errors and the scan log, and its
DL1000 result is dropped, so no finding stands in for it. A scan with one is
incomplete, which since #640 exits 1 unless ``--no-fail-on-incomplete-scanners``
is given; every file unparseable is ERROR. A template such as
``Dockerfile.j2`` that is not meant to be a Dockerfile belongs in
``ignore_paths``.

Exit status and configuration errors
------------------------------------
``--no-fail`` is passed, so 0 means hadolint ran whatever it found and any
other status means it did not. Without it hadolint exits 1 both for "found a
violation" and for "the file does not exist", which ASH cannot tell apart.

``--no-fail`` does not cover one failure: a configuration file hadolint cannot
parse is reported on stderr and then IGNORED, and the run proceeds with
defaults and exits 0. Measured on 2.15.1 with ``ignored: [`` as the whole file.
For a user who configured ignored rules or severity overrides that silently
changes the report, so ASH reads stderr for hadolint's "Error parsing your
config file" message and fails the scan instead.

Configuration
-------------
hadolint reads ``.hadolint.yaml`` or ``.hadolint.yml`` from its working
directory, which is the source directory, when no ``--config`` is given
(measured on 2.15.1: a ``.hadolint.yaml`` there dropped three rules; one beside a
Dockerfile in a subdirectory, or in another working directory, was not read).
That file belongs to the scanned repository and can ignore rules or lower
their severity, so ASH always passes ``--config``: the operator's
``options.config_file``, honored only from ``--config-overrides`` or an ASH
config outside the scanned tree and only for a file outside the tree
(``utils/config_trust.operator_path``), or otherwise an empty one ASH writes.
An explicit ``--config`` also stops hadolint reading a user-level config under
``$XDG_CONFIG_HOME`` or ``$HOME``, so that one is not used either; name it with
``options.config_file``. Findings are tuned with ASH suppressions, which are
reported and counted, and hadolint's inline ``# hadolint ignore=`` pragmas.

Suppressions
------------
ASH's own rule, path and line suppressions apply to these results the same way
as to any scanner's, because they act on the SARIF ASH builds. hadolint's
inline ``# hadolint ignore=DL3008`` pragmas also apply, inside hadolint, before
ASH sees anything. Package-scoped suppressions do not apply: no hadolint result
identifies a package. Symbol-scoped suppressions do not apply either: a
Dockerfile has no functions or classes.

Offline
-------
hadolint reads only the files it is given and never uses the network, so it
behaves identically offline. A missing binary is reported MISSING by the scan
phase like any other scanner. ``scan_timeout`` bounds the whole scan: every
hadolint process this scanner starts, SARIF and JSON passes together, shares
one deadline.

Environment
-----------
hadolint reads ``HADOLINT_*`` environment variables (and, were no ``--config``
given, a user-level config file; see "Configuration").

The variables that decide WHAT is reported -- ``HADOLINT_IGNORE``,
``HADOLINT_OVERRIDE_*``, ``HADOLINT_TRUSTED_REGISTRIES``,
``HADOLINT_REQUIRE_LABELS``, ``HADOLINT_STRICT_LABELS`` and
``HADOLINT_DISABLE_IGNORE_PRAGMA`` -- are user policy, like the config file, and
are passed through.

The ones that decide HOW hadolint runs are removed from its environment
(``_INVOCATION_ENV_VARS``), because some of them beat the command line. Measured
on 2.15.1: ``HADOLINT_FORMAT=json hadolint --format sarif Dockerfile`` writes
JSON. Inherited from a developer's shell, that would turn every ASH run into a
parse failure.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, ClassVar, Dict, List, Literal, Optional, Set, Tuple

from pydantic import AnyUrl, Field, model_validator

from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.models.vocab import Severity, TargetType
from automated_security_helper.base.scanner_plugin import (
    ResultsRefusal,
    ScannerPluginBase,
    ScannerPluginConfigBase,
    read_sarif_document,
)
from automated_security_helper.config.confinement_remedy import SET_BY_THE_OPERATOR
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import (
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.schemas.sarif_schema_model import (
    Level,
    PropertyBag,
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)
from automated_security_helper.schemas.scanner_output_ingest import (
    IngestRecord,
    read_json_text_tolerant,
)
from automated_security_helper.utils.download_utils import (
    pinned_tool_install_commands,
)
from automated_security_helper.utils.config_trust import operator_path
from automated_security_helper.utils.error_text import error_text
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.output_excerpt import tool_output_excerpt
from automated_security_helper.utils.sandbox.fs_guard import open_for_write
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.subprocess_utils import find_executable
from automated_security_helper.utils.process_env import snapshot_environ

#: hadolint level -> (ASH severity, SARIF level). See the module docstring.
HADOLINT_LEVEL_MAP: Dict[str, Tuple[str, Level]] = {
    "error": (Severity.HIGH.value, Level.error),
    "warning": (Severity.MEDIUM.value, Level.warning),
    "info": (Severity.LOW.value, Level.note),
    "style": (Severity.INFO.value, Level.none),
}

#: What a SARIF level means when the JSON pass cannot refine it. ``note`` is
#: ``info`` here, not ``style``: of the two levels hadolint writes as ``note``,
#: info is the more severe, so an unrefined note is never under-reported.
_SARIF_LEVEL_TO_HADOLINT: Dict[str, str] = {
    Level.error.value: "error",
    Level.warning.value: "warning",
    Level.note.value: "info",
    Level.none.value: "style",
}

#: The rule hadolint reports a Dockerfile it could not parse under. It is not a
#: finding: no rule was evaluated on that file. See "Targets and unparseable
#: Dockerfiles" in the module docstring.
PARSE_ERROR_RULE = "DL1000"

#: hadolint's stderr text for a configuration file it could not parse and is
#: about to ignore. Verbatim from 2.15.1.
_CONFIG_PARSE_ERROR_MARKER = "Error parsing your config file"


def _refused_report(refusal: ResultsRefusal) -> ScannerError:
    """The error for one run's report that could not be graded: hadolint's words, and
    the code ``read_sarif_document`` decided, the one every reader of a tool's SARIF
    gives the same document."""
    if refusal.code == ReasonCode.RESULTS_EMPTY:
        return ScannerError(
            "hadolint exited 0 but wrote no report",
            reason=FailureReason(
                ReasonCode.RESULTS_EMPTY,
                "its tool exited 0 but wrote no report, so there is nothing to grade",
            ),
        )
    if refusal.code == ReasonCode.RESULTS_NO_RUN:
        return ScannerError(
            "hadolint wrote a SARIF report with no runs",
            reason=FailureReason(
                ReasonCode.RESULTS_NO_RUN,
                "its report holds no SARIF run, so there is nothing to grade",
            ),
        )
    # Output that is not JSON, JSON that is not a SARIF log, JSON nested deeper than
    # the decoder reads, or a document the SARIF model refuses. The decoder's or the
    # model's error says which, and quotes none of the report.
    detail = "" if refusal.cause is None else f": {error_text(refusal.cause)}"
    return ScannerError(
        f"hadolint wrote a report that could not be read as SARIF{detail}",
        reason=FailureReason(
            ReasonCode.RESULTS_UNREADABLE,
            "its report is not SARIF ASH can read, so there is nothing to grade",
        ),
    )


#: hadolint environment variables that control the invocation rather than the
#: rules, removed from hadolint's environment. The list is every ``HADOLINT_*``
#: name in the 2.15.1 binary that is not rule policy (``strings`` on it).
_INVOCATION_ENV_VARS = frozenset(
    {
        "HADOLINT_FAILURE_THRESHOLD",
        "HADOLINT_FORMAT",
        "HADOLINT_NOFAIL",
        "HADOLINT_VERBOSE",
    }
)

#: Config files a repository may carry for hadolint, relative to the source
#: directory. None is read: hadolint gets an explicit --config (see
#: "Configuration"), and finding one is noted in the scan log.
#: ``.hadolint.yaml`` and ``.hadolint.yml`` are the names hadolint itself reads
#: from its working directory.
DEFAULT_CONFIG_CANDIDATES = (
    ".hadolint.yaml",
    ".hadolint.yml",
    ".ash/.hadolint.yaml",
    ".ash/hadolint.yaml",
)


def is_dockerfile_name(name: str) -> bool:
    """Whether a file's basename is one hadolint is pointed at.

    ``Dockerfile``, ``Containerfile``, ``<anything>.Dockerfile`` and
    ``Dockerfile.<anything>``, matched case-sensitively, which is how Docker and
    Podman spell their defaults.

    ``Dockerfile.dockerignore`` and ``<name>.Dockerfile.dockerignore`` are not
    Dockerfiles: they are BuildKit's per-Dockerfile ignore files, and
    ``Dockerfile.*`` would otherwise send them to hadolint as unparseable
    Dockerfiles.
    """
    if name.endswith(".dockerignore"):
        return False
    if name in ("Dockerfile", "Containerfile"):
        return True
    if name.endswith(".Dockerfile") and len(name) > len(".Dockerfile"):
        return True
    return name.startswith("Dockerfile.") and len(name) > len("Dockerfile.")


class HadolintScannerConfigOptions(ScannerOptionsBase):
    config_file: Annotated[
        Path | str | None,
        Field(
            description=(
                "Path to a hadolint configuration file; a relative path is taken "
                "from the source directory. The file has to be outside the scanned "
                f"tree. {SET_BY_THE_OPERATOR} Set by such a config, it is ignored "
                "with a warning. When it is not used, hadolint gets an empty "
                "config, so a .hadolint.yaml in the scanned repository is not "
                "read. A path that is used and does not exist fails the scan "
                "rather than running with hadolint's defaults."
            ),
        ),
    ] = None


class HadolintScannerConfig(ScannerPluginConfigBase):
    name: Literal["hadolint"] = "hadolint"
    enabled: bool = True
    options: Annotated[
        HadolintScannerConfigOptions, Field(description="Configure hadolint")
    ] = HadolintScannerConfigOptions()


@ash_scanner_plugin
class HadolintScanner(ScannerPluginBase[HadolintScannerConfig]):
    """Lints Dockerfiles with hadolint."""

    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. Native fields name hadolint's own SARIF and JSON
    #: (fixtures tests/test_data/scanners/hadolint/captured/positive.sarif and
    #: positive.json).
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "ruleId" (DLxxxx / SCxxxx)',
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result "level", refined through two lookup tables '
            "and a second --format json pass",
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
            reason="Dockerfile findings are locators; even the base image "
            "named by a DL3007 finding lives only in message text "
            "(captured/positive.sarif), and an image locator is not a "
            "resource id",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile findings are locators, not deployable resources",
        ),
        package_name=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint findings carry no package",
        ),
        package_version=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint findings carry no package",
        ),
        package_path=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint findings carry no package",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint rules carry no CVE taxonomy",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint rules carry no CWE taxonomy",
        ),
        fingerprints=FacetDecl(
            state=FacetState.NA,
            reason="the native SARIF result carries ruleId, level, message and "
            "region only",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="Dockerfile lint findings carry no fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason="the rule's advice is the message text itself; no separate "
            "remediation field exists",
        ),
        snippet=FacetDecl(
            state=FacetState.NA,
            reason="the native SARIF region carries no snippet",
        ),
        references=FacetDecl(
            state=FacetState.NA,
            reason="the native SARIF driver has no rules array, so no help "
            "URIs (captured/positive.sarif)",
        ),
        tags=FacetDecl(
            state=FacetState.NA,
            reason="the native SARIF has no rules array and results carry no tags",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field='result properties "issue_severity" and '
            '"hadolint_level" written by the adapter',
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="hadolint",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.NONE,
                fetches=(),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.UNCHANGED,
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.NONE,
                source="hadolint_scanner.py offline_strategy, sandbox_requirements",
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.SARIF,),
                side_reports=(),
                non_finding_artifacts=(),
                note="a second --format json invocation feeds the severity refinement join; it is an invocation, not a side report",
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.DOCKERFILES,),
                tool_type=ScannerToolType.IAC,
                selection="its own discovery over the scan set: Dockerfile, *.Dockerfile, Dockerfile.* and Containerfile; unparseable files are failed targets, not skipped",
                covers_note="an alpha scanner; it declares no covers display string",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.PINNED_BINARY,
                external_programs=(),
                invocations=opsf.Invocations.MULTI_PASS,
                invocation_note="a second JSON pass for the severity refinement join; file arguments are chunked under the Windows argv cap",
                tool_versions_key="hadolint",
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=opsf.PLATFORMS_NO_WINDOWS_ARM64,
                note="no windows/arm64 asset (tool_downloads.py docstring)",
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.DERIVED,
                note="two tables plus a second-pass refinement join",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.INLINE_COMMENT,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.YES,
                        surface="# hadolint ignore=DLxxxx pragmas, applied inside hadolint before ASH sees the report",
                        cite="hadolint_scanner.py module header",
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.POSITIONAL_ONLY,
                note="identity is file and line through the shared floor",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="typed options only; the rules surface was not surveyed beyond them",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0,),
                semantics="with --no-fail, 0 is the only status a completed run gives; DL1000 unparseable files become target failures",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PINNED_RELEASE_BINARY,
                selection_surfaces=("ash_hadolint_plugins in ash_plugin_modules",),
                upstream_license=(
                    "GPL-3.0-only (source: utils/tool_downloads.py "
                    "THIRD_PARTY_LICENSES['hadolint'], pinned commit 2eece55)"
                ),
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.NONE,),
                note="Dockerfiles in the scan set",
            ),
        )
    )

    # With --no-fail, 0 is the only status hadolint gives a run that completed.
    success_exit_codes: ClassVar[Set[int]] = {0}
    # The strict default: no network, and no variables or paths beyond the baseline.
    # The HADOLINT_* policy variables and the user-level config are not passed into
    # a sandbox yet; grants derived from the environment or options wait for the
    # sandbox's grant gates.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements()

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = HadolintScannerConfig()
        self.command = "hadolint"
        self.tool_type = ScannerToolType.IAC
        self.args = ToolArgs(
            format_arg="--format",
            format_arg_value="sarif",
            output_arg=None,
            scan_path_arg=None,
            extra_args=[],
        )
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "HadolintScanner":
        """Install hadolint from its pinned release asset (see tool_downloads)."""
        self.custom_install_commands.update(pinned_tool_install_commands("hadolint"))
        return self

    def _execute_scan(
        self, target: Any, target_type: TargetType, global_ignore_paths: Any
    ) -> Any:
        """Abstract stub: hadolint overrides scan() directly."""
        raise NotImplementedError(
            f"{self.__class__.__name__} overrides scan() directly."
        )

    # ------------------------------------------------------------------
    # Inputs
    # ------------------------------------------------------------------

    @property
    def _ctx(self) -> PluginContext:
        """The plugin context; the base class refuses to construct without one."""
        if self.context is None:  # pragma: no cover - model_post_init raises first
            raise ScannerError(
                "HadolintScanner has no plugin context",
                reason=FailureReason(ReasonCode.NO_PLUGIN_CONTEXT),
            )
        return self.context

    @property
    def _options(self) -> HadolintScannerConfigOptions:
        options = getattr(self.config, "options", None)
        if isinstance(options, HadolintScannerConfigOptions):
            return options
        return HadolintScannerConfigOptions.model_validate(
            options.model_dump() if options is not None else {}
        )

    def _resolve_config_file(self) -> Path:
        """The hadolint config to pass with ``--config``; always one.

        The operator's ``options.config_file`` (``operator_path``), or an empty
        config ASH writes. See "Configuration" in the module docstring.

        Raises:
            ScannerError: when the operator's ``options.config_file`` names a file
                that does not exist. Running with hadolint's defaults instead would
                drop the ignores and severity overrides the operator asked for, and
                nothing in the report would say so.
        """
        source_dir = Path(self._ctx.source_dir)
        configured = self._options.config_file
        if configured is not None and str(configured).strip():
            chosen = operator_path(
                self._ctx.config,
                "scanners.hadolint.options.config_file",
                configured,
                source_dir,
            )
            if chosen.path is not None:
                if not chosen.path.is_file():
                    raise ScannerError(
                        f"scanners.hadolint.options.config_file is {configured!s}, "
                        f"which does not exist (looked for {chosen.path.as_posix()}). "
                        "Fix the path, or unset it to use hadolint's defaults.",
                        reason=FailureReason(
                            ReasonCode.CONFIG_FILE_MISSING,
                            "its config_file option names a file that does not exist",
                        ),
                    )
                return chosen.path
            self._plugin_log(
                f"Ignoring scanners.hadolint.options.config_file ({str(configured)!r}): "
                f"{chosen.refusal}. hadolint runs with an empty config instead.",
                level=logging.WARNING,
            )
        present = [
            name
            for name in DEFAULT_CONFIG_CANDIDATES
            if os.path.lexists(source_dir / name)
        ]
        if present:
            self._plugin_log(
                f"{', '.join(present)} in the scanned tree is not read: hadolint runs "
                "with an empty config, so its findings are reported and tuned with "
                "ASH suppressions. Set scanners.hadolint.options.config_file with "
                "--config-overrides or a config file outside the scanned tree to use "
                "a hadolint config.",
                level=logging.INFO,
            )
        # "{}" and not an empty file, which hadolint reports as a parse error.
        stub = Path(self.results_dir or self._ctx.output_dir).joinpath(
            "hadolint-no-config.yaml"
        )
        stub.parent.mkdir(parents=True, exist_ok=True)
        with open_for_write(stub) as handle:
            handle.write("{}\n")
        return Path(os.path.abspath(stub))

    def _dockerfiles(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> List[Path]:
        """The Dockerfiles under *target* to pass to hadolint, sorted.

        The source branch reads ASH's scan set, so .gitignore, .ignore and the
        rest have already removed what they remove; ASH's own output directory
        is dropped as well, since it sits under the source tree by default. The
        converted branch walks ``work_dir``, as cfn-nag and detect-secrets do.

        Each file must resolve inside *target*. A symlink named ``Dockerfile``
        pointing outside the tree is skipped rather than followed: hadolint
        echoes fragments of a file it cannot parse back in its messages, so
        following such a link would copy text from outside the scanned tree into
        the report.
        """
        from automated_security_helper.utils.scan_output_dirs import scan_set_of

        if target_type == TargetType.CONVERTED:
            candidates = list(self._require_work_dir().rglob("*"))
        else:
            candidates = [Path(p) for p in scan_set_of(self._ctx)]

        root = Path(target).resolve()
        absolute_output_dir = Path(self._ctx.output_dir).absolute()
        source_dir = Path(self._ctx.source_dir).resolve()

        selected: List[Path] = []
        for path in candidates:
            if not is_dockerfile_name(path.name):
                continue
            if target_type == TargetType.SOURCE and path.absolute().is_relative_to(
                absolute_output_dir
            ):
                continue
            try:
                if not path.is_file():
                    continue
                resolved = path.resolve()
            except (OSError, RuntimeError):
                continue
            if not resolved.is_relative_to(root):
                self._plugin_log(
                    f"Skipping {path.as_posix()}: it resolves to "
                    f"{resolved.as_posix()}, outside the scanned tree.",
                    target_type=target_type,
                    level=logging.WARNING,
                )
                continue
            if global_ignore_paths and self._ignored(
                path, source_dir, global_ignore_paths
            ):
                continue
            selected.append(path)
        return sorted(set(selected))

    @staticmethod
    def _ignored(
        path: Path, source_dir: Path, global_ignore_paths: List[IgnorePathWithReason]
    ) -> bool:
        """Whether ``global_settings.ignore_paths`` excludes *path*.

        Matched the way detect-secrets matches it, on the path relative to the
        source directory, so one ignore entry means the same thing to both.
        """
        from automated_security_helper.utils.suppression_matcher import (
            file_path_matches,
        )

        try:
            relative = path.resolve().relative_to(source_dir).as_posix()
        except ValueError:
            relative = path.as_posix()
        return any(
            file_path_matches(relative, ignore_path.path)
            for ignore_path in global_ignore_paths
        )

    def _argv_path(self, path: Path) -> str:
        """How *path* is spelled on hadolint's command line, and so in its report.

        Relative to the source directory, which is the subprocess's working
        directory, so result URIs come out relative the way ASH reports them.
        A file outside it (the converted tree, when the output directory is
        elsewhere) keeps its absolute path.
        """
        # absolute() and not resolve(): a symlink that passed the containment
        # check in _dockerfiles is reported under its own name, not its target's.
        source_dir = Path(self._ctx.source_dir).absolute()
        absolute = path.absolute()
        try:
            return PurePosixPath(absolute.relative_to(source_dir).as_posix()).as_posix()
        except ValueError:
            return absolute.as_posix()

    @staticmethod
    def _subprocess_env() -> Dict[str, str]:
        """The process environment minus ``_INVOCATION_ENV_VARS``."""
        return {
            k: v for k, v in snapshot_environ().items() if k not in _INVOCATION_ENV_VARS
        }

    def _base_args(self, config_file: Path) -> List[str]:
        args = [self.command or "hadolint", "--no-fail", "--no-color"]
        args.extend(["--config", config_file.as_posix()])
        return args

    # ------------------------------------------------------------------
    # The scan
    # ------------------------------------------------------------------

    def _empty_report(self) -> SarifReport:
        return SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(
                        driver=ToolComponent(
                            name="Hadolint",
                            version=self.tool_version,
                            informationUri=AnyUrl(
                                "https://github.com/hadolint/hadolint"
                            ),
                        )
                    ),
                    results=[],
                )
            ],
        )

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: HadolintScannerConfig | ScannerPluginConfigBase | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> SarifReport | bool:
        """Lint every Dockerfile under *target* (one hadolint run per argv chunk)."""
        if global_ignore_paths is None:
            global_ignore_paths = []

        # Reset at the top, above every early return, so a second target never
        # inherits the first target's counts. The record of what reading hadolint's
        # reports repairs, and the targets it never evaluated, are per target too.
        self.targets_attempted = 0
        self.targets_failed = 0
        self.clear_unevaluated_targets()

        if not target.exists() or not any(target.iterdir()):
            self._plugin_log(
                f"Target directory {target} is empty or doesn't exist. Skipping scan.",
                target_type=target_type,
                level=logging.INFO,
                append_to_stream="stderr",
            )
            self._post_scan(target=target, target_type=target_type)
            return self._empty_report()

        if not self._pre_scan(target=target, target_type=target_type, config=config):
            self._post_scan(target=target, target_type=target_type)
            return False

        results_file: Optional[Path] = None
        try:
            dockerfiles = self._dockerfiles(target, target_type, global_ignore_paths)
            if not dockerfiles:
                self._plugin_log(
                    f"No Dockerfiles found in {target_type} directory to scan.",
                    target_type=target_type,
                    level=logging.INFO,
                    append_to_stream="stderr",
                )
                self._post_scan(target=target, target_type=target_type)
                return self._empty_report()

            config_file = self._resolve_config_file()
            self._plugin_log(
                f"Using hadolint config {config_file.as_posix()}",
                target_type=target_type,
                level=logging.INFO,
            )

            self.targets_attempted = len(dockerfiles)
            argv_paths = [self._argv_path(p) for p in dockerfiles]
            base_args = self._base_args(config_file)
            chunks = _argv_chunks(base_args, argv_paths)

            results_dir = Path(self.results_dir or self._ctx.output_dir).joinpath(
                target_type
            )
            results_dir.mkdir(parents=True, exist_ok=True)
            results_file = results_dir.joinpath("hadolint.sarif")
            results_file.unlink(missing_ok=True)

            # One budget for every invocation of this scan, SARIF and JSON passes
            # alike, so scan_timeout bounds the scanner and not each process.
            timeout = self._effective_scan_timeout()
            deadline = None if timeout is None else _now() + timeout

            responses: List[Dict[str, Any]] = []
            exit_codes: List[int | None] = []
            final_args: List[str] = []
            for chunk in chunks:
                final_args = self._format_args(base_args, "sarif", chunk)
                responses.append(self._run_until(final_args, results_dir, deadline))
                exit_codes.append(self.exit_code)
                if responses[-1].get("timed_out") or self.exit_code != 0:
                    break
            # Before the checks below, so the scan's end time is recorded however
            # it ends.
            self._post_scan(target=target, target_type=target_type)

            reports: List[SarifReport] = []
            # The chunks whose report could not be read, with why. A chunk's
            # inputs are not recorded as unevaluated until one other chunk has
            # been read: with none read the scan fails, as it did when any one
            # chunk's report was refused.
            unreadable: List[Tuple[int, ScannerError]] = []
            for index, (response, exit_code) in enumerate(zip(responses, exit_codes)):
                self.exit_code = exit_code
                self._check_sarif_response(response, timeout, config_file)
                # What reading this chunk's report repairs is counted under the
                # chunk's ordinal, never its file names, and is forgotten when the
                # chunk is then refused: it changed nothing the report keeps.
                checkpoint = self._ingest_record.checkpoint()
                try:
                    with self._ingest_record.scoped(f"chunk {index + 1}"):
                        reports.append(self._parse_sarif(response, self._ingest_record))
                except ScannerError as refusal:
                    # Every report that cannot be read is refused as a
                    # ScannerError carrying its reason (``_parse_sarif``): nothing
                    # printed, no run, output that is not JSON, JSON nested deeper
                    # than the decoder reads, or a document the SARIF model
                    # refuses. It refuses this one chunk's report, so the other
                    # chunks' findings are kept.
                    self._ingest_record.rollback(checkpoint)
                    unreadable.append((index, refusal))

            if unreadable and not reports:
                # With nothing read there is no report to keep: the first
                # refusal is the scan's, under the reason it carries.
                raise unreadable[0][1]
            for index, refusal in unreadable:
                # The other chunks' findings are kept; this chunk's Dockerfiles
                # were not evaluated, and are named, under the reason the report
                # was refused for, so the run is not a clean one.
                inputs = chunks[index]
                self.targets_failed += len(inputs)
                refused = reason_of(refusal)
                for path in inputs:
                    self.record_unevaluated_target(
                        path, reason=None if refused is None else refused.code
                    )
                self._plugin_log(
                    f"hadolint did not evaluate {len(inputs)} "
                    f"{'Dockerfile' if len(inputs) == 1 else 'Dockerfiles'} (chunk "
                    f"{index + 1} of {len(chunks)}): its report could not be read "
                    f"({error_text(refusal.__cause__ or refusal)}).",
                    target_type=target_type,
                    level=logging.ERROR,
                    append_to_stream="stderr",
                )
            self._say_what_the_ingest_repaired(target_type)

            sarif_report = reports[0]
            for extra in reports[1:]:
                merged = sarif_report.runs[0].results or []
                merged.extend(extra.runs[0].results or [])
                sarif_report.runs[0].results = merged

            for path, reason in take_unparseable(sarif_report).items():
                self.targets_failed += 1
                self.errors.append(
                    f"{path}: hadolint could not parse it, so it was not evaluated "
                    f"({reason})"
                )
                self._plugin_log(
                    f"hadolint did not evaluate {path}: it does not parse as a "
                    f"Dockerfile ({reason}). Add it to ignore_paths if it is not "
                    "meant to be one.",
                    target_type=target_type,
                    level=logging.ERROR,
                    append_to_stream="stderr",
                )
            with open_for_write(results_file) as handle:
                handle.write(
                    sarif_report.model_dump_json(
                        exclude_none=True, exclude_unset=True, by_alias=True
                    )
                )

            driver = sarif_report.runs[0].tool.driver
            if driver.version:
                self.tool_version = driver.version

            levels = None
            if any(
                _level_name(r.level) == Level.note.value
                for r in sarif_report.get_all_results()
            ):
                levels = self._hadolint_levels(base_args, chunks, results_dir, deadline)
            self.apply_severity_mapping(sarif_report, levels)

            self._inject_invocation(sarif_report, final_args, target)
            return sarif_report
        except Exception as e:
            raise ScannerError(
                self._describe_scan_failure(e, results_file), reason=reason_of(e)
            )

    @staticmethod
    def _format_args(base_args: List[str], fmt: str, chunk: List[str]) -> List[str]:
        """``hadolint ... --format <fmt> -- <files>``.

        "--" ends option parsing, so a Dockerfile whose name starts with a dash
        is read as a file rather than as a flag. The report is read from stdout
        rather than written with --output, because --output is newer than the
        hadolint some installs carry: nixpkgs' 2.14.0 rejects it with "Invalid
        option `--output'".
        """
        return [*base_args, "--format", fmt, "--", *chunk]

    def _run_until(
        self, argv: List[str], results_dir: Path, deadline: Optional[float]
    ) -> Dict[str, Any]:
        """Run *argv* with whatever is left of the scan's time budget."""
        if deadline is None:
            remaining = None
        else:
            remaining = deadline - _now()
            if remaining <= 0:
                # The budget was spent before this run's turn: no tool was started,
                # so none was killed (``_refuse_flagged_response`` says so).
                return {"timed_out": True, "never_started": True}
        response = self._run_subprocess(
            command=argv,
            results_dir=results_dir,
            stdout_preference="return",
            stderr_preference="both",
            env=self._subprocess_env(),
            timeout=remaining,
        )
        return response if isinstance(response, dict) else {}

    def _check_sarif_response(
        self,
        response: Dict[str, Any],
        timeout: Optional[float],
        config_file: Path,
    ) -> None:
        # The reading every template scanner makes of a flagged run, before its exit
        # code: a timeout (said killed only when the stop worked, and its limit
        # printed as the shared token), a tool that never started, one a signal
        # ASH did not send ended, and one whose output ASH could not record. A run
        # flagged spawn_failed read here as "exited 127, which means it did not
        # complete", and one whose output ASH could not record was not refused.
        self._refuse_flagged_response(
            response, timeout, never_started=bool(response.get("never_started"))
        )
        stderr = response.get("stderr") or ""
        if _CONFIG_PARSE_ERROR_MARKER in stderr:
            raise ScannerError(
                "hadolint could not parse its configuration file "
                f"({config_file.as_posix()}) and would have run with its defaults "
                "instead, ignoring any rules and severity overrides it sets. "
                f"hadolint said: {tool_output_excerpt(stderr.strip(), 500)}",
                reason=FailureReason(
                    ReasonCode.CONFIG_FILE_REFUSED,
                    "its config file could not be parsed, so its tool would have "
                    "run with its defaults",
                ),
            )
        if self.exit_code not in self.success_exit_codes:
            raise ScannerError(
                f"hadolint exited {self.exit_code}, which with --no-fail means "
                "it did not complete",
                reason=self._exit_code_refusal_reason(),
            )

    @staticmethod
    def _parse_sarif(response: Dict[str, Any], record: IngestRecord) -> SarifReport:
        """One run's report, read from its stdout.

        ``record`` takes what reading it repaired (see
        ``schemas.scanner_output_ingest``): the smallest out-of-spec part is
        dropped or rewritten and the other findings are kept. It is required: a
        caller that left it out would lose what the reading repaired without a
        word.

        A report that cannot be read raises a ``ScannerError`` that carries the
        reason the template gives the same document
        (``scanner_plugin.read_sarif_document``): nothing printed, a byte-order
        mark alone, or JSON ``null`` is ``results_empty``; a report with no run is
        ``results_no_run``; anything else is ``results_unreadable``.
        """
        try:
            return read_sarif_document(
                read_json_text_tolerant(response.get("stdout") or "", record), record
            )
        except ResultsRefusal as refusal:
            raise _refused_report(refusal) from refusal.cause
        except (ValueError, RecursionError) as error:
            # Output that is not JSON, or JSON nested deeper than the decoder
            # reads (a RecursionError).
            raise _refused_report(
                ResultsRefusal(ReasonCode.RESULTS_UNREADABLE, error)
            ) from error

    def _hadolint_levels(
        self,
        base_args: List[str],
        chunks: List[List[str]],
        results_dir: Path,
        deadline: Optional[float],
    ) -> Optional[Dict[str, str]]:
        """``rule code -> hadolint level`` from JSON-format runs, or None.

        None when any run fails or its output cannot be read, which leaves every
        ``note`` at LOW. A code that appears at two levels is left out of the
        table, with the same effect for that code.
        """
        seen: Dict[str, Set[str]] = {}
        # The SARIF runs' exit code and errors are the scanner's verdict; these
        # passes must not overwrite them.
        saved_exit, saved_errors = self.exit_code, list(self.errors)
        reason = None
        try:
            for chunk in chunks:
                response = self._run_until(
                    self._format_args(base_args, "json", chunk), results_dir, deadline
                )
                if response.get("timed_out"):
                    reason = "the JSON pass ran out of the scan's time budget"
                    break
                if self.exit_code != 0:
                    reason = f"the JSON pass exited {self.exit_code}"
                    break
                try:
                    entries = json.loads(response.get("stdout") or "[]")
                except ValueError as e:
                    reason = f"its output could not be read ({e})"
                    break
                if not isinstance(entries, list):
                    reason = "its output was not a list"
                    break
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    code, level = entry.get("code"), entry.get("level")
                    if isinstance(code, str) and isinstance(level, str):
                        seen.setdefault(code, set()).add(level)
        finally:
            self.exit_code, self.errors = saved_exit, saved_errors

        if reason is not None:
            self._plugin_log(
                "Could not tell hadolint's info findings from its style findings "
                f"because {reason}; every SARIF 'note' is reported as LOW.",
                level=logging.WARNING,
            )
            return None
        return {code: next(iter(lv)) for code, lv in seen.items() if len(lv) == 1}

    @staticmethod
    def apply_severity_mapping(
        sarif_report: SarifReport, levels: Optional[Dict[str, str]] = None
    ) -> SarifReport:
        """Rewrite each result's severity and level from its hadolint level.

        *levels* is the ``code -> hadolint level`` table from the JSON pass. It
        is consulted only for a ``note``, the one SARIF level that does not
        determine the hadolint level, and only a level that SARIF would also
        have written as ``note`` (info or style) is accepted from it.
        """
        for result in sarif_report.get_all_results():
            # A result that stated no level arrives as the SARIF model's default
            # for Result.level (warning, SARIF 2.1.0's own), so it is MEDIUM. A
            # level the model could not hold (None) or a name the table lacks is
            # read as error, so nothing is under-reported.
            sarif_level = _level_name(result.level) or Level.error.value
            hadolint_level = _SARIF_LEVEL_TO_HADOLINT.get(sarif_level, "error")
            if sarif_level == Level.note.value and levels:
                refined = levels.get(result.ruleId or "")
                if refined in ("info", "style"):
                    hadolint_level = refined
            severity, level = HADOLINT_LEVEL_MAP[hadolint_level]
            result.level = level
            if result.properties is None:
                result.properties = PropertyBag()
            setattr(result.properties, "issue_severity", severity)  # noqa: B010
            setattr(result.properties, "hadolint_level", hadolint_level)  # noqa: B010
        return sarif_report

    def validate_plugin_dependencies(self) -> bool:
        if self.dependency_unavailable_reason:
            return False
        found = find_executable(self.command or "hadolint")
        if not found:
            ASH_LOGGER.warning(
                "hadolint executable not found in PATH. Install it with "
                "`ash dependencies install --config-overrides "
                "'ash_plugin_modules+=[\"automated_security_helper.plugin_modules."
                "ash_hadolint_plugins\"]' --tool hadolint`."
            )
        return found is not None


#: The clock the scan's time budget is measured on; a seam for tests.
_now = time.monotonic


def take_unparseable(report: SarifReport) -> Dict[str, str]:
    """Remove hadolint's parse-error results from *report*; return what they named.

    ``{uri: first line of hadolint's message}``, one entry per file, in the order
    hadolint reported them. A DL1000 result says hadolint evaluated nothing in
    that file, so it is not a finding; the caller counts the file as a failed
    target instead.
    """
    unparseable: Dict[str, str] = {}
    for run in report.runs or []:
        kept = []
        for result in run.results or []:
            if result.ruleId != PARSE_ERROR_RULE:
                kept.append(result)
                continue
            uri = "<unknown file>"
            if result.locations:
                physical = result.locations[0].physicalLocation
                root = physical.root if physical is not None else None
                if root is not None and root.artifactLocation is not None:
                    uri = root.artifactLocation.uri or uri
            text = result.message.root.text if result.message else None
            first_line = (text or "parse error").splitlines()[0].strip()
            unparseable.setdefault(uri, first_line or "parse error")
        run.results = kept
    return unparseable


#: Upper bound on one hadolint command line, in characters. Windows caps a
#: command line at 32,767 characters (CreateProcess); the margin leaves room for
#: quoting. A tree with more Dockerfiles than fit is linted in several runs whose
#: results are merged.
_MAX_COMMAND_LINE_CHARS = 24_000


def _argv_chunks(base_args: List[str], paths: List[str]) -> List[List[str]]:
    """Split *paths* so each ``hadolint`` command line stays under the cap.

    Every chunk has at least one path, so a single path longer than the cap is
    still attempted (and fails loudly) rather than dropped.
    """
    fixed = sum(len(a) + 3 for a in base_args) + len(" --format sarif --")
    chunks: List[List[str]] = []
    current: List[str] = []
    size = fixed
    for path in paths:
        cost = len(path) + 3
        if current and size + cost > _MAX_COMMAND_LINE_CHARS:
            chunks.append(current)
            current, size = [], fixed
        current.append(path)
        size += cost
    if current:
        chunks.append(current)
    return chunks


def _level_name(level: Any) -> Optional[str]:
    """A SARIF level's string value, whether it holds the enum or the string."""
    if level is None:
        return None
    return str(getattr(level, "value", level)).lower()


__all__ = [
    "DEFAULT_CONFIG_CANDIDATES",
    "HADOLINT_LEVEL_MAP",
    "HadolintScanner",
    "HadolintScannerConfig",
    "HadolintScannerConfigOptions",
    "is_dockerfile_name",
]
