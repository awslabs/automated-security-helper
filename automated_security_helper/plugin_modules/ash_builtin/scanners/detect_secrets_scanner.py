import logging

"""Module containing the detect-secrets security scanner implementation."""

import copy
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import re
import stat
import sys
from typing import (
    Annotated,
    Any,
    ClassVar,
    Collection,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from pydantic import ConfigDict, Field, PrivateAttr

from automated_security_helper.utils.redacted_model import (
    RedactedSection,
    environment_strings,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.config.confinement_remedy import SET_BY_THE_OPERATOR
from automated_security_helper.config.client_scanner_exclusions import (
    evaluated_within,
    files_kept_by_patterns,
)
from automated_security_helper.config.path_trust import (
    derived_roots,
    honored_path,
    named_by_operator,
    resolved_path,
    scanned_checkout_reason,
)
from automated_security_helper.config.secret_verification_trust import (
    UntrustedDetectSecretsSettings,
    drop_untrusted_entries,
    is_verification_filter,
    same_baseline,
)
from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.uv_tool_mixin import guarded_values_read
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.models.vocab import TargetType
from automated_security_helper.base.scanner_plugin import ScannerPluginConfigBase
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
)
from automated_security_helper.core.constants import (
    KNOWN_GENERATED_LOCKFILE_NAMES,
)
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.schemas.sarif_schema_model import (
    ArtifactContent,
    ArtifactLocation,
    Invocation,
    Kind,
    Kind1,
    Level,
    Location,
    Message,
    Message1,
    PhysicalLocation,
    PhysicalLocation2,
    PropertyBag,
    Region,
    Result,
    Run,
    SarifReport,
    Suppression,
    Tool,
    ToolComponent,
)
from automated_security_helper.utils.ash_install import (
    ash_reinstall_command,
    install_command,
)
from automated_security_helper.utils.get_scan_set import (
    honors_ignore_files,
    scan_set,
)
from automated_security_helper.utils.get_shortest_name import get_shortest_name
from automated_security_helper.utils.python_child import python_child
from automated_security_helper.utils.error_text import (
    error_text,
    pattern_error_text,
    text_without_values,
    timeout_limit_token,
)
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP, VERBOSE_LEVEL
from automated_security_helper.utils.terminal_text import (
    escape_for,
    is_shown_as_escape,
    shown_on_one_line,
)
from automated_security_helper.utils.sandbox.fs_guard import (
    OutputLinkRefused,
    open_for_write,
    read_bytes_at_most,
    unlink_beneath,
)
from automated_security_helper.models.core import IgnorePathWithReason


def _missing_library_reason() -> str:
    """Why this scanner cannot run when its library is absent.

    Built once per scanner and used for both the recorded reason and the log
    line, so the two cannot drift. A function rather than a module constant
    because the reinstall it names is where the running ASH was installed from.
    """
    # ASH's distribution name on its own ("pip install --force-reinstall
    # automated-security-helper", the earlier text) is not a reinstall of ASH:
    # on PyPI that name belongs to an unrelated project.
    return (
        "detect-secrets is not importable, so the detect-secrets scanner cannot run. "
        f"It ships as a dependency of ASH; reinstall ASH (`{ash_reinstall_command()}`) "
        f"or install the library directly with `{install_command('detect-secrets')}`."
    )


def _detect_secrets_api():
    """Import the three detect-secrets entry points this scanner uses.

    IMPORTED HERE RATHER THAN AT MODULE LEVEL, and that placement is the fix
    rather than a style choice. Plugin registration is a decorator side effect at
    class-definition time, so it happens during import -- and
    ``scanners/__init__.py`` imports its ten scanners in one module in source
    order. A top-level ``import detect_secrets`` that raises therefore removed this
    scanner AND every plugin module imported after it: measured with the library
    blocked, the registry held 4 of 10 scanners, 0 of 15 reporters and neither
    event handler, while ``load_internal_plugins`` reported zeros for all three
    groups and four of its five call sites discarded that return value.

    ``config/ash_config.py`` also imports ``DetectSecretsScannerConfig`` from this
    module, so the top-level form additionally took out config resolution -- a hard
    startup failure rather than a degraded scan.

    Raising ImportError from here is deliberate: callers that need the library
    catch it and record ``dependency_unavailable_reason``, which is what routes the
    scanner to a MISSING row instead of to nowhere.
    """
    from detect_secrets import SecretsCollection
    from detect_secrets.core.plugins.util import (
        get_mapping_from_secret_type_to_class,
    )
    from detect_secrets.settings import transient_settings

    return SecretsCollection, transient_settings, get_mapping_from_secret_type_to_class


#: The worker's exchange files, written to the scanner's results directory for
#: one scan and deleted when it ends (``_scan_in_worker``'s ``finally``). The
#: request file carries the scan settings, environment-derived values included,
#: and the output file carries raw findings, so a leftover from a run killed
#: outright is removed when a later scan starts (see ``scan``). They live in
#: the results directory because that is what the sandbox mounts for the
#: worker: a private temp path outside it was measured unreadable there (bwrap
#: mounts a fresh tmpfs over /tmp; Landlock refuses the read).
WORKER_REQUEST_FILE_NAME = "detect-secrets-worker-request.json"
WORKER_OUTPUT_FILE_NAME = "detect-secrets-worker-output.json"
#: The default of the scanner's ``max_worker_output_mib``, the most of the
#: worker's output file read back. A finding is about 300 bytes of output
#: (measured: 215,903 findings made 66,203,080 bytes), so 256 MiB holds about
#: 900,000 of them; 64 MiB failed a legitimate scan of about 220,000. The read
#: is bounded by it: read_bytes_at_most allocates only what the file holds, but
#: json.loads then holds about three times its size (measured 3.06x).
DEFAULT_WORKER_OUTPUT_MIB = 256
#: The most ``max_worker_output_mib`` may be: about 14 million findings, whose
#: read holds about 12 GiB. Only the operator sets the option, from
#: --config-overrides or a config file outside the scanned tree
#: (config/operator_only_options.py).
MAX_WORKER_OUTPUT_MIB = 4096

#: The detect-secrets filter whose ``pattern`` entries leave files out of the
#: scan. ASH applies it to the scan set itself, against each file's path
#: relative to the scan root, and does not hand it to the worker.
SHOULD_EXCLUDE_FILE_FILTER = "detect_secrets.filters.regex.should_exclude_file"

#: The detect-secrets filter that skips every file whose name is its ``filename``
#: setting. detect-secrets writes it into the baseline it updates, naming the
#: baseline, and applies it in the worker; read from a baseline the scanned
#: repository controls it can name any file, the baseline itself included.
IS_BASELINE_FILE_FILTER = "detect_secrets.filters.common.is_baseline_file"
#: The filenames of that filter that no scanned file can match: detect-secrets
#: compares the base name of each scanned file with the filename, and the base name
#: of a file is never empty, ``.`` or ``..``. An entry with one of them skips no
#: file, as one whose filename has a directory part skips none.
NAMES_NO_SCANNED_FILE_HAS = frozenset({"", ".", ".."})

#: The detect-secrets filter that drops a candidate whose value is in a word
#: list. detect-secrets opens the list's ``file_name`` when the settings are
#: applied, in the worker, from the worker's own working directory, and the
#: filter needs the optional ``pyahocorasick`` package. ASH anchors the file
#: where it was named and checks both before the settings reach the worker
#: (``_check_wordlist_filter``).
WORDLIST_FILTER = "detect_secrets.filters.wordlist.should_exclude_secret"
#: The option key the operator's record (``AshConfig._operator_paths``) is read
#: at for a word list's ``file_name``.
WORDLIST_FILE_KEY = (
    "scanners.detect_secrets.options.scan_settings.filters_used[].file_name"
)
#: The option keys the operator's record (``AshConfig._operator_paths``) is read
#: at for the parts of a ``filters_used`` entry whose author matters when the
#: configuration was also read from the repository's own files
#: (``DetectSecretsScanner._operator_authored``).
FILTER_PATH_KEY = "scanners.detect_secrets.options.scan_settings.filters_used[].path"
FILTER_FILENAME_KEY = (
    "scanners.detect_secrets.options.scan_settings.filters_used[].filename"
)
FILTER_PATTERN_KEY = (
    "scanners.detect_secrets.options.scan_settings.filters_used[].pattern"
)
#: The ``min_length`` detect-secrets' own ``wordlist.initialize`` defaults to.
WORDLIST_DEFAULT_MIN_LENGTH = 3

#: The type detect-secrets reports for a run of hex digits with high entropy, which
#: is one of the ways it reads the ``hashed_secret`` values a baseline lists
#: (``DetectSecretsScanner._baseline_hash_echoes``; the keyword detector reads
#: them as well, as "Secret Keyword", so the echo drop does not look at the type).
HEX_HIGH_ENTROPY_TYPE = "Hex High Entropy String"

#: The most plugin names and filter paths the baseline warning lists in one
#: group, and the most characters it prints of one of them. The lists are the
#: baseline's, so they can be any length; the rest of a group is counted.
BASELINE_WARNING_MAX_LISTED = 20
BASELINE_WARNING_MAX_NAME_CHARS = 80


def _module_importable(name: str) -> bool:
    """Whether ``name`` can be imported by this interpreter, without importing it.

    The worker runs the same interpreter (``python_child``), so what cannot be
    found here cannot be found there either.
    """
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


class DetectSecretsScanSettingsPluginsUsed(RedactedSection):
    # Built directly from a baseline's entries, so a refused value must not be
    # quoted in the error's text (a baseline's entry can hold a secret).
    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)
    # The baseline segments keep no external plugin's raw config in their
    # extras, so a reference left in one leaves validation as plain text.
    _downcast_extras: ClassVar[bool] = True
    name: str | None = None
    limit: float | None = None
    keyword_exclude: str | None = None


class DetectSecretsScanSettingsFiltersUsed(RedactedSection):
    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)
    _downcast_extras: ClassVar[bool] = True
    path: str | None = None
    min_level: int | None = None
    keyword_exclude: str | None = None


class DetectSecretsScanSettingsResults(RedactedSection):
    model_config = ConfigDict(extra="allow")
    _downcast_extras: ClassVar[bool] = True
    __pydantic_extra__: Dict[str, List[Any]] = {}


class DetectSecretsScanSettings(RedactedSection):
    model_config = ConfigDict(extra="allow")
    _downcast_extras: ClassVar[bool] = True
    version: str | None = None
    generated_at: str | None = None
    plugins_used: List[DetectSecretsScanSettingsPluginsUsed] = []
    filters_used: List[DetectSecretsScanSettingsFiltersUsed] = []
    results: DetectSecretsScanSettingsResults = DetectSecretsScanSettingsResults()


class DetectSecretsScannerConfigOptions(ScannerOptionsBase):
    baseline_file: Annotated[
        Path | str | None,
        Field(
            description="Path to detect-secrets baseline file. A relative path is taken from the directory of the config file that sets it, or from the working directory for --config-overrides, not from the source directory. Defaults to searching for `.secrets.baseline` and `.ash/.secrets.baseline` in the source directory. A baseline found there only marks the candidates it lists as known; its plugins_used and filters_used are not applied. A baseline's plugins and filters are applied only when the baseline file is outside the scanned tree and any git checkout that holds the scan root, and the operator's own settings name it with this option. They are loaded only when scan_settings.plugins_used is empty, and the filters in scan_settings are kept beside the baseline's.",
        ),
    ] = None
    scan_settings: Annotated[
        DetectSecretsScanSettings,
        Field(
            description="Settings to use with detect-secrets. Refer to the detect-secrets documentation for formatting information. By default, all plugins will be used and no filters are configured. scan_settings takes precedence over baseline_file",
        ),
    ] = DetectSecretsScanSettings()
    skip_generated_lockfiles: Annotated[
        bool,
        Field(
            description=(
                "Skip machine-generated dependency lockfiles (package-lock.json, "
                "yarn.lock, poetry.lock, and similar) before scanning. These are "
                "dense with integrity hashes and are regenerated rather than "
                "hand-edited, so findings in them are usually noise. Hand-authored "
                "dependency declarations such as requirements.txt, Pipfile and "
                "environment.yml are always scanned and are not affected by this "
                "option. Set to false to scan generated lockfiles as well."
            ),
        ),
    ] = True
    max_worker_output_mib: Annotated[
        int,
        Field(
            gt=0,
            le=MAX_WORKER_OUTPUT_MIB,
            description=(
                "The most of the detect-secrets worker's output read back, in "
                f"MiB, at most {MAX_WORKER_OUTPUT_MIB}. A finding is about 300 "
                "bytes of output, so the "
                "default of 256 holds about 900,000 findings. Reading the output "
                "costs about three times its size in memory (1024 MiB of output "
                "needs about 3 GiB). A scan whose output is larger fails and "
                "records no findings, with an error that names this option. "
                f"{SET_BY_THE_OPERATOR}"
            ),
        ),
    ] = DEFAULT_WORKER_OUTPUT_MIB
    # scan_timeout is inherited from ScannerOptionsBase now. The local copy that
    # used to live here declared `int` with no `ge`, so it shadowed the base field
    # and gave detect-secrets a different contract from every other scanner:
    # `scan_timeout: null` -- which the base field's own description documents as
    # the way to run unbounded -- raised a validation error here only, and
    # `scan_timeout: 0` was accepted here and rejected elsewhere, then passed
    # straight to future.result(timeout=0) so every scan timed out instantly.


class DetectSecretsScannerConfig(ScannerPluginConfigBase):
    name: Literal["detect-secrets"] = "detect-secrets"
    enabled: bool = True
    options: Annotated[
        DetectSecretsScannerConfigOptions,
        Field(description="Configure detect-secrets scanner"),
    ] = DetectSecretsScannerConfigOptions()


@ash_scanner_plugin
class DetectSecretsScanner(ScannerPluginBase[DetectSecretsScannerConfig]):
    """DetectSecretsScanner implements SECRET scanning using detect-secrets."""

    display_name = "detect-secrets"
    docs_summary = "Secret detection"
    covers = ("Text files",)

    #: detect-secrets runs in-process, from the Python library. See
    #: ScannerPluginBase.python_only.
    python_only: ClassVar[bool | None] = True
    #: Its check asks whether the library imports and never looks for the
    #: detect-secrets console script, which a scan does not start, so
    #: ``ash dependencies install`` asks the check. See
    #: ScannerPluginBase.resolves_tool_off_path.
    resolves_tool_off_path: ClassVar[bool] = True

    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. detect-secrets has no JSON output to map -- the
    #: adapter rebuilds PotentialSecret objects from the in-process worker and
    #: builds the SARIF Result itself -- so the native fields below name those
    #: objects' attributes. ``secret_hash`` is deliberately never mapped: it is
    #: sensitive baseline-join state and must not enter a report.
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field="PotentialSecret.type (written as ruleId SECRET-<TYPE>)",
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(no native severity) constant Level.error set by the "
            "adapter on every result",
        ),
        file_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field="PotentialSecret.filename (the worker's file key)",
        ),
        line_range=FacetDecl(
            state=FacetState.MAPPED,
            native_field="PotentialSecret.line_number",
        ),
        column=FacetDecl(
            state=FacetState.MAPPED,
            native_field="the secret's start column computed by the worker "
            "from the scanned file (_secret_columns)",
        ),
        message=FacetDecl(
            state=FacetState.MAPPED,
            native_field="synthesized by the adapter from PotentialSecret.type, "
            "filename and line_number; value-free",
        ),
        resource_id=FacetDecl(
            state=FacetState.NA,
            reason="secret findings name a file location, not a deployable "
            "resource; the secret hash is baseline-join state and is never "
            "a resource id",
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
            reason="detect-secrets plugin types carry no CWE taxonomy",
        ),
        fingerprints=FacetDecl(
            state=FacetState.NA,
            reason="deliberate policy, not a gap: PotentialSecret.secret_hash "
            "is sensitive baseline-join state and never enters the SARIF",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="secret findings carry no fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason="PotentialSecret carries no remediation text",
        ),
        snippet=FacetDecl(
            state=FacetState.MAPPED,
            native_field="placeholder 'Secret of type <type> detected' written "
            "to Region.snippet; the secret value never enters the report",
        ),
        references=FacetDecl(
            state=FacetState.NA,
            reason="PotentialSecret carries no reference URLs",
        ),
        tags=FacetDecl(
            state=FacetState.MAPPED,
            native_field="adapter-written PropertyBag tags (detect-secrets, "
            "secret, security, tool_name, tool_type)",
        ),
        extras=FacetDecl(
            state=FacetState.NA,
            reason="the result property bag carries the tags only",
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="detect-secrets",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                fetches=(opsf.Fetched.ISSUER_VERIFICATION,),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.DEGRADED,
                offline_reason=(
                    "verification reads as unverified: more findings are reported and "
                    "none are dropped; a declared degradation, not a skip"
                ),
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.VERIFYING,
                source=(
                    "detect_secrets_scanner.py sandbox_requirements (a property: "
                    "network follows the baseline's verification filter, "
                    "network_requires_grant is always True)"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.PYTHON_API,),
                side_reports=(),
                non_finding_artifacts=(),
                consumed_by_deviation="no results file exists; Results are built in-process",
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.SECRETS_CONTENTS,),
                tool_type=ScannerToolType.SECRETS,
                selection="an in-process worker over every text file of the scan set; git history is not read",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.IN_PROCESS,
                external_programs=(),
                invocations=opsf.Invocations.ONE,
                python_only=True,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="a pinned Python dependency imported in-process; platform support is the package's and was not read here",
            ),
            image=opsf.ImageFacet(route=opsf.ImageRoute.ASH_WHEEL),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.CONSTANT,
                note="every finding is error",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.TOOL_DEFAULT_FILTER,
                        writer=opsf.SilencingWriter.TOOL_DEFAULT,
                        honored=opsf.Honored.YES,
                        surface="the verification filter, when enabled, drops issuer-rejected candidates",
                        cite="detect_secrets_scanner.py sandbox_requirements and the verification note",
                    ),
                    opsf.SilencingLayer(
                        layer=opsf.SilencingLayerKind.IGNORE_FILE,
                        writer=opsf.SilencingWriter.REPOSITORY,
                        honored=opsf.Honored.UNCONFIRMED,
                        surface="the baseline file's trust, echo and suppression joins",
                        cite="detect_secrets_scanner.py IS_BASELINE_FILE_FILTER; the baseline is read once at configuration",
                        reason=(
                            "the baseline is trust-gated, but whether a repository-written "
                            "baseline silences findings was not re-read here"
                        ),
                    ),
                ),
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.DROPPED_BY_POLICY,
                note="the secret hash is baseline-join state that deliberately never enters the SARIF",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="the baseline and scan settings; no rules path",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 1),
                semantics="the base default {0, 1}; the scan is in-process, so there is no tool exit",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PYPI_PINNED_DEPENDENCY,
                selection_surfaces=("verification (baseline-driven)",),
                upstream_license=(
                    "Apache-2.0 (source: the detect-secrets row of the 2026-11-24 "
                    "scanner license check, a live GitHub license read; not pinned to the version in "
                    "uv.lock and not in THIRD_PARTY_LICENSES)"
                ),
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.NONE,),
                note="a baseline file is an optional input that changes trust and suppression behavior",
            ),
        )
    )

    # The baseline as parsed when the scanner was configured, read once from its
    # checked path. The scan uses this copy and never reopens the file, so a path
    # swapped for a link after the check is not followed.
    _baseline_document: Optional[Dict[str, Any]] = PrivateAttr(default=None)

    # The resolved path the baseline gate checked (_baseline_refusal), which
    # _read_baseline then opens and binds to by device and inode. None until the
    # gate has passed a chosen baseline.
    _baseline_real: Optional[Path] = PrivateAttr(default=None)

    # The chosen baseline as it was named, anchored to the source directory but
    # with no link resolved: the path whose location decides whose settings the
    # baseline carries (_untrusted_baseline_reason) and whether an MCP client
    # delivered it (_baseline_refusal). A ``.secrets.baseline`` inside the tree
    # that is a link to a file outside it is judged where it sits, not where it
    # points. None until a baseline is chosen.
    _baseline_named: Optional[Path] = PrivateAttr(default=None)

    # Whether the chosen baseline came from the baseline_file option rather than
    # from the tree's own ``.secrets.baseline`` locations. One of the two facts
    # that decide whether the baseline's entries may leave the report
    # (_baseline_entries_trusted).
    _baseline_from_option: bool = PrivateAttr(default=False)

    # Whether the settings, as configured, may verify secrets with their issuers.
    # Decided once from where each setting came from (_apply_settings_trust); the scan
    # checks it again, so a verification filter added afterwards does not run.
    _verification_permitted: bool = PrivateAttr(default=False)

    # ``id()`` of each ``filters_used`` entry the operator's own configuration
    # holds, as the settings stand after the baseline's filters were added
    # beside them and the trust rules ran. The scan matches an operator entry's
    # exclude patterns against the scan root, where the operator wrote them, and
    # the baseline's against the baseline's own anchor (_baseline_anchor).
    _operator_filter_ids: Set[int] = PrivateAttr(default_factory=set)

    # The same entries by position in ``filters_used``, and the list's length when
    # they were recorded. The base ``_pre_scan`` rebuilds ``self.config`` from a
    # dump of the config it is given, which makes new filter objects with new
    # ``id()`` values in the same order; the position is what survives that
    # (``_rekey_operator_filter_ids``).
    _operator_filter_positions: Set[int] = PrivateAttr(default_factory=set)
    _operator_filter_total: int = PrivateAttr(default=0)

    # The hashes of the baseline-settings lines this scanner has logged
    # (_report_baseline_settings_not_applied), so processing the options again
    # does not repeat a line it already logged.
    _reported_baseline_settings: Set[str] = PrivateAttr(default_factory=set)

    # The hashes of the refusal lines this scanner has logged: a module path that
    # is not detect-secrets', a relative ``file://`` path, a word list that cannot
    # run, and the two notes ``_apply_settings_trust`` logs for what it removed.
    # Every pass derives the settings from the configuration again
    # (``_start_from_the_configuration``), so a later pass refuses the same entries
    # again and would log the same lines again. As with the settings report above,
    # the same line is not logged twice by one scanner. The key is the log level,
    # the refused entry as the configuration wrote it, and the text
    # (``_is_new_refusal``), the way ``_first_warning`` (config/path_trust.py)
    # keys on a setting and a path: a refusal's text names the setting and never
    # the entry, which can come from the environment, so two refused entries of
    # one kind have one text and each still gets its line. The entry goes into the
    # hash and is never logged.
    _reported_refusals: Set[str] = PrivateAttr(default_factory=set)

    # The hashes of the lines this scanner has logged about the name filter it hands
    # the worker from the operator's own settings (``_warn_of_name_filter``). The
    # scan runs once per target and builds the same line each time, so, as with the
    # settings report above, one scanner logs a line once.
    _reported_name_filters: Set[str] = PrivateAttr(default_factory=set)

    # Each ``filters_used`` entry of the configuration as it was written, by the
    # ``id()`` of the entry, with the entry itself (kept so that its ``id()`` is
    # not reused while the record stands). The rules below rewrite those entries
    # in place (a ``file://`` path becomes the path it resolves to, a word
    # list's name becomes absolute), and the report that compares a baseline's
    # entries with them reads them as written, so that nothing the baseline lists
    # is resolved on the filesystem (``_baseline_settings_differences``). One
    # pass's record: the next pass reads it to tell the configuration's entries
    # from the ones this pass merged in when a caller changed the list, and
    # empties it once it has put fresh copies of the configuration's entries in
    # the lists. A pass whose restore failed does not empty it
    # (``_start_from_the_configuration``).
    _filters_as_written: Dict[int, Tuple[Any, Dict[str, Any]]] = PrivateAttr(
        default_factory=dict
    )

    # The ``plugins_used`` entries this scanner put in the settings itself, the
    # baseline's or the default set (``_plugins_named_by_configuration``). The
    # entries are kept, not their ``id()`` values, so that an id is not reused
    # while the record stands. One pass's record, read and emptied by the next
    # pass as ``_filters_as_written`` is.
    _plugins_filled_here: List[Any] = PrivateAttr(default_factory=list)

    # The ``filters_used`` entries this scanner merged in from the baseline
    # itself, kept as objects, not their ``id()`` values, so that an id is not
    # reused while the record stands. One pass's record, read and emptied by the
    # next pass as the two above are: a pass that finds the list changed by a
    # caller tells the baseline's merged entries (which the pass derives again)
    # from the entries the caller added (which are configuration) by this.
    _filters_filled_here: List[Any] = PrivateAttr(default_factory=list)

    # The configuration's ``plugins_used`` and ``filters_used`` as a pass found
    # them, each entry as its dump, with the config object they were read from:
    # ``(config, plugins, filters)``. ``_process_config_options`` rewrites both
    # lists in place (the baseline's entries are merged in beside the
    # configuration's, a ``file://`` path is rewritten, a refused entry is
    # dropped, the default plugins are filled in), so a pass that started from the
    # lists as the last one left them read the baseline's merged entries as the
    # configuration's own. Each list of a later pass starts from the
    # configuration instead: from these dumps when nobody changed the list, from
    # the entries still in it that the configuration holds when a caller did
    # (``_start_from_the_configuration``). Only a pass that put new lists in the
    # settings replaces these dumps, never one that failed to. None until a pass
    # has taken them.
    _settings_as_configured: Optional[
        Tuple[Any, List[Dict[str, Any]], List[Dict[str, Any]]]
    ] = PrivateAttr(default=None)

    # The same two lists, each entry as its dump, as the last pass left them: what
    # tells a list that pass derived from one a caller changed since (a config
    # swapped in is told by the config object kept above). None between the start
    # of a pass and its end, so that a pass which raised midway leaves it None
    # while the dumps above are set.
    _settings_derived_dump: Optional[
        Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]
    ] = PrivateAttr(default=None)

    def model_post_init(self, context):
        if self.config is None:
            self.config = DetectSecretsScannerConfig()
        self.command = "detect-secrets"
        self.tool_type = ScannerToolType.SECRETS
        self._configured_baseline_missing = False
        self._configured_baseline_refused = False
        # Chosen, and then refused where ASH may not read it (_baseline_refusal:
        # an MCP client delivered it, or a sandboxed scan may not read it there).
        self._baseline_trust_refused = False
        self._chosen_baseline = None
        # The library's absence is recorded, not raised. This runs inside a
        # constructor, and ScanPhase builds every scanner inside a try/except that
        # logs one line and does not append to scanner_instances -- so a raise here
        # deletes the scanner from the run rather than reporting it MISSING.
        try:
            secrets_collection_cls, _, _ = _detect_secrets_api()
        except ImportError as exc:
            reason = _missing_library_reason()
            self.dependency_unavailable_reason = reason
            # Data, not markup: the reason holds the path ASH was installed
            # from, and the console handler would read a "[" in it as a tag.
            ASH_LOGGER.warning(f"{reason} ({exc})", extra=NO_MARKUP)
            self._secrets_collection = None
        else:
            self._secrets_collection = secrets_collection_cls()
            # PackageNotFoundError is a subclass of ModuleNotFoundError, so this is
            # only reached when the library imports but its distribution metadata is
            # missing -- a vendored or frozen install. The scanner still works;
            # only the reported version is unknown.
            try:
                self.tool_version = version("detect-secrets")
            except Exception:  # pragma: no cover - depends on install shape
                self.tool_version = None
        super().model_post_init(context)

    @property
    def sandbox_requirements(self) -> SandboxRequirements:
        """What the sandbox must allow this scanner, from its effective settings.

        The scan runs in ``utils/detect_secrets_worker.py``, a subprocess of the same
        interpreter, which the baseline policy already exposes (ASH's package and
        ``sys.prefix``), so no extra paths are needed.

        A network is needed only when the settings enable detect-secrets'
        verification filter. That filter calls each plugin's ``verify()``, which
        sends a candidate secret to the issuer's API (AWS, Slack, Stripe, ...) and
        drops the ones the issuer rejects; ``detect-secrets scan`` writes the filter
        into every baseline it generates. Without a network every verification
        reads as unverified, nothing is dropped, and the sandboxed scan reports
        more findings than the unsandboxed one. A property rather than a class
        attribute because only the instance knows its settings, which
        ``_process_config_options`` has already merged from a baseline the
        operator named from outside the scanned tree (one found in the tree, or
        named from inside it, sets none) by the time the executor asks. Under --offline no scanner gets a network, so
        there the extra, unverified findings are reported.

        The need is declared with ``network_requires_grant``: the settings come
        from a baseline or ASH config that the scanned repository may be able
        to write, and such a config can load a plugin from the repository, so a
        repository could otherwise give its own code a network. The sandbox
        grants it only when ``sandbox.network_scanners`` names detect-secrets.
        """
        verifying = self._verifies(
            self._require_config().options.scan_settings.filters_used
        )
        return SandboxRequirements(network=verifying, network_requires_grant=True)

    @staticmethod
    def _verifies(filters: Optional[Iterable[Any]]) -> bool:
        """Whether a ``filters_used`` list turns detect-secrets' verification on.

        The one reading for every place that decides it. ``sandbox_requirements``
        and ``_apply_settings_trust`` read the settings model, whose entries carry
        a ``path`` attribute; ``scan`` reads the dictionary dumped for the worker,
        whose entries are mappings with a ``path`` key. Each site used to spell
        the check itself, and the two spellings could answer differently for the
        same settings (a sandbox asked for no network while the worker was told
        to verify, or the reverse). An entry of neither shape, or one with no
        path, enables nothing.
        """
        for item in filters or ():
            if isinstance(item, Mapping):
                path = item.get("path")
            else:
                path = getattr(item, "path", None)
            if is_verification_filter(path):
                return True
        return False

    def _forced_binary_precluded_reason(self) -> Optional[str]:
        """detect-secrets runs in process, so no forced binary satisfies it.

        The scan runs the library (utils/detect_secrets_worker.py), never the
        CLI, so a ``--binary-path`` record can neither stand in for the import
        nor change what runs; the record is never consulted for this scanner and
        the docs name it as an exception.
        """
        return (
            "detect-secrets runs as an in-process Python library, never a CLI, "
            "so a forced path cannot stand in for the import"
        )

    def validate_plugin_dependencies(self) -> bool:
        """Validate the scanner configuration and requirements.

        Returns:
            True if validation passes, False otherwise

        Raises:
            ScannerError: If validation fails
        """
        # The Python import is the authoritative signal, and it is now asked rather
        # than assumed. This used to return an unconditional True on the reasoning
        # that "if the Python import got this far then we know we're in a valid
        # runtime" -- true only while the import was at module level, where its
        # failure deleted the scanner from the run instead of reaching this method.
        # With the import moved into the methods that use it, getting this far no
        # longer proves the library is present, so the recorded reason decides.
        if self.dependency_unavailable_reason:
            return False

        # The scan runs the in-process library (utils/detect_secrets_worker.py), never
        # the CLI, so there is nothing to ask uv; a probe here started a tool for a log line.
        return True

    def _pre_scan(
        self,
        target: Path,
        target_type: TargetType,
        config: Optional[ScannerPluginConfigBase] = None,
        *args,
        **kwargs,
    ) -> bool:
        """The base's pre-scan, then the settings of a config it swapped in.

        The base replaces ``self.config`` with the ``config`` argument when one
        is given. This scanner's settings are worked out from the config once,
        in ``_process_config_options`` (the baseline's plugins and filters, the
        default plugin set, the trust rules), so a config that arrives this way
        with default ``scan_settings`` failed the scan with "configured with no
        detect-secrets plugins" and skipped the baseline merge. The executor
        passes the very config the scanner was built from, whose settings that
        pass already filled in, so the swap changes nothing there; a config
        that differs is processed as a constructed one is.

        The base swaps a config in only when its dump differs from the current
        one, and a swap builds new filter objects. The record of which
        ``filters_used`` entries are the operator's is kept by object identity,
        so after a swap it would point at objects that are gone: every entry
        would read as the baseline's, and the operator's exclude patterns
        would be matched at the baseline's anchor. When the dump after the
        base step equals the dump before it, either nothing was swapped or the
        swap rebuilt the same settings as new objects, and the record is
        carried over by position, which covers both.
        """
        before = (
            None if config is None else self._require_config().model_dump(by_alias=True)
        )
        validated = super()._pre_scan(target, target_type, config, *args, **kwargs)
        if validated and before is not None:
            if self._require_config().model_dump(by_alias=True) != before:
                self._process_config_options()
            else:
                self._rekey_operator_filter_ids()
        return validated

    def _rekey_operator_filter_ids(self) -> None:
        """Point the operator-authorship record at the entries the config swap made.

        The swap keeps the order and the length of ``filters_used``, so an entry
        recorded at a position is the entry at that position now. A list whose
        length is not the recorded one was changed after it was recorded, and
        nothing is carried over: those entries read as the baseline's, the
        one-anchor behavior ``_exclude_patterns_by_author`` documents.
        """
        entries = list(self._require_config().options.scan_settings.filters_used)
        if len(entries) != self._operator_filter_total:
            self._operator_filter_ids = set()
            return
        self._operator_filter_ids = {
            id(item)
            for position, item in enumerate(entries)
            if position in self._operator_filter_positions
        }

    @staticmethod
    def _settings_lists_dump(
        settings: Any,
    ) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
        """``plugins_used`` and ``filters_used`` of *settings*, each entry as its
        dump and in order; None when an entry cannot be dumped."""
        try:
            return (
                [item.model_dump() for item in settings.plugins_used],
                [item.model_dump() for item in settings.filters_used],
            )
        except (AttributeError, TypeError, ValueError):
            return None

    @staticmethod
    def _entries_from_dumps(
        plugins: List[Dict[str, Any]], filters: List[Dict[str, Any]]
    ) -> Optional[
        Tuple[
            List[DetectSecretsScanSettingsPluginsUsed],
            List[DetectSecretsScanSettingsFiltersUsed],
        ]
    ]:
        """New entries validated from dumped ones; None when one does not validate
        or cannot be copied.

        Each dump is copied first: an extra that holds a list or a mapping is
        kept by reference, and the rules rewrite entries in place. A dump that
        ``copy.deepcopy`` refuses (``copy.Error``) fails the restore as one that
        does not validate does, instead of raising out of the pass.
        """
        try:
            return (
                [
                    DetectSecretsScanSettingsPluginsUsed.model_validate(
                        copy.deepcopy(dump)
                    )
                    for dump in plugins
                ],
                [
                    DetectSecretsScanSettingsFiltersUsed.model_validate(
                        copy.deepcopy(dump)
                    )
                    for dump in filters
                ],
            )
        except (TypeError, ValueError, copy.Error):
            return None

    def _start_from_the_configuration(self, settings: Any) -> None:
        """Begin a pass from the configuration as it was written, not as the last
        pass left it.

        A pass rewrites ``plugins_used`` and ``filters_used`` in place: it merges
        an operator-named baseline's entries in beside the configuration's own,
        rewrites ``file://`` paths and word list names, drops what it refuses, and
        fills in the default plugins. Run over the lists as that left them, a
        second pass read the baseline's merged entries as the configuration's own:
        verification flipped off under a repository's configuration, a baseline
        word list the operator's entry had beaten was added back, refused entries
        were refused and warned about again, the as-written record took the
        baseline's entries, and a ``file://`` entry whose path the pass rewrites
        was merged once more.

        So each list starts again from the configuration, and each is judged on
        its own against the dump the last pass left it as
        (``_settings_derived_dump``). A list that still holds what the last pass
        left is put back as new entries made from the dumps the configuration was
        taken as (``_settings_as_configured``). A list a caller changed since is
        rebuilt from the entries still in it, each told apart by object identity
        against the last pass's records, which are read here and emptied only
        afterwards. A filter the configuration wrote (``_filters_as_written``) is
        taken at the dump it was written as, never its rewritten state. A filter
        the last pass merged in from the baseline (``_filters_filled_here``) and a
        plugin it filled in (``_plugins_filled_here``) are not configuration and
        are left out: the pass derives them again when the baseline still applies.
        Any other entry is one the caller added, taken as it stands, which is as
        written because no pass has rewritten it. Two limits are named. An entry
        the last pass's rules dropped (a refused path, the verification filter
        offline) is no longer in the list, so the configuration rebuilt from a
        changed list does not hold it. Plugins have no per-entry as-written
        record, so a configured plugin that survives a caller's change to the
        plugins list is taken as it stands, which for a ``file://`` path the pass
        rewrote is the honored spelling and not the text the operator wrote.

        New entries are put in both lists on every restore or rebuild (the list a
        caller changed and the one nobody touched alike), never the kept ones,
        because the rules rewrite entries in place and a dump must not be aliased
        by an entry; so an entry a caller added is replaced by an equal new
        object. Once they are in, the snapshot becomes the dumps this pass used
        (the old slice for a list nobody changed, the rebuilt one for a list a
        caller changed), so that a pass over what this one leaves repeats it, and
        the records of one pass (``_filters_as_written``, ``_plugins_filled_here``
        and ``_filters_filled_here``) are emptied for this pass to fill.

        A pass that finds the snapshot but no derived dump follows one that raised
        midway (every pass that completes sets the dump). It restores both lists
        from the snapshot, ignoring their partial contents, and leaves the
        snapshot as it was. A change a caller made between the raise and the retry
        cannot be told from the partial derivation, and the snapshot overrides it.

        When the entries cannot be made from the dumps (one does not validate or
        cannot be copied), the pass keeps the snapshot and the three records as the
        last pass left them, leaves both lists as they stand, says so in one DEBUG
        line that names neither a path nor a value, and derives over the lists as
        they are. The snapshot is never replaced by derived state, so the next
        pass tries the restore again and no later pass adopts what this one
        derived as the configuration. Two limits are named. The pass itself reads
        the lists the last pass derived as the configuration, for its own trust
        rules and report, since it has no valid dumps to start from; and
        ``_record_filters_as_written`` adds the derived entries it has no record of
        to the kept record. Both end at the next restore that works.

        The first pass, a config swapped in by ``_pre_scan`` (the snapshot names
        another config object) and lists that cannot be dumped take the lists as
        they stand as the configuration and empty the records, leaving the lists
        alone. Only ``plugins_used`` and ``filters_used`` are taken and put back;
        the pass leaves the settings' ``version``, ``generated_at`` and other keys
        as they are. The records keyed by an entry's ``id()``
        (``_operator_filter_ids`` and its positions) are not touched: the pass
        computes them again from the entries it holds after the trust rules, and
        nothing between here and there reads them.
        """
        config = self._require_config()
        current = self._settings_lists_dump(settings)
        configured = self._settings_as_configured
        derived = self._settings_derived_dump
        # Set again at the end of every pass that completes, so a pass that raised
        # midway leaves it None while the configuration is recorded.
        self._settings_derived_dump = None
        if configured is None or configured[0] is not config or current is None:
            self._empty_the_pass_records()
            self._settings_as_configured = (
                None if current is None else (config, current[0], current[1])
            )
            return
        plugins: Optional[List[Dict[str, Any]]] = configured[1]
        filters: Optional[List[Dict[str, Any]]] = configured[2]
        if derived is not None:
            if current[0] != derived[0]:
                plugins = self._plugin_dumps_the_configuration_holds(
                    settings.plugins_used
                )
            if current[1] != derived[1]:
                filters = self._filter_dumps_the_configuration_holds(
                    settings.filters_used
                )
        if plugins is not None and filters is not None:
            fresh = self._entries_from_dumps(plugins, filters)
            if fresh is not None:
                settings.plugins_used = fresh[0]
                settings.filters_used = fresh[1]
                self._settings_as_configured = (config, plugins, filters)
                self._empty_the_pass_records()
                return
        ASH_LOGGER.debug(
            "Could not rebuild the detect-secrets settings lists from the recorded "
            "configuration; kept the recorded configuration, and this pass reads the "
            "lists as they stand."
        )

    def _empty_the_pass_records(self) -> None:
        """Empty the records of one pass: ``_filters_as_written``,
        ``_plugins_filled_here`` and ``_filters_filled_here``."""
        self._filters_as_written = {}
        self._plugins_filled_here = []
        self._filters_filled_here = []

    def _plugin_dumps_the_configuration_holds(
        self, plugins: Iterable[Any]
    ) -> Optional[List[Dict[str, Any]]]:
        """The dumps of the entries of *plugins* the configuration named, for a
        list a caller changed since the last pass; None when one cannot be dumped.

        An entry this scanner filled in on the last pass (``_plugins_filled_here``,
        by identity) is not the configuration's and is left out. Any other is a
        plugin somebody named, at its dump as it stands: there is no record of how
        a plugin was written (``_start_from_the_configuration`` names the limit).
        """
        filled = {id(item) for item in self._plugins_filled_here}
        try:
            return [
                item.model_dump(exclude_none=True)
                for item in plugins
                if id(item) not in filled
            ]
        except (AttributeError, TypeError, ValueError):
            return None

    def _filter_dumps_the_configuration_holds(
        self, filters: Iterable[Any]
    ) -> Optional[List[Dict[str, Any]]]:
        """The dumps of the entries of *filters* the configuration holds, for a
        list a caller changed since the last pass; None when one cannot be dumped.

        An entry with a record in ``_filters_as_written`` is the configuration's
        own, and its dump is the one recorded: what it was written as, not the
        state the rules left it in. An entry this scanner merged in from the
        baseline (``_filters_filled_here``) is not the configuration's and is left
        out. Any other entry is one the caller added, at its dump as it stands,
        which no pass has rewritten yet. All three are told apart by identity.
        """
        filled = {id(item) for item in self._filters_filled_here}
        dumps: List[Dict[str, Any]] = []
        try:
            for item in filters:
                recorded = self._filters_as_written.get(id(item))
                if recorded is not None and recorded[0] is item:
                    dumps.append(recorded[1])
                elif id(item) not in filled:
                    dumps.append(item.model_dump(exclude_none=True))
        except (AttributeError, TypeError, ValueError):
            return None
        return dumps

    def _is_new_refusal(
        self, text: str, *, entry: Any = None, level: int = logging.WARNING
    ) -> bool:
        """Whether this scanner has not logged *text* at *level* for *entry* yet,
        and records it as logged.

        A refusal line is the same on every pass over the same configuration, so
        the caller logs it only when this answers True (``_reported_refusals``).
        The key is the level, the entry and the text. A refusal's text names the
        setting and never the entry, which can come from the environment, so the
        text alone took the second of two refused entries of one kind for a repeat
        of the first; and a note logged at INFO under one mode and at WARNING
        under another is a different line at each level. *entry* is the refused
        entry as the configuration wrote it (its path text, or its dump), or None
        for a line that names no entry. It is serialized with its keys sorted, so
        the same entry gives the same key on every pass, and it is hashed into the
        key and never logged.
        """
        try:
            serialized = json.dumps([level, entry, text], sort_keys=True, default=str)
        except (TypeError, ValueError):
            serialized = repr((level, entry, text))
        key = hashlib.sha256(serialized.encode("utf-8", "replace")).hexdigest()
        if key in self._reported_refusals:
            return False
        self._reported_refusals.add(key)
        return True

    def _configured_baseline_file(self) -> Path | str | None:
        """The ``baseline_file`` option, or None when it names nothing.

        An empty string resolves to the source directory itself, which was then
        chosen as the baseline, failed as "not a regular file", and stood in the
        way of the tree's own ``.secrets.baseline``. It is read as unset, as an
        operator who writes ``baseline_file: ""`` means it.
        """
        value = self._require_config().options.baseline_file
        if isinstance(value, str) and not value.strip():
            return None
        return value

    def _baseline_in_use(self) -> bool:
        """Whether the scan reads a baseline. A configured baseline that is not
        on disk, or that is refused as a derived work product, is decided
        here, where the baseline is used, and not by clearing the option: the
        config model keeps the value as written so every dump of it shows what
        the operator wrote."""
        return (
            (
                self._configured_baseline_file() is not None
                or self._chosen_baseline is not None
            )
            and not self._configured_baseline_missing
            and not self._configured_baseline_refused
            and not self._baseline_trust_refused
        )

    def _baseline_file_path(self) -> Path:
        """The configured baseline as the scan reads it: a relative value is
        taken from the scanned tree, the anchor the selection judged it
        from, never from the process's working directory. A selected
        baseline is already in this form, so resolving it again is a no-op."""
        if self._chosen_baseline is not None:
            return Path(self._chosen_baseline)
        return resolved_path(
            self._configured_baseline_file() or "",
            Path(getattr(self.context, "source_dir", None) or "."),
        )

    def _baseline_path_needles(self, named: Tuple[str, ...]) -> Tuple[str, ...]:
        """The spellings of the baseline's path a line prints, when the
        ``baseline_file`` option was written from one of the ``named`` values.

        A line that names the baseline prints the path the scan reads
        (``_baseline_file_path``: ``~`` expanded, a relative value taken from
        the scanned tree, links and ``..`` resolved). The value the operator
        wrote is a needle too, but it is not always a part of that text: a
        value written as ``../x``, ``~/x`` or through a link prints another
        spelling, and the redaction found nothing to hide. When the written
        option holds a ``named`` value, the printed spellings (forward slashes
        as ``as_posix`` gives them, and the platform's own) are needles as
        well. Nothing is added when no baseline is in use or the option was
        not written from a named value, so a baseline that is not an
        environment value still prints its path.
        """
        configured = self._configured_baseline_file()
        if not named or configured is None or not self._baseline_in_use():
            return ()
        written = environment_strings(configured)
        if not any(value in text for value in named for text in written):
            return ()
        printed = Path(self._baseline_file_path())
        return (printed.as_posix(), str(printed))

    def _baseline_refusal(self, named: Path, real: Path) -> Optional[str]:
        """Why ASH may not read the baseline named ``named``, resolving to ``real``.

        None when it may. Its entries mark candidates as known, so they leave the
        report:

        - A baseline an MCP client delivered is never read, sandbox or not: the
          client chose which candidates to hide, as a client-supplied
          ``baseline_file`` would.
        - Under a sandbox, ASH reads the baseline itself, outside it, and hands
          its contents to the sandboxed worker. So it reads one only when it
          resolves inside the source tree, or, for a detect-secrets that
          sandbox.read_path_scanners names, inside one of the operator's
          sandbox.extra_read_paths entries: the same containment an option path
          a scanner reads itself gets (``policy._contained_option_paths``).
          Judged by the file the path resolves to, which ``_read_baseline``
          then reads.
        """
        from automated_security_helper.config.path_trust import (
            _client_delivered_reason,
        )
        from automated_security_helper.config.sandbox_grants import is_within

        delivered = _client_delivered_reason(named) or _client_delivered_reason(real)
        if delivered is not None:
            return delivered
        context = getattr(self, "context", None)
        sandbox = getattr(getattr(context, "config", None), "sandbox", None)
        if sandbox is None or getattr(sandbox, "mode", "off") == "off":
            return None
        source_dir = getattr(context, "source_dir", None)
        if source_dir is not None and is_within(
            real, Path(os.path.realpath(source_dir))
        ):
            return None
        if "detect-secrets" not in (getattr(sandbox, "read_path_scanners", None) or []):
            return (
                "it is outside the source tree, and under the sandbox a file outside "
                "the tree is read only for a scanner named in "
                "sandbox.read_path_scanners"
            )
        # Each entry as the sandbox policy reads it (policy._expand): ``~`` and
        # variables expanded, and an entry that is empty, relative or still
        # holds an unexpanded variable grants nothing. Resolving such an entry
        # here made it a root at the process's working directory, which the
        # sandbox never mounts, so a baseline under that directory was read
        # outside the sandbox and its contents handed to the worker.
        roots = []
        for entry in getattr(sandbox, "extra_read_paths", None) or []:
            expanded = os.path.expandvars(os.path.expanduser(str(entry)))
            if "$" in expanded or not os.path.isabs(expanded):
                continue
            roots.append(Path(os.path.realpath(expanded)))
        if any(is_within(real, root) for root in roots):
            return None
        return (
            "it is outside the source tree and every sandbox.extra_read_paths entry, "
            "which a granted baseline outside the tree has to be inside"
        )

    @staticmethod
    def _read_baseline(real: Path) -> Dict[str, Any]:
        """Parse the baseline at ``real``, the resolved path that was checked.

        Only a regular file is opened, without following a link at its last
        component, and the opened file must have the device and inode ``real``
        named just before. The open does not block (``O_NONBLOCK``), so a FIFO
        put at the name between the check and the open is opened at once and
        then refused by that comparison instead of holding the scan until
        something writes to it; a regular file reads the same with the flag.
        That binds the read to the resolved path; a directory above it swapped
        for a link between the check and this stat is not detected, which needs
        a writer to the source tree while the scan runs, and a sandboxed scanner
        may only read it.

        Decoded as UTF-8, the encoding detect-secrets writes a baseline in,
        whatever the locale: a text-mode open with no encoding read it with the
        locale's, so a baseline holding a non-ASCII file name was refused, or
        its keys misread, on a non-UTF-8 locale (Windows cp1252).
        """
        checked = os.stat(real)
        if not stat.S_ISREG(checked.st_mode):
            raise OSError(f"{real.as_posix()} is not a regular file")
        fd = os.open(
            real,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino):
                raise OSError(f"{real.as_posix()} changed while it was being read")
            return json.load(handle)

    @staticmethod
    def _check_baseline_shape(document: Any) -> None:
        """Refuse a baseline that parses as JSON but is not a baseline.

        The shape ``detect-secrets`` writes and reads: ``document["results"]``
        is a mapping of filename to a list of entries, each an object with a
        string ``type`` and ``hashed_secret`` (``PotentialSecret.load_secret_from_dict``
        reads both by key). The scanner's own reading of the entries
        (``_baseline_known``) needs the same two fields to match a candidate,
        and the worker, when a request hands it a baseline, loads it with
        ``SecretsCollection.load_from_baseline``, which raises KeyError or
        TypeError on anything else. A document of another shape is not a
        baseline, so the scan runs without one, as for a missing file. The
        message names the shape, never the content: a baseline's entries can
        hold a secret.

        Raises:
            ValueError: the document is not an object, its ``results`` is not a
                mapping of lists, or an entry is not an object with a string
                ``type`` and ``hashed_secret``.
        """
        if not isinstance(document, dict):
            raise ValueError("the baseline is not a JSON object")
        results = document.get("results")
        if not isinstance(results, dict):
            raise ValueError("the baseline's 'results' is not a JSON object")
        for entries in results.values():
            if not isinstance(entries, list):
                raise ValueError("a 'results' entry of the baseline is not a list")
            for item in entries:
                if not isinstance(item, dict):
                    raise ValueError(
                        "a 'results' entry of the baseline holds an item that is "
                        "not a JSON object"
                    )
                if not isinstance(item.get("type"), str) or not isinstance(
                    item.get("hashed_secret"), str
                ):
                    raise ValueError(
                        "a 'results' entry of the baseline holds an item without "
                        "a string 'type' and 'hashed_secret'"
                    )

    def _process_config_options(self):
        # Check detect-secrets baseline path. The second element of each pair
        # says whether the candidate came from the option: the baseline the
        # scan loads is a suppression surface, so a baseline the scan derived
        # from the repository being scanned (under the output or work
        # directory) is not loaded unless the operator's own configuration
        # names it; see config/path_trust.py. The checkout's own in-tree
        # baseline stays accepted as before, as in the sibling scanners, so
        # only the derived-directory clause applies here.
        self._configured_baseline_missing = False
        self._configured_baseline_refused = False
        self._chosen_baseline = None
        self._baseline_named = None
        self._baseline_from_option = False
        # Every record of a previous pass, so a second pass starts from its
        # own config: a trust refusal left standing kept a later, readable
        # baseline out of use, and a parsed document left standing was handed
        # to the worker as this pass's baseline.
        self._baseline_trust_refused = False
        self._baseline_real = None
        self._baseline_document = None
        # The two settings lists too: a pass starts from the configuration as it
        # was written, not from what the last pass merged, rewrote and dropped.
        self._start_from_the_configuration(self._require_config().options.scan_settings)
        possible_baseline_paths = [
            (item, from_option)
            for item, from_option in [
                (self._configured_baseline_file(), True),
                (".ash/.secrets.baseline", False),
                (".secrets.baseline", False),
            ]
            if item is not None
        ]
        # The configured path can come from the environment, and --debug raises
        # the console level, so a DEBUG line naming one reaches the console and
        # whatever captures it (CI logs); each such line is redacted. The
        # scan's file logs stay at INFO (run_ash_scan's _setup_logger passes
        # get_logger no file log level), which is where the WARNINGs land.
        values = self._environment_values()
        ASH_LOGGER.debug(
            text_without_values(
                "Possible baseline file paths: "
                f"{[item for item, _ in possible_baseline_paths]}",
                values,
            )
        )

        from automated_security_helper.config.operator_only_options import (
            operator_wrote_value,
        )
        from automated_security_helper.config.path_trust import (
            derived_roots,
            refused_derived_product,
            resolved_path,
        )
        from automated_security_helper.config.sandbox_grants import (
            checkout_containing,
            is_within,
        )

        context_config = getattr(self.context, "config", None)
        source_dir = Path(getattr(self.context, "source_dir", None) or ".")
        # Where an in-tree baseline that is a link may point: the NEAREST git
        # checkout holding the scanned directory (the repository whose file
        # the link is; a monorepo's ``service/`` is inside it), or the scanned
        # directory itself when no checkout holds it. Not every ancestor
        # checkout: a scan under a home directory that is itself a checkout
        # would otherwise let a committed link reach any file under that
        # home. The settings-trust rule (_untrusted_baseline_reason) still
        # judges by every enclosing checkout, which only widens what reads as
        # the repository's. Resolved, as every other root is_within is given
        # here: is_within compares by samefile, so the resolution changes no
        # answer, but a root spelled through a link reads the same as the
        # other callers' and is not a question for the next reader.
        admitted_link_root = Path(
            os.path.realpath(checkout_containing(source_dir) or source_dir)
        )

        # Look through each baseline file path to see if it exists and configure
        # the scan settings according to the first baseline file found. Each
        # candidate is resolved once, from the scanned tree as the gate does,
        # and that one path is what is checked for existence, stored and later
        # opened, so the file read is the file the gate checked whatever
        # directory the process runs in. The candidate is JUDGED by the path
        # as named, anchored to the source directory with no link resolved
        # (``named``): a ``.secrets.baseline`` in the tree that is a link to a
        # file outside it was judged by its target's location, which made the
        # repository's settings, its verification filter included, read as the
        # operator's. ``named`` is made absolute and normalized (``..`` parts
        # folded, still no link resolved): a library caller can pass a relative
        # source directory, and the gate and the trust rule compare paths, so a
        # relative or ``..``-bearing name compared as text and judged wrong. The
        # as-given spelling is kept for the redacted text and for the
        # operator-written comparison.
        chosen = None
        chosen_named = None
        chosen_from_option = False
        option_refused = False
        option_missing = None
        for baseline_path, from_option in possible_baseline_paths:
            resolved_baseline = resolved_path(baseline_path, source_dir)
            named = Path(os.path.expanduser(str(baseline_path)))
            if not named.is_absolute():
                named = source_dir / named
            named = Path(os.path.normpath(os.path.abspath(named)))
            ASH_LOGGER.debug(
                text_without_values(
                    f"Checking for detect-secrets config @ {baseline_path}",
                    values,
                )
            )
            if resolved_baseline.exists():
                if not from_option and not is_within(
                    resolved_baseline, admitted_link_root
                ):
                    # A baseline found in the tree is the repository's file,
                    # and the repository cannot need it to point outside its
                    # own checkout. Reading the target would read a file the
                    # repository chose anywhere on the scanning host, under
                    # the repository's own settings. The operator names such
                    # a file with baseline_file. A target elsewhere in the
                    # nearest checkout that holds the scanned directory (a
                    # monorepo's ``service/.secrets.baseline ->
                    # ../.secrets.baseline``) is read: it is the repository's
                    # own file, and the trust rule judges it as such, so
                    # reading it grants nothing. A target in an outer
                    # checkout above that one is not the repository's.
                    ASH_LOGGER.warning(
                        text_without_values(
                            f"Not reading the detect-secrets baseline "
                            f"{named.as_posix()} found in the scanned tree: it is "
                            "a link to a file outside the scanned directory and "
                            "the nearest git checkout that holds it. Name the "
                            "file with scanners.detect-secrets.options.baseline_file "
                            "to use it.",
                            values,
                        )
                    )
                    continue
                if refused_derived_product(
                    baseline_path,
                    source_dir=source_dir,
                    key="scanners.detect-secrets.options.baseline_file"
                    if from_option
                    else f"detect-secrets baseline file {baseline_path}",
                    config=context_config,
                    derived_dirs=derived_roots(self.context),
                    operator_written=operator_wrote_value(
                        context_config,
                        "scanner",
                        "detect-secrets",
                        ("options", "baseline_file"),
                        baseline_path,
                        config_from_context=self._config_from_context,
                    )
                    if from_option
                    else False,
                ):
                    if from_option:
                        # A refused configured baseline takes no checkout
                        # candidate in its place.
                        option_refused = True
                        break
                    continue
                ASH_LOGGER.debug(
                    text_without_values(
                        f"Identified detect-secrets config @ {baseline_path}",
                        values,
                    )
                )

                chosen = resolved_baseline
                chosen_named = named
                chosen_from_option = from_option
                break
            elif from_option:
                # A missing configured baseline takes no checkout candidate in
                # its place.
                option_missing = baseline_path
                break
        if chosen is not None:
            # The gate: whether ASH may read the chosen baseline at all (an MCP
            # client delivered it; a sandboxed scan may read it only inside the
            # source tree or a granted extra_read_paths entry). The resolved
            # path checked here is the one _read_baseline opens and binds to;
            # the named path is what an MCP client's delivered-tree test sees.
            real_baseline = Path(os.path.realpath(chosen))
            refusal = self._baseline_refusal(
                Path(chosen_named or chosen), real_baseline
            )
            if refusal is not None:
                ASH_LOGGER.warning(
                    text_without_values(
                        f"Not reading the detect-secrets baseline "
                        f"{Path(chosen).as_posix()}: {refusal}. Candidates the "
                        "baseline would have marked are reported.",
                        values,
                    )
                )
                self._baseline_trust_refused = True
            else:
                # Recorded on the scanner, not written into the option: the config
                # model keeps the value as written so every dump of it shows what
                # the operator wrote, as it does for a missing or refused file.
                self._chosen_baseline = chosen
                self._baseline_real = real_baseline
                self._baseline_named = Path(chosen_named or chosen)
                self._baseline_from_option = chosen_from_option
        elif option_missing is not None:
            # The configured file is not on disk, and no checkout candidate
            # replaces it. The path as the config gave it can be a value the
            # config read from the environment, so the warning carries the
            # redacted form. The scanner records that no baseline is in use,
            # so neither the settings load below nor the scan opens the
            # missing file: the scan runs without a baseline. The option on
            # the config model is left as written, because a config dump
            # describes what the operator wrote, not what the scan resolved.
            ASH_LOGGER.warning(
                text_without_values(
                    f"Configured detect-secrets baseline file does not exist: "
                    f"{option_missing}. detect-secrets will run without "
                    "a baseline; no baseline file is taken from the scanned "
                    "tree in its place.",
                    values,
                )
            )
            self._configured_baseline_missing = True
        elif option_refused:
            # The configured baseline is a derived work product and no
            # checkout candidate replaces it. The scanner records the
            # refusal, as it does a missing file, so neither the settings
            # load below nor the scan opens it: the scan runs without a
            # baseline. The option on the config model is left as written,
            # because a config dump describes what the operator wrote, not
            # what the scan resolved.
            ASH_LOGGER.warning(
                "Configured detect-secrets baseline file was not used because "
                "it is a work product derived from the scanned repository. "
                "detect-secrets will run without a baseline; no baseline file "
                "is taken from the scanned tree in its place."
            )
            self._configured_baseline_refused = True

        # If a baseline file was found, load its plugins_used and filters_used
        # into scan_settings so they are applied during scanning.
        # SecretsCollection.load_from_baseline() only loads results, not settings,
        # so we must propagate the baseline's configuration explicitly.
        #
        # The config's own filters, told apart from the baseline's by identity
        # (_drop_in_tree_settings_paths keeps the same objects), so that
        # _apply_settings_trust judges each by its own source. The baseline's
        # filters are added beside the config's, which are kept whole: the
        # option's documentation gives scan_settings precedence over the baseline.
        scan_settings = self._require_config().options.scan_settings
        config_filter_ids = {id(item) for item in scan_settings.filters_used}
        self._record_filters_as_written(scan_settings.filters_used)
        loaded_from_baseline: set = set()
        # The settings as configured, put back whole if the baseline turns out
        # malformed partway through the load below: a baseline whose plugins
        # parsed but whose filters did not had already replaced the configured
        # plugins, so the fallback ran the baseline's plugins with none of its
        # filters, not the default settings the warning names.
        settings_before = (
            list(scan_settings.plugins_used),
            list(scan_settings.filters_used),
        )
        # The parsed baseline when its settings were not applied, reported once
        # the plugins the scan runs are known (_report_baseline_settings_not_applied).
        unapplied_baseline_data: Any = None
        # Set when that baseline is the operator's and was left unapplied only
        # because scan_settings names plugins of its own.
        plugins_pinned = False
        if self._baseline_in_use() and self._baseline_real is not None:
            try:
                # Read once, bound to the resolved path the gate checked
                # (_read_baseline); the scan uses this same parsed copy and
                # never reopens the file.
                baseline_data = self._read_baseline(self._baseline_real)
                self._check_baseline_shape(baseline_data)
                self._baseline_document = baseline_data

                # Only apply baseline settings if scan_settings names no
                # plugins of its own. The option's documentation gives
                # scan_settings precedence over the baseline, and plugins_used
                # is what carries that: an operator who names detectors has
                # chosen them. ``version`` is a compatibility knob, not a
                # choice of settings; it used to gate this too, so naming a
                # version alone silently dropped the baseline's plugins and
                # its filters (the exclusions among them). Naming plugins
                # still keeps the baseline's plugins and filters out, but the
                # baseline the operator named is then reported with the
                # operator's plugin list as the reason (``plugins_pinned``),
                # not dropped without a word.
                #
                # Only a baseline the operator named, whose file is outside the
                # scanned tree and any git checkout that holds the scan root,
                # sets them (_baseline_settings_trusted). A baseline the scan
                # found in the tree is one of the repository's own files, and
                # only its ``results`` apply, as for every baseline: they still
                # mark known candidates. The scan runs the plugins the
                # configuration names (the default plugins when it names none)
                # with the configuration's own filters (detect-secrets'
                # default filters when it lists none). What the configuration
                # itself may set follows the tier table in
                # docs/content/concepts/trust-model.md, which this gate does
                # not change.
                #
                # Whether plugins are named is judged on the plugins the
                # configuration named. Every pass starts from the settings as
                # configured (``_start_from_the_configuration``), so the list
                # holds only what the configuration wrote, and the baseline's
                # plugins (or the default set) that a pass fills in are not read
                # by a later pass as plugins the operator had named, which
                # reported the baseline it had just applied as overridden
                # (``_plugins_named_by_configuration``).
                settings_trusted = self._baseline_settings_trusted()
                plugins_pinned = (
                    settings_trusted and self._plugins_named_by_configuration()
                )
                if not settings_trusted or plugins_pinned:
                    unapplied_baseline_data = baseline_data
                if settings_trusted and not plugins_pinned:
                    # Load plugins from baseline
                    if "plugins_used" in baseline_data:
                        scan_settings.plugins_used = [
                            DetectSecretsScanSettingsPluginsUsed(**plugin)
                            for plugin in baseline_data["plugins_used"]
                        ]
                        self._plugins_filled_here = list(
                            self.config.options.scan_settings.plugins_used
                        )
                        loaded_from_baseline.add("plugins_used")
                    # Load filters from baseline (includes should_exclude_file, etc.)
                    # The operator's own filters_used stay, every entry: the
                    # option's documentation says scan_settings takes precedence
                    # over the baseline, and only the verification filter used
                    # to survive this replacement. A baseline entry whose path
                    # the operator also configured is the operator's.
                    if "filters_used" in baseline_data:
                        config_filters = list(scan_settings.filters_used)
                        config_paths = {item.path for item in config_filters}
                        merged_in = [
                            item
                            for item in (
                                DetectSecretsScanSettingsFiltersUsed(**f)
                                for f in baseline_data["filters_used"]
                            )
                            if item.path not in config_paths
                        ]
                        scan_settings.filters_used = merged_in + config_filters
                        # What this pass merged in, as objects: a later pass that
                        # finds a caller changed the list tells these from the
                        # caller's additions by identity.
                        self._filters_filled_here = merged_in
                        loaded_from_baseline.add("filters_used")
                    ASH_LOGGER.debug(
                        f"Loaded settings from baseline: "
                        f"{len(scan_settings.plugins_used)} plugins, "
                        f"{len(scan_settings.filters_used)} filters"
                    )
            except (OSError, TypeError, ValueError) as e:
                # ValueError covers json.JSONDecodeError, UnicodeDecodeError,
                # pydantic's ValidationError from a wrong-shaped plugin or
                # filter entry, and _check_baseline_shape; TypeError a plugin
                # or filter entry that is not a mapping. Each used to escape
                # the constructor, or leave a document behind that failed
                # every scan. The scan runs with no baseline, as it does for
                # a missing file, and with the settings as configured.
                self._baseline_document = None
                scan_settings.plugins_used = settings_before[0]
                scan_settings.filters_used = settings_before[1]
                loaded_from_baseline.clear()
                self._filters_filled_here = []
                ASH_LOGGER.warning(
                    text_without_values(
                        f"Failed to read baseline file settings: {error_text(e)}. "
                        f"Falling back to default settings.",
                        values,
                    )
                )

        self._drop_in_tree_settings_paths(loaded_from_baseline, config_filter_ids)
        self._check_wordlist_filter(loaded_from_baseline, config_filter_ids)
        self._apply_settings_trust(
            settings_from_baseline=bool(loaded_from_baseline),
            config_entries={
                id(item)
                for item in scan_settings.filters_used
                if id(item) in config_filter_ids
            },
        )
        # The operator's entries that survived both rules, by identity (the
        # rules rebuild the list but keep the objects); the scan reads this to
        # match each exclude pattern where its author wrote it.
        survivors = list(scan_settings.filters_used)
        self._operator_filter_ids = {
            id(item) for item in survivors if id(item) in config_filter_ids
        }
        self._operator_filter_positions = {
            position
            for position, item in enumerate(survivors)
            if id(item) in config_filter_ids
        }
        self._operator_filter_total = len(survivors)

        # Skipped when the library is absent: the plugin list has to be read out of
        # detect-secrets itself, and there is no scan to configure for a scanner that
        # has already been recorded unable to run. Returning here rather than
        # raising keeps the instance alive so it can be reported MISSING.
        if self.dependency_unavailable_reason:
            self._settings_derived_dump = self._settings_lists_dump(scan_settings)
            return super()._process_config_options()

        # If no plugins are configured then use all detect-secrets plugins. This is
        # the same set the default_settings function provided by detect-secrets
        # installs.
        #
        # ``plugins_used`` is the only condition, because it is the only one that
        # decides whether there is anything to detect with. This was additionally
        # gated on ``version is None``, which turned naming a detect-secrets
        # version -- a compatibility knob -- into a way to switch every detector
        # off: the dump below drops the still-default empty list, so
        # ``transient_settings`` received ``{'version': ...}`` and nothing else,
        # and the scan reported clean at exit 0 with no detectors configured.
        #
        # Merged into the existing object rather than replacing it. Replacing
        # discarded the operator's ``version`` and ``generated_at``, any extra keys
        # the model accepts, and -- on the one path that has any -- the
        # ``filters_used`` the baseline block above loaded. A second silent loss on
        # the way to fixing the first.
        #
        # The baseline block above is gated on the same empty ``plugins_used``,
        # so a run that reaches this line with a baseline the operator named from
        # outside the scanned tree has that baseline's filters loaded, and the
        # merge keeps them.
        #
        # The class mapping is reached through ``_detect_secrets_api()`` rather than
        # a module-level import, so a missing detect-secrets records a reason and
        # reports MISSING instead of taking the entire plugin registry down at
        # import time. Both properties are load-bearing and neither subsumes the
        # other: the condition and the merge are what keep a configured scan from
        # silently detecting nothing, and the indirection is what keeps the other
        # nine scanners registered.
        if len(scan_settings.plugins_used) == 0:
            _, _, secret_type_to_class = _detect_secrets_api()
            scan_settings.plugins_used = [
                DetectSecretsScanSettingsPluginsUsed(name=plugin_type.__name__)
                for plugin_type in secret_type_to_class().values()
            ]
            self._plugins_filled_here = list(scan_settings.plugins_used)
            settings = scan_settings.model_dump(
                exclude_defaults=True, exclude_none=True, exclude_unset=True
            )
            ASH_LOGGER.debug(
                text_without_values(f"Default settings identified: {settings}", values)
            )

        if unapplied_baseline_data is not None:
            self._report_baseline_settings_not_applied(
                unapplied_baseline_data,
                values,
                plugins_pinned=plugins_pinned,
                plugins_by_operator=(
                    not plugins_pinned or self._plugins_written_by_operator()
                ),
            )

        # What this pass left, so that the next one can tell settings it derived
        # from settings changed since (``_start_from_the_configuration``).
        self._settings_derived_dump = self._settings_lists_dump(scan_settings)
        return super()._process_config_options()

    def _plugins_named_by_configuration(self) -> bool:
        """Whether ``scan_settings.plugins_used`` holds a plugin the configuration
        named, as opposed to none, or only ones this scanner filled in itself.

        A pass over the operator's own baseline fills the list with the
        baseline's plugins, and a pass with no baseline fills it with the
        default set (``_plugins_filled_here``). Every pass starts with the list
        holding the configuration's plugins and no earlier pass's
        (``_start_from_the_configuration``): a list nobody changed is put back
        from the recorded configuration, and a list a caller changed is rebuilt
        without the entries the last pass recorded as filled in. So when this is
        asked, ``_plugins_filled_here``, a record of the current pass, is empty
        (after a restore that failed it still names the entries the last pass
        filled in, which are the ones in the list it left). The entries this
        scanner made during the pass are not the configuration's; any other is.
        Read from the list the last pass left, a second pass met the entries the
        first had filled in and took them for plugins the operator had named,
        which kept the baseline applied on the first pass out of use and reported
        it as overridden.
        """
        filled = {id(item) for item in self._plugins_filled_here}
        return any(
            id(item) not in filled
            for item in self.config.options.scan_settings.plugins_used
        )

    def _plugins_written_by_operator(self) -> bool:
        """Whether the operator's own configuration names every plugin in
        ``scan_settings.plugins_used``, as ``operator_wrote_value`` reads it for
        the other options (the baseline file, a ``file://`` path).

        When a configuration read from the repository's own files supplies the
        list, the operator did not name those plugins, and the text must not
        call the list theirs. A question that cannot be answered reads as the
        operator's: it was their list before this was asked.
        """
        from automated_security_helper.config.operator_only_options import (
            operator_wrote_value,
        )

        try:
            return all(
                operator_wrote_value(
                    getattr(self.context, "config", None),
                    "scanner",
                    "detect-secrets",
                    ("options", "scan_settings", "plugins_used", "name"),
                    item.name,
                    config_from_context=self._config_from_context,
                )
                for item in self.config.options.scan_settings.plugins_used
                if isinstance(item.name, str)
            )
        except Exception:
            return True

    def _baseline_settings_trusted(self) -> bool:
        """Whether the baseline in use may set the scan's plugins and filters.

        Only a baseline the operator named may, and only from a file outside
        the scanned tree and any git checkout that holds the scan root. That is
        the answer ``_baseline_entries_trusted`` gives for the candidates a
        baseline may remove from the report, and the two are asked under their
        own names so that a later change to one is a choice made for that one:
        what a baseline may remove and what it may set are different powers.
        """
        return self._baseline_entries_trusted()

    def _report_baseline_settings_not_applied(
        self,
        baseline_data: Any,
        values: Collection[str],
        plugins_pinned: bool = False,
        plugins_by_operator: bool = True,
    ) -> None:
        """Say what the baseline in use lists that the scan does not run as listed.

        Called once the plugins the scan runs are known, because the comparison
        is against those: a baseline written by ``detect-secrets scan`` lists
        every plugin with the parameters it has by default and the default
        filters, which the scan runs whether or not the baseline sets them, so
        naming them would say that plugins which are running are not applied.
        What is named is what the baseline lists that differs: a plugin the scan
        does not run, a plugin or a filter that runs with other parameters (by
        name or path only), and a filter that does not apply. A plugin or a
        filter listed twice counts as its last entry, the one detect-secrets
        keeps. The verification filter that ``detect-secrets scan`` writes unless
        ``--no-verify`` is given is named, because ASH applies it only from the
        operator's own settings; a baseline that differs in nothing else is
        reported at INFO, since no exclusion is lost, with a sentence on that
        policy in place of the advice to copy the filter. A baseline whose
        plugins and filters all run as listed is reported at INFO, and one that
        lists no plugin and no filter is not reported. Only what the baseline
        lists is compared: a plugin the scan runs that the baseline leaves out
        is not named, and the text says what the scan runs instead.

        Names only the plugin names and filter paths that are strings, never a
        pattern, a limit or any other value the baseline holds, at most
        ``BASELINE_WARNING_MAX_LISTED`` per group and
        ``BASELINE_WARNING_MAX_NAME_CHARS`` characters of each: the lists are
        the baseline's, so they can be any JSON and any length. A list is read
        as a list only when it is one, an entry as a mapping only when it is
        one, and a name or a path only when it is a non-empty string. Nothing
        here raises on a malformed baseline, because the baseline's ``results``
        still mark candidates whatever its settings hold.

        The text says which plugins and filters the scan runs instead (the
        configuration's own, or the default plugins when it names none, and
        detect-secrets' default filters when it lists none) and what a
        baseline has to be for its settings to apply, which fits each case
        this fires for: a baseline that was not taken as the operator's, and,
        with ``plugins_pinned``, the operator's own baseline whose settings
        were not loaded because ``scan_settings.plugins_used`` names plugins.
        That one opens by saying the plugin list took precedence, because "was
        not taken as the operator's" is false of it: the operator's own list
        when the operator wrote the plugins (``plugins_by_operator``), and "the
        configuration's" when a configuration read from the repository's files
        supplied them. What it
        advises follows what differs (``_baseline_settings_advice``). It is
        logged as one line of text, because the names and paths in it are the
        baseline's, and once per scanner: the same text is not logged again
        when the options are processed again.
        """
        if not isinstance(baseline_data, dict):
            return
        plugin_entries = self._listed_entries(baseline_data.get("plugins_used"), "name")
        filter_entries = self._listed_entries(baseline_data.get("filters_used"), "path")
        if not plugin_entries and not filter_entries:
            return
        (
            not_run,
            other_parameters,
            not_applied,
            other_filter_parameters,
        ) = self._baseline_settings_differences(plugin_entries, filter_entries)
        needles = self._baseline_redaction_needles(values)
        baseline = Path(self._baseline_file_path()).as_posix()
        if plugins_pinned:
            whose = (
                "the operator's own plugin list"
                if plugins_by_operator
                else "the configuration's plugin list"
            )
            lead = (
                f"The detect-secrets baseline {baseline} is the operator's, but "
                f"its plugins and filters were not applied: {whose} "
                "(scan_settings.plugins_used) took precedence; "
            )
        else:
            lead = (
                f"The detect-secrets baseline {baseline} "
                "was not taken as the operator's, so its plugins and filters were "
                "not applied; "
            )
        runs = (
            "the scan runs the plugins the configuration names, or the default "
            "plugins when it names none, with the configuration's own filters "
            "(detect-secrets' default filters still apply when it lists none)"
        )
        groups = [
            f"{label}: {self._listed_names(names, needles)}"
            for label, names in (
                ("plugins that do not run", not_run),
                ("plugins that run with other parameters", other_parameters),
                ("filters that do not apply", not_applied),
                ("filters that run with other parameters", other_filter_parameters),
            )
            if names
        ]
        # A filter that is not the verification filter is an exclusion, which
        # the operator can keep by copying it. The verification filter is ASH
        # policy and not a lost exclusion: nothing is lost when it is the only
        # difference, so that case is INFO.
        differing_filters = [*not_applied, *other_filter_parameters]
        plugins_differ = bool(not_run or other_parameters)
        exclusions_differ = any(
            not is_verification_filter(path) for path in differing_filters
        )
        # The verification filter the baseline lists and the scan does not apply.
        # One the scan applies with another level is running, and has nothing to
        # explain.
        verification_not_applied = any(
            is_verification_filter(path) for path in not_applied
        )
        # The word list's name is given only for a list the scan reads: the
        # operator's copy of the filter was kept by ``_check_wordlist_filter``,
        # which refuses a list before reading it (``_wordlist_filter_refusal``
        # does so first for an untrusted entry), and it runs with other
        # parameters, so the filter is in ``other_filter_parameters``. A word
        # list filter the scan does not apply at all (the operator has no copy,
        # or the scan refused the copy) is in ``not_applied`` and is named as a
        # filter, never as a list: the name is the repository's text, and it is
        # not printed for a file nobody reads. A copy that names a list of its
        # own reads no file under the baseline's name either, so the name is
        # given only for a copy that keeps the baseline's relative name
        # (``_wordlist_name_advice``).
        wordlist_copy_differs = WORDLIST_FILTER in other_filter_parameters
        if groups:
            message = (
                f"{lead}{runs}, and the baseline still marks the candidates it "
                "lists. What it lists that the scan does not run as listed: "
                f"{'; '.join(groups)}."
            )
        else:
            message = (
                f"{lead}{runs}. The baseline lists no plugin or filter that the "
                "scan does not run as listed."
            )
        for sentence in self._baseline_settings_advice(
            filter_entries,
            plugins_pinned=plugins_pinned,
            plugins_by_operator=plugins_by_operator,
            plugins_differ=plugins_differ,
            exclusions_differ=exclusions_differ,
            verification_not_applied=verification_not_applied,
            file_patterns_differ=SHOULD_EXCLUDE_FILE_FILTER in differing_filters,
            wordlist_copy_differs=wordlist_copy_differs,
        ):
            message += f" {sentence}"
        log = (
            ASH_LOGGER.warning
            if plugins_differ or exclusions_differ
            else ASH_LOGGER.info
        )
        redacted = text_without_values(message, needles)
        key = hashlib.sha256(redacted.encode("utf-8", "replace")).hexdigest()
        if key in self._reported_baseline_settings:
            return
        self._reported_baseline_settings.add(key)
        # The whole message as one shown_on_one_line call, which the log sinks
        # pass on as it is: text escaped first and then handed to a sink would be
        # shown twice (tests/unit/utils/test_no_text_is_shown_twice.py).
        log(shown_on_one_line(redacted), extra=NO_MARKUP)

    def _baseline_settings_advice(
        self,
        filter_entries: List[Dict[str, Any]],
        *,
        plugins_pinned: bool,
        plugins_by_operator: bool = True,
        plugins_differ: bool,
        exclusions_differ: bool,
        verification_not_applied: bool,
        file_patterns_differ: bool = False,
        wordlist_copy_differs: bool = False,
    ) -> List[str]:
        """What to do about what the baseline lists that the scan does not run as
        listed: one sentence for each kind of difference that has an answer.

        A plugin or an exclusion filter is left out because a baseline's
        settings apply only on conditions, which is said once. An exclusion
        filter is kept by copying its entry into ``scan_settings.filters_used``,
        and listing any filter there drops detect-secrets' default filters. The
        verification filter is not an exclusion, and copying it would turn
        verification on, which sends each candidate secret to the service that
        issued it, so it gets the policy and never the advice to copy it. The
        policy is the rule for a baseline that is not the operator's. For the
        operator's own baseline whose plugin list took precedence
        (``plugins_pinned``) the filter was left out only with the rest of the
        baseline's settings, and the sentence says so and how to keep it, as
        ``_apply_settings_trust`` would have kept it. Naming the filter lists a
        filter, so that sentence carries the caveat the exclusion advice
        carries (once any filter is listed, detect-secrets' default filters no
        longer apply unless they are listed too), always, also when the
        verification filter is the one difference and the exclusion advice is
        not given. Its last clause names the default filters to list
        (``_default_filters_to_list``), the same for every baseline, and never
        tells the operator to copy the baseline's whole ``filters_used``: an
        updated baseline lists the ``is_baseline_file`` filter
        (``IS_BASELINE_FILE_FILTER``) there, and that entry in the operator's own
        settings is handed to the worker, which skips every file in the scanned
        tree whose base name is the entry's ``filename`` (the repository's own
        baseline among them when that is the name the baseline recorded), and no
        file when the ``filename`` has a directory part
        (``_warn_of_name_filter``). The exclusion advice, to copy the entries the
        operator relies on, names that entry as the one to leave out of the copy
        and says what it would skip in both of those shapes: the warning never
        lists the name filter among the filters that differ
        (``_baseline_settings_differences`` leaves it out), so an operator who
        copied every entry the baseline holds would hand the worker the same
        entry, and nothing but the sentence says not to. A filter the
        scan applies with another level is running, and gets neither. A word
        list the baseline names with a relative name gets the absolute path to
        name it by (``_wordlist_name_advice``) when the operator's copy of the
        word list filter, which the scan reads, runs with other parameters
        (``wordlist_copy_differs``) and keeps the baseline's relative name, so
        that it reads another file. A word list filter the scan does not apply
        at all is named as a filter and never as a list.
        The patterns of the file-exclusion filter are written relative to the
        directory the baseline was written from; when the scan reads the
        baseline from another directory than the scanned one
        (``_baseline_patterns_directory``) and that filter is one that differs,
        the sentence says where, and where a copy is matched: from the scanned
        directory for the operator's own settings, so a pattern copied as it is
        would match nothing there, and from the baseline's directory for a
        configuration read from the repository's files, where it stays as it is,
        except a pattern the operator's own settings name too, which is the
        operator's and is matched from the scanned directory
        (``_exclude_filters_by_author``).
        """
        advice: List[str] = []
        if plugins_differ or exclusions_differ:
            if plugins_pinned:
                advice.append(
                    "A baseline's plugins and filters are loaded only when "
                    "scan_settings.plugins_used is empty."
                )
            else:
                advice.append(
                    "A baseline's plugins and filters apply only when the "
                    "baseline file is outside the scanned tree and any git "
                    "checkout that holds the scan root, the operator's own "
                    "settings name it with baseline_file, and "
                    "scan_settings.plugins_used is empty."
                )
        if exclusions_differ:
            if not plugins_pinned:
                keep = "a baseline's exclusions without naming it"
            elif plugins_by_operator:
                keep = "the plugins you named and the baseline's exclusions"
            else:
                keep = "the configuration's plugins and the baseline's exclusions"
            # The copy leaves out the entry that skips files by name. An updated
            # baseline lists it, the report never names it among the filters that
            # differ, and in the operator's own settings it is handed to the
            # worker, which then skips every file in the scanned tree whose base
            # name is the filename the baseline recorded, and no file when that
            # filename has a directory part. The recorded name is the baseline's
            # own only while the baseline keeps it: for one that was moved or
            # renamed after it was written, the copy skips files of the old name,
            # not the baseline's own.
            advice.append(
                f"To keep {keep}, copy the entries you rely on from its "
                "filters_used into scan_settings.filters_used, except its "
                f"{IS_BASELINE_FILE_FILTER} entry, which would skip every file "
                "in the scanned tree whose base name is the filename it "
                "records (no file at all when that filename has a directory "
                "part); once any filter is listed there, detect-secrets' "
                "default filters no longer apply unless you list them too."
            )
        if verification_not_applied and plugins_pinned:
            # The operator's own baseline: the rule that keeps a repository's
            # file from turning verification on does not apply to it, and
            # ``_apply_settings_trust`` would have kept the filter. It was left
            # out with the rest of the baseline's settings, because the plugin
            # list took precedence. Naming it lists a filter, which drops the
            # default filters, so the sentence names the ones to list. It never
            # tells the operator to copy the baseline's whole filters_used: an
            # updated baseline lists is_baseline_file there, and that entry in
            # the operator's own settings is handed to the worker, which skips
            # every file in the scanned tree whose base name is its filename.
            defaults = self._default_filters_to_list()
            defaults_clause = f": {', '.join(defaults)}. " if defaults else ". "
            advice.append(
                "The baseline's verification filter was not loaded either. To "
                "verify candidates with the configured plugins, name the "
                "verification filter in scan_settings.filters_used of your own "
                "settings; once any filter is listed there, detect-secrets' "
                "default filters no longer apply unless you list them too"
                f"{defaults_clause}"
                "Verification runs only online, and it sends each candidate "
                "secret to the service that issued it."
            )
        elif verification_not_applied:
            advice.append(
                "ASH never verifies candidates from a repository's own files; "
                "only the operator's own settings (their config file outside "
                "every checkout, ASH_CONFIG, or --config-overrides) may name "
                "the verification filter, and offline mode turns verification "
                "off from every source."
            )
        if wordlist_copy_differs:
            wordlist_advice = self._wordlist_name_advice(filter_entries)
            if wordlist_advice is not None:
                advice.append(wordlist_advice)
        directory = (
            self._baseline_patterns_directory() if file_patterns_differ else None
        )
        if directory is not None:
            where = directory.as_posix()
            from_repository = self._repository_config_record() is not None
            if from_repository:
                whose = "your own scan_settings.filters_used"
            else:
                whose = "scan_settings.filters_used"
            advice.append(
                f"The baseline sits in {where}, above the scanned directory, "
                f"and its patterns are written relative to {where}, but the "
                f"patterns in {whose} are matched relative "
                "to the scanned directory: rewrite a pattern you copy so that "
                "it is relative to the scanned directory."
            )
            if from_repository:
                advice.append(
                    "A pattern that a configuration file in the repository "
                    f"lists is matched relative to {where}, as the baseline's "
                    "own are, so it stays as the baseline writes it there, "
                    "unless your own settings name the same pattern: it is then "
                    "yours, and is matched relative to the scanned directory."
                )
        return advice

    def _wordlist_name_advice(
        self, filter_entries: List[Dict[str, Any]]
    ) -> Optional[str]:
        """The sentence for a word list the baseline names with a relative name,
        or None when there is nothing to say.

        A relative name is read from the directory of the file that named it:
        the baseline's for the baseline's entry, the config file's for the
        operator's copy (``_wordlist_anchor``), so a copy that keeps the name
        reads another file whenever the operator's config is not beside the
        baseline, which is what makes it the operator's. The sentence gives the
        absolute path to use. The entry that counts is the last one, as for
        every filter. A name that is absolute, starts with ``~``, would be cut
        for display or cannot be anchored is left out. Nothing is read from the
        filesystem for the name.

        Asked for only when the operator's copy of the word list filter was
        kept by ``_check_wordlist_filter`` and runs with other parameters, so
        the list is one the scan reads. The sentence is for a copy that keeps
        the baseline's relative name and so reads another file: the copy as the
        operator wrote it (``_operator_filters_as_written``) has the baseline's
        ``file_name``, the two names read as ``os.path.normpath`` reads them
        (``./words.txt`` is ``words.txt``), and the two anchors differ. A copy
        that names a list of its own gets no sentence, and the baseline's name
        is not printed for a file the scan never opens. For a baseline whose
        word list filter does not apply at all the warning names the filter and
        not the list.

        The sentence prints a directory only when the baseline's path was not
        taken from an environment value (``_baseline_path_needles``). The lines
        redact an environment value whole, which cannot match the directory part
        of a path, so the baseline's directory and the list's path inside it
        would be logged in clear. For such a baseline the sentence says to name
        the list by its absolute path and shows no directory.
        """
        entries = [
            entry for entry in filter_entries if entry["path"] == WORDLIST_FILTER
        ]
        file_name = entries[-1].get("file_name") if entries else None
        if (
            not isinstance(file_name, str)
            or not file_name.strip()
            or file_name.startswith("~")
            or Path(file_name).is_absolute()
            or self._cut_for_display(file_name) != file_name
        ):
            return None
        try:
            copies = [
                entry
                for entry in self._operator_filters_as_written()
                if entry.get("path") == WORDLIST_FILTER
            ]
            copied = copies[-1].get("file_name") if copies else None
            # The same name spelled another way (``./words.txt`` for
            # ``words.txt``) is the name the copy keeps; a name that is not text
            # on either side gives no hint.
            if not isinstance(copied, str):
                return None
            if os.path.normpath(copied) != os.path.normpath(file_name):
                return None
            anchor = self._wordlist_anchor(True)
            if anchor == self._wordlist_anchor(False):
                return None
            from_environment = bool(
                self._baseline_path_needles(
                    environment_strings(self._environment_values())
                )
            )
        except Exception:
            return None
        if from_environment:
            return (
                f"The baseline names its word list {file_name} relative to its "
                "own directory, but a relative file_name in "
                "scan_settings.filters_used is read from the directory of the "
                "config file that sets it (the scanned directory when the config "
                "was not read from a file): name the word list there by its "
                "absolute path, not by that relative name. The baseline's own "
                "directory is not shown, because its path was read from the "
                "environment."
            )
        return (
            f"The baseline names its word list {file_name} relative to its own "
            f"directory, {anchor.as_posix()}, but a relative file_name in "
            "scan_settings.filters_used is read from the directory of the "
            "config file that sets it (the scanned directory when the config "
            "was not read from a file): name the word list there by its "
            f"absolute path, {(anchor / file_name).as_posix()}."
        )

    def _baseline_patterns_directory(self) -> Optional[Path]:
        """The directory the baseline's file patterns are written relative to, when
        the scan does not read them from the scanned directory; else None.

        ``detect-secrets scan`` writes a baseline from the directory it runs in,
        so the ``should_exclude_file`` patterns it lists name files relative to
        that directory. A baseline the scan found in the tree that is a link into
        an enclosing checkout (a monorepo's) is read from that checkout's
        directory (``_baseline_anchor``), so its patterns are written like
        ``^service/tests/``. The patterns of the operator's own
        ``scan_settings.filters_used`` are matched from the scanned directory;
        a pattern of a configuration read from the repository's files that the
        operator's own configuration does not name is read as the baseline's and
        matched at the baseline's directory, with the baseline's own
        (``_exclude_patterns_by_author``). Any other baseline (one in the
        scanned directory, below it, or the operator's own) is read from the
        scanned directory, and this is None.
        """
        source_dir = Path(self._require_context().source_dir)
        anchor = self._baseline_anchor(source_dir, TargetType.SOURCE)
        resolved = Path(os.path.realpath(anchor))
        if resolved == Path(os.path.realpath(source_dir)):
            return None
        return resolved

    def _baseline_settings_differences(
        self,
        plugin_entries: List[Dict[str, Any]],
        filter_entries: List[Dict[str, Any]],
    ) -> Tuple[List[str], List[str], List[str], List[str]]:
        """What a baseline lists that the scan, as configured now, does not run as listed.

        Returns the names of the plugins the scan does not run, of the plugins
        it runs with parameters other than the baseline lists, the paths of the
        filters it does not apply, and the paths of the filters it applies with
        parameters other than the baseline lists. Parameters are compared as
        the plugin or filter runs with them. A plugin runs with its own
        defaults, then what the entry sets, so a baseline's ``limit: 4.5`` on a
        plugin whose default is 4.5 is no difference. A filter is compared as it
        is written: the baseline's entry as the baseline wrote it, the
        operator's as it stood before the scan rewrote it (a ``file://`` path
        to the path it resolves to, a word list's name to an absolute one), so
        an entry copied exactly into ``scan_settings.filters_used`` is no
        difference either, with one exception, and nothing the baseline lists is
        read from the filesystem (``_filter_as_run``). The exception is a word
        list's relative ``file_name``: it is read from the directory of the file
        that wrote it, the baseline's for the baseline's entry and the config
        file's for the operator's copy (``_wordlist_anchors``), so a copy that
        keeps the name is no difference only when the two directories are one.
        Otherwise the filter runs with other parameters, and the warning gives
        the absolute path to name the list by (``_wordlist_name_advice``). A
        name or a path listed twice counts as its last entry, as detect-secrets
        keeps it. The
        baseline's file-name filter (``IS_BASELINE_FILE_FILTER``) is never
        handed to the worker from any baseline, and the baseline file is
        scanned like any file, so it is not counted. The operator's own copy of
        it, in ``scan_settings.filters_used``, is handed on, with a warning
        (``_warn_of_name_filter``).
        """
        settings = self._require_config().options.scan_settings
        defaults = self._plugin_default_parameters()
        running = {
            item.name: self._effective_plugin_parameters(
                defaults, item.name, item.model_dump(exclude_none=True)
            )
            for item in settings.plugins_used
            if isinstance(item.name, str)
        }
        not_run: List[str] = []
        other_parameters: List[str] = []
        # A later entry replaces an earlier one of the same name and keeps the
        # earlier one's place in the order.
        for name, entry in {item["name"]: item for item in plugin_entries}.items():
            if name not in running:
                not_run.append(name)
            elif (
                self._effective_plugin_parameters(defaults, name, entry)
                != running[name]
            ):
                other_parameters.append(name)

        # Both sides as written: the baseline's entries as the baseline wrote
        # them, the operator's as they stood before the rules rewrote them (the
        # entries that survived the rules, ``_operator_filters_as_written``).
        # Nothing the baseline lists is resolved here, because its entries are
        # the repository's text and resolving a path or a name in one reads the
        # filesystem at a place the repository chose (``_filter_as_run``).
        baseline_anchor, operator_anchor = self._wordlist_anchors(filter_entries)
        applied = self._applied_filter_entries(self._operator_filters_as_written())
        if WORDLIST_FILTER in applied:
            applied[WORDLIST_FILTER] = self._wordlist_as_compared(
                applied[WORDLIST_FILTER], operator_anchor
            )
        not_applied: List[str] = []
        other_filter_parameters: List[str] = []
        # Met under the path the entry is written with, and named by it. A later
        # entry replaces an earlier one of the same path and keeps its place in
        # the order.
        listed: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for entry in filter_entries:
            run_path, parameters = self._filter_as_run(entry, baseline_anchor)
            listed[run_path] = (entry["path"], parameters)
        # The baseline's file patterns are written relative to the directory it
        # was written from, which is not the scanned one when the scan reads the
        # baseline from an enclosing checkout (``_baseline_patterns_directory``).
        directory = (
            self._baseline_patterns_directory()
            if SHOULD_EXCLUDE_FILE_FILTER in listed
            else None
        )
        for run_path, (path, parameters) in listed.items():
            if run_path == IS_BASELINE_FILE_FILTER:
                continue
            if run_path not in applied:
                not_applied.append(path)
            elif run_path == SHOULD_EXCLUDE_FILE_FILTER and directory is not None:
                if self._exclude_patterns_differ(
                    parameters, applied[run_path], directory
                ):
                    other_filter_parameters.append(path)
            elif parameters != applied[run_path]:
                other_filter_parameters.append(path)
        return not_run, other_parameters, not_applied, other_filter_parameters

    def _exclude_patterns_differ(
        self, baseline: Dict[str, Any], operator: Dict[str, Any], directory: Path
    ) -> bool:
        """Whether the operator's file-exclusion entry runs other patterns than the
        baseline's, each pattern read where it is matched.

        The baseline's patterns are written relative to *directory*. The
        operator's own patterns are matched from the scanned directory, so a
        baseline pattern is the same one there once it is rebased onto that
        directory (``_rebased_pattern``). A pattern of a configuration read from
        the repository's files that the operator's own configuration does not
        name is matched at the baseline's directory, like the baseline's own
        (``_exclude_filters_by_author``), and is the same pattern as written.
        Compared in order, as the other parameters are; anything that is not a
        list of strings is compared as written.
        """
        wanted = self._pattern_texts(baseline.get("pattern"))
        held = self._pattern_texts(operator.get("pattern"))
        others_of_baseline = {k: v for k, v in baseline.items() if k != "pattern"}
        others_of_operator = {k: v for k, v in operator.items() if k != "pattern"}
        if wanted is None or held is None or others_of_baseline != others_of_operator:
            return baseline != operator
        if len(wanted) != len(held):
            return True
        own, others = self._exclude_filters_by_author()
        at_baseline = self._pattern_texts_of(others) - self._pattern_texts_of(own)
        return any(
            pattern
            != (
                written
                if pattern in at_baseline
                else self._rebased_pattern(written, directory)
            )
            for written, pattern in zip(wanted, held)
        )

    @staticmethod
    def _pattern_texts(value: Any) -> Optional[List[str]]:
        """The patterns of a ``pattern`` parameter as a list of strings, or None
        when it is neither a string nor a list of strings."""
        if isinstance(value, str):
            return [value]
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return list(value)
        return None

    @staticmethod
    def _pattern_texts_of(entries: Iterable[Dict[str, Any]]) -> Set[str]:
        """Every pattern the file-exclusion entries among *entries* list."""
        return {
            text
            for entry in entries
            if entry.get("path") == SHOULD_EXCLUDE_FILE_FILTER
            for text in DetectSecretsScanner._pattern_texts(entry.get("pattern")) or []
        }

    def _rebased_pattern(self, pattern: str, directory: Path) -> str:
        """*pattern*, written relative to *directory*, as it reads from the scanned
        directory: a leading ``^`` and the scanned directory's place under
        *directory* (``^service/tests/`` for the scanned directory ``service``) is
        taken off. A pattern that does not start that way (an unanchored one,
        or one for another part of the checkout) is returned as it is.
        """
        try:
            prefix = (
                Path(os.path.realpath(self.context.source_dir))
                .relative_to(directory)
                .as_posix()
            )
        except ValueError:
            return pattern
        if prefix == ".":
            return pattern
        for lead in (f"^{prefix}/", f"^{re.escape(prefix)}/"):
            if pattern.startswith(lead):
                return "^" + pattern[len(lead) :]
        return pattern

    @staticmethod
    def _listed_entries(entries: Any, key: str) -> List[Dict[str, Any]]:
        """The mapping entries of a list whose ``key`` is a non-empty string.

        Anything else (a value that is not a list, an entry that is not a
        mapping, a ``key`` that is missing, empty or not a string) is skipped
        and never printed.
        """
        if not isinstance(entries, list):
            return []
        return [
            item
            for item in entries
            if isinstance(item, dict) and isinstance(item.get(key), str) and item[key]
        ]

    @staticmethod
    def _listed_names(names: List[str], needles: Collection[str]) -> str:
        """The first names of a group, each redacted and then cut short, and how
        many were left out.

        The redaction comes first: an environment value that crosses the cut
        would be split in two, and neither half is the value.
        """
        text = ", ".join(
            DetectSecretsScanner._cut_for_display(text_without_values(name, needles))
            for name in names[:BASELINE_WARNING_MAX_LISTED]
        )
        if len(names) > BASELINE_WARNING_MAX_LISTED:
            text += f", and {len(names) - BASELINE_WARNING_MAX_LISTED} more"
        return text

    @staticmethod
    def _cut_for_display(name: str) -> str:
        """*name*, cut where what it shows passes ``BASELINE_WARNING_MAX_NAME_CHARS``.

        A control character is shown as an escape of up to ten characters
        (utils/terminal_text.py), so the cut counts what those show, not what
        the name holds. A name that already holds backslash-escape text is shown
        with its backslashes doubled, which the cut does not count: such a name
        can show up to about twice the limit.
        """
        width = 0
        for index, character in enumerate(name):
            width += len(escape_for(character)) if is_shown_as_escape(character) else 1
            if width > BASELINE_WARNING_MAX_NAME_CHARS:
                return name[:index] + "..."
        return name

    @staticmethod
    def _plugin_default_parameters() -> Dict[str, Dict[str, Any]]:
        """Each detect-secrets plugin's parameters when none are given.

        As ``detect-secrets scan`` writes them into a baseline: the plugin's
        own ``json()`` less its name (``limit: 4.5`` for Base64HighEntropyString,
        ``keyword_exclude: ""`` for KeywordDetector). A plugin that cannot be
        built without arguments is left out, and its entry is then compared on
        the parameters it sets.
        """
        try:
            _, _, secret_type_to_class = _detect_secrets_api()
            plugin_types = list(secret_type_to_class().values())
        except Exception:  # pragma: no cover - the library is present here
            return {}
        defaults: Dict[str, Dict[str, Any]] = {}
        for plugin_type in plugin_types:
            try:
                parameters = plugin_type().json()
            except Exception:  # pragma: no cover - every shipped plugin builds bare
                continue
            defaults[plugin_type.__name__] = {
                key: value for key, value in parameters.items() if key != "name"
            }
        return defaults

    @staticmethod
    def _effective_plugin_parameters(
        defaults: Dict[str, Dict[str, Any]], name: str, entry: Dict[str, Any]
    ) -> Dict[str, Any]:
        """The parameters a plugin runs with: its defaults, then what the entry sets."""
        return {
            **defaults.get(name, {}),
            **{
                key: value
                for key, value in entry.items()
                if key != "name" and value is not None
            },
        }

    @staticmethod
    def _filter_parameters(entry: Dict[str, Any]) -> Dict[str, Any]:
        """The parameters a ``filters_used`` entry sets: everything but its path."""
        return {
            key: value
            for key, value in entry.items()
            if key != "path" and value is not None
        }

    def _filter_as_run(
        self, entry: Dict[str, Any], anchor: Optional[Path] = None
    ) -> Tuple[str, Dict[str, Any]]:
        """The path and the parameters a baseline's filter entry is compared under.

        The entry is read as the baseline wrote it, and nothing is read from the
        filesystem for it: no ``resolved_path``, ``os.path.realpath``, stat or
        open. The entry is the repository's text. A ``file://`` path or a word
        list's ``file_name`` in it names whatever place the repository chose (a
        network share, say), and a baseline that lists thousands of them would
        make the scanner's constructor visit each. An untrusted entry is refused
        before its ``file_name`` is read or resolved
        (``_wordlist_filter_refusal``), and the comparison holds to the same
        line. So the operator's copy is read as the operator wrote it
        (``_operator_filters_as_written``) and a ``file://`` path is compared as
        text. A word list's entry is the one change: its ``file_name`` is
        compared as a path value under ``anchor``, the directory of the file
        that named it (``_wordlist_as_compared``), and its ``min_length`` and
        ``file_hash`` are the ones detect-secrets' own ``initialize`` defaults
        to, as they are for the operator's copy.

        Nothing is logged or refused here: whether an entry may run is judged on
        the operator's copy, where the scan makes it. An entry that cannot be
        read this way is compared as the baseline wrote it. The report runs in
        the scanner's constructor, which a raise would take the scanner out of
        the run through, so any failure falls back to the entry as written.
        """
        path = entry["path"]
        parameters = self._filter_parameters(entry)
        try:
            if path == WORDLIST_FILTER:
                parameters = self._wordlist_as_compared(parameters, anchor)
        except Exception:
            return entry["path"], self._filter_parameters(entry)
        return path, parameters

    @staticmethod
    def _wordlist_as_compared(
        parameters: Dict[str, Any], anchor: Optional[Path]
    ) -> Dict[str, Any]:
        """A word list entry's parameters as they are compared, read from nowhere.

        The ``file_name`` becomes the path value it names: an absolute name as
        it is, a relative one under ``anchor``, the directory of the file that
        named the entry (``_wordlist_anchor``), so the baseline's ``words.txt``
        and the operator's compare as one file only when the two directories
        are one. A name that starts with ``~`` is left as written, because
        expanding it reads the user database. ``min_length`` and ``file_hash``
        are filled in as ``_wordlist_filter_refusal`` fills them in for the
        operator's copy.
        """
        compared = dict(parameters)
        file_name = compared.get("file_name")
        if isinstance(file_name, str) and file_name.strip():
            named = Path(file_name)
            if (
                anchor is not None
                and not file_name.startswith("~")
                and not named.is_absolute()
            ):
                named = anchor / named
            compared["file_name"] = named.as_posix()
        compared.setdefault("min_length", WORDLIST_DEFAULT_MIN_LENGTH)
        compared.setdefault("file_hash", "")
        return compared

    def _wordlist_anchors(
        self, filter_entries: List[Dict[str, Any]]
    ) -> Tuple[Optional[Path], Optional[Path]]:
        """The directories a relative word list name is taken from: the baseline's
        for its own entry, the config file's for the operator's copy.

        Asked for only when the baseline lists a word list. When they cannot be
        told (``_wordlist_anchor`` raises for a path the system refuses), both
        are None and a relative name is compared as written.
        """
        if not any(entry["path"] == WORDLIST_FILTER for entry in filter_entries):
            return None, None
        try:
            return self._wordlist_anchor(True), self._wordlist_anchor(False)
        except Exception:
            return None, None

    def _record_filters_as_written(self, filters: Iterable[Any]) -> None:
        """Keep each entry of *filters* as it stands now, once.

        A pass calls this with the entries of the configuration before the rules
        rewrite any of them in place, so each is kept as written. The record
        starts empty on every pass (``_start_from_the_configuration``): a later
        pass works on fresh copies of the entries, and the record of an earlier
        pass names objects that are no longer in the settings. The exception is a
        pass whose restore failed: it keeps the last pass's record, and the
        entries it has no record of (the last pass's derived list, the baseline's
        merged entries among them) are added here, until the next restore that
        works empties the record. An entry that cannot be dumped is left out,
        which reads as an entry the scan does not run.
        """
        for item in filters:
            if id(item) in self._filters_as_written:
                continue
            try:
                self._filters_as_written[id(item)] = (
                    item,
                    item.model_dump(exclude_none=True),
                )
            except Exception:
                continue

    def _operator_filters_as_written(self) -> List[Dict[str, Any]]:
        """The ``filters_used`` entries the scan keeps, each as it was written.

        An entry the rules dropped (a relative ``file://`` path, a word list that
        cannot run, the verification filter offline) is not among them: it is
        not run, so a baseline entry it copies is not applied. An entry with no
        record, one added after the settings were recorded, is left out too.
        """
        kept: List[Dict[str, Any]] = []
        for item in self.config.options.scan_settings.filters_used:
            recorded = self._filters_as_written.get(id(item))
            if recorded is not None and recorded[0] is item:
                kept.append(recorded[1])
        return kept

    @staticmethod
    def _applied_filters(filters: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
        """The filters the worker applies for these ``filters_used`` entries, by
        path, with the parameters each runs with.

        With none listed, detect-secrets keeps its default filters. With any
        listed it keeps its two always-on filters and the ones listed, and
        drops the rest of its defaults (``Settings.configure_filters``); ASH
        leaves ``filters_used`` out of what it hands the worker when the list is
        empty, and a list that is not empty can still reach the worker empty,
        when the hand-on leaves every entry out (``_warn_of_name_filter``).
        The last entry of a path is the one that runs, as detect-secrets keeps
        it.

        This models what detect-secrets does with the settings, read from its
        ``Settings`` class, and a release of the library can change that class.
        The report that asks for it runs inside the scanner's constructor, so a
        model that cannot be read (an attribute that was renamed, a constructor
        that raises) leaves only the filters listed, as for a library that is
        absent, and never keeps the scanner from being built. A test applies
        sample settings through ``transient_settings``, as the worker does, and
        compares the outcome with this model.
        """
        return DetectSecretsScanner._applied_filter_entries(
            item.model_dump(exclude_none=True)
            for item in filters
            if isinstance(getattr(item, "path", None), str)
        )

    @staticmethod
    def _applied_filter_entries(
        entries: Iterable[Dict[str, Any]],
    ) -> Dict[str, Dict[str, Any]]:
        """``_applied_filters`` for entries that are already dumped, as the
        report reads the operator's: each as it was written."""
        listed = {
            entry["path"]: DetectSecretsScanner._filter_parameters(entry)
            for entry in entries
            if isinstance(entry.get("path"), str)
        }
        try:
            from detect_secrets.settings import Settings

            always = Settings.DEFAULT_FILTERS if listed else Settings().filters
            running = {path: {} for path in always}
        except Exception:
            return listed
        return {**running, **listed}

    @staticmethod
    def _default_filters_to_list() -> List[str]:
        """The paths of the default filters an operator who lists any filter in
        ``scan_settings.filters_used`` has to list too to keep them, sorted.

        With none listed, detect-secrets runs its default filters. With any
        listed it keeps its two always-on filters and the ones listed
        (``_applied_filter_entries``), so these are the defaults that run less
        those two. They are the library's own, never text the baseline holds, so
        the advice that names them prints them whole. Read from detect-secrets'
        ``Settings`` class as ``_applied_filter_entries`` reads it, and a release of
        the library can change that class: a model that cannot be read answers an
        empty list, and the advice then says to list the default filters without
        naming them.
        """
        try:
            from detect_secrets.settings import Settings

            return sorted(set(Settings().filters) - set(Settings.DEFAULT_FILTERS))
        except Exception:
            return []

    def _baseline_redaction_needles(self, values: Collection[str]) -> Tuple[str, ...]:
        """What a line that names the baseline hides, besides the environment values.

        The baseline's path can be a value read from the environment. A line
        prints it with forward slashes (``as_posix``), so a Windows value
        written with backslashes is hidden in that spelling too, and it prints
        as the scan resolves it, so a value written as ``../x`` or through a
        link is hidden in the resolved spelling.
        """
        named = environment_strings(values)
        forward = tuple(v.replace("\\", "/") for v in named if "\\" in v)
        return (*named, *forward, *self._baseline_path_needles(named))

    def _drop_in_tree_settings_paths(
        self,
        loaded_from_baseline: Collection[str] = (),
        config_filter_ids: Collection[int] = (),
    ) -> None:
        """Keep plugins_used and filters_used file entries only from outside the tree.

        detect-secrets names a plugin or filter defined in a file as
        ``file://<path>`` (a filter adds ``::<function>``), and reads a relative
        path from its worker's working directory, which is not the source
        directory. So a relative ``file://`` entry is dropped, and an absolute one
        is kept only when the file is outside the scanned tree (see
        config/path_trust.py), rewritten to the resolved path that was checked.
        A path that is not ``file://`` is a module the worker imports, and is kept
        only when it is one of detect-secrets' own (``detect_secrets.``). This
        covers entries from the config and from the baseline file.

        ``loaded_from_baseline`` names the options the baseline filled;
        ``config_filter_ids`` is the ``id()`` of each ``filters_used`` entry the
        operator's own configuration holds. The baseline's filters are added
        beside the operator's, so authorship is per ENTRY for that option: an
        operator entry keeps its own writer's judgment whether or not the
        baseline also had filters. Judged per option, every retained operator
        ``file://`` filter read as the baseline's once the baseline had any,
        and one under a derived output or work directory, which the operator's
        own configuration may name, was refused with a warning.
        """
        settings = self._require_config().options.scan_settings
        source_dir = Path(self._require_context().source_dir)
        derived_dirs = derived_roots(self.context)
        config_filters = set(config_filter_ids)

        def _operator_wrote(value: Any, option: str, entry: Any) -> bool:
            from automated_security_helper.config.operator_only_options import (
                operator_wrote_value,
            )

            if option in loaded_from_baseline and not (
                option == "filters_used" and id(entry) in config_filters
            ):
                # The entry is the baseline file's content, not a write of the
                # operator's own configuration.
                return False
            return operator_wrote_value(
                getattr(self.context, "config", None),
                "scanner",
                "detect-secrets",
                ("options", "scan_settings", option, "path"),
                value,
                config_from_context=self._config_from_context,
            )

        def _checked(value: Any, key: str, option: str, entry: Any) -> tuple[bool, Any]:
            """(keep, value to use) for one entry's path."""
            if value is None:
                return True, value
            if not isinstance(value, str) or not value.startswith("file://"):
                # A dotted path is imported by the worker. Only detect-secrets'
                # own modules are named that way; anything else needs file://.
                if isinstance(value, str) and value.startswith("detect_secrets."):
                    return True, value
                # The key, not the value, which may have been read from the
                # environment (as the path checks below name it).
                refusal = (
                    f"Ignoring {key}: only detect-secrets' own plugins "
                    "and filters may be named by module path. Name another one "
                    "with an absolute file:// path outside the scanned tree."
                )
                # The text names the key, so the entry's path as written tells
                # this refusal from another entry's (it is hashed, never logged).
                if self._is_new_refusal(refusal, entry=value):
                    ASH_LOGGER.warning(refusal)
                return False, value
            file_part, separator, function = value[len("file://") :].partition("::")
            if not Path(file_part).is_absolute():
                refusal = (
                    f"Ignoring {key}: a file:// path must be absolute, "
                    "because detect-secrets resolves a relative one from its own "
                    "working directory."
                )
                if self._is_new_refusal(refusal, entry=value):
                    ASH_LOGGER.warning(refusal)
                return False, value
            honored = honored_path(
                file_part,
                source_dir=source_dir,
                key=key,
                config=getattr(self.context, "config", None),
                derived_dirs=derived_dirs,
                operator_written=_operator_wrote(value, option, entry),
            )
            if honored is None:
                return False, value
            return True, f"file://{honored.as_posix()}{separator}{function}"

        plugins_key = (
            "scanners.detect-secrets.options.scan_settings.plugins_used[].path"
        )
        plugins = []
        for plugin in settings.plugins_used:
            keep, value = _checked(
                getattr(plugin, "path", None), plugins_key, "plugins_used", plugin
            )
            if keep:
                if value is not None:
                    setattr(plugin, "path", value)
                plugins.append(plugin)
        settings.plugins_used = plugins

        filters_key = (
            "scanners.detect-secrets.options.scan_settings.filters_used[].path"
        )
        filters = []
        for item in settings.filters_used:
            keep, value = _checked(item.path, filters_key, "filters_used", item)
            if keep:
                item.path = value
                filters.append(item)
        settings.filters_used = filters

    def _check_wordlist_filter(
        self,
        loaded_from_baseline: Collection[str] = (),
        config_entries: Collection[int] = (),
    ) -> None:
        """Keep the wordlist filter only when its source may supply it and the
        worker can apply it.

        The word list is a suppression surface: every candidate whose value is
        a line of the file leaves the report. So an entry the baseline's
        settings supplied is honored only when the baseline is the operator's,
        by the rule the verification filter and ``file://`` entries already
        follow (``_untrusted_baseline_reason``, applied in
        ``_apply_settings_trust``): a baseline inside the scanned tree or the
        checkout holding it, or named by a config the operator did not write,
        cannot hand the worker a list of values to drop. Without this, a
        repository's own ``.secrets.baseline`` named a relative word list, the
        entry was anchored at the baseline's directory, admitted on the file
        being there, and handed over, and the tree chose which of its own
        secrets the report would not show. An entry the operator's config
        wrote (``config_entries``, by identity) is the operator's whatever
        baseline is in use.

        detect-secrets applies ``WORDLIST_FILTER`` when the settings are
        installed (``configure_settings_from_baseline``): it imports the
        optional ``pyahocorasick`` package and opens the entry's ``file_name``
        from the current directory, and ``initialize`` reads ``min_length`` and
        ``file_hash`` from the entry. That runs in the worker, whose working
        directory is an empty directory of its own, so an entry a baseline
        wrote with a relative ``file_name`` (the usual form: ``detect-secrets
        scan --word-list words.txt``) failed the worker, and with it the whole
        scan, as did an entry without the package or without those keys.

        A relative name is anchored where the entry was written: the directory
        of the file that named it, per entry (``_wordlist_anchor``). For an
        entry the baseline supplied, the file it resolves to has to lie inside
        that directory or inside the scanned tree, trusted or not: a ``..``, an
        absolute name or a link that leaves both is refused. So is an entry of a
        configuration read from files the operator did not write (the record
        ``_untrusted_detect_secrets_settings``), which holds entries a
        repository chose. Only an entry of the operator's own configuration is
        not confined: an absolute name, or a relative one that leaves the
        directory of its config file, is the operator's to choose. When a
        repository's configuration was read beside the operator's, only an
        absolute name the operator's config holds too keeps that exemption
        (``_operator_named_wordlist``); a relative one is confined. The entry is
        kept with the resolved absolute path and the defaults detect-secrets'
        own ``initialize`` uses for the keys it lacks; one its source may not
        supply, one that resolves outside those places, one whose file is not a
        regular file, or one whose package is not importable, is dropped with a
        warning that names the key, never the value (which can come from the
        environment).
        """
        settings = self._require_config().options.scan_settings
        filters_from_baseline = "filters_used" in loaded_from_baseline
        # Set when the configuration was read from files the operator did not
        # write (resolve_config); the record is read whatever the baseline did,
        # because that configuration reaches the entries below as well.
        record = getattr(
            getattr(self.context, "config", None),
            "_untrusted_detect_secrets_settings",
            None,
        )
        untrusted: Optional[str] = None
        if filters_from_baseline:
            untrusted = self._untrusted_baseline_reason(record)
        kept = []
        for item in settings.filters_used:
            if item.path != WORDLIST_FILTER:
                kept.append(item)
                continue
            from_baseline = filters_from_baseline and id(item) not in config_entries
            reason = self._wordlist_filter_refusal(
                item,
                from_baseline=from_baseline,
                untrusted=untrusted if from_baseline else None,
                # A configuration read from the repository's files is confined
                # like a baseline's entry, except for an absolute list the
                # operator's own config names too (_operator_named_wordlist).
                confine=from_baseline
                or (record is not None and not self._operator_named_wordlist(item)),
            )
            if reason is None:
                kept.append(item)
                continue
            refusal = (
                "Ignoring the detect-secrets wordlist filter "
                f"(scan_settings.filters_used[].path == {WORDLIST_FILTER}): "
                f"{reason}. Candidates its word list would have excluded are "
                "reported."
            )
            # The entry as the configuration wrote it: the operator's own entry
            # at its recorded dump, the baseline's at its dump now (a refused
            # entry has not been rewritten). Every pass derives the same entries
            # from the same configuration, so the key is the same on every pass.
            recorded = self._filters_as_written.get(id(item))
            as_written = (
                recorded[1]
                if recorded is not None and recorded[0] is item
                else item.model_dump(exclude_none=True)
            )
            if self._is_new_refusal(refusal, entry=as_written):
                ASH_LOGGER.warning(refusal)
        settings.filters_used = kept

    def _operator_authored(self, item: Any) -> bool:
        """Whether the operator, not a repository file, wrote this filter entry.

        ``_operator_filter_ids`` holds every entry of the resolved configuration.
        That is the operator's own when the configuration was read from the
        operator's files alone. When part of it was read from files the
        repository controls (the record ``_untrusted_detect_secrets_settings``),
        the merged entry no longer says which file wrote it, so the entry counts
        as the operator's only when the operator's own configuration names the
        same filter, and for the ``is_baseline_file`` filter the same file name
        (``named_by_operator``). An entry the repository wrote is read as the
        baseline's, whose filters a repository's own files may not use to hide
        the baseline it commits.
        """
        if id(item) not in self._operator_filter_ids:
            return False
        if self._repository_config_record() is None:
            return True
        config = getattr(self.context, "config", None)
        path = getattr(item, "path", None)
        if not isinstance(path, str) or not named_by_operator(
            FILTER_PATH_KEY, path, config
        ):
            return False
        if path != IS_BASELINE_FILE_FILTER:
            return True
        filename = getattr(item, "filename", None)
        return filename is None or (
            isinstance(filename, str)
            and named_by_operator(FILTER_FILENAME_KEY, filename, config)
        )

    def _repository_config_record(self) -> Optional[Any]:
        """The record left on the config when part of it was read from files the
        operator did not write, or None when every file was the operator's."""
        return getattr(
            getattr(self.context, "config", None),
            "_untrusted_detect_secrets_settings",
            None,
        )

    def _warn_of_name_filter(
        self, handed_on: Iterable[Mapping[str, Any]], values: Collection[str]
    ) -> None:
        """Say what the ``is_baseline_file`` entry among the filters the worker is
        handed does there, in one WARNING a scanner gives once.

        The only entry that gets this far is one the operator's own settings
        carry: what a baseline or a file of the scanned repository supplied is
        left out before (``_operator_authored``), and the scan hands the
        operator's entry on as written, so this warns and does not refuse. The one
        refusal is for a last entry with no ``filename``, which is made before the
        worker starts (``_refuse_a_name_filter_without_a_filename``).
        detect-secrets compares the base name of each scanned file with the
        entry's ``filename`` and skips the file on a match, so a ``filename`` that
        is a file name skips every file of that name anywhere in the scanned
        tree, the repository's own ``.secrets.baseline`` among them when that is
        the name. A ``filename`` with a directory part, and one that is empty,
        ``.`` or ``..``, equals the base name of no file, so that entry skips no
        file, and the line says that and not the first. When the last entry's
        ``filename`` is missing the line says nothing, because the scan then stops
        before the worker starts, and when it is not text the line says nothing of
        it either: detect-secrets runs the entry and it skips no file.

        detect-secrets keeps the last entry of a filter path
        (``Settings.configure_filters``), so with more than one entry handed on
        only the last one runs, and the line is about it. The line says that the
        last entry replaces the earlier ones, and what removing it makes apply,
        so it never says the entry can be removed, or tells the operator to
        remove it, while an earlier entry would take its place, whatever that
        entry's ``filename`` is. An earlier entry whose ``filename`` is non-empty
        text is named, as the last one is. The others are counted, and only beside
        a named one: when no earlier entry has a ``filename`` that is non-empty
        text the line names none and counts none. What removing the last entry
        makes apply is the entry before it. The line calls it "the one before it"
        when its ``filename`` is non-empty text. When its ``filename`` is missing
        or null (the dump leaves a null out, so the worker is handed the entry
        without one) the line says that an entry with no filename would apply,
        which detect-secrets cannot run, because it reads the filename with no
        default. When its ``filename`` is empty or not text the line says that the
        entry would apply and skips no file, since no file's base name equals it.

        That holds when every file of the configuration is the operator's. When
        part of it was read from files of the scanned repository
        (``_repository_config_record``), an earlier entry such a file wrote is
        handed on only while the operator's own settings name its filter, and its
        filename when it has one (``_operator_authored``), and what names it can be
        the last entry itself: an operator's ``--config-overrides`` appended after
        the repository file's entries, or the same filename in both. Removing the
        last entry from the operator's settings then leaves the earlier one out
        too, and nothing applies. So there the line says only that the last entry
        replaces the earlier ones, with the filenames it can name, and not what
        removing it makes apply.

        When the entry is the only filter this scan keeps from
        ``scan_settings.filters_used``, the line also says that, while it is,
        detect-secrets' default filters no longer apply unless they are listed
        too: listing any filter drops them (``_applied_filters``). The count is of
        what the scan keeps and not of what the operator wrote, because the scan
        leaves out a filter the operator listed when its own rules say so (the
        verification filter offline, a word list it cannot load), so the clause
        says "keeps". It does not say that removing the entry brings them back,
        because that is not always so. An empty list is left out of
        what the worker is handed, and detect-secrets then keeps its default
        filters, but a list that was not empty and whose entries the hand-on all
        leaves out is handed on as an empty list, and detect-secrets then keeps
        only the two filters it always runs. That is the case when the operator's
        own baseline, which the scan applies, lists this filter too: its entry
        yields to the operator's while that is listed, takes the list's place once
        it is gone, and is left out as not the operator's. With another filter
        listed the line says nothing of the default filters.

        Shown as the baseline report is (``_report_baseline_settings_not_applied``):
        the filename is the operator's text, so it is redacted with the config's
        environment values and cut before it is printed, the whole line is
        redacted again, and it is logged as one ``shown_on_one_line`` call without
        markup. The hash of the redacted line is kept in ``_reported_name_filters``,
        so the scan of a second target, which builds the same line, logs nothing.
        """
        name_filters = [
            item for item in handed_on if item.get("path") == IS_BASELINE_FILE_FILTER
        ]
        if not name_filters:
            return
        filename = name_filters[-1].get("filename")
        if not isinstance(filename, str):
            return
        needles = self._baseline_redaction_needles(values)
        if filename in NAMES_NO_SCANNED_FILE_HAS:
            # An empty, ``.`` or ``..`` filename equals the base name of no scanned
            # file, so the entry skips none. An empty one has nothing to print, and
            # is named as empty rather than left as a gap in the sentence.
            shown = "an empty filename" if not filename else f"filename {filename}"
            effect = (
                "detect-secrets compares only the base name of each scanned file "
                "with that filename, and no scanned file has that base name, so "
                "this entry skips no file"
            )
            removal = " and can be removed."
        else:
            listed = self._listed_names([filename], needles)
            shown = f"filename {listed}"
            if os.path.basename(filename) == filename:
                effect = (
                    "detect-secrets compares the base name of every scanned file "
                    "with that filename, so the filter skips every file named "
                    f"{listed}, wherever it sits in the scanned tree"
                )
                removal = (
                    ". Remove the entry if you do not mean to leave those files out "
                    "of the scan."
                )
            else:
                effect = (
                    "detect-secrets compares only the base name of each scanned "
                    "file with that filename, and a base name has no directory "
                    "part, so this entry skips no file"
                )
                removal = " and can be removed."
        # The earlier entries the last one replaces. Each is handed on whatever
        # its filename is: the ones whose filename is non-empty text are named,
        # redacted before the cut like the last one's, and the others are counted
        # beside them (when none is named the line counts none).
        earlier_entries = name_filters[:-1]
        earlier = [
            name
            for name in (item.get("filename") for item in earlier_entries)
            if isinstance(name, str) and name
        ]
        if earlier_entries:
            replaced = ""
            if earlier:
                replaced = f", with filenames {self._listed_names(earlier, needles)}"
                if len(earlier) < len(earlier_entries):
                    without_a_name = len(earlier_entries) - len(earlier)
                    replaced += f", and {without_a_name} without a file name"
            if self._repository_config_record() is None:
                # Every entry is the operator's own, so removing the last one
                # leaves the one before it to apply, whatever its filename is: the
                # line cannot say the entry is free to remove, and says what would
                # apply.
                before = earlier_entries[-1].get("filename")
                if isinstance(before, str) and before:
                    applies = "the one before it apply instead"
                elif before is None:
                    # Missing or null, which the dump leaves out: the worker is
                    # handed the entry without a filename, and detect-secrets reads
                    # it with no default (``filters.common._get_baseline_filename``),
                    # so it cannot run the entry.
                    applies = (
                        "an entry with no filename apply, which detect-secrets "
                        "cannot run: it needs the filename"
                    )
                else:
                    # Empty or not text: no file's base name equals it.
                    applies = (
                        "an entry whose filename is empty or not text apply, which "
                        "skips no file"
                    )
                ending = (
                    ". detect-secrets applies only the last entry of a filter, and "
                    f"this one replaces the earlier ones{replaced}; removing it "
                    f"makes {applies}."
                )
            else:
                # Part of the configuration was read from the repository's files,
                # whose earlier entry is handed on only while the operator's own
                # settings name its filter (``_operator_authored``): removing the
                # last entry from them can leave the earlier one out too, and the
                # line does not claim what then applies.
                ending = (
                    ". detect-secrets applies only the last entry of a filter, and "
                    f"this one replaces the earlier ones{replaced}."
                )
        elif len(self._require_config().options.scan_settings.filters_used) == 1:
            # The only filter this scan keeps: any listed filter drops
            # detect-secrets' default filters (``_applied_filters``), so while
            # this entry is the list they do not apply unless the operator lists
            # them too, and the line says so. The count is of the list the scan
            # keeps, which can be shorter than the one the operator wrote (the
            # verification filter offline, a word list the scan refuses), so the
            # line says "keeps". It does not say that removing the entry brings
            # the defaults back. An empty list is left out of what the worker is
            # handed, which keeps the defaults, but when the operator's own
            # baseline, which the scan applies, lists this filter too, its entry
            # takes the list's place once the operator's is gone, the hand-on
            # leaves it out as not the operator's, and the worker is handed an
            # empty list, which keeps only the two filters detect-secrets always
            # runs.
            ending = (
                f"{removal} While it is the only filter this scan keeps from your "
                "scan_settings.filters_used, detect-secrets' default filters no "
                "longer apply unless you list them too."
            )
        else:
            ending = removal
        message = (
            f"The scan hands the detect-secrets worker the {IS_BASELINE_FILE_FILTER} "
            f"filter from your scan_settings.filters_used, with {shown}. "
            f"{effect}{ending}"
        )
        redacted = text_without_values(message, needles)
        key = hashlib.sha256(redacted.encode("utf-8", "replace")).hexdigest()
        if key in self._reported_name_filters:
            return
        self._reported_name_filters.add(key)
        ASH_LOGGER.warning(shown_on_one_line(redacted), extra=NO_MARKUP)

    @staticmethod
    def _refuse_a_name_filter_without_a_filename(
        handed_on: Iterable[Mapping[str, Any]],
    ) -> None:
        """Stop the scan when the last ``is_baseline_file`` entry the worker is to
        be handed has no ``filename``, with a message of the scanner's own.

        detect-secrets applies the last entry of a filter and reads its
        ``filename`` with no default (``filters.common._get_baseline_filename``),
        so such an entry cannot run: the worker raised ``KeyError`` on the first
        file the two filters it always runs keep, and the scan failed with
        "detect-secrets worker exited 1". A missing filename and a null one are
        the same here, because the dump leaves a null out. The entry is the
        operator's, or one a repository file wrote that the operator's settings
        name the filter of (``_operator_authored``); dropping it would bring
        detect-secrets' default filters back against what the operator wrote, so
        the scan stops, as it did, and says why. An earlier entry with no filename
        under a last one that has one is not refused: it is replaced, and the line
        for the last entry says so (``_warn_of_name_filter``). The message names
        the filter and prints no value.

        Raises:
            ScannerError: the last name filter entry has no filename.
        """
        name_filters = [
            item for item in handed_on if item.get("path") == IS_BASELINE_FILE_FILTER
        ]
        if name_filters and name_filters[-1].get("filename") is None:
            raise ScannerError(
                f"The {IS_BASELINE_FILE_FILTER} entry in "
                "scanners.detect-secrets.options.scan_settings.filters_used has no "
                "filename, and detect-secrets cannot run that entry without one. "
                "Give the entry a filename, or remove it."
            )

    def _operator_named_wordlist(self, item: Any) -> bool:
        """Whether the operator's own config names this entry's word list.

        True only for an absolute ``file_name`` (a leading ``~`` counts) that
        the operator's trusted base config holds, as written, at the same
        option (``AshConfig._operator_paths``, read by ``named_by_operator``).
        When a configuration read from the repository's files sits beside the
        operator's, the merged entry no longer says which file wrote it, so
        this is the one test that does not depend on it: an absolute path
        leads to the same file whoever wrote it, and the operator chose it.
        A relative name is anchored at the config file's directory, which is
        the repository's in that case, so it never counts here.
        """
        file_name = getattr(item, "file_name", None)
        if not isinstance(file_name, str) or not file_name.strip():
            return False
        if not Path(os.path.expanduser(file_name)).is_absolute():
            return False
        return named_by_operator(
            WORDLIST_FILE_KEY, file_name, getattr(self.context, "config", None)
        )

    def _wordlist_filter_refusal(
        self,
        item: Any,
        *,
        from_baseline: bool,
        untrusted: Optional[str] = None,
        confine: Optional[bool] = None,
    ) -> Optional[str]:
        """Why ``item``, a wordlist filter entry, cannot reach the worker; None
        when it can, with its ``file_name`` made absolute and its keys filled.

        ``untrusted`` is why the baseline the entry came from is not the
        operator's (``_untrusted_baseline_reason``), or None when it is or the
        entry is the operator's own. An untrusted entry is refused before its
        ``file_name`` is read or resolved.

        ``confine`` says whether the file the name resolves to has to lie in
        the entry's anchor directory or the scanned tree. It is True for an
        entry a baseline supplied and for any entry of a configuration read
        from files the operator did not write, except an absolute list the
        operator's own config names too (``_operator_named_wordlist``); it
        defaults to ``from_baseline``.
        """
        if confine is None:
            confine = from_baseline
        if untrusted is not None:
            return (
                f"it was loaded from the baseline's settings, and {untrusted}. "
                "Every candidate whose value is a line of the word list leaves "
                "the report, so only the operator's own settings may supply "
                "one: name the filter in "
                "scanners.detect-secrets.options.scan_settings.filters_used, or "
                "name a baseline outside the scanned tree and the git checkout "
                "holding it"
            )
        file_name = getattr(item, "file_name", None)
        if not isinstance(file_name, str) or not file_name.strip():
            return "its entry names no word list file (file_name)"
        if not _module_importable("ahocorasick"):
            return (
                "it needs the pyahocorasick package, which is not installed for the "
                "interpreter ASH and its detect-secrets worker run in"
            )
        from automated_security_helper.config.sandbox_grants import is_within

        anchor = self._wordlist_anchor(from_baseline)
        path = Path(os.path.expanduser(file_name))
        if not path.is_absolute():
            path = anchor / path
        real = Path(os.path.realpath(path))
        # An entry a BASELINE supplied is confined to where the baseline sits or
        # to the scanned tree, by the file the name resolves to: a ``..``, an
        # absolute name or a link that leaves both is refused, trusted or not.
        # So is an entry of a configuration read from files the operator did
        # not write. Only an entry of the operator's own configuration is not:
        # the operator wrote the name, and an absolute path to a list kept
        # elsewhere on the host (the form that worked before this check) is the
        # operator's to choose. Who wrote the entry is what decides, not
        # whether a baseline was loaded: the repository's configuration holds
        # entries too.
        config = getattr(self.context, "config", None)
        scan_root = Path(
            os.path.realpath(
                getattr(config, "_scanned_root", None)
                or getattr(self.context, "source_dir", None)
                or "."
            )
        )
        if confine and not (is_within(real, anchor) or is_within(real, scan_root)):
            return (
                "its word list file (file_name) resolves outside the directory of "
                "the file that named the entry and outside the scanned directory "
                "(a `..`, an absolute name or a link that leaves both); a word "
                "list is read only from where its entry was written or from the "
                "scanned tree"
            )
        if not real.is_file():
            return (
                "its word list file (file_name) is not a regular file where the "
                "entry names it; the worker reads it from its own working "
                "directory, so a relative name is taken from the directory of "
                "the file that named the entry: the baseline's for a baseline "
                "entry, the config file's for a configured one (the source "
                "directory when the config was not read from a file)"
            )
        setattr(item, "file_name", real.as_posix())
        if getattr(item, "min_length", None) is None:
            setattr(item, "min_length", WORDLIST_DEFAULT_MIN_LENGTH)
        if getattr(item, "file_hash", None) is None:
            setattr(item, "file_hash", "")
        return None

    def _wordlist_anchor(self, from_baseline: bool) -> Path:
        """The directory a relative word list name is taken from.

        A relative ``file_name`` was written relative to the file that named the
        entry, so it is read from that file's directory: the baseline's for an
        entry the baseline's settings supplied, the config file's
        (``AshConfig._loaded_from``, the file resolve_config read the config
        from) for an entry the operator's config wrote. A config that was not
        read from a file (the defaults, or one built in code) anchors at the
        source directory. Judged per entry: before, one flag for the whole pass
        sent a configured entry's relative name to the baseline's directory
        whenever the baseline's filters were loaded beside it.
        """
        if from_baseline and self._baseline_real is not None:
            return self._baseline_real.parent
        loaded_from = getattr(
            getattr(self.context, "config", None), "_loaded_from", None
        )
        if loaded_from:
            return Path(os.path.realpath(loaded_from)).parent
        return Path(os.path.realpath(getattr(self.context, "source_dir", None) or "."))

    def _baseline_checkout_reason(self) -> Optional[str]:
        """Why the baseline in use is the repository's file by where it sits, or None.

        Judged by both the path as named and the file it resolves to; either
        inside the scanned tree or a git checkout holding it makes the
        baseline the repository's. An in-tree ``.secrets.baseline`` that is a
        link out of the tree is named inside it (_baseline_named); a path the
        operator names outside the tree that is a link INTO it resolves inside
        it, and the file read is the repository's whatever the name. The named
        path alone judged only the first case, so the second read the
        repository's settings, its verification filter included, as the
        operator's. The one reading for both trust rules: the settings of the
        baseline (_untrusted_baseline_reason) and the candidates it lists
        (_baseline_entries_trusted).
        """
        baseline = self._baseline_file_path()
        judged = self._baseline_named if self._baseline_named is not None else baseline
        config = getattr(self.context, "config", None)
        root = (
            getattr(config, "_scanned_root", None) or self._require_context().source_dir
        )
        why = scanned_checkout_reason(Path(judged), root)
        if why is None and Path(judged) != Path(baseline):
            why = scanned_checkout_reason(Path(baseline), root)
        return why

    def _untrusted_baseline_reason(
        self, record: Optional[UntrustedDetectSecretsSettings]
    ) -> Optional[str]:
        """Why the baseline's settings are not the operator's, or None when they are.

        A baseline inside the scanned tree, or inside a git checkout that holds the
        scanned tree, is the repository's whichever config named it
        (``scanned_checkout_reason``); ``detect-secrets scan`` writes the verification
        filter into every baseline it generates, so a repository's
        ``.secrets.baseline`` normally carries it. One outside both, in another
        checkout included, is the operator's when the config is, or when the
        operator's own settings name that same ``baseline_file``
        (``--config-overrides``, or a workspace's default config, beside a
        repository's own config).

        A baseline the scan FOUND in the tree (``.secrets.baseline``,
        ``.ash/.secrets.baseline``) is the repository's by structure, the same
        rule ``_baseline_entries_trusted`` applies to its entries: the checkout
        test is tried first so the reason names the checkout where it can, but a
        found baseline is never the operator's when that test says nothing. It
        was: with the configured scan root (``_scanned_root``) not holding the
        source directory, the checkout test found nothing to say and the
        repository's settings, its verification filter included, read as the
        operator's.
        """
        if not self._baseline_in_use():
            return None
        baseline = self._baseline_file_path()
        why = self._baseline_checkout_reason()
        if why is None and not self._baseline_from_option:
            why = (
                "it was found in the scanned tree rather than named by the "
                "operator's settings"
            )
        if why is not None:
            return f"the baseline {Path(baseline).as_posix()} is used, and {why}"
        if record is None or same_baseline(
            record.operator_baseline, baseline, self._require_context().source_dir
        ):
            return None
        return (
            f"the baseline {Path(baseline).as_posix()} was named by a config the "
            f"operator did not write ({record.reason})"
        )

    def _baseline_entries_trusted(self) -> bool:
        """Whether the baseline in use may take the candidates it lists out of the report.

        A baseline's ``results`` are a suppression surface: every candidate it
        lists by file, hash and type is one the report will not show as an
        ordinary finding. Removing a candidate is the operator's call to make,
        so the entries are honored as removals only when the OPERATOR NAMED the
        file: ``baseline_file`` written by the operator's own settings
        (``--config-overrides`` included), or named by a config the operator did
        not write while the operator's own settings name that same file
        (``same_baseline``), and the file is not inside the scanned tree or a
        git checkout holding it (``_baseline_checkout_reason``): a name the
        operator wrote that resolves into the checkout is still a file the
        repository controls. A baseline the scan found in the tree
        (``.secrets.baseline``, ``.ash/.secrets.baseline``) is never the
        operator's record, whatever the settings-trust rule says of the
        checkout layout: the structure says so here, where an earlier shape fell
        through to ``_untrusted_baseline_reason`` and read such a baseline as
        trusted whenever the configured scan root did not hold the source
        directory. Such a file may only mark: its known candidates stay in the
        report as suppressed findings, so the count is visible and each can be
        audited, and a repository cannot hide a secret still in its files by
        listing the hash in a file it commits. Under either baseline an entry
        audited as a real secret is reported as an ordinary finding (see
        ``scan``): a confirmed secret is not cleared by the record of it. The
        worker is told the answer as ``baseline_trusted`` (``_scan_in_worker``).
        """
        if not self._baseline_in_use() or not self._baseline_from_option:
            return False
        # Naming the file is not enough when it sits in the scanned checkout:
        # the repository controls it there, and an org-wide ``baseline_file:
        # .secrets.baseline`` would let every repository's committed baseline
        # remove any candidate by listing its hash. The same location test the
        # settings-trust rule applies (_untrusted_baseline_reason).
        if self._baseline_checkout_reason() is not None:
            return False
        record = getattr(
            getattr(self.context, "config", None),
            "_untrusted_detect_secrets_settings",
            None,
        )
        return record is None or same_baseline(
            record.operator_baseline,
            self._baseline_file_path(),
            self._require_context().source_dir,
        )

    def _apply_settings_trust(
        self, *, settings_from_baseline: bool, config_entries: Set[int]
    ) -> None:
        """Keep only what each setting's source may turn on.

        Two settings act on the scanning host rather than the scanned files, and only
        the operator's own settings may supply them (config/secret_verification_trust.py):

        * the verification filter, which sends each candidate secret, and for an AWS
          key the key pair itself, to the service that issued it;
        * a plugin or filter named by ``file://``, which the worker imports.

        resolve_config has already removed them from the settings of a config the
        operator did not write, and recorded what the operator's settings name. Here
        the same rule is applied to the settings of a baseline, which resolve_config
        never sees, and offline mode turns verification off whatever any source
        says. Only a baseline the operator named from outside the scanned tree
        sets any (one found in the tree, or named from inside it, sets none,
        ``_baseline_settings_trusted``), so the refusal for a baseline that is
        not the operator's repeats that gate's test and has no caller that
        reaches it today. The rest of the settings, the exclusions of a baseline
        named from outside the tree included, still apply, and candidates the
        filter would have dropped as rejected by their issuer are reported.

        Args:
            settings_from_baseline: The plugins and filters were loaded from the
                baseline, replacing the config's.
            config_entries: ``id()`` of the filter entries that came from the config
                rather than the baseline.
        """
        settings = self._require_config().options.scan_settings
        record = getattr(
            getattr(self.context, "config", None),
            "_untrusted_detect_secrets_settings",
            None,
        )
        notes: List[tuple] = []
        if settings_from_baseline:
            why = self._untrusted_baseline_reason(record)
            if why is not None:
                own = [
                    item for item in settings.filters_used if id(item) in config_entries
                ]
                settings.filters_used = [
                    item
                    for item in settings.filters_used
                    if id(item) not in config_entries
                ]
                removed = drop_untrusted_entries(
                    settings,
                    UntrustedDetectSecretsSettings(reason=why),
                    keep_verification=False,
                )
                settings.filters_used = settings.filters_used + own
                if removed:
                    notes.append((removed, why))
            if record is not None and not record.operator_verifies:
                settings.filters_used = [
                    item
                    for item in settings.filters_used
                    if id(item) not in config_entries
                    or not is_verification_filter(item.path)
                ]
        offline = self._scanner_offline()
        if offline:
            dropped = [
                str(item.path)
                for item in settings.filters_used
                if is_verification_filter(item.path)
            ]
            settings.filters_used = [
                item
                for item in settings.filters_used
                if not is_verification_filter(item.path)
            ]
            if dropped:
                notes.append((dropped, "ASH is running in offline mode"))
        self._verification_permitted = self._verifies(settings.filters_used)
        for removed, why in notes:
            verification = [path for path in removed if is_verification_filter(path)]
            files = [path for path in removed if path not in verification]
            if verification and not self._verification_permitted:
                line = (
                    f"Not verifying candidate secrets with their issuers: {why}. "
                    "Verification runs only online, when the operator's own ASH "
                    "config names the filter in "
                    "scanners.detect-secrets.options.scan_settings.filters_used or "
                    "names a baseline that does, outside the scanned tree and the "
                    "git checkout holding it (another checkout counts)."
                )
                # Keyed on the level it is logged at: the same text logged at
                # INFO offline is a new line when it is logged at WARNING online.
                level = logging.INFO if offline else logging.WARNING
                if self._is_new_refusal(line, level=level):
                    self._plugin_log(line, level=level)
            if files:
                line = (
                    f"Not loading the detect-secrets plugin or filter files "
                    f"{', '.join(files)}: {why}. A plugin or filter named by file is "
                    "loaded only from the operator's own ASH config, or a baseline "
                    "it names outside the scanned tree and the git checkout holding "
                    "it, and only from a file outside the scanned tree and every git "
                    "checkout."
                )
                # The text carries the file list, so it needs no entry in the key.
                if self._is_new_refusal(line, level=logging.WARNING):
                    self._plugin_log(line, level=logging.WARNING)

    @staticmethod
    def _get_baseline_exclude_patterns(
        scan_settings_dict: Dict[str, Any],
        values: Tuple[str, ...] = (),
    ) -> List[re.Pattern]:
        """Extract file exclusion regex patterns from scan settings filters.

        Looks for detect_secrets.filters.regex.should_exclude_file entries
        in the filters_used configuration and compiles their patterns.

        Args:
            scan_settings_dict: The scan settings the filters are read from.
            values: The config's environment values; a pattern that does not
                compile is quoted back in a WARNING, and the warning is
                redacted with these.

        Returns:
            List of compiled regex patterns for file exclusion.
        """
        patterns = []
        for filter_config in scan_settings_dict.get("filters_used", []):
            if filter_config.get("path") == SHOULD_EXCLUDE_FILE_FILTER:
                raw_patterns = filter_config.get("pattern", [])
                if isinstance(raw_patterns, str):
                    raw_patterns = [raw_patterns]
                elif not isinstance(raw_patterns, list):
                    # Neither a pattern nor a list of them: nothing to exclude
                    # by, and nothing to iterate.
                    ASH_LOGGER.warning(
                        "Ignoring the exclude patterns in baseline: 'pattern' is "
                        "neither a string nor a list of strings"
                    )
                    continue
                for index, p in enumerate(raw_patterns):
                    if not isinstance(p, str):
                        # re.compile raises TypeError for a number or a mapping,
                        # which re.error's handler below does not catch, so one
                        # bad entry failed the whole scan instead of being
                        # skipped like a pattern that does not compile.
                        ASH_LOGGER.warning(
                            f"Invalid exclude pattern (entry {index}) in baseline: "
                            f"it is not a string ({type(p).__name__})"
                        )
                        continue
                    try:
                        patterns.append(re.compile(p))
                    except re.error as e:
                        # re.error's own text quotes a fragment of the pattern,
                        # which whole-value redaction cannot match, so a pattern
                        # holding a configured value gets the entry index and
                        # the position only (pattern_error_text).
                        ASH_LOGGER.warning(
                            text_without_values(
                                f"Invalid exclude pattern '{p}' (entry {index}) "
                                f"in baseline: {pattern_error_text(e, p, values)}",
                                values,
                            )
                        )
        return patterns

    def _exclude_patterns_by_author(
        self, values: Tuple[str, ...] = ()
    ) -> Tuple[List[re.Pattern], List[re.Pattern]]:
        """The compiled ``should_exclude_file`` patterns, the operator's apart from the baseline's.

        Each pattern is matched against a path relative to the directory its
        author wrote it for: the operator's (the ``filters_used`` entries of the
        operator's own configuration, ``_operator_filter_ids``) against the scan
        root, the baseline's against the baseline's anchor. Matched as one set
        against the baseline's anchor, an operator's ``^tests/`` stopped matching
        under a re-anchored monorepo baseline (``service/tests/x.py``), and the
        files it excluded were scanned with no warning. An entry not recorded as
        the operator's is read as the baseline's, which is the one-anchor
        behavior for a scanner whose settings were set after it was configured.
        When the configuration was also read from the repository's own files, a
        pattern counts as the operator's only if the operator's own
        configuration names it (``_operator_authored``): the rest are read as
        the baseline's, so a committed pattern cannot take the baseline file
        itself out of the scan set.

        Returns:
            ``(operator_patterns, baseline_patterns)``.
        """
        own, others = self._exclude_filters_by_author()
        return (
            self._get_baseline_exclude_patterns({"filters_used": own}, values),
            self._get_baseline_exclude_patterns({"filters_used": others}, values),
        )

    def _exclude_filters_by_author(
        self,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """The ``filters_used`` entries as dumps, split by who wrote them.

        The first list holds the operator's (matched against the scan root), the
        second the baseline's, with an entry that holds patterns of both writers
        split into one entry for each (``_exclude_patterns_by_author`` says how
        they are told apart). The report of what a baseline lists reads the same
        split to know where a copied pattern is matched.
        """
        config = getattr(self.context, "config", None)
        from_repository = self._repository_config_record() is not None
        own: List[Dict[str, Any]] = []
        others: List[Dict[str, Any]] = []
        for item in self._require_config().options.scan_settings.filters_used:
            dump = item.model_dump(exclude_none=True)
            if id(item) not in self._operator_filter_ids:
                others.append(dump)
            elif not from_repository or dump.get("path") != SHOULD_EXCLUDE_FILE_FILTER:
                own.append(dump)
            else:
                # The configuration was also read from the repository's own
                # files, so one entry can hold patterns of both writers. Each
                # pattern the operator's configuration does not name is read
                # as the baseline's: matched at its anchor, and kept apart
                # from the baseline file it could otherwise take out of the
                # scan (``scan``).
                raw = dump.get("pattern", [])
                patterns = [raw] if isinstance(raw, str) else raw
                if not isinstance(patterns, list):
                    others.append(dump)
                    continue
                mine = [
                    pattern
                    for pattern in patterns
                    if isinstance(pattern, str)
                    and named_by_operator(FILTER_PATTERN_KEY, pattern, config)
                ]
                rest = [pattern for pattern in patterns if pattern not in mine]
                if mine:
                    own.append({**dump, "pattern": mine})
                if rest:
                    others.append({**dump, "pattern": rest})

        return own, others

    @staticmethod
    def _root_relative(path: str, root: Optional[Path]) -> str:
        """``path`` relative to ``root``, ``/``-separated, as a baseline names a file.

        detect-secrets writes a baseline from the repository's root, so its
        ``should_exclude_file`` patterns and its result keys name files
        relative to that root: ``^tests/``, ``src/settings.py``. The scan set
        and the scan paths are absolute, so a pattern or key matched against
        them as they are matched nothing when anchored, and an unanchored one
        that happened to match a directory above the checkout matched every
        file. A path that is not under ``root`` (a converted file outside the
        source directory) is returned absolute, ``/``-separated. With no root
        the path is returned as given.
        """
        if root is None:
            return path
        absolute = os.path.normpath(os.path.abspath(path))
        root_abs = os.path.normpath(os.path.abspath(root))
        try:
            relative = os.path.relpath(absolute, root_abs)
        except ValueError:
            # Another drive on Windows: there is no relative path.
            return Path(absolute).as_posix()
        if relative == os.curdir or relative == os.pardir:
            return Path(absolute).as_posix()
        if relative.startswith(os.pardir + os.sep):
            return Path(absolute).as_posix()
        return Path(relative).as_posix()

    @staticmethod
    def _apply_file_exclusions(
        files: List[str],
        exclude_patterns: List[re.Pattern],
        root: Optional[Path] = None,
        timeout: Optional[float] = None,
        source: str = "the should_exclude_file filter of scan_settings.filters_used",
    ) -> List[str]:
        """Filter out files matching any of the exclude patterns.

        Each pattern is searched in the file's path relative to ``root``
        (``_root_relative``), the form the baseline's patterns were written
        for; with no root, in the path as given.

        The patterns are the baseline's, so the scanned repository's or a
        delivered config's, and they run here before the worker and its time
        limit start. ``timeout`` is the scanner's ``scan_timeout``: the whole
        filter runs under it in a child process (``evaluated_within``,
        ``files_kept_by_patterns``), and a filter still running at the deadline
        is killed and raises ScannerError naming ``source``. None
        (``scan_timeout: null`` leaves the SCAN unbounded) still runs the
        filter in the child under the scanners' default ``scan_timeout``
        (``evaluated_within``'s ``_unbounded_ceiling``), never without a
        deadline and never inline: the pattern is the client's, and inline it
        would hold this process's interpreter lock for the whole search.

        Args:
            files: List of file paths to filter.
            exclude_patterns: Compiled regex patterns to match against.
            root: The directory the scan set was enumerated from.
            timeout: Seconds the filter may take, or None.
            source: Where the patterns came from, for the error.

        Returns:
            Filtered list of file paths.

        Raises:
            ScannerError: the filter ran past ``timeout``.
        """
        if not exclude_patterns:
            return files
        # The relative texts are computed here and the patterns cross as their
        # text and flags: the child that runs the search does nothing else.
        items = [(f, DetectSecretsScanner._root_relative(f, root)) for f in files]
        specs = [(pattern.pattern, pattern.flags) for pattern in exclude_patterns]
        return evaluated_within(timeout, source, files_kept_by_patterns, items, specs)

    @staticmethod
    def _ensure_fork_multiprocessing() -> None:
        """Ensure multiprocessing uses 'fork' start method on Linux.

        The scan itself now runs in ``utils/detect_secrets_worker.py``, which
        applies this same rule in its own process before calling scan_files; it
        cannot call this method because it must not import the plugin registry.

        detect-secrets' scan_files() uses multiprocessing.Pool internally.
        On macOS with Python 3.13+, the default start method is 'spawn',
        which causes recursive process creation (fork bomb) when called
        outside of 'if __name__ == "__main__"' guard.

        On Linux containers (CodeBuild, Docker), 'fork' is the default and
        works correctly, but we set it explicitly to be safe in case the
        default changes in future Python versions.
        """
        if sys.platform == "linux":
            try:
                multiprocessing.set_start_method("fork", force=True)
            except RuntimeError:
                # Already set — this is fine
                pass

    @staticmethod
    def _worker_command(request_file: Path, output_file: Path) -> List[str]:
        """The arguments after the interpreter that run one scan in
        ``utils/detect_secrets_worker.py``.

        Not the interpreter itself: ``python_child`` puts ASH's own first (and
        ``-P`` after it where Python has the flag), so the worker sees the same
        detect-secrets. A ``sys.executable`` here would be the second one on the
        command line, which Python reads as the script to run: it opens the
        interpreter's executable file as source and stops on its null bytes.
        A separate method so tests can substitute the worker.
        """
        return [
            "-m",
            "automated_security_helper.utils.detect_secrets_worker",
            str(request_file),
            str(output_file),
        ]

    def _worker_output_mib(self) -> int:
        """The scanner's max_worker_output_mib, or the default where the
        options do not hold a whole number from 1 to MAX_WORKER_OUTPUT_MIB (a
        config built without validation)."""
        options = getattr(self.config, "options", None)
        value = getattr(options, "max_worker_output_mib", None)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 < value <= MAX_WORKER_OUTPUT_MIB
        ):
            return DEFAULT_WORKER_OUTPUT_MIB
        return value

    def _scan_in_worker(
        self,
        *,
        baseline: Dict[str, Any] | None,
        scan_paths: List[str],
        scan_settings_dict: Dict[str, Any],
        work_dir: Path,
        scan_timeout: float | None,
        verify: bool = False,
        baseline_trusted: bool = False,
    ) -> Any:
        """Scan ``scan_paths`` in a subprocess; return the resulting collection.

        detect-secrets runs out of the ASH process so that ``--sandbox`` can wrap it:
        the spawn goes through ``run_command_with_output_handling``, the choke point
        every sandboxed scanner subprocess passes through. The worker does what this
        method used to do in-process -- load the baseline, set ``root``, scan under
        ``transient_settings`` -- except that it applies detect-secrets' swagger
        filter to each name relative to ``root``, not to the absolute name (see
        ``utils/detect_secrets_worker.py``). This method rebuilds the same
        ``SecretsCollection`` from its output, so everything downstream reads
        ``self._secrets_collection`` exactly as before.

        ``verify`` is whether this scan may send candidate secrets to their issuers.
        When it is False the worker refuses every HTTP request detect-secrets
        tries, so a filter or plugin that verifies under another name cannot
        either (see ``utils/detect_secrets_worker.py``).

        ``baseline_trusted`` is whether the baseline in use is the operator's
        (``_baseline_entries_trusted``), written into the request beside
        ``baseline``. It is the scanner's half of the request contract the
        worker reads (``utils/detect_secrets_worker.py``, its
        ``baseline_trusted`` key): the worker drops an entry a baseline it is
        handed accepted as not a secret only when the request says
        ``"baseline_trusted": true``, and absent or false means no drop. This
        scanner passes ``baseline`` as None (``scan`` applies the baseline to
        the scan's own findings itself, so the worker never loads one and a
        stale entry cannot come back as a finding), so on ASH's own requests the
        flag changes nothing in the worker; it is kept stated so a request that
        does carry a baseline, another caller's or a later shape of this one,
        cannot reach the worker with a repository's baseline read as trusted by
        default. The two halves are tested apart: the request's keys here, the
        worker's reading beside the worker.

        A worker killed at ``scan_timeout`` fails the scan: the timeout is recorded
        on the scanner (``scan_timed_out_after``) and ScannerError is raised, as the
        template scan does for a tool it killed. The in-process scan kept whatever
        it had found before the cutoff, but a killed worker's partial results are
        not recoverable, and a report built from the baseline alone would be graded
        as a clean scan.

        Raises:
            ScannerError: the worker was killed at ``scan_timeout``, failed, or
                exited 0 without writing results.
        """
        from detect_secrets.core.potential_secret import PotentialSecret

        from automated_security_helper.utils.detect_secrets_worker import (
            REFUSE_HTTP_ENV,
        )
        from automated_security_helper.utils.process_env import snapshot_environ
        from automated_security_helper.utils.subprocess_utils import (
            run_command_with_output_handling,
        )

        secrets_collection_cls, _, _ = _detect_secrets_api()
        if self._secrets_collection is None:
            raise ScannerError(
                "detect-secrets has no secrets collection to scan into; "
                "the scanner was not set up before the scan."
            )
        root = self._secrets_collection.root
        # Absolute, because the worker runs in a different working directory and
        # output_dir may be relative for a library caller.
        work_dir = Path(work_dir).absolute()
        request_file = work_dir.joinpath(WORKER_REQUEST_FILE_NAME)
        output_file = work_dir.joinpath(WORKER_OUTPUT_FILE_NAME)

        warned: List[str] = []

        def remove(name: str) -> None:
            # Removed as the start-of-scan cleanup removes these names:
            # beneath the directory without following a link
            # (unlink_beneath), and rooted at the work directory's PARENT so
            # the work directory itself is opened without following one too.
            # In a scan that parent is the scanner's results directory, the
            # registered writable root, which is the root the start-of-scan
            # cleanup uses. The finally below runs right after the sandboxed
            # process ended, the moment a process that outlived it could have
            # replaced the work directory, or a name in it, with a link (the
            # fs_guard threat model); a removal rooted at the work directory
            # would follow that link and delete these names wherever it led.
            # A refused work directory leaves the files where it points, so
            # that is said, once per run, rather than left silent.
            if unlink_beneath(work_dir.parent, (work_dir.name, name)) or warned:
                return
            warned.append(name)
            ASH_LOGGER.warning(
                text_without_values(
                    "The detect-secrets worker's exchange files were not "
                    f"removed from {work_dir}: it is a link or not a "
                    "directory, and the removal does not follow one. Remove "
                    "them where it points.",
                    self._environment_values(),
                )
            )

        # Both names go before the request is written. The output, so a stale
        # one is never read back as this run's; the request, so this run's is
        # created 0o600 rather than reusing a file a killed run left behind,
        # which open_for_write would truncate but leave at its own mode. A
        # work directory these removals refuse (a link, or not a directory)
        # ends the scan here, before anything is written: outside a sandbox
        # open_for_write follows the link, and the request (environment-derived
        # settings) and the raw findings would land where it points, where this
        # run's own removal refuses to clean them up.
        for name in (WORKER_OUTPUT_FILE_NAME, WORKER_REQUEST_FILE_NAME):
            if not unlink_beneath(work_dir.parent, (work_dir.name, name)):
                # A link there is named the way every other write below the
                # output directory names a link it refuses (OutputLinkRefused),
                # with or without a sandbox.
                link_refusal = (
                    f" {OutputLinkRefused(request_file, work_dir).strerror}."
                    if work_dir.is_symlink()
                    else ""
                )
                raise ScannerError(
                    text_without_values(
                        f"The detect-secrets worker's directory {work_dir} is "
                        "a link or not a directory, so nothing was written "
                        "through it. Replace it with a directory to scan."
                        f"{link_refusal}",
                        self._environment_values(),
                    )
                )
        # The request is written inside the try whose finally removes both
        # exchange files: a json.dump that raises part way (a settings value
        # that is not JSON-serializable) left the partly written request, the
        # scan settings included, in the results directory CI uploads.
        try:
            with open_for_write(request_file, mode=0o600) as fp:
                # Owner-only from its first instant: the settings below can hold
                # environment-derived values, and the results directory is what
                # CI uploads, so the file is CREATED 0o600 (open_for_write's
                # mode) -- permissions are checked at open, and a default-mode
                # create tightened afterwards left a window in which a local
                # reader who opened the empty file kept read access to the JSON
                # written next. fchmod only tightens a file that still existed
                # at the open (one the removal above refused, or one recreated
                # since), and that tighten is best-effort: a filesystem that
                # refuses chmod (CIFS, some FUSE mounts) costs a DEBUG line, not
                # the scan. Windows has no fchmod before 3.13, and from 3.13 it
                # only toggles the read-only bit; the file keeps the platform
                # default there.
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(fp.fileno(), 0o600)
                    except OSError as e:
                        ASH_LOGGER.debug(
                            "could not tighten an existing worker request file: "
                            f"{type(e).__name__}"
                        )
                json.dump(
                    {
                        "root": str(root),
                        "baseline": baseline,
                        "baseline_trusted": bool(baseline_trusted),
                        "settings": scan_settings_dict,
                        "paths": scan_paths,
                        "verify": verify,
                    },
                    fp,
                )
            # `python -m` puts the working directory first on sys.path, so the
            # worker starts in an empty directory of its own (and with -P where
            # Python has it) rather than in the scanned tree or the results
            # directory under it, where a `detect_secrets/` or
            # `automated_security_helper/` package would replace the real one. The
            # directory is under work_dir, which a sandboxed worker can see.
            # The worker's environment always states REFUSE_HTTP_ENV: "1" unless
            # this scan may verify, "0" when it may, never absent. The worker
            # refuses every HTTP request detect-secrets tries unless the value is
            # exactly "0", so a variable an executor or environment filter drops
            # or rewrites fails safe (findings reported unverified) instead of
            # silently allowing the requests, as a worker keyed on "1" alone did
            # for a dropped key. An inherited value of the same name is replaced,
            # never passed through. The run's environment values go to the
            # runner, so the lines it logs itself (a timeout's limit among them)
            # name an env-typed limit as its option rather than print it.
            with python_child(
                *self._worker_command(request_file, output_file), parent=work_dir
            ) as child:
                response = run_command_with_output_handling(
                    command=child.argv,
                    stdout_preference="return",
                    stderr_preference="return",
                    cwd=child.cwd,
                    env={
                        **{
                            key: value
                            for key, value in snapshot_environ().items()
                            if key != REFUSE_HTTP_ENV
                        },
                        REFUSE_HTTP_ENV: "0" if verify else "1",
                    },
                    encoding="utf-8",
                    errors="replace",
                    timeout=scan_timeout,
                    values=self._environment_values(),
                )
            if response.get("timed_out"):
                # The limit through the shared token (_timeout_limit_token),
                # the same one the base class's timeout error prints, so the
                # two messages cannot drift and an environment-derived number
                # never reaches either. The values come from the one guarded
                # read: a hook that raised or gave no usable answer cannot
                # abort this record, which loses the limit instead.
                read = guarded_values_read(self)
                if read.values is None:
                    timed_out_text = (
                        "detect-secrets scan timed out (the limit is not shown: "
                        f"the plugin's values hook {read.failure()})"
                    )
                else:
                    timed_out_text = text_without_values(
                        "detect-secrets scan timed out after "
                        f"{timeout_limit_token(scan_timeout, read.values)}",
                        read.values,
                    )
                self._plugin_log(
                    timed_out_text,
                    level=logging.WARNING,
                    append_to_stream="stderr",
                )
                # A killed worker wrote no results, so the scan fails: the timeout
                # is recorded on the scanner (scan_timed_out_after), which is how
                # the executor names it, and ScannerError is raised, as the
                # template scan does for a tool it killed. Returning None here
                # sent scan() on with the collection it already held (the
                # baseline's entries, or none) and the executor graded that
                # PASSED: a tree that was never scanned read as clean. The text
                # raised is the logged line, which carries no environment value.
                self._record_timeout(response, scan_timeout)
                # A stop that failed (timed_out with no exit code, or the
                # runner's could_not_stop key) is recorded as the base class's
                # _run_subprocess records it, so the executor and run_ash_scan
                # fail the run: the worker may still be running and can write
                # its raw findings into the results directory after cleanup.
                # Without this record the run read as a plain timeout.
                self._record_could_not_stop(response)
                raise ScannerError(
                    f"{timed_out_text}, so the worker was killed and produced no "
                    "results file. Raise scanners.detect-secrets.options.scan_timeout "
                    "if this target legitimately needs longer, or set it to null to "
                    "leave this scanner unbounded."
                )
            if response.get("post_run_error"):
                # The worker ran, and ASH then failed to record the run (the
                # runner's post_run_error, with the worker's own exit code).
                # The template scan fails such a run rather than grade the
                # results file; reading only the exit code here graded a run
                # ASH could not record as complete.
                raise ScannerError(
                    text_without_values(
                        "the detect-secrets worker ran, but ASH could not record "
                        f"the run: {response.get('error')}",
                        self._environment_values(),
                    )
                )
            if response.get("returncode") != 0 or not output_file.exists():
                detail = (response.get("stderr") or response.get("error") or "").strip()
                raise ScannerError(
                    f"detect-secrets worker exited {response.get('returncode')}"
                    + (f": {detail}" if detail else " without writing results")
                )
            # Read back without following a link at any component below the
            # writable root (read_bytes_at_most), and bounded: a process the
            # sandboxed worker left behind may have replaced the file since.
            limit_mib = self._worker_output_mib()
            limit = limit_mib << 20
            data = read_bytes_at_most(output_file, limit + 1)
            if len(data) > limit:
                # At the cap the option cannot be raised, so ignore_paths is
                # the only advice left.
                if limit_mib >= MAX_WORKER_OUTPUT_MIB:
                    raise ScannerError(
                        "The detect-secrets worker's output is larger than "
                        f"{limit_mib} MiB, the most max_worker_output_mib "
                        "allows, so none of its findings were read. Leave the "
                        "files that produce most of the findings out of the "
                        "scan with ignore_paths."
                    )
                raise ScannerError(
                    "The detect-secrets worker's output is larger than "
                    f"{limit_mib} MiB, the scanner's max_worker_output_mib, so "
                    "none of its findings were read. Raise "
                    "scanners.detect-secrets.options.max_worker_output_mib (at "
                    f"most {MAX_WORKER_OUTPUT_MIB}) with --config-overrides or a "
                    "config file outside the scanned tree, or leave the files "
                    "that produce most of the findings out of the scan with "
                    "ignore_paths."
                )
            scanned = json.loads(data)
        finally:
            # Each name on its own, as the start-of-scan cleanup removes them:
            # a refusal at one (a directory a process the worker left behind
            # put at the name, a filesystem that refuses the unlink) still
            # lets the other's removal run, and it is a warning, not an error
            # that would replace this scan's own result or exception.
            for name in (WORKER_REQUEST_FILE_NAME, WORKER_OUTPUT_FILE_NAME):
                try:
                    remove(name)
                except OSError as e:
                    ASH_LOGGER.warning(
                        text_without_values(
                            f"Could not remove the detect-secrets worker's "
                            f"{name} from {work_dir}: {error_text(e)}. Remove "
                            "it before the next scan.",
                            self._environment_values(),
                        )
                    )

        from automated_security_helper.utils.detect_secrets_worker import (
            START_COLUMN_KEY,
        )

        collection = secrets_collection_cls()
        collection.root = root
        # (file key, secret hash, type) -> the column the worker found the secret
        # at, for the SARIF region.
        self._secret_columns: Dict[tuple[str, str, str], int] = {}
        for key, secrets in scanned:
            for secret in secrets:
                loaded = PotentialSecret.load_secret_from_dict(secret)
                collection.data[key].add(loaded)
                column = secret.get(START_COLUMN_KEY)
                if isinstance(column, int) and column > 0:
                    self._secret_columns[(key, loaded.secret_hash, loaded.type)] = (
                        column
                    )
        return collection

    @staticmethod
    def build_secret_result(
        *,
        finding_type: str,
        uri: str,
        line_number: int,
        start_column: Optional[int] = None,
        suppressions: Optional[List[Any]] = None,
        config_name: str = "detect-secrets",
        tool_type: str = ScannerToolType.SECRETS.value,
    ) -> Result:
        """One SARIF result for one detect-secrets finding, value-free.

        The result-shaped half of :meth:`scan`'s reporting loop, separated so
        conformance tests can drive it over a committed worker-output capture
        (``PotentialSecret.json()`` dicts, hashed only) without a scanner
        instance, the way ``CfnGuardScanner.normalize_results`` is driven.
        Pure: no library scan runs and nothing outside the arguments is read.
        The message and snippet are synthesized from the finding's type and
        place; the secret value never enters the report.
        """
        rule_id = re.sub(pattern=r"\W+", repl="-", string=finding_type).upper()
        return Result(
            ruleId=f"SECRET-{rule_id}",
            suppressions=suppressions,
            properties=PropertyBag(
                tags=[
                    "detect-secrets",
                    "secret",
                    "security",
                    f"tool_name::{config_name}",
                    f"tool_type::{tool_type}",
                ],
            ),
            level=Level.error,
            kind=Kind.fail,
            message=Message(
                root=Message1(
                    text=f"Secret of type '{finding_type}' detected in file "
                    f"'{uri}' at line {line_number}"
                )
            ),
            locations=[
                Location(
                    id=1,
                    physicalLocation=PhysicalLocation(
                        root=PhysicalLocation2(
                            artifactLocation=ArtifactLocation(
                                uri=uri,
                            ),
                            region=Region(
                                startLine=line_number,
                                endLine=line_number,
                                startColumn=start_column,
                                snippet=ArtifactContent(
                                    text=f"Secret of type {finding_type} detected"
                                ),
                            ),
                        )
                    ),
                )
            ],
        )

    def _finding_uri(self, key: str, scan_root: Path) -> str:
        """The URI of the file detect-secrets keyed as *key*, relative to the source.

        ``SecretsCollection.scan_files`` keys one file by the name it was handed,
        which here is absolute, and two or more by ``os.path.relpath`` to ``root``.
        The URI was then ``get_shortest_name(key)``, relative to the working
        directory: run from an ancestor of the source directory, a scan set of one
        file reported ``proj/app.py`` where two files reported ``app.py``, and an
        ASH config in ``.ash/`` is a second file. Both keys are made absolute here
        and then relative to the source directory, as the path sanitizer reads
        them; a converted file outside the source directory stays absolute.
        """
        path = Path(key)
        if not path.is_absolute():
            path = Path(scan_root).absolute() / path
        path = Path(os.path.normpath(path))
        source = Path(os.path.abspath(self._require_context().source_dir))
        if path.is_relative_to(source):
            return path.relative_to(source).as_posix()
        return path.as_posix()

    def _baseline_anchor(self, scan_root: Path, target_type: TargetType) -> Path:
        """The directory the baseline's paths are relative to.

        ``detect-secrets scan`` writes a baseline from the directory it runs in,
        the repository's root, so its result keys and its ``should_exclude_file``
        patterns name files relative to that directory: ``service/app.py``,
        ``^service/tests/``. A baseline the scan FOUND in the tree whose file
        resolves into a strict ancestor of the scanned directory, the admitted
        in-tree link into the enclosing checkout (a monorepo's
        ``service/.secrets.baseline`` pointing at the checkout's own
        ``.secrets.baseline``), was written from that ancestor. Matched relative
        to the scanned subdirectory, no key met a finding and no pattern met a
        file, so the admitted link read a baseline whose entries never applied.
        Such a baseline's paths are read relative to its own directory; a
        baseline inside the scanned directory keeps the scan root.

        A baseline the OPERATOR names (``baseline_file``) keeps the scan root
        wherever its file sits, an ancestor directory included: the operator
        ran ``detect-secrets scan`` from a directory this scanner cannot know,
        and the contract pinned since the known-entries rule was written is that
        its keys and patterns are relative to the scanned directory (the file
        beside the scanned tree, keyed ``settings.py``, is the common shape). A
        first cut of this rule re-anchored such a baseline too, and its known
        candidates stopped matching.

        The anchor is spelled with the scan root's own prefix (the directory
        walked up, not the resolved path), so a scan root reached through a
        link keys the same way the scan set does. A converted-files scan keeps
        the work directory: the baseline's paths name source files, and the
        converted copies are keyed under the work directory as before.

        Only a baseline the scan HAS is anchored: a chosen file that turned out
        malformed left ``_baseline_real`` set but no document, and the anchor
        still moved to the file's directory, where it met no baseline path at
        all and moved the operator's own exclude patterns (see ``scan``).

        The walk up the spelled path is right only when every link sits ABOVE
        the baseline's directory. With a link between that directory and the
        scan root (``repo/api -> packages/api``, the baseline in ``repo``), the
        resolved gap is two levels but the spelled path is one below the
        checkout, so the walk left the checkout, no key or pattern met anything,
        and a deeper link could reach ``/``. The directory the walk lands on is
        checked against the baseline's; when it is not the same directory, the
        baseline's paths are read relative to the scan root, the shape before
        this rule, and a debug line says so.
        """
        if (
            target_type != TargetType.SOURCE
            or self._baseline_real is None
            or self._baseline_document is None
            or self._baseline_from_option
        ):
            return scan_root
        root = Path(os.path.abspath(scan_root))
        real_root = Path(os.path.realpath(root))
        baseline_dir = Path(os.path.realpath(self._baseline_real)).parent
        if baseline_dir == real_root or not real_root.is_relative_to(baseline_dir):
            return scan_root
        depth = len(real_root.parts) - len(baseline_dir.parts)
        if depth < 1 or depth > len(root.parents):
            return scan_root
        anchor = root.parents[depth - 1]
        if Path(os.path.realpath(anchor)) != baseline_dir:
            ASH_LOGGER.debug(
                "The scanned directory reaches the baseline's directory through a "
                "link below it, so the baseline's paths are read relative to the "
                "scanned directory"
            )
            return scan_root
        return anchor

    def _baseline_known(
        self, baseline: Optional[Dict[str, Any]], scan_root: Path
    ) -> Dict[Tuple[str, Any, Any], bool]:
        """The candidates the baseline marks known, each with its audit result.

        Keyed by (URI, hashed secret, type), the fields ``detect-secrets``
        compares a scanned candidate against a baseline by
        (``PotentialSecret.fields_to_compare``; line numbers change and are not
        compared). The value is whether the baseline's author audited the entry
        as a real secret (``is_secret: true``); False for one audited as a false
        positive or not audited. A baseline is the record of the findings its
        author has seen, so what "known" does to a reported candidate depends on
        that audit and on whose baseline it is (see ``scan``). Each key is the
        URI ``_finding_uri`` gives the file, anchored at ``scan_root``, which
        the caller passes as the directory the baseline's paths are relative to
        (``_baseline_anchor``), so the baseline's spelling of a path and the
        scan's meet.
        """
        known: Dict[Tuple[str, Any, Any], bool] = {}
        results = (baseline or {}).get("results")
        if not isinstance(results, dict):
            return known
        for filename, entries in results.items():
            if not isinstance(entries, list):
                continue
            uri = self._finding_uri(str(filename).replace("\\", "/"), scan_root)
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                key = (uri, entry.get("hashed_secret"), entry.get("type"))
                # Two entries for one key (one audited real, one not) read as
                # audited real: the stricter reading is the one to report.
                known[key] = known.get(key, False) or entry.get("is_secret") is True
        return known

    @staticmethod
    def _baseline_hash_echoes(document: Optional[Dict[str, Any]]) -> frozenset[str]:
        """The hashes of the ``hashed_secret`` values a baseline lists.

        detect-secrets' hex entropy detector reads each ``hashed_secret`` in a
        baseline as a high-entropy string, and its keyword detector reads it as
        the value of a key named for a secret. A finding is keyed by the hash of
        the string it found, so the finding on such a value has the hash of that
        value, whichever detector made it. A baseline scanned as an ordinary
        file reports such findings for every entry; those, and only those (a
        finding on a value the baseline does not list stays), are dropped
        (``scan``). A value that is not 40 hexadecimal digits is not a hash
        detect-secrets wrote, so its finding stays.

        A value only counts as a listed hash when it sits in a
        ``hashed_secret`` slot and nowhere else in the document. A repository
        can put a live token of the same shape in a slot, and the same token
        under any other key (``notes``, say) is then a finding like any
        other: the one finding made on it must not be taken for the entry
        read back. Whatever the slot holds that is found nowhere else cannot
        be told from a hash by its content, so it is still treated as one.
        """
        if not isinstance(document, dict):
            return frozenset()
        results = document.get("results")
        if not isinstance(results, dict):
            return frozenset()
        hex_digest = re.compile(r"[0-9a-f]{40}")
        listed: Set[str] = set()
        # Every string of the document outside the slots, keys included.
        elsewhere: List[str] = []
        pending: List[Any] = []
        for key, value in document.items():
            elsewhere.append(str(key))
            if key != "results":
                pending.append(value)
        for filename, entries in results.items():
            elsewhere.append(str(filename))
            if not isinstance(entries, list):
                pending.append(entries)
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    pending.append(entry)
                    continue
                for field, value in entry.items():
                    elsewhere.append(str(field))
                    if (
                        field == "hashed_secret"
                        and isinstance(value, str)
                        and hex_digest.fullmatch(value)
                    ):
                        listed.add(value)
                    else:
                        pending.append(value)
        while pending:
            node = pending.pop()
            if isinstance(node, str):
                elsewhere.append(node)
            elif isinstance(node, dict):
                for field, value in node.items():
                    elsewhere.append(str(field))
                    pending.append(value)
            elif isinstance(node, list):
                pending.extend(node)
        for text in elsewhere:
            if not listed:
                break
            if len(text) >= 40:
                for match in re.finditer(r"(?=([0-9a-f]{40}))", text):
                    listed.discard(match.group(1))
        return frozenset(
            hashlib.sha1(value.encode("utf-8"), usedforsecurity=False).hexdigest()
            for value in listed
        )

    def _execute_scan(self, target, target_type, global_ignore_paths):  # type: ignore[override]
        """Abstract stub — DetectSecrets overrides scan() directly; this is unreachable."""
        raise NotImplementedError(
            f"{self.__class__.__name__} overrides scan() directly."
        )

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: DetectSecretsScannerConfig | None = None,
    ) -> SarifReport | bool:
        """Execute detect-secrets scan and return results.

        Args:
            target: Path to scan

        Returns:
            SarifReport containing the scan findings and metadata

        Raises:
            ScannerError: If the scan fails or results cannot be parsed
        """
        if global_ignore_paths is None:
            global_ignore_paths = []
        # A run killed outright never reaches _scan_in_worker's finally, so its
        # worker exchange files survive in the results directory, which is what
        # CI uploads. They belong to no later run: remove them before every
        # early return -- an empty target, a failed pre-scan, missing
        # dependencies -- so this scan's upload cannot carry them. Removed
        # beneath the results directory without following a link
        # (unlink_beneath), as open_for_write refuses one on the write, so a
        # planted link cannot route the removal outside. A directory sitting at
        # a name, or any other refusal, is logged and left in place rather
        # than failing this cleanup: a scan that goes on to reach the worker
        # still fails at that directory (the write refuses it) until the
        # operator removes it, and the warning says so. A target directory that
        # is a link is refused here without a warning of its own: a scan that
        # reaches the worker refuses the same link before writing anything, and
        # its error names it.
        # Per target; see ScannerPluginBase.scan(). targets_attempted is the number
        # of files given to detect-secrets, set below; None until then (no claim).
        self.exit_code = 0
        self.targets_attempted: Optional[int] = None
        # Where this target's errors start. ``self.errors`` is the instance's,
        # appended across targets (and read whole by the executor), so the
        # converted target's invocation record carried the source target's
        # failure text as its own exitCodeDescription.
        errors_before = len(self.errors)
        for stale_worker_file in (
            WORKER_REQUEST_FILE_NAME,
            WORKER_OUTPUT_FILE_NAME,
        ):
            try:
                unlink_beneath(
                    self._require_results_dir().absolute(),
                    (target_type, stale_worker_file),
                )
            except IsADirectoryError:
                ASH_LOGGER.warning(
                    f"A directory sits at {stale_worker_file} in the "
                    f"{target_type} results directory; leaving it in place. "
                    "A scan that reaches the detect-secrets worker will fail "
                    "at it until it is removed."
                )
            except OSError as e:
                ASH_LOGGER.warning(
                    text_without_values(
                        f"Could not remove a stale {stale_worker_file} from "
                        f"the {target_type} results directory: {error_text(e)}",
                        self._environment_values(),
                    )
                )
        tool_component = ToolComponent(
            name="detect-secrets",
            version=self.tool_version,
            informationUri="https://github.com/yelp/detect-secrets",
        )
        sarif_report = SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(driver=tool_component),
                    results=[],
                    invocations=[
                        Invocation(
                            commandLine=self.command,
                            executionSuccessful=True,
                            workingDirectory=ArtifactLocation(
                                uri=get_shortest_name(input=target)
                            ),
                        )
                    ],
                )
            ],
        )
        # Check if the target directory is empty or doesn't exist
        if not target.exists() or not any(target.iterdir()):
            message = (
                f"Target directory {target} is empty or doesn't exist. Skipping scan."
            )
            self._plugin_log(
                message,
                target_type=target_type,
                level=logging.INFO,
                append_to_stream="stderr",
            )
            self._post_scan(
                target=target,
                target_type=target_type,
            )
            return sarif_report

        validated = self._pre_scan(
            target=target,
            target_type=target_type,
            config=config,
        )
        if not validated:
            self._post_scan(
                target=target,
                target_type=target_type,
            )
            return False

        if not self.dependencies_satisfied:
            self._post_scan(
                target=target,
                target_type=target_type,
            )
            return False

        # The config dumps are _pre_scan's DEBUG lines (scanner_plugin); the
        # copy this method logged repeated them with its own model_dump
        # handling, which could drift from the base class's.
        values = self._environment_values()

        try:
            secrets_collection_cls, _, _ = _detect_secrets_api()
            self._secrets_collection = secrets_collection_cls()
            # Empty until a worker scan fills it; see _scan_in_worker.
            self._secret_columns = {}
            target_results_dir = self._require_results_dir().joinpath(target_type)
            results_file = target_results_dir.joinpath("results_sarif.sarif")
            results_file.parent.mkdir(exist_ok=True, parents=True)
            self._resolve_arguments(target=target, results_file=target_results_dir)

            # The baseline is the copy _process_config_options parsed from the
            # checked path (_read_baseline); the file is never reopened, so a
            # path swapped for a link after the check is not followed. It is read
            # here, not by the worker, which may run in a sandbox that cannot see
            # a baseline outside the source tree.
            baseline_document = None
            if (
                target_type == TargetType.SOURCE
                and self._baseline_in_use()
                and self._baseline_document is not None
            ):
                baseline_document = self._baseline_document
            # The worker's collection is never seeded with the baseline's
            # entries. Seeded, it came back holding every entry under the
            # baseline's spelling of its file beside every scanned secret under
            # the scan's, so a secret still in its file was reported twice and
            # an entry whose secret had left the file was reported at a stale
            # line (at line 0 for a --slim baseline's entry, which the SARIF
            # model refuses). The scan's own findings are the one copy; what the
            # baseline knows about each is applied to it below (_baseline_known).
            # Whose baseline it is (_baseline_entries_trusted) decides whether a
            # known candidate leaves the report or stays marked, and is told to
            # the worker as ``baseline_trusted`` so its own drop of accepted
            # entries, for a request that does carry a baseline, follows the
            # same rule.
            known_entries_trusted = self._baseline_entries_trusted()
            worker_baseline = None

            # ``root`` has to be set for every scan, not only for the baseline
            # case above. SecretsCollection.scan_files() has two branches: a
            # single file goes through scan_file() and is keyed by the path it
            # was handed, but two or more files go through a multiprocessing
            # pool and are keyed by os.path.relpath(secret.filename, self.root).
            # SecretsCollection defaults ``root`` to '', and os.path.abspath('')
            # is the process working directory -- so reported finding paths
            # silently depended on where ASH happened to be invoked from, and on
            # Windows there is no relative path between two drives at all:
            # scanning a tree on D: from a process on C: raised
            # "ValueError: path is on mount 'C:', start on mount 'D:'"
            # in place of the findings.
            #
            # Anchor it to the directory the scan set is enumerated from just
            # below, which is an ancestor of every scanned file by construction,
            # so the relative path is always expressible. ``absolute()`` and not
            # ``resolve()``: the file list keeps whatever symlinked prefix it was
            # walked with, and resolving only one side of os.path.relpath() would
            # turn every key into a chain of '..' segments.
            context = self._require_context()
            scan_root = (
                self._require_work_dir()
                if target_type == TargetType.CONVERTED
                else context.source_dir
            )
            self._secrets_collection.root = Path(scan_root).absolute()
            # The directory the baseline's keys and exclude patterns are
            # relative to: the scan root, or the baseline's own directory when
            # that is an ancestor of it (a monorepo's root-level baseline read
            # through an in-tree link; see _baseline_anchor).
            baseline_anchor = self._baseline_anchor(scan_root, target_type)

            # Find all files to scan from the scan set.
            #
            # Only machine-generated lockfiles are dropped here. Hand-authored
            # dependency declarations -- requirements.txt, Pipfile,
            # environment.yml and friends -- stay in the scan set: a human types
            # those, so a credential can land in one, and this pre-filter runs
            # upstream of every other control, so anything dropped here is
            # unrecoverable by any baseline or ignore-path setting. See the
            # comment block on KNOWN_GENERATED_LOCKFILE_NAMES for why the two
            # lists must stay separate.
            #
            # ASH's own output is not tested for here: the scan set already
            # leaves it out. ASH writes its output underneath the source tree by
            # default, and the scan-set walk skips the directories ASH names as its
            # output (utils/scan_output_dirs.py), keeping only the files git tracks
            # there. Those are the repository's own files, and a repository must
            # not be able to hide one from ASH by committing it under the output
            # directory. A second test here, which left out every file under the
            # output directory, did exactly that: with the default
            # ``<source>/.ash/ash_output``, a key committed to it was not scanned.
            # The executor drops what a scanner reports in ASH's own files anyway.
            #
            # The converted branch enumerates ``work_dir``, the converters' output,
            # which is inside ``output_dir`` and is scanned whole: every regular
            # file, whatever its name. A ``*.*`` glob took only names holding a
            # dot, so an archive member named ``id_rsa``, ``credentials`` or
            # ``config``, or a ``.gz`` decompressed to a dotless name, was never
            # handed to detect-secrets.
            candidates = (
                [item for item in self._require_work_dir().rglob("*") if item.is_file()]
                if target_type == TargetType.CONVERTED
                else scan_set(
                    source=context.source_dir,
                    output=context.output_dir,
                    honor_ignore_files=honors_ignore_files(context.config),
                    run_id=getattr(context, "run_id", None),
                )
            )
            skipped_names = (
                frozenset(KNOWN_GENERATED_LOCKFILE_NAMES)
                if self._require_config().options.skip_generated_lockfiles
                else frozenset()
            )
            scannable = [
                str(item) for item in candidates if Path(item).name not in skipped_names
            ]

            # The baseline in use, under the name it was chosen by and the
            # name it resolves to. Its entries hold the hashes of the secrets
            # it records, which the entropy detectors report, and the file is
            # the record of the findings, not a finding, so the operator's
            # own baseline is left out of the scan set. A baseline the
            # repository controls is NOT: it is a file like any other, and
            # the parsed document is only what detect-secrets reads from it.
            # Left out, a repository hid anything it put in a file of that
            # name, under a key the shape check admits
            # (``{"results": {}, "notes": "<live key>"}``). The detectors'
            # reading of the hashes it lists is dropped from the findings
            # instead (_baseline_hash_echoes) whichever detector made them,
            # and nothing else on the file: a value the baseline also holds
            # outside a ``hashed_secret`` slot is not one of its echoes.
            # Only a baseline the scan has (the parsed document): a chosen
            # file that turned out malformed is not in use
            # (_process_config_options fell back to the default settings), so
            # it is scanned like any other file.
            baseline_names: Set[str] = set()
            if target_type == TargetType.SOURCE and self._baseline_document is not None:
                baseline_names = {
                    self._root_relative(str(path), scan_root)
                    for path in (self._baseline_named, self._baseline_real)
                    if path is not None
                }
                if baseline_names and known_entries_trusted:
                    scannable = [
                        item
                        for item in scannable
                        if self._root_relative(item, scan_root) not in baseline_names
                    ]
            baseline_echoes = (
                self._baseline_hash_echoes(self._baseline_document)
                if baseline_names and not known_entries_trusted
                else frozenset()
            )

            # Build the scan_settings dict for transient_settings, ensuring
            # filters_used from the baseline are included so detect-secrets
            # can apply should_exclude_file and other filters during scanning.
            scan_settings = self._require_config().options.scan_settings
            scan_settings_dict = scan_settings.model_dump(
                exclude_defaults=True, exclude_none=True, exclude_unset=True
            )
            # model_dump with exclude_defaults drops empty lists, but we need
            # filters_used to be present if the baseline defined any filters,
            # so that transient_settings -> configure_settings_from_baseline
            # actually configures them.
            if (
                len(scan_settings.filters_used) > 0
                and "filters_used" not in scan_settings_dict
            ):
                scan_settings_dict["filters_used"] = [
                    f.model_dump(exclude_none=True) for f in scan_settings.filters_used
                ]

            # Verification is decided again on the settings the worker gets, because
            # offline mode is read when it is used and the settings can change
            # after the scanner was configured. See _apply_settings_trust.
            verify = self._verifies(scan_settings_dict.get("filters_used", []))
            if verify and (self._scanner_offline() or not self._verification_permitted):
                scan_settings_dict["filters_used"] = [
                    item
                    for item in scan_settings_dict["filters_used"]
                    if not is_verification_filter(item.get("path"))
                ]
                verify = False

            # Apply exclude file patterns from baseline filters to the scan set
            # BEFORE passing files to detect-secrets. This prevents unnecessary
            # file I/O and entropy calculations on excluded files, which is
            # critical for performance on large repos (e.g. 400+ JSON test files).
            #
            # Matched against each file's path relative to the directory its
            # author wrote it for (_root_relative): the operator's patterns
            # against the scan root, the baseline's against the baseline's
            # anchor (_exclude_patterns_by_author). The filter is then left out
            # of the settings the worker gets: detect-secrets applies it to the
            # absolute path it is handed, where an anchored pattern matched
            # nothing and an unanchored one that matched a directory above the
            # checkout matched every file, and a pattern written as one string
            # was read as one pattern per character. The files it would exclude
            # are already gone from the scan set here.
            #
            # Bounded by this scanner's scan_timeout, the limit the worker's
            # own run gets: the patterns are the baseline's, and one that
            # backtracks heavily held the scan here for as long as it liked,
            # before the worker's limit ever started.
            scan_timeout = self._require_config().options.scan_timeout
            own_patterns, baseline_patterns = self._exclude_patterns_by_author(values)
            if own_patterns or baseline_patterns:
                # Each run is labeled with where its patterns came from, so a
                # timeout in the operator's own patterns is not reported as the
                # baseline's, and each run's count is its own.
                own_source = (
                    "the should_exclude_file filter of scan_settings.filters_used"
                )
                baseline_source = own_source
                if self._baseline_in_use():
                    baseline_source += (
                        f", loaded with the baseline "
                        f"{Path(self._baseline_file_path()).as_posix()}"
                    )
                # The baseline's path can be a value read from the environment,
                # and this text is quoted in the error the filter raises:
                # redacted like every other line here that names the baseline
                # (_baseline_redaction_needles).
                needles = self._baseline_redaction_needles(values)
                own_source = text_without_values(own_source, needles)
                baseline_source = text_without_values(baseline_source, needles)
                # A run with no patterns keeps every file and is not made, so
                # the filter is handed only the runs that have something to
                # match and each text it is given names where those came from.
                before_own = len(scannable)
                if own_patterns:
                    scannable = self._apply_file_exclusions(
                        scannable,
                        own_patterns,
                        scan_root,
                        timeout=scan_timeout,
                        source=own_source,
                    )
                before_baseline = len(scannable)
                if baseline_patterns:
                    # A baseline the repository controls is scanned like any
                    # other file (above), so a pattern that is not the
                    # operator's does not apply to it (a pattern of a config
                    # read from the repository's own files, or one the scanner
                    # was handed after it was configured): a committed
                    # ``^\.secrets\.baseline$`` would take it out of the scan
                    # set again. The operator's patterns still do.
                    kept_apart: Set[str] = (
                        {
                            item
                            for item in scannable
                            if self._root_relative(item, scan_root) in baseline_names
                        }
                        if baseline_names and not known_entries_trusted
                        else set()
                    )
                    kept_by_patterns = self._apply_file_exclusions(
                        [item for item in scannable if item not in kept_apart],
                        baseline_patterns,
                        baseline_anchor,
                        timeout=scan_timeout,
                        source=baseline_source,
                    )
                    if kept_apart:
                        kept_set = set(kept_by_patterns)
                        scannable = [
                            item
                            for item in scannable
                            if item in kept_apart or item in kept_set
                        ]
                    else:
                        scannable = kept_by_patterns
                for excluded_count, origin in (
                    (before_own - before_baseline, "the operator's exclude patterns"),
                    (before_baseline - len(scannable), "baseline exclude patterns"),
                ):
                    if excluded_count > 0:
                        self._plugin_log(
                            f"Excluded {excluded_count} files from detect-secrets "
                            f"scan based on {origin}",
                            level=VERBOSE_LEVEL,
                            target_type=target_type,
                        )
            if "filters_used" in scan_settings_dict:
                # ASH never hands the worker a baseline, so the filter that
                # skips the baseline by name has no job there. The filter
                # compares file names alone, so it skips every file of that
                # name in the tree, whichever file that is. Read from a file
                # the repository controls it skips whatever file the
                # repository names, the baseline (scanned above) included. An
                # operator's baseline generated in a repository names
                # ``.secrets.baseline``, and handed on it would skip the
                # scanned repository's own file of that name too, which is a
                # file like any other once another baseline is in use (the
                # operator's is already left out of the scan set above, by its
                # path). So an entry a baseline supplied is never handed,
                # whoever's baseline it is, and only an entry the operator's
                # own settings carry survives. That entry is judged by its
                # writer, because a repository's own files can have written
                # part of the configuration (_operator_authored). They are
                # kept by the file name they skip, which is what the worker
                # acts on.
                handed_names = [
                    getattr(item, "filename", None)
                    for item in scan_settings.filters_used
                    if item.path == IS_BASELINE_FILE_FILTER
                    and self._operator_authored(item)
                ]
                kept_filters = [
                    item
                    for item in scan_settings_dict["filters_used"]
                    if item.get("path") != SHOULD_EXCLUDE_FILE_FILTER
                    and (
                        item.get("path") != IS_BASELINE_FILE_FILTER
                        or item.get("filename") in handed_names
                    )
                ]
                if any(
                    item.get("path") == IS_BASELINE_FILE_FILTER
                    and item.get("filename") not in handed_names
                    for item in scan_settings_dict["filters_used"]
                ):
                    self._plugin_log(
                        "Not handing the detect-secrets worker the "
                        f"{IS_BASELINE_FILE_FILTER} filter: it came from a "
                        "baseline or a file the scanned repository controls, "
                        "not from the operator's own settings, and it would "
                        "skip files by name",
                        level=VERBOSE_LEVEL,
                        target_type=target_type,
                    )
                # What is left is handed on as written, and a name filter in it is
                # the operator's own: said once, as the baseline's report is.
                self._warn_of_name_filter(kept_filters, values)
                scan_settings_dict["filters_used"] = kept_filters

            if global_ignore_paths:
                from automated_security_helper.utils.suppression_matcher import (
                    ignore_path_matches as path_matches_pattern,
                )

                # Each path relative to the SOURCE directory, as the ignore paths
                # are written (_root_relative): a prefix cut from a resolved
                # source directory left a relative, symlinked or Windows source
                # directory's paths uncut, and then no ignore path matched. A
                # converted file keeps the source directory as its anchor too
                # (not the work directory it is scanned from): it reads
                # `.ash/ash_output/converted/x` when the output sits in the tree,
                # as it always did, so an ignore path written for the source
                # file `x` does not also drop an archive member extracted to the
                # same relative name. The baseline's patterns above are the
                # exception, written for the files the baseline names.
                ignore_root = Path(context.source_dir)
                original_count = len(scannable)
                scannable = [
                    file_path
                    for file_path in scannable
                    if not any(
                        path_matches_pattern(
                            self._root_relative(file_path, ignore_root),
                            ignore_path.path,
                        )
                        for ignore_path in global_ignore_paths
                    )
                ]
                if original_count != len(scannable):
                    ASH_LOGGER.debug(
                        f"Filtered {original_count - len(scannable)} files using global_ignore_paths"
                    )

            # Nothing to scan is SKIPPED (targets_attempted 0), not PASSED.
            self.targets_attempted = len(scannable)
            if len(scannable) == 0:
                message = f"There were no scannable files found in target '{target}'"
                self._plugin_log(
                    message,
                    target_type=target_type,
                    level=logging.INFO,
                    append_to_stream="stderr",
                )
                self._post_scan(
                    target=target,
                    target_type=target_type,
                )
                return sarif_report

            self._plugin_log(
                f"Found {len(scannable)} files in scan set to scan with detect-secrets",
                level=VERBOSE_LEVEL,
                target_type=target_type,
            )

            # Refuse to scan with no detectors rather than reporting clean.
            #
            # detect-secrets with an empty ``plugins_used`` finds nothing by
            # construction, and what it hands back is indistinguishable from a
            # genuinely clean tree everywhere ASH reports from. Measured against a
            # two-file tree holding two real secrets: exit_code 0, errors [],
            # zero SARIF results, and executionSuccessful true. detect-secrets does
            # write "No plugins to scan with!" to its own stderr, so the condition
            # is not literally unannounced -- but none of it reaches the exit code
            # or the report, which is all a CI gate reads. A configuration that
            # removes every detector has to be louder than the result it would
            # otherwise produce, so it fails the scanner instead.
            #
            # Asserted on the dict that reaches ``transient_settings`` rather than
            # on the model, because the dump above is where an empty list gets
            # dropped and it is the dict that governs the scan.
            if not scan_settings_dict.get("plugins_used"):
                raise ScannerError(
                    "detect-secrets was configured with no detect-secrets plugins, "
                    "so the scan could only report clean. Set "
                    "scanners.detect-secrets.options.scan_settings.plugins_used to "
                    "the detectors you want, or leave it unset to get the full "
                    "default plugin set."
                )

            # Refuse to hand the worker a name filter it cannot run. detect-secrets
            # applies the last ``is_baseline_file`` entry and reads its filename with
            # no default, so a last entry without one made the worker raise on the
            # first file it scanned, and the scan failed with the worker's exit
            # code. Dropping the entry instead would bring detect-secrets' default
            # filters back against what the operator wrote, so the scan stops, as it
            # did, with a message of its own. After the two checks above, so a scan
            # that has nothing to scan, or no detectors, is judged as it was.
            self._refuse_a_name_filter_without_a_filename(
                scan_settings_dict.get("filters_used", [])
            )

            # scan_files() reads each name as os.path.join(self.root, name),
            # which is only a no-op for absolute names. ``source_dir`` may be
            # relative: the CLI absolutizes it in run_ash_scan, but a library
            # caller reaches ASHScanOrchestrator directly and
            # model_post_init only coerces a str to Path -- it does not
            # anchor it -- so source_dir="./sub" arrives relative and the
            # scan set inherits that. Absolutize here: with a relative name a
            # non-empty root would send detect-secrets looking for
            # <root>/<root>/<file> and quietly find nothing.
            scan_paths = [str(Path(item).absolute()) for item in scannable]
            from automated_security_helper.config.environment_record import (
                setting_names,
            )

            # Which settings, never their values: beyond the environment-read
            # values text_without_values hides, a setting's own content (a
            # filter's pattern) does not belong in the log either.
            ASH_LOGGER.debug(
                f"Settings: {setting_names(scan_settings_dict)}", extra=NO_MARKUP
            )
            scanned = self._scan_in_worker(
                baseline=worker_baseline,
                scan_paths=scan_paths,
                scan_settings_dict=scan_settings_dict,
                work_dir=target_results_dir,
                scan_timeout=scan_timeout,
                verify=verify,
                baseline_trusted=known_entries_trusted,
            )
            if scanned is not None:
                self._secrets_collection = scanned

            self._post_scan(
                target=target,
                target_type=target_type,
            )

            # Populate the Results list with findings from the scan. Every
            # candidate the scan found is reported once, at the scan's own line;
            # nothing is reported at a line the baseline alone names. A
            # candidate the baseline holds is known (_baseline_known), and what
            # that does depends on the baseline's own audit of it:
            #
            # * an entry audited as a real secret (is_secret: true) is a
            #   confirmed secret still in the file, so it is reported as an
            #   ordinary finding, whoever's baseline lists it: a baseline
            #   records such a finding, it does not clear it;
            # * any other known candidate is the baseline's call, and whose
            #   baseline it is decides what the call may be
            #   (_baseline_entries_trusted): a baseline the operator names may
            #   DROP it from the report, as `detect-secrets scan --baseline`
            #   would; a file the scanned repository controls may only MARK it,
            #   kept in the report as suppressed with the baseline as the
            #   reason, so it is counted and can be audited, and a repository
            #   cannot hide a secret still in its files by listing the hash.
            #   Tune findings with ASH suppressions, which are reported and
            #   counted, as the gitleaks scanner says of the tree's own ignore
            #   file. The worker applies the same rule to a baseline it is
            #   handed (``baseline_trusted``).
            known = self._baseline_known(baseline_document, baseline_anchor)
            baseline_suppression: Optional[Suppression] = None
            if known and not known_entries_trusted:
                listed_in = (
                    self._baseline_named
                    if self._baseline_named is not None
                    else self._baseline_file_path()
                )
                baseline_suppression = Suppression(
                    kind=Kind1.external,
                    justification=text_without_values(
                        "(ASH) Listed in the detect-secrets baseline "
                        f"{Path(listed_in).as_posix()}, a file the scanned "
                        "repository controls; kept in the report as suppressed "
                        "rather than removed, so it is counted. Name a baseline "
                        "outside the scanned tree and the git checkout holding it "
                        "with scanners.detect-secrets.options.baseline_file in "
                        "the operator's own config to have its entries removed; "
                        "an entry the baseline audits as a real secret is "
                        "reported as a finding either way.",
                        values,
                    ),
                )
            kept_known = 0
            dropped_known = 0
            audited_real = 0
            results: List[Result] = []
            for filename, detections in self._secrets_collection.data.items():
                uri = self._finding_uri(filename, scan_root)
                for finding in detections:
                    if (
                        baseline_echoes
                        and uri in baseline_names
                        and finding.secret_hash in baseline_echoes
                    ):
                        # A detector reading a hash the baseline lists. Whatever
                        # its type: the hex detectors read the value on its own,
                        # and the keyword detector reads it as the value of the
                        # ``hashed_secret`` key. The hash of the found value is
                        # already one the baseline lists, and the value is
                        # found only in the slots (_baseline_hash_echoes).
                        continue
                    key = (uri, finding.secret_hash, finding.type)
                    is_known = key in known
                    is_real = bool(known.get(key))
                    if is_known and is_real:
                        audited_real += 1
                    elif is_known and known_entries_trusted:
                        dropped_known += 1
                        continue
                    suppressed = is_known and not is_real
                    if suppressed:
                        kept_known += 1
                    results.append(
                        self.build_secret_result(
                            finding_type=finding.type,
                            uri=uri,
                            line_number=finding.line_number,
                            # Where the secret starts, so two of one type on one
                            # line are two findings; see _scan_in_worker.
                            start_column=self._secret_columns.get(
                                (filename, finding.secret_hash, finding.type)
                            ),
                            suppressions=(
                                [baseline_suppression]
                                if suppressed and baseline_suppression is not None
                                else None
                            ),
                            config_name=self._require_config().name,
                            # The enum's value, not str(): str() of a (str, Enum)
                            # reads "ScannerToolType.SECRETS" on every Python,
                            # where the f-string this replaced gave the bare
                            # value on 3.10 and 3.11 (the project supports 3.10).
                            tool_type=str(
                                getattr(self.tool_type, "value", self.tool_type)
                                or ScannerToolType.UNKNOWN.value
                            ),
                        )
                    )
            if kept_known:
                self._plugin_log(
                    f"{kept_known} candidate(s) listed in the scanned repository's "
                    "own detect-secrets baseline are reported as suppressed, not "
                    "removed, so they are counted: only a baseline the operator "
                    "names may remove them.",
                    level=logging.INFO,
                    target_type=target_type,
                )
            if dropped_known:
                self._plugin_log(
                    f"{dropped_known} candidate(s) listed in the operator's "
                    "detect-secrets baseline left the report.",
                    level=logging.INFO,
                    target_type=target_type,
                )
            if audited_real:
                self._plugin_log(
                    f"{audited_real} candidate(s) the detect-secrets baseline audits "
                    "as real secrets (is_secret: true) are still in the scanned "
                    "files and are reported as findings: a baseline records a "
                    "confirmed secret, it does not clear it.",
                    level=logging.WARNING,
                    target_type=target_type,
                )
            sarif_tool: Tool = Tool(
                driver=ToolComponent(
                    name="detect-secrets",
                    fullName="yelp/detect-secrets",
                    organization="Yelp",
                    version=self.tool_version,
                    informationUri="https://github.com/Yelp/detect-secrets",
                    downloadUri="https://github.com/Yelp/detect-secrets",
                    rules=[],
                )
            )
            sarif_invocation: Invocation = Invocation(
                commandLine="ash-detect-secrets-scanner",
                arguments=[
                    "--target",
                    get_shortest_name(input=target),
                    "--scanner",
                ],
                startTimeUtc=self.start_time,
                endTimeUtc=self.end_time,
                executionSuccessful=True,
                exitCode=self.exit_code,
                exitCodeDescription="\n".join(self.errors[errors_before:]),
                workingDirectory=ArtifactLocation(
                    uri=get_shortest_name(input=target),
                ),
                properties=PropertyBag(
                    tool=sarif_tool,
                ),
            )
            sarif_report = SarifReport(
                version="2.1.0",
                runs=[
                    Run(
                        tool=sarif_tool,
                        invocations=[sarif_invocation],
                        results=results,
                    )
                ],
            )
            with open_for_write(results_file) as fp:
                report_str = sarif_report.model_dump_json(
                    exclude_none=True,
                    exclude_unset=True,
                )
                fp.write(report_str)

            # Set exit code to 0 when no findings are found
            if len(results) == 0:
                self.exit_code = 0

            return sarif_report

        except Exception as e:
            # The run ended, so its end is recorded as the template scan
            # records it right after its tool returns, whatever follows. Left
            # unrecorded, end_time kept the previous target's value, and the
            # executor read this target's end as before its start.
            self.end_time = datetime.now(timezone.utc)
            # Check if there are useful error details
            # The failure can name the baseline file, which can be a value the
            # config read from the environment.
            raise ScannerError(
                text_without_values(
                    f"{self.__class__.__name__} failed: {str(e)}", values
                )
            )


def _main(cwd: Path) -> SarifReport | bool:
    """Scan ``cwd`` as the module's own command line does: the source target,
    with the default config, the output under ``.ash/ash_output``."""
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.default_config import get_default_config

    output_dir = cwd.joinpath(".ash", "ash_output")
    context = PluginContext(
        source_dir=cwd,
        output_dir=output_dir,
        work_dir=output_dir.joinpath("converted"),
        config=get_default_config(),
    )
    scanner = DetectSecretsScanner(context=context)
    return scanner.scan(target=cwd, target_type=TargetType.SOURCE)


if __name__ == "__main__":
    # Built with a plugin context and scanned as the source target: the
    # scanner takes no source_dir or output_dir of its own, and scan() needs
    # the target type, so the previous form raised on every run.
    _main(Path.cwd())
