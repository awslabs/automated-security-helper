# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""GuardDog: malicious-package heuristics for the packages in a repository.

GuardDog (https://github.com/DataDog/guarddog, Apache-2.0) runs YARA rules that
look for the shapes malicious packages take -- an install hook that downloads and
executes, ``exec`` of a base64-decoded payload, exfiltration to a raw IP -- and
correlates them into "risks" with a severity.

What ASH runs
-------------
``guarddog <ecosystem> scan <dir>`` once per package root ASH finds in the
target, for each enabled ecosystem. A package root is a directory holding one of
that ecosystem's manifests (``_PACKAGE_MANIFESTS``). This is GuardDog's local
source mode: it reads files and needs no network.

``guarddog <ecosystem> verify <manifest>`` is GuardDog's dependency mode: it
downloads every dependency the manifest names from its registry and scans each
one. It needs the network, can take a long time, and is therefore off unless
``options.verify`` is true. Under ``ASH_OFFLINE`` it is not attempted: each
manifest it would have read is a failed target, and the scanner reports ERROR
naming the reason. It is also bounded by ``options.verify_timeout``.

Why ASH stages each package root before scanning it
---------------------------------------------------
GuardDog walks the whole directory it is given, with no exclusion option: a root
``package.json`` would have it read every file under ``node_modules/``, once per
rule. So ASH builds a staging tree per package root holding only the files ASH
would scan -- the scan set (``.gitignore``, ``.ignore``), less
``KNOWN_IGNORE_PATHS``, ``global_settings.ignore_paths``,
``options.excluded_paths``, ASH's output directory and any nested package root of
the same ecosystem (scanned on its own). Files are copied, never hard-linked: a
hard link shares its inode with the source file, and the temporary directory is
often on another filesystem. Symlinks are never staged, which keeps GuardDog from
reading anything outside the target. The staging tree is removed after the scan.

Where the staging tree lives
----------------------------
Outside the scanned directory and outside ASH's output directory, in a new
directory under the system temporary directory. ASH writes its output inside the
scanned tree by default (``.ash/ash_output``), and trivy-repo walks that tree
while GuardDog runs: a staging tree under the output directory was walked too,
and when the scan finished and removed it, a file trivy had listed was gone and
trivy exited on the walk error (``unable to filter filesystem: walk error ... no
such file or directory``), which the scan reported as trivy-repo ERROR.

A sandboxed GuardDog cannot read the system temporary directory, so under an
active sandbox scope the staging tree is granted as the scope's scan target, which
is read-only and nothing else (snyk-code grants its copy the same way). When the
temporary directory is itself inside the scanned or the output directory, the
staging tree goes in the scanner's results directory, where a sandboxed GuardDog
can read it, and that is logged.

Why the result is converted from JSON rather than read as SARIF
---------------------------------------------------------------
GuardDog 3.x offers ``--output-format sarif`` only for ``verify``; ``scan``
offers JSON alone. Its SARIF also gives every rule the same level ("warning"),
which carries no severity at all. The JSON carries GuardDog's own risk
correlation, so both modes are read as JSON and converted here; the severity
mapping is ``_risk_severity`` and the table in the plugin docs.

How ``options.max_hits`` changes GuardDog's per-rule hit limit
--------------------------------------------------------------
GuardDog stops evaluating a source-code rule after the number of hits in the
``max_hits`` field of that rule's YARA metadata (1, 3 or 5 at the pinned version),
counted across the package root it was given, and forms at most that many risks
from the rule per file. It reads the field from the rule files bundled in its own
package and offers no flag, environment variable or rules directory to change it.
So when ``options.max_hits`` is set, ASH does not run the ``guarddog`` executable:
it runs ``_HIT_LIMIT_BOOTSTRAP`` with ``python -c`` in GuardDog's own interpreter,
which sets ``max_hits`` on the rule objects GuardDog loaded
(``guarddog.analyzer.sourcecode.SOURCECODE_RULES``) and then calls GuardDog's CLI
entry point with the same arguments ASH would have given ``guarddog``. Through uv
that is ``uv tool run --from <the scan's requirement> python``, the environment
the scan's ``guarddog`` would run in; on a direct route, the interpreter beside, or
named by, the ``guarddog`` executable; on the uv route while uv's availability
check says no, the target is not run, as no uv run of the scan is. A GuardDog whose
rules carry no ``max_hits`` makes the bootstrap exit 3 with an ``ERROR:`` line, and
one without those modules exits on the import error; either is a failed target,
never a run with GuardDog's own limits.

Lowering a limit hides matches, so a value below a rule's own limit applies to it
only when the operator set it (``set_by_operator``); from a config in the scanned
tree or from an MCP client the value can only raise limits. 0 removes them.

Rejected: editing the installed rule files, which would change a tool install
other scans share; re-running GuardDog without the files it already reported,
which cannot find the matches past the limit inside one file; and one invocation
per file, which still stops at the limit within that file and starts GuardDog
once for every file in the package.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
    Iterable,
    List,
    Literal,
    Tuple,
)

from pydantic import AnyUrl, Field, field_validator, model_validator

from automated_security_helper.base.options import (
    ScannerOptionsBase,
    tool_version_constraint,
)
from automated_security_helper.base.plugin_base import CustomCommand
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.models.vocab import Severity, TargetType
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.base.uv_tool_mixin import (
    _UV_ABSENT,
    _record_direct_route_version,
    _restore_uv_route,
    _uv_available,
    _uv_unavailable,
    guarded_values_read,
    is_uv_form,
    tool_name,
)
from automated_security_helper.core.constants import KNOWN_IGNORE_PATHS
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.schemas.sarif_schema_model import (
    ArtifactLocation,
    Invocation,
    Level,
    MultiformatMessageString,
    PropertyBag,
    ReportingDescriptor,
    Result,
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)
from automated_security_helper.utils.config_trust import set_by_operator
from automated_security_helper.utils.get_shortest_name import get_shortest_name
from automated_security_helper.utils.output_excerpt import tool_output_excerpt
from automated_security_helper.utils.package_identity import identity_properties
from automated_security_helper.utils.pre_installed_tool import (
    ToolInstallStatus,
    build_requirement,
    find_tool_interpreter,
    only_the_constraint_falls_short,
    verify_pre_installed_tool,
)
from automated_security_helper.utils.sandbox.fs_guard import open_for_write
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.sandbox.scope import (
    SandboxScope,
    active_scope,
    sandbox_scope,
)
from automated_security_helper.utils.uv_tool_runner import (
    UVToolRunnerError,
    checked_requirement,
    find_executable,
    find_uv_or_none,
    get_uv_tool_command,
    get_uv_tool_runner,
    shown_uv_output,
)
from automated_security_helper.utils.process_env import snapshot_environ

#: The GuardDog release this parser was written and tested against. Exact rather
#: than a range on purpose: the JSON this module reads is not a documented,
#: versioned format, and 3.x has reshaped it between minor releases (3.0 removed
#: SARIF from ``scan``; 3.1 added ``risks``). ``options.tool_version`` overrides it.
GUARDDOG_DEFAULT_VERSION_CONSTRAINT = "==3.2.0"

_COMMAND = "guarddog"

GuardDogEcosystem = Literal["pypi", "npm", "go", "github_action", "rubygems", "crates"]

#: Every ecosystem ASH can drive at the pinned GuardDog version, in CLI spelling.
#: GuardDog's ``extension`` ecosystem (editor extensions) is not offered: its
#: manifest is an ordinary package.json and cannot be told apart from npm's.
GUARDDOG_ECOSYSTEMS: Tuple[GuardDogEcosystem, ...] = (
    "pypi",
    "npm",
    "go",
    "github_action",
    "rubygems",
    "crates",
)

#: Files that make a directory a package root, per ecosystem, for ``scan``.
_PACKAGE_MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "pypi": ("setup.py", "setup.cfg", "pyproject.toml"),
    "npm": ("package.json",),
    "go": ("go.mod",),
    "github_action": ("action.yml", "action.yaml"),
    "rubygems": (),  # any *.gemspec, see _is_package_manifest
    "crates": ("Cargo.toml",),
}

#: The dependency manifests each ecosystem's ``verify`` reads, matching the
#: ``find_requirements`` of GuardDog's project scanners at the pinned version.
_PYPI_REQUIREMENTS = re.compile(r"^requirements(-dev)?\.txt$", re.IGNORECASE)
_VERIFY_MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "npm": ("package.json",),
    "go": ("go.mod",),
    "rubygems": ("Gemfile.lock",),
    "crates": ("Cargo.lock",),
}

#: GuardDog's metadata rules at the pinned version (``analyzer/metadata``). They
#: read registry metadata, which a local ``scan`` of a directory does not have, so a
#: ``rules`` selection made only of these checks nothing there. Used for a warning.
_METADATA_ONLY_HINT = frozenset(
    {
        "bundled_binary",
        "deceptive_author",
        "direct_url_dependency",
        "metadata_mismatch",
        "potentially_compromised_email_domain",
        "provenance_regression",
        "repository_integrity_mismatch",
        "risky_new_dependency",
        "typosquatting",
        "unclaimed_maintainer_email_domain",
    }
)

#: Rule names as GuardDog spells them. Checked before they reach argv so a
#: configured value can never be read as an option (``--metadata=...``).
_RULE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

#: GuardDog's own wording when its kernel sandbox (nono) cannot be applied.
_SANDBOX_UNAVAILABLE_MARKER = "Kernel-level sandbox is not available"

#: ASH's backend for macOS. GuardDog's sandbox on macOS is Seatbelt, and Seatbelt
#: refuses a second ``sandbox_init`` in a process that is already confined (the
#: sandbox log reads ``forbidden-sandbox-reinit``; GuardDog reports ``Sandbox
#: initialization failed: Operation not permitted`` and scans nothing). Under this
#: backend ASH's own sandbox is the one in force.
_SEATBELT_BACKEND = "sandbox-exec"


def _inside_seatbelt_sandbox() -> bool:
    """True when this spawn runs under ASH's sandbox-exec sandbox."""
    backend = getattr(active_scope(), "backend", None)
    return getattr(backend, "name", None) == _SEATBELT_BACKEND


#: GuardDog's stderr prefix for an error it logged and then carried on past --
#: notably a registry lookup that failed during ``verify``, after which it prints
#: ``[]`` and exits 0, which would otherwise read as "no dependencies, no findings".
_GUARDDOG_ERROR_LINE = re.compile(r"^ERROR:", re.MULTILINE)

_SEVERITY_LEVELS = {
    Severity.HIGH.value: Level.error.value,
    Severity.MEDIUM.value: Level.warning.value,
    Severity.LOW.value: Level.note.value,
    Severity.INFO.value: Level.none.value,
}

#: Run as ``python -c _HIT_LIMIT_BOOTSTRAP <limit> <set|raise> <guarddog args>`` in
#: GuardDog's own interpreter when ``options.max_hits`` is set; see "How
#: ``options.max_hits`` changes GuardDog's per-rule hit limit" above. ``set`` gives
#: every rule ``<limit>``; ``raise`` only raises a rule's own limit to it. A limit of
#: 0 removes every limit (GuardDog's ``None``). Python 3.10 syntax, the oldest
#: interpreter GuardDog is installed into (the ``runtime_compat`` row of
#: ``GuardDogScanner.operational_facets``).
_HIT_LIMIT_BOOTSTRAP = """\
import sys

limit, mode, args = int(sys.argv[1]), sys.argv[2], sys.argv[3:]
from guarddog.analyzer import sourcecode

rules = getattr(sourcecode, "SOURCECODE_RULES", None)
if not rules or not all(hasattr(rule, "max_hits") for rule in rules):
    sys.stderr.write(
        "ERROR: options.max_hits cannot be applied: this GuardDog has no per-rule "
        "max_hits in guarddog.analyzer.sourcecode.SOURCECODE_RULES\\n"
    )
    sys.exit(3)
for rule in rules:
    if limit == 0:
        rule.max_hits = None
    elif mode == "set" or (rule.max_hits is not None and rule.max_hits < limit):
        rule.max_hits = limit
from guarddog.cli import cli

sys.argv = ["guarddog", *args]
sys.exit(cli())
"""


def _risk_severity(value: Any) -> str:
    """ASH severity for a GuardDog risk severity (``high``/``medium``/``low``).

    GuardDog derives a risk's severity from the matching threat rule's own
    ``severity`` metadata, lowered one band when the capability it was paired
    with sits in another file and two bands when it is in another category. That
    is GuardDog's judgment of how bad the correlated finding is, so it is used
    one-to-one. An unrecognized value is MEDIUM: it is still a correlated risk,
    and reporting it below the default threshold would hide it.
    """
    text = str(value or "").strip().lower()
    return {
        "high": Severity.HIGH.value,
        "medium": Severity.MEDIUM.value,
        "low": Severity.LOW.value,
    }.get(text, Severity.MEDIUM.value)


def _is_package_manifest(ecosystem: str, filename: str) -> bool:
    if ecosystem == "rubygems":
        return filename.endswith(".gemspec")
    return filename in _PACKAGE_MANIFESTS.get(ecosystem, ())


def _is_verify_manifest(ecosystem: str, rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    if ecosystem == "pypi":
        return bool(_PYPI_REQUIREMENTS.match(name))
    if ecosystem == "github_action":
        parent = rel_posix.rsplit("/", 1)[0] if "/" in rel_posix else ""
        return (
            parent == ".github/workflows" or parent.endswith("/.github/workflows")
        ) and name.endswith((".yml", ".yaml"))
    return name in _VERIFY_MANIFESTS.get(ecosystem, ())


def _split_location(location: Any) -> Tuple[str | None, int | None]:
    """``"pkg/setup.py:16"`` -> ``("pkg/setup.py", 16)``; tolerant of a bare path."""
    if not isinstance(location, str) or not location:
        return None, None
    path, sep, line = location.rpartition(":")
    if sep and line.isdigit():
        return path, int(line)
    return location, None


def _fingerprint(*parts: Any) -> str:
    return hashlib.sha256(
        "\x1f".join(str(p) for p in parts).encode("utf-8")
    ).hexdigest()


class GuardDogScannerConfigOptions(ScannerOptionsBase):
    ecosystems: Annotated[
        List[GuardDogEcosystem],
        Field(
            description=(
                "GuardDog ecosystems to scan. ASH scans every package root of each "
                "ecosystem it finds: pypi (setup.py, setup.cfg, pyproject.toml), npm "
                "(package.json), go (go.mod), github_action (action.yml, action.yaml), "
                "rubygems (*.gemspec) and crates (Cargo.toml)."
            )
        ),
    ] = list(GUARDDOG_ECOSYSTEMS)
    verify: Annotated[
        bool,
        Field(
            description=(
                "Also run `guarddog <ecosystem> verify` on dependency manifests "
                "(requirements.txt, package.json, go.mod, Gemfile.lock, Cargo.lock, "
                "GitHub workflow files). This downloads every dependency from its "
                "registry and needs network access; with ASH_OFFLINE set the scanner "
                "reports ERROR instead of attempting it."
            )
        ),
    ] = False
    verify_timeout: Annotated[
        int,
        Field(
            description=(
                "Seconds to allow one `guarddog verify` invocation (one manifest) "
                "before it is killed and reported as a failed target."
            ),
            ge=1,
        ),
    ] = 600
    verify_parallelism: Annotated[
        int,
        Field(
            description=(
                "Dependencies `guarddog verify` downloads concurrently "
                "(GUARDDOG_PARALLELISM). GuardDog's own default is the CPU count."
            ),
            ge=1,
            le=64,
        ),
    ] = 8
    sandbox: Annotated[
        Literal["auto", "required", "disabled"],
        Field(
            description=(
                "GuardDog's kernel sandbox for `scan` (nono: Landlock on Linux, "
                "Seatbelt on macOS), which blocks network access and limits reads to "
                "the scanned directory. `auto` uses it where the platform supports it "
                "and otherwise scans without it, logging a warning; `required` reports "
                "ERROR where it is unavailable; `disabled` never uses it."
            )
        ),
    ] = "auto"
    rules: Annotated[
        List[str],
        Field(
            description=(
                "Run only these GuardDog rules (`guarddog --rules`). Cannot be "
                "combined with exclude_rules. Empty runs every rule."
            )
        ),
    ] = []
    exclude_rules: Annotated[
        List[str],
        Field(description="GuardDog rules to skip (`guarddog --exclude-rules`)."),
    ] = []
    include_capabilities: Annotated[
        bool,
        Field(
            description=(
                "Also report every GuardDog capability match (capability-* rules, "
                "e.g. 'spawns a process') at INFO severity, including one a risk also "
                "used: GuardDog's JSON names the capability rule a risk used, not "
                "which match. They are context rather than findings: ordinary code "
                "matches them."
            )
        ),
    ] = False
    excluded_paths: Annotated[
        List[IgnorePathWithReason],
        Field(
            description=(
                "Paths (globs relative to the source directory) to leave out of the "
                "files GuardDog is given."
            )
        ),
    ] = []
    max_hits: Annotated[
        int | None,
        Field(
            description=(
                "Hits each GuardDog source-code rule may report in one package root "
                "(or one dependency, under verify) before GuardDog stops evaluating "
                "it. Unset keeps GuardDog's own limit for each rule (1, 3 or 5 in "
                "GuardDog 3.2.0); 0 removes every limit. Set in a config in the "
                "scanned tree or by an MCP client, it only raises limits: a rule "
                "whose own limit is higher keeps it."
            ),
            ge=0,
        ),
    ] = None
    tool_version: Annotated[
        str | None,
        tool_version_constraint("scanners.guarddog.options.tool_version"),
        Field(
            description=(
                "Version constraint for guarddog installation, in pip requirement "
                "syntax. Leave unset to use the scanner's own default constraint, "
                "which is the GuardDog release the result parser is tested against. "
                "A value that is not a version constraint is ignored with a warning."
            )
        ),
    ] = None
    install_timeout: Annotated[
        int,
        Field(description="Timeout in seconds for tool installation"),
    ] = 300

    @field_validator("rules", "exclude_rules")
    @classmethod
    def _rule_names_are_names(cls, value: List[str]) -> List[str]:
        for item in value:
            if not isinstance(item, str) or not _RULE_NAME.match(item):
                raise ValueError(
                    f"{item!r} is not a GuardDog rule name: expected lowercase "
                    "letters, digits, '-' and '_', for example "
                    "'threat-runtime-obfuscation-base64exec'"
                )
        return value

    @model_validator(mode="after")
    def _rules_xor_exclude_rules(self) -> "GuardDogScannerConfigOptions":
        if self.rules and self.exclude_rules:
            raise ValueError(
                "rules and exclude_rules cannot both be set: GuardDog rejects "
                "--rules together with --exclude-rules"
            )
        return self


class GuardDogScannerConfig(ScannerPluginConfigBase):
    name: Literal["guarddog"] = "guarddog"
    enabled: bool = True
    options: Annotated[
        GuardDogScannerConfigOptions, Field(description="Configure GuardDog scanner")
    ] = GuardDogScannerConfigOptions()


@dataclass
class _Target:
    """One GuardDog invocation: a package root to scan or a manifest to verify."""

    mode: Literal["scan", "verify"]
    ecosystem: str
    path: Path  # package root (scan) or manifest file (verify), absolute
    label: str  # path relative to the source dir, for messages and URIs


@dataclass
class _Converted:
    results: List[Result] = field(default_factory=list)
    rules: Dict[str, ReportingDescriptor] = field(default_factory=dict)
    #: Per result, in the same order: the identity used to report a finding
    #: once across invocations, and its ASH severity. Kept beside the SARIF
    #: model rather than read back out of it, where every field is optional.
    keys: List[Tuple[Any, ...]] = field(default_factory=list)
    severities: List[str] = field(default_factory=list)

    def take(self, made: "Tuple[Result, Tuple[Any, ...], str]") -> None:
        result, key, severity = made
        self.results.append(result)
        self.keys.append(key)
        self.severities.append(severity)


def _rule_descriptor(rule_id: str, description: str | None) -> ReportingDescriptor:
    text = description or f"GuardDog rule {rule_id}"
    # Built by keyword, as the other scanners build their SARIF driver and rules:
    # the values are GuardDog's own rule ids and texts, not input from a config or
    # a results file, so this is not a model validated on its own.
    return ReportingDescriptor(
        id=rule_id,
        name=rule_id,
        shortDescription=MultiformatMessageString(text=text),
        fullDescription=MultiformatMessageString(text=text),
        helpUri=AnyUrl("https://github.com/DataDog/guarddog#heuristics"),
        properties=PropertyBag(tags=["guarddog", "malicious-package"]),
    )


def _make_result(
    *,
    rule_id: str,
    severity: str,
    message: str,
    uri: str,
    line: int | None,
    snippet: str | None,
    extra_properties: Dict[str, Any],
    fingerprint_parts: Iterable[Any],
) -> Tuple[Result, Tuple[Any, ...], str]:
    """A SARIF result, its de-duplication key and its ASH severity."""
    physical: Dict[str, Any] = {"artifactLocation": {"uri": uri}}
    if line is not None and line > 0:
        region: Dict[str, Any] = {"startLine": line}
        if snippet:
            region["snippet"] = {"text": snippet}
        physical["region"] = region
    result = Result.model_validate(
        {
            "ruleId": rule_id,
            "level": _SEVERITY_LEVELS[severity],
            "message": {"text": message},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"guarddog/v1": _fingerprint(*fingerprint_parts)},
            "properties": {"issue_severity": severity, **extra_properties},
        }
    )
    key = (
        rule_id,
        uri,
        line,
        snippet,
        extra_properties.get("package_name"),
        extra_properties.get("package_version"),
    )
    return result, key, severity


def convert_guarddog_scan_result(
    document: Dict[str, Any],
    *,
    uri_prefix: str,
    ecosystem: str,
    include_capabilities: bool = False,
    dependency: Tuple[str, str | None] | None = None,
    manifest_uri: str | None = None,
    manifest_line: int | None = None,
) -> _Converted:
    """Convert one GuardDog ``scan`` JSON document into SARIF results.

    ``document`` is what ``guarddog <eco> scan <dir> --output-format json``
    prints, or one entry's ``result`` from ``verify``. Locations GuardDog
    reports are relative to the directory it scanned; ``uri_prefix`` (a posix
    path relative to the source directory, ``""`` for the source directory
    itself) is prepended to place them in the repository.

    For a ``verify`` entry, ``dependency`` is ``(name, version)`` and the
    finding is located on the manifest line that declares it
    (``manifest_uri``/``manifest_line``): the file GuardDog matched lives in
    the downloaded package, not in the repository, so it goes in the message.

    Severity, in order of precedence:

    1. A source-code match GuardDog correlated into a risk takes the risk's
       severity (``_risk_severity``).
    2. A ``threat-*`` match GuardDog did not correlate is LOW. GuardDog found the
       pattern but its own engine did not treat it as a risk.
    3. A metadata rule (typosquatting, compromised maintainer domain, ...) that
       fired is MEDIUM. GuardDog gives those no severity.
    4. Every ``capability-*`` match is INFO, and only reported when
       ``include_capabilities`` is set, including one a risk also used: GuardDog's
       JSON names the capability rule a risk used, not which match.
    """
    out = _Converted()
    results_by_rule = document.get("results") or {}
    if not isinstance(results_by_rule, dict):
        results_by_rule = {}

    def place(rel: str | None) -> str:
        rel = (rel or "").replace("\\", "/").lstrip("/")
        if not uri_prefix:
            return rel
        return f"{uri_prefix.rstrip('/')}/{rel}" if rel else uri_prefix

    dep_props: Dict[str, Any] = {"guarddog_ecosystem": ecosystem}
    dep_text = ""
    if dependency is not None:
        dep_name, dep_version = dependency
        dep_props.update(identity_properties(dep_name, dep_version, None))
        dep_text = f"Dependency {dep_name}{f' {dep_version}' if dep_version else ''}: "

    def location_for(file_rel: str | None, line: int | None) -> Tuple[str, int | None]:
        if dependency is not None and manifest_uri is not None:
            return manifest_uri, manifest_line
        return place(file_rel), line

    def where(file_rel: str | None, line: int | None) -> str:
        if dependency is None or not file_rel:
            return ""
        return f" (in the package's {file_rel}{f':{line}' if line else ''})"

    consumed: set[tuple[Any, Any, Any]] = set()

    # 1. Risks: correlated threat (+ capability) pairs, with GuardDog's severity.
    for risk in document.get("risks") or []:
        if not isinstance(risk, dict):
            continue
        rule_id = str(risk.get("threat_rule") or risk.get("name") or "guarddog-risk")
        file_rel, line = _split_location(risk.get("threat_location"))
        if file_rel is None:
            file_rel = risk.get("file_path")
        severity = _risk_severity(risk.get("severity"))
        description = risk.get("threat_description") or None
        out.rules.setdefault(rule_id, _rule_descriptor(rule_id, description))
        capability = risk.get("capability_rule")
        tactics = [t for t in risk.get("mitre_tactics") or [] if isinstance(t, str)]
        text = f"{dep_text}{description or rule_id}{where(file_rel, line)}"
        if capability:
            text += f"; correlated with capability {capability}"
        if tactics:
            text += f". MITRE ATT&CK tactics: {', '.join(tactics)}"
        uri, out_line = location_for(file_rel, line)
        out.take(
            _make_result(
                rule_id=rule_id,
                severity=severity,
                message=text,
                uri=uri,
                line=out_line,
                snippet=risk.get("threat_code") or None,
                extra_properties={
                    **dep_props,
                    "guarddog_risk": risk.get("name"),
                    "guarddog_risk_severity": risk.get("severity"),
                    "guarddog_capability_rule": capability,
                    "guarddog_match": risk.get("threat_match"),
                    "mitre_tactics": tactics,
                },
                fingerprint_parts=(
                    rule_id,
                    uri,
                    out_line,
                    file_rel,
                    line,
                    risk.get("threat_match"),
                ),
            )
        )
        consumed.add((rule_id, risk.get("threat_location"), risk.get("threat_code")))

    # 2-4. Matches GuardDog's risk engine did not use, and metadata rules.
    for rule_id, hits in sorted(results_by_rule.items()):
        if not hits:
            continue
        if isinstance(hits, str):
            # A metadata rule: GuardDog reports its finding as one message.
            out.rules.setdefault(rule_id, _rule_descriptor(rule_id, None))
            uri, out_line = location_for(None, None)
            if dependency is None:
                uri, out_line = manifest_uri or place(None), manifest_line
            out.take(
                _make_result(
                    rule_id=rule_id,
                    severity=Severity.MEDIUM.value,
                    message=f"{dep_text}{hits}",
                    uri=uri,
                    line=out_line,
                    snippet=None,
                    extra_properties=dep_props,
                    fingerprint_parts=(rule_id, uri, out_line, hits),
                )
            )
            continue
        if isinstance(hits, dict):
            # Metadata rules that did not fire come back as {} or null; anything
            # else in dict form is not a shape this version emits.
            continue
        if not isinstance(hits, list):
            continue
        is_capability = rule_id.startswith("capability-")
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            file_rel, line = _split_location(hit.get("location"))
            if is_capability:
                if not include_capabilities:
                    continue
                severity = Severity.INFO.value
            else:
                if (rule_id, hit.get("location"), hit.get("code")) in consumed:
                    continue
                severity = Severity.LOW.value
            message = hit.get("message") or rule_id
            out.rules.setdefault(rule_id, _rule_descriptor(rule_id, message))
            qualifier = (
                " (capability)"
                if is_capability
                else " (not correlated into a risk by GuardDog)"
            )
            uri, out_line = location_for(file_rel, line)
            out.take(
                _make_result(
                    rule_id=rule_id,
                    severity=severity,
                    message=f"{dep_text}{message}{where(file_rel, line)}{qualifier}",
                    uri=uri,
                    line=out_line,
                    snippet=hit.get("code") or None,
                    extra_properties={**dep_props, "guarddog_match": hit.get("match")},
                    fingerprint_parts=(
                        rule_id,
                        uri,
                        out_line,
                        file_rel,
                        line,
                        hit.get("match"),
                    ),
                )
            )
    return out


def guarddog_errors(document: Dict[str, Any]) -> Dict[str, str]:
    """The per-rule or per-step errors GuardDog recorded in one result document."""
    errors = document.get("errors") or {}
    if not isinstance(errors, dict):
        return {"guarddog": str(errors)}
    return {str(k): str(v) for k, v in errors.items() if v}


def manifest_line_for(manifest_text: str, dependency: str) -> int | None:
    """The first line of a manifest that names ``dependency``, or None.

    GuardDog's JSON for ``verify`` does not say where a dependency is declared.
    The first line containing the name as a whole token is close enough to land
    a finding on the right entry for every manifest format GuardDog reads.
    """
    if not dependency:
        return None
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_.\-/@]){re.escape(dependency)}(?![A-Za-z0-9_\-])",
        re.IGNORECASE,
    )
    for index, text in enumerate(manifest_text.splitlines(), start=1):
        if pattern.search(text):
            return index
    return None


@ash_scanner_plugin
class GuardDogScanner(ScannerPluginBase[GuardDogScannerConfig]):
    """Malicious-package heuristics (GuardDog) over the packages in the target."""

    #: Local ``scan`` is offline: the YARA rules ship inside the GuardDog
    #: package. ``verify`` needs the network and is refused under ASH_OFFLINE.
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

    #: The facets register row (base/scanner_facets.py). Declaration only: no
    #: behavior changes. GuardDog's output is its own JSON (fixtures in
    #: tests/test_data/scanners/guarddog/captured), converted to SARIF by this
    #: adapter, so the native fields name that JSON.
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='risks[] "threat_rule" for a correlated risk, else the '
            '"results" key (the heuristic name, e.g. '
            "threat-process-download-exec)",
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field='risks[] "severity" (high/medium/low), mapped one to '
            "one by _risk_severity",
            reason="the results that GuardDog's risk engine did not correlate "
            "carry no native severity, so the adapter fixes them by class: "
            "LOW for an uncorrelated threat match, MEDIUM for a metadata "
            "rule, INFO for a capability match",
        ),
        file_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field='risks[] "threat_location" or match "location" file '
            "part (e.g. setup.py:16)",
        ),
        line_range=FacetDecl(
            state=FacetState.MAPPED,
            native_field='risks[] "threat_location" or match "location" line part',
        ),
        column=FacetDecl(
            state=FacetState.NA,
            reason="GuardDog locations are file:line only",
        ),
        message=FacetDecl(
            state=FacetState.MAPPED,
            native_field='risks[] "threat_description" or match "message", '
            "assembled with the rule, the location and the correlated "
            "capability into the result text by the adapter",
        ),
        resource_id=FacetDecl(
            state=FacetState.NA,
            reason="findings name a package and a file:line inside it, not a "
            "deployable resource; package identity is declared under the "
            "package facets",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="findings name a package and a file:line inside it, not a "
            "deployable resource",
        ),
        package_name=FacetDecl(
            state=FacetState.MAPPED,
            native_field="the verified requirement's name (verify mode), "
            'written as the result property "package_name"',
            reason="scan mode names no package to read: the native top-level "
            '"package" is the scanned directory path (<scanned-dir>/<name> in '
            "every captured scan_*.json), which holds neither a package name "
            "nor a version, so verify mode's requirement is the only source",
        ),
        package_version=FacetDecl(
            state=FacetState.MAPPED,
            native_field="the verified requirement's version (verify mode), "
            'written as the result property "package_version"',
            reason="scan mode names no version to read: its top-level keys "
            "are errors, issues, package (a directory path), results, "
            "risk_score and risks, none of them a version (every captured "
            "scan_*.json), so verify mode's requirement is the only source",
        ),
        package_path=FacetDecl(
            state=FacetState.NA,
            reason="the adapter writes package_name and package_version only",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="malicious-package heuristics carry no CVE taxonomy",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.NA,
            reason="malicious-package heuristics carry no CWE taxonomy",
        ),
        fingerprints=FacetDecl(
            state=FacetState.MAPPED,
            native_field='partialFingerprints["guarddog/v1"], a sha256 the '
            "adapter computes over rule, uri, line and hits (not a native field)",
        ),
        fix_available=FacetDecl(
            state=FacetState.NA,
            reason="malicious-package findings carry no fix state",
        ),
        remediation_text=FacetDecl(
            state=FacetState.NA,
            reason="GuardDog results carry no remediation text",
        ),
        snippet=FacetDecl(
            state=FacetState.MAPPED,
            native_field='match "code" / risks[] "threat_code"',
        ),
        references=FacetDecl(
            state=FacetState.MAPPED,
            native_field="rule helpUri https://github.com/DataDog/guarddog"
            "#heuristics (adapter-written, not per-heuristic), read into the "
            "flat references when the result carries no relatedLocations",
        ),
        tags=FacetDecl(
            state=FacetState.MAPPED,
            native_field="rule-level PropertyBag tags guarddog and "
            "malicious-package, written by the adapter, read into the flat "
            "tags when the result carries none",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field="extra_properties merged into the result PropertyBag: "
            "issue_severity and guarddog_ecosystem on every result, "
            "guarddog_match on matches, guarddog_risk, guarddog_risk_severity, "
            "guarddog_capability_rule and mitre_tactics on correlated risks, "
            "and package_name and package_version in verify mode",
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="guarddog",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                fetches=(opsf.Fetched.PACKAGE_DOWNLOADS,),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.DEGRADED,
                offline_reason=(
                    "scan mode is unchanged (the YARA rules ship in the package); the "
                    "opt-in verify mode is not attempted and each manifest is listed "
                    "with the reason"
                ),
                offline_strategy=OfflineStrategy.BUNDLED,
                sandbox_network=opsf.SandboxNetwork.NONE,
                sandbox_tension=(
                    "verify mode (options.verify, opt-in) downloads every dependency a "
                    "manifest names from its registry, but the sandbox declaration "
                    "grants no network, so under --sandbox verify runs without one"
                ),
                source=(
                    "guarddog_scanner.py offline_strategy comment and sandbox "
                    "declaration; module header on verify mode"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.TOOL_JSON,),
                side_reports=(),
                non_finding_artifacts=(),
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.PACKAGE_SOURCES,),
                tool_type=ScannerToolType.SCA,
                selection=(
                    "package roots by per-ecosystem manifest sets across pypi, npm, go, "
                    "github_action, rubygems and crates (GUARDDOG_ECOSYSTEMS); verify "
                    "mode reads dependency manifests such as requirements.txt"
                ),
                covers_note="an alpha scanner; it declares no covers display string",
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.UV_PYTHON,
                external_programs=(),
                invocations=opsf.Invocations.PER_TARGET,
                invocation_note="one scan per package root and ecosystem",
                python_only=True,
                use_uv_tool=True,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(
                rows=(
                    opsf.RuntimeCompatRow(
                        runtime=opsf.RuntimeName.PYTHON,
                        # No guarddog version is declared fixed, so the row
                        # applies at every version, including an operator's
                        # options.tool_version override.
                        tool_versions="",
                        runtime_request=">=3.10,<3.14",
                        resolution=opsf.CompatResolution.PIN,
                        reason=(
                            "pygit2 1.18 and yara-python 4.5 publish no CPython "
                            "3.14 wheels at the pinned guarddog==3.2.0, so on a "
                            "host where uv would pick 3.14 the install builds "
                            "them from source, which needs libgit2 headers and a "
                            "C toolchain, and fails; measured with uv 0.12 on "
                            "Linux x86_64: an unconstrained "
                            "'uv tool install guarddog==3.2.0' picked 3.14 and "
                            "failed on pygit2, and with --python '>=3.10,<3.14' "
                            "it installed; PyPI read 2026-11-25: pygit2 "
                            "publishes cp314 wheels from 1.19.0, while "
                            "yara-python publishes none through 4.5.4"
                        ),
                        # The gap is genuinely unresolved upstream (yara-python
                        # publishes no cp314 wheel through 4.5.4), so the row
                        # is open-ended and re-read at a guarddog bump; with no
                        # upstream issue to cite, the recheck_note carries what
                        # was searched in the URL's place.
                        open_ended=True,
                        recheck_note=(
                            "no upstream issue exists to cite: a search of the "
                            "VirusTotal/yara-python issues for a cp314 report "
                            "found none (a 'wheel' search returned issues, so "
                            "the search itself works; read 2026-11-25); re-check "
                            "pygit2 and yara-python cp314 wheels at the next "
                            "guarddog version bump"
                        ),
                        # GUARDDOG_DEFAULT_VERSION_CONSTRAINT, as of this row's
                        # writing.
                        recorded_default_constraint="==3.2.0",
                    ),
                ),
            ),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="a PyPI package run through uv; it is not installable offline and the remedy (pre-install) is named by the scanner",
            ),
            image=opsf.ImageFacet(
                route=opsf.ImageRoute.DEPENDENCIES_INSTALL,
                version_check=("guarddog", "--version"),
                dockerfile_note=(
                    "# GuardDog (alpha scanner). Installed by `ash dependencies install` above through",
                    "# uv, with the version and interpreter the scanner pins",
                    "# (GUARDDOG_DEFAULT_VERSION_CONSTRAINT, GUARDDOG_PYTHON_REQUEST in",
                    "# guarddog_scanner.py). Checked here so a failed install fails the build instead",
                    "# of the first scan that enables the scanner.",
                ),
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.DERIVED,
                note="a risk ladder",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(),
                none_reason="GuardDog's rules ship in its package and no tool-side silencing surface was surveyed; ASH suppressions are the surface this register records",
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.STABLE_COMPUTED,
                note="a computed sha256 under guarddog/v1",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=(),
                options_surface="typed options (ecosystems, verify); no rules path",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 1),
                semantics="the base default {0, 1}; the adapter notes a registry-lookup-failure exit",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.PYPI_VIA_UV,
                selection_surfaces=(
                    "ash_guarddog_plugins in ash_plugin_modules",
                    "options.verify (opt-in)",
                ),
                upstream_license=(
                    "Apache-2.0 (source: utils/tool_downloads.py "
                    "THIRD_PARTY_LICENSES['guarddog'], pinned commit 3da1726)"
                ),
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.MANIFEST,),
                note="a package manifest per ecosystem defines each root; verify mode also needs the manifests' registries reachable",
            ),
        )
    )

    # The strict default. ``scan`` reads the staged package files with rules shipped
    # in the GuardDog package, a uv tool whose directories the baseline exposes.
    # ``verify``'s network and the GUARDDOG_ variables are option- and
    # environment-derived grants, which wait for the sandbox's grant gates; under
    # --sandbox, verify therefore runs without a network.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements()

    @property
    def _opts(self) -> GuardDogScannerConfigOptions:
        """The options, typed. ``config`` is set in ``model_post_init``."""
        return self._require_config().options

    @property
    def _ctx(self) -> PluginContext:
        """The plugin context, typed. ScannerPluginBase refuses to construct without one."""
        return self._require_context()

    def model_post_init(self, context: Any) -> None:
        if self.config is None:
            self.config = GuardDogScannerConfig()
        elif not isinstance(self.config, GuardDogScannerConfig):
            # ``config`` also accepts the base scanner config, and pydantic falls
            # back to it when a GuardDog option is invalid, keeping the bad value as
            # an extra field. Validating the section as GuardDog's own config raises
            # an error that names the option and why it is invalid, instead of a
            # later AttributeError on an option the base config does not have.
            self.config = GuardDogScannerConfig.model_validate(
                self.config.model_dump(by_alias=True)
            )
        self.command = _COMMAND
        self.tool_type = ScannerToolType.SCA
        self.use_uv_tool = True
        self._setup_uv_tool_install_commands()
        # The version probe (`uv tool run guarddog --version`) is recorded here and
        # run once, by the dependency check, the SARIF step or the inventory
        # (resolve_deferred_tool_version): construction must start nothing, whoever
        # constructs the scanner, as for bandit. Not recorded where GuardDog cannot
        # be installed: on Windows the probe tries the install that cannot succeed
        # there and logs that the version could not be determined.
        self.tool_version = None
        self._deferred_tool_version_probe = (
            None
            if self.unsupported_platform_reason() is not None
            else (_COMMAND, self._uv_from_spec())
        )
        self.description = (
            "GuardDog detects malicious-package heuristics in PyPI, npm, Go, "
            "GitHub Action, RubyGems and crates packages."
        )
        self.args = ToolArgs(
            format_arg=None,
            format_arg_value=None,
            output_arg=None,
            scan_path_arg=None,
            extra_args=[],
        )
        # Per-scan state. Reset at the top of scan(); see cfn_nag_scanner for why
        # counters must not carry over from a previous target.
        self.targets_attempted = 0
        self.targets_failed = 0
        self._sandbox_unavailable = False
        self._tool_sandbox: str | None = None
        self._seatbelt_noted = False
        self._rule_args_for: Dict[str, List[str]] = {}
        self._skip_ecosystems: set[str] = set()
        self._rules_error: Dict[str, str] = {}
        self._hit_limit_argv: List[str] | None = None
        self._hit_limit_error: str | None = None
        self._hit_limit_warned = False
        super().model_post_init(context)

    # ------------------------------------------------------------------
    # Installation (uv tool, #708)
    # ------------------------------------------------------------------

    def _get_tool_version_constraint(self) -> str | None:
        if self._opts.tool_version:
            return self._opts.tool_version
        return GUARDDOG_DEFAULT_VERSION_CONSTRAINT

    def support_facts(self) -> Dict[str, str]:
        """Which sandbox confined the scans so far, as the register's ``tool_sandbox``.

        ``own``: GuardDog's own kernel sandbox. ``replaced``: ASH's sandbox-exec
        confinement, inside which macOS does not allow a second sandbox.
        ``unavailable``: GuardDog's could not be applied, and ``options.sandbox:
        auto`` scanned without it. Empty before a package was scanned, and when the
        operator turned GuardDog's sandbox off, which is a choice and not a fact
        about this host.
        """
        if self._tool_sandbox is None:
            return {}
        return {"tool_sandbox": self._tool_sandbox}

    def get_installation_commands(
        self, platform: str, arch: str
    ) -> List[List[str] | CustomCommand]:
        """No install command on Windows, where the register skips GuardDog.

        GuardDog 3.2.0 depends on nono-py, which publishes wheels for Linux and
        macOS only, and whose source does not build on Windows (its Rust crate
        uses ``std::os::unix``). Measured on windows-latest in CI: ``uv tool
        install guarddog==3.2.0`` fails compiling nono. So on Windows an enabled
        GuardDog is SKIPPED with the reason of the register's row
        ``scanner.guarddog.windows`` rather than MISSING, the same treatment
        semgrep gets, and ``ash dependencies install`` does not try.
        """
        if platform.lower() == "windows":
            return []
        return super().get_installation_commands(platform, arch)

    def validate_plugin_dependencies(self) -> bool:
        """Same resolution order as bandit and checkov: uv tool, pre-installed, install."""
        if self.dependency_unavailable_reason:
            return False
        if self.unsupported_platform_reason() is not None:
            return False
        # First, while use_uv_tool still says what construction set: the
        # tool-version probe, which construction leaves to this point.
        self.resolve_deferred_tool_version()
        # A copy on PATH an earlier validation of this instance verified and
        # chose to run directly is honored while it still exists: re-running
        # selection from here skipped the use_uv_tool branch (that decision set
        # the flag False) and fell to the consolidated resolver, whose answer
        # flipped the scan back through uv and spent a cold version probe doing
        # it, so the verified copy never ran.
        if self._honored_verified_pre_installed():
            return True
        if not self._validate_uv_tool_availability():
            # The runner's availability check is False for a probe that failed as
            # well as for a uv that is absent, and the resolver's own probe of
            # GuardDog through uv can succeed in the same moment. Every run of the
            # scan goes through that check, which refuses a uv run while it says no, so
            # the answer names the copy to check, not the route:
            # _accept_binary_on_path checks the binary the answer names, or for a
            # uv answer the guarddog the PATH lookup finds, and takes the direct
            # route only for a copy that may run. It probes under this scanner's
            # own spec and offline mode, as every uv call of the mixin does:
            # without them it probed the bare tool name, an environment the scan
            # never uses, and online for a scanner that is offline.
            resolved = get_uv_tool_command(
                _COMMAND,
                from_spec=self._uv_probe_from_spec(),
                offline=self._is_offline_mode(),
            )
            if resolved is not None:
                return self._accept_binary_on_path(resolved)
            # The check also fails with uv installed (a probe that failed, the
            # window a timed-out probe opens), so the line names the check.
            self._plugin_log(
                "uv's availability check did not pass, and no guarddog was found to "
                "run through uv or on PATH",
                level=logging.ERROR,
            )
            return False

        if self.use_uv_tool:
            installation_info = self._get_tool_installation_info()
            if installation_info.get("available"):
                selected = self._select_tool_execution(installation_info)
                if selected and not self.use_uv_tool:
                    self._carry_pre_installed_version(installation_info)
                return selected

            self._plugin_log(
                "GuardDog not found via UV tool, attempting explicit installation...",
                level=logging.INFO,
            )
            timeout = self._opts.install_timeout
            if self._install_uv_tool(timeout=timeout):
                self._plugin_log(
                    "Successfully installed guarddog via UV tool", level=logging.INFO
                )
                self.dependencies_satisfied = True
                return True
            self._plugin_log(
                "UV tool installation failed for guarddog, falling back to consolidated resolver",
                level=logging.WARNING,
            )

        # Final fallback: the consolidated uv-or-direct-binary resolver, asked
        # under the same spec and offline mode. A binary it found on PATH has to
        # run directly: with use_uv_tool left True every scan went through uv,
        # whose install had just failed. And a dependency declared satisfied is
        # recorded as such, as the branches above record it.
        resolved = get_uv_tool_command(
            _COMMAND,
            from_spec=self._uv_probe_from_spec(),
            offline=self._is_offline_mode(),
        )
        if resolved is None:
            self._record_missing_reason()
            return False
        # The route is read from the answer's first word's file name
        # (is_uv_form): uv named by its path, or as uv.exe, is the uv route too.
        uses_uv = is_uv_form(resolved)
        if uses_uv:
            _restore_uv_route(self)
        elif self.use_uv_tool:
            # Off uv for the resolver's binary, which runs unverified and with no
            # version read: the uv probe's answer names another environment. A
            # re-validation already on a direct route keeps the record that route
            # made.
            _record_direct_route_version(self, None)
        self.use_uv_tool = uses_uv
        self.dependencies_satisfied = True
        return True

    def _accept_binary_on_path(self, resolved: List[str]) -> bool:
        """Whether the answer the resolver gave with uv unavailable may run the scan,
        and on which route.

        Every run of the scan goes through the runner's availability check, the one
        that just said no, and while it says no that check refuses a uv run and
        starts nothing in its place. It says no for a probe that timed out or died on a
        signal, for the length of the runner's retry window, and the resolver's own
        probe of GuardDog through uv can succeed inside that window. So a uv answer,
        however uv is named, is not a route the scan can run now: the copy the PATH
        lookup finds, the one a direct run starts, is checked the way the copy a
        binary answer names is checked. A copy that satisfies the scan's requirement
        runs directly, and so does one that cannot be verified, with a warning, since
        nothing better can run now. The copy that runs is the one whose version is
        recorded: the uv probe's version names another environment. One that falls
        short is not run. For a binary answer it is MISSING with the reason, since no
        route is left. For a uv answer the scan keeps the uv route and the record that
        route made, as it does when nothing is on PATH, and that route runs once the
        check passes.

        ``_restore_uv_route`` makes that hold for any caller: the uv-absent branch
        enters on uv, where it changes nothing, and an entry off uv (an override of
        the availability check, a new caller, a test that patches it) is put back
        on the uv route rather than left on a direct one, which would start
        ``guarddog`` by name.

        Every line this check writes, and the reason a MISSING row carries, go
        through the uv layer (``shown_uv_output``) with the plugin's values, read
        once and guarded, as semgrep's ``_direct_binary_verdict`` reads them. The
        verdict's detail quotes the scan's requirement in the spelling the options
        validator stored, and an environment-read ``tool_version`` was written in
        another spelling, which the plain value match the scan phase applies to the
        reason does not see. The reason names the verdict's summary and a remedy,
        never the copy's path or the detail; the ERROR line carries both. With no
        usable values the copy is not run, and the reason names only the hook's
        failure.
        """
        uv_answer = is_uv_form(resolved)
        # The bare-name lookup a direct run starts, which the resolver's own direct
        # arm uses too: the copy a uv answer leaves on PATH is the one that would run.
        executable = find_executable(_COMMAND) if uv_answer else resolved[0]
        if executable is None:
            # A uv answer with nothing on PATH: the uv route (see the docstring).
            # Defensive: the uv-absent branch enters on uv, where this changes
            # nothing; any other entry is put back on the uv route.
            _restore_uv_route(self)
            self.dependencies_satisfied = True
            return True
        # Read once a copy is to be checked, and only then: a uv answer with nothing
        # on PATH keeps the uv route, whose own run path reads the hook.
        read = guarded_values_read(self)
        if read.values is None:
            failure = read.failure()
            self._plugin_log(
                "The guarddog on PATH was not verified: the plugin's values hook "
                f"{failure}, so its check could not be redacted. It does not run "
                "unverified.",
                level=logging.WARNING,
            )
            self.dependency_unavailable_reason = (
                f"guarddog cannot be used: the plugin's values hook {failure}, so the "
                "copy on PATH could not be verified and its records could not be "
                "redacted. Fix the plugin's values hook."
            )
            self.dependencies_satisfied = False
            return False
        values = read.values
        extras = self._get_tool_package_extras()
        constraint = self._get_tool_version_constraint()
        uv = find_uv_or_none()
        checked = verify_pre_installed_tool(
            executable,
            _COMMAND,
            extras,
            constraint,
            uv_executable=uv,
            values=values,
        )

        def _shown(text: str) -> str:
            return shown_uv_output(
                text,
                values,
                plugin_inputs=self._uv_run_inputs_for_records(),
                tool_name=tool_name(self),
                limit=None,
            )

        if checked.status == ToolInstallStatus.UNSATISFIED:
            if uv_answer:
                # The verdict's summary, not its detail: the summary carries no
                # constraint text and no excerpt of the copy's output.
                summary = getattr(checked, "summary", "") or "it falls short"
                self._plugin_log(
                    _shown(
                        f"The guarddog on PATH ({executable}) does not meet the scan's "
                        f"requirement ({summary}), so it is not run. The scan keeps "
                        "the uv route, which runs once uv's availability check passes."
                    ),
                    level=logging.WARNING,
                )
                # Defensive, as above: the uv-absent branch enters on uv, where
                # this changes nothing; any other entry is put back on the uv route.
                _restore_uv_route(self)
                self.dependencies_satisfied = True
                return True
            remedy = self._unusable_copy_remedy(
                build_requirement(_COMMAND, extras, constraint),
                checked,
                uv_found=uv is not None,
            )
            # The log gets the copy's path and the verdict's detail. The reason gets
            # the summary, the path-free line the verifier gives for that use; the
            # detail stands in only for a verdict without one, as in semgrep's
            # _direct_binary_verdict.
            self._plugin_log(
                _shown(
                    "uv's availability check did not pass, and the guarddog on PATH "
                    f"({executable}) cannot be used: {checked.detail}. {remedy}"
                ),
                level=logging.ERROR,
            )
            summary = getattr(checked, "summary", "") or checked.detail
            self.dependency_unavailable_reason = _shown(
                f"guarddog cannot be used: {summary}. {remedy}"
            )
            self.dependencies_satisfied = False
            return False
        if checked.status != ToolInstallStatus.SATISFIED:
            self._plugin_log(
                _shown(
                    "uv's availability check did not pass, and the guarddog on PATH "
                    f"({executable}) could not be verified against the scan's "
                    f"requirement ({checked.detail}); running it anyway."
                ),
                level=logging.WARNING,
            )
        _record_direct_route_version(self, getattr(checked, "version", None))
        self.use_uv_tool = False
        self.dependencies_satisfied = True
        return True

    def _unusable_copy_remedy(
        self, requirement: str, checked: Any, *, uv_found: bool
    ) -> str:
        """How to provide a guarddog the scan can run, for the copy on PATH that falls
        short while uv's availability check does not pass.

        With a uv found, the check failed rather than uv being absent, and running
        the scan again once the check passes lets uv run the scan's own requirement.
        A ``tool_version`` this copy meets is offered only when the version
        constraint is all the copy fails (``only_the_constraint_falls_short``): the
        verifier reports a ``--version`` probe that exits non-zero before it asks
        uv, uv found or not, and no constraint fixes that copy. Without a uv the
        verifier has no dry run, so a copy falls short only through such a probe,
        and installing uv lets ASH install and run guarddog itself. In offline mode
        (``_is_offline_mode``) ASH installs nothing, so the remedy offers neither a
        run through uv nor installing uv: it names a copy to install before going
        offline, with the install command when a uv is found, and the
        ``tool_version`` on the same terms.
        """
        if uv_found:
            if self._is_offline_mode():
                constraint = (
                    ", or set scanners.guarddog.options.tool_version to a constraint "
                    "this copy meets"
                    if only_the_constraint_falls_short(checked)
                    else ""
                )
                return (
                    "It is the only copy ASH can run while uv's availability check "
                    "does not pass, so guarddog is missing, and ASH does not install "
                    "tools in offline mode. Install a copy that satisfies "
                    f"{requirement!r} before going offline "
                    f"(`{self._install_command(requirement)}`){constraint}."
                )
            constraint = (
                "set scanners.guarddog.options.tool_version to a constraint this "
                "copy meets, "
                if only_the_constraint_falls_short(checked)
                else ""
            )
            return (
                "It is the only copy ASH can run while uv's availability check does "
                "not pass, so guarddog is missing. Install a copy that satisfies "
                f"{requirement!r} (`{self._install_command(requirement)}`), "
                f"{constraint}or run the scan again once uv's availability check "
                "passes, so that uv runs guarddog."
            )
        if self._is_offline_mode():
            return (
                "It is the only copy ASH can run without uv, so guarddog is missing, "
                "and ASH does not install tools in offline mode. Install a copy that "
                f"satisfies {requirement!r} before going offline."
            )
        return (
            "It is the only copy ASH can run without uv, so guarddog is missing. "
            f"Install a copy that satisfies {requirement!r}, or install uv, so that "
            "ASH installs and runs guarddog itself."
        )

    def _install_command(self, requirement: str) -> str:
        """The ``uv tool install`` command for ``requirement``, under the interpreter
        request of the facet row (``_get_tool_python_request``, derived in
        uv_tool_mixin)."""
        python_request = self._get_tool_python_request()
        python_option = f" --python '{python_request}'" if python_request else ""
        return f"uv tool install{python_option} '{requirement}'"

    def _carry_pre_installed_version(self, installation_info: dict[str, Any]) -> None:
        """Carry the version of the pre-installed GuardDog the scan will run.

        ``tool_version`` is set by the uv probe, which a scanner sandbox refuses
        (every uv-backed scanner logs "Could not determine UV tool <name> version"
        under ``--sandbox``), and the mixin then falls back to a copy on PATH
        without a version. The builtin scanners still name one, because their
        tool's own SARIF carries it; GuardDog emits no SARIF, so this scanner
        writes ``tool_version`` into the run it builds, and the sandboxed run named
        no version where the unsandboxed one did: the parity check read the two
        result shapes as different. The verdict the mixin took on that copy holds
        the version its ``--version`` printed and is memoized per (path, mtime,
        requirement, values), so this re-runs no probe. Nothing changes when the
        probe already answered or no copy is found.
        """
        if self.tool_version is not None:
            return
        executable = installation_info.get("pre_installed_path") or find_executable(
            _COMMAND
        )
        if executable is None:
            return
        verdict = verify_pre_installed_tool(
            executable,
            _COMMAND,
            self._get_tool_package_extras(),
            self._get_tool_version_constraint(),
            uv_executable=find_uv_or_none(),
            values=self._values_to_redact(),
        )
        if verdict.version:
            self.tool_version = verdict.version

    def _record_missing_reason(self) -> None:
        """Say why GuardDog is unavailable and how to provide it.

        The two cases that reach here without a uv error worth reading are
        offline mode, where ASH does not install anything, and ``--mode nix``,
        which is offline and whose flake does not carry GuardDog (it is not in
        nixpkgs). Both need the same remedy: install it before going offline.

        The install command holds the scan's requirement, so the reason goes
        through the uv layer with the plugin's values. With no usable values it
        cannot be redacted and is not shown: the reason names the hook's failure
        instead, and offline it keeps the guidance, which holds no value.
        """
        requirement = f"guarddog{self._get_tool_version_constraint() or ''}"
        install = self._install_command(requirement)
        offline = self._is_offline_mode()

        def _offline(install_part: str) -> str:
            return (
                "guarddog is not installed, and ASH does not install tools in "
                "offline mode. It is not in nixpkgs, so `ash scan --mode nix` does "
                f"not provide it either. Install it before going offline{install_part}, "
                "use the ASH container image, which includes it, or leave the "
                "guarddog scanner disabled."
            )

        if offline:
            reason = _offline(f" (`{install}`)")
        else:
            reason = (
                f"guarddog could not be installed or found on PATH. Install it with "
                f"`{install}`, or see the log above for uv's error."
            )
        read = guarded_values_read(self)
        if read.values is None:
            withheld = (
                f"values hook {read.failure()}, so the install command, which holds "
                "the scan's requirement, is not shown. Fix the plugin's values hook."
            )
            if offline:
                reason = f"{_offline('')} The plugin's {withheld}"
            else:
                reason = (
                    "guarddog could not be installed or found on PATH, and the "
                    f"plugin's {withheld}"
                )
        else:
            reason = shown_uv_output(
                reason,
                read.values,
                plugin_inputs=self._uv_run_inputs_for_records(),
                tool_name=tool_name(self),
                limit=None,
            )
        self.dependency_unavailable_reason = reason
        self._plugin_log(reason, level=logging.ERROR)

    # ------------------------------------------------------------------
    # Target discovery and staging
    # ------------------------------------------------------------------

    def _candidate_files(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> List[Path]:
        """Every file under ``target`` ASH would scan, as absolute paths.

        The source scan set, or every file under the converted directory, less
        KNOWN_IGNORE_PATHS components, ASH's output directory, the global ignore
        paths and ``options.excluded_paths`` (expired entries left out). Symlinks
        are dropped here, so nothing reachable only through one is ever staged.
        """
        from automated_security_helper.utils.scan_output_dirs import scan_set_of
        from automated_security_helper.utils.suppression_matcher import (
            active_ignore_paths,
            file_path_matches,
        )

        target = Path(target).absolute()
        if target_type == TargetType.CONVERTED:
            listed = [
                Path(root, name)
                for root, _dirs, files in os.walk(target)
                for name in files
            ]
        else:
            listed = [Path(item) for item in scan_set_of(self._ctx)]

        ignored_components = {p.strip("/") for p in KNOWN_IGNORE_PATHS}
        output_dir = Path(self._ctx.output_dir).absolute()
        source_dir = Path(self._ctx.source_dir).absolute()
        # An expired entry no longer applies (active_ignore_paths), as for bandit's
        # excluded_paths. Read as config.options.excluded_paths, the shape
        # tests/unit/utils/test_ignore_path_expiration.py looks for.
        option_entries = active_ignore_paths(
            self._require_config().options.excluded_paths,
            where="scanners.guarddog.options.excluded_paths",
        )
        patterns = [p.path for p in global_ignore_paths or []] + [
            p.path for p in option_entries
        ]

        kept: List[Path] = []
        for item in listed:
            absolute = item if item.is_absolute() else source_dir / item
            absolute = Path(os.path.abspath(absolute))
            if not absolute.is_relative_to(target):
                continue
            if target_type == TargetType.SOURCE and absolute.is_relative_to(output_dir):
                continue
            if absolute.is_symlink() or not absolute.is_file():
                continue
            rel_to_target = absolute.relative_to(target)
            if any(part in ignored_components for part in rel_to_target.parts[:-1]):
                continue
            if patterns:
                rel_to_source = (
                    absolute.relative_to(source_dir).as_posix()
                    if absolute.is_relative_to(source_dir)
                    else absolute.as_posix()
                )
                if any(
                    file_path_matches(rel_to_source, pattern) for pattern in patterns
                ):
                    continue
            kept.append(absolute)
        return sorted(set(kept))

    def _label(self, path: Path) -> str:
        source_dir = Path(self._ctx.source_dir).absolute()
        if path.is_relative_to(source_dir):
            rel = path.relative_to(source_dir).as_posix()
            return "" if rel == "." else rel
        return path.as_posix()

    def _discover_targets(
        self, target: Path, files: List[Path]
    ) -> Tuple[Dict[Tuple[str, Path], List[Path]], List[_Target]]:
        """Package roots per ecosystem with the files each one owns, plus verify targets."""
        target = Path(target).absolute()
        roots: Dict[str, set[Path]] = {eco: set() for eco in self._opts.ecosystems}
        verify_targets: List[_Target] = []
        for path in files:
            for ecosystem in self._opts.ecosystems:
                if _is_package_manifest(ecosystem, path.name):
                    roots[ecosystem].add(path.parent)
                if self._opts.verify and _is_verify_manifest(
                    ecosystem, path.relative_to(target).as_posix()
                ):
                    verify_targets.append(
                        _Target("verify", ecosystem, path, self._label(path))
                    )

        owned: Dict[Tuple[str, Path], List[Path]] = {}
        for eco_name, eco_roots in roots.items():
            ordered = sorted(eco_roots, key=lambda p: (len(p.parts), p.as_posix()))
            for root in ordered:
                nested = [
                    other
                    for other in ordered
                    if other != root and other.is_relative_to(root)
                ]
                owned[(eco_name, root)] = [
                    f
                    for f in files
                    if f.is_relative_to(root)
                    and not any(f.is_relative_to(n) for n in nested)
                ]
        verify_targets.sort(key=lambda t: (t.ecosystem, t.label))
        return owned, verify_targets

    def _staging_parent(self, results_dir: Path) -> Tuple[Path, bool]:
        """A new directory to stage the package roots in, and whether it is outside
        the scanned directory and ASH's output directory.

        Under the system temporary directory, so that no scanner that walks the
        scanned tree (trivy-repo does, while GuardDog runs) lists the staging tree
        and then finds its files gone (see the module docstring). When the
        temporary directory is inside the scanned or the output directory, a new
        directory under ``results_dir`` instead, which is inside the output
        directory and may be walked: logged, and the second value is False.
        """
        temp_root = Path(os.path.realpath(tempfile.gettempdir()))
        for name, tree in (
            ("scanned directory", self._ctx.source_dir),
            ("output directory", self._ctx.output_dir),
        ):
            real = Path(os.path.realpath(tree))
            if temp_root == real or real in temp_root.parents:
                self._plugin_log(
                    f"The temporary directory {temp_root} is inside the {name}, so "
                    f"GuardDog's staged copy of the package files goes in "
                    f"{results_dir}, where a scanner that walks that tree can read "
                    "it while it exists. Set TMPDIR to a directory outside both.",
                    level=logging.WARNING,
                )
                return Path(tempfile.mkdtemp(prefix="staging-", dir=results_dir)), False
        return Path(tempfile.mkdtemp(prefix="staging-")), True

    @staticmethod
    def _stage(root: Path, files: List[Path], staging_dir: Path) -> None:
        """Copy ``files`` under ``staging_dir``, keeping paths relative to ``root``.

        Copies, never hard links. A hard link shares its inode with the file in the
        scanned tree, so a write through the staging tree (it is writable when it is
        in the results directory, which a sandboxed scanner may write) would change
        the source the sandbox mounts read-only, and the temporary directory is
        often on another filesystem. Measured on a 2,035-file, 41.8 MB tree on
        tmpfs: 0.32 s to copy against 0.09 s to link, small beside a GuardDog run.

        Each copy is created with ``fs_guard.open_for_write``: when the staging
        tree is under the results directory (``_staging_parent``'s fallback), the
        write is below the output directory, where the guard follows no link at
        any component of the path; elsewhere it follows none at the file's name.
        """
        from automated_security_helper.utils.sandbox.fs_guard import open_for_write

        for source in files:
            destination = staging_dir / source.relative_to(root)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with (
                source.open("rb") as src,
                open_for_write(destination, binary=True, mode=0o644) as out,
            ):
                shutil.copyfileobj(src, out)

    # ------------------------------------------------------------------
    # Running GuardDog
    # ------------------------------------------------------------------

    def _rule_args(self, ecosystem: str) -> List[str]:
        """--rules/--exclude-rules for one ecosystem, from _prepare_rules."""
        return list(self._rule_args_for.get(ecosystem, []))

    def _hit_limit(self) -> Tuple[int, bool] | None:
        """``options.max_hits`` as ``(limit, may_lower)``, or None when it is unset.

        ``may_lower`` is whether the limit may go below a rule's own: only when the
        operator set it, because a lower limit hides matches. From a config in the
        scanned tree or from an MCP client a rule keeps the larger of the two, and
        that is logged once when the value could lower one.
        """
        value = self._opts.max_hits
        if value is None:
            return None
        if set_by_operator(
            self._ctx.config, "scanners.guarddog.options.max_hits", value
        ):
            return value, True
        if value and not self._hit_limit_warned:
            self._hit_limit_warned = True
            self._plugin_log(
                f"scanners.guarddog.options.max_hits ({value}) is set in a config in "
                "the scanned tree or from an MCP client, so it only raises GuardDog's "
                f"per-rule limits: a rule whose own limit is above {value} keeps it. "
                "To lower them, set it with --config-overrides or a config file "
                "outside the scanned tree.",
                level=logging.WARNING,
            )
        return value, False

    def _prepare_hit_limit(self) -> Tuple[List[str] | None, str | None]:
        """The argv that runs GuardDog under ``options.max_hits``; (prefix, failure).

        ``(None, None)`` when the option is unset, and GuardDog runs as ``guarddog``.
        Otherwise the prefix runs ``_HIT_LIMIT_BOOTSTRAP`` in GuardDog's own
        interpreter, and GuardDog's arguments follow it. On the uv route it is
        ``uv tool run`` with the ``--python`` and ``--from`` the scan's
        ``guarddog`` would get from ``UVToolRunner.run_tool``, naming ``python``
        instead; on a direct route, the interpreter of the ``guarddog`` on PATH. On
        the uv route while uv's availability check says no, it is a failure: every uv
        run of the scan is refused then, and the copy on PATH is not run in uv's place.
        """
        limit = self._hit_limit()
        if limit is None:
            return None, None
        value, may_lower = limit
        tail = ["-c", _HIT_LIMIT_BOOTSTRAP, str(value), "set" if may_lower else "raise"]
        if self.use_uv_tool:
            runner = get_uv_tool_runner()
            available, failure = _uv_available(runner)
            if not available:
                # The run path refuses every uv run of the scan while this check says
                # no and starts nothing in its place (plugin_base); the bootstrap is
                # such a run. Falling through to the copy on PATH ran a copy no check
                # had accepted, under a route and a version record that named uv.
                why = _uv_unavailable(runner)
                if why == _UV_ABSENT and failure:
                    # A probe that failed says nothing about whether uv is
                    # installed, so the words name the check that did not pass, as
                    # the dependency check's own lines do. A refusal the runner
                    # recorded keeps its own sentence.
                    why = f"uv's availability check did not pass ({failure})"
                return None, (
                    "options.max_hits runs GuardDog's CLI through uv on this route, "
                    f"and uv cannot run it now: {why}; "
                    "the guarddog on PATH is not run in its place"
                )
            command = [runner.uv_executable, "tool", "run"]
            if self._is_offline_mode():
                command.append("--offline")
            python_request = self._get_tool_python_request()
            if python_request:
                command += ["--python", python_request]
            try:
                requirement = checked_requirement(
                    build_requirement(
                        _COMMAND, None, self._get_tool_version_constraint()
                    )
                )
            except UVToolRunnerError as exc:
                return None, f"options.max_hits cannot be applied: {exc}"
            return [*command, "--from", requirement, "python", *tail], None
        executable = find_executable(_COMMAND)
        interpreter = find_tool_interpreter(executable) if executable else None
        if interpreter is None:
            return None, (
                "options.max_hits runs GuardDog's CLI in GuardDog's own Python, and "
                f"no Python environment was found for {executable or 'guarddog'}"
            )
        return [interpreter, *tail], None

    def _guarddog_argv(self, args: List[str]) -> List[str]:
        """``guarddog <args>``, or the same run under ``options.max_hits``."""
        if self._hit_limit_argv is None:
            return [_COMMAND, *args]
        return [*self._hit_limit_argv, *args]

    def _list_rules(
        self, ecosystem: str, invocation_dir: Path
    ) -> Tuple[set[str], str | None]:
        """The rule names GuardDog accepts for one ecosystem; (names, failure reason)."""
        response, stdout, stderr = self._invoke(
            [_COMMAND, ecosystem, "list-rules"],
            invocation_dir,
            float(self._opts.install_timeout),
        )
        reason = self._failure(response, stdout, stderr, self._opts.install_timeout)
        if reason is not None:
            return set(), f"could not list its rules: {reason}"
        names: set[str] = set()
        for line in stdout.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 2 and _RULE_NAME.match(cells[1]):
                names.add(cells[1])
        if not names:
            return set(), "could not list its rules: list-rules printed no rule names"
        return names, None

    def _prepare_rules(self, ecosystems: Iterable[str], results_dir: Path) -> List[str]:
        """Resolve options.rules/exclude_rules per ecosystem; return config errors.

        GuardDog validates each name against the rules of the ecosystem being
        scanned, and the sets differ: a metadata rule such as ``typosquatting``
        exists for pypi and npm but not for github_action, which then exits 2 on
        ``--exclude-rules typosquatting``. So each ecosystem gets the configured
        names it knows. An exclusion it does not know is irrelevant to it; a
        rules selection none of whose names it knows leaves nothing to run, so
        that ecosystem is not scanned at all (running it without --rules would
        run every rule). A name no scanned ecosystem knows is a configuration
        error, reported as a failed run, since it is most likely a typo.

        Costs one list-rules call per ecosystem, and only when either option
        is set.
        """
        self._rule_args_for = {}
        self._skip_ecosystems = set()
        self._rules_error = {}
        configured = list(self._opts.rules) + list(self._opts.exclude_rules)
        if not configured:
            return []
        known_anywhere: set[str] = set()
        wanted = sorted(set(ecosystems))
        for ecosystem in wanted:
            names, reason = self._list_rules(
                ecosystem, results_dir / "invocations" / f"list-rules-{ecosystem}"
            )
            if reason is not None:
                self._rules_error[ecosystem] = reason
                continue
            known_anywhere |= names
            args: List[str] = []
            if self._opts.rules:
                selected = [r for r in self._opts.rules if r in names]
                if not selected:
                    self._skip_ecosystems.add(ecosystem)
                    continue
                if all(r in _METADATA_ONLY_HINT for r in selected):
                    self._plugin_log(
                        f"options.rules selects only metadata rules for {ecosystem} "
                        f"({', '.join(selected)}). GuardDog evaluates metadata rules "
                        "on a local scan only when given package metadata, so the "
                        "local scan checks nothing; they do run under options.verify.",
                        level=logging.WARNING,
                    )
                for rule in selected:
                    args.extend(["--rules", rule])
            for rule in self._opts.exclude_rules:
                if rule in names:
                    args.extend(["--exclude-rules", rule])
            self._rule_args_for[ecosystem] = args
        # Only judged when at least one ecosystem's rule list was read.
        if len(self._rules_error) == len(wanted):
            return []
        unknown = sorted(set(configured) - known_anywhere)
        if not unknown:
            return []
        message = (
            "options.rules/exclude_rules name(s) no scanned ecosystem has: "
            f"{', '.join(unknown)}. See `guarddog <ecosystem> list-rules`."
        )
        return [message]

    def _invoke(
        self,
        argv: List[str],
        invocation_dir: Path,
        timeout: float | None,
        env: Dict[str, str] | None = None,
    ) -> Tuple[Dict[str, Any], str, str]:
        """Run GuardDog once and return (response, stdout, stderr)."""
        if invocation_dir.exists():
            shutil.rmtree(invocation_dir)
        invocation_dir.mkdir(parents=True)
        response = self._run_subprocess(
            command=argv,
            results_dir=invocation_dir,
            stdout_preference="write",
            stderr_preference="write",
            cwd=invocation_dir,
            env=env,
            timeout=timeout,
        )

        def read_whole_log(stream: str) -> str:
            # A whole-file read, not a sized one: stdout is GuardDog's JSON
            # document, parsed downstream, and stderr is excerpted only through
            # tool_output_excerpt (redact, then cut), so no bound splits a value
            # at a read edge here.
            log = invocation_dir / f"{self.__class__.__name__}.{stream}.log"
            try:
                return log.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""

        stderr = read_whole_log("stderr")
        if not stderr and isinstance(response, dict) and response.get("error"):
            stderr = str(response.get("error"))
        return response, read_whole_log("stdout"), stderr

    @staticmethod
    def _failure(
        response: Dict[str, Any], stdout: str, stderr: str, timeout: float | None
    ) -> str | None:
        """Why one invocation produced no usable result, or None if it did."""
        if response.get("timed_out"):
            return f"timed out after {timeout}s and was killed"
        if response.get("error") and "returncode" not in response:
            return f"could not be run: {response.get('error')}"
        returncode = response.get("returncode", 1)
        if returncode != 0:
            excerpt = (
                tool_output_excerpt(stderr.strip().splitlines()[-1], 500)
                if stderr.strip()
                else "no stderr"
            )
            return f"exited {returncode}: {excerpt}"
        if not stdout.strip():
            return "exited 0 but printed no result"
        return None

    def _scan_package(
        self, target: _Target, staging: Path, invocation_dir: Path
    ) -> Tuple[Dict[str, Any] | None, str | None]:
        """Run ``scan`` on one staged package root; (document, failure reason)."""
        base = self._guarddog_argv(
            [target.ecosystem, "scan", staging.as_posix(), "--output-format", "json"]
        )
        mode = self._opts.sandbox
        timeout = self._effective_scan_timeout()
        # Under ASH's sandbox-exec sandbox GuardDog cannot apply its own Seatbelt
        # sandbox, so `auto` leaves it off: the confinement in force already blocks
        # the network and limits reads and writes. `required` still asks for it.
        confined = mode == "auto" and _inside_seatbelt_sandbox()
        if confined and not self._seatbelt_noted:
            self._seatbelt_noted = True
            self._plugin_log(
                "Scanning without GuardDog's own kernel sandbox: ASH's sandbox-exec "
                "sandbox already confines this scan, and macOS does not allow a "
                "second sandbox inside it (options.sandbox: auto).",
                level=logging.INFO,
            )
        if (
            mode == "disabled"
            or confined
            or (mode == "auto" and self._sandbox_unavailable)
        ):
            argv = base + ["--no-sandbox"] + self._rule_args(target.ecosystem)
        elif mode == "required":
            argv = base + ["--sandbox"] + self._rule_args(target.ecosystem)
        else:
            argv = base + self._rule_args(target.ecosystem)

        response, stdout, stderr = self._invoke(argv, invocation_dir, timeout)
        if (
            mode == "auto"
            and not self._sandbox_unavailable
            and response.get("returncode") not in (0, None)
            and _SANDBOX_UNAVAILABLE_MARKER in stderr
        ):
            self._sandbox_unavailable = True
            self._plugin_log(
                "GuardDog's kernel sandbox is not available on this platform; "
                "scanning without it (options.sandbox: auto). Set "
                "scanners.guarddog.options.sandbox to 'required' to treat this "
                "as an error instead.",
                level=logging.WARNING,
            )
            argv = base + ["--no-sandbox"] + self._rule_args(target.ecosystem)
            response, stdout, stderr = self._invoke(argv, invocation_dir, timeout)

        # The sandbox that confined this run, for ``support_facts``. A run the
        # operator asked to be unsandboxed (``disabled``) says nothing about the host.
        if "--no-sandbox" in argv:
            if confined:
                self._tool_sandbox = "replaced"
            elif mode == "auto":
                self._tool_sandbox = "unavailable"
        elif response.get("returncode") == 0:
            self._tool_sandbox = "own"

        reason = self._failure(response, stdout, stderr, timeout)
        if reason is not None:
            if _SANDBOX_UNAVAILABLE_MARKER in stderr:
                reason = (
                    "GuardDog's kernel sandbox is not available on this platform and "
                    "options.sandbox is 'required'"
                )
            return None, reason
        try:
            document = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return None, f"printed output that is not JSON ({exc})"
        if not isinstance(document, dict):
            return None, "printed JSON that is not a scan result object"
        errors = guarddog_errors(document)
        if errors:
            joined = "; ".join(f"{k}: {v}" for k, v in sorted(errors.items()))
            return document, f"reported errors, so some rules did not run: {joined}"
        return document, None

    def _verify_manifest(
        self, target: _Target, invocation_dir: Path
    ) -> Tuple[List[Dict[str, Any]] | None, str | None]:
        """Run ``verify`` on one manifest; (entries, failure reason)."""
        argv = self._guarddog_argv(
            [
                target.ecosystem,
                "verify",
                target.path.as_posix(),
                "--output-format",
                "json",
                *self._rule_args(target.ecosystem),
            ]
        )
        env = {
            **snapshot_environ(),
            "GUARDDOG_PARALLELISM": str(self._opts.verify_parallelism),
        }
        timeout = float(self._opts.verify_timeout)
        response, stdout, stderr = self._invoke(argv, invocation_dir, timeout, env=env)
        reason = self._failure(response, stdout, stderr, timeout)
        if reason is not None:
            return None, reason
        try:
            entries = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return None, f"printed output that is not JSON ({exc})"
        if not isinstance(entries, list):
            return None, "printed JSON that is not a list of dependency results"
        problems = [
            tool_output_excerpt(line.strip(), 500)
            for line in stderr.splitlines()
            if _GUARDDOG_ERROR_LINE.match(line.strip())
        ]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            result: Dict[str, Any] = (
                entry["result"] if isinstance(entry.get("result"), dict) else {}
            )
            for key, value in guarddog_errors(result).items():
                problems.append(f"{entry.get('dependency')}: {key}: {value}")
        if problems:
            # Kept as a failure even with entries present: a dependency GuardDog
            # could not fetch or analyze is one it did not check.
            return entries, "; ".join(problems[:10]) + (
                f" (and {len(problems) - 10} more)" if len(problems) > 10 else ""
            )
        return entries, None

    # ------------------------------------------------------------------
    # scan()
    # ------------------------------------------------------------------

    def _execute_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Dict[Any, Any] | None]:
        """Abstract stub: GuardDog overrides scan() directly; this is unreachable."""
        raise NotImplementedError(
            f"{self.__class__.__name__} overrides scan() directly."
        )

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: GuardDogScannerConfig | ScannerPluginConfigBase | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> SarifReport | bool:
        if global_ignore_paths is None:
            global_ignore_paths = []
        self.targets_attempted = 0
        self.targets_failed = 0
        self._sandbox_unavailable = False
        self._tool_sandbox = None

        if not target.exists() or not any(target.iterdir()):
            self._plugin_log(
                f"Target directory {target} is empty or doesn't exist. Skipping scan.",
                target_type=target_type,
                level=logging.INFO,
                append_to_stream="stderr",
            )
            self._post_scan(target=target, target_type=target_type)
            return True

        if not self._pre_scan(target=target, target_type=target_type, config=config):
            self._post_scan(target=target, target_type=target_type)
            return False
        if not self.dependencies_satisfied:
            self._post_scan(target=target, target_type=target_type)
            return False

        try:
            return self._scan_target(Path(target), target_type, global_ignore_paths)
        except ScannerError:
            raise
        except Exception as exc:
            raise ScannerError(f"{self.__class__.__name__} failed: {exc}") from exc

    def _scan_target(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> SarifReport:
        results_dir = self._require_results_dir().joinpath(target_type)
        results_dir.mkdir(parents=True, exist_ok=True)
        files = self._candidate_files(target, target_type, global_ignore_paths)
        owned, verify_targets = self._discover_targets(target, files)

        rules: Dict[str, ReportingDescriptor] = {}
        results: List[Result] = []
        failures: List[str] = []
        seen: Dict[Tuple[Any, ...], int] = {}
        kept_severity: List[str] = []
        severity_rank = {
            Severity.INFO.value: 0,
            Severity.LOW.value: 1,
            Severity.MEDIUM.value: 2,
            Severity.HIGH.value: 3,
        }

        def add(converted: _Converted) -> None:
            for rule_id, descriptor in converted.rules.items():
                rules.setdefault(rule_id, descriptor)
            for result, key, severity in zip(
                converted.results, converted.keys, converted.severities
            ):
                # One finding per rule and place: a file under two package roots
                # of different ecosystems (a .js file in a Python package that
                # also has a package.json below it) is matched by both scans.
                if key in seen:
                    index = seen[key]
                    if severity_rank[severity] > severity_rank[kept_severity[index]]:
                        results[index] = result
                        kept_severity[index] = severity
                    continue
                seen[key] = len(results)
                results.append(result)
                kept_severity.append(severity)

        if not owned and not verify_targets:
            self._plugin_log(
                f"No {', '.join(self._opts.ecosystems)} packages or "
                f"manifests found in {target_type} directory; nothing for GuardDog to scan.",
                target_type=target_type,
                level=logging.INFO,
            )

        failures.extend(
            self._prepare_rules(
                {eco for eco, _ in owned} | {t.ecosystem for t in verify_targets},
                results_dir,
            )
        )
        self._hit_limit_argv, self._hit_limit_error = (
            self._prepare_hit_limit() if owned or verify_targets else (None, None)
        )

        def not_run(ecosystem: str, what: str) -> bool:
            """True when a target of this ecosystem must not be run, recording why."""
            reason = self._rules_error.get(ecosystem) or self._hit_limit_error
            if reason is not None:
                self.targets_attempted += 1
                self.targets_failed += 1
                failures.append(f"{ecosystem} {what}: {reason}")
                return True
            if ecosystem in self._skip_ecosystems:
                self._plugin_log(
                    f"Not running GuardDog on {ecosystem} {what}: none of options.rules "
                    "exists for that ecosystem.",
                    target_type=target_type,
                    level=logging.INFO,
                )
                return True
            return False

        # Outside the scanned and output directories (see _staging_parent): a staging
        # tree inside the output directory was walked by trivy-repo and removed
        # under it. Under --sandbox $TMPDIR is invisible to GuardDog (it took the
        # missing path for a package name and tried to download it), so the
        # staging tree is made the scope's scan target, which the sandbox lets it read.
        results_dir.mkdir(parents=True, exist_ok=True)
        staging_parent, outside_the_trees = self._staging_parent(results_dir)
        with contextlib.ExitStack() as cleanup:
            cleanup.callback(shutil.rmtree, staging_parent, ignore_errors=True)
            scope = active_scope()
            if outside_the_trees and isinstance(scope, SandboxScope):
                cleanup.enter_context(
                    sandbox_scope(replace(scope, scan_target=staging_parent))
                )
            for index, ((ecosystem, root), root_files) in enumerate(
                sorted(owned.items(), key=lambda kv: (kv[0][0], kv[0][1].as_posix()))
            ):
                label = self._label(root)
                if not_run(ecosystem, f"scan of {label or '.'}"):
                    continue
                self.targets_attempted += 1
                staging = staging_parent / f"{index:04d}"
                staging.mkdir()
                self._stage(root, root_files, staging)
                document, reason = self._scan_package(
                    _Target("scan", ecosystem, root, label),
                    staging,
                    results_dir / "invocations" / f"scan-{index:04d}",
                )
                if document is not None:
                    add(
                        convert_guarddog_scan_result(
                            document,
                            uri_prefix=label,
                            ecosystem=ecosystem,
                            include_capabilities=self._opts.include_capabilities,
                        )
                    )
                if reason is not None:
                    self.targets_failed += 1
                    failures.append(f"{ecosystem} scan of {label or '.'}: {reason}")

        offline = self._is_offline_mode()
        for index, vtarget in enumerate(verify_targets):
            if not_run(vtarget.ecosystem, f"verify of {vtarget.label}"):
                continue
            self.targets_attempted += 1
            if offline:
                self.targets_failed += 1
                failures.append(
                    f"{vtarget.ecosystem} verify of {vtarget.label}: not attempted, "
                    "because options.verify downloads every dependency from its "
                    "registry and ASH is in offline mode (ASH_OFFLINE). Set "
                    "scanners.guarddog.options.verify to false for offline scans."
                )
                continue
            entries, reason = self._verify_manifest(
                vtarget, results_dir / "invocations" / f"verify-{index:04d}"
            )
            if entries is not None:
                try:
                    manifest_text = vtarget.path.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    manifest_text = ""
                for entry in entries:
                    if not isinstance(entry, dict) or not isinstance(
                        entry.get("result"), dict
                    ):
                        continue
                    name = str(entry.get("dependency") or "")
                    version = entry.get("version")
                    add(
                        convert_guarddog_scan_result(
                            entry["result"],
                            uri_prefix="",
                            ecosystem=vtarget.ecosystem,
                            include_capabilities=self._opts.include_capabilities,
                            dependency=(name, str(version) if version else None),
                            manifest_uri=vtarget.label,
                            manifest_line=manifest_line_for(manifest_text, name),
                        )
                    )
            if reason is not None:
                self.targets_failed += 1
                failures.append(
                    f"{vtarget.ecosystem} verify of {vtarget.label}: {reason}"
                )

        self._post_scan(target=target, target_type=target_type)
        for failure in failures:
            self.errors.append(failure)
            self._plugin_log(failure, target_type=target_type, level=logging.ERROR)

        # A version probe the dependency check left owed is run here, before the run
        # below names the version, as the base SARIF step runs it for the scanners
        # that reach that step (GuardDog builds its own run). The check leaves it
        # owed when uv's availability check said no and the scan kept the uv route,
        # and such a run through uv named no version. Nothing is run when the check
        # already recorded a version, or on a direct route, whose copy's version was
        # recorded when the route was chosen.
        self.resolve_deferred_tool_version()

        report = SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(
                        driver=ToolComponent(
                            name="GuardDog",
                            version=self.tool_version,
                            informationUri=AnyUrl(
                                "https://github.com/DataDog/guarddog"
                            ),
                            rules=[rules[k] for k in sorted(rules)],
                        )
                    ),
                    results=results,
                    invocations=[
                        Invocation(
                            commandLine=f"guarddog <ecosystem> scan|verify ({self.targets_attempted} invocation(s))",
                            startTimeUtc=self.start_time,
                            endTimeUtc=self.end_time,
                            executionSuccessful=not failures,
                            exitCode=self.exit_code,
                            exitCodeDescription="\n".join(failures),
                            workingDirectory=ArtifactLocation(
                                uri=get_shortest_name(input=target)
                            ),
                        )
                    ],
                )
            ],
        )
        with open_for_write(results_dir.joinpath("guarddog.sarif")) as handle:
            handle.write(report.model_dump_json(exclude_none=True, exclude_unset=True))

        if failures:
            # Every invocation that failed is a package or manifest GuardDog did not
            # check, so the run is not a clean scan however many others succeeded --
            # the same reasoning as cfn_nag_scanner's unrendered templates. Raised
            # after the report is on disk so the findings that were produced are kept.
            if self.targets_failed:
                summary = (
                    f"GuardDog did not complete {self.targets_failed} of "
                    f"{self.targets_attempted} target(s), so this run is not a clean scan"
                )
            else:
                summary = "GuardDog's configuration is not usable, so this run is not a clean scan"
            raise ScannerError(f"{summary}: {' | '.join(failures)}")
        return report
