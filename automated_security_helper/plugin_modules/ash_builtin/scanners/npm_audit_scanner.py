"""Module containing the NPM Audit security scanner implementation."""

import copy
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import (
    Annotated,
    ClassVar,
    Dict,
    List,
    Literal,
    Any,
    Optional,
    Sequence,
    Set,
    TypeGuard,
)

from pydantic import Field, PrivateAttr, model_validator
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.scanner_facets import (
    FacetDecl,
    FacetState,
    ScannerFacets,
)
from automated_security_helper.models.vocab import Severity, TargetType
from automated_security_helper.base.scanner_plugin import ScannerPluginConfigBase
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.models.core import ToolArgs
from automated_security_helper.models.core import (
    IgnorePathWithReason,
    ignore_paths_that_skip_scanning,
)
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
)
from automated_security_helper.base.uv_tool_mixin import (
    guarded_values_read,
    tool_name,
)
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.core.exceptions import (
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.schemas.scanner_output_ingest import unreadable_code
from automated_security_helper.schemas.sarif_schema_model import (
    Level,
    MultiformatMessageString,
    SarifReport,
    Run,
    Tool,
    ToolComponent,
    Result,
    ArtifactLocation,
    Location,
    PhysicalLocation,
    PhysicalLocation2,
    Region,
    Message,
    Message1,
    PropertyBag,
    ReportingDescriptor,
    Invocation,
)
from automated_security_helper.utils.error_text import ESCAPE_CODES, shown_tool_stderr
from automated_security_helper.utils.get_scan_set import honors_ignore_files, scan_set
from automated_security_helper.utils.link_exclusions import drop_ignored
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.sandbox.fs_guard import open_for_write
from automated_security_helper.utils.get_shortest_name import get_shortest_name
from automated_security_helper.utils.package_identity import (
    NPM_LOCKFILE_NAMES,
    PACKAGE_PATH_KEY,
    PACKAGE_VERSION_KEY,
    ROOT_ADVISORIES_KEY,
    NpmLockIndex,
    identity_properties,
    install_path,
)
from automated_security_helper.utils.package_manager_child import (
    package_manager_child,
    refused_inputs,
)
from automated_security_helper.utils.subprocess_utils import find_executable
from automated_security_helper.utils.suppression_matcher import active_ignore_paths


# The top-level key each package manager's audit report always carries, clean or
# not. An exit status other than 0 without it means the audit did not run to a
# report. yarn is absent because its output is not one JSON document: see
# _parse_yarn_audit, which decides for yarn whether a report came back.
_REPORT_KEY = {"npm": "vulnerabilities", "pnpm": "advisories"}

# The shared escape pattern: every complete CSI or OSC sequence, the same set
# every other reader of tool output strips, so no side strips a code another
# keeps (a narrower CSI-only copy here left OSC hyperlinks in yarn's version
# answer and its NDJSON stdout).
_ANSI_ESCAPE = ESCAPE_CODES


def _without_an_exit_code(result: Dict[str, Any]) -> str:
    """Why an audit whose response has an error and no exit code produced no
    report. The flags are read before the code: with ``post_run_error`` the audit
    ran and ASH stopped it before it finished; without, it never ran."""
    if result.get("post_run_error") is True:
        return f"did not finish: {result['error']}"
    return f"did not run: {result['error']}"


def _has_problem_text(problems: List[str]) -> bool:
    """Whether the kept segments say anything.

    The parse loops keep every non-event segment, whitespace-only ones
    included, so a value that spans such a line keeps its whole spelling for
    the redaction. Whether yarn REPORTED anything is this question instead:
    whitespace alone is no error of yarn's, and must neither demote a real
    advisory stream nor turn the no-report wording into an error wording
    with nothing to show."""
    return any(piece.strip() for piece in problems)


# Advisory severity to SARIF level, for npm, yarn and pnpm alike.
_SEVERITY_LEVEL = {
    "critical": Level.error.value,
    "high": Level.error.value,
    "moderate": Level.warning.value,
    "low": Level.note.value,
    "info": Level.note.value,
}

# Advisory severity to the ASH severity a result declares (``issue_severity``,
# which utils/severity_ladder.result_severity reads first) when no CVSS score
# backs its rule. Without it the SARIF level decided, and the ladder reads
# ``error`` as CRITICAL and ``note`` as LOW, so an unscored high advisory was
# graded CRITICAL and an info one LOW. With a usable score the rule's
# security_severity is copied onto the result instead (sarif_utils).
_SEVERITY_GRADE = {
    "critical": Severity.CRITICAL.value,
    "high": Severity.HIGH.value,
    "moderate": Severity.MEDIUM.value,
    "low": Severity.LOW.value,
    "info": Severity.INFO.value,
}

# npm's severity words, lowest first.
_SEVERITY_ORDER = ("info", "low", "moderate", "high", "critical")


def _usable_cvss_score(cvss: Any) -> float | None:
    """The CVSS score in an advisory's ``cvss`` object, or None when it has none.

    npm writes ``{"score": 0, "vectorString": null}`` for an advisory with no
    CVSS vector, and may write ``null`` for the object itself; pnpm's and yarn's
    v1 advisories may carry no object. A missing object raised on ``.get``, and
    a 0 was attached to the rule as its security-severity, which GHAS forwards
    as "0", below its Low bucket, and which the normalizer skips as no score.
    A score counts when it is a number in (0, 10].
    """
    if not isinstance(cvss, dict):
        return None
    score = cvss.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    if not 0 < score <= 10:
        return None
    return float(score)


# The userinfo of a URL (``https://user:token@host``), masked in log excerpts.  # pragma: allowlist secret
_URL_USERINFO = re.compile(r"(://)[^\s/@]+@")

# Shown in place of a tool's text when the values to redact could not be read.
_TOOL_TEXT_NOT_SHOWN = "(not shown)"


def _shown_tool_text(text: Any, values: Sequence[str] | None) -> str:
    """``text``, a tool's own words, as it may be shown or recorded.

    Redacted of ``values`` (the env-read values, ``shown_tool_stderr``) and
    then with any URL's userinfo masked whole. A registry URL a tool quotes
    can carry its credentials inline (``https://user:token@host/``), and the  # pragma: allowlist secret
    user part is not one of the env-read values, so the redaction alone showed
    it. The mask ran on the debug summary's first stderr line only; the audit
    failure's reason, the yarn error detail and a raised exception's text
    reached ScannerError and the persisted results with the user part shown.
    Every tool-text path goes through here.

    ``values`` is ``None`` when the hook that reads them could not be read. The
    text is then not shown at all: with no value set to redact, showing it would
    print what the values would have hidden, so a fixed placeholder takes its
    place.
    """
    if values is None:
        return _TOOL_TEXT_NOT_SHOWN
    return _URL_USERINFO.sub(r"\1***@", shown_tool_stderr(str(text), values))


# One comparator of an npm advisory range: an operator, a version and an
# optional prerelease or build suffix.
_RANGE_COMPARATOR = re.compile(
    r"^(<=|>=|<|>|=)?v?(\d+\.\d+\.\d+)([-+][0-9A-Za-z.+-]*)?$"
)

# An installed version the range check reads: a plain MAJOR.MINOR.PATCH. Any
# suffix is semver's prerelease or build metadata, whose place in a range is
# npm's to decide (``_version_in_range``).
_PLAIN_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def _version_in_range(version: Any, vulnerable_range: Any) -> bool | None:
    """Whether ``version`` is inside npm's ``vulnerable_range``, or None.

    npm audit lists every installed copy of a package under each of its
    advisories, so a copy at a fixed version carried the advisory of another
    copy, and one GHSA split into several ranges (minimist's ``<0.2.4`` and
    ``>=1.0.0 <1.2.6``) was reported once per range on every copy. The range
    grammar read here is the one advisories use: alternatives joined by
    ``||``, each a run of comparators (``<``, ``<=``, ``>``, ``>=``, ``=`` or a
    bare version) that all have to hold, and ``*`` for everything.

    None, which the caller reads as "keep the result", whenever the answer is
    not certain: no version, a version or comparator that does not parse
    (``^``, ``~``, ``x`` ranges, hyphen ranges), or a prerelease version or
    bound, whose place in a range npm's semver decides by rules not reproduced
    here. An alternative that does not parse leaves the answer uncertain only
    when no readable alternative covers the copy: one that does settles it
    (True), as the union's meaning says. A bound's suffix is never handed to packaging: semver reads
    ``2.0.0-0`` (the upper bound node's semver writes for ``^1``) as a
    prerelease below 2.0.0, while packaging reads it as a post-release above
    it, so ``>=2.0.0-0`` against an installed 2.0.0 would have read False and
    dropped a result the range covers. The installed version gets the same
    rule, by its text: only a plain MAJOR.MINOR.PATCH is compared. A numeric
    suffix (``1.2.5-1``, ``2.0.0-0``, a date stamp, ``-r1``) is a semver
    prerelease, below its release, but packaging reads it as a post-release
    above it, and ``is_prerelease`` is False for that, so an installed
    ``1.2.5-1`` against ``<1.2.5`` read False and the result was dropped
    where npm's semver (with ``includePrerelease``) counts it as vulnerable.
    """
    from packaging.version import InvalidVersion, Version

    if not isinstance(version, str) or not isinstance(vulnerable_range, str):
        return None
    installed_text = version.strip().lstrip("v")
    if not _PLAIN_VERSION.match(installed_text):
        return None
    try:
        installed = Version(installed_text)
    except InvalidVersion:
        return None
    text = vulnerable_range.strip()
    if text in ("", "*"):
        return True
    # Three-valued over the alternatives: one that covers the copy decides
    # (True), whatever the others read; an alternative the grammar does not
    # read makes the answer uncertain (None) only when no other covers the
    # copy. Returning None at the first unreadable alternative read
    # ``<0.2.4 || ^1.0.0`` against 0.1.0 as uncertain, which the readable
    # branch had already settled.
    outcome = False
    uncertain = False
    for alternative in text.split("||"):
        holds: bool | None = True
        for comparator in alternative.split():
            match = _RANGE_COMPARATOR.match(comparator)
            if match is None or match.group(3):
                holds = None
                break
            operator, bound_text = match.group(1) or "=", match.group(2)
            try:
                bound = Version(bound_text)
            except InvalidVersion:
                holds = None
                break
            if operator == "<":
                holds = holds and installed < bound
            elif operator == "<=":
                holds = holds and installed <= bound
            elif operator == ">":
                holds = holds and installed > bound
            elif operator == ">=":
                holds = holds and installed >= bound
            else:
                holds = holds and installed == bound
        if holds is None:
            uncertain = True
            continue
        outcome = outcome or holds
    if outcome:
        return True
    return None if uncertain else False


def _grade_properties(severity: str) -> Dict[str, str]:
    """The ``issue_severity`` a result declares from its advisory's severity word,
    for an advisory with no usable CVSS score; empty for a word not in the table,
    which leaves the SARIF level to decide as before."""
    grade = _SEVERITY_GRADE.get(str(severity).lower())
    return {"issue_severity": grade} if grade else {}


def _ndjson_lines(text: str) -> List[str]:
    """The lines of NDJSON output, split at line feeds only, terminators kept.

    ``str.splitlines`` also splits at U+2028, U+2029, U+0085, U+000B, U+000C
    and the other separators Unicode names, which a JSON string may hold as it
    is (``JSON.stringify`` writes them unescaped), so an advisory title holding
    one broke its event line in two: neither half parsed, and a yarn 1 advisory
    was dropped while a yarn 4 report was read as an error.
    """
    pieces = text.split("\n")
    lines = [piece + "\n" for piece in pieces[:-1]]
    if pieces[-1]:
        lines.append(pieces[-1])
    return lines


def _berry_deprecation_line(line: Any) -> bool:
    """Whether a `yarn npm audit --json` (yarn 4) line lists a deprecation.

    yarn 4 lists deprecated packages in the advisory stream, with an ID such as
    ``"mkdirp (deprecation)"`` and no advisory URL. A deprecation is not a
    vulnerability (npm audit does not report them either), but the line is
    yarn's: it shows the audit ran, where an advisory-shaped line the reader
    cannot read does not.
    """
    children = line.get("children") if isinstance(line, dict) else None
    if not isinstance(children, dict):
        return False
    advisory_id = children.get("ID")
    return isinstance(advisory_id, str) and advisory_id.endswith("(deprecation)")


def _shown_lockfile(lock_file: Path | None, target_path: Path | str) -> str | None:
    """``lock_file`` relative to the scanned target as a POSIX path, or None.

    The place a yarn or pnpm result came from: those tools name no install
    path, so without it findings from two projects for one package, version
    and advisory were identical. Lexical first: a linked lockfile is reported
    where it sits in the tree. Resolved only as a fallback: when the two paths
    reached the scanner in different spellings of one tree (a root named
    through a link while the walk returned the real path, or the reverse), the
    lexical compare raised, this answered None, and every result of the
    lockfile lost its package identity while the range exclusion was silently
    off; both sides resolved place it. The fallback resolves the lockfile's
    directory and keeps its own name: resolving the file itself followed a
    lockfile that is a link to its target, so ``app/package-lock.json`` linked
    to ``shared/package-lock.json`` was reported as the target, and two projects
    sharing one linked lockfile collapsed into one identity.
    """
    if lock_file is None:
        return None
    root = Path(target_path)
    try:
        return (
            Path(os.path.abspath(lock_file))
            .relative_to(Path(os.path.abspath(root)))
            .as_posix()
        )
    except ValueError:
        pass
    try:
        lock = Path(lock_file)
        return (
            (lock.parent.resolve() / lock.name).relative_to(root.resolve()).as_posix()
        )
    except (ValueError, OSError):
        # Not silent: with no relative form the lockfile's results keep the
        # node_modules/<package>/package.json install location with no
        # identity fingerprints, so a node_modules ignore path drops them and
        # findings from two projects for one package collapse (issue #1125's
        # shape). Seen only for a lockfile outside the scanned directory.
        ASH_LOGGER.warning(
            f"npm-audit: {lock_file} is not under the scanned directory "
            f"{target_path}, so its results keep the install-location URI "
            "(node_modules/<package>/package.json): a node_modules ignore "
            "path drops them, and copies of one package in two such "
            "projects share one identity",
            extra=NO_MARKUP,
        )
        return None


#: The ``partialFingerprints`` key an npm-audit result carries when it is located
#: at its lockfile. See :func:`_identity_fingerprints`.
IDENTITY_FINGERPRINT_KEY = "ashNpmAuditFinding/v1"


def _synthetic_uri(package_location: str) -> str:
    """The install-location URI an advisory was reported at before lockfile
    locations: ``node_modules/<package>/package.json``.

    Kept as the place a result is deduplicated under (one result per advisory
    and package copy) and as the location when no lockfile is known.
    """
    return f"node_modules/{package_location}/package.json"


def _advisory_location(
    lockfile: str | None, package_location: str, line: int | None = None
) -> Location:
    """Where an advisory is reported: the lockfile it was audited from.

    The lockfile exists in the checkout, is first-party content that a
    ``node_modules`` ignore path never matches, and is the file a fix edits.
    ``line`` is the 1-based line of the vulnerable package's entry when the
    lockfile format lets the scanner read it cheaply (an npm lockfile's
    ``packages`` key); without one the location has no region, never a made-up
    line. With no lockfile known (a report converted on its own) the install
    location the scanner always wrote is kept.
    """
    if lockfile is None:
        uri = _synthetic_uri(package_location)
        region = Region(startLine=1, startColumn=1)
    else:
        uri = lockfile
        region = Region(startLine=line) if line else None
    return Location(
        physicalLocation=PhysicalLocation(
            root=PhysicalLocation2(
                artifactLocation=ArtifactLocation(uri=uri),
                region=region,
            )
        )
    )


def _identity_fingerprints(
    lockfile: str | None,
    rule_id: str,
    package_name: str,
    version: Any,
    install_location: Any,
    chain: Any = None,
) -> Dict[str, str]:
    """``partialFingerprints`` that keep findings in one lockfile apart.

    Located at the lockfile, two advisories (or two copies of one package) share
    a file and often a line, so the location no longer tells them apart. This
    hash is built from what does: the rule id, the package name, the installed
    version, where that copy is installed (an npm lockfile key, which is the
    dependency chain of a nested copy) and the dependency paths a yarn or pnpm
    report lists. Empty when the result keeps its install-location URI, which
    already carries the package.
    """
    if lockfile is None:
        return {}
    chain_text = (
        "\x1e".join(sorted(str(item) for item in chain))
        if isinstance(chain, (list, tuple, set))
        else ""
    )
    parts = (
        rule_id,
        package_name,
        "" if version is None else str(version),
        "" if install_location is None else str(install_location),
        chain_text,
    )
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8", "surrogatepass"))
    return {IDENTITY_FINGERPRINT_KEY: digest.hexdigest()[:32]}


# Where a yarn audit's advisories sit in the per-lockfile document, after
# _parse_yarn_audit has put all three yarn output formats into one shape.
_YARN_ADVISORIES_KEY = "yarn_advisories"

_SEMVER_MAJOR = re.compile(r"^\s*v?(\d+)\.\d+")

#: Seconds the ``npm --version`` dependency probe may take. Every other
#: subprocess the scanner starts is bounded; an unbounded probe could hold the
#: dependency check (and so the scan) for as long as a wedged npm took.
_VERSION_PROBE_TIMEOUT_SECONDS = 30.0

#: The package manager each lockfile is audited with.
_LOCKFILE_BINARY = {
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "npm-shrinkwrap.json": "npm",
    "package-lock.json": "npm",
}


def _machine_architecture() -> str:
    """The host's architecture in the install-command table's vocabulary.

    ``platform.machine()`` names the CPU (``x86_64``, ``AMD64``, ``aarch64``,
    ``arm64``); the table keys are ``amd64`` and ``arm64``. Pointer width
    decided this before, which read every 64-bit host, 64-bit ARM included,
    as ``amd64`` and a 32-bit one as ``arm64``, so an ``arm64`` entry could
    never be selected where it applied. A name outside both families is
    returned as spelled, lowercased, and matches no entry.
    """
    import platform

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        return "amd64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine


# In a Node crash dump: the "file.js:LINE" header above the offending source
# line, and a line that names its error ("Error: ...", "Ls [RequestError]: ...").
_SOURCE_LOCATION = re.compile(r"^\S+\.[cm]?js:\d+$")
_NAMED_ERROR = re.compile(r"(?:^|\s|\[)\w*Error\]?:\s")


class NpmAuditScannerConfigOptions(ScannerOptionsBase):
    offline: Annotated[
        bool,
        Field(
            description="Treat this scanner as offline. npm, pnpm and yarn audit only against the package registry's advisory service, so offline npm-audit audits nothing: each lockfile is listed as not scanned, with a lockfile the scanner is reported MISSING, and with none it is SKIPPED. When true, this scanner is offline even if ASH is not. ASH's own offline mode (--offline or ASH_OFFLINE) applies whatever this is set to; false follows it.",
            default=False,
        ),
    ]


class NpmAuditScannerConfig(ScannerPluginConfigBase):
    name: Literal["npm-audit"] = "npm-audit"
    enabled: bool = True
    options: Annotated[
        NpmAuditScannerConfigOptions, Field(description="Configure NpmAudit scanner")
    ] = NpmAuditScannerConfigOptions()


#: Why npm-audit does not run offline; see NpmAuditScanner.validate_plugin_dependencies.
_OFFLINE_REASON = (
    "offline: npm, yarn and pnpm audit a lockfile by asking the registry for its "
    "advisories, and offline npm audit reads none and reports every lockfile "
    "clean, so ASH does not run it offline. Scan online, or exclude npm-audit "
    "with --exclude-scanners"
)


@ash_scanner_plugin
class NpmAuditScanner(ScannerPluginBase[NpmAuditScannerConfig]):
    """NpmAuditScanner implements IaC scanning using `npm/yarn/pnpm audit` based on the lock files discovered in the source directory."""

    display_name = "npm audit"
    docs_summary = "Dependency vulnerability checks"
    covers = ("Node.js",)

    #: npm-audit runs npm, yarn or pnpm. See ScannerPluginBase.python_only.
    python_only: ClassVar[bool | None] = False

    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        network=True,
        cache_paths=("~/.npm",),
        # npm cannot audit without writing its cache (the registry metadata the
        # vulnerable ranges come from) and logs, both under npm_config_cache.
        cache_env=("npm_config_cache",),
        env_prefixes=("npm_config_", "NPM_CONFIG_"),
        # How a sandboxed yarn is kept from the repository's settings and from
        # running its yarn-path (see utils/package_manager_child.py).
        env_names=("YARN_IGNORE_PATH", "YARN_RC_FILENAME"),
    )

    # npm, yarn and pnpm audit by asking the registry, so offline there is nothing to
    # run: validate_plugin_dependencies says no, as snyk-code's does.
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.SKIP_OFFLINE

    #: The facets register row (base/scanner_facets.py). Declaration only.
    #: npm audit reports vulnerable packages. The SARIF location is the
    #: lockfile the audit ran against, set by this adapter (npm audit's output
    #: names no file), a locator and not a resource, so resource_id is n/a and
    #: the register's must-not row holds the adapter to never writing
    #: ``ash_resource_id``. Native fields are quoted from the committed native
    #: report (tests/test_data/scanners/npmaudit/npm.json).
    facets: ClassVar[ScannerFacets] = ScannerFacets(
        rule_id=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>.via[]."url" (the GHSA id, '
            'synthesized as the ruleId); "npm-audit-transitive-<name>" for '
            "a transitive-only entry",
            reason="an advisory with no usable URL segment falls back to "
            "npm-<package>-<source id> (npm-<package> when it has no source "
            "id), and a v1 advisory (yarn, pnpm) takes the last segment of "
            "its own url the same way (_advisory_id)",
        ),
        severity=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>.via[]."severity", else the '
            'entry\'s "severity"',
        ),
        file_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(no native file) the lockfile the audit ran against "
            "(package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml or "
            "yarn.lock), relative to the scan root",
            reason="npm audit, yarn audit and pnpm audit name no file, and the "
            "node_modules/<package>/package.json install location they imply "
            "usually is not in the checkout and matches a node_modules ignore "
            "path, so the adapter reports the lockfile; the install location "
            "is kept in the package_path property. A report converted with no "
            "lockfile known keeps the install-location URI",
        ),
        line_range=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(no native line) the 1-based line of the package's "
            "entry in an npm lockfile's packages map, read by the adapter",
            reason="a lockfile-located result with no readable entry "
            "(yarn.lock, pnpm-lock.yaml, a lockfile v1, a node npm names no "
            "entry for) carries no region; a lockfile line is never invented. "
            "A report converted with no lockfile known keeps the line 1 "
            "placeholder its install location always carried",
        ),
        column=FacetDecl(
            state=FacetState.NA,
            reason="npm audit output carries no column; a lockfile-located "
            "result gets none, and a report converted with no lockfile known "
            "keeps the column 1 (with line 1) placeholder its install "
            "location always carried",
        ),
        message=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>.via[]."title" composed with '
            'the package, "range" and "url"',
        ),
        resource_id=FacetDecl(
            state=FacetState.NA,
            reason="LOCATOR-ONLY (set by the adapter): the URI is the lockfile "
            "the audit ran against, a locator; the findings are packages, "
            "not resources",
        ),
        resource_type=FacetDecl(
            state=FacetState.NA,
            reason="npm audit output names no resource; findings are packages",
        ),
        package_name=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>."name"',
        ),
        package_version=FacetDecl(
            state=FacetState.MAPPED,
            native_field="installed version read from the lockfile beside the "
            "manifest (npm audit's own report gives only a vulnerable range)",
            reason="npm 7+ path; a yarn or pnpm advisory lists the installed "
            "versions in its findings, and one with none gets no version",
        ),
        package_path=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>."nodes" resolved against the '
            "lockfile entry for the install path",
            reason="npm 7+ path only: yarn and pnpm do not say where a copy is "
            "installed, so their results carry package_path as None",
        ),
        taxonomy_cve=FacetDecl(
            state=FacetState.NA,
            reason="npm audit names no CVE field: the advisory id carried as "
            'the ruleId is vulnerabilities.<name>.via[]."url" (a GHSA id), '
            "and the flat CVE column reads CVE-shaped rule ids only",
        ),
        taxonomy_cwe=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>.via[]."cwe" (and the v1 '
            'advisory "cwe"), written as CWE-<n> rule tags by _cwe_tags and '
            'kept in the result property "cwe"',
        ),
        fingerprints=FacetDecl(
            state=FacetState.MAPPED,
            native_field="(no native fingerprint) result "
            "partialFingerprints.ashNpmAuditFinding/v1, ASH-composed: a hash of "
            "the rule id, package name, installed version, install path and "
            "dependency paths",
            reason="written when the result is located at its lockfile, where "
            "findings of one lockfile share a file and often a line",
        ),
        fix_available=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>."fixAvailable"',
            reason="npm 7+ path; a v1 advisory (yarn 1-3, pnpm) takes it from "
            'its "patched_versions" (a non-empty range other than <0.0.0), '
            "and a yarn 4 line carries none",
        ),
        remediation_text=FacetDecl(
            state=FacetState.UNCONFIRMED,
            reason="UNCONFIRMED: not classified by the survey; the adapter "
            'writes a composed "recommendation" property, but the flat model '
            "has no remediation column to read it and npm audit's native "
            "fixAvailable is a flag or a fix object, not text",
        ),
        snippet=FacetDecl(
            state=FacetState.NA,
            reason="a package advisory has no source code snippet",
        ),
        references=FacetDecl(
            state=FacetState.MAPPED,
            native_field='vulnerabilities.<name>.via[]."url" (rule helpUri), '
            "read into the flat references when the result carries no "
            "relatedLocations",
            reason="a v1 advisory's native references and cves keys are not "
            "read (the record takes only its url, title, severity, cvss, cwe, "
            "ranges and findings), so the advisory url is its only reference",
        ),
        tags=FacetDecl(
            state=FacetState.MAPPED,
            native_field="rule properties.tags (ASH-composed: security, "
            "npm-audit, the severity word), read into the flat tags when the "
            "result carries none",
        ),
        extras=FacetDecl(
            state=FacetState.MAPPED,
            native_field="result properties bag (vulnerable_versions, "
            "recommendation, severity, cwe, cvss, package identity) passed "
            "through to the flat properties",
        ),
    )

    #: The operational register row (base/scanner_operational_facets.py),
    #: checked against the production declarations it mirrors by
    #: tests/unit/plugin_modules/test_scanner_operational_facets_consistency.py.
    operational_facets: ClassVar[opsf.ScannerOperationalFacets] = (
        opsf.ScannerOperationalFacets(
            scanner_name="npm-audit",
            network=opsf.NetworkFacet(
                fetch_kind=opsf.FetchKind.CONTENT_FETCH,
                fetches=(
                    opsf.Fetched.ADVISORY_FEED,
                    opsf.Fetched.PACKAGE_METADATA,
                ),
                prefetch=(),
                offline_outcome=opsf.OfflineOutcome.NOT_RUN,
                offline_reason=(
                    "npm, yarn and pnpm audit a lockfile by asking the registry, so an "
                    "offline run would read every lockfile as clean; the scanner does "
                    "not run, each lockfile is listed as not scanned with the reason, "
                    "and it is MISSING when lockfiles exist and SKIPPED when none do"
                ),
                offline_strategy=OfflineStrategy.SKIP_OFFLINE,
                sandbox_network=opsf.SandboxNetwork.ONLINE,
                source=(
                    "npm_audit_scanner.py offline_strategy, sandbox_requirements and "
                    "dependency_unavailable_reason; the audit is the network call"
                ),
            ),
            output=opsf.OutputFacet(
                native_formats=(opsf.OutputFormat.TOOL_JSON,),
                side_reports=(),
                non_finding_artifacts=(),
                note="three dialects: npm, yarn and pnpm; the SARIF URI is synthesized",
            ),
            targets=opsf.TargetsFacet(
                kinds=(opsf.TargetKind.DEPENDENCY_LOCKFILES,),
                tool_type=ScannerToolType.SCA,
                selection=(
                    "lockfile discovery over the scan set: package-lock.json, "
                    "npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml; one audit per "
                    "lockfile, shrinkwrap outranks package-lock"
                ),
            ),
            runtime=opsf.RuntimeFacet(
                kind=opsf.RuntimeKind.NODE_SUBCOMMAND,
                external_programs=("node", "npm", "yarn", "pnpm"),
                invocations=opsf.Invocations.PER_TARGET,
                invocation_note="one subprocess per lockfile, by the package manager that owns it",
                python_only=False,
                use_uv_tool=False,
            ),
            runtime_compat=opsf.RuntimeCompatFacet(rows=()),
            platforms=opsf.PlatformsFacet(
                provisionable=(),
                note="the Node.js toolchain is the user's; ASH installs none of it",
            ),
            severity=opsf.SeverityFacet(
                severity_class=opsf.SeverityClass.NATIVE,
                note="npm's own critical/high/moderate/low/info scale is mapped (npm_audit_scanner.py severity tables)",
            ),
            silencing=opsf.SilencingFacet(
                tool_side=(),
                none_reason="no tool-side silencing surface was surveyed for npm audit; ASH suppressions are the surface this register records",
            ),
            identity=opsf.IdentityFacet(
                fingerprint_class=opsf.FingerprintClass.STABLE_COMPUTED,
                note="each result carries partialFingerprints.ashNpmAuditFinding/v1, "
                "a hash ASH computes from the rule id, package name, installed "
                "version, install path and dependency paths, so findings in one "
                "lockfile stay distinct although they share its location. Stable "
                "for an unchanged install: the hash includes the install path "
                "and the tool-reported dependency paths, so a dedupe or "
                "hoisting that moves a copy re-keys its fingerprint",
            ),
            extensibility=opsf.ExtensibilityFacet(
                custom_rules=opsf.CustomRules.NONE,
                env_prefixes=("npm_config_", "NPM_CONFIG_"),
                options_surface="typed options only; npm's own configuration is passed through the environment under the sandbox",
            ),
            exit_codes=opsf.ExitCodesFacet(
                success_exit_codes=(0, 1),
                semantics="the base default {0, 1}; the adapter owns the audit-failure handling",
            ),
            provenance=opsf.ProvenanceFacet(
                source=opsf.ProvenanceSource.USER_INSTALLED,
                selection_surfaces=(),
                upstream_license=opsf.LICENSE_NOT_READ,
            ),
            prerequisites=opsf.PrerequisitesFacet(
                kinds=(opsf.Prerequisite.LOCKFILE, opsf.Prerequisite.NODE_RUNTIME),
                note="a lockfile must exist (a manifest alone is not auditable) and the Node.js runtime must be installed",
            ),
        )
    )

    #: Lockfiles the ignore paths dropped from the last package selection
    #: (``_package_manifests``), so ``_lockfile_beside`` never picks one of them
    #: for a package whose manifest stayed in the scan set.
    # Per scanned tree (its root), the lockfiles the last selection of that
    # tree kept and the ones an ignore path dropped: ``_lockfile_beside`` reads
    # them for a manifest under that root (``_package_manifests``).
    _lockfile_selection: Dict[Path, tuple[Set[Path], Set[Path]]] = PrivateAttr(
        default_factory=dict
    )

    #: The ignore list the last ``scan()`` call was handed (None when it was
    #: handed none), so ``nothing_to_scan_reason`` answers from the selection
    #: that scan made, not from one recomputed from the config.
    _handed_ignore_paths: List[IgnorePathWithReason] | None = PrivateAttr(default=None)

    def model_post_init(self, context):
        if self.config is None:
            self.config = NpmAuditScannerConfig()
        self.command = "npm"
        self.tool_type = ScannerToolType.SCA
        self.args = ToolArgs(
            format_arg="--output",
            format_arg_value="json",
            output_arg="--file",
            scan_path_arg=None,
            extra_args=[],
        )
        super().model_post_init(context)

    @model_validator(mode="after")
    def setup_custom_install_commands(self) -> "NpmAuditScanner":
        """Set up custom installation commands for NPM."""
        # Get version and linux_type from config
        # Linux
        if "linux" not in self.custom_install_commands:
            self.custom_install_commands["linux"] = {}
        self.custom_install_commands["linux"]["amd64"] = []
        self.custom_install_commands["linux"]["arm64"] = []
        # macOS
        if "darwin" not in self.custom_install_commands:
            self.custom_install_commands["darwin"] = {}
        self.custom_install_commands["darwin"]["amd64"] = []
        self.custom_install_commands["darwin"]["arm64"] = []
        # Windows
        if "windows" not in self.custom_install_commands:
            self.custom_install_commands["windows"] = {}
        self.custom_install_commands["windows"]["amd64"] = []

        return self

    def _forced_binary_precluded_reason(self) -> Optional[str]:
        """Offline, a forced npm must not satisfy validation.

        The offline refusal below is a semantic verdict, not a presence probe:
        ``npm audit --offline`` prints a clean audit and exits 0, so a
        ``--binary-path`` record that outvoted it would turn an offline scan into
        a silent false clean. The same reason ``validate_plugin_dependencies``
        records, read from the same predicate.
        """
        return _OFFLINE_REASON if self._scanner_offline() else None

    def validate_plugin_dependencies(self) -> bool:
        """Validate the scanner configuration and requirements.

        False offline, whatever is installed. npm, yarn and pnpm audit a lockfile
        by asking the registry for the advisories that match it, and offline there
        is no registry to ask. npm does not say so: ``npm audit --json --offline``
        on a lockfile pinning lodash 4.17.15, which has published advisories,
        prints ``"vulnerabilities": {}`` and exits 0 (npm 10.9.4), which read as a
        clean audit. The reason is recorded for the MISSING row; with no lockfile to
        audit ScanPhase records the scanner SKIPPED instead.

        Online, True when npm is installed, or when a package manager that one
        of the source tree's lockfiles needs is: a yarn- or pnpm-only project
        was reported MISSING when npm alone was absent, though yarn or pnpm
        could audit it. With npm present, a lockfile whose own manager is absent
        is a failed target in ``scan()``, named with the manager it needed, as
        it always was; the check refuses only when nothing installed could
        audit anything, and its reason names the managers the tree needs. The
        tree is read for those managers only when npm is absent: with npm on
        PATH the answer is True whatever the tree holds, and the walk it took
        on every call (one more full selection per run, for a dependency check
        that asks only whether a tool is installed) decided nothing.

        The version probe (``npm --version``) is bounded like every other
        subprocess here, runs in a fresh empty directory under the results
        directory so npm reads no ``.npmrc`` of the scanned repository (its
        default working directory was the scanned root), and its answer is kept
        trimmed: the raw stdout, line feed included, went into every SARIF
        driver version, and a probe that printed nothing was reported as version
        ``1.0.0``. With nothing printed the version stays unknown.

        Returns:
            True if validation passes, False otherwise

        Raises:
            ScannerError: If validation fails
        """
        if self._scanner_offline():
            self.dependency_unavailable_reason = _OFFLINE_REASON
            # scan() is not called after a False, so the lockfiles the audit
            # would have read are recorded here; ScanPhase copies them onto
            # the MISSING row. The converted tree does not exist yet at this
            # point, so the source tree is what is recorded, through the same
            # guarded selection the package-manager check below reads.
            self.inputs_not_scanned = self._offline_skips(
                self._source_manifests(), "source"
            )
            return False
        if find_executable(tool_name(self)):
            self._probe_npm_version()
            return True
        needed = self._package_managers_needed() or {tool_name(self)}
        if not any(find_executable(binary) for binary in needed):
            names = ", ".join(sorted(needed))
            self.dependency_unavailable_reason = (
                f"{names} not found on PATH; the lockfiles in the scanned tree are "
                f"audited with {names}"
            )
            return False
        return True

    def _source_manifests(self) -> List[str]:
        """The source tree's package selection for the dependency check; empty
        when the selection cannot be made (the selection is scan()'s to fail
        loudly, the check only reads it)."""
        try:
            return self._package_manifests("source")
        except Exception as exc:
            ASH_LOGGER.debug(
                f"npm-audit: could not list the packages for the dependency check: "
                f"{type(exc).__name__}",
                extra=NO_MARKUP,
            )
            return []

    def _package_managers_needed(self) -> Set[str]:
        """The package managers the source tree's lockfiles are audited with."""
        needed: Set[str] = set()
        for manifest in self._source_manifests():
            lock_file = self._lockfile_beside(manifest)
            if lock_file is not None:
                needed.add(_LOCKFILE_BINARY.get(lock_file.name, tool_name(self)))
        return needed

    def _probe_npm_version(self) -> None:
        """Record npm's version from ``npm --version``, trimmed; unknown when
        it printed nothing. See ``validate_plugin_dependencies``.

        The probe directory holds an empty ``package.json``: npm 7+ loads its
        configuration before it answers ``--version`` and walks up from the
        working directory to the nearest directory with a ``package.json`` or
        ``node_modules`` to find the project whose ``.npmrc`` it reads. The
        results directory sits under the scanned root by default, so an empty
        probe directory still read the repository's ``.npmrc``; one with a
        manifest of its own is the project, and the walk stops there.
        """
        probe_dir: str | None = None
        try:
            results_dir = getattr(self, "results_dir", None)
            if results_dir is not None:
                Path(results_dir).mkdir(parents=True, exist_ok=True)
                probe_dir = tempfile.mkdtemp(prefix="ash-npm-version-", dir=results_dir)
                with open_for_write(Path(probe_dir) / "package.json") as handle:
                    handle.write("{}\n")
        except OSError:
            if probe_dir is not None:
                shutil.rmtree(probe_dir, ignore_errors=True)
            probe_dir = None
        try:
            response = self._run_subprocess(
                command=[tool_name(self), "--version"],
                stderr_preference="return",
                stdout_preference="return",
                cwd=probe_dir,
                timeout=_VERSION_PROBE_TIMEOUT_SECONDS,
            )
        finally:
            if probe_dir is not None:
                shutil.rmtree(probe_dir, ignore_errors=True)
        printed = _ANSI_ESCAPE.sub("", str(response.get("stdout") or "")).strip()
        lines = [line.strip() for line in printed.splitlines() if line.strip()]
        if lines:
            self.tool_version = lines[-1]

    #: Lockfiles npm-audit audits, in the order it looks for one beside a package.json.
    #: npm reads npm-shrinkwrap.json ahead of package-lock.json when both exist, and
    #: audits either; yarn.lock and pnpm-lock.yaml are audited with their own tools.
    LOCKFILE_NAMES: ClassVar[tuple[str, ...]] = (
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "package-lock.json",
    )

    def _scan_ignore_paths(self) -> List[IgnorePathWithReason]:
        """The ignore paths that keep a package out of this scan, computed as the
        orchestrator computes the list it hands ``scan()``: the entries that have
        not expired, less those the delivered tree's own config supplied
        (``client_supplied``, left to the SARIF step so their findings show as
        suppressed), and none under ``--ignore-suppressions``, which lifts every
        suppression (``models.core.ignore_paths_that_skip_scanning``)."""
        global_settings = getattr(
            getattr(self.context, "config", None), "global_settings", None
        )
        return ignore_paths_that_skip_scanning(
            active_ignore_paths(getattr(global_settings, "ignore_paths", None) or []),
            ignore_suppressions=bool(
                getattr(self.context, "ignore_suppressions", False)
            ),
        )

    def _package_manifests(
        self,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
    ) -> List[str]:
        """Every package.json in one tree: the scan set, or the work directory.

        The scan set leaves out a link whose target is outside the tree, so a
        package whose package.json is such a link would vanish here and its in-tree
        lockfile go unaudited with nothing failing. Such a package is taken from its
        lockfile instead, when a package.json sits beside it (by lstat) that the
        list left out, once per directory; scan() then refuses it. A lockfile with no
        package.json beside it is not a package.

        The scan set is taken without the files the ignore paths ignore, matched as
        ASH matches them when it drops findings (``link_exclusions.drop_ignored``):
        npm-audit read an ignored package's lockfile, and its results held it. The
        list is ``global_ignore_paths`` when ``scan()`` is handed one (the
        orchestrator's, which honors ``--ignore-suppressions`` and leaves the
        client-supplied entries to the SARIF step), less any entry whose
        expiration has passed, as every other reader of an ignore list filters
        it (``active_ignore_paths``); an empty list given is an empty list.
        Otherwise it is computed from the config the same way
        (``_scan_ignore_paths``). Recomputing it from the config alone discarded
        the list scan() was given, so the flag and the carve-out did not reach
        npm-audit's file selection.

        In a workspace scan the workspace's output directory is left out of the
        walk like the project's own (``workspace_output_dir``), as the other
        readers of the scan set leave it out.

        The lockfile re-add is for the LINK case only: a regular package.json the
        scan set left out was left out on purpose (an ignore path named it), and
        re-adding it from its lockfile audited a package the ignore entry had
        dropped. The lockfiles this selection kept, and the ones an ignore path
        dropped, are remembered per tree (``_lockfile_selection``) so
        ``_lockfile_beside`` chooses among the kept ones for a package whose
        manifest stayed in the set: it probes the filesystem, where a yarn.lock
        the ignore paths dropped, or one an ignore file (``.gitignore``) left
        out of the walk altogether, otherwise won over the package-lock.json
        beside it that the set kept. A link is still probed on the filesystem
        (the LINK case above: it is listed so that its refusal is recorded).
        """
        ignore_paths = (
            self._scan_ignore_paths()
            if global_ignore_paths is None
            else active_ignore_paths(
                list(global_ignore_paths), where="global_ignore_paths"
            )
        )
        workspace_output = getattr(self.context, "workspace_output_dir", None)
        ignored_lockfiles: Set[Path] = set()
        if target_type == TargetType.CONVERTED:
            tree_root = Path(self.context.work_dir)
            orig_scannable = list(self.context.work_dir.glob("**/*.*"))
        else:
            tree_root = Path(self.context.source_dir)
            walked = scan_set(
                source=self.context.source_dir,
                output=self.context.output_dir,
                honor_ignore_files=honors_ignore_files(
                    getattr(self.context, "config", None)
                ),
                run_id=getattr(self.context, "run_id", None),
                workspace_output_dir=(
                    str(workspace_output) if workspace_output else None
                ),
            )
            orig_scannable = drop_ignored(walked, self.context.source_dir, ignore_paths)
            kept = {Path(f) for f in orig_scannable}
            ignored_lockfiles = {
                Path(f)
                for f in walked
                if Path(f).name in self.LOCKFILE_NAMES and Path(f) not in kept
            }
        kept_lockfiles = {
            Path(f) for f in orig_scannable if Path(f).name in self.LOCKFILE_NAMES
        }
        self._lockfile_selection[tree_root] = (kept_lockfiles, ignored_lockfiles)
        manifests = [Path(f) for f in orig_scannable if Path(f).name == "package.json"]
        listed = {manifest.parent for manifest in manifests}
        for f in orig_scannable:
            pf = Path(f)
            manifest = pf.parent / "package.json"
            if (
                pf.name in self.LOCKFILE_NAMES
                and pf.parent not in listed
                and manifest.is_symlink()
            ):
                listed.add(pf.parent)
                manifests.append(manifest)
        return [manifest.as_posix() for manifest in manifests]

    def _lockfile_beside(self, package_file: str | Path) -> Path | None:
        """The lockfile npm-audit audits for *package_file*, or None.

        Among the lockfiles beside the manifest, the first in order that the
        last selection of the manifest's tree kept (``_lockfile_selection``):
        one an ignore path dropped, or one an ignore file left out of the walk,
        is passed over in favor of a kept one beside it. When no kept lockfile
        sits beside the manifest, the first present one not named by an ignore
        path is the answer, as it was before the selection existed: a package
        whose only lockfile the walk left out (a ``.gitignore`` that lists
        ``package-lock.json``, the common library layout) is still audited,
        where refusing it skipped the package with nothing recorded. A lockfile
        an ignore path named is never the answer. With no selection recorded
        for the tree the filesystem decides. A link of a lockfile's name is
        taken as it is found (unless an ignore path named it): one that
        resolves to nothing counts as the lockfile, and the package is then
        refused in ``scan()`` with the link named and its reason, where reading
        it as "no lockfile" passed the package over with nothing recorded.
        """
        parent = Path(package_file).parent
        kept: Set[Path] | None = None
        ignored: Set[Path] = set()
        # The DEEPEST recorded root that holds the manifest: by default the
        # converted tree (the work directory) sits under the scanned source
        # tree, so a converted manifest is under both roots, and the source
        # tree's selection, which leaves the output directory out, would call
        # every converted lockfile "not kept" and skip the package.
        holding = [
            (tree_root, selection)
            for tree_root, selection in self._lockfile_selection.items()
            if parent == tree_root or tree_root in parent.parents
        ]
        if holding:
            _, (kept, ignored) = max(holding, key=lambda item: len(item[0].parts))
        unlisted: List[Path] = []
        for name in self.LOCKFILE_NAMES:
            candidate = parent.joinpath(name)
            if candidate in ignored:
                continue
            if candidate.is_symlink():
                return candidate
            if not candidate.exists():
                continue
            if kept is not None and candidate not in kept:
                unlisted.append(candidate)
                continue
            return candidate
        return unlisted[0] if unlisted else None

    def nothing_to_scan_reason(self) -> str | None:
        """None when either tree holds a package.json with a lockfile beside it.

        npm, yarn and pnpm audit a lockfile, so a package.json without one is not
        audited; that is the selection ``scan()`` makes, with the ignore list the
        last ``scan()`` call was handed (``_handed_ignore_paths``): computing the
        list from the config here while scan() used the orchestrator's answered
        from another selection. See the base class.
        """
        trees = [TargetType.SOURCE]
        work_dir = Path(self.context.work_dir)
        if work_dir.is_dir() and any(work_dir.rglob("*.*")):
            trees.append(TargetType.CONVERTED)
        for target_type in trees:
            for package_file in self._package_manifests(
                target_type, self._handed_ignore_paths
            ):
                if self._lockfile_beside(package_file) is not None:
                    return None
        return (
            "no lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock or "
            "pnpm-lock.yaml) beside a package.json in the scanned files"
        )

    def _has_install_commands(self) -> bool:
        """Check if scanner has non-empty custom install commands."""
        import platform

        system = platform.system().lower()
        arch = _machine_architecture()

        if system in self.custom_install_commands:
            if arch in self.custom_install_commands[system]:
                return len(self.custom_install_commands[system][arch]) > 0
        return False

    def _process_config_options(self):
        return super()._process_config_options()

    def _package_manager_options(
        self, results_dir: Path, target: Path
    ) -> Dict[str, Any]:
        """What utils/package_manager_child.py needs from this scan.

        ``roots`` is the scanned tree a file the tool reads has to resolve inside:
        the scanned root (the workspace root in workspace mode) and the target, which
        for the converted target is ASH's work directory.
        """
        config = getattr(self.context, "config", None)
        scan_root = Path(
            getattr(config, "_scanned_root", None) or self.context.source_dir
        )
        skip = [Path(self.context.output_dir)]
        workspace_output = getattr(self.context, "workspace_output_dir", None)
        if workspace_output:
            # Left out of the scan set like the project's own output directory
            # (``_package_manifests``); the package manager's own walk (a yarn
            # project's member manifests, the inputs it refuses) pruned only
            # the project's, so under a yarn project at the workspace root it
            # went into the workspace output below it, and converted copies
            # there were copied, or refused, which failed the audit.
            skip.append(Path(workspace_output))
        return {
            "parent": Path(results_dir),
            "scan_root": scan_root,
            "skip": skip,
            "roots": [scan_root, Path(target)],
            "ignore_suppressions": bool(
                getattr(self.context, "ignore_suppressions", False)
            ),
        }

    def _shown_path(self, path: Path, target_type: TargetType) -> str:
        """``path`` as recorded in the results: relative to the target, as named."""
        base = Path(
            self.context.work_dir
            if target_type == TargetType.CONVERTED
            else self.context.source_dir
        ).absolute()
        try:
            return Path(path).absolute().relative_to(base).as_posix()
        except ValueError:
            return Path(path).as_posix()

    @staticmethod
    def _lock_context(
        lock_file: Path | None, target_path: Path | str
    ) -> tuple[str | None, NpmLockIndex | None]:
        """The npm lockfile's path relative to the scan root, and an index over it.

        (None, None) when there is no lockfile, it is not an npm lockfile, or it
        is not under the scan root: node paths then cannot be tied to a place.

        The relative path is lexical first (absolute, not resolved): a lockfile
        that is a link inside the tree is reported where it sits, with its
        ``package_path`` under the link's directory, not the target's. The
        index reads the lockfile through the link. Resolved only when the
        lexical compare fails, for a root and a lockfile that spell one tree
        two ways (``_shown_lockfile``).
        """
        if lock_file is None or Path(lock_file).name not in NPM_LOCKFILE_NAMES:
            return None, None
        root = Path(target_path)
        rel = _shown_lockfile(Path(lock_file), root)
        if rel is None:
            return None, None
        return rel, NpmLockIndex(root)

    @staticmethod
    def _node_identity(
        pkg_name: str,
        node_path: str,
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> Dict[str, str]:
        """Package identity for one node of an npm audit vulnerability.

        ``package_path`` is the node's lockfile key under the lockfile's
        directory. ``package_version`` is that key's ``version`` in the
        lockfile, because npm audit's own output carries only the advisory
        range, not what is installed.
        """
        if lock_rel is None or lock_index is None:
            return identity_properties(pkg_name, None, None)
        entry = lock_index.entry(lock_rel, str(node_path))
        return identity_properties(
            pkg_name,
            entry.version if entry is not None else None,
            install_path(lock_rel, str(node_path)),
        )

    @staticmethod
    def _node_line(
        node_path: str | None,
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> int | None:
        """The lockfile line of one node's ``packages`` entry, or None.

        None when there is no npm lockfile, the node names none, or the entry
        or its line was not found: the result then has no region.
        """
        if node_path is None or lock_rel is None or lock_index is None:
            return None
        entry = lock_index.entry(lock_rel, str(node_path))
        return entry.line if entry is not None else None

    def _node_place(
        self,
        pkg_name: str,
        node_path: str | None,
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> tuple[str, Dict[str, str]]:
        """The package location (the dedupe key) and the identity of one node.

        For a vulnerability entry that lists no node, the package by name alone:
        npm counted the advisory, so it is reported with no installed version
        or path. The result is located at the audited lockfile
        (``_advisory_location``); the package location is the
        ``node_modules/<location>/package.json`` place it is deduplicated under.
        """
        if node_path is None:
            return pkg_name, identity_properties(pkg_name, None, None)
        return (
            str(node_path).replace("node_modules/", ""),
            self._node_identity(pkg_name, node_path, lock_rel, lock_index),
        )

    @staticmethod
    def _v1_report_has_evidence(document: Any) -> bool:
        """Whether *document* is an npm v1 audit document with evidence the
        lockfile was evaluated: its ``advisories`` is a dict holding findings,
        or the counting ``metadata`` dict every real clean report writes.

        One answer for every reader of the v1 shape - npm 6's report, pnpm's,
        and yarn 2/3's document - so the readers cannot drift apart. A truthy
        ``advisories`` of another type would otherwise be graded a clean
        report with zero findings, and an empty one beside a null ``metadata``
        would reach the SARIF conversion and crash there instead of reading as
        an audit without a report; both are what a truncated or broken tool
        emits, not evidence.

        ``advisories`` counts only through the records it actually yields
        (``_v1_advisory_records``): a dict of entries that are not advisory
        objects, or that name no module, is as empty as ``{}``, and grading it
        on truthiness alone read such a document as clean with zero findings."""
        if not isinstance(document, dict):
            return False
        advisories = document.get("advisories")
        if not isinstance(advisories, dict):
            return False
        if isinstance(document.get("metadata"), dict):
            return True
        return bool(NpmAuditScanner._v1_advisory_records(advisories))

    @staticmethod
    def _audit_failure(
        binary: str,
        result: Dict[str, Any],
        audit_results: Any,
        values: Sequence[str] | None = (),
    ) -> str | None:
        """Why one audit produced no report, or None when it produced one.

        ``values`` are the caller's env-read values: the stderr excerpt is
        redacted with them BEFORE it is cut, so the cut cannot split a value
        and leave a fragment the downstream whole-spelling redaction misses.
        ``None`` means the caller's values hook raised: the verdict is still
        given, but the stderr excerpt is dropped rather than shown with an
        empty value set, which would print what the values would have hidden.

        npm exits 1 both for "vulnerabilities found" and for "could not reach
        the audit endpoint", so the exit code alone cannot tell them apart. When
        the endpoint fails (connection refused, a 5xx, a 404, a body that is not
        JSON), `npm audit --json` writes a document with ``message`` and an
        ``error`` object and no ``vulnerabilities`` key. Other npm errors, such
        as ENOLOCK, write ``{"error": {"code": ..., "summary": ...}}``. pnpm
        writes nothing to stdout and its error to stderr. Each of those used to
        convert to zero findings and report PASSED.

        A timed-out audit is a failure whatever it printed: the tool was
        stopped, so the document on stdout is whatever had been written by
        then, and treating a complete-looking one as a report swallowed the
        timeout. And an exit code of 0 proves nothing by itself: a proxy that
        answers HTML with 200, or a wrapper that eats the output, leaves no
        report while the exit code alone reads as a clean run.
        """
        report_key = _REPORT_KEY.get(binary)
        if result.get("timed_out"):
            reason = str(result.get("error") or "the command was stopped")
            return f"{binary} audit timed out, so its report is incomplete: {reason}"
        if isinstance(audit_results, dict) and "error" in audit_results:
            if report_key is None or report_key not in audit_results:
                error = audit_results.get("error")
                parts = [str(audit_results.get("message") or "")]
                if isinstance(error, dict):
                    parts += [
                        str(error.get("code") or ""),
                        str(error.get("summary") or ""),
                    ]
                elif error:
                    parts.append(str(error))
                reason = "; ".join(p for p in parts if p)
                # The document's message, code and summary are the tool's own
                # text, like its stderr: npm quotes the registry URL (with any
                # token in it) and the proxy's reply back in them, so they are
                # redacted with the same values the excerpt below is, and
                # dropped when there are none to redact with.
                if values is None:
                    reason = "(the tool's error text is not shown)"
                elif reason:
                    reason = _shown_tool_text(reason, values).strip()
                return (
                    f"{binary} audit reported an error: {reason or 'no detail given'}"
                )

        if report_key is None:
            return None
        returncode = result.get("returncode")
        if returncode is None and "error" in result:
            return f"{binary} audit {_without_an_exit_code(result)}"
        # A report counts exactly when it carries evidence the tool evaluated
        # the lockfile: findings under the report key, or the metadata block
        # every real clean report writes (npm 7+ counts its dependencies there,
        # pnpm its advisory totals). A bare report key with nothing else is
        # what a truncated or broken tool emits, and grading it clean would say
        # the dependencies were checked when nothing shows they were.
        if binary == "npm" and NpmAuditScanner._v1_report_has_evidence(audit_results):
            # npm 6 and earlier write the v1 report (advisories and the
            # counting metadata block), which the SARIF converter reads; it
            # counts as a report under the same evidence rule.
            return None
        if report_key == "advisories":
            # pnpm writes the v1 shape, so its evidence answer is the one
            # every reader of that shape gives (_v1_report_has_evidence).
            if NpmAuditScanner._v1_report_has_evidence(audit_results):
                return None
        elif (
            isinstance(audit_results, dict)
            and isinstance(audit_results.get(report_key), dict)
            and (
                audit_results[report_key]
                or isinstance(audit_results.get("metadata"), dict)
            )
        ):
            # npm 7+'s own shape, held to the same bar: findings under the
            # report key as a dict, or the counting metadata dict. A truthy
            # value of another type, or a null metadata beside an empty key,
            # is a truncated or broken reply, not evidence.
            return None
        if returncode in (None, 0):
            # Exit 0 with no parseable report: nothing was checked against the
            # lockfile, and the exit code alone cannot say otherwise. A
            # response with no exit code at all is worded as that, not as a 0.
            stdout = str(result.get("stdout") or "")
            what = (
                "printing nothing"
                if not stdout.strip()
                else "with output that is not an audit report"
            )
            ended = (
                "exited 0" if returncode == 0 else "ended with no exit code recorded"
            )
            return f"{binary} audit {ended} {what}, so no advisory was checked"
        # REDACTED BEFORE the excerpt is cut: the [:300] below could split a
        # value and leave a fragment the whole-spelling redaction misses.
        # shown_tool_stderr strips every complete escape code itself before
        # matching, so a non-color escape inside a value ("EDGE\x1b[KSECRET")
        # cannot split the match. With no values (the hook raised) the
        # excerpt is dropped: the message still names the exit code.
        stderr_lines = (
            []
            if values is None
            else [
                line.strip()
                for line in _shown_tool_text(
                    str(result.get("stderr") or ""), values
                ).splitlines()
                if line.strip() and "complete log of this run" not in line
            ]
        )
        detail = f": {' / '.join(stderr_lines[:3])[:300]}" if stderr_lines else ""
        return f"{binary} audit exited {returncode} without an audit report{detail}"

    @staticmethod
    def _yarn_major(version_output: Any) -> int | None:
        """The major version in `yarn --version` output, or None if there is none."""
        lines = [
            line
            for line in _ANSI_ESCAPE.sub("", str(version_output or "")).splitlines()
            if line.strip()
        ]
        match = _SEMVER_MAJOR.match(lines[-1]) if lines else None
        return int(match.group(1)) if match else None

    @staticmethod
    def _yarn_event(raw: str) -> Any:
        """The NDJSON event on one line of yarn output, or None.

        The line is read as written first, non-strictly so a raw control
        character inside a JSON string parses: the event's data then keeps
        the spelling a value holding escape codes was read with. A line that
        does not parse as written (JSON wrapped in color codes) is read from
        its stripped form.
        """
        as_written = raw.strip()
        stripped = ESCAPE_CODES.sub("", raw).strip()
        for candidate, strict in ((as_written, False), (stripped, True)):
            if not candidate.startswith("{"):
                continue
            try:
                return json.loads(candidate, strict=strict)
            except ValueError:
                continue
        return None

    @classmethod
    def _yarn_error_detail(cls, text: Any, values: Sequence[str] | None = ()) -> str:
        """The lines of yarn output that say what went wrong, joined and capped.

        yarn 1 writes errors as NDJSON ``{"type": "error"}`` events, which are
        reduced to their message. yarn 2+ and crashes write a Node stack trace,
        often after a line of minified source; stack frames and source lines are
        dropped, and lines naming an error (``Error:``, ``[HTTPError]:``) are
        preferred over the rest.

        ``values`` are the caller's env-read values, redacted out of
        everything printed BEFORE every split and cut below -- a value can
        hold a line break (a PEM, a multi-line token), a split is a cut, and
        per-line redaction matches neither half -- and AFTER the NDJSON
        parse, because a value that is also a JSON key or event-type word
        ("error" from a log-level variable, "data") would otherwise rewrite
        the event before ``json.loads`` reads it, the event would stop
        looking like an error, and yarn 1's only error message would be
        dropped. The decoded text is redacted as ONE piece in stream order
        (each error event's data closed with its line's own terminator, each
        run of plain lines with its own separators): a value whose line
        break falls exactly at a segment boundary has no whole spelling
        inside any one segment, so per-segment redaction would print both
        halves. Each event's message is still its data's first redacted
        line, recovered by a marker line carrying a per-call nonce; when the
        marker split no longer maps back to the segments (a value redacted
        across a boundary, or text that matched the marker), attribution is
        dropped and the one redacted text is read as plain lines instead.
        ``None`` means the caller's values hook raised: no detail, rather
        than lines shown with an empty value set, which would print what the
        values would have hidden.
        """
        if values is None:
            return ""
        lines: List[str] = []
        named: List[str] = []
        # The text that is decoded and redacted keeps the raw spelling on
        # both arms: a value that itself holds codes is matched as written,
        # and shown_tool_stderr strips the redacted result, so what prints
        # holds no code. A plain line is kept as written. An error event's
        # data comes from the line as written when that line parses
        # (``_yarn_event``), and only from its stripped form when it does
        # not (a line wrapped in color codes), where the data holds no
        # codes of its own to preserve.
        raw_text = str(text or "")

        def _shown(piece: str) -> str:
            return _shown_tool_text(piece, values)

        # The decoded stream, in order: ("event", data + its line's own
        # terminator) and ("plain", a run of raw lines with their own
        # separators). Other typed events are dropped, as before: their
        # fields are not error text and are never printed.
        segments: List[tuple[str, str | None]] = []
        plain_run: List[str] = []

        def _close_plain() -> None:
            if plain_run:
                segments.append(("plain", "".join(plain_run)))
                plain_run.clear()

        # Split at line feeds only, as the parse loops do (_ndjson_lines): a
        # yarn 1 error event whose data holds one of the other separators
        # str.splitlines knows (U+2028, U+0085, a form feed) was cut in two
        # here, neither half parsed, and the reason shown was a raw JSON
        # fragment such as the event's opening, or nothing, instead of the
        # message.
        for raw in _ndjson_lines(raw_text):
            event = cls._yarn_event(raw)
            if isinstance(event, dict) and "type" in event:
                if event.get("type") == "error":
                    data = str(event.get("data") or "").strip()
                    if data:
                        _close_plain()
                        body = raw.rstrip("\r\n")
                        segments.append(("event", data + raw[len(body) :]))
                continue
            plain_run.append(raw)
        _close_plain()
        if not segments:
            return ""

        texts = [piece or "" for _, piece in segments]
        # ONE redaction over the whole decoded text: the only spelling a
        # value spanning two segments has.
        spanning = _shown("".join(texts))
        # The same redaction with a marker line between segments recovers
        # each segment's own redacted text in one pass. The marker's nonce
        # is fresh per call and the values and text both pre-exist it, so
        # neither can name it; the check below catches the residue (a
        # redaction that crossed a boundary, or a planted marker-shaped
        # line) rather than trusting the mapping.
        if len(texts) == 1:
            # One segment needs no recovery: the one redacted text IS it.
            pieces = [spanning]
        else:
            marker = cls._segment_marker()
            pieces = _shown(marker.join(texts)).split(marker)
            if len(pieces) != len(segments) or "".join(pieces) != spanning:
                # Per-segment attribution would print what the one-text
                # redaction hides. Read the one redacted text as plain lines.
                segments = [("plain", None)]
                pieces = [spanning]

        # The filters (stack frames, markers, over-long lines, source
        # locations) read the SHOWN line: a dropped line costs nothing, and
        # filtering raw lines first put a split before the redaction.
        for (kind, _), shown_piece in zip(segments, pieces):
            if kind == "event":
                message = shown_piece.strip().splitlines()
                if message:
                    named.append(message[0].strip()[:200])
                continue
            for shown_raw in shown_piece.splitlines():
                shown_line = shown_raw.strip()
                if (
                    not shown_line
                    or shown_line.startswith(("at ", "^", "Node.js v"))
                    or len(shown_line) > 200
                    or _SOURCE_LOCATION.match(shown_line)
                ):
                    continue
                lines.append(shown_line)
                if _NAMED_ERROR.search(shown_line):
                    named.append(shown_line)
        return " / ".join((named or lines)[:3])[:300]

    @staticmethod
    def _segment_marker() -> str:
        """One marker line for one _yarn_error_detail call.

        The nonce is drawn after the tool text and the values both exist, so
        neither can contain it; a line that matches it anyway fails the
        split-integrity check above and costs attribution, never redaction.
        """
        return f"ash-segment-{secrets.token_hex(16)}\n"

    @staticmethod
    def _v1_advisory_record(advisory: Dict[str, Any]) -> Dict[str, Any] | None:
        """One npm v1 advisory (yarn 1 auditAdvisory, yarn 2/3 advisories) as a record."""
        package = advisory.get("module_name")
        if not package:
            return None
        # A part that npm writes as a list (the CWE ids, the installed copies, the
        # paths to a copy) and that is not one is not read as one (_listed_part).
        # An object or a string is dropped and the advisory kept: none of the
        # three gives the advisory its level, rule, location or message, and the
        # record names the drop, so the conversion counts it as a repair. A number
        # or true cannot be read at all: the record is marked unreadable, the
        # conversion leaves that one advisory out and counts it, and the rest of
        # the report is kept. The record is built either way, so the advisory
        # merges and counts with the others.
        repairs: List[str] = []
        unreadable = False
        cwe = advisory.get("cwe") or []
        if isinstance(cwe, str):
            cwes: List[Any] = [cwe]
        else:
            cwes, readable = _listed_part(cwe, "cwe_unreadable", repairs)
            unreadable = unreadable or not readable
        found, readable = _listed_part(
            advisory.get("findings"), "installed_versions_unreadable", repairs
        )
        unreadable = unreadable or not readable
        versions: Dict[str, List[str]] = {}
        for finding in found:
            if not isinstance(finding, dict) or not finding.get("version"):
                continue
            listed, readable = _listed_part(
                finding.get("paths"), "dependency_paths_unreadable", repairs
            )
            unreadable = unreadable or not readable
            paths = versions.setdefault(str(finding["version"]), [])
            paths.extend(str(p) for p in listed if p not in paths)
        record: Dict[str, Any] = {
            "package": str(package),
            "id": advisory.get("id"),
            "title": advisory.get("title"),
            "url": advisory.get("url") or "",
            "severity": advisory.get("severity") or "moderate",
            "cvss": advisory.get("cvss")
            if isinstance(advisory.get("cvss"), dict)
            else {},
            "cwe": cwes,
            "vulnerable_versions": advisory.get("vulnerable_versions") or "*",
            "patched_versions": advisory.get("patched_versions"),
            "versions": versions,
            "paths_key": "dependency_paths",
        }
        if repairs:
            record["repairs"] = repairs
        if unreadable:
            record["unreadable"] = True
        return record

    @classmethod
    def _berry_advisory_record(cls, line: Dict[str, Any]) -> Dict[str, Any] | None:
        """One `yarn npm audit --json` (yarn 4) line as a record, or None.

        None for deprecation notices: yarn 4 lists deprecated packages in the
        same stream, with an ID such as ``"mkdirp (deprecation)"`` and no
        advisory URL. A deprecation is not a vulnerability, and npm audit does
        not report them either.
        """
        children = line.get("children")
        package = line.get("value")
        if not isinstance(children, dict) or not package:
            return None
        if _berry_deprecation_line(line):
            return None
        advisory_id = children.get("ID")
        # The two parts yarn 4 writes as lists are read as the v1 builder reads its
        # lists (_listed_part): an object or a string is dropped and the advisory
        # kept, a number or true marks the record unreadable. The dependents are
        # read only when a version uses them.
        repairs: List[str] = []
        installed, readable = _listed_part(
            children.get("Tree Versions"), "installed_versions_unreadable", repairs
        )
        unreadable = not readable
        dependents: List[Any] = []
        if installed:
            dependents, readable = _listed_part(
                children.get("Dependents"), "dependency_paths_unreadable", repairs
            )
            unreadable = unreadable or not readable
        record: Dict[str, Any] = {
            "package": str(package),
            "id": advisory_id,
            "title": children.get("Issue"),
            "url": children.get("URL") or "",
            "severity": children.get("Severity") or "moderate",
            "cvss": {},
            "cwe": [],
            "vulnerable_versions": children.get("Vulnerable Versions") or "*",
            "patched_versions": None,
            "versions": {str(v): [str(d) for d in dependents] for v in installed},
            "paths_key": "dependents",
        }
        if repairs:
            record["repairs"] = repairs
        if unreadable:
            record["unreadable"] = True
        return record

    @classmethod
    def _parse_yarn_audit(
        cls,
        yarn_major: int,
        result: Dict[str, Any],
        values: Sequence[str] | None = (),
    ) -> tuple[Dict[str, Any] | None, str | None]:
        """(report, None) when yarn produced an audit report, else (None, reason).

        yarn writes three formats, all captured from real runs:

        - yarn 1, `yarn audit --json`: NDJSON events. ``auditAdvisory`` lines
          carry npm v1 advisories and an ``auditSummary`` line closes every
          report, clean or not. The exit code is a bitmask of the severities
          found (1 info ... 16 critical), so exit 1 can be a report too. A
          failed request writes an ``error`` event, or a stack trace, and no
          summary.
        - yarn 2 and 3, `yarn npm audit --json`: one npm v1 document with
          ``advisories`` and ``metadata``.
        - yarn 4, `yarn npm audit --json`: one ``{"value", "children"}`` line
          per advisory and package, and nothing at all when clean. A failed
          request exits 1 with nothing on stdout and the error on stderr.

        The report is ``{_YARN_ADVISORIES_KEY: [records], "metadata": ...}``.

        The timeout flag is read first, as ``_audit_failure`` reads it: a
        timed-out run was stopped (or its stop did not end it, which leaves no
        exit code), so whatever it wrote is not a report, and the no-exit-code
        wording would call it an audit that did not run.
        """
        if result.get("timed_out"):
            reason = str(result.get("error") or "the command was stopped")
            return None, f"yarn audit timed out, so its report is incomplete: {reason}"
        returncode = result.get("returncode")
        if returncode is None and "error" in result:
            return None, f"yarn audit {_without_an_exit_code(result)}"
        stdout = _ANSI_ESCAPE.sub("", str(result.get("stdout") or ""))
        detail = cls._yarn_error_detail(result.get("stderr"), values)

        records: List[Dict[str, Any]] = []
        metadata: Dict[str, Any] = {}
        is_report = False
        problems: List[str] = []

        # The problems keep their ORIGINAL text, line endings included: they
        # are redacted later (in _yarn_error_detail, or the fallback below)
        # and a value can hold a line break, so a strip-and-"\n"-rejoin here
        # would rewrite a CRLF or FF value's spelling before the redaction
        # could match it, and taking an error event's first raw line would
        # cut such a value in half. EVERY non-event segment is kept, blank
        # and whitespace-only ones and lines that parse as JSON without
        # being an event or advisory included: a value can span such a line,
        # and a dropped segment breaks the value's whole spelling, so the
        # redaction over the rejoined text would match neither piece.
        # Whether a segment counts as reportable problem TEXT is a separate
        # question (saw_problem, _has_problem_text): kept whitespace and kept
        # event lines complete a spanning value's spelling but are no error
        # of yarn's on their own.
        saw_problem = False
        if yarn_major < 2:
            for raw in _ndjson_lines(stdout):
                line = raw.strip()
                if not line:
                    problems.append(raw)
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    problems.append(raw)
                    continue
                if not isinstance(event, dict):
                    problems.append(raw)
                    continue
                data = event.get("data")
                if event.get("type") == "auditAdvisory" and isinstance(data, dict):
                    advisory = data.get("advisory")
                    record = (
                        cls._v1_advisory_record(advisory)
                        if isinstance(advisory, dict)
                        else None
                    )
                    if record is not None:
                        records.append(record)
                elif event.get("type") == "auditSummary" and isinstance(data, dict):
                    is_report = True
                    metadata = {"vulnerabilities": data.get("vulnerabilities") or {}}
                elif event.get("type") == "error":
                    # The RAW event line: _yarn_error_detail parses it back
                    # and its event branch redacts the data whole, then takes
                    # the first shown line -- the same reduction the stderr
                    # events get, so a multi-line event is its MESSAGE, not
                    # its trailing Error line, and its continuation lines
                    # cannot crowd later events out of the detail cap. A
                    # value's line breaks ride inside the JSON string, so its
                    # spelling survives to that one redaction. An event with
                    # no data has no message; the plain marker keeps the
                    # failure reportable (_has_problem_text).
                    text = str(data or "").strip()
                    problems.append(raw if text else "error event\n")
                elif "type" not in event:
                    # A JSON object that is no event at all: kept raw, like
                    # the non-JSON segments, for the same spanning-value
                    # reason -- the detail reader keeps such objects too.
                    problems.append(raw)
            saw_problem = _has_problem_text(problems)
        else:
            document: Any = None
            try:
                document = json.loads(stdout) if stdout.strip() else None
            except ValueError:
                document = None
            if isinstance(document, dict) and "advisories" in document:
                # A document counts with the evidence every reader of the v1
                # shape requires (_v1_report_has_evidence): found advisories,
                # or the counting metadata block every real clean report
                # writes (berry3-clean.json carries both).
                if cls._v1_report_has_evidence(document):
                    meta = document.get("metadata")
                    is_report = True
                    records.extend(
                        cls._v1_advisory_records(document.get("advisories") or {})
                    )
                    if isinstance(meta, dict):
                        metadata = {
                            "vulnerabilities": meta.get("vulnerabilities") or {}
                        }
            else:
                advisory_lines = 0
                for raw in _ndjson_lines(stdout):
                    line = raw.strip()
                    if not line:
                        problems.append(raw)
                        continue
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        problems.append(raw)
                        saw_problem = True
                        continue
                    if isinstance(entry, dict) and "children" in entry:
                        record = cls._berry_advisory_record(entry)
                        if record is not None:
                            records.append(record)
                            advisory_lines += 1
                        elif _berry_deprecation_line(entry):
                            # A deprecation notice: not a finding, but yarn
                            # did run and list it, so it is evidence of a
                            # report like an advisory line.
                            advisory_lines += 1
                        else:
                            # An advisory-shaped line the reader cannot read
                            # (children not a mapping, no package): counting
                            # it as evidence graded the output a clean audit
                            # with that advisory dropped. It is a problem of
                            # the output, kept raw like the others.
                            problems.append(raw)
                            saw_problem = True
                    elif isinstance(entry, dict) and "type" in entry:
                        if entry.get("type") == "error":
                            # yarn's own error event (yarn 2+ writes these on
                            # stdout too): a problem, not narration, so an
                            # error beside advisory lines, or with exit 0,
                            # keeps the output from grading as a report.
                            problems.append(raw)
                            saw_problem = True
                            continue
                        # A StreamReport event line (info, warning): the
                        # runner narrating, not a problem of the audit's --
                        # the yarn 1 loop and the detail reader both read a
                        # dict with a "type" as an event. Kept raw all the
                        # same, so a value spanning this line keeps its whole
                        # spelling for the redaction.
                        problems.append(raw)
                    else:
                        # Not an advisory and not an event: kept raw, as the
                        # yarn 1 loop keeps its non-event segments, for the
                        # same spanning-value reason -- and a problem of
                        # yarn's own.
                        problems.append(raw)
                        saw_problem = True
                # yarn 4 prints nothing when it finds nothing, and exits 0
                # (tests/test_data/scanners/npmaudit/yarn/berry-clean.json).
                # yarn 2 and 3 write an npm v1 document even when clean
                # (berry3-clean.json), so for them nothing on stdout with
                # exit 0 is no evidence any advisory was checked.
                is_report = not saw_problem and (
                    advisory_lines > 0 or (returncode == 0 and yarn_major >= 4)
                )
                counts: Dict[str, int] = {}
                for record in records:
                    severity = str(record["severity"])
                    counts[severity] = counts.get(severity, 0) + 1
                metadata = {"vulnerabilities": counts}

        if saw_problem and not is_report:
            # The fallback is REDACTED BEFORE its cut, like every excerpt
            # here. With no values (the caller's hook raised) the excerpt is
            # dropped for a value-free note rather than shown with an empty
            # value set, which would print what the values would have hidden.
            if values is None:
                return None, (
                    "yarn audit reported an error (the tool's output is not shown)"
                )
            # The segments carry their own line endings, so they concatenate
            # rather than rejoin: a "\n" join would rewrite a CRLF or FF
            # value's spelling before the redaction could match it.
            problem_text = "".join(problems)
            reason = cls._yarn_error_detail(problem_text, values)
            if not reason:
                # The fallback redacts the SAME whole text before taking and
                # cutting its first line, for the same spanning-value reason
                # -- and only when the detail answered nothing, because it is
                # a second redaction pass over the same text and nobody reads
                # it when the detail named the failure.
                fallback = _shown_tool_text(problem_text, values).strip().splitlines()
                reason = fallback[0].strip()[:300] if fallback else ""
            if detail:
                reason = f"{reason} / {detail}"[:300]
            return None, f"yarn audit reported an error: {reason}"
        if not is_report:
            suffix = f": {detail}" if detail else ""
            # On a clean-looking exit the wording says why that is a failure:
            # with no report, nothing shows any advisory was checked.
            checked = ", so no advisory was checked" if returncode in (None, 0) else ""
            # A response with no exit code at all is worded as that, not as a
            # literal None, matching _audit_failure's wording for npm.
            ended = (
                "ended with no exit code recorded"
                if returncode is None
                else f"exited {returncode}"
            )
            no_report = f"yarn audit {ended} without an audit report"
            return None, f"{no_report}{checked}{suffix}"

        # One record per (advisory, package); yarn 1 repeats an advisory once
        # per dependency path that reaches it. Keyed on the advisory's id before
        # its URL: one GHSA can come back as several ids, one per vulnerable
        # range (minimist's GHSA-xvch-5gv4-984h is <0.2.4 and >=1.0.0 <1.2.6),
        # and merging those would report each version under another's range.
        merged: Dict[tuple[str, str], Dict[str, Any]] = {}
        for record in records:
            key = (str(record["id"] or record["url"]), record["package"])
            if key not in merged:
                merged[key] = record
                continue
            if record.get("unreadable"):
                merged[key]["unreadable"] = True
            if record.get("repairs"):
                merged[key].setdefault("repairs", []).extend(record["repairs"])
            for version, paths in record["versions"].items():
                known = merged[key]["versions"].setdefault(version, [])
                known.extend(p for p in paths if p not in known)
        return {_YARN_ADVISORIES_KEY: list(merged.values()), "metadata": metadata}, None

    @classmethod
    def _v1_advisory_records(cls, advisories: Any) -> List[Dict[str, Any]]:
        """Records for an npm v1 ``advisories`` object, as pnpm audit writes it.

        `pnpm audit --json` keys advisories by id, one entry per vulnerable
        range, and lists each installed version that range matches under
        ``findings``. An entry is never repeated, so nothing is merged: a GHSA
        split across ranges stays one record per range, each with its own
        ``vulnerable_versions``.
        """
        if not isinstance(advisories, dict):
            return []
        records = []
        for advisory in advisories.values():
            record = (
                cls._v1_advisory_record(advisory)
                if isinstance(advisory, dict)
                else None
            )
            if record is not None:
                records.append(record)
        return records

    def _add_yarn_results(
        self,
        records: List[Dict[str, Any]],
        rules_dict: Dict[str, ReportingDescriptor],
        results: List[Result],
        lockfile: str | None = None,
        titles: Dict[str, Set[str]] | None = None,
    ) -> None:
        """Rules and results for yarn and pnpm advisories, in the shape npm's take.

        One result per installed version of the advisory's package, and one for
        the package by name when the record lists no version (the tool counted
        the advisory, so it is a finding, not a rule with no result). The location
        is the audited lockfile (``lockfile``, relative to the scanned target),
        with no region: neither yarn nor pnpm says where a copy is installed
        and the scanner does not read their lockfile formats for a line, so
        ``package_path`` is left out. The package, version and dependency paths
        are in the result's properties and its ``partialFingerprints``, which
        keep two advisories of one lockfile apart, and ``lockfile`` says which
        project the finding is from, where two projects' findings for one
        package, version and advisory were otherwise identical. A record with no
        installed version gets no ``installed_version``: the advisory's range
        stood in for it, and a range is not a version.

        A rule's ``helpUri`` is left unset for an advisory without a URL: the
        SARIF model types it as a URL and refused the empty string.
        """
        # The result kept per (rule id, URI, installed version): see the
        # dedupe in the npm path and ``_widen_result``.
        emitted: Dict[tuple[str, str, Any], Result] = {}
        rule_ids = self._advisory_ids(
            [self._record_entry(record) for record in records], titles
        )
        # What the tool's report held: one entry for each advisory record, the
        # count the left-out ones are told against.
        self._ingest_record.results_read += len(records)

        def convert(record: Dict[str, Any], vuln_id: str) -> None:
            """The rule and results of one advisory record."""
            pkg_name = record["package"]
            severity = str(record["severity"])
            level = _SEVERITY_LEVEL.get(severity, Level.warning.value)
            # A truthy title that is not text (a number, a list) is the advisory's
            # id, as the npm path reads it, and noted.
            title = self._ingest_record.text_or(
                record["title"] or f"Vulnerability in {pkg_name}",
                vuln_id,
                ("advisories", "*", "title"),
                code="title_not_text",
                rule_id=vuln_id,
            )
            score = _usable_cvss_score(record["cvss"])
            grade = {} if score is not None else _grade_properties(severity)
            if vuln_id not in rules_dict:
                rule_props: Dict[str, Any] = {
                    "tags": [
                        "security",
                        "npm-audit",
                        severity,
                        *_cwe_tags(record["cwe"]),
                        f"tool_name::{self.config.name}",
                        self.tool_type_tag(),
                    ],
                }
                if score is not None:
                    rule_props["security_severity"] = score
                rules_dict[vuln_id] = ReportingDescriptor(
                    id=vuln_id,
                    name=f"npm-audit-{vuln_id}",
                    shortDescription=MultiformatMessageString(text=title),
                    fullDescription=MultiformatMessageString(
                        text=f"Vulnerability in {pkg_name}: {title}"
                    ),
                    helpUri=self._ingest_record.url_or_none(
                        record["url"] or None,
                        ("advisories", "*", "url"),
                        rule_id=vuln_id,
                    ),
                    properties=PropertyBag(**rule_props),
                )
            patched = record["patched_versions"]
            extra: Dict[str, Any] = {}
            if patched is not None:
                extra["patched_versions"] = patched
                extra["fix_available"] = bool(patched) and patched != "<0.0.0"
            if lockfile is not None:
                extra["lockfile"] = lockfile
            # A record with no versions map (an advisory the tool listed with
            # no finding entries) is still the tool's finding: one result for
            # the package by name, its installed version unknown.
            copies = sorted(record["versions"].items()) or [(None, [])]
            for version, paths in copies:
                # Two records for one advisory, package and copy (an advisory
                # the tool lists once per vulnerable range) are one result
                # naming both ranges, as the npm path makes them; they were
                # two identical rows.
                # ``uri`` stays the per-package place the dedupe keys on; the
                # reported location is the lockfile (_advisory_location).
                uri = _synthetic_uri(pkg_name)
                kept_result = emitted.get((vuln_id, uri, version))
                if kept_result is not None:
                    self._widen_result(
                        kept_result,
                        record["vulnerable_versions"],
                        pkg_name,
                        title,
                        record["url"],
                    )
                    continue
                per_copy = dict(extra)
                if paths:
                    per_copy[record["paths_key"]] = paths
                if version is not None:
                    per_copy["installed_version"] = version
                result = Result(
                    ruleId=vuln_id,
                    level=level,
                    message=Message(
                        root=Message1(
                            text=f"{title} in {pkg_name} {record['vulnerable_versions']}. {record['url']}"
                        )
                    ),
                    locations=[_advisory_location(lockfile, pkg_name)],
                    partialFingerprints=_identity_fingerprints(
                        lockfile,
                        vuln_id,
                        pkg_name,
                        version,
                        None,
                        paths,
                    )
                    or None,
                    properties=PropertyBag(
                        **identity_properties(pkg_name, version, None),
                        vulnerable_versions=record["vulnerable_versions"],
                        recommendation=f"Update {pkg_name} to a non-vulnerable version",
                        severity=severity,
                        cwe=record["cwe"],
                        cvss=record["cvss"],
                        **per_copy,
                        **grade,
                    ),
                )
                emitted[(vuln_id, uri, version)] = result
                results.append(result)

        place = ("advisories", "*")
        for record, vuln_id in zip(records, rule_ids):
            if record.get("unreadable"):
                # A part of the advisory is not the shape the tool writes: the
                # advisory is left out and counted, the rest of the report read.
                self._ingest_record.note(
                    "left_out", unreadable_code(TypeError()), place, rule_id=vuln_id
                )
                continue
            results_before = len(results)
            emitted_before = set(emitted)
            rule_was_there = vuln_id in rules_dict
            try:
                convert(record, vuln_id)
            except Exception as error:
                # What this advisory had added is taken back, so a left-out
                # advisory leaves no rule without a result and no partial copy.
                del results[results_before:]
                for key in set(emitted) - emitted_before:
                    del emitted[key]
                if not rule_was_there:
                    rules_dict.pop(vuln_id, None)
                self._leave_out_an_advisory(error, place, vuln_id)
            else:
                # A part that was not a list was dropped when the record was built
                # (_listed_part). It is counted once the advisory is kept: an
                # advisory left out above takes its drops with it.
                for code in record.get("repairs") or ():
                    self._ingest_record.note("dropped", code, place, rule_id=vuln_id)

    def _copies_outside_every_range(
        self,
        pkg_name: str,
        vuln_info: Dict[str, Any],
        via_items: List[Any],
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> Set[Any]:
        """The listed copies of an npm entry that fall outside EVERY range of
        its own advisories, by the lockfile's versions.

        A copy is in the set only when every ranged advisory answers False for
        it; an uncertain pairing (no version, an unreadable range) keeps it out.
        Empty when the entry lists no copy or no advisory with a range. An item
        of ``nodes`` that is not a path is not a copy (``_entry_nodes``).
        """
        nodes = [node for node in _entry_node_items(vuln_info) if isinstance(node, str)]
        advisories = [
            via for via in via_items if isinstance(via, dict) and via.get("range")
        ]
        if not nodes or not advisories:
            return set()
        outside: Set[Any] = set()
        for node_path in nodes:
            _, identity = self._node_place(pkg_name, node_path, lock_rel, lock_index)
            version = identity.get(PACKAGE_VERSION_KEY)
            if all(
                _version_in_range(version, via.get("range")) is False
                for via in advisories
            ):
                outside.add(node_path)
        return outside

    def _disagreeing_copies(
        self,
        pkg_name: str,
        vuln_info: Dict[str, Any],
        via_items: List[Any],
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
        log: bool = True,
    ) -> Set[Any]:
        """The listed copies of an npm entry that fall outside EVERY range of
        its advisories, by the lockfile's versions.

        npm 7+ (arborist) adds a copy to an entry's ``nodes`` only when one of
        the entry's advisories covers that copy's version, so a listed copy no
        range covers is not a fixed copy carried along: it is a copy npm's
        reading of the install and this reading of the lockfile disagree on (a
        stale lockfile, a wrong index lookup, a copy resolved to another
        entry's version). Such a copy keeps a result for every advisory, and
        the disagreement is logged once per entry naming the copies; dropping
        it silently left a copy npm counted with no result. A copy is in the
        set only when every ranged advisory answers False for it; an uncertain
        pairing (no version, an unreadable range) keeps it on the ordinary
        path. Empty when the entry lists no copy or no advisory with a range.

        Also empty when the entry's ``via`` holds a package name: such an entry
        is vulnerable through a dependency as well, and npm lists a copy for
        THAT reason too, so a copy outside its own advisories' ranges is not a
        disagreement (``_dependency_only_copies``): giving it the own
        advisory's rule, severity and fix text blamed it for a problem it does
        not have.

        ``log`` is off for a reader that asks about an entry the conversion
        loop has already named.
        """
        if any(isinstance(via, str) for via in via_items):
            return set()
        nodes = _entry_node_items(vuln_info)
        advisories = [
            via for via in via_items if isinstance(via, dict) and via.get("range")
        ]
        disagreeing = self._copies_outside_every_range(
            pkg_name, vuln_info, via_items, lock_rel, lock_index
        )
        if disagreeing and log:
            named = ", ".join(sorted(str(path) for path in disagreeing))
            ASH_LOGGER.debug(
                f"npm-audit: {len(disagreeing)} of {len(nodes)} listed copy(ies) "
                f"of {pkg_name} fall outside every range of its "
                f"{len(advisories)} advisory(ies) by the lockfile's versions, "
                f"while npm listed them ({named}); their results are kept",
                extra=NO_MARKUP,
            )
        return disagreeing

    @staticmethod
    def _advisory_skips_copy(
        via: Dict[str, Any],
        node_path: Any,
        version: Any,
        disagreeing: Set[Any],
    ) -> bool:
        """Whether one advisory of an entry makes no result for one listed copy.

        True when the advisory gives a range, the lockfile gives the copy's
        version, the range excludes it, and the copy is not one of the entry's
        disagreeing copies (which keep a result for every advisory). An
        uncertain answer keeps the result. The conversion decides whether to
        emit a result with this, and the root references a dependent carries
        decide whether a result exists to point at with the same answer.
        """
        return (
            bool(via.get("range"))
            and node_path not in disagreeing
            and _version_in_range(version, via.get("range")) is False
        )

    @staticmethod
    def _entry_nodes(
        pkg_name: str, vuln_info: Dict[str, Any], warn: bool = True
    ) -> List[Any]:
        """The installed-copy paths an entry's results are reported against,
        or ``[None]`` for the package by name when npm lists none.

        An item of ``nodes`` that is not a path (a report npm did not write: a
        dict or a list) is logged and left out. It cannot be placed, and the
        range exclusion keeps its copies in a set, so an item that cannot be
        hashed raised ``TypeError`` there and failed the whole conversion as a
        scanner error, where the neighbouring guards skip a malformed ``via``.
        Every reader of an entry's copies goes through here (the entry's own
        advisories, its transitive result, and the root references other
        entries carry to it), so an item that is not a path is never turned
        into a result URI or a lockfile key. A ``nodes`` that is not a list
        lists no copy (``_entry_node_items``), whatever it holds. ``warn`` is
        off for the readers that visit an entry the conversion loop has
        already named.
        """
        nodes = _entry_node_items(vuln_info)
        usable = [node for node in nodes if isinstance(node, str)]
        if warn and len(usable) != len(nodes):
            ASH_LOGGER.warning(
                f"npm-audit: ignoring {len(nodes) - len(usable)} item(s) of the "
                f"nodes of {pkg_name} that are not a path",
                extra=NO_MARKUP,
            )
        return usable or [None]

    def _dependency_only_copies(
        self,
        pkg_name: str,
        vuln_info: Dict[str, Any],
        via_items: List[Any],
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> List[Any]:
        """The listed copies of an entry vulnerable through a dependency that
        none of its own advisories covers, in the order npm lists them.

        An entry whose ``via`` holds both an advisory and a package name is
        vulnerable twice over: through its own advisory, for the copies the
        advisory's range covers, and through the named dependency, for every
        copy that depends on it. A copy that lies outside every own range is
        listed only for the second reason, so it gets a transitive result and
        none of the own advisory's. Empty for an entry with no package name in
        its ``via`` (``_disagreeing_copies`` reads those) and for one with no
        advisory object (all its copies are transitive).
        """
        if not any(isinstance(via, str) for via in via_items):
            return []
        outside = self._copies_outside_every_range(
            pkg_name, vuln_info, via_items, lock_rel, lock_index
        )
        return [
            node
            for node in _entry_node_items(vuln_info)
            if isinstance(node, str) and node in outside
        ]

    @staticmethod
    def _dependency_severity(
        via_names: List[str], vulnerabilities: Dict[str, Any], fallback: str
    ) -> str:
        """The highest severity among the entries a dependency-only copy
        depends on, ``fallback`` when none of them gives a known one.

        An entry's own ``severity`` is the highest over its whole ``via``, its
        own advisories included, so grading a copy that only the dependency
        lists at the entry's severity graded it at an advisory that does not
        cover it. A dependency with no entry (or a severity word npm does not
        write) gives nothing to grade by, and the entry's severity stands: the
        copy is then no less severe than before.
        """
        ranks = []
        for name in via_names:
            entry = vulnerabilities.get(name)
            word = (
                str(entry.get("severity") or "").lower()
                if isinstance(entry, dict)
                else ""
            )
            if word in _SEVERITY_ORDER:
                ranks.append(_SEVERITY_ORDER.index(word))
        return _SEVERITY_ORDER[max(ranks)] if ranks else fallback

    @staticmethod
    def _widen_result(
        kept: Result, more_range: Any, pkg_name: str, title: str, url: Any
    ) -> None:
        """Add ``more_range`` to the ranges the kept result names, once.

        A second via entry (npm) or record (yarn, pnpm) for the same advisory
        and place is folded into the result already emitted for it: its range
        joins ``vulnerable_versions`` with ``||``, the grammar advisories use,
        and the message names the joined ranges. A range already named is not
        repeated.
        """
        extra = kept.properties.model_extra if kept.properties is not None else None
        current = str((extra or {}).get("vulnerable_versions") or "")
        ranges = [part.strip() for part in current.split("||") if part.strip()]
        new_range = str(more_range or "").strip()
        if not new_range or new_range in ranges:
            return
        ranges.append(new_range)
        combined = " || ".join(ranges)
        if kept.properties is None:
            kept.properties = PropertyBag()
        setattr(kept.properties, "vulnerable_versions", combined)  # noqa: B010
        kept.message = Message(
            root=Message1(text=f"{title} in {pkg_name} {combined}. {url or ''}")
        )

    @staticmethod
    def _advisory_id(pkg_name: str, via: Dict[str, Any]) -> str:
        """Rule id of one advisory entry, the same for direct and root findings.

        The URL's last path segment, trailing slashes dropped: a URL ending in
        ``/`` gave the empty string, and every such advisory then shared one
        empty-id rule. With no segment left, the package's own id, carrying the
        tool's advisory id (npm's ``source``; a yarn or pnpm record's id, handed
        in as ``source``) when it gives one: two URL-less advisories on one
        package fell back to the same id, and the dedupe by (rule, place) folded
        the second into the first, dropping its severity, CWE and CVSS.
        """
        segment = NpmAuditScanner._url_segment(via)
        if segment:
            return segment
        source = via.get("source")
        if source is None or source == "":
            return f"npm-{pkg_name}"
        return f"npm-{pkg_name}-{source}"

    @staticmethod
    def _url_segment(via: Dict[str, Any]) -> str:
        """The last path segment of an advisory's URL, trailing slashes dropped."""
        url = str(via.get("url") or "")
        return url.rstrip("/").split("/")[-1] if url else ""

    @classmethod
    def _advisory_titles(
        cls, entries: Sequence[tuple[str, Dict[str, Any]]]
    ) -> Dict[str, Set[str]]:
        """The titles seen under each rule id, over the given ``(package,
        advisory)`` pairs (``_advisory_ids``)."""
        titles: Dict[str, Set[str]] = {}
        for pkg, via in entries:
            titles.setdefault(cls._advisory_id(pkg, via), set()).add(
                str(via.get("title") or "")
            )
        return titles

    @classmethod
    def _advisory_ids(
        cls,
        entries: Sequence[tuple[str, Dict[str, Any]]],
        titles: Dict[str, Set[str]] | None = None,
    ) -> List[str]:
        """The rule id of each ``(package, advisory)`` pair, in order.

        ``_advisory_id`` reads the URL's last segment, and several advisories can
        share it: a GHSA split into ranges lists one entry per range with one
        title, and the entries fold into one result, which is right; but a URL
        that names a collection (``https://x/advisories/``) gives every advisory
        behind it the one id, and the fold then dropped the second advisory's
        severity, CWE and CVSS. A segment shared by advisories of different
        titles is therefore told apart by the tool's own advisory id
        (``source``), as a URL-less advisory is; the same titles under one
        segment stay one advisory. With no ``source`` there is nothing to tell
        them apart by, and the id stays the segment.

        A URL that ends in a slash names a collection, never one advisory, so
        its advisories always carry the ``source``, whatever else is in the
        report. The id of such an advisory is decided by the advisory alone:
        left to its siblings, the same advisory read ``advisories`` in a scan
        where it was the only one behind the URL and ``advisories-7`` in a scan
        where another sat beside it, and a suppression written for one stopped
        matching in the other. For any other shared segment, ``titles`` is
        what decides "shared by advisories of different titles", and it has to
        cover every advisory that can meet under one rule: the rules of a
        report are kept by id, so two packages behind one such URL, or one
        package in two lockfiles, are one rule unless their ids differ, and the
        second advisory's result then read the first one's score. The
        conversion hands in the titles of its whole report (and
        ``_convert_per_lockfile`` those of every lockfile's report); left out,
        they come from ``entries`` alone. That sibling rule is the one place an
        id still depends on the other advisories of the scan.
        """
        ids = [cls._advisory_id(pkg, via) for pkg, via in entries]
        if titles is None:
            titles = cls._advisory_titles(entries)
        told_apart = []
        for (pkg, via), rule_id in zip(entries, ids):
            source = via.get("source")
            if (
                cls._url_segment(via)
                and source is not None
                and source != ""
                and (
                    str(via.get("url")).endswith("/")
                    or len(titles.get(rule_id, ())) > 1
                )
            ):
                told_apart.append(f"{rule_id}-{source}")
            else:
                told_apart.append(rule_id)
        return told_apart

    @classmethod
    def _entry_advisory_ids(
        cls,
        pkg_name: str,
        via_items: Sequence[Any],
        titles: Dict[str, Set[str]] | None = None,
    ) -> Dict[int, str]:
        """The rule id of each advisory object of one npm entry's ``via``, keyed
        by the object's identity (``_advisory_ids``)."""
        advisories = [via for via in via_items if isinstance(via, dict)]
        ids = cls._advisory_ids([(pkg_name, via) for via in advisories], titles)
        return {id(via): rule_id for via, rule_id in zip(advisories, ids)}

    @staticmethod
    def _record_entry(record: Dict[str, Any]) -> tuple[Any, Dict[str, Any]]:
        """A yarn or pnpm advisory record as the ``(package, advisory)`` pair
        ``_advisory_ids`` reads: the record's id plays the tool's advisory id."""
        return (
            record.get("package"),
            {
                "url": record.get("url"),
                "source": record.get("id"),
                "title": record.get("title"),
            },
        )

    def _report_advisory_entries(
        self, report: Dict[str, Any]
    ) -> List[tuple[Any, Dict[str, Any]]]:
        """Every ``(package, advisory)`` pair of one audit report, whichever
        shape it is in: npm 7+ entries, yarn records, pnpm's v1 advisories.

        Reads only what the conversion reads, and skips what it would refuse
        (an entry that is not an object, a ``via`` that is not an advisory), so
        asking never raises where the conversion would not.
        """
        entries: List[tuple[Any, Dict[str, Any]]] = []
        vulnerabilities = report.get("vulnerabilities")
        if isinstance(vulnerabilities, dict):
            for pkg_name, vuln_info in vulnerabilities.items():
                if not isinstance(vuln_info, dict):
                    continue
                via_items = vuln_info.get("via", [])
                if not isinstance(via_items, list):
                    via_items = [via_items]
                entries.extend(
                    (pkg_name, via) for via in via_items if isinstance(via, dict)
                )
        yarn_records = report.get(_YARN_ADVISORIES_KEY)
        if isinstance(yarn_records, list):
            entries.extend(
                self._record_entry(record)
                for record in yarn_records
                if isinstance(record, dict)
            )
        if "advisories" in report:
            entries.extend(
                self._record_entry(record)
                for record in self._v1_advisory_records(report["advisories"])
            )
        return entries

    def _root_advisories(
        self,
        pkg_name: str,
        vulnerabilities: Dict[str, Any],
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
        titles: Dict[str, Set[str]] | None = None,
        lockfile: str | None = None,
    ) -> List[Dict[str, str]]:
        """The direct findings a transitive package's ``via`` chain leads to.

        ``lockfile`` is the audited lockfile as the results report it
        (``_shown_lockfile``); each reference carries it as its ``uri``, the
        location of the root result it names. Left out, the install-location
        URI of a result with no lockfile is used.

        The chain is the packages named in ``pkg_name``'s own ``via``, and
        theirs in turn; ``pkg_name``'s own advisories are not part of it.

        ``titles`` are the report's, so a reference carries the rule id the
        root's own result does (``_advisory_ids``).

        One entry per (advisory, installed copy of the advisory's package),
        identified the way that copy's own result is: rule id, ``package_path``
        when the lockfile gives one (``package_name`` for a copy with no
        install path, whose result the shared lockfile URI alone no longer
        names), and the result URI. Suppression uses these
        to treat the transitive finding as suppressed only when every one of
        those results is. npm audit does not say which copy of a root package a
        dependent resolves to, so every copy is listed that has a result under
        the advisory: a copy the advisory's range excludes (``_advisory_skips_copy``,
        the conversion's own test, so a copy listed only for the root's
        dependency, or covered by another advisory of the entry alone) has none,
        and a reference to a result that does not exist leaves the dependent
        visible whatever is suppressed.
        """
        roots: Dict[tuple[str, str, str], Dict[str, str]] = {}
        seen: set[str] = set()
        # The walk starts at what the package depends on, never at the
        # package's own advisories: a result of this package that is
        # transitive stems from its dependencies. For an entry with an
        # advisory of its own as well, the transitive result is the copy that
        # advisory does not cover, so a reference to the advisory named a cause
        # the copy does not have: suppressing the real cause (the
        # dependency's advisory) did not silence it, and with the dependency
        # missing from the report the own advisory alone hid it.
        start = vulnerabilities.get(pkg_name) or {}
        start_via = start.get("via", [])
        if not isinstance(start_via, list):
            start_via = [start_via]
        pending = [via for via in start_via if isinstance(via, str)]
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            info = vulnerabilities.get(name) or {}
            via_items = info.get("via", [])
            if not isinstance(via_items, list):
                via_items = [via_items]
            advisory_ids = self._entry_advisory_ids(name, via_items, titles)
            disagreeing = self._disagreeing_copies(
                name, info, via_items, lock_rel, lock_index, log=False
            )
            for via in via_items:
                if isinstance(via, str):
                    pending.append(via)
                    continue
                if not isinstance(via, dict):
                    continue
                rule_id = advisory_ids[id(via)]
                # One ref per copy, placed as the copy's own result is
                # (``_node_place``), so the ref and the result share URI and
                # identity. A root npm lists no node for has one result by
                # name, and gets the one ref for it: with no ref, suppressing
                # another root's advisory suppressed the transitive result
                # while this root's advisory was live, and a chain whose every
                # root had no node could not be reached by any advisory
                # suppression. A null ``nodes`` raised here (iterating None)
                # and failed the whole conversion. An item that is not a path
                # is left out as the root's own results leave it out
                # (``_entry_nodes``): the conversion loop has already named it.
                for node_path in self._entry_nodes(name, info, warn=False):
                    pkg_location, identity = self._node_place(
                        name, node_path, lock_rel, lock_index
                    )
                    if self._advisory_skips_copy(
                        via,
                        node_path,
                        identity.get(PACKAGE_VERSION_KEY),
                        disagreeing,
                    ):
                        continue
                    ref = {"rule_id": rule_id}
                    if identity.get(PACKAGE_PATH_KEY):
                        ref["package_path"] = identity[PACKAGE_PATH_KEY]
                    else:
                        # A copy npm lists no node for is located at the shared
                        # lockfile, so the URI alone no longer names the root
                        # package the way node_modules/<package>/package.json
                        # used to: under one rule id (two packages sharing one
                        # advisory URL) a lockfile-keyed reference matched
                        # another package's suppressed result while this root's
                        # advisory was live. The name keeps the reference on
                        # this package's own by-name result, and with that
                        # result missing the reference matches nothing, so the
                        # dependent stays visible (the fail-closed contract).
                        # It also keeps two such roots' references distinct
                        # instead of byte-identical.
                        ref["package_name"] = name
                    # The root result's own reported location (the lockfile
                    # when one is known), so the ref and the result share it.
                    ref["uri"] = lockfile or _synthetic_uri(pkg_location)
                    roots[
                        (
                            rule_id,
                            ref.get("package_path", ""),
                            _synthetic_uri(pkg_location),
                        )
                    ] = ref
        return [roots[key] for key in sorted(roots)]

    def _convert_per_lockfile(
        self,
        per_lock_results: List[tuple[Path, Dict[str, Any]]],
        merged_results: Dict[str, Any],
        target_path: Path,
    ) -> SarifReport:
        """Convert each lockfile's audit output separately and join the runs.

        Converting the merged dict instead loses findings: it is keyed by
        package name, so a package vulnerable in two lockfiles kept only the
        last lockfile's nodes.

        One rule per advisory id across the lockfiles, the first one kept. A
        yarn 4 record carries no CVSS object, and a yarn 1 or pnpm advisory may
        not, so the kept rule could lack the ``security_severity`` a later
        lockfile's npm rule carries for the same advisory. That lockfile's
        results declare no grade of their own when their score was usable (the
        normalizer copies the rule's score onto them), so they fell to the
        SARIF level, which grades a high advisory CRITICAL: the misgrade the
        per-advisory grading is meant to end. The first rule to carry a score
        lends it to the kept rule.

        The rule ids are worked out over every lockfile's advisories together:
        a segment two lockfiles' advisories share (a collection URL) is told
        apart by the tool's advisory id when their titles differ, or the one
        rule kept here would stand for both and grade the second by the first.
        """
        report: SarifReport | None = None
        titles = self._advisory_titles(
            [
                entry
                for _, audit_results in per_lock_results
                for entry in self._report_advisory_entries(audit_results)
            ]
        )
        for number, (lock_file, audit_results) in enumerate(per_lock_results, 1):
            # A place in an audit is named by its lockfile's number, never its
            # name: "lockfile 2: vulnerabilities/*/via/0/title".
            with self._ingest_record.scoped(f"lockfile {number}"):
                part = self._convert_npm_audit_to_sarif(
                    audit_results,
                    target_path,
                    lock_file=lock_file,
                    advisory_titles=titles,
                )
            if report is None:
                report = part
                continue
            run, part_run = report.runs[0], part.runs[0]
            if run.results is None:
                run.results = []
            run.results.extend(part_run.results or [])
            if run.tool.driver.rules is None:
                run.tool.driver.rules = []
            known = {rule.id: rule for rule in run.tool.driver.rules}
            for rule in part_run.tool.driver.rules or []:
                kept = known.get(rule.id)
                if kept is None:
                    run.tool.driver.rules.append(rule)
                    known[rule.id] = rule
                    continue
                score = self._rule_security_severity(rule)
                if self._is_higher_score(score, self._rule_security_severity(kept)):
                    if kept.properties is None:
                        kept.properties = PropertyBag()
                    setattr(kept.properties, "security_severity", score)  # noqa: B010
        if report is None:
            return self._noting_the_ingest_in(
                self._convert_npm_audit_to_sarif(merged_results, target_path)
            )
        # A v1 report can carry the metadata KEY with a null value, so the
        # value's type decides, not the key's presence: .get's default fires
        # only when the key is absent, and a null here crashed the conversion
        # of a report whose advisories had already passed the evidence rule.
        metadata = merged_results.get("metadata")
        report.runs[0].properties = PropertyBag(
            metrics=metadata.get("vulnerabilities", {})
            if isinstance(metadata, dict)
            else {}
        )
        # Each lockfile's invocation said whether the run was successful when only
        # the lockfiles before it had been converted, and the merged report keeps
        # the first one: a result left out of a later lockfile was never in it.
        # The flag is read again from the record of every lockfile.
        successful = self._sarif_execution_successful()
        for run in report.runs:
            for invocation in run.invocations or []:
                invocation.executionSuccessful = successful
        return self._noting_the_ingest_in(report)

    def _noting_the_ingest_in(self, report: SarifReport) -> SarifReport:
        """*report* with the warning for what converting the audits repaired added
        to its run's invocation, once, when the whole report is made: the record
        of a report built from several lockfiles is complete only then."""
        for run in report.runs:
            for invocation in run.invocations or []:
                self._noting_the_ingest(invocation)
        return report

    @staticmethod
    def _rule_security_severity(rule: ReportingDescriptor) -> Any:
        """The ``security_severity`` a rule carries, or None when it has none."""
        if rule.properties is None:
            return None
        return (rule.properties.model_extra or {}).get("security_severity")

    @staticmethod
    def _is_higher_score(score: Any, kept: Any) -> bool:
        """Whether ``score`` should replace the ``kept`` rule score.

        Always when the kept rule has none, otherwise only for a higher score.
        The rules of one advisory merge across lockfiles into one, and results
        that declare no grade of their own read the merged rule's score, so the
        highest of the lockfiles' scores is kept: keeping the first lockfile's
        let the order the lockfiles were walked in lower an advisory's grade
        (5.0 over 7.5 read MEDIUM for both). A score that is not a number never
        replaces one.
        """
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return False
        if kept is None:
            return True
        if isinstance(kept, bool) or not isinstance(kept, (int, float)):
            return True
        return score > kept

    @classmethod
    def convert_results(
        cls,
        npm_audit_results: Dict[str, Any],
        target_path: Path,
        lock_file: Path | None = None,
    ) -> SarifReport:
        """A default-configured scanner's SARIF view of an npm audit report.

        Tool-free: the plugin context is a default-configured one over
        ``target_path`` and nothing runs, so conformance tests can drive the
        conversion over a committed audit capture the way
        ``CfnGuardScanner.normalize_results`` is driven (the conversion itself
        is an instance method because it reads the scanner's name, tool type
        and exit state). ``exit_code`` 0 is the successful-run shape, so the
        invocation record reads as a completed scan.
        """
        from automated_security_helper.base.plugin_context import PluginContext
        from automated_security_helper.config.ash_config import AshConfig
        from automated_security_helper.config.default_config import (
            get_default_config,
        )

        # The scanner's model carries forward references to AshConfig, which
        # must be resolved before it is built; done here so a caller needs no
        # setup of its own. Idempotent.
        AshConfig.model_rebuild()
        target = Path(target_path)
        scanner = cls(
            context=PluginContext(
                source_dir=target,
                output_dir=target / "ash-output",
                work_dir=target / "ash-work",
                config=get_default_config(),
            ),
            config=NpmAuditScannerConfig(),
        )
        scanner.exit_code = 0
        return scanner._noting_the_ingest_in(
            scanner._convert_npm_audit_to_sarif(
                npm_audit_results, target_path, lock_file
            )
        )

    def _copies_a_rule_takes_with_it(
        self,
        pkg_name: str,
        via: Dict[str, Any],
        entry_nodes: List[Any],
        disagreeing: Set[Any],
        lock_rel: str | None,
        lock_index: NpmLockIndex | None,
    ) -> int:
        """How many installed copies the advisory *via* would have had a result
        for, and at least one: the copies of the entry its own range does not
        exclude (``_advisory_skips_copy``), or the advisory itself when that
        leaves none, since the advisory is what was lost."""
        covered = 0
        for node_path in entry_nodes:
            _, identity = self._node_place(pkg_name, node_path, lock_rel, lock_index)
            if not self._advisory_skips_copy(
                via, node_path, identity.get(PACKAGE_VERSION_KEY), disagreeing
            ):
                covered += 1
        return max(covered, 1)

    def _leave_out_an_advisory(
        self,
        error: Exception,
        pointer: Sequence[str | int],
        rule_id: object,
    ) -> None:
        """Note that the advisory at *pointer* could not be converted, and why.

        The code is the model's name for the first error when the SARIF model
        refused it (``result_unreadable:string_type``), else the kind of the
        exception; neither the error's text nor any value from the report is
        kept. A ``ScannerError`` is the scanner's own refusal and goes on.
        """
        if isinstance(error, ScannerError):
            raise error
        self._ingest_record.note(
            "left_out", unreadable_code(error), pointer, rule_id=rule_id
        )

    def _without_unreadable_entries(self, report: Dict[str, Any]) -> Dict[str, Any]:
        """*report* without the ``vulnerabilities`` entries that cannot be read: an
        entry that is not an object, and one whose ``nodes`` is a number or
        ``true``.

        npm writes one object for each package, so an entry that is a string, a
        number or null is not an entry npm wrote and has no advisory to read. It
        is left out and counted on the record, with the place of the map it was in
        and not its name, and the other entries are converted: reading it as an
        object crashed the conversion, and the scan ended in ERROR over one
        entry. Such an entry is one result read and one left out.

        An entry's ``nodes`` lists its installed copies and is read through
        ``_entry_node_items``. A number other than zero, or ``true``, cannot be
        read as a list: iterating it raised and ended the scan in ERROR, so the
        entry is left out and counted the same way, under the place of its
        ``nodes``, and the log names the package. A non-empty string or object is
        not read as one path for each character or key, which put results at
        paths that do not exist: the entry is kept and read as one that lists no
        copy, so each advisory gets its one result by package name, and the drop
        is noted once.

        The results of the other entries are counted where they are converted:
        one for each installed copy an advisory covers and one for each copy of a
        transitive result, so the two numbers the record tells are both results.
        The report is not changed: a map without the left-out entries is a new
        one.
        """
        entries = report.get("vulnerabilities")
        if not isinstance(entries, dict):
            return report
        objects = {
            name: entry for name, entry in entries.items() if isinstance(entry, dict)
        }
        self._ingest_record.results_read += len(entries) - len(objects)
        for _ in range(len(entries) - len(objects)):
            self._ingest_record.note(
                "left_out",
                "result_unreadable:model_type",
                ("vulnerabilities", "*"),
            )
        place = ("vulnerabilities", "*", "nodes")
        readable: Dict[str, Any] = {}
        for name, entry in objects.items():
            nodes = entry.get("nodes")
            repairs: List[str] = []
            if not _listed_part(nodes, "nodes_unreadable", repairs)[1]:
                # A number or true: the entry's copies cannot be placed, so no
                # result of it can be. It is one result read and one left out, as
                # an entry that is not an object is.
                self._ingest_record.results_read += 1
                self._ingest_record.note(
                    "left_out", unreadable_code(TypeError()), place
                )
                ASH_LOGGER.warning(
                    f"npm-audit: leaving out {name}: the nodes of its entry are "
                    f"not a list ({type(nodes).__name__})",
                    extra=NO_MARKUP,
                )
                continue
            # A string or an object was dropped by that read. The entry is kept,
            # and every reader of its copies reads none (_entry_node_items), so
            # it gets one result by package name, as an entry with no nodes does.
            for code in repairs:
                self._ingest_record.note("dropped", code, place)
            readable[name] = entry
        if len(readable) == len(entries):
            return report
        return {**report, "vulnerabilities": readable}

    def _convert_npm_audit_to_sarif(
        self,
        npm_audit_results: Dict[str, Any],
        target_path: Path,
        lock_file: Path | None = None,
        advisory_titles: Dict[str, Set[str]] | None = None,
    ) -> SarifReport:
        """Convert npm audit results to SARIF format.

        Args:
            npm_audit_results: npm audit results in JSON format
            target_path: Path to the scanned directory
            lock_file: The lockfile these results were audited from. When it is
                an npm lockfile under ``target_path``, each result carries
                ``package_version`` and ``package_path`` from it.
            advisory_titles: The titles seen under each rule id across every
                report that is merged with this one (``_advisory_ids``). Left
                out, they are the titles of this report.

        Returns:
            SarifReport: SARIF report containing the scan findings
        """
        npm_audit_results = self._without_unreadable_entries(npm_audit_results)
        lock_rel, lock_index = self._lock_context(lock_file, target_path)
        # The rule ids are worked out over the whole report (``_advisory_ids``),
        # not entry by entry: the rules are kept by id, so advisories of two
        # packages behind one URL segment share one rule unless told apart.
        titles = (
            advisory_titles
            if advisory_titles is not None
            else self._advisory_titles(self._report_advisory_entries(npm_audit_results))
        )
        # Create the basic SARIF structure
        tool_component = ToolComponent(
            name="npm-audit",
            version=self.tool_version,
            informationUri="https://docs.npmjs.com/cli/v8/commands/npm-audit",
            rules=[],
        )

        # Create a dictionary to track unique rules
        rules_dict = {}

        # Create results list for SARIF
        results = []

        # The place of these results: yarn and pnpm name no install path, so the
        # audited lockfile is what tells one project's finding from another's.
        # For an npm lockfile, _lock_context above already asked _shown_lockfile,
        # so its answer is reused: asking again warned twice per out-of-tree
        # lockfile.
        if lock_file is not None and Path(lock_file).name in NPM_LOCKFILE_NAMES:
            lock_shown = lock_rel
        else:
            lock_shown = _shown_lockfile(lock_file, target_path)
        # The result already emitted for a (rule id, result URI) pair of this
        # lockfile: one GHSA can come back as several via entries with one URL
        # (one per vulnerable range), which share a rule, and a copy whose
        # version the lockfile does not give is kept under each, so it was
        # reported once per range. One result per rule and place, and that
        # result names every range the advisory covers (_widen_result): the
        # first range alone understated the advisory for a copy that is in
        # fact at a version the second range covers.
        emitted: Dict[tuple[str, str], Result] = {}

        # Process vulnerabilities
        if "vulnerabilities" in npm_audit_results:
            for pkg_name, vuln_info in npm_audit_results["vulnerabilities"].items():
                # Every entry is an object here: one that is not was left out
                # above (_without_unreadable_entries), counted and noted.
                # Get severity
                severity = vuln_info.get("severity", "moderate")

                # Process each vulnerability path
                via_items = vuln_info.get("via", [])
                if not isinstance(via_items, list):
                    via_items = [via_items]

                has_dict_via = False
                # The per-copy range exclusion below is switched off for a
                # copy that falls outside EVERY range of the entry's
                # advisories: npm lists a copy under an entry only when an
                # advisory covers it, so such a copy is one npm's reading of
                # the install and this reading of the lockfile disagree on (a
                # stale lockfile, a wrong index lookup), which is uncertainty,
                # and an uncertain answer keeps the result. Dropping it (per
                # copy, silently) left a copy npm counted with no result; the
                # all-copies case was already kept. Logged once per entry.
                disagreeing = self._disagreeing_copies(
                    pkg_name, vuln_info, via_items, lock_rel, lock_index
                )
                # An entry vulnerable through a dependency as well as through
                # its own advisory lists copies for the dependency's sake: one
                # outside every own range is no disagreement, so the per-copy
                # exclusion drops it from the own advisory's results, and it
                # gets the transitive result below instead.
                dependency_only = self._dependency_only_copies(
                    pkg_name, vuln_info, via_items, lock_rel, lock_index
                )
                entry_nodes = self._entry_nodes(pkg_name, vuln_info)
                advisory_ids = self._entry_advisory_ids(pkg_name, via_items, titles)
                for via_index, via in enumerate(via_items):
                    # Skip if it's just a string reference to another package
                    if isinstance(via, str):
                        continue
                    if not isinstance(via, dict):
                        # Neither a reference nor an advisory object: not a
                        # shape npm writes. Reading its fields raised and
                        # failed the scan; _root_advisories skips it, and so
                        # does this loop, with the entry named in the log.
                        ASH_LOGGER.warning(
                            f"npm-audit: ignoring a via entry of {pkg_name} that "
                            f"is neither a reference nor an advisory "
                            f"({type(via).__name__})",
                            extra=NO_MARKUP,
                        )
                        continue

                    has_dict_via = True

                    # Extract vulnerability details
                    vuln_id = advisory_ids[id(via)]
                    # A title that is not text (null, a number, a list) was refused
                    # by the rule below and lost every lockfile's findings: the
                    # advisory is named by its id instead, and the repair is noted.
                    via_place = ("vulnerabilities", "*", "via", via_index)
                    title = (
                        self._ingest_record.text_or(
                            via["title"],
                            vuln_id,
                            (*via_place, "title"),
                            code="title_not_text",
                            rule_id=vuln_id,
                        )
                        if "title" in via
                        else f"Vulnerability in {pkg_name}"
                    )
                    description = f"Vulnerability in {pkg_name}: {title}"
                    # The advisory's own severity and range where it gives
                    # them. The package entry carries the highest severity of
                    # its advisories and the union of their ranges, so grading
                    # every result of the package at the package's severity
                    # read an unscored low or moderate advisory as the
                    # package's highest.
                    via_severity = str(via.get("severity") or severity)
                    via_level = _SEVERITY_LEVEL.get(via_severity, Level.warning.value)
                    via_range = via.get("range") or vuln_info.get("range", "*")
                    cvss = via.get("cvss") if isinstance(via.get("cvss"), dict) else {}
                    score = _usable_cvss_score(cvss)
                    grade = {} if score is not None else _grade_properties(via_severity)

                    # Create a rule for this vulnerability if it doesn't exist
                    if vuln_id not in rules_dict:
                        rule_props: Dict[str, Any] = {
                            "tags": [
                                "security",
                                "npm-audit",
                                via_severity,
                                *_cwe_tags(via.get("cwe")),
                                f"tool_name::{self.config.name}",
                                self.tool_type_tag(),
                            ],
                        }
                        # Only attach security-severity when npm reported a
                        # usable CVSS score (_usable_cvss_score). It used to
                        # default to 0, which the SARIF severity normalizer
                        # reads as CVSS 0.0 and maps to INFO, downgrading a
                        # critical/high advisory that ships no CVSS number
                        # below the severity threshold (fail-open), and npm's
                        # own 0 for an advisory with no vector reached GHAS
                        # as security-severity "0". Without a score the
                        # result declares its grade from the severity word.
                        if score is not None:
                            rule_props["security_severity"] = score
                        try:
                            rule = ReportingDescriptor(
                                id=vuln_id,
                                name=f"npm-audit-{vuln_id}",
                                shortDescription=MultiformatMessageString(text=title),
                                fullDescription=MultiformatMessageString(
                                    text=description
                                ),
                                # Unset for an advisory without a URL: the model
                                # types helpUri as a URL and refused "". And for
                                # one whose URL is not a link ("N/A", a relative
                                # path), which refused the whole report, noted.
                                helpUri=self._ingest_record.url_or_none(
                                    via.get("url") or None,
                                    (*via_place, "url"),
                                    rule_id=vuln_id,
                                ),
                                properties=PropertyBag(**rule_props),
                            )
                        except Exception as error:
                            # An advisory whose rule cannot be built is left
                            # out, counted and named, and the rest is read. Each
                            # installed copy its results would have covered goes
                            # with it, so each is counted: one note for an
                            # advisory on several copies read as one result lost.
                            # The copies are read in the same unit, so the line
                            # that tells how many were left out tells it against
                            # as many results as the tool reported.
                            covered = self._copies_a_rule_takes_with_it(
                                pkg_name,
                                via,
                                entry_nodes,
                                disagreeing,
                                lock_rel,
                                lock_index,
                            )
                            self._ingest_record.results_read += covered
                            for _ in range(covered):
                                self._leave_out_an_advisory(error, via_place, vuln_id)
                            continue
                        rules_dict[vuln_id] = rule

                    # Create a result for each installed copy (node), or one
                    # for the package by name when npm lists no node: the
                    # advisory is counted in the report's metadata, so a rule
                    # with no result silently dropped a finding. Each copy the
                    # advisory covers is one result read, and an advisory that
                    # covers none is itself one (_copies_a_rule_takes_with_it).
                    covered = 0
                    for node_path in entry_nodes:
                        # package_path holds the real install path; the result
                        # is located at the lockfile (below).
                        pkg_location, identity = self._node_place(
                            pkg_name, node_path, lock_rel, lock_index
                        )
                        # A copy whose installed version the lockfile gives,
                        # and which this advisory's own range excludes, is
                        # not affected by it: npm lists the entry's copies
                        # under each of its advisories, so a copy another
                        # advisory covers carried this one too, and a GHSA
                        # split into several ranges was reported once per
                        # range on every copy. An uncertain answer keeps the
                        # result, and so does a copy no range covers (above).
                        if self._advisory_skips_copy(
                            via,
                            node_path,
                            identity.get(PACKAGE_VERSION_KEY),
                            disagreeing,
                        ):
                            continue
                        covered += 1
                        # The place the dedupe keys on (one result per rule and
                        # package copy); the reported location is the lockfile.
                        uri = _synthetic_uri(pkg_location)
                        kept_result = emitted.get((vuln_id, uri))
                        if kept_result is not None:
                            self._widen_result(
                                kept_result,
                                via_range,
                                pkg_name,
                                title,
                                via.get("url", ""),
                            )
                            continue
                        # installed_version only when the lockfile gives one:
                        # the advisory's range stood in for it, and a range is
                        # not a version.
                        known_version = (
                            {"installed_version": identity[PACKAGE_VERSION_KEY]}
                            if identity.get(PACKAGE_VERSION_KEY)
                            else {}
                        )
                        try:
                            result = Result(
                                ruleId=vuln_id,
                                level=via_level,
                                message=Message(
                                    root=Message1(
                                        text=f"{title} in {pkg_name} {via_range}. {via.get('url', '')}"
                                    )
                                ),
                                locations=[
                                    _advisory_location(
                                        lock_shown,
                                        pkg_location,
                                        self._node_line(
                                            node_path, lock_rel, lock_index
                                        ),
                                    )
                                ],
                                partialFingerprints=_identity_fingerprints(
                                    lock_shown,
                                    vuln_id,
                                    pkg_name,
                                    identity.get(PACKAGE_VERSION_KEY),
                                    identity.get(PACKAGE_PATH_KEY) or node_path,
                                )
                                or None,
                                properties=PropertyBag(
                                    **identity,
                                    **known_version,
                                    vulnerable_versions=via_range,
                                    recommendation=f"Update {pkg_name} to a non-vulnerable version",
                                    severity=via_severity,
                                    cwe=via.get("cwe", []),
                                    cvss=cvss,
                                    fix_available=vuln_info.get("fixAvailable", False),
                                    **grade,
                                ),
                            )
                        except Exception as error:
                            # A result that cannot be built is left out, with
                            # the advisory's other copies and every other
                            # advisory read.
                            self._leave_out_an_advisory(error, via_place, vuln_id)
                            continue
                        emitted[(vuln_id, uri)] = result
                        results.append(result)
                    self._ingest_record.results_read += max(covered, 1)

                # Handle transitive-only vulnerabilities: all via entries
                # are strings referencing other packages, so no Result was
                # created above.  Build a minimal result from vuln_info. An
                # entry with an advisory of its own as well gets one for each
                # copy that advisory does not cover (``dependency_only``).
                via_names = [v for v in via_items if isinstance(v, str)]
                if via_names and (not has_dict_via or dependency_only):
                    vuln_id = f"npm-audit-transitive-{pkg_name}"
                    # The entry's severity is the highest over everything in
                    # its ``via``, its own advisories included. A copy listed
                    # only for the dependency is as severe as the dependency's
                    # entries, not as the advisory that does not cover it.
                    severity = (
                        self._dependency_severity(
                            via_names, npm_audit_results["vulnerabilities"], severity
                        )
                        if has_dict_via
                        else severity
                    )
                    level = _SEVERITY_LEVEL.get(severity, Level.warning.value)
                    via_refs = ", ".join(via_names)
                    title = f"Transitive vulnerability in {pkg_name} (via {via_refs})"
                    description = title

                    if vuln_id not in rules_dict:
                        rule = ReportingDescriptor(
                            id=vuln_id,
                            name=vuln_id,
                            shortDescription=MultiformatMessageString(text=title),
                            fullDescription=MultiformatMessageString(text=description),
                            properties=PropertyBag(
                                tags=[
                                    "security",
                                    "npm-audit",
                                    severity,
                                    f"tool_name::{self.config.name}",
                                    self.tool_type_tag(),
                                ],
                                # No security-severity: a transitive advisory carries no
                                # CVSS score here, and a hardcoded 0 made the severity
                                # normalizer downgrade it to INFO (fail-open). Absent, the
                                # SARIF level determines severity.
                            ),
                        )
                        rules_dict[vuln_id] = rule

                    # Every direct finding this chain resolves to, so a
                    # suppression on the advisory can reach this result too.
                    root_advisories = self._root_advisories(
                        pkg_name,
                        npm_audit_results["vulnerabilities"],
                        lock_rel,
                        lock_index,
                        titles,
                        lockfile=lock_shown,
                    )
                    transitive_copies = dependency_only if has_dict_via else entry_nodes
                    self._ingest_record.results_read += len(transitive_copies)
                    for node_path in transitive_copies:
                        pkg_location, identity = self._node_place(
                            pkg_name, node_path, lock_rel, lock_index
                        )
                        # Any-valued: root_advisories is a list of refs, unlike
                        # the string identity fields it joins in the PropertyBag.
                        identity_fields: Dict[str, Any] = dict(identity)
                        if root_advisories:
                            identity_fields[ROOT_ADVISORIES_KEY] = root_advisories
                        if identity.get(PACKAGE_VERSION_KEY):
                            identity_fields["installed_version"] = identity[
                                PACKAGE_VERSION_KEY
                            ]
                        result = Result(
                            ruleId=vuln_id,
                            level=level,
                            message=Message(
                                root=Message1(
                                    text=f"{title} {vuln_info.get('range', '*')}"
                                )
                            ),
                            locations=[
                                _advisory_location(
                                    lock_shown,
                                    pkg_location,
                                    self._node_line(node_path, lock_rel, lock_index),
                                )
                            ],
                            partialFingerprints=_identity_fingerprints(
                                lock_shown,
                                vuln_id,
                                pkg_name,
                                identity.get(PACKAGE_VERSION_KEY),
                                identity.get(PACKAGE_PATH_KEY) or node_path,
                                via_names,
                            )
                            or None,
                            properties=PropertyBag(
                                **identity_fields,
                                vulnerable_versions=vuln_info.get("range", "*"),
                                recommendation=f"Update {pkg_name} to a non-vulnerable version",
                                severity=severity,
                                fix_available=vuln_info.get("fixAvailable", False),
                                # No CVSS score here, so the grade comes from
                                # the package's severity word.
                                **_grade_properties(severity),
                            ),
                        )
                        results.append(result)

        if _YARN_ADVISORIES_KEY in npm_audit_results:
            self._add_yarn_results(
                npm_audit_results[_YARN_ADVISORIES_KEY],
                rules_dict,
                results,
                lockfile=lock_shown,
                titles=titles,
            )

        # pnpm audit writes npm's v1 report, ``advisories`` and ``metadata``,
        # where npm 7+ writes ``vulnerabilities``. Read only the vulnerabilities
        # key and a pnpm project with real advisories converted to no findings.
        if "advisories" in npm_audit_results:
            self._add_yarn_results(
                self._v1_advisory_records(npm_audit_results["advisories"]),
                rules_dict,
                results,
                lockfile=lock_shown,
                titles=titles,
            )

        # Add all rules to the tool component
        tool_component.rules = list(rules_dict.values())

        metadata = npm_audit_results.get("metadata")

        # Create the SARIF report
        sarif_report = SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(driver=tool_component),
                    results=results,
                    invocations=[
                        Invocation(
                            commandLine="npm audit --json",
                            # Reached only from _convert_per_lockfile, after an
                            # audit produced a report; the flag follows the
                            # graded rule (_sarif_execution_successful), so a
                            # lost lockfile or a codeless run never says
                            # success beside an ERROR status.
                            executionSuccessful=self._sarif_execution_successful(),
                            exitCode=self.exit_code,
                            workingDirectory=ArtifactLocation(
                                uri=get_shortest_name(input=target_path)
                            ),
                        )
                    ],
                    # metrics reads the metadata VALUE's type, never the key's
                    # presence: a v1 report can carry "metadata": null beside
                    # real advisories, and .get's default fires only when the
                    # key is absent.
                    properties=PropertyBag(
                        metrics=metadata.get("vulnerabilities", {})
                        if isinstance(metadata, dict)
                        else {}
                    ),
                )
            ],
        )

        return sarif_report

    @classmethod
    def _merge_metadata(
        cls, into: Dict[str, Any], value: Dict[str, Any], lock_file: Path | str
    ) -> None:
        """Fold one lockfile's ``metadata`` into the merged results' ``metadata``.

        By the type of each side, never by the key alone. npm 7+ counts its
        dependencies in a dict (``"dependencies": {"prod": 1, ...}``) where
        pnpm's v1 report counts them in an integer (``"dependencies": 5``), so
        a scan with one lockfile of each raised when the second was merged:
        ``dict.update`` on an integer, or ``+=`` of an integer onto a dict.
        The raise was caught per lockfile and recorded as a failed audit, which
        failed the whole scan over two valid reports.

        Two dicts merge recursively, two numbers add, two lists join with each
        item once, so the per-severity ``vulnerabilities`` counters sum across lockfiles (a
        ``dict.update`` kept only the last lockfile's). A v1 report's dependency
        counts are read into npm's map first (``_npm_dependency_counts``): its
        ``dependencies`` integer is the PRODUCTION count, with
        ``devDependencies``, ``optionalDependencies`` and ``totalDependencies``
        beside it, so reading the integer as the map's ``total`` dropped pnpm's
        dev and optional counts from the total, left pnpm out of ``prod``, and
        kept the three v1 integers as top-level keys beside the map, two
        "total" counts in one document. With both sides in the map shape the two
        merge whichever lockfile comes first, and ``["dependencies"]["total"]``
        reads the map for a pnpm- or yarn-only scan too. When only one side
        gives a ``total``, the merged one is recounted from the merged counts
        (``_recount_dependency_total``), never left smaller than its parts. A
        number that still meets a dict under another key is read as that
        dict's ``total``. Two
        values of other kinds cannot be combined: the first stays and the
        disagreement is logged once, since it is a count across tools and not
        a finding.
        """
        if cls._is_number(into.get("dependencies")):
            mapped = cls._npm_dependency_counts(into)
            into.clear()
            into.update(mapped)
        value = cls._npm_dependency_counts(value)
        for key, incoming in value.items():
            if key not in into:
                into[key] = copy.deepcopy(incoming)
                continue
            current = into[key]
            if isinstance(current, dict) and cls._is_number(incoming):
                incoming = {"total": incoming}
            elif cls._is_number(current) and isinstance(incoming, dict):
                current = into[key] = {"total": current}
            if isinstance(current, dict) and isinstance(incoming, dict):
                # Added together, two totals stay the sum of their parts. A
                # total only one side gives sits beside parts both sides added
                # to, so it is recounted from the merged parts afterwards.
                one_sided_total = key == "dependencies" and not (
                    cls._is_number(current.get("total"))
                    and cls._is_number(incoming.get("total"))
                )
                cls._merge_metadata(current, incoming, lock_file)
                if key == "vulnerabilities":
                    cls._recount_total(current)
                elif one_sided_total:
                    cls._recount_dependency_total(current)
            elif cls._is_number(current) and cls._is_number(incoming):
                into[key] = current + incoming
            elif isinstance(current, list) and isinstance(incoming, list):
                current.extend(item for item in incoming if item not in current)
            elif current != incoming:
                ASH_LOGGER.debug(
                    f"npm-audit: metadata key {key!r} of {lock_file} "
                    f"({type(incoming).__name__}) does not combine with the "
                    f"merged value ({type(current).__name__}); keeping the first",
                    extra=NO_MARKUP,
                )

    #: npm's v1 report (pnpm, yarn 2 and 3) counts dependencies in four integers
    #: beside each other; npm 7+ counts them in one map under these keys.
    _V1_DEPENDENCY_COUNTS: ClassVar[Dict[str, str]] = {
        "dependencies": "prod",
        "devDependencies": "dev",
        "optionalDependencies": "optional",
        "totalDependencies": "total",
    }

    @classmethod
    def _npm_dependency_counts(cls, metadata: Dict[str, Any]) -> Dict[str, Any]:
        """``metadata`` with v1 dependency counts read into npm's map, else as given.

        A metadata dict whose ``dependencies`` is a number is a v1 report's: the
        number is the production count, and ``devDependencies``,
        ``optionalDependencies`` and ``totalDependencies`` sit beside it. The
        four become ``{"prod", "dev", "optional", "total"}`` under
        ``dependencies``, each only when present and numeric; a v1 key holding
        something else is kept as it is. A dict already in npm's shape, or with
        no ``dependencies`` number, is returned unchanged (the same object).
        """
        if not cls._is_number(metadata.get("dependencies")):
            return metadata
        counts: Dict[str, Any] = {}
        shaped: Dict[str, Any] = {}
        for key, item in metadata.items():
            target = cls._V1_DEPENDENCY_COUNTS.get(key)
            if target is not None and cls._is_number(item):
                counts[target] = item
            else:
                shaped[key] = item
        shaped["dependencies"] = counts
        return shaped

    @classmethod
    def _recount_total(cls, counters: Dict[str, Any]) -> None:
        """Set the merged severity counters' ``total`` to their sum.

        npm 7+ writes a ``total`` beside its per-severity counters; pnpm's v1
        report writes the counters only. Adding what both sides carry kept
        npm's total while the counters summed both reports, so an npm + pnpm
        scan read, for example, high 4 and critical 3 with total 1. Recomputed
        whenever any counter is present, so the two agree whichever reports
        take part.
        """
        counted = [
            counters[name]
            for name in _SEVERITY_LEVEL
            if cls._is_number(counters.get(name))
        ]
        if counted:
            counters["total"] = sum(counted)

    @classmethod
    def _recount_dependency_total(cls, counts: Dict[str, Any]) -> None:
        """Set the merged dependency counts' ``total`` to the sum of the others.

        Two maps that both give a ``total`` add it like any other count. When
        only one side gives one (a bare v1 ``dependencies`` integer reads as
        ``prod`` alone, and a map may not carry a total), adding left that
        side's total beside parts both sides contributed to, so ``total`` read
        smaller than ``prod`` alone. Recomputed from the counts present, as
        ``_recount_total`` does for the severity counters; left alone when no
        count is present.
        """
        counted = [
            item
            for name, item in counts.items()
            if name != "total" and cls._is_number(item)
        ]
        if counted:
            counts["total"] = sum(counted)

    @staticmethod
    def _is_number(value: Any) -> TypeGuard[int | float]:
        """An int or a float, and not a bool (a bool adds as 0 or 1)."""
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    @staticmethod
    def _merge_keyed(
        into: Dict[str, Any], incoming: Dict[str, Any], joined: Sequence[str]
    ) -> None:
        """Fold one lockfile's keyed entries into the merged results' map.

        For results.json, the raw artifact written beside the SARIF. A key that
        is new is copied in. A key both sides hold (a package vulnerable in two
        lockfiles, an advisory found in two) keeps the first entry and joins the
        ``joined`` lists of the second onto it, each item once, so the second
        lockfile's nodes or findings are not lost; ``dict.update`` kept only the
        last lockfile's entry. Two entries of other shapes keep the first. The
        SARIF is converted per lockfile and never read from this map.
        """
        for key, entry in incoming.items():
            if key not in into:
                into[key] = copy.deepcopy(entry)
                continue
            current = into[key]
            if not isinstance(current, dict) or not isinstance(entry, dict):
                continue
            for name in joined:
                extra = entry.get(name)
                if not isinstance(extra, list):
                    continue
                known = current.get(name)
                if not isinstance(known, list):
                    current[name] = copy.deepcopy(extra)
                    continue
                known.extend(copy.deepcopy(item) for item in extra if item not in known)

    @staticmethod
    def _response_summary(
        binary: str, result: Dict[str, Any], values: Sequence[str] | None
    ) -> str:
        """One line about an audit's response for ash.log.

        The exit code, the size of each stream, the response flags that are set,
        and the first line of stderr redacted with the scan's env-read values.
        Never the raw stdout or stderr: the whole response used to be logged at
        INFO as it came back, with the stderr a registry token or proxy
        credential can land in, while every other excerpt the scanner prints is
        redacted first. ``values`` None (the values hook raised) drops the
        excerpt rather than print it against an empty value set.
        """
        stdout = str(result.get("stdout") or "")
        stderr = str(result.get("stderr") or "")
        parts = [
            f"{binary} audit responded: exit {result.get('returncode')}",
            f"stdout {len(stdout)} chars",
            f"stderr {len(stderr)} chars",
        ]
        parts.extend(
            flag
            for flag in ("timed_out", "post_run_error", "spawn_failed")
            if result.get(flag)
        )
        if values is not None and stderr.strip():
            # Redacted and with any URL's userinfo masked (_shown_tool_text),
            # as every other tool text shown or recorded here.
            shown = _shown_tool_text(stderr, values).strip().splitlines()
            if shown:
                first = shown[0].strip()
                parts.append(f"stderr starts: {first[:200]}")
        return "; ".join(parts)

    def _sarif_exit_code_accepted(self) -> bool:
        """npm audit exits 0 or 1, and yarn classic exits a bitmask of the
        severity levels its audit found (1|2|4|8|16), so any code in 0-31
        from a run whose targets were all evaluated is a completed audit; the
        base set ``{0, 1}`` graded a HIGH-only audit's 8 unsuccessful.
        The audit that produced no report is already a failed
        target in the counters, which grade first. A code past the band, a
        signal death, and ASH's spawn-failure marker (127, outside the band)
        are no audit's."""
        return self.exit_code is not None and 0 <= self.exit_code <= 31

    def _execute_scan(self, target, target_type, global_ignore_paths):  # type: ignore[override]
        """Abstract stub — NpmAudit overrides scan() directly; this is unreachable."""
        raise NotImplementedError(
            f"{self.__class__.__name__} overrides scan() directly."
        )

    #: Why npm-audit audits nothing offline. Recorded with every lockfile it skips.
    _OFFLINE_REASON = (
        "npm, pnpm and yarn audit dependencies only against the package registry's "
        "advisory service, which offline mode does not reach, so this lockfile was "
        "not audited"
    )

    def _offline_skips(
        self, package_files: List[str], target_type: TargetType
    ) -> List[Dict[str, str]]:
        """The not-scanned entries for every lockfile beside *package_files*.

        The one lockfile selection scan() audits by (LOCKFILE_NAMES, so
        npm-shrinkwrap.json counts): a shrinkwrap-only package used to record
        nothing here and read as a clean, empty report offline.
        """
        skipped = []
        for item in package_files:
            lock_file = self._lockfile_beside(item)
            if lock_file is not None:
                shown = self._shown_path(lock_file, target_type)
                skipped.append({"path": shown, "reason": self._OFFLINE_REASON})
        return skipped

    def _skip_offline(
        self, package_files: List[str], target: Path, target_type: TargetType
    ) -> None:
        """Record every lockfile as not audited.

        ``npm audit`` asks the registry which dependencies are vulnerable, and
        nothing is cached for it: offline, ``npm audit --json --offline`` on a
        lockfile pinning a version with known advisories exited 0 with none
        (npm 10.9.4), ``pnpm audit --offline`` sent the dependency list to the
        registry anyway (pnpm 12.6.0), and ``yarn npm audit`` has no offline mode.
        So no audit runs, and ``inputs_not_scanned`` names each lockfile in the
        results and the summaries. ``scan`` then returns False, which records the
        scanner MISSING (see there); no target count is claimed for that, as for any
        scanner that did not run. With no lockfile there was nothing the network
        would have audited, so ``targets_attempted = 0`` grades that target SKIPPED.
        """
        skipped = self._offline_skips(package_files, target_type)
        self.inputs_not_scanned = skipped
        if not skipped:
            # None elsewhere: no claim (scanner_executor._target_count_attr).
            self.targets_attempted: int | None = 0
        else:
            self._plugin_log(
                f"Offline, npm-audit audits nothing: {self._OFFLINE_REASON}. Not "
                f"audited: {', '.join(entry['path'] for entry in skipped)}. "
                "Recorded MISSING; --exclude-scanners npm-audit leaves it out.",
                target_type=target_type,
                level=logging.WARNING,
            )

    def scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: NpmAuditScannerConfig | None = None,
    ) -> SarifReport | bool:
        """Execute NpmAudit scan and return results.

        Args:
            target: Path to scan
            target_type: Type of target (source or converted)
            global_ignore_paths: List of paths to ignore
            config: Scanner configuration

        Returns:
            SarifReport containing the scan findings and metadata

        Raises:
            ScannerError: If the scan fails or results cannot be parsed
        """
        # global_ignore_paths stays None when the caller gave none: the package
        # selection then computes the list from the config as the orchestrator
        # does (_package_manifests); an empty list given is an empty list. The
        # list is kept so nothing_to_scan_reason answers from the same selection.
        self._handed_ignore_paths = global_ignore_paths
        # Per call, above every return, as in cfn_nag_scanner: each lockfile audited
        # counts as a target, so a tree with none to audit reads as SKIPPED rather
        # than as a clean audit. exit_code is None until an audit runs, so a scan that
        # starts no npm, yarn or pnpm audit (a lockfile whose package manager is absent)
        # reports no exit code; the version check before the scan is not an audit.
        self.targets_attempted = 0
        self.targets_failed = 0
        self.inputs_not_scanned = []
        self.exit_code = None
        tool_component = ToolComponent(
            name="npm-audit",
            version=self.tool_version,
            informationUri="https://docs.npmjs.com/cli/v8/commands/npm-audit",
            rules=[],
        )
        sarif_report = SarifReport(
            version="2.1.0",
            runs=[
                Run(
                    tool=Tool(driver=tool_component),
                    results=[],
                    invocations=[
                        Invocation(
                            commandLine="npm audit --json",
                            executionSuccessful=self._sarif_execution_successful(),
                            exitCode=self.exit_code,
                            workingDirectory=ArtifactLocation(
                                uri=get_shortest_name(input=target)
                            ),
                        )
                    ],
                )
            ],
        )
        # Check if the target directory is empty or doesn't exist. The probe
        # runs before the try below, so an OSError of its own (a target that is
        # a file, one the scanning user cannot list) is turned into the
        # ScannerError the method documents rather than escaping raw.
        try:
            nothing_there = not target.exists() or not any(target.iterdir())
        except OSError as exc:
            raise ScannerError(
                f"Target directory {target} cannot be read: {type(exc).__name__}",
                reason=FailureReason(ReasonCode.TARGET_UNREADABLE),
            ) from exc
        if nothing_there:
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
        # The dependency check _pre_scan runs asks npm for its version, and that answer
        # went through _process_command_response like any subprocess. It is not an
        # audit, so the exit code starts again here.
        self.exit_code = None
        if not validated or not self.dependencies_satisfied:
            if self._scanner_offline():
                # The dependency check refused offline (validate_plugin_dependencies).
                # The lockfiles it would have audited are still recorded as not
                # scanned, with the reason and the warning, so the results and the
                # summaries name them; False is what records the row MISSING.
                self._skip_offline(
                    self._package_manifests(target_type, global_ignore_paths),
                    target,
                    target_type,
                )
            self._post_scan(
                target=target,
                target_type=target_type,
            )
            return False

        try:
            target_results_dir = self.results_dir.joinpath(target_type)
            results_file = target_results_dir.joinpath("results.json")
            results_file.parent.mkdir(exist_ok=True, parents=True)

            # Find all files to scan from the scan set. Shared with
            # nothing_to_scan_reason, which answers from this same selection.
            scannable = self._package_manifests(target_type, global_ignore_paths)
            joined_files = "\n- ".join(scannable)
            # Logged directly with markup off rather than through _plugin_log, whose
            # prefix is markup: escaping the paths instead would write "\[" into
            # ash.log and its JSONL copy (see NO_MARKUP in utils/log.py).
            ASH_LOGGER.log(
                15,
                f"({self.config.name} @ {target_type})\tFound {len(scannable)} "
                f"package locks:\n- {joined_files}",
                extra=NO_MARKUP,
            )

            if len(scannable) == 0:
                self._plugin_log(
                    f"No package lock files found in {target_type} directory to scan. Returning.",
                    target_type=target_type,
                    level=logging.INFO,
                    append_to_stream="stderr",
                )
                self._post_scan(
                    target=target,
                    target_type=target_type,
                )
                return sarif_report

            if self._scanner_offline():
                self._skip_offline(scannable, target, target_type)
                self._post_scan(
                    target=target,
                    target_type=target_type,
                )
                # MISSING, as snyk-code is offline: what the audit depends on is
                # unavailable, so the completeness gate fails the scan rather than
                # let these dependencies read as checked. False is how scan()
                # reports that (scanner_executor records the container MISSING).
                # Per target, so the plugin's own dependencies_satisfied is left
                # alone and a target without lockfiles is graded on its own.
                if self.inputs_not_scanned:
                    return False
                return sarif_report

            # Run npm audit for each package.json file. all_results is the
            # merged raw output written to results.json; per_lock_results keeps
            # each lockfile's output whole for the SARIF conversion.
            all_results = {}
            per_lock_results: List[tuple[Path, Dict[str, Any]]] = []
            # Lockfiles whose audit produced no report, with the reason. Any
            # entry makes the scan an error: those dependencies were not
            # checked, and reporting the rest as clean would say they were.
            audit_failures: List[str] = []
            # The ONE guarded read of the overridable values hook for this
            # scan's message paths (_values_to_redact's guarding rule): the
            # yarn probe detail, the probe excerpt and both audit-failure
            # builders reuse it. None means the hook raised: those best-effort
            # texts drop their tool excerpts -- never an empty value set,
            # which would print what the values would have hidden -- and the
            # scan itself goes on.
            # A bare string it answers is one value, not its characters (the
            # guarded read normalizes it); a hook that raised or answered no
            # value set reads as None here too.
            record_values: Sequence[str] | None = guarded_values_read(self).values
            for item in scannable:
                package_file = Path(item)
                lock_file = self._lockfile_beside(package_file)
                if lock_file is not None:
                    self.targets_attempted += 1
                    package_dir = package_file.parent

                    try:
                        # Run npm audit
                        if lock_file.name == "yarn.lock":
                            binary = "yarn"
                        elif lock_file.name == "pnpm-lock.yaml":
                            binary = "pnpm"
                        else:
                            binary = "npm"

                        # npm, pnpm and yarn follow links, so a file they read
                        # that is a link leaving the scanned tree hands them a
                        # file from elsewhere. That package is not audited; the
                        # file is recorded, and its dependencies go unchecked,
                        # which fails the scan like any unaudited lockfile.
                        child_options = self._package_manager_options(
                            target_results_dir, target
                        )
                        refused = refused_inputs(
                            binary,
                            package_dir,
                            roots=child_options["roots"],
                            skip=child_options["skip"],
                        )
                        if refused:
                            for path, reason in refused:
                                shown = self._shown_path(path, target_type)
                                self.inputs_not_scanned.append(
                                    {"path": shown, "reason": reason}
                                )
                                audit_failures.append(
                                    f"{shown}: {reason}, so its package was not audited"
                                )
                            continue

                        # Check that the binary is installed before
                        # attempting to run it (#180). The dependency check
                        # asks only that SOME lockfile's package manager be
                        # present, so any of the three may be missing here.
                        # A failed target, not a failed scan. Passing the lockfile
                        # over left its dependencies unchecked while the scan read as
                        # clean; failing the whole scan discarded the findings of
                        # every lockfile that was audited. Counted and recorded as an
                        # unevaluated target, the other lockfiles' findings are kept
                        # while the row grades ERROR naming this lockfile (the
                        # executor refuses PASSED over a recorded name), and the
                        # completeness gate's partial-coverage arm still names the
                        # shortfall and exits 1.
                        if find_executable(binary) is None:
                            message = (
                                f"{lock_file}: {binary} is not installed, so it was "
                                f"not audited. Install {binary} to audit it"
                            )
                            self.targets_failed += 1
                            self.errors.append(message)
                            # No advisory ran against this lockfile, and nothing
                            # raises for it (the other lockfiles' findings are
                            # kept), so the name is recorded and the executor
                            # refuses to grade the run PASSED over it.
                            self.record_unevaluated_target(lock_file)
                            # The lockfile path is the repository's, so it is data:
                            # a directory named "[/x]" is a closing tag to Rich.
                            ASH_LOGGER.warning(f"npm-audit: {message}", extra=NO_MARKUP)
                            continue

                        # Corepack resolves the package manager version from the
                        # repository's `packageManager` field, and fetches it if the
                        # image has a different one cached. The Dockerfile sets
                        # COREPACK_ENABLE_DOWNLOAD_PROMPT=0 so that fetch cannot
                        # block on a stdin prompt that no one can answer -- but
                        # disabling the prompt only stops the *asking*, not the
                        # download.
                        #
                        # In offline mode a download is the wrong outcome twice
                        # over: there is no network, so it fails, and it fails
                        # instead of using the package manager already cached in the
                        # image. COREPACK_ENABLE_NETWORK=0 makes corepack fall back
                        # to the cached version rather than reach out.
                        #
                        # This and the two offline branches below are not reached by a
                        # scan: validate_plugin_dependencies refuses offline, and
                        # _pre_scan returns before this loop. They are kept for a
                        # caller that skips that check, so it gets a failure for an
                        # audit that cannot run offline rather than a clean report
                        # (test_npm_audit_absent_package_manager.py,
                        # test_npm_audit_offline_env.py).
                        offline_env = (
                            {"COREPACK_ENABLE_NETWORK": "0"}
                            if self._scanner_offline()
                            else {}
                        )

                        # yarn 2 and later dropped `yarn audit` for `yarn npm
                        # audit`, and print a different report. Which yarn runs
                        # depends on the project (corepack honours its
                        # `packageManager` field), so ask it from there. The probe
                        # runs no yarn-path and names no settings file for yarn
                        # 2+ to read (YARN_RC_FILENAME). It cannot pass yarn 1's
                        # --no-default-rc without knowing the version, so a yarn 1
                        # probe in the package directory (a sandbox, or a system
                        # temporary directory inside the scanned tree) still reads
                        # .yarnrc and .npmrc there, with its yarn-path ignored
                        # (see utils/package_manager_child.py).
                        yarn_major: int | None = None
                        cmd = [binary, "audit", "--json"]
                        if binary == "yarn":
                            with package_manager_child(
                                binary, package_dir, **child_options
                            ) as probe:
                                version_result = self._run_subprocess(
                                    command=[binary, *probe.leading_args, "--version"],
                                    stdout_preference="return",
                                    stderr_preference="return",
                                    cwd=probe.cwd,
                                    env={**probe.env, **offline_env},
                                    timeout=self._effective_scan_timeout(),
                                )
                            yarn_major = self._yarn_major(version_result.get("stdout"))
                            if yarn_major is None:
                                detail = self._yarn_error_detail(
                                    version_result.get("stderr")
                                    or version_result.get("error"),
                                    record_values,
                                )
                                # REDACTED BEFORE the excerpt is cut, like
                                # every tool-output excerpt here; the helper
                                # strips every complete escape code so a
                                # non-color escape cannot split a value's
                                # match. With no values (the hook raised)
                                # the excerpt degrades to its value-free
                                # placeholder.
                                printed = (
                                    _shown_tool_text(
                                        version_result.get("stdout") or "",
                                        record_values,
                                    ).strip()[:80]
                                    if record_values is not None
                                    else "(not shown)"
                                )
                                audit_failures.append(
                                    f"{lock_file}: could not tell which yarn "
                                    "version runs here; `yarn --version` printed "
                                    f"{printed!r}" + (f" ({detail})" if detail else "")
                                )
                                continue
                            if yarn_major >= 2:
                                # --all: every workspace in the project, as npm
                                # audits a workspace from its one lockfile.
                                # Without it yarn audits the root workspace's
                                # dependencies only, and in a monorepo the
                                # member workspaces' dependencies are never
                                # checked. --recursive: the whole tree below
                                # each; without it yarn checks direct deps only.
                                cmd = [
                                    binary,
                                    "npm",
                                    "audit",
                                    "--json",
                                    "--all",
                                    "--recursive",
                                ]

                        # npm and pnpm run from a private copy of the package's
                        # manifest and lockfile, yarn from the package directory
                        # (#99), none reading the repository's settings files.
                        with package_manager_child(
                            binary, package_dir, yarn_major=yarn_major, **child_options
                        ) as child:
                            result = self._run_subprocess(
                                command=[cmd[0], *child.leading_args, *cmd[1:]],
                                results_dir=target_results_dir,
                                stdout_preference="both",
                                stderr_preference="both",
                                cwd=child.cwd,
                                env=child.env,
                                timeout=self._effective_scan_timeout(),
                            )
                        # One redacted line about the response, never the raw
                        # streams: the runner returns them unredacted for the
                        # caller to redact, and stdout is the report itself,
                        # written beside the results. The tool's text names
                        # the project's paths: data to Rich, so a "[/x]" in it
                        # cannot raise.
                        ASH_LOGGER.debug(
                            self._response_summary(binary, result, record_values),
                            extra=NO_MARKUP,
                        )

                        # npm audit returns non-zero exit code when vulnerabilities are found
                        # but we still want to process the output
                        audit_results: Any = None
                        if yarn_major is not None:
                            audit_results, failure = self._parse_yarn_audit(
                                yarn_major, result, record_values
                            )
                        else:
                            stdout_text = result.get("stdout", None)
                            if stdout_text:
                                try:
                                    audit_results = json.loads(stdout_text)
                                except json.JSONDecodeError:
                                    ASH_LOGGER.warning(
                                        f"Failed to parse npm audit output for {package_dir}",
                                        extra=NO_MARKUP,
                                    )
                            failure = self._audit_failure(
                                binary, result, audit_results, record_values
                            )
                        if failure is not None:
                            audit_failures.append(f"{lock_file}: {failure}")
                            continue
                        if audit_results is not None:
                            if isinstance(audit_results, dict):
                                # A copy: the first document becomes
                                # all_results below and is merged into.
                                per_lock_results.append(
                                    (lock_file, copy.deepcopy(audit_results))
                                )
                            # Merge results
                            if not all_results:
                                all_results = audit_results
                                # The first report's dependency counts are read
                                # into npm's map when it is stored, as every
                                # later one is when it is merged
                                # (``_merge_metadata``): only the merge did, so
                                # a scan of one pnpm or yarn lockfile saved
                                # integers where the docstring promises the map.
                                if isinstance(all_results, dict) and isinstance(
                                    all_results.get("metadata"), dict
                                ):
                                    all_results["metadata"] = (
                                        self._npm_dependency_counts(
                                            all_results["metadata"]
                                        )
                                    )
                            else:
                                # Merge vulnerabilities: by package name, with
                                # a package vulnerable in two lockfiles keeping
                                # both lockfiles' nodes and advisories
                                # (dict.update kept the last lockfile's entry).
                                if isinstance(
                                    audit_results.get("vulnerabilities"), dict
                                ):
                                    self._merge_keyed(
                                        all_results.setdefault("vulnerabilities", {}),
                                        audit_results["vulnerabilities"],
                                        ("nodes", "via", "effects"),
                                    )
                                # pnpm's advisories, so results.json keeps them;
                                # an advisory found in two lockfiles keeps both
                                # lockfiles' findings.
                                if isinstance(audit_results.get("advisories"), dict):
                                    self._merge_keyed(
                                        all_results.setdefault("advisories", {}),
                                        audit_results["advisories"],
                                        ("findings",),
                                    )
                                # yarn's records, so results.json keeps every
                                # yarn lockfile's advisories: with no branch
                                # for this key, every yarn lockfile after the
                                # first was dropped from the merged file (the
                                # SARIF, converted per lockfile, had them).
                                yarn_records = audit_results.get(_YARN_ADVISORIES_KEY)
                                if isinstance(yarn_records, list):
                                    all_results.setdefault(
                                        _YARN_ADVISORIES_KEY, []
                                    ).extend(yarn_records)
                                # Update metadata. A v1 report can carry the
                                # key with a null value, so the value's type
                                # decides on both sides: only a dict merges,
                                # and a null already merged into is replaced,
                                # never read. .items() on the null graded this
                                # valid report as a failed audit.
                                if isinstance(audit_results.get("metadata"), dict):
                                    if not isinstance(
                                        all_results.get("metadata"), dict
                                    ):
                                        all_results["metadata"] = {}
                                    self._merge_metadata(
                                        all_results["metadata"],
                                        audit_results["metadata"],
                                        lock_file,
                                    )
                    except Exception as e:
                        # The exception's text can quote the command line or a
                        # tool line, either of which can carry a value the
                        # config read from the environment, so it is redacted
                        # like every other tool text here, and dropped when
                        # there are no values to redact with (the hook raised).
                        described = (
                            _shown_tool_text(e, record_values).strip()
                            if record_values is not None
                            else "(text not shown)"
                        )
                        ASH_LOGGER.warning(
                            f"Failed to run npm audit in {package_dir}: {described}",
                            extra=NO_MARKUP,
                        )
                        # The record form (posix separators), as the
                        # refused-inputs branch shows the same lockfile: str()
                        # on the Path rendered the platform separator.
                        audit_failures.append(
                            f"{self._shown_path(lock_file, target_type)}: "
                            f"the audit raised {type(e).__name__}: {described}"
                        )

            # Save the combined results
            if all_results:
                Path(results_file).parent.mkdir(exist_ok=True, parents=True)
                # encoding=None: the locale's, as Path.write_text used.
                with open_for_write(results_file, encoding=None, errors=None) as f:
                    f.write(json.dumps(all_results, default=str))

            self._post_scan(
                target=target,
                target_type=target_type,
            )

            if audit_failures:
                summary = (
                    f"could not audit {len(audit_failures)} lockfile(s), so "
                    "their dependencies were not checked: " + " | ".join(audit_failures)
                )
                # Online and offline alike. Offline never reaches here in a scan,
                # because validate_plugin_dependencies refuses it first; a caller
                # that skips that check still gets a failure, not a clean report.
                raise ScannerError(
                    summary,
                    reason=FailureReason(
                        ReasonCode.NOT_EVALUATED,
                        f"{len(audit_failures)} of its lockfiles could not be "
                        "audited, so their dependencies were not checked",
                    ),
                )

            # Convert npm audit results to SARIF
            if all_results:
                sarif_report = self._convert_per_lockfile(
                    per_lock_results, all_results, target
                )
                self._say_what_the_ingest_repaired(target_type)

                # Save SARIF report
                sarif_file = target_results_dir.joinpath("results_sarif.sarif")
                with open_for_write(sarif_file) as f:
                    f.write(
                        sarif_report.model_dump_json(
                            exclude_none=True,
                            exclude_unset=True,
                        )
                    )

                return sarif_report
            else:
                # Return empty SARIF report, with the npm version the
                # dependency check detected (it read a literal 1.0.0).
                return SarifReport(
                    version="2.1.0",
                    runs=[
                        Run(
                            tool=Tool(
                                driver=ToolComponent(
                                    name="npm-audit",
                                    version=self.tool_version,
                                    informationUri="https://docs.npmjs.com/cli/v8/commands/npm-audit",
                                )
                            ),
                            results=[],
                            invocations=[
                                Invocation(
                                    commandLine="npm audit --json",
                                    executionSuccessful=self._sarif_execution_successful(),
                                    exitCode=self.exit_code,
                                    workingDirectory=ArtifactLocation(
                                        uri=get_shortest_name(input=target)
                                    ),
                                )
                            ],
                        )
                    ],
                )

        except Exception as e:
            # Check if there are useful error details
            raise ScannerError(f"NpmAudit scan failed: {str(e)}", reason=reason_of(e))


def _cwe_tags(cwe: Any) -> List[str]:
    """An advisory's CWE ids as the ``CWE-<n>`` tags the flat reader reads.

    npm's ``via[].cwe`` and the v1 advisory's ``cwe`` list ``CWE-79``-style ids
    (and the odd ``NVD-CWE-Other``, which names no CWE and is left out). The flat
    ``cwe_id`` column reads tags (``utils/taxonomy_ids.cwes_of_tags``), not the
    ``cwe`` result property, so the ids go on the rule's tag list too. Defined
    last in the module, and importing where it runs, so the module's import
    block and the code above its first call site keep their lines: the call
    sites themselves shift every line after them, so a suppression pinned below
    one has to be re-pinned when a call is added or removed.
    """
    from automated_security_helper.utils.taxonomy_ids import cwes_of_tags

    if isinstance(cwe, str):
        cwe = [cwe]
    return cwes_of_tags(cwe) if isinstance(cwe, (list, tuple)) else []


def _listed_part(value: Any, code: str, repairs: List[str]) -> tuple[List[Any], bool]:
    """``(items, readable)`` for a part of an audit advisory that npm or yarn
    writes as a list: the CWE ids, the installed copies, the paths to a copy.

    A list is its own items, and nothing there (null, false, zero, an empty
    string or object) is no items. An object or a string is not a list and is
    not read as one item for each key or character: it is dropped, and *code* is
    added to *repairs*, because the advisory keeps its level, rule, location and
    message without the part. Anything else (a number, ``true``) cannot be read
    as a list: no items and ``readable`` is False, so the caller marks the whole
    advisory unreadable. Defined last in the module, for the reason ``_cwe_tags``
    is.
    """
    if isinstance(value, (list, tuple)):
        return list(value), True
    if not value:
        return [], True
    if isinstance(value, (str, dict)):
        repairs.append(code)
        return [], True
    return [], False


def _entry_node_items(vuln_info: Dict[str, Any]) -> List[Any]:
    """The installed-copy paths an npm 7 entry lists in ``nodes``: its items when
    it is a list, and no items when it is not.

    ``nodes`` is read as ``_listed_part`` reads a list part. A list is its own
    items, and an absent, null, false or zero part, an empty string or an empty
    object, is no items. A non-empty string or object is not read as one item
    for each character or key, and a number or ``true`` is not iterated: both
    are no items here, so no reader raises on the container or builds a path
    from a character or a key. The items are not checked for being paths; each
    reader keeps its own test. What an entry with such a ``nodes`` is read as,
    and the note of it, are decided once where the report is filtered
    (``NpmAuditScanner._without_unreadable_entries``), so no repair is noted
    here. Defined last in the module, for the reason ``_cwe_tags`` is.
    """
    return _listed_part(vuln_info.get("nodes"), "nodes_unreadable", [])[0]


if __name__ == "__main__":
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.ash_config import AshConfig

    AshConfig.model_rebuild()
    ASH_LOGGER.debug("Running NpmAuditScanner via __main__")
    scanner = NpmAuditScanner(
        context=PluginContext(
            source_dir=Path.cwd(),
            output_dir=Path.cwd().joinpath(".ash", "ash_output"),
        )
    )
    report = scanner.scan(
        target=scanner.context.source_dir, target_type=TargetType.SOURCE
    )

    if isinstance(report, SarifReport):
        from automated_security_helper.utils.command_safe_stream import (
            json_commands_broken,
        )
        from automated_security_helper.utils.console import echo_raw

        # The SARIF repeats the tree's file names: no "##name[" of theirs is a
        # CI command where this prints, and the JSON is still the same document.
        echo_raw(
            json_commands_broken(
                report.model_dump_json(
                    indent=2,
                    by_alias=True,
                    exclude_unset=True,
                )
            )
        )
