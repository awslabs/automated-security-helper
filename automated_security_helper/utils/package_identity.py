# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Package identity for dependency-scanner findings.

A dependency scanner reports one finding per (advisory, package copy). Its
SARIF location is usually just the manifest or lockfile, so two copies of one
package in one lockfile -- a top-level ``brace-expansion`` and a copy bundled
inside ``aws-cdk-lib`` -- land on the same file and often the same line. The
only thing that tells them apart is which package the finding is about.

Converters record that in ``result.properties`` under three keys:

``package_name``
    The package's name as the ecosystem spells it.
``package_version``
    The installed version (not the advisory's vulnerable range).
``package_path``
    Where the package is installed, relative to the scan root: the lockfile's
    directory joined with the lockfile's ``packages`` key, for example
    ``deploy/cdk/node_modules/aws-cdk-lib/node_modules/brace-expansion``. Only
    set when the lockfile pins the finding to exactly one entry. Always POSIX
    form: forward slashes, no drive, no scan-root prefix, on every platform,
    because a suppression's ``package_path`` is written that way once and read
    on every platform. :func:`scan_relative_path` produces the lockfile part.

Each key is written only when the converter knows it. A package-scoped
suppression that asks for a key the finding does not carry does not match, so
a missing key can only leave a finding unsuppressed, never hide one.

Only npm lockfiles (``package-lock.json`` and ``npm-shrinkwrap.json``, format
v2 and later, which carry a ``packages`` map) can produce ``package_path``.
Other lockfile formats produce name and version only.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple, Union

from automated_security_helper.utils.frame_text import unwire_cell, wire
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.repeated_keys import KeyPairs
from automated_security_helper.utils.undecodable_text import (
    path_in_record_form,
    resolve_uri_reading,
    text_of_undecodable,
    undecodable_of_text,
)
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    open_in_scanned_tree,
)

if TYPE_CHECKING:
    import polars as pl

PACKAGE_NAME_KEY = "package_name"
PACKAGE_VERSION_KEY = "package_version"
PACKAGE_PATH_KEY = "package_path"

#: The universal resource-identity contract for resource-scoped suppressions
#: (models/core.py SuppressionScope). A scanner or wrapper that wants
#: resource-scoped suppressions to bind writes these two flat keys into its
#: SARIF Result PropertyBag; an engine that publishes neither simply never
#: matches a resource-scoped entry (fail closed). cdk-nag writes both
#: (utils/cdk_nag_wrapper.py); :func:`extract_resource_identity` also reads the
#: cdk-nag property bag already shipped in the field, so resource scoping works
#: against existing cdk-nag output files.
ASH_RESOURCE_ID_KEY = "ash_resource_id"
ASH_RESOURCE_TYPE_KEY = "ash_resource_type"
ROOT_ADVISORIES_KEY = "root_advisories"
"""Property on an npm-audit transitive result: the direct findings it stems from.

A list of ``{"rule_id", "uri"}`` dicts, each also carrying ``package_path``
when the lockfile gives the root copy an install path, or ``package_name`` for
a path-less root (an entry npm lists no node for), whose shared lockfile URI
alone no longer names one result. See :func:`extract_root_advisories`.
"""

NPM_LOCKFILE_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json"})

_JSON_KEY_LINE = re.compile(r'^\s*("(?:[^"\\]|\\.)*")\s*:')


@dataclass(frozen=True)
class NpmLockEntry:
    """One entry of an npm lockfile's ``packages`` map."""

    key: str
    """The ``packages`` key, e.g. ``node_modules/a/node_modules/b``."""
    name: str
    version: Optional[str]
    line: Optional[int]
    """1-based line of the key in the lockfile text, when it could be found."""


def _name_from_key(key: str, entry: Dict[str, Any]) -> str:
    name = entry.get("name")
    if isinstance(name, str) and name:
        return name
    marker = "node_modules/"
    idx = key.rfind(marker)
    return key[idx + len(marker) :] if idx >= 0 else posixpath.basename(key)


_NAMED_KEY_LIMIT = 10
_SHOWN_KEY_LIMIT = 200


def _shown_key(key: str) -> str:
    """``key`` as its repr, cut to ``_SHOWN_KEY_LIMIT`` characters, with a mark
    that says it was cut and how long the key is, so a key of any length takes
    a bounded place in a warning."""
    shown = repr(key)
    if len(shown) <= _SHOWN_KEY_LIMIT:
        return shown
    return f"{shown[:_SHOWN_KEY_LIMIT]}... (cut; {len(key)} characters in all)"


def _shown_keys(keys: List[str]) -> Tuple[str, bool]:
    """At most ten keys as their reprs, each cut to 200 characters, and a count
    of the rest, and whether there is more than one."""
    shown = ", ".join(_shown_key(key) for key in keys[:_NAMED_KEY_LIMIT])
    if len(keys) > _NAMED_KEY_LIMIT:
        shown += f" and {len(keys) - _NAMED_KEY_LIMIT} more"
    return shown, len(keys) > 1


def _warn_not_utf8(lockfile: Path, raw: bytes, start: int) -> None:
    line = raw.count(b"\n", 0, start) + 1
    ASH_LOGGER.warning(
        f"Lockfile '{lockfile}' holds bytes that are not UTF-8 (the first on "
        f"line {line}), so it gives no package identity; findings located in it "
        "carry no package_name, package_version or package_path."
    )


def load_npm_lock_entries(
    lockfile: Path, scan_root: Optional[Path] = None
) -> Optional[List[NpmLockEntry]]:
    """Parse an npm v2+ lockfile into its ``packages`` entries.

    Returns None when the file is not an npm lockfile, cannot be read, has no
    ``packages`` map (lockfile v1), or writes ``packages`` or one of its keys
    more than once, or holds an entry that is not an object. The root entry
    (key ``""``) is skipped.

    With ``scan_root``, the lockfile is read under the scanned-tree rule
    (``utils/scanned_tree.py``), because the names and versions it holds are copied
    into SARIF properties; a lockfile that breaks the rule answers None. A link
    whose target is inside the tree is followed: a scanner reported the lockfile
    under that path, and what it points at is tree content.
    """
    if lockfile.name not in NPM_LOCKFILE_NAMES:
        return None
    try:
        if scan_root is None:
            try:
                text = lockfile.read_text(encoding="utf-8")
            except UnicodeDecodeError as err:
                # A package-scoped suppression matches on package_path, so
                # giving a lockfile identity it did not have would hide findings
                # the base reported: the file gives no identity, and says so.
                _warn_not_utf8(lockfile, lockfile.read_bytes(), err.start)
                return None
        else:
            with open_in_scanned_tree(
                lockfile, scan_root, follow_links_inside=True
            ) as handle:
                raw = handle.read()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as err:
                _warn_not_utf8(lockfile, raw, err.start)
                return None
    except TreeInputRefused as refused:
        ASH_LOGGER.warning(
            f"Lockfile '{refused.path}' was not read for package identity: "
            f"{refused.reason}"
        )
        return None
    except (OSError, ValueError) as exc:
        ASH_LOGGER.debug(f"Could not read npm lockfile {lockfile}: {exc}")
        return None
    try:
        data = json.loads(text, object_pairs_hook=KeyPairs)
    except (ValueError, RecursionError) as exc:
        # RecursionError: json.loads recurses per nesting level, so a lockfile
        # nested past the interpreter's limit raises it; the contract here is
        # None for a lockfile that cannot be read, not a failed scanner run.
        if isinstance(exc, json.JSONDecodeError):
            cause = f"line {exc.lineno}, column {exc.colno}"
        elif isinstance(exc, RecursionError):
            cause = "it nests deeper than the JSON reader follows"
        else:
            cause = "it does not parse as JSON"
        ASH_LOGGER.warning(
            f"Lockfile '{lockfile}' was not read for package identity ({cause}); "
            "findings located in it carry no package_name, package_version or "
            "package_path."
        )
        return None
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return None
    if [key for key, _ in getattr(data, "pairs", ())].count("packages") > 1:
        # Each entry's data would come from the last writing and its line from
        # the first: the identity of one entry could be paired with another's.
        ASH_LOGGER.warning(
            f"Lockfile '{lockfile}': the key 'packages' is written more than "
            "once, so it gives no package identity."
        )
        return None
    repeated = sorted(
        key
        for key, count in Counter(
            key for key, _ in getattr(packages, "pairs", ())
        ).items()
        if count > 1
    )
    if repeated:
        # Leaving the repeated entry out would let the name and version lookup
        # see one copy where the file holds two, and give a finding of one copy
        # the path of the other (``NpmLockIndex.unique_by_name_version`` counts
        # only what is returned here). Which writing a scanner's line or version
        # belongs to is not known either, so the lockfile gives no identity.
        shown, many = _shown_keys(repeated)
        ASH_LOGGER.warning(
            f"Lockfile '{lockfile}': the packages key{'s' if many else ''} "
            f"{shown} {'are' if many else 'is'} written more than once, so the "
            "lockfile gives no package identity."
        )
        return None

    # Line numbers: trivy reports each package by the line range of its entry,
    # and the entry starts on the line holding its key. A key is a JSON string
    # followed by a colon at the start of a line. Only keys containing
    # "node_modules/" are located: an entry's own "dependencies" object uses
    # bare package names, which could collide with a workspace key such as
    # "lib", but never with a node_modules path. The first occurrence wins,
    # because the packages map precedes the legacy v2 "dependencies" section.
    # Lines are counted as the scanners count them, at "\n" only: str.splitlines
    # also breaks on U+2028, U+2029, U+0085 and a lone CR, so a string value
    # holding one of those shifted every later key's line and attributed a
    # location to the wrong entry. A trailing CR stays on its line, where the
    # key pattern does not reach it.
    key_lines: Dict[str, int] = {}
    for number, line in enumerate(text.split("\n"), start=1):
        match = _JSON_KEY_LINE.match(line)
        if not match:
            continue
        try:
            key = json.loads(match.group(1))
        except ValueError:
            continue
        if (
            isinstance(key, str)
            and "node_modules/" in key
            and key in packages
            and key not in key_lines
        ):
            key_lines[key] = number

    entries = []
    not_objects: List[str] = []
    odd_versions: List[str] = []
    for key, entry in packages.items():
        if not key:
            continue
        if not isinstance(entry, dict):
            not_objects.append(key)
            continue
        version = entry.get("version")
        if version is not None and not isinstance(version, str):
            odd_versions.append(key)
        entries.append(
            NpmLockEntry(
                key=key,
                name=_name_from_key(key, entry),
                version=version if isinstance(version, str) else None,
                line=key_lines.get(key),
            )
        )
    if not_objects:
        # Leaving the entry out would let the name and version lookup see one
        # copy of a package where the file holds two, as a repeated key would, so
        # the lockfile gives no identity.
        shown, many = _shown_keys(not_objects)
        ASH_LOGGER.warning(
            f"Lockfile '{lockfile}': the packages "
            f"{'entries' if many else 'entry'} {shown} "
            f"{'are not objects' if many else 'is not an object'}, so the "
            "lockfile gives no package identity."
        )
        return None
    if odd_versions:
        shown, many = _shown_keys(odd_versions)
        ASH_LOGGER.warning(
            f"Lockfile '{lockfile}': the packages "
            f"{'entries' if many else 'entry'} {shown} "
            f"{'have a version that is' if many else 'has a version that is'} "
            "not text, so findings in "
            f"{'them' if many else 'it'} carry no package_version."
        )
    return entries


def scan_relative_path(uri: str, root: PurePath) -> Optional[str]:
    """A scanner-reported file location as a POSIX path relative to ``root``.

    Scanners do not agree on how to spell a location, and neither do platforms.
    On Windows grype reports ``D:/a/repo/repo/\\deploy\\cdk\\package-lock.json``:
    the scan root it was given, then the relative path with backslashes. On
    POSIX it reports ``/deploy/cdk/package-lock.json``, relative to the scan
    root but with a leading slash. Both must become
    ``deploy/cdk/package-lock.json``, or ``package_path`` carries the drive and
    the runner's checkout directory and matches no suppression.

    The URI is parsed with the path semantics of ``root``'s platform:
    ``PureWindowsPath`` rules when ``root`` is a Windows path (a real
    ``WindowsPath`` on Windows, or a ``PureWindowsPath`` in a test), POSIX rules
    otherwise. So a backslash is a separator on Windows and an ordinary filename
    character on POSIX, never rewritten by a textual replace.

    Returns None when the location is not inside ``root``: an absolute path with
    a drive or prefix outside it, or a relative path that climbs out with
    ``..``. No path is then claimed, so a package-scoped suppression fails
    closed rather than matching a package somewhere else.

    One rooted spelling is read as inside the root on purpose: a POSIX path with
    a leading slash and no drive that is not under ``root`` lexically or once
    resolved (``/deploy/cdk/package-lock.json``) is grype's spelling of a
    location relative to the scan root, and is taken as such. Nothing in the
    text tells that spelling from an absolute path outside the root, so the
    rule is the scanner's convention, not a check; a drive-qualified path or
    one holding ``..`` is still refused.
    """
    if not uri:
        return None
    flavor = PureWindowsPath if isinstance(root, PureWindowsPath) else PurePosixPath
    # A URI holds a file name that is not UTF-8 in its record form (each lone
    # surrogate as \udcNN, utils/undecodable_text.py), and the root may hold the
    # surrogate, so both sides are compared in the record form.
    candidate = flavor(text_of_undecodable(uri))
    rel: Optional[PurePath] = None
    if candidate.is_absolute():
        with suppress(ValueError):
            rel = candidate.relative_to(flavor(text_of_undecodable(str(root))))
        if rel is None and isinstance(root, Path):
            # Lexical comparison fails when the two sides are spelled
            # differently for one directory: /tmp vs /private/tmp on macOS, an
            # 8.3 short name on Windows. Resolving puts them in one namespace,
            # the URI by the name its file has on disk. A uri whose text cannot
            # be resolved names no file and claims no path
            # (utils.undecodable_text.resolve_uri_reading, the one guard for
            # every place that resolves such a text).
            resolved = resolve_uri_reading(uri)
            if resolved is not None:
                with suppress(ValueError, OSError):
                    rel = path_in_record_form(resolved).relative_to(
                        path_in_record_form(root.resolve())
                    )
        if rel is None and not candidate.drive:
            # POSIX "/deploy/..." from grype: rooted, but relative to the scan
            # root. A drive-qualified path outside the root is never this.
            rel = candidate.relative_to(candidate.anchor)
    elif candidate.anchor:
        # Windows "\\deploy\\..." (rooted, no drive) or "D:deploy" (drive, not
        # rooted): treated as relative to the scan root only when no drive
        # names somewhere else.
        if candidate.drive:
            return None
        rel = candidate.relative_to(candidate.anchor)
    else:
        rel = candidate
    if rel is None or ".." in rel.parts or not rel.parts:
        return None
    return rel.as_posix()


class NpmLockIndex:
    """Caches parsed lockfiles for one converter pass."""

    def __init__(self, root: Union[str, PurePath]):
        # A PurePath is kept as given so its platform flavor survives; that is
        # what lets a POSIX test host exercise Windows path semantics.
        self.root = root if isinstance(root, PurePath) else Path(root)
        self._cache: Dict[str, Optional[List[NpmLockEntry]]] = {}

    def relative(self, uri: str) -> Optional[str]:
        """``uri`` relative to this index's scan root; see :func:`scan_relative_path`."""
        return scan_relative_path(uri, self.root)

    def entries(self, lockfile_rel: str) -> Optional[List[NpmLockEntry]]:
        rel = lockfile_rel.lstrip("/")
        if rel not in self._cache:
            # Path() because the root may be a PurePath kept for its flavor, and
            # only a concrete path can be read. ``lockfile_rel`` is a record's
            # text (scan_relative_path writes a non-UTF-8 name in the record
            # form, each lone surrogate as six characters), and the file is
            # named on disk by its own bytes: the name is read back before it
            # is opened (undecodable_of_text), or a lockfile under a non-UTF-8
            # directory name was never found and its findings got no path.
            self._cache[rel] = load_npm_lock_entries(
                Path(self.root / undecodable_of_text(rel)), scan_root=Path(self.root)
            )
        return self._cache[rel]

    def entry(self, lockfile_rel: str, key: str) -> Optional[NpmLockEntry]:
        for candidate in self.entries(lockfile_rel) or []:
            if candidate.key == key:
                return candidate
        return None

    def unique_by_name_version(
        self, lockfile_rel: str, name: str, version: str
    ) -> Optional[NpmLockEntry]:
        """The one entry with this name and version, or None if zero or several.

        Several entries is the collision case: the scanner's finding could be
        any of them, so no path is claimed.
        """
        matches = [
            e
            for e in self.entries(lockfile_rel) or []
            if e.name == name and e.version == version
        ]
        return matches[0] if len(matches) == 1 else None

    def by_line(self, lockfile_rel: str, line: int) -> Optional[NpmLockEntry]:
        for candidate in self.entries(lockfile_rel) or []:
            if candidate.line == line:
                return candidate
        return None


def install_path(lockfile_rel: str, key: str) -> str:
    """Join the lockfile's directory and a ``packages`` key into a posix path.

    ``lockfile_rel`` must already be POSIX and relative to the scan root, as
    :func:`scan_relative_path` or ``Path.relative_to(...).as_posix()`` returns
    it. A scanner's raw URI is not: on Windows it can carry a drive and the scan
    root, which this function has no way to remove. npm lockfile keys always use
    forward slashes.

    The result is normalized whatever directory the lockfile is in, and it is
    always inside the scan root: a key that climbs out of the lockfile's own
    directory (``../shared-lib``, which npm writes for a linked package outside
    the project) or that is absolute gives ``""``, which
    :func:`identity_properties` writes as no ``package_path``. The module's
    contract is a scan-root-relative POSIX path with no prefix; a path carrying
    ``..`` or a root would match no suppression written that way, and a
    normalized ``..`` named another directory of the scan root as the package's.
    """
    if posixpath.isabs(key):
        return ""
    directory = posixpath.dirname(lockfile_rel)
    # The key is judged on its own before the join: a key that climbs out of
    # the lockfile's directory names nothing the lockfile describes, whatever
    # the join normalizes to. Judged only after the join, a nested lockfile's
    # ``deploy/..`` cancelled against the climb and ``../shared-lib`` claimed
    # ``shared-lib``, a directory at the scan root.
    climb = posixpath.normpath(key) if key else ""
    if climb == ".." or climb.startswith("../"):
        return ""
    joined = posixpath.normpath(posixpath.join(directory, key)) if key else ""
    if not joined or joined == "." or joined == ".." or joined.startswith("../"):
        return ""
    return joined


def identity_properties(
    name: Optional[str], version: Optional[str], path: Optional[str]
) -> Dict[str, str]:
    """The properties to write, omitting any piece that is unknown."""
    out: Dict[str, str] = {}
    if name:
        out[PACKAGE_NAME_KEY] = name
    if version:
        out[PACKAGE_VERSION_KEY] = version
    if path:
        out[PACKAGE_PATH_KEY] = path
    return out


def extract_package_identity(
    properties: Any,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Read (name, version, path) from a SARIF result's properties.

    Accepts a PropertyBag, a dict, or None. Non-string values are ignored.
    """
    if properties is None:
        return None, None, None
    if hasattr(properties, "model_dump"):
        properties = properties.model_dump(exclude_none=True)
    if not isinstance(properties, dict):
        return None, None, None

    def _get(key: str) -> Optional[str]:
        value = properties.get(key)
        return value if isinstance(value, str) and value else None

    return _get(PACKAGE_NAME_KEY), _get(PACKAGE_VERSION_KEY), _get(PACKAGE_PATH_KEY)


def extract_resource_identity(
    properties: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Read (resource_id, resource_type) from a SARIF result's properties.

    The generic flat keys (ASH_RESOURCE_ID_KEY, ASH_RESOURCE_TYPE_KEY) are the
    contract and are read first. A result without them falls back to the
    cdk-nag property bag shipped in the field before the contract existed:
    ``cdk_nag_finding.resource_id`` (the CDK construct path) and the single
    resource's ``Type`` under ``cfn_resource.Resources``. Accepts a
    PropertyBag, a dict, or None; non-string values are ignored, and a result
    that carries no identity answers (None, None), so a resource-scoped
    suppression fails closed on it.
    """
    if properties is None:
        return None, None
    if hasattr(properties, "model_dump"):
        properties = properties.model_dump(exclude_none=True)
    if not isinstance(properties, dict):
        return None, None

    def _text(value: Any) -> Optional[str]:
        return value if isinstance(value, str) and value else None

    resource_id = _text(properties.get(ASH_RESOURCE_ID_KEY))
    resource_type = _text(properties.get(ASH_RESOURCE_TYPE_KEY))

    if resource_id is None:
        finding = properties.get("cdk_nag_finding")
        if isinstance(finding, dict):
            resource_id = _text(finding.get("resource_id"))
    if resource_type is None:
        cfn_resource = properties.get("cfn_resource")
        if isinstance(cfn_resource, dict):
            resources = cfn_resource.get("Resources")
            if isinstance(resources, dict) and len(resources) == 1:
                (only,) = resources.values()
                if isinstance(only, dict):
                    resource_type = _text(only.get("Type"))
    return resource_id, resource_type


def extract_root_advisories(properties: Any) -> List[Dict[str, str]]:
    """Read the ``root_advisories`` list from a SARIF result's properties.

    Accepts a PropertyBag, a dict, or None. Returns an empty list when the
    property is absent. Raises nothing on a malformed list: an entry without a
    string ``rule_id``, or with neither ``package_path`` nor ``uri``, is kept as
    an empty dict so the caller cannot match it and fails closed.
    """
    if properties is None:
        return []
    if hasattr(properties, "model_dump"):
        properties = properties.model_dump(exclude_none=True)
    if not isinstance(properties, dict):
        return []
    raw = properties.get(ROOT_ADVISORIES_KEY)
    if not isinstance(raw, list):
        return []
    out: List[Dict[str, str]] = []
    for item in raw:
        ref: Dict[str, str] = {}
        if isinstance(item, dict) and isinstance(item.get("rule_id"), str):
            # package_name names a path-less root (an entry npm lists no node
            # for), whose lockfile URI alone no longer tells packages apart.
            for key in ("rule_id", "package_path", "package_name", "uri"):
                value = item.get(key)
                if isinstance(value, str) and value:
                    ref[key] = value
            if "package_path" not in ref and "uri" not in ref:
                ref = {}
        out.append(ref)
    return out


# ---------------------------------------------------------------------------
# The same projections over many results, as columns of one frame.
#
# Reading a property bag is the host's job (a bag is a pydantic model or a dict,
# with the cdk-nag fallbacks above), so each record is read by the functions above
# and what they answer becomes a column. Columns, not tuples, are what a join on
# package or resource identity (a suppression's package and resource scope) takes.
# Text goes into a String column through ``frame_text.wire``, so a name or a path
# that carries a lone surrogate is held, not refused, and comes back unchanged.
#
# The column names are the one vocabulary these values already have everywhere
# else: the SARIF property keys above, which are also the FlatVulnerability
# field names these values fill (package_name/package_version/package_path and
# resource_id/resource_type). A column that projects a model field bears that
# field's name, so a join on these columns reads the same as the model it
# joins against (tests/unit/utils/test_package_identity_frames.py pins the
# correspondence).
# ---------------------------------------------------------------------------

_PACKAGE_COLUMNS = (PACKAGE_NAME_KEY, PACKAGE_VERSION_KEY, PACKAGE_PATH_KEY)
_RESOURCE_COLUMNS = ("resource_id", "resource_type")


def package_identity_frame(properties: Iterable[Any]) -> "pl.DataFrame":
    """One row per record of *properties*: ``package_name``, ``package_version``,
    ``package_path``.

    A row is what :func:`extract_package_identity` reads from that record, so a
    key the record does not carry (or carries as something other than a
    non-empty string) is null. Row order is the order of *properties*.
    """
    import polars as pl

    columns: Dict[str, List[Optional[str]]] = {key: [] for key in _PACKAGE_COLUMNS}
    for record in properties:
        for key, value in zip(_PACKAGE_COLUMNS, extract_package_identity(record)):
            columns[key].append(wire(value))
    return pl.DataFrame(columns, schema=dict.fromkeys(_PACKAGE_COLUMNS, pl.String))


def resource_identity_frame(properties: Iterable[Any]) -> "pl.DataFrame":
    """One row per record of *properties*: ``resource_id``, ``resource_type``.

    A row is what :func:`extract_resource_identity` reads from that record, the
    cdk-nag fallbacks included. Row order is the order of *properties*.
    """
    import polars as pl

    columns: Dict[str, List[Optional[str]]] = {key: [] for key in _RESOURCE_COLUMNS}
    for record in properties:
        for key, value in zip(_RESOURCE_COLUMNS, extract_resource_identity(record)):
            columns[key].append(wire(value))
    return pl.DataFrame(columns, schema=dict.fromkeys(_RESOURCE_COLUMNS, pl.String))


def identity_properties_from_frame(frame: "pl.DataFrame") -> List[Dict[str, str]]:
    """:func:`identity_properties` for every row of a :func:`package_identity_frame`.

    A null or empty cell is a piece the row does not know and is left out, as
    :func:`identity_properties` leaves it out.
    """
    out: List[Dict[str, str]] = []
    for name, version, path in frame.select(*_PACKAGE_COLUMNS).iter_rows():
        out.append(
            identity_properties(
                unwire_cell(name),
                unwire_cell(version),
                unwire_cell(path),
            )
        )
    return out


def package_identities_from_frame(
    frame: "pl.DataFrame",
) -> List[Tuple[Optional[str], Optional[str], Optional[str]]]:
    """The ``(name, version, path)`` tuples a :func:`package_identity_frame` holds."""
    return [
        (unwire_cell(name), unwire_cell(version), unwire_cell(path))
        for name, version, path in frame.select(*_PACKAGE_COLUMNS).iter_rows()
    ]


def resource_identities_from_frame(
    frame: "pl.DataFrame",
) -> List[Tuple[Optional[str], Optional[str]]]:
    """The ``(resource_id, resource_type)`` tuples a :func:`resource_identity_frame` holds."""
    return [
        (unwire_cell(resource_id), unwire_cell(resource_type))
        for resource_id, resource_type in frame.select(*_RESOURCE_COLUMNS).iter_rows()
    ]
