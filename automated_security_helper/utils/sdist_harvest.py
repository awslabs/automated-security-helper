# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Autodetection and harvest of cross-toolchain lockfiles embedded in sdists.

Why this module exists
----------------------
ASH's SBOM is what syft reads from the scanned tree. A resolved Python dependency
that statically links another toolchain's packages is invisible to it: the polars
runtime wheel's shared library carries no cargo-auditable ``.dep-v0`` section, so
syft and trivy read zero cargo packages from the installed artifact, while the
hash-pinned sdist the project's own ``uv.lock`` resolves ships the upstream
workspace ``Cargo.lock`` at its root, and syft over that file reads the whole
crate tree. Artifacts that DO carry audit data (cargo-auditable binaries, Go
buildinfo) are already read by syft's own catalogers in its ordinary pass;
nothing here runs for them. Where both paths report a package, the SBOM merge
keys a component by its ``bom-ref``, and syft's cargo refs end in a package-id
hash that differs between runs, so the two reports name one crate under two
refs. The merge folds a harvest-stamped component onto the one already listed
with its ``purl`` (``utils/sbom_merge.py``) and redirects its dependency refs.

This module holds the pieces shared by the two halves of the feature:

* detection and harvest primitives, used by the ``sdist-lock-harvester``
  converter (``plugin_modules/ash_builtin/converters/sdist_lock_harvester.py``),
  which walks the tree's ``uv.lock`` files, flags every resolved package whose
  wheels carry a platform tag (compiled native extensions), fetches the
  HASH-PINNED sdist in online mode, verifies the pin before anything is
  extracted, and materializes only the recognized embedded lockfiles into the
  converted target, where every scanner already reads;
* provenance stamping, used by the syft scanner, which marks each SBOM component
  located under a harvest directory with CycloneDX properties naming the sdist
  digest, the parent package purl and the source URL, so every harvested
  component is auditable back to the bytes that produced it.

Nothing third-party is ever committed: the harvest extracts from the sdist the
CURRENT lockfile pins, so there is no vendored artifact to go stale.

Safety properties, stated once here and relied on by both halves:

* A fetch happens only for a URL the project's own lockfile pins by sha256, and
  ``utils.download_utils`` verifies that digest while the bytes are still in a
  temporary file -- a mismatch leaves nothing on disk and nothing is extracted.
  The transfer itself is bounded: ``max_sdist_mb`` is enforced on the streamed
  bytes (the download aborts past the bound), not only on the lock's own size
  claim, which is the scanned repository's claim.
* The harvest cache lives OUTSIDE the scanned tree (the user-level cache
  directory, :func:`default_harvest_cache_root`), every cached lockfile is
  re-verified against the digest recorded when its entry was written before it
  is served (a mismatch evicts the entry and reads as a cold miss), and a cache
  root inside the scanned tree is never used -- so a repository cannot ship a
  pre-warmed entry and have its own bytes stamped as verified provenance.
* Extraction never trusts member paths: only regular-file members whose BASE
  NAME is a recognized lockfile are read, member content is written under a path
  this module builds (never a path from the archive), and members with absolute
  or ``..`` components, links and device nodes are not read at all.
* Nothing fetched is ever executed; the harvested files are inventory evidence
  the pinned scanners parse.
"""

from __future__ import annotations

import datetime
import json
import math
import re
import tarfile
import tomllib
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from automated_security_helper.utils.atomic_write import write_bytes_atomically
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.terminal_text import shown_on_one_line

if TYPE_CHECKING:  # pragma: no cover - typing only
    from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import (
        CycloneDXReport,
    )

# An interpreter built without lzma opens no xz sdist at all (tarfile's xzopen
# refuses one), so there is then no LZMAError for a copy's read to raise.
try:
    from lzma import LZMAError
except ImportError:  # pragma: no cover - interpreters built without lzma
    _LZMA_READ_ERRORS: Tuple[type[BaseException], ...] = ()
else:
    _LZMA_READ_ERRORS = (LZMAError,)

#: The directory, under the harvester's converted output, that every harvested
#: lockfile lands in: ``sdist-locks/<package-name>/<version>/<lockfile>`` for a
#: package and version whose lock entries pin one sdist, and
#: ``sdist-locks/<package-name>/<version>~<prefix>/<lockfile>`` when they pin more
#: than one (``prefix`` is the shortest prefix of the entry's sdist sha256, at
#: least 12 hex digits long, that no other pin of the package and version starts
#: with). A lockfile's overflow lockfiles, which hold what it cannot
#: (``OVERFLOW_DIR_PREFIX``), land in the directories ``overflow-<n>/`` beside it:
#: ``sdist-locks/<package-name>/<version>/overflow-<n>/<lockfile>``, and the same
#: under ``<version>~<prefix>``. The suppression entries in ``.ash.yaml`` and the
#: provenance stamping both key on this name, so it is declared once.
HARVEST_DIR_NAME = "sdist-locks"

#: The provenance record written beside each package's harvested lockfiles.
HARVEST_MANIFEST_NAME = "harvest-manifest.json"

#: The rule id a skipped harvest is reported under. A package the harvest could
#: not cover (offline with a cold cache, a refused fetch, a hash mismatch, an
#: oversize sdist, an sdist that ships no recognized lockfile) is a visible,
#: informational fact in the converter's results row, never a silent gap,
#: following the ``ash-unconverted-input`` precedent for inputs the pipeline
#: could not make scannable.
HARVEST_SKIPPED_RULE = "ash-sbom-harvest-skipped"

#: CycloneDX property names stamped onto components whose location falls under a
#: harvest directory. They ride the schema's native ``Property`` field, so
#: downstream consumers need nothing new to read them.
PROPERTY_SDIST_SHA256 = "ash:sbom-harvest:sdist-sha256"
PROPERTY_PARENT_PURL = "ash:sbom-harvest:parent-purl"
PROPERTY_SOURCE_URL = "ash:sbom-harvest:source-url"

#: Ecosystem name -> the embedded lockfile basename harvested for it. The
#: ecosystem vocabulary is the GitLab CycloneDX reporter's existing one
#: (``gitlab_cyclonedx_reporter``: ``Cargo.lock`` -> cargo, ``go.sum`` ->
#: golang, ``package-lock.json`` -> npm); the pinned syft reads each with its
#: ordinary catalogers (rust-cargo-lock, go-mod-file, javascript-lock).
ECOSYSTEM_LOCKFILES: Dict[str, str] = {
    "cargo": "Cargo.lock",
    "gomod": "go.sum",
    "npm": "package-lock.json",
}

#: The most bytes read of one embedded lockfile member. Real lockfiles are
#: hundreds of kilobytes (polars' workspace Cargo.lock is ~170 KB); the bound
#: refuses a decompression bomb wearing a lockfile's name without reading it
#: whole.
MAX_LOCKFILE_MEMBER_BYTES = 50 * 1024 * 1024

#: The most copies of one lockfile name, at the path the harvest chose for it,
#: that one harvest reads, and the most bytes those copies may hold together.
#: Duplicates at one path are a packaging accident (an archive appended to
#: twice); the bounds keep a crafted archive with thousands of copies from
#: costing a read, a parse and an output file each. The first copy (the one a
#: single-copy read takes) and the last (the one an extraction leaves) are always
#: read; each copy past the bounds is named.
MAX_LOCKFILE_COPIES = 16
MAX_LOCKFILE_COPIES_BYTES = 4 * MAX_LOCKFILE_MEMBER_BYTES

#: The directories, beside a harvested lockfile, of its overflow lockfiles:
#: ``overflow-1``, ``overflow-2``, ... (``overflow_lockfile_name``). An overflow
#: lockfile holds what the one lockfile of its name cannot: where copies of a
#: package-lock.json give one key different records, the first copy's record
#: stays in the lockfile and each other record goes to an overflow lockfile, at
#: its own key under its own copy's header; a later copy that cannot be merged is
#: an overflow lockfile as it is. ``overflow-<n>`` is none of the harvested
#: basenames and not the manifest's name, in any case, so nothing else the
#: harvest writes can take its place.
OVERFLOW_DIR_PREFIX = "overflow-"

_OVERFLOW_NAME_RE = re.compile(
    re.escape(OVERFLOW_DIR_PREFIX) + r"([1-9][0-9]*)/([^/]+)"
)

#: How many unreadable lock elements one lockfile, and how many members one
#: archive, are named in full. A lockfile or an archive can hold tens of
#: thousands of them; past this limit each is counted, and one line says how many
#: were not logged one by one. The limit and the wording are those of the sandbox
#: sweep's refusals (``_SWEEP_WARNING_LIMIT`` in ``utils/sandbox/fs_guard.py``).
LOGGED_WARNING_LIMIT = 50


def default_harvest_cache_root() -> Optional[Path]:
    """Where verified harvests are cached when no ``cache_dir`` is configured.

    ``$XDG_CACHE_HOME/ash/sdist-harvest``, else ``~/.cache/ash/sdist-harvest``:
    the user-level placement ASH's other caches already use (the MCP source
    cache under ``~/.cache/ash-mcp``, tools under ``~/.ash/bin``), and never a
    directory the scanned repository can ship content into. The cache used to
    default to ``sdist-harvest`` under the scan's output directory, which the
    default layout puts INSIDE the scanned tree (``.ash/ash_output``): a
    repository could commit a pre-warmed entry there -- a directory that is
    neither wiped at scan start nor covered by the committed-output refusal --
    and have its own bytes served to every scanner as a verified harvest,
    provenance stamps included.

    None when there is no usable home directory and no absolute
    ``XDG_CACHE_HOME`` (``core.constants.xdg_directory``): the harvester then
    caches in a private per-run directory instead, which no repository content
    can pre-fill, at the price of no persistence between runs.
    """
    from automated_security_helper.core.constants import xdg_directory

    base = xdg_directory("XDG_CACHE_HOME", ".cache")
    if base is None:
        return None
    return base.joinpath("ash", "sdist-harvest")


#: What a lock's package name or version must look like to be used at all: the
#: harvest joins both into a directory path (``sdist-locks/<name>/<version>``,
#: or ``<version>~<prefix>`` when the lock entries pin more than one sdist for
#: the name and version) and into a cache-served record, so a value a
#: repository wrote is accepted only when it is one path component of letters,
#: digits and the PEP 503 / SemVer separators ``. _ - +``, starting with a
#: letter or digit (no leading dot, no path separator, no ``..`` component). The
#: class has no ``~``, so no name or version can spell a ``<version>~<prefix>``
#: directory.
PACKAGE_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]*")

#: A sha256 pin must be exactly 64 lowercase hex digits (after lowercasing).
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class FlaggedPackage:
    """A resolved package whose lock entry names at least one platform wheel.

    A platform wheel tag (anything but ``any``) means compiled native
    extensions, which can statically link another toolchain's packages that no
    lockfile in the scanned tree describes. ``sdist_url`` and ``sdist_sha256``
    are both present only when the lock pins the sdist by sha256 -- the only
    state that authorizes a fetch.
    """

    name: str
    version: str
    lock_display: str
    sdist_url: Optional[str] = None
    sdist_sha256: Optional[str] = None
    sdist_size: Optional[int] = None
    #: Why the entry must not be harvested (an identifier or pin that failed
    #: validation); None for an entry the harvest may act on. The converter
    #: records the skip and fetches nothing for a rejected entry.
    rejected_reason: Optional[str] = None

    @property
    def parent_purl(self) -> str:
        """The package-url of the resolved PyPI package the harvest covers."""
        return f"pkg:pypi/{self.name}@{self.version}"


@dataclass
class HarvestManifest:
    """What ``harvest-manifest.json`` records beside each package's lockfiles."""

    package: str
    version: str
    parent_purl: str
    sdist_url: str
    sdist_sha256: str
    lockfiles: List[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "package": self.package,
                "version": self.version,
                "parent_purl": self.parent_purl,
                "sdist_url": self.sdist_url,
                "sdist_sha256": self.sdist_sha256,
                "lockfiles": self.lockfiles,
            },
            indent=2,
        )


def is_platform_wheel_filename(filename: str) -> bool:
    """Whether a wheel filename carries a platform tag other than ``any``.

    The wheel filename grammar is ``{dist}-{version}(-{build})?-{python}-{abi}-
    {platform}.whl``; a pure-Python wheel ends ``...-none-any.whl`` while a
    compiled one names its platform (``manylinux_2_17_x86_64``, ``win_amd64``).
    The tag is machine-readable in the lock itself, so no artifact is ever
    fetched to make this decision. A name the grammar cannot parse is NOT
    flagged: the conservative side of an autodetection that triggers a fetch is
    to not fetch.
    """
    if not filename.endswith(".whl"):
        return False
    stem = filename[: -len(".whl")]
    parts = stem.split("-")
    # dist, version, [build,] python, abi, platform: five parts at minimum.
    if len(parts) < 5:
        return False
    return parts[-1] != "any"


class _CappedWarnings:
    """Warnings about one lockfile or one archive, capped at the limit above.

    The first ``LOGGED_WARNING_LIMIT`` lines passed to ``log`` are logged one by
    one; each later one is counted, and ``finish`` writes the one line that says
    how many. ``log_always`` is for the few lines that say which of several
    candidates was read: at most two per wanted lockfile name, so they stay few
    however many members there are, and the count never holds them back.
    """

    def __init__(self, subject: str, noun: str) -> None:
        self._subject = subject
        self._noun = noun
        self._logged = 0
        self._counted = 0

    def log(self, text: str) -> None:
        if self._logged >= LOGGED_WARNING_LIMIT:
            self._counted += 1
            return
        self._logged += 1
        self.log_always(text)

    def log_always(self, text: str) -> None:
        ASH_LOGGER.warning(
            shown_on_one_line(f"{self._subject}: {text}"), extra=NO_MARKUP
        )

    def finish(self) -> None:
        if self._counted:
            self.log_always(
                f"{self._counted} more {self._noun} were counted but not logged "
                "one by one"
            )


def _report_unread(
    unread: _CappedWarnings, where: str, name: object, what: str
) -> None:
    """Name a lock element the harvest cannot read: its place, never its value.

    The package name is shown only when it is a valid package identifier, so no
    control or path character reaches the line.
    """
    shown = (
        f" ('{name}')"
        if isinstance(name, str) and PACKAGE_IDENTIFIER_RE.fullmatch(name)
        else ""
    )
    unread.log(f"{where}{shown} {what}")


def flagged_packages_in_uv_lock(
    lock_bytes: bytes, lock_display: str
) -> List[FlaggedPackage]:
    """Every package entry of a ``uv.lock`` that names a platform wheel.

    Args:
        lock_bytes: The lockfile's content.
        lock_display: The lockfile's path as reports show it (relative to the
            scanned tree), carried onto each flagged package.

    Returns:
        The flagged packages in lockfile order. A flagged entry whose ``sdist``
        pins no ``sha256:`` hash is returned with ``sdist_url``/``sdist_sha256``
        of None, so the caller can report the skip instead of fetching
        unverified bytes.

    Raises:
        ValueError: The bytes are not TOML, or not a uv lockfile shape. The
            caller records the file as a skipped input; its content is never
            quoted.
    """
    try:
        document = tomllib.loads(lock_bytes.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ValueError(
            f"{lock_display} is not a TOML document ({type(error).__name__})"
        ) from None
    packages = document.get("package")
    if packages is None:
        return []
    if not isinstance(packages, list):
        raise ValueError(f"{lock_display} has no package list a uv.lock would have")
    flagged: List[FlaggedPackage] = []
    unread = _CappedWarnings(lock_display, "lock elements the harvest cannot read")
    for position, entry in enumerate(packages, start=1):
        if not isinstance(entry, dict):
            _report_unread(
                unread,
                f"package entry {position}",
                None,
                "is left out of the sdist harvest: it is not a table",
            )
            continue
        name = entry.get("name")
        version = entry.get("version")
        wheels = entry.get("wheels")
        if "wheels" in entry:
            problem = None
            if not isinstance(wheels, list):
                problem = "its wheels value is not an array"
            elif not isinstance(name, str):
                problem = "its name is missing or not a string"
            elif not isinstance(version, str):
                problem = "its version is missing or not a string"
            if problem is not None:
                _report_unread(
                    unread,
                    f"package entry {position}",
                    name,
                    f"is left out of the sdist harvest: {problem}",
                )
                continue
        if (
            not isinstance(name, str)
            or not isinstance(version, str)
            or not isinstance(wheels, list)
        ):
            continue
        has_platform_wheel = False
        for wheel_position, wheel in enumerate(wheels, start=1):
            if not isinstance(wheel, dict):
                _report_unread(
                    unread,
                    f"wheel {wheel_position} of package entry {position}",
                    name,
                    "is not read: it is not a table",
                )
                continue
            url = wheel.get("url")
            if "url" in wheel and not isinstance(url, str):
                _report_unread(
                    unread,
                    f"wheel {wheel_position} of package entry {position}",
                    name,
                    "is not read: its url is not a string",
                )
                continue
            if isinstance(url, str) and is_platform_wheel_filename(
                url.rsplit("/", 1)[-1]
            ):
                has_platform_wheel = True
                break
        if not has_platform_wheel:
            continue
        sdist_url: Optional[str] = None
        sdist_sha256: Optional[str] = None
        sdist_size: Optional[int] = None
        rejected_reason: Optional[str] = None
        sdist = entry.get("sdist")
        if isinstance(sdist, dict):
            url_value = sdist.get("url")
            hash_value = sdist.get("hash")
            size_value = sdist.get("size")
            if isinstance(url_value, str) and url_value:
                sdist_url = url_value
            if isinstance(hash_value, str) and hash_value.startswith("sha256:"):
                candidate = hash_value[len("sha256:") :].lower()
                if SHA256_HEX_RE.fullmatch(candidate):
                    sdist_sha256 = candidate
                else:
                    rejected_reason = (
                        "its lock entry's sdist sha256 pin is not a 64-character "
                        "hex digest"
                    )
            if isinstance(size_value, int) and size_value >= 0:
                sdist_size = size_value
            elif "size" in sdist:
                _report_unread(
                    unread,
                    f"package entry {position}",
                    name,
                    "keeps no sdist size claim: its sdist size is not a "
                    "non-negative integer",
                )
        if not (
            PACKAGE_IDENTIFIER_RE.fullmatch(name)
            and PACKAGE_IDENTIFIER_RE.fullmatch(version)
        ):
            rejected_reason = (
                "its lock entry's name or version is not a valid package "
                "identifier (letters, digits and . _ - + only, no leading dot)"
            )
        flagged.append(
            FlaggedPackage(
                name=name,
                version=version,
                lock_display=lock_display,
                sdist_url=sdist_url,
                sdist_sha256=sdist_sha256,
                sdist_size=sdist_size,
                rejected_reason=rejected_reason,
            )
        )
    unread.finish()
    return flagged


def _usable_member(member: tarfile.TarInfo) -> bool:
    """Whether an archive member may be READ as a lockfile candidate.

    Only regular files. Links of any kind are not followed (a link's target is
    the archive author's choice, not ours), and a member whose path is absolute
    or climbs with ``..`` is not read at all -- defense in depth on top of the
    placement rule, which never uses member paths for filesystem placement.
    """
    return _member_refusal(member) is None


_ABSOLUTE = "its path is absolute"
_CLIMBS = "its path climbs with .."


def _member_refusal(member: tarfile.TarInfo) -> Optional[str]:
    """Why an archive member is not READ as a lockfile candidate, or None."""
    if member.issym() or member.islnk():
        return "it is a link"
    if not member.isreg():
        return "it is not a regular file"
    posix = PurePosixPath(member.name)
    if posix.is_absolute():
        return _ABSOLUTE
    if ".." in posix.parts:
        return _CLIMBS
    return None


def _outside_the_package(path: PurePosixPath) -> bool:
    """Whether a member's path leaves the package: it is absolute or has ``..``.

    Decided by the path itself, not by why the member was refused: a link or a
    non-regular member at such a path is refused for that reason first.
    """
    return path.is_absolute() or ".." in path.parts


def overflow_lockfile_name(number: int, basename: str) -> str:
    """The name, under a harvest's destination, of the *number*-th overflow
    lockfile of *basename*: ``overflow-<number>/<basename>``."""
    return f"{OVERFLOW_DIR_PREFIX}{number}/{basename}"


def overflow_lockfile_basename(name: object) -> Optional[str]:
    """The lockfile basename an overflow lockfile's name ends in, or None.

    None for anything but ``overflow-<n>/<basename>``, with ``n`` a positive
    decimal without leading zeros and ``basename`` one of ``ECOSYSTEM_LOCKFILES``:
    a cache index names its files, and only these shapes are served from it.
    """
    if not isinstance(name, str):
        return None
    match = _OVERFLOW_NAME_RE.fullmatch(name)
    if match is None or match.group(2) not in ECOSYSTEM_LOCKFILES.values():
        return None
    return match.group(2)


@dataclass
class _PathCopies:
    """The archive members at one path whose base name is a wanted lockfile.

    Every copy at a path that can be read is kept, in archive order: the harvest
    reads them (within MAX_LOCKFILE_COPIES and MAX_LOCKFILE_COPIES_BYTES) and
    keeps the packages of each. The path's rank among the paths of its base name
    is that of its FIRST usable copy.
    """

    depth: int
    #: Archive order of the first copy that can be read; set with ``usable``.
    first_usable: int = 0
    #: Every copy that can be read, in archive order.
    usable: List[tarfile.TarInfo] = field(default_factory=list)
    #: Archive order and name of the first copy that cannot be read.
    first_unread: Optional[Tuple[int, str]] = None
    #: Why the latest copy at this path cannot be read; None when it can.
    last_unread_why: Optional[str] = None


def _note_member(
    copies: _PathCopies, order: int, member: tarfile.TarInfo, report: _CappedWarnings
) -> None:
    """Record one archive member at its path, and name it when it is not read.

    A readable copy after the first at the same path is only kept here: it is
    named once its path is known to be the one harvested.
    """
    refusal = _member_refusal(member)
    if refusal is not None:
        report.log(f"member '{member.name}' is not read: {refusal}")
    elif member.size > MAX_LOCKFILE_MEMBER_BYTES:
        refusal = f"it is larger than {MAX_LOCKFILE_MEMBER_BYTES} bytes"
        report.log(
            f"member '{member.name}' is larger than {MAX_LOCKFILE_MEMBER_BYTES} "
            "bytes and is not harvested"
        )
    if refusal is not None:
        if copies.first_unread is None:
            copies.first_unread = (order, member.name)
        copies.last_unread_why = refusal
        return
    if not copies.usable:
        copies.first_usable = order
    copies.usable.append(member)
    copies.last_unread_why = None


def _harvested_copies(
    basename: str,
    paths: Dict[PurePosixPath, _PathCopies],
    report: _CappedWarnings,
    later: _CappedWarnings,
) -> List[tarfile.TarInfo]:
    """The copies harvested for *basename*, in archive order, or none to read.

    The shallowest path with a copy that can be read wins, ties going to the path
    whose first readable copy comes first in the archive. Every readable copy at
    that path is harvested: the first is the lockfile, and what each later one
    adds is kept with it. The lines say what the choice joined or left out: one
    for each readable copy after the first at the winner's path (no other path
    names its copies, since none of them is harvested), one when a path that
    ranks before the winner was refused, so the winner stands in for it, and one
    when a copy that cannot be read comes after the last readable one at the
    winner's path, so the copy an extraction leaves is not one that was read.
    """
    readable = [
        (copies.depth, copies.first_usable, path)
        for path, copies in paths.items()
        if copies.usable
    ]
    if not readable:
        return []
    depth, first_usable, path = min(readable, key=lambda item: item[:2])
    usable = paths[path].usable
    for copy in usable[1:]:
        later.log(
            f"member '{copy.name}' appears more than once; the harvest reads each "
            "copy at that path that it can, and keeps the packages of all of them"
        )
    stood_in_for = [
        (copies.depth, copies.first_unread[0], copies.first_unread[1])
        for other, copies in paths.items()
        if other != path
        and copies.first_unread is not None
        and not _outside_the_package(other)
    ]
    if stood_in_for:
        out = min(stood_in_for)
        if out[:2] < (depth, first_usable):
            report.log_always(
                f"member '{usable[0].name}' is harvested as {basename} in place of "
                f"'{out[2]}', which was left out"
            )
    why = paths[path].last_unread_why
    if why is not None:
        report.log_always(
            f"member '{usable[-1].name}' is harvested, but an extraction leaves a "
            f"later copy at that path, which is not read: {why}"
        )
    return list(usable)


@dataclass(frozen=True)
class _ReadCopy:
    """A copy of a lockfile that the harvest read, with its number and its bytes.

    ``number`` is the copy's 1-based place among the copies at that path that
    can be read (``_PathCopies.usable``), in archive order.
    """

    number: int
    member: tarfile.TarInfo
    content: bytes


def _read_member(
    archive: tarfile.TarFile, member: tarfile.TarInfo, report: _CappedWarnings
) -> Optional[bytes]:
    """The bytes of *member*, read within MAX_LOCKFILE_MEMBER_BYTES, or None, named."""
    handle = archive.extractfile(member)
    if handle is None:
        report.log(f"member '{member.name}' is not read: it has no content to read")
        return None
    with handle:
        content = handle.read(MAX_LOCKFILE_MEMBER_BYTES + 1)
    if len(content) > MAX_LOCKFILE_MEMBER_BYTES:
        # A member whose header understated its size (a sparse trick); the size
        # check in _note_member already filtered honest ones.
        report.log(
            f"member '{member.name}' is larger than {MAX_LOCKFILE_MEMBER_BYTES} "
            "bytes and is not harvested"
        )
        return None
    return content


def _over_the_copy_bounds(
    basename: str, member: tarfile.TarInfo, report: _CappedWarnings
) -> None:
    report.log(
        f"member '{member.name}' is not read: the copies of {basename} read at "
        f"that path already reach {MAX_LOCKFILE_COPIES} copies or "
        f"{MAX_LOCKFILE_COPIES_BYTES} bytes"
    )


#: What one lockfile copy's read can raise once the member walk has read cleanly,
#: and for which that copy alone is dropped and named: ``tarfile.ReadError`` (a
#: short read), ``OSError`` (the archive file's own seek or read,
#: ``gzip.BadGzipFile`` and bz2's data error), ``EOFError`` (a gzip, bz2 or xz
#: stream cut before its end), ``zlib.error`` (corrupt deflate data) and, when the
#: interpreter has lzma, ``lzma.LZMAError`` (corrupt xz data).
_COPY_READ_ERRORS: Tuple[type[BaseException], ...] = (
    tarfile.ReadError,
    OSError,
    EOFError,
    zlib.error,
    *_LZMA_READ_ERRORS,
)


def _read_copies(
    archive: tarfile.TarFile,
    basename: str,
    usable: List[tarfile.TarInfo],
    report: _CappedWarnings,
) -> List[_ReadCopy]:
    """The copies at the harvested path that are read.

    The first and the last are always read; the others are read in archive order
    within MAX_LOCKFILE_COPIES and MAX_LOCKFILE_COPIES_BYTES. A copy whose bytes
    equal an earlier copy's adds nothing and is dropped; each copy that is not
    read is named. A copy whose read raises one of ``_COPY_READ_ERRORS`` is dropped
    and named, and the other copies are still read.
    """
    last = len(usable) - 1
    chosen = {0, last}
    claimed = usable[0].size + (usable[last].size if last else 0)
    for index in range(1, last):
        member = usable[index]
        if (
            len(chosen) >= MAX_LOCKFILE_COPIES
            or claimed + member.size > MAX_LOCKFILE_COPIES_BYTES
        ):
            _over_the_copy_bounds(basename, member, report)
            continue
        chosen.add(index)
        claimed += member.size
    read: List[_ReadCopy] = []
    seen: Set[bytes] = set()
    total = 0
    for index in sorted(chosen):
        member = usable[index]
        try:
            content = _read_member(archive, member, report)
        except _COPY_READ_ERRORS as error:
            # One copy whose read fails is dropped and named, and the other copies
            # are still read. The line names the error's type the way a traceback
            # does (its module, then its name, for a type outside builtins), never
            # its text.
            kind = type(error)
            shown = kind.__qualname__
            if kind.__module__ not in ("__main__", "builtins"):
                shown = f"{kind.__module__}.{shown}"
            report.log(
                f"member '{member.name}' copy {index + 1} is not harvested: "
                f"reading it raised {shown}"
            )
            continue
        if content is None:
            continue
        if index not in (0, last) and total + len(content) > MAX_LOCKFILE_COPIES_BYTES:
            _over_the_copy_bounds(basename, member, report)
            continue
        total += len(content)
        if content in seen:
            continue
        seen.add(content)
        read.append(_ReadCopy(index + 1, member, content))
    return read


def _frozen(value: Any) -> Any:
    """*value* (parsed TOML or JSON) as a hashable value equal only to the same
    value of the same types: ``1``, ``1.0`` and ``true`` are equal in Python and
    different in a lockfile. A table's keys are sorted; an array keeps its order."""
    if isinstance(value, dict):
        return (
            "table",
            tuple(sorted((key, _frozen(item)) for key, item in value.items())),
        )
    if isinstance(value, list):
        return ("array", tuple(_frozen(item) for item in value))
    return (type(value).__name__, value)


def _overflow_whole(
    files: List[Tuple[str, bytes]],
    basename: str,
    copy: _ReadCopy,
    why: str,
    later: _CappedWarnings,
) -> None:
    """Add *copy*, as it is, as the next overflow lockfile of *basename*, and name it."""
    name = overflow_lockfile_name(len(files), basename)
    files.append((name, copy.content))
    later.log(
        f"member '{copy.member.name}' copy {copy.number} is harvested whole in "
        f"{name}: {why}"
    )


def _unmerged(
    basename: str, read: List[_ReadCopy], later: _CappedWarnings, why: str
) -> List[Tuple[str, bytes]]:
    """The first copy as the lockfile, and each later copy named as not merged."""
    files = [(basename, read[0].content)]
    for copy in read[1:]:
        _overflow_whole(
            files,
            basename,
            copy,
            f"the copies of {basename} at that path could not be merged ({why})",
            later,
        )
    return files


def _go_sum_line(raw: bytes) -> bytes:
    """A go.sum line without one trailing CR."""
    return raw[:-1] if raw.endswith(b"\r") else raw


def _merged_go_sum(read: List[_ReadCopy]) -> bytes:
    """The first copy's bytes, then each line of a later copy that no earlier copy
    holds. Lines are split at LF and compared without one trailing CR; a line of
    whitespace only is not added. Nothing is parsed."""
    base = read[0].content
    present = {_go_sum_line(raw) for raw in base.split(b"\n")}
    added: List[bytes] = []
    for copy in read[1:]:
        for raw in copy.content.split(b"\n"):
            line = _go_sum_line(raw)
            if not line.strip() or line in present:
                continue
            present.add(line)
            added.append(line)
    if not added:
        return base
    head = base if not base or base.endswith(b"\n") else base + b"\n"
    return head + b"".join(line + b"\n" for line in added)


_CARGO = "Cargo.lock"


def _parsed_cargo_lock(content: bytes) -> Tuple[Optional[Dict[str, Any]], str]:
    """A Cargo.lock's document, or None and why it cannot be merged."""
    try:
        document = tomllib.loads(content.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        # TOMLDecodeError and UnicodeDecodeError are ValueErrors, and so is the
        # plain ValueError tomllib lets out for a decimal integer of more digits
        # than sys.get_int_max_str_digits() allows. The reason is the error's type
        # name: its text is never read.
        return None, type(error).__name__
    packages = document.get("package")
    if packages is not None and not (
        isinstance(packages, list) and all(isinstance(unit, dict) for unit in packages)
    ):
        return None, "its package value is not an array of tables"
    root = document.get("root")
    if root is not None and not isinstance(root, dict):
        return None, "its root value is not a table"
    return document, ""


def _cargo_units(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A Cargo.lock's packages: its ``package`` tables, then an old ``[root]``."""
    units = list(document.get("package") or [])
    root = document.get("root")
    if isinstance(root, dict):
        units.append(root)
    return units


_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")


def _toml_string(value: str) -> str:
    pieces = ['"']
    for character in value:
        code = ord(character)
        if character in ('"', "\\"):
            pieces.append("\\" + character)
        elif code < 0x20 or code == 0x7F:
            pieces.append(f"\\u{code:04x}")
        else:
            pieces.append(character)
    pieces.append('"')
    return "".join(pieces)


def _toml_key(key: str) -> str:
    return key if _BARE_KEY_RE.fullmatch(key) else _toml_string(key)


def _toml_inline(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_inline(item) for item in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        inside = ", ".join(
            f"{_toml_key(key)} = {_toml_inline(item)}" for key, item in value.items()
        )
        return "{ " + inside + " }"
    raise TypeError(f"no TOML spelling for {type(value).__name__}")


def _toml_package_block(unit: Dict[str, Any]) -> str:
    lines = ["[[package]]"]
    lines.extend(
        f"{_toml_key(key)} = {_toml_inline(item)}" for key, item in unit.items()
    )
    return "\n".join(lines) + "\n"


def _cargo_lock_with(
    base_text: str, base_document: Dict[str, Any], appended: List[Dict[str, Any]]
) -> Optional[str]:
    """*base_text* with each of *appended* after it as a ``[[package]]`` table, or
    None when that does not read back as the base document with those packages
    after its own (a base whose package is a static array, a value with no TOML
    spelling, a float that is not a number)."""
    text = base_text if not base_text or base_text.endswith("\n") else base_text + "\n"
    try:
        text += "".join("\n" + _toml_package_block(unit) for unit in appended)
        reread = tomllib.loads(text)
    except (TypeError, ValueError, RecursionError):
        return None
    expected = dict(base_document)
    expected["package"] = list(base_document.get("package") or []) + appended
    return text if _frozen(reread) == _frozen(expected) else None


def _merged_cargo_lock(
    read: List[_ReadCopy], later: _CappedWarnings
) -> List[Tuple[str, bytes]]:
    """The first copy's Cargo.lock with each package a later copy adds after it.

    The first copy's text stays as it is (its ``version``, ``[metadata]``,
    comments and formatting); each package a later copy adds, in archive order,
    is appended as a ``[[package]]`` table, and only when the result reads back
    as the first copy's document with those packages after its own.
    """
    base = read[0]
    files: List[Tuple[str, bytes]] = [(_CARGO, base.content)]
    base_document, why = _parsed_cargo_lock(base.content)
    if base_document is None:
        for copy in read[1:]:
            _overflow_whole(
                files,
                _CARGO,
                copy,
                f"copy {base.number} is not a {_CARGO} the harvest can read ({why})",
                later,
            )
        return files
    present = {_frozen(unit) for unit in _cargo_units(base_document)}
    appended: List[Dict[str, Any]] = []
    contributors: List[_ReadCopy] = []
    for copy in read[1:]:
        document, why = _parsed_cargo_lock(copy.content)
        if document is None:
            _overflow_whole(
                files,
                _CARGO,
                copy,
                f"it is not a {_CARGO} the harvest can read ({why})",
                later,
            )
            continue
        adds = False
        for unit in _cargo_units(document):
            frozen = _frozen(unit)
            if frozen not in present:
                present.add(frozen)
                appended.append(unit)
                adds = True
        if adds:
            contributors.append(copy)
    if not appended:
        return files
    text = _cargo_lock_with(base.content.decode("utf-8"), base_document, appended)
    if text is not None:
        files[0] = (_CARGO, text.encode("utf-8"))
        return files
    for copy in contributors:
        _overflow_whole(
            files,
            _CARGO,
            copy,
            f"its packages could not be merged into one {_CARGO} that reads back "
            "the same",
            later,
        )
    return files


_NPM = "package-lock.json"

#: The two maps a package-lock.json keeps its packages in: ``packages`` (v2, v3;
#: keyed by install path) and ``dependencies`` (v1, and v2's copy for older npm;
#: keyed by name).
_NPM_CONTAINERS = ("packages", "dependencies")
_NO_VERSION = object()


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _parsed_package_lock(content: bytes) -> Tuple[Optional[Dict[str, Any]], str]:
    """A package-lock.json's document, or None and why it cannot be merged.

    A repeated key is refused, not read as its last value, so no re-written
    lockfile drops a record its copy states.
    """
    from automated_security_helper.utils.repeated_keys import (
        loads_refusing_repeated_keys,
    )

    try:
        document = loads_refusing_repeated_keys(
            content.decode("utf-8"), parse_constant=_refuse_constant
        )
    except (ValueError, RecursionError) as error:
        return None, type(error).__name__
    if not isinstance(document, dict):
        return None, "its top level is not an object"
    for container in _NPM_CONTAINERS:
        if container in document and not isinstance(document[container], dict):
            return None, f"its {container} value is not an object"
    return document, ""


def _json_bytes(document: Dict[str, Any]) -> bytes:
    """*document* as a lockfile file: npm's two-space indent and a final newline.

    Non-ASCII characters are escaped, so a lone surrogate from an escape in a
    copy still encodes. A number JSON cannot hold raises ``ValueError``: ``1e999``
    is read as infinity, which would be written as ``Infinity`` and make the whole
    file unreadable to a strict parser.
    """
    text = json.dumps(document, indent=2, ensure_ascii=True, allow_nan=False)
    return (text + "\n").encode("ascii")


def _overflow_package_lock(
    document: Dict[str, Any], own: Dict[str, Dict[str, Any]]
) -> bytes:
    """One copy's overflow lockfile: its header and root entry as the copy states
    them, and in each of its package maps only the records *own* names, at their
    own keys, in the copy's order."""
    out: Dict[str, Any] = {}
    for top, value in document.items():
        if top not in _NPM_CONTAINERS:
            out[top] = value
            continue
        section: Dict[str, Any] = {}
        if top == "packages" and "" in value:
            section[""] = value[""]
        for key, record in value.items():
            if key in own.get(top, {}):
                section[key] = record
        out[top] = section
    return _json_bytes(out)


def _merged_package_lock(
    read: List[_ReadCopy], later: _CappedWarnings, keys: _CappedWarnings
) -> List[Tuple[str, bytes]]:
    """The first copy's package-lock.json with the keys the later copies add.

    At a key the lockfile already holds with another record, the first copy's
    record stays and the later copy's goes to an overflow lockfile of its own,
    at its own key. A later copy of another ``lockfileVersion`` cannot be merged.
    """
    base = read[0]
    files: List[Tuple[str, bytes]] = [(_NPM, base.content)]
    base_document, why = _parsed_package_lock(base.content)
    if base_document is None:
        for copy in read[1:]:
            _overflow_whole(
                files,
                _NPM,
                copy,
                f"copy {base.number} is not a {_NPM} the harvest can read ({why})",
                later,
            )
        return files
    version = _frozen(base_document.get("lockfileVersion", _NO_VERSION))
    merged = dict(base_document)
    # (map, key) -> the record the lockfile holds there, frozen, and its copy's number
    held: Dict[Tuple[str, str], Tuple[Any, int]] = {}
    for container in _NPM_CONTAINERS:
        if container in merged:
            merged[container] = dict(merged[container])
            for key, record in merged[container].items():
                held[(container, key)] = (_frozen(record), base.number)
    placed: Dict[Tuple[str, str], List[Tuple[Any, str]]] = {}
    collided: Dict[Tuple[str, str], List[Tuple[int, str]]] = {}
    added = False
    for copy in read[1:]:
        document, why = _parsed_package_lock(copy.content)
        if document is None:
            _overflow_whole(
                files,
                _NPM,
                copy,
                f"it is not a {_NPM} the harvest can read ({why})",
                later,
            )
            continue
        if _frozen(document.get("lockfileVersion", _NO_VERSION)) != version:
            _overflow_whole(
                files,
                _NPM,
                copy,
                f"its lockfileVersion is not copy {base.number}'s",
                later,
            )
            continue
        new_records: List[Tuple[str, str, Any]] = []
        own: Dict[str, Dict[str, Any]] = {}
        mentions: List[Tuple[str, str, Any, Optional[str]]] = []
        for container in _NPM_CONTAINERS:
            section = document.get(container)
            if section is None:
                continue
            for key, record in section.items():
                frozen = _frozen(record)
                holder = held.get((container, key))
                if holder is None:
                    new_records.append((container, key, record))
                    held[(container, key)] = (frozen, copy.number)
                    continue
                if holder[0] == frozen:
                    continue
                where = next(
                    (
                        file_name
                        for seen, file_name in placed.get((container, key), [])
                        if seen == frozen
                    ),
                    None,
                )
                if where is None:
                    own.setdefault(container, {})[key] = record
                mentions.append((container, key, frozen, where))
        for container, key, record in new_records:
            merged.setdefault(container, {})[key] = record
            added = True
        overflow_name = ""
        if own:
            overflow_name = overflow_lockfile_name(len(files), _NPM)
            files.append((overflow_name, _overflow_package_lock(document, own)))
        for container, key, frozen, where in mentions:
            if where is None:
                where = overflow_name
                placed.setdefault((container, key), []).append((frozen, where))
            collided.setdefault((container, key), []).append((copy.number, where))
    if added:
        files[0] = (_NPM, _json_bytes(merged))
    for (container, key), others in collided.items():
        first = held[(container, key)][1]
        keys.log(
            f"member '{base.member.name}' gives key '{key}' of {container} more "
            f"than one record: copy {first}'s is in {_NPM}"
            + "".join(f", copy {number}'s in {where}" for number, where in others)
        )
    return files


def _merged_lockfiles(
    basename: str,
    read: List[_ReadCopy],
    later: _CappedWarnings,
    keys: _CappedWarnings,
) -> List[Tuple[str, bytes]]:
    """What the copies of *basename* are harvested as: the lockfile, then each
    overflow lockfile."""
    if len(read) == 1:
        return [(basename, read[0].content)]
    try:
        if basename == "go.sum":
            return [(basename, _merged_go_sum(read))]
        if basename == _CARGO:
            return _merged_cargo_lock(read, later)
        if basename == _NPM:
            try:
                return _merged_package_lock(read, later, keys)
            except ValueError:
                # The one ValueError a package-lock.json merge raises is
                # _json_bytes refusing a number JSON cannot hold.
                return _unmerged(basename, read, later, "a number JSON cannot hold")
    except (RecursionError, ValueError) as error:
        # No parse or dump error of one basename's merge leaves the harvest: its
        # copies are harvested as they are, and the other basenames go on. The
        # reason is the error's type name, never its text.
        return _unmerged(basename, read, later, type(error).__name__)
    return _unmerged(basename, read, later, "the harvest merges no other lockfile")


def harvest_lockfiles_from_sdist(
    archive_path: Path,
    wanted_basenames: Sequence[str],
    destination: Path,
) -> List[str]:
    """Materialize the recognized embedded lockfiles of a VERIFIED sdist.

    The caller has already verified the archive against the lock's sha256 pin
    (``download_utils`` does it while the bytes are still in a temporary file);
    this function only reads it. For each wanted basename the SHALLOWEST
    matching member wins (the workspace lockfile at the archive root over a
    vendored crate's own copy deeper in), ties going to the path whose first
    readable member comes first in archive order. Every copy at the winning path
    that can be read is harvested, within MAX_LOCKFILE_COPIES and
    MAX_LOCKFILE_COPIES_BYTES (the first and the last are always read): the first
    copy is the lockfile, and the packages each later copy adds are merged into
    it, Cargo.lock's tables and go.sum's lines appended and package-lock.json's
    keys added. What the lockfile cannot hold is written beside it as an overflow
    lockfile (``OVERFLOW_DIR_PREFIX``): a later copy's record at a
    package-lock.json key the lockfile holds with another record, and a later
    copy that cannot be merged, as it is. Every later copy at that path is named,
    and so is a copy that cannot be read. Content is written to
    ``destination/<basename>`` and ``destination/overflow-<n>/<basename>`` --
    paths built here, never one from the archive -- so no member path can place a
    byte anywhere else. ``extractall`` is never called.

    Returns:
        The names written under ``destination``, sorted: each basename, and
        ``overflow-<n>/<basename>`` for each overflow lockfile. An sdist that
        ships none of the wanted files returns an empty list, which the caller
        reports as a skip.
    """
    wanted = set(wanted_basenames)
    # base name -> path -> the members at that path
    found: Dict[str, Dict[PurePosixPath, _PathCopies]] = {}
    subject = f"sdist {archive_path.name}"
    report = _CappedWarnings(subject, "members the harvest does not read")
    later = _CappedWarnings(
        subject, "lines about later copies of a lockfile at one path"
    )
    keys = _CappedWarnings(subject, "lock keys given more than one record")
    written: List[str] = []
    try:
        with tarfile.open(archive_path, mode="r:*") as archive:
            for order, member in enumerate(archive):
                posix = PurePosixPath(member.name)
                if posix.name not in wanted:
                    continue
                paths = found.setdefault(posix.name, {})
                copies = paths.setdefault(posix, _PathCopies(len(posix.parts)))
                _note_member(copies, order, member, report)
            for basename in sorted(found):
                usable = _harvested_copies(basename, found[basename], report, later)
                if not usable:
                    continue
                read = _read_copies(archive, basename, usable, report)
                if not read:
                    continue
                destination.mkdir(parents=True, exist_ok=True)
                for name, content in _merged_lockfiles(basename, read, later, keys):
                    write_bytes_atomically(
                        destination.joinpath(*name.split("/")),
                        content,
                        root=destination,
                    )
                    written.append(name)
    finally:
        report.finish()
        later.finish()
        keys.finish()
    return sorted(written)


def harvest_manifests_under(target: Path) -> Dict[Tuple[str, str], HarvestManifest]:
    """Every harvest manifest under ``target``, keyed by the directory holding it.

    The key is the two directory names after ``sdist-locks``: the package
    directory and the version directory. The reader takes any version directory
    under ``sdist-locks/<package>/``, whatever it is called: ``<version>``,
    ``<version>~<prefix>``, or the ``<version>-<pin12>`` that an earlier harvest
    wrote. A manifest's own
    package and version fields stay in the value: they are the lock entry's,
    whichever directory the harvester chose.

    The walk is bounded to ``**/sdist-locks/*/*/harvest-manifest.json``, the one
    layout the harvester writes, so an unrelated file of the same name elsewhere
    in the converted target is not read. A manifest that cannot be read or is
    not the recorded shape is skipped with a debug line: provenance stamping is
    an enrichment and never fails a scan.
    """
    manifests: Dict[Tuple[str, str], HarvestManifest] = {}
    root = Path(target)
    if not root.is_dir():
        return manifests
    for manifest_path in sorted(
        root.glob(f"**/{HARVEST_DIR_NAME}/*/*/{HARVEST_MANIFEST_NAME}")
    ):
        try:
            record = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest = HarvestManifest(
                package=record["package"],
                version=record["version"],
                parent_purl=record["parent_purl"],
                sdist_url=record["sdist_url"],
                sdist_sha256=record["sdist_sha256"],
                lockfiles=list(record.get("lockfiles", [])),
            )
        except Exception as error:
            ASH_LOGGER.debug(
                f"skipping a harvest manifest that is not the recorded shape "
                f"({type(error).__name__})",
                extra=NO_MARKUP,
            )
            continue
        directory = manifest_path.parent
        manifests[(directory.parent.name, directory.name)] = manifest
    return manifests


def _harvest_owner_of(path_value: str) -> Optional[Tuple[str, str]]:
    """The harvest directory a location is under, as (package, version), or None.

    ``path_value`` is a ``syft:location:N:path`` property value, spelled from
    syft's base path (``/work/sdist-lock-harvester/sdist-locks/<name>/<ver>/...``
    or a relative form). The two segments after ``sdist-locks`` are the package
    directory and the version directory, and any name is taken for the version
    directory: ``<version>``, ``<version>~<prefix>``, or the ``<version>-<pin12>``
    that an earlier harvest wrote.
    """
    parts = PurePosixPath(path_value).parts
    for index, part in enumerate(parts):
        if part == HARVEST_DIR_NAME and index + 2 < len(parts):
            return (parts[index + 1], parts[index + 2])
    return None


def stamp_harvested_components(report: "CycloneDXReport", target: Path) -> int:
    """Stamp provenance properties onto components harvested from sdists.

    Every component of ``report`` whose syft location falls under a
    ``sdist-locks/<package>/<version>/`` directory gains three CycloneDX
    properties from that directory's manifest: the sdist's sha256 (the lock's
    pin, re-verified at fetch), the parent package's purl, and the sdist URL.
    The version directory may be named ``<version>``, ``<version>~<prefix>`` or,
    in a tree an earlier harvest wrote, ``<version>-<pin12>``; each is accepted.
    Idempotent: a component already carrying the sha256 property is not stamped
    again (one ``scan()`` call builds a fresh report, but the cost of the guard
    is nothing and it makes reruns over a parsed document safe).

    Returns:
        How many components were stamped.
    """
    from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import Property

    components = getattr(report, "components", None)
    if not components:
        return 0
    manifests = harvest_manifests_under(target)
    if not manifests:
        return 0
    stamped = 0
    for component in components:
        properties = getattr(component, "properties", None) or []
        if any(
            getattr(prop, "name", "") == PROPERTY_SDIST_SHA256 for prop in properties
        ):
            continue
        owner: Optional[Tuple[str, str]] = None
        for prop in properties:
            name = getattr(prop, "name", "")
            value = getattr(prop, "value", None)
            if (
                isinstance(name, str)
                and name.startswith("syft:location:")
                and name.endswith(":path")
                and isinstance(value, str)
            ):
                owner = _harvest_owner_of(value)
                if owner is not None and owner in manifests:
                    break
                owner = None
        if owner is None:
            continue
        manifest = manifests[owner]
        new_properties = list(properties) + [
            Property(name=PROPERTY_SDIST_SHA256, value=manifest.sdist_sha256),
            Property(name=PROPERTY_PARENT_PURL, value=manifest.parent_purl),
            Property(name=PROPERTY_SOURCE_URL, value=manifest.sdist_url),
        ]
        component.properties = new_properties
        stamped += 1
    return stamped


def harvest_options_of(config: object) -> Mapping[str, object]:
    """The ``sdist_harvest`` option group of the syft scanner's config section.

    Read duck-typed from the scan's ``AshConfig`` (``scanners.syft.options.
    sdist_harvest``), because the group lives on the syft scanner's options
    surface (it owns SBOM configuration) while the harvest itself runs in the
    convert phase. Returns a plain mapping with every key defaulted, so the
    harvester behaves identically whether the section is typed, absent, or an
    operator override. The syft scanner being DISABLED reads as harvest
    disabled: the harvest exists to complete the SBOM that scanner produces.
    """
    defaults: Dict[str, object] = {
        "enabled": True,
        "syft_enabled": True,
        "syft_offline": False,
        "ecosystems": list(ECOSYSTEM_LOCKFILES),
        "max_sdist_mb": 100,
        "cache_dir": None,
        "lockfiles": ["uv.lock"],
    }
    scanners = getattr(config, "scanners", None)
    syft = getattr(scanners, "syft", None)
    if syft is None:
        return defaults
    enabled = getattr(syft, "enabled", True)
    defaults["syft_enabled"] = bool(enabled) if isinstance(enabled, bool) else True
    options = getattr(syft, "options", None)
    syft_offline = getattr(options, "offline", False)
    defaults["syft_offline"] = (
        bool(syft_offline) if isinstance(syft_offline, bool) else False
    )
    group = getattr(options, "sdist_harvest", None)
    if group is None:
        return defaults
    enabled_value = getattr(group, "enabled", True)
    if isinstance(enabled_value, bool):
        defaults["enabled"] = enabled_value
    ecosystems = getattr(group, "ecosystems", None)
    if isinstance(ecosystems, (list, tuple)):
        defaults["ecosystems"] = [
            item for item in ecosystems if isinstance(item, str) and item
        ]
    max_mb = getattr(group, "max_sdist_mb", None)
    if isinstance(max_mb, int) and max_mb > 0:
        defaults["max_sdist_mb"] = max_mb
    cache_dir = getattr(group, "cache_dir", None)
    if cache_dir is not None and str(cache_dir).strip():
        defaults["cache_dir"] = cache_dir
    lockfiles = getattr(group, "lockfiles", None)
    if isinstance(lockfiles, (list, tuple)):
        defaults["lockfiles"] = [
            item for item in lockfiles if isinstance(item, str) and item
        ]
    return defaults
