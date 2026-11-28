# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Module containing the SdistLockHarvester converter implementation."""

import hashlib
import json
import ntpath
import os
import shutil
import tempfile
from dataclasses import dataclass, replace
from itertools import chain
from pathlib import Path
from typing import (
    Callable,
    Dict,
    Iterable,
    List,
    Literal,
    Optional,
    Set,
    Tuple,
    Union,
    cast,
)

from automated_security_helper.base.converter_plugin import (
    ConverterPluginBase,
    ConverterPluginConfigBase,
)
from automated_security_helper.core.constants import is_offline_mode
from automated_security_helper.models.core import (
    IgnorePathWithReason,
    ignore_paths_that_skip_scanning,
)
from automated_security_helper.plugins.decorators import ash_converter_plugin
from automated_security_helper.utils.atomic_write import (
    write_bytes_atomically,
    write_text_atomically,
)
from automated_security_helper.utils.download_utils import download_file
from automated_security_helper.utils.get_scan_set import honors_ignore_files, scan_set
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.scan_output_dirs import record_converted_sources
from automated_security_helper.utils.scanned_tree import TreeInputRefused
from automated_security_helper.utils.terminal_text import shown_on_one_line
from automated_security_helper.utils.sdist_harvest import (
    ECOSYSTEM_LOCKFILES,
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    HARVEST_SKIPPED_RULE,
    FlaggedPackage,
    HarvestManifest,
    default_harvest_cache_root,
    flagged_packages_in_uv_lock,
    harvest_lockfiles_from_sdist,
    harvest_options_of,
    overflow_lockfile_basename,
)
from automated_security_helper.utils.suppression_matcher import (
    active_ignore_paths,
    ignore_path_matches,
)


def confined_path(root: Path, *parts: str) -> Optional[Path]:
    """``root`` joined with ``parts``, resolved, if it stays strictly under ``root``.

    The harvest builds paths from values a scanned repository wrote (package
    name, version, a cache key). Those are validated at parse time; this is the
    second layer at every join site: the joined path is resolved (symlinks and
    ``..`` included) and must be inside the resolved root, and not the root
    itself. None means refuse: the caller skips the package and never deletes
    or writes the path.
    """
    try:
        resolved_root = Path(root).resolve()
        joined = resolved_root.joinpath(*parts).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if joined == resolved_root or not joined.is_relative_to(resolved_root):
        return None
    return joined


#: The cause recorded for a lock entry whose harvest directory a different pin holds.
# A deliberate fail-safe the naming makes unreachable; a later cleanup must keep it.
_NO_FREE_DIRECTORY = (
    "the harvest directory chosen for it is already held by a different sdist "
    "pin, so nothing was written over it"
)

#: The shortest prefix of a pin that names its harvest directory, in hex digits,
#: when a name and version have more than one pin.
_PREFIX_MIN = 12

#: The format of the cache index this code writes. An entry whose index names no
#: format, or another one, was written by a different version of the harvest.
_CACHE_FORMAT = 3

# What a skip record says, and what a stale-entry warning gives as its cause, for
# each way a fetch does not complete: one text each, so the two never differ.
_CAUSE_SIZE_CLAIM = (
    "its pinned sdist is larger than the configured bound "
    "(scanners.syft.options.sdist_harvest.max_sdist_mb)"
)
_CAUSE_SIZE_ON_THE_WIRE = (
    "its sdist exceeded the configured bound on the wire "
    "(scanners.syft.options.sdist_harvest.max_sdist_mb); the transfer was aborted "
    "at the bound and nothing was extracted"
)
_CAUSE_NOT_THE_PIN = (
    "the fetched sdist did not match the lock's sha256 pin; nothing was extracted"
)
_CAUSE_NOT_HTTPS = "its sdist URL is not https, so it was not fetched"
_CAUSE_OFFLINE_NO_ENTRY = (
    "offline mode is active and the harvest cache holds no entry for its pinned sdist"
)
#: The cause a stale cache entry is served for when the run is offline.
_CAUSE_OFFLINE = "the run is offline"


@dataclass(frozen=True)
class _Staleness:
    """Why a cache entry that verifies is not current.

    ``why`` is how the warning words it. ``offline_cause`` is the cause a skip
    record gives when the run is offline and the entry serves no lockfile: the
    entry says only what it was written for, not what the sdist ships.
    """

    why: str
    offline_cause: str


_STALE_FORMAT = _Staleness(
    why=(
        "was written by an earlier version of the harvest, which can have read "
        "only one copy of a lockfile that appears more than once in the archive"
    ),
    offline_cause=(
        "offline mode is active and the cached harvest of its pinned sdist was "
        "written by an earlier version of the harvest"
    ),
)
_OFFLINE_FEWER_LOCKFILES = (
    "offline mode is active and the cached harvest of its pinned sdist was "
    "written for fewer lockfiles than this run asks for"
)


def _folded(directory: Path) -> str:
    """A harvest directory as a key that is the same whatever case its names are in.

    A filesystem that folds case (Windows, macOS) makes two names that differ
    only by case one directory, so a directory is keyed with its case folded on
    every platform: the same lock entries are placed the same way wherever the
    scan runs.
    """
    return str(directory).casefold()


@dataclass(frozen=True)
class _Writer:
    """A lock entry whose harvest was started in a harvest directory.

    ``pin`` is the entry's sdist sha256. It is never None here: a harvest runs
    only for an entry that pins its sdist. ``directory`` is the directory the
    harvest was started in, in the spelling this entry gave its path. ``complete``
    says whether a harvest of that pin has been written to the directory in full,
    every lockfile and then the manifest. It stays False when the write failed
    part-way, until an entry that pins the same sdist writes the directory in
    full.
    """

    package: FlaggedPackage
    pin: str
    directory: Path
    complete: bool = False


@dataclass(frozen=True)
class _Placement:
    """Where one lock entry's harvest is written, and what is already there.

    ``directory`` is the directory the harvest goes to: the one the entry's pin
    gets or, for a repeat of a pin that already holds a directory, that held
    directory in the spelling its first writer gave it. ``written`` says the
    holder's harvest of that pin is complete, so a repeat has nothing to write.
    ``pins`` is how many different sdists the lock entries pin for the entry's
    name and version, and ``qualified`` says ``directory`` carries a pin prefix.
    """

    directory: Path
    pins: int = 1
    qualified: bool = False
    written: bool = False


def _shortest_prefixes(pins: Iterable[str]) -> Dict[str, str]:
    """For each pin, the shortest prefix that no other of the *pins* starts with.

    A prefix is at least ``_PREFIX_MIN`` hex digits long. The pins are sha256
    digests of one length, so no pin is a prefix of another. In sorted order the
    pin that shares the longest prefix with a given pin is one of its two
    neighbors, so one pass over the sorted pins finds every prefix.
    """
    ordered = sorted(set(pins))
    prefixes: Dict[str, str] = {}
    for index, pin in enumerate(ordered):
        neighbors = ordered[max(index - 1, 0) : index] + ordered[index + 1 : index + 2]
        shared = max(
            (len(os.path.commonprefix([pin, n])) for n in neighbors), default=0
        )
        prefixes[pin] = pin[: max(_PREFIX_MIN, shared + 1)]
    return prefixes


class _HarvestDirectories:
    """The harvest directories of one run, and the sdist pin each one holds.

    ``learn`` is given every lock entry the harvest will place before the first
    harvest is written, so the directories are named from all the lock entries.
    A name and version whose lock entries pin one sdist is written to
    ``sdist-locks/<name>/<version>/``. One whose lock entries pin two or more is
    written to ``sdist-locks/<name>/<version>~<prefix>/``, one directory per pin
    with a manifest of its own, and the plain directory is not used for it.
    ``prefix`` is the shortest prefix of the entry's sdist sha256, at least 12 hex
    digits long, that no other pin of the name and version starts with. ``~`` is
    outside the characters a name or a version may use, so no version spells such
    a directory, and one splits at its ``~`` into one version and one prefix.
    Which directory a pin gets never depends on what happened to another entry (a
    skipped fetch, a failed write) or on the order the lock files were read in. Every
    archive is read, no harvest writes over another's files, and each file's
    provenance comes from the manifest in its own directory.

    A directory is held from the moment a harvest starts writing it, so a write
    that fails part-way leaves it held by that entry's pin. A later entry that pins
    the same sdist is placed in the held directory, in the spelling its first writer
    gave it: it writes nothing when the holder's write completed, and writes the
    directory in full when it did not. What a failed write left stays where it was
    written, with no manifest from that entry. An entry that is skipped before
    anything is written holds no directory.
    """

    def __init__(self, root: Path) -> None:
        self._root = root
        self._held: Dict[str, _Writer] = {}
        # A name and version, as the folded path of its plain version directory,
        # to the sdist pins its lock entries name; and, for one with more than one
        # pin, each pin to the prefix that names its directory.
        self._pins: Dict[str, Set[str]] = {}
        self._prefixes: Dict[str, Dict[str, str]] = {}

    def _directory(self, package: FlaggedPackage, version_directory: str) -> Path:
        directory = confined_path(self._root, package.name, version_directory)
        if directory is None:
            raise RuntimeError("the harvest destination is outside its root")
        return directory

    def _group(self, package: FlaggedPackage) -> str:
        """The key of *package*'s name and version: its plain directory, folded."""
        return _folded(self._directory(package, package.version))

    def learn(self, packages: Iterable[FlaggedPackage]) -> None:
        """Learn which sdist pins each name and version has, before any harvest.

        Every entry the harvest would place counts: one that is not rejected and
        pins its sdist by sha256 with a URL to fetch it from. An entry that is
        skipped later, for any reason, still counts, so where a pin goes depends
        only on the lock entries.
        """
        for package in packages:
            if (
                package.rejected_reason is not None
                or package.sdist_url is None
                or package.sdist_sha256 is None
            ):
                continue
            try:
                key = self._group(package)
            except RuntimeError:
                # choose() raises for this entry again, and it is recorded then.
                continue
            self._pins.setdefault(key, set()).add(package.sdist_sha256)
        self._prefixes = {
            key: _shortest_prefixes(pins)
            for key, pins in self._pins.items()
            if len(pins) > 1
        }

    def pin_count(self, package: FlaggedPackage) -> int:
        """How many sdist pins the lock entries give *package*'s name and version."""
        return max(len(self._pins.get(self._group(package), ())), 1)

    def version_directory(self, package: FlaggedPackage, pin: str) -> str:
        """The version directory of the harvest of *package*, which pins *pin*.

        The plain version when the lock entries pin one sdist for the name and
        version, and ``<version>~<prefix>`` when they pin more than one. This is
        the one place the naming lives.
        """
        prefixes = self._prefixes.get(self._group(package))
        if prefixes is None or pin not in prefixes:
            return package.version
        return f"{package.version}~{prefixes[pin]}"

    def choose(self, package: FlaggedPackage, pin: str) -> Optional[_Placement]:
        """Where the harvest of *package*, which pins *pin*, is written.

        ``version_directory`` names the directory from the lock entries alone. An
        entry whose directory is held has, by that naming, the holder's pin: two
        pins of one name and version get different prefixes, a qualified directory
        splits at its ``~`` into one version and one prefix, and no version holds a
        ``~``. Such an entry is a repeat. It is placed in the held directory, never
        in its own spelling of the path, and ``written`` says whether the holder's
        write completed.

        None only when the directory computed for *pin* is held by a different
        pin, which the naming makes impossible. It is a fail-safe: the caller
        records the entry and writes nothing over the other pin's files.
        """
        component = self.version_directory(package, pin)
        directory = self._directory(package, component)
        placement = _Placement(
            directory,
            pins=self.pin_count(package),
            qualified=component != package.version,
        )
        holder = self._held.get(_folded(directory))
        if holder is None:
            return placement
        if holder.pin != pin:
            return None
        return replace(placement, directory=holder.directory, written=holder.complete)

    def hold(self, writer: _Writer) -> None:
        """Record that *writer*'s harvest is about to be written to its directory.

        Called before the first file is written, so a write that fails part-way
        leaves the directory held. The first harvest to start writing a directory
        holds it.
        """
        self._held.setdefault(_folded(writer.directory), writer)

    def finish(self, writer: _Writer) -> None:
        """Record that *writer*'s harvest was written to its directory in full.

        Every lockfile and then the manifest are in place. The entry that wrote
        the directory in full is the one that holds it: the entry that started
        it, unless that write failed and a repeat of the same pin wrote it in
        full.
        """
        key = _folded(writer.directory)
        held = self._held.get(key)
        if held is None or not held.complete:
            self._held[key] = replace(writer, complete=True)


def _qualified_text(package: FlaggedPackage, pin: str, placement: _Placement) -> str:
    """The warning for an entry written into a pin-qualified directory.

    Constant text, the name and version that passed ``PACKAGE_IDENTIFIER_RE``, a
    count, a lock display, a 12-character pin prefix and the directory built from
    them: nothing a lock entry wrote is echoed.
    """
    return (
        f"sdist harvest of {package.name} {package.version}: the lock entries pin "
        f"{placement.pins} different sdists for this name and version, so the "
        f"entry in {package.lock_display} (pin {pin[:12]}...) was harvested into "
        f"{HARVEST_DIR_NAME}/{placement.directory.parent.name}/"
        f"{placement.directory.name}/ with its own manifest"
    )


def _no_lockfile_cause(ecosystems: List[str]) -> str:
    """The cause recorded for a harvest that holds none of the lockfiles asked for."""
    names = sorted(
        ECOSYSTEM_LOCKFILES[eco] for eco in ecosystems if eco in ECOSYSTEM_LOCKFILES
    )
    return f"its sdist ships no recognized embedded lockfile ({', '.join(names)})"


@dataclass(frozen=True)
class _CachedHarvest:
    """A cache entry that verified, and the lockfiles it serves for this run.

    ``stale`` is None for a current entry. Otherwise the entry was written by a
    different version of the harvest, or for fewer lockfiles than this run asks
    for: it is served only when nothing fresher can be had, and then it is named.
    """

    lockfiles: List[str]
    stale: Optional[_Staleness] = None


@dataclass(frozen=True)
class _StaleUse:
    """A stale cache entry that is served as it was cached, and why."""

    staleness: _Staleness
    cause: str


def _staleness_of(index: Dict[str, object], wanted: Set[str]) -> Optional[_Staleness]:
    """Why a cache entry is not current for a run that asks for *wanted*, or None.

    An entry is current when its index names this code's format and its
    ``looked_for`` is a list of names that holds every basename the run asks for.
    Otherwise it was written by a different version of the harvest, or for fewer
    lockfiles, and is stale. Only basenames of ``ECOSYSTEM_LOCKFILES`` are named.
    """
    if index.get("format") != _CACHE_FORMAT:
        return _STALE_FORMAT
    looked_for = index.get("looked_for")
    looked: Set[str] = set()
    if isinstance(looked_for, list) and all(isinstance(n, str) for n in looked_for):
        looked = set(looked_for)
    missing = wanted - looked
    if not missing:
        return None
    written_for = ", ".join(sorted(looked & set(ECOSYSTEM_LOCKFILES.values())))
    return _Staleness(
        why=(
            f"was written for {written_for or 'no recognized lockfile'} and not for "
            f"{', '.join(sorted(missing))}"
        ),
        offline_cause=_OFFLINE_FEWER_LOCKFILES,
    )


def _stale_text(package: FlaggedPackage, use: _StaleUse) -> str:
    """The warning for a stale cache entry that is served as it was cached.

    Constant text, the name and version that passed ``PACKAGE_IDENTIFIER_RE``, a
    12-character pin prefix, lockfile basenames from ``ECOSYSTEM_LOCKFILES`` and one
    of the harvest's own causes: nothing a lock entry or an archive wrote is echoed.
    """
    return (
        f"sdist harvest of {package.name} {package.version}: the cached harvest of "
        f"its pinned sdist (pin {(package.sdist_sha256 or '')[:12]}...) "
        f"{use.staleness.why}, and is used as it was cached because {use.cause}; a "
        "later online run harvests the sdist again"
    )


class SdistLockHarvesterConverterConfig(ConverterPluginConfigBase):
    """Configuration for the sdist lockfile harvester.

    The feature's OPTIONS live on the syft scanner's options surface
    (``scanners.syft.options.sdist_harvest``), because that is where the
    operator already configures SBOM behavior and where ASH's config trust
    machinery polices who wrote a value. This section only turns the converter
    itself on or off; with the converter on, ``sdist_harvest.enabled`` and
    offline mode decide whether anything is fetched.
    """

    name: Literal["sdist-lock-harvester"] = "sdist-lock-harvester"
    enabled: bool = True


@ash_converter_plugin
class SdistLockHarvester(ConverterPluginBase[SdistLockHarvesterConverterConfig]):
    """Harvests cross-toolchain lockfiles from the sdists the tree's lockfiles pin.

    A resolved Python dependency whose wheels carry a platform tag ships compiled
    native extensions, which can statically link another toolchain's packages
    (polars' Rust crates are the measured case) that nothing in the scanned tree
    describes, so the SBOM silently omits them. Artifacts that carry audit data
    (cargo-auditable binaries, Go buildinfo) are already read by syft's own
    catalogers; this converter covers the packages with NO audit data by fetching
    the HASH-PINNED sdist the project's own ``uv.lock`` resolves -- online mode
    only, verified against the lock's sha256 before anything is extracted -- and
    materializing only its recognized embedded lockfiles
    (``Cargo.lock``, ``go.sum``, ``package-lock.json``) into the converted
    target, under ``sdist-locks/<package>/<version>/``, beside a provenance
    manifest. When the lock entries pin more than one sdist for a package and
    version, each of those sdists is written to
    ``sdist-locks/<package>/<version>~<prefix>/`` instead, with a manifest of its
    own, so every archive is read and no harvest writes over another's files. The
    existing pinned scanners then read
    them in their ordinary converted-target pass: syft indexes the packages into
    the SBOM, and grype and trivy match advisories against them. Offline, or on
    any refused fetch, the affected packages are skipped and recorded as one
    visible ``ash-sbom-harvest-skipped`` fact per cause, never a silent gap; a
    cache in the user-level cache directory -- outside the scanned tree, keyed by
    the sdist's sha256, each file re-verified against its recorded digest before
    it is served -- serves warmed entries without network even offline. An entry
    that an earlier version of the harvest wrote, or that was written for fewer
    lockfiles than a run asks for, is harvested again by an online run; offline,
    or when that does not complete, it is served as it was cached and named in
    one warning.
    """

    display_name = "Sdist lock harvester"
    docs_summary = (
        "Harvests embedded lockfiles from hash-pinned sdists of compiled "
        "dependencies, so the SBOM covers cross-toolchain packages"
    )

    def model_post_init(self, context):
        if self.config is None:
            self.config = SdistLockHarvesterConverterConfig()
        return super().model_post_init(context)

    def validate_plugin_dependencies(self) -> bool:
        """Entirely Python based: tomllib, tarfile and the download utils."""
        self.dependencies_satisfied = True
        return True

    # ------------------------------------------------------------------
    # Input discovery
    # ------------------------------------------------------------------

    def _lockfiles_in_scan_set(self, lockfile_names: List[str]) -> List[str]:
        """Every configured Python lockfile in the scan set, by basename.

        The scan set applies ``.gitignore``/``.ignore`` and this run's output
        directories, the same reading every built-in converter takes.
        """
        workspace_output_dir = getattr(self.context, "workspace_output_dir", None)
        wanted = set(lockfile_names)
        files = scan_set(
            source=self.context.source_dir,
            output=self.context.output_dir,
            honor_ignore_files=honors_ignore_files(self.context.config),
            run_id=getattr(self.context, "run_id", None),
            workspace_output_dir=(
                None if workspace_output_dir is None else str(workspace_output_dir)
            ),
        )
        # scan_set paths come from os.path.join, so on Windows they carry
        # backslashes; ntpath.basename splits on either separator on every
        # platform, so the match does not depend on where the run executes.
        return [f for f in files if ntpath.basename(f) in wanted]

    def _ignore_paths_skipping_harvest(self) -> List[IgnorePathWithReason]:
        return ignore_paths_that_skip_scanning(
            active_ignore_paths(self.context.config.global_settings.ignore_paths),
            ignore_suppressions=getattr(self.context, "ignore_suppressions", False),
        )

    def _ignored_by(
        self, lock_file: str, ignore_paths: List[IgnorePathWithReason]
    ) -> Optional[IgnorePathWithReason]:
        from automated_security_helper.utils.scanned_tree import relative_display

        display = relative_display(lock_file, self.context.source_dir)
        for item in ignore_paths:
            if ignore_path_matches(display, item.path):
                return item
        return None

    def candidate_input_count(self) -> int | None:
        """How many configured lockfiles the harvest would walk; see the base.

        Counted without network: the fetch decision is per package entry, but
        coverage is asked per input file, the same denominator the scan set
        gives the other converters.
        """
        try:
            options = harvest_options_of(getattr(self.context, "config", None))
            if not (options["enabled"] and options["syft_enabled"]):
                return 0
            ignore_paths = self._ignore_paths_skipping_harvest()
            return len(
                [
                    lock
                    for lock in self._lockfiles_in_scan_set(
                        list(cast(Iterable[str], options["lockfiles"]))
                    )
                    if self._ignored_by(lock, ignore_paths) is None
                ]
            )
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Cache
    # ------------------------------------------------------------------

    def _cache_root(self, configured: object) -> Optional[Path]:
        """Where verified harvests are cached, keyed by sdist sha256; None for none.

        The default is the user-level cache directory
        (``sdist_harvest.default_harvest_cache_root``), never a directory under
        the scanned tree or the scan's output directory: the default output
        layout sits INSIDE the scanned tree, where a repository could commit a
        pre-warmed entry and have its own bytes served as a verified harvest.
        An operator may point ``cache_dir`` at a persistent location (a CI
        cache volume); the configured value goes through the same
        operator-trust gate the syft ``config_file`` option uses -- which
        refuses a path inside the scanned tree whoever named it -- and a
        refused value falls back to the default rather than being honored.
        Whatever root results is held to the same line once more below, and
        None (no usable root at all) makes the caller cache in a private
        per-run directory that no repository content can pre-fill.
        """
        root: Optional[Path] = None
        if configured is not None:
            from automated_security_helper.config.operator_only_options import (
                operator_wrote_value,
            )
            from automated_security_helper.config.path_trust import honored_path

            context_config = getattr(self.context, "config", None)
            root = honored_path(
                cast(Union[str, Path], configured),
                source_dir=Path(self.context.source_dir),
                config=context_config,
                key="scanners.syft.options.sdist_harvest.cache_dir",
                operator_written=operator_wrote_value(
                    context_config,
                    "scanner",
                    "syft",
                    ("options", "sdist_harvest", "cache_dir"),
                    configured,
                    config_from_context=self._config_from_context,
                ),
            )
            if root is None:
                ASH_LOGGER.warning(
                    "Configured sdist-harvest cache directory was not used "
                    "(scanners.syft.options.sdist_harvest.cache_dir): it is inside "
                    "the scanned tree, was delivered by an MCP client, or was "
                    "derived from the repository. The cache falls back to the "
                    "user-level default."
                )
        if root is None:
            root = default_harvest_cache_root()
            if root is None:
                ASH_LOGGER.warning(
                    "There is no usable home directory and no absolute "
                    "XDG_CACHE_HOME, so the sdist-harvest cache is a private "
                    "directory of this run alone: warmed entries will not "
                    "persist to the next run."
                )
                return None
        # Belt and suspenders over the two sources above: a cache inside the
        # scanned tree is a way for the repository to serve its own bytes as a
        # verified harvest, so such a root is never used, whoever named it
        # (scanning a directory that encloses the user cache included).
        from automated_security_helper.config.sandbox_grants import (
            UNFINISHED_WALK_REASON,
            in_tree_reason,
        )

        scan_root = (
            getattr(getattr(self.context, "config", None), "_scanned_root", None)
            or self.context.source_dir
        )
        try:
            reason = in_tree_reason(Path(root), Path(scan_root))
        except (OSError, RuntimeError):
            reason = UNFINISHED_WALK_REASON
        if reason is not None:
            ASH_LOGGER.warning(
                f"The sdist-harvest cache directory was not used: {reason}. "
                "The cache is a private directory of this run alone instead."
            )
            return None
        return root

    # ------------------------------------------------------------------
    # Harvest
    # ------------------------------------------------------------------

    def _materialize(
        self,
        package: FlaggedPackage,
        destination: Path,
        cached_dir: Path,
        lockfiles: List[str],
        sources: Dict[Path, str],
    ) -> List[Path]:
        """Copy a package's verified, cached lockfiles into ``destination``.

        Layout: ``<destination>/<lockfile>`` beside ``harvest-manifest.json``,
        where ``destination`` is ``<results>/sdist-locks/<name>/<version>`` or,
        when the lock entries pin more than one sdist for that name and version,
        ``<results>/sdist-locks/<name>/<version>~<prefix>``, one per pin;
        ``_HarvestDirectories`` decides which. The manifest carries the
        provenance the syft scanner stamps onto each harvested component of that
        directory: the package, version and parent purl the lock entry gives, and
        its own sdist URL, sha256 and lockfiles.

        The manifest is written last, and each file replaces its path whole or
        leaves it as it was, so a write that fails part-way leaves the files
        written before it and no manifest from this entry. The stamp reads a
        component's provenance from the manifest in its own directory, so those
        files are still scanned and carry none.
        """
        destination.mkdir(parents=True, exist_ok=True)
        written: List[Path] = []
        for basename in sorted(lockfiles):
            target = destination.joinpath(basename)
            write_bytes_atomically(
                target, cached_dir.joinpath(basename).read_bytes(), root=destination
            )
            written.append(target)
            sources[target] = package.lock_display
        manifest = HarvestManifest(
            package=package.name,
            version=package.version,
            parent_purl=package.parent_purl,
            sdist_url=package.sdist_url or "",
            sdist_sha256=package.sdist_sha256 or "",
            lockfiles=sorted(lockfiles),
        )
        manifest_path = destination.joinpath(HARVEST_MANIFEST_NAME)
        write_text_atomically(
            manifest_path, manifest.to_json() + "\n", "utf-8", root=destination
        )
        written.append(manifest_path)
        sources[manifest_path] = package.lock_display
        return written

    def _cached_lockfiles(
        self, cache_root: Path, package: FlaggedPackage, ecosystems: List[str]
    ) -> Optional[_CachedHarvest]:
        """The cached harvest for a package's pinned sdist, or None on a miss.

        The cache key is the lock's sha256, so an entry can never serve a
        different sdist than the lock pins; the key being the verification is
        what makes a warmed cache usable offline. The KEY authorizes the entry,
        and the digests recorded when the entry was written tie the served
        BYTES to it: every file about to be served is hashed again here, and
        one that does not match -- or an entry recorded without digests -- is
        not served: the entry is evicted and the package reads as a cold miss,
        so tampered or unverifiable cache bytes never reach the converted
        target. Only the basenames the configured ecosystems name, and their
        overflow lockfiles, are served, so narrowing the option narrows a warmed
        cache too.

        An entry that verifies is CURRENT when its index names this code's
        format and lists every basename the run asks for among those it looked
        for. Otherwise it is STALE: an earlier version of the harvest wrote it,
        or it was written for fewer lockfiles. The result says so, and the
        caller decides what a stale entry is worth. A stale entry is never
        evicted for being stale.
        """
        if package.sdist_sha256 is None:
            return None
        entry = confined_path(cache_root, package.sdist_sha256)
        if entry is None:
            return None
        index = entry.joinpath("cached-lockfiles.json")
        if not index.is_file():
            return None
        try:
            cached = json.loads(index.read_text(encoding="utf-8"))
            names = list(cached.get("lockfiles", []))
            digests = cached.get("digests")
        except Exception as error:
            return self._evict_cache_entry(
                cache_root,
                entry,
                f"its index could not be read ({type(error).__name__})",
            )
        if not isinstance(digests, dict):
            return self._evict_cache_entry(
                cache_root, entry, "its index records no content digests"
            )
        from automated_security_helper.utils.download_utils import sha256_file

        wanted = {
            ECOSYSTEM_LOCKFILES[eco] for eco in ecosystems if eco in ECOSYSTEM_LOCKFILES
        }
        served = [
            name
            for name in names
            if name in wanted or overflow_lockfile_basename(name) in wanted
        ]
        for name in served:
            recorded = digests.get(name)
            candidate = confined_path(entry, name)
            try:
                matches = (
                    isinstance(recorded, str)
                    and candidate is not None
                    and candidate.is_file()
                    and sha256_file(candidate).lower() == recorded.lower()
                )
            except OSError:
                matches = False
            if not matches:
                return self._evict_cache_entry(
                    cache_root,
                    entry,
                    f"'{name}' does not match the digest recorded when the "
                    "entry was written",
                )
        return _CachedHarvest(served, _staleness_of(cached, wanted))

    def _evict_cache_entry(self, cache_root: Path, entry: Path, why: str) -> None:
        """Remove a cache entry that cannot be served, so the miss is honest.

        Serving is refused on ANY doubt; eviction then makes the next online
        run re-fetch and re-verify against the lock's pin instead of meeting
        the same unverifiable bytes again. Returns None, the caller's cold-miss
        answer.
        """
        confined = confined_path(cache_root, entry.name)
        if confined is None or confined != Path(entry).resolve():
            ASH_LOGGER.warning(
                "Not evicting a sdist-harvest cache entry that is outside the "
                "cache root; the package reads as a cold cache miss."
            )
            return None
        ASH_LOGGER.warning(
            f"Evicting the sdist-harvest cache entry {entry.name[:12]}...: {why}. "
            "The package reads as a cold cache miss."
        )
        shutil.rmtree(confined, ignore_errors=True)
        return None

    def _fetch_and_harvest(
        self,
        cache_root: Path,
        package: FlaggedPackage,
        ecosystems: List[str],
        max_sdist_bytes: int,
    ) -> List[str]:
        """Download the pinned sdist, verify, harvest, and fill the cache entry.

        The download lands in a private staging directory and is VERIFIED
        against the lock's sha256 before any extraction: ``download_file`` is
        given ``expected_sha256`` and hashes the bytes while they are still in
        its temporary file, so a mismatch raises ``ToolDownloadIntegrityError``
        and leaves nothing on disk for the extractor to open. The transfer is
        bounded on the wire too: ``max_bytes`` aborts it past the configured
        ``max_sdist_mb`` (``DownloadTooLargeError``), so the lock's own size
        claim -- the scanned repository's claim -- cannot buy an unbounded
        download. The verified archive is read for the recognized lockfile
        basenames only and then deleted; the cache keeps the extracted
        lockfiles, keyed by the pin, beside the sha256 of each written file,
        which every later read re-verifies before serving.

        The archive is read into a directory of the staging area, and the cache
        entry is written only once that read has returned: each harvested file
        replaces its path whole, and the index, which names the format and the
        basenames this run looked for, comes last. So a harvest that raises
        leaves an existing entry as it was, and for a cold miss the result is
        the one writing into the entry directly gave.
        """
        if package.sdist_url is None or package.sdist_sha256 is None:
            # _harvest_one skips such a package before calling here; this guard
            # keeps the invariant local instead of trusting the caller.
            raise RuntimeError("a fetch needs the lock's sdist URL and sha256 pin")
        wanted = [
            ECOSYSTEM_LOCKFILES[eco] for eco in ecosystems if eco in ECOSYSTEM_LOCKFILES
        ]
        confined_entry = confined_path(cache_root, package.sdist_sha256)
        if confined_entry is None:
            raise RuntimeError("the cache entry is outside the cache root")
        entry = confined_entry
        entry.mkdir(parents=True, exist_ok=True)
        digests: Dict[str, str] = {}
        with tempfile.TemporaryDirectory(
            prefix="ash-sdist-harvest-", dir=cache_root
        ) as staging:
            # Hash verified before any extraction: expected_sha256 is the lock's
            # pin, and a mismatch raises with the staged file already removed.
            archive = download_file(
                package.sdist_url,
                Path(staging),
                expected_sha256=package.sdist_sha256,
                max_bytes=max_sdist_bytes,
            )
            fresh = Path(staging).joinpath("harvest")
            harvested = harvest_lockfiles_from_sdist(archive, wanted, fresh)
            for name in harvested:
                data = fresh.joinpath(name).read_bytes()
                write_bytes_atomically(entry.joinpath(name), data, root=entry)
                digests[name] = hashlib.sha256(data).hexdigest()
        # Replaced whole, so a concurrent scan reading this entry sees the old
        # index or the new one, never a truncated file it would evict as torn.
        write_text_atomically(
            entry.joinpath("cached-lockfiles.json"),
            json.dumps(
                {
                    "sha256": package.sdist_sha256,
                    "format": _CACHE_FORMAT,
                    "looked_for": sorted(set(wanted)),
                    "lockfiles": harvested,
                    "digests": digests,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return harvested

    def _refresh(
        self,
        cache_root: Path,
        package: FlaggedPackage,
        ecosystems: List[str],
        max_sdist_bytes: int,
    ) -> Tuple[Optional[List[str]], str]:
        """Fetch and harvest the pinned sdist: its lockfiles, or why it did not finish.

        Returns the basenames the harvest holds, an empty list when the sdist
        ships none of them, with an empty cause. When the fetch does not
        complete it returns None and the cause, in the words a skip record uses:
        the size claim is over the bound, the transfer was aborted at the bound,
        the bytes did not match the pin, the URL is not https, the fetch failed,
        or the harvest raised (the type of the error only, never its text). A
        caller that holds a stale cache entry serves it when this does not
        complete; any other caller records the cause.
        """
        if package.sdist_size is not None and package.sdist_size > max_sdist_bytes:
            return None, _CAUSE_SIZE_CLAIM
        from automated_security_helper.core.exceptions import (
            DownloadTooLargeError,
            ToolDownloadIntegrityError,
        )

        try:
            harvested = self._fetch_and_harvest(
                cache_root, package, ecosystems, max_sdist_bytes
            )
        except DownloadTooLargeError:
            # The size-claim check above reads the LOCK's claim; this one read
            # the wire. The transfer was aborted at the bound, so a lying claim
            # cannot buy an unbounded download, and nothing was extracted.
            return None, _CAUSE_SIZE_ON_THE_WIRE
        except ToolDownloadIntegrityError:
            # The lock pins the digest the fetch was verified against; a
            # mismatch means the index served different bytes than the project
            # resolved, and nothing was extracted or cached.
            return None, _CAUSE_NOT_THE_PIN
        except ValueError:
            return None, _CAUSE_NOT_HTTPS
        except OSError as error:
            return None, f"the fetch failed ({type(error).__name__})"
        except Exception as error:
            # The type only: an error's text can quote a URL the configuration
            # read from the environment.
            return None, f"the harvest raised {type(error).__name__}"
        return harvested, ""

    # ------------------------------------------------------------------
    # The convert() contract
    # ------------------------------------------------------------------

    def convert(self) -> List[Path]:
        """Harvest embedded lockfiles for every flagged package; see the class.

        Returns the files written under the converted target. Skips are grouped
        into one ``ash-sbom-harvest-skipped`` record per cause, each naming the
        packages it covers, so an SBOM's incompleteness is a visible fact and
        one cause does not scatter into a record per lockfile.

        Every lock file is read and parsed first, and only then are the flagged
        packages harvested, in the order they were read, so the directory of a
        pin is named from all the lock entries and never from what happened to
        another entry or from the order the lock files were walked in. A name and
        version whose lock entries pin more than one sdist is harvested into one
        directory per pin, and each of those harvests is named in one warning. An
        entry is recorded as skipped when its directory is held by a different
        pin, which that naming makes impossible.
        """
        options = harvest_options_of(getattr(self.context, "config", None))
        if not options["enabled"]:
            ASH_LOGGER.debug(
                "sdist lockfile harvest is disabled "
                "(scanners.syft.options.sdist_harvest.enabled)"
            )
            return []
        if not options["syft_enabled"]:
            ASH_LOGGER.debug(
                "sdist lockfile harvest is skipped: the syft scanner is disabled, "
                "and the harvest exists to complete the SBOM it produces"
            )
            return []
        lockfile_names = list(cast(Iterable[str], options["lockfiles"]))
        lock_files = self._lockfiles_in_scan_set(lockfile_names)
        if not lock_files:
            ASH_LOGGER.debug(
                f"No {', '.join(lockfile_names) or 'configured'} lockfiles in "
                f"{self.context.source_dir}; nothing to harvest"
            )
            return []

        ecosystems = list(cast(Iterable[str], options["ecosystems"]))
        max_sdist_bytes = (
            int(cast(Union[int, str], options["max_sdist_mb"])) * 1024 * 1024
        )
        offline = is_offline_mode() or bool(options["syft_offline"])
        cache_root = self._cache_root(options["cache_dir"])
        run_private_cache: Optional[tempfile.TemporaryDirectory] = None
        if cache_root is None:
            # No usable persistent root (_cache_root said why): cache in a
            # private directory of this run alone, which no repository content
            # can pre-fill, and remove it with the run.
            run_private_cache = tempfile.TemporaryDirectory(prefix="ash-sdist-harvest-")
            cache_root = Path(run_private_cache.name)
        ignore_paths = self._ignore_paths_skipping_harvest()

        self.results_dir.mkdir(parents=True, exist_ok=True)
        results: List[Path] = []
        sources: Dict[Path, str] = {}
        # The harvest directories of this run: named from all the lock entries
        # once they are read, and holding the sdist pin each one was written for.
        directories = _HarvestDirectories(self.results_dir.joinpath(HARVEST_DIR_NAME))
        # cause -> [(lock display, "name version (sha prefix)"), ...]; one
        # grouped record per cause below.
        skips: Dict[str, List[Tuple[str, str]]] = {}

        def skip(package: FlaggedPackage, cause: str) -> None:
            prefix = (
                (package.sdist_sha256 or "")[:12] + "..."
                if package.sdist_sha256
                else "no sdist sha256 pin"
            )
            skips.setdefault(cause, []).append(
                (package.lock_display, f"{package.name} {package.version} ({prefix})")
            )

        try:
            # First pass: read and parse every lock file, with the steps and the
            # records each lock file has always had, keeping its flagged packages
            # in the order the lock files were walked. Nothing is harvested until
            # every lock file is read, so the directories can be named from all
            # the lock entries. A lock file that cannot be checked, read or parsed
            # is recorded as a failed input, and the walk goes on with the next one.
            flagged_by_lock: List[List[FlaggedPackage]] = []
            for lock_file in lock_files:
                from automated_security_helper.utils.scanned_tree import (
                    relative_display,
                )

                display = relative_display(lock_file, self.context.source_dir)
                try:
                    # The ignore match is first. It reads no file, while the
                    # directory check can raise for a lock file the operator told
                    # ASH to skip (before Python 3.13, PermissionError for a file
                    # below a directory the user may list and may not search).
                    ignored_by = self._ignored_by(lock_file, ignore_paths)
                    if ignored_by is not None:
                        ASH_LOGGER.debug(
                            f"Skipping harvest of ignored path: {lock_file} due to "
                            f"global ignore_path '{ignored_by.path}' with reason "
                            f"'{ignored_by.reason}'",
                            extra=NO_MARKUP,
                        )
                        continue
                    if Path(lock_file).is_dir():
                        continue
                    handle = self.open_source_file(lock_file)
                    with handle:
                        lock_bytes = handle.read()
                    try:
                        flagged = flagged_packages_in_uv_lock(lock_bytes, display)
                    except ValueError as error:
                        self.record_failed_input(lock_file, str(error), kind="input")
                        continue
                except TreeInputRefused as refused:
                    self.record_refused_input(refused)
                    continue
                except Exception as error:
                    # Anything else one lock file raises (a path the user cannot
                    # search, a file the user cannot read, a document the TOML
                    # parser gives up on) leaves out that lock file only.
                    # Exception, not BaseException: a request to stop the run
                    # still stops it. The record names the type only, as a failed
                    # harvest does: an error's text can quote the file or its path.
                    self.record_failed_input(
                        lock_file,
                        f"{display} could not be read or parsed "
                        f"({type(error).__name__}), so its packages are left out "
                        "of the sdist harvest",
                        kind="input",
                    )
                    continue
                if not flagged:
                    ASH_LOGGER.debug(
                        f"{display}: no resolved package names a platform wheel; "
                        "nothing to harvest",
                        extra=NO_MARKUP,
                    )
                    continue
                flagged_by_lock.append(flagged)
            directories.learn(chain.from_iterable(flagged_by_lock))
            # Second pass: harvest the packages in the order they were read.
            for flagged in flagged_by_lock:
                for package in flagged:
                    try:
                        self._harvest_one(
                            package,
                            cache_root=cache_root,
                            ecosystems=ecosystems,
                            max_sdist_bytes=max_sdist_bytes,
                            offline=offline,
                            results=results,
                            sources=sources,
                            directories=directories,
                            skip=skip,
                        )
                    except Exception as error:
                        # The type only: a fetch error's text can quote a URL the
                        # configuration read from the environment, and a skip's
                        # reason is recorded without it.
                        skip(package, f"the harvest raised {type(error).__name__}")
        finally:
            if run_private_cache is not None:
                run_private_cache.cleanup()

        for cause, entries in sorted(skips.items()):
            locks = list(dict.fromkeys(lock for lock, _detail in entries))
            if len(locks) == 1:
                named = ", ".join(detail for _lock, detail in entries)
            else:
                # Skips from several lockfiles share one cause: say which
                # lockfile each package is in, not only the first one.
                named = "; ".join(
                    f"{lock}: "
                    + ", ".join(detail for owner, detail in entries if owner == lock)
                    for lock in locks
                )
            self.record_refused_input(
                TreeInputRefused(
                    path=locks[0],
                    reason=(
                        f"{HARVEST_SKIPPED_RULE}: {cause}; the SBOM does not "
                        f"cover the embedded lockfiles of: {named}"
                    ),
                )
            )

        if sources:
            record_converted_sources(self.results_dir, self.context.work_dir, sources)
        return results

    def _harvest_one(
        self,
        package: FlaggedPackage,
        *,
        cache_root: Path,
        ecosystems: List[str],
        max_sdist_bytes: int,
        offline: bool,
        results: List[Path],
        sources: Dict[Path, str],
        directories: _HarvestDirectories,
        skip: Callable[[FlaggedPackage, str], None],
    ) -> None:
        """Harvest one flagged package, or record why it was skipped.

        The directory a harvest is written to is chosen once, before the cache is
        read or anything is fetched, from the pins the lock entries give the name
        and version: a cache hit and a fetch place a pin the same way. Nothing is
        read or fetched for a repeat of a pin whose directory is already written in
        full, and nothing is fetched for an entry whose directory a different pin
        holds.

        A cache entry that is current is the harvest, offline or not. A stale one
        (see ``_cached_lockfiles``) is harvested again by an online run. Offline it
        is the only copy there is: it is served as it was cached and named in one
        warning, or, when it serves no lockfile, the record says what it was
        written for. When the online refresh does not complete (the size claim, any
        cause the fetch is skipped for, or an error), a stale entry that still
        verifies and serves a lockfile is served as it was cached and named with
        that cause; otherwise the cause is the record.
        """
        if package.rejected_reason is not None:
            skip(package, package.rejected_reason)
            return
        if package.sdist_url is None or package.sdist_sha256 is None:
            skip(
                package,
                "its lock entry pins no sdist by sha256, so no fetch is authorized",
            )
            return
        pin = package.sdist_sha256
        placement = directories.choose(package, pin)
        if placement is None:
            skip(package, _NO_FREE_DIRECTORY)
            return
        if placement.written:
            # A repeat of a pin whose archive is already in this directory in
            # full: there is nothing to read, fetch, record or name.
            return

        def serve(lockfiles: List[str], stale_use: Optional[_StaleUse] = None) -> None:
            self._write_harvest(
                package,
                pin,
                placement,
                lockfiles,
                cache_root=cache_root,
                directories=directories,
                results=results,
                sources=sources,
                stale_use=stale_use,
            )

        cached = self._cached_lockfiles(cache_root, package, ecosystems)
        stale = None if cached is None else cached.stale
        if cached is not None and stale is None:
            if cached.lockfiles:
                serve(cached.lockfiles)
            else:
                skip(package, _no_lockfile_cause(ecosystems))
            return
        if offline:
            if cached is None or stale is None:
                skip(package, _CAUSE_OFFLINE_NO_ENTRY)
            elif cached.lockfiles:
                serve(cached.lockfiles, _StaleUse(stale, _CAUSE_OFFLINE))
            else:
                skip(package, stale.offline_cause)
            return
        harvested, cause = self._refresh(
            cache_root, package, ecosystems, max_sdist_bytes
        )
        if harvested is not None:
            if harvested:
                serve(harvested)
            else:
                skip(package, _no_lockfile_cause(ecosystems))
            return
        # The refresh did not complete and the entry was not replaced. A stale
        # entry that still verifies is served as it was cached: a fetch that does
        # not complete is no reason to harvest less than the cache held.
        again = None
        if stale is not None:
            again = self._cached_lockfiles(cache_root, package, ecosystems)
        if again is None or not again.lockfiles:
            skip(package, cause)
        elif again.stale is None:
            serve(again.lockfiles)
        else:
            serve(again.lockfiles, _StaleUse(again.stale, cause))

    def _write_harvest(
        self,
        package: FlaggedPackage,
        pin: str,
        placement: _Placement,
        lockfiles: List[str],
        *,
        cache_root: Path,
        directories: _HarvestDirectories,
        results: List[Path],
        sources: Dict[Path, str],
        stale_use: Optional[_StaleUse] = None,
    ) -> None:
        """Write a package's harvest where it was placed, and name what needs it.

        The directory is held before the first file is written, so a write that
        fails part-way leaves it held, and the error goes on to be recorded for
        this entry. It is marked complete once the manifest, written last, is in
        place. A harvest written into a pin-qualified directory is named in one
        warning once its write has completed, so a write that fails is named by
        its own skip record alone. A harvest served from a stale cache entry
        (``stale_use``) is named in one warning too, with the cause no fresher
        harvest was had.
        """
        directory = placement.directory
        entry = self._confined_entry(cache_root, package)
        writer = _Writer(package, pin, directory)
        directories.hold(writer)
        results.extend(self._materialize(package, directory, entry, lockfiles, sources))
        directories.finish(writer)
        if placement.qualified:
            ASH_LOGGER.warning(
                shown_on_one_line(_qualified_text(package, pin, placement)),
                extra=NO_MARKUP,
            )
        if stale_use is not None:
            ASH_LOGGER.warning(
                shown_on_one_line(_stale_text(package, stale_use)), extra=NO_MARKUP
            )

    @staticmethod
    def _confined_entry(cache_root: Path, package: FlaggedPackage) -> Path:
        """The package's cache entry directory, confined to the cache root."""
        entry = confined_path(cache_root, package.sdist_sha256 or "")
        if entry is None:
            raise RuntimeError("the cache entry is outside the cache root")
        return entry
