"""The scanner collector: the scanners matrix, the target kinds and offline behavior.

Three families come out of this module, each built from the code and its registers:

* ``scanners``: one row per scanner manifest. It says how the scanner loads, how its
  tool reaches a machine, whether Homebrew, Nix and the container image carry it, which
  programs and prerequisites it needs, whether the docs job installs it, where it runs
  and which C library its Linux downloads link.
* ``target-kinds``: one row per kind of scan target, with the scanners that scan it, or
  the reason no scanner does.
* ``offline-behavior``: one row per scanner manifest, with what an offline run does, what
  the scanner reaches the network for and the content database it reads.

The manifests are the one list of scanners (a name, a tier, whether the scanner's module
loads on its own, which module to list when it does not), so no list of scanners is
written here: a scanner admitted with a manifest and the two facet declarations every
scanner class carries has a row in the scanners and offline tables the next time the
generator runs, and a scanner that is promoted from alpha moves to the supported rows the
same way.

What each cell of the scanners matrix is read from
--------------------------------------------------
* Tier, "Loads on its own" and "Module to list": the manifest. A deprecated scanner
  names the scanner that supersedes it, and a manifest that names none, or one that has
  no manifest of its own, is refused.
* "Install methods": the install route the route reader gives the scanner, as a word
  (``ROUTE_WORDS``), never as a command. A route is what the plugin declares, so a
  scanner whose plugin declares install commands has one whatever kind of runtime it
  has. This module takes the route from the route reader alone and never reads or
  classifies by the runtime kind.
* "Managed by dependencies install": whether the route is one the dependencies install
  command sets up before a scan (``MANAGED_ROUTES``: the pinned release ASH downloads and
  the install commands a plugin declares). It is read from the route and not from a built
  scanner, so it does not depend on the machine that renders the page. The set is the one
  the CI guides' install lines name, and a unit test holds it to the freshness checks'
  pinned list and to what each plugin's own install table declares.
* Homebrew and Nix: the install package register. A row for the tool is ``yes``, a row
  marked as a hint is ``hint only``, a tool the register lists with no row for that
  package manager is ``no``, and a tool the register does not list is ``not declared``.
* "Container image": the image row of the operational facets, ``in image`` or ``not in
  image`` with the reason the row gives.
* "External programs" and "Prerequisites": the runtime row and the prerequisites row of
  the operational facets.
* "Docs-examples install": the alpha doctest install plan, which says for each alpha
  scanner whether the docs job installs it, exempts it with a reason, holds it for a
  maintainer decision or has nothing to install. Every other scanner reads ``not in the
  install plan``.
* The six platform columns, one per ``PLATFORMS_ALL`` pair, hold the first reading that
  applies (see ``os_state``): the scanner's own refusal of that operating system, then
  whether the facets name a download for that pair, then the scanner's ``enabled``
  setting for that operating system, then the facets' provisionable pairs. The refusal
  is read through ``platform_refusal`` on the scanner's class, and the ``enabled``
  setting through ``platform_defaults``, which evaluates the class's own default
  expression once per operating system, so none of it depends on the machine that
  renders the page.
* "Linux x86-64 libc" and "Linux arm64 libc": the linkage recorded on the scanner's
  pinned Linux download of that CPU (``static``, ``glibc``, ``musl`` or ``unread``). A
  scanner whose tool ASH does not download is not measured, and a download the pinned
  release has no Linux build of reads no asset.
* "Operating systems" (README view only): the six platform cells, grouped.

The target kinds and offline families
-------------------------------------
A target kind is a row for every ``TargetKind`` the register has. A scanner is listed
under a kind when its targets row lists it, and a kind no scanner is wired for says so
with the reason the register gives. A kind that is neither claimed nor listed as
unclaimed, or both, is refused. The offline family states each scanner's offline outcome,
what it reaches the network for, how the content can be fetched ahead of time, the
network its sandbox declaration asks for and the content database it reads, each from a
typed field of the register; no free-text reason is copied.

Neither family has a second source or a destination yet: a family is rendered only when
a page or a block of the destination registry names it.

Where the data comes from, in one place
---------------------------------------
``read_scanner_inputs`` reads the world once and builds ``ScannerInput`` rows; the rest
of the module is pure functions of those rows, so a unit test plants any input it likes
and the page for a real tree is the same function over real inputs. ASH is imported only
inside the readers and the second source, never at module level, so loading this file
costs nothing and a unit test of the pure parts needs no ASH.

A limit: a scanner class that declares no operational facets, or that no plugin package
registers, is refused rather than shown with a guessed cell. So is a class the support
register cannot be asked about, because a platform refusal on the page is always a row
of that register, read for the class and the operating system.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib.util
import os
import re
import sys
import types
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from _support_model import (
    DOCS,
    NAME,
    OS_NAMES,
    README,
    STATE,
    VALUE,
    CollectContext,
    Column,
    Matrix,
    ModelError,
    Row,
    SecondSource,
    platform_refusal,
    state_problem,
)

MATRIX_NAME = "scanners"
TARGET_KINDS_NAME = "target-kinds"
OFFLINE_NAME = "offline-behavior"

#: The tiers a manifest can carry, with the position each takes in the table:
#: supported scanners first, then the ones being retired, then the alpha ones.
TIER_ORDER = {"supported": 0, "deprecated": 1, "alpha": 2}

#: How the note for ``loads only when its module is listed`` words a scanner of each
#: tier. The manifest model keeps maturity (the tier) apart from loading
#: (``default_enabled``): a maintained scanner that is opt-in is ``supported``, and
#: calling it alpha would misstate its maturity. So an alpha scanner keeps the alpha
#: wording, and a scanner of any other tier is described as opt-in.
LOADING_WORDING = {"supported": "opt-in", "deprecated": "opt-in", "alpha": "alpha"}

#: How a scanner's tool reaches the machine, by install route (the ``Route`` values of
#: the route reader). A route is a word and never a command.
ROUTE_WORDS = {
    "release_asset": "pinned binary that ASH downloads",
    "uv_tool": "Python tool run with uv",
    "ash_environment": "PyPI package",
    "declared_commands": "install commands the plugin declares",
    "in_process": "built into ASH",
    "none": "you install it yourself",
}

#: The routes whose tool the dependencies install command sets up before a scan: the
#: pinned release ASH downloads, and the install commands a plugin declares. Every other
#: tool comes another way: ASH runs a Python tool with uv, a package sits in ASH's own
#: environment, the scanner is part of ASH, or the user installs it. This is the set the
#: CI guides' install lines name (``MANAGED_TOOLS_PINNED`` in the freshness checks, and
#: ``MANAGED_TOOL_EXTRAS`` and ``NOT_MANAGED`` in the plugin data generator), read from
#: the route so that it is the same on every machine; a unit test holds the three to each
#: other and to the install table each plugin declares.
MANAGED_ROUTES = frozenset({"release_asset", "declared_commands"})

#: What a scanner needs the scanned project to hold or the host to provide, by
#: ``Prerequisite`` value.
PREREQUISITE_WORDS = {
    "none": "none",
    "lockfile": "lockfile",
    "manifest": "manifest",
    "template": "template",
    "git_checkout": "git checkout",
    "auth_token": "auth token",
    "node_runtime": "Node.js runtime",
}

#: What an offline run does, by ``OfflineOutcome`` value.
OFFLINE_WORDS = {
    "unchanged": "unchanged",
    "degraded": "degraded",
    "not_run": "does not run",
}

#: What the scanner reaches the network for, by ``FetchKind`` value.
FETCH_KIND_WORDS = {
    "none": "none",
    "tool_updates_only": "tool updates only",
    "content_fetch": "content fetch",
    "service_upload": "source upload to a service",
}

#: What a content fetch or an upload moves, by ``Fetched`` value.
FETCHED_WORDS = {
    "ruleset_registry": "ruleset registry",
    "vuln_db": "vulnerability database",
    "checks_bundle": "checks bundle",
    "advisory_feed": "advisory feed",
    "package_metadata": "package metadata",
    "package_downloads": "package downloads",
    "platform_policies": "platform policies",
    "module_sources": "module sources",
    "issuer_verification": "issuer verification",
    "source_upload": "source upload",
    "image_digest": "image digest",
}

#: How fetched content can be obtained before an offline scan, by ``Prefetch`` value.
PREFETCH_WORDS = {
    "image_build": "image build",
    "content_db_refresh": "database refresh",
    "ci_cache": "CI cache",
}

#: The network a scanner's sandbox declaration asks for, by ``SandboxNetwork`` value.
SANDBOX_WORDS = {
    "none": "none",
    "online": "online only",
    "verifying": "operator grant",
}

#: One platform column per ``PLATFORMS_ALL`` pair, Linux first. Each row is the pair,
#: the column key, the column header, the operating system as ``platform.system()``
#: names it, and the family and CPU words the README summary uses.
PLATFORM_COLUMNS = (
    ("linux/amd64", "linux_x86_64", "Linux x86-64", "Linux", "Linux", "x86-64"),
    ("linux/arm64", "linux_arm64", "Linux arm64", "Linux", "Linux", "arm64"),
    ("darwin/amd64", "macos_intel", "macOS Intel", "Darwin", "macOS", "Intel"),
    (
        "darwin/arm64",
        "macos_apple_silicon",
        "macOS Apple silicon",
        "Darwin",
        "macOS",
        "Apple silicon",
    ),
    (
        "windows/amd64",
        "windows_x86_64",
        "Windows x86-64",
        "Windows",
        "Windows",
        "x86-64",
    ),
    ("windows/arm64", "windows_arm64", "Windows arm64", "Windows", "Windows", "arm64"),
)

#: One libc column per Linux pair of ``PLATFORM_COLUMNS``: the pair, the column key,
#: the column header and the CPU word the column's source sentence uses.
LIBC_COLUMNS = (
    ("linux/amd64", "libc_x86_64", "Linux x86-64 libc", "x86-64"),
    ("linux/arm64", "libc_arm64", "Linux arm64 libc", "arm64"),
)

#: What a reader calls each operating system: the config reference in a per-platform
#: default, and the source sentence of each platform column.
_CONFIG_LABELS = {"Linux": "Linux", "Darwin": "macOS", "Windows": "Windows"}

YES = "yes"
NO = "no"
NONE = "none"
LOADS = YES
LOADS_WHEN_LISTED = "loads only when its module is listed"
BUILT_IN = "built in"
NOT_MEASURED = "not measured"
NO_ASSET = "no asset"
NOT_DECLARED = "not declared"
HINT_ONLY = "hint only"
IN_IMAGE = "in image"
NOT_IN_IMAGE = "not in image: "

#: The cell of the doctest column for each class of the plan, and for a scanner the plan
#: does not cover. A held scanner's reason is never printed.
DOCTEST_INSTALLED = "installed in docs-examples"
DOCTEST_EXEMPT = "exempt: "
DOCTEST_HELD = "held for a maintainer decision"
DOCTEST_NOTHING = "nothing to install"
DOCTEST_NOT_PLANNED = "not in the install plan"

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})
_README_ONLY = frozenset({README})


def _words(table: Mapping[str, str]) -> str:
    """The words of ``table`` as one pattern of alternatives, each written literally."""
    return "|".join(re.escape(word) for word in sorted(set(table.values())))


def _list_of(table: Mapping[str, str], *, empty: str | None) -> str:
    """The pattern of a comma list of the words of ``table``, or of ``empty``."""
    alternatives = _words(table)
    listed = rf"(?:{alternatives})(?:, (?:{alternatives}))*"
    return listed if empty is None else rf"{re.escape(empty)}|{listed}"


_TIER_PATTERN = r"supported|alpha|deprecated, superseded by `[a-z0-9][a-z0-9-]*`"
_MODULE_PATTERN = r"built in|`[A-Za-z0-9_.]+`"
_ROUTE_PATTERN = _words(ROUTE_WORDS)
_PROGRAM = r"`[A-Za-z0-9._+-]+`"
_PROGRAMS_PATTERN = rf"none|{_PROGRAM}(?:, {_PROGRAM})*"
_PREREQUISITES_PATTERN = _list_of(PREREQUISITE_WORDS, empty=None)
_DOCTEST_PATTERN = "|".join(
    (
        re.escape(DOCTEST_INSTALLED),
        rf"{re.escape(DOCTEST_EXEMPT)}\S.*",
        re.escape(DOCTEST_HELD),
        re.escape(DOCTEST_NOTHING),
        re.escape(DOCTEST_NOT_PLANNED),
    )
)
_SUMMARY_PATTERN = r"(?:Linux|macOS|Windows).+"
_KIND_SCANNER = r"`[a-z0-9][a-z0-9-]*`"
_KIND_SCANNERS_PATTERN = rf"none: \S.*|{_KIND_SCANNER}(?:, {_KIND_SCANNER})*"
_DATABASE = r"`[a-z0-9][a-z0-9-]*` \(\d+ (?:hours?|days?)\)"
_DATABASES_PATTERN = rf"none|{_DATABASE}(?:, {_DATABASE})*"


def _platform_column(pair: str, key: str, header: str, os_name: str) -> Column:
    # The register and the rows key a system by the word ``platform.system()`` returns
    # (Darwin). A reader sees the word the page uses everywhere else (macOS).
    label = _CONFIG_LABELS[os_name]
    return Column(
        key=key,
        header=header,
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            f"The scanner's own refusal of {label}, then whether the facets name a "
            f"download for {pair}, then the scanner's enabled setting on {label}, "
            "then the facets' provisionable platforms. The first that applies is "
            "shown."
        ),
    )


def _libc_column(key: str, header: str, cpu: str) -> Column:
    return Column(
        key=key,
        header=header,
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            f"The linkage recorded on the scanner's pinned Linux {cpu} download: "
            "static, glibc, musl or unread. A scanner whose tool ASH does not download "
            f"is not measured, and a tool whose pinned release has no Linux {cpu} build "
            "reads no asset."
        ),
    )


COLUMNS = (
    Column(
        key="scanner",
        header="Scanner",
        views=_BOTH,
        kind=NAME,
        source="The name in the scanner's manifest, which is its name in the config.",
    ),
    Column(
        key="tier",
        header="Tier",
        views=_BOTH,
        kind=VALUE,
        pattern=_TIER_PATTERN,
        source=(
            "The tier in the manifest. A deprecated scanner names the scanner that "
            "supersedes it."
        ),
    ),
    Column(
        key="loads",
        header="Loads on its own",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The manifest: whether the scanner's module loads without being listed "
            "in ash_plugin_modules."
        ),
    ),
    Column(
        key="module",
        header="Module to list",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_MODULE_PATTERN,
        source=(
            "The manifest's plugin module, which ash_plugin_modules names to load a "
            "scanner that does not load on its own; a scanner that loads on its own is "
            "built in."
        ),
    ),
    Column(
        key="install",
        header="Install methods",
        views=_BOTH,
        kind=VALUE,
        pattern=_ROUTE_PATTERN,
        source=(
            "The route ASH installs the scanner's tool by, as its plugin and its "
            "operational facets declare it: a pinned release ASH downloads, a Python "
            "tool run with uv, a PyPI package, install commands the plugin declares, "
            "built into ASH, or none, which means you install the tool yourself. It is "
            "what the plugin declares, not how the tool runs."
        ),
    ),
    Column(
        key="managed",
        header="Managed by dependencies install",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "Whether the dependencies install command sets up the scanner's tool: the "
            "route is a pinned release ASH downloads, or install commands the plugin "
            "declares. A tool that comes another way says no."
        ),
    ),
    Column(
        key="homebrew",
        header="Homebrew",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The install package register: whether it has a Homebrew package row for "
            "the scanner's tool."
        ),
    ),
    Column(
        key="nix",
        header="Nix",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The install package register: whether it has a Nix row for the "
            "scanner's tool."
        ),
    ),
    Column(
        key="image",
        header="Container image",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The scanner's image row in the operational facets: in image, or not in "
            "image with the reason the row gives."
        ),
    ),
    Column(
        key="programs",
        header="External programs",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_PROGRAMS_PATTERN,
        source=(
            "The external programs the scanner's runtime row says it needs on the "
            "host besides its tool."
        ),
    ),
    Column(
        key="prerequisites",
        header="Prerequisites",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_PREREQUISITES_PATTERN,
        source=(
            "The scanner's prerequisites row: what the scanned project must hold or "
            "the host must provide."
        ),
    ),
    Column(
        key="doctest",
        header="Docs-examples install",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_DOCTEST_PATTERN,
        source=(
            "The alpha doctest install plan: whether the docs job installs the "
            "scanner, exempts it with a reason, holds it for a maintainer decision or "
            "has nothing to install. The plan covers alpha scanners only, so every "
            "other row says it is not in the install plan."
        ),
    ),
    *(
        _platform_column(pair, key, header, os_name)
        for pair, key, header, os_name, _family, _cpu in PLATFORM_COLUMNS
    ),
    *(_libc_column(key, header, cpu) for _pair, key, header, cpu in LIBC_COLUMNS),
    Column(
        key="os_summary",
        header="Operating systems",
        views=_README_ONLY,
        kind=VALUE,
        pattern=_SUMMARY_PATTERN,
        source="The six platform cells, with equal cells grouped.",
    ),
)

INTRO = (
    "One row for every scanner manifest: supported scanners first, then deprecated "
    "ones, then alpha ones, each group by name. A scanner that loads on its own needs "
    "no entry in `ash_plugin_modules`, and any other scanner loads only when that "
    "setting lists its module. A platform cell can still read `off by default` for a "
    "scanner that loads on its own: its configuration turns the scanner off on that "
    "operating system until you enable it. The install columns say how the scanner's "
    "tool reaches a machine and where it is offered, the platform columns say what "
    "ASH declares about running the scanner on each operating system and CPU, and "
    "the libc columns say which C library the downloaded Linux build links."
)

#: What each phrase of a state column means, in the order the notes list them. A phrase
#: a row uses with no entry here is refused, so the notes explain every phrase shown.
#: The entry for ``loads only when its module is listed`` is the opt-in wording, which
#: is true of a scanner of any tier; ``_loading_note`` swaps in the alpha wording when
#: every scanner that carries the phrase is alpha.
_PHRASE_NOTES = {
    YES: (
        "the fact in the column heading holds: the scanner's module loads on every "
        "scan, the dependencies install command sets up its tool, or the install "
        "package register has a package for its tool in that package manager."
    ),
    NO: (
        "the fact in the column heading does not hold. A scanner whose tool comes "
        "another way (run with uv, a package in ASH's own environment, part of ASH, or "
        "yours to install) is not managed by the dependencies install command. In a "
        "package manager column, the install package register lists the tool and "
        "declares no package for that package manager."
    ),
    LOADS_WHEN_LISTED: (
        "the scanner is opt-in: a scan loads its module only when "
        "`ash_plugin_modules` names the module shown under Module to list."
    ),
    "provisioned": (
        "ASH downloads a pinned release of the scanner's tool built for this "
        "operating system and CPU."
    ),
    NO_ASSET: (
        "ASH downloads this scanner's tool, and the pinned release has no build for "
        "this operating system and CPU."
    ),
    "refused: <reason>": (
        "the scanner itself states that it cannot run on this operating system, in "
        "the words shown."
    ),
    "off by default": (
        "the scanner's configuration turns it off on this operating system until you "
        "enable it."
    ),
    "package-defined (not declared)": (
        "ASH provisions no download for this scanner, so where it runs is where the "
        "package or tool it uses runs, and ASH declares no list of those platforms."
    ),
    HINT_ONLY: (
        "the register names a package for the tool in this package manager as a "
        "hint, and ASH installs nothing from it."
    ),
    NOT_DECLARED: (
        "the register has no row for the scanner's tool, so the table does not say "
        "whether the package manager carries it."
    ),
    IN_IMAGE: "the container image carries the scanner.",
    "not in image: <reason>": (
        "the container image does not carry the scanner, for the reason shown."
    ),
    "static": (
        "the downloaded Linux build needs no C library from the host, so it runs on "
        "glibc and musl hosts alike."
    ),
    "glibc": "the downloaded Linux build needs the glibc C library on the host.",
    "musl": "the downloaded Linux build needs the musl C library on the host.",
    "unread": (
        "nothing has measured which C library the downloaded Linux build links "
        "against, so the table does not guess it."
    ),
    NOT_MEASURED: (
        "ASH downloads no pinned build of the scanner's tool, so there is no Linux "
        "build whose C library could be measured."
    ),
}

#: The notes a target kinds table words for itself, because its ``yes`` and ``no`` are
#: about a kind of target and not about a scanner.
_TARGET_KIND_NOTES = {
    YES: "a scanner is wired for this kind of target.",
    NO: "no scanner is wired for this kind of target, and the Scanners column says why.",
}

#: The note for ``loads only when its module is listed`` in a table where every scanner
#: that carries the phrase is alpha.
_ALPHA_LOADING_NOTE = (
    "the scanner is in an alpha module, which a scan loads only when "
    "`ash_plugin_modules` names the module shown under Module to list."
)

_PRECEDENCE_NOTE = (
    "A platform cell shows the first reading that applies, in this order: the "
    "scanner's refusal, no asset, off by default, provisioned, package-defined."
)

TARGET_COLUMNS = (
    Column(
        key="kind",
        header="Target kind",
        views=_BOTH,
        kind=NAME,
        source=(
            "The kinds of scan target the operational facets register has, each "
            "underscore written as a hyphen."
        ),
    ),
    Column(
        key="claimed",
        header="Scanned by a scanner",
        views=_DOCS_ONLY,
        kind=STATE,
        source="Whether the targets row of any scanner lists the kind.",
    ),
    Column(
        key="scanners",
        header="Scanners",
        views=_BOTH,
        kind=VALUE,
        pattern=_KIND_SCANNERS_PATTERN,
        source=(
            "The scanners whose targets row lists the kind, or none with the reason "
            "the register gives for a kind no scanner is wired for."
        ),
    ),
)

TARGET_INTRO = (
    "One row for every kind of scan target the operational facets register has. A "
    "scanner is listed under a kind when its targets row lists it. A kind no scanner "
    "is wired for says so, with the reason the register gives."
)

OFFLINE_COLUMNS = (
    Column(
        key="scanner",
        header="Scanner",
        views=_BOTH,
        kind=NAME,
        source="The name in the scanner's manifest, which is its name in the config.",
    ),
    Column(
        key="offline",
        header="Offline run",
        views=_BOTH,
        kind=VALUE,
        pattern=_words(OFFLINE_WORDS),
        source="The offline outcome in the scanner's network row.",
    ),
    Column(
        key="network",
        header="Network use",
        views=_BOTH,
        kind=VALUE,
        pattern=_words(FETCH_KIND_WORDS),
        source="What the scanner reaches the network for, from its network row.",
    ),
    Column(
        key="fetches",
        header="Fetches",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_list_of(FETCHED_WORDS, empty=NONE),
        source=(
            "The artifacts the scanner's network row says a content fetch or an "
            "upload moves."
        ),
    ),
    Column(
        key="prefetch",
        header="Prefetch",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_list_of(PREFETCH_WORDS, empty=NONE),
        source=(
            "How the network row says the fetched content can be obtained before an "
            "offline scan."
        ),
    ),
    Column(
        key="sandbox",
        header="Sandbox network",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_words(SANDBOX_WORDS),
        source=(
            "The network the scanner's sandbox declaration asks for, from its "
            "network row."
        ),
    ),
    Column(
        key="database",
        header="Content database and age bound",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_DATABASES_PATTERN,
        source=(
            "The content databases the scanner reads, each with the age ASH holds it "
            "to, from the content database register."
        ),
    ),
)

OFFLINE_INTRO = (
    "One row for every scanner manifest, with what an offline run does, what the "
    "scanner reaches the network for and the content database it reads, as the "
    "operational facets register and the content database register declare them."
)

OFFLINE_NOTES = (
    (
        "`Offline run`: `unchanged` means an offline run needs nothing from the "
        "network and changes nothing, `degraded` means the scanner runs with less or "
        "from a cache, and `does not run` means the scanner does not run offline."
    ),
    (
        "`Network use`: what the scanner reaches the network for: `none`, `tool "
        "updates only` (its tool's own update check, which ASH turns off), `content "
        "fetch` (rulesets, databases, advisories, package metadata and the like) or "
        "`source upload to a service` (the scanned source leaves the host)."
    ),
    (
        "`Prefetch`: how fetched content can be obtained before an offline scan: an "
        "`image build`, a `database refresh` or a `CI cache`."
    ),
    (
        "`Sandbox network`: the network the scanner's sandbox declaration asks for. "
        "`online only` is granted in an online run and never in an offline one, and "
        "`operator grant` follows the operator's sandbox network setting alone."
    ),
    (
        "`Content database and age bound`: each content database the scanner reads, "
        "with the age ASH holds it to."
    ),
)


@dataclass(frozen=True, eq=False)
class InstallFacts:
    """How a scanner's tool is installed and where it is offered, read once.

    ``route`` is a ``Route`` value of the route reader. ``managed`` is whether that route
    is one the dependencies install command sets up (``MANAGED_ROUTES``). ``homebrew``
    and ``nix`` are phrases of the closed vocabulary, read from the install package
    register. ``image_reason`` is None when the container image carries the scanner, and
    the reason the image row gives when it does not. ``programs`` are the external
    programs the runtime row names and ``prerequisites`` the ``Prerequisite`` values of
    the prerequisites row. ``linkage`` holds the linkage word read for each Linux pair
    the facets say ASH downloads, keyed by ``os/arch``.
    """

    route: str
    managed: bool
    homebrew: str
    nix: str
    image_reason: str | None
    programs: tuple[str, ...]
    prerequisites: tuple[str, ...]
    linkage: Mapping[str, str]


@dataclass(frozen=True, eq=False)
class DoctestFacts:
    """What the alpha doctest install plan says about one scanner.

    ``status`` is the plan's own (``install``, ``exempt``, ``held`` or ``nothing``), or
    ``none`` for a scanner the plan does not cover. ``reason`` is the plan's reason,
    which only an exempt scanner's cell shows.
    """

    status: str
    reason: str = ""


@dataclass(frozen=True, eq=False)
class OfflineFacts:
    """A scanner's offline behavior, read from its network row and the content databases.

    Each word is an enum value of the register (``OfflineOutcome``, ``FetchKind``,
    ``Fetched``, ``Prefetch``, ``SandboxNetwork``). ``databases`` is one
    ``(name, seconds)`` pair for each content database the scanner reads: the entry's
    name and its age bound in seconds.
    """

    outcome: str
    fetch_kind: str
    fetches: tuple[str, ...]
    prefetch: tuple[str, ...]
    sandbox_network: str
    databases: tuple[tuple[str, int], ...]


@dataclass(frozen=True, eq=False)
class ScannerInput:
    """Everything the matrices say about one scanner, read once from the code.

    ``refusals`` and ``enabled`` are keyed by operating system as ``platform.system()``
    names it (``OS_NAMES``): the reason the scanner refuses that system, or None, and
    whether its configuration enables it there by default. ``provisionable`` is the
    ``os/arch`` pairs the facets say ASH downloads the tool for, and ``page`` is the
    repository-relative path of the scanner's own docs page, when it has one.
    ``targets`` are the ``TargetKind`` values of the scanner's targets row.
    ``loads_unnamed`` is whether the scanner's module loads without being listed, as
    ``plugins.enablement`` answers it for the scanner's manifest.
    """

    name: str
    tier: str
    superseded_by: str | None
    loads_unnamed: bool
    plugin_module: str
    provisionable: tuple[str, ...]
    refusals: Mapping[str, str | None]
    enabled: Mapping[str, bool]
    page: str | None
    install: InstallFacts
    doctest: DoctestFacts
    offline: OfflineFacts
    targets: tuple[str, ...]


def os_state(
    *,
    refusal: str | None,
    provisionable: Sequence[str],
    pair: str,
    enabled: bool,
) -> str:
    """The cell for one platform pair: the first reading that applies.

    The scanner's own refusal comes first, because it is the scanner stating it cannot
    run there. Then "no asset": ASH downloads the tool, and the pinned release has no
    build for this pair. Then "off by default", which hides "provisioned" for a scanner
    that has a download and is off there. Then "provisioned". A scanner the facets list
    no downloads for is "package-defined (not declared)": its platforms are its
    package's, and the register declares none.
    """
    if refusal is not None:
        return f"refused: {' '.join(refusal.split())}"
    if provisionable and pair not in provisionable:
        return NO_ASSET
    if not enabled:
        return "off by default"
    if pair in provisionable:
        return "provisioned"
    return "package-defined (not declared)"


def _family_words(pairs: Sequence[str]) -> str:
    """The families a group of pairs names, a CPU qualifier where only one of two is in."""
    words = []
    for family in dict.fromkeys(row[4] for row in PLATFORM_COLUMNS):
        cpus = [row for row in PLATFORM_COLUMNS if row[4] == family]
        inside = [row[5] for row in cpus if row[0] in pairs]
        if not inside:
            continue
        words.append(family if len(inside) == len(cpus) else f"{family} ({inside[0]})")
    return ", ".join(words)


def os_summary(states: Mapping[str, str]) -> str:
    """The six platform cells as one README cell, equal cells grouped.

    Each group reads "<families>: <cell>", in the order of the first pair a group
    holds, and a family is named bare when both of its CPUs are in the group and with
    the CPU in parentheses when one is: "Linux, macOS, Windows (x86-64): provisioned;
    Windows (arm64): no asset".
    """
    missing = [row[0] for row in PLATFORM_COLUMNS if row[0] not in states]
    if missing:
        raise ModelError(f"the platform cells have no state for {missing}")
    groups: dict[str, list[str]] = {}
    for row in PLATFORM_COLUMNS:
        groups.setdefault(states[row[0]], []).append(row[0])
    return "; ".join(
        f"{_family_words(pairs)}: {text}" for text, pairs in groups.items()
    )


def _tier_position(scanner: ScannerInput) -> int:
    try:
        return TIER_ORDER[scanner.tier]
    except KeyError:
        raise ModelError(
            f"scanner {scanner.name!r}: its tier {scanner.tier!r} has no position in "
            f"the table; the tiers are {sorted(TIER_ORDER)}"
        ) from None


def _tier_cell(scanner: ScannerInput, names: frozenset[str]) -> str:
    if scanner.tier != "deprecated":
        if scanner.superseded_by is not None:
            raise ModelError(
                f"scanner {scanner.name!r} is {scanner.tier} but names "
                f"{scanner.superseded_by!r} as its successor; only a deprecated "
                "scanner has one"
            )
        return scanner.tier
    if scanner.superseded_by is None:
        raise ModelError(
            f"scanner {scanner.name!r} is deprecated and names no scanner that "
            "supersedes it"
        )
    if scanner.superseded_by not in names:
        raise ModelError(
            f"scanner {scanner.name!r} is deprecated in favor of "
            f"{scanner.superseded_by!r}, which has no row"
        )
    return f"deprecated, superseded by `{scanner.superseded_by}`"


def _answer(scanner: ScannerInput, field: str, mapping: Mapping, os_name: str):
    try:
        return mapping[os_name]
    except KeyError:
        raise ModelError(
            f"scanner {scanner.name!r}: its {field} has no answer for {os_name}"
        ) from None


def _facts(scanner: ScannerInput, field: str, kind: type):
    """The ``field`` of ``scanner`` when it is a ``kind``, else a refusal naming it."""
    value = getattr(scanner, field, None)
    if not isinstance(value, kind):
        raise ModelError(
            f"scanner {scanner.name!r} has no {field} facts (found "
            f"{type(value).__name__}), so its row would say nothing about them"
        )
    return value


def _word(
    table: Mapping[str, str],
    key: str,
    scanner: ScannerInput,
    what: str,
    name: str,
    *,
    noun: str = "word",
) -> str:
    """The word ``table`` has for ``key``, or a refusal naming the scanner and the key."""
    try:
        return table[key]
    except KeyError:
        raise ModelError(
            f"scanner {scanner.name!r}: its {what} {key!r} has no {noun} in {name} "
            f"(the values with one are {sorted(table)})"
        ) from None


def route_word(scanner: ScannerInput) -> str:
    """The word for the install route of ``scanner``.

    The route is the route reader's answer, and nothing here derives it.
    """
    install = _facts(scanner, "install", InstallFacts)
    return _word(
        ROUTE_WORDS,
        install.route,
        scanner,
        "install route",
        "ROUTE_WORDS",
        noun="route word",
    )


def image_state(reason: str | None) -> str:
    """``in image``, or ``not in image`` with the reason the image row gives."""
    if reason is None:
        return IN_IMAGE
    return f"{NOT_IN_IMAGE}{' '.join(str(reason).split())}"


def libc_state(scanner: ScannerInput, pair: str) -> str:
    """The libc cell for one Linux pair of ``scanner``.

    A scanner the facets list no downloads for is not measured, a pair the pinned
    release has no build for reads no asset, and a pair it downloads reads the linkage
    word recorded on that asset.
    """
    install = _facts(scanner, "install", InstallFacts)
    if not scanner.provisionable:
        return NOT_MEASURED
    if pair not in scanner.provisionable:
        return NO_ASSET
    try:
        return install.linkage[pair]
    except KeyError:
        raise ModelError(
            f"scanner {scanner.name!r}: its facets say ASH downloads the tool for "
            f"{pair}, but no linkage reading was given for that asset (the readings "
            f"are for {sorted(install.linkage)})"
        ) from None


def programs_cell(programs: Sequence[str]) -> str:
    """The external programs as code spans, or ``none``."""
    return ", ".join(f"`{program}`" for program in programs) if programs else NONE


def prerequisites_cell(scanner: ScannerInput) -> str:
    """The prerequisites of ``scanner`` in their words."""
    install = _facts(scanner, "install", InstallFacts)
    if not install.prerequisites:
        raise ModelError(
            f"scanner {scanner.name!r}: its prerequisites row is empty; a scanner with "
            "none says none"
        )
    return ", ".join(
        _word(PREREQUISITE_WORDS, kind, scanner, "prerequisite", "PREREQUISITE_WORDS")
        for kind in install.prerequisites
    )


def doctest_cell(scanner: ScannerInput) -> str:
    """The doctest cell of ``scanner``: what the alpha install plan says, in words."""
    facts = _facts(scanner, "doctest", DoctestFacts)
    status = facts.status
    if status == "install":
        return DOCTEST_INSTALLED
    if status == "exempt":
        reason = " ".join(str(facts.reason).split())
        if not reason:
            raise ModelError(
                f"scanner {scanner.name!r}: it is exempt from the alpha doctest "
                "install with no reason, and an exemption names its reason"
            )
        return f"{DOCTEST_EXEMPT}{reason}"
    if status == "held":
        return DOCTEST_HELD
    if status == "nothing":
        return DOCTEST_NOTHING
    if status == "none":
        return DOCTEST_NOT_PLANNED
    raise ModelError(
        f"scanner {scanner.name!r}: its doctest status {status!r} has no cell word "
        "(the statuses are install, exempt, held, nothing and none)"
    )


def bound_words(seconds: int) -> str:
    """An age bound in hours under a week and in days from a week: ``120 hours``.

    The bound must be a whole number of hours, so a bound the words cannot state is
    refused and never rounded.
    """
    if seconds <= 0 or seconds % 3600:
        raise ModelError(
            f"the age bound of {seconds} seconds is not a whole number of hours"
        )
    if seconds >= 7 * 86400 and seconds % 86400 == 0:
        days = seconds // 86400
        return f"{days} days"
    hours = seconds // 3600
    return f"{hours} hour" if hours == 1 else f"{hours} hours"


def database_cell(scanner: ScannerInput) -> str:
    """The content databases of ``scanner``, each with its age bound, or ``none``."""
    offline = _facts(scanner, "offline", OfflineFacts)
    cells = []
    for name, seconds in offline.databases:
        try:
            cells.append(f"`{name}` ({bound_words(seconds)})")
        except ModelError as error:
            raise ModelError(
                f"scanner {scanner.name!r}: its content database {name!r}: {error}"
            ) from None
    return ", ".join(cells) if cells else NONE


def _word_list(
    table: Mapping[str, str],
    keys: Sequence[str],
    scanner: ScannerInput,
    what: str,
    name: str,
) -> str:
    words = [_word(table, key, scanner, what, name) for key in keys]
    return ", ".join(words) if words else NONE


def _row(scanner: ScannerInput, names: frozenset[str]) -> Row:
    install = _facts(scanner, "install", InstallFacts)
    if not isinstance(install.managed, bool):
        raise ModelError(
            f"scanner {scanner.name!r}: its managed fact is {install.managed!r}, not "
            "a yes or a no"
        )
    states = {
        pair: os_state(
            refusal=_answer(scanner, "refusals", scanner.refusals, os_name),
            provisionable=scanner.provisionable,
            pair=pair,
            enabled=_answer(scanner, "enabled settings", scanner.enabled, os_name),
        )
        for pair, _key, _header, os_name, _family, _cpu in PLATFORM_COLUMNS
    }
    loads, module = (
        (LOADS, BUILT_IN)
        if scanner.loads_unnamed
        else (LOADS_WHEN_LISTED, f"`{scanner.plugin_module}`")
    )
    cells = {
        "scanner": scanner.name,
        "tier": _tier_cell(scanner, names),
        "loads": loads,
        "module": module,
        "install": route_word(scanner),
        "managed": YES if install.managed else NO,
        "homebrew": install.homebrew,
        "nix": install.nix,
        "image": image_state(install.image_reason),
        "programs": programs_cell(install.programs),
        "prerequisites": prerequisites_cell(scanner),
        "doctest": doctest_cell(scanner),
        **{key: states[pair] for pair, key, *_rest in PLATFORM_COLUMNS},
        **{key: libc_state(scanner, pair) for pair, key, _header, _cpu in LIBC_COLUMNS},
        "os_summary": os_summary(states),
    }
    return Row(key=scanner.name, cells=cells, anchor=scanner.name, page=scanner.page)


def _phrase(cell: str) -> str:
    if cell.startswith("refused: "):
        return "refused: <reason>"
    if cell.startswith(NOT_IN_IMAGE):
        return "not in image: <reason>"
    return cell


def _loading_note(scanners: Sequence[ScannerInput]) -> str:
    """The note for ``loads only when its module is listed``, worded by tier.

    The alpha wording stays when every scanner that carries the phrase is alpha. In any
    other table the note is the opt-in one, which is true of a scanner of every tier and
    says nothing about its maturity. A tier with no entry in ``LOADING_WORDING`` is
    refused, so a tier the manifest model gains is worded on purpose and never by
    default.
    """
    wordings = set()
    for scanner in scanners:
        if scanner.loads_unnamed:
            continue
        try:
            wordings.add(LOADING_WORDING[scanner.tier])
        except KeyError:
            raise ModelError(
                f"scanner {scanner.name!r}: its tier {scanner.tier!r} has no wording "
                "for the note on loading; the tiers with one are "
                f"{sorted(LOADING_WORDING)}"
            ) from None
    if wordings == {"alpha"}:
        return _ALPHA_LOADING_NOTE
    return _PHRASE_NOTES[LOADS_WHEN_LISTED]


def _notes(
    rows: Sequence[Row],
    columns: Sequence[Column],
    *,
    matrix: str,
    lead: Sequence[str] = (),
    overrides: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """The lead sentences, then one sentence for each state phrase the rows use.

    ``overrides`` words a phrase for this table in place of the sentence
    ``_PHRASE_NOTES`` has for it.
    """
    state_keys = [column.key for column in columns if column.kind == STATE]
    # A cell the model refuses is left for the matrix to refuse by its row and column,
    # which names it better than a missing note would; only a cell the model accepts
    # needs a sentence here.
    used = {
        _phrase(row.cells[key])
        for row in rows
        for key in state_keys
        if state_problem(row.cells[key]) is None
    }
    notes = {**_PHRASE_NOTES, **(overrides or {})}
    unexplained = sorted(used - set(notes))
    if unexplained:
        raise ModelError(
            f"the {matrix} matrix uses {unexplained}, which _PHRASE_NOTES does not "
            "explain; add a sentence for each"
        )
    return (
        *lead,
        *(f"`{phrase}`: {note}" for phrase, note in notes.items() if phrase in used),
    )


def _ordered(inputs: Sequence[ScannerInput]) -> list[ScannerInput]:
    """The scanners in tier order, then by name."""
    return sorted(inputs, key=lambda scanner: (_tier_position(scanner), scanner.name))


def scanner_matrix(inputs: Sequence[ScannerInput]) -> Matrix:
    """The scanners matrix of ``inputs``: a row each, in tier order, then by name."""
    names = frozenset(scanner.name for scanner in inputs)
    ordered = _ordered(inputs)
    rows = tuple(_row(scanner, names) for scanner in ordered)
    return Matrix(
        name=MATRIX_NAME,
        title="Scanners",
        columns=COLUMNS,
        rows=rows,
        members=names,
        intro=INTRO,
        notes=_notes(
            rows,
            COLUMNS,
            matrix=MATRIX_NAME,
            lead=(_PRECEDENCE_NOTE,),
            overrides={LOADS_WHEN_LISTED: _loading_note(ordered)},
        ),
    )


def target_kind_matrix(
    inputs: Sequence[ScannerInput],
    kinds: Sequence[str],
    unclaimed: Mapping[str, str],
) -> Matrix:
    """The target kinds matrix: a row for each of ``kinds``, in the order given.

    ``kinds`` are the ``TargetKind`` values of the register and ``unclaimed`` maps each
    kind no scanner is wired for to its reason. A scanner is listed under a kind when its
    ``targets`` list it. Every kind is claimed by a scanner or listed as unclaimed, and
    not both; any other state is refused naming the kind.
    """
    known = tuple(kinds)
    claimed_by: dict[str, list[str]] = {kind: [] for kind in known}
    for scanner in sorted(inputs, key=lambda candidate: candidate.name):
        for kind in scanner.targets:
            if kind not in claimed_by:
                raise ModelError(
                    f"scanner {scanner.name!r} lists the target kind {kind!r}, which "
                    f"is not one of the kinds the register has ({sorted(known)})"
                )
            claimed_by[kind].append(scanner.name)
    stale = sorted(set(unclaimed) - set(known))
    if stale:
        raise ModelError(
            f"the unclaimed target kinds name {stale}, which are not kinds the "
            "register has"
        )
    rows = []
    for kind in known:
        names = claimed_by[kind]
        reason = unclaimed.get(kind)
        if names and reason is not None:
            raise ModelError(
                f"the target kind {kind!r} is claimed by {names} and also listed as "
                "unclaimed; a kind is one or the other"
            )
        if not names and reason is None:
            raise ModelError(
                f"the target kind {kind!r} is neither claimed by a scanner nor listed "
                "as unclaimed, so its row would say nothing"
            )
        key = kind.replace("_", "-")
        listed = (
            ", ".join(f"`{name}`" for name in names)
            if names
            else f"none: {' '.join(str(reason).split())}"
        )
        cells = {"kind": key, "claimed": YES if names else NO, "scanners": listed}
        rows.append(Row(key=key, cells=cells, anchor=f"kind-{key}"))
    return Matrix(
        name=TARGET_KINDS_NAME,
        title="Target kinds",
        columns=TARGET_COLUMNS,
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=TARGET_INTRO,
        notes=_notes(
            rows,
            TARGET_COLUMNS,
            matrix=TARGET_KINDS_NAME,
            overrides=_TARGET_KIND_NOTES,
        ),
    )


def _offline_row(scanner: ScannerInput) -> Row:
    offline = _facts(scanner, "offline", OfflineFacts)
    cells = {
        "scanner": scanner.name,
        "offline": _word(
            OFFLINE_WORDS, offline.outcome, scanner, "offline outcome", "OFFLINE_WORDS"
        ),
        "network": _word(
            FETCH_KIND_WORDS,
            offline.fetch_kind,
            scanner,
            "network use",
            "FETCH_KIND_WORDS",
        ),
        "fetches": _word_list(
            FETCHED_WORDS,
            offline.fetches,
            scanner,
            "fetched artifact",
            "FETCHED_WORDS",
        ),
        "prefetch": _word_list(
            PREFETCH_WORDS, offline.prefetch, scanner, "prefetch", "PREFETCH_WORDS"
        ),
        "sandbox": _word(
            SANDBOX_WORDS,
            offline.sandbox_network,
            scanner,
            "sandbox network",
            "SANDBOX_WORDS",
        ),
        "database": database_cell(scanner),
    }
    return Row(
        key=scanner.name,
        cells=cells,
        anchor=f"offline-{scanner.name}",
        page=scanner.page,
    )


def offline_matrix(inputs: Sequence[ScannerInput]) -> Matrix:
    """The offline behavior matrix of ``inputs``: a row each, ordered as the scanners are."""
    rows = tuple(_offline_row(scanner) for scanner in _ordered(inputs))
    return Matrix(
        name=OFFLINE_NAME,
        title="Offline behavior",
        columns=OFFLINE_COLUMNS,
        rows=rows,
        members=frozenset(scanner.name for scanner in inputs),
        intro=OFFLINE_INTRO,
        notes=OFFLINE_NOTES,
    )


# --- reading the world --------------------------------------------------------------


def _enabled_by_system(plugin, name: str) -> dict[str, bool]:
    """Whether the scanner's config enables it by default, for each operating system."""
    declared = plugin.enabled
    if isinstance(declared, bool):
        return dict.fromkeys(OS_NAMES, declared)
    if isinstance(declared, (list, tuple)):
        by_label = dict(declared)
        enabled = {}
        for os_name in OS_NAMES:
            value = by_label.get(_CONFIG_LABELS[os_name])
            if not isinstance(value, bool):
                raise ModelError(
                    f"scanner {name!r}: its config default for enabled cannot be "
                    f"evaluated for {os_name}"
                )
            enabled[os_name] = value
        return enabled
    raise ModelError(f"scanner {name!r}: its config class declares no enabled default")


def _refusals(cls: type, name: str) -> dict[str, str | None]:
    """The register's refusal of the scanner on each operating system, host independent."""
    refusals: dict[str, str | None] = {}
    for os_name in OS_NAMES:
        try:
            refusals[os_name] = platform_refusal(cls, os_name)
        except Exception as error:
            raise ModelError(
                f"scanner {name!r}: asking the support register whether its class "
                f"is refused on {os_name} failed ({type(error).__name__}: {error}); "
                "a refusal the matrix shows is a row of the register, so the class "
                "must carry an operational row to be asked about"
            ) from error
    return refusals


@contextlib.contextmanager
def _scripts_on_path():
    """Have scripts/ on ``sys.path`` while the sibling scripts load, then leave it as found.

    The scripts import each other by plain name. This file puts its directory on the path
    when it loads, but a caller that imported it from somewhere else (a test, the docs
    gate) may have taken that directory off the path again, so the imports a collector
    makes when it runs cannot rely on what the path held at load time.
    """
    added = str(_SCRIPTS) not in sys.path
    if added:
        sys.path.insert(0, str(_SCRIPTS))
    try:
        yield
    finally:
        if added:
            with contextlib.suppress(ValueError):
                sys.path.remove(str(_SCRIPTS))


def _routes_module():
    """scripts/_install_routes.py, imported by its plain name once ASH is importable."""
    with _scripts_on_path():
        import _install_routes
    return _install_routes


def doctest_plan_module():
    """.github/scripts/alpha-doctest-installs.py, loaded by path once and kept by name.

    The file name has a hyphen, so it cannot be imported by name. The route reader is
    imported first, so the script and this module share one copy of it.
    """
    name = "_ash_matrix_scan_doctest_plan"
    module = sys.modules.get(name)
    if module is not None:
        return module
    path = _SCRIPTS.parent / ".github" / "scripts" / "alpha-doctest-installs.py"
    _routes_module()
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ModelError(f"cannot load the alpha doctest install plan at {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as error:
        sys.modules.pop(name, None)
        raise ModelError(
            f"cannot load the alpha doctest install plan at {path} "
            f"({type(error).__name__}: {error})"
        ) from error
    return module


def read_registers(manifests: Sequence[Any], facets: Mapping[str, Any]) -> Any:
    """The route reader's registers, for ``manifests`` and their operational ``facets``.

    The reader reads everything but the manifests and their facets (the release pins, the
    pin tables, what a plugin declares to install) from the package. The manifests and
    facets come from the caller, who read them from the live registry, so a manifest
    added to the registry is answered for like any other.
    """
    return dataclasses.replace(
        _routes_module().Registers.read(),
        manifests=tuple(manifests),
        facets=dict(facets),
    )


def _facets_of(manifest: Any, regs: Any) -> Any:
    facet = regs.facets.get(manifest.name)
    if facet is None:
        raise ModelError(
            f"scanner {manifest.name!r}: no operational facets are declared for it, "
            "so the matrices have nothing to say about it"
        )
    return facet


def package_state(package: Any, ecosystem: str) -> str:
    """The phrase for the rows ``package`` (an install package facet) has for ``ecosystem``.

    A tool the register does not list is ``not declared``. A tool it lists with no row
    for the package manager is ``no``. A row is ``yes``, or ``hint only`` when every row
    of that package manager is a hint that ASH installs nothing from.
    """
    if package is None:
        return NOT_DECLARED
    rows = [row for row in package.rows if row.ecosystem == ecosystem]
    if not rows:
        return NO
    return HINT_ONLY if all(row.hint_only for row in rows) else YES


def _linkage(name: str, facet: Any) -> dict[str, str]:
    """The linkage word of each Linux asset the facets say ASH downloads."""
    from automated_security_helper.utils import tool_downloads

    linkage: dict[str, str] = {}
    for pair in facet.platforms.provisionable:
        platform, _, arch = pair.partition("/")
        if platform != "linux":
            continue
        tool = facet.runtime.tool_versions_key
        if not tool:
            raise ModelError(
                f"scanner {name!r}: its facets list {pair} as a download but name no "
                "key in the download table"
            )
        try:
            asset = tool_downloads.get_tool_asset(tool, platform, arch)
        except tool_downloads.ToolNotProvisionableError as error:
            raise ModelError(
                f"scanner {name!r}: its facets say ASH downloads {tool} for {pair}, "
                f"but the download table refuses it ({error})"
            ) from error
        linkage[pair] = asset.linkage.value
    return linkage


def read_install_facts(manifest: Any, regs: Any) -> InstallFacts:
    """How ``manifest``'s scanner is installed and where it is offered, read from ``regs``.

    The route is the route reader's answer for the manifest, never derived here, so a
    scanner whose plugin declares install commands has a route whatever its runtime.
    Whether the dependencies install command manages the tool is a fact about that route
    (``MANAGED_ROUTES``), so no scanner is built to answer it.
    """
    from automated_security_helper.base import scanner_operational_facets as opsf
    from automated_security_helper.base.install_package_facets import (
        install_package_facet,
    )

    routes = _routes_module()
    name = manifest.name
    facet = _facets_of(manifest, regs)
    try:
        row = routes.route_for(name, regs)
    except routes.RouteError as error:
        raise ModelError(
            f"scanner {name!r}: its install route cannot be read ({error})"
        ) from error
    package = install_package_facet(facet.runtime.tool_versions_key or name)
    image = facet.image
    return InstallFacts(
        route=row.route.value,
        managed=row.route.value in MANAGED_ROUTES,
        homebrew=package_state(package, "brew"),
        nix=package_state(package, "nix"),
        image_reason=image.reason
        if image.route is opsf.ImageRoute.NOT_IN_IMAGE
        else None,
        programs=tuple(facet.runtime.external_programs),
        prerequisites=tuple(kind.value for kind in facet.prerequisites.kinds),
        linkage=_linkage(name, facet),
    )


def read_offline_facts(manifest: Any, regs: Any) -> OfflineFacts:
    """``manifest``'s scanner's offline behavior, from its network row and the databases.

    The content databases are the register's entries the scanner is a reader of. The
    network row names the entry it reads, and the two must agree: a row that names a
    database the register does not list for the scanner, or an entry the row does not
    name, is refused.
    """
    from automated_security_helper.base import plugin_provisioning

    name = manifest.name
    network = _facets_of(manifest, regs).network
    entries = [
        entry
        for entry in plugin_provisioning.content_databases()
        if name in entry.readers
    ]
    named = network.content_database
    found = sorted(entry.name for entry in entries)
    if found != ([] if named is None else [named]):
        raise ModelError(
            f"scanner {name!r}: its network row names the content database {named!r}, "
            f"but the content database register lists {found} for it"
        )
    return OfflineFacts(
        outcome=network.offline_outcome.value,
        fetch_kind=network.fetch_kind.value,
        fetches=tuple(kind.value for kind in network.fetches),
        prefetch=tuple(kind.value for kind in network.prefetch),
        sandbox_network=network.sandbox_network.value,
        databases=tuple(
            (entry.name, int(entry.max_age.total_seconds())) for entry in entries
        ),
    )


def read_doctest_facts(regs: Any, module: Any = None) -> dict[str, DoctestFacts]:
    """What the alpha doctest install plan says about each alpha scanner of ``regs``.

    The plan is made by the script that makes it for the docs job, from the same
    registers and the tables it holds when it is asked, so a row the script exempts or
    holds shows here the moment it does. A plan that cannot be made is refused.
    """
    plan_module = doctest_plan_module() if module is None else module
    try:
        rows = plan_module.plan(regs)
    except Exception as error:
        raise ModelError(
            f"the alpha doctest install plan cannot be made ({type(error).__name__}: "
            f"{error})"
        ) from error
    return {
        row.scanner: DoctestFacts(status=row.status, reason=row.reason) for row in rows
    }


def _doctest_of(manifest: Any, plan: Mapping[str, DoctestFacts]) -> DoctestFacts:
    facts = plan.get(manifest.name)
    if facts is not None:
        return facts
    if manifest.tier.value == "alpha":
        raise ModelError(
            f"the alpha doctest install plan has no row for the alpha scanner "
            f"{manifest.name!r}"
        )
    return DoctestFacts(status="none")


def read_target_kinds() -> tuple[tuple[str, ...], dict[str, str]]:
    """The ``TargetKind`` values in the register's order, and the reason of each unclaimed one."""
    from automated_security_helper.base import scanner_operational_facets as opsf

    kinds = tuple(kind.value for kind in opsf.TargetKind)
    unclaimed = {
        kind.value: reason for kind, reason in opsf.UNCLAIMED_TARGET_KINDS.items()
    }
    return kinds, unclaimed


def read_scanner_inputs(docs_root: Path) -> list[ScannerInput]:
    """One ``ScannerInput`` for each scanner manifest, read from the code.

    The manifests are joined to the plugin packages by class: a manifest whose scanner
    class no plugin package registers is refused, so a manifest cannot publish a row
    for a scanner a scan would never load.
    """
    with _scripts_on_path():
        return _read_scanner_inputs(docs_root)


def _read_scanner_inputs(docs_root: Path) -> list[ScannerInput]:
    from automated_security_helper import plugin_manifests
    from automated_security_helper.base.plugin_manifest import resolve_ref
    from automated_security_helper.base.scanner_operational_facets import (
        declared_operational_facets,
    )
    from automated_security_helper.plugins.enablement import manifest_loads_unnamed

    from _plugin_reference import discover
    from generate_scanner_reference import scanner_page

    by_class = {plugin.cls: plugin for plugin in discover("scanner")}
    joined = []
    facets = {}
    for manifest in plugin_manifests.scanner_manifests():
        reference = manifest.entry_points.scanner
        cls = resolve_ref(reference)
        plugin = by_class.get(cls)
        if plugin is None:
            raise ModelError(
                f"manifest {manifest.name!r} names the scanner class {reference}, "
                "which no plugin package under plugin_modules registers"
            )
        row = declared_operational_facets(cls)
        if row is None:
            raise ModelError(
                f"scanner {manifest.name!r}: its class {reference} declares no "
                "operational facets, so the matrix has nothing to say about it"
            )
        joined.append((manifest, cls, plugin))
        facets[manifest.name] = row
    regs = read_registers([manifest for manifest, _cls, _plugin in joined], facets)
    plan = read_doctest_facts(regs)
    inputs = []
    for manifest, cls, plugin in joined:
        loads = manifest_loads_unnamed(manifest)
        page = scanner_page(
            types.SimpleNamespace(
                builtin=loads,
                name=manifest.name,
                package=manifest.plugin_module,
            ),
            docs_root,
        )
        inputs.append(
            ScannerInput(
                name=manifest.name,
                tier=manifest.tier.value,
                superseded_by=manifest.superseded_by,
                loads_unnamed=loads,
                plugin_module=manifest.plugin_module,
                provisionable=tuple(facets[manifest.name].platforms.provisionable),
                refusals=_refusals(cls, manifest.name),
                enabled=_enabled_by_system(plugin, manifest.name),
                page=(
                    None
                    if page is None
                    else Path(os.path.relpath(page, docs_root)).as_posix()
                ),
                install=read_install_facts(manifest, regs),
                doctest=_doctest_of(manifest, plan),
                offline=read_offline_facts(manifest, regs),
                targets=tuple(
                    kind.value for kind in facets[manifest.name].targets.kinds
                ),
            )
        )
    return inputs


def _docs_checks():
    """scripts/docs_checks.py, loaded by path once and shared by its registered name."""
    name = "_ash_docs_checks"
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, _SCRIPTS / "docs_checks.py")
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {_SCRIPTS / 'docs_checks.py'}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def config_names() -> dict[str, str]:
    """Every scanner the config models declare, by config name, with where it is declared.

    The scanner fields of the root config's scanners segment, and the scanner configs of
    the plugin modules the docs checks import. It is the inventory the other docs checks
    hold the scanner pages to, which is a different statement of the same set from the
    manifests this matrix is built from.
    """
    from automated_security_helper.config.ash_config import ScannerConfigSegment

    names = {
        info.alias or field.replace("_", "-"): f"field {field}"
        for field, info in ScannerConfigSegment.model_fields.items()
    }
    models = _docs_checks().load_config_models()
    for name, config_cls in sorted(models.plugin_configs.get("scanners", {}).items()):
        names.setdefault(name, f"{config_cls.__module__}.{config_cls.__name__}")
    return names


class _ScannerCollector:
    """The collector the generator finds in this module."""

    name = "scanners"

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        inputs = read_scanner_inputs(context.docs_root)
        kinds, unclaimed = read_target_kinds()
        return [
            scanner_matrix(inputs),
            target_kind_matrix(inputs, kinds, unclaimed),
            offline_matrix(inputs),
        ]

    def second_sources(self) -> Sequence[SecondSource]:
        return [
            SecondSource(
                label="Scanners support matrix",
                matrix=MATRIX_NAME,
                header_cell="Scanner",
                names=config_names,
            )
        ]


COLLECTOR = _ScannerCollector()
