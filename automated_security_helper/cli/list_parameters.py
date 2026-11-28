"""The list parameters of the scan engine: one registry, and the one parser of their values.

A list parameter is a command-line option whose value is a list and whose list
has a default or a configured value that a run changes. Each one is named by a
plural noun X and offers up to three spellings:

- ``--only-X V``: the list is exactly V; it replaces the base.
- ``--add-X V``: the list is the base plus V, appended in the order given.
- ``--exclude-X V``: the list is the base minus V; it applies last.

Each spelling of the scan engine (``ash``, ``ash scan`` and every subject of
``ash scan``) has one environment variable, ``ASH_ONLY_X``, ``ASH_ADD_X`` and
``ASH_EXCLUDE_X``. The variables stop at run boundaries: container and nix runs
are handed the flags instead, so every variable a row names is on the lists of
variables that are never passed into a container or a nix shell, and the tests
that hold those lists read :func:`scan_engine_variables`.

The CLI reads each spelling, its help and its variables from here
(:data:`SCANNERS`, in ``cli/scan.py``), and every value goes through
:func:`split_values`: split on commas, items stripped, empty items dropped, a
repeated item kept at its first position. Every list-valued click parameter that
is not a spelling of a row is in :data:`EXEMPTIONS` with its reason;
``tests/unit/cli/test_list_parameter_registry.py`` walks the click tree and holds
the two together.

The deprecated option spellings (:data:`DEPRECATED_OPTION_SPELLINGS`) are here
too, beside the rows they deprecate: ``cli/main.py`` points at them from its
command-spelling table, and ``cli/scan.py`` prints their line through
``cli/scan_deprecation.py``.

Imported when the CLI is built, so ``ash --version`` and ``ash scan --help`` pay
for it: it imports the standard library and nothing of ASH
(``tests/unit/cli/test_version_startup_budget.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, List, Optional, Sequence, Tuple, Union

#: The release that removes every deprecated option spelling below.
REMOVED_IN = "4.0"

#: The token a :class:`ListExemption` uses for every command of the scan engine:
#: ``ash``, ``ash scan`` and each subject of ``ash scan``.
SCAN_ENGINE = "scan-engine"


class SpellingKind(str, Enum):
    """The spellings a list parameter can offer."""

    ONLY = "only"
    ADD = "add"
    EXCLUDE = "exclude"
    #: A shipped spelling kept until :data:`REMOVED_IN` (``--scanners``).
    LEGACY = "legacy"


class BaseKind(str, Enum):
    """What a list parameter's base is, which decides the spellings it offers.

    A base that can be narrower than the whole domain (a mode default, a config
    key, a shipped subset) takes all three spellings; a base that is always the
    whole domain takes ``--only-X`` and ``--exclude-X`` only, because adding to
    everything changes nothing.
    """

    MODE_DEFAULT = "mode-default"
    CONFIG_KEY = "config-key"
    SHIPPED_SUBSET = "shipped-subset"
    WHOLE_DOMAIN = "whole-domain"


class ExemptionReason(str, Enum):
    """Why a list-valued click parameter is not a list parameter of this registry."""

    #: The list names what the command reads and has no configured value, so
    #: "add to" and "only" mean nothing.
    OPERAND = "operand"
    #: Each entry is KEY=VALUE and upserts a key.
    KEYED_RECORDS = "keyed-records"
    #: A shipped list spelling that takes the standard spellings in a later
    #: change; the exemption names them.
    PENDING = "pending"


SpellingKindLike = Union[SpellingKind, str]


@dataclass(frozen=True)
class LegacySpelling:
    """A shipped spelling a list parameter keeps until it is removed.

    Attributes:
        spelling: The flag (``--scanners``).
        variable: Its environment variable (``ASH_SCANNERS``), or None.
        means: What it means until its removal, in the words its help uses.
        removed_in: The release that removes it.
    """

    spelling: str
    variable: Optional[str]
    means: str
    removed_in: str = REMOVED_IN


@dataclass(frozen=True)
class ListParameter:
    """One list parameter: its noun, its spellings and where its base comes from.

    Attributes:
        noun: The plural noun of the members, in kebab case (``scanners``).
        spellings: The standard spellings it offers, in help order.
        variables: The environment variables of each standard spelling, the
            standard name first.
        config_key: The config key that backs the list, or None.
        base: What the base is (:class:`BaseKind`).
        domain: The members' closed domain, or None for an open name space
            (scanner names, compared stripped and lower-cased).
        legacy: The shipped spellings kept until their removal.
        gate_owned: The spellings the CodeCommit gate must own, because each
            narrows what a gated scan scans; a test compares them with the
            gate's own set.
        help: The help text of each spelling, the legacy one included.
    """

    noun: str
    spellings: Tuple[SpellingKind, ...]
    variables: Tuple[Tuple[SpellingKind, Tuple[str, ...]], ...]
    config_key: Optional[str]
    base: BaseKind
    domain: Optional[Tuple[str, ...]]
    legacy: Tuple[LegacySpelling, ...]
    gate_owned: Tuple[str, ...]
    help: Tuple[Tuple[SpellingKind, str], ...]

    def spelling(self, kind: SpellingKindLike) -> str:
        """The flag of *kind*: ``--only-scanners``, or the legacy ``--scanners``."""
        kind = SpellingKind(kind)
        if kind is SpellingKind.LEGACY:
            if not self.legacy:
                raise KeyError(f"{self.noun} has no legacy spelling")
            return self.legacy[0].spelling
        if kind not in self.spellings:
            raise KeyError(f"{self.noun} does not offer --{kind.value}-{self.noun}")
        return f"--{kind.value}-{self.noun}"

    def envvar(self, kind: SpellingKindLike) -> Union[List[str], str, None]:
        """What the option of *kind* passes to click as ``envvar``.

        One name as a string, several as a list (the standard name first, then a
        shipped twin click also reads), or None for a spelling with none.
        """
        kind = SpellingKind(kind)
        if kind is SpellingKind.LEGACY:
            return self.legacy[0].variable if self.legacy else None
        names = dict(self.variables).get(kind, ())
        if not names:
            return None
        if len(names) == 1:
            return names[0]
        return list(names)

    def help_for(self, kind: SpellingKindLike) -> str:
        """The help text of the option of *kind*."""
        return dict(self.help)[SpellingKind(kind)]

    def all_spellings(self) -> Tuple[str, ...]:
        """Every flag of this parameter: the standard ones, then the legacy ones."""
        return tuple(self.spelling(kind) for kind in self.spellings) + tuple(
            legacy.spelling for legacy in self.legacy
        )

    def variable_names(self) -> Tuple[str, ...]:
        """Every environment variable a spelling of this parameter reads."""
        names = [name for _kind, group in self.variables for name in group]
        names += [legacy.variable for legacy in self.legacy if legacy.variable]
        return tuple(dict.fromkeys(names))


#: The environment variables of the scanner selection, each named by its value.
#: cli/scan.py imports them by name for its options' ``envvar``, so the
#: environment reference generator and the container and nix completeness tests
#: resolve them as plain module constants. Each is the package's only string
#: binding of its name (the plugin packages bind ``ASH_SCANNERS`` to a list of
#: scanner classes).
ASH_SCANNERS = "ASH_SCANNERS"
ASH_ONLY_SCANNERS = "ASH_ONLY_SCANNERS"
ASH_ADD_SCANNERS = "ASH_ADD_SCANNERS"
ASH_EXCLUDE_SCANNERS = "ASH_EXCLUDE_SCANNERS"
ASH_EXCLUDED_SCANNERS = "ASH_EXCLUDED_SCANNERS"

#: What the deprecated ``--scanners`` (and ``ASH_SCANNERS``) means until 4.0, in
#: the words of its 3.8 help.
_LEGACY_SCANNERS_MEANING = (
    "the whole selection outside --mode precommit; adds to the precommit set in it"
)

SCANNERS = ListParameter(
    noun="scanners",
    spellings=(SpellingKind.ONLY, SpellingKind.ADD, SpellingKind.EXCLUDE),
    variables=(
        (SpellingKind.ONLY, (ASH_ONLY_SCANNERS,)),
        (SpellingKind.ADD, (ASH_ADD_SCANNERS,)),
        # The participle variable 3.8 shipped is read too, after the standard
        # name, until its own deprecation lands. Click reads the first of the
        # two that is set.
        (SpellingKind.EXCLUDE, (ASH_EXCLUDE_SCANNERS, ASH_EXCLUDED_SCANNERS)),
    ),
    config_key="default_scanners",
    base=BaseKind.CONFIG_KEY,
    domain=None,
    legacy=(
        LegacySpelling(
            spelling="--scanners",
            variable=ASH_SCANNERS,
            means=_LEGACY_SCANNERS_MEANING,
        ),
    ),
    gate_owned=(
        "--only-scanners",
        "--add-scanners",
        "--exclude-scanners",
        "--scanners",
    ),
    help=(
        (
            SpellingKind.ONLY,
            (
                "Run exactly these scanners: the whole selection, replacing every "
                "enabled scanner, the mode's default set (--mode precommit's five) "
                "and the config's default_scanners and precommit.default_scanners. "
                "Repeatable, and each value may name several scanners separated by "
                "commas. Cannot be combined with --add-scanners or the deprecated "
                "--scanners. --exclude-scanners still removes names from it. A value "
                "that names no scanner is refused."
            ),
        ),
        (
            SpellingKind.ADD,
            (
                "Scanner names to run in addition to the default selection: every "
                "enabled scanner, or the mode's default set in --mode precommit, "
                "after the config's default_scanners and precommit.default_scanners. "
                "Repeatable, comma lists accepted. Cannot be combined with "
                "--only-scanners or the deprecated --scanners. --exclude-scanners "
                "still applies last."
            ),
        ),
        (
            SpellingKind.EXCLUDE,
            (
                "Scanner names to leave out of the run, applied after every "
                "inclusion (the config's, --only-scanners and --add-scanners), so an "
                "excluded scanner never runs. Repeatable, comma lists accepted."
            ),
        ),
        (
            SpellingKind.LEGACY,
            (
                "Deprecated: use --only-scanners to state the whole selection, or "
                "--add-scanners to add to the mode's default set. Behavior is "
                f"unchanged until {REMOVED_IN}: the scanner names to run, added to the "
                "set a lower layer names (--mode precommit's five, or default_scanners "
                "or precommit.default_scanners in the ASH config) and the whole "
                "selection where none does. Cannot be combined with --only-scanners "
                "or --add-scanners."
            ),
        ),
    ),
)

#: Every list parameter of the registry.
LIST_PARAMETERS: Tuple[ListParameter, ...] = (SCANNERS,)


def scan_engine_variables() -> frozenset[str]:
    """Every environment variable a list parameter of the scan engine reads.

    The container and nix hand-offs pass none of them into the inner run, which
    is handed the flags instead; the two tests that hold the not-passed lists
    add these names to the ones they compare.
    """
    return frozenset(
        name for parameter in LIST_PARAMETERS for name in parameter.variable_names()
    )


@dataclass(frozen=True)
class ListExemption:
    """A list-valued click parameter that is not a list parameter, and why.

    Attributes:
        spelling: The parameter's first flag, or an argument's name (``files``).
        commands: :data:`SCAN_ENGINE`, or the command paths that declare it
            (``("ash merge", "ash results merge")``).
        reason: Which kind of list it is (:class:`ExemptionReason`).
        why: What the list holds; for a PENDING one, the standard spellings it
            takes later.
    """

    spelling: str
    commands: Union[str, Tuple[str, ...]]
    reason: ExemptionReason
    why: str


_MERGE = ("ash merge", "ash results merge")
_IMAGE_BUILD = ("ash build-image", "ash container build")

#: Every list-valued click parameter (``multiple=True`` or ``nargs != 1``) that is
#: not a spelling of a row above, one entry per spelling.
EXEMPTIONS: Tuple[ListExemption, ...] = (
    ListExemption(
        "--image",
        SCAN_ENGINE,
        ExemptionReason.OPERAND,
        "The container images a scan reads; it has no configured value.",
    ),
    ListExemption(
        "--config-file-from-scanned-repository",
        SCAN_ENGINE,
        ExemptionReason.OPERAND,
        "Hidden: container mode writes it for its inner run, naming the config "
        "files the host read from the scanned repository.",
    ),
    ListExemption(
        "--config-file-from-another-checkout",
        SCAN_ENGINE,
        ExemptionReason.OPERAND,
        "Hidden: container mode writes it for its inner run, naming the config "
        "files the host read from another checkout.",
    ),
    ListExemption(
        "--results",
        _MERGE,
        ExemptionReason.OPERAND,
        "The results files the command merges.",
    ),
    ListExemption(
        "files",
        ("ash results trend",),
        ExemptionReason.OPERAND,
        "The results files the trend reads.",
    ),
    ListExemption(
        "names",
        ("ash plugin verify",),
        ExemptionReason.OPERAND,
        "The plugins the command verifies.",
    ),
    ListExemption(
        "paths",
        ("ash suppress refresh",),
        ExemptionReason.OPERAND,
        "The files whose suppressions the command refreshes.",
    ),
    ListExemption(
        "--config",
        ("ash suppress verify",),
        ExemptionReason.OPERAND,
        "The config files whose suppressions the command verifies.",
    ),
    ListExemption(
        "--config-overrides",
        (
            SCAN_ENGINE,
            *_IMAGE_BUILD,
            "ash report",
            "ash results report",
            *_MERGE,
            "ash config get",
            "ash config validate",
            "ash config validate-plugin-dependencies",
            "ash dependencies install",
            "ash plugin list",
        ),
        ExemptionReason.KEYED_RECORDS,
        "Each entry is key=value (or key+=value) and edits one config key.",
    ),
    ListExemption(
        "--custom-build-arg",
        (SCAN_ENGINE, *_IMAGE_BUILD),
        ExemptionReason.KEYED_RECORDS,
        "Each entry is NAME=VALUE, one build argument of the container image.",
    ),
    ListExemption(
        "--profile",
        ("ash mcp",),
        ExemptionReason.KEYED_RECORDS,
        "Each entry names one MCP client profile and the file that defines it.",
    ),
    ListExemption(
        "--set",
        ("ash config update",),
        ExemptionReason.KEYED_RECORDS,
        "Each entry is key=value and writes one config key.",
    ),
    ListExemption(
        "--binary-path",
        ("ash dependencies install",),
        ExemptionReason.KEYED_RECORDS,
        "Each entry is tool=path, the binary one tool installs from.",
    ),
    ListExemption(
        "--live-result",
        ("ash plugin verify",),
        ExemptionReason.KEYED_RECORDS,
        "Each entry is name=path, the recorded live result of one plugin.",
    ),
    ListExemption(
        "--ash-plugin-modules",
        (SCAN_ENGINE, "ash plugin list"),
        ExemptionReason.PENDING,
        "Adds plugin modules to the configured list; takes --only-plugin-modules, "
        "--add-plugin-modules and --exclude-plugin-modules in a later change.",
    ),
    ListExemption(
        "--output-formats",
        (SCAN_ENGINE, *_MERGE),
        ExemptionReason.PENDING,
        "Replaces the output formats (also spelled --output-format, --formats, "
        "--format and -f); takes --only-output-formats, --add-output-formats and "
        "--exclude-output-formats in a later change.",
    ),
    ListExemption(
        "--phases",
        SCAN_ENGINE,
        ExemptionReason.PENDING,
        "Replaces the default phases; takes --only-phases, --add-phases and "
        "--exclude-phases in a later change.",
    ),
    ListExemption(
        "--allowed-host",
        ("ash mcp",),
        ExemptionReason.PENDING,
        "Replaces the server's own-origin host list; takes --only-allowed-hosts, "
        "--add-allowed-hosts and --exclude-allowed-hosts in a later change.",
    ),
    ListExemption(
        "--tool",
        ("ash dependencies check", "ash dependencies install"),
        ExemptionReason.PENDING,
        "Replaces the tools checked or installed (also -T on install); takes "
        "--only-tools and --exclude-tools in a later change.",
    ),
    ListExemption(
        "--plugin-type",
        ("ash dependencies install",),
        ExemptionReason.PENDING,
        "Replaces the plugin kinds installed (also -t); takes --only-plugin-types "
        "and --exclude-plugin-types in a later change.",
    ),
)


@dataclass(frozen=True)
class DeprecatedSpelling:
    """A shipped option spelling (a flag or a variable) kept until it is removed.

    The rows share the shape of ``cli/main.py``'s command-spelling table.

    Attributes:
        old: The deprecated spelling (``--scanners``, ``ASH_SCANNERS``).
        new: The spellings that replace it.
        means: What the old spelling means until :attr:`removed_in`.
        line: The text printed after ``Deprecated: ``, once per invocation, when
            a value arrives through *old*.
        removed_in: The release that removes it.
    """

    old: str
    new: str
    means: str
    line: str
    removed_in: str = REMOVED_IN


#: The deprecated option spellings of the scan engine. A test fails once the
#: package version reaches :data:`REMOVED_IN` while a row remains.
DEPRECATED_OPTION_SPELLINGS: Tuple[DeprecatedSpelling, ...] = (
    DeprecatedSpelling(
        old="--scanners",
        new="--only-scanners or --add-scanners",
        means=_LEGACY_SCANNERS_MEANING,
        line=(
            "`--scanners` is deprecated and will be removed in ASH "
            f"v{REMOVED_IN}. Use `--only-scanners` to state the whole selection, "
            "or `--add-scanners` to add to the mode's default set; until then "
            "`--scanners` keeps its meaning."
        ),
    ),
    DeprecatedSpelling(
        old=ASH_SCANNERS,
        new=f"{ASH_ONLY_SCANNERS} or {ASH_ADD_SCANNERS}",
        means=_LEGACY_SCANNERS_MEANING,
        line=(
            "`ASH_SCANNERS` is deprecated and will be removed in ASH "
            f"v{REMOVED_IN}. Use `ASH_ONLY_SCANNERS` to state the whole "
            "selection, or `ASH_ADD_SCANNERS` to add to the mode's default set; "
            "until then `ASH_SCANNERS` keeps its meaning."
        ),
    ),
)


def deprecated_spelling(old: str) -> DeprecatedSpelling:
    """The row of :data:`DEPRECATED_OPTION_SPELLINGS` for *old*.

    Raises:
        KeyError: When no row deprecates *old*.
    """
    for row in DEPRECATED_OPTION_SPELLINGS:
        if row.old == old:
            return row
    raise KeyError(old)


class ListValueError(ValueError):
    """A list parameter's value that is not one of its closed domain's members."""


def split_values(values: Union[Iterable[Optional[str]], str, None]) -> List[str]:
    """Every item of a list parameter's values, in order.

    Each value is split on commas and each item stripped; empty items are
    dropped and a repeated item keeps its first position, so
    ``--only-scanners bandit,trivy --only-scanners bandit`` is
    ``["bandit", "trivy"]``. A single string is one value, never a sequence of
    characters; None, and a None value, count as no items.
    """
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    items: List[str] = []
    seen = set()
    for value in values:
        if value is None:
            continue
        for item in str(value).split(","):
            item = item.strip()
            if item and item not in seen:
                seen.add(item)
                items.append(item)
    return items


def match_closed(values: Iterable[Optional[str]], choices: Sequence[str]) -> List[str]:
    """*values* matched case-insensitively to their canonical spelling in *choices*.

    The items are :func:`split_values`'s; each one comes back once, spelled as
    in *choices*. An item that matches no choice is refused with the choices
    and, when one is close, a did-you-mean.

    Raises:
        ListValueError: For the first item that matches no choice.
    """
    canonical = {choice.lower(): choice for choice in choices}
    matched: List[str] = []
    for item in split_values(values):
        choice = canonical.get(item.lower())
        if choice is None:
            import difflib

            close = difflib.get_close_matches(item.lower(), list(canonical), n=1)
            hint = f" Did you mean {canonical[close[0]]}?" if close else ""
            raise ListValueError(f"{item} is not one of {', '.join(choices)}.{hint}")
        if choice not in matched:
            matched.append(choice)
    return matched
