# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scanner selection's one fold, and the refusals of a selection that
cannot mean what it says.

The fold. Every layer of the selection is an edit of an explicit list
(:class:`ListEdit`: ``only`` replaces, ``add`` appends, ``exclude`` removes),
applied lowest first by :meth:`SelectionLayers.fold`: the registered scanners
(the built-in default made explicit), the mode's default set, the operator's
``default_scanners``, ``precommit.default_scanners``, the workspace policy's
required scanners, then the command line. The fold never stands for "every
scanner" by an empty list, so ``--add-scanners X`` always adds to something
real; :func:`engine_allowlist` turns a fold that names every registered scanner
back into the engine's empty allowlist, so such a run runs exactly as a run with
no selection flags, and hands the engine the fold as it stood before the command
line's exclusions, which travel beside it. The deprecated ``--scanners`` has a
layer of its own, ``SelectionLayers.legacy``, which keeps its 3.8 meaning until
4.0.

The refusals, two of them. An allowlist its own exclusions empty is refused by
:func:`selection_after_exclusions`, which ``ScanExecutionEngine`` and the
workspace pre-flight both call, so the two refuse in the same words.

An allowlist that names no registered scanner is refused by
:func:`refuse_selection_matching_no_scanner`. ``ScanExecutionEngine`` makes that
check when it is built, from the registered scanner classes, so that
``ASHScanOrchestrator.create`` refuses the command line before the orchestrator
asks git anything or clears the output directory. ``ScanPhase`` makes it again
from the instantiated scanners, where the names first became authoritative; that
check stays as the backstop for an engine built some other way. An exclusion that
matches no scanner is not refused, but :func:`exclusions_matching_no_scanner` names
it so that ``ScanPhase`` can warn.

Also the names a selection's two inputs go by for each origin, which
``interactions.run_ash_scan`` needs at import time for ``ScanOptions``, and the
one parser of a list parameter's values, :func:`split_values`, which the CLI
and ``run_ash_scan`` both call. This module imports nothing that loads the
phases or the config models, and that is why the names live here and not in
``core.phases.scanner_selection``: importing that package loads
``config.ash_config``, and ``run_ash_scan`` has to leave it unloaded (see
tests/unit/models/test_forward_ref_resolves_in_any_import_order.py).
"""

import json
from dataclasses import dataclass
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from automated_security_helper.core.exceptions import (
    ASHConfigValidationError,
    ScannerSelectionError,
)

#: Who made the scanner selection: the CLI's ``--scanners`` and
#: ``--exclude-scanners``, or the MCP workspace tool's ``scanners`` and
#: ``excluded_scanners`` parameters. Only the MCP tool sets "mcp".
SelectionOrigin = Literal["cli", "mcp", "config", "cli+config", "mcp-config"]

AllowlistOrigin = Literal["mode", "operator", "precommit", "cli", "cli+operator"]


@dataclass(frozen=True)
class SelectionNames:
    """How a SKIPPED row and a selection refusal name the selection's two inputs.

    Attributes:
        allowlist: What names the scanners to run.
        exclusion: What names the scanners to leave out.
        drop_one: The sentence a refusal ends with when the two cancel out.
    """

    allowlist: str
    exclusion: str
    drop_one: str


_SELECTION_NAMES: Dict[str, SelectionNames] = {
    "cli": SelectionNames(
        allowlist="--scanners",
        exclusion="--exclude-scanners",
        drop_one="Drop one of the two flags.",
    ),
    "mcp": SelectionNames(
        allowlist="the scanners parameter",
        exclusion="the excluded_scanners parameter",
        drop_one="Drop one of the two.",
    ),
    "cli+config": SelectionNames(
        allowlist="--scanners and default_scanners in the ASH config",
        exclusion="--exclude-scanners",
        drop_one=(
            "Drop the exclusion, or change the flags or default_scanners in the "
            "operator's ASH config."
        ),
    ),
    "mcp-config": SelectionNames(
        allowlist="default_scanners in the ASH config",
        exclusion="the excluded_scanners parameter",
        drop_one=(
            "Drop the exclusion, or change default_scanners in the operator's "
            "ASH config."
        ),
    ),
    "config": SelectionNames(
        allowlist="default_scanners in the ASH config",
        exclusion="--exclude-scanners",
        drop_one=(
            "Drop the exclusion, or change default_scanners in the operator's "
            "ASH config."
        ),
    ),
}


def _key(name: str) -> str:
    """How two scanner names compare: stripped and lower-cased."""
    return name.strip().lower()


def _distinct(names: Iterable[str]) -> List[str]:
    """*names* stripped, empty ones dropped, each name once at its first position."""
    seen: Set[str] = set()
    kept: List[str] = []
    for name in names:
        key = _key(name)
        if key and key not in seen:
            seen.add(key)
            kept.append(name.strip())
    return kept


def split_values(values: Union[Iterable[Optional[str]], str, None]) -> List[str]:
    """Every item of a list parameter's values, in order.

    Each value is split on commas and each item stripped; empty items are
    dropped and a repeated item keeps its first position, so
    ``--only-scanners bandit,trivy --only-scanners bandit`` is
    ``["bandit", "trivy"]``. A single string is one value, never a sequence of
    characters; None, and a None value, count as no items.

    The one parser of list values: the CLI (cli/scan.py) and ``run_ash_scan``
    both call it, so a library caller's ``["bandit,trivy"]`` names two scanners
    as the command line does. It lives below the CLI so that the scan engine
    reaches it without importing the CLI (tests/unit/test_layer_dag_boundaries.py
    holds that), and the CLI already imports this module to build its help.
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


def _split(
    values: Optional[Sequence[str]], refusal: Optional[str] = None
) -> Tuple[str, ...]:
    """*values* split as the engine splits a selection, then each name once.

    ``split_plugin_names`` splits each value on commas and strips it, so
    ``["bandit,semgrep"]`` is two names wherever it comes from (the command line,
    ``run_ash_scan``, a config section); the empty names it keeps are dropped
    here. A list that was given and names nothing is refused with *refusal*
    when one is given, never read as "not given". Imported here, not at the top:
    the CLI imports this module when it builds its help, and the plugin config
    module brings pydantic with it.
    """
    from automated_security_helper.base.plugin_config import split_plugin_names

    names = tuple(_distinct(split_plugin_names(values or ())))
    if values and not names and refusal is not None:
        raise ScannerSelectionError(refusal)
    return names


@dataclass(frozen=True)
class ListEdit:
    """One edit of a list: ``only`` replaces it, then ``add`` appends to it,
    then ``exclude`` removes from it.

    The order inside one edit is the standard's, so an edit that names a
    scanner in both ``add`` and ``exclude`` leaves it out. Names compare
    stripped and lower-cased, as the scanner selection always compared them,
    and the first spelling of a name is the one kept.

    Attributes:
        only: The whole list, or None when the edit does not state one. An
            empty tuple states an empty list, which :meth:`SelectionLayers.fold`
            refuses for the command line; :meth:`from_section` reads a config's
            ``only: []`` as None, because there it means "no narrowing".
        add: Names appended in the order given, each unless already present.
        exclude: Names removed, every occurrence.
    """

    only: Optional[Tuple[str, ...]] = None
    add: Tuple[str, ...] = ()
    exclude: Tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Whether the edit changes nothing: no ``only``, ``add`` or ``exclude``."""
        return self.only is None and not self.add and not self.exclude

    @property
    def names_any(self) -> bool:
        """Whether the edit names a scanner to run: a non-empty ``only`` or ``add``."""
        return bool(self.only) or bool(self.add)

    def apply(self, base: Sequence[str]) -> List[str]:
        """*base* with this edit applied, each name once."""
        names = _distinct(base if self.only is None else self.only)
        present = {_key(name) for name in names}
        for name in _distinct(self.add):
            if _key(name) not in present:
                present.add(_key(name))
                names.append(name)
        dropped = {_key(name) for name in self.exclude if name.strip()}
        return [name for name in names if _key(name) not in dropped]

    @classmethod
    def from_section(cls, section: Any) -> "ListEdit":
        """The edit a config section (``default_scanners`` or its precommit twin) states.

        Reads any object with ``only``, ``add`` and ``exclude`` attributes, or a
        mapping with those keys; a missing one is empty, and so is a None
        section. An empty ``only`` reads as None: a config's ``only: []`` has
        always meant "no narrowing".
        """
        if section is None:
            return cls()

        def listed(key: str) -> Tuple[str, ...]:
            if isinstance(section, Mapping):
                value = section.get(key)
            else:
                value = getattr(section, key, None)
            if isinstance(value, str):
                value = [value]
            return tuple(value or ())

        only = listed("only")
        return cls(only=only or None, add=listed("add"), exclude=listed("exclude"))


@dataclass(frozen=True)
class FoldedSelection:
    """The fold's answer: explicit scanner names, and the layer that set them.

    Attributes:
        names: The selection with every layer applied, the command line's
            exclusions last.
        origin: None while only the registered scanners stand; "mode" for the
            mode's default set; "operator" for the operator's
            ``default_scanners``; "precommit" for ``precommit.default_scanners``;
            "cli" for the command line; "cli+operator" when the command line
            added to the operator's set.
        before_cli_exclude: *names* before the command line's exclusions were
            taken out: the allowlist an engine is given (:func:`engine_allowlist`),
            while the exclusions travel beside it as ``excluded_scanners``, so a
            SKIPPED row names them and an exclusion that cancels the selection is
            refused in the caller's words. Left out, it is *names*.
        stated: Whether a layer stated the list rather than editing the
            registered scanners: the mode's default set, an ``only`` of either
            config section, ``--only-scanners``, or the deprecated ``--scanners``
            as the whole selection. A stated list stays an explicit allowlist
            even when it names every registered scanner (:func:`engine_allowlist`).
        requested_additions: The command line's additions (``--add-scanners``,
            or the deprecated ``--scanners`` added to a layer that names
            scanners), less the command line's exclusions, when no layer stated a
            list; empty when one did. The engine and the workspace pre-check
            judge these names on their own, as they judge an allowlist: before
            the registered scanners were made explicit such an addition was the
            whole selection, and one that names no scanner the run registers is
            still refused before the run. Judged beside the registered scanners
            the fold adds it to, it would always partly resolve and run them all.
            An addition beside a name that resolves is not refused; the scan
            phase reports the rest. When a scanner class in scope declares no
            name, both checks defer, as they do for an allowlist, and the scan
            phase reports an addition that names nothing.
    """

    names: List[str]
    origin: Optional[AllowlistOrigin]
    before_cli_exclude: Optional[List[str]] = None
    stated: bool = False
    requested_additions: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.before_cli_exclude is None:
            object.__setattr__(self, "before_cli_exclude", list(self.names))


#: The refusal of a command-line list that was given and names no scanner. The CLI,
#: ``run_ash_scan`` and the MCP workspace tool refuse it first, in their own words
#: (the tool fills in its parameter's name); this one is for a caller that builds
#: the layers itself. An empty allowlist means "every scanner" further down, and an
#: empty addition would hide a typo.
EMPTY_LIST_TEXT = "{name} needs at least one value; omit it to use the configured list."

#: The refusal of a config list that was given and names no scanner.
EMPTY_CONFIG_NAME_TEXT = (
    "{key} names no scanner: an empty name is not a scanner name. Refused rather "
    "than read as no narrowing."
)

#: The refusal of a config section's edit whose ``exclude`` leaves no scanner.
EMPTIED_BY_CONFIG_TEXT = (
    "{section} in the ASH config selects no scanner: its exclude takes out every "
    "name its only and add give. Refused rather than run: an empty selection "
    "would mean every scanner further down."
)


def _split_config_edit(edit: ListEdit, section: str) -> ListEdit:
    """A config section's edit with every list split, its given empty lists refused.

    An ``only`` or ``add`` that holds values but names no scanner is refused
    (``default_scanners.only names no scanner: ...``); an ``exclude`` that
    names nothing excludes nothing, as it always has.
    """
    return ListEdit(
        only=None
        if edit.only is None
        else _split(edit.only, EMPTY_CONFIG_NAME_TEXT.format(key=f"{section}.only")),
        add=_split(edit.add, EMPTY_CONFIG_NAME_TEXT.format(key=f"{section}.add")),
        exclude=_split(edit.exclude),
    )


def _applied_config_edit(edit: ListEdit, names: List[str], section: str) -> List[str]:
    """*names* with a config section's edit applied, refused when it leaves none.

    An edit that empties a list that held names, or that names scanners and
    excludes them all, is refused. An empty list stays empty without a refusal:
    with nothing registered there is nothing to judge.
    """
    edited = edit.apply(names)
    if not edited and (names or edit.names_any):
        raise ScannerSelectionError(EMPTIED_BY_CONFIG_TEXT.format(section=section))
    return edited


@dataclass(frozen=True)
class SelectionLayers:
    """The scanner selection's layers, lowest first, as one run states them.

    Attributes:
        mode_default: The mode's default set: precommit's five scanners in
            ``--mode precommit``, empty in every other mode.
        precommit: ``precommit.default_scanners``, read only in precommit mode.
        workspace_required: The workspace policy's required scanners.
        cli: ``--only-scanners``, ``--add-scanners`` and ``--exclude-scanners``
            (their variables, and the ``run_ash_scan`` parameters of the same
            names).
        legacy: The deprecated ``--scanners`` (``ASH_SCANNERS``,
            ``run_ash_scan(scanners=...)``), which keeps its 3.8 meaning until
            4.0: added to a lower layer that names scanners, the whole selection
            otherwise.
    """

    mode_default: Sequence[str] = ()
    precommit: ListEdit = ListEdit()
    workspace_required: Sequence[str] = ()
    cli: ListEdit = ListEdit()
    legacy: Sequence[str] = ()

    @classmethod
    def from_command_line(
        cls,
        *,
        scanners: Sequence[str] = (),
        only: Optional[Sequence[str]] = None,
        add: Sequence[str] = (),
        exclude: Sequence[str] = (),
    ) -> "SelectionLayers":
        """The layers of a run that applies no mode default and no precommit keys.

        A workspace run and its dry run state only the command line: *scanners*
        is the deprecated ``--scanners``, *only*, *add* and *exclude* the three
        standard spellings; *only* is None when it was not given.
        """
        return cls(
            cli=ListEdit(
                only=None if only is None else tuple(only),
                add=tuple(add or ()),
                exclude=tuple(exclude or ()),
            ),
            legacy=tuple(scanners or ()),
        )

    def fold(
        self, universe: Sequence[str], operator: ListEdit = ListEdit()
    ) -> FoldedSelection:
        """The whole selection, every layer applied lowest first.

        *universe* is every registered scanner's selectable name: the built-in
        default made explicit, so "every scanner" is never an empty list here
        and ``--add-scanners X`` always adds to something real. The mode's
        default set replaces it; *operator* (the config's resolved
        ``default_scanners``, overrides already in it) edits it, then
        ``precommit``; the workspace's required scanners are added unless
        ``--only-scanners`` is given; then the command line. ``--only-scanners``
        replaces everything below it. The deprecated ``--scanners`` is added to
        a lower layer that names scanners (the mode's set, an ``only`` or
        ``add`` of either config section) and is the whole selection otherwise,
        its 3.8 meaning. ``--add-scanners`` appends, and ``--exclude-scanners``
        removes last, so an exclusion wins over every inclusion. The answer
        keeps the names as they stood before those exclusions
        (``before_cli_exclude``), for :func:`engine_allowlist`.

        Raises:
            ScannerSelectionError: For ``--add-scanners`` together with
                ``--scanners``, ``--only-scanners`` together with either (each
                pair mixes a whole-selection meaning with an additive one), and
                a command-line list that was given and names no scanner; the CLI
                and ``run_ash_scan`` refuse those first in their own words, as
                the MCP workspace tool refuses an empty ``scanners``, so this is
                the refusal for any other caller. Also for a config section
                whose ``only`` or ``add`` was given and names no scanner, and
                for one whose ``exclude`` leaves no scanner.

        Every list is split first, as the engine splits a selection: names
        joined by commas are several names, and empty names are dropped.
        """
        only = None if self.cli.only is None else _split(self.cli.only)
        if only is not None and not only:
            raise ScannerSelectionError(EMPTY_LIST_TEXT.format(name="only_scanners"))
        add = _split(self.cli.add, EMPTY_LIST_TEXT.format(name="add_scanners"))
        legacy = _split(self.legacy, EMPTY_LIST_TEXT.format(name="scanners"))
        _refuse_mixed_command_line(only, add, legacy)
        operator = _split_config_edit(operator, "default_scanners")
        precommit = _split_config_edit(self.precommit, "precommit.default_scanners")
        mode_default = _split(self.mode_default)

        names = _distinct(universe)
        origin: Optional[AllowlistOrigin] = None
        stated = False
        if mode_default:
            names, origin, stated = list(mode_default), "mode", True
        if not operator.is_empty:
            names = _applied_config_edit(operator, names, "default_scanners")
            origin, stated = "operator", stated or operator.only is not None
        if not precommit.is_empty:
            names = _applied_config_edit(precommit, names, "precommit.default_scanners")
            origin, stated = "precommit", stated or precommit.only is not None
        if only is not None:
            names, origin, stated = list(only), "cli", True
        else:
            names = ListEdit(add=_split(self.workspace_required)).apply(names)
            if legacy:
                if mode_default or operator.names_any or precommit.names_any:
                    names = ListEdit(add=legacy).apply(names)
                    origin = "cli+operator" if origin == "operator" else "cli"
                else:
                    names, origin, stated = list(legacy), "cli", True
            if add:
                names = ListEdit(add=add).apply(names)
                origin = "cli+operator" if origin == "operator" else "cli"
        exclude = _split(self.cli.exclude)
        requested_additions: Tuple[str, ...] = ()
        if not stated:
            requested_additions = tuple(
                ListEdit(add=(*legacy, *add), exclude=exclude).apply(())
            )
        return FoldedSelection(
            names=ListEdit(exclude=exclude).apply(names),
            origin=origin,
            before_cli_exclude=names,
            stated=stated,
            requested_additions=requested_additions,
        )


def _refuse_mixed_command_line(
    only: Optional[Tuple[str, ...]], add: Tuple[str, ...], legacy: Tuple[str, ...]
) -> None:
    """Refuse the command-line pairs that mix a whole selection with an addition."""
    if only is not None and add:
        raise ScannerSelectionError(
            "only_scanners cannot be combined with add_scanners: "
            "only_scanners already states the whole selection."
        )
    if only is not None and legacy:
        raise ScannerSelectionError(
            "only_scanners cannot be combined with scanners, which is "
            "deprecated: only_scanners already states the whole selection."
        )
    if legacy and add:
        raise ScannerSelectionError(
            "scanners cannot be combined with add_scanners: scanners is "
            "deprecated and states the whole selection outside precommit "
            "mode. Use only_scanners for the whole selection, or move every "
            "name to add_scanners."
        )


def engine_allowlist(
    folded: FoldedSelection,
    universe: Sequence[str],
    cli_excluded: Sequence[str],
) -> Tuple[List[str], List[str]]:
    """The allowlist an engine takes for *folded*, and the names that match nothing.

    The allowlist is the fold before the command line's exclusions
    (``before_cli_exclude``); the exclusions travel beside it, as the engine's
    ``excluded_scanners``, so ``--only-scanners a --exclude-scanners a`` is still
    refused by the engine in its own words.

    It is the engine's empty allowlist, no narrowing, in two cases. When only
    the registered scanners stand (no layer edited them, as in a run with no
    selection flags or with exclusions alone), the run is the base's. When the
    fold started from the registered scanners, every edit kept each one the
    command line did not exclude, at least one is left, and no name outside
    them was added, the run runs exactly as a run with no selection flags, each
    scanner's own ``enabled`` setting still deciding.

    Every other fold is the explicit allowlist:
    - a list a layer stated (``FoldedSelection.stated``) stays a list, as at the
      base, even when it names every registered scanner;
    - a fold that adds a name no registered scanner goes by stays explicit, so
      the scan phase records that name as requested and not run and names the
      module to load for a scanner ASH ships, as it does for any unknown name;
    - a fold whose command-line exclusions take out every registered scanner
      stays explicit, so the engine refuses a selection its exclusions cancel;
      read as "every scanner", it would run nothing and report itself clean.

    The second list is the fold's names that match no registered scanner, for a
    caller that reports them; the scan phase already does.

    With nothing registered there is nothing to judge against, and the fold
    stands as given, as every selection refusal defers that case.

    Args:
        folded: The selection, :meth:`SelectionLayers.fold`'s answer.
        universe: The registered scanners' selectable names.
        cli_excluded: The command line's exclusions.
    """
    included = (
        folded.before_cli_exclude
        if folded.before_cli_exclude is not None
        else folded.names
    )
    registered = {_key(name) for name in universe if name.strip()}
    if not registered:
        return list(included), []
    outside = [name for name in included if _key(name) not in registered]
    if folded.origin is None:
        return [], outside
    held = {_key(name) for name in included}
    left = registered - {_key(name) for name in cli_excluded if name.strip()}
    if not folded.stated and not outside and left and left <= held:
        return [], []
    return list(included), outside


def selection_names(origin: SelectionOrigin = "cli") -> SelectionNames:
    """The names for *origin*'s selection inputs; the CLI's for any other value."""
    return _SELECTION_NAMES.get(origin, _SELECTION_NAMES["cli"])


def selection_after_exclusions(
    enabled: Sequence[str],
    excluded: Sequence[str],
    origin: SelectionOrigin = "cli",
) -> List[str]:
    """The allowlist *enabled* leaves once the names in *excluded* are taken out.

    Names are compared lower-cased and stripped, as the subtraction always
    compared them. An empty *enabled* comes back empty: an allowlist that was
    never given means no narrowing, and exclusions alone narrow the run in
    ScanPhase.

    Args:
        enabled: The ``--scanners`` names, or the MCP workspace tool's
            ``scanners``, already split on commas.
        excluded: The ``--exclude-scanners`` names, or its ``excluded_scanners``.
        origin: Who made the selection; the refusal names that caller's own
            inputs, the flags or the parameters.

    Raises:
        ScannerSelectionError: When *excluded* takes out every name in a
            non-empty *enabled*. Refused rather than resolved to either reading.
            Once the subtraction has run, an allowlist emptied by exclusions
            looks like one never given, and the scan phase reads an empty
            allowlist as "run every scanner": on a host with five of the ten
            tools installed, ``--scanners detect-secrets
            --exclude-scanners detect-secrets`` would run the nine scanners
            nobody asked for and SKIP the one that was. Running nothing instead
            would put every scanner in SKIPPED, which the completeness gate
            tolerates one entry at a time, so it would be a silent zero rather
            than a visible refusal.
    """
    # A stray comma ("--scanners bandit,") leaves an empty name, which names no
    # scanner and is no exclusion either. Left in, it survived the subtraction
    # and the refusal below never fired: "--scanners bandit, --exclude-scanners
    # bandit" came back as [""], and the later check called that a misspelling
    # of an empty name. An allowlist of nothing but empty names is left as given
    # so the check for names that match no scanner still refuses it.
    named = [name for name in enabled if name.strip()]
    if named:
        enabled = named
    excluded = [name for name in excluded if name.strip()]
    if not enabled or not excluded:
        return list(enabled)
    excluded_keys = {name.lower().strip() for name in excluded}
    remaining = [name for name in enabled if name.lower().strip() not in excluded_keys]
    if remaining:
        return remaining
    names = selection_names(origin)
    raise ScannerSelectionError(
        f"Every scanner named by {names.allowlist} is also named by "
        f"{names.exclusion}, so the selection cancels itself: "
        f"selected {', '.join(enabled)}; excluded {', '.join(excluded)}. "
        "Refused rather than guessed: an empty allowlist means "
        "'every scanner' further down, so this would silently run "
        "the scanners you excluded and skip the ones you chose. "
        f"{names.drop_one}"
    )


def refuse_selection_matching_no_scanner(
    requested: Sequence[str],
    registered_names: Iterable[str],
    origin: SelectionOrigin = "cli",
) -> None:
    """Raise ScannerSelectionError when none of *requested* is registered.

    Names are compared lower-cased and stripped, as ScanPhase compares them. A
    partly unresolvable allowlist is not refused: such a run still scans what did
    resolve, and ScanPhase warns about the rest.

    Args:
        requested: The ``--scanners`` names, after ``--exclude-scanners``, or the
            MCP workspace tool's ``scanners`` after its ``excluded_scanners``.
        registered_names: The registered scanners' selectable names.
        origin: Who made the selection; the refusal names that caller's own
            input, the flag or the parameter.
    """
    registered = sorted({name.lower().strip() for name in registered_names})
    if not requested or not registered:
        return
    if any(name.lower().strip() in registered for name in requested):
        return
    shown = sorted(name for name in requested if name.strip()) or ["(an empty name)"]
    raise ScannerSelectionError(
        "None of the requested scanners exist: "
        f"{', '.join(shown)}. "
        f"Registered scanners: {', '.join(registered)}. "
        "Refused rather than scanned, because an allowlist that "
        "matches nothing selects nothing: every scanner would be "
        "recorded SKIPPED, the run would produce no findings, and a "
        "scan that checked nothing would report itself clean. Check "
        "the spelling -- names use hyphens, not underscores -- or "
        f"drop {selection_names(origin).allowlist} to run them all."
    )


def exclusions_matching_no_scanner(
    excluded: Iterable[str],
    registered_names: Iterable[str],
) -> List[str]:
    """The names in *excluded* that no registered scanner goes by.

    An exclusion that matches nothing is not refused: a command line shared by
    several ASH versions or installs may name a scanner this one does not have.
    But it is silent, and a misspelled exclusion ("--exclude-scanners
    detect_secrets") leaves the scanner the operator meant to leave out running,
    so the caller says so.

    Names compare lower-cased and stripped, as the subtraction and ScanPhase
    compare them. Each name comes back once, in the spelling it was given.
    Empty names (a stray comma) are not reported. With no registered names there
    is nothing to compare against, and the answer is empty.

    Args:
        excluded: The ``--exclude-scanners`` names, or the MCP workspace tool's
            ``excluded_scanners``.
        registered_names: The registered scanners' selectable names.
    """
    registered = {name.lower().strip() for name in registered_names}
    if not registered:
        return []
    unmatched: Dict[str, str] = {}
    for name in excluded:
        key = name.lower().strip()
        if key and key not in registered:
            unmatched.setdefault(key, name.strip())
    return list(unmatched.values())


def _normalized(names: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(n.strip().lower() for n in names if n.strip()))


def selection_marker(
    only: Iterable[str], add: Iterable[str], exclude: Iterable[str] = ()
) -> str:
    """The host's ``default_scanners`` edit, for the inner run to check.

    Keys ``add`` and ``only``, and ``exclude`` when it names a scanner, sorted;
    names lower-cased and stripped, each once. Leaving an empty ``exclude`` out
    keeps the marker readable by an inner run whose check knows only the two
    older keys, for every edit that excludes nothing.
    """
    marker = {"only": _normalized(only), "add": _normalized(add)}
    excluded = _normalized(exclude)
    if excluded:
        marker["exclude"] = excluded
    return json.dumps(marker, sort_keys=True)


#: The key sets a marker may hold: a host before ``exclude`` existed wrote the
#: first, and its ``exclude`` reads as empty.
_MARKER_KEYS = ({"only", "add"}, {"only", "add", "exclude"})


def refuse_unmet_selection_marker(
    marker: str,
    only: Iterable[str],
    add: Iterable[str],
    exclude: Iterable[str] = (),
) -> None:
    try:
        wanted = json.loads(marker)
        ok = (
            isinstance(wanted, dict)
            and set(wanted) in _MARKER_KEYS
            and all(
                isinstance(wanted[key], list)
                and all(isinstance(n, str) for n in wanted[key])
                for key in wanted
            )
        )
    except ValueError:
        ok = False
    if not ok:
        raise ASHConfigValidationError(
            "The default_scanners check this scan was asked to make is not "
            "readable, so no scanner was started."
        )
    if json.loads(
        selection_marker(wanted["only"], wanted["add"], wanted.get("exclude", []))
    ) != json.loads(selection_marker(only, add, exclude)):
        raise ASHConfigValidationError(
            "The default_scanners this scan settled differs from the one the "
            "host read from the operator's config, so no scanner was started. "
            "The operator's config may not be mounted in the container, or the "
            "image reads it differently."
        )
