# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What an operator file in another git checkout still sets for the trusted base,
and what no config but the operator's may loosen.

Why this exists
---------------
A config file inside any git checkout, not only the scanned one, cannot grant
(``config/sandbox_grants.py``). An ``ASH_CONFIG`` or ``trusted_config_path`` file
that sits in a checkout other than the scanned one is therefore not the trusted
base the scanned repository's config is held to; ``resolve_config`` builds that
base from the defaults instead (``trusted_base_config``). Taking the whole file
out of the base also took out what the file sets to restrict. An operator who
keeps ``ASH_CONFIG`` in a dotfiles checkout and lowers an archive extraction
limit there found the repository's config capped at the default, not at the
operator's value.

What is kept
------------
``keep_restrictions`` narrows the base with the settings of the file that only
restrict, and nothing else. They are the settings the confinement steps already
let a file the repository wrote set, because they cannot widen anything:
- each archive extraction limit (``config/archive_limits.py``), at the lower of
  the file's value and the base's;
- a scanner option set to a value that only narrows what the tool does
  (``TIGHTENING_VALUES``: semgrep and opengrep ``metrics: off``, trivy
  ``disable_telemetry: true``), when the file wrote it;
- a ``network_scanners`` list, as a limit (``SandboxConfig.network_limit``): a
  scanner outside it gets no network. The list is not kept as a list, because a
  list replaces the scanners' declared needs and so can add network;
- each of the operator's floors (``keep_operator_floors``) the file wrote in the
  direction that narrows: a plugin it turns off, ``offline: true``, an mcp-config
  check it turns on or a prefix list it narrows, trivy-repo's ``scanners`` without
  ``misconfig`` or ``vuln``, guarddog's ``verify`` or syft's sdist harvest off, a
  lower ``max_sdist_mb``. The base is held to each the way a config that is not the
  operator's is held to the base, except for the lists. A prefix list keeps what both
  lists admit, takes the file's over an empty base list, which admits every address,
  and keeps the base's own where the two share nothing, except that a ``.`` entry is
  under any list and allows no command: a command list the file gives ``.`` leaves
  the base holding ``.`` alone, so no stdio command is allowed and each one is
  reported under ``MCP-COMMAND-PREFIX``. trivy-repo's ``scanners``
  keeps the base's entries less ``misconfig`` and ``vuln`` where the file's list lacks
  them; where that leaves nothing it takes the file's entries less those two where
  the base's list lacks them, and where that leaves nothing too the base keeps its
  own list. So the base never admits an address it did not admit, or gains
  ``misconfig`` or ``vuln``. The options that choose rather than restrict (trivy-repo's
  ``module_dir``, actionlint's programs, cfn-guard's
  ``rules_paths``, trivy's ``scanners``) are not kept: a file in a checkout cannot
  choose them for the base.
Every other setting of the file falls to the defaults with its grants.

The operator's floors
---------------------
``keep_operator_floors`` runs in ``resolve_config``'s confinement block, for every
config that is not the operator's: a file inside the scanned tree or a git
checkout, one an MCP client delivered, and an MCP client's overrides. It reads
the trusted base with the scanners and converters sections the operator's own
chain files wrote, with their own ``patch`` operations applied, merged over it
(``resolve_config._with_operator_chain_plugins``) and the operator's
``--config-overrides`` replayed, and changes the resolved config in place. Where
none of the operator's own chain files wrote or patched one of those sections,
that view is the trusted base itself, which is the value ``set_by_operator``
compares with. Such a config replaces the operator's config rather than adding to
it, so a section or option it leaves out comes back as the plugin's default. For
these settings that default would run or send more than the operator chose. An
off-host scanner the operator turns off (the eight ``/scanners/<name>/**``
sections of ``ALWAYS_DENIED_PATHS``) stays off. A delivered file cannot write
those sections, so it always leaves them out, and an in-tree file that sets
``enabled: true`` is named in a warning and may still turn one of them off. A
section such a file writes as one value or a list instead of a mapping holds no
switch and reads as on, so it is replaced by one that turns the scanner off, and
named.

mcp-config's five checks resolve to the operator's value or the config's,
whichever is on. Its two prefix lists keep only the entries under one of the
operator's prefixes, compared with the scanner's own URL and command-path
matching. A command entry is matched as the scanner matches a command, as written,
so a bare name such as ``npx`` is kept only where the operator's list allows that
bare command, and an entry that is a path only under one of the operator's paths. An
empty list, or one with nothing left, keeps the operator's list, and an operator who
sets no list accepts any.

trivy-repo's ``module_dir``, actionlint's ``shellcheck`` and ``pyflakes``, and
cfn-guard's ``rules_paths`` name what the operator chose for a scanner to run with:
a directory of modules, two programs, a set of rules. Where the operator sets one,
the operator's value stands. A config that leaves it out, sets it empty, or sets
another value is given a copy of the operator's, which the scanner then takes as
the operator's (``set_by_operator``) where the trusted base holds that value; under
an operator's own chain that extends a file in the scanned tree it may not
(Limits). Without it the scanner runs without the operator's modules or rules, or,
for the two programs, accepts the flag's own name and looks it up on PATH in place
of the operator's. Where the operator sets none,
the config's value is left to the scanner, which holds it to its own checks
(``utils/config_trust.operator_path``). trivy-repo's ``secret_config_file`` is not
among them, because ``confine_scanner_config_files`` already gives it the trusted
base's value.

Such a config may turn off the network fetching these settings control, and may not
turn it on past the operator's value. A scanner the operator sets ``offline: true``
stays offline, whether the config leaves the option out or sets it false.
guarddog's ``verify`` and syft's sdist harvest (``enabled``, and a ``max_sdist_mb``
above the operator's) are on only where the operator's config has them on.
trivy-repo runs ``misconfig``, whose Terraform checks fetch the module sources a
``.tf`` file names, and ``vuln``, which opens the vulnerability database, only when
the operator's ``scanners`` list holds them; a list left with nothing takes the
operator's. trivy's own ``scanners`` list is the operator's wherever the operator
sets one: trivy takes no other set from such a config, and its default holds ``vuln``.
checkov, grype and syft and the sdist-lock-harvester converter fetch when they run
online (policies, a database, update checks, the sdists a lockfile pins), so a
switch the operator turns off for one of them stays off, as it does for the eight
off-host scanners. A delivered file that writes ``offline``, ``verify``, the sdist
harvest or either trivy ``scanners`` list is refused, as before, unless it writes
the operator's own value, so for those the floor acts on what it leaves out. Other
fetches are not held here: guarddog's ``sandbox`` setting, and the tool a scanner's
dependency check installs.

What is not done here
---------------------
A file an MCP client delivered keeps nothing here: its base is the defaults, so
the caller does not call ``keep_restrictions`` for it. ``keep_operator_floors``
holds it, like every config that is not the operator's, to the operator's
floors. A file outside every checkout is the operator's own and is the base
whole. The file's sandbox mode is carried by ``trusted_base_config`` on its own,
as it was.

``honor_ignore_files`` is not kept in either direction. ``false`` makes the scan
read the paths a repository's ``.gitignore`` and ``.ignore`` files leave out
(``node_modules/``, ``.venv/``, ``.env``), so it widens what a scan reads and
what the operator's reporters can send off the host; the confinement step
(``confine_honor_ignore_files``) therefore takes it from the base, and a file
in another checkout sets it only through ``--no-honor-ignore-files`` or
``--config-overrides``.

Limits
------
- No warning names a setting that fell to the defaults; the base is built before
  any file is compared with it.
- The limit from a ``network_scanners`` list is read off the base by
  ``resolve_config`` right after ``trusted_base_config`` returns and handed to
  ``confine_sandbox_grants``, because the later rebuilds of the trusted sandbox
  settings (the file's own sandbox section, the operator's overrides) do not
  carry a private attribute. An operator override of ``network_scanners``
  replaces the limit, as an override replaces the other base values.
- An operator file outside every checkout whose chain extends a file in another
  checkout is a file in a checkout for the base (``trusted_base_config``), so only
  what its chain writes that narrows is kept; a looser value its own file writes is
  not. When the extended file is in the scanned tree, nothing of that chain is kept
  for the base, which is the defaults or ``ASH_CONFIG``'s config; the floors' view
  gives the operator's own values only where that chain is the configuration's own.
- Where a file in another checkout writes a prefix list that shares nothing with the
  base's, the base keeps its own list, so that file's narrowing of the list is lost:
  an empty list would admit every address. The same holds for trivy-repo's
  ``scanners`` where both lists hold nothing but ``misconfig`` and ``vuln`` and share
  neither, such as a file's ``[misconfig]`` or ``[]`` over a base's ``[vuln]``: the
  only list both admit is empty, and an empty list gives trivy its own default. A
  ``.`` entry in a command list is the one exception among the prefix lists: it is
  under any list and allows no command, so the base ends holding ``.`` alone, which
  allows no stdio command.
- The floors' view applies each of the operator's own chain files' ``patch``
  operations under ``/scanners`` and ``/converters``, and one at the whole document,
  to what that file and its own bases wrote, as the chain load applies them, and the
  file that extends it then merges that result over its earlier bases'. A ``remove``
  of a place only a repository file wrote is left out, and so is one whose last step
  the view holds only under a respelling of it (the step with every ``-`` as ``_``
  or every ``_`` as ``-``) where a repository file wrote that step spelled as the
  pointer spells it: the chain load resolves the step as written first and takes
  that key, so the operator's own list under the respelling stays in the view. An
  index operation is left out where the last write of the
  list's place before it, in the chain load, is a repository file's, wherever it
  sits under that file, a key a repository file wrote counting wherever it reads
  as the list's with every ``-`` as ``_``, and an owned file's key only where it is
  the list's key or one uniform respelling of it (the pointers of its operations
  are matched with every ``-`` as ``_``, wider than the load matches them); the
  trusted base's value, or the operator's own list, then stands there. An
  append at ``-`` is not an index operation and applies to the operator's own
  list, and a non-index ``add`` or ``replace`` there sets the operation's own
  value. That reading of a key has a cost: where an owned file's key spelled with
  both separators is joined onto the list after a repository file's write, or a
  repository file's key so spelled, written after the operator's own last write of
  the list, is kept beside it, the operator's own index operation is left out
  though the chain load applies it to the operator's list. The floor is then that
  list as it stood before the operation, and the warning names the setting where
  that changes the config's list: an entry the operation put in can be dropped,
  and where no entry of the config's list is under the floor, as after a replace of
  the list's only entry, the config takes the entry the operation took out. A chain the
  configuration does not hold (``trusted_config_path``'s,
  or ``ASH_CONFIG``'s when a repository config is selected) adds nothing beyond the
  trusted base, which is the defaults, or ``ASH_CONFIG``'s config, when that chain
  extends a file in the scanned tree (``trusted_base_config``). On that route a
  value the floors copy in from the operator's own chain files is not in the
  trusted base ``set_by_operator`` compares with, so where a scanner checks it that
  way (trivy's ``scanners``, the four tool options) it still reads as not the
  operator's.
"""

from __future__ import annotations

import copy
import posixpath
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from automated_security_helper.config.tool_config_trust import (
    TIGHTENING_VALUES,
    _MISSING,
    Landing,
    _covered,
    _file_wrote,
    _get,
    _options_mapping,
    _options_of,
    _plugin_sections,
    _same_option_value,
    _set,
    _spellings_in,
    _trusted_option,
    _wrote,
    landings_of,
    replay_overrides_onto,
)
from automated_security_helper.config.untrusted_source import (
    IN_TREE_OR_DELIVERED,
    UntrustedSource,
)
from automated_security_helper.base.extraction_limits import EXTRACTION_LIMIT_OPTIONS
from automated_security_helper.models.vocab import PluginKind
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.mcp_config.model import (
    command_prefix_matches,
    split_url,
    url_prefix_matches,
)

if TYPE_CHECKING:
    from automated_security_helper.config.ash_config import AshConfig


def keep_restrictions(base: "AshConfig", source: "AshConfig") -> None:
    """Narrow *base*, changed in place, with what *source* sets that only restricts.

    Args:
        base: A trusted base that is not *source*: the defaults, or a config
            copied for the purpose. It is changed; *source* is not.
        source: The operator's config from a file in another git checkout.
    """
    _keep_archive_limits(base, source)
    _keep_tightening_values(base, source)
    _keep_network_limit(base, source)
    _keep_floors(base, source)


def _keep_archive_limits(base: "AshConfig", source: "AshConfig") -> None:
    held = base.converters.archive.options
    given = source.converters.archive.options
    for name in EXTRACTION_LIMIT_OPTIONS:
        setattr(held, name, min(getattr(held, name), getattr(given, name)))


def _keep_tightening_values(base: "AshConfig", source: "AshConfig") -> None:
    from automated_security_helper.config.client_scanner_exclusions import (
        _scanner_sections,
    )

    for (scanner, name), values in TIGHTENING_VALUES.items():
        for _key, section in _scanner_sections(source, scanner):
            options = _options_of(section)
            written = _get(options, name)
            if not _wrote(options, name, written) or written not in values:
                continue
            for _held_key, held_section in _scanner_sections(base, scanner):
                held = _options_of(held_section)
                if held is not None:
                    _set(held, name, written, None)


def _keep_network_limit(base: "AshConfig", source: "AshConfig") -> None:
    listed = source.sandbox.network_scanners
    if listed is None:
        return
    held = base.sandbox.network_limit
    base.sandbox.network_limit = (
        list(listed) if held is None else [name for name in held if name in listed]
    )


def _keep_floors(base: "AshConfig", source: "AshConfig") -> None:
    """Hold *base* to each operator floor *source* wrote, in the direction that narrows.

    The floors run with *base* in the config's place and what *source* wrote in the
    operator's place, with ``narrow_only`` set, so every rule only narrows *base*.
    A prefix list keeps the addresses both lists admit, takes *source*'s over an
    empty one, which admits every address, and stays *base*'s own where the two
    share nothing, except that a ``.`` entry, which is under any list and allows no
    command, leaves *base* holding ``.`` alone. trivy-repo's ``scanners`` drops from
    *base*'s list each of
    ``misconfig`` and ``vuln`` that *source*'s list lacks; where that leaves nothing
    it takes *source*'s entries less those two where *base*'s list lacks them, and
    where that leaves nothing too it stays *base*'s own, so *base* never gains
    either. The floors are: a plugin
    turned off, ``offline: true``, an mcp-config check turned on or a prefix list
    narrowed, trivy-repo's ``scanners`` without ``misconfig`` or ``vuln``, guarddog's
    ``verify`` or syft's sdist harvest off, a lower ``max_sdist_mb``. Only what
    *source* wrote counts, because *base* can be the config of ``ASH_CONFIG`` and a
    default the file never wrote must not lower what that file set. The options that
    choose rather than restrict (``OPERATOR_SET``, ``OPERATOR_LIST``) are left out:
    carried, they would become the trusted base's values, which ``set_by_operator``
    takes as the operator's, so a file in a checkout would choose them. The names the
    steps return are not wanted: nothing is warned about here.
    """
    from automated_security_helper.config.client_scanner_exclusions import (
        _scanner_sections,
    )

    extra = getattr(base.scanners, "__pydantic_extra__", None)
    for kind, name in _switch_plugins():
        for key, section in _sections_for(source, kind, name):
            if _wrote_off(source, kind, key, section):
                _turn_off(base, [], kind, name)
                break
    for (scanner, option), floor in OPERATOR_FLOORS.items():
        if floor.rule in (OPERATOR_SET, OPERATOR_LIST):
            continue
        parts = option.split(".")
        for key, section in _scanner_sections(source, scanner):
            written = _written(source, key, section, parts, floor)
            if written is not _MISSING:
                _hold_floor(
                    base, [], scanner, option, floor, written, extra, narrow_only=True
                )
    for key, section in _plugin_sections(source.scanners):
        if _wrote_offline(source, key, section):
            _hold_floor(
                base, [], key, "offline", _OFFLINE, True, extra, narrow_only=True
            )


def _wrote_off(config: "AshConfig", kind: PluginKind, key: str, section: Any) -> bool:
    """Whether the config wrote the plugin's section ``key`` with its switch off."""
    from automated_security_helper.base.plugin_config import section_enabled

    if section_enabled(section):
        return False
    if isinstance(section, dict):
        return "enabled" in section
    return _file_wrote(
        config, (kind.section, key, "enabled"), getattr(section, "enabled", None)
    )


def _written(
    config: "AshConfig", key: str, section: Any, parts: Sequence[str], floor: Floor
) -> Any:
    """The value the config wrote for the option at ``parts`` in the scanner section
    ``key``, as the floor's kind; _MISSING when it wrote none, or one the scanner
    would refuse."""
    options = _options_of(section)
    if options is None:
        return _MISSING
    holder, spelling, raw = _locate(options, parts)
    if spelling is None or raw is None:
        return _MISSING
    path = ("scanners", key, "options", *parts)
    if not isinstance(holder, dict) and not _file_wrote(config, path, raw):
        return _MISSING
    return _typed(floor, raw)


def _wrote_offline(config: "AshConfig", key: str, section: Any) -> bool:
    """Whether the config wrote ``offline: true`` in the scanner section ``key``."""
    if not _sets_offline(section):
        return False
    if isinstance(section, dict):
        return True
    return _file_wrote(config, ("scanners", key, "options", "offline"), True)


def keep_operator_floors(
    config: "AshConfig",
    trusted_config: "AshConfig",
    config_overrides: Optional[Sequence[str]],
    in_tree: Sequence[Path],
    source: UntrustedSource = IN_TREE_OR_DELIVERED,
) -> None:
    """Hold a config that is not the operator's to the operator's floors, in place.

    A floor is a setting such a config may narrow but not loosen past the
    operator's value, or past the plugin's default where the operator sets none;
    turning network fetching on is one such loosening. A path or program the
    operator sets (``OPERATOR_SET``) may not be changed at all, nor may trivy's
    ``scanners`` list where the operator sets one (``OPERATOR_LIST``).
    The config replaces the operator's config rather than adding to it, so a
    section or option it leaves out reads as the plugin's default and is held to the
    floor like a value it writes: it takes the operator's value where the default
    would loosen it, and keeps the default where that is already narrower
    (guarddog's ``verify`` left out stays off). trivy-repo's ``scanners`` list is
    held member by member (``KEPT_OUT``): left out, it is the plugin's default less
    each member the floor names that the operator's list lacks, so an operator's
    ``[vuln, secret]`` gives ``[vuln, secret, license]``. One warning names each
    setting the config wrote that this step replaced, never its value; an omission
    is not the config's choice and is not named.

    Args:
        config: The resolved AshConfig, changed in place.
        trusted_config: The operator's floors: the trusted base ``resolve_config``
            built for the sandbox settings (the defaults or the config of
            ``ASH_CONFIG``'s file outside every checkout, either narrowed by an
            operator file in another checkout, or the operator's config outside the
            tree), with the scanners and converters sections the operator's own
            chain files wrote, their own ``patch`` operations applied, merged over
            it. It is only read.
        config_overrides: ``--config-overrides``. Those under ``scanners`` and
            ``converters`` are replayed onto ``trusted_config``, as
            ``confine_scanner_config_files`` replays them, so an override still
            sets a floor.
        in_tree: The config files that are not the operator's, named in the
            warning.
        source: Why those files are not the operator's, and the fix, for the
            warning.
    """
    from automated_security_helper.config.config_sources import describe_config_path

    typed = [
        override
        for override in config_overrides or []
        if override.partition("=")[0].removesuffix("+").strip().split(".")[0]
        in ("scanners", "converters")
    ]
    landings: List[Landing] = []
    if typed:
        # The fold respells a scanners override onto the trusted base's own
        # section key, as confine_scanner_config_files does, and leaves the rest
        # as written. confine_scanner_config_files already reports each scanners
        # override the base could not take, so none is reported again here.
        from automated_security_helper.config.resolve_config import (
            _folded_onto_trusted,
        )

        folded = _folded_onto_trusted(trusted_config, typed, config, section="scanners")
        replay = replay_overrides_onto(trusted_config, folded)
        trusted_config = replay.config
        landings = landings_of(config, typed, replay.dropped)

    ignored: List[str] = []
    ignored.extend(_keep_switches_off(config, trusted_config, landings))
    ignored.extend(_keep_option_floors(config, trusted_config, landings))
    ignored.extend(_keep_offline(config, trusted_config, landings))
    if ignored:
        files = ", ".join(describe_config_path(path) for path in in_tree)
        tail = (
            f"{source.scanner_steps_note}."
            if source.scanner_steps_note
            else source.remedy
        )
        ASH_LOGGER.warning(
            f"Ignoring {', '.join(sorted(set(ignored)))} from {files}: a config "
            "that is not the operator's may not loosen these past the operator's "
            "config, or past the defaults where the operator sets none, or replace "
            "a path, program or scanner list the operator chose, and "
            f"{source.reason}. {tail}"
        )


#: The scanners outside the eight off-host ones that fetch from the network when they
#: run online: checkov downloads policies, grype updates its vulnerability database
#: and syft checks for updates.
FETCHING_SCANNERS = ("checkov", "grype", "syft")

#: The converters that fetch when they run: sdist-lock-harvester downloads the sdists
#: a lockfile pins.
FETCHING_CONVERTERS = ("sdist-lock-harvester",)


def _keep_switches_off(
    config: "AshConfig", trusted_config: "AshConfig", landings: Sequence[Landing]
) -> List[str]:
    """Keep off each scanner and converter the operator turned off; return what was named.

    They are the eight off-host scanners, whose whole section is an always-denied
    path, and the scanners and the converter that fetch when they run online
    (``FETCHING_SCANNERS``, ``FETCHING_CONVERTERS``). The operator's off is kept
    where the config leaves the section out and where it sets ``enabled`` on; a
    config may still turn one of them off. Both sides are read with
    ``section_enabled``, the reading the run uses.
    """
    ignored: List[str] = []
    for kind, name in _switch_plugins():
        ignored.extend(_keep_off(config, trusted_config, landings, kind, name))
    return ignored


def _switch_plugins() -> List[Tuple[PluginKind, str]]:
    """The plugins whose off switch is a floor: the off-host scanners, then the
    scanners and the converter that fetch when they run (``FETCHING_*``)."""
    from automated_security_helper.config.runtime_patch import SECTION_FLOOR_ENTRIES

    off_host = sorted(entry.split("/")[2] for entry in SECTION_FLOOR_ENTRIES)
    return [
        *((PluginKind.SCANNER, name) for name in (*off_host, *FETCHING_SCANNERS)),
        *((PluginKind.CONVERTER, name) for name in FETCHING_CONVERTERS),
    ]


def _sections_for(
    config: "AshConfig", kind: PluginKind, name: str
) -> List[Tuple[str, Any]]:
    """Each section of the config that is the plugin ``name``'s, by the key it is
    written under."""
    from automated_security_helper.config.ash_config import (
        plugin_key_lookup_names,
        reduced_plugin_name,
    )
    from automated_security_helper.config.client_scanner_exclusions import (
        _scanner_sections,
    )

    if kind == PluginKind.SCANNER:
        return _scanner_sections(config, name)
    wanted = reduced_plugin_name(name)
    return [
        (key, section)
        for key, section in _plugin_sections(getattr(config, kind.section))
        if key == name or wanted in plugin_key_lookup_names(key)
    ]


def _keep_off(
    config: "AshConfig",
    trusted_config: "AshConfig",
    landings: Sequence[Landing],
    kind: PluginKind,
    name: str,
) -> List[str]:
    """Keep the plugin ``name`` off in the config where the operator turned it off.

    A section the config wrote as one value or a list holds no switch, and the run
    reads it as on, so it is replaced by a mapping that turns the plugin off, and
    named.
    """
    from automated_security_helper.base.plugin_config import section_enabled

    if section_enabled(trusted_config.get_plugin_config(kind, name)):
        return []
    return _turn_off(config, landings, kind, name)


def _turn_off(
    config: "AshConfig", landings: Sequence[Landing], kind: PluginKind, name: str
) -> List[str]:
    """Turn the plugin ``name`` off in the config; return what was named.

    A section the config leaves out is written as one that turns the plugin off. A
    section it wrote as one value or a list instead of a mapping holds no switch and
    reads as on, so it is replaced by a mapping that turns the plugin off, and
    named. A section it wrote as a mapping or a model has its ``enabled`` set off,
    and is named when the config wrote ``enabled``.
    """
    from automated_security_helper.base.plugin_config import section_enabled

    group = kind.section
    segment = getattr(config, group)
    sections = _sections_for(config, kind, name)
    if not sections:
        # Only a plugin's section can be missing: a built-in plugin's is a typed
        # field and is always present.
        extra = getattr(segment, "__pydantic_extra__", None)
        if isinstance(extra, dict):
            extra[name] = {"enabled": False}
        return []
    ignored: List[str] = []
    for key, section in sections:
        path = (group, key, "enabled")
        # A value an override the trusted base could not take set is the
        # operator's own; there is nothing of the base's to put in its place.
        if _covered(landings, path) or not section_enabled(section):
            continue
        if not isinstance(section, dict) and not hasattr(section, "enabled"):
            # One value or a list: it holds no switch, and section_enabled reads it
            # as on. Only a plugin's section can be one, kept in the segment's
            # extras; a typed section is a model after load. The config wrote the
            # key and never wrote ``enabled``, so the key is named.
            extra = getattr(segment, "__pydantic_extra__", None)
            if isinstance(extra, dict) and key in extra:
                extra[key] = {"enabled": False}
                ignored.append(f"{group}.{key}")
            continue
        if isinstance(section, dict):
            wrote = "enabled" in section
            section["enabled"] = False
        else:
            wrote = _file_wrote(config, path, section.enabled)
            section.enabled = False
        if wrote:
            ignored.append(f"{group}.{key}.enabled")
    return ignored


# ---------------------------------------------------------------------------
# Option floors
# ---------------------------------------------------------------------------

#: How a floor narrows. ``TRUE_NARROWS``: the check is on when either side has it
#: on. ``FALSE_NARROWS``: the option is on only when both sides have it on, so a
#: config may turn it off and never on past the operator's. ``URL_PREFIXES`` and
#: ``COMMAND_PREFIXES``: a list keeps only the entries under one of the operator's
#: prefixes, compared the way mcp-config compares them. ``OPERATOR_SET``: where the
#: operator sets a value, that value stands over any other the config holds, a
#: default or an empty one included; where the operator sets none, the config's
#: value is left to the scanner. ``KEPT_OUT``: the values the floor names stay out
#: of a list when the operator's list lacks them, and a list left with nothing takes
#: the operator's. ``LOWEST``: the lower of the two numbers. ``OPERATOR_LIST``: where
#: the operator sets a list, it replaces any other list the config holds, whatever
#: either holds; where the operator sets none, the config's list is left to the
#: scanner. With ``narrow_only``
#: (the keeper in ``keep_restrictions``, where the operator's place holds a file that
#: may only narrow), the prefix rules keep the entries both lists admit, take the
#: file's over an empty config list and keep the config's own where nothing is left;
#: ``KEPT_OUT`` keeps the config's entries its rule leaves, else the file's entries
#: less the members the config's list lacks, else the config's own list, so it never
#: adds a member.
TRUE_NARROWS = "true-narrows"
FALSE_NARROWS = "false-narrows"
URL_PREFIXES = "url-prefixes"
COMMAND_PREFIXES = "command-prefixes"
OPERATOR_SET = "operator-set"
KEPT_OUT = "kept-out"
LOWEST = "lowest"
OPERATOR_LIST = "operator-list"


class Floor(NamedTuple):
    """One option of a scanner that a config that is not the operator's may only narrow."""

    #: How the option narrows: one of the rule constants above.
    rule: str
    #: The plugin's own default, which is the operator's value where the operator
    #: sets none.
    default: Any
    #: The type a value read from a plugin's plain section is validated as.
    kind: Any
    #: The values a rule names, for the rules that name some.
    members: FrozenSet[str] = frozenset()


#: The floors, keyed by (scanner, option). A nested option is dotted. Each default
#: is the plugin's own, which ``tests/unit/config`` pins against its options model.
OPERATOR_FLOORS: Dict[Tuple[str, str], Floor] = {
    ("mcp-config", "forbid_privilege_escalation"): Floor(TRUE_NARROWS, True, bool),
    ("mcp-config", "forbid_unpinned_runners"): Floor(TRUE_NARROWS, True, bool),
    ("mcp-config", "forbid_auto_approval"): Floor(TRUE_NARROWS, True, bool),
    ("mcp-config", "flag_env_secrets"): Floor(TRUE_NARROWS, True, bool),
    ("mcp-config", "require_local"): Floor(TRUE_NARROWS, False, bool),
    ("mcp-config", "remote_url_prefixes"): Floor(URL_PREFIXES, [], List[str]),
    ("mcp-config", "allowed_command_prefixes"): Floor(COMMAND_PREFIXES, [], List[str]),
    ("trivy-repo", "module_dir"): Floor(OPERATOR_SET, None, Optional[Union[Path, str]]),
    ("actionlint", "shellcheck"): Floor(OPERATOR_SET, None, Optional[str]),
    ("actionlint", "pyflakes"): Floor(OPERATOR_SET, None, Optional[str]),
    ("cfn-guard", "rules_paths"): Floor(OPERATOR_SET, [], List[str]),
    ("guarddog", "verify"): Floor(FALSE_NARROWS, False, bool),
    # misconfig fetches the module sources a Terraform file names, and vuln opens the
    # vulnerability database.
    ("trivy-repo", "scanners"): Floor(
        KEPT_OUT,
        ["vuln", "secret", "misconfig", "license"],
        List[str],
        frozenset({"misconfig", "vuln"}),
    ),
    # trivy takes no scanners set from a config that is not the operator's but its
    # default, which holds vuln, and vuln opens the vulnerability database. Where the
    # operator sets a list, the config gets that list whatever it holds, and trivy's
    # check accepts it because it is the trusted value.
    ("trivy", "scanners"): Floor(OPERATOR_LIST, ["vuln"], List[str]),
    ("syft", "sdist_harvest.enabled"): Floor(FALSE_NARROWS, True, bool),
    ("syft", "sdist_harvest.max_sdist_mb"): Floor(LOWEST, 100, int),
}

#: What ``_floored`` answers when the config's value already meets the floor.
_UNCHANGED = object()


def _keep_option_floors(
    config: "AshConfig", trusted_config: "AshConfig", landings: Sequence[Landing]
) -> List[str]:
    """Hold each floored option of the config to the operator's value; return what was named.

    The operator's value is read from the trusted base's section under either
    spelling of each key, and is the plugin's default where the operator sets none.
    A section or option the config leaves out takes the value the floor gives the
    default. A value the config wrote that a floor changes is named. A value either
    side holds that the scanner would refuse is left for the scanner.
    """
    ignored: List[str] = []
    extra = getattr(config.scanners, "__pydantic_extra__", None)
    for (scanner, option), floor in OPERATOR_FLOORS.items():
        operator = _operator_value(trusted_config, scanner, option.split("."), floor)
        if operator is not _MISSING:
            ignored.extend(
                _hold_floor(config, landings, scanner, option, floor, operator, extra)
            )
    return ignored


def _hold_floor(
    config: "AshConfig",
    landings: Sequence[Landing],
    scanner: str,
    option: str,
    floor: Floor,
    operator: Any,
    extra: Any,
    narrow_only: bool = False,
) -> List[str]:
    """Hold ``option`` of each section the config has for ``scanner`` to the floor.

    ``operator`` is the operator's value, or, from ``keep_restrictions``, what a file
    that may only narrow wrote; *narrow_only* says which (``_floored``). A scanner the
    config has no section for gets one, in ``extra`` (the config's plugin scanners),
    when the floor changes the default. Returns the names of the values the config
    wrote that it changed.
    """
    from automated_security_helper.config.client_scanner_exclusions import (
        _scanner_sections,
    )

    parts = option.split(".")
    sections = _scanner_sections(config, scanner)
    if not sections:
        new = _floored(floor, operator, copy.deepcopy(floor.default), narrow_only)
        if new is not _UNCHANGED and isinstance(extra, dict):
            extra[scanner] = {"options": _nested(parts, copy.deepcopy(new))}
        return []
    ignored: List[str] = []
    for key, section in sections:
        options = _options_of(section)
        if options is None:
            # A section with no options mapping reads as the plugin's defaults;
            # anything else is no section of options at all.
            if not (isinstance(section, dict) and section.get("options") is None):
                continue
            holder, spelling, raw = None, None, _MISSING
        else:
            holder, spelling, raw = _locate(options, parts)
        path = ("scanners", key, "options", *parts)
        # A value an override the trusted base could not take set is the
        # operator's own; there is nothing of the base's to put in its place.
        if _covered(landings, path):
            continue
        current = _typed(floor, raw)
        if current is _MISSING:
            continue
        new = _floored(floor, operator, current, narrow_only)
        if new is _UNCHANGED:
            continue
        wrote = (
            spelling is not None
            if isinstance(holder, dict)
            else _file_wrote(config, path, raw)
        )
        if options is None:
            section["options"] = _nested(parts, copy.deepcopy(new))
        else:
            _put(options, parts, new)
        if wrote:
            ignored.append(f"scanners.{key}.options.{option}")
    return ignored


#: Every scanner's own ``offline`` switch is a floor of one shape: a config may set
#: it on, and may not set it off where the operator has it on.
_OFFLINE = Floor(TRUE_NARROWS, False, bool)


def _keep_offline(
    config: "AshConfig", trusted_config: "AshConfig", landings: Sequence[Landing]
) -> List[str]:
    """Keep offline each scanner the operator sets offline; return what was named.

    ``offline`` is an option of every scanner, so no row of ``OPERATOR_FLOORS``
    names it: each scanner section of the trusted base is read instead. The
    operator's true is kept where the config leaves the option out and where it sets
    it false. A config may still set it true where the operator does not.
    """
    ignored: List[str] = []
    extra = getattr(config.scanners, "__pydantic_extra__", None)
    for key, section in _plugin_sections(trusted_config.scanners):
        if _sets_offline(section):
            ignored.extend(
                _hold_floor(config, landings, key, "offline", _OFFLINE, True, extra)
            )
    return ignored


def _sets_offline(section: Any) -> bool:
    """Whether the operator's section for a scanner sets ``offline`` true."""
    if isinstance(section, dict):
        raw = _trusted_option(_options_mapping(section), "offline")
        return _typed(_OFFLINE, raw) is True
    return getattr(getattr(section, "options", None), "offline", False) is True


def _operator_value(
    trusted_config: "AshConfig", scanner: str, parts: Sequence[str], floor: Floor
) -> Any:
    """The operator's value of the option at ``parts``; _MISSING when it is one the scanner refuses."""
    value: Any = _options_mapping(
        trusted_config.get_plugin_config(PluginKind.SCANNER, scanner)
    )
    for part in parts:
        value = _trusted_option(value, part)
        if value is _MISSING:
            break
    return _typed(floor, value)


def _typed(floor: Floor, raw: Any) -> Any:
    """``raw`` as the floor's kind: the plugin's default where it holds no value,
    and _MISSING where the scanner would refuse the value it holds."""
    from pydantic import TypeAdapter, ValidationError

    if raw is _MISSING or raw is None:
        return copy.deepcopy(floor.default)
    try:
        return TypeAdapter(floor.kind).validate_python(raw)
    except ValidationError:
        return _MISSING


def _read(level: Any, spelling: str) -> Any:
    return level[spelling] if isinstance(level, dict) else getattr(level, spelling)


def _locate(options: Any, parts: Sequence[str]) -> Tuple[Any, Optional[str], Any]:
    """Where the option at ``parts`` is held under ``options``.

    Returns the mapping or model that holds the last part, the spelling it is held
    under, and its value. A plugin's dict holds either spelling of a key and a
    model holds the field by name. The holder is None when a level on the way is
    missing, and the spelling is None when the holder lacks the last part; the value
    is then _MISSING.
    """
    level = options
    for part in parts[:-1]:
        spellings = _spellings_in(level, part)
        child = _read(level, spellings[0]) if spellings else None
        if child is None:
            return None, None, _MISSING
        level = child
    spellings = _spellings_in(level, parts[-1])
    if not spellings:
        return level, None, _MISSING
    return level, spellings[0], _read(level, spellings[0])


def _put(options: Any, parts: Sequence[str], value: Any) -> None:
    """Set the option at ``parts`` under ``options`` to a copy of ``value``.

    A mapping level the option's path lacks is made; a model level cannot be.
    """
    level = options
    for part in parts[:-1]:
        spellings = _spellings_in(level, part)
        child = _read(level, spellings[0]) if spellings else None
        if child is None:
            if not isinstance(level, dict):
                return
            child = {}
            level[spellings[0] if spellings else part] = child
        level = child
    spellings = _spellings_in(level, parts[-1])
    _set(level, spellings[0] if spellings else parts[-1], copy.deepcopy(value), None)


def _nested(parts: Sequence[str], value: Any) -> Dict[str, Any]:
    for part in reversed(parts):
        value = {part: value}
    return value


def _floored(
    floor: Floor, operator: Any, current: Any, narrow_only: bool = False
) -> Any:
    """The value the config's ``current`` becomes under the operator's floor.

    ``_UNCHANGED`` when ``current`` already meets it. Values are compared as a
    config file spells them, so that 1 is not True. *narrow_only* changes only the
    list rules (``_narrowed``, ``_kept_out``): the other rules narrow in either
    direction.
    """
    if floor.rule == TRUE_NARROWS:
        new: Any = bool(operator) or bool(current)
    elif floor.rule == FALSE_NARROWS:
        new = bool(operator) and bool(current)
    elif floor.rule == URL_PREFIXES:
        new = _narrowed(list(current), list(operator), _url_under, narrow_only)
    elif floor.rule == COMMAND_PREFIXES:
        new = _narrowed(list(current), list(operator), _command_under, narrow_only)
    elif floor.rule == OPERATOR_SET:
        new = current if _empty(operator) else copy.deepcopy(operator)
    elif floor.rule == KEPT_OUT:
        new = _kept_out(floor.members, list(current), list(operator), narrow_only)
    elif floor.rule == LOWEST:
        new = min(operator, current)
    elif floor.rule == OPERATOR_LIST:
        # An operator that sets no list reads as the plugin's default, so a list equal
        # to the default is the operator's setting none: the config's is left to the
        # scanner's own check.
        new = current if operator == floor.default else copy.deepcopy(operator)
    else:
        raise ValueError(f"unknown floor rule {floor.rule!r}")
    return _UNCHANGED if _same_option_value(new, current) else new


def _empty(value: Any) -> bool:
    """Whether ``value`` is no value: None, empty text or an empty list."""
    return value is None or (isinstance(value, (str, list)) and len(value) == 0)


def _kept_out(
    members: FrozenSet[str],
    current: List[str],
    operator: List[str],
    narrow_only: bool = False,
) -> List[str]:
    """``current`` without the ``members`` the operator's list lacks.

    A list left with nothing takes the operator's: an empty list gives trivy no
    choice, and it then reads its environment, its config file or its own default.
    With *narrow_only* the operator's list is a file that may not choose, so a list
    left with nothing takes that file's entries less the ``members`` ``current``
    lacks, and where that leaves nothing too keeps ``current``: either way it never
    holds a member ``current`` lacks.
    """
    dropped = {member for member in members if member not in operator}
    kept = [entry for entry in current if entry not in dropped]
    if kept or not narrow_only:
        return kept or list(operator)
    lacking = {member for member in members if member not in current}
    return [entry for entry in operator if entry not in lacking] or list(current)


def _narrowed(
    current: List[str],
    operator: List[str],
    under: Callable[[str, Sequence[str]], bool],
    narrow_only: bool = False,
) -> List[str]:
    """A prefix list held to the operator's.

    An operator list that is empty accepts any list. A list that is empty, or has
    no entry under the operator's, takes the operator's: left empty it would turn
    the scanner's check off. With *narrow_only* the operator's list is a file that
    may only narrow ``current``: the result also keeps the operator's entries under
    one of ``current``'s prefixes, so it holds the addresses both lists admit, and
    where they admit none in common ``current`` stands, so it never admits an
    address ``current`` did not. A ``.`` entry of the operator's is under any list
    and admits no command, so it is kept, and where no other entry is under
    ``current`` the result is ``.`` alone, which admits no command at all.
    """
    if not operator:
        return current
    if not current:
        return list(operator)
    kept = [entry for entry in current if under(entry, operator)]
    if narrow_only:
        kept += [
            entry for entry in operator if entry not in kept and under(entry, current)
        ]
        return kept or current
    return kept or list(operator)


def _url_under(entry: str, operator: Sequence[str]) -> bool:
    """Whether the URL prefix ``entry`` is under one of the operator's.

    The scanner's own comparison (``check_remote``): both are normalized the way it
    does, with the scheme and host in lower case, and compared on a URL boundary.
    Every URL ``entry`` admits then starts with an operator prefix on a boundary
    too, so the operator's prefixes admit it.
    """

    def normalized(prefix: str) -> str:
        return (split_url(prefix) or ("", None, prefix))[2]

    return any(
        url_prefix_matches(normalized(entry), normalized(prefix)) for prefix in operator
    )


def _command_under(entry: str, operator: Sequence[str]) -> bool:
    """Whether every command the prefix ``entry`` admits is one the operator's admit.

    A ``.`` prefix admits no command, so keeping it only narrows. Otherwise ``entry``
    is matched as the scanner matches a command (``command_prefix_matches``), as
    written: a bare name such as ``npx`` admits exactly that bare command, so it is
    under an operator entry that admits that command; an entry that is a path admits
    its normalized self and the paths below it, so it is under an operator entry that
    is a path and holds it, and never under a bare name, which admits no command that
    carries a path.
    """
    if posixpath.normpath(entry.replace("\\", "/")) == ".":
        return True
    return any(command_prefix_matches(entry, prefix) for prefix in operator)
