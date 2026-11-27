# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Core models for security findings."""

from __future__ import annotations

import fnmatch
import warnings
from typing import (
    Any,
    ClassVar,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Annotated,
    Optional,
    Set,
    Tuple,
    TYPE_CHECKING,
)
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)
from datetime import datetime, date

from automated_security_helper.models.frame_model import RankEncoded
from automated_security_helper.utils.path_matching import (
    _path_pattern_matches,
    ignore_path_pattern,
)
from automated_security_helper.utils import suppression_frame
from automated_security_helper.utils.redacted_model import RedactedSection
from automated_security_helper.utils.symbol_spans import is_valid_symbol
from automated_security_helper.utils.unknown_keys import (
    ENTRY_DOCUMENT,
    refuse_unknown_keys,
    tolerated_notes,
    warned_notes,
)

if TYPE_CHECKING:
    from automated_security_helper.models.flat_vulnerability import FlatVulnerability
    from automated_security_helper.utils.symbol_spans import SymbolResolver


#: What an entry setting both expiration spellings to different values records
#: under TOLERATE_STORED_CONFIG (IgnorePathWithReason._one_expiration_spelling).
BOTH_EXPIRATION_SPELLINGS_NOTE = "both expiration spellings, disagreeing"

#: The deprecation a config read under the ``expiration`` spelling gets.
#: ``expires`` is the canonical spelling; ``expiration`` is the accepted
#: alternative until ASH v4 removes it.
EXPIRATION_SPELLING_DEPRECATION = (
    "The 'expiration' key is a deprecated spelling of 'expires' and will be "
    "removed in ASH v4; write 'expires'."
)


def _warn_expiration_spelling() -> None:
    """One ``DeprecationWarning`` per read of the ``expiration`` spelling.

    A Python warning, not an ``ASH_LOGGER`` line: entries are validated
    wherever a config or an override is read, so a logger line would land in
    every command's output (and in the committed CLI snapshots) for a spelling
    that still works. The schema, the reference docs and the validator wording
    all name the deprecation too; the v4 removal turns the alias into the
    ordinary unknown-key refusal. ``stacklevel`` is left at the default: the
    caller is pydantic's validator machinery, so no user frame is nearer.
    """
    warnings.warn(EXPIRATION_SPELLING_DEPRECATION, DeprecationWarning)


#: What an entry's expiration that is not a YYYY-MM-DD date records under
#: TOLERATE_STORED_CONFIG. No value: the reader of a results file names where the
#: entry is (models/asharp_model.py), since the value is the file's data.
UNREADABLE_EXPIRATION_NOTE = "an expiration that is not a YYYY-MM-DD date"
#: The note a results file's kept suppression gets when its ``symbol`` is the
#: environment reference the config wrote (``${VAR}``), which the scan read and the
#: record stores as written. The entry is kept, and never applied.
UNREADABLE_SYMBOL_NOTE = "a symbol that is a reference to the environment"
#: The note a results file's kept suppression gets when its ``rule_id`` is blank,
#: which a scan of an earlier version accepted and recorded. The entry is kept, and
#: never applied: a blank rule id once covered every rule in the entry's path.
BLANK_RULE_ID_NOTE = "a rule_id that is blank"


def _is_environment_reference(value: Any) -> bool:
    """Whether ``value`` is the text of an environment reference as a config
    writes it (``${VAR}``, with or without the ``!ENV`` tag), the form a results
    file records for a value the scan read from the environment."""
    # Lazy: config.ash_config imports this module.
    from automated_security_helper.config.ash_config import ENV_REFERENCE_PATTERN

    if not isinstance(value, str):
        return False
    return ENV_REFERENCE_PATTERN.match(value.removeprefix("!ENV ")) is not None


class ToolExtraArg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str
    value: str | int | float | bool | None = None


def current_date() -> date:
    """Today on this host's local clock, the date every ``expiration`` is read against.

    Ignore paths and suppressions both compare with this one function, so the
    places that decide whether an entry still applies cannot disagree about which
    day it is.
    """
    return date.today()


def expiration_has_passed(expiration: str) -> bool:
    """Whether an entry with this ``expiration`` no longer applies today.

    The one rule for suppressions and ignore paths, wherever they are applied
    (``utils/suppression_matcher.py``), in ``is_expired`` and in
    ``ash config lint``: ``expiration`` is a YYYY-MM-DD date, and the entry stops
    applying at the start of that day on ``current_date()``, so on the expiration
    date itself it has already expired.

    Raises:
        ValueError: ``expiration`` is not a YYYY-MM-DD date.
    """
    return datetime.strptime(expiration, "%Y-%m-%d").date() <= current_date()


# The one wording for a refused ``expiration`` and ``symbol``. The models raise
# them, and a scan, ``ash config validate`` and ``ash config lint`` all print
# the model's message.
SYMBOL_RULE = (
    "symbol must be a dotted qualified name such as 'MyClass.my_method' "
    "(identifiers joined by '.', no spaces, wildcards or call syntax)"
)
EXPIRATION_RULE = "Invalid expiration date format. Use YYYY-MM-DD"


def _named_by_type(value: Any) -> str:
    """How a message names a value that is not text, without showing it."""
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "a mapping"
    return f"a {type(value).__name__}"


def refuse_an_expiration_that_is_not_text(value: Any) -> Any:
    """``value``, unless it is an ``expiration`` that is not a string.

    For a ``mode="before"`` validator: YAML and TOML read an unquoted
    2099-01-31 as a date, which a strict ``str`` field refused with pydantic's
    own string error, before any check that could say what to write. A date or
    a number can only be the file's own text, never a value read from the
    environment (that is always a string), so a date is shown; anything else is
    named by its type, since a list or a mapping can hold strings that are.
    """
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, date):
        raise ValueError(
            "expiration must be a quoted YYYY-MM-DD string: an unquoted "
            f"{value.isoformat()} is read as a date, not text, so put it in quotes"
        )
    raise ValueError(
        f"expiration must be a quoted YYYY-MM-DD string, not {_named_by_type(value)}"
    )


def expiration_date_problem(value: str) -> Optional[str]:
    """EXPIRATION_RULE when the string ``value`` is not a YYYY-MM-DD date, or None.

    The rule, not the value: a redaction replaces only a value it can recognize,
    and the value may have been read from the environment.
    """
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return EXPIRATION_RULE
    return None


# Where ignore-path entries sit in a configuration, by key, and how a message
# names an entry of each list. ``ash config lint`` walks the file's mapping with
# it and the scan-start expiry warnings walk the loaded config, so the two
# cannot cover different lists. Every list holds ``IgnorePathWithReason``
# entries, which expire by the rule below.
IGNORE_PATH_LISTS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("global_settings", "ignore_paths"), "Ignore path"),
    (("scanners", "bandit", "options", "excluded_paths"), "Bandit excluded path"),
    (("scanners", "checkov", "options", "skip_path"), "Checkov skip path"),
    (("scanners", "syft", "options", "exclude"), "Syft exclude entry"),
)


#: The lists of ``IGNORE_PATH_LISTS`` that ``--ignore-suppressions`` lifts, by
#: their keys: the global ignore paths. A scanner's own option list (bandit
#: ``excluded_paths``, checkov ``skip_path``, syft ``exclude``) reaches the tool as
#: its argument whether or not the flag is set, so the flag leaves it alone. The
#: scan-start expiry check read this from the first key being ``scanners``.
IGNORE_PATH_LISTS_LIFTED_BY_IGNORE_SUPPRESSIONS: FrozenSet[Tuple[str, ...]] = frozenset(
    {("global_settings", "ignore_paths")}
)


#: The context key an index of the document's entries is kept under, with the
#: document it was built from (rebuilt when the document object differs).
_ENTRY_INDEX_KEY = "entry_index"

#: The lists of the document whose entries a warning can name, with the prefix a
#: location shows.
_LOCATED_LISTS: Tuple[Tuple[str, ...], ...] = (
    ("global_settings", "suppressions"),
    ("global_settings", "exclusions"),
    *(keys for keys, _ in IGNORE_PATH_LISTS),
)


def _entry_location(data: Any, info: Optional[ValidationInfo]) -> Optional[str]:
    """Where ``data`` sits in the document a config load validates, or None.

    None unless the context holds the document (``ENTRY_DOCUMENT``) and ``data``
    is one of its entry mappings. A suppression's ``scope`` is located as
    ``<entry>.scope``. An entry a validator copied before this point is not
    found, and keeps the warning's text without a place.
    """
    if info is None or not info.context or not isinstance(data, dict):
        return None
    context = info.context
    document = context.get(ENTRY_DOCUMENT)
    if document is None:
        return None
    cached = context.get(_ENTRY_INDEX_KEY)
    if cached is None or cached[0] is not document:
        index: Dict[int, str] = {}
        for keys in _LOCATED_LISTS:
            entries = value_at(document, keys)
            if not isinstance(entries, list):
                continue
            for position, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                place = f"{'.'.join(keys)}[{position}]"
                index[id(entry)] = place
                scope = entry.get("scope")
                if isinstance(scope, dict):
                    index[id(scope)] = f"{place}.scope"
        cached = (document, index)
        try:
            context[_ENTRY_INDEX_KEY] = cached
        except TypeError:
            pass
    return cached[1].get(id(data))


def value_at(container: Any, keys: Tuple[str, ...]) -> Any:
    """The value at ``keys`` in a config mapping or a loaded config, or None."""
    value = container
    for key in keys:
        if isinstance(value, dict):
            value = value.get(key)
        elif isinstance(value, BaseModel):
            value = getattr(value, key, None)
        else:
            return None
    return value


def _entry_schema_admits_expiration(schema: Dict[str, Any]) -> None:
    """The entry models' published schema: closed, and with the ``expiration`` alias.

    ``additionalProperties: false`` says what a config file may contain (the
    results schema reopens it for the stored-config tolerance,
    ``schemas/generate_schemas.py``). The loader also accepts ``expiration`` as
    a deprecated alias of ``expires`` (``AliasChoices`` on the field, removed in
    ASH v4), which pydantic publishes nowhere in the schema, so a
    schema-validating surface (an editor bound to the published schema, a CI
    check, an MCP client reading the served copy) would flag the documented
    alias as an unknown property while ASH loaded it. The alias is published
    here as its own property, mirroring ``expires``'s shape, with a description
    that names it deprecated and its removal.
    """
    schema["additionalProperties"] = False
    properties = schema.get("properties")
    if isinstance(properties, dict) and "expires" in properties:
        expiration = dict(properties["expires"])
        expiration["title"] = "Expiration"
        expiration["description"] = (
            "(Optional) Deprecated alias of 'expires', accepted when a config "
            "is read and removed in ASH v4; the entry is written and stored "
            "as 'expires'."
        )
        properties["expiration"] = expiration


# ``expires`` means the same here and on ``AshSuppression``, which inherits
# it: a YYYY-MM-DD date compared with ``current_date()``. The entry stops applying
# at the start of that day, so on the expiration date itself it no longer applies.
# ``utils/suppression_matcher.py`` enforces it for both. (A comment rather than
# the docstring, which pydantic publishes as the JSON schema's description.)
class IgnorePathWithReason(RedactedSection):
    """Represents a path exclusion entry."""

    # Validated on its own from a config or a results file: a refused value can
    # be a secret, and an error's text goes wherever the error is shown.
    # Unknown keys are refused by _refuse_unknown_keys below. Extras are allowed
    # only so that a results file holding one (utils/unknown_keys.py) keeps it,
    # and the schema says what a config file may contain -- including the
    # deprecated ``expiration`` alias (_entry_schema_admits_expiration).
    model_config = ConfigDict(
        extra="allow",
        hide_input_in_errors=True,
        json_schema_extra=_entry_schema_admits_expiration,
    )

    # How errors and warnings name an entry of this kind.
    ENTRY_KIND: ClassVar[str] = "an ignore path"

    path: Annotated[str, Field(..., description="Path or pattern to exclude")]
    reason: Annotated[str, Field(..., description="Reason for exclusion")]
    expires: Annotated[
        str | None,
        Field(
            None,
            # "expires" is the canonical spelling (the one written, stored and
            # documented); "expiration", the field's earlier name, is accepted
            # as a deprecated alias until ASH v4 removes it
            # (_warn_expiration_spelling). The name itself is the first choice,
            # so no populate_by_name is needed.
            validation_alias=AliasChoices("expires", "expiration"),
            description=(
                "(Optional) Expiration date (YYYY-MM-DD). The entry stops applying "
                "on this date, by the local clock of the host running the scan. "
                "'expiration' is accepted as a deprecated alias when a config is "
                "read; the alias is removed in ASH v4."
            ),
        ),
    ] = None
    client_supplied: Annotated[
        bool,
        Field(
            description=(
                "Set by ASH: True when a config or workspace policy file an MCP "
                "client delivered supplied this entry, so results show which "
                "suppressions and ignored paths came from the client. A value "
                "written in a config file is ignored."
            ),
        ),
    ] = False

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_keys(cls, data: Any, info: ValidationInfo) -> Any:
        """Refuse a key the entry does not declare, rather than drop it.

        Dropped, a misspelled ``rule_id`` left a suppression with no rule, and a
        suppression with no rule covers every rule in its path; a misspelled
        ``expiration`` made an entry permanent. See utils/unknown_keys.py for the
        message and for the results-file exception.
        """
        return refuse_unknown_keys(
            cls,
            data,
            info,
            cls.ENTRY_KIND,
            locate=lambda: _entry_location(data, info),
        )

    @model_validator(mode="before")
    @classmethod
    def _one_expiration_spelling(cls, data: Any, info: ValidationInfo) -> Any:
        """An entry sets ``expires`` or its deprecated alias ``expiration``, not both.

        Both set, pydantic would take ``expires`` and keep ``expiration`` as an
        extra, so a shorter ``expiration`` the author meant would be silently
        ignored or the entry silently inert. A disagreement is refused with
        which key to keep (as resource_id / scope.resource_id disagreements
        are); an equal duplicate is accepted, with the alias dropped so it does
        not land in the extras. Under TOLERATE_STORED_CONFIG a disagreement is
        recorded and kept; the extra then marks the entry as one never applied.

        Reading the ``expiration`` spelling at all is deprecated
        (``_warn_expiration_spelling``): ``expires`` is canonical and the alias
        is removed in ASH v4.
        """
        if not isinstance(data, dict) or "expiration" not in data:
            return data
        if tolerated_notes(info) is None:
            # A config an author wrote, not a stored results file (which this
            # version and earlier ones wrote under the old spelling themselves).
            _warn_expiration_spelling()
            # The Python warning is dropped by the default filters outside
            # __main__, so an `ash` run never showed it. A config load binds
            # the warn-unknown-keys list (resolve_config), whose contents land
            # on the config's _resolution_warnings and are printed at scan
            # start, so the operator sees the deprecation once per entry; the
            # rebuild-after-overrides dedup subtracts repeats by count there.
            warned = warned_notes(info)
            if warned is not None:
                located = _entry_location(data, info)
                place = f" at {located}" if located is not None else ""
                warned.append(
                    f"In {cls.ENTRY_KIND}{place}: {EXPIRATION_SPELLING_DEPRECATION}"
                )
        if "expires" not in data:
            return data
        if data["expiration"] == data["expires"]:
            kept = dict(data)
            del kept["expiration"]
            return kept
        notes = tolerated_notes(info)
        if notes is not None:
            notes.append(BOTH_EXPIRATION_SPELLINGS_NOTE)
            return data
        raise ValueError(
            "expires and expiration are two spellings of one field and "
            "disagree; keep one"
        )

    @field_validator("expires", mode="before")
    @classmethod
    def _expiration_is_text(cls, v: Any, info: ValidationInfo) -> Any:
        """An unquoted date, refused with what to write (``refuse_an_expiration_that_is_not_text``).

        Under the TOLERATE_STORED_CONFIG context a stored value that is not text
        is kept as its text, which ``validate_expiration_date`` then records as an
        unreadable date like a malformed string, instead of refusing the whole
        results file.
        """
        if (
            v is not None
            and not isinstance(v, str)
            and tolerated_notes(info) is not None
        ):
            return str(v)
        return refuse_an_expiration_that_is_not_text(v)

    @field_validator("expires")
    @classmethod
    def validate_expiration_date(cls, v, info: ValidationInfo):
        """Validate that expiration date is in YYYY-MM-DD format.

        Past dates are accepted; use is_expired to check whether the
        entry has expired at runtime. Under the TOLERATE_STORED_CONFIG context
        (utils/unknown_keys.py) a malformed date is kept and recorded rather than
        refused; the matcher never applies such an entry. The note records no
        value: the reader that collects it names the entry's location instead.
        """
        problem = None if v is None else expiration_date_problem(v)
        if problem is not None:
            notes = tolerated_notes(info)
            if notes is not None:
                notes.append(UNREADABLE_EXPIRATION_NOTE)
                return v
            raise ValueError(problem)
        return v

    @property
    def has_unknown_keys(self) -> bool:
        """True for an entry kept from a results file with a key it does not declare.

        Such an entry is never applied: what the unknown key was meant to say
        cannot be known, and a suppression that lost its ``rule_id`` that way
        would cover every rule in its path.
        """
        return bool(self.model_extra)

    @property
    def expiration(self) -> Optional[str]:
        """``expires`` under its deprecated name, for code written against it.

        The configuration spelling ``expiration`` is deprecated and removed in
        ASH v4; this attribute keeps a caller that still reads
        ``entry.expiration`` (a plugin, a script over results models) working
        until then. New code reads ``expires``.
        """
        return self.expires

    @expiration.setter
    def expiration(self, value: Optional[str]) -> None:
        """Assignment under the deprecated name writes the ``expires`` field.

        Before the rename, ``entry.expiration = x`` set the field; a read-only
        property turned that into ``AttributeError``. Note that
        ``model_copy(update={"expiration": ...})`` does NOT go through this
        setter: pydantic writes update keys directly, and with ``extra="allow"``
        an ``expiration`` update key lands as an extra (marking the entry
        ``has_unknown_keys``); such callers pass ``expires`` instead.
        """
        self.expires = value

    @property
    def is_expired(self) -> bool:
        """Return True if this entry's expiration date has been reached.

        An expiration that is not a YYYY-MM-DD date counts as expired. A config
        refuses one, so only an entry kept from a results file can hold it, and
        ``active_ignore_paths`` and ``should_suppress_finding`` already leave
        such an entry out: an unreadable date gives no assurance the entry still
        applies. Returning False here made ``AshSuppression.matches`` apply it.

        Only None is "no expiration". An empty string is kept from a results
        file as an unreadable date (``validate_expiration_date`` records it so),
        and reading it as no expiration applied the entry permanently while the
        load warning said it did not apply.
        """
        if self.expires is None:
            return False
        try:
            return expiration_has_passed(self.expires)
        except ValueError:
            return True

    @property
    def days_until_expiry(self) -> Optional[int]:
        """Days from today until expiration; None if no expiration is set.

        A negative value indicates the entry has already expired.
        """
        if not self.expires:
            return None
        try:
            expiration_date = datetime.strptime(self.expires, "%Y-%m-%d").date()
        except ValueError:
            return None
        return (expiration_date - current_date()).days

    def matches_path(self, file_path: str) -> bool:
        """Return True if ``file_path`` matches this entry's path pattern.

        Supports exact matches, simple globs (``*.py``), and recursive globs
        (``tests/**/*.py``). Matching is case-sensitive and the same on every
        platform: on a case-sensitive filesystem ``TESTS/`` is not ``tests/``. A
        path ending in ``/`` names a directory and matches everything below it
        (``path_matching.ignore_path_pattern``); ``AshSuppression`` keeps the
        literal meaning.
        """
        return _path_pattern_matches(file_path, ignore_path_pattern(self.path))


class IgnoreFileExclusions(BaseModel):
    """What the scanned repository's ignore files took out of one scan set.

    ASH leaves out every file a ``.gitignore`` or ``.ignore`` in the scanned tree
    matches, unless the operator turned that off with ``honor_ignore_files: false``
    or ``--no-honor-ignore-files``. A scanner that read fewer files cannot say so in
    its own results, so the scan records it here and the summaries print it.
    """

    # Read from a results file, whose values an error does not quote.
    model_config = ConfigDict(hide_input_in_errors=True)

    honored: Annotated[
        bool,
        Field(
            description=(
                "Whether the scanned repository's .gitignore and .ignore files "
                "decided which files were scanned. False when the operator set "
                "honor_ignore_files: false or passed --no-honor-ignore-files. In "
                "merged results (a workspace scan's, or ash merge's), True only "
                "when every merged scan honored them; see honored_scan_count."
            )
        ),
    ]
    excluded_file_count: Annotated[
        int,
        Field(
            ge=0,
            description=(
                "How many files the ignore files removed from the scan set: the sum "
                "of by_ignore_file. Files ASH leaves out on its own (.git, CDK "
                "assets, the bundled aws-cdk tree, its own output directory) are "
                "not counted. When the scanned repository's ignore files were not "
                "honored, only ignore files the caller named are counted, which is "
                "none for ash scan."
            ),
        ),
    ] = 0
    by_ignore_file: Annotated[
        Dict[str, int],
        Field(
            default_factory=dict,
            description=(
                "Each ignore file whose rules were applied, by its path relative to "
                "the scan root (relative to the workspace root in a workspace "
                "scan's merged results), mapped to the number of files it removed. "
                "An ignore file that removed nothing is listed with 0. Files under "
                "a directory the root .gitignore excluded count for the root "
                ".gitignore, and ignore files inside that directory are not read."
            ),
        ),
    ]

    output_dir_file_count: Annotated[
        int,
        Field(
            ge=0,
            description=(
                "How many files were already in ASH's own output directory when "
                "the scan set was built, when that directory is inside the scanned "
                "tree. ASH leaves its output directory out of the scan set whatever "
                "honor_ignore_files says, so these files were not scanned either; "
                "they are files from an earlier run, or repository files that sit "
                "where ASH writes. This run's own log files are not counted."
            ),
        ),
    ] = 0

    # Both counts are left out of what is written while unset, so a single scan's
    # record, and a merged one whose scans agreed, are written as before.
    honored_scan_count: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=0,
            exclude_if=lambda value: value is None,
            description=(
                "In merged results (a workspace scan's, or ash merge's) whose "
                "scans did not agree, how many of the scan_count merged scans "
                "honored the ignore files; honored is then False. Absent for a "
                "single scan, and when every merged scan agreed."
            ),
        ),
    ] = None
    scan_count: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=0,
            exclude_if=lambda value: value is None,
            description=(
                "With honored_scan_count: how many scans the merged record covers "
                "(the projects or shards that recorded one; one that recorded none "
                "is not counted)."
            ),
        ),
    ] = None

    @model_validator(mode="after")
    def _drop_counts_that_agree_with_honored(self) -> "IgnoreFileExclusions":
        """Leave out a pair of counts that only repeats what ``honored`` says.

        Every scan honoring (with ``honored``) or none (without it) is not a
        disagreement, so the record reads as one that never had the counts. Any
        other pair that does not describe a disagreement is kept as stored, and
        ``summary_text`` says the record is inconsistent.
        """
        h, n = self.honored_scan_count, self.scan_count
        if h is not None and n is not None and n > 0:
            if (h == n and self.honored) or (h == 0 and not self.honored):
                self.honored_scan_count = None
                self.scan_count = None
        return self

    def _disagreement(self) -> Optional[Tuple[int, int]]:
        """(honoring, total) scans when the record says its merged scans disagreed."""
        h, n = self.honored_scan_count, self.scan_count
        if h is not None and n is not None and 0 < h < n and not self.honored:
            return h, n
        return None

    def _inconsistent(self) -> bool:
        has_counts = self.honored_scan_count is not None or self.scan_count is not None
        return has_counts and self._disagreement() is None

    def scan_counts(self) -> Tuple[int, int]:
        """(honoring, total) scans this record stands for, to merge it with others.

        A record that is itself merged from scans that disagreed stands for its
        counts; any other stands for one scan, honoring or not as ``honored``
        says.
        """
        return self._disagreement() or (1 if self.honored else 0, 1)

    def summary_text(self) -> str:
        """The sentence the text and markdown summaries print for this record."""
        files = "file" if self.excluded_file_count == 1 else "files"
        if self._inconsistent():
            # Counts that contradict each other or honored, as only a hand-edited
            # or partly lost record has: neither which scans honored the ignore
            # files nor "excluded no files" can be taken from it.
            text = (
                "recorded inconsistently, so which merged scans honored them is "
                f"not known; the ignore files that were applied excluded "
                f"{self.excluded_file_count} {files} from ASH's scan sets"
            )
        elif self.scan_count is not None and self.honored_scan_count is not None:
            # Merged scans that disagreed. Neither one-scan sentence is true of
            # them: some scan sets were cut by the repository's ignore files and
            # some were not, and the count cannot be split between the two.
            honored, total = self.honored_scan_count, self.scan_count
            text = (
                f"honored by {honored} of {total} merged scans and not by the other "
                f"{total - honored} (honor_ignore_files: false); the ignore files "
                f"that were applied excluded {self.excluded_file_count} {files} "
                "from ASH's scan sets"
            )
        elif self.honored:
            text = (
                "the scanned repository's .gitignore and .ignore files excluded "
                f"{self.excluded_file_count} {files} from ASH's scan set"
            )
        else:
            # "ASH's scan set" and not more: semgrep and opengrep walk the tree
            # themselves and still skip what git ignores in a checkout.
            text = (
                "not honored for this scan (honor_ignore_files: false), so the scanned "
                "repository's .gitignore and .ignore files excluded no files from "
                "ASH's scan set"
            )
            if self.excluded_file_count:
                text += (
                    f"; ignore files named by the caller excluded "
                    f"{self.excluded_file_count} {files}"
                )
        if self.output_dir_file_count:
            found = self.output_dir_file_count
            text += (
                f"; {found} {'file' if found == 1 else 'files'} already in ASH's "
                f"output directory {'was' if found == 1 else 'were'} left out as well"
            )
        return text


def merged_honoring(records: Iterable[IgnoreFileExclusions]) -> Dict[str, Any]:
    """``honored`` for the records of several scans merged into one record.

    With ``honored_scan_count`` and ``scan_count`` as well when the scans
    disagree. A record that is itself merged counts as the scans it stands for
    (``IgnoreFileExclusions.scan_counts``), so merging merged records keeps their
    counts. ``ash merge`` and a workspace scan's merged results both use this.

    A merged record whose scans all agreed carries no counts
    (``_drop_counts_that_agree_with_honored``), so merging it with others counts
    it as one scan, however many it covered. "honored by H of N" can then read H
    or N smaller than the number of scans merged; ``honored`` itself stays right.
    """
    honoring = total = 0
    for record in records:
        record_honoring, record_total = record.scan_counts()
        honoring += record_honoring
        total += record_total
    merged: Dict[str, Any] = {"honored": honoring == total}
    if 0 < honoring < total:
        merged["honored_scan_count"] = honoring
        merged["scan_count"] = total
    return merged


def ignore_paths_that_skip_scanning(
    ignore_paths: "List[IgnorePathWithReason] | None",
    *,
    ignore_suppressions: bool,
) -> "List[IgnorePathWithReason]":
    """The ignore paths that keep a file from being converted or scanned at all.

    Those the operator supplied. A path a delivered tree's own config supplied
    (``client_supplied``) is left to the SARIF step instead, which keeps a finding
    under it as a marked, suppressed result, so the results show what the
    client's config hid. Applying it before the scan as well would mean no
    finding to keep. The cost is that those files are scanned.

    None under ``--ignore-suppressions``. An ignore path is a suppression, and the
    flag lifts every suppression for every scanner: the files under one are
    converted and scanned, and their findings are reported. Without this the
    flag's effect would depend on the scanner, since a scanner that reads the
    whole directory reports those findings anyway and one that is handed only the
    files left after this filter never sees them. The cost is a slower scan.
    Keyword-only and required, so every caller states the flag.
    """
    if ignore_suppressions:
        return []
    return [path for path in ignore_paths or [] if path.client_supplied is not True]


class ToolArgs(BaseModel):
    """Base class for tool argument dictionaries."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    output_arg: str | None = None
    scan_path_arg: str | None = None
    format_arg: str | None = None
    format_arg_value: str | None = None
    extra_args: List[ToolExtraArg] = []


PACKAGE_SUPPRESSION_FIELDS = ("package_name", "package_version", "package_path")


def scope_value_matches(value: str, pattern: str, *, case_sensitive: bool) -> bool:
    """Whether a scope pattern covers a finding's value: literal first, then glob.

    Literal equality is checked before any glob reading, and the glob escapes
    ``[`` first, so a cdk-nag construct path or another value that contains
    brackets is matched as written rather than read as a character class that
    matches nothing. Not used for cdk-nag ``applies_to``, which is exact
    string membership (the scanner's module).
    """
    if not case_sensitive:
        value = value.lower()
        pattern = pattern.lower()
    if value == pattern:
        return True
    return fnmatch.fnmatchcase(value, pattern.replace("[", "[[]"))


def _scope_id_part(suppression: Dict[str, Any]) -> Optional[str]:
    """The canonical scope part of a suppression's id, or None without a scope.

    Reads the raw dict shapes the id is built from: a model dump (sugar folded,
    ``scope`` a nested dict) and the linter's raw YAML (possibly sugar only).
    The top-level ``resource_id`` is preferred over ``scope.resource_id``: the
    fold keeps them equal, the linter's raw dict may hold only the top-level
    one, and a written-form copy (``written_suppression_id``) rewrites the
    top-level field to the reference the file wrote, which the id must carry
    rather than the resolved value. Engine blocks contribute their NAMES only:
    two entries that differ only inside one engine's block share an id, a
    known limit.
    """
    scope = suppression.get("scope")
    if not isinstance(scope, dict):
        scope = {}
    resource_id = suppression.get("resource_id") or scope.get("resource_id")
    resource_type = scope.get("resource_type")
    engines = scope.get("engines")
    # str() on every piece: the linter hands this RAW YAML, where resource_id
    # can be an unquoted number and engine keys can be of mixed types; without
    # the coercion "@".join raises and sorted() can refuse to compare, a
    # traceback where the lint should report a finding.
    engine_names = (
        sorted(str(name) for name in engines)
        if isinstance(engines, dict) and engines
        else []
    )
    if not (resource_id or resource_type or engine_names):
        return None
    return "scope=" + "@".join(
        [
            str(resource_id) if resource_id else "*",
            str(resource_type) if resource_type else "*",
            ",".join(engine_names) or "*",
        ]
    )


def suppression_id(suppression: Dict[str, Any]) -> str:
    """Identifier for a suppression given as a dict of its fields.

    Shared by ``AshSuppression.id`` and the config linter, which reads raw YAML
    dicts, so the unused-suppressions report and the linter's fixer agree.
    """
    # Every part is text. The linter reads raw YAML dicts, where a rule id or a
    # package version can arrive as a number (``rule_id: 1234``,
    # ``package_version: 2.0``), and joining a number raised TypeError out of
    # ``ash config lint --fix-unused``. ``str()`` of a value is what the config's
    # own text form would have been.

    def _text(value: Any, absent: str) -> str:
        if value is None or value == "":
            return absent
        return value if isinstance(value, str) else str(value)

    line_start = suppression.get("line_start")
    line_end = suppression.get("line_end")
    line_end_val = line_end if line_end is not None else line_start
    # str() on every raw piece, as in _scope_id_part: the linter hands this
    # raw YAML, where an unquoted package_version: 1.2 is a float (the common
    # spelling for versions) and a path or rule_id can be a bare number;
    # without the coercion "|".join or "@".join raises a TypeError where the
    # lint should report a finding.
    parts = [
        _text(suppression.get("path"), ""),
        _text(suppression.get("rule_id"), "*"),
        str(line_start) if line_start is not None else "*",
        str(line_end_val) if line_end_val is not None else "*",
    ]
    symbol = suppression.get("symbol")
    if symbol or any(suppression.get(f) for f in PACKAGE_SUPPRESSION_FIELDS):
        parts.append(
            "@".join(_text(suppression.get(f), "*") for f in PACKAGE_SUPPRESSION_FIELDS)
        )
    # A symbol is a sixth part, and its presence always brings the fifth, so a
    # symbol can never be read as a package. With the scope part below, a part
    # COUNT alone no longer says which fields an id carries (five parts is
    # package-scoped OR scope-only; six is package+symbol OR package+scope): a
    # reader telling them apart must check the "scope=" prefix on the LAST
    # part, never split by position. No consumer in this repository parses an
    # id by position; the linter and the reports compare ids whole.
    if symbol:
        parts.append(_text(symbol, "*"))
    # An image-scoped entry gets an ``image=`` part, so two entries that differ
    # only by image do not share an id. The prefix is one no symbol, package part
    # or scope part starts with. Entries without an image keep the id they had.
    image = suppression.get("image")
    if image:
        parts.append("image=" + _text(image, "*"))
    # A scoped entry gets a last part so two entries that differ only by scope
    # (the demo shape: one rule, one path, 26 resource_ids) do not share an id,
    # which collapsed them in the unused-suppressions report and the linter.
    # The part starts "scope=", which no symbol can ('=' is not a dotted name
    # character) and no package part can hold at that position. Entries
    # without a scope keep the id they always had.
    scope_part = _scope_id_part(suppression)
    if scope_part is not None:
        parts.append(scope_part)
    return "|".join(parts)


#: What a disagreeing resource_id / scope.resource_id pair records under
#: TOLERATE_STORED_CONFIG. The entry is kept but never applies
#: (AshSuppression._scope_conflict): which value was meant cannot be known.
RESOURCE_ID_CONFLICT_NOTE = "a resource_id that disagrees with its scope"

#: What an empty scope, an empty ``engines`` map or an empty engine block
#: records under TOLERATE_STORED_CONFIG. The matcher never applies a scope
#: that selects nothing, so a stored results file keeps loading.
EMPTY_SCOPE_NOTE = "an empty suppression scope"

#: The one wording for a scope shape that selects nothing. A suppression is a
#: security-relevant widening, so match-all must be the ABSENCE of the field,
#: never an empty dict (the k8s empty-selector-matches-all semantics are
#: deliberately not followed).
EMPTY_SCOPE_RULE = "an empty {what} selects nothing; omit {omit} instead"


class SuppressionScope(RedactedSection):
    """What a suppression is scoped to beyond path, lines and package fields.

    The universal keys (``resource_id``, ``resource_type``) are evaluated by
    ASH's own matcher against the resource identity a finding carries, whatever
    engine produced it. ``engines`` carries per-engine blocks, keyed by scanner
    name, whose contents are opaque to ASH's core and owned by the named
    scanner plugin (the way a k8s object carries per-controller blocks under
    one metadata envelope).
    """

    # Extras allowed only so a results file written by another ASH version
    # keeps its keys (utils/unknown_keys.py); a config file refuses them
    # through _refuse_unknown_keys, and the schema forbids them.
    model_config = ConfigDict(
        extra="allow",
        hide_input_in_errors=True,
        json_schema_extra={"additionalProperties": False},
    )

    ENTRY_KIND: ClassVar[str] = "a suppression scope"

    resource_id: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings about the resource with this "
                "identity, as the producing engine reports it (for cdk-nag, the "
                "CDK construct path). Literal match first, then glob; "
                "case-sensitive. Findings that carry no resource identity never "
                "match."
            ),
        ),
    ] = None
    resource_type: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings about resources of this type "
                "(e.g. 'AWS::IAM::Policy'). Literal match first, then glob; "
                "case-insensitive. Findings that carry no resource type never "
                "match."
            ),
        ),
    ] = None
    engines: Annotated[
        Dict[str, Dict[str, Any]] | None,
        Field(
            None,
            description=(
                "(Optional) Per-engine blocks, keyed by scanner name (e.g. "
                "'cdk-nag'). Listing engines ENUMERATES the engines the entry "
                "covers: a finding from a scanner not listed here does not match "
                "this entry, and a listed scanner's finding matches only when "
                "that scanner's plugin accepts its block. A listed scanner whose "
                "plugin is not installed (its module is never imported) "
                "suppresses nothing (fail closed); a plugin that is imported "
                "but disabled for the run is still registered. The block's "
                "keys belong to the named plugin."
            ),
        ),
    ] = None

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_keys(cls, data: Any, info: ValidationInfo) -> Any:
        """Refuse a key the scope does not declare; see IgnorePathWithReason."""
        return refuse_unknown_keys(
            cls,
            data,
            info,
            cls.ENTRY_KIND,
            locate=lambda: _entry_location(data, info),
        )

    @model_validator(mode="after")
    def _refuse_a_scope_that_selects_nothing(self, info: ValidationInfo):
        """Refuse an empty scope, an empty ``engines`` map and an empty block.

        Under TOLERATE_STORED_CONFIG (a results file written by another ASH
        version) the shape is recorded instead and the entry kept; the matcher
        never applies a scope that selects nothing, so keeping it loses no
        safety.
        """
        problem = None
        if (
            self.resource_id is None
            and self.resource_type is None
            and self.engines is None
            and not self.model_extra
        ):
            problem = EMPTY_SCOPE_RULE.format(what="scope", omit="scope")
        for key in ("resource_id", "resource_type"):
            value = getattr(self, key)
            if problem is None and value is not None and not value.strip():
                problem = EMPTY_SCOPE_RULE.format(what=f"scope.{key}", omit="the key")
        if problem is None and self.engines is not None:
            if not self.engines:
                problem = EMPTY_SCOPE_RULE.format(what="scope.engines", omit="engines")
            else:
                for name, block in self.engines.items():
                    if not block:
                        problem = EMPTY_SCOPE_RULE.format(
                            what=f"engine block under scope.engines ('{name}')",
                            omit="the block",
                        )
                        break
        if problem is None:
            return self
        notes = tolerated_notes(info)
        if notes is not None:
            notes.append(EMPTY_SCOPE_NOTE)
            return self
        raise ValueError(problem)

    @property
    def has_unknown_keys(self) -> bool:
        """True for a scope kept from a results file with a key it does not declare."""
        return bool(self.model_extra)

    @property
    def selects_nothing(self) -> bool:
        """True for a scope shape a config refuses, kept from a results file.

        The matcher reads it to fail closed: such a scope matches no finding.
        """
        if (
            self.resource_id is None
            and self.resource_type is None
            and self.engines is None
            and not self.model_extra
        ):
            return True
        for key in ("resource_id", "resource_type"):
            value = getattr(self, key)
            if value is not None and not value.strip():
                return True
        if self.engines is not None and (
            not self.engines or any(not block for block in self.engines.values())
        ):
            return True
        return False


class AshSuppression(IgnorePathWithReason):
    """Represents a finding suppression rule."""

    ENTRY_KIND: ClassVar[str] = "a suppression"

    # The unused-suppressions report and the expiry warning show each field
    # the config read from the environment by its reference, never the value.
    # An int cannot carry the reference text, so a line number read from the
    # environment would print as the value. The section base's default
    # already refuses a reference at a typed field
    # (RedactedSection._env_scalar_typed_fields is empty unless a section
    # opts a measured field in), so this section declares nothing.

    rule_id: Annotated[str | None, Field(None, description="Rule ID to suppress")] = (
        None
    )
    # The line numbers are unbounded Python ints; a frame column is 64-bit. The
    # markers record how the suppression frames carry them (utils/
    # suppression_frame.py): as dense ranks over one build's collection, which
    # the overlap expression compares by order alone. Pydantic ignores the
    # markers, so validation and the JSON schema are unchanged.
    line_start: Annotated[
        int | None,
        Field(None, description="(Optional) Starting line number"),
        RankEncoded("lines"),
    ] = None
    line_end: Annotated[
        int | None,
        Field(None, description="(Optional) Ending line number"),
        RankEncoded("lines"),
    ] = None
    package_name: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings about this package (glob, "
                "case-insensitive). Findings that do not report a package name "
                "never match."
            ),
        ),
    ] = None
    package_version: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings about this installed package "
                "version (glob, case-insensitive). Findings that do not report an "
                "installed version never match."
            ),
        ),
    ] = None
    package_path: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings about the package copy installed "
                "at this path, relative to the scan root (glob, supports **), e.g. "
                "'deploy/cdk/node_modules/aws-cdk-lib/node_modules/brace-expansion'. "
                "Separates two copies with the same name and version. Findings that "
                "do not report an install path never match."
            ),
        ),
    ] = None
    image: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings inside a container image "
                "whose submitted reference or resolved digest matches this "
                "pattern (glob, case-insensitive), e.g. 'alpine:*' or "
                "'sha256:abc*'. Omit it to match any asset; filesystem findings "
                "and image findings alike. Findings that carry no image never "
                "match an image-scoped suppression."
            ),
        ),
    ] = None
    symbol: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only suppress findings whose lines lie inside the "
                "definition with this qualified name, e.g. 'MyClass.my_method', "
                "in the finding's file. Names are dotted from the top of the "
                "file, exact and case-sensitive. Resolved by parsing the file "
                "with tree-sitter (Python, JavaScript, TypeScript, Java), which "
                "needs the 'symbols' extra; a finding whose file cannot be "
                "parsed never matches."
            ),
        ),
    ] = None
    scope: Annotated[
        SuppressionScope | None,
        Field(
            None,
            description=(
                "(Optional) Scope the suppression to a resource identity, a "
                "resource type, or named engines' findings; see "
                "SuppressionScope. Omit it to keep today's matching. An empty "
                "scope is refused: match-all is the absence of the field."
            ),
        ),
    ] = None
    resource_id: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Sugar for scope.resource_id: the entry-level "
                "spelling users reach for on their own. Folded into scope at "
                "validation; setting both to different values is an error."
            ),
        ),
    ] = None

    #: A conflicting resource_id pair kept from a results file written by
    #: another version (TOLERATE_STORED_CONFIG): which value was meant cannot
    #: be known, so the entry never applies (checked by _scope_matches).
    _scope_conflict: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _fold_resource_id_sugar(self, info: ValidationInfo):
        """Fold entry-level ``resource_id`` into ``scope.resource_id``.

        An equal duplicate is accepted; a disagreement is refused with which
        key to keep. Under TOLERATE_STORED_CONFIG a disagreement is recorded
        and the entry kept but never applied, as every other unreadable stored
        entry is.

        The fold runs under the SAME context the outer validation carries: a
        plain attribute write skips SuppressionScope's validators
        (validate_assignment is not set), and a bare constructor call carries
        no context, so a stored file's tolerance would be lost and the whole
        file refused. An empty value is checked here first, so the refusal
        names the sugar field the author wrote, not scope.resource_id.
        """
        if self.resource_id is None:
            return self
        empty = not self.resource_id.strip()
        if empty and tolerated_notes(info) is None:
            raise ValueError(
                EMPTY_SCOPE_RULE.format(what="resource_id", omit="the key")
            )
        if self.scope is None:
            self.scope = SuppressionScope.model_validate(
                {"resource_id": self.resource_id}, context=info.context
            )
        elif self.scope.resource_id is None:
            if empty:
                # The scope was validated before the fold wrote into it, so
                # its own validator never sees the empty value: record the
                # note it would have recorded. selects_nothing keeps the
                # entry inert at match time. The empty check above raised
                # unless the tolerance is present, so the list is never None
                # on a reachable path; the narrowing satisfies the checker.
                notes = tolerated_notes(info)
                if notes is not None:
                    notes.append(EMPTY_SCOPE_NOTE)
            self.scope.resource_id = self.resource_id
        elif self.scope.resource_id != self.resource_id:
            notes = tolerated_notes(info)
            if notes is not None:
                notes.append(RESOURCE_ID_CONFLICT_NOTE)
                self._scope_conflict = True
                return self
            raise ValueError("resource_id and scope.resource_id disagree; keep one")
        return self

    @field_validator("line_end")
    @classmethod
    def validate_line_range(cls, v, values):
        """Validate that line_end is greater than or equal to line_start if both are provided."""
        if (
            v is not None
            and hasattr(values, "data")
            and values.data is not None
            and values.data.get("line_start") is not None
            and v < values.data["line_start"]
        ):
            raise ValueError("line_end must be greater than or equal to line_start")
        return v

    @field_validator("package_name", "package_version", "package_path")
    @classmethod
    def validate_package_field_not_blank(cls, v):
        """Reject a blank package field: it reads as "any" but would match nothing."""
        if v is not None and not v.strip():
            raise ValueError(
                "package_name, package_version and package_path must be omitted "
                "rather than left blank"
            )
        return v

    @field_validator("image")
    @classmethod
    def validate_image_not_blank(cls, v):
        """Reject a blank image pattern, as the package fields are: it reads as
        "any image" but would match nothing."""
        if v is not None and not v.strip():
            raise ValueError("image must be omitted rather than left blank")
        return v

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id_not_blank(cls, v, info: ValidationInfo):
        """Reject a blank rule_id.

        An omitted ``rule_id`` matches every rule in the suppression's path, as the
        suppressions guide says. A blank one was accepted and read the same way
        by ``matches`` (an empty string is false there), so a suppression whose
        rule id was left empty by mistake silently covered every rule in its
        path; a whitespace-only one matched nothing at all. Both are refused
        with what to write, as the package fields are.

        Under the TOLERATE_STORED_CONFIG context (utils/unknown_keys.py) a blank
        rule id a results file recorded, written before this check, is kept and
        noted rather than refused: refusing it made the whole results file
        unreadable to ``ash report``, ``ash merge`` and ``--existing-results``.
        ``matches`` never applies such an entry.
        """
        if v is not None and not v.strip():
            notes = tolerated_notes(info)
            if notes is not None:
                notes.append(BLANK_RULE_ID_NOTE)
                return v
            raise ValueError(
                "rule_id must be omitted rather than left blank: a suppression "
                "with no rule_id covers every rule in its path"
            )
        return v

    @field_validator("symbol", mode="before")
    @classmethod
    def validate_symbol(cls, v, info: ValidationInfo):
        """Reject a symbol that is not a dotted qualified name.

        A malformed name could never equal a parsed definition's name, so the
        entry would silently match nothing. Before the field's own ``str`` check,
        so a number gets this message too, not pydantic's string error. The rule
        alone, for text and for anything else: the value is not quoted.

        Under the TOLERATE_STORED_CONFIG context (utils/unknown_keys.py) a
        symbol a results file recorded as the environment reference its config
        wrote (``${VAR}``) is kept and noted rather than refused: the scan read
        the reference, the record stores it, and refusing it made the scan's
        own results file unreadable. ``matches`` never applies such an entry.
        """
        if v is None:
            return v
        if isinstance(v, str) and not is_valid_symbol(v):
            notes = tolerated_notes(info)
            if notes is not None and _is_environment_reference(v):
                notes.append(UNREADABLE_SYMBOL_NOTE)
                return v
        if not isinstance(v, str) or not is_valid_symbol(v):
            raise ValueError(SYMBOL_RULE)
        return v

    @property
    def id(self) -> str:
        """Stable identifier derived from ``path|rule_id|line_start|line_end``.

        Unspecified rule_id is rendered as ``*``. When ``line_end`` is None,
        ``line_start`` is reused to match how suppressions are indexed elsewhere
        in the codebase.

        A suppression that sets any package field gets a fifth part,
        ``name@version@path`` with ``*`` for each unset piece, so two entries
        that differ only by package do not share an id. Entries without
        package fields keep the four-part id they always had.

        A suppression that sets ``symbol`` gets that fifth part (``*@*@*``
        when no package field is set) and the symbol as a sixth. Entries
        without a symbol keep the id they had before the field existed.
        """
        return suppression_id(self.model_dump())

    def matches_path(self, file_path: str) -> bool:
        """Return True if ``file_path`` matches this suppression's path pattern.

        As ``matches`` reads the path: unlike an ignore path's, one ending in ``/``
        is not read as its directory, so it matches no file.
        """
        return _path_pattern_matches(file_path, self.path)

    def matches(
        self,
        finding: "FlatVulnerability",
        symbol_resolver: "SymbolResolver | None" = None,
        warned_engines: Optional[Set[str]] = None,
    ) -> bool:
        """Return True if ``finding`` is covered by this suppression rule.

        Checks rule_id (exact or glob), path (supports ``**``), optional line
        range overlap, the optional package fields, the optional scope and the
        optional symbol. Expired suppressions, and ones kept from a results file
        with unknown keys, never match.

        Each package field that is set must match the finding's corresponding
        field. A finding that does not carry that field does not match: the
        scanner could not say which package it is about, so a package-scoped
        suppression must not assume it is the one intended.

        A symbol is checked last, so a file is parsed only for a finding that
        every other field already matches. It needs ``symbol_resolver``, which
        reads the scanned source; without one a symbol-scoped suppression
        matches nothing, and so does a finding with no line number or in a
        file the resolver cannot parse.

        The predicates are evaluated by ``utils/suppression_frame``; ``scope``
        fails closed on every gap (``_scope_gate`` there).
        """
        return suppression_frame.matches(self, finding, symbol_resolver, warned_engines)

    def _line_range_matches(self, finding: "FlatVulnerability") -> bool:
        """Return True if ``finding``'s line range overlaps with this suppression."""
        return suppression_frame.line_range_overlaps(finding, [self])[0]


class AshExclusion(IgnorePathWithReason):
    """A rule+path exclusion: a known-benign finding class DROPPED from results.

    Unlike a suppression, which keeps the result in SARIF marked ``suppressed``
    (``kind: inSource``), an exclusion removes it, so a class that is always
    benign in a known place (bandit B101 under ``tests/``, say) does not pile up
    as suppressed noise in SARIF consumers and dashboards (issue #894). And
    unlike an ignore path, it drops only the named rule in the named path, so
    other rules there are still reported.

    ``rule_id`` and ``path`` are both required, with ``reason``; ``scanner``
    optionally bounds the exclusion to one scanner's results. The path is read
    exactly as a suppression's (``suppression_matcher.file_path_matches``), the
    rule id as a suppression's rule id (exact, case-insensitive, or a glob), and
    ``expires`` as every entry's. Applied by
    ``sarif_utils.apply_suppressions_to_sarif`` after the ignore-path check and
    before the config suppressions; an entry a client-delivered config supplied
    (``client_supplied``) marks the result as a client suppression instead of
    dropping it, so the results show what the client chose to hide. A runtime
    override of ``/global_settings/exclusions`` is denied
    (``RuntimeOverridesConfig.denied_paths``).
    """

    ENTRY_KIND: ClassVar[str] = "an exclusion"

    rule_id: Annotated[
        str,
        Field(
            ...,
            description=(
                "Rule ID whose findings the exclusion drops. Compared like a "
                "suppression's rule_id: the finding's exact id "
                "(case-insensitive), or a glob such as 'B1*'."
            ),
        ),
    ]
    scanner: Annotated[
        str | None,
        Field(
            None,
            description=(
                "(Optional) Only drop this scanner's findings, by its registered "
                "name (case-insensitive), e.g. 'bandit'. Omit it to drop the "
                "rule from any scanner."
            ),
        ),
    ] = None

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id_not_blank(cls, v, info: ValidationInfo):
        """Reject a blank ``rule_id``.

        An exclusion drops findings outright, so one whose rule id was left
        blank by mistake must not silently widen or silently match nothing.
        Under the TOLERATE_STORED_CONFIG context (utils/unknown_keys.py) a blank
        id a results file recorded is kept and noted rather than refused, and
        the exclusion pass never applies such an entry.
        """
        if v is not None and not v.strip():
            notes = tolerated_notes(info)
            if notes is not None:
                notes.append(BLANK_RULE_ID_NOTE)
                return v
            raise ValueError(
                "rule_id must name a rule (a glob is allowed): an exclusion "
                "drops findings, so a blank rule id is refused rather than read "
                "as 'every rule'"
            )
        return v
