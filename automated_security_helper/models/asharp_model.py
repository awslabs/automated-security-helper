# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import uuid
from pydantic import (
    AnyUrl,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)

from automated_security_helper.base.forward_refs import OnceOnlyResolver
from automated_security_helper.core.constants import ASH_DOCS_URL, ASH_REPO_URL
from automated_security_helper.core.enums import (
    ExportFormat,
    ScannerStatus,
    ScannerToolType,
)
from automated_security_helper.core.sharding import ShardAssignment
from automated_security_helper.utils.severity_ladder import (
    SEVERITY_COUNT_KEYS,
    SUPPRESSED_COUNT_KEY,
)
from automated_security_helper.models.core import IgnoreFileExclusions
from automated_security_helper.models.vocab import FailureKind
from automated_security_helper.models.flat_vulnerability import (
    FlatVulnerability,
    assign_correlation_ids,
    assign_identity_ids,
)
from automated_security_helper.utils.finding_identity import correlation_target
from automated_security_helper.models.workspace import WorkspaceResults
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from typing import (
    TYPE_CHECKING,
    Annotated,
    Dict,
    Any,
    Iterable,
    Iterator,
    Literal,
    Optional,
    Tuple,
    Union,
    List,
    get_args,
)
from automated_security_helper.schemas.sarif_schema_model import (
    PropertyBag,
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)
from automated_security_helper.utils.atomic_write import write_text_atomically
from automated_security_helper.utils.undecodable_text import (
    RecordModel,
    StrippedRecordModel,
    names_as_recorded,
    recorded,
    undecodables_of_texts,
)
from automated_security_helper.utils.get_ash_version import get_ash_version
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.secret_masking import (
    SecretValueShape,
    mask_secrets_in_results,
    report_secret_rule_ids,
)
from automated_security_helper.utils.terminal_text import (
    is_shown_as_escape,
    shown_on_one_line,
)

if TYPE_CHECKING:
    import polars as pl

    from automated_security_helper.config.ash_config import AshConfig

__all__ = ["AshAggregatedResults"]


_SEVERITY_ORDER = SEVERITY_COUNT_KEYS
_VALID_INCREMENT_FIELDS = _SEVERITY_ORDER + (SUPPRESSED_COUNT_KEY,)
_SUMMARY_SEVERITY_FIELDS = frozenset((*SEVERITY_COUNT_KEYS, SUPPRESSED_COUNT_KEY))

#: The tool types a SARIF driver's ``tags`` can name: every ``ScannerToolType``
#: but ``CUSTOM`` and ``UNKNOWN``, which no tag states (a tag that spells either
#: leaves the run's type ``UNKNOWN``).
_TAGGED_TOOL_TYPES = frozenset(
    member.value
    for member in ScannerToolType
    if member not in (ScannerToolType.CUSTOM, ScannerToolType.UNKNOWN)
)


class ScannerSeverityCount(StrippedRecordModel):
    """Information about scanner status."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )
    suppressed: int = (
        0  # Suppressed findings take precedence over other severity levels
    )
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @property
    def total(self) -> int:
        """Sum of all non-suppressed severity counts."""
        return self.critical + self.high + self.medium + self.low + self.info

    def actionable_count(self, threshold: str) -> int:
        """Count findings at or above the given severity threshold.

        threshold is case-insensitive. Valid values: critical, high, medium, low,
        info, and all, the configuration's "ALL" threshold, which counts every
        severity.
        """
        if not isinstance(threshold, str):
            raise ValueError(f"Invalid severity threshold: {threshold!r}")
        key = threshold.lower()
        if key == "all":
            key = _SEVERITY_ORDER[-1]
        if key not in _SEVERITY_ORDER:
            raise ValueError(f"Invalid severity threshold: {threshold!r}")
        idx = _SEVERITY_ORDER.index(key)
        return sum(getattr(self, name) for name in _SEVERITY_ORDER[: idx + 1])

    def increment(self, severity: str) -> None:
        """Increment the named severity field by 1.

        severity is case-insensitive. Valid values: critical, high, medium, low, info, suppressed.
        """
        if not isinstance(severity, str):
            raise ValueError(f"Invalid severity: {severity!r}")
        key = severity.lower()
        if key not in _VALID_INCREMENT_FIELDS:
            raise ValueError(f"Invalid severity: {severity!r}")
        setattr(self, key, getattr(self, key) + 1)

    def max_severity(self) -> str:
        """Return the name of the highest non-zero severity, or "none" if all zero.

        suppressed is not considered.
        """
        for name in _SEVERITY_ORDER:
            if getattr(self, name) > 0:
                return name
        return "none"


class SummaryStats(StrippedRecordModel):
    """Summary statistics for the final report.

    Composes a ScannerSeverityCount for per-severity tallies. Flat severity
    kwargs (e.g. critical=2) are accepted for backward compatibility and routed
    into severity_counts. Forwarding properties expose severity fields at the
    top level so all existing call sites continue to work unchanged.
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )

    severity_counts: ScannerSeverityCount = Field(default_factory=ScannerSeverityCount)

    start: str | datetime | None = None
    end: str | datetime | None = None
    duration: float = 0.0
    total: int = 0
    actionable: int = 0

    # Scanner-outcome counters. Every scanner lands in exactly one of these, so
    # passed + failed + missing + skipped + error is the number of scanners in the
    # run and a consumer can tell a complete scan from a partial one by arithmetic.
    #
    # `error` is here because it was the one status with no counter. A scanner that
    # ran and failed outright appeared in none of the other four, so on a run with
    # two ERROR scanners the counters summed to 8 of 10 and every one of them read
    # clean. Anything deriving a verdict from these -- a dashboard, a CI gate, a
    # reviewer skimming ash.flat.json -- was reading a total that silently excluded
    # the scanners with the worst outcome. The exit code does not read these fields
    # (it reads per-scanner status through incomplete_scanners), which is why the
    # gap survived: nothing that failed loudly depended on it.
    passed: int = 0
    failed: int = 0
    missing: int = 0
    skipped: int = 0
    error: int = 0

    @model_validator(mode="before")
    @classmethod
    def _coerce_flat_severity_kwargs(cls, data: Any) -> Any:
        """Accept flat severity kwargs and route them into severity_counts."""
        if not isinstance(data, dict):
            return data
        flat = {k: v for k, v in data.items() if k in _SUMMARY_SEVERITY_FIELDS}
        if not flat:
            return data
        # Routed into a copy: the caller's dict, and the severity_counts it holds,
        # stay as they were given.
        routed = {k: v for k, v in data.items() if k not in _SUMMARY_SEVERITY_FIELDS}
        existing = routed.get("severity_counts")
        if existing is None:
            routed["severity_counts"] = flat
        elif isinstance(existing, dict):
            routed["severity_counts"] = {**existing, **flat}
        elif isinstance(existing, ScannerSeverityCount):
            routed["severity_counts"] = {**existing.model_dump(), **flat}
        # Any other severity_counts is left as given for the field's own
        # validation to refuse.
        return routed

    @model_validator(mode="after")
    def _derive_total_from_severity_counts(self) -> "SummaryStats":
        """When total was not explicitly provided, compute it from severity_counts."""
        if "total" not in self.model_fields_set:
            computed = self.severity_counts.total
            if computed != 0:
                self.total = computed
        return self

    @property
    def critical(self) -> int:
        return self.severity_counts.critical

    @critical.setter
    def critical(self, value: int) -> None:
        self.severity_counts.critical = value

    @property
    def high(self) -> int:
        return self.severity_counts.high

    @high.setter
    def high(self, value: int) -> None:
        self.severity_counts.high = value

    @property
    def medium(self) -> int:
        return self.severity_counts.medium

    @medium.setter
    def medium(self, value: int) -> None:
        self.severity_counts.medium = value

    @property
    def low(self) -> int:
        return self.severity_counts.low

    @low.setter
    def low(self, value: int) -> None:
        self.severity_counts.low = value

    @property
    def info(self) -> int:
        return self.severity_counts.info

    @info.setter
    def info(self, value: int) -> None:
        self.severity_counts.info = value

    @property
    def suppressed(self) -> int:
        return self.severity_counts.suppressed

    @suppressed.setter
    def suppressed(self, value: int) -> None:
        self.severity_counts.suppressed = value

    def bump(self, key: str, amount: int = 1) -> int:
        setattr(self, key, getattr(self, key) + amount)
        return getattr(self, key)

    def set_timing(
        self,
        start: str | datetime | None,
        end: str | datetime | None,
        duration: float,
    ) -> None:
        """Set start, end, and duration in a single call."""
        self.start = start
        self.end = end
        self.duration = duration


class ScannerTargetStatusInfo(StrippedRecordModel):
    """Information about scanner status."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )

    status: ScannerStatus = ScannerStatus.PASSED
    dependencies_satisfied: Annotated[
        bool,
        Field(
            description=(
                "False on a MISSING row: the scanner's tool or another dependency "
                "was not available. True on every other row, including a SKIPPED "
                "one, which did not need its tool, and a MISSING row for a scanner "
                "whose filtering raised before any dependency was checked (its "
                "missing_reason says so)."
            ),
        ),
    ] = True
    excluded: Annotated[
        bool,
        Field(
            description=(
                "True when the run left the scanner out: --exclude-scanners or the "
                "shard split, --scanners, the configuration's enabled flag, "
                "--python-only, or a platform the scanner does not support."
            ),
        ),
    ] = False
    severity_counts: ScannerSeverityCount = ScannerSeverityCount()
    finding_count: int | None = 0
    actionable_finding_count: int | None = 0
    suppressed_finding_count: int | None = 0
    exit_code: Annotated[
        int | None,
        Field(
            description=(
                "The exit code of the scanner's tool, the highest over the targets "
                "it ran on. None when no tool ran (a MISSING or excluded row, a "
                "scanner that had nothing to scan or started no tool for its "
                "targets, or one that could not be built) or when no target recorded "
                "one."
            ),
        ),
    ] = 0
    duration: float | None = 0.0
    # The two reasons are set by core.unified_metrics when it rebuilds the row, from
    # what the scan phase and the executor recorded, so a SKIPPED or MISSING row
    # always says why and every other row carries None.
    missing_reason: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Why the scanner is MISSING: its tool was not found (or was found "
                "only inside the scanned tree, which ASH does not run tools from "
                "by default), a dependency check failed with the reason the scanner "
                "gave, or the scanner could not be sandboxed. Set on every MISSING "
                "row and None on every other."
            ),
        ),
    ] = None
    skipped_reason: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Why the scanner is SKIPPED: excluded with --exclude-scanners (the "
                "excluded_scanners parameter over MCP) or by the shard split, not "
                "named by --scanners (the scanners parameter over MCP), disabled in the "
                "configuration, left out by --python-only, not supported on this "
                "platform, or nothing to scan in the project (no CloudFormation "
                "template for cdk-nag and cfn-nag, no lockfile for npm-audit), "
                "whether or not its tool is installed. Set on every SKIPPED row and "
                "None on every other."
            ),
        ),
    ] = None

    @property
    def total_duration(self) -> float:
        """Alias for duration; returns 0.0 when duration is None."""
        return self.duration or 0.0


class ScannerStatusInfo(StrippedRecordModel):
    """Information about scanner status."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )

    severity_threshold: str | None = None
    status: ScannerStatus | None = None
    dependencies_satisfied: bool = True
    excluded: bool = False

    source: ScannerTargetStatusInfo = ScannerTargetStatusInfo()
    converted: ScannerTargetStatusInfo = ScannerTargetStatusInfo()

    @property
    def is_dual_layer(self) -> bool:
        """True when both source and converted targets show non-default state.

        A target is "non-default" if its status is not PASSED, or if any of its
        severity counts (including suppressed) are non-zero.
        """

        def _non_default(t: ScannerTargetStatusInfo) -> bool:
            if t.status != ScannerStatus.PASSED:
                return True
            sc = t.severity_counts
            return (
                sc.critical + sc.high + sc.medium + sc.low + sc.info + sc.suppressed
            ) > 0

        return _non_default(self.source) and _non_default(self.converted)


class InputNotScanned(RecordModel):
    """One input that was found and not scanned, and why.

    A scanner records its own in its report (``ScanResultsContainer.
    inputs_not_scanned``); ASH records the ones it left out of the scan set, which
    every reader of the scan set therefore did not scan, in
    ``ReportMetadata.inputs_not_scanned``.
    """

    # Read from a scanner's report or a results file, whose values an error does
    # not quote.
    model_config = ConfigDict(hide_input_in_errors=True)

    path: Annotated[
        str,
        Field(
            description=(
                "The input's path relative to the scanned tree, with '/' separators."
            )
        ),
    ]
    reason: Annotated[str, Field(description="Why it was not scanned.")]


#: The validation-context key under which the records that keep only their own keys
#: (RefusedInputInfo, FailedInputInfo) count the keys they drop, for the one warning
#: ``warning_of_dropped_keys`` logs per results file.
_DROPPED_RECORD_KEYS = "dropped_record_keys"

#: The validation-context key under which a read counts the support-notice entries it
#: left out because this version of ASH cannot read them (a notice, a fact or an
#: upgrade path), for the one warning ``warning_of_dropped_keys`` logs per results file.
_LEFT_OUT_SUPPORT_NOTICE_ENTRIES = "left_out_support_notice_entries"


def _count_dropped_record_keys(
    model: type[BaseModel], data: Any, info: ValidationInfo
) -> None:
    """Add the keys *data* holds that *model* does not define to the count the
    validation context carries, when the read asked for one."""
    context = info.context
    if (
        isinstance(data, dict)
        and isinstance(context, dict)
        and _DROPPED_RECORD_KEYS in context
    ):
        context[_DROPPED_RECORD_KEYS] += sum(
            1 for key in data if key not in model.model_fields
        )


#: The validation-context keys under which a read of a results file counts the support
#: notices it drops, and the facts of a support notice it drops, for the same warning.
#: A notice is strict where code builds it, and a results file can hold one that
#: another ASH version wrote, which this version cannot read; refused, it would fail the
#: whole file. A read that asks for the counts drops what it cannot read instead, and
#: every other read refuses it as before.
_DROPPED_SUPPORT_NOTICES = "dropped_support_notices"
_DROPPED_SUPPORT_FACTS = "dropped_support_facts"


def _counts_what_it_drops(info: ValidationInfo, key: str, count: int = 1) -> bool:
    """Add *count* to the count the validation context carries under *key*, and say
    whether it carries one.

    True means the read asked for the count, so the caller drops what it cannot read.
    False means it did not (a notice built in code, a model validated with no
    context), and the caller refuses.
    """
    context = info.context
    if isinstance(context, dict) and key in context:
        context[key] += count
        return True
    return False


class RefusedInputInfo(StrippedRecordModel):
    """One input a converter declined to read, and why."""

    # Only these fields are kept. A results file ASH reads back can hold any other
    # key in a record, and every record and report written from it carried that
    # key; no ASH writer sets one. Such a key is dropped, not refused, so a record
    # an earlier ASH wrote still loads.
    # No whitespace is stripped: the path, member and reason are the names and
    # words of the tree, kept as the converter gave them.
    # Read from a results file, whose values an error does not quote.
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    @model_validator(mode="before")
    @classmethod
    def _count_the_keys_it_drops(cls, data: Any, info: ValidationInfo) -> Any:
        _count_dropped_record_keys(cls, data, info)
        return data

    path: Annotated[
        str,
        Field(
            description=(
                "The input's path relative to the scanned tree, with '/' separators. "
                "For an archive member, the archive's path."
            )
        ),
    ]
    member: Annotated[
        str | None,
        Field(
            default=None,
            description="The archive member's name, when the refusal was of a member.",
        ),
    ] = None
    reason: Annotated[str, Field(description="Why the input was not read.")]
    # Left out of a dump when None, so every other refusal's record reads as it did
    # before the field existed.
    limit: Annotated[
        str | None,
        Field(
            default=None,
            exclude_if=lambda value: value is None,
            description=(
                "The extraction-limit option the input exceeded, such as "
                "max_total_bytes, when that is why it was refused. None for every "
                "other refusal. A refusal with a limit leaves the whole input "
                "unscanned, so the completeness gate counts it as incomplete "
                "conversion."
            ),
        ),
    ] = None
    unlisted_members: Annotated[
        int | None,
        Field(
            default=None,
            exclude_if=lambda value: value is None,
            description=(
                "Set on a record that stands for several members: how many more "
                "members of the archive were refused for the same reason without "
                "a record of their own. An archive lists the first 20 refusals of "
                "each reason one by one and counts the rest here."
            ),
        ),
    ] = None


def known_failed_input_kind(value: Any) -> FailureKind:
    """*value* read as a failed-input record's kind: the member it names when it
    is "input" or "tool", and ``FailureKind.TOOL`` for anything else.

    The one reading of the kind, and the ingest site for it. FailedInputInfo's
    validator applies it to every record built through the model; a reader of a
    record that skipped validation (one built with model_construct, a kind
    assigned after the record was made, a row ``ash merge`` assembled) applies it
    itself. TOOL is the fail-closed reading: a tool failure is never accepted, so
    an unknown kind can never waive the completeness gate.
    """
    try:
        return FailureKind(value)
    except (ValueError, TypeError):
        return FailureKind.TOOL


class FailedInputInfo(StrippedRecordModel):
    """One input a converter set out to convert and could not."""

    # Only these fields are kept, as for RefusedInputInfo: a results file ASH reads
    # back can hold any other key in a record, and no ASH writer sets one. Values
    # come from a results file, so an error does not quote them. Whitespace is
    # kept, as there.
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    @model_validator(mode="before")
    @classmethod
    def _count_the_keys_it_drops(cls, data: Any, info: ValidationInfo) -> Any:
        _count_dropped_record_keys(cls, data, info)
        return data

    path: Annotated[
        str,
        Field(
            description=(
                "The input's path relative to the scanned tree, with '/' separators."
            )
        ),
    ]
    reason: Annotated[str, Field(description="Why it was not converted.")]
    kind: Annotated[
        FailureKind,
        Field(
            description=(
                "What failed: 'input' when the file is not one the converter "
                "could hand to its tool (for the jupyter converter, not a "
                "notebook), 'tool' when the tool could not convert it. The "
                "completeness gate's trust in 'accepted' rides on the kind, "
                "so any other value is read as 'tool', which is never "
                "accepted, rather than as 'input' or as a refusal to load "
                "the record."
            ),
        ),
    ] = FailureKind.TOOL

    @field_validator("kind", mode="before")
    @classmethod
    def _an_unknown_kind_reads_as_tool(cls, value: Any) -> Any:
        """A kind this version does not know is read as "tool".

        Recording a failure must not itself fail (a converter plugin outside
        this repository can pass its own kind, after the failure was already
        logged), and a results file ASH reads back can carry a record it did
        not write; refusing the value would turn one unknown record into a
        failed load of the whole results. The reading is
        known_failed_input_kind's.
        """
        return known_failed_input_kind(value)

    accepted: Annotated[
        bool,
        Field(
            description=(
                "True when a suppression with rule_id 'ash-unconverted-input' "
                "accepts this input error, so it does not count against the "
                "completeness gate. The record stays, with the suppression's "
                "reason. A tool failure is never accepted."
            ),
        ),
    ] = False
    accepted_reason: Annotated[
        str | None,
        Field(description="The accepting suppression's reason."),
    ] = None
    accepted_by: Annotated[
        str | None,
        Field(
            description=(
                "The written-form id of the suppression that accepted this "
                "input error, recorded when the acceptance was granted. The "
                "convert phase registers exactly this id in "
                "used_suppressions, so no other entry that happens to match "
                "the path reads used. None when the id write failed, for a "
                "record a third-party converter built, and in a results file "
                "written before the field existed; the phase re-derives those "
                "records' entries from their paths instead."
            ),
        ),
    ] = None


def waives_gate(record: Any) -> bool:
    """Whether a failed-input record does not count against the completeness gate.

    The one trust rule, read by the gate (``incomplete_converters``) and the
    convert phase's reporting alike: accepted, and of kind "input". Only the
    writer promises a tool failure is never accepted, and a shard file can come
    from any producer, so an accepted record of any other kind still counts.
    Read with ``getattr`` because a shard row assembled by ``ash merge`` can
    carry records that never passed this model's validation.
    """
    return bool(getattr(record, "accepted", False)) and (
        getattr(record, "kind", None) == "input"
    )


class ConverterStatusInfo(StrippedRecordModel):
    """Information about converter status."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )

    dependencies_satisfied: bool = True
    excluded: bool = False

    # Declared for the same reason as the fields below, and the converter's
    # counterpart of a MISSING scanner's missing_reason: without it the reason was
    # in the console's warning and ash.log only, where a merge of shards or an MCP
    # client reading the results never sees it.
    dependency_unavailable_reason: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Why the converter's dependencies were unavailable: the reason its "
                "dependency check recorded, with the home directory written as ~, "
                "or a message naming the converter when the check recorded none or "
                "raised. Set on every row whose dependencies_satisfied is False and "
                "None on every other."
            ),
        ),
    ] = None

    # Declared rather than left to ride on extra="allow", so model_json_schema()
    # carries it and the committed AshAggregatedResults.json documents the shape a
    # consumer reads.
    #
    # Without it, three outcomes shared one representation -- an empty
    # converted_paths. A converter that raised, one that was turned off, and one
    # that legitimately found nothing all produced the same row, and the convert
    # phase emitted the same "No files were converted" warning for all three.
    failure: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Why this converter produced nothing, when the reason was that "
                "something went wrong. For an exception out of convert() this is "
                "'<type>: <message>'. None when nothing went wrong, which "
                "includes a converter that ran and found nothing to convert. "
                "Distinct from excluded, which means the run never intended to "
                "use it, and from dependencies_satisfied, which reports an "
                "absent external tool."
            ),
        ),
    ] = None

    # Declared for the same reason failure is: a consumer reads the committed schema,
    # and this field is what makes an unavailable converter's row interpretable.
    #
    # The number of files the converter WOULD have converted, established without its
    # tool. None means the converter does not report one, and the completeness gate
    # treats None exactly as strictly as it treated every row before this field existed
    # -- an unavailable converter with no count is still incomplete conversion. 0 is the
    # only value that exempts a row, and it is a positive claim that there was nothing
    # to convert rather than an absence of information.
    #
    # Separate from converted_paths, which cannot answer this. An empty converted_paths
    # is produced both by "no notebooks here" and by "notebooks here, tool missing", and
    # collapsing those is what made every nix-mode run report lost conversion coverage on
    # trees containing no notebooks.
    candidate_inputs: Annotated[
        int | None,
        Field(
            default=None,
            description=(
                "How many files this converter would have converted, counted without "
                "its external tool. 0 means there was nothing for it to do, so its "
                "absence cost no coverage. None means the converter does not report a "
                "count, which the completeness gate treats as strictly as it treats a "
                "converter that lost inputs."
            ),
        ),
    ] = None

    # Declared for the same reason as the two fields above. A converter input that ASH
    # declined to read used to have no representation at all, so a skipped notebook
    # left the same row as one that was never there. ConvertPhase leaves it unset when
    # nothing was refused: a full dump then carries an empty list, and an
    # ``exclude_unset`` dump (``to_simple_dict``) carries nothing, as before.
    refused_inputs: List[RefusedInputInfo] = Field(
        default_factory=list,
        description=(
            "Inputs this converter did not read because they failed the "
            "scanned-tree check: a symlink, a path outside the scanned tree, a "
            "file that is not a regular file or has more than one hard link, or "
            "an archive member that is a link, would be extracted outside its "
            "destination, or is itself an archive. An archive over an extraction "
            "limit is recorded here too, with the limit named in limit, and so is a "
            "Git LFS pointer named like an archive. An archive that could not be "
            "read is in failed_inputs instead."
        ),
    )

    # A converter that raised has failure; one that could not convert some of its
    # inputs carries on, and the completeness gate reads this, so a notebook
    # nbconvert could not convert is lost coverage in the exit code as well as in
    # the log. Omitted from the row when empty, as refused_inputs is.
    failed_inputs: List[FailedInputInfo] = Field(
        default_factory=list,
        description=(
            "Inputs this converter tried to convert and could not, so the scanners "
            "never saw what conversion would have produced from them. The "
            "completeness gate counts a converter with any such record as "
            "incomplete, except records a suppression accepted (kind 'input' "
            "with accepted true), which stay here for the reader."
        ),
    )

    converted_paths: List[str] = []


def _unreadable_expirations(stored: Any) -> List[str]:
    """Where a stored config holds an expiration that is not a YYYY-MM-DD date.

    The config is validated again without the tolerance, and each such date is
    one of its errors, located by pydantic: ``global_settings.ignore_paths[0]
    .expiration``. A mapping key that is not a name of the config schema is
    shown as ``<key>``, since it is the file's data too. Called only when the
    tolerant validation kept such a date.

    A date is told by where and how it failed, a ``value_error`` at an
    ``expiration``, never by the refusal's words, which are the date check's
    own (models/core.expiration_date_problem) and change with it. A count that
    still disagrees falls back to unlocated warnings (validate_ash_config).
    """
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.config.config_validator import (
        _schema_names,
        location_text,
    )

    try:
        AshConfig.model_validate(stored)
    except ValidationError as error:
        names = _schema_names()
        return [
            location_text(item["loc"], names)
            for item in error.errors(include_url=False)
            if item.get("loc")
            and item["loc"][-1] in ("expires", "expiration")
            and item.get("type") == "value_error"
        ]
    return []


def _kept_unknown_keys(config: BaseModel) -> List[str]:
    """Where a tolerantly loaded config kept a key its model does not declare.

    One location per kept key, of the entry or options section that holds it
    (``global_settings.suppressions[0]``, ``scanners.bandit.options``): the
    models that refuse unknown keys keep them as extras under the tolerance.
    The generic options bases record nothing there (base/options.py), so their
    extras are not counted either. Names that are not in the config schema
    are shown as ``<key>``.
    """
    from automated_security_helper.base.options import (
        _GENERIC_OPTION_BASES,
        PluginOptionsBase,
    )
    from automated_security_helper.config.config_validator import (
        _schema_names,
        location_text,
    )
    from automated_security_helper.models.core import IgnorePathWithReason

    names = _schema_names()
    found: List[str] = []

    def walk(node: Any, loc: tuple) -> None:
        if isinstance(node, BaseModel):
            extra = node.model_extra or {}
            # The bases exactly, as base/options.py tests them: every plugin's
            # own options model subclasses one.
            refuses = (
                isinstance(node, (IgnorePathWithReason, PluginOptionsBase))
                and type(node) not in _GENERIC_OPTION_BASES
            )
            if refuses and extra:
                found.extend([location_text(loc, names)] * len(extra))
            for name, field in type(node).model_fields.items():
                walk(getattr(node, name, None), loc + (field.alias or name,))
            for key, value in extra.items():
                walk(value, loc + (key,))
        elif isinstance(node, (list, tuple)):
            for index, item in enumerate(node):
                walk(item, loc + (index,))
        elif isinstance(node, dict):
            for key, value in node.items():
                walk(value, loc + (key,))

    walk(config, ())
    return found


_ISO_FRACTION = re.compile(r"\.(\d+)")


def _instant_of(text: str) -> datetime:
    """*text*, an ISO 8601 date and time, as a datetime on every supported Python.

    ``datetime.fromisoformat`` before 3.11 refuses a trailing ``Z`` and a
    fraction of seconds that is not 3 or 6 digits; 3.11 and later take both.
    The two are written the way 3.10 takes them first, so a results file reads
    the same on each. Raises ValueError for text that is not a date and time.
    """
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _ISO_FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, 1)
    return datetime.fromisoformat(text)


def new_report_id(
    now: Optional[datetime] = None,
    token: Optional[str] = None,
    prefix: str = "ASH",
) -> str:
    """A report id for one scan: ``<prefix>-<UTC YYYYMMDDHHMMSS>-<12 hex digits>``.

    The time comes first, so ids sort by when the scan started and begin with
    the ``ASH-YYYYMMDD`` a reader may match on; the random ``token`` separates
    scans started in the same second, including the
    shards of one sharded scan, which run at the same time on different hosts.

    Args:
        now: The scan's start. Defaults to the current UTC time.
        token: Twelve lowercase hex digits. Defaults to the last twelve of a fresh
            ``uuid4``, which are all random bits. ``ash merge`` passes a digest of
            the shard ids instead, so the union's id is reproducible.
        prefix: ``ASH`` for a scan; the workspace aggregate adds its own marker.
    """
    instant = now if now is not None else datetime.now(timezone.utc)
    if instant.tzinfo is not None:
        instant = instant.astimezone(timezone.utc)
    if token is None:
        token = uuid.uuid4().hex[-12:]
    return f"{prefix}-{instant.strftime('%Y%m%d%H%M%S')}-{token}"


#: The words a support notice is written in, as static types, so a field that holds
#: one refuses any other. They are spelled here and not taken from
#: base/support_register.py, whose enums they mirror (as ``SeverityThresholdText`` in
#: models/vocab.py mirrors its enum): the register builds and checks every declaration
#: it holds when it is imported, and a results file has to load without that, because
#: ``ash report`` and ``ash merge`` read notices and never evaluate a row.
#: tests/unit/models/test_support_notice_binds_to_the_register.py holds each of them
#: equal to the register's enum, and the fact names equal to the register's ``FIELDS``,
#: so a member or a fact added there fails here.
SupportLevelText = Literal["polyfilled", "degraded", "unsupported"]
SupportBehaviorText = Literal[
    "continues", "skips-scanner", "scanner-missing", "scanner-error", "refuses"
]
SupportRaisedText = Literal["start", "decision"]
UpgradePathKindText = Literal[
    "same-os", "container", "wsl", "other-os", "other-host", "ci-runner"
]
UpgradePathGroupText = Literal["this-machine", "elsewhere"]

#: The names a notice's facts may have: the facts the register's host readers fill, in
#: its order, ``os_release`` (a free-text version string) among them. A closed list, so
#: a notice cannot record a host name or a user name as a fact, whatever its value is.
SupportFactNameText = Literal[
    "os",
    "host_os",
    "os_release",
    "arch",
    "translation",
    "cpu_level",
    "polars_runtime",
    "libc",
    "python_in_range",
    "python_build",
    "install_channel",
    "run_mode",
    "wsl",
    "shell",
    "image_arch_matches",
    "sandbox_mode",
    "sandbox_backend",
    "sandbox_loss",
    "express_requested",
    "express_available",
    "tool_sandbox",
    "ignore_paths",
]
_SUPPORT_FACT_NAMES = frozenset(get_args(SupportFactNameText))

#: The path kinds that change the machine the scan runs on. Every other kind moves the
#: scan to another machine, another operating system or a CI runner.
_THIS_MACHINE_PATH_KINDS = frozenset({"same-os", "container", "wsl"})

#: A path on the machine that wrote a notice: an absolute path (``/home/alice/.venv``),
#: a home path (``~/.cache``, ``~alice``), a drive path (``C:\Users\alice``), a path
#: relative to a drive's own directory (``C:Users\alice``), a path from the root of the
#: current drive (``\Users\alice``), a network share (``\\server\share``,
#: ``//server/share``), a root whose leading separator is doubled (``//home/alice``),
#: an extended-length or device path (``\\?\C:\Users\alice``, ``\\.\C:\Users\alice``)
#: or a file URI in any case (``file:///home/alice``, ``FILE:///home/alice``). It has
#: to start a token, so a slash inside a word (``windows/arm64``, ``n/a``) and a
#: relative path (``./check``) are not one, and neither is a slash after a dash: the
#: ``/-/`` of GitLab (``gitlab.com/group/project/-/issues/1``) is a URL's.
#:
#: A URL is cut out of the text before the pattern reads it (``_URL``): its path and
#: its query are the URL's, whatever they hold, so ``https://example.com/a?next=/docs``
#: and ``s3://bucket/-/key`` are no path on the machine that wrote the notice. What
#: follows a URL after a space is not the URL's (``https://host/x and /home/alice``). A
#: ``file:`` URI is a path and is not cut out. A scheme is two characters or more, so
#: the ``C://`` of ``C://Users/alice`` is a drive and stays in.
#:
#: Two separators in a row start a share or a doubled root whatever they are, slash or
#: backslash in any mix, and however many, unless a colon comes before them and they
#: are all slashes: that is the ``//`` of a URL (``https://host/x``,
#: ``s3://bucket/key``) and what follows it is the URL's. A run that holds a
#: backslash is no URL's, so a colon does not exempt it (``:/\host``, ``:\/host``,
#: ``:\\\host``). A protocol-relative URL (``//cdn.example/lib.js``) has the shape of
#: a share and is refused with the shares. A letter before a colon is a drive only
#: when it stands alone: the ``u`` that ends ``ubuntu:22.04`` and the ``s`` that ends
#: ``polars:runtime-32`` follow a word character, so no token starts there.
#:
#: The drive in an extended-length path follows a backslash, which is never the start
#: of a token, so the drive rule does not see it. The backslash after the ``?`` does
#: start one (a ``?`` is no word character), and the rule for a drive after a
#: backslash refuses the path there.
#:
#: A backslash starts the root of the current drive (``\Users\alice``) only when two
#: word characters follow it and they do not read as the start of an escape (``\xNN``,
#: ``\uNNNN``, ``\UNNNNNNNN``). The escapes text read from the host holds or repr()
#: writes (``\n``, ``\r``, ``\t``, ``\l``, ``\x41``, ``\u00e9``) are no path, so a
#: segment of one letter is not a root, and a segment of two or more letters is, an
#: escape's own letter at its start (``\Uploads``, ``\tmp``) included.
_LOCAL_PATH = re.compile(
    r"""
    (?<![\w/.\\~-])              # the start of a token
    (?:
        /[\w.~+@%-]              # /home/alice
        # Two separators or more: //server/share, //var/log, /\server. After a colon
        # only a run that holds a backslash matches; a URL's :// is slashes alone.
      | (?:(?<!:)|(?<=:)(?=[/\\]*\\))[/\\]{2,}[\w.?$]
      | ~(?:[/\\]|[A-Za-z_])     # ~/.cache or ~alice
      | [A-Za-z]:[\\/]           # C:\Users or c:/work
      | [A-Za-z]:[\w.~$%@+-]     # C:Users, relative to the drive's own directory
      | \\\\[\w.$-]              # \\server\share and \\.\C:\Users
      | \\[A-Za-z]:[\\/]         # the \C: of \\?\C:\Users
      | \\(?![xuU][0-9A-Fa-f]{2})\w\w   # \Users\alice, not \n or an escape
      | (?i:file:/)              # file:///home/alice, in any case
    )
    """,
    re.VERBOSE,
)

#: A URL: a scheme of two characters or more, ``://`` and everything up to the next
#: space. Not a ``file:`` URI, which names a path on a machine.
_URL = re.compile(
    r"(?<![A-Za-z0-9+.-])(?!file:)[A-Za-z][A-Za-z0-9+.-]+://\S*", re.IGNORECASE
)


def _refuse_a_local_path(name: str, text: str) -> str:
    """*text*, which a support notice holds as *name*, or a refusal when it holds a
    path on the machine that wrote the notice.

    Results are shared, and a path under the user's home names the user, the
    interpreter and the layout of the machine. A notice carries tokens, ids and public
    sentences. The text is refused, not rewritten, so a writer's mistake fails the
    test that builds the notice instead of reaching a results file in a changed form.
    A URL in it is cut out before the pattern reads the text: its path is the URL's.
    The refusal quotes nothing it was given.
    """
    if _LOCAL_PATH.search(_URL.sub(" ", text)):
        raise ValueError(
            f"{name} holds a path on the machine that wrote the notice, and a "
            "support notice carries none, because results are shared"
        )
    return text


def _refuse_a_control_character(name: str, text: str) -> str:
    """*text*, which a support notice holds as *name*, or a refusal when it holds a
    character a terminal or a log viewer acts on instead of showing.

    An id is a token the support register spells in plain characters, and it is named
    in the warning ASH logs when runs read a notice differently. It comes from a
    results file, so an id with a newline in it would write the next line of that
    log, which on a CI runner can be a workflow command, and one with an escape could
    overwrite the line before it. The set is the one ``is_shown_as_escape`` names:
    controls, format characters such as a bidirectional override or a zero-width
    space, and line and paragraph separators. The refusal quotes nothing it was given.
    """
    if any(is_shown_as_escape(character) for character in text):
        raise ValueError(
            f"{name} holds a control character, and an id carries none, because "
            "ids are written into logs"
        )
    return text


class UpgradePathNotice(StrippedRecordModel):
    """One way out of a configuration ASH does not fully support, as a notice has it.

    The id, the kind and the one sentence are the support register's upgrade path. The
    command the CLI builds for some paths is not recorded: it names the interpreter by
    its path under the user's home, which a shared report must not carry, so this
    record has no field for one and a key that tries to carry one is dropped.
    """

    # Only these fields are kept. A results file ASH reads back can hold a key a later
    # ASH added, and no ASH writer sets any other: such a key is dropped, not refused,
    # so a record a later version wrote still loads. Read from a results file, whose
    # values an error does not quote.
    model_config = ConfigDict(
        str_strip_whitespace=True, extra="ignore", hide_input_in_errors=True
    )

    id: Annotated[
        str,
        Field(min_length=1, description="The id of the upgrade path."),
    ]
    group: Annotated[
        UpgradePathGroupText,
        Field(
            description=(
                "this-machine for a path that changes the machine the scan runs on (a "
                "reinstall, a container, WSL), elsewhere for a path that moves the "
                "scan to another machine, another operating system or a CI runner."
            )
        ),
    ]
    kind: Annotated[
        UpgradePathKindText,
        Field(
            description=(
                "What the path changes: same-os, container or wsl on this machine, "
                "other-os, other-host or ci-runner elsewhere."
            )
        ),
    ]
    summary: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "One sentence that says what to do. It holds no command: a command "
                "can name the interpreter by its path under the user's home, which a "
                "shared report must not carry."
            ),
        ),
    ]
    docs: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "The documentation page and section that explain the path, relative "
                "to the documentation content root."
            ),
        ),
    ]
    docs_url: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "The address of that section, written by the run that built the "
                "notice from docs and its documentation site, for a reader of the "
                "results who cannot follow docs. Null in results written before "
                "the field existed. Nothing checks it against a site, so a reader "
                "must not follow it from results it did not write."
            ),
        ),
    ] = None

    @field_validator("id", "summary", "docs", "docs_url", mode="after")
    @classmethod
    def _hold_no_local_path(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return value
        return _refuse_a_local_path(str(info.field_name), value)

    @field_validator("id", mode="after")
    @classmethod
    def _hold_no_control_character(cls, value: str, info: ValidationInfo) -> str:
        return _refuse_a_control_character(str(info.field_name), value)

    @model_validator(mode="after")
    def _group_follows_kind(self) -> "UpgradePathNotice":
        if (self.kind in _THIS_MACHINE_PATH_KINDS) != (self.group == "this-machine"):
            raise ValueError(
                "an upgrade path's group follows its kind: this-machine for same-os, "
                "container and wsl, elsewhere for the others"
            )
        return self


class SupportNotice(StrippedRecordModel):
    """A configuration this run met that ASH supports only through a polyfill, with a
    loss, or not at all, with the upgrade paths on offer.

    Built from a row of the support register (base/support_register.py) and the facts
    the run matched. It carries tokens, ids and public sentences, never a host name, a
    user name or a path on the machine that wrote it, and never the command the CLI
    builds for an upgrade path: results are shared.

    ``docs`` is the register's page and section, and the reports build their link from
    it alone. ``docs_url`` is that section's address as the run that wrote the notice
    built it, for a reader of the results who cannot follow a repository path. It is a
    record and is never trusted when a notice is read back.
    """

    # Only these fields are kept, as for UpgradePathNotice.
    model_config = ConfigDict(
        str_strip_whitespace=True, extra="ignore", hide_input_in_errors=True
    )

    id: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "The id of the support row this notice reports, for example "
                "host.cpu.below-polars-runtime. The id of a scanner's row names the "
                "scanner."
            ),
        ),
    ]
    scope: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "ash for a configuration of the whole run, or the config name of the "
                "scanner the row is about."
            ),
        ),
    ]
    dimension: Annotated[
        str,
        Field(
            min_length=1,
            description="What the row is about, for example cpu, sandbox or os.",
        ),
    ]
    level: Annotated[
        SupportLevelText,
        Field(
            description=(
                "polyfilled when ASH works through a named stand-in, degraded when it "
                "works with a named loss, unsupported when it does not support the "
                "configuration."
            )
        ),
    ]
    behavior: Annotated[
        SupportBehaviorText,
        Field(
            description=(
                "What ASH did where the row matched: continues, skips-scanner, "
                "scanner-missing, scanner-error or refuses."
            )
        ),
    ]
    message: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "One sentence: why the configuration is unsupported, what is lost, or "
                "what the stand-in does differently."
            ),
        ),
    ]
    polyfill: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "The id of the stand-in a polyfilled notice names. Null for the other "
                "levels."
            ),
        ),
    ] = None
    found: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "What ASH read that matched the row, for example the processor flags "
                "that are missing. Null when the row has nothing to add, and, in a "
                "report that combines runs, when the runs that met the row did not "
                "record the same text."
            ),
        ),
    ] = None
    facts: Annotated[
        Dict[SupportFactNameText, str],
        Field(
            default_factory=dict,
            description=(
                "The tokens the row matched, by fact name, for example arch amd64 and "
                "cpu_level compat-only. The names are the support register's facts, "
                "and no other name is accepted. In a report that combines runs, only "
                "the tokens every run that met the row recorded."
            ),
        ),
    ]
    raised: Annotated[
        SupportRaisedText,
        Field(
            description=(
                "start when ASH noticed it before the scan began, decision when it "
                "noticed it where it made the decision."
            )
        ),
    ]
    docs: Annotated[
        str,
        Field(
            min_length=1,
            description=(
                "The documentation page and section that explain the row, relative "
                "to the documentation content root."
            ),
        ),
    ]
    docs_url: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "The address of the documentation section that explains the row, "
                "written by the run that built the notice from docs and its "
                "documentation site, for a reader of the results who cannot follow "
                "docs. Null in results written before the field existed. Nothing "
                "checks it against a site, so a reader must not follow it from "
                "results it did not write: the reports build their own link from "
                "docs."
            ),
        ),
    ] = None
    paths: Annotated[
        List[UpgradePathNotice],
        Field(
            default_factory=list,
            description=(
                "The ways to a supported configuration that can be offered here, the "
                "ones on this machine first and then the ones elsewhere. Empty when "
                "the row declares none, and for a polyfill. In a report that combines "
                "runs, only the paths every run that met the row was offered."
            ),
        ),
    ]

    @field_validator(
        "id",
        "scope",
        "dimension",
        "message",
        "polyfill",
        "found",
        "docs",
        "docs_url",
        mode="after",
    )
    @classmethod
    def _hold_no_local_path(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return value
        return _refuse_a_local_path(str(info.field_name), value)

    @field_validator("id", mode="after")
    @classmethod
    def _hold_no_control_character(cls, value: str, info: ValidationInfo) -> str:
        return _refuse_a_control_character(str(info.field_name), value)

    @field_validator("facts", mode="before")
    @classmethod
    def _facts_are_named_as_the_register_names_them(
        cls, value: Any, info: ValidationInfo
    ) -> Any:
        # Before the keys are checked against the closed list, because the error for a
        # key outside it carries the key in its location, and a refusal quotes nothing
        # it was given.
        if isinstance(value, Mapping) and not _SUPPORT_FACT_NAMES.issuperset(value):
            known = {
                name: token
                for name, token in value.items()
                if name in _SUPPORT_FACT_NAMES
            }
            # A results file another ASH version wrote can hold a fact this version
            # does not declare. A read that counts what it drops (the context of
            # warning_of_dropped_keys) drops that fact alone and keeps the notice; a
            # notice built in code, or validated with no such context, is refused.
            if not _counts_what_it_drops(
                info, _DROPPED_SUPPORT_FACTS, len(value) - len(known)
            ):
                raise ValueError(
                    "a fact has a name the support register does not declare, and a "
                    "support notice carries no other, because results are shared"
                )
            return known
        return value

    @field_validator("facts", mode="after")
    @classmethod
    def _facts_hold_no_local_path(
        cls, value: Dict[SupportFactNameText, str]
    ) -> Dict[SupportFactNameText, str]:
        for token in value.values():
            _refuse_a_local_path("a fact", token)
        return value


def _support_notice_this_version_reads(
    entry: Mapping[str, Any],
) -> tuple[SupportNotice | None, int]:
    """*entry*, a notice as a results file records it, read as far as this version of
    ASH can, and how many parts of it were left out to read it.

    A fact whose name this version does not declare and an upgrade path it cannot read
    are each left out of the notice, one part each, so a notice a later ASH wrote with
    a fact or a path kind this version lacks still tells what it can. A notice that
    does not validate even then (a level, a behavior or a moment this version lacks, a
    missing key, a text that holds a path) is left out whole, and counts as one. Nothing
    the entry said is quoted anywhere: the values come from the file.
    """
    fields = dict(entry)
    left_out = 0
    facts = fields.get("facts")
    if isinstance(facts, Mapping):
        declared = {
            name: token for name, token in facts.items() if name in _SUPPORT_FACT_NAMES
        }
        if len(declared) != len(facts):
            left_out += len(facts) - len(declared)
            fields["facts"] = declared
    paths = fields.get("paths")
    if isinstance(paths, list):
        readable: list[UpgradePathNotice] = []
        for path in paths:
            try:
                readable.append(UpgradePathNotice.model_validate(path))
            except ValidationError:
                left_out += 1
        if len(readable) != len(paths):
            fields["paths"] = readable
    try:
        return SupportNotice.model_validate(fields), left_out
    except ValidationError:
        return None, 1


def _support_notices_this_version_reads(
    entries: Sequence[Any],
) -> tuple[list[Any], int]:
    """The entries of a results file's ``support_notices`` that this version of ASH
    reads, and how many entries or parts of one it left out.

    Only a record is read here. A notice ASH built was validated when it was built,
    and a value that is no record at all (a number, a string) is the field's own
    refusal to make, so both go on to the field's validation as they are.
    """
    readable: list[Any] = []
    left_out = 0
    for entry in entries:
        if not isinstance(entry, Mapping):
            readable.append(entry)
            continue
        notice, count = _support_notice_this_version_reads(entry)
        left_out += count
        if notice is not None:
            readable.append(notice)
    return readable, left_out


def _left_out_entries_text(count: int, source: str | Path | None = None) -> str:
    """The one line that says how many support-notice entries a read left out, and from
    which file when the read knows it. It names no id and no value: they come from the
    file. The path in it is raw, so the caller shows the line as one."""
    noun = "entry" if count == 1 else "entries"
    where = f" from '{source}'" if source is not None else ""
    return (
        f"Left out {count} support notice {noun} that this version of ASH cannot "
        f"read{where}, and read the rest"
    )


def _joined(items: Sequence[str]) -> str:
    """``items`` as a phrase: one alone, two joined by "and", more as a list."""
    if len(items) <= 2:
        return " and ".join(items)
    return f"{', '.join(items[:-1])}, and {items[-1]}"


def _agreed_support_notice(
    records: List[SupportNotice], runs: Sequence[str]
) -> SupportNotice:
    """The one record of a notice id that holds only what every record of it holds.

    The first record is the base, copied whole. What a run read of a row, and what the
    register offered on its host, are what differ between runs, and the record keeps
    them only where the runs agree: ``facts`` is the pairs every record has with the
    same token, in the first record's order; ``found`` is its text when every record
    has the same text, None when they differ (a record with no text differs from one
    with some); and ``paths`` is the paths every record offers, compared by path id, in
    the first record's order and as the first record words them.

    Every other field is the first record's, because none of them is something a run
    read or was offered. The id is what the records are grouped by. The scope,
    dimension, level, behavior, polyfill, moment, sentence and docs anchor are what the
    register declares of the row, which every run of one ASH says alike; where a run of
    another ASH version declares it otherwise, the first record's declaration stands.

    What the record leaves out is said, not dropped in silence: one warning for the id
    names the runs that recorded it (``runs``) and what it leaves out, ``found``,
    ``facts.<name>`` and ``paths.<id>``, with the facts and the paths any run recorded
    that the record does not hold. It names what differed and never what a run read, so
    a log does not repeat a notice.
    """
    first, *others = records
    update: Dict[str, Any] = {}
    shared = {
        name: token
        for name, token in first.facts.items()
        if all(other.facts.get(name) == token for other in others)
    }
    if shared != first.facts:
        update["facts"] = shared
    left_out: List[str] = []
    if any(other.found != first.found for other in others):
        update["found"] = None
        left_out.append("found")
    read = {name for record in records for name in record.facts}
    left_out.extend(f"facts.{name}" for name in sorted(read.difference(shared)))
    offered = [{path.id for path in record.paths} for record in records]
    common = set.intersection(*offered)
    kept = [path for path in first.paths if path.id in common]
    if len(kept) != len(first.paths):
        # model_copy does not copy what it is given to update, so the kept paths are
        # copies here: the record shares no object with the run it came from.
        update["paths"] = [path.model_copy(deep=True) for path in kept]
    left_out.extend(
        f"paths.{path_id}" for path_id in sorted(set.union(*offered) - common)
    )
    if left_out:
        # The notice id and the path ids come from the runs' results files, which
        # another ASH version or anyone else wrote: shown as one line, so a newline in
        # one cannot start a log line of its own (a CI runner reads a line that begins
        # with "::" as a command).
        ASH_LOGGER.warning(
            shown_on_one_line(
                f"Support notice '{first.id}' was recorded by {_joined(runs)}, and "
                "they did not read it alike. The combined record leaves out "
                f"{_joined(left_out)}, so it holds only what every one of them "
                "recorded."
            ),
            extra=NO_MARKUP,
        )
    return first.model_copy(update=update, deep=True)


def combined_support_notices(
    runs: Iterable[Optional[Iterable[Any]]],
    *,
    labels: Optional[Sequence[str]] = None,
) -> Optional[List[SupportNotice]]:
    """Several runs' ``metadata.support_notices`` as one list, each notice id once.

    For the two outputs that combine runs: the workspace results file, which has one
    run for each project, and ``ash merge``, which has one for each shard. A notice
    says what its own run met, and the runs meet different rows: the shards of one
    scan can run on different hosts, and the projects of a workspace reach different
    decisions, so the first run's list alone would leave the others' out.

    A row two runs meet is recorded once, and the record holds only what every one of
    those runs recorded. Two hosts that meet one row do not read the same of it (the
    processor flags that are missing, the level the processor is at), and the register
    does not offer them the same ways out: the compatibility runtime goes to a uv tool
    and not to a Homebrew install, nor to a processor below that runtime. A record that
    kept the first run's would publish one host's read and one host's offer as the
    scan's, with nothing in it to say that another run recorded otherwise, and would
    publish another list of paths when the runs came in another order. So ``facts`` is
    the pairs every run recorded with the same token, ``found`` is the text every run
    recorded and is None when they did not record the same, ``paths`` is the paths
    every run offered, compared by path id and kept in the first run's order and
    wording, and every other field is the first run's. None of those is something a
    run read or was offered: the register declares them of the row, so the runs of one
    ASH say the same of it, and where a run of another ASH version declares the row
    otherwise the first run's declaration stands.

    What a record leaves out is said: one warning for each notice the runs did not read
    alike, naming the notice, the runs that recorded it and what it leaves out
    (``found``, ``facts.<name>``, ``paths.<id>``), and not what any run read.
    ``labels`` names the runs in the order they are given, for that warning; a run it
    does not name is named by its place in the list (``run 3`` for the third, a run
    that recorded nothing counted), so a caller that knows its shards or its projects
    says which.

    The records come in the order the runs are given and each run's own order, so a
    caller that passes them in workspace-file or shard-index order gets a result that
    does not depend on which run finished first. Each notice is a copy, so the list
    shares no object with a run it came from. A record that is a mapping, as one read
    from a results file can be, is taken as a notice.

    None when no run recorded one, which is how a run on a fully supported
    configuration writes the field.
    """
    names = list(labels or ())
    recorded: Dict[str, List[Tuple[str, SupportNotice]]] = {}
    for position, notices in enumerate(runs, start=1):
        run = names[position - 1] if position <= len(names) else f"run {position}"
        for notice in notices or ():
            record = (
                notice
                if isinstance(notice, SupportNotice)
                else SupportNotice.model_validate(notice)
            )
            recorded.setdefault(record.id, []).append((run, record))
    united = [
        _agreed_support_notice(
            [record for _, record in group],
            list(dict.fromkeys(run for run, _ in group)),
        )
        for group in recorded.values()
    ]
    return united or None


class ReportMetadata(StrippedRecordModel):
    """Metadata for security reports."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        arbitrary_types_allowed=True,
        json_encoders={
            datetime: lambda v: v.isoformat(),
            ExportFormat: lambda v: str(v),
        },
        # Read from a results file, whose values an error does not quote.
        hide_input_in_errors=True,
    )

    report_id: Annotated[
        str | None,
        Field(
            min_length=1,
            pattern=r"^[A-Za-z][\/\.\w-]+$",
            description="Unique identifier for the report",
        ),
    ] = None
    generated_at: Annotated[str | None, Field()] = None
    project_name: Annotated[
        str | None, Field(min_length=1, description="Name of the project being scanned")
    ] = None
    tool_version: Annotated[
        str | None, Field(min_length=1, description="Version of the security tool")
    ] = None
    description: Annotated[
        str | None, Field(min_length=1, description="Description of the tool/scan")
    ] = None
    summary_stats: Annotated[
        SummaryStats,
        Field(description="Summary statistics (e.g., count by severity)"),
    ] = SummaryStats()
    validation_summary: Annotated[
        Dict[str, Any],
        Field(
            default_factory=dict,
            description="Summary of ASH component validation results for the report",
        ),
    ]
    execution_discrepancy_report: Annotated[
        Dict[str, Any],
        Field(default_factory=dict, description="Discrepancy report for ASH execution"),
    ]
    # Declared, rather than left to ride on this model's extra="allow". Three
    # things follow from declaring it that an extra key does not give:
    # model_json_schema() carries it, so the committed AshAggregatedResults.json
    # documents the shape `ash merge` reads; a malformed shard block is refused at
    # model_validate_json time instead of surfacing as an AttributeError inside
    # merge; and it round-trips as a ShardAssignment rather than as a bare dict,
    # so verify_shard_coverage can be handed it directly.
    shard: Annotated[
        ShardAssignment | None,
        Field(
            default=None,
            description=(
                "Which shard of a split scan produced these results, and which "
                "scanners it was responsible for. Absent when the scan was not "
                "sharded, which is how a whole-repository scan is told apart from "
                "one shard of several."
            ),
        ),
    ] = None

    # The completeness denominator, recorded so it is not re-derived from the
    # numerator.
    #
    # `expected_scanners` used to have no existence outside the scan phase, where it
    # was derived from `self._scanner_tasks` -- built from the resolved plugin set,
    # which is also where the completed set comes from. Both sides of the comparison
    # came from one resolve, so a scanner that never joined that resolve was absent
    # from both and produced no discrepancy: the five status counters summed
    # correctly over the scanners that remained and `_validate_result_completeness`
    # reported 100% for a run that had lost scanners.
    #
    # Declared rather than left to this model's extra="allow", for the reasons the
    # `shard` field above states: model_json_schema() carries it so the committed
    # AshAggregatedResults.json documents what
    # .github/scripts/assert_scanners_completed.py reads, and a malformed block is
    # refused at validate time instead of surfacing as a TypeError inside the gate.
    expected_scanners: Annotated[
        List[str],
        Field(
            default_factory=list,
            description=(
                "Scanner names this run was supposed to account for, taken from the "
                "configuration's declared scanner roster rather than from the "
                "plugins that resolved. A name here with no scanner_results entry is "
                "a scanner that never joined the run. Empty when the run did not "
                "resolve ASH's built-in plugin set -- a caller supplying its own "
                "plugin classes is not measured against the built-in roster."
            ),
        ),
    ]
    # Declared for the reasons the `shard` field above states: the committed
    # AshAggregatedResults.json documents what `ash merge` reads back, and the
    # console summary prints from a validated field rather than an extra key.
    # None rather than [] when there is nothing to record, so a results file
    # says `null` when every name matched or no list was given, which is what
    # reference/output-files.md documents for it.
    requested_scanners_not_run: Annotated[
        List[str] | None,
        Field(
            default=None,
            description=(
                "The names in --scanners or ASH_SCANNERS that matched no "
                "registered scanner, recorded by a scan that ran because other "
                "names matched; sorted, each name once, in the spelling given. "
                "Null when every name matched or no list was given. `ash merge` "
                "records every shard's names, united. An unknown "
                "--exclude-scanners name is never recorded."
            ),
        ),
    ] = None
    plugin_load_errors: Annotated[
        Dict[str, str],
        Field(
            default_factory=dict,
            description=(
                "Plugin modules that failed to import during this run, mapped to the "
                "error text. Non-empty means the run is missing plugins it ships "
                "with, whatever the per-scanner statuses say."
            ),
        ),
    ]
    # Built as plugin_load_errors is (set where the scan builds its results, carried
    # by `ash merge` and by the workspace results, written to a results file and read
    # back), and written only when there is something to record, as
    # `suppressions_ignored` is: a scan that dropped no module and left out no
    # off-host class writes the keys it always has.
    dropped_plugin_modules: Annotated[
        Dict[str, str],
        Field(
            default_factory=dict,
            exclude_if=lambda value: not value,
            description=(
                "Plugin modules ASH dropped or left out of the scan, each mapped to "
                "why. A key is either a plugin module that a config file in the "
                "scanned tree or a git checkout named and ASH dropped (the module as "
                "the file wrote it; the reason says why ASH would not load it, for "
                "example that it sends data off the host, that it lies inside the "
                "scanned tree, or that it is not installed), or the module that "
                "defines a plugin class ASH left out because the class, or a class it "
                "derives from, is from a package that sends data off the host and no "
                "module the operator names loads it (the reason says what that "
                "package sends). An entry the file read from the environment, and a "
                "module inside one, is shown as `<value>`; each such module is its "
                "own key, the later ones numbered `<value>#2`, `<value>#3`. A module "
                "that a config file named is not recorded when the operator also "
                "names it with `--ash-plugin-modules` or `ASH_PLUGIN_MODULES`, "
                "because the scan imports it as the operator's and its plugins ran. "
                "The match is on the module's exact name, so a submodule of a "
                "package the operator names stays recorded although the package's "
                "own import can run its plugins. The module that defines a plugin "
                "class ASH left out is not recorded when the operator names that "
                "module or a package around it. "
                "Non-empty means the run may be missing plugins, and with "
                "`fail_on_incomplete_scanners` on the scan reads as incomplete. "
                "Absent when nothing was dropped. `ash merge` records every shard's "
                "drops, each module once."
            ),
        ),
    ]
    # Declared for the reasons the `shard` field above states. The scan set decides
    # what detect-secrets, cfn-nag, cdk-nag, cfn-lint, cfn-guard, actionlint, zizmor,
    # npm-audit and the converters read, and nothing in their own results says a
    # file was left out of it.
    ignore_file_exclusions: Annotated[
        IgnoreFileExclusions | None,
        Field(
            default=None,
            description=(
                "Whether the scanned repository's .gitignore and .ignore files were "
                "honored when ASH built its scan set, and how many files they "
                "removed from it, in total and per ignore file. Written by every "
                "scan that runs the convert or scan phase. Absent from results "
                "that did not build a scan set, and from results older ASH "
                "versions wrote."
            ),
        ),
    ] = None
    # Beside ignore_file_exclusions for the same reason: nothing in the scan-set
    # readers' own results says a file was left out of it. Set only when there is
    # something to record, as each scanner's inputs_not_scanned is.
    inputs_not_scanned: Annotated[
        List[InputNotScanned] | None,
        Field(
            default=None,
            description=(
                "Files ASH left out of its scan set, so that no reader of the scan "
                "set scanned them, each with the reason: a link to a file whose "
                "target, every link resolved, is outside the scanned tree ('link "
                "leaves the scanned tree'). The summaries list them under 'Inputs "
                "not scanned' as ASH's. Null when there were none."
            ),
        ),
    ] = None
    # Declared for the reasons the `shard` field above states. The engine writes
    # True for a run under --ignore-suppressions, so a results file re-rendered
    # later by `ash report` (whose context carries no such flag) still says the
    # suppressions were not evaluated. It never writes False, and the field is
    # left out of what is written while unset, so a normal run's record is
    # written as before and a saved True survives a later report-only run.
    suppressions_ignored: Annotated[
        bool | None,
        Field(
            default=None,
            exclude_if=lambda value: value is None,
            description=(
                "True when this run was made under --ignore-suppressions, so no "
                "suppression was matched in any phase and the unused-suppressions "
                "report is not evaluated. Absent otherwise: a normal run records "
                "nothing here."
            ),
        ),
    ] = None
    # Declared, rather than left to ride on this model's extra="allow", for the reasons
    # the `shard` field above states. Left out of what is written while empty, as
    # `suppressions_ignored` is (and for an empty list too, as `secret_value_shapes`
    # is), so the results of a run on a fully supported configuration are written as
    # they were before the field existed. The two outputs that combine runs record
    # every run's notices by id, since the runs can be on different hosts: the
    # workspace results file (workspace/aggregation.py) and `ash merge`
    # (combined_support_notices). A notice that more than one run met is recorded once,
    # holding only what every one of them recorded: the facts they read alike, the found
    # text when it is the same, and the upgrade paths every run was offered.
    support_notices: Annotated[
        List[SupportNotice] | None,
        Field(
            default=None,
            exclude_if=lambda value: not value,
            description=(
                "Configurations this run met that ASH supports only through a "
                "polyfill, with a loss, or not at all, each with its upgrade paths. "
                "Absent when the run's configuration is fully supported."
            ),
        ),
    ] = None

    @field_validator("support_notices", mode="wrap")
    @classmethod
    def _drop_the_notices_this_version_cannot_read(
        cls, value: Any, handler: Any, info: ValidationInfo
    ) -> Any:
        """A notice this version of ASH cannot read is dropped from a results file, and
        counted, instead of failing the file.

        A results file another version wrote can hold a notice with a word, a fact or a
        path kind this version does not know, and a later version can retire one this
        version still writes. Read with the context of ``warning_of_dropped_keys``, as
        ``ash report``, ``ash merge``, ``--use-existing``, ``ash inspect`` and the MCP
        tools read a results file, each notice is checked on its own: one that is
        refused is dropped and counted, and a fact it dropped before that is not
        counted with it. Read with no such context, as code that builds the metadata is
        and as the readers listed as known gaps in
        tests/unit/test_results_file_reads_pass_the_tolerant_context.py still are, a
        notice that is refused fails the value, as it always did. The shape of the
        field is not relaxed: a value that is no list fails in either case.
        """
        context = info.context
        if (
            not isinstance(value, list)
            or not value
            or not isinstance(context, dict)
            or _DROPPED_SUPPORT_NOTICES not in context
        ):
            return handler(value)
        kept: List[Any] = []
        for record in value:
            facts_dropped_before = context.get(_DROPPED_SUPPORT_FACTS, 0)
            try:
                kept.extend(handler([record]))
            except ValidationError:
                context[_DROPPED_SUPPORT_FACTS] = facts_dropped_before
                context[_DROPPED_SUPPORT_NOTICES] += 1
        return kept or None

    @field_validator("project_name")
    @classmethod
    def validate_non_empty_str(cls, v: str | None, info) -> str | None:
        """Validate string fields are not empty.

        The field is optional, so a results file whose metadata records it as
        null reaches this with None: that is the field's default, not an empty
        name, and stripping it raised a bare AttributeError out of load_model.
        """
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError(f"{info.field_name} cannot be empty")
        return v

    @field_validator("generated_at")
    @classmethod
    def validate_datetime(cls, v: Union[str, datetime, None] = None) -> str:
        """Validate that value is timestamp or, if empty, set to current datetime.

        A string that is not one is refused with the rule, from None: the
        parser's own error quotes the string.
        """
        if not v:
            v = datetime.now(timezone.utc)
        if isinstance(v, str):
            try:
                v = _instant_of(v)
            except ValueError:
                # fromisoformat's own message quotes the value, which is read
                # from a results file; the rule is named instead.
                raise ValueError(
                    "generated_at must be an ISO 8601 date and time"
                ) from None
        return v.isoformat(timespec="seconds")

    def model_post_init(self, context):
        super().model_post_init(context)
        default_timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if not self.generated_at:
            self.generated_at = default_timestamp
        if not self.report_id:
            self.report_id = new_report_id()


class AshAggregatedResults(RecordModel):
    """Main model class for parsing security scan reports from ASH tooling."""

    model_config = ConfigDict(
        extra="ignore",
        str_strip_whitespace=True,
        arbitrary_types_allowed=True,
        # The stored config's values can be secrets, and the rest is read from a
        # results file: an error does not quote them.
        hide_input_in_errors=True,
    )

    name: str = Field(default="ASH Scan Report", description="Name of the report")
    description: str = Field(
        default="Automated Security Helper - Aggregated Report",
        description="The description of the generated report.",
    )

    # Its own str fields, not "*" (StrippedRecordModel): a before-validator on sarif
    # would hand the whole report's JSON to Python on every read-back.
    @field_validator("name", "description", mode="before")
    @classmethod
    def _names_as_recorded_before(cls, value: Any, info: ValidationInfo) -> Any:
        return names_as_recorded(value, info)

    metadata: ReportMetadata = Field(
        default_factory=lambda: ReportMetadata(
            report_id=new_report_id(),
            project_name="ASH",
            # tool_name="ASH",
            tool_version=get_ash_version(),
            description="Automated Security Helper Aggregated Report Post-processor",
            summary_stats=SummaryStats(),
        )
    )
    ash_config: Annotated[
        Optional["AshConfig"],
        Field(description="The full ASH configuration used during this scan."),
    ] = None
    scanner_results: Dict[str, ScannerTargetStatusInfo] = Field(default_factory=dict)
    converter_results: Dict[str, ConverterStatusInfo] = Field(default_factory=dict)
    sarif: Annotated[
        SarifReport | None,
        Field(description="The SARIF formatted vulnerability report"),
    ] = SarifReport(
        version="2.1.0",
        runs=[
            Run(
                tool=Tool(
                    driver=ToolComponent(
                        name="AWS Labs - Automated Security Helper",
                        fullName="awslabs/automated-security-helper",
                        version=get_ash_version(),
                        organization="Amazon Web Services",
                        downloadUri=AnyUrl(ASH_REPO_URL),
                        informationUri=AnyUrl(ASH_DOCS_URL),
                    ),
                    extensions=[],
                ),
                results=[],
                invocations=[],
                properties=PropertyBag(),
            )
        ],
    )
    cyclonedx: Annotated[
        CycloneDXReport | None,
        Field(description="The CycloneDXReport formatted SBOM report"),
    ] = CycloneDXReport()
    additional_reports: Annotated[
        Dict[str, Any],
        Field(
            description="Dictionary of additional reports where the keys are the scanner name and the values are the outputs of the scanner."
        ),
    ] = {}
    validation_checkpoints: Annotated[
        List[Dict[str, Any]],
        Field(
            description="List of validation checkpoints captured during the scan process for debugging and monitoring.",
            default_factory=list,
        ),
    ]
    used_suppressions: Annotated[
        set[str],
        Field(
            description=(
                "Set of suppression IDs that were applied to findings or "
                "accepted an unconverted input during the scan."
            ),
            default_factory=set,
        ),
    ]
    workspace: Annotated[
        Optional[WorkspaceResults],
        Field(
            None,
            description=(
                "Per-project attribution for a workspace-mode scan: one entry "
                "per project, the skipped-project payload, and the exit code the "
                "run produced. Null for a single-directory scan, which is how a "
                "consumer tells the two shapes apart."
            ),
        ),
    ] = None

    secret_value_shapes: Annotated[
        List[SecretValueShape],
        Field(
            default_factory=list,
            # Left out of a file with no secret findings, so its shape is
            # unchanged.
            exclude_if=lambda shapes: not shapes,
            description=(
                "The shape of each value a secret finding exposed, as its masked "
                "form shows it: visible prefix, visible suffix and length, never "
                "the value. Every token of these shapes is masked whenever the "
                "results are masked, which is how `ash merge` masks, in one shard's "
                "findings, a value another shard exposed."
            ),
        ),
    ]

    # Private cache for to_flat_vulnerabilities() — the method mutates
    # summary_stats.suppressed and scanner_results as a side effect, so
    # we memoize the result to keep the method idempotent when reporters
    # call it multiple times during rendering. It holds for as long as the
    # findings it was made from stand: _flat_cache_source says which (see
    # _flat_source), so a copy made with another sarif, or a sarif or
    # additional_reports replaced or appended to since, or results given or
    # stripped of suppressions, is flattened again. An edit in place that keeps
    # both objects and their counts (a result replaced by index, a suppression's
    # status changed, masking) is not seen: code that makes one calls
    # _invalidate_flat_cache().
    _flat_cache: Optional[List[FlatVulnerability]] = PrivateAttr(default=None)
    _flat_cache_source: Optional[tuple] = PrivateAttr(default=None)

    # The raw values the masking of these results found (utils/secret_masking.py),
    # never serialized. A workspace masks each project's outputs with the values
    # every project exposed.
    _secret_values: set = PrivateAttr(default_factory=set)

    # How many findings in converted files the --changed-files-only filter has
    # already said it kept for this model (utils/changed_files.py). The scan
    # execution engine narrows the one model at the end of the scan phase and
    # again at the report phase, and the kept findings survive both passes, so
    # without this the count was said twice. Never serialized.
    _changed_files_kept_said: int = PrivateAttr(default=0)

    # Each of the three entry points below resolves the AshConfig forward reference
    # before doing anything else. This module does not resolve it when it is
    # imported, so unless config.ash_config's last line already has, the first of
    # them to run is what does. The comment above _resolve_forward_refs explains
    # why, and why they cannot be dropped in favour of Pydantic's own
    # rebuild-on-first-access.
    #
    # These three are the entry points production reaches: six call sites
    # deserialize through model_validate / model_validate_json, and
    # base/engine_phase.py constructs. model_construct is deliberately not hooked,
    # but note the cost of that: while the reference is unresolved Pydantic mocks
    # __pydantic_serializer__ as well as the validator, so model_dump and
    # model_dump_json are safe only because every instance today arrives through
    # one of these three. One model_construct call, in a process where none of
    # them has run yet, yields an instance whose model_dump_json raises.

    def __init__(self, /, **data: Any) -> None:
        _resolve_forward_refs()
        super().__init__(**data)

    # Keep __pydantic_custom_init__ False. _model_construction sets it from
    # `not getattr(cls.__init__, '__pydantic_base_init__', False)`, so defining
    # __init__ at all would otherwise flip it to True and bake custom_init=True
    # into the core schema. pydantic-core then stops validating a mapping in place
    # and instead materializes one and calls cls(**data), which turns every
    # model_validate_json into parse, build objects, re-enter __init__, validate.
    # That cost is invisible from the __init__ above, which is why this line is
    # here rather than in a commit message. The claim it makes is true: the
    # override adds a _resolve_forward_refs() call and delegates, so it is
    # BaseModel.__init__ for every purpose Pydantic reads this flag for. Pydantic
    # marks its own two pass-through inits the same way (main.py, root_model.py).
    # Private attribute, so a Pydantic release could change what it means; the
    # guard test's positive control is what would catch that.
    setattr(__init__, "__pydantic_base_init__", True)

    @classmethod
    def model_validate(cls, *args: Any, **kwargs: Any) -> "AshAggregatedResults":
        _resolve_forward_refs()
        return super().model_validate(*args, **kwargs)

    @classmethod
    def model_validate_json(cls, *args: Any, **kwargs: Any) -> "AshAggregatedResults":
        _resolve_forward_refs()
        return super().model_validate_json(*args, **kwargs)

    # These two need the reference resolved as well: in a process that imported only
    # this module, model_json_schema() raised PydanticUserError and model_rebuild()
    # PydanticUndefinedAnnotation for AshConfig. _resolve_forward_refs rebuilds through
    # BaseModel.model_rebuild, not this override, so it does not call itself.
    @classmethod
    def model_rebuild(cls, *args: Any, **kwargs: Any) -> bool | None:
        _resolve_forward_refs()
        return super().model_rebuild(*args, **kwargs)

    @classmethod
    def model_json_schema(cls, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        _resolve_forward_refs()
        return super().model_json_schema(*args, **kwargs)

    @field_validator("ash_config", mode="before")
    @classmethod
    def validate_ash_config(cls, v: Any):
        """Read the stored config, keeping expiration dates today's check refuses.

        A results file records the config its scan ran with. One written before
        ``expiration`` was checked on ignore paths can hold a value such as
        ``TBD`` there, and every reader of results files (``ash report``,
        ``--existing-results``, ``ash merge``, workspace reporting, the MCP
        tools) would otherwise refuse the whole file. The value is kept as
        written and a warning names it; the matcher never applies such an
        entry. Any other refusal fails the load.

        A "before" validator, so it sees the stored data before the field's own
        validation: an "after" validator's fallback to the default config could
        never run, since the field would already have failed.

        A kept date is named by where it is (``global_settings.ignore_paths[0]
        .expiration``), never by what it says, and a kept key by the section
        that holds it (``an unknown key <key> in 'scanners.bandit.options'``),
        never by its name: both are the results file's data, and the warning
        reaches the CI log.
        """
        from automated_security_helper.config.ash_config import AshConfig
        from automated_security_helper.models.core import UNREADABLE_EXPIRATION_NOTE
        from automated_security_helper.utils.unknown_keys import (
            TOLERATE_STORED_CONFIG,
            UNKNOWN_KEY_NOTE,
        )

        if v is None or isinstance(v, AshConfig):
            return v
        # A name the record holds in its record form, a surrogate's escape such as
        # \udcNN, is read back as the name (utils/undecodable_text
        # .undecodables_of_texts), so ash report, --existing-results and ash merge
        # apply the ignore paths and suppressions the scan applied.
        if isinstance(v, dict):
            v = undecodables_of_texts(v)
        from automated_security_helper.config.recorded_config import (
            without_unreadable_references,
        )

        notes: List[str] = []
        unreadable: List[Any] = []
        try:
            config = AshConfig.model_validate(
                v, context={TOLERATE_STORED_CONFIG: notes}
            )
        except ValidationError as error:
            # A results file keeps an environment reference as the file wrote
            # it, and a fixed-choice field (severity_threshold) cannot hold one.
            # Read with that field's default; any other refusal still fails.
            kept, unreadable = without_unreadable_references(v, error)
            if not unreadable:
                raise
            notes = []
            config = AshConfig.model_validate(
                kept, context={TOLERATE_STORED_CONFIG: notes}
            )
        unreadable_dates = notes.count(UNREADABLE_EXPIRATION_NOTE)
        unknown = notes.count(UNKNOWN_KEY_NOTE)
        described = [
            note
            for note in notes
            if note not in (UNREADABLE_EXPIRATION_NOTE, UNKNOWN_KEY_NOTE)
        ]
        if unknown:
            kept = _kept_unknown_keys(config)
            # Located only when the walk finds exactly the keys the load
            # recorded; otherwise each still warns, without a location.
            described = (
                [f"{UNKNOWN_KEY_NOTE} in '{where}'" for where in kept]
                if len(kept) == unknown
                else [UNKNOWN_KEY_NOTE] * unknown
            ) + described
        if unreadable_dates:
            located = [
                f"{UNREADABLE_EXPIRATION_NOTE} at '{where}'"
                for where in _unreadable_expirations(v)
            ]
            # Located only when the strict pass finds every kept date: it stops
            # at a section that also holds an unknown key, so it can miss one.
            # Otherwise each still warns, without a location.
            described = (
                located
                if len(located) == unreadable_dates
                else [UNREADABLE_EXPIRATION_NOTE] * unreadable_dates
            ) + described
        for note in described:
            ASH_LOGGER.warning(
                f"The configuration stored in these results has {note}. It is "
                "kept as written; an entry with it does not apply, and a "
                "configuration file with it is refused."
            )
        for field, reference in unreadable:
            # In configure.md's words (Read values from the environment): the
            # command warns that the field reads as its default, then a command
            # that acts on it refuses or takes its own value.
            ASH_LOGGER.warning(
                f"The recorded configuration holds {reference} for {field}, a "
                "value the scan read from the environment, and the field cannot "
                "hold a reference, so it reads as its default. A command that "
                "acts on it takes the value from its own configuration.",
                extra={"markup": False},
            )
        config._unreadable_references = unreadable
        return config

    @field_serializer("used_suppressions", when_used="json")
    def _used_suppressions_in_order(self, value: set) -> Any:
        """The ids in order, so identical scans and merges write one file: a set
        iterates in the order of the process's string hashes.

        The return type is ``Any`` on purpose: a serializer with a concrete
        return type replaces the field's own schema in the serialization-mode
        JSON schema, which would drop the ``uniqueItems`` the committed schema
        file records for this set."""
        return sorted(value)

    @field_serializer("ash_config", mode="wrap")
    def _record_ash_config(self, value: Any, handler: Any) -> Any:
        """The configuration as its record: each value and key its files read
        from the environment as the file wrote it (config_validator
        record_of_config), never the value.

        On the dump, not the model: during the scan this is the run's own
        configuration object, which the scan reads its values from. A results
        file, the merged results, and anything else dumped from these results
        keep the reference. Read back, the record holds the reference text where
        the file wrote one, and ``ash report`` renders that text, as the scan's
        own reports do for the project name (ScanExecutionEngine).
        """
        from automated_security_helper.config.config_validator import (
            record_of_config,
        )

        return record_of_config(value, handler(value))

    @field_serializer("metadata", mode="wrap")
    def _record_metadata(self, value: Any, handler: Any) -> Any:
        """The metadata, with the project name and the scanner names as the
        configuration's record has them (config_validator record_of_metadata,
        through record_of_config): the run's reports take the project name from
        here, and a name read from the environment is recorded as the reference
        the file wrote, as the configuration's own record keeps it (above)."""
        from automated_security_helper.config.config_validator import (
            record_of_metadata,
        )

        return record_of_metadata(self.ash_config, handler(value))

    def model_post_init(self, context):
        """Initialize aggregator and trend analyzer with current findings."""
        if self.scanner_results is None:
            self.scanner_results = {}
        # Results read back from a file (ash report, ash merge, --use-existing, the
        # MCP tools, a workspace's per-project files) may have been written without
        # masking, by an older ASH or another producer, so every model is masked as
        # it is built; see utils/secret_masking.py.
        mask_secrets_in_results(self)
        return super().model_post_init(context)

    def _recorded_metadata(self, mode: str = "python") -> Any:
        """The metadata as the results' off-host sends carry it: the fields that
        were set, with the project name and the scanner names as the
        configuration's record has them (config_validator record_of_metadata).

        ``validation_summary`` is filled by mutating the dict the metadata
        started with, which never marks the field as set, so a dump of the set
        fields alone left it out of a live scan's send while the same results
        read back from a file carried it. It is added whenever it holds
        something.

        The support notices are dumped whole, with every key of a notice. A dump of
        the set fields leaves out the keys a notice was built without (``polyfill``,
        ``found``, ``facts``, ``paths``), while the same notice read back from a
        results file, which sets every key, keeps them, so what a reader of the send
        got depended on how the run's notice was made.
        """
        from automated_security_helper.config.config_validator import (
            record_of_metadata,
        )

        dumped = self.metadata.model_dump(by_alias=True, exclude_unset=True, mode=mode)
        if self.metadata.validation_summary and "validation_summary" not in dumped:
            dumped["validation_summary"] = self.metadata.model_dump(
                by_alias=True, include={"validation_summary"}, mode=mode
            )["validation_summary"]
        if self.metadata.support_notices:
            dumped["support_notices"] = self.metadata.model_dump(
                by_alias=True, include={"support_notices"}, mode=mode
            )["support_notices"]
        return record_of_metadata(self.ash_config, dumped)

    def metadata_only(self) -> dict:
        """Produces a simplified version of the aggregated results without the
            sarif or cyclonedx properties.

        Returns:
            dict: A simple dictionary representation of the AshAggregatedResults
        """
        return self._recorded_metadata(mode="json")

    def to_simple_dict(self) -> dict:
        """Convert the AshAggregatedResults to a simple dictionary representation.

        ``ash_config`` is the configuration the results record, as the fields that
        were set, and None when they record none. ASH's defaults never stand in
        for it: they are not the configuration the scan ran with.

        Returns:
            dict: A simple dictionary representation of the AshAggregatedResults
        """
        from automated_security_helper.config.config_validator import (
            record_of_config,
        )

        conf: dict | None = None
        if self.ash_config is not None:
            # The record, as a results file keeps it (_record_ash_config): this
            # dict is what the CloudWatch Logs and S3 reporters send off the
            # host, so no value read from the environment is in it.
            conf = record_of_config(
                self.ash_config,
                self.ash_config.model_dump(by_alias=True, exclude_unset=True),
            )
        # Results that record no configuration send None, as the results file
        # keeps them; a stored configuration that sets nothing sends {}. ASH's
        # default configuration stands in for neither: it is not the one the
        # scan ran with, and it is loaded from the ASH_CONFIG file of the
        # process sending it.
        simple_dict = {
            "name": self.name,
            "description": self.description,
            "metadata": self._recorded_metadata(),
            "converter_results": {
                k: v.model_dump(by_alias=True, exclude_unset=True)
                for k, v in sorted(self.converter_results.items())
            },
            "scanner_results": {
                k: v.model_dump(by_alias=True, exclude_unset=True)
                for k, v in sorted(self.scanner_results.items())
            },
            "ash_config": conf,
        }
        return simple_dict

    def to_flat_vulnerabilities(self) -> List[FlatVulnerability]:
        """Convert the AshAggregatedResults to a list of flattened vulnerability objects.

        The first call materializes the list and applies legacy side effects
        (setting summary_stats.suppressed and the scanner rows' suppressed
        counts from the flattened findings and the suppressed findings the
        scanners' dict results recorded, so a second pass sets the same
        counts again). Subsequent
        calls return the memoized list so the method is safe to call from
        reporters multiple times per run, for as long as the sarif and the
        additional_reports it was made from stand: not replaced, and not
        appended to (see _flat_source). Code that edits the findings in place
        calls _invalidate_flat_cache() after.

        Returns:
            List[FlatVulnerability]: A list of flattened vulnerability objects
        """
        source = self._flat_source()
        if self._flat_cache is not None and self._flat_cache_source is not None:
            held = self._flat_cache_source
            if held[0] is source[0] and held[1] is source[1] and held[2:] == source[2:]:
                return self._flat_cache

        flat_vulns: List[FlatVulnerability] = []

        # The results are read field by field below, so a name set on one after it
        # was validated is read from a copy in the record form (the same report
        # when there is none).
        sarif = recorded(self.sarif) if self.sarif else self.sarif
        if sarif and sarif.runs:
            # A scanner can mark a secret finding on its rule alone (trivy tags
            # its secret rules ``secret`` and writes nothing on the result), so
            # every result's fallback snippet is classified with the report's
            # rule ids, read once here as the secret masking reads them; the
            # secret-detection flag reads each result's own rule.
            secret_rules = report_secret_rule_ids(sarif)
            for run in sarif.runs:
                if not run.results:
                    continue

                tool_name = "Unknown"
                tool_type = ScannerToolType.UNKNOWN.value
                if run.tool and run.tool.driver:
                    tool_name = run.tool.driver.name
                    driver_props = getattr(run.tool.driver, "properties", None)
                    driver_tags = (
                        getattr(driver_props, "tags", None) if driver_props else None
                    )
                    if driver_tags:
                        for tag in driver_tags:
                            if tag.upper() in _TAGGED_TOOL_TYPES:
                                tool_type = tag.upper()
                                break

                for result in run.results:
                    flat_vuln = FlatVulnerability.from_sarif_result(
                        result,
                        tool_name,
                        tool_type,
                        run=run,
                        secret_rules=secret_rules,
                    )
                    flat_vulns.append(flat_vuln)

        # The suppressed counts are SET from the flattened findings, never
        # bumped per finding: the unified metrics (core.unified_metrics, run at
        # the end of the scan and by `ash merge`) already count every suppressed
        # SARIF result into summary_stats and the scanner rows, so a bump here
        # counted each one a second time in the saved results. Setting the same
        # count twice is idempotent, and a model no metrics pass has visited
        # still gets its counts from here. A scanner's count is the one those
        # metrics give it: its suppressed SARIF results plus the suppressed
        # findings its dict result recorded (_suppressed_by_scanner); results
        # that state no finding are in neither count.
        from automated_security_helper.core.scanner_statistics_calculator import (
            ScannerStatisticsCalculator,
        )

        suppressed_by_scanner = self._suppressed_by_scanner(flat_vulns)
        self.metadata.summary_stats.suppressed = sum(suppressed_by_scanner.values())
        # The flattened findings and the metrics can split one scanner's
        # suppressed results differently (see below): a scanner with some results
        # the flatten names for another tool would be lowered to the part the
        # flatten names for it. A row that exists is therefore set to the larger of
        # the flattened count and the count the metrics give it. The flattened
        # count wins only where it is higher, which happens when the flatten names
        # a result for the run's tool and the metrics name it for a tag or for no
        # scanner at all. The metrics read the SARIF and the dict reports as they
        # stand, so they need no earlier pass to have visited the model.
        row_names = {
            name.lower() for name in self.scanner_results if isinstance(name, str)
        }
        # The metrics' share from the SARIF is one walk for every name, made the
        # first time a loop below needs a count and not before: a model whose
        # loops read none walks nothing. A name's count is that share plus the
        # dict results' (``dict_result_counts``, called with the spelling the
        # per-name reader was called with, because its report lookup tries the
        # exact key before a case fold).
        sarif_counts = None

        def metrics_suppressed(name: str, folded: str) -> int:
            nonlocal sarif_counts
            if sarif_counts is None:
                sarif_counts = ScannerStatisticsCalculator.sarif_counts_by_scanner(self)
            return (
                sarif_counts.for_name(folded).suppressed
                + ScannerStatisticsCalculator.dict_result_counts(self, name).suppressed
            )

        for scanner_key, count in suppressed_by_scanner.items():
            if scanner_key in row_names:
                count = max(count, metrics_suppressed(scanner_key, scanner_key))
            self._apply_suppression_side_effects(scanner_key, count)
        # A row of a scanner with no suppressed finding left (the SARIF was
        # narrowed since the row was written) would keep its old count while the
        # summary above dropped, so it is reset. Only a row of the declared type
        # that still holds a count is touched: any other row is left as it is.
        #
        # The flattened findings name a scanner by its result's properties and
        # then by the run's tool name (a tag names it only when the run's tool is
        # the generic aggregate name); the metrics name it by the result's
        # properties and then by its tags. A result with no scanner_name can be
        # one scanner's for the metrics and another's here, so a row missing from
        # the flattened counts is set to the count the metrics give it, which is
        # zero only when they find no suppressed finding for it either. The
        # findings appended from additional_reports below are never suppressed
        # (from_additional_report), so taking the counts before them loses none.
        for row_name, row in self.scanner_results.items():
            if (
                isinstance(row, ScannerTargetStatusInfo)
                and isinstance(row_name, str)
                and row_name.lower() not in suppressed_by_scanner
                and (row.suppressed_finding_count or row.severity_counts.suppressed)
            ):
                counted = metrics_suppressed(row_name, row_name.lower())
                row.suppressed_finding_count = counted
                row.severity_counts.suppressed = counted

        for scanner_name, results in self.additional_reports.items():
            if results is None:
                continue
            if isinstance(results, dict) and "severity_counts" in results:
                continue
            if isinstance(results, list):
                for index, finding in enumerate(results):
                    if not isinstance(finding, dict):
                        continue
                    try:
                        flat_vuln = FlatVulnerability.from_additional_report(
                            finding, scanner_name
                        )
                    except (ValueError, TypeError) as error:
                        # One plugin entry that does not read must not fail every
                        # flat report. It is skipped and named by its scanner and
                        # position only: its content can hold a secret.
                        ASH_LOGGER.warning(
                            shown_on_one_line(
                                f"Entry {index} of the additional report of scanner "
                                f"{scanner_name} could not be "
                                f"read ({type(error).__name__}), so it is left out of "
                                "the flat findings"
                            ),
                            extra=NO_MARKUP,
                        )
                        continue
                    flat_vulns.append(flat_vuln)

        project = getattr(self.metadata, "workspace_project", None)
        default_project = (
            project if isinstance(project, str) and project.strip() else None
        )
        assign_identity_ids(flat_vulns, default_project=default_project)
        # The cross-scanner correlation ids, computed once here so every
        # reporter reads one value off the field (utils/finding_identity,
        # "Correlation ids"). The target is the metadata's project name, the
        # one scope the model itself records.
        assign_correlation_ids(
            flat_vulns,
            target=correlation_target(getattr(self.metadata, "project_name", None)),
            default_project=default_project,
        )
        self._flat_cache = flat_vulns
        self._flat_cache_source = source
        return flat_vulns

    def _suppressed_by_scanner(
        self, flat_vulns: List[FlatVulnerability]
    ) -> Dict[str, int]:
        """Each scanner's suppressed count, keyed by its lowercased name.

        The suppressed flattened SARIF findings of the scanner, plus the suppressed
        count a dict result of the scanner recorded on its per-target report: a
        scanner that returned a dict instead of SARIF has findings the merged SARIF
        never holds, and the unified metrics count them. Counted from the SARIF
        alone, the flatten lowered what a metrics pass had written for such a
        scanner. A scanner with neither has no entry. A row whose result states
        no finding (a SARIF kind of pass, notApplicable or informational with no
        level or severity that reports a problem) is not counted, suppressed or
        not.
        """
        from automated_security_helper.core.scanner_statistics_calculator import (
            ScannerStatisticsCalculator,
        )

        # The SARIF findings' share is a group-by over their frame
        # (models/flat_frame.py); the dict results' share, read off the model, is
        # added to it below.
        from automated_security_helper.models.flat_frame import (
            flat_frame,
            suppressed_by_scanner,
        )

        counts: Dict[str, int] = suppressed_by_scanner(
            flat_frame([vuln for vuln in flat_vulns if vuln.is_finding])
        )

        seen: set[str] = set()
        for name in [*self.scanner_results, *self.additional_reports]:
            if not isinstance(name, str) or name.lower() in seen:
                continue
            seen.add(name.lower())
            recorded_by_dict = ScannerStatisticsCalculator.dict_result_counts(
                self, name
            ).suppressed
            if recorded_by_dict:
                counts[name.lower()] = counts.get(name.lower(), 0) + recorded_by_dict
        return counts

    def _flat_frame(self) -> "pl.DataFrame":
        """The flattened findings as a frame, for the reporters that count, group
        or join them: one row per finding of :meth:`to_flat_vulnerabilities`,
        ``i`` the position in that list. The columns and how text and line numbers
        are carried are in ``models/flat_frame.py``. Built from the list each
        time, not memoized: the list is, and its findings are mutable."""
        from automated_security_helper.models.flat_frame import flat_frame

        return flat_frame(self.to_flat_vulnerabilities())

    def _flat_source(self) -> tuple:
        """What to_flat_vulnerabilities flattens, as it stands now: the sarif and
        the additional_reports objects themselves (held, so that one replaced by
        another is told by identity and never by a reused id), how many results
        and report entries they hold, which an append changes, and how many
        suppression records the results carry, which setting or clearing a
        suppression changes. An edit that keeps all of these is not told (a
        result replaced by another with as many suppressions, masking): see
        _invalidate_flat_cache."""
        sarif = self.sarif
        results = (
            sum(len(run.results or []) for run in sarif.runs)
            if sarif is not None and sarif.runs
            else 0
        )
        # How many suppression records the results carry: applying or clearing a
        # suppression edits a result in place, which keeps both objects and the
        # result count, and nothing but this told the cache that it happened.
        suppressions = (
            sum(
                len(result.suppressions or [])
                for run in sarif.runs
                for result in (run.results or [])
            )
            if sarif is not None and sarif.runs
            else 0
        )
        entries = sum(
            len(value)
            for value in self.additional_reports.values()
            if isinstance(value, list)
        )
        return (sarif, self.additional_reports, results, entries, suppressions)

    @property
    def baseline_filtered(self) -> bool:
        """True when ``--baseline`` removed findings from these results.

        ``apply_baseline`` records the marker in ``metadata.model_extra``. The
        test is presence, not value, so a marker written as ``null`` still counts
        as filtered: a gate that refuses derived results errs toward refusing.
        Consumers that must not treat such results as a whole scan (merge,
        comparison, archiving of resolved findings) read this rather than
        spelling the lookup themselves.
        """
        return "baseline" in (self.metadata.model_extra or {})

    def _invalidate_flat_cache(self) -> None:
        """Forget the flattened findings, so the next to_flat_vulnerabilities
        flattens again.

        For code that edits the findings in place without changing which sarif
        and additional_reports the model holds, how many results and entries
        they hold or how many suppression records the results carry: replacing
        a result by index, changing a suppression's status, masking a value.
        Replacing, appending, and setting or clearing a result's suppressions
        need no call.
        """
        self._flat_cache = None
        self._flat_cache_source = None

    def _apply_suppression_side_effects(
        self, scanner: Optional[str], count: Optional[int] = None
    ) -> None:
        """Record suppressed findings on the matching scanner_results entry.

        Extracted from the inline SARIF processing in to_flat_vulnerabilities()
        so the conversion factory can stay side-effect free. With ``count`` the
        entry's suppressed count is SET to it, not added to: the unified metrics
        already count every suppressed finding into the row, so an increment per
        finding doubled it in the saved results; to_flat_vulnerabilities passes
        the whole count once and sets the summary's own count itself. Without
        ``count`` (the original one-argument call) the entry is bumped by one,
        for a caller that records findings one at a time.
        """
        if not scanner:
            return
        key = scanner.lower()
        if key not in self.scanner_results:
            # The rows are keyed by the scanner's recorded name, in the case the
            # configuration spells it; the caller lowercased the finding's.
            recorded_name = next(
                (
                    name
                    for name in self.scanner_results
                    if isinstance(name, str) and name.lower() == key
                ),
                None,
            )
            if recorded_name is None:
                return
            key = recorded_name

        target_info = self.scanner_results[key]
        if target_info is None:
            return
        if not isinstance(target_info, ScannerTargetStatusInfo):
            # Normalise to the declared element type before reading, rather than
            # guarding each read. Six fields -- finding_count,
            # actionable_finding_count, suppressed_finding_count, severity_counts,
            # exit_code, duration -- are declared on ScannerTargetStatusInfo and not
            # on ScannerStatusInfo, so reading any of them off the wrong shape
            # raises. A hasattr guard would be worse than a raise: both classes set
            # extra="allow", so the assignment below would then succeed by creating
            # an undeclared attribute, and the suppression count would be written to
            # an object nothing reads.
            #
            # dicts arrive from JSON and are expected. Anything else is a writer that
            # did not honour the annotation, so it is logged rather than absorbed.
            if not isinstance(target_info, dict):
                ASH_LOGGER.warning(
                    f"scanner_results[{key!r}] holds {type(target_info).__name__}, "
                    f"not ScannerTargetStatusInfo; normalising. This is a writer "
                    f"that did not honour the declared type."
                )
                # Drop keys the source left unset so the target's own defaults
                # apply. The shapes disagree on optionality as well as on which
                # fields exist: ScannerStatusInfo declares
                # `status: ScannerStatus | None = None`, while
                # ScannerTargetStatusInfo declares `status: ScannerStatus`, so
                # forwarding an explicit None fails validation on a field the
                # source simply never filled in.
                target_info = {
                    field_name: value
                    for field_name, value in target_info.model_dump().items()
                    if value is not None
                }
            target_info = ScannerTargetStatusInfo.model_validate(target_info)
            self.scanner_results[key] = target_info

        # ScannerSeverityCount declares `suppressed: int = 0`, so the attribute
        # always exists and moves with the count above. The row's own count is
        # declared `int | None` and a results file can carry null for it, which
        # reads as zero here.
        if count is None:
            target_info.suppressed_finding_count = (
                target_info.suppressed_finding_count or 0
            ) + 1
            target_info.severity_counts.suppressed += 1
        else:
            target_info.suppressed_finding_count = count
            target_info.severity_counts.suppressed = count

    @classmethod
    def from_json(cls, json_data: Union[str, Dict[str, Any]]) -> "AshAggregatedResults":
        """Parse JSON data into an AshAggregatedResults instance.

        Args:
            json_data: Either a JSON string or dictionary containing the report data.
                Must include metadata and findings fields.

        Returns:
            AshAggregatedResults instance populated with the report data.

        Raises:
            ValidationError: If the JSON data is missing required fields or has invalid values.
        """
        if isinstance(json_data, str):
            return cls.model_validate_json(json_data)
        return cls.model_validate(json_data)

    def save_model(self, output_dir: Path) -> None:
        """Save AshAggregatedResults as JSON alongside aggregated results.

        This method populates the final metrics right before saving to ensure
        all metrics are aligned and based on the final processed SARIF data.
        """
        # Populate the final metrics right before saving, from the SARIF this
        # model holds now, on every save. The scan-phase file (the scan-complete
        # marker) carried all-zero summary_stats whenever any scanner was
        # skipped, missing, excluded or errored: those scanners have rows before
        # the rebuild, so a summary filled only when scanner_results was empty
        # was never filled while the SARIF held findings. Recomputing is
        # idempotent, so a model whose metrics were already populated is saved
        # with the same counts, in the summary_stats object it already held.
        self._populate_final_metrics()

        # No secret value a finding exposes is written to the file; see
        # utils/secret_masking.py. In place, so what is reported next is masked too.
        mask_secrets_in_results(self)
        # The masking edited the findings in place, which the cache does not
        # see: what is flattened next is flattened from the masked ones.
        self._invalidate_flat_cache()

        # Refused rather than created through when it is a link, which it can have
        # become since the run set it up (utils/report_path_links.py).
        from automated_security_helper.utils.report_path_links import (
            ensure_reports_dir,
        )

        ensure_reports_dir(output_dir.joinpath("reports"))

        # Save aggregated results as JSON. Atomically, because this file's existence is
        # what marks the scan complete and get_scan_progress parses it while the scan is
        # still running; see utils/atomic_write.py.
        #
        # The full model, not exclude_unset. The scan builds this model by mutating
        # it in place -- scanner_results[name] = ..., appending SARIF results -- and
        # pydantic records a field as set only when it is assigned or passed to the
        # constructor. exclude_unset therefore dropped scanner_results and sarif from
        # a model that had both, and the file said the scan had no scanners. Dumped
        # the same way as the rewrite in _run_local_mode and a workspace's
        # per-project file, so every writer of this file produces one shape.
        json_path = output_dir.joinpath("ash_aggregated_results.json")
        write_text_atomically(
            json_path,
            self.model_dump_json(indent=2, by_alias=True),
        )

    def _populate_final_metrics(self) -> None:
        """Populate scanner_results and summary_stats from final SARIF data.

        This ensures all metrics are aligned and based on the final processed
        SARIF data after all suppressions have been applied.
        """
        from automated_security_helper.core.unified_metrics import (
            _populate_summary_stats_from_unified_metrics,
            get_unified_scanner_metrics,
        )

        ASH_LOGGER.debug("Populating final metrics from unified scanner metrics")

        try:
            # Get unified metrics from the final SARIF data
            unified_metrics = get_unified_scanner_metrics(self)
            ASH_LOGGER.debug(f"Got {len(unified_metrics)} unified metrics")

            # Note: scanner_results should remain as ScannerStatusInfo objects
            # The unified metrics are computed separately when needed
            ASH_LOGGER.debug(
                f"Unified metrics computed for {len(unified_metrics)} scanners"
            )

            # Populate summary_stats from unified metrics using the canonical
            # module-level helper in core.unified_metrics. The helper updates the
            # SummaryStats object the model holds, so a caller holding it (a
            # reporter, a test) sees the final counts, and a save leaves the
            # same object.
            _populate_summary_stats_from_unified_metrics(self, unified_metrics)

            ASH_LOGGER.debug(
                f"Populated final metrics for {len(unified_metrics)} scanners"
            )

        except Exception as e:
            # Reporting the failure must not be a second one: this runs in
            # save_model, and an error raised from here would keep the results
            # file, the scan-complete marker, from being written.
            try:
                from automated_security_helper.utils.error_text import (
                    config_environment_values,
                    error_text,
                    traceback_text,
                )

                # Shown as every unexpected error is: with no input a
                # ValidationError quotes and no value the stored configuration read
                # from the environment.
                values = config_environment_values(self.ash_config)
                ASH_LOGGER.error(
                    f"Error populating final metrics: {error_text(e, values)}",
                    extra=NO_MARKUP,
                )
                ASH_LOGGER.error(
                    f"Stack trace: {traceback_text(e, values)}", extra=NO_MARKUP
                )
            except Exception as describing:
                # The type alone: it names no input and no value. The error that
                # stopped the description is named the same way, one line before,
                # so a broken formatter is not lost behind the first failure.
                ASH_LOGGER.debug(
                    "Describing the final-metrics error raised "
                    f"{type(describing).__name__}",
                    extra=NO_MARKUP,
                )
                ASH_LOGGER.error(
                    f"Error populating final metrics: {type(e).__name__}",
                    extra=NO_MARKUP,
                )
            # Don't raise to avoid breaking the save operation

    @classmethod
    def load_model(cls, json_path: Path) -> Optional["AshAggregatedResults"]:
        """Load AshAggregatedResults from JSON file."""
        if not json_path.exists():
            return None

        # UTF-8, as every writer of this file writes it: the platform's locale
        # encoding read it wrong, or refused it, on Windows.
        with open(json_path, encoding="utf-8") as f:
            json_data = json.load(f)

        # As ash report, ash merge and --use-existing read a results file: one
        # warning says how many keys the records dropped, and from which file.
        with warning_of_dropped_keys(json_path) as context:
            if isinstance(json_data, str):
                return cls.model_validate_json(json_data, context=context)
            return cls.model_validate(json_data, context=context)


# Resolve the AshConfig forward reference so deserialization works regardless of
# import order.
#
# ash_config is annotated Optional["AshConfig"] as a string, because AshConfig is
# imported at the top of this module only under TYPE_CHECKING. Until a rebuild
# resolves that string the model has no validator and no serializer at all, and
# model_validate and model_validate_json raise PydanticUserError instead of
# returning a model.
#
# It is called on first use, and the last line of config/ash_config.py rebuilds the
# model too when that module is imported. It is not called at import time at the
# bottom of this module, because that call would do harm: importing
# config.ash_config from inside this module's import loads every built-in plugin
# group, while the module that started the chain (core.unified_metrics,
# utils.sarif_utils, ...) is still partially initialized, and a plugin module
# importing back from it would take its whole group down with it. The half-imported
# config.ash_config would then be evicted too, so the model would stay unresolved
# until first use anyway.
#
# First use means __init__, model_validate and model_validate_json. The cycle only
# exists while the package is being imported, so by the time anything constructs
# or deserializes the model the import succeeds. That is why those three overrides
# cannot be dropped in favour of the rebuild Pydantic attempts by itself when a
# mocked validator, serializer or core schema is first touched: when nothing has
# imported config.ash_config yet, it is not in sys.modules at all, so Pydantic's
# attempt has nothing to resolve the reference against. Removing the overrides
# leaves a model that cannot validate in that process -- measured, not assumed.
#
# Resolving on first use is not a new idea here, it is the older one. Before
# 9babca5f, interactions/run_ash_scan.py and cli/report.py each ran this rebuild
# themselves, at call time, right before deserializing. That commit consolidated
# both into a single call at import time, the one moment the cycle can block it,
# and that call is gone. Resolving on first use restores call-time resolution, in
# one place instead of two.
#
# The import binds AshConfig into this module's globals before rebuilding.
# model_rebuild() resolves the reference against the model's own module namespace
# (pydantic._internal._namespace_utils.get_module_ns_of), so once the name is
# there every later rebuild succeeds on its own, wherever it is called from.
# Without the assignment AshConfig is reachable only as a local of this
# function's frame, which is a namespace only a model_rebuild() called directly
# from inside this function can see.

# model_rebuild() is not thread-safe, and says so in its own source: it clears
# __pydantic_complete__ and deletes the validator, serializer and core schema
# before regenerating them. Two threads that both get past the flag can have the
# second delete the validator the first just published, leaving a third -- which
# saw the flag as True and skipped the rebuild -- to fail against the inherited
# BaseModel validator with a misleading error, mid-scan and non-deterministically.
# Scans are genuinely multi-threaded: workspace/execution.py submits one
# orchestrator per project to a ThreadPoolExecutor, and core/orchestrator.py
# deserializes while base/engine_phase.py constructs. Reentrant because importing
# config.ash_config executes module bodies this module does not control, and one
# of them constructing an AshAggregatedResults would re-enter on this thread.
#: The one once-only resolver both models share (base/forward_refs.py): the lock,
#: the flag set only after the rebuild, and the import outside the lock. This
#: module and base/plugin_context.py each carried a copy before.
_forward_refs: OnceOnlyResolver[type] = OnceOnlyResolver()


def _import_ash_config() -> type:
    # Raises ImportError mid-cycle, when the model was used while the package
    # was still being imported; the resolver then does nothing, and the next
    # use, once the import has finished, resolves it.
    from automated_security_helper.config.ash_config import AshConfig

    return AshConfig


def _bind_ash_config(ash_config: type) -> None:
    globals()["AshConfig"] = ash_config
    # The base class's rebuild: AshAggregatedResults.model_rebuild would call
    # the resolver again.
    super(AshAggregatedResults, AshAggregatedResults).model_rebuild()


def _resolve_forward_refs() -> None:
    """Bind AshConfig into this module and rebuild AshAggregatedResults on it, once.

    Cheap to call repeatedly, and a no-op while AshConfig is still unimportable.
    """
    _forward_refs.resolve(_import_ash_config, _bind_ash_config)


# Not called at import time. Importing config.ash_config from here imported the
# built-in converter and reporter modules, and with them the ash_builtin package,
# which loads every plugin group -- while whichever module started this import was
# still partially initialized. A plugin module importing back from it (sarif_utils,
# suppression_matcher, unified_metrics, scanner_statistics_calculator) then failed,
# and its whole group was lost for the process. Resolution happens instead on first
# use (__init__, model_validate, model_validate_json above), and on the last line
# of config/ash_config.py when that module is imported. See
# tests/unit/plugins/test_entry_module_import_order.py.


@contextmanager
def warning_of_dropped_keys(source: str | Path) -> Iterator[Dict[str, int]]:
    """The validation context for reading a results file, as ash report, ash merge,
    --use-existing, ash inspect and the MCP tools do:
    ``AshAggregatedResults.model_validate_json(text, context=context)``.

    A refused-input record and a failed-input record keep only the keys they
    define. A support notice this version of ASH cannot read, because a later
    version wrote a word, a fact or a path kind it does not know or an earlier one
    wrote what it has retired, is dropped whole, and a fact the support register
    does not declare is dropped from the notice that holds it, so that a notice
    another version wrote does not fail the whole file. When the file's records
    held any of these, one warning after the read says how many were dropped and
    from which file. It names no key, id, fact or value, which come from the file.

    Every validation of the results model is listed, with how it reads, in
    tests/unit/test_results_file_reads_pass_the_tolerant_context.py, which names the
    readers of a file another run wrote that do not pass this context yet.
    """
    context: Dict[str, int] = {
        _DROPPED_RECORD_KEYS: 0,
        _DROPPED_SUPPORT_NOTICES: 0,
        _DROPPED_SUPPORT_FACTS: 0,
        _LEFT_OUT_SUPPORT_NOTICE_ENTRIES: 0,
    }
    yield context
    dropped: List[str] = []
    keys = context[_DROPPED_RECORD_KEYS]
    if keys:
        dropped.append(
            f"{keys} {'key' if keys == 1 else 'keys'} that a refused-input record "
            "or a failed-input record does not define"
        )
    notices = context[_DROPPED_SUPPORT_NOTICES]
    if notices:
        dropped.append(
            f"{notices} support {'notice' if notices == 1 else 'notices'} that "
            "this version of ASH cannot read"
        )
    facts = context[_DROPPED_SUPPORT_FACTS]
    if facts:
        dropped.append(
            f"{facts} {'fact' if facts == 1 else 'facts'} of a support notice that "
            "this version of ASH does not declare"
        )
    if dropped:
        ASH_LOGGER.warning(
            shown_on_one_line(f"Dropped {_joined(dropped)} from '{source}'")
        )
    left_out = context[_LEFT_OUT_SUPPORT_NOTICE_ENTRIES]
    if left_out:
        ASH_LOGGER.warning(
            shown_on_one_line(_left_out_entries_text(left_out, source)),
            extra=NO_MARKUP,
        )


if __name__ == "__main__":
    from automated_security_helper.utils.console import echo_raw

    model = AshAggregatedResults()
    echo_raw(model.model_dump_json(indent=2))
