from datetime import datetime, timezone
import functools
import json
import logging
import os
import re
import shlex
from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.plugin_base import (
    PluginBase,
    read_log_bounded,
    shown_excerpt,
    worse_exit_code,
)
from automated_security_helper.base.plugin_config import (
    PluginConfigBase,
    config_validated_by_declared_model,
)
from automated_security_helper.base.uv_tool_mixin import (
    _restore_uv_route,
    guarded_values,
    guarded_values_read,
    tool_name,
)
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.models.core import IgnorePathWithReason, ToolArgs
from automated_security_helper.models.vocab import TargetType
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from automated_security_helper.schemas.sarif_schema_model import (
    ArtifactLocation,
    Invocation,
    Notification,
    SarifReport,
)
from automated_security_helper.schemas.scanner_output_ingest import (
    IngestRecord,
    ingest_sarif,
    read_json_tolerant,
)
from automated_security_helper.utils.get_shortest_name import get_shortest_name
from automated_security_helper.utils.error_text import (
    error_text,
    shown_tool_stderr,
    text_without_values,
    timeout_limit_token,
    traceback_text,
)
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP, delivers
from automated_security_helper.utils.subprocess_utils import (
    COULD_NOT_STOP_ENDING,
    SPAWN_FAILURE_RETURNCODE,
    WAS_KILLED_ENDING,
    exit_status,
    find_executable,
    flagged_returncode,
    in_tree_refusal,
    is_exit_code,
    path_independent_dirs,
)

from pydantic import (
    Field,
    PrivateAttr,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    field_validator,
)
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    Callable,
    ClassVar,
    Dict,
    Generic,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypeVar,
    cast,
)
from abc import abstractmethod

if TYPE_CHECKING:
    # Re-exported for the scanners that override the image hooks below: the
    # hooks' signatures name it, and a plugin imports the contract, not core.
    from automated_security_helper.core.asset import ImageLocator as ImageLocator
    from automated_security_helper.models.flat_vulnerability import FlatVulnerability

# Pattern for valid CLI flag keys: one or two leading dashes followed by
# a letter, then alphanumerics/underscores/hyphens. Optionally followed by
# '=' and a value (e.g., --exclude="path1,path2" or --skip-path=".venv/").
# Anchored with \Z: "$" also matches just before a trailing newline, which
# would let a key ending in one through to the tool's command line.
_VALID_FLAG_KEY_PATTERN = re.compile(r"^-{1,2}[A-Za-z][A-Za-z0-9_\-]*(=.*)?\Z")
from pathlib import Path, PurePosixPath
from automated_security_helper.utils.output_excerpt import head_and_tail

# How much of a tool's stderr goes into the failure message. The full text stays
# in the stderr log file, whose path the message names, so this bounds the
# exception without losing anything.
_STDERR_EXCERPT_LIMIT = 2000
#: The largest results file a rejected run's notifications are read from.
_NOTIFICATIONS_READ_LIMIT = 5 * 1024 * 1024
#: The most of a tool's results file the template scan reads (``_read_results_file``);
#: a larger one is refused with its size rather than read without bound.
_RESULTS_FILE_READ_LIMIT = 1 << 30


class ResultsRefusal(Exception):
    """A tool's document that cannot be graded, and which way.

    ``code`` is the ``ReasonCode`` the row says (``results_empty``,
    ``results_no_run``, ``results_unreadable`` or ``results_too_large``) and
    ``cause`` is what made the document unreadable, the model's own error, or None.
    :func:`read_results_document` and :func:`read_sarif_document` decide which of
    them a document is, for every reader of a tool's SARIF: the template's read of a
    results file, hadolint's of the SARIF its tool printed, and gitleaks' of the
    report of its second run. A reader words the refusal for itself ("its results
    file", "its re-scan report") as a ``ScannerError`` and keeps the code, so one
    document gets one reason whichever scanner reads it. It is not a
    ``ScannerError`` itself, which would make every place it is raised a construction
    with no reason of its own to word; one that reaches the scan's handler unworded
    still carries its reason, which ``reason_of`` reads off any error.
    """

    def __init__(self, code: str, cause: Optional[BaseException] = None) -> None:
        super().__init__(DEFAULT_SENTENCES.get(code, code))
        self.code = code
        self.cause = cause
        self.reason = FailureReason(code)


def read_results_document(path: "Path", record: IngestRecord) -> Any:
    """The JSON a tool's results file holds, read the one way ASH reads them.

    Under fs_guard's reader semantics (``read_bytes_at_most``): no link is followed
    at the name, a FIFO left there cannot block the open or the read, anything but
    a regular file is refused with OSError, and the read is bounded. A plain open
    followed a link to any file on the host and blocked ASH for good on a FIFO a
    scanner's process left at the name. A byte-order mark, bytes that are not UTF-8
    and a control character inside a string are read as the tool meant them and
    noted on *record* (``schemas.scanner_output_ingest``).

    ``None`` is a file that is empty, holds only a byte-order mark, or holds JSON
    ``null``.

    Raises:
        ResultsRefusal: ``results_too_large``, the file is larger than ASH reads.
        OSError: the name is a link, or not a regular file, or cannot be read.
        ValueError, RecursionError: the text is not JSON (``json.JSONDecodeError``
            is a ``ValueError``, and so is the error the decoder raises for a
            number with more digits than the interpreter converts), or it is
            nested deeper than the decoder reads.
    """
    from automated_security_helper.utils.sandbox.fs_guard import read_bytes_at_most

    data = read_bytes_at_most(path, _RESULTS_FILE_READ_LIMIT + 1)
    if len(data) > _RESULTS_FILE_READ_LIMIT:
        raise ResultsRefusal(ReasonCode.RESULTS_TOO_LARGE)
    return read_json_tolerant(data, record)


def read_sarif_document(
    raw: Any,
    record: IngestRecord,
    *,
    after_ingest: Optional[Callable[[], None]] = None,
) -> SarifReport:
    """A tool's SARIF, as parsed JSON, as a report that holds a run, or why not.

    The one place the reason a tool's SARIF is refused is decided:

    * ``None`` (an empty file, a byte-order mark alone, JSON ``null``) is
      ``results_empty``;
    * a document the model cannot read, once what can be repaired is, is
      ``results_unreadable``, and the model's error is the refusal's ``cause``. A
      list, a string, a number, a ``runs`` that is not a list, a run that is not
      an object, a run with no tool and a ``results`` that is not a list are each
      one;
    * a log that holds no run is ``results_no_run``. Every field of a SARIF log is
      optional, so ``{}`` validates, and a log with no run is no scan.

    *record* takes what reading the document repaired. *after_ingest* is called
    once the document has been read, before a log with no run is refused, so a
    reader says what it repaired whether or not the log holds a run. *raw* is not
    changed.

    Raises:
        ResultsRefusal: ``results_empty``, ``results_unreadable`` or
            ``results_no_run``.
    """
    if raw is None:
        raise ResultsRefusal(ReasonCode.RESULTS_EMPTY)
    try:
        report = ingest_sarif(raw, record, isolate=True)
    except Exception as error:
        # Not returned as it is: the executor would grade a dict without a verdict
        # on its zero findings, which is how a clean scan reads.
        raise ResultsRefusal(ReasonCode.RESULTS_UNREADABLE, error) from error
    if after_ingest is not None:
        after_ingest()
    if not report.runs:
        raise ResultsRefusal(ReasonCode.RESULTS_NO_RUN)
    return report


class _AshInvocation(Invocation):
    """The invocation record ASH writes first in ``runs[0].invocations``.

    It has every field of :class:`Invocation` and writes the same SARIF. It is a
    class of its own so that ``_inject_invocation``, run again on the same
    report, can tell its own earlier record from an invocation the tool wrote:
    the record's ``executionSuccessful`` is ASH's outcome, and reading it as the
    tool's would hand ASH's earlier answer back as the tool's. The private flag
    keeps what the tool itself said about the invocation this record replaced,
    which no longer exists in the list; a private attribute is not part of the
    written SARIF.
    """

    _tool_said_unsuccessful: bool = PrivateAttr(default=False)


def _notification_text(note: Any) -> Optional[str]:
    """The message text of a notification given as a model or as a mapping."""
    message = (
        note.get("message")
        if isinstance(note, dict)
        else getattr(note, "message", None)
    )
    if isinstance(message, dict):
        return message.get("text")
    return getattr(getattr(message, "root", message), "text", None)


def _error_notifications(results_file: Path, values: Iterable[str] = ()) -> str:
    """The text of the error-level toolExecutionNotifications in a SARIF file.

    For a rejected run, to say why it failed; nothing read here is graded. Best
    effort: a file that is missing, not a regular file, larger than
    _NOTIFICATIONS_READ_LIMIT or not SARIF gives "". Read under fs_guard's
    reader semantics (``read_bytes_at_most``): no link is followed at the name,
    a FIFO left there cannot block the open, anything but a regular file is
    refused, and the read stops one byte past the limit however the file grows.
    JSON nested deeper than the interpreter allows is not SARIF either. The
    text is the tool's own, so a configured value it
    echoes (a path it could not read, say) is redacted with *values*, the same
    values the stderr excerpt is redacted with, BEFORE the cut to
    _STDERR_EXCERPT_LIMIT: a cut first could leave half a value in the clear.
    """
    from automated_security_helper.utils.sandbox.fs_guard import read_bytes_at_most

    try:
        raw = read_bytes_at_most(results_file, _NOTIFICATIONS_READ_LIMIT + 1)
        if len(raw) > _NOTIFICATIONS_READ_LIMIT:
            return ""
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return ""

    def items(value):
        return value if isinstance(value, list) else []

    texts = []
    runs = data.get("runs") if isinstance(data, dict) else None
    for run in items(runs):
        invocations = run.get("invocations") if isinstance(run, dict) else None
        for invocation in items(invocations):
            notes = (
                invocation.get("toolExecutionNotifications")
                if isinstance(invocation, dict)
                else None
            )
            for note in items(notes):
                if not isinstance(note, dict) or note.get("level") != "error":
                    continue
                message = note.get("message")
                text = message.get("text") if isinstance(message, dict) else None
                if isinstance(text, str) and text.strip():
                    texts.append(text.strip())
    joined = text_without_values(" | ".join(texts), values)
    if len(joined) > _STDERR_EXCERPT_LIMIT:
        joined = joined[:_STDERR_EXCERPT_LIMIT] + " ...[truncated]"
    return joined


# The per-flag codes a codeless flagged response judges by live beside the
# flags themselves: subprocess_utils.flagged_returncode, shared with
# plugin_base's two response-dict readers so the three cannot drift.


class _RejectedResultError(ScannerError):
    """The error ``_refuse_rejected_exit_code`` raises for a rejected result.

    The failure description tells a rejected result from any other failure by
    this type: its exit code is outside the scanner's accepted set, so its
    outputs, the stderr log among them, are not read for the message.
    """


def _changed_window(joined: str, redacted: str, margin: int) -> Tuple[int, int]:
    """The offsets in *joined* between which *redacted* differs from it.

    The common prefix and the common suffix of the two lines lie outside every
    redacted span, except that a span's replacement can share its first or
    last characters with the text it replaced, so the window is widened by
    *margin* (the replacement's length) on each side.
    """
    shortest = min(len(joined), len(redacted))
    prefix = 0
    while prefix < shortest and joined[prefix] == redacted[prefix]:
        prefix += 1
    suffix = 0
    while suffix < shortest - prefix and joined[-1 - suffix] == redacted[-1 - suffix]:
        suffix += 1
    return max(prefix - margin, 0), min(len(joined) - suffix + margin, len(joined))


def _arguments_in_joined_redactions(
    arguments: List[str],
    values: Iterable[str],
    redacted: Optional[str] = None,
) -> List[bool]:
    """Which of *arguments* take part in a redaction only their joined text makes.

    *arguments* are already redacted one at a time. Redacting the joined
    command line again hides a value that spans two entries, or that matches
    only in the quoting ``shlex.join`` adds.

    An entry takes part when it lies inside a redacted span. That is tested
    on the line itself: the entry's quoted text is swapped for a filler no
    value can match, the line is redacted again, and the filler is swapped
    back. An entry inside a span is always reported; one beside a cut marker
    that starts a span may be reported too. Spans that overlap are merged
    into one marker, so counting markers would miss the entries at the two
    ends of a chain; this test does not. When the second pass changed the
    line but no entry can be named, every entry is reported, so nothing the
    pass hid stays bare.

    *redacted* is the joined line already redacted, for a caller that has
    computed it (``shlex.join`` of *arguments* through ``text_without_values``);
    without it the line is redacted here. Only the entries that overlap the
    part of the line the redaction changed are probed: an entry wholly before
    the first changed character or after the last cannot be inside a span.
    """
    from automated_security_helper.config.config_validator import REDACTED

    values = list(values)
    pieces = [shlex.quote(argument) for argument in arguments]
    joined = " ".join(pieces)
    if redacted is None:
        redacted = text_without_values(joined, values)
    if redacted == joined:
        return [False] * len(arguments)
    window_start, window_end = _changed_window(joined, redacted, len(REDACTED))
    covered = []
    start = 0
    for index, piece in enumerate(pieces):
        end = start + len(piece)
        overlaps = end > window_start and start < window_end
        start = end + 1
        if not overlaps:
            covered.append(False)
            continue
        filler = "\x01" * max(len(piece), 1)
        probe = " ".join(filler if i == index else p for i, p in enumerate(pieces))
        restored = text_without_values(probe, values).replace(filler, piece, 1)
        covered.append(restored != redacted)
    return covered if any(covered) else [True] * len(arguments)


def redacted_command_record(
    final_args: Sequence[str], values: Iterable[str]
) -> Tuple[str, List[str]]:
    """The recorded ``(command_line, arguments)`` for a command and its values.

    Each argument is redacted before the join: ``shlex.join`` respells an
    argument that holds a single quote, and a value would then no longer match
    in the joined text. The joined text is redacted again, so a value a scanner
    split across two arguments, which no single argument holds, is hidden as
    well. An argument that takes part in a redaction the joined text made is
    hidden in the argument list too: the list would otherwise hold the bare
    halves of a split value. The list leaves out the command itself.
    """
    from automated_security_helper.config.config_validator import REDACTED

    values = list(values)
    per_argument = [text_without_values(str(a), values) for a in final_args]
    command_line = text_without_values(shlex.join(per_argument), values)
    crossing = _arguments_in_joined_redactions(
        per_argument, values, redacted=command_line
    )
    arguments = [
        REDACTED if hidden else text
        for text, hidden in zip(per_argument[1:], crossing[1:])
    ]
    return command_line, arguments


def values_hook_failure_line(class_name: str, failure: str, argument_count: int) -> str:
    """The warning for a scan whose values hook gave no usable answer.

    Nothing can be redacted then, so the records hold only the command's name;
    the line says so without naming any argument.
    """
    return (
        f"{class_name}: the values hook {failure}, so the recorded command "
        f"line holds only the command name and {max(argument_count, 0)} "
        "argument(s) were not recorded."
    )


def plugin_missing_dependency_reason(
    plugin_instance: Any,
    values: Iterable[str] = (),
    *,
    when_it_raises: str = "recording the generic reason",
) -> Optional[str]:
    """What the plugin's own ``missing_dependency_reason()`` says, or None.

    The one reader of that hook: the scan's MISSING row
    (``scan_phase._missing_dependency_reason``), the executor's reason for a
    scan that found its dependencies unavailable
    (``scanner_executor._missing_reason_after_scan``) and ``ash dependencies
    install``'s check-refused line all ask it, so they quote the same text. A
    scanner plugin is not required to inherit ``ScannerPluginBase``, and a test
    double answers every method with a Mock, so only a non-empty string is a
    reason; a hook that raises gives none, and its exception is logged at
    DEBUG, with ``when_it_raises`` saying what the caller does instead.

    Returned as the plugin gave it: each caller redacts it with ``values`` and
    writes the home directory as ``~`` where the text leaves ash.log.
    """
    explain = getattr(plugin_instance, "missing_dependency_reason", None)
    if not callable(explain):
        return None
    try:
        reason = explain()
    except Exception as e:
        # error_text with the caller's environment values: the hook's
        # exception can name a configured value.
        ASH_LOGGER.debug(
            f"{type(plugin_instance).__name__}.missing_dependency_reason() "
            f"raised {type(e).__name__}: {error_text(e, values)}; "
            f"{when_it_raises}",
            extra=NO_MARKUP,
        )
        return None
    return reason if isinstance(reason, str) and reason else None


def plugin_explains_its_own_refusal(plugin_instance: Any, reason: str) -> bool:
    """Whether *reason*, the text ``missing_dependency_reason()`` gave, is the
    plugin's own words: its check recorded one (``dependency_unavailable_reason``,
    which a sandbox refusal also fills), or its hook gave text other than the
    base hook's generic answer.

    False for that generic answer (its command not found on PATH, or a check
    that failed without saying why), whether the plugin keeps
    ``ScannerPluginBase``'s hook or an override of it falls back to
    ``super()``: the text says whose words it is, not the class the method is
    defined on. A plugin that does not inherit ``ScannerPluginBase`` has no
    generic answer, so its hook's text is its own.
    """
    recorded = getattr(plugin_instance, "dependency_unavailable_reason", None)
    if isinstance(recorded, str) and recorded:
        return True
    if not isinstance(plugin_instance, ScannerPluginBase):
        return True
    try:
        generic = _generic_missing_dependency_reason(plugin_instance)
    except Exception:  # noqa: BLE001 -- the base hook's own answer raised too
        return True
    return reason != generic


def _generic_missing_dependency_reason(plugin: "ScannerPluginBase") -> str:
    """The base ``missing_dependency_reason()``'s answer for a scanner that
    recorded no reason: its command not found on PATH, or a check that failed
    without saying why. Generic: it names no cause the plugin knows, and
    :func:`plugin_explains_its_own_refusal` tells it apart by this text."""
    name = getattr(plugin.config, "name", None) or plugin.__class__.__name__
    if (
        isinstance(plugin.command, str)
        and plugin.command
        and find_executable(plugin.command) is None
    ):
        if getattr(plugin, "use_uv_tool", False):
            from automated_security_helper.utils.uv_tool_runner import find_uv_or_none

            if find_uv_or_none() is None:
                # The tool runs through uv, so its absence from PATH is not
                # the cause: uv itself is what is missing.
                return (
                    f"its tool {plugin.command} runs through uv, and uv was "
                    "not found; install uv or exclude "
                    f"{name} with --exclude-scanners"
                )
        searched = ", ".join(
            directory.as_posix() for directory in path_independent_dirs()
        )
        return (
            f"its tool {plugin.command} was not found on PATH"
            + (f" or in {searched}" if searched else "")
            + "; install it with `ash dependencies install` or exclude "
            f"{name} with --exclude-scanners"
        )
    return (
        f"its dependency check failed ({type(plugin).__name__}."
        "validate_plugin_dependencies() returned False); ash.log has the "
        "scanner's own message"
    )


class ScannerPluginConfigBase(PluginConfigBase):
    SECTION_SEGMENT: ClassVar[str] = "scanners"
    GENERIC_SECTION: ClassVar[bool] = True

    options: Annotated[ScannerOptionsBase, Field(description="Scanner options")] = (
        ScannerOptionsBase()
    )


T = TypeVar("T", bound=ScannerPluginConfigBase)


#: Marks a ``validate_plugin_dependencies`` that already runs the forced-binary
#: record read first, so ``__pydantic_init_subclass__`` never wraps one twice.
_FORCED_RECORD_PREFIX_MARK = "_ash_reads_forced_binary_record"


#: The methods that scan one target. Each gets a record of what reading the target's
#: report repaired, started when it is called and forgotten when it raises.
_SCAN_ENTRY_POINTS = ("scan", "scan_image")

#: Marks a scan method that already starts the target's record, so it is never
#: wrapped twice.
_TARGET_RECORD_MARK = "_ash_starts_the_target_record"


_ScanMethod = TypeVar("_ScanMethod", bound=Callable[..., Any])


def _with_a_record_for_the_target(method: _ScanMethod) -> _ScanMethod:
    """*method*, which scans one target, started with a fresh ingest record.

    One plugin instance scans source and then converted, so a record that carried
    over would report the previous target's repairs on a target that returned early
    (an empty tree, missing dependencies). A scan that raises leaves no record
    either: its report was refused or never built, so nothing it repaired changed a
    report that anyone holds. Done here once, for every override, in place of a
    reset copied into each scanner's own ``scan``.
    """
    if getattr(method, _TARGET_RECORD_MARK, False):
        return method

    @functools.wraps(method)
    def with_a_record_for_the_target(self, *args, **kwargs):
        self._start_ingest_record()
        try:
            return method(self, *args, **kwargs)
        except BaseException:
            self._start_ingest_record()
            raise

    setattr(with_a_record_for_the_target, _TARGET_RECORD_MARK, True)
    # Typed as the method it wraps, so an override is still checked against it.
    return cast(_ScanMethod, with_a_record_for_the_target)


class ScannerPluginBase(PluginBase, Generic[T]):
    """Base class for all scanner plugins.

    Plugin implementations
    """

    if TYPE_CHECKING:
        # The methods read the config as the scanner's own model: the declared
        # model validator gives a scanner a config of that model, and
        # ``model_post_init`` refuses a scanner built without one. None before
        # then, which is why a method reads it through ``_require_config``.
        config: T | None = None
    else:
        config: T | ScannerPluginConfigBase | None = None
    dependencies_satisfied: bool = False

    def _require_config(self) -> T:
        """The scanner's configuration, or a ``ScannerError`` naming the scanner
        when it has none.

        ``model_post_init`` refuses a scanner built without a configuration, so
        a scanner reaches a method without one only when its config was set to
        None afterwards.
        """
        config = self.config
        if config is None:
            raise ScannerError(
                f"{self.__class__.__name__} has no configuration",
                reason=FailureReason(
                    ReasonCode.CONSTRUCTION_FAILED, "it has no configuration"
                ),
            )
        return config

    #: Human-readable target coverage ("Terraform", "Python"), for the docs graphics.
    #: Supplements the by-stack prose of the coverage page; it never replaces it.
    covers: ClassVar[tuple[str, ...] | None] = None

    # The content database cache this scanner's scan was pointed at, set by the
    # scanner when it resolves one (grype, trivy-repo), and handed to the staleness
    # check by content_database_probe_context so the check reads what the scan read.
    _content_db_cache_dir: Optional[Path] = PrivateAttr(default=None)

    # True once a validate_plugin_dependencies of this instance answered True,
    # so validate_plugin_dependencies_once answers without re-probing; None
    # before then and after every False answer, which is re-validated (today's
    # behavior for a failing tool, so a transient probe failure at setup still
    # gets its per-target retry and a genuinely missing tool still fails
    # loudly, per target, with the _pre_scan warning).
    _dependencies_validated: Optional[bool] = PrivateAttr(default=None)

    dependency_unavailable_reason: Annotated[
        str | None,
        Field(
            description=(
                "Why this scanner cannot run, recorded during construction rather "
                "than raised from it. None when nothing blocks it."
            )
        ),
    ] = None
    """Why this scanner cannot run, discovered while it was being constructed.

    A FIELD RATHER THAN AN EXCEPTION, AND THAT IS THE WHOLE POINT. Construction
    runs ``_process_config_options`` from ``model_post_init``, so a subclass that
    raised there produced no instance. ``ScanPhase`` creates every scanner inside
    a ``try/except Exception`` and records one that did not construct as an ERROR
    row ("could not be constructed, so it did not run"), or as SKIPPED when the
    operator did not select it, so the scan is not mistaken for a complete one.
    That row says the scanner was reached and gave no result and carries no
    remediation: the instance is not in ``scanner_instances``, and both hooks the
    repository built for "cannot run here", ``validate_plugin_dependencies`` and
    ``unsupported_platform_reason``, are consulted only on entries in that list.
    So a scanner that raised at construction could never land as MISSING.

    Recording the reason instead keeps the instance, which is what lets the
    existing MISSING path do its job. It carries the remediation text, so the
    operator still gets the guidance the exception used to carry -- see
    ``GrepScannerBase._configure_offline_mode``, where the offline-cache verdict
    now lands.

    DISTINCT FROM ``unsupported_platform_reason``, which is a statement about the
    platform and resolves to SKIPPED because no install would help. This is
    "something this run needs is absent", which is MISSING: the operator is being
    told to fix something, and the completeness gate should fail until they do.
    """

    tool_type: ScannerToolType = ScannerToolType.UNKNOWN
    offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.UNKNOWN

    #: Whether this scanner needs nothing but Python: its tool is a Python package
    #: ASH runs through uv or imports. ``--python-only`` runs exactly the scanners for
    #: which ``is_python_only()`` is True. None, the default, derives the answer; see
    #: ``is_python_only``. Every scanner ASH ships states it.
    python_only: ClassVar[Optional[bool]] = None
    #: The ``skipped_reason`` for a target this scanner's ``scan()`` attempted none of.
    #: None, the default, asks ``nothing_to_scan_reason()``. A scanner whose hook is
    #: expensive (cfn-nag and cdk-nag parse every candidate in both trees) states the
    #: reason here instead: scan() has just looked at every candidate of that target.
    nothing_scanned_reason: ClassVar[Optional[str]] = None
    #: Whether this scanner's ``validate_plugin_dependencies`` can start its tool
    #: where a PATH lookup does not find it: the check runs a library in-process,
    #: or resolves the tool its own way. ``ash dependencies install`` asks the check
    #: only for a scanner that sets this True, and judges every other one by the
    #: PATH lookup (and a scanner run through ``uv tool run`` by uv's tool list).
    #: Leave it False when the check is the base class's PATH lookup: asking it
    #: again could only agree, or report a tool present that nothing can start.
    resolves_tool_off_path: ClassVar[bool] = False
    #: Whether the failure text and ``self.errors`` may carry the tool's stderr.
    #: Leave it True unless the stream can hold text from the scanned tree or an
    #: answer from a provider (a secrets scanner quoting an ignore file, a tool
    #: that echoes what it found). When False, ``_process_command_response`` drops
    #: the ``stderr`` key before the base class folds the response, and
    #: ``_describe_scan_failure`` names the stderr log and does not quote it. The
    #: stream stays in the log file either way.
    quote_tool_stderr: ClassVar[bool] = True
    #: The tool's name in the unquoted failure text (``quote_tool_stderr`` False).
    #: None reads the plugin config's name, then "its tool".
    unquoted_failure_tool_name: ClassVar[Optional[str]] = None
    #: Option keys ``_operator_gated`` has already warned about, so each refusal is
    #: logged once per scanner instance.
    _operator_refusals_logged: Set[str] = PrivateAttr(default_factory=set)
    #: The same reason for the target scan() just looked at, when it differs from the
    #: class's: cfn-nag and cdk-nag set it when they passed over a candidate they could
    #: not parse, and reset it at the top of each scan(). Read before the class value.
    _nothing_scanned_reason: Optional[str] = PrivateAttr(default=None)
    #: The ignore paths of the image scan this scanner is running, set by
    #: ``scan_image`` (and by a scanner that overrides it) and read by the
    #: image argv resolution (``_image_exclude_globs``). Empty for any other scan.
    _image_ignore_paths: List[Any] = PrivateAttr(default_factory=list)
    #: What this scanner scans, as fnmatch globs over source-relative POSIX paths
    #: and base names, read only under ``--mode precommit --staged`` and only by
    #: scanners that run through the template ``scan()``. With a staged scope in
    #: the context, a source scan whose staged files match none of these is
    #: skipped with a log line instead of running the tool. None, the default,
    #: means "this scanner reads any file": it is never pattern-skipped. Scanners
    #: that enumerate their own files from the run's scan set (detect-secrets,
    #: cdk-nag, cfn-nag, npm-audit) need none of this: the recorded scan set is
    #: already the staged files, and their own nothing-to-scan channels fire.
    staged_scope_patterns: ClassVar[Optional[Tuple[str, ...]]] = None
    #: How the staged files are handed to the tool in place of the directory
    #: target, for a tool that takes file targets. ``"positional"`` appends each
    #: file where the directory went (bandit); ``"per-file-flag"`` appends
    #: ``staged_target_flag`` before each file (checkov's ``--file``). None, the
    #: default, keeps the directory target: the tool scans the whole tree even
    #: under --staged, and only the pattern skip above applies.
    staged_target_style: ClassVar[Optional[str]] = None
    #: The flag ``"per-file-flag"`` repeats before each staged file.
    staged_target_flag: ClassVar[str] = "--file"
    #: This source scan's staged file targets, absolute, set by ``scan()`` when a
    #: staged scope is active and ``staged_target_style`` is declared; consumed by
    #: ``_resolve_arguments`` in place of the directory target. Reset per scan().
    _staged_scan_files: Optional[List[Path]] = PrivateAttr(default=None)

    #: True while ``scan_image`` runs the tool and grades its results. The
    #: post-processing hooks read it to leave in-image paths as the tool wrote
    #: them and to skip host-tree work (lockfile joins, source-dir URI strips)
    #: that only a filesystem target has. ``scan()`` resets it with the other
    #: per-target state, so an aborted image scan cannot leak it into a later
    #: filesystem target.
    _image_scan_in_progress: bool = PrivateAttr(default=False)

    #: The container engine ``scan_image`` detected for the current image
    #: target, so the skip decision and the argv build read ONE answer: each
    #: detecting on its own could disagree (a socket appearing or vanishing
    #: between the two reads) and send a ref to an engine the skip never saw.
    _image_engine: Optional[Any] = PrivateAttr(default=None)
    #: The detected engine's local socket path, or None for a daemon DECLARED
    #: in the environment (a remote DOCKER_HOST / CONTAINER_HOST): stereoscope
    #: targets then stay schemeless so the tool's own source fallback still
    #: reaches the registry when the declaration is stale.
    _image_engine_socket: Optional[str] = PrivateAttr(default=None)
    #: Whether staged files matched this scanner and the run's scan set then left
    #: every one of them out; the skip's reason says so instead of "no staged
    #: file matches". Reset per scan().
    _staged_all_filtered: bool = PrivateAttr(default=False)
    #: Files this scanner asked ASH to own (``_neutral_tool_file``), by path, with
    #: the text each holds. Written when the arguments are resolved.
    _neutral_files: Dict[str, str] = PrivateAttr(default_factory=dict)
    #: How the target's run was launched, for the refused-exit-code record:
    #: the arm (``launch_arm``: "uv-tool" or "direct") and the program the
    #: spawn layer resolved (``resolved_program``, the spawned argv's first
    #: element), as the run's response carried them. Written beside the exit
    #: code (``_record_target_exit_code``), None when the response said
    #: neither (a test double, an override that builds its own response).
    _scan_launch: Optional[Tuple[Optional[str], Optional[str]]] = PrivateAttr(
        default=None
    )
    #: What reading this target's report changed (parts of it repaired so the
    #: model could hold it). Started again by ``scan()`` and ``scan_image()``,
    #: and by a scanner that reads its output in its own ``scan()``; read through
    #: :attr:`output_ingest_record`. Holds no value from the report.
    _ingest_record: IngestRecord = PrivateAttr(default_factory=IngestRecord)

    # --- Suppression-scope hooks (utils/suppression_scope_registry.py) ---
    # A suppression's scope.engines block for this scanner is opaque to ASH's
    # core; these three hooks are how the scanner owns it. Classmethods,
    # because they are consulted where no plugin instance exists (the config
    # checks and the suppression matcher), and a block's meaning cannot depend
    # on instance state anyway: the same entry must suppress the same finding
    # on every run. A plugin that implements them registers itself with
    # register_suppression_scope_engine when its module loads. The defaults
    # are "not supported": every block is refused at validation and matches
    # nothing, the fail-closed direction.

    @classmethod
    def validate_suppression_scope(cls, block: Dict[str, Any]) -> List[str]:
        """Problems with a scope.engines block addressed to this scanner.

        An empty list accepts the block. The default refuses it whole: a
        scanner that never registered cannot be scoped to, and saying so at
        config time beats a suppression that silently never applies.
        """
        name = getattr(cls, "__name__", "this scanner")
        return [
            (
                f"{name} does not support engine-scoped suppressions; "
                "remove the block or upgrade the plugin."
            )
        ]

    @classmethod
    def suppression_scope_matches(
        cls, block: Dict[str, Any], finding: "FlatVulnerability"
    ) -> bool:
        """Whether this scanner's ``block`` covers ``finding``.

        Called only for findings this scanner produced, and only after the
        entry's other constraints matched. The default never matches.
        """
        return False

    @classmethod
    def split_rule_qualifier(cls, rule_id: str) -> Tuple[str, Optional[str]]:
        """``(base, qualifier)`` for a rule id this scanner mints.

        For an engine that appends a granular qualifier to its rule ids
        (cdk-nag's ``AwsSolutions-IAM5[Resource::...]``), the split lets a
        scoped entry's plain ``rule_id`` match the qualified finding without
        the author hand-writing a bracket-escaped glob. The default is no
        split.
        """
        return rule_id, None

    command: Annotated[
        str | None,
        Field(
            description="The command to invoke the scanner, typically the binary or path to a script"
        ),
    ] = None
    subcommands: Annotated[
        List[str],
        Field(
            description="Subcommands to include when invoking the scanner, e.g. ['scan'] is needed as the subcommand for 'semgrep' as Semgrep supports multiple subcommands, but we are specifically interested in running a scan."
        ),
    ] = []
    args: Annotated[
        ToolArgs,
        Field(
            description="Specialized arguments to pass to the scanner command. Includes an `extra_args` field which accepts a dictionary of arbitrary arguments to pass to the scanner. These are not configurable at scan time."
        ),
    ] = ToolArgs()

    results_file: Annotated[
        Path | None,
        Field(
            description="The path to the results file, if any. This is set by the scanner plugin after the scan is complete."
        ),
    ] = None

    use_uv_tool: Annotated[
        bool,
        Field(
            description="Flag to indicate whether this scanner should use UV tool execution instead of direct command execution"
        ),
    ] = False

    uv_tool_install_commands: Annotated[
        List[str],
        Field(
            description="List of UV tool install commands to execute for this scanner"
        ),
    ] = []

    @field_validator("config", mode="wrap")
    @classmethod
    def _config_is_validated_by_the_declared_model(
        cls, value: Any, handler: ValidatorFunctionWrapHandler, info: ValidationInfo
    ) -> Any:
        """A scanner that declares a config model is configured by that model.

        A section it refuses, such as an opengrep ``sha256`` that is not a
        digest, is a ValidationError, which ``ScanPhase`` records as that
        scanner's ERROR, naming the option, before it goes on with the others.
        The declared model validates under the validation context the field was
        given. See ``plugin_config.config_validated_by_declared_model``.
        """
        return config_validated_by_declared_model(
            cls, ScannerPluginConfigBase, value, handler, info
        )

    def tool_type_tag(self) -> str:
        """The ``tool_type::<TYPE>`` tag a scanner puts on its results.

        Written from the member's value: ``f"{member}"`` is the value on Python
        3.10 and 3.11 and ``ClassName.MEMBER`` on 3.12, and the tag is a wire
        spelling that readers (``utils/scanner_tool_types``) normalize from.
        """
        tool_type = self.tool_type or ScannerToolType.UNKNOWN
        return f"tool_type::{getattr(tool_type, 'value', tool_type)}"

    def model_post_init(self, context):
        if self.config is None:
            raise ScannerError(
                f"Unable to initialize {self.__class__.__name__}! Configuration is empty.",
                reason=FailureReason(
                    ReasonCode.CONSTRUCTION_FAILED,
                    "it could not be constructed because its configuration is empty",
                ),
            )

        # Use context if provided, otherwise fall back to instance attributes
        if self.context is None:
            raise ScannerError(
                f"No context provided for {self.__class__.__name__}!",
                reason=FailureReason(ReasonCode.NO_PLUGIN_CONTEXT),
            )
        ASH_LOGGER.trace(f"Using provided context for {self.__class__.__name__}")

        # Set up results directory based on output directory. It is named for the
        # config, so a config without a name cannot place it.
        name = self.config.name
        if name is None:
            raise ScannerError(
                f"Unable to initialize {self.__class__.__name__}! Its configuration has no name.",
                reason=FailureReason(
                    ReasonCode.CONSTRUCTION_FAILED,
                    "it could not be constructed because its configuration has no name",
                ),
            )
        self.results_dir = self.context.output_dir.joinpath("scanners").joinpath(name)

        self._process_config_options()

        ASH_LOGGER.trace(
            f"Scanner {self.config.name} initialized with source_dir={self.context.source_dir}, output_dir={self.context.output_dir}"
        )
        return super().model_post_init(context)

    def _scanner_offline(self) -> bool:
        """Whether this scanner runs offline, resolved at the moment it is asked.

        Precedence, highest first:

        1. ASH's offline mode -- ``--offline`` (which sets ``ASH_OFFLINE`` before any
           scanner is built), ``ASH_OFFLINE`` in the environment, or an image built
           with ``--offline``. It applies to every scanner and cannot be switched off
           for one of them.
        2. The scanner's own ``options.offline: true``, which forces that scanner
           offline while the rest of the run stays online.

        ``options.offline: false``, the default, means "follow ASH". It does not
        re-enable the network under ``--offline``: ``ash config init`` and the
        documented examples write ``offline: false`` for every scanner that has the
        option, so letting it win would put those configurations online during an
        air-gapped run.

        Why the global mode is read here and not baked into the option: the option
        used to default to ``is_offline_mode()``, evaluated when the config object
        was built. ``ScannerConfigSegment`` builds its default scanner configs when
        ``ash_config`` is imported, which in local mode is before ``--offline`` sets
        ``ASH_OFFLINE``, so ``ash scan --offline`` left checkov, grype, syft and the
        rest with ``offline=False`` and they went to the network. Config round-trips
        through ``model_dump`` and ``model_validate`` carry that stale value forward,
        so the only reliable reading is one taken when the scanner uses it.
        """
        from automated_security_helper.core.constants import is_offline_mode

        if is_offline_mode():
            return True
        options = getattr(self.config, "options", None)
        return getattr(options, "offline", False) is True

    def unsupported_platform_reason(self) -> str | None:
        """Why this scanner cannot run on the current platform, or None if it can.

        A DIFFERENT QUESTION FROM ``validate_plugin_dependencies``, AND THE WHOLE POINT
        OF SEPARATING THEM. That method answers "is the tool available here", and it
        answers it with one boolean -- so a scanner that returned False because its
        platform is not supported was indistinguishable from one whose dependencies were
        genuinely absent. ScanPhase classified both as MISSING, and MISSING means "this
        scanner was supposed to run and did not", which fails the completeness gate.

        The measured case is semgrep on Windows. It publishes no Windows build, said so
        in its own log line ("Semgrep is not supported on Windows and will be skipped"),
        and was then recorded MISSING -- while its installer status was INSTALLED with a
        real path, so nothing was actually unprovisioned. Every Windows leg would have
        failed the completeness gate for a scanner that is permanently and deliberately
        absent there.

        A scanner overriding this is stating a fact about the PLATFORM, not about this
        host's installation. Return a reason only when no amount of installing would
        help; a tool that is merely not installed yet belongs in
        ``validate_plugin_dependencies``, where MISSING is the correct verdict and the
        remediation is to install it.

        The return is a plain string so the reason reaches the report and the log rather
        than being reconstructed from a boolean at the call site.
        """
        return None

    def _setting_names(self, config: Any) -> str:
        """Which settings ``config``, this scanner's section, holds, never their
        values, for the debug lines: a value can be one the config file read from
        the environment, or a credential (``config/environment_record.py``)."""
        from automated_security_helper.config.environment_record import (
            setting_names,
        )

        ash_config = getattr(self.context, "config", None)
        return setting_names(
            config,
            getattr(ash_config, "_environment_references", ()) or (),
            at=("scanners", str(getattr(self.config, "name", "") or "")),
        )

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        """Make the ``--binary-path`` record read a prefix of EVERY dependency check.

        ``ash dependencies install --binary-path <scanner>=<path>`` records the
        forced path "for dependency validation", and the docs promise the scanners'
        dependency validation resolves the scanner to the forced path before any
        PATH or uv lookup. The read used to live only in the base
        ``validate_plugin_dependencies``, so every scanner that overrides without
        chaining (checkov, bandit, cfn-lint, zizmor, cfn-guard, actionlint, the
        grep family, guarddog, npm-audit, ...) never reached it. Adding the read to
        each override is the shape this repository has already paid for
        (``GrepScannerBase._validate_tool_dependencies``: "would work today and
        break on the third scanner"), and adding it to the call sites leaks the
        same way -- the method is called from the scan phase, the engine phase, the
        inventory, the installer and the workspace report. So the prefix is affixed
        here, where every subclass passes exactly once: an override defined by the
        class being created is wrapped so ``_forced_binary_satisfies`` runs first,
        and an inherited or already-wrapped method is left alone. What the force
        may not outvote is expressed in ``_forced_binary_satisfies`` and the
        ``_forced_binary_precluded_reason`` hook, never by skipping the wrap.
        """
        super().__pydantic_init_subclass__(**kwargs)
        # Every override of the two scan entry points gets its own ingest record
        # for the target, the same way (see _with_a_record_for_the_target).
        for entry_point in _SCAN_ENTRY_POINTS:
            scanning = cls.__dict__.get(entry_point)
            if scanning is not None and callable(scanning):
                setattr(cls, entry_point, _with_a_record_for_the_target(scanning))
        override = cls.__dict__.get("validate_plugin_dependencies")
        if override is None or not callable(override):
            return
        if getattr(override, _FORCED_RECORD_PREFIX_MARK, False):
            return

        @functools.wraps(override)
        def validate_with_forced_record(self, *args, **kw):
            if self._forced_binary_satisfies():
                return True
            return override(self, *args, **kw)

        setattr(validate_with_forced_record, _FORCED_RECORD_PREFIX_MARK, True)
        # Replaced on the class being created, as the mark above is set: the
        # wrapper is the subclass's own method from here on.
        setattr(cls, "validate_plugin_dependencies", validate_with_forced_record)

    def _forced_binary_precluded_reason(self) -> Optional[str]:
        """Why a recorded ``--binary-path`` force cannot satisfy this scanner, or None.

        The force answers one question: where the scanner's own binary is. A
        scanner whose dependency check also answers a different question gives
        that question's refusal here, so the record never outvotes it: npm-audit
        refuses to run offline (npm prints a clean audit offline, so a bypass is a
        silent false clean), snyk-code refuses offline, trivy needs its offline
        vulnerability database, cfn-guard its rules files, actionlint its
        configured integrations -- and cdk-nag, detect-secrets and mcp-config run
        Python libraries rather than one binary, so for them a forced path can
        satisfy nothing and the reason is constant.

        Consulted by ``_forced_binary_satisfies`` only; returning a reason does
        not record it and does not fail validation, it only sends the check down
        the scanner's own route. The default is None: for a scanner whose
        dependency is its binary's presence, the operator's force is the answer.
        A scanner that adds a semantic gate to its override must mirror it here,
        or the force bypasses the gate.
        """
        return None

    def _forced_binary_satisfies(self) -> bool:
        """Whether the recorded ``--binary-path`` force satisfies validation now.

        True only when no construction-time refusal is recorded
        (``dependency_unavailable_reason`` is consulted first, as the base check
        consults it: a force is a binary-presence answer and must not outvote an
        offline-mode or sandbox verdict), nothing precludes the force
        (``_forced_binary_precluded_reason``), and the record still holds: the
        file is re-checked and re-hashed on every read
        (``recorded_forced_binary``), never executed. The record is looked up
        under the name the installer wrote it under: the config's name, or the
        class name when the config carries none, exactly as
        ``ash dependencies install`` keys it.
        """
        if self.dependency_unavailable_reason:
            return False
        precluded = self._forced_binary_precluded_reason()
        name = str(getattr(self.config, "name", "") or "") or type(self).__name__
        if precluded:
            ASH_LOGGER.debug(
                f"{name}: a forced --binary-path record cannot satisfy this "
                f"scanner: {precluded}"
            )
            return False
        from automated_security_helper.utils.install_providers import (
            recorded_forced_binary,
        )

        forced = recorded_forced_binary(name)
        if forced is None:
            return False
        ASH_LOGGER.debug(
            f"{name}: satisfied by the forced binary recorded by "
            f"--binary-path at {forced.path}"
        )
        return True

    def validate_plugin_dependencies(self) -> bool:
        """Check whether the scanner's command is available on PATH.

        Subclasses with more complex requirements (UV tool management,
        version checks, non-standard binaries) should override this.

        ``dependency_unavailable_reason`` is consulted first so a construction-time
        verdict is not silently outvoted by a PATH probe: a grep-family scanner in
        offline mode with no rule cache has its binary on PATH and would otherwise
        answer True, run, and report an offline scan against online defaults.

        A subclass that chains to this method gets that check for free. One that
        overrides without chaining does NOT, and nothing outside the scanner plugins
        restores it: the field is read only here and in the plugin modules, never by
        the phases. ``ScanPhase`` reads the sibling ``unsupported_platform_reason``,
        which is a different question, so this method's return value is the only
        route a recorded reason has to the decision. ``missing_dependency_reason``
        reads the field too, but only to word the MISSING row once this method has
        returned False; it never makes a scanner MISSING.

        For the grep family the gap is closed at the other end instead.
        ``GrepScannerBase`` declares this method final and pushes customisation into
        ``_validate_tool_dependencies``, and ``_execute_scan`` raises
        ``ScannerError`` on a recorded reason -- so a scanner of that family which
        reached execution anyway fails closed rather than reporting an offline scan
        against online defaults. A scanner outside that family which overrides this
        method without chaining has neither guard.
        """
        if self.dependency_unavailable_reason:
            return False
        # A binary the operator forced with `ash dependencies install
        # --binary-path <scanner>=<path>` satisfies the dependency first: the
        # record is what that flag's "recorded for dependency validation"
        # promises, judged afresh by a file check and the recorded SHA-256
        # (the file is read, never executed). No record, or one whose file went
        # stale, falls through to the PATH probe unchanged. Overriding scanners
        # get the same read as a prefix: ``__pydantic_init_subclass__`` wraps
        # every override of this method with ``_forced_binary_satisfies``, so
        # the check here serves only the instances that run the base method.
        if self._forced_binary_satisfies():
            return True
        if not self.command:
            # No tool to look for: nothing can be found, and an empty name is
            # never handed to the lookup.
            return False
        found = find_executable(tool_name(self))
        if found is None:
            # A copy inside the scanned tree was refused: say so in the MISSING row,
            # with the path and how to allow it, rather than "not installed".
            refusal = in_tree_refusal(self.command)
            if refusal is not None:
                self.dependency_unavailable_reason = refusal
        return found is not None

    def is_python_only(self) -> bool:
        """Whether this scanner needs nothing but Python; see ``python_only``.

        The class's ``python_only`` when it states one. Otherwise True only when the
        scanner runs its tool through uv and the install-based check of
        ``PluginBase.is_python_only`` holds. That base check alone answered True for
        any scanner that declared no dependencies, so a scanner that runs a native
        tool and said nothing about it counted as Python-only: snyk-code, ferret-scan
        and cdk-nag (which needs Node.js) all ran under ``--python-only``. A scanner
        whose tool is not run through uv has to say it is Python-only.
        """
        declared = type(self).python_only
        if declared is not None:
            return declared
        return bool(self.use_uv_tool) and super().is_python_only()

    def nothing_to_scan_reason(self) -> str | None:
        """Why this scanner has nothing to scan in this run, or None.

        For a scanner that picks its own input out of the scan set -- cdk-nag and
        cfn-nag their CloudFormation templates, npm-audit its lockfiles -- and can
        do that without its tool. ``ScanPhase`` asks this when the dependency check
        has failed: a reason makes the scanner SKIPPED instead of MISSING, because
        an absent tool cost this scan nothing. The executor also asks it for the
        reason of a scanner that ran and evaluated no target.

        Return a reason only from the same selection ``scan()`` makes, over both
        the source tree and the converted tree, and only when it selects nothing.
        A reason returned for a tree that does hold input would hide a MISSING
        scanner from the completeness gate. None, the default, means "cannot tell",
        and keeps MISSING.
        """
        return None

    def missing_dependency_reason(self) -> str:
        """Why ``validate_plugin_dependencies`` said no, for the MISSING row.

        Asked only after the check returned False, and only to explain it: what this
        returns never decides whether the scanner runs. A scanner whose check fails
        for a reason other than its command being absent (cdk-nag needs node and the
        CDK packages, not its ``python`` command) overrides this to name it.

        In order: the reason the scanner recorded in
        ``dependency_unavailable_reason``, then its command not being found, then a
        message that the check failed without saying why.
        """
        if (
            isinstance(self.dependency_unavailable_reason, str)
            and self.dependency_unavailable_reason
        ):
            return self.dependency_unavailable_reason
        return _generic_missing_dependency_reason(self)

    def content_databases_in_use(self) -> list:
        """The declared content databases this scanner's last scan read.

        Defaults to every entry in ``utils/content_databases.py`` that this scanner's config
        name reads: the entry's ``scanner``, or one of its ``also_read_by``. A scanner that reads its database only in some modes -- the
        semgrep and opengrep offline rulesets -- overrides this to say so. The executor
        holds each one to its declared age bound after the scan; see
        ``utils/content_db_staleness.py``.
        """
        from automated_security_helper.utils.content_databases import CONTENT_DATABASES

        name = str(getattr(self.config, "name", "") or "")
        return [entry for entry in CONTENT_DATABASES if name in entry.readers]

    def content_database_probe_context(self):
        """How to read this scanner's database, as its scan did.

        Its binary; the env its scan ran with (the scanner's own ``extra_env`` over
        the process environment); the cache directory its scan was pointed at, when
        it recorded one; and a working directory outside the scanned tree
        (``path_trust.cwd_outside_scanned_tree``), so the probe reads no config file
        the scanned repository wrote. See "What the probes read" in
        ``utils/content_db_staleness.py``.
        """
        from automated_security_helper.config.path_trust import (
            cwd_outside_scanned_tree,
        )
        from automated_security_helper.utils.content_db_staleness import (
            ProbeContext,
            probe_env,
        )

        # _values_to_redact is an overridable hook that can raise, and this
        # builder deliberately lets it: the one caller (content_db_staleness
        # .assess_scanner, which never raises) catches anything raised
        # here and records an unmeasurable verdict for each declared
        # database, so no probe runs and no probe text is shown. Guarding
        # here with ``values=()`` would be worse -- the probe would run and
        # its excerpts would print unredacted. A hook that gave no usable
        # answer is refused the same way as one that raised.
        read = guarded_values_read(self)
        if read.values is None:
            raise RuntimeError(f"the plugin's values hook {read.failure()}")
        cache = self._content_db_cache_dir
        # Checked here rather than through ``_require_context``: the builder reads
        # only the attributes named in this method, so it also runs on an object
        # that carries those and is not a plugin.
        context = self.context
        if context is None:
            raise ScannerError(
                f"No context provided for {self.__class__.__name__}!",
                reason=FailureReason(ReasonCode.NO_PLUGIN_CONTEXT),
            )
        cwd = cwd_outside_scanned_tree(
            context.source_dir,
            results_dir=self.results_dir or context.output_dir,
            source_dir=context.source_dir,
            config=getattr(context, "config", None),
        )
        return ProbeContext(
            env=probe_env(getattr(self, "extra_env", None)),
            executable=find_executable(self.command) if self.command else None,
            cache_dir=cache.as_posix() if cache is not None else None,
            cwd=cwd.as_posix(),
            values=read.values,
        )

    def _process_config_options(self) -> None:
        """By default, returns False to indicate that the scanner did not perform any
        configuration option processing.

        Override this method if you need to process custom options before
        arguments are resolved!

        This method is called at the start of `self._resolve_arguments(target)` before
        `self.args.extra_args` is processed. Use this method to populate additional
        argument key/value pairs where needed.
        """

    def _neutral_tool_file(self, name: str, content: str) -> str:
        """The path of a file ASH owns, to hand a tool in place of one it would
        discover from the scanned tree.

        A tool run from the source directory reads its own config file by name
        from there when it is given none (``.syft.yaml``, ``.grype.yaml``,
        ``.bandit``), so a scan that refuses the configured file and passes
        nothing leaves the choice to the repository. The file lives in the
        results directory and sets nothing. The path is returned now and the
        file is written when the arguments are resolved, so building a scanner
        writes nothing.
        """
        path = (self._require_results_dir().absolute() / name).as_posix()
        self._neutral_files[path] = content
        return path

    def _write_neutral_files(self) -> None:
        """Write the files ``_neutral_tool_file`` named."""
        from automated_security_helper.utils.sandbox.fs_guard import open_for_write

        for path, content in self._neutral_files.items():
            written = Path(path)
            written.parent.mkdir(parents=True, exist_ok=True)
            with open_for_write(written) as handle:
                handle.write(content)

    def _staged_scope_paths(
        self, target: str | Path, target_type: TargetType
    ) -> Optional[List[Path]]:
        """The staged files this scanner would scan under ``target``, or None.

        None means no staged scope applies here: the context carries none
        (every run but ``--mode precommit --staged``), or the target is the
        converted tree, whose files were produced from staged inputs already
        (the converters read the run's restricted scan set), or this scanner
        declares neither ``staged_scope_patterns`` nor ``staged_target_style``,
        so the scope has nothing to decide for it.

        A staged name whose working-tree file is gone (staged, then deleted on
        disk) is left out: there is nothing to hand the tool. The paths are
        absolute, under ``target``, so the tool reports them as it reports a
        directory scan's and every suppression and ignore path resolves as in a
        whole-repository run.
        """
        if target_type != TargetType.SOURCE:
            return None
        if self.staged_scope_patterns is None and self.staged_target_style is None:
            return None
        staged = getattr(self.context, "staged_files", None)
        if staged is None:
            return None
        from automated_security_helper.utils.staged_files import (
            matching_staged_files,
        )

        root = Path(target)
        paths: List[Path] = []
        for relative in matching_staged_files(staged, self.staged_scope_patterns):
            candidate = root.joinpath(*PurePosixPath(relative).parts)
            if candidate.is_symlink():
                # The whole-tree walk leaves links out of the scan set (a link
                # whose target leaves the tree is links_not_scanned), and
                # is_file() follows them, so a staged link must never become a
                # file target that reads whatever it points at.
                ASH_LOGGER.debug(
                    f"Leaving the staged link {relative} out of the file "
                    "targets, as the scan set leaves links out."
                )
                continue
            if candidate.is_file():
                paths.append(candidate)
        if not paths:
            return paths
        kept = self._staged_targets_in_scan_set(paths, root)
        if not kept:
            # Distinct from "no staged file matches": files DID match, and the
            # run's scan set left every one out. scan() words the skip with
            # this, so a filter defect could never hide behind the
            # nothing-matches reason.
            self._staged_all_filtered = True
        return kept

    def staged_nothing_to_scan_reason(self) -> Optional[str]:
        """Why this scanner decidably has nothing to scan under ``--staged``, or None.

        Asked by ``ScanPhase`` BEFORE this scanner's dependency check, so a
        scanner whose skip is already decided does not pay for its version
        probes (or get graded MISSING for a tool it was never going to start).
        The answer must therefore be decidable from the staged list alone:

        * the context carries a non-empty staged scope (every run but
          ``--mode precommit --staged``, and a run with nothing staged, answers
          None and keeps today's path);
        * this scanner declares ``staged_scope_patterns`` -- the same selection
          its ``scan()`` skips the source target on -- and no staged file
          matches them. A scanner that declares none reads any file, so nothing
          is decidable for it;
        * the converted tree holds no file. The converted target is scanned
          whole, outside the staged scope (``_staged_scope_paths`` returns None
          for it), so any converter output at all means this scanner may still
          have input and nothing is decidable. The convert phase has run by the
          time this is asked, so the tree's contents are a fact, not a
          prediction.

        The reason is worded as ``scan()`` words the same skip, so the row
        reads the same whether the decision was made before setup or after it.
        None means "cannot tell": the dependency check and ``scan()`` proceed
        exactly as today.
        """
        staged = getattr(self.context, "staged_files", None)
        if not staged:
            return None
        patterns = self.staged_scope_patterns
        if patterns is None:
            return None
        from automated_security_helper.utils.staged_files import (
            matching_staged_files,
            tree_holds_a_file,
        )

        if matching_staged_files(staged, patterns):
            return None
        if tree_holds_a_file(getattr(self.context, "work_dir", None)):
            return None
        return (
            f"{self.__class__.__name__} was skipped under --staged: "
            "no staged file matches what it scans"
        )

    def _staged_targets_in_scan_set(
        self, candidates: List[Path], root: Path
    ) -> List[Path]:
        """``candidates``, less what the run's scan set leaves out.

        The staged names come from git, and the run's recorded scan set is the
        filtered view of the tree: the repository's ignore files, the config's
        exclusions and the links that leave the tree are already applied to it,
        and every scanner that picks its own files reads it back. A file-target
        scanner has to honor the same filters, or a force-added gitignored file
        (or one under ``ignore_paths``) is handed straight to its tool while the
        docs say suppressions and ignores resolve as in a whole-tree run.

        A scan set that cannot be read leaves the candidates as they are (the
        symlink cut above still applied): over-scanning is the safe failure, and
        the findings in an ignored file are still dropped by the SARIF step.

        Membership compares ``Path.resolve()`` spellings on both sides, never
        ``abspath``: the scan set's entries are the source directory as the
        context spells it with each file's path below it, and the candidates are
        the engine's target with the staged name below it, so under a symlinked
        checkout path (the staged_files.py reader's own case) or another
        spelling of one directory an unresolved compare dropped every candidate
        and silently skipped the scanner.
        """
        from automated_security_helper.utils.scan_output_dirs import scan_set_of

        try:
            entries = scan_set_of(self.context)
        except Exception as exc:  # noqa: BLE001 - the filter must not fail the scan
            ASH_LOGGER.warning(
                f"Could not read the run's scan set to filter the staged file "
                f"targets of {self.__class__.__name__}: {exc}. The staged files "
                "are scanned as they are; findings the ignore paths cover are "
                "still dropped after the scan."
            )
            return candidates
        # ONE resolve of the source root, then a lexical rebase of each entry
        # onto it: the entries are the context's source directory as it spells
        # it with each file's path below (utils/scan_output_dirs.scan_set_of),
        # so os.path.relpath needs no filesystem. Resolving every entry instead
        # walked the filesystem once per scan-set file, per file-target scanner,
        # inside the hook that exists to make a one-file commit fast. Only the
        # few candidates are resolved for real, which is what absorbs a
        # symlinked spelling of the checkout path on either side.
        source_text = os.fspath(self._require_context().source_dir)
        resolved_source = Path(source_text).resolve()
        allowed = {
            (resolved_source / os.path.relpath(entry, source_text)).as_posix()
            for entry in entries
        }
        kept = []
        for candidate in candidates:
            try:
                resolved = Path(candidate).resolve()
            except (OSError, RuntimeError):
                # A symlink loop on the path: RuntimeError from Path.resolve()
                # on Python 3.12 and earlier, OSError on 3.13. Nothing
                # scannable sits at that name.
                continue
            if resolved.as_posix() in allowed:
                kept.append(candidate)
        left_out = len(candidates) - len(kept)
        if left_out:
            ASH_LOGGER.info(
                f"{self.__class__.__name__}: {left_out} staged file(s) are not "
                "in the scan set (ignored, excluded, or links) and are not "
                "scanned under --staged."
            )
        return kept

    #: The bounds past which the staged files are not put on the command line:
    #: a mass reformat or a vendored-dependency drop can stage thousands of
    #: files, and one argv has to carry them all (Windows bounds the whole line
    #: at about 32,767 characters; Linux bounds it too). Past either bound the
    #: scanner falls back to the directory target with a log line; the scan-set
    #: restriction still scopes every scanner that reads the scan set back.
    _STAGED_TARGET_MAX_FILES: ClassVar[int] = 500
    _STAGED_TARGET_MAX_ARGV_BYTES: ClassVar[int] = 24576

    def _staged_targets_fit(self, staged_targets: List[Path]) -> bool:
        """Whether ``staged_targets`` fit on one command line, with headroom."""
        if len(staged_targets) > self._STAGED_TARGET_MAX_FILES:
            return False
        flag_cost = (
            len(self.staged_target_flag) + 1
            if self.staged_target_style == "per-file-flag"
            else 1
        )
        argv_bytes = sum(
            len(Path(target).as_posix()) + flag_cost for target in staged_targets
        )
        return argv_bytes <= self._STAGED_TARGET_MAX_ARGV_BYTES

    def _staged_target_arguments(self, staged_targets: List[Path]) -> List[str]:
        """The argv segment that stands where the directory target went.

        An overridable hook for a scanner whose tool spells file targets some
        other way; every shipped scanner uses one of the two styles here
        (checkov's Terraform handling widens the TARGET LIST to same-directory
        sibling files in its ``_staged_scope_paths`` and keeps the plain
        per-file ``--file`` form).
        """
        if self.staged_target_style == "per-file-flag":
            arguments: List[str] = []
            for staged_file in staged_targets:
                arguments.extend(
                    [self.staged_target_flag, Path(staged_file).as_posix()]
                )
            return arguments
        return [Path(staged_file).as_posix() for staged_file in staged_targets]

    def _resolve_arguments(
        self, target: str | Path, results_file: str | Path | None = None
    ) -> List[str]:
        """Resolve any configured options into command line arguments.

        Args:
            target: Target to scan

        Returns:
            List[str]: Arguments to pass to scanner
        """

        # # Process configuration options to populate extra_args
        # self._process_config_options()
        self._write_neutral_files()

        args = [
            self.command,
            *self.subcommands,
            self.args.format_arg,
            self.args.format_arg_value,
        ]

        for tool_extra_arg in self.args.extra_args:
            if not _VALID_FLAG_KEY_PATTERN.match(tool_extra_arg.key):
                ASH_LOGGER.warning(
                    f"Skipping extra arg with invalid key: {tool_extra_arg.key!r}. "
                    "Keys must match pattern: -<letter> or --<letter>[alphanumeric_-]*"
                )
                continue
            # An extra arg's value may be a number or a bool (ToolExtraArg),
            # and a spawn takes text only: handed over as it was, the tool
            # "could not start". A number is spelled as text. A bool is the
            # switch's own state, not a word: True is the flag alone and False
            # leaves it out. Spelled as a word after the key, a store_true flag
            # would run ON for "false" and leave the word behind as a stray
            # positional, which bandit reads as a target. A tool whose flag
            # takes the word "true" or "false" is given that word as text.
            value = tool_extra_arg.value
            if value is False:
                continue
            args.append(tool_extra_arg.key)
            if value is True:
                value = None
            elif value is not None and not isinstance(value, str):
                value = str(value)
            args.append(value)

        staged_targets = self._staged_scan_files
        if staged_targets:
            # --mode precommit --staged, for a tool that takes file targets:
            # the staged files stand where the directory went, so the tool reads
            # N files instead of walking the tree. The paths are absolute under
            # the same scan root, so suppressions and the SARIF path handling
            # see the shapes a directory scan produces.
            args.extend(self._staged_target_arguments(staged_targets))
        else:
            args.extend(
                [
                    self.args.scan_path_arg,
                    Path(target).as_posix(),
                ]
            )
        args.extend(
            [
                self.args.output_arg,
                (
                    Path(results_file).as_posix()
                    if results_file is not None
                    else (
                        Path(self.results_file).as_posix()
                        if self.results_file is not None
                        else None
                    )
                ),
            ]
        )
        return [item for item in args if item is not None and str(item).strip() != ""]

    def validate_plugin_dependencies_once(self) -> bool:
        """The dependency verdict, from this instance's one satisfied validation.

        ``validate_plugin_dependencies`` runs once per instance and its True
        verdict is memoized: the scan phase's setup already validated each
        selected scanner (and, for a tool verified on PATH, decided the route
        it runs by -- ``use_uv_tool``), yet ``_pre_scan`` validated again per
        target, after ``start_time``, so the re-validation's probes landed in
        the scanner's measured duration and, for checkov, discarded the
        verified-PATH route (the consolidated resolver flipped the scan back
        through uv). A memoized answer re-runs nothing, so the setup decision
        stands and the per-target cost is a field read.

        A False verdict is NOT memoized: a scanner that failed validation at
        setup re-validates per target, as before, so a transient probe failure
        gets its retry and a genuinely missing tool still fails per target
        with the warning. ``dependencies_satisfied`` is set to the answer
        either way, as both callers set it from the un-memoized call.
        """
        verdict = self._dependencies_validated
        if verdict is None:
            verdict = bool(self.validate_plugin_dependencies())
            if verdict:
                self._dependencies_validated = True
        self.dependencies_satisfied = verdict
        return verdict

    def _reset_dependency_validation(self) -> None:
        """Forget this instance's dependency verdict and the route it decided.

        Called when the config is swapped for one that says something else: the
        config builds the requirement the check verifies (tool_version), so the
        memoized verdict and the verified-PATH record no longer answer for it.
        Dropping the record alone was not enough: the earlier decision had set
        ``use_uv_tool`` False, and a validation that starts there skips its
        ``if self.use_uv_tool`` selection branch and falls to the consolidated
        resolver, which pays the cold uv probe and flips the route -- the exact
        shape this unit removes -- so the flag goes back to the uv route the
        decision started from, and the next validation runs selection afresh.
        The version recorded for that copy goes with the route and the uv
        version probe is owed again, since the scan now runs through uv.
        """
        self._dependencies_validated = None
        if self._verified_pre_installed_executable is not None:
            self._verified_pre_installed_executable = None
            _restore_uv_route(self)

    def _apply_scan_config(self, config: Any) -> Any:
        """Swap *config* in as this scanner's config where it differs.

        A config that says what the current one already says is not swapped
        in: building it again from its dump makes every nested entry a new
        object (an entry that carries an identity the dump does not write got
        a new one on each scan) and drops the private state the first build
        recorded. Only a config that differs replaces it, and that resets the
        dependency verdict and the route it decided.

        Called by ``_pre_scan`` for a directory target, and by ``scan_image``
        BEFORE its skip decision: ``_image_not_scanned_reason`` reads
        ``options.offline`` (and the subclass shape hooks read their own
        options), so deciding the skip against the config being replaced
        could run the tool -- and its registry fetches -- for a caller whose
        config said offline.

        Returns *config* in its dump form (or None as given): ``_pre_scan``'s
        debug dump prints the GIVEN config through the as-written rewrite,
        which reads the dict dump -- handed the model, it printed the model
        repr, and an option read from the environment showed its value
        instead of the reference the config file wrote.
        """
        if config is None:
            return None
        if hasattr(config, "model_dump") and callable(config.model_dump):
            config = config.model_dump(by_alias=True)
        current = self._require_config()
        if config != current.model_dump(by_alias=True):
            self.config = current.__class__.model_validate(config)
            self._reset_dependency_validation()
        return config

    def _pre_scan(
        self,
        target: Path,
        target_type: TargetType,
        config: Optional[ScannerPluginConfigBase] = None,
        *args,
        **kwargs,
    ) -> bool:
        """Perform pre-scan setup.

        Args:
            target: Target to scan
            options: Optional scanner-specific options
        """
        self.start_time = datetime.now(timezone.utc)
        if self.results_dir is not None:
            self.results_dir.mkdir(parents=True, exist_ok=True)

        # The config swap FIRST, before the dependency check reads anything the
        # config decides (tool_version builds the requirement). It used to sit
        # after the check, which meant the current target was checked against
        # the verdict of the config it was replacing; with the verdict now
        # memoized, it would also have left the memo answering for the old
        # config on this very target. The local is the dump form from here on;
        # the debug dump below prints it through the as-written rewrite.
        config = self._apply_scan_config(config)

        # Honors the setup phase's validation of this instance (memoized above)
        # instead of re-probing per target: the probes ran after start_time, so
        # their cost read as scan time, and a re-run discarded a verified-PATH
        # route (checkov's measured shape).
        self.validate_plugin_dependencies_once()

        if not self.dependencies_satisfied:
            self._plugin_log(
                "Scanner is missing dependencies and will be skipped.",
                target_type=target_type,
                level=logging.WARNING,
                append_to_stream="stderr",
            )
            return False

        self._plugin_log(
            "Starting scan",
            target_type=target_type,
            level=logging.INFO,
        )
        self._plugin_log(
            f"self.config setting: {self._setting_names(self.config)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        # Redacted: the whole config is dumped, a configured option can come
        # from the environment, and under --debug the console shows DEBUG
        # lines (file logs stay at INFO; the console level is what rises).
        # Dumped as written first: a short number prints bare in a dump
        # (scan_timeout=67), which redaction leaves. The dumps and the work
        # behind them (model_dump, the as-written rewrite, the redaction) run
        # only when a DEBUG line would reach a handler (utils.log.delivers):
        # _pre_scan runs on every scan of every scanner. _plugin_log logs
        # through _log, which skips the logger's own level, so the question is
        # the handlers' levels -- the CLI's logger sits at TRACE with its file
        # handlers at INFO, and a DEBUG handler under an INFO logger still gets
        # the dumps.
        dumps_enabled = delivers(ASH_LOGGER, logging.DEBUG)
        dump_values: tuple = ()
        if dumps_enabled:
            # The ONE guarded read of the overridable values hook for the two
            # dumps (_values_to_redact's guarding rule): they are best-effort
            # DEBUG records, so a raising hook skips them -- never an empty
            # value set, which would print what the values would have hidden
            # -- and the scan itself goes on. An override that answers None,
            # or anything that is not a value set at all, is the same broken
            # answer as a raise: the normalizer reads such an answer as no
            # values, which is right for the redaction READS elsewhere but
            # here would be the license to print the dumps in clear, so the
            # gate takes the conservative arm instead. The read is
            # guarded_values: an empty value set means no values, a bare
            # string is one value, never its characters, and an iterable
            # that raises mid-iteration skips the dumps.
            guarded = guarded_values(self)
            if guarded is None:
                dumps_enabled = False
            else:
                dump_values = guarded
        if dumps_enabled:
            self._plugin_log(
                text_without_values(
                    f"self.config: {self._config_as_written(self._require_config().model_dump(by_alias=True))}",
                    dump_values,
                ),
                target_type=target_type,
                level=logging.DEBUG,
            )
        # The swap itself already happened, before the dependency check at the
        # top of this method; config is its dump form (or None) from there on.
        self._plugin_log(
            f"config setting: {self._setting_names(config)}",
            target_type=target_type,
            level=logging.DEBUG,
        )
        if dumps_enabled:
            self._plugin_log(
                text_without_values(
                    f"config: {self._config_as_written(config)}",
                    dump_values,
                ),
                target_type=target_type,
                level=logging.DEBUG,
            )

        if not Path(target).exists():
            # Text, not markup: the executor logs this and the scan prints it.
            raise ScannerError(
                f"({self._require_config().name or self.__class__.__name__} @ {target_type}) "
                f"Target {target} does not exist!",
                reason=FailureReason(ReasonCode.TARGET_MISSING),
            )

        # Ensure all required directories exist
        context = self._require_context()
        work_dir = self._require_work_dir()
        work_dir.mkdir(parents=True, exist_ok=True)
        if self.results_dir:
            self.results_dir.mkdir(parents=True, exist_ok=True)

        # Log the paths being used
        self._plugin_log(
            f"Using source_dir: {context.source_dir}",
            f"Using output_dir: {context.output_dir}",
            f"Using work_dir: {work_dir}",
            f"Using results_dir: {self.results_dir}",
            target_type=target_type,
            level=logging.DEBUG,
        )

        return True

    def _post_scan(
        self,
        target: Path,
        target_type: TargetType,
    ) -> None:
        """Perform pre-scan setup.

        Args:
            target: Target to scan
            options: Optional scanner-specific options
        """
        self.end_time = datetime.now(timezone.utc)
        if not self.start_time:
            self.start_time = self.end_time

        # ec_color = "bold green" if self.exit_code == 0 else "bold red"
        self._plugin_log(
            f"Scan completed in {(self.end_time - self.start_time).total_seconds()} seconds",
            # f"Scan completed in {(self.end_time - self.start_time).total_seconds()} seconds with an exit code of [{ec_color}]{self.exit_code}[/{ec_color}]",
            target_type=target_type,
            level=logging.INFO,
        )

    # Exit codes considered "successful". Grype uses {0, 2}; the default set
    # works for bandit/checkov/etc. Override on subclasses where the scanner
    # has a different convention.
    success_exit_codes: ClassVar[Set[int]] = {0, 1}

    def _exit_code_accepted(self, success_codes: Optional[Set[int]] = None) -> bool:
        """Whether ``self.exit_code`` says the tool ran to completion.

        ``SPAWN_FAILURE_RETURNCODE`` (127) never does, even for a scanner that
        lists it: it is what ASH reports for a command the OS could not start,
        and a tool that never ran found nothing.

        The rule is :meth:`_code_is_accepted`'s, the one the fold of several
        runs' codes ranks by too, so a scanner that changes it changes both.
        """
        return self._code_is_accepted(self.exit_code, success_codes)

    def _worse_exit_code(self, current: int | None, new: int) -> int:
        """The worse of two runs' exit codes, by this scanner's accepted set.

        The base keeps the larger code, which is right only while the accepted
        codes are the small ones: for a set such as grype's ``{0, 2}`` an error
        code of 1 from one run was hidden behind an accepted 2 from another,
        and the accumulated code then read as a completed scan. A code outside
        ``success_exit_codes`` (``SPAWN_FAILURE_RETURNCODE`` always is) ranks
        above an accepted one. Between two codes of the same rank, and for a
        signal death (a negative code), a missing code or a 0, the larger code
        is kept as ``worse_exit_code`` keeps it.
        """
        if current is None or current <= 0 or new <= 0:
            return worse_exit_code(current, new)
        accepted_now = self._code_is_accepted(current)
        accepted_new = self._code_is_accepted(new)
        if accepted_now == accepted_new:
            return worse_exit_code(current, new)
        return current if accepted_new else new

    def _code_is_accepted(
        self, code: Optional[int], success_codes: Optional[Set[int]] = None
    ) -> bool:
        """Whether *code* is one this scanner accepts: in *success_codes* (the
        class's ``success_exit_codes`` when none are given), and never the
        spawn-failure code. The one rule behind :meth:`_exit_code_accepted`, which
        applies it to the current code, and :meth:`_worse_exit_code`, which
        applies it to two."""
        if success_codes is None:
            success_codes = self.success_exit_codes
        if code == SPAWN_FAILURE_RETURNCODE:
            return False
        return code in success_codes

    def _sarif_execution_successful(self) -> bool:
        """SARIF ``executionSuccessful`` under the graded rule: the counter rule
        ``ScanResultsContainer.scan_succeeded`` states, with the recorded stop
        causes and the exit code added on top (the container holds counters
        only, so it reads neither; whenever it is False this is False too).
        A recorded failure or a
        recorded stop cause (``scan_kept_flag`` or ``scan_post_run_error``)
        means False whatever the attempt count; a run that attempted nothing
        and recorded no stop cause reports True whatever it skipped; one that
        attempted any is successful only when every attempted target was
        evaluated, so the flag cannot say success while the rendered status
        says ERROR about the same run. A run that recorded a code none of the
        scanner's accepted ones is unsuccessful too; one that recorded no
        aggregate code at all (per-target runs record theirs elsewhere) is
        judged by its counters alone -- and a run where nothing accepted ever
        ran shows up in those counters as failed targets.

        The counters are the per-scanner ``targets_attempted`` and
        ``targets_failed`` the status derivation reads; a scanner without
        them has made no claim, which reads as attempted-nothing here.

        The recorded causes are read before the exit-code band. A run a flag
        judged (``scan_kept_flag``: timed out, cancelled, rejected, signaled;
        ``scan_post_run_error``: output ASH could not record) carries the
        flag's own conventional code on ``exit_code`` -- recorded so the 0
        default cannot read as an accepted run -- and a scanner whose
        accepted band is wide would read that judged code back as the tool's
        own verdict: cfn_nag accepts any non-negative violation count, which
        admits every judged code. The flag is the judgment, so no band is
        consulted for it. A never-started run (``spawn_failed``) is covered
        by its code where the band refuses 127 (the base's accepted set,
        npm_audit's 0-31), and by the recorded spawn failure
        (``scan_spawn_failure``) where the band admits it: cfn_nag's count
        can be 127, so its override reads that marker before the code.
        """
        failed = getattr(self, "targets_failed", 0) or 0
        if failed:
            # Read first, as the container does: a recorded failure is
            # failure whatever the attempt count holds (None, 0 or more).
            return False
        if self._left_a_result_out():
            # A report with a result left out is not a complete run: the finding
            # it held was never graded, whatever the tool's own code says.
            return False
        if self.scan_kept_flag is not None or self.scan_post_run_error is not None:
            # Read before the attempt count: a scan stopped before it counted
            # a target has None or 0 attempted, and its recorded cause is
            # still the judgment (the status derivation reads the same flag).
            return False
        attempted = getattr(self, "targets_attempted", None)
        if not attempted:
            return True
        if attempted < 0:
            return False
        return self.exit_code is None or self._sarif_exit_code_accepted()

    def _left_a_result_out(self) -> bool:
        """Whether reading this target's report left a result out as unreadable.

        Read from :attr:`_ingest_record`, which describes the last target this
        instance scanned. A scanner that writes its own ``executionSuccessful``
        asks here too, so the flag and the row read the same record.
        """
        return bool(self._ingest_record.left_out)

    def _sarif_exit_code_accepted(self) -> bool:
        """Whether the aggregate code says the tool ran to completion, for
        the SARIF flag above. The base reads the scanner's accepted set
        (``_exit_code_accepted``). A scanner whose tool encodes its FINDINGS
        in the exit status -- cfn_nag's violation count, yarn audit's
        severity bitmask -- overrides this with the band its own exit-code
        judgment accepts, because such a code says nothing about completion
        that the target counters have not already graded, and reading it
        against a fixed set marked clean runs with findings unsuccessful.

        The band is only ever consulted for a code the tool returned: a run
        whose code is a flag's judgment never reaches it, because the caller
        reads the recorded cause first. A wide band can therefore stay wide
        without re-accepting a judged 124, 130 or 125 as the tool's own."""
        return self._exit_code_accepted()

    def _record_target_exit_code(self, response: Any) -> None:
        """Make ``exit_code`` the code of the run that scanned this target.

        ``_process_command_response`` folds each run's code into ``exit_code`` by the
        plugin's ranking (``_folded_exit_code``), and the sets are not ordered: with
        grype's ``{0, 2}`` a 1 left by one target would stay 1 beside the accepted 2
        of the next. A response without a code (a test double, the runner's own
        failure) leaves the value as it is. A negative code, a signal death, is
        recorded as the shell reports it (``exit_status``: 128 + N), which no
        accepted set admits.

        A flagged response without a code -- a timed-out run whose stop
        failed carries ``returncode: None`` because the tool never finished
        and may still be running, and a cancelled, rejected, post-run-failed
        or never-spawned run can carry none either -- keeps that ``None`` on
        the response: no printer may invent a code the tool never returned.
        The attribute, which is what judging code reads, records the flag's
        own conventional code so the 0 default cannot read as an accepted
        run. The flags are checked in the runner's own precedence order.

        The launch is recorded beside the code (``_scan_launch``): the arm
        that ran (uv-tool or direct) and the program the spawn layer resolved,
        read from the response's ``launch_arm`` and ``resolved_program``, so
        a refused exit code's message can name WHICH resolved file returned
        it. Recorded here, where every refusing caller already hands the
        response in, rather than threaded through new parameters.
        """
        code = response.get("returncode") if isinstance(response, dict) else None
        if not is_exit_code(code):
            # None, a bool or any other non-int is no code of the run's: a
            # flagged response still grades by its flag's own code, and an
            # unflagged one leaves the value as it is (a test double).
            code = flagged_returncode(response)
        if is_exit_code(code):
            self.exit_code = exit_status(code)
        # The launch beside the code, for the refused-exit-code record: the
        # arm _run_subprocess tagged and the program the spawn layer resolved.
        # Set for every response, None included, so a response that carries
        # neither (a test double, an override's own dict) never reads as the
        # previous target's launch.
        arm = response.get("launch_arm") if isinstance(response, dict) else None
        program = (
            response.get("resolved_program") if isinstance(response, dict) else None
        )
        arm = arm if isinstance(arm, str) and arm else None
        program = program if isinstance(program, str) and program else None
        self._scan_launch = (arm, program) if (arm or program) else None

    def _refuse_rejected_exit_code(self, results_file: Optional["Path"] = None) -> None:
        """Raise ScannerError when the tool's exit code is outside its success set.

        For the template and for a scanner that overrides ``scan()`` and runs one tool
        per target: call it after the run and before reading the results file. A
        tool that failed can still leave a results file -- semgrep writes SARIF that
        holds only error notifications when it cannot read its rules, and grype a
        zero-byte report when it cannot load its database -- and "found nothing"
        and "never scanned" read the same in it.

        The message names the code and, when the run's response carried them,
        the launch that produced it: the arm (uv-tool or direct) and the
        program the spawn layer resolved (``_launch_clause``). For a run that
        kept a flag the code is one ASH chose, so the message says ASH recorded
        it and does not say the tool exited with it, and for a tool ASH could not
        stop it names no code. With
        ``results_file``, for an override whose own
        handler does not describe the failure, it also carries the accepted set and
        the tool's stderr (``_describe_scan_failure``); the template's handler adds
        those itself.
        """
        if self._exit_code_accepted():
            return
        # A run that kept a flag carries a code ASH chose for it, not one the tool
        # returned: 130 for a cancel, 125 for a rejected result, 128 plus the
        # signal's number for a tool a signal ASH did not send ended, 124 for a
        # timeout. Saying the tool exited with it would name a code the tool never
        # produced. A tool ASH could not stop returned no code at all, since it may
        # still be running, so the message names none (_describe_scan_failure says
        # "no exit code" beside it).
        kept = self.scan_kept_flag
        kept_flag = kept[0] if kept is not None else ""
        ash_judged = {
            "cancelled": "was cancelled while its tool ran",
            "result_rejected": "returned a result ASH rejected",
            "signaled": "was ended by a signal ASH did not send",
            "timed_out": "timed out",
        }.get(kept_flag)
        if self.scan_could_not_stop is not None:
            message = (
                f"its run {ash_judged or 'could not be ended'}, so it is not a "
                "completed run and its results file is not graded"
            )
        else:
            if ash_judged is not None:
                origin = (
                    f"its run {ash_judged}, so ASH recorded exit code {self.exit_code}"
                )
            else:
                origin = (
                    f"its tool{self._launch_clause()} exited with code {self.exit_code}"
                )
            message = (
                f"{origin}, which this scanner does not accept as a completed run, "
                "so its results file is not graded"
            )
        # The reason the scan phase gives the same run: an explicit reason on the
        # error outranks the phase's own reading of the run's flag, so it says what
        # that reading would, and the code ASH chose for a flagged run is not the
        # cause the row should name.
        reason = self._rejected_run_reason(kept_flag)
        rejected = _RejectedResultError(message, reason=reason)
        if results_file is None:
            raise rejected
        raise ScannerError(
            self._describe_scan_failure(rejected, results_file),
            reason=reason_of(rejected),
        )

    def _rejected_run_reason(self, kept_flag: str) -> FailureReason:
        """The reason a run whose exit code is not accepted is recorded with.

        The scan phase reads a run that kept a flag (cancelled, a rejected result,
        a tool ended by a signal ASH did not send, a timeout) by the flag, and any
        other run by its exit code; this gives the same answer for the same run, so
        the reason a raise site records and the one the phase would derive do not
        differ. ``kept_flag`` is the first element of ``scan_kept_flag``, or "".
        """
        if kept_flag == "cancelled":
            return FailureReason(ReasonCode.CANCELLED)
        if kept_flag == "result_rejected":
            return FailureReason(ReasonCode.RESULT_REJECTED)
        if kept_flag == "signaled":
            return FailureReason(
                ReasonCode.DID_NOT_FINISH,
                "its tool was ended by a signal ASH did not send",
            )
        if kept_flag == "timed_out":
            return self._timeout_failure_reason()
        return self._rejected_exit_code_reason()

    def _timeout_failure_reason(self) -> FailureReason:
        """The reason a run that timed out is recorded with.

        ``could_not_stop`` when ASH's stop of its tool failed (the tool may still be
        running), ``timed_out`` when the stop worked. The one place the choice is
        made, for the template's flagged-run refusal, a refused exit code under a
        kept timeout flag, and a scanner that runs its tool a second time (the
        gitleaks re-scan) and refuses the run itself; the scan phase reads a
        recorded timeout the same way (``_timeout_reason``).
        """
        return FailureReason(
            ReasonCode.COULD_NOT_STOP
            if self.scan_could_not_stop is not None
            else ReasonCode.TIMED_OUT
        )

    def _rejected_exit_code_reason(self) -> FailureReason:
        """The reason a tool's exit code outside the accepted set is recorded with.

        The sentence the scan phase derives from the run's recorded code, so a
        reason a raise site gives and one the phase derives read alike. The code is
        the tool's own, an integer and not something the operator set. A run that
        recorded no usable code gets the reason's default sentence, which says
        "a code" and no number.
        """
        code = self.exit_code
        if not is_exit_code(code):
            return FailureReason(ReasonCode.EXIT_CODE_REJECTED)
        return FailureReason(
            ReasonCode.EXIT_CODE_REJECTED,
            f"its tool exited with code {code}, which this scanner does not accept "
            "as a completed run, so its results file is not graded",
        )

    def _exit_code_refusal_reason(self) -> FailureReason:
        """The reason a scanner's own refusal of the tool's exit code records.

        For a scanner that overrides ``scan()`` and raises where the exit code is
        outside its accepted set, as ``_refuse_rejected_exit_code`` does for the
        template. It reads the run the way that refusal and the scan phase read
        it: by the flag the run kept (cancelled, a rejected result, a tool ended
        by a signal ASH did not send) when it kept one, and by the exit code when
        it kept none (``_rejected_run_reason``).

        The code alone is the wrong cause for a flagged run. ASH chose the code
        (130, 125, or 128 plus the signal's number) and the tool never returned
        it, so a reason that says the tool exited with it names a cause that did
        not happen. A reason a raise site records outranks the scan phase's own
        reading of the flag, so a site that gave the code's reason would replace
        the flag's.
        """
        kept = self.scan_kept_flag
        return self._rejected_run_reason(kept[0] if kept is not None else "")

    def _launch_clause(self) -> str:
        """The refused run's launch as a parenthetical clause, or "".

        Built from what ``_record_target_exit_code`` recorded off the run's
        response: the arm ``_run_subprocess`` took (uv-tool or direct) and the
        program the spawn layer resolved, the spawned argv's first element.
        Without it, "exited with code N" named the code but not WHICH resolved
        file produced the run, so a CI read could not tell a tool uv ran from
        the one on PATH, and a diagnosis started from the wrong binary. Empty
        when the response carried neither: an override that builds its own
        response, or a test double.
        """
        launch = getattr(self, "_scan_launch", None)
        if not launch:
            return ""
        arm, program = launch
        how = {"uv-tool": "through uv tool run", "direct": "directly"}.get(arm or "")
        if program and how:
            return f" (launched {how} as {program})"
        if program:
            return f" (launched as {program})"
        if how:
            return f" (launched {how})"
        # An arm this reader does not know is still worth naming as recorded.
        return f" (launched through its {arm} arm)"

    # Log level used for the empty-target preamble message. Defaults to INFO;
    # bandit overrides to VERBOSE since python-only repos commonly trip it.
    empty_target_log_level: ClassVar[int] = logging.INFO

    def _invocation_extras(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: "Path",
    ) -> dict[str, Any]:
        """Return additional Invocation kwargs (e.g. ``properties``).

        Default returns an empty dict. Override to attach scanner-specific
        Invocation fields like a PropertyBag. Called from ``_inject_invocation``.
        """
        return {}

    def _inject_invocation(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: "Path",
        success_codes: Optional[Set[int]] = None,
    ) -> None:
        """Populate runs[0].invocations with timing, exit-code, and command info.

        Also attaches per-result and tool-driver ``scanner_details`` via
        :func:`attach_scanner_details` so consumers that read
        ``result.properties.scanner_details.tool_invocation`` continue to
        see the command line, arguments, working directory, and exit code
        for migrated scanners. Without this, the un-migrated scanners
        (ferret/snyk/trivy) populate per-result details inside their own
        ``scan()`` while migrated scanners would only have the run-level
        ``invocations[0]``, which an earlier review flagged.

        No-op when sarif_report.runs is empty (avoids IndexError on empty reports).
        """
        if success_codes is None:
            success_codes = self.success_exit_codes
        if not sarif_report.runs:
            return
        working_dir = ArtifactLocation(uri=get_shortest_name(input=target))  # type: ignore[call-arg]
        extras = self._invocation_extras(sarif_report, final_args, target)
        # The values hook is overridable and is read once, guarded, for both
        # records. When it raised or gave no usable answer nothing can be
        # redacted, so the records carry only the command's name.
        values_read = guarded_values_read(self)
        redact_values = values_read.values
        if redact_values is None:
            command_line = str(self.command or "")
            recorded_arguments: List[str] = []
            # The arguments are left out of the records; say so, without
            # naming any of them.
            ASH_LOGGER.warning(
                values_hook_failure_line(
                    self.__class__.__name__,
                    values_read.failure(),
                    len(final_args) - 1,
                )
            )
        else:
            command_line, recorded_arguments = redacted_command_record(
                final_args, redact_values
            )
        # What the tool's own invocations said is carried into ASH's: the
        # toolExecutionNotifications (semgrep reports a rule file it cannot read
        # there, and run_ash_scan's unevaluated-rules gate reads them) and an
        # executionSuccessful the tool set to false. Replacing the list outright
        # discarded both, so a run the tool itself called unsuccessful read as a
        # complete one with no notifications.
        #
        # Only the invocation ASH's record REPLACES gives up its notifications and
        # its outcome to it. The tool's later invocations stay in the list below
        # as they are, notifications included; copying theirs into ASH's record
        # as well reported each of them twice.
        #
        # Run again on the same report, ASH's own earlier record is first in the
        # list. It is not the tool's: its executionSuccessful is ASH's outcome, so
        # it is left out of what the tool said. It stands in for the invocation it
        # replaced, so its notifications are what is carried on, and the tool's
        # own outcome on that invocation is read from the flag it kept.
        existing_invocations = list(sarif_report.runs[0].invocations or [])
        earlier_ash_record = (
            existing_invocations[0]
            if existing_invocations
            and isinstance(existing_invocations[0], _AshInvocation)
            else None
        )
        if earlier_ash_record is not None:
            tool_own_invocations = existing_invocations[1:]
            replaced = earlier_ash_record
            tool_said_unsuccessful = earlier_ash_record._tool_said_unsuccessful
        else:
            tool_own_invocations = existing_invocations
            replaced = existing_invocations[0] if existing_invocations else None
            tool_said_unsuccessful = False
        tool_notifications: List[Any] = list(
            getattr(replaced, "toolExecutionNotifications", None) or []
        )
        for own in tool_own_invocations:
            if getattr(own, "executionSuccessful", None) is False:
                tool_said_unsuccessful = True
        if tool_notifications and "toolExecutionNotifications" not in extras:
            extras = {**extras, "toolExecutionNotifications": tool_notifications}
        # What reading the tool's report repaired, said in the report itself as a
        # warning (the unevaluated-rules gate reads only an error).
        extras = self._with_the_ingest_note(extras)
        ash_record = _AshInvocation(  # type: ignore[call-arg]
            commandLine=command_line,
            arguments=recorded_arguments,
            startTimeUtc=self.start_time,
            endTimeUtc=self.end_time,
            # The graded rule, not the exit code alone: a scanner that
            # counted a failed target, or whose run was ended early or whose
            # output ASH could not record, reported executionSuccessful
            # true whenever its tool's code was an accepted one, and the
            # unevaluated-rules gate read that as a complete run.
            executionSuccessful=(
                self._exit_code_accepted(success_codes)
                and self._sarif_execution_successful()
                and not tool_said_unsuccessful
            ),
            exitCode=self.exit_code,
            exitCodeDescription="\n".join(self.errors) if self.errors else "",
            workingDirectory=working_dir,
            **extras,
        )
        ash_record._tool_said_unsuccessful = tool_said_unsuccessful
        sarif_report.runs[0].invocations = [
            ash_record,
            # Whatever the tool recorded after its first invocation stays, after
            # ASH's own: the list was replaced outright before, which dropped
            # every further invocation a tool wrote.
            *existing_invocations[1:],
        ]
        # Mirror the un-migrated scanner pattern: attach per-result and
        # tool-driver scanner_details so downstream consumers (and the
        # ScanResultProcessor's own attach pass) see the same shape they
        # saw before the template-method refactor (an earlier review finding).
        from automated_security_helper.utils.sarif_utils import (
            attach_scanner_details as _attach_scanner_details,
        )

        scanner_name = (
            str(self.config.name)
            if self.config is not None and getattr(self.config, "name", None)
            else self.__class__.__name__
        )
        # Normally already run by the dependency check; a no-op then.
        self.resolve_deferred_tool_version()
        _attach_scanner_details(
            sarif_report=sarif_report,
            scanner_name=scanner_name,
            scanner_version=getattr(self, "tool_version", None),
            invocation_details={
                "command_line": command_line,
                "arguments": recorded_arguments,
                "working_directory": get_shortest_name(input=target),
                "exit_code": self.exit_code,
                "start_time": self.start_time.isoformat()
                if self.start_time is not None
                else None,
                "end_time": self.end_time.isoformat()
                if self.end_time is not None
                else None,
            },
        )

    def _read_results_file(self, results_file: "Path") -> Optional[dict]:
        """Read and parse the scanner results file as JSON.

        Returns ``None`` for a file that exists and is EMPTY (or holds JSON
        ``null``), which ``scan()`` hands to ``_handle_empty_results``.

        A **missing** file must raise, and that is a constraint rather than an
        accident of this implementation. Returning ``None`` for it would route a
        scanner that produced no output at all into ``_handle_empty_results()``,
        which a scanner may override to return a report and let the scan
        **succeed** -- reporting a clean result for a tool that died. That is a false negative in a security
        scanner, so the missing case must stay an exception. ``scan()``'s handler
        enriches it with the exit code and the tool's stderr; see
        ``_describe_scan_failure``.

        An earlier version of this docstring said ``None`` signalled an
        "empty/missing" result, which the code has never done for missing. The
        wording is corrected here rather than the behaviour.

        Subclasses may override to add their own empty-file detection or
        alternative parsing, but must preserve the missing-file raise.

        A byte-order mark, bytes that are not UTF-8 and a control character
        inside a string no longer refuse the file: each is read as the tool
        meant it and noted on :attr:`output_ingest_record`
        (``schemas.scanner_output_ingest``). Any other JSON error is raised.
        """
        # The one reader every results file and the gitleaks re-scan's report go
        # through (``read_results_document``): bounded, and no link is followed.
        try:
            return read_results_document(results_file, self._ingest_record)
        except ResultsRefusal:
            # Only results_too_large comes from it as a refusal; the decoder's
            # errors and an OSError for a name that is not a regular file go up as
            # they are.
            raise ScannerError(
                f"its results file is larger than {_RESULTS_FILE_READ_LIMIT} bytes, "
                "the most this scanner reads, so it is not graded",
                reason=FailureReason(ReasonCode.RESULTS_TOO_LARGE),
            ) from None

    def _results_unreadable_error(self, error: BaseException) -> ScannerError:
        """The refusal for a results file ASH could not read as SARIF.

        One body for the places that fail on what a results file holds: the
        template's read, where a document that is not valid JSON, or is nested
        deeper than the decoder reads, raises; the template's ingest, where JSON
        that is not SARIF raises; and the reads of scanners that override
        ``scan()`` (snyk-code, trivy-repo and ferret-scan's too-deep document).
        The row says ``results_unreadable`` each time, which is what the results
        page tells a reader a results file that is the problem looks like.
        gitleaks' re-scan report is not one of them: its refusals say it is the
        re-scan report that cannot be read, because the main results file was
        read. ``error_text`` names the field and the problem and quotes no input
        value, so a value the tool wrote into the file does not reach the row.
        The decoder's own text names a position and, for bytes that are not
        UTF-8, one byte.
        """
        return ScannerError(
            "its results file is not SARIF ASH can read, so its findings could "
            f"not be graded: {error_text(error)}",
            reason=FailureReason(ReasonCode.RESULTS_UNREADABLE),
        )

    def _refuse_a_results_file_the_tool_never_wrote(self, results_file: "Path") -> None:
        """Raise when a run the scanner accepted left no results file at all.

        For a scanner that overrides ``scan()`` and reads its own results file:
        call it where the scanner finds the file absent, after the run's flagged
        response and exit code were refused or passed, so the tool ran and its
        code was accepted. It is the template's own reading of the same event
        (``_scan_failure_reason``), and the two agree on when it holds: the tool
        ran, nothing is at the path (a link left there is something to look at,
        and is not called a file the tool never wrote), and no other reason is
        on the error. Returning, as these scanners did, filed the row
        ``no_result``, which says nothing about the file.

        The row's status is ERROR either way. A scanner that calls this inside a
        handler of its own keeps the reason by carrying ``reason_of`` onto the
        error it re-raises.
        """
        if os.path.lexists(results_file):
            return
        raise ScannerError(
            f"{self._ingest_source_name()}'s tool ended without writing its "
            "results file, so there is nothing to grade",
            reason=FailureReason(ReasonCode.RESULTS_NOT_WRITTEN),
        )

    @property
    def output_ingest_record(self) -> Optional[dict]:
        """What reading this target's report repaired, as plain JSON.

        ``None`` when nothing was changed. The counts and the named elements
        carry no value from the report and no path, host or user name (see
        ``schemas.scanner_output_ingest``), so the record is safe to put in a
        results file. It describes the last target this instance scanned.
        """
        return self._ingest_record.summary()

    def _start_ingest_record(self) -> None:
        """Start a new record for the target about to be scanned.

        ``scan()`` and ``scan_image()`` call it first. A scanner that reads its
        output in its own ``scan()`` calls it where that method starts, so the
        record never carries the previous target's repairs.
        """
        self._ingest_record = IngestRecord()

    def _ingest_source_name(self) -> str:
        """The scanner's name as the record's sentence says it."""
        if self.config is not None and getattr(self.config, "name", None):
            return str(self.config.name)
        return self.__class__.__name__

    def _say_what_the_ingest_repaired(self, target_type: Any) -> None:
        """Log what reading the report repaired, once, at WARNING; nothing if
        nothing was repaired. The line carries counts and kinds only."""
        sentence = self._ingest_record.sentence(self._ingest_source_name())
        if sentence is not None:
            self._plugin_log(sentence, target_type=target_type, level=logging.WARNING)

    def _refuse_a_repaired_report_with_no_run(self, report: SarifReport) -> None:
        """Refuse *report* when reading it changed the document and it holds no run.

        A document that names SARIF (it has ``runs`` or ``version``) and holds no
        run once the parts the model does not define are dropped is not a scan
        that found nothing: the repair is what left it empty. Returned, it would
        be refused by the scan phase as ``result_ungradable`` and the repair would
        only be logged. A report that needed no repair is the tool's own
        statement, and is not refused here: ``_refuse_a_report_with_no_run``
        refuses one with no run, in plainer words.
        """
        if report.runs or self._ingest_record.is_empty:
            return
        raise ScannerError(
            "its results file holds no SARIF run once the parts ASH could not "
            "read were set aside, so there is nothing to grade",
            reason=FailureReason(
                ReasonCode.RESULTS_NO_RUN,
                "its results file holds no SARIF run once the parts ASH could not "
                "read were set aside, so there is nothing to grade",
            ),
        )

    def _refuse_a_report_with_no_run(self, report: SarifReport) -> None:
        """Raise ``results_no_run`` when the SARIF the tool wrote holds no run.

        For a scanner that overrides ``scan()`` and reads its own SARIF: call it where
        the report has been read. It gives the code ``_graded_results`` gives the
        same document (``results_no_run``). Every field of a SARIF log is optional,
        so ``{}`` and a log whose list of runs is empty validate, and a run is a
        scan: a log with none is no scan, not a scan that found nothing. Returned as
        it was, such a report is refused by the scan phase as ``result_ungradable``,
        a reason about the result ASH was handed, where the results page tells a
        reader that a results file that holds no SARIF run is ``results_no_run``. The
        row's status is ERROR either way.

        A report that reading the file left with no run only because parts were set
        aside is refused first, in the words of
        ``_refuse_a_repaired_report_with_no_run``, which the template does not use:
        its own check gives that document the plainer sentence.
        """
        self._refuse_a_repaired_report_with_no_run(report)
        if report.runs:
            return
        raise ScannerError(
            "its results file holds no SARIF run, so there is nothing to grade",
            reason=FailureReason(ReasonCode.RESULTS_NO_RUN),
        )

    def _with_the_ingest_note(self, extras: Dict[str, Any]) -> Dict[str, Any]:
        """*extras* with the warning for what reading the report repaired.

        Added after the scanner's own extras, so a scanner that names its own
        ``toolExecutionNotifications`` cannot drop it, and added once: when
        ``_inject_invocation`` runs again on a report, ASH's earlier record
        already carries it.
        """
        notes = self._ingest_record.notifications(self._ingest_source_name())
        if not notes:
            return extras
        carried = list(extras.get("toolExecutionNotifications") or [])
        said = {_notification_text(note) for note in carried}
        added = [note for note in notes if _notification_text(note) not in said]
        if not added:
            return extras
        return {**extras, "toolExecutionNotifications": [*carried, *added]}

    def _noting_the_ingest(self, invocation: Invocation) -> Invocation:
        """*invocation*, which a scanner built itself, with the warning for what
        reading the report repaired added to its notifications.

        ``_inject_invocation`` adds the warning to ASH's own record; a scanner that
        writes its own invocation passes it through here instead. The warning goes
        after the notifications the invocation already holds and is not added twice,
        and nothing is set when nothing was repaired, so an invocation with no
        notifications keeps none.
        """
        notes = [
            Notification.model_validate(note)
            for note in self._ingest_record.notifications(self._ingest_source_name())
        ]
        if not notes:
            return invocation
        carried = list(invocation.toolExecutionNotifications or [])
        said = {_notification_text(note) for note in carried}
        invocation.toolExecutionNotifications = [
            *carried,
            *[note for note in notes if _notification_text(note) not in said],
        ]
        return invocation

    def _handle_empty_results(self) -> SarifReport:
        """Decide what an empty results file means, after an accepted exit code.

        The default raises ``ScannerError``: there is nothing to grade. bandit,
        checkov and semgrep write SARIF with one run even when there is nothing for
        them to scan (measured), and grype's and opengrep's SARIF writers always add
        one, so an empty file is not a clean scan. A scanner whose tool really does
        write an empty file for a clean scan overrides this to return a report.

        A report an override returns has to hold at least one SARIF run, as a
        report the tool wrote does: one with none is refused with a "no SARIF
        run" error of its own, since it grades nothing. A clean scan is a run
        with no results.

        ``scan()`` finishes the report the hook returns as it finishes one the
        tool wrote: it adds the invocation record (timing, exit code, command)
        and then runs ``_post_process_sarif`` on it. A hook returns the report
        bare and does neither itself; ``_inject_invocation`` tolerates a second
        call on one report, but a ``_post_process_sarif`` may not. No built-in
        scanner overrides this hook.
        """
        raise ScannerError(
            "its results file is empty, so there is nothing to grade",
            reason=FailureReason(ReasonCode.RESULTS_EMPTY),
        )

    def _post_process_sarif(
        self,
        sarif_report: SarifReport,
        final_args: List[str],
        target: "Path",
    ) -> SarifReport:
        """Apply scanner-specific tweaks to a SARIF report after invocation injection.

        Default returns the report unchanged. Override to normalize URIs,
        mask secrets, attach scanner details, etc.
        """
        return sarif_report

    @abstractmethod
    def _execute_scan(
        self,
        target: "Path",
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], "Path", Optional[dict]]:
        """Run the scanner tool and return (final_args, results_file, subprocess_env).

        Abstract template-method hook. Subclasses that use the default
        `scan()` template MUST implement this with real tool-invocation
        logic. Subclasses that override `scan()` directly (e.g. Python-API
        scanners, file-iterating scanners) must still satisfy the abstract
        contract — provide a one-line stub that raises NotImplementedError
        so ABC can verify the interface at class-definition time and the
        stub is never reached at runtime.

        Returns:
            (final_args, results_file, subprocess_env) where subprocess_env is
            a dict merged with os.environ (or None to inherit the parent env).
        """
        raise NotImplementedError(
            f"{self.__class__.__name__} must implement _execute_scan() "
            "or override scan() directly."
        )

    def _output_dir_inside(self, target: "Path") -> Optional["Path"]:
        """ASH's output directory relative to ``target``, when it sits inside it.

        ASH writes its output under the source tree by default, so a scanner that
        walks the whole target reads ASH's previous reports back in.
        ``scan_set`` and detect-secrets drop those files by testing each one
        against the output directory; a scanner that hands a directory to its
        tool cannot do that and has to tell the tool to skip it instead, which
        needs this path.

        None when the output directory is the target, outside it, or contains it.
        The last is the converted target, ``work_dir``, which lives under
        ``output_dir``: excluding the output directory there would exclude
        everything the converters produced.

        ``os.path.abspath`` on both sides and not ``resolve()``: the tool sees the
        target path as given, symlinked prefix and all, and a containment test that
        resolves only one side answers a different question. ``abspath`` also
        removes ``.`` and ``..`` without following a link, which ``absolute()``
        does not: ``<source>/../out`` is outside ``<source>``, and compared as
        written it read as inside it. It removes ``..`` by text, so
        ``<source>/link/../x`` reads as ``<source>/x`` even when ``link`` is a
        symlink, where the filesystem would resolve it elsewhere.
        """
        import os

        output_dir = getattr(self.context, "output_dir", None)
        if output_dir is None:
            return None
        output_abs = Path(os.path.abspath(output_dir))
        target_abs = Path(os.path.abspath(target))
        if output_abs == target_abs or not output_abs.is_relative_to(target_abs):
            return None
        return output_abs.relative_to(target_abs)

    def _ash_output_dirs_inside(self, target: "Path") -> List["Path"]:
        """Every ASH output directory inside ``target``, relative to it.

        ASH writes its output under the source tree by default, so a scanner that
        walks the whole target reads ASH's previous reports back in. ``scan_set``
        and detect-secrets drop those files by testing each one; a scanner that
        hands a directory to its tool cannot, and tells the tool to skip each of
        these with the tool's own option instead. They are the directories
        ``utils/scan_output_dirs.py`` names: this run's output directory, and the
        default ``.ash/ash_output`` an earlier run can have left in the tree; for
        one holding committed files the scan set includes, ASH's own directories
        in it instead (``output_dirs_to_exclude``). What reaches the tool anyway is
        dropped from its SARIF after the scan, and stays in output that is not
        SARIF, such as syft's SBOM.

        Empty for the converted target, ``work_dir``, which lives under
        ``output_dir``: excluding the output directory there would exclude
        everything the converters produced.
        """
        from automated_security_helper.utils.scan_output_dirs import (
            output_dirs_inside,
            output_dirs_to_exclude,
            scan_set_of,
        )

        context = getattr(self, "context", None)
        if context is None:
            return []
        try:
            dirs = output_dirs_to_exclude(
                context.source_dir,
                getattr(context, "output_dir", None),
                scanned_files=scan_set_of(context),
                workspace_output_dir=getattr(context, "workspace_output_dir", None),
            )
        except (OSError, TypeError, ValueError) as unreadable:
            # Best effort, so the scan goes on without the exclusions -- but not
            # silently: a TypeError here is a programming error, and an empty
            # answer would let the tool read ASH's own output back in with
            # nothing in the log to say so. Only the error's type is logged; its
            # text can quote a path.
            self._plugin_log(
                "ASH's output directories could not be worked out for this scan "
                f"({type(unreadable).__name__}); the tool is not told to skip them.",
                level=logging.WARNING,
            )
            return []
        return output_dirs_inside(dirs, target)

    def _committed_file_test(self) -> Callable[["Path"], bool]:
        """A test, of a path, for a file the repository committed under ASH's output.

        The output directory is a path inside the scanned tree, and a repository
        can commit files to it. Those files are the tree's own, so a finding in
        one is about the tree and not a copy of something ASH wrote. They are the
        files ``scan_output_dirs.committed_output_files`` reads: the files of the
        scan set that are under ASH's output directories, which in a git checkout
        are the ones git tracks. The executor's drop and the suppression step read
        the same set, and keep the results located in those files.

        The set is read when the test is first asked, so a run with nothing under
        the output directory reads nothing, and a path is compared resolved, as
        the set is. Outside a checkout, and where git cannot say what is tracked,
        the set is empty: every file under the output directory is then ASH's.

        A path that cannot be resolved, such as a symlink loop or a name holding a
        null byte, which an entry in a tree's ignore file can spell, is not
        committed. The file stays treated as ASH's own.
        """
        from automated_security_helper.utils.scan_output_dirs import (
            committed_output_files,
        )

        committed: Optional[Set[Path]] = None

        def is_committed(path: Path) -> bool:
            nonlocal committed
            if committed is None:
                committed = committed_output_files(self.context)
            try:
                return path.resolve() in committed
            except (OSError, RuntimeError, ValueError):
                return False

        return is_committed

    def _output_dirs_inside_target(self, target: "Path") -> List["Path"]:
        """ASH's output directories inside ``target``, relative to it.

        This run's output directory when it sits inside the target
        (``_output_dir_inside``), whole, and the directories
        ``_ash_output_dirs_inside`` names: the default ``.ash/ash_output`` an
        earlier run left in the tree, and for a directory holding committed
        files ASH's own directories in it. The first keeps the drop of every
        uncommitted file under this run's output, the files at its root
        included, which the second lists only in part. Empty for the converted
        target, which lives under the output directory.
        """
        found: List[Path] = []
        own = self._output_dir_inside(target)
        if own is not None:
            found.append(own)
        for relative in self._ash_output_dirs_inside(target):
            if relative not in found:
                found.append(relative)
        return found

    def _drop_results_under_output_dir(
        self, sarif_report: SarifReport, target: "Path"
    ) -> None:
        """Remove the results located under ASH's output directory inside ``target``.

        For a scanner that hands a whole directory to a tool with no exclude
        option, so the tool reads ASH's own files, the converted copies the
        converted target's run reports among them. Nothing is removed when the
        output directory is not inside ``target`` (``_output_dir_inside``): when
        it is outside, and for the converted target, which lives under it. A
        location is joined to the target and normalized lexically, without
        resolving symlinks, as ``_output_dir_inside`` compares the two
        directories.

        A result in a file the repository committed under the output directory is
        kept (``_committed_file_test``): only what ASH wrote there is dropped.

        Every ASH output directory inside the target counts
        (``_output_dirs_inside_target``): this run's, and the default
        ``.ash/ash_output`` an earlier run left in the tree, as every other
        directory-walking scanner skips both.

        A URI's backslashes are read as separators only where the platform
        writes them (Windows, where the tool joins paths with ``\\``). On POSIX
        a backslash is a character of a file's name, and reading it as a
        separator let a file named like ``out\\x`` read as a path under the
        output directory, and its findings were dropped.
        """
        if self.context is None:
            return
        outputs_inside = self._output_dirs_inside_target(target)
        if not outputs_inside:
            return
        target_abs = Path(target).absolute()
        output_roots = [Path(os.path.normpath(target_abs / o)) for o in outputs_inside]
        committed = self._committed_file_test()

        def under_output_dir(result: Any) -> bool:
            for location in result.locations or []:
                physical = location.physicalLocation
                artifact = physical.root.artifactLocation if physical else None
                uri = artifact.uri if artifact else None
                if not uri:
                    continue
                if os.sep == "\\":
                    uri = uri.replace("\\", "/")
                path = Path(os.path.normpath(target_abs / uri))
                if any(path.is_relative_to(root) for root in output_roots) and (
                    not committed(path)
                ):
                    return True
            return False

        dropped = 0
        for run in sarif_report.runs or []:
            if not run.results:
                continue
            kept = [result for result in run.results if not under_output_dir(result)]
            dropped += len(run.results) - len(kept)
            run.results = kept
        if dropped:
            self._plugin_log(
                f"Dropped {dropped} finding(s) under ASH's output directory: copies "
                "of the files ASH converted, which the converted target's run "
                "reports, or files ASH wrote.",
                level=logging.DEBUG,
            )

    def _operator_gated(self, key: str, wanted: Any, default: Any, refusal: str) -> Any:
        """``wanted`` when the operator set it, else ``default`` with a warning once.

        For an option that widens what a scan reads, trusts or sends, and so must
        not come from a file inside the scanned tree or from an MCP client. ``key``
        is the option's dotted path, ``scanners.<name>.options.<option>``, and
        ``wanted`` the value the scanner is about to use, which
        ``config_trust.set_by_operator`` compares against what the operator's
        trusted config resolves ``key`` to. A scanner returns early, before this,
        when the option is off: there is nothing to refuse.

        ``refusal`` is the warning's text, shown the first time ``key`` is refused
        by this instance and not again; the scanner keeps the words that name its
        tool and its fallback. The safe ``default`` is returned either way a
        refusal reads.
        """
        from automated_security_helper.utils.config_trust import set_by_operator

        config = self.context.config if self.context is not None else None
        if set_by_operator(config, key, wanted):
            return wanted
        if key not in self._operator_refusals_logged:
            self._operator_refusals_logged.add(key)
            self._plugin_log(refusal, level=logging.WARNING)
        return default

    def _process_command_response(self, response: Dict[str, Any]) -> None:
        """Fold the response, without its stderr when ``quote_tool_stderr`` is False."""
        if not self.quote_tool_stderr:
            response = {
                key: value for key, value in response.items() if key != "stderr"
            }
        super()._process_command_response(response)

    def _subprocess_cwd(self, results_dir: Path) -> Path | None:
        """The working directory for the tool's scan subprocess.

        None runs it in the source directory (``PluginBase._run_subprocess``).
        A scanner whose tool reads its own config file from its working directory
        returns a directory outside the scanned tree instead.
        """
        return None

    def _effective_scan_timeout(self) -> float | None:
        """Seconds to allow this scanner's tool, or None to leave it unbounded.

        Read defensively rather than as self.config.options.scan_timeout. A
        third-party scanner may define options that predate this field, or set
        config to None entirely, and a scan must not fail with AttributeError
        because of a timeout lookup. An absent option means unbounded, which is
        the behaviour those scanners already had.
        """
        options = getattr(self.config, "options", None)
        timeout = getattr(options, "scan_timeout", None)
        if timeout is None:
            return None
        try:
            timeout = float(timeout)
        except (TypeError, ValueError):
            return None
        return timeout if timeout > 0 else None

    @_with_a_record_for_the_target
    def scan(
        self,
        target: "Path",
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: "T | ScannerPluginConfigBase | None" = None,
        *args,
        **kwargs,
    ) -> Any | SarifReport | CycloneDXReport:
        """Template scan: preamble → _execute_scan → read result → inject invocation → postamble.

        Subclasses with bespoke logic (file-iteration, Python-API scanners) should
        override this method directly and leave _execute_scan unimplemented, and
        start it with the same ``exit_code`` reset as this one, and with
        ``_reset_errors()`` where this one clears the error lines: the record of
        which of them are ASH's own notes is cleared with them.
        """
        if global_ignore_paths is None:
            global_ignore_paths = []

        # Per target. One plugin instance scans source and then converted, and
        # _process_command_response folds each run's code into the instance's by the
        # plugin's ranking (_folded_exit_code), so without this a target that returns
        # before its tool runs (an empty tree, missing dependencies) reports the
        # previous target's code.
        self.exit_code = 0
        # The timing too: the instance's times belong to the last target it
        # scanned. An empty tree is timed from its own _post_scan, and a
        # failure before the tool ran must not read as ending when the previous
        # target did (a negative duration).
        self.start_time = None
        self.end_time = None
        # The tool lines too: _process_command_response appends every run's
        # stdout and stderr to these, and the executor records them, and the
        # failure message quotes them, as THIS target's. Carried over, a failed
        # converted-target run's record led with the source target's lines, and
        # the quoted stderr described the wrong run.
        self.output = []
        # The record of which of the error lines are ASH's own goes with them.
        self._reset_errors()

        if self._target_is_empty(target):
            self._plugin_log(
                f"Target directory {target} is empty or doesn't exist. Skipping scan.",
                target_type=target_type,
                level=self.empty_target_log_level,
                append_to_stream="stderr",
            )
            self._post_scan(target=target, target_type=target_type)
            return True

        # Per target, like exit_code above: a converted scan must not run on the
        # source target's staged file list or carry its skip reason, and a
        # filesystem target must never post-process under a leftover image
        # flag or engine reading.
        self._staged_scan_files = None
        self._staged_all_filtered = False
        self._nothing_scanned_reason = None
        self._image_scan_in_progress = False
        self._image_engine = None
        self._image_engine_socket = None
        self._image_ignore_paths = []
        staged_targets = self._staged_scope_paths(target, target_type)
        if staged_targets is not None:
            if not staged_targets:
                # The same clean-skip shape as the empty target above: the tool
                # is not started, and the row reads as "nothing to scan" with
                # this reason rather than as a clean scan of the whole tree.
                # Two distinct reasons, so a filter defect could never pass as
                # "nothing matched": files that matched and were all left out
                # by the run's scan set say so, at WARNING.
                if self._staged_all_filtered:
                    reason = (
                        f"{self.__class__.__name__} was skipped under --staged: "
                        "staged files match what it scans, and the run's scan "
                        "set leaves every one of them out (ignored, excluded, "
                        "or a link)"
                    )
                    level = logging.WARNING
                else:
                    reason = (
                        f"{self.__class__.__name__} was skipped under --staged: "
                        "no staged file matches what it scans"
                    )
                    level = logging.INFO
                self._nothing_scanned_reason = reason
                self._plugin_log(
                    f"{reason}. Not running the tool on {target_type}.",
                    target_type=target_type,
                    level=level,
                    append_to_stream="stderr",
                )
                self._post_scan(target=target, target_type=target_type)
                return True
            if self.staged_target_style is not None:
                if self._staged_targets_fit(staged_targets):
                    self._staged_scan_files = staged_targets
                else:
                    # A mass change staged more than one command line can carry
                    # (ARG_MAX; about 32 KB on Windows): the tool would fail to
                    # start on exactly the big commits. The directory target
                    # still covers every staged file, and the scan-set
                    # restriction still scopes the scanners that read it back.
                    self._plugin_log(
                        f"--staged: {len(staged_targets)} staged files are more "
                        "than one command line can carry; scanning the "
                        "directory target instead.",
                        target_type=target_type,
                        level=logging.INFO,
                        append_to_stream="stderr",
                    )

        try:
            validated = self._pre_scan(
                target=target,
                target_type=target_type,
                config=config,
            )
        except BaseException:
            # _pre_scan starts the timing and then does the work that can
            # raise (the results directory, the dependency check). The raise
            # leaves this method before the try below, so the end is set here:
            # left None, the executor would pair this target's start with no
            # end, or with the previous target's.
            if self.end_time is None:
                self.end_time = datetime.now(timezone.utc)
            raise
        if not validated:
            self._post_scan(target=target, target_type=target_type)
            return False

        if not self.dependencies_satisfied:
            self._post_scan(target=target, target_type=target_type)
            return False

        # Bound before the try so the failure handler can name the stderr log
        # even when _execute_scan itself is what raised.
        results_file = None
        # Whether the tool was started, so a failure before it (a refusal while
        # resolving the arguments) is not described with an exit code it never had.
        tool_started = False

        # The reset the attribute's declaration promises: a scan that never
        # reaches its tool reports no exit code, not the 0 the field starts
        # at or the previous target's code. Here and not at the top: the early
        # returns above (an empty tree, missing dependencies) are a clean skip
        # that keeps the 0 set at the top, which the invocation record reads
        # through _exit_code_accepted.
        self.exit_code = None

        try:
            final_args, results_file, subprocess_env = self._execute_scan(
                target=target,
                target_type=target_type,
                global_ignore_paths=global_ignore_paths,
            )

            # Bound the tool invocation. Without this every template-based
            # scanner could run indefinitely: bandit was reported running past 50
            # minutes on a project the CLI scanned in 20 seconds. detect-secrets
            # was the only scanner that timed out cleanly, because it carried its
            # own copy of this option and enforced it in its own scan override.
            effective_timeout = self._effective_scan_timeout()
            # Everything the call needs is worked out before the tool counts as
            # started: a raise from the results path or the overridable cwd
            # hook is a failure before the tool, not a run that ended.
            results_dir = results_file.parent
            tool_cwd = self._subprocess_cwd(results_dir)
            tool_started = True
            response = self._run_subprocess(
                command=final_args,
                results_dir=results_dir,
                cwd=tool_cwd,
                env=subprocess_env,
                timeout=effective_timeout,
            )

            self._post_scan(target=target, target_type=target_type)

            return self._graded_results(
                response,
                results_file,
                final_args,
                target,
                effective_timeout,
                target_type,
            )

        except Exception as e:
            # A failure before _post_scan ran (the arguments, the spawn) ends
            # this target's timing here; left unset, the executor would pair
            # this target's start with no end, or with the previous one's.
            if self.end_time is None:
                self.end_time = datetime.now(timezone.utc)
            raise ScannerError(
                self._describe_scan_failure(e, results_file, tool_started=tool_started),
                reason=self._scan_failure_reason(e, results_file, tool_started),
            )

    def _graded_results(
        self,
        response: Any,
        results_file: "Path",
        final_args: List[str],
        target: Path,
        effective_timeout: float | None,
        target_type: Any = None,
    ) -> Any | SarifReport:
        """Grade one finished tool run: the tail both templates share.

        Everything after ``_post_scan``: the flagged-response and exit-code
        readings, the results reading, the invocation record and the scanner's
        own post-processing, in the order ``scan()`` has always run them. One
        body for the filesystem and image templates, because a hand copy had
        already drifted twice (a rejected result's failure described two ways,
        the empty-results warning written on one path only). Raises out to the
        caller's handler, which owns the timing and the failure description.
        """
        # A run the subprocess layer flagged says what happened before the
        # results file it may never have written is read.
        self._refuse_flagged_response(response, effective_timeout)

        # Before the results file is read: a failed tool's file decides nothing.
        self._record_target_exit_code(response)
        self._refuse_rejected_exit_code()

        try:
            raw = self._read_results_file(results_file)
        except (ValueError, RecursionError) as e:
            # What the file holds, not whether it is there: a document that is not
            # valid JSON, or is nested deeper than the decoder reads, is a results
            # file ASH cannot read, and says so the way the ingest below does. A
            # ValueError and not only a JSONDecodeError: the decoder raises one of
            # another kind for a number with more digits than the interpreter
            # converts, which went to the handler below with no reason. Only these
            # errors: a missing file keeps raising as it is, for
            # _scan_failure_reason, and a file too large to read raises with a
            # reason of its own.
            raise self._results_unreadable_error(e) from e
        if raw is None:
            # Empty result file: defer to _handle_empty_results, which raises
            # unless the scanner says an empty file is a clean scan.
            error_msg = (
                f"{self.__class__.__name__} results file is empty "
                f"(exit code: {self.exit_code}). "
            )
            if self.errors:
                error_msg += f"Stderr: {' '.join(self.errors)}"
            else:
                error_msg += "No stderr output captured."
            # Redacted: the tool's stderr can name a path or option the
            # config read from the environment, and ash.log keeps this line.
            ASH_LOGGER.warning(
                self._text_without_hooked_values(
                    error_msg,
                    f"{self.__class__.__name__} results file is empty "
                    f"(exit code: {self.exit_code})",
                )
            )
            report = self._handle_empty_results()
            if not isinstance(report, SarifReport):
                return report
            # A report the scanner's hook answers for an empty file is
            # finished as a tool-written one is: it is checked for a run,
            # gets the invocation record (timing, exit code, command) and
            # the scanner's own adjustments.
            if not report.runs:
                # The results file was empty, so this is not the file's
                # doing: the scanner's own hook answered with no run.
                raise ScannerError(
                    "the report its empty-results hook returned holds no "
                    "SARIF run, so there is nothing to grade",
                    reason=FailureReason(
                        ReasonCode.RESULTS_NO_RUN,
                        "the report its empty-results hook returned holds no "
                        "SARIF run, so there is nothing to grade",
                    ),
                )
            self._inject_invocation(report, final_args, target)
            return self._post_process_sarif(report, final_args, target)

        # The one classifier of a tool's SARIF (``read_sarif_document``), shared with
        # hadolint's read of its stdout and gitleaks' of its re-scan's report, so a
        # document gets one reason from every scanner. ``raw`` is not None here.
        try:
            sarif_report: SarifReport = read_sarif_document(
                raw,
                self._ingest_record,
                after_ingest=lambda: self._say_what_the_ingest_repaired(target_type),
            )
        except ResultsRefusal as refusal:
            if refusal.code == ReasonCode.RESULTS_UNREADABLE:
                raise self._results_unreadable_error(refusal.cause) from refusal.cause
            # Every field of a SARIF log is optional, so `{}` validates. No run
            # is no scan; see _handle_empty_results. Checked on the report as
            # the tool wrote it, before any scanner adjusts it.
            raise ScannerError(
                "its results file holds no SARIF run, so there is nothing to grade",
                reason=FailureReason(ReasonCode.RESULTS_NO_RUN),
            ) from None
        # Failures from here on are ASH's or the scanner's own code, and the
        # outer handler reports them as what they are.
        self._inject_invocation(sarif_report, final_args, target)
        return self._post_process_sarif(sarif_report, final_args, target)

    @staticmethod
    def _target_is_empty(target: Path) -> bool:
        """Whether ``target`` is missing, or a directory with nothing in it.

        Only a directory can be empty: listing a file target raised
        NotADirectoryError out of ``scan()``, and a file is something to scan.
        A directory that cannot be listed (a permission, a vanished mount) is
        left to the tool, which says why it cannot read it: the probe used to
        raise that error out of ``scan()`` before its error handling began. The
        method a scanner that overrides ``scan()`` calls instead of keeping its
        own copy of this probe.
        """
        try:
            if not target.exists():
                return True
            return target.is_dir() and not any(target.iterdir())
        except OSError:
            return False

    # ------------------------------------------------------------------
    # Container-image dispatch: a separate method, not a widened scan().
    #
    # The design's C5 row: a scanner that claims TargetKind.CONTAINER_IMAGE on
    # its operational-facets row overrides _execute_image_scan (the iff-test in
    # tests/unit/plugin_modules pins the equivalence), and scan_image drives it
    # through the same bounded subprocess, exit-code and results readings the
    # filesystem template uses -- shared hooks, called in the same order, so
    # the two dispatches cannot drift on what a flagged run or a rejected exit
    # code means. scan() keeps its directory-target signature (target_type is
    # SOURCE or CONVERTED there; IMAGE never reaches it) and every filesystem
    # scanner is untouched.
    # ------------------------------------------------------------------

    def _execute_image_scan(
        self, image: "ImageLocator"
    ) -> Tuple[List[str], "Path", Optional[Dict[str, str]]]:
        """Resolve (argv, results file, env) for an image scan of *image*.

        Abstract image-template hook, as :meth:`_execute_scan` is for the
        filesystem template. The default raises: an undeclared scanner is
        never handed an image by the scan phase's routing, so reaching this
        means a register row claims container images while the class wires
        none -- the drift the iff-test exists to catch, reported as itself.
        """
        raise ScannerError(
            f"{self.__class__.__name__} declares container_image targets but "
            "does not implement _execute_image_scan(); the register row and "
            "the wiring must travel together",
            reason=FailureReason(ReasonCode.IMAGE_SCAN_NOT_IMPLEMENTED),
        )

    def _unsupported_image_shape_reason(self, image: "ImageLocator") -> Optional[str]:
        """Why this scanner cannot read *image*'s locator SHAPE, or None.

        A scanner that claims the container_image kind but reads only some of
        the three locator shapes answers with one sentence; the scan is then a
        reported clean skip, not a tool failure. None, the default, means every
        shape is readable, which holds for every wired scanner today: trivy
        reads an OCI layout directory through --input, as it reads a saved tar.
        """
        return None

    def _image_not_scanned_reason(self, image: "ImageLocator") -> Optional[str]:
        """Why *image* cannot be scanned by this scanner at all, or None.

        Two reasons exist today, checked in order: the locator shape
        (:meth:`_unsupported_image_shape_reason`), and a reference in offline
        mode (the design's C6 skip row). A reference is skipped offline even
        with an engine present, because scanning through one is not fetch-free:
        a daemon asked for an image it does not hold pulls it from the
        registry, and the tool's own registry client always fetches, so
        offline's no-network promise cannot be kept for any ref. A direct
        payload (a saved archive, an OCI layout) needs no fetch, which is why
        only the ref shape has the second reason.
        """
        shape_reason = self._unsupported_image_shape_reason(image)
        if shape_reason is not None:
            return shape_reason
        if image.ref is not None and self._scanner_offline():
            return (
                f"container image {image.shown()} was not scanned: offline "
                "mode cannot rule out a network fetch for a reference (an "
                "engine pulls what it does not hold, and the tool's registry "
                "client always fetches); submit a saved archive or an OCI "
                "layout to scan the image offline"
            )
        return None

    def _image_exclude_globs(self) -> List[str]:
        """The in-image exclude globs this scan's ignore paths translate to.

        What a tool is handed so it leaves those paths unread
        (``utils/image_ignore_paths``); the report filter still applies every
        ignore path after the scan, so this is only the work the tool is saved.
        One INFO line names how many entries only the filter applies.
        """
        from automated_security_helper.utils.image_ignore_paths import (
            image_exclude_globs,
        )

        excludes = image_exclude_globs(self._image_ignore_paths)
        if excludes.left_to_the_filter:
            self._plugin_log(
                f"{len(excludes.left_to_the_filter)} ignore path(s) cannot be "
                f"given to {self.command or 'the tool'} as an exclude (a relative "
                "path, a glob ending in '/', or more than the tool is handed) and "
                "are applied to its findings after the scan.",
                level=logging.INFO,
                target_type=TargetType.IMAGE,
            )
        return excludes.globs

    def _detect_image_engine(self) -> Tuple[Any, Optional[str]]:
        """A fresh container-engine reading: the engine, and its local socket or None.

        The one place a scanner reads the engine. ``scan_image`` takes it once
        per target; a subclass that overrides the image dispatch, or needs a
        reading outside the template, asks here instead of importing
        ``core.container_engine``, which the layer order keeps out of the
        plugin packages (tests/unit/test_layer_dag_boundaries.py).
        """
        from automated_security_helper.core.container_engine import (
            detect_engine_socket,
        )

        return detect_engine_socket()

    @_with_a_record_for_the_target
    def scan_image(
        self,
        image: "ImageLocator",
        config: "T | ScannerPluginConfigBase | None" = None,
        *args,
        global_ignore_paths: "List[IgnorePathWithReason] | None" = None,
        **kwargs,
    ) -> Any | SarifReport:
        """Image template: preamble → _execute_image_scan → the scan() tail.

        The per-target resets, the pre-scan, the bounded subprocess, the
        flagged-response and exit-code readings, the results reading and the
        invocation injection are the filesystem template's own hooks in the
        filesystem template's order; what differs is the argv resolution
        (:meth:`_execute_image_scan`) and that an image has no empty-target
        probe and no staged scope -- there are no files to probe. The anchor
        the shared hooks are given for their labels and invocation record is
        the context's source directory, which an image scan uses as its
        working anchor, never as its subject.
        """
        image_target_type = TargetType.IMAGE
        anchor = Path(getattr(self.context, "source_dir", None) or Path.cwd())

        # Per target, exactly as scan() resets them, and for the same reasons.
        self.exit_code = 0
        self.start_time = None
        self.end_time = None
        self.output = []
        self._reset_errors()
        self._staged_scan_files = None
        self._staged_all_filtered = False
        self._nothing_scanned_reason = None
        self._image_ignore_paths = list(global_ignore_paths or [])

        # One engine reading for the whole target: the skip decision and the
        # argv build must agree on it, and two detections could not (a socket
        # appearing or vanishing between them). The socket half says whether
        # the daemon is local or only DECLARED (a remote DOCKER_HOST).
        self._image_engine, self._image_engine_socket = self._detect_image_engine()

        # The caller's config BEFORE the skip decision: the decision reads
        # options.offline and the subclass shape hooks, and reading them off
        # the config being replaced could run the tool for a caller whose
        # config said offline (or skip for one whose config lifted it).
        # _pre_scan applies the same config again, which is then a no-op.
        self._apply_scan_config(config)

        not_scanned = self._image_not_scanned_reason(image)
        if not_scanned is not None:
            # The clean-skip shape of the staged and empty-target skips: the
            # tool is not started, and the row reads SKIPPED with this reason
            # rather than as a clean scan of the image.
            self._nothing_scanned_reason = not_scanned
            self._plugin_log(
                f"{not_scanned}. Not running the tool.",
                target_type=image_target_type,
                level=logging.INFO,
                append_to_stream="stderr",
            )
            self._post_scan(target=anchor, target_type=image_target_type)
            return True

        try:
            validated = self._pre_scan(
                target=anchor,
                target_type=image_target_type,
                config=config,
            )
        except BaseException:
            if self.end_time is None:
                self.end_time = datetime.now(timezone.utc)
            raise
        if not validated:
            self._post_scan(target=anchor, target_type=image_target_type)
            return False
        if not self.dependencies_satisfied:
            self._post_scan(target=anchor, target_type=image_target_type)
            return False

        results_file = None
        tool_started = False
        self.exit_code = None
        # Read by the post-processing hooks: in-image paths are left as the
        # tool wrote them, and the host-tree steps (lockfile joins, source-dir
        # URI strips) are skipped. Cleared on every exit; scan() also resets it
        # per target, so an aborted image scan cannot leak it.
        self._image_scan_in_progress = True

        try:
            final_args, results_file, subprocess_env = self._execute_image_scan(image)

            effective_timeout = self._effective_scan_timeout()
            results_dir = results_file.parent
            tool_cwd = self._subprocess_cwd(results_dir)
            tool_started = True
            response = self._run_subprocess(
                command=final_args,
                results_dir=results_dir,
                cwd=tool_cwd,
                env=subprocess_env,
                timeout=effective_timeout,
            )

            self._post_scan(target=anchor, target_type=image_target_type)

            return self._graded_results(
                response,
                results_file,
                final_args,
                anchor,
                effective_timeout,
                image_target_type,
            )

        except Exception as e:
            if self.end_time is None:
                self.end_time = datetime.now(timezone.utc)
            raise ScannerError(
                self._describe_scan_failure(e, results_file, tool_started=tool_started),
                reason=self._scan_failure_reason(e, results_file, tool_started),
            )
        finally:
            self._image_scan_in_progress = False

    def _refuse_flagged_response(
        self,
        response: Any,
        timeout: float | None,
        *,
        never_started: bool = False,
    ) -> None:
        """Raise for a run the subprocess layer flagged, before its file is read.

        The four readings ``scan()`` makes for every template scanner, and the
        method a scanner that overrides ``scan()`` calls instead of keeping a
        copy of them (the copies read the values hook bare, where this reads it
        once, guarded). The exit code alone does not say any of them: a flagged
        response keeps the tool's own code, 0 included.

        * Timed out: say "timed out" rather than "No such file or directory". A
          killed tool never writes its results file, so reading it raises
          FileNotFoundError, which the scan turns into "<Scanner> scan failed:
          [Errno 2] No such file or directory". That reads as a path bug and
          sends the reader looking in the wrong place. The limit goes through
          the shared token (``timeout_limit_token``), redacted: this error's
          text is recorded as it is raised, and the token is what keeps an
          environment-derived number out of it. "Was killed" only when the
          kill worked: ``_run_subprocess`` recorded a kill that failed on
          ``scan_could_not_stop``, and a message saying the tool is gone would
          be the one wrong thing to tell the operator then. The values hook is
          read once, guarded: a hook that raised or gave no usable answer must
          not replace the timeout as the scan's error, and cannot be trusted to
          hide the limit or the option's name, so a value-free note takes their
          place. ``never_started`` is for a scanner that runs its tool once per
          group of targets under one budget (hadolint): a run whose turn came
          after the budget was spent timed out without starting, so no tool was
          killed and none was left running, and the message says neither.
        * Could not start: the headline carries none of the run's text. Each
          spawn-failure path in ``_run_subprocess`` goes through
          ``_process_command_response`` before it reaches this check, which
          stores the stderr in ``self.errors`` redacted, with the full uv layer
          for a uv run, and ``_describe_scan_failure``'s Stderr part shows that
          copy (or reads the stderr log under the same redaction). Quoting the
          stderr here as well showed the same text a second time, where the
          executor redacts the whole message only through the plain-value
          layer, which matches a value as written and so misses what uv
          respells and the plugin-built ``--from`` and ``--with`` inputs that
          hold one. A scanner that keeps its stderr out of its errors on
          purpose (gitleaks) names its log in the message instead of quoting it.
        * Ended on a signal ASH did not send: it never finished, so whatever
          results file it left is not the whole scan. Read before the next
          reading: a tool that died on a signal of its own and then had its
          stream logs fail to write (the response says both) did not finish, which
          is how the scan phase reads it, since it skips its output-not-recorded
          step once a run kept a flag.
        * Ran, but ASH could not record its output: the results file may be
          complete, and the run is not graded on it.
        """
        if not isinstance(response, dict):
            return
        name = self.__class__.__name__
        if response.get("timed_out"):
            if never_started:
                # No run was made, so nothing was killed or left running: a record
                # of a stop that failed belongs to an earlier run and is not this
                # one's.
                ending = ", before its tool started this run. It produced no"
                timed_out_reason = FailureReason(
                    ReasonCode.TIMED_OUT,
                    "its scan ran out of time before its tool started this run",
                )
            elif self.scan_could_not_stop is not None:
                ending = f"{COULD_NOT_STOP_ENDING}. It produced no"
                timed_out_reason = self._timeout_failure_reason()
            else:
                ending = f"{WAS_KILLED_ENDING}, so it produced no"
                # The code the executor reads the same run as, whichever of the
                # endings the message chose.
                timed_out_reason = self._timeout_failure_reason()
            read = guarded_values_read(self)
            if read.values is None:
                raise ScannerError(
                    f"{name} timed out{ending} results file. The limit is not "
                    f"shown: the plugin's values hook {read.failure()}. Raise the "
                    "scanner's scan_timeout option if this target legitimately "
                    "needs longer.",
                    reason=timed_out_reason,
                )
            limit = timeout_limit_token(timeout, read.values)
            raise ScannerError(
                text_without_values(
                    f"{name} timed out after {limit}{ending} results file. Raise "
                    f"scanners.{getattr(self.config, 'name', '<scanner>')}"
                    ".options.scan_timeout if this target legitimately needs "
                    "longer, or set it to null to leave this scanner unbounded.",
                    read.values,
                ),
                reason=timed_out_reason,
            )
        if response.get("spawn_failed"):
            raise ScannerError(
                f"{name} could not start its tool, so it produced no results file.",
                reason=FailureReason(ReasonCode.COULD_NOT_START),
            )
        # Before the record failure below: a response can carry both, for a tool
        # that ended on a signal of its own before ASH failed to write its logs.
        if response.get("signaled"):
            raise ScannerError(
                self._text_without_hooked_values(
                    f"{name} did not finish: {response.get('error')}",
                    f"{name} did not finish",
                ),
                reason=FailureReason(
                    ReasonCode.DID_NOT_FINISH,
                    "its tool was ended by a signal ASH did not send",
                ),
            )
        if response.get("post_run_error"):
            raise ScannerError(
                self._text_without_hooked_values(
                    f"{name} ran, but ASH could not record the scanner's output: "
                    f"{response.get('error')}",
                    f"{name} ran, but ASH could not record the scanner's output",
                ),
                reason=FailureReason(ReasonCode.OUTPUT_NOT_RECORDED),
            )

    def _text_without_hooked_values(self, text: str, withheld: str) -> str:
        """*text* with the plugin's values hidden, read through the one guarded
        read of the overridable values hook (``_values_to_redact``'s rule).

        A hook that raised or gave no usable answer leaves nothing to hide the
        values with, and an empty value set would print them: *withheld*, the
        part of the message that carries none of the run's text, is returned
        with a note saying why instead, and the hook's own failure never
        replaces the error being reported.

        A uv run's text goes through the full uv layer
        (``shown_uv_output``, with the run's plugin-built inputs, unbounded):
        uv respells what it quotes ("9.9.9-RC777" prints as "9.9.9rc777") and
        the plain layer matches a value only as written. A raise from that
        layer (its setup or the shower) leaves the text out, as a failing
        values hook does, and does not fall back to the plain layer, which
        would print what uv respelled; *withheld* still says what happened,
        and the raise does not replace the error being reported either.
        """
        read = guarded_values_read(self)
        if read.values is None:
            return (
                f"{withheld} (text not shown: the plugin's values hook "
                f"{read.failure()})"
            )
        if getattr(self, "use_uv_tool", False):
            try:
                from automated_security_helper.utils.uv_tool_runner import (
                    shown_uv_output,
                )

                return shown_uv_output(
                    text,
                    read.values,
                    plugin_inputs=self._uv_run_inputs_for_records(),
                    tool_name=tool_name(self),
                    limit=None,
                )
            except Exception:  # noqa: BLE001 -- the error being reported outranks it
                return f"{withheld} (text not shown: the uv redaction layer failed)"
        return text_without_values(text, read.values)

    def _config_as_written(self, dumped: Any) -> Any:
        """``dumped``, a dump of this scanner's config, as its section was written.

        Each value the scan config read from the environment is shown as the
        reference its file wrote, as a results file records the config
        (config_validator.record_of_config), the plugin's own model having
        typed it or not. Anything else, and a dump that is not a mapping, is
        returned as it is.
        """
        # Imported here: the config package imports base at start-up.
        from automated_security_helper.config.config_validator import (
            record_of_config,
        )

        scan_config = getattr(getattr(self, "context", None), "config", None)
        name = getattr(self.config, "name", None)
        if scan_config is None or not isinstance(name, str):
            return dumped
        if not isinstance(dumped, dict):
            return dumped
        record = record_of_config(scan_config, {"scanners": {name: dumped}})
        sections = record.get("scanners") if isinstance(record, dict) else None
        if not isinstance(sections, dict) or len(sections) != 1:
            return dumped
        # One section; its key is the record's, which a key the file read from
        # the environment renames.
        return next(iter(sections.values()))

    def _scan_failure_reason(
        self,
        exc: BaseException,
        results_file: Optional["Path"],
        tool_started: bool,
    ) -> Optional[FailureReason]:
        """The reason ``scan()`` and ``scan_image()`` give the error they raise, or None.

        A raise site that recorded a reason keeps it, and it is not copied here: the
        wrapper is raised inside the handler that caught the error, so ``reason_of``
        finds it on what the wrapper was raised from, and a copy would make the
        wrapper look like the site that gave the reason. A reason is never invented
        where the cause was left unsaid, with one exception that is the template's
        own.

        That exception is the results file's absence after the tool ran. The checks
        before ``_read_results_file`` (the flagged-response readings and the exit
        code) have either raised with a reason of their own or passed, so a
        ``FileNotFoundError`` that arrives from the read of a results file that is
        still not there says one thing: the tool ended with a code this scanner
        accepts and wrote no results file. The error's type and text are left as
        they are (a scanner that overrides ``scan()`` and reads its own results
        file, and the tests that pin the text, depend on both); only the reason is
        added. Nothing is claimed for a missing file that is another file than the
        results file (the results file is then still there to be seen), and
        nothing for a run whose tool never started, which has no results file to
        miss.
        """
        if reason_of(exc) is not None:
            return None
        if (
            tool_started
            and results_file is not None
            and isinstance(exc, FileNotFoundError)
            and not os.path.lexists(results_file)
        ):
            return FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)
        return None

    def _describe_scan_failure_unquoted(
        self,
        exc: Exception,
        results_file: Optional["Path"],
        tool_started: bool,
    ) -> str:
        """The failure and where the tool's log is, without quoting the log.

        The message for a scanner with ``quote_tool_stderr`` False: the tool's
        stderr can hold text from the scanned tree or a provider's answer, and
        this message reaches ``ash.log``, the console and every results file. A
        failure before the tool started gives no exit code, and so does a tool
        ASH could not stop: it may still be running, and the code the timeout
        recorded is not one the tool returned.
        """
        tool = (
            self.unquoted_failure_tool_name
            or getattr(getattr(self, "config", None), "name", None)
            or "its tool"
        )
        detail = f"{self.__class__.__name__} scan failed: {exc}"
        if not tool_started or results_file is None:
            return f"{detail} ({tool} was not started)"
        log_path = Path(results_file).parent / f"{self.__class__.__name__}.stderr.log"
        if self.scan_could_not_stop is not None:
            return (
                f"{detail} (no exit code: ASH could not stop {tool}). "
                f"{tool}'s log is not quoted here; see {log_path.as_posix()}"
            )
        verdict = (
            "an accepted exit code for this scanner"
            if self._exit_code_accepted()
            else "not an accepted exit code; success_exit_codes="
            f"{sorted(self.success_exit_codes)}"
        )
        return (
            f"{detail} (exit code {self.exit_code}: {verdict}). {tool}'s log is "
            f"not quoted here; see {log_path.as_posix()}"
        )

    def _describe_scan_failure(
        self,
        exc: Exception,
        results_file: Optional["Path"],
        tool_started: bool = True,
    ) -> str:
        """Build the failure message, naming the cause rather than the symptom.

        Why this exists
        ---------------
        A tool that exits non-zero raises nothing:
        ``run_command_with_output_handling`` passes ``check=False``, so
        ``_run_subprocess`` returns ``{"returncode": 7}`` normally. ``scan()``
        then reads a results file the tool never wrote, and the FileNotFoundError
        from THAT is what surfaced -- two steps from the cause, in a different
        function, as a different exception type. Two opengrep runs failed in CI
        this way and the reported error was ``[Errno 2] No such file or
        directory``, which says nothing about why.

        The stderr was not lost. ``_run_subprocess`` defaults to
        ``stderr_preference="write"``, so it went to
        ``<results_dir>/<ClassName>.stderr.log`` and never into ``self.errors``
        -- ``_process_command_response`` only populates that from a RETURNED
        stderr, and only 3 of the 8 call sites ask for one. So this reads the log
        file when ``self.errors`` is empty, which is the common case rather than
        the exotic one. It reads it too when ``self.errors`` holds nothing but
        ASH's own notes (``_plugin_log``: a timeout notice): those say what ASH
        did, not what the tool wrote, and are kept in the message ahead of the
        log's text. The offline explainer is not one of them: it quotes the log
        itself ("uv said: ..."), so it stands in for the log and the log is not
        read beside it.

        Why the exit code needs a verdict, not just a value
        --------------------------------------------------
        ``success_exit_codes`` is ``{0, 1}`` and bandit deliberately exits 1 when
        it finds issues, so "non-zero" does not mean "failed". The message states
        the code AND whether this scanner accepts it, because that pair is what
        separates "the tool ran and signalled findings" from "the tool died". It
        is also why nothing here branches on ``exit_code != 0``: this method only
        describes a failure that has already happened and changes no control
        flow.

        Failure modes
        -------------
        * Reading the log is best-effort. If it cannot be read the message says
          where it looked, so the reader can tell "stderr was empty" from
          "stderr was not where we checked".
        * stderr is shortened to keep a scanner that wrote megabytes from
          swamping the error. The start and the end are kept
          (``utils/output_excerpt.head_and_tail``): a tool usually says why it
          failed last, after any progress output. The full text stays in the log
          file, which is named.
        * With ``tool_started`` False the failure came before the tool was
          started, such as a target the scanner refuses while resolving its
          arguments. There is no exit code or stderr to describe, so the message
          is the failure and that the tool was not started.
        """
        if not self.quote_tool_stderr:
            return self._describe_scan_failure_unquoted(exc, results_file, tool_started)
        detail = f"{self.__class__.__name__} scan failed: {error_text(exc)}"
        # A result ``_refuse_rejected_exit_code`` rejected is not read: the
        # decision is the error's type, so it holds however the refusal text
        # was recorded.
        rejected = isinstance(exc, _RejectedResultError)
        if not tool_started:
            tool = getattr(getattr(self, "config", None), "name", None)
            return f"{detail} ({tool or 'its tool'} was not started)"

        if self.scan_could_not_stop is not None:
            # The attribute holds the timeout's judging code, but the tool
            # never returned one: it may still be running. Printing a number
            # here would claim an exit that never happened.
            detail += " (no exit code: ASH could not stop the tool)"
            # No code was returned, so none was accepted.
            accepted = False
        elif self.exit_code is None:
            detail += " (the scan reported no exit code: its tool never ran)"
            # The same reading _exit_code_accepted gives a missing code.
            accepted = False
        else:
            accepted = self._exit_code_accepted()
            verdict = (
                "an accepted exit code for this scanner"
                if accepted
                else f"not an accepted exit code; success_exit_codes="
                f"{sorted(self.success_exit_codes)}"
            )
            detail += f" (exit code {self.exit_code}: {verdict})"

        # Cut once, at the end, by head_and_tail: the tool says why it failed
        # in its LAST lines, and a cut to the first 2000 characters here
        # dropped them before the head-and-tail excerpt ran, so the excerpt's
        # tail was this cut's marker and its omitted count was wrong. The
        # errors lines are redacted again here, before the cut: the run's own
        # lines were redacted at insertion, but a line _plugin_log stored
        # (stored as written) was not, and the executor's later redaction
        # cannot match a value this cut split. The log-excerpt branch below
        # does its own bounded cut inside the shared helper.
        stderr_text = "\n".join(self.errors).strip()
        # ``errors`` also holds the notes ASH's own ``_plugin_log`` put there
        # (a timeout notice, say), which are not what the tool wrote: when they
        # are all it holds, the tool's stderr log is still unread, and is read
        # below beside them. The offline explainer is not one of them. The uv
        # layer takes its line out of the notes because it quotes the log
        # itself, so it counts as the tool's text here and the log is not read
        # beside it (the docstring above says the same).
        tool_said_nothing = not "\n".join(self._tool_error_lines()).strip()
        values_were_read = False
        read_values: Optional[Tuple[str, ...]] = None
        stderr_withheld = False
        if stderr_text:
            values_were_read, read_values = True, guarded_values(self)
            if read_values is not None:
                stderr_text = text_without_values(stderr_text, read_values)
            else:
                # The hook raised or gave no usable answer, so nothing here can
                # hide the values the lines hold. They are not shown: the log
                # branch below names the stderr log, as it does when it meets
                # the same hook, and the closing branches say so when it cannot.
                stderr_text = ""
                stderr_withheld = True
        # ASH's notes, kept in the message whatever the log read does.
        notes_text = stderr_text if tool_said_nothing else ""
        notes_part = (
            f". Stderr: {head_and_tail(notes_text, _STDERR_EXCERPT_LIMIT)}"
            if notes_text
            else ""
        )
        log_path = None
        if results_file is not None:
            log_path = (
                Path(results_file).parent / f"{self.__class__.__name__}.stderr.log"
            )

        # _values_to_redact is read at most ONCE per failure: the stderr block
        # reads it when it quotes the log, and the notification block below
        # reuses that read instead of asking the hook a second time.
        log_unreadable = False
        if (not stderr_text or notes_text) and log_path is not None and not rejected:
            # The log keeps the tool's text verbatim, so a quoted env-read
            # value sits in it in clear. The whole pipeline -- the bounded
            # read with its edge trim, redaction BEFORE the cut, the cut,
            # and the continuation marker when the read stopped before the
            # log's end -- is the shared helpers' (plugin_base
            # read_log_bounded and shown_excerpt): a site cutting on its own
            # re-created the split-value leak one bound at a time. Under the
            # default stderr_preference="write" this read is the ONLY route
            # a uv run's resolver text reaches the failure message, so a uv
            # run's log gets the full uv layer with the run's own inputs
            # (through _uv_run_inputs_for_records: it reads a raising inputs
            # hook as no inputs, so the excerpt stays and gets the plain
            # value layer, the one policy every record site applies; a raise
            # from the rest of this setup drops the excerpt, see the except
            # below) while any other tool's log gets the neutral layer, since
            # the respelling premise is uv's.
            # _values_to_redact is still an overridable hook that can raise,
            # and a raise must not replace the scan's real error with its
            # own: then the excerpt is DROPPED and the message names the log
            # path -- never the raw log, which would print the env-read
            # values the redaction hides.
            trim_inputs: Tuple[str, ...] = ()
            # Not asked a second time when ASH's notes were redacted above.
            guarded = read_values if values_were_read else guarded_values(self)
            values_were_read, read_values = True, guarded
            if guarded is None:
                # The hook raised or gave no usable answer BEFORE the log was
                # read, so nothing here knows whether stderr was captured:
                # the text claims only what it can.
                detail += (
                    f"{notes_part}. Stderr could not be shown; see "
                    f"{log_path.as_posix()}"
                )
                return detail
            values: Tuple[str, ...] = guarded
            try:
                if getattr(self, "use_uv_tool", False):
                    from automated_security_helper.utils.uv_tool_runner import (
                        shown_uv_output,
                    )

                    inputs = self._uv_run_inputs_for_records()
                    # The read-edge trim also drops a tail that is a proper
                    # prefix of an input's spelling: the shower hides a uv
                    # run's inputs WHOLE, so a cut just after a glued
                    # extra's value ("bandit[sarifqz4b") is the same edge
                    # piece a value split leaves.
                    trim_inputs = inputs

                    def _show(raw: str) -> str:
                        return shown_uv_output(
                            raw,
                            values,
                            plugin_inputs=inputs,
                            tool_name=tool_name(self),
                            limit=None,
                        )
                else:

                    def _show(raw: str) -> str:
                        return shown_tool_stderr(raw, values)

            except Exception:  # noqa: BLE001 -- a raise in this setup drops the excerpt
                # Raised BEFORE the log was read, so nothing here knows
                # whether stderr was captured: the text claims only what it
                # can.
                detail += (
                    f"{notes_part}. Stderr could not be shown; see "
                    f"{log_path.as_posix()}"
                )
                return detail
            # The excerpt helper keeps the first `keep` characters, so a keep of
            # the excerpt limit here was a head-only cut BEFORE the head-and-tail
            # cut below, and the tool's last lines were gone before the cut that
            # was meant to keep them. The helper is given the whole bounded read
            # to redact and mark; head_and_tail makes the one cut, at the end.
            read_bound = _STDERR_EXCERPT_LIMIT * 32
            try:
                # Whole lines only when the bound cut the read: it ended inside a
                # line, and whatever the hook below hides, it cannot hide a
                # string whose rest was never read, so the piece of it that ends
                # the read would be quoted at the excerpt's tail. A log with no
                # line break in its read leaves nothing to quote, and the
                # excerpt is then the marker naming the log.
                raw_log, read_cut = read_log_bounded(
                    log_path, read_bound, values, trim_inputs, whole_lines=True
                )
            except Exception:  # noqa: BLE001 -- reading the log is best-effort
                raw_log, read_cut = "", False
                # A log that is there and could not be read (a link or a
                # FIFO at the name, a permission) is not a log with nothing in
                # it; one the tool never wrote is told apart below.
                log_unreadable = os.path.lexists(log_path)
            if raw_log or read_cut:
                try:
                    # The log is the tool's stderr as it wrote it, so the
                    # plugin's text-shaping hook (the one that hides what the
                    # plugin's tool echoes back from its own input) shapes it
                    # before the excerpt is built, as it shapes the stream
                    # the recorded lines come from. A hook that raises, or
                    # answers something that is not text, is a broken answer:
                    # the excerpt is dropped and the log is named below,
                    # never quoted unshaped.
                    shaped_log = self._tool_text_for_records(raw_log, "stderr")
                    if not isinstance(shaped_log, str):
                        raise TypeError("the text-shaping hook answered non-text")
                    excerpt = shown_excerpt(
                        shaped_log, read_cut, log_path, read_bound, _show
                    )
                except Exception:  # noqa: BLE001 -- see the comment above
                    detail += (
                        f"{notes_part}. Stderr was captured but could not be "
                        f"shown; see {log_path.as_posix()}"
                    )
                    return detail
                # ASH's notes first, then the tool's text from the log.
                stderr_text = "\n".join(part for part in (notes_text, excerpt) if part)

        if stderr_text:
            stderr_text = head_and_tail(stderr_text, _STDERR_EXCERPT_LIMIT)
            detail += f". Stderr: {stderr_text}"
            if log_unreadable and log_path is not None:
                # Only ASH's notes are shown, and the log that holds the tool's
                # text is there but could not be read: say so after them.
                detail += (
                    ". The tool's stderr log could not be read; see "
                    f"{log_path.as_posix()}"
                )
        elif stderr_withheld:
            detail += ". Stderr could not be shown"
            if log_path is not None:
                detail += f"; see {log_path.as_posix()}"
        elif rejected and log_path is not None:
            # Names the log rather than quoting it: the result was refused, so
            # its outputs were not opened.
            detail += (
                ". Stderr not read: ASH refused this result, so its outputs "
                f"(the stderr log at {log_path.as_posix()}) were not read"
            )
        elif log_unreadable and log_path is not None:
            detail += f". Stderr could not be read; see {log_path.as_posix()}"
        elif log_path is not None:
            detail += f". No stderr captured; checked {log_path.as_posix()}"
            if not log_path.exists():
                detail += ", which the tool did not write"
        else:
            detail += ". No stderr captured."

        # A rejected run's results file is not graded, but a tool can say there
        # why it failed: semgrep reports a rule file it cannot read as an
        # error-level SARIF notification and writes nothing on stderr.
        if not accepted and results_file is not None:
            results_path = Path(results_file)
            # The notifications are quoted only with the values to hide in
            # hand: a hook that raised or gave no usable answer leaves the
            # text unquoted and the file named below. (On the non-rejected
            # path such a hook already returned above with the stderr log
            # named; this read is the rejected path's, and the one read for
            # a failure whose stderr block did not need the hook.)
            if not values_were_read:
                read_values = guarded_values(self)
            reported = (
                _error_notifications(results_path, read_values)
                if read_values is not None
                else ""
            )
            if reported:
                detail += f". {results_path.as_posix()} reports: {reported}"
            elif not stderr_text:
                stdout_log = (
                    results_path.parent / f"{self.__class__.__name__}.stdout.log"
                )
                outputs = [
                    p.as_posix() for p in (results_path, stdout_log) if p.exists()
                ]
                if outputs:
                    detail += f". The tool's output is in {' and '.join(outputs)}"

        return detail

    ### Methods that require implementation by plugins.
    def validate_plugin(self) -> bool:
        """Validate scanner configuration and requirements.

        A standalone check for a plugin's author or a caller outside the scan:
        no code in this package calls it (tests/unit/base/
        test_validate_plugin_has_no_in_tree_caller.py names the callers and
        fails when one appears). A scan asks ``validate_plugin_dependencies``
        from ``_pre_scan`` instead and logs its own failure after it clears
        ``errors``, so running this first changes nothing a scan reports.
        """
        # A reason recorded while the scanner was built outranks any probe of
        # the tool, as in validate_plugin_dependencies: a tool that is present
        # does not make a scanner that refused to run satisfied.
        if self.dependency_unavailable_reason:
            # Redacted like every other place the reason is shown: it can name a
            # path or option the config read from the environment, and the line
            # is logged and kept in ``errors``, which the failure message and the
            # results file quote.
            self._plugin_log(
                self._text_without_hooked_values(
                    self.dependency_unavailable_reason,
                    f"{self.__class__.__name__} is unavailable",
                ),
                level=logging.ERROR,
            )
            self.dependencies_satisfied = False
            return False
        # Use enhanced validation that includes pre-installed tool detection
        validation_result = self._validate_tool_availability_with_pre_installed()

        # Log validation details
        if validation_result["available"]:
            self._plugin_log(
                f"Tool validation successful via {validation_result['validation_method']}",
                level=logging.INFO,
            )

            # Log any warnings
            for warning in validation_result.get("warnings", []):
                self._plugin_log(warning, level=logging.WARNING)

            self.dependencies_satisfied = True
            return True
        else:
            # Log validation errors
            for error in validation_result.get("errors", []):
                self._plugin_log(error, level=logging.ERROR)

            # Provide helpful offline mode message if applicable
            if self._is_offline_mode() and self.use_uv_tool:
                self._plugin_log(
                    f"Offline mode is enabled (ASH_OFFLINE, or this scanner's own options.offline) but tool '{self.command}' is not available. "
                    f"In offline mode, tools must be pre-installed. Please install '{self.command}' manually or disable offline mode.",
                    level=logging.ERROR,
                )

            self.dependencies_satisfied = False
            return False

    def safe_scan(
        self,
        target: Path,
        target_type: TargetType,
        global_ignore_paths: List[IgnorePathWithReason] | None = None,
        config: T | ScannerPluginConfigBase | None = None,
        *args,
        **kwargs,
    ) -> Any | SarifReport | CycloneDXReport:
        """
        Safely execute scanner against a target with comprehensive error handling.

        This is a wrapper around the scan method that catches exceptions and returns
        a structured error response instead of propagating exceptions.

        Args:
            target: Target to scan
            target_type: Type of target (source or converted)
            global_ignore_paths: List of paths to ignore globally
            config: Scanner configuration
            *args: Variable length argument list
            **kwargs: Arbitrary keyword arguments

        Returns:
            Dict containing scan results or error information
        """
        if global_ignore_paths is None:
            global_ignore_paths = []
        try:
            # Passed by keyword: a scan override reads them by name. *args is
            # accepted for signature compatibility and NOT forwarded: any
            # positional beside the keywords above collided with ``target``
            # and turned every such call into a TypeError that this handler
            # then reported as a scan failure (the ty-ignore that sat here was
            # silencing the checker saying exactly that).
            return self.scan(
                target=target,
                target_type=target_type,
                global_ignore_paths=global_ignore_paths,
                config=config,
                **kwargs,
            )
        except Exception as e:
            # The ONE guarded read of the values hook for this handler (the
            # rule of _values_to_redact), as _run_subprocess's handler reads it:
            # the exception can quote a value the config read from the
            # environment (a ScannerError carries the runner's text), and the
            # log, the stack trace and the response are all sinks. Without the
            # values only the exception's class is shown.
            read = guarded_values_read(self)
            if read.values is None:
                shown_error = (
                    f"{type(e).__name__} (text not shown: the plugin's values "
                    f"hook {read.failure()})"
                )
                stack_trace = "(stack trace not shown: the plugin's values hook failed)"
            else:
                shown_error = error_text(e, read.values)
                stack_trace = traceback_text(e, values=read.values)

            error_msg = f"{self.__class__.__name__} scanner failed: {shown_error}"
            ASH_LOGGER.error(error_msg)
            ASH_LOGGER.debug(f"Stack trace for scanner failure:\n{stack_trace}")

            # The response lists this failure once, ahead of the lines the run
            # recorded; the failure is then added to the scanner's error list.
            errors = [error_msg, *self.errors]
            self.errors.append(error_msg)

            # Return structured error response
            return {
                "scanner": self.__class__.__name__,
                "error": shown_error,
                "status": "failed",
                "findings": [],
                "errors": errors,
                "output": self.output,
                "stack_trace": stack_trace,
            }
