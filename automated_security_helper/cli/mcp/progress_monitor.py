# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Background scan-progress monitor for the ASH MCP server.
"""

import asyncio
import codecs
import json
import os
import stat
from pathlib import Path
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from mcp.server.mcpserver import Context

from automated_security_helper.cli.mcp_tools import (
    mcp_get_scan_progress,
    mcp_get_scan_results,
)
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.resource_management.scan_registry import (
    MCScanStatus,
)
from automated_security_helper.core.resource_management.scan_tracking import (
    _SEVERITY_SUMMARY_KEYS,
    UNKNOWN_SEVERITY,
    _report_once,
)
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.repeated_keys import loads_refusing_repeated_keys
from automated_security_helper.utils.terminal_text import raw_controls_on_one_line

logger = ASH_LOGGER

_HEARTBEAT_INTERVAL_SECONDS = 15
_MAX_WAIT_SECONDS = 1800
_INITIAL_SCANNER_ESTIMATE = 5
_PROGRESS_CEILING = 0.95

#: How often the workspace monitor looks for a newly-finished project. Slower than
#: the single-scan loop's 5 seconds because the unit being watched is a whole
#: project scan rather than one scanner.
_WORKSPACE_POLL_INTERVAL_SECONDS = 5.0

#: What a finished project scan leaves in its output directory.
_AGGREGATED_RESULTS_FILENAME = "ash_aggregated_results.json"


async def _safe_send(
    connection_alive: bool,
    coro_factory: Callable[[], Awaitable[None]],
    debug_msg: str,
) -> bool:
    """Invoke a context-emitting coroutine while preserving connection-alive semantics.

    The original implementation repeated try/except blocks that swallowed any
    exception, logged it at debug level, and flipped ``connection_alive`` to
    False. This helper centralizes that pattern. Calls are skipped when the
    connection is already known to be dead.
    """
    if not connection_alive:
        return False
    try:
        await coro_factory()
        return True
    except Exception as exc:
        logger.debug(f"{debug_msg}: {str(exc)}")
        return False


def _in_session(session_id: Optional[str]) -> Dict[str, Any]:
    """The keyword that reads the scan in the session that started it.

    The registry shows a scan only to its own session, so the monitor asks as
    that session. Omitted when there is none, which is the default session.
    """
    return {} if session_id is None else {"session_id": session_id}


async def _fetch_initial_scan_info(
    ctx: Context, scan_id: str, session_id: Optional[str] = None
) -> Optional[Tuple[Path, Path, Path]]:
    """Resolve the scan's working directory or report the failure to the client.

    Returns ``(directory_path, output_dir, ash_aggregated_results)`` on success,
    or ``None`` when the registry lookup fails or the directory path is missing.
    """
    registry_info = await mcp_get_scan_progress(
        scan_id=scan_id, **_in_session(session_id)
    )
    if not registry_info.get("success", False):
        # Through _safe_send like every other send of the monitor: a client that
        # is gone makes the send raise, and a bare send here landed that failure
        # in monitor_scan_progress's own handler, which sent a second error to
        # the same dead client and logged the dead send as a monitor failure.
        await _safe_send(
            True,
            lambda: ctx.error(  # ty: ignore[deprecated]
                raw_controls_on_one_line(
                    "Failed to get scan info: "
                    f"{registry_info.get('error', 'Unknown error')}"
                )
            ),
            "Failed to send scan-info error",
        )
        return None

    directory_path = registry_info.get("directory_path", "")
    if not directory_path:
        await _safe_send(
            True,
            lambda: ctx.error("Missing directory path in scan registry"),  # ty: ignore[deprecated]
            "Failed to send scan-info error",
        )
        return None

    directory_path_obj = Path(directory_path)
    output_dir = directory_path_obj / ".ash" / "ash_output"
    ash_aggregated_results = output_dir / "ash_aggregated_results.json"
    return directory_path_obj, output_dir, ash_aggregated_results


def _build_findings_summary(severity_counts: dict) -> str:
    """Render a comma-separated severity summary, matching the original format."""
    return ", ".join(
        f"{count} {severity.lower()}"
        for severity, count in severity_counts.items()
        if count > 0
    )


def _findings_in(final_results: dict) -> Tuple[int, dict, List[str], List[str]]:
    """The finding count and per-severity counts of a ``mcp_get_scan_results`` reply.

    The reply carries the aggregated results' ``summary_stats``: its
    ``severity_counts`` mapping and its ``total``, the number of findings that
    are not suppressed. It has never carried a top-level ``findings_count`` or
    ``severity_counts``, which is what this monitor used to read, so every
    completed scan was announced as having no findings whatever it found.

    ``total`` is read when it is a whole number of zero or more and not below
    the non-suppressed findings the buckets hold; otherwise the non-suppressed
    severities are summed, which is how the model derives it. A total below that
    sum cannot be a count of the findings, since the buckets hold more.

    The third item names what could not be read, so a count that is missing
    from the summary is never announced as a clean scan. A reply that records
    no count at all (no ``summary_stats``, one holding neither a
    ``severity_counts`` nor a ``total``, or one whose ``severity_counts`` holds
    no key and that has no ``total``) names that among its problems: only a
    recorded count that reads zero is a clean scan.

    The fourth item is the texts for counts that were read and disagree with the
    buckets: summary keys of ``severity_counts`` (a ``total`` or an
    ``actionable`` count) that declare findings beyond the buckets, or fewer
    than them, and a ``total`` of ``summary_stats`` below them. They are not
    among the problems: those counts were read, the findings beyond the buckets
    are in the counts returned, as unknown severity, and the buckets are
    counted whatever a total below them says. A bucket written under more than
    one spelling (``High`` and ``high``) is one bucket, with its counts added,
    and is named there too.
    """
    problems: List[str] = []
    notes: List[str] = []
    stats = final_results.get("summary_stats")
    if stats is None:
        problems.append("the reply records no summary_stats")
        return 0, {}, problems, notes
    if not isinstance(stats, dict):
        problems.append(f"summary_stats is a {type(stats).__name__}, not an object")
        return 0, {}, problems, notes
    if stats.get("severity_counts") is None and stats.get("total") is None:
        problems.append("summary_stats records neither severity_counts nor total")
        return 0, {}, problems, notes
    raw_counts = stats.get("severity_counts")
    severity_counts: Dict[str, int] = {}
    if raw_counts is not None:
        if not isinstance(raw_counts, dict):
            problems.append(
                "severity_counts of summary_stats is a "
                f"{type(raw_counts).__name__}, not an object"
            )
        else:
            severity_counts, unreadable, summary, folded = _readable_counts(raw_counts)
            if not raw_counts and stats.get("total") is None:
                problems.append(
                    "summary_stats records an empty severity_counts and no total"
                )
            if unreadable:
                problems.append(
                    f"severity count(s) {', '.join(unreadable)} of summary_stats "
                    "are not non-negative whole numbers"
                )
            if summary is not None:
                notes.append(
                    _summary_problem("severity_counts of summary_stats", summary)
                )
            for name in folded:
                notes.append(
                    _case_fold_problem("severity_counts of summary_stats", name)
                )
    total = stats.get("total")
    if total is not None and (
        isinstance(total, bool) or not isinstance(total, int) or total < 0
    ):
        problems.append(
            "total of summary_stats is not a non-negative whole number; "
            "the severities were summed instead"
        )
        total = None
    bucket_sum = sum(
        count
        for severity, count in severity_counts.items()
        if str(severity).lower() != "suppressed"
    )
    if total is None:
        total = bucket_sum
    elif total < bucket_sum:
        # Said on its own, as the summary keys are: the total was read, and the
        # findings the buckets hold are counted, never announced as fewer.
        notes.append(
            f"total of summary_stats ({total}) is below the {bucket_sum} "
            "finding(s) its severity buckets hold; the buckets are counted"
        )
        total = bucket_sum
    return total, severity_counts, problems, notes


async def _handle_scan_completed(
    ctx: Context,
    output_dir: Path,
    connection_alive: bool,
    session_id: Optional[str] = None,
) -> bool:
    """Emit completion progress + summary once the registry reports the scan completed.

    Returns the (possibly updated) ``connection_alive`` flag.

    The results are read as the scan's own session. A delivered tree's output
    sits inside that session's sandbox, which no operator grant names, so a
    read with no session is refused and the completion summary was never sent
    for a scan of a delivered tree.
    """
    connection_alive = await _safe_send(
        connection_alive,
        lambda: ctx.report_progress(
            progress=1.0,
            total=1.0,
            message="Scan completed, parsing results...",
        ),
        "Failed to send completion progress",
    )

    final_results = await mcp_get_scan_results(
        output_dir=str(output_dir), **_in_session(session_id)
    )
    if not final_results.get("success", False):
        # A scan that completed but whose results were refused is not silent: the
        # client is told the results could not be read, and why. The reply's
        # error is already shown text (create_error_response), so the log line
        # names the directory only: the client gets the reason once, in its
        # escaped form, and the log is not given the same text a second time.
        refused = (
            f"Scan completed, but its results could not be read: "
            f"{final_results.get('error') or 'no reason was given'}"
        )
        logger.warning(
            f"Scan completed, but its results could not be read ({output_dir})"
        )
        return await _safe_send(
            connection_alive,
            lambda: ctx.warning(raw_controls_on_one_line(refused)),  # ty: ignore[deprecated]
            "Failed to send completion warning",
        )

    findings_count, severity_counts, problems, notes = _findings_in(final_results)

    if problems:
        unreadable_message = (
            "Scan completed, but its finding counts could not be read: "
            + "; ".join(problems)
        )
        logger.warning(unreadable_message)
        connection_alive = await _safe_send(
            connection_alive,
            lambda: ctx.warning(raw_controls_on_one_line(unreadable_message)),  # ty: ignore[deprecated]
            "Failed to send completion warning",
        )

    for note in notes:
        # Summary keys that declare findings beyond the buckets, or fewer than
        # them, and a total below them: said on their own, since those counts
        # were read, and the counts sent below already hold what the buckets
        # leave out.
        logger.warning(note)
        connection_alive = await _safe_send(
            connection_alive,
            lambda: ctx.warning(raw_controls_on_one_line(note)),  # ty: ignore[deprecated]
            "Failed to send completion warning",
        )

    if findings_count > 0:
        summary = (
            f"Scan completed with {findings_count} findings: "
            + _build_findings_summary(severity_counts)
        )
    elif problems:
        # Counts that could not be read are never announced as a clean scan.
        return connection_alive
    else:
        summary = "Scan completed with no findings."

    return await _safe_send(
        connection_alive,
        lambda: ctx.info(raw_controls_on_one_line(summary)),  # ty: ignore[deprecated]
        "Failed to send completion summary",
    )


def _scan_status(progress_info: dict) -> Optional[MCScanStatus]:
    """The registry status a progress response carries, as a member.

    The ingest point for the response's ``status`` text: a value outside the
    vocabulary is ``None`` and matches no arm, as it matched no string before.
    """
    try:
        return MCScanStatus(progress_info.get("status"))
    except ValueError:
        return None


async def _handle_terminal_status(
    ctx: Context, progress_info: dict, connection_alive: bool
) -> bool:
    """Emit progress + final message for ``failed``/``incomplete``/``cancelled``."""
    status = _scan_status(progress_info)
    status_text = progress_info.get("status")
    connection_alive = await _safe_send(
        connection_alive,
        lambda: ctx.report_progress(
            progress=1.0,
            total=1.0,
            message=raw_controls_on_one_line(f"Scan {status_text}"),
        ),
        "Failed to send final status progress",
    )

    if status is MCScanStatus.FAILED:
        error_message = progress_info.get("error_message", "Unknown error")
        connection_alive = await _safe_send(
            connection_alive,
            lambda: ctx.error(  # ty: ignore[deprecated]
                raw_controls_on_one_line(f"Scan failed: {error_message}")
            ),
            "Failed to send completion message",
        )
    elif status is MCScanStatus.INCOMPLETE:
        names = ", ".join(
            row.get("scanner", "?")
            for row in progress_info.get("incomplete_scanners") or []
        )
        connection_alive = await _safe_send(
            connection_alive,
            lambda: ctx.warning(  # ty: ignore[deprecated]
                raw_controls_on_one_line(
                    "Scan finished with incomplete coverage; its results are partial"
                    + (f". Did not complete: {names}" if names else "")
                )
            ),
            "Failed to send completion message",
        )
    elif status is MCScanStatus.CANCELLED:
        connection_alive = await _safe_send(
            connection_alive,
            lambda: ctx.info("Scan was cancelled."),  # ty: ignore[deprecated]
            "Failed to send completion message",
        )
    return connection_alive


#: The most of a scanner's ``ASH.ScanResults.json`` the monitor reads for its
#: severity counts. The file is a few KiB; a sandboxed scanner writes into this
#: directory, so the read is bounded rather than trusting the size.
_MAX_SCANNER_RESULTS_BYTES = 16 * 1024 * 1024


def _read_scanner_severity(result_path: Path) -> Tuple[Optional[dict], Any, Any]:
    """Load a scanner's ASH.ScanResults.json and return its severity_counts dict
    (None when the file records none), with the finding_count and the status the
    file records beside it, as written: the caller reads them.

    encoding is explicit for the same reason as in ``cli/report.py``: ASH writes this
    file as UTF-8, and without an encoding text-mode open() uses the locale one,
    which on Windows is cp1252 and cannot decode a finding that quotes non-ASCII
    source.

    Opened without following a link at the name and without blocking, and read
    only when what was opened is a regular file, as the results readers in
    ``mcp_tools`` refuse a linked results file. The directory is one a sandboxed
    scanner writes; a plain ``open()`` there followed a link to any file the
    server can read, and blocked the event loop on a FIFO.
    """
    # The link check by name first: Windows has no O_NOFOLLOW, so the flag loop
    # below contributes nothing there and the open followed the link.
    if stat.S_ISLNK(os.lstat(result_path).st_mode):
        raise OSError(f"{result_path} is a link")
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_BINARY"):
        flags |= getattr(os, name, 0)
    fd = os.open(result_path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{result_path} is not a regular file")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw = f.read(_MAX_SCANNER_RESULTS_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > _MAX_SCANNER_RESULTS_BYTES:
        raise OSError(
            f"{result_path} is larger than {_MAX_SCANNER_RESULTS_BYTES} bytes"
        )
    # A key written twice in one object is refused by name: json.loads keeps the
    # last of two equal keys, so one count would silently replace the other.
    scanner_data = loads_refusing_repeated_keys(raw.decode("utf-8"))
    if not isinstance(scanner_data, dict):
        raise ValueError(
            f"{result_path} holds a {type(scanner_data).__name__}, not an object"
        )
    counts = scanner_data.get("severity_counts")
    if counts is not None and not isinstance(counts, dict):
        raise ValueError(
            f"severity_counts in {result_path} is a {type(counts).__name__}, "
            "not an object"
        )
    return counts, scanner_data.get("finding_count"), scanner_data.get("status")


class _SummaryNote(NamedTuple):
    """What the summary keys of a count object declare against its buckets.

    ``names`` are the summary keys, through ``repr``. ``unknown`` is how many
    findings the declared total holds beyond the buckets, which were counted as
    unknown severity; 0 means the declared total is below the buckets and
    nothing was added.
    """

    names: List[str]
    unknown: int


def _count_of(value: Any) -> Optional[int]:
    """The count *value* reads as, or None.

    A whole number of zero or more is a count, and so is a float that is one:
    ``2.0`` names the 2 that the final-report calculator reads it as, and the
    count is the integer, so every text prints ``2``. A boolean, a fraction, a
    negative number, an infinity, a NaN and anything that is not a number are
    not counts.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value.is_integer() and value >= 0:
        return int(value)
    return None


def _readable_counts(
    severity_counts: dict,
) -> Tuple[Dict[str, int], List[str], Optional[_SummaryNote], List[str]]:
    """The buckets that are whole numbers of zero or more, the other buckets'
    names, what the summary keys declare against the buckets, and the buckets
    written under more than one spelling.

    A negative bucket would cancel a positive one and a boolean or a fraction
    would be shown as a count, so each is left out and named (through ``repr``,
    never its value) rather than summed. A float that is a whole number is read
    as that number (``_count_of``).

    A bucket is read under its lower-case name, as the scan tracking views read
    it, so ``High`` and ``high`` are one bucket: their counts are added, never
    shown as two buckets, and the fourth item names that bucket once, by its
    lower-case name.

    A ``total`` or ``actionable`` key is no bucket, and is never worded as one.
    What the keys declare is the largest readable value among them, ``total``
    and ``actionable`` alike (the values are never added), so a total of zero
    beside a positive actionable count does not hide those findings. ASH's own
    total is the sum of the severity counts that are not suppressed, so a
    declared count above that sum declares findings the buckets do not hold: the
    difference is counted as unknown severity (added to an unknown bucket the
    object already holds), so a merged or hand-written file that records only a
    total keeps its findings. The third item then names the summary keys and the
    number. A declared count below the sum counts the buckets alone and the
    third item says so; one equal to it says nothing. With no readable summary
    value, an object that holds only summary keys is named among the unreadable
    counts: it never reads as a clean scan.
    """
    readable: Dict[str, int] = {}
    unreadable: List[str] = []
    totals: List[str] = []
    folded: List[str] = []
    # What the object declares: the largest readable value among its summary
    # keys, `total` and `actionable` alike, or None when none of them reads as
    # a count. The values are never added, and one never outranks another: a
    # total of zero beside an actionable count must not hide those findings.
    declared: Optional[int] = None
    for key, value in severity_counts.items():
        count = _count_of(value)
        summary_name = str(key).lower()
        if summary_name in _SEVERITY_SUMMARY_KEYS:
            # A total beside the buckets is no bucket: counted, it would add
            # findings that do not exist. Its name is kept for the texts, and a
            # readable value for what it declares.
            totals.append(repr(str(key)))
            if count is not None:
                declared = max(declared or 0, count)
        elif isinstance(key, str) and count is not None:
            # Keys that differ only in case are one bucket, read in lower case:
            # their counts are added, and the bucket is named once.
            name = key.lower()
            if name in readable and name not in folded:
                folded.append(name)
            readable[name] = readable.get(name, 0) + count
        else:
            unreadable.append(repr(str(key)))
    if declared is None:
        if totals and not readable:
            # Counts that are only totals record no bucket: never a clean scan.
            unreadable.extend(totals)
        return readable, unreadable, None, folded
    bucket_sum = sum(
        count for key, count in readable.items() if key.lower() != "suppressed"
    )
    if declared < bucket_sum:
        return readable, unreadable, _SummaryNote(totals, 0), folded
    if declared == bucket_sum:
        return readable, unreadable, None, folded
    # The object declares findings its buckets do not hold. They are findings
    # too: the difference is counted as unknown severity, under an unknown
    # bucket the object already holds in any letter case, else a new one.
    unknown_key = next(
        (key for key in readable if key.lower() == UNKNOWN_SEVERITY), UNKNOWN_SEVERITY
    )
    beyond = declared - bucket_sum
    readable[unknown_key] = readable.get(unknown_key, 0) + beyond
    return readable, unreadable, _SummaryNote(totals, beyond), folded


def _summary_problem(where: str, note: _SummaryNote) -> str:
    """The text for summary keys that declare findings beyond the buckets, or fewer.

    *where* names the object (a locator, never a value).
    """
    names = ", ".join(note.names)
    if note.unknown:
        return (
            f"{where} records summary count(s) {names} beyond its severity "
            f"buckets, and {note.unknown} finding(s) were counted as unknown "
            "severity"
        )
    return (
        f"{where} records a total below its severity buckets; the buckets are "
        f"counted and summary count(s) {names} are not"
    )


def _case_fold_problem(where: str, name: str) -> str:
    """The text for a bucket written under more than one spelling.

    *where* names the object (a locator, never a value); *name* is the bucket's
    lower-case name, which is a key of the count object, not a value.
    """
    return (
        f"{where}: severity count {name!r} written in more than one case; "
        "the values are added together"
    )


def _count_beyond_the_buckets(
    result_path: Path, severity_counts: Dict[str, int], finding_count: Any
) -> Optional[str]:
    """Count the findings a file's ``finding_count`` holds beyond its buckets.

    ASH's ``finding_count`` counts every finding of the target, the suppressed
    ones included, so what it holds beyond all the readable buckets is a finding
    that no bucket names. The difference is added to the unknown bucket (one the
    object already holds in any letter case, else a new one), as a total beyond
    the buckets is in ``_readable_counts``, and the returned text names the file
    and the number. A count that cannot be read, or that is at or below what the
    buckets hold, adds nothing and says nothing.
    """
    recorded = _count_of(finding_count)
    if recorded is None:
        return None
    beyond = recorded - sum(severity_counts.values())
    if beyond <= 0:
        return None
    unknown_key = next(
        (key for key in severity_counts if key.lower() == UNKNOWN_SEVERITY),
        UNKNOWN_SEVERITY,
    )
    severity_counts[unknown_key] = severity_counts.get(unknown_key, 0) + beyond
    return (
        f"Result file {result_path} records finding_count {recorded} beyond its "
        f"severity buckets, and {beyond} finding(s) were counted as unknown "
        "severity"
    )


#: The words for a status that is none of ASH's five, in a message about a file
#: that counts no finding. The value the file wrote is never part of a message.
_STATUS_NOT_RECOGNIZED = "not recognized"

#: The statuses a scanner's results file records when the scanner did not pass,
#: as ASH spells them.
_NOT_PASSED = frozenset(
    status.value for status in ScannerStatus if status is not ScannerStatus.PASSED
)


def _status_against_clean(recorded_status: Any) -> Optional[str]:
    """What the status a results file records says against reading its zero counts
    as a clean scan.

    None when the counts speak for themselves: no status is recorded, or it is
    PASSED in any letter case. Otherwise the words that name the status in a
    message: one of ASH's other four (FAILED, ERROR, MISSING, SKIPPED), as ASH
    spells it, or ``_STATUS_NOT_RECOGNIZED`` for any other value. A scanner that
    did not pass, or whose status cannot be read, has not said that it found
    nothing. The value the file wrote is never returned: a sandboxed scanner writes
    this file, and what it wrote is not repeated to the client.
    """
    if recorded_status is None:
        return None
    if isinstance(recorded_status, str):
        name = recorded_status.upper()
        if name == ScannerStatus.PASSED.value:
            return None
        if name in _NOT_PASSED:
            return name
    return _STATUS_NOT_RECOGNIZED


def _format_scanner_message(
    scanner_name: str,
    target_type: str,
    severity_counts: dict,
    unreadable: Sequence[str] = (),
    status_word: Optional[str] = None,
    unrecorded: bool = False,
) -> str:
    """Build the human-readable progress message for a single completed scanner.

    A scanner with a count that could not be read is never "No issues found":
    the message says which counts were left out. Nor is one whose file counts no
    finding and records a status other than PASSED (*status_word*, the words
    ``_status_against_clean`` gives for it): a scanner that did not pass has
    findings or has not said what it found, so its counts are named as unread,
    with the status. Nor is one whose file records no count at all
    (*unrecorded*): only a recorded count that reads zero is a clean scan, and
    the words are those of a completed scan's reply that records none.
    """
    prefix = f"{scanner_name} completed {target_type} scan: "
    finding_count = sum(severity_counts.values())
    parts = []
    if finding_count > 0:
        parts.append(_build_findings_summary(severity_counts))
    if unreadable:
        parts.append(f"severity count(s) {', '.join(unreadable)} could not be read")
        return prefix + "; ".join(parts)
    if finding_count > 0:
        return prefix + parts[0]
    if unrecorded:
        return f"{prefix}its finding counts could not be read"
    if status_word is not None:
        return f"{prefix}its finding counts could not be read (status {status_word})"
    return f"{prefix}No issues found"


async def _emit_scanner_progress(
    ctx: Context,
    scanner_name: str,
    target_type: str,
    progress: float,
    message: str,
    connection_alive: bool,
) -> bool:
    """Send the scanner-completed progress + debug pair, tracking liveness."""
    connection_alive = await _safe_send(
        connection_alive,
        lambda: ctx.report_progress(
            progress=progress,
            total=1.0,
            message=raw_controls_on_one_line(message),
        ),
        "Failed to send progress update",
    )
    connection_alive = await _safe_send(
        connection_alive,
        lambda: ctx.debug(  # ty: ignore[deprecated]
            raw_controls_on_one_line(
                f"Scanner progress: {scanner_name}/{target_type} - "
                f"{int(progress * 100)}%"
            )
        ),
        "Failed to send debug message",
    )
    return connection_alive


#: What a UTF-8 byte order mark decodes to when the file is read as plain UTF-8.
_BYTE_ORDER_MARK = codecs.BOM_UTF8.decode("utf-8")


def _more_text_cannot_cure(exc: json.JSONDecodeError) -> bool:
    """True for a JSON syntax error that writing more of the file cannot fix.

    "Extra data" is a whole document followed by more text: what is written
    after it does not take it away. A byte order mark sits at the start, and the
    file is read as plain UTF-8, so the mark reaches the parser, which refuses
    it; text added at the end does not reach it either.
    """
    return exc.msg == "Extra data" or exc.doc.startswith(_BYTE_ORDER_MARK)


def _is_cut_document(exc: BaseException) -> bool:
    """True when *exc* says a file's text ends before its document does.

    A JSON syntax error is that, except the two that more text cannot cure
    (``_more_text_cannot_cure``). A repeated key is not: it is refused for good,
    by name, as a ``RepeatedKeyError`` that is no JSON syntax error. Neither is a
    document that is not an object. UTF-8 cut off at the very end of the input is
    that too: CPython says "unexpected end of data" only for a sequence that
    stops there. Such a file may still be being written.

    A repeated key in a document that is also cut, or is followed by text, raises
    that syntax error and not the repeat: the repeat is looked for only in a
    document that parses whole.
    """
    if isinstance(exc, UnicodeDecodeError):
        return exc.reason == "unexpected end of data"
    if isinstance(exc, json.JSONDecodeError):
        return not _more_text_cannot_cure(exc)
    return False


async def _process_scanner_result(
    ctx: Context,
    result_path: Path,
    completed_scanners: set,
    total_scanners_estimate: int,
    connection_alive: bool,
) -> Tuple[bool, bool]:
    """Process a single scanner result file.

    Returns ``(connection_alive, progress_updated)``. ``progress_updated`` is
    True iff this call advanced the completed-scanners set (and therefore
    emitted progress). Errors during file parsing are logged and reported as a
    warning to the client without aborting the loop.

    A file whose text ends before its document does may still be being written.
    It stays out of the completed-scanners set, so the next pass reads it again
    and sends its line once it is whole, and it is named once per version of the
    file, not once per pass. A pass that meets the version it has already named
    finds that nothing has written to the file since, and the refusal is final
    then: a file that stays cut is read twice, not on every pass for the rest of
    the scan. Every other refusal is final at once: the scanner counts as
    finished and the file is not read again. That includes text after a whole
    document and a byte order mark, which writing more of the file cannot cure.
    """
    scanner_name = result_path.parent.parent.name
    target_type = result_path.parent.name
    scanner_key = f"{scanner_name}/{target_type}"

    if scanner_key in completed_scanners:
        return connection_alive, False

    try:
        counts, recorded_count, recorded_status = _read_scanner_severity(result_path)
        # The scanner is finished once its file has been read whole: a file cut
        # off mid-write never reaches this line, and is read again.
        completed_scanners.add(scanner_key)
        severity_counts, unreadable, summary, folded = _readable_counts(counts or {})
        if unreadable:
            unreadable_message = (
                f"Severity count(s) {', '.join(unreadable)} in {result_path} could "
                "not be read; the progress message leaves them out"
            )
            logger.warning(unreadable_message)
            connection_alive = await _safe_send(
                connection_alive,
                lambda: ctx.warning(raw_controls_on_one_line(unreadable_message)),  # ty: ignore[deprecated]
                "Failed to send warning message",
            )
        notes: List[str] = []
        if summary is not None:
            # The file's summary keys declare findings beyond its buckets (the
            # kept counts hold them as unknown severity) or fewer than them:
            # said once with the file, beside the message that words the counts.
            notes.append(_summary_problem(f"Result file {result_path}", summary))
        for name in folded:
            # One bucket written under two spellings: counted once, and named
            # once with the file, beside the message that words the counts.
            notes.append(_case_fold_problem(f"Result file {result_path}", name))
        beyond = _count_beyond_the_buckets(result_path, severity_counts, recorded_count)
        if beyond is not None:
            notes.append(beyond)
        # A file that holds no bucket, no summary key and no finding count records
        # no count at all: it is named, and nothing it says is a clean scan.
        unrecorded = not counts and _count_of(recorded_count) is None
        if unrecorded:
            notes.append(
                f"Result file {result_path} records neither severity_counts nor "
                "finding_count"
            )
        # A file that counts no finding is a clean scan only when it says it
        # passed or says nothing of its status. FAILED, ERROR, MISSING, SKIPPED
        # and any other value are named, since that scanner has not said it found
        # nothing. A file that records no count is named above, and one with an
        # unreadable count says so in its line, so neither says its status again.
        no_finding_counted = (
            not unreadable and not unrecorded and sum(severity_counts.values()) == 0
        )
        status_word = (
            _status_against_clean(recorded_status) if no_finding_counted else None
        )
        if status_word is not None:
            status_text = (
                "a status that is not recognized"
                if status_word == _STATUS_NOT_RECOGNIZED
                else f"status {status_word}"
            )
            notes.append(
                f"Result file {result_path} records {status_text} and counts no "
                "finding, so it is not announced as a clean scan"
            )
        for note in notes:
            logger.warning(note)
            connection_alive = await _safe_send(
                connection_alive,
                lambda: ctx.warning(raw_controls_on_one_line(note)),  # ty: ignore[deprecated]
                "Failed to send warning message",
            )
        message = _format_scanner_message(
            scanner_name,
            target_type,
            severity_counts,
            unreadable,
            status_word=status_word,
            unrecorded=unrecorded,
        )
        progress = min(
            len(completed_scanners) / total_scanners_estimate, _PROGRESS_CEILING
        )
        connection_alive = await _emit_scanner_progress(
            ctx, scanner_name, target_type, progress, message, connection_alive
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        # Format the message eagerly instead of closing over `exc`. Python deletes
        # the `except ... as` name when the handler exits, so a lambda that reads
        # `exc` raises NameError rather than reporting the original error if it is
        # ever called after the handler unwinds. It happens to work today only
        # because _safe_send invokes the callable before returning.
        warning_message = f"Error processing scanner results for {scanner_name}/{target_type}: {str(exc)}"
        # A read that failed on a cut file leaves the scanner out of the set: the
        # file is named once per version and read again on the next pass, since
        # something may still be writing it. Any other refusal is final, and the
        # scanner counts as finished.
        cut = scanner_key not in completed_scanners and _is_cut_document(exc)
        if cut:
            said = _report_once(result_path, warning_message, warning_message)
            if not said:
                # This version of the file was refused, and named, on an earlier
                # pass, and nothing has written to it since: another read would
                # find the same text. A cut file that stops changing is final.
                cut = False
        else:
            logger.warning(warning_message)
            said = True
        if not cut:
            completed_scanners.add(scanner_key)
        if said:
            connection_alive = await _safe_send(
                connection_alive,
                lambda: ctx.warning(raw_controls_on_one_line(warning_message)),  # ty: ignore[deprecated]
                "Failed to send warning message",
            )
        return connection_alive, not cut

    return connection_alive, True


async def _emit_heartbeat(
    ctx: Context,
    completed_scanners: set,
    total_scanners_estimate: int,
    connection_alive: bool,
) -> bool:
    """Send a periodic heartbeat progress update."""
    progress = min(
        len(completed_scanners) / max(total_scanners_estimate, 1),
        _PROGRESS_CEILING,
    )
    return await _safe_send(
        connection_alive,
        lambda: ctx.report_progress(
            progress=progress,
            total=1.0,
            message=raw_controls_on_one_line(
                f"Scan in progress ({len(completed_scanners)}/"
                f"{total_scanners_estimate} scanners completed)"
            ),
        ),
        "Failed to send heartbeat",
    )


def _sleep_interval_for(completed_count: int) -> int:
    """Backoff schedule: faster polling early, slower once scanners report in."""
    if completed_count == 0:
        return 5
    if completed_count < 2:
        return 8
    return 10


def _update_scanner_estimate(scanner_results: list, current_estimate: int) -> int:
    """Infer scanner count from result paths; never shrink below current estimate."""
    if not scanner_results:
        return current_estimate
    scanner_dirs = {path.parent.parent.name for path in scanner_results}
    return max(current_estimate, len(scanner_dirs) * 2)


async def _send_initial_progress(ctx: Context) -> bool:
    """Send the 'scan started' update; returns False if the client is gone."""
    return await _safe_send(
        True,
        lambda: ctx.report_progress(
            progress=0.0,
            total=1.0,
            message="Scan started, initializing scanners...",
        ),
        "Failed to send initial progress update in monitor",
    )


async def _report_lost_scan(
    ctx: Context, scan_id: str, progress_info: dict, connection_alive: bool
) -> bool:
    """Tell the client the registry stopped answering for ``scan_id``."""
    message = (
        f"Scan {scan_id} is no longer tracked by the server: "
        f"{progress_info.get('error', 'Unknown error')}"
    )
    return await _safe_send(
        connection_alive,
        lambda: ctx.error(raw_controls_on_one_line(message)),  # ty: ignore[deprecated]
        "Failed to send lost-scan error",
    )


async def _run_monitor_loop(
    ctx: Context,
    scan_id: str,
    output_dir: Path,
    connection_alive: bool,
    session_id: Optional[str] = None,
) -> None:
    """Poll-and-emit loop until the scan finishes, fails, cancels, or times out."""
    completed_scanners: set = set()
    total_scanners_estimate = _INITIAL_SCANNER_ESTIMATE
    start_time = asyncio.get_event_loop().time()
    last_progress_time = start_time

    while True:
        current_time = asyncio.get_event_loop().time()

        if current_time - start_time > _MAX_WAIT_SECONDS:
            # Honors connection_alive like the loop's other sends: nothing is
            # sent into a client the loop already knows is gone, and a send that
            # fails here is one failed send, not a monitor failure.
            await _safe_send(
                connection_alive,
                lambda: ctx.warning(  # ty: ignore[deprecated]
                    raw_controls_on_one_line(
                        f"Scan monitoring timed out after {_MAX_WAIT_SECONDS} seconds"
                    )
                ),
                "Failed to send timeout warning",
            )
            return

        # The registry's status decides when the scan is over, never the presence
        # of the aggregated results file. That file is there before the scan ends
        # when the previous scan's results were not set aside (clean_output off),
        # it is put back when a scan fails or is cancelled without results, and
        # the SCAN phase writes it before the REPORT phase has run; each of those
        # was announced as a completed scan with the file's findings.
        progress_info = await mcp_get_scan_progress(
            scan_id=scan_id, **_in_session(session_id)
        )
        if not progress_info.get("success", False):
            # The registry no longer answers for the scan: its entry is gone, or
            # the session that owns it ended. No status will ever arrive, so
            # this is an ending, reported once; polling on left the monitor
            # running for the rest of _MAX_WAIT_SECONDS on a scan nobody tracks.
            await _report_lost_scan(ctx, scan_id, progress_info, connection_alive)
            return
        status = _scan_status(progress_info)
        if status is MCScanStatus.COMPLETED:
            await _handle_scan_completed(
                ctx, output_dir, connection_alive, session_id=session_id
            )
            return
        if status in (
            MCScanStatus.FAILED,
            MCScanStatus.INCOMPLETE,
            MCScanStatus.CANCELLED,
        ):
            await _handle_terminal_status(ctx, progress_info, connection_alive)
            return

        # Blocking glob on the event loop, once per pass of this polling loop.
        scanner_results = list(output_dir.glob("scanners/**/ASH.ScanResults.json"))  # noqa: ASYNC240
        total_scanners_estimate = _update_scanner_estimate(
            scanner_results, total_scanners_estimate
        )

        progress_updated = False
        for result_path in scanner_results:
            connection_alive, was_new = await _process_scanner_result(
                ctx,
                result_path,
                completed_scanners,
                total_scanners_estimate,
                connection_alive,
            )
            if was_new:
                progress_updated = True
                last_progress_time = current_time

        if (
            not progress_updated
            and connection_alive
            and (current_time - last_progress_time) >= _HEARTBEAT_INTERVAL_SECONDS
        ):
            connection_alive = await _emit_heartbeat(
                ctx, completed_scanners, total_scanners_estimate, connection_alive
            )
            last_progress_time = current_time

        await asyncio.sleep(_sleep_interval_for(len(completed_scanners)))


def _results_file_state(output_dir: Path) -> Optional[Tuple[int, int, int, int]]:
    """Identity and version of a project's aggregated results file, or None.

    Device, inode, modification time in nanoseconds and size: a file that was
    rewritten, replaced or newly written differs in at least one of them from
    the same name read earlier. Read with ``lstat`` so a link at the name is
    the link, not what it points at.
    """
    try:
        st = os.lstat(output_dir / _AGGREGATED_RESULTS_FILENAME)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


ResultsFileState = Optional[Tuple[int, int, int, int]]


def results_files_before(
    project_outputs: Dict[str, Path],
) -> Dict[str, ResultsFileState]:
    """What each project's aggregated results file is now, keyed as ``project_outputs``.

    For :func:`monitor_workspace_progress`'s ``before``: taken by the caller
    before it touches the output directories, so the monitor compares against
    the file the previous scan left, not against an absence its own set-aside
    made.
    """
    return {key: _results_file_state(out) for key, out in project_outputs.items()}


async def monitor_workspace_progress(
    report_progress: Callable[..., Awaitable[None]],
    project_outputs: Dict[str, Path],
    *,
    poll_interval: float = _WORKSPACE_POLL_INTERVAL_SECONDS,
    before: Optional[Dict[str, ResultsFileState]] = None,
) -> None:
    """Report a workspace scan's progress as completed projects over total projects.

    Why the denominator is projects and not scanners
    -----------------------------------------------
    ``ctx.report_progress`` carries three fields -- progress, total, message -- and
    none of them is a project, so a workspace scan's shape has to be flattened into
    them. Counting projects is the only flattening that terminates.

    Summing per-project scanner fractions does not. ``_update_scanner_estimate``
    only ever raises its estimate (``max`` against the current value) as more
    scanner result files appear, and ``_PROGRESS_CEILING`` caps each project below
    1.0, so a project's own fraction never reaches one and its denominator keeps
    growing. Adding N of those together produces a number that drifts and never
    arrives, which is worse than a coarse count: a client watching it cannot tell
    a stalled scan from a slow one.

    So progress is the count of finished projects and total is the count of
    projects, which is what an MCP client renders as "3/7". The project key travels
    in the message, since there is no field for it.

    Args:
        report_progress: An awaitable taking ``progress``, ``total`` and
            ``message`` as keywords. ``Context.report_progress`` satisfies this;
            it is taken as a callable rather than a ``Context`` so the caller can
            run a workspace scan with no client attached.
        project_outputs: ``{project key: that project's output directory}``. The
            monitor watches for ``ash_aggregated_results.json`` appearing in each.
        poll_interval: Seconds between sweeps.
        before: What each project's aggregated results file was before the run
            touched its directory (:func:`results_files_before`); read here when
            not given. The workspace scan sets previous results aside before this
            monitor starts, so a snapshot taken here read every file as absent,
            and a failed project's restore of its previous file, which the run's
            settle makes while this monitor still polls, counted as its
            completion.

    Failure modes
    -------------
    * A project whose scan fails writes no aggregated-results file, so it never
      counts as complete and the monitor simply stops short. The verdict comes from
      the tool's return value, not from here; this is a liveness signal.
    * The caller cancels this task once execution returns, so the loop does not
      have to detect the end of the run.
    * A send that fails means the client is gone, and the monitor stops rather
      than looping for the rest of the scan emitting into a closed connection.
    """
    total = len(project_outputs)
    if total == 0:
        return

    completed: set = set()
    # What each project's aggregated results file was before the run touched
    # the directories, or when the monitor started when the caller took no
    # snapshot. A project is complete when that file is not what it was then: a
    # file the previous scan left (clean_output off) or that a failed project's
    # restore put back is the same file, and counted a project that never
    # finished, or had not started, as complete.
    if before is None:
        before = results_files_before(project_outputs)
    else:
        before = {key: before.get(key) for key in project_outputs}
    connection_alive = await _safe_send(
        True,
        lambda: report_progress(
            progress=0.0,
            total=float(total),
            message=raw_controls_on_one_line(
                f"Workspace scan started: 0/{total} projects complete"
            ),
        ),
        "Failed to send initial workspace progress update",
    )

    while connection_alive and len(completed) < total:
        for key, output_dir in project_outputs.items():
            if key in completed:
                continue
            state = _results_file_state(output_dir)
            if state is None or state == before[key]:
                continue
            completed.add(key)
            connection_alive = await _safe_send(
                connection_alive,
                # key and count bound now: the loop rebinds both, and a late
                # closure would report whichever project the sweep reached last.
                lambda k=key, done=len(completed): report_progress(
                    progress=float(done),
                    total=float(total),
                    message=raw_controls_on_one_line(
                        f"{k} complete ({done}/{total} projects)"
                    ),
                ),
                "Failed to send workspace progress update",
            )
            if not connection_alive:
                return
        if len(completed) >= total:
            return
        await asyncio.sleep(poll_interval)


async def monitor_scan_progress(
    ctx: Context, scan_id: str, session_id: Optional[str] = None
) -> None:
    """
    Monitor scan progress and report updates via the MCP context.

    Resilient to connection closures: if the client disconnects the monitor
    continues silently until the scan finishes or times out.

    Args:
        ctx: MCP context for reporting progress/log messages.
        scan_id: The scan ID returned by run_ash_scan.
        session_id: The session that started the scan, which is the only one
            the registry shows it to. None is the default session.
    """
    connection_alive = True
    try:
        scan_info = await _fetch_initial_scan_info(ctx, scan_id, session_id)
        if scan_info is None:
            return
        _, output_dir, _ = scan_info

        connection_alive = await _send_initial_progress(ctx)

        await _run_monitor_loop(
            ctx,
            scan_id,
            output_dir,
            connection_alive,
            session_id,
        )
    except asyncio.CancelledError:
        logger.info(f"Scan monitoring cancelled for scan_id: {scan_id}")
        await _safe_send(
            connection_alive,
            lambda: ctx.info("Scan monitoring stopped."),  # ty: ignore[deprecated]
            "Failed to send cancellation message",
        )
    except Exception as exc:
        # Eager format, same reason as the handler in _process_scanner_result
        # above: `exc` is unbound once this handler exits, so a lambda reading it
        # would raise NameError in place of the real error.
        error_message = f"Error monitoring scan progress: {str(exc)}"
        logger.exception(error_message)
        await _safe_send(
            connection_alive,
            lambda: ctx.error(raw_controls_on_one_line(error_message)),  # ty: ignore[deprecated]
            "Failed to send error message to client",
        )
