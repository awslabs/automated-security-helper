"""The progress monitor never reads a count it cannot read as a clean scan.

The monitor announces each scanner's findings as its results file lands and
summarizes the scan when it completes. One bad count, one bad file or a refused
results reply must be said to the client and to the log, and the announcements
of the other scanners must be unchanged.
"""

import asyncio
import os
import re
import sys
from unittest.mock import AsyncMock

import pytest

from automated_security_helper.cli.mcp import progress_monitor
from automated_security_helper.core.resource_management import scan_tracking
from automated_security_helper.core.resource_management.error_handling import (
    MCPResourceError,
    create_error_response,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    client_texts,
    fake_context,
    padded_to,
    progress_messages,
    returns_within,
    symlink_where_allowed,
    target_file,
    with_undecodable_inside,
    write_target_bytes,
    write_target_text,
)

pytestmark = pytest.mark.unit

MONITOR_DOCUMENTS = {
    "bandit": {"scanner_name": "bandit", "severity_counts": {"high": 2, "medium": 1}},
    "semgrep": {
        "scanner_name": "semgrep",
        "severity_counts": {"critical": 1, "low": 3},
    },
    "grype": {"scanner_name": "grype", "severity_counts": {"low": 1}},
}

CONTROL = [
    "bandit completed source scan: 2 high, 1 medium",
    "semgrep completed source scan: 1 critical, 3 low",
    "grype completed source scan: 1 low",
]


def case_fold_text(name):
    """What the monitor says of the bucket *name* written under two spellings."""
    return (
        f"severity count {name!r} written in more than one case; "
        "the values are added together"
    )


def run_monitor(tmp_path, texts=None, raw=None, prepare=None, completed=None):
    """Write the three files, process each in order, return (ctx, files).

    *completed* is the set of finished scanners the monitor keeps between its
    passes; it is a new set when none is given.
    """
    out = tmp_path / "proj" / ".ash" / "ash_output"
    files = {}
    for name, document in MONITOR_DOCUMENTS.items():
        if raw and name in raw:
            files[name] = write_target_bytes(out, name, raw[name])
        elif prepare is not None and name == "semgrep":
            files[name] = prepare(out)
        else:
            text = (texts or {}).get(name, json_text(document))
            files[name] = write_target_text(out, name, text)
    ctx = fake_context()
    completed = set() if completed is None else completed

    async def process_all():
        for name in MONITOR_DOCUMENTS:
            await progress_monitor._process_scanner_result(
                ctx, target_file(out, name), completed, 3, True
            )

    asyncio.run(process_all())
    return ctx, files


def semgrep_only(document):
    return {"semgrep": json_text(document)}


def assert_siblings_unchanged(messages):
    assert len(messages) == len(CONTROL)
    assert messages[0] == CONTROL[0]
    assert messages[-1] == CONTROL[2]


def semgrep_counts(counts):
    """Semgrep's document with *counts* as its severity counts and CANARY in a
    member beside them, where no count reads it."""
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts", counts)
    return with_member(mutated, "", "note", CANARY)


def log_texts(capture):
    return [record.getMessage() for record in ash_warnings(capture)]


def said(texts, *needles):
    """The texts that hold every needle."""
    return [text for text in texts if all(needle in text for needle in needles)]


def assert_said_once(capture, ctx, *needles):
    """One WARNING on the ash logger and one client warning hold every needle."""
    assert len(said(log_texts(capture), *needles)) == 1, log_texts(capture)
    warnings = client_texts(ctx, "warning")
    assert len(said(warnings, *needles)) == 1, warnings


def assert_nothing_else_said(capture, ctx, count):
    """The monitor said *count* texts to the log and *count* to the client."""
    assert len(log_texts(capture)) == count, log_texts(capture)
    assert len(client_texts(ctx, "warning")) == count, client_texts(ctx, "warning")


def residual_needles(where, names, beyond):
    """What the text for a total beyond the buckets holds."""
    return (
        where,
        "summary count(s)",
        *names,
        "beyond its severity buckets",
        f"{beyond} finding(s) were counted as unknown severity",
    )


def assert_no_summary_bucket(message):
    """No word of the message counts a total or an actionable bucket."""
    assert re.search(r"\d+ (total|actionable)", message, re.IGNORECASE) is None, message


def assert_nothing_echoed(capture, ctx):
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed(progress_messages(ctx))
    for level in ("debug", "info", "warning", "error"):
        assert_not_echoed(client_texts(ctx, level))


def test_the_control_announces_every_scanner(tmp_path, capture):
    ctx, _files = run_monitor(tmp_path)
    assert progress_messages(ctx) == CONTROL
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_counts_that_are_not_an_object_never_read_as_clean(tmp_path, capture):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts", [CANARY])
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages == [CONTROL[0], CONTROL[2]]
    assert not any("No issues found" in message for message in messages)
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    for needle in ("semgrep/source", "severity_counts in", "not an object"):
        assert needle in warnings[0]
    assert_ash_warning_naming(
        capture, "semgrep/source", "severity_counts in", "not an object"
    )
    assert_not_echoed(warnings)
    assert_not_echoed(ash_messages(capture))


def test_a_missing_count_object_reads_as_nothing_recorded(tmp_path, capture):
    mutated = without_member(MONITOR_DOCUMENTS["semgrep"], "/severity_counts")
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    # The document records neither a count object nor a finding count, so the
    # line says its counts could not be read, as a completed scan's does.
    assert progress_messages(ctx) == [
        CONTROL[0],
        "semgrep completed source scan: its finding counts could not be read",
        CONTROL[2],
    ]
    assert_said_once(
        capture,
        ctx,
        str(files["semgrep"]),
        "records neither severity_counts nor finding_count",
    )
    assert_nothing_else_said(capture, ctx, 1)


def test_an_empty_count_object_reads_as_nothing_recorded(tmp_path, capture):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts", {})
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: its finding counts could not be read"
    )
    assert_siblings_unchanged(messages)
    assert_said_once(
        capture,
        ctx,
        str(files["semgrep"]),
        "records neither severity_counts nor finding_count",
    )
    assert_nothing_else_said(capture, ctx, 1)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            {"scanner_name": "semgrep", "severity_counts": {"critical": 0}},
            id="a-bucket-of-zero",
        ),
        pytest.param(
            {"scanner_name": "semgrep", "finding_count": 0},
            id="a-finding-count-of-zero",
        ),
        pytest.param(
            {"scanner_name": "semgrep", "severity_counts": {}, "finding_count": 0},
            id="an-empty-count-object-and-a-finding-count-of-zero",
        ),
    ],
)
def test_a_recorded_count_of_zero_is_a_clean_scanner(tmp_path, capture, document):
    # A count that is recorded and reads zero is a clean scan, whichever of the
    # buckets or the finding count records it.
    ctx, _files = run_monitor(tmp_path, semgrep_only(document))
    assert progress_messages(ctx) == [
        CONTROL[0],
        "semgrep completed source scan: No issues found",
        CONTROL[2],
    ]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "status",
    [
        pytest.param("ERROR", id="an-error-status"),
        pytest.param("MISSING", id="a-missing-status"),
    ],
)
def test_a_status_and_no_count_never_reads_as_clean(tmp_path, capture, status):
    # The document records how the scanner ended and no count at all: neither a
    # severity_counts nor a finding_count.
    document = with_member(
        without_member(MONITOR_DOCUMENTS["semgrep"], "/severity_counts"),
        "",
        "status",
        status,
    )
    ctx, _files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert len(messages) == len(CONTROL)
    assert_siblings_unchanged(messages)
    assert not any("No issues found" in message for message in messages), messages


def test_a_finding_count_beyond_the_buckets_is_counted_as_unknown_severity(
    tmp_path, capture
):
    # The file records four findings, a status of FAILED and no severity_counts.
    document = {"scanner_name": "semgrep", "finding_count": 4, "status": "FAILED"}
    ctx, files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert messages[1] == "semgrep completed source scan: 4 unknown"
    assert_siblings_unchanged(messages)
    assert_said_once(
        capture,
        ctx,
        str(files["semgrep"]),
        "records finding_count 4 beyond its severity buckets, and 4 finding(s) "
        "were counted as unknown severity",
    )
    assert_nothing_else_said(capture, ctx, 1)


@pytest.mark.parametrize(
    "status",
    [
        pytest.param("FAILED", id="upper-case"),
        pytest.param("failed", id="lower-case"),
    ],
)
def test_a_failed_status_with_no_finding_is_never_announced_as_clean(
    tmp_path, capture, status
):
    document = {"scanner_name": "semgrep", "finding_count": 0, "status": status}
    ctx, files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: its finding counts could not be read "
        "(status FAILED)"
    )
    assert_siblings_unchanged(messages)
    assert_said_once(capture, ctx, str(files["semgrep"]), "status FAILED")
    assert_nothing_else_said(capture, ctx, 1)


def test_a_finding_count_above_the_buckets_adds_only_what_they_leave_out(
    tmp_path, capture
):
    # ASH's finding_count includes the suppressed findings, so five beside two
    # high and two suppressed leaves one that no bucket holds.
    document = {
        "scanner_name": "semgrep",
        "finding_count": 5,
        "severity_counts": {"high": 2, "suppressed": 2},
    }
    ctx, files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: 2 high, 2 suppressed, 1 unknown"
    )
    assert_siblings_unchanged(messages)
    assert_said_once(
        capture,
        ctx,
        str(files["semgrep"]),
        "records finding_count 5 beyond its severity buckets, and 1 finding(s) "
        "were counted as unknown severity",
    )
    assert_nothing_else_said(capture, ctx, 1)


def test_a_finding_count_that_agrees_with_the_buckets_says_nothing(tmp_path, capture):
    # The real shape of a file ASH wrote: the count includes the two suppressed
    # findings, and the total beside the buckets leaves them out.
    document = {
        "scanner_name": "semgrep",
        "finding_count": 6,
        "status": "FAILED",
        "severity_counts": {
            "critical": 1,
            "high": 2,
            "low": 1,
            "suppressed": 2,
            "total": 4,
        },
    }
    ctx, _files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: 1 critical, 2 high, 1 low, 2 suppressed"
    )
    assert_siblings_unchanged(messages)
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_finding_count_below_the_buckets_says_nothing(tmp_path, capture):
    document = {
        "scanner_name": "semgrep",
        "finding_count": 1,
        "severity_counts": {"high": 2},
    }
    ctx, _files = run_monitor(tmp_path, semgrep_only(document))
    messages = progress_messages(ctx)
    assert messages[1] == "semgrep completed source scan: 2 high"
    assert_siblings_unchanged(messages)
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_count_object_that_is_empty_text_is_named(tmp_path, capture):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts", "")
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    assert_ash_warning_naming(capture, "semgrep/source", "is a str")
    assert any("is a str" in text for text in client_texts(ctx, "warning"))


def test_a_bucket_off_the_ladder_is_shown_as_written(tmp_path, capture):
    mutated = with_member(MONITOR_DOCUMENTS["semgrep"], "/severity_counts", "severe", 2)
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx)[1] == (
        "semgrep completed source scan: 1 critical, 3 low, 2 severe"
    )
    assert_no_ash_warning(capture)


def test_a_negative_bucket_is_named_and_the_critical_finding_is_kept(tmp_path, capture):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts/low", -1)
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert_siblings_survive(
        [CONTROL[0], CONTROL[2]],
        [message for message in messages if not message.startswith("semgrep ")],
        bad_index=None,
    )
    line = (
        "semgrep completed source scan: 1 critical; "
        "severity count(s) 'low' could not be read"
    )
    assert messages == [CONTROL[0], line, CONTROL[2]]
    assert_ash_warning_naming(
        capture, str(files["semgrep"]), "'low'", "could not be read"
    )


def test_a_large_file_is_refused_and_named(tmp_path, capture):
    text = padded_to(
        json_text(MONITOR_DOCUMENTS["semgrep"]),
        progress_monitor._MAX_SCANNER_RESULTS_BYTES + 1,
    )
    ctx, _files = run_monitor(tmp_path, {"semgrep": text})
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    assert "semgrep/source" in warnings[0] and "larger than" in warnings[0]
    assert_ash_warning_naming(capture, "semgrep/source", "larger than")


def test_a_file_of_exactly_the_bound_is_read(tmp_path, capture):
    # The monitor and the scan tracking views read to one bound, and a file of
    # exactly that size is within it: it is read and announced, never refused.
    assert (
        progress_monitor._MAX_SCANNER_RESULTS_BYTES
        == scan_tracking._SCANNER_RESULT_FILE_MAX_BYTES
    )
    text = padded_to(
        json_text(MONITOR_DOCUMENTS["semgrep"]),
        progress_monitor._MAX_SCANNER_RESULTS_BYTES,
    )
    ctx, _files = run_monitor(tmp_path, {"semgrep": text})
    assert progress_messages(ctx) == CONTROL
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_count_name_with_a_lone_surrogate_is_shown_as_an_escape(tmp_path, capture):
    mutated = with_member(
        MONITOR_DOCUMENTS["semgrep"],
        "/severity_counts",
        "lo" + LONE_SURROGATE + "w",
        1,
    )
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert "1 lo" + chr(92) + "ud800w" in progress_messages(ctx)[1]
    for text in progress_messages(ctx) + client_texts(ctx, "warning"):
        assert LONE_SURROGATE not in text


def test_an_undecodable_file_is_left_out_and_said(tmp_path, capture):
    raw = with_undecodable_inside(json_text(MONITOR_DOCUMENTS["semgrep"]), "semgrep")
    ctx, _files = run_monitor(tmp_path, raw={"semgrep": raw})
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    assert "semgrep/source" in warnings[0] and "utf-8" in warnings[0]
    assert_ash_warning_naming(capture, "semgrep/source", "utf-8")


def test_a_repeated_key_leaves_out_the_one_file_and_names_it(tmp_path, capture):
    text = json_text_with_repeated_member(
        MONITOR_DOCUMENTS["semgrep"], "/severity_counts/critical", 0
    )
    ctx, _files = run_monitor(tmp_path, {"semgrep": text})
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    needle = "key 'critical' appears more than once in the object at /severity_counts"
    assert_ash_warning_naming(capture, "semgrep/source", needle)
    assert any(
        "semgrep/source" in text and needle in text
        for text in client_texts(ctx, "warning")
    )


def test_a_truncated_file_is_left_out_and_said(tmp_path, capture):
    text = cut_inside(json_text(MONITOR_DOCUMENTS["semgrep"]), '"critical"')
    ctx, _files = run_monitor(tmp_path, {"semgrep": text})
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1 and "semgrep/source" in warnings[0]
    assert_ash_warning_naming(capture, "semgrep/source")


def process_again(tmp_path, completed):
    """One more pass over semgrep's file, as the monitor's next poll makes it."""
    out = tmp_path / "proj" / ".ash" / "ash_output"
    ctx = fake_context()
    asyncio.run(
        progress_monitor._process_scanner_result(
            ctx, target_file(out, "semgrep"), completed, 3, True
        )
    )
    return ctx


def test_a_file_cut_mid_write_is_announced_once_when_it_is_whole(tmp_path, capture):
    cut = cut_inside(json_text(MONITOR_DOCUMENTS["semgrep"]), '"critical"')
    completed = set()
    first, _files = run_monitor(tmp_path, {"semgrep": cut}, completed=completed)
    # The first pass leaves the cut file out and names it, and keeps it out of
    # the finished set, so that the next pass reads it again.
    assert progress_messages(first) == [CONTROL[0], CONTROL[2]]
    assert "semgrep/source" not in completed
    assert_said_once(capture, first, "semgrep/source")
    out = tmp_path / "proj" / ".ash" / "ash_output"
    write_target_text(out, "semgrep", json_text(MONITOR_DOCUMENTS["semgrep"]))
    second = process_again(tmp_path, completed)
    # The file is whole now: its line is sent once, and nothing more is said.
    assert progress_messages(second) == [CONTROL[1]]
    assert "semgrep/source" in completed
    assert client_texts(second, "warning") == []
    assert len(log_texts(capture)) == 1


def test_a_file_that_stays_cut_keeps_its_one_warning_and_no_line(tmp_path, capture):
    cut = cut_inside(json_text(MONITOR_DOCUMENTS["semgrep"]), '"critical"')
    completed = set()
    first, _files = run_monitor(tmp_path, {"semgrep": cut}, completed=completed)
    second = process_again(tmp_path, completed)
    assert progress_messages(first) == [CONTROL[0], CONTROL[2]]
    assert progress_messages(second) == []
    assert "semgrep/source" not in completed
    # The second pass reads the same bytes and does not name the file again.
    assert client_texts(second, "warning") == []
    assert len(log_texts(capture)) == 1


def test_an_unknown_field_is_kept_and_silent(tmp_path, capture):
    mutated = with_member(MONITOR_DOCUMENTS["semgrep"], "", "extra_note", "kept")
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx) == CONTROL
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("3", id="a-text"),
        pytest.param(None, id="a-null"),
        pytest.param(True, id="a-boolean"),
        pytest.param(2.5, id="a-fraction"),
    ],
)
def test_an_unreadable_bucket_is_named_and_never_reads_as_clean(
    tmp_path, capture, value
):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts/low", value)
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: 1 critical; "
        "severity count(s) 'low' could not be read"
    )
    assert_siblings_unchanged(messages)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'low'")


def test_a_bucket_that_is_a_whole_number_float_is_counted_like_an_integer(
    tmp_path, capture
):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts/low", 3.0)
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx) == CONTROL
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_total_that_is_a_whole_number_float_is_counted_as_unknown_severity(
    tmp_path, capture
):
    ctx, files = run_monitor(tmp_path, semgrep_only(semgrep_counts({"total": 3.0})))
    messages = progress_messages(ctx)
    assert messages[1] == "semgrep completed source scan: 3 unknown"
    assert_siblings_unchanged(messages)
    where = str(files["semgrep"])
    assert_said_once(capture, ctx, *residual_needles(where, ["'total'"], 3))
    assert_nothing_else_said(capture, ctx, 1)


def test_a_negative_float_bucket_is_named_and_never_counted(tmp_path, capture):
    mutated = with_value_at(MONITOR_DOCUMENTS["semgrep"], "/severity_counts/low", -1.0)
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: 1 critical; "
        "severity count(s) 'low' could not be read"
    )
    assert_siblings_unchanged(messages)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'low'")


def test_severity_names_that_differ_only_in_case_share_one_bucket(tmp_path, capture):
    # One bucket written under two spellings: its counts are added in one
    # bucket, and the file is named once.
    mutated = semgrep_counts({"High": 1, "high": 2})
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages[1] == "semgrep completed source scan: 3 high"
    assert_siblings_unchanged(messages)
    assert_said_once(capture, ctx, str(files["semgrep"]), case_fold_text("high"))
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


@pytest.mark.parametrize(
    "counts",
    [
        pytest.param({"Critical": 1, "low": 3}, id="a-name-in-title-case"),
        pytest.param({"CRITICAL": 1, "LOW": 3}, id="names-in-upper-case"),
    ],
)
def test_a_severity_name_in_another_case_is_shown_in_lower_case_and_says_nothing(
    tmp_path, capture, counts
):
    # A bucket written in one case other than lower case is not a second
    # bucket: the line is the control's, and nothing is said.
    ctx, _files = run_monitor(tmp_path, semgrep_only(semgrep_counts(counts)))
    assert progress_messages(ctx) == CONTROL
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


COUNTS_REPLY = {
    "success": True,
    "summary_stats": {
        "severity_counts": {"critical": 1, "high": 2, "low": 3},
        "total": 6,
    },
}


def complete(monkeypatch, tmp_path, reply):
    monkeypatch.setattr(
        progress_monitor, "mcp_get_scan_results", AsyncMock(return_value=reply)
    )
    ctx = fake_context()
    asyncio.run(progress_monitor._handle_scan_completed(ctx, tmp_path, True))
    return ctx


def test_the_completion_control_says_every_count(monkeypatch, tmp_path, capture):
    ctx = complete(monkeypatch, tmp_path, COUNTS_REPLY)
    assert client_texts(ctx, "info") == [
        "Scan completed with 6 findings: 1 critical, 2 high, 3 low"
    ]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_total_beside_the_buckets_is_no_bucket(tmp_path, capture):
    mutated = with_value_at(
        MONITOR_DOCUMENTS["semgrep"], "/severity_counts", {"high": 2, "total": 2}
    )
    mutated["severity_counts"]["actionable"] = 2
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx)[1] == "semgrep completed source scan: 2 high"
    assert_siblings_unchanged(progress_messages(ctx))
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("counts", "words", "named", "beyond"),
    [
        pytest.param({"total": 3}, "3 unknown", ["'total'"], 3, id="a-total"),
        # The larger of the two is read, and the other is not added to it.
        pytest.param(
            {"TOTAL": 3, "actionable": 2},
            "3 unknown",
            ["'TOTAL'", "'actionable'"],
            3,
            id="a-total-and-an-actionable-count",
        ),
        pytest.param(
            {"actionable": 2},
            "2 unknown",
            ["'actionable'"],
            2,
            id="an-actionable-count",
        ),
        # A total of zero does not hide the actionable count beside it, and an
        # actionable count above the total is the one that is read.
        pytest.param(
            {"total": 0, "actionable": 2},
            "2 unknown",
            ["'total'", "'actionable'"],
            2,
            id="a-total-of-zero-and-an-actionable-count",
        ),
        pytest.param(
            {"total": 2, "actionable": 3},
            "3 unknown",
            ["'total'", "'actionable'"],
            3,
            id="an-actionable-count-above-the-total",
        ),
        # Three declared, one in the high bucket: the other two are findings the
        # buckets do not hold.
        pytest.param(
            {"total": 3, "high": 1},
            "1 high, 2 unknown",
            ["'total'"],
            2,
            id="a-total-beside-a-bucket",
        ),
        # A bucket of zero holds nothing, so the whole total is beyond it.
        pytest.param(
            {"total": 3, "high": 0},
            "3 unknown",
            ["'total'"],
            3,
            id="a-total-beside-a-bucket-of-zero",
        ),
    ],
)
def test_a_total_beyond_the_buckets_is_counted_as_unknown_severity_and_named(
    tmp_path, capture, counts, words, named, beyond
):
    ctx, files = run_monitor(tmp_path, semgrep_only(semgrep_counts(counts)))
    messages = progress_messages(ctx)
    # The message words the findings the file declares, as unknown severity, and
    # no word of it counts a total or an actionable bucket.
    assert messages[1] == f"semgrep completed source scan: {words}"
    assert_no_summary_bucket(messages[1])
    assert_siblings_unchanged(messages)
    where = str(files["semgrep"])
    assert_said_once(capture, ctx, *residual_needles(where, named, beyond))
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_a_total_beside_an_unreadable_bucket_is_counted_and_each_is_named(
    tmp_path, capture
):
    ctx, files = run_monitor(
        tmp_path, semgrep_only(semgrep_counts({"total": 3, "high": CANARY}))
    )
    messages = progress_messages(ctx)
    # The bucket is left out, as before, and the total declares all three.
    assert messages[1] == (
        "semgrep completed source scan: 3 unknown; "
        "severity count(s) 'high' could not be read"
    )
    assert_no_summary_bucket(messages[1])
    assert_siblings_unchanged(messages)
    where = str(files["semgrep"])
    assert_said_once(capture, ctx, where, "'high'", "could not be read")
    assert_said_once(capture, ctx, *residual_needles(where, ["'total'"], 3))
    assert_nothing_else_said(capture, ctx, 2)
    # Neither text names the other's key.
    for text in (*log_texts(capture), *client_texts(ctx, "warning")):
        assert ("'high'" in text) != ("'total'" in text)
    assert_nothing_echoed(capture, ctx)


def test_a_total_below_the_buckets_counts_the_buckets_and_names_the_file(
    tmp_path, capture
):
    mutated = semgrep_counts({"total": 1, "high": 2, "low": 1})
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    # The buckets are counted, never fewer, and no finding is added beyond them.
    assert messages[1] == "semgrep completed source scan: 2 high, 1 low"
    assert_siblings_unchanged(messages)
    assert_said_once(
        capture,
        ctx,
        str(files["semgrep"]),
        "'total'",
        "a total below its severity buckets",
    )
    assert_nothing_else_said(capture, ctx, 1)
    for text in (*log_texts(capture), *client_texts(ctx, "warning")):
        assert "counted as unknown severity" not in text
    assert_nothing_echoed(capture, ctx)


@pytest.mark.parametrize(
    ("counts", "words"),
    [
        pytest.param({"total": 1, "high": 1}, "1 high", id="a-total-equal-to-a-bucket"),
        # ASH's own total leaves the suppressed bucket out, so 2 high findings
        # and a total of 2 agree, and the suppressed count is worded as it was.
        pytest.param(
            {"total": 2, "high": 2, "suppressed": 5},
            "2 high, 5 suppressed",
            id="a-total-that-leaves-the-suppressed-bucket-out",
        ),
        # Counts of zero declare nothing beyond the buckets, whichever keys
        # hold them, and the scan reads as clean.
        pytest.param(
            {"total": 0, "actionable": 0},
            "No issues found",
            id="a-total-and-an-actionable-count-of-zero",
        ),
    ],
)
def test_a_total_that_matches_the_buckets_says_nothing(
    tmp_path, capture, counts, words
):
    ctx, _files = run_monitor(tmp_path, semgrep_only(semgrep_counts(counts)))
    messages = progress_messages(ctx)
    assert messages[1] == f"semgrep completed source scan: {words}"
    assert_siblings_unchanged(messages)
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)
    assert_nothing_echoed(capture, ctx)


def test_a_total_that_is_text_is_named_as_unreadable_as_before(tmp_path, capture):
    mutated = with_value_at(
        MONITOR_DOCUMENTS["semgrep"], "/severity_counts", {"total": CANARY}
    )
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    # No readable summary count, so nothing is declared: the file is named as
    # holding counts that could not be read, never as a clean scan.
    assert messages[1] == (
        "semgrep completed source scan: severity count(s) 'total' could not be read"
    )
    assert "No issues found" not in messages[1]
    assert_siblings_unchanged(messages)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'total'")
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_a_total_beside_the_buckets_of_a_completion_reply_is_no_bucket(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 1, "total": 1}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 1 findings: 1 critical"]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("counts", "words", "named", "beyond"),
    [
        pytest.param(
            {"total": 3},
            "3 findings: 3 unknown",
            ["'total'"],
            3,
            id="a-total",
        ),
        # The larger of the two is read, and the other is not added to it.
        pytest.param(
            {"TOTAL": 3, "actionable": 2},
            "3 findings: 3 unknown",
            ["'TOTAL'", "'actionable'"],
            3,
            id="a-total-and-an-actionable-count",
        ),
        # A total of zero does not hide the actionable count beside it, and an
        # actionable count above the total is the one that is read.
        pytest.param(
            {"total": 0, "actionable": 2},
            "2 findings: 2 unknown",
            ["'total'", "'actionable'"],
            2,
            id="a-total-of-zero-and-an-actionable-count",
        ),
        pytest.param(
            {"total": 2, "actionable": 3},
            "3 findings: 3 unknown",
            ["'total'", "'actionable'"],
            3,
            id="an-actionable-count-above-the-total",
        ),
        # Three declared, one in the critical bucket: the other two are findings
        # the buckets do not hold.
        pytest.param(
            {"critical": 1, "total": 3},
            "3 findings: 1 critical, 2 unknown",
            ["'total'"],
            2,
            id="a-total-beside-a-bucket",
        ),
    ],
)
def test_a_completion_total_beyond_the_buckets_is_counted_as_unknown_severity(
    monkeypatch, tmp_path, capture, counts, words, named, beyond
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": counts, "note": CANARY},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == [f"Scan completed with {words}"]
    assert_no_summary_bucket(client_texts(ctx, "info")[0])
    # Said on its own: these counts were read, so the text is not one of the
    # counts that could not be.
    assert_said_once(capture, ctx, *residual_needles("summary_stats", named, beyond))
    assert_nothing_else_said(capture, ctx, 1)
    assert not said(client_texts(ctx, "warning"), "could not be read")
    assert_nothing_echoed(capture, ctx)


def test_a_completion_total_below_the_buckets_counts_the_buckets_and_names_it(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {
            "severity_counts": {"critical": 3, "total": 1},
            "note": CANARY,
        },
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 3 findings: 3 critical"]
    assert_said_once(
        capture,
        ctx,
        "summary_stats",
        "'total'",
        "a total below its severity buckets",
    )
    assert_nothing_else_said(capture, ctx, 1)
    for text in (*log_texts(capture), *client_texts(ctx, "warning")):
        assert "counted as unknown severity" not in text
    assert_nothing_echoed(capture, ctx)


def test_a_completion_total_that_is_text_is_named_as_unreadable_as_before(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"total": CANARY}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    # No readable summary count, so nothing is declared and nothing is counted:
    # the reply is named as holding counts that could not be read, never as a
    # clean scan.
    assert client_texts(ctx, "info") == []
    assert any("'total'" in text for text in client_texts(ctx, "warning"))
    assert_ash_warning_naming(capture, "'total'", "summary_stats")
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_a_completion_total_and_actionable_count_of_zero_say_nothing(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {
            "severity_counts": {"total": 0, "actionable": 0},
            "note": CANARY,
        },
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    # Counts of zero declare nothing beyond the buckets, so the scan reads as
    # clean and nothing is said about the keys.
    assert client_texts(ctx, "info") == ["Scan completed with no findings."]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)
    assert_nothing_echoed(capture, ctx)


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param({"success": True}, id="no-summary-stats"),
        pytest.param({"success": True, "summary_stats": {}}, id="empty-summary-stats"),
        pytest.param(
            {"success": True, "summary_stats": {"actionable": 0}},
            id="summary-stats-with-other-keys-only",
        ),
    ],
)
def test_a_reply_that_records_no_count_is_never_announced_as_clean(
    monkeypatch, tmp_path, capture, reply
):
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == []
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    assert "Scan completed, but its finding counts could not be read" in warnings[0]
    assert_ash_warning_naming(
        capture, "Scan completed, but its finding counts could not be read"
    )
    assert len(ash_warnings(capture)) == 1


def test_a_reply_with_an_empty_count_object_and_no_total_is_never_clean(
    monkeypatch, tmp_path, capture
):
    # The reply holds a count object with no bucket in it and no total: it
    # records no count at all, so it is named and never announced as clean.
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {}, "note": CANARY},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == []
    assert_said_once(
        capture,
        ctx,
        "Scan completed, but its finding counts could not be read",
        "summary_stats records an empty severity_counts and no total",
    )
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_a_recorded_total_of_zero_is_still_a_clean_scan(monkeypatch, tmp_path, capture):
    ctx = complete(
        monkeypatch, tmp_path, {"success": True, "summary_stats": {"total": 0}}
    )
    assert client_texts(ctx, "info") == ["Scan completed with no findings."]
    assert_no_ash_warning(capture)


def test_a_clean_scan_still_says_so(monkeypatch, tmp_path, capture):
    reply = {"success": True, "summary_stats": {"severity_counts": {}, "total": 0}}
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with no findings."]
    assert_no_ash_warning(capture)


def test_refused_results_are_said_to_the_client_and_the_log(
    monkeypatch, tmp_path, capture
):
    path = tmp_path / "ash_aggregated_results.json"
    reply = create_error_response(
        MCPResourceError(f"Aggregated results path is not a regular file: {path}"),
        "get_scan_results",
    )
    ctx = complete(monkeypatch, tmp_path, reply)
    warnings = client_texts(ctx, "warning")
    assert any(
        "Scan completed, but its results could not be read" in text
        and "not a regular file" in text
        for text in warnings
    )
    assert client_texts(ctx, "info") == []
    # The log names the directory; the reply's own text, already shown text, goes
    # to the client once and is not given to the log a second time.
    assert_ash_warning_naming(
        capture,
        "Scan completed, but its results could not be read",
        str(tmp_path),
    )
    assert all("not a regular file" not in text for text in captured_messages(capture))


def test_summary_stats_that_are_not_an_object_never_read_as_clean(
    monkeypatch, tmp_path, capture
):
    ctx = complete(monkeypatch, tmp_path, {"success": True, "summary_stats": [CANARY]})
    warnings = client_texts(ctx, "warning")
    assert any(
        "Scan completed, but its finding counts could not be read" in text
        and "summary_stats is a list" in text
        for text in warnings
    )
    assert client_texts(ctx, "info") == []
    assert_not_echoed(warnings)
    assert_not_echoed(ash_messages(capture))


def test_severity_counts_that_are_not_an_object_never_read_as_clean(
    monkeypatch, tmp_path, capture
):
    reply = {"success": True, "summary_stats": {"severity_counts": ""}}
    ctx = complete(monkeypatch, tmp_path, reply)
    assert any(
        "severity_counts of summary_stats" in text
        for text in client_texts(ctx, "warning")
    )
    assert client_texts(ctx, "info") == []
    assert_ash_warning_naming(
        capture,
        "Scan completed, but its finding counts could not be read",
        "severity_counts of summary_stats",
    )


def test_a_negative_count_is_named_and_the_other_counts_stand(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 1, "low": -1}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 1 findings: 1 critical"]
    assert any("'low'" in text for text in client_texts(ctx, "warning"))
    assert_ash_warning_naming(capture, "'low'")


def test_a_negative_total_is_named_and_the_severities_are_summed(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 1}, "total": -1},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 1 findings: 1 critical"]
    assert any("total of summary_stats" in t for t in client_texts(ctx, "warning"))
    assert_ash_warning_naming(
        capture,
        "Scan completed, but its finding counts could not be read",
        "total of summary_stats",
    )


def test_a_reply_total_below_its_buckets_is_named_and_the_buckets_are_counted(
    monkeypatch, tmp_path, capture
):
    # The reply's own total is zero while its buckets hold two findings.
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 2}, "total": 0},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 2 findings: 2 critical"]
    assert_said_once(
        capture,
        ctx,
        "total of summary_stats (0) is below the 2 finding(s) its severity "
        "buckets hold; the buckets are counted",
    )
    assert_nothing_else_said(capture, ctx, 1)


def test_a_reply_total_that_leaves_out_the_suppressed_bucket_says_nothing(
    monkeypatch, tmp_path, capture
):
    # ASH's own total leaves the suppressed bucket out, so one finding beside
    # four suppressed ones and a total of one agree.
    reply = {
        "success": True,
        "summary_stats": {
            "severity_counts": {"critical": 1, "suppressed": 4},
            "total": 1,
        },
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == [
        "Scan completed with 1 findings: 1 critical, 4 suppressed"
    ]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_text_count_beside_a_total_is_named_and_the_summary_is_kept(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {
            "severity_counts": {"critical": 1, "low": "3"},
            "total": 4,
        },
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 4 findings: 1 critical"]
    assert any("'low'" in text for text in client_texts(ctx, "warning"))
    assert_ash_warning_naming(
        capture,
        "Scan completed, but its finding counts could not be read",
        "'low'",
    )


def test_a_completion_bucket_that_is_a_whole_number_float_is_counted(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 1, "high": 2.0}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == [
        "Scan completed with 3 findings: 1 critical, 2 high"
    ]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_an_infinite_count_in_a_completion_reply_is_named_and_never_counted(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"critical": 1, "high": float("inf")}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 1 findings: 1 critical"]
    assert any("'high'" in text for text in client_texts(ctx, "warning"))
    assert_ash_warning_naming(capture, "'high'")


def test_a_completion_bucket_written_in_two_cases_is_counted_once_and_named(
    monkeypatch, tmp_path, capture
):
    # One bucket written under two spellings: the reply's counts are added in
    # one bucket, and the reply is named once.
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"High": 1, "high": 2}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == ["Scan completed with 3 findings: 3 high"]
    assert_said_once(
        capture, ctx, "severity_counts of summary_stats", case_fold_text("high")
    )
    assert_nothing_else_said(capture, ctx, 1)


def test_a_completion_bucket_in_another_case_is_shown_in_lower_case_and_says_nothing(
    monkeypatch, tmp_path, capture
):
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": {"Critical": 1, "LOW": 3}},
    }
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == [
        "Scan completed with 4 findings: 1 critical, 3 low"
    ]
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_a_link_at_a_result_name_is_refused_and_named(tmp_path, capture):
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json_text({"severity_counts": {"critical": 9}}))

    def link(out):
        path = target_file(out, "semgrep")
        symlink_where_allowed(path, elsewhere)
        return path

    ctx, _files = run_monitor(tmp_path, prepare=link)
    messages = progress_messages(ctx)
    assert messages == [CONTROL[0], CONTROL[2]]
    assert not any("9 critical" in message for message in messages)
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    assert "semgrep/source" in warnings[0] and "is a link" in warnings[0]
    assert_ash_warning_naming(capture, "semgrep/source", "is a link")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_at_a_result_name_is_refused_without_blocking(tmp_path, capture):
    def pipe(out):
        path = target_file(out, "semgrep")
        os.mkfifo(path)
        return path

    ctx, _files = returns_within(5, lambda: run_monitor(tmp_path, prepare=pipe))
    assert progress_messages(ctx) == [CONTROL[0], CONTROL[2]]
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1 and "not a regular file" in warnings[0]
    assert_ash_warning_naming(capture, "semgrep/source", "not a regular file")


THREE_BUCKETS = {"critical": 1, "high": 2, "low": 3}


def announced_findings(ctx):
    """The count a completion message announces, and the per-severity counts it
    returns beside it: ``Scan completed with N findings: 1 critical, 2 high``."""
    (text,) = client_texts(ctx, "info")
    match = re.fullmatch(r"Scan completed with (\d+) findings: (.+)", text)
    assert match is not None, text
    returned = {}
    for part in match.group(2).split(", "):
        number, name = part.split(" ", 1)
        returned[name] = int(number)
    return int(match.group(1)), returned


@pytest.mark.parametrize(
    ("buckets", "total", "held"),
    [
        pytest.param({"critical": 2}, 0, 2, id="one-bucket-and-a-total-of-zero"),
        pytest.param(THREE_BUCKETS, 5, 6, id="a-total-one-below"),
        pytest.param(THREE_BUCKETS, 1, 6, id="a-total-far-below"),
        # The suppressed tally is no finding: the findings are the other buckets.
        pytest.param(
            {"high": 4, "medium": 4, "suppressed": 9}, 3, 8, id="beside-suppressed"
        ),
        # Control: a total that agrees with the buckets.
        pytest.param(THREE_BUCKETS, 6, 6, id="a-total-that-agrees"),
        # An actionable count in the buckets as well as a total beside them.
        pytest.param(
            {"critical": 3, "actionable": 0}, 1, 3, id="an-actionable-count-too"
        ),
    ],
)
def test_a_completion_never_announces_fewer_findings_than_its_buckets_hold(
    monkeypatch, tmp_path, capture, buckets, total, held
):
    """A reply whose severity buckets hold ``held`` findings (the suppressed
    tally left out), beside a declared total that is lower, announces at least
    ``held``: the count is never below the per-severity counts it returns."""
    reply = {
        "success": True,
        "summary_stats": {"severity_counts": buckets, "total": total},
    }
    ctx = complete(monkeypatch, tmp_path, reply)

    announced, returned = announced_findings(ctx)

    returned_findings = sum(n for name, n in returned.items() if name != "suppressed")
    assert returned_findings == held
    assert announced >= returned_findings
    assert announced == held
