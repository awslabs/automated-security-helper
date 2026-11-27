"""The progress monitor never reads a count it cannot read as a clean scan.

The monitor announces each scanner's findings as its results file lands and
summarizes the scan when it completes. One bad count, one bad file or a refused
results reply must be said to the client and to the log, and the announcements
of the other scanners must be unchanged.
"""

import asyncio
import os
from unittest.mock import AsyncMock

import pytest

from automated_security_helper.cli.mcp import progress_monitor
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


def run_monitor(tmp_path, texts=None, raw=None, prepare=None):
    """Write the three files, process each in order, return (ctx, files)."""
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
    completed: set = set()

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
    assert messages[0] == CONTROL[0]
    assert messages[-1] == CONTROL[2]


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
    ctx, _files = run_monitor(tmp_path, semgrep_only(mutated))
    assert progress_messages(ctx) == [
        CONTROL[0],
        "semgrep completed source scan: No issues found",
        CONTROL[2],
    ]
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
    assert messages[1] == (
        "semgrep completed source scan: 1 critical; "
        "severity count(s) 'low' could not be read"
    )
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


def test_counts_that_are_only_totals_never_read_as_clean(tmp_path, capture):
    mutated = with_value_at(
        MONITOR_DOCUMENTS["semgrep"], "/severity_counts", {"total": 3}
    )
    ctx, files = run_monitor(tmp_path, semgrep_only(mutated))
    messages = progress_messages(ctx)
    assert messages[1] == (
        "semgrep completed source scan: severity count(s) 'total' could not be read"
    )
    assert "No issues found" not in messages[1]
    assert_siblings_unchanged(messages)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'total'")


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


def test_completion_counts_that_are_only_totals_never_read_as_clean(
    monkeypatch, tmp_path, capture
):
    reply = {"success": True, "summary_stats": {"severity_counts": {"total": 3}}}
    ctx = complete(monkeypatch, tmp_path, reply)
    assert client_texts(ctx, "info") == []
    assert any("'total'" in text for text in client_texts(ctx, "warning"))
    assert_ash_warning_naming(capture, "'total'")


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
    assert all("not a regular file" not in text for text in ash_messages(capture))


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
    assert "Scan completed with no findings." not in client_texts(ctx, "info")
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
    assert "Scan completed with no findings." not in client_texts(ctx, "info")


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
