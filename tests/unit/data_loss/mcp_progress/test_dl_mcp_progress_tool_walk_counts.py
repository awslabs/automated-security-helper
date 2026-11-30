"""The get_scan_progress file walk sums every readable count and names the rest.

With a producer that gives no counts, the tool sums the severity counts of each
per-target results file it walks. One bad count or one bad file must not stop
that file's later counts, cancel another file's, or vanish without a line. A
total a file declares beyond its severity counts is counted as unknown severity
and named, and a total below its severity counts is named.
"""

import asyncio
import copy
import os
import sys
from unittest.mock import AsyncMock

import pytest

from automated_security_helper.cli import mcp_server
from automated_security_helper.cli.mcp.profile_registry import DEFAULT_SESSION_ID
from automated_security_helper.core.resource_management import scan_tracking
from automated_security_helper.core.resource_management.scan_registry import (
    get_scan_registry,
)
from automated_security_helper.core.resource_management.scan_tracking import (
    create_scan_progress_from_files,
    empty_severity_counts,
    get_scanner_progress,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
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
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    client_texts,
    fake_context,
    padded_to,
    returns_within,
    symlink_where_allowed,
    target_file,
    with_undecodable_inside,
    write_target_bytes,
    write_target_text,
)

pytestmark = pytest.mark.unit

WALK_DOCUMENTS = {
    "bandit": {"severity_counts": {"high": 2, "medium": 1}, "status": "PASSED"},
    "semgrep": {
        "severity_counts": {"high": 1, "medium": 2, "low": 4},
        "status": "FAILED",
    },
    "grype": {"severity_counts": {"low": 1}, "status": "PASSED"},
}


@pytest.fixture(autouse=True)
def _server(monkeypatch):
    monkeypatch.delenv("ASH_MCP_TRANSPORT", raising=False)


def expected_counts(**changes):
    counts = {**empty_severity_counts(), "high": 3, "medium": 3, "low": 5}
    counts.update(changes)
    return counts


def producer_view(scan_id):
    return {
        "scan_id": scan_id,
        "status": "running",
        "is_complete": False,
        "scanners": {
            "bandit": {"source": {"status": "running", "finding_count": 1}},
            "semgrep": {"source": {"status": "pending", "finding_count": 0}},
        },
    }


def walk(tmp_path, monkeypatch, texts=None, raw=None, before=None, polls=1):
    """Write each scanner's file (text, or bytes from *raw*), then run the tool
    *polls* times, each with a new producer view, and return the last answer."""
    out = tmp_path / "project" / ".ash" / "ash_output"
    out.mkdir(parents=True)
    scan_id = get_scan_registry().register_scan(
        str(tmp_path / "project"), str(out), session_id=DEFAULT_SESSION_ID
    )
    files = {}
    for name, document in WALK_DOCUMENTS.items():
        if raw and name in raw:
            files[name] = write_target_bytes(out, name, raw[name])
        else:
            text = (texts or {}).get(name, json_text(document))
            files[name] = write_target_text(out, name, text)
    if before is not None:
        before(out)
    monkeypatch.setattr(
        mcp_server,
        "mcp_get_scan_progress",
        AsyncMock(side_effect=lambda *args, **kwargs: producer_view(scan_id)),
    )
    monkeypatch.setattr(
        mcp_server,
        "summarize_scanner_statuses",
        lambda output_dir, environment_values=(): {
            "scanner_statuses": {},
            "skipped_scanners": [],
        },
    )
    ctx = fake_context()
    for _poll in range(polls):
        result = asyncio.run(mcp_server.get_scan_progress(ctx, scan_id))
        assert "error" not in result, result
    return result, ctx, files


def semgrep_text(document):
    return {"semgrep": json_text(document)}


def semgrep_counts(counts):
    """Semgrep's document with *counts* as its severity counts and CANARY in a
    member beside them, where no count reads it."""
    mutated = with_value_at(WALK_DOCUMENTS["semgrep"], "/severity_counts", counts)
    return with_member(mutated, "", "notes", CANARY)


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
    """The walk said *count* texts to the log and *count* to the client."""
    assert len(log_texts(capture)) == count, log_texts(capture)
    assert len(client_texts(ctx, "warning")) == count, client_texts(ctx, "warning")


def residual_needles(file, names, beyond):
    """What the text for a total beyond the buckets holds."""
    return (
        str(file),
        "summary count(s)",
        *names,
        "beyond its severity buckets",
        f"{beyond} finding(s) were counted as unknown severity",
    )


def case_fold_text(name):
    """What the walk says of the bucket *name* written under two spellings."""
    return (
        f"severity count {name!r} written in more than one case; "
        "the values are added together"
    )


def cut_file_text(path):
    """What a per-target progress view says of a file whose text ends before its
    document does."""
    return (
        f"{path} does not parse as a whole document yet (still being written); "
        "the progress view reads it again"
    )


def assert_nothing_echoed(capture, ctx):
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed(client_texts(ctx, "warning"))


def assert_refused_and_named_once(result, ctx, capture, path):
    """The file at *path* is refused: the other scanners' counts and the
    producer's own entry stand, and the walk names the path once to the log and
    once to the client, and says nothing else."""
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    assert result["scanners"]["semgrep"]["source"] == {
        "status": "pending",
        "finding_count": 0,
    }
    assert_said_once(capture, ctx, str(path))
    assert_nothing_else_said(capture, ctx, 1)


def test_the_control_sums_every_file(tmp_path, monkeypatch, capture):
    result, ctx, _files = walk(tmp_path, monkeypatch)
    assert result["severity_counts"] == expected_counts()
    for name, document in WALK_DOCUMENTS.items():
        assert result["scanners"][name]["source"] == document
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_count_that_is_text_costs_only_its_own_bucket(tmp_path, monkeypatch, capture):
    mutated = with_value_at(
        WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", CANARY
    )
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(medium=1)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'medium'", "not counted")
    warnings = client_texts(ctx, "warning")
    assert any("'medium'" in text and "not counted" in text for text in warnings)
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed(warnings)


def test_a_missing_count_object_is_kept_and_silent(tmp_path, monkeypatch, capture):
    mutated = without_member(WALK_DOCUMENTS["semgrep"], "/severity_counts")
    result, ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert_no_ash_warning(capture)


def test_a_total_beside_the_buckets_is_no_bucket(tmp_path, monkeypatch, capture):
    mutated = with_member(WALK_DOCUMENTS["semgrep"], "/severity_counts", "TOTAL", 7)
    mutated = with_member(mutated, "/severity_counts", "actionable", 7)
    result, ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts()
    assert result["severity_counts"]["unknown"] == 0
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("counts", "named", "unknown"),
    [
        pytest.param({"total": 3}, ["'total'"], 3, id="a-total"),
        # The larger of the two is read, and the other is not added to it.
        pytest.param(
            {"TOTAL": 3, "actionable": 2},
            ["'TOTAL'", "'actionable'"],
            3,
            id="a-total-and-an-actionable-count",
        ),
        pytest.param({"actionable": 2}, ["'actionable'"], 2, id="an-actionable-count"),
        # A total of zero does not hide the actionable count beside it, and an
        # actionable count above the total is the one that is read.
        pytest.param(
            {"total": 0, "actionable": 2},
            ["'total'", "'actionable'"],
            2,
            id="a-total-of-zero-and-an-actionable-count",
        ),
        pytest.param(
            {"total": 2, "actionable": 3},
            ["'total'", "'actionable'"],
            3,
            id="an-actionable-count-above-the-total",
        ),
        # Of two totals the larger is read.
        pytest.param(
            {"total": 2, "TOTAL": 3},
            ["'total'", "'TOTAL'"],
            3,
            id="two-totals-of-different-case",
        ),
    ],
)
def test_counts_that_are_only_totals_are_counted_as_unknown_severity_and_named(
    tmp_path, monkeypatch, capture, counts, named, unknown
):
    mutated = semgrep_counts(counts)
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    # The file declares findings and holds no bucket, so all of them are
    # findings of unknown severity; the document itself is kept as written.
    assert result["severity_counts"] == expected_counts(
        high=2, medium=1, low=1, unknown=unknown
    )
    assert result["scanners"]["semgrep"]["source"] == mutated
    needles = residual_needles(files["semgrep"], named, unknown)
    assert_said_once(capture, ctx, *needles)
    assert_nothing_else_said(capture, ctx, 1)
    # The summary-only text of a file that counts nothing is not this one.
    for text in (*log_texts(capture), *client_texts(ctx, "warning")):
        assert "nothing is counted" not in text
    assert_nothing_echoed(capture, ctx)


def test_a_total_that_is_text_is_named_and_not_counted(tmp_path, monkeypatch, capture):
    mutated = with_value_at(
        WALK_DOCUMENTS["semgrep"], "/severity_counts", {"total": CANARY}
    )
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    # No readable summary count, so nothing is declared and nothing is added to
    # any bucket, the catch-all included; the file is named as holding no
    # severity count.
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    assert result["severity_counts"]["unknown"] == 0
    assert result["scanners"]["semgrep"]["source"] == mutated
    needles = (
        str(files["semgrep"]),
        "summary count(s)",
        "no severity count",
        "'total'",
    )
    assert_ash_warning_naming(capture, *needles)
    assert len(ash_warnings(capture)) == 1
    warnings = client_texts(ctx, "warning")
    assert len(warnings) == 1
    assert all(needle in warnings[0] for needle in needles)
    assert_nothing_echoed(capture, ctx)


@pytest.mark.parametrize(
    ("counts", "expected", "beyond"),
    [
        # Three declared, one in the high bucket: the other two are findings the
        # buckets do not hold.
        pytest.param(
            {"total": 3, "high": 1},
            expected_counts(medium=1, low=1, unknown=2),
            2,
            id="a-total-beside-a-bucket",
        ),
        # A bucket of zero holds nothing, so the whole total is beyond it.
        pytest.param(
            {"total": 3, "high": 0},
            expected_counts(high=2, medium=1, low=1, unknown=3),
            3,
            id="a-total-beside-a-bucket-of-zero",
        ),
    ],
)
def test_a_total_beside_a_bucket_counts_what_the_buckets_leave_out(
    tmp_path, monkeypatch, capture, counts, expected, beyond
):
    mutated = semgrep_counts(counts)
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert_said_once(
        capture, ctx, *residual_needles(files["semgrep"], ["'total'"], beyond)
    )
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


@pytest.mark.parametrize(
    ("counts", "expected"),
    [
        pytest.param(
            {"total": 1, "high": 1},
            expected_counts(medium=1, low=1),
            id="a-total-equal-to-a-bucket",
        ),
        # ASH's own total leaves the suppressed bucket out, so 2 high findings
        # and a total of 2 agree, and the 5 suppressed are counted as they were.
        pytest.param(
            {"total": 2, "high": 2, "suppressed": 5},
            expected_counts(high=4, medium=1, low=1, suppressed=5),
            id="a-total-that-leaves-the-suppressed-bucket-out",
        ),
        # Counts of zero declare nothing beyond the buckets, whichever keys
        # hold them.
        pytest.param(
            {"total": 0, "actionable": 0},
            expected_counts(high=2, medium=1, low=1),
            id="a-total-and-an-actionable-count-of-zero",
        ),
    ],
)
def test_a_total_that_matches_the_buckets_is_silent(
    tmp_path, monkeypatch, capture, counts, expected
):
    mutated = semgrep_counts(counts)
    result, ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected
    assert result["severity_counts"]["unknown"] == 0
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)
    assert_nothing_echoed(capture, ctx)


def test_a_total_below_the_buckets_counts_the_buckets_and_names_the_file(
    tmp_path, monkeypatch, capture
):
    mutated = semgrep_counts({"total": 1, "high": 2, "low": 1})
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    # The buckets are counted, never fewer, and no finding is added beyond them.
    assert result["severity_counts"] == expected_counts(high=4, medium=1, low=2)
    assert result["severity_counts"]["unknown"] == 0
    assert result["scanners"]["semgrep"]["source"] == mutated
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


def test_a_total_beside_an_unreadable_bucket_is_counted_and_each_is_named(
    tmp_path, monkeypatch, capture
):
    mutated = semgrep_counts({"total": 3, "high": CANARY})
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    # The bucket is left out and the total declares all three findings.
    assert result["severity_counts"] == expected_counts(
        high=2, medium=1, low=1, unknown=3
    )
    # Two texts, each said once to the log and once to the client: the bucket
    # that cannot be read, as before, and the total beyond the buckets.
    assert_said_once(capture, ctx, str(files["semgrep"]), "'high'", "not counted")
    assert_said_once(capture, ctx, *residual_needles(files["semgrep"], ["'total'"], 3))
    assert_nothing_else_said(capture, ctx, 2)
    # Neither text names the other's key.
    for text in (*log_texts(capture), *client_texts(ctx, "warning")):
        assert ("'high'" in text) != ("'total'" in text)
    assert_nothing_echoed(capture, ctx)


def test_a_count_object_that_is_empty_text_is_named(tmp_path, monkeypatch, capture):
    mutated = with_value_at(WALK_DOCUMENTS["semgrep"], "/severity_counts", "")
    result, _ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    assert_ash_warning_naming(
        capture,
        str(files["semgrep"]),
        "severity_counts in result file",
        "not an object",
    )


def test_a_bucket_off_the_ladder_goes_to_the_catch_all(tmp_path, monkeypatch, capture):
    mutated = with_member(WALK_DOCUMENTS["semgrep"], "/severity_counts", "severe", 2)
    result, _ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(unknown=2)
    assert_no_ash_warning(capture)


def test_a_negative_count_no_longer_cancels_another_files_count(
    tmp_path, monkeypatch, capture
):
    mutated = with_value_at(WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", -2)
    result, _ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(medium=1)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'medium'", "not counted")


def test_a_bucket_that_is_a_whole_number_float_is_summed_as_that_number(
    tmp_path, monkeypatch, capture
):
    mutated = with_value_at(WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", 2.0)
    result, ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts()
    assert isinstance(result["severity_counts"]["medium"], int)
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_severity_names_that_differ_only_in_case_share_one_bucket(
    tmp_path, monkeypatch, capture
):
    # One bucket written under two spellings: the walk adds the two counts in
    # that bucket, none goes to the catch-all, and the file is named once. The
    # file's own 3 high findings come on top of the other files' 2 high.
    mutated = semgrep_counts({"High": 1, "high": 2})
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(high=5, medium=1, low=1)
    assert result["severity_counts"]["unknown"] == 0
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert_said_once(capture, ctx, str(files["semgrep"]), case_fold_text("high"))
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_a_severity_name_in_upper_case_is_counted_in_its_own_bucket(
    tmp_path, monkeypatch, capture
):
    # A bucket written in one case other than lower case is not a second
    # bucket and not an unknown one: it is counted as the control counts it.
    mutated = semgrep_counts({"HIGH": 1, "medium": 2, "low": 4})
    result, ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts()
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert client_texts(ctx, "warning") == []
    assert_no_ash_warning(capture)


def test_a_large_document_is_kept(tmp_path, monkeypatch, capture):
    mutated = with_member(
        WALK_DOCUMENTS["semgrep"], "", "notes", CANARY + "x" * (1 << 20)
    )
    result, _ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts()
    assert result["scanners"]["semgrep"]["source"]["notes"] == mutated["notes"]
    assert_no_ash_warning(capture)


def test_a_status_with_a_lone_surrogate_is_kept_as_written(
    tmp_path, monkeypatch, capture
):
    text = json_text_with_lone_surrogate_at(WALK_DOCUMENTS["semgrep"], "/status")
    result, _ctx, _files = walk(tmp_path, monkeypatch, {"semgrep": text})
    assert result["severity_counts"] == expected_counts()
    status = result["scanners"]["semgrep"]["source"]["status"]
    assert status.startswith("FAILED") and len(status) == len("FAILED") + 1
    assert_no_ash_warning(capture)


def test_an_undecodable_file_is_left_out_and_named(tmp_path, monkeypatch, capture):
    raw = with_undecodable_inside(json_text(WALK_DOCUMENTS["semgrep"]), "medium")
    result, ctx, files = walk(tmp_path, monkeypatch, raw={"semgrep": raw})
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    warnings = client_texts(ctx, "warning")
    assert any(
        "Error reading result file" in t and str(files["semgrep"]) in t
        for t in warnings
    )
    assert_ash_warning_naming(capture, str(files["semgrep"]))


def test_a_repeated_key_leaves_out_the_one_document_and_names_it(
    tmp_path, monkeypatch, capture
):
    text = json_text_with_repeated_member(
        WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", 9
    )
    result, ctx, files = walk(tmp_path, monkeypatch, {"semgrep": text})
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    # The document was left out, so the producer's own entry stands.
    assert result["scanners"]["semgrep"]["source"] == {
        "status": "pending",
        "finding_count": 0,
    }
    needle = "key 'medium' appears more than once in the object at /severity_counts"
    assert_ash_warning_naming(capture, str(files["semgrep"]), needle)
    assert any(needle in text for text in client_texts(ctx, "warning"))


def test_a_truncated_file_is_left_out_and_named(tmp_path, monkeypatch, capture):
    text = cut_inside(json_text(WALK_DOCUMENTS["semgrep"]), '"low"')
    result, ctx, files = walk(tmp_path, monkeypatch, {"semgrep": text}, polls=2)
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    # Two polls read the same bytes: the file is named once, not once per poll.
    assert_said_once(capture, ctx, "Error reading result file", str(files["semgrep"]))
    assert_nothing_else_said(capture, ctx, 1)


def test_an_unreadable_bucket_is_named_once_over_two_polls(
    tmp_path, monkeypatch, capture
):
    mutated = with_value_at(
        WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", CANARY
    )
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated), polls=2)
    assert result["severity_counts"] == expected_counts(medium=1)
    assert_said_once(capture, ctx, str(files["semgrep"]), "'medium'", "not counted")
    assert_nothing_else_said(capture, ctx, 1)
    assert_nothing_echoed(capture, ctx)


def test_one_file_cut_mid_write_is_named_once_by_each_view(
    tmp_path, monkeypatch, capture
):
    # One byte string, read by the walk and by both per-target progress views,
    # two polls each: each view names the file once, none of them once per poll.
    text = cut_inside(json_text(WALK_DOCUMENTS["semgrep"]), '"low"')
    _result, ctx, files = walk(tmp_path, monkeypatch, {"semgrep": text}, polls=2)
    out = tmp_path / "project" / ".ash" / "ash_output"
    for _poll in range(2):
        progress = get_scanner_progress(out)
        assert progress["semgrep"]["targets_completed"] == []
        scan = create_scan_progress_from_files("scan-1", out)
        assert scan.scanner_status_counts["running"] == 1
    path = str(files["semgrep"])
    assert len(said(log_texts(capture), "Error reading result file", path)) == 1
    assert len(said(client_texts(ctx, "warning"), path)) == 1
    assert len(said(log_texts(capture), cut_file_text(path))) == 1


def test_an_unknown_field_is_kept_and_silent(tmp_path, monkeypatch, capture):
    mutated = with_member(WALK_DOCUMENTS["semgrep"], "", "extra_note", "kept")
    result, _ctx, _files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts()
    assert result["scanners"]["semgrep"]["source"] == mutated
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("two", id="a-text"),
        pytest.param(None, id="a-null"),
        pytest.param(True, id="a-boolean"),
        pytest.param(2.5, id="a-fraction"),
    ],
)
def test_an_unreadable_count_costs_only_its_own_bucket(
    tmp_path, monkeypatch, capture, value
):
    mutated = with_value_at(WALK_DOCUMENTS["semgrep"], "/severity_counts/medium", value)
    result, ctx, files = walk(tmp_path, monkeypatch, semgrep_text(mutated))
    assert result["severity_counts"] == expected_counts(medium=1)
    assert_ash_warning_naming(capture, str(files["semgrep"]), "'medium'")
    assert any("'medium'" in t for t in client_texts(ctx, "warning"))


def test_a_document_that_is_not_an_object_is_named(tmp_path, monkeypatch, capture):
    result, _ctx, files = walk(
        tmp_path, monkeypatch, {"semgrep": json_text(["semgrep"])}
    )
    assert result["severity_counts"] == expected_counts(high=2, medium=1, low=1)
    # The list is no entry for a target: the producer's own entry stands, and the
    # list is not stored in its place.
    assert result["scanners"]["semgrep"]["source"] == {
        "status": "pending",
        "finding_count": 0,
    }
    assert_ash_warning_naming(capture, str(files["semgrep"]), "not an object")


@pytest.mark.skipif(
    sys.platform == "win32", reason="directory links need a privilege on Windows"
)
def test_a_scanner_directory_linked_elsewhere_is_not_read(
    tmp_path, monkeypatch, capture
):
    elsewhere = tmp_path / "elsewhere"

    def link(out):
        written = target_file(elsewhere, "payload")
        written.write_text(json_text({"severity_counts": {"critical": 9}}))
        symlink_where_allowed(
            out / "scanners" / "linked",
            elsewhere / "scanners" / "payload",
            directory=True,
        )

    result, _ctx, _files = walk(tmp_path, monkeypatch, before=link)
    assert "linked" not in result["scanners"]
    assert result["severity_counts"] == expected_counts()
    assert result["severity_counts"]["critical"] == 0


@pytest.mark.skipif(
    sys.platform == "win32", reason="directory links need a privilege on Windows"
)
def test_a_target_directory_linked_elsewhere_is_not_read(
    tmp_path, monkeypatch, capture
):
    elsewhere = tmp_path / "elsewhere-target"

    def link(out):
        elsewhere.mkdir()
        (elsewhere / "ASH.ScanResults.json").write_text(
            json_text({"severity_counts": {"critical": 9}})
        )
        symlink_where_allowed(
            out / "scanners" / "semgrep" / "linked", elsewhere, directory=True
        )

    result, _ctx, _files = walk(tmp_path, monkeypatch, before=link)
    assert "linked" not in result["scanners"]["semgrep"]
    assert result["severity_counts"] == expected_counts()


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_a_link_at_a_result_name_is_refused_and_named_once(
    tmp_path, monkeypatch, capture
):
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json_text({"severity_counts": {"critical": 9}}))

    def link(out):
        path = target_file(out, "semgrep")
        path.unlink()
        symlink_where_allowed(path, elsewhere)

    result, ctx, files = walk(tmp_path, monkeypatch, before=link)
    assert result["severity_counts"]["critical"] == 0
    assert_refused_and_named_once(result, ctx, capture, files["semgrep"])


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_at_a_result_name_is_refused_without_blocking(
    tmp_path, monkeypatch, capture
):
    def pipe(out):
        path = target_file(out, "semgrep")
        path.unlink()
        os.mkfifo(path)

    result, ctx, files = returns_within(
        5, lambda: walk(tmp_path, monkeypatch, before=pipe)
    )
    assert_refused_and_named_once(result, ctx, capture, files["semgrep"])


def test_a_file_over_the_bound_is_refused_and_named_once(
    tmp_path, monkeypatch, capture
):
    text = padded_to(
        json_text(WALK_DOCUMENTS["semgrep"]),
        scan_tracking._SCANNER_RESULT_FILE_MAX_BYTES + 1,
    )
    result, ctx, files = walk(tmp_path, monkeypatch, {"semgrep": text})
    assert_refused_and_named_once(result, ctx, capture, files["semgrep"])


def test_the_documents_are_not_changed_by_the_walk(tmp_path, monkeypatch):
    before = copy.deepcopy(WALK_DOCUMENTS)
    walk(tmp_path, monkeypatch)
    assert WALK_DOCUMENTS == before
