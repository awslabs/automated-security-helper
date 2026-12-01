# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Edges of the gitleaks scanner's ``.gitleaksignore`` re-scan and its reports.

Each test pins one behavior the scanner lacked:

* a ``.gitleaksignore`` that is a dangling symlink, or a symlink to a directory,
  stopped the scan, though gitleaks reads no line through either;
* a rule id holding ``:`` put the wrong file part into the re-scan, so the file
  the ignore file hid was never re-scanned;
* the report path was passed as given, so a relative results directory sent
  gitleaks' report to its working directory, where ASH does not read it;
* the count of names the re-scan skipped, and a re-scan's failure, were not
  reset per target, and the recorded end time left the re-scan out;
* ``.gitleaksignore`` was read once before gitleaks ran and never compared with
  what gitleaks itself read;
* a failure description printed an exit code for a tool ASH could not stop, and
  described a failed re-scan by the first run's accepted exit code and log;
* a timed-out re-scan recorded its share of the deadline as the limit;
* the re-scan root was a lexical normalization, so a baseline inside a source
  directory reached through a symlink was copied and re-scanned;
* the copies had no byte budget and ran outside the deadline;
* the size pre-filter was stricter than gitleaks' whole-megabyte test;
* a backslash in a URI was read as a separator on POSIX, and only this run's
  output directory was dropped, not an earlier run's ``.ash/ash_output``;
* an empty re-scan report, or one without a run, was read as no findings;
* a re-scan report whose ``runs`` was not a list, a run that was not an object, and
  a run whose ``results`` was not a list were skipped by the merge, so the findings
  the ignore file hides went unreported and the scan read as complete.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    gitleaks_scanner as module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    GitleaksScanner,
    GitleaksScannerConfig,
    GitleaksScannerConfigOptions,
    gitleaksignore_candidates,
    gitleaksignore_files,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.schemas.scanner_output_ingest import (
    IngestRecord,
    ingest_sarif,
)
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.plugin_modules.ash_builtin.test_gitleaks_scanner import (
    _add_back,
    _report,
    _rescan_harness,
    _result,
    _scanner,
    _write,
)
from tests.utils.git_isolation import isolate_git_at

pytestmark = pytest.mark.unit

PluginContext.model_rebuild()

symlinks = pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
posix_names = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file names")


def _scanner_at(source: Path, output: Path, *, operator: bool = False, **options):
    """A scanner over ``source`` with its output at ``output``."""
    output.mkdir(parents=True, exist_ok=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )
    if operator:
        record_provenance(context.config, in_tree=[], trusted=AshConfig())
    return GitleaksScanner(
        context=context,
        config=GitleaksScannerConfig(
            enabled=True, options=GitleaksScannerConfigOptions(**options)
        ),
    )


# --------------------------------------------------------------------------- #
# .gitleaksignore shapes gitleaks reads nothing through
# --------------------------------------------------------------------------- #


@symlinks
def test_a_dangling_gitleaksignore_symlink_is_no_ignore_file(tmp_path):
    """gitleaks' stat of the name fails, so it applies nothing; ASH stopped."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").symlink_to(source / "nowhere")
    assert scanner._read_tree_ignore_file(source) == b""
    final_args, _, _ = scanner._execute_scan(source, "source", [])
    assert final_args[-2:] == ["--", "."]


@symlinks
def test_a_gitleaksignore_symlink_to_a_directory_is_no_ignore_file(tmp_path):
    """gitleaks opens the directory and reads no line from it."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").symlink_to(source / "app")
    assert scanner._read_tree_ignore_file(source) == b""


# --------------------------------------------------------------------------- #
# A rule id can hold ":"
# --------------------------------------------------------------------------- #


def test_every_file_part_a_colon_rule_id_allows_is_a_candidate():
    """``app/x.py:my:rule:4`` hides a finding of rule ``my:rule`` in ``app/x.py``;
    reading the file as everything before the last two colons gave ``app/x.py:my``,
    which names no file, so the hidden finding was never re-scanned."""
    assert "app/x.py" in gitleaksignore_files(b"app/x.py:my:rule:4\n")


def test_a_plain_entry_still_names_its_file_once():
    assert gitleaksignore_files(b"app/x.py:github-pat:4\n") == ["app/x.py"]


def test_a_two_part_line_hides_nothing():
    assert gitleaksignore_files(b"app/x.py:4\n") == []


# --------------------------------------------------------------------------- #
# The candidate names are bounded
# --------------------------------------------------------------------------- #


def test_a_line_of_colons_makes_only_names_a_file_can_have():
    """A line of ``a:`` repeated to the 64 KiB a line may hold splits at every
    colon: about 32,000 prefixes, quadratic in the line, built from the scanned
    tree's own text before the re-scan's deadline is set. Only a prefix whose
    last component fits NAME_MAX is a name any file can have."""
    line = b"a:" * 32767 + b"\n"

    files, unread = gitleaksignore_candidates(line)

    assert files == [("a:" * count)[:-1] for count in range(1, 129)]
    assert unread == 0
    assert all(len(name) <= module.MAX_NAME_LENGTH for name in files)


def test_a_long_directory_part_does_not_hide_a_short_last_component():
    """The limit is on the last component, not the whole prefix."""
    directory = "d" * 300
    files, _ = gitleaksignore_candidates(f"{directory}/x.py:github-pat:1\n".encode())
    assert files == [f"{directory}/x.py"]


def test_a_name_is_measured_in_utf16_units_on_every_platform():
    """NTFS, exFAT, vfat and HFS+ bound a name at 255 UTF-16 units, and a host
    of any kind can mount one of them. A name of 100 CJK characters is 100 units
    and 300 UTF-8 bytes, so a byte count dropped a name such a tree holds, with
    nothing counted as unread, and the findings its ``.gitleaksignore`` line
    hides went unchecked."""
    name = chr(0x5B57) * 100

    files, unread = gitleaksignore_candidates(f"{name}:github-pat:1\n".encode())

    assert files == [name]
    assert unread == 0


def test_a_name_past_the_utf16_bound_is_still_dropped():
    """A character outside the Basic Multilingual Plane is two units: 127 of
    them fit 255 units, 128 do not."""
    fits = chr(0x1F600) * 127
    too_long = chr(0x1F600) * 128

    files, _ = gitleaksignore_candidates(
        f"{fits}:github-pat:1\n{too_long}:github-pat:1\n".encode()
    )

    assert files == [fits]


def test_a_name_at_the_unit_bound_is_kept_and_one_past_it_is_not():
    """255 characters of three bytes each are 255 units and 765 bytes: the most a
    file system that counts units can hold, and the bound the quadratic cap of
    the character test keeps."""
    fits = chr(0x5B57) * 255
    too_long = chr(0x5B57) * 256

    files, unread = gitleaksignore_candidates(
        f"{fits}:github-pat:1\n{too_long}:github-pat:1\n".encode()
    )

    assert files == [fits]
    assert unread == 0


def test_a_prefix_longer_than_a_path_is_never_made(monkeypatch):
    monkeypatch.setattr(module, "MAX_CANDIDATE_LENGTH", 20)
    files, unread = gitleaksignore_candidates(b"a/b/c:" + b"x/" * 20 + b":r:1\n")
    assert files == ["a/b/c"]
    assert unread == 0


def test_names_past_the_limit_are_counted_as_unread(monkeypatch):
    monkeypatch.setattr(module, "MAX_IGNORE_CANDIDATES", 3)
    data = b"".join(f"app/f{index}.py:github-pat:1\n".encode() for index in range(10))

    files, unread = gitleaksignore_candidates(data)

    assert files == ["app/f0.py", "app/f1.py", "app/f2.py"]
    assert unread == 7


def test_a_name_repeated_on_many_lines_is_one_candidate_and_costs_the_cap_once(
    monkeypatch,
):
    """gitleaks writes one fingerprint per finding, so a file with several
    findings repeats its name on several lines. Each repeat counted against
    the cap, and a long ignore file of repeats failed every scan as incomplete
    with nothing left unread."""
    monkeypatch.setattr(module, "MAX_IGNORE_CANDIDATES", 3)
    data = b"".join(f"app/x.py:github-pat:{line}\n".encode() for line in range(1, 11))

    files, unread = gitleaksignore_candidates(data)

    assert files == ["app/x.py"]
    assert unread == 0


def test_distinct_names_still_fill_the_cap_beside_repeated_ones(monkeypatch):
    monkeypatch.setattr(module, "MAX_IGNORE_CANDIDATES", 3)
    names = ["app/x.py", "app/x.py", "app/y.py", "app/y.py", "app/z.py", "app/w.py"]
    data = b"".join(f"{name}:github-pat:1\n".encode() for name in names)

    files, unread = gitleaksignore_candidates(data)

    assert files == ["app/x.py", "app/y.py", "app/z.py"]
    assert unread == 1


def test_names_the_limit_left_unread_fail_the_scan_as_incomplete(
    tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr(module, "MAX_IGNORE_CANDIDATES", 2)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    names = [f"app/f{index}.py" for index in range(5)]
    for name in names:
        _write(source, name)
    (source / ".gitleaksignore").write_text(
        "".join(f"{name}:github-pat:1\n" for name in names)
    )
    with caplog.at_level("WARNING"):
        _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/f0.py", "app/f1.py"]]
    # Names are not files: the three names left unread are their own count.
    assert scanner._rescan_skipped == 0
    assert scanner._rescan_unread == 3
    assert "3 name(s) in the scanned tree's .gitleaksignore were not read" in (
        caplog.text
    )


def test_names_not_read_and_files_not_re_scanned_are_reported_as_two_counts(
    tmp_path, monkeypatch
):
    """A name is not a file. Folded into one count, three unread names read as
    three files the re-scan missed, and the report said "files" for both."""
    monkeypatch.setattr(module, "MAX_IGNORE_CANDIDATES", 3)
    monkeypatch.setattr(module, "MAX_RESCAN_FILES", 1)
    scanner, _ = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    names = [f"app/f{index}.py" for index in range(6)]
    for name in names:
        _write(source, name)
    (source / ".gitleaksignore").write_text(
        "".join(f"{name}:github-pat:1\n" for name in names)
    )
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    raw = _report()
    scanner._add_back_gitleaksignore_drops(
        raw, source, scanner._build_arguments(source, results_file), results_file
    )
    report = SarifReport.model_validate(raw)
    scanner._inject_invocation(report, ["gitleaks", "dir"], source)
    report = scanner._post_process_sarif(report, [], source)

    notifications = report.runs[0].invocations[0].toolExecutionNotifications
    texts = [notification.message.root.text for notification in notifications]
    assert len(texts) == 2
    assert "2 file(s)" in texts[0] and "name(s)" not in texts[0]
    assert "3 candidate name(s)" in texts[1] and "file(s)" not in texts[1]


def _with_split_only_names(tmp_path, monkeypatch, real: int, limit: int):
    """A tree of ``real`` files, each named once with a rule id that holds a
    colon, so the colon splits make a second name per file (``app/f0.py:zz``)
    that reaches no file and sorts after the real one."""
    monkeypatch.setattr(module, "MAX_RESCAN_FILES", limit)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    for index in range(real):
        _write(source, f"app/f{index}.py")
    (source / ".gitleaksignore").write_text(
        "".join(f"app/f{index}.py:zz:rule:3\n" for index in range(real))
    )
    return scanner, calls, source


def test_names_that_reach_no_file_do_not_make_a_complete_scan_incomplete(
    tmp_path, monkeypatch, caplog
):
    """A tree that names exactly the limit of real files was re-scanned in full.
    The split-only names sorted after them were counted as files left behind, and
    the scan exited 1 as incomplete."""
    scanner, calls, source = _with_split_only_names(
        tmp_path, monkeypatch, real=2, limit=2
    )
    with caplog.at_level("INFO"):
        _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/f0.py", "app/f1.py"]]
    assert scanner._rescan_skipped == 0
    assert "names 2 file(s), 2 of them read by the directory scan" in caplog.text


def test_only_real_files_are_counted_as_left_behind(tmp_path, monkeypatch, caplog):
    scanner, calls, source = _with_split_only_names(
        tmp_path, monkeypatch, real=3, limit=2
    )
    with caplog.at_level("INFO"):
        _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/f0.py", "app/f1.py"]]
    assert scanner._rescan_skipped == 1
    assert "1 file(s) the scanned tree's .gitleaksignore names were not" in (
        caplog.text
    )
    assert "names 3 file(s), 2 of them read by the directory scan" in caplog.text


def test_a_colon_rule_id_entry_is_re_scanned(tmp_path, monkeypatch):
    hidden = _result("app/x.py", "my:rule", 4, column=3)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {"app/x.py": [hidden]})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:my:rule:4\n")
    assert _add_back(scanner, source, _report(), tmp_path) == [
        ("app/x.py", "my:rule", 4, 3)
    ]
    assert [call["files"] for call in calls] == [["app/x.py"]]


# --------------------------------------------------------------------------- #
# The on-disk spelling lookup reads each directory once and keeps its names in a set
# --------------------------------------------------------------------------- #


def test_each_directory_is_listed_once_and_kept_as_a_set_over_many_entries(
    tmp_path, monkeypatch
):
    """An ignore file can name thousands of entries under one directory; each
    lookup reads the directory's listing from the cache, as a set of names,
    never as a list to scan."""
    for index in range(200):
        _write(tmp_path, f"app/f{index}.py")
    _write(tmp_path, "top.py")
    scanned = []
    real_scandir = os.scandir

    def counting_scandir(path):
        scanned.append(Path(path))
        return real_scandir(path)

    monkeypatch.setattr(module.os, "scandir", counting_scandir)
    listings: dict = {}
    spelled = [
        GitleaksScanner._on_disk_spelling(tmp_path, f"app/f{index}.py", listings)
        for index in range(200)
    ]
    spelled.append(GitleaksScanner._on_disk_spelling(tmp_path, "top.py", listings))
    spelled.append(
        GitleaksScanner._on_disk_spelling(tmp_path, "app/missing.py", listings)
    )

    assert spelled[:200] == [f"app/f{index}.py" for index in range(200)]
    assert spelled[200:] == ["top.py", None]
    # One listing per directory touched: the root and app.
    assert sorted(scanned) == sorted([tmp_path, tmp_path / "app"])
    names = listings[tmp_path / "app"]
    assert isinstance(names, set) and len(names) == 200
    assert "f7.py" in names


# --------------------------------------------------------------------------- #
# Per-target state and paths
# --------------------------------------------------------------------------- #


def test_the_report_path_is_absolute_whatever_the_results_dir(tmp_path, monkeypatch):
    """gitleaks runs with its working directory at the source directory, so a
    relative report path would land there."""
    monkeypatch.chdir(tmp_path)
    scanner = _scanner(tmp_path)
    scanner.results_dir = Path("relative-results")
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    final_args, results_file, _ = scanner._execute_scan(source, "source", [])
    assert results_file.is_absolute()
    (report,) = [a for a in final_args if a.startswith("--report-path=")]
    assert Path(report.split("=", 1)[1]).is_absolute()


def test_the_skipped_count_and_rescan_failure_are_reset_per_target(tmp_path):
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    scanner._rescan_skipped = 5
    scanner._rescan_unread = 4
    scanner._rescan_failure_log = tmp_path / "old.log"
    scanner._execute_scan(source, "source", [])
    assert scanner._rescan_skipped == 0
    assert scanner._rescan_unread == 0
    assert scanner._rescan_failure_log is None


def _pending(scanner, source: Path, results_file: Path, ignore_data: bytes):
    results_file.parent.mkdir(parents=True, exist_ok=True)
    results_file.write_text(json.dumps(_report()))
    args = scanner._build_arguments(source, results_file)
    scanner._pending_run = (source, args, ignore_data)
    scanner.exit_code = 0


def test_the_end_time_covers_the_re_scan(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    # Bytes, as the pending record below holds them: text mode would write the
    # newline as CR LF on Windows, and the file would read as changed.
    (source / ".gitleaksignore").write_bytes(b"app/x.py:github-pat:1\n")
    results_file = scanner.results_dir / "source" / "gitleaks.sarif"
    _pending(scanner, source, results_file, b"app/x.py:github-pat:1\n")
    monkeypatch.setattr(scanner, "_add_back_gitleaksignore_drops", lambda *a, **k: None)
    before = datetime.now(timezone.utc) - timedelta(hours=1)
    scanner.end_time = before
    scanner._read_results_file(results_file)
    assert scanner.end_time > before


def test_a_gitleaksignore_that_changed_while_gitleaks_ran_fails_the_scan(
    tmp_path, monkeypatch
):
    """The re-scan would cover entries other than the ones gitleaks applied."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")
    results_file = scanner.results_dir / "source" / "gitleaks.sarif"
    _pending(scanner, source, results_file, b"other.py:github-pat:1\n")
    monkeypatch.setattr(
        scanner, "_run_subprocess", lambda *a, **k: pytest.fail("re-scan ran")
    )
    with pytest.raises(ScannerError, match="changed while gitleaks ran"):
        scanner._read_results_file(results_file)


# --------------------------------------------------------------------------- #
# Failure descriptions
# --------------------------------------------------------------------------- #


def test_a_tool_ash_could_not_stop_is_described_without_an_exit_code(tmp_path):
    scanner = _scanner(tmp_path)
    results_file = scanner.results_dir / "source" / "gitleaks.sarif"
    results_file.parent.mkdir(parents=True)
    scanner.exit_code = 124
    scanner._scan_could_not_stop = "ASH could not stop the tool"
    message = scanner._describe_scan_failure(ScannerError("timed out"), results_file)
    assert "no exit code" in message
    assert "exit code 124" not in message
    assert "accepted exit code" not in message


def _failing_rescan(tmp_path, monkeypatch, response: dict):
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {}, scan_timeout=100)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")

    def failing(command, results_dir=None, timeout=None, cwd=None, **kwargs):
        return dict(response)

    monkeypatch.setattr(scanner, "_run_subprocess", failing)
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    args = scanner._build_arguments(source, results_file)
    scanner.exit_code = module.LEAKS_EXIT_CODE
    with pytest.raises(ScannerError) as excinfo:
        scanner._add_back_gitleaksignore_drops(_report(), source, args, results_file)
    return scanner, results_file, excinfo.value


def test_a_timed_out_re_scan_says_so_and_records_the_whole_limit(tmp_path, monkeypatch):
    scanner, _, error = _failing_rescan(
        tmp_path, monkeypatch, {"returncode": None, "timed_out": True}
    )
    assert "timed out" in str(error)
    assert "exit None" not in str(error)
    assert scanner.scan_timed_out_after == 100


def test_a_re_scan_that_could_not_start_says_so(tmp_path, monkeypatch):
    _, _, error = _failing_rescan(
        tmp_path, monkeypatch, {"returncode": 127, "spawn_failed": True}
    )
    assert "could not be started" in str(error)


def test_a_failed_re_scan_is_described_by_its_own_log(tmp_path, monkeypatch):
    """The first run exited 2, an accepted code, so that code alone read as a
    success; the re-scan's log is in its own directory."""
    scanner, results_file, error = _failing_rescan(
        tmp_path, monkeypatch, {"returncode": 1}
    )
    message = scanner._describe_scan_failure(error, results_file)
    assert "re-scan" in message
    assert "gitleaksignore-rescan" in message
    assert "an accepted exit code" not in message


# --------------------------------------------------------------------------- #
# The re-scan root is the directory gitleaks walked
# --------------------------------------------------------------------------- #


@symlinks
def test_the_baseline_inside_a_linked_source_dir_is_not_re_scanned(
    tmp_path, monkeypatch
):
    """The operator's baseline path is resolved; the root compared with it was
    not, so under a linked source directory the baseline, which gitleaks does not
    scan, was copied and its contents reported as findings."""
    real = tmp_path / "real" / "src"
    real.mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    source = tmp_path / "link" / "src"
    _write(source, "app/x.py")
    (source / "baseline.json").write_text("[]")
    (source / ".gitleaksignore").write_text(
        "app/x.py:github-pat:1\nbaseline.json:github-pat:1\n"
    )
    scanner = _scanner_at(
        source, tmp_path / "out", operator=True, baseline_path="baseline.json"
    )
    calls = []

    def fake_run(command, results_dir=None, timeout=None, cwd=None, **kwargs):
        root = Path(cwd)
        calls.append(
            sorted(
                p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()
            )
        )
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        Path(report).write_text(json.dumps(_report()))
        return {"returncode": 0}

    monkeypatch.setattr(scanner, "_run_subprocess", fake_run)
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    args = scanner._build_arguments(source, results_file)
    assert any(a.startswith("--baseline-path=") for a in args)
    scanner._add_back_gitleaksignore_drops(_report(), source, args, results_file)
    assert calls == [["app/x.py"]]


# --------------------------------------------------------------------------- #
# The copies are bounded in bytes and by the deadline
# --------------------------------------------------------------------------- #


def test_the_copies_stop_at_the_byte_budget_and_report_the_rest(
    tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr(module, "MAX_RESCAN_BYTES", 5)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    _write(source, "app/a.py", "aaa")
    _write(source, "app/b.py", "bbb")
    _write(source, "app/c.py", "ccc")
    (source / ".gitleaksignore").write_text(
        "app/a.py:github-pat:1\napp/b.py:github-pat:1\napp/c.py:github-pat:1\n"
    )
    with caplog.at_level("WARNING"):
        _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/a.py"]]
    assert scanner._rescan_skipped == 2
    assert "2 file(s) the scanned tree's .gitleaksignore names were not" in caplog.text


def test_a_file_too_big_for_the_budget_does_not_stop_the_smaller_ones(
    tmp_path, monkeypatch, caplog
):
    """One large file that sorts early used to end the copying: every later named
    file was un-scanned and only reported as not evaluated. Now the large file is
    skipped and counted, and the files that fit are re-scanned."""
    monkeypatch.setattr(module, "MAX_RESCAN_BYTES", 5)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    _write(source, "app/a.py", "a" * 10)
    _write(source, "app/b.py", "bb")
    _write(source, "app/c.py", "cc")
    (source / ".gitleaksignore").write_text(
        "app/a.py:github-pat:1\napp/b.py:github-pat:1\napp/c.py:github-pat:1\n"
    )
    with caplog.at_level("WARNING"):
        _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/b.py", "app/c.py"]]
    assert scanner._rescan_skipped == 1
    assert "1 file(s) the scanned tree's .gitleaksignore names were not" in caplog.text


def test_no_copy_is_made_once_the_deadline_has_passed(tmp_path, monkeypatch):
    """The copies ran before the first deadline check, outside scan_timeout."""
    clock = iter([0.0, 1000.0, 1000.0, 1000.0])
    monkeypatch.setattr(module, "_monotonic", lambda: next(clock))
    writes = []

    def recording_copy(source, destination):
        writes.append(destination)

    monkeypatch.setattr(module, "_write_private_copy", recording_copy)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {}, scan_timeout=1)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")
    with pytest.raises(ScannerError, match="timed out re-scanning"):
        _add_back(scanner, source, _report(), tmp_path)
    assert writes == [] and calls == []


def test_a_file_just_over_the_megabyte_limit_is_still_re_scanned(tmp_path, monkeypatch):
    """gitleaks skips a file when size / 1,000,000 (whole megabytes) is over the
    limit, so 1,000,001 bytes under --max-target-megabytes=1 is scanned."""
    scanner, calls = _rescan_harness(
        tmp_path, monkeypatch, {}, operator=True, max_target_megabytes=1
    )
    source = Path(scanner.context.source_dir)
    _write(source, "app/edge.py", "x" * 1_000_001)
    _write(source, "app/big.py", "x" * 2_000_000)
    (source / ".gitleaksignore").write_text(
        "app/edge.py:github-pat:1\napp/big.py:github-pat:1\n"
    )
    _add_back(scanner, source, _report(), tmp_path)
    assert [call["files"] for call in calls] == [["app/edge.py"]]


# --------------------------------------------------------------------------- #
# Dropping results under ASH's output directories
# --------------------------------------------------------------------------- #


def _dropped(scanner, target: Path, *uris: str) -> list:
    report = SarifReport.model_validate(
        _report(*(_result(uri, "github-pat", 1) for uri in uris))
    )
    scanner._drop_results_under_output_dir(report, target)
    return [
        r.locations[0].physicalLocation.root.artifactLocation.uri
        for r in report.runs[0].results
    ]


@posix_names
def test_a_backslash_in_a_posix_file_name_is_not_a_separator(tmp_path):
    """Read as one, a file named like the output directory's path was dropped."""
    scanner = _scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    _write(source, ".ash\\ash_output\\x.py")
    assert _dropped(scanner, source, ".ash\\ash_output\\x.py") == [
        ".ash\\ash_output\\x.py"
    ]


def _tree_with_an_earlier_report(tmp_path) -> Path:
    """A source tree holding ``app/x.py`` and an earlier run's report under the
    default ``.ash/ash_output``."""
    source = tmp_path / "src"
    source.mkdir()
    _write(source, "app/x.py")
    _write(source, ".ash/ash_output/reports/old.json", "{}")
    return source


def _repository_at(directory: Path) -> None:
    """Make ``directory`` a repository with ``app/x.py`` committed, so git can
    say which of the files below it the repository holds."""
    environ = {
        key: value
        for key, value in os.environ.items()
        if key not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE")
    }

    def git(*args: str) -> None:
        subprocess.run(
            ["git", *args], cwd=directory, env=environ, check=True, capture_output=True
        )

    git("init", "-q")
    git("add", "app/x.py")
    git(
        "-c",
        "user.name=ash-test",
        "-c",
        "user.email=ash-test@example.com",
        "commit",
        "-q",
        "-m",
        "committed",
    )


def test_an_earlier_runs_default_output_dir_is_dropped_too(tmp_path, monkeypatch):
    """Every other directory-walking scanner skips the default .ash/ash_output an
    earlier run left in the tree; gitleaks dropped only this run's.

    The directory is ASH's only where git can say which of its files are
    committed (``scan_output_dirs.classified_output_dirs``), so the tree is a
    repository and the earlier report is untracked in it. The first cut of this
    test built a plain directory and read the designed scan of it as a miss."""
    isolate_git_at(tmp_path, monkeypatch)
    source = _tree_with_an_earlier_report(tmp_path)
    _repository_at(source)
    scanner = _scanner_at(source, tmp_path / "out")
    assert _dropped(
        scanner, source, ".ash/ash_output/reports/old.json", "app/x.py"
    ) == ["app/x.py"]


def test_an_earlier_runs_output_dir_outside_a_checkout_is_kept(tmp_path, monkeypatch):
    """Outside a checkout nothing tells the repository's files in .ash/ash_output
    from ASH's, so the directory is scanned like the rest of the tree and its
    findings stay; the scan set warns about it instead."""
    isolate_git_at(tmp_path, monkeypatch)
    source = _tree_with_an_earlier_report(tmp_path)
    scanner = _scanner_at(source, tmp_path / "out")
    assert _dropped(
        scanner, source, ".ash/ash_output/reports/old.json", "app/x.py"
    ) == [".ash/ash_output/reports/old.json", "app/x.py"]


# --------------------------------------------------------------------------- #
# An empty re-scan report is not a clean re-scan
# --------------------------------------------------------------------------- #


def _rescan_writing(tmp_path, monkeypatch, text: str):
    scanner, _ = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")

    def writing(command, results_dir=None, timeout=None, cwd=None, **kwargs):
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        Path(report).write_text(text)
        return {"returncode": 0}

    monkeypatch.setattr(scanner, "_run_subprocess", writing)
    return scanner, source


def test_an_empty_re_scan_report_fails_the_scan(tmp_path, monkeypatch):
    scanner, source = _rescan_writing(tmp_path, monkeypatch, "")
    with pytest.raises(ScannerError, match="empty report"):
        _add_back(scanner, source, _report(), tmp_path)


def test_a_re_scan_report_without_a_run_fails_the_scan(tmp_path, monkeypatch):
    scanner, source = _rescan_writing(tmp_path, monkeypatch, '{"version": "2.1.0"}')
    with pytest.raises(ScannerError, match="no SARIF run"):
        _add_back(scanner, source, _report(), tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        '{"runs": {"0": {}}}',
        '{"runs": "x"}',
        '{"runs": 1}',
        '{"runs": true}',
    ],
    ids=["runs_an_object", "runs_a_string", "runs_a_number", "runs_true"],
)
def test_a_re_scan_report_whose_runs_is_not_a_list_fails_the_scan(
    tmp_path, monkeypatch, text
):
    """The merge read it as a report with no run to take a finding from, so the
    findings the ignore file hides went unreported and the scan read as complete."""
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    with pytest.raises(ScannerError, match="no SARIF run"):
        _add_back(scanner, source, _report(), tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        '{"runs": [5]}',
        '{"runs": [null]}',
        '{"runs": [[]]}',
        '{"runs": [{"results": []}, "x"]}',
    ],
    ids=["a_number", "null", "a_list", "text_after_a_run"],
)
def test_a_re_scan_report_holding_a_run_that_is_not_an_object_fails_the_scan(
    tmp_path, monkeypatch, text
):
    """The merge skipped such a run with nothing said, so the findings the ignore
    file hides went unreported and the scan read as complete."""
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    with pytest.raises(ScannerError, match="run that is not an object"):
        _add_back(scanner, source, _report(), tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        '{"runs": [{"results": {"a": 1}}]}',
        '{"runs": [{"results": {}}]}',
        '{"runs": [{"results": 5}]}',
        '{"runs": [{"results": "x"}]}',
        '{"runs": [{"results": false}]}',
        '{"runs": [{"results": []}, {"results": {"a": 1}}]}',
    ],
    ids=[
        "an_object",
        "an_empty_object",
        "a_number",
        "text",
        "false",
        "an_object_after_a_run_with_a_list",
    ],
)
def test_a_re_scan_report_with_results_that_are_not_a_list_fails_the_scan(
    tmp_path, monkeypatch, text
):
    """Present and not a list is not "found nothing": the merge skipped the run with
    nothing said, so the findings the ignore file hides went unreported."""
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    with pytest.raises(ScannerError, match="results are not a list"):
        _add_back(scanner, source, _report(), tmp_path)


def test_a_well_formed_re_scan_report_is_still_merged(tmp_path, monkeypatch):
    text = json.dumps(_report(_result("app/x.py", "github-pat", 4)))
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    assert _add_back(scanner, source, _report(), tmp_path) == [
        ("app/x.py", "github-pat", 4, None)
    ]


def test_every_run_of_a_well_formed_re_scan_report_is_merged(tmp_path, monkeypatch):
    first = _result("app/x.py", "github-pat", 4)
    second = _result("app/x.py", "slack-token", 6)
    text = json.dumps({"runs": [{"results": [first]}, {"results": [second]}]})
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    assert _add_back(scanner, source, _report(), tmp_path) == [
        ("app/x.py", "github-pat", 4, None),
        ("app/x.py", "slack-token", 6, None),
    ]


@pytest.mark.parametrize(
    "text",
    [
        '{"runs": [{"tool": {}}]}',
        '{"runs": [{"results": null}]}',
        '{"runs": [{"results": []}]}',
    ],
    ids=["no_results", "results_null", "results_an_empty_list"],
)
def test_a_re_scan_report_with_a_run_that_found_nothing_adds_nothing(
    tmp_path, monkeypatch, text
):
    scanner, source = _rescan_writing(tmp_path, monkeypatch, text)
    assert _add_back(scanner, source, _report(), tmp_path) == []


def _scan_with_a_re_scan_report(tmp_path, monkeypatch, re_scan_text: str):
    """``scan()`` over a tree whose ``.gitleaksignore`` names a file it scans.

    Only the process launch is replaced: the first gitleaks run reports nothing,
    and the re-scan of the named file writes ``re_scan_text``, so the report goes
    through the read, the merge and the grading a scan does.
    """
    from automated_security_helper.utils import subprocess_utils

    scanner = _scanner(tmp_path)
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:1\n")

    def launch(command, **kwargs):
        report = next(
            a.split("=", 1)[1] for a in command if a.startswith("--report-path=")
        )
        # The re-scan writes into a directory of its own beside the first run's.
        is_re_scan = module.RESCAN_DIR_NAME in report
        Path(report).write_text(re_scan_text if is_re_scan else json.dumps(_report()))
        return {"returncode": 0}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", launch)
    return scanner.scan(target=source, target_type="source")


@pytest.mark.parametrize(
    ("text", "refusal"),
    [
        ('{"runs": {"0": {}}}', "holds no SARIF run"),
        ('{"runs": [5]}', "holds a run that is not an object"),
        ('{"runs": [{"results": {"a": 1}}]}', "holds a run whose results are not"),
    ],
    ids=["runs_an_object", "a_run_that_is_a_number", "results_an_object"],
)
def test_a_scan_whose_re_scan_report_the_merge_would_skip_fails(
    tmp_path, monkeypatch, text, refusal
):
    """Through ``scan()``: the report of the re-scan is refused, and the scan fails
    with that sentence, where it returned a report with no finding added."""
    with pytest.raises(ScannerError) as raised:
        _scan_with_a_re_scan_report(tmp_path, monkeypatch, text)
    assert refusal in str(raised.value)


@pytest.mark.parametrize(
    "text",
    ['{"runs": [{"tool": {}}]}', '{"runs": [{"results": null}]}'],
    ids=["no_results", "results_null"],
)
def test_a_scan_whose_re_scan_found_nothing_is_complete(tmp_path, monkeypatch, text):
    report = _scan_with_a_re_scan_report(tmp_path, monkeypatch, text)
    assert not report.runs[0].results


# --------------------------------------------------------------------------- #
# A result the re-scan cannot compare is left to the reading step
# --------------------------------------------------------------------------- #


def _a_result_with_a_uri_that_is_a_list() -> dict:
    result = _result("app/x.py", "github-pat", 9)
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = ["app/x.py"]
    return result


@pytest.mark.parametrize(
    "malformed",
    [
        pytest.param("not an object", id="a_string"),
        pytest.param(["not", "an", "object"], id="a_list"),
        pytest.param(_a_result_with_a_uri_that_is_a_list(), id="a_uri_that_is_a_list"),
        pytest.param(
            {"ruleId": ["github-pat"], "locations": "app/x.py"}, id="locations_a_string"
        ),
    ],
)
def test_one_malformed_result_does_not_stop_the_re_scan(
    tmp_path, monkeypatch, malformed
):
    """The re-scan keys every result of the first run's raw document, before the
    reading step reads it. A result with no readable key raised there (an
    AttributeError for one that is not an object, a TypeError for an unhashable
    value), so the scan failed on a Python error. The result is passed on as it
    is: the re-scan still adds what the ignore file hid, and the reading step
    refuses the report as it does without a ``.gitleaksignore``."""
    hidden = _result("app/x.py", "github-pat", 4)
    kept = _result("app/x.py", "aws-access-token", 5)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {"app/x.py": [hidden]})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:4\n")
    raw = _report(kept, malformed)

    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    scanner._add_back_gitleaksignore_drops(
        raw, source, scanner._build_arguments(source, results_file), results_file
    )

    assert len(calls) == 1
    rules = [r.get("ruleId") for r in raw["runs"][0]["results"] if isinstance(r, dict)]
    assert "github-pat" in rules and "aws-access-token" in rules
    with pytest.raises(ValidationError):
        ingest_sarif(raw, IngestRecord())


def _a_result_with_a_region(region) -> dict:
    result = _result("app/y.py", "slack-token", 9)
    result["locations"][0]["physicalLocation"]["region"] = region
    return result


@pytest.mark.parametrize(
    "repairable",
    [
        pytest.param(
            _a_result_with_a_region([{"startLine": 3}]), id="a_region_that_is_a_list"
        ),
        pytest.param(
            _a_result_with_a_region({"startLine": [1]}),
            id="a_start_line_that_is_a_list",
        ),
    ],
)
def test_one_result_the_reading_step_repairs_does_not_stop_the_re_scan(
    tmp_path, monkeypatch, repairable
):
    """A region that is not an object, or a startLine that cannot be hashed, leaves
    a result with no key to compare either, and raised the same way. The result is
    passed on as it is, the re-scan adds what the ignore file hid, and the reading
    step drops the region it cannot read and keeps every result."""
    hidden = _result("app/x.py", "github-pat", 4)
    kept = _result("app/x.py", "aws-access-token", 5)
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {"app/x.py": [hidden]})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:4\n")
    raw = _report(kept, repairable)

    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    scanner._add_back_gitleaksignore_drops(
        raw, source, scanner._build_arguments(source, results_file), results_file
    )

    assert len(calls) == 1
    record = IngestRecord()
    report = ingest_sarif(raw, record)
    assert sorted(r.ruleId for r in report.runs[0].results) == [
        "aws-access-token",
        "github-pat",
        "slack-token",
    ]
    assert (record.repaired, record.left_out, record.results_read) == (1, 0, 3)


def test_a_report_that_is_not_an_object_with_runs_is_left_to_the_reading_step(
    tmp_path, monkeypatch
):
    """A document of another shape has nothing to add the re-scan's results to:
    the add-back returns, and the reading step that follows refuses it."""
    scanner, calls = _rescan_harness(tmp_path, monkeypatch, {})
    source = Path(scanner.context.source_dir)
    _write(source, "app/x.py")
    (source / ".gitleaksignore").write_text("app/x.py:github-pat:4\n")
    results_file = tmp_path / "res" / "gitleaks.sarif"
    results_file.parent.mkdir()
    args = scanner._build_arguments(source, results_file)

    for raw in (["a list"], {"runs": "x"}, {"runs": ["x"]}, {"runs": [{"results": 5}]}):
        scanner._add_back_gitleaksignore_drops(raw, source, args, results_file)

    assert calls == []
