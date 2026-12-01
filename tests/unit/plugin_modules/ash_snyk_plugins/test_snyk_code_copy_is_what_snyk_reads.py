# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""snyk-code judges, copies and grades by the files snyk is given, not the tree.

The source target is tested as a copy of the scan set, so what counts is what the
copy holds. Six readings that went wrong before:

- With ``honor_ignore_files: false`` the ``.gitignore`` files copied into the
  snyk copy still made snyk skip the files they name, which ASH itself scans. A
  ``.gitignore`` is now left out of the copy then, and for the converted target,
  tested in place, it counts as an exclusion file.
- The exclusion-file check walked the whole original tree, so a ``.dcignore`` in a
  directory the scan set leaves out refused a scan snyk would never have read it
  in. The source target is now checked on its copy.
- ``_sweep_abandoned_copies`` removed any of this user's directories under TMPDIR
  whose name starts like a copy's, the scanned source or the output directory
  included. The scan's own directories are never removed.
- A source whose scan set holds nothing returned True with no claim, so the row
  read PASSED with exit code 0 for a tool that never ran. It now records that
  nothing was evaluated, which grades SKIPPED.
- The copy was built without the workspace's output directory, so a scan set
  built when the run's list is not read back took the files there along.
- A file snyk-code could not copy was logged and nothing more, so a partial scan
  graded PASSED. Each such file is now an unevaluated target, which grades ERROR
  naming it.
"""

from __future__ import annotations

import contextlib
import inspect
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Sequence
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_snyk_plugins import snyk_code_scanner
from automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner import (
    SnykCodeScanner,
    SnykCodeScannerConfig,
    tree_exclusion_files,
)
from automated_security_helper.utils import get_scan_set, scan_output_dirs
from automated_security_helper.utils.scan_output_dirs import GitIndexAnswer

pytestmark = pytest.mark.unit

SARIF = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "SnykCode", "rules": []}}, "results": []}
        ],
    }
)
OUTPUT_FLAG = "--sarif-file-output="


@pytest.fixture(autouse=True)
def snyk_on_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = tmp_path / "bin" / "snyk"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(snyk_code_scanner, "find_executable", lambda name: str(binary))
    monkeypatch.setenv("SNYK_TOKEN", "placeholder-token")
    monkeypatch.delenv("ASH_OFFLINE", raising=False)


def _context(
    tmp_path: Path, *, honor_ignore_files: bool = True, **extra
) -> PluginContext:
    config = get_default_config()
    if not honor_ignore_files:
        config = config.model_copy(update={"honor_ignore_files": False})
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=config,
        **extra,
    )
    for path in (context.source_dir, context.output_dir, context.work_dir):
        path.mkdir(parents=True, exist_ok=True)
    return context


def _write(root: Path, name: str, text: str = "const a = 1;\n") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def tested() -> dict:
    """What snyk was given: the directory and the files below it, by relative path."""
    seen: dict = {}

    def run(self, command, **kwargs):
        destination = next(
            a.split("=", 1)[1] for a in command if a.startswith(OUTPUT_FLAG)
        )
        directory = Path(
            next(a for a in command[3:] if not a.startswith("-") and a != destination)
        )
        seen["directory"] = directory
        seen["files"] = sorted(
            p.relative_to(directory).as_posix()
            for p in directory.rglob("*")
            if p.is_file()
        )
        seen.setdefault("runs", 0)
        seen["runs"] += 1
        Path(destination).write_text(SARIF, encoding="utf-8")
        return {"stdout": "", "stderr": "", "returncode": 0}

    with patch.object(SnykCodeScanner, "_run_subprocess", autospec=True) as double:
        double.side_effect = run
        yield seen


def _scan(context: PluginContext, target_type: str = "source", **options):
    scanner = SnykCodeScanner(
        context=context, config=SnykCodeScannerConfig(options=options)
    )
    target = Path(context.source_dir if target_type == "source" else context.work_dir)
    return scanner, scanner.scan(target=target, target_type=target_type)


# --- .gitignore under honor_ignore_files: false -----------------------------------


def test_with_ignore_files_not_honored_the_copy_holds_no_gitignore(tmp_path, tested):
    context = _context(tmp_path, honor_ignore_files=False)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".gitignore", "app.js\n")

    _scan(context)

    assert tested["files"] == ["app.js"], tested


def test_control_with_ignore_files_honored_the_copy_keeps_the_gitignore(
    tmp_path, tested
):
    """The scan set left out what the .gitignore names, so copying it changes
    nothing snyk tests."""
    context = _context(tmp_path, honor_ignore_files=True)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "kept.js")
    _write(context.source_dir, ".gitignore", "app.js\n")

    _scan(context)

    assert tested["files"] == [".gitignore", "kept.js"], tested


def test_with_ignore_files_not_honored_a_gitignore_in_the_converted_target_refuses(
    tmp_path, tested
):
    context = _context(tmp_path, honor_ignore_files=False)
    _write(context.work_dir, "notebook.py")
    _write(context.work_dir, ".gitignore", "notebook.py\n")

    with pytest.raises(ScannerError, match=r"\.gitignore"):
        _scan(context, target_type="converted")

    assert tested.get("runs", 0) == 0


def test_a_gitignore_counts_as_an_exclusion_file_only_when_asked(tmp_path):
    root = tmp_path / "tree"
    _write(root, ".gitignore", "app.js\n")
    _write(root, "app.js")

    assert tree_exclusion_files(root) == []
    assert tree_exclusion_files(root, gitignore_excludes=True) == [root / ".gitignore"]


# --- exclusion files outside the scan set -----------------------------------------


def test_an_exclusion_file_outside_the_scan_set_does_not_refuse_the_source(
    tmp_path, tested
):
    """A .dcignore under a gitignored directory never reaches snyk, since the copy
    holds the scan set only; refusing on it stopped a scan snyk could run."""
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".gitignore", "vendor/\n")
    _write(context.source_dir, "vendor/.dcignore", "app.js\n")
    _write(context.source_dir, "vendor/lib.js")

    _scan(context)

    assert tested["runs"] == 1
    assert "vendor/.dcignore" not in tested["files"]


def test_control_an_exclusion_file_in_the_copy_still_refuses_the_source(
    tmp_path, tested
):
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".dcignore", "app.js\n")

    with pytest.raises(ScannerError, match=r"\.dcignore") as raised:
        _scan(context)

    assert "honor_tree_exclusions" in str(raised.value)
    assert tested.get("runs", 0) == 0


# --- the sweep and the scan's own directories -------------------------------------


@pytest.mark.skipif(
    sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
)
def test_the_sweep_never_removes_the_scanned_source_or_the_output_directory(
    tmp_path, tested, monkeypatch
):
    temp_root = tmp_path / "tmp"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
    source = temp_root / "ash-snyk-code-project"
    output = temp_root / "ash-snyk-code-out"
    _write(source, "app.js")
    # Both directories are backdated past the sweep's age bound (the default scan
    # timeout, 1800 s, base/options.py; 7200 s is past it). Whatever the scan
    # creates under the output directory may refresh its mtime before the sweep
    # reads it, so the surviving directory alone does not show that ``keep`` held
    # it: the spy below does.
    (output / "converted").mkdir(parents=True)
    then = time.time() - 7200
    os.utime(source, (then, then))
    os.utime(output, (then, then))
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=get_default_config(),
    )

    swept: List[dict] = []
    real_sweep = snyk_code_scanner._sweep_abandoned_copies

    def spy(*args, **kwargs):
        swept.append(kwargs)
        return real_sweep(*args, **kwargs)

    monkeypatch.setattr(snyk_code_scanner, "_sweep_abandoned_copies", spy)

    _scan(context)

    assert (source / "app.js").exists(), "the sweep removed the scanned source"
    assert output.is_dir(), "the sweep removed the output directory"
    assert tested["runs"] == 1
    # What protects the scan's own directories is ``keep``; a scan that left the
    # output directory out of it would still pass the checks above whenever the
    # scan's own files had made the directory too new to sweep.
    assert len(swept) == 1, swept
    kept = {Path(os.path.realpath(path)) for path in swept[0]["keep"]}
    assert Path(os.path.realpath(source)) in kept, kept
    assert Path(os.path.realpath(output)) in kept, kept


@pytest.mark.skipif(
    sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
)
def test_the_sweep_keeps_only_the_directories_it_is_told_to_keep(tmp_path):
    """``keep`` is what protects the scan's directories, not their age or name.

    Three aged directories named like copies: with the scan's two in ``keep`` only
    the third is removed; the control without ``keep`` removes the two as well,
    which is what the scan-level test above cannot show (the output directory's
    mtime is refreshed by whatever the scan creates under it).
    """
    temp_root = tmp_path / "tmp"
    temp_root.mkdir()
    source = temp_root / "ash-snyk-code-project"
    output = temp_root / "ash-snyk-code-out"
    abandoned = temp_root / "ash-snyk-code-abandoned"
    _write(source, "app.js")
    output.mkdir()
    abandoned.mkdir()
    then = time.time() - 7200
    for directory in (source, output, abandoned):
        os.utime(directory, (then, then))

    snyk_code_scanner._sweep_abandoned_copies(
        temp_root, older_than=60, keep=(source, output)
    )

    assert (source / "app.js").exists(), "the sweep removed a kept directory"
    assert output.is_dir(), "the sweep removed a kept directory"
    assert not abandoned.exists(), "the sweep left the abandoned copy"

    # The control: the same two directories, no longer kept, are removed too.
    snyk_code_scanner._sweep_abandoned_copies(temp_root, older_than=60)

    assert not source.exists(), "without keep the source would have stayed anyway"
    assert not output.exists(), "without keep the output would have stayed anyway"


# --- nothing to send ---------------------------------------------------------------


def test_a_scan_set_with_no_file_records_that_nothing_was_evaluated(tmp_path, tested):
    context = _context(tmp_path)
    (context.source_dir / "empty-dir").mkdir()

    scanner, result = _scan(context)

    assert result is True
    assert scanner.targets_attempted == 0
    assert tested.get("runs", 0) == 0


def test_a_scan_set_with_no_file_is_graded_skipped(tmp_path, tested):
    context = _context(tmp_path)
    (context.source_dir / "empty-dir").mkdir()
    executor = ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )

    (container,) = executor._execute_scanner(
        "snyk-code",
        SnykCodeScanner(context=context, config=SnykCodeScannerConfig()),
        [{"path": context.source_dir, "type": "source"}],
    )

    assert container.status == ScannerStatus.SKIPPED, container.raw_results


# --- the copy is built under the run's rules ---------------------------------------


def test_the_workspace_output_directory_is_left_out_of_the_copy(tmp_path, tested):
    context = _context(tmp_path)
    workspace_output = context.source_dir / "workspace-out"
    _write(context.source_dir, "app.js")
    _write(workspace_output, "report.js")
    context.workspace_output_dir = workspace_output

    _scan(context)

    assert tested["files"] == ["app.js"], tested


# --- files that could not be copied ------------------------------------------------


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_file_that_could_not_be_copied_is_an_unevaluated_target(tmp_path, tested):
    """An in-tree link passes the leaving-links refusal and is not copied (a link
    is never followed into the copy). Its target is a file the scan set leaves out
    (named by the .gitignore), so its content is tested under no name: snyk never
    evaluates it, and the run says so."""
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".gitignore", "lib.js\n")
    _write(context.source_dir, "vendor/lib.js")
    (context.source_dir / "alias.js").symlink_to(
        context.source_dir / "vendor" / "lib.js"
    )

    scanner, _ = _scan(context)

    assert tested["files"] == [".gitignore", "app.js"], tested
    assert scanner.unevaluated_targets == ["alias.js"]


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_link_to_a_file_the_scan_set_holds_is_tested_under_that_name(
    tmp_path, tested
):
    """A link to a file the scan set holds is not copied either, but snyk evaluates
    its content under the target's own name, so it is not an unevaluated target: a
    tree holding ``CLAUDE.md -> AGENTS.md`` must not grade ERROR on every run."""
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "AGENTS.md", "# agents\n")
    (context.source_dir / "CLAUDE.md").symlink_to(context.source_dir / "AGENTS.md")

    scanner, _ = _scan(context)

    assert tested["files"] == ["AGENTS.md", "app.js"], tested
    assert scanner.unevaluated_targets == []


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_link_to_a_file_an_ignore_path_keeps_out_of_the_copy_is_unevaluated(
    tmp_path, tested, monkeypatch
):
    """The target is in the scan set, but the operator's ignore path keeps it out
    of the copy, so the link's content is tested under no name: recorded, as a
    link to a file outside the set is. Judged against what the copy holds, not
    against the set.

    ``scan()`` refuses a source holding an ignored file before it copies anything
    (``_refuse_ignored_files``, pinned by its own tests); the copy's ignore skip
    is the second guard, which this test reaches by setting the first aside."""
    from automated_security_helper.models.core import IgnorePathWithReason

    monkeypatch.setattr(
        SnykCodeScanner, "_refuse_ignored_files", lambda self, *a, **k: None
    )
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "vendor/lib.js")
    (context.source_dir / "alias.js").symlink_to(
        context.source_dir / "vendor" / "lib.js"
    )
    scanner = SnykCodeScanner(context=context, config=SnykCodeScannerConfig())

    scanner.scan(
        target=Path(context.source_dir),
        target_type="source",
        global_ignore_paths=[IgnorePathWithReason(path="vendor/lib.js", reason="t")],
    )

    assert tested["files"] == ["app.js"], tested
    assert scanner.unevaluated_targets == ["alias.js"]


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_link_to_the_gitignore_the_copy_leaves_out_is_unevaluated(tmp_path, tested):
    """With ``honor_ignore_files: false`` the ``.gitignore`` is in the scan set but
    left out of the copy (the first test of this module). A link to it is then
    tested under no name, and unlike an ignore path this route needs no guard set
    aside: scan() refuses nothing here, so it is the shape a real run can reach."""
    context = _context(tmp_path, honor_ignore_files=False)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".gitignore", "node_modules\n")
    (context.source_dir / "rules.txt").symlink_to(context.source_dir / ".gitignore")

    scanner, _ = _scan(context)

    assert tested["files"] == ["app.js"], tested
    assert scanner.unevaluated_targets == ["rules.txt"]


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_run_with_an_in_tree_link_to_a_copied_file_is_graded_passed(tmp_path, tested):
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "AGENTS.md", "# agents\n")
    (context.source_dir / "CLAUDE.md").symlink_to(context.source_dir / "AGENTS.md")
    executor = ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )

    (container,) = executor._execute_scanner(
        "snyk-code",
        SnykCodeScanner(context=context, config=SnykCodeScannerConfig()),
        [{"path": context.source_dir, "type": "source"}],
    )

    assert container.status == ScannerStatus.PASSED, (
        container.status,
        container.errors,
    )


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_run_with_an_uncopied_file_is_not_graded_passed(tmp_path, tested):
    context = _context(tmp_path)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, ".gitignore", "lib.js\n")
    _write(context.source_dir, "vendor/lib.js")
    (context.source_dir / "alias.js").symlink_to(
        context.source_dir / "vendor" / "lib.js"
    )
    executor = ScannerExecutor(
        plugin_context=context, progress_display=MagicMock(), scanner_tasks=[]
    )

    (container,) = executor._execute_scanner(
        "snyk-code",
        SnykCodeScanner(context=context, config=SnykCodeScannerConfig()),
        [{"path": context.source_dir, "type": "source"}],
    )

    # ERROR, as the module docstring says: SKIPPED is the grade of a scan set that
    # held nothing, and FAILED of findings, so neither stands in for a file that
    # could not be copied.
    assert container.status == ScannerStatus.ERROR, container.status
    errors: List[str] = [str(error) for error in container.errors or []]
    assert any("alias.js" in error for error in errors), errors


# --- the operator's ignore paths under --ignore-suppressions ----------------------
#
# The flag lifts suppressions from the findings, and the executor then hands scan() no
# ignore path at all (``models.core.ignore_paths_that_skip_scanning``), as these tests'
# ``_scan`` does by passing none. It says which findings are reported, not which files
# leave the host, so a file under the operator's ignore paths is not given to snyk.


def _ignoring(context: PluginContext, *paths: str) -> None:
    """Set the operator's ignore paths on the context's config."""
    context.config.global_settings.ignore_paths = [
        IgnorePathWithReason(path=path, reason="vendored") for path in paths
    ]


def _given_to_snyk(
    context: PluginContext, tested: dict, target_type: str = "source"
) -> List[str]:
    """The files snyk was given: none when the scanner refused to start it."""
    with contextlib.suppress(ScannerError):
        _scan(context, target_type=target_type)
    return tested.get("files", [])


def test_under_ignore_suppressions_a_file_under_an_ignore_path_is_not_given_to_snyk(
    tmp_path, tested
):
    context = _context(tmp_path, ignore_suppressions=True)
    _ignoring(context, "thirdparty/**")
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "thirdparty/lib.js")

    given = _given_to_snyk(context, tested)

    assert "thirdparty/lib.js" not in given, given


def test_control_under_ignore_suppressions_without_an_ignore_path_the_file_is_given(
    tmp_path, tested
):
    """So the absence above is the ignore path's doing, not the flag's."""
    context = _context(tmp_path, ignore_suppressions=True)
    _write(context.source_dir, "app.js")
    _write(context.source_dir, "thirdparty/lib.js")

    given = _given_to_snyk(context, tested)

    assert given == ["app.js", "thirdparty/lib.js"], given


def test_under_ignore_suppressions_a_converted_file_under_an_ignore_path_is_not_given(
    tmp_path, tested
):
    """A converted file is tested where ASH wrote it; only the refusal guards it."""
    context = _context(tmp_path, ignore_suppressions=True)
    _ignoring(context, "**/vendor/**")
    _write(context.work_dir, "archive/ok.js")
    _write(context.work_dir, "archive/vendor/m.js")

    given = _given_to_snyk(context, tested, target_type="converted")

    assert "archive/vendor/m.js" not in given, given


# --- an earlier run's output directory that git cannot speak for ----------------------


class TestAnEarlierRunsOutputDirectory:
    """An earlier run's ``.ash/ash_output`` is not sent, however git answers.

    ASH leaves such a directory out of the scan set only when git lists the index of
    a repository above it (``scan_output_dirs.classified_output_dirs``). Elsewhere it
    scans it, with a warning, so its files are in the scan set and in the copy snyk is
    given, and snyk uploads what it reads. The run is refused before the copy is made
    (``earlier_output_upload_refusal``), as ggshield's is. So it is when git names the
    directory when the copy is staged but does not list a file of the scan set there:
    the walk's own git call can have failed, and git answered since. The refusal
    counts the files the copy would try to send, not every file the scan set holds.
    What git says is replaced here: ``_outside_a_checkout`` answers as for a
    directory in no repository, ``_inside_a_checkout`` as for one below a repository
    that lists the files it is given.
    """

    @pytest.fixture
    def context(self, tmp_path) -> PluginContext:
        """A source file, and an earlier run's output directory left in the tree
        holding one report; this run's output directory is outside the tree."""
        context = _context(tmp_path)
        _write(context.source_dir, "app.js")
        _write(context.source_dir, ".ash/ash_output/reports/x.json", '{"runs": []}\n')
        return context

    @staticmethod
    def _outside_a_checkout(monkeypatch) -> None:
        monkeypatch.setattr(
            scan_output_dirs,
            "git_index_below",
            lambda directory, *, values=(): GitIndexAnswer(Path(directory)),
        )

    @staticmethod
    def _inside_a_checkout(
        monkeypatch, repository: Path, tracked: Sequence[str] = ()
    ) -> None:
        """git lists the index of *repository*, above every directory it is asked
        about, and holds *tracked* below each."""
        monkeypatch.setattr(
            scan_output_dirs,
            "git_index_below",
            lambda directory, *, values=(): GitIndexAnswer(
                Path(directory), names=list(tracked), repository=repository.resolve()
            ),
        )

    @staticmethod
    def _spy_on_the_copy(monkeypatch) -> List[str]:
        """The prefix of every directory ``tempfile.mkdtemp`` makes from now on.

        snyk-code makes its copy with ``tempfile.mkdtemp(prefix=_COPY_PREFIX)``, a
        module imported inside ``_stage_source``, so the name is looked up on the
        ``tempfile`` module at the call. A run refused before the copy leaves no
        entry with that prefix; other code may make directories of its own, so only
        the copy's prefix is looked for. The spy binds each call to ``mkdtemp``'s own
        signature, so the prefix is recorded whether the caller gives it by keyword
        or by position.
        """
        made: List[str] = []
        real = tempfile.mkdtemp
        signature = inspect.signature(real)

        def spy(*args, **kwargs):
            made.append(signature.bind(*args, **kwargs).arguments.get("prefix"))
            return real(*args, **kwargs)

        monkeypatch.setattr(tempfile, "mkdtemp", spy)
        return made

    def test_an_earlier_runs_output_outside_a_checkout_is_refused_before_the_copy(
        self, context, tested, monkeypatch
    ):
        self._outside_a_checkout(monkeypatch)
        made = self._spy_on_the_copy(monkeypatch)

        with pytest.raises(ScannerError) as raised:
            _scan(context)

        message = str(raised.value)
        assert ".ash/ash_output" in message
        assert "holds an earlier ASH run's output" in message
        assert "sends every file it reads to Snyk" in message
        assert tested.get("runs", 0) == 0
        assert snyk_code_scanner._COPY_PREFIX not in made, made

    def test_control_an_ignore_file_that_leaves_the_directory_out_does_not_refuse(
        self, context, tested, monkeypatch
    ):
        """The files to send hold none under it, so there is nothing to refuse."""
        self._outside_a_checkout(monkeypatch)
        _write(context.source_dir, ".gitignore", ".ash/\n")

        _scan(context)

        assert tested["runs"] == 1
        assert tested["files"] == [".gitignore", "app.js"], tested

    def test_control_a_file_under_an_ignore_path_is_not_counted(
        self, context, monkeypatch
    ):
        """The copy leaves a file under an ignore path out, so it is not one that
        would be sent.

        Calls ``_stage_source`` itself: ``scan()`` refuses a tree that holds such a
        file before it gets there (``_refuse_ignored_files``), with a message of its
        own.
        """
        self._outside_a_checkout(monkeypatch)
        scanner = SnykCodeScanner(context=context, config=SnykCodeScannerConfig())
        ignored = [IgnorePathWithReason(path=".ash/ash_output/", reason="earlier run")]

        with contextlib.ExitStack() as cleanup:
            staged = scanner._stage_source(context.source_dir, ignored, cleanup)

            assert staged is not None
            copied = sorted(
                path.relative_to(staged).as_posix()
                for path in staged.rglob("*")
                if path.is_file()
            )

        assert copied == ["app.js"], copied

    def test_a_gitignore_that_snyk_would_not_send_does_not_refuse(
        self, tmp_path, tested, monkeypatch
    ):
        """With ``honor_ignore_files`` false the copy leaves every ``.gitignore`` out,
        since snyk would apply it to the copy, so the one ASH writes in its output
        directory is not a file the run would send. Counting it refused a tree whose
        only file under the earlier run's directory was that one."""
        context = _context(tmp_path, honor_ignore_files=False)
        _write(context.source_dir, "app.js")
        _write(context.source_dir, ".ash/ash_output/.gitignore", "*\n")
        self._outside_a_checkout(monkeypatch)

        _scan(context)

        assert tested["runs"] == 1
        assert tested["files"] == ["app.js"], tested

    def test_the_refusal_counts_only_files_the_copy_would_send(
        self, tmp_path, tested, monkeypatch
    ):
        """The ``.gitignore`` beside the report is left out of the copy, so the report
        is the one file the run would send from the directory."""
        context = _context(tmp_path, honor_ignore_files=False)
        _write(context.source_dir, "app.js")
        _write(context.source_dir, ".ash/ash_output/.gitignore", "*\n")
        _write(context.source_dir, ".ash/ash_output/reports/x.json", '{"runs": []}\n')
        self._outside_a_checkout(monkeypatch)

        with pytest.raises(ScannerError) as raised:
            _scan(context)

        message = str(raised.value)
        assert ".ash/ash_output" in message
        assert re.search(r"\b1 file\b", message), message
        assert "2 files" not in message
        assert tested.get("runs", 0) == 0

    def test_a_committed_file_under_an_earlier_output_in_a_checkout_is_sent(
        self, context, tested, monkeypatch
    ):
        """Control: git lists the file as tracked there, so it is the repository's
        own and the copy holds it with the rest of the tree."""
        self._inside_a_checkout(
            monkeypatch, context.source_dir, tracked=["reports/x.json"]
        )

        _scan(context)

        assert tested["runs"] == 1
        assert ".ash/ash_output/reports/x.json" in tested["files"], tested

    def test_an_untracked_file_under_a_named_earlier_output_is_refused_before_the_copy(
        self, context, tested, monkeypatch
    ):
        """git gives no answer while the walk builds the scan set, so the walk scans
        the earlier run's directory and lists its report. By the time snyk-code stages
        its copy git answers: it names the directory and does not list the report.
        Naming the directory alone left the report in what snyk was given."""
        walk = get_scan_set.scan_set

        def walk_while_git_is_down(*args, **kwargs):
            self._outside_a_checkout(monkeypatch)
            try:
                return walk(*args, **kwargs)
            finally:
                self._inside_a_checkout(monkeypatch, context.source_dir)

        monkeypatch.setattr(get_scan_set, "scan_set", walk_while_git_is_down)
        made = self._spy_on_the_copy(monkeypatch)

        with pytest.raises(ScannerError) as raised:
            _scan(context)

        message = str(raised.value)
        assert ".ash/ash_output" in message
        # The wording for a directory git names, with the file it does not list; the
        # wording for a directory git cannot speak for does not satisfy these.
        assert (
            "git does not list 1 file snyk-code would try to send under it as "
            "tracked there, '.ash/ash_output/reports/x.json'"
        ) in message
        assert "is an earlier ASH run's output directory" in message
        assert "or run the scan again" in message
        assert "holds an earlier ASH run's output" not in message
        assert tested.get("runs", 0) == 0
        assert snyk_code_scanner._COPY_PREFIX not in made, made
