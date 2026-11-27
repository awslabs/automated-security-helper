"""Committed files in ASH's output directory when git cannot list the index.

When git answers, the files it lists as committed there are put back into the scan
set. When it cannot answer, the whole directory stays out (the documented rule) and
the run says so; the warning must name the files left out, not only count them.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.committed_output import (
    CommittedOutputFilesError,
    UnverifiedOutputFilesError,
    committed_entries_in_the_way,
    refuse_committed_entries,
)
from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.get_scan_set import scan_set
from automated_security_helper.utils.terminal_text import shown_on_one_line
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_not_echoed,
    assert_refusal,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    GitAnswer,
    answer_ls_files,
    build_tree,
    no_process,
    nul_joined,
    relative_names,
    write_in,
)

pytestmark = pytest.mark.unit

GIT_ERROR = "fatal: Expected git repo version <= 1, found 99"
COMMITTED = (
    b".ash/ash_output/custom/check.py",
    b".ash/ash_output/custom/rules.yaml",
    b".ash/ash_output/notes/readme.md",
)
SOURCE_ONLY = ["README.md", "app.py", "lib/util.py"]
WITH_COMMITTED = [
    ".ash/ash_output/custom/check.py",
    ".ash/ash_output/custom/rules.yaml",
    ".ash/ash_output/notes/readme.md",
    "README.md",
    "app.py",
    "lib/util.py",
]


def _repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    build_tree(
        repo,
        {
            "app.py": "print('app')\n",
            "lib/util.py": "def util():\n    return 1\n",
            "README.md": "# readme\n",
            ".ash/ash_output/ash.log": "this run's log\n",
            ".ash/ash_output/custom/check.py": f"CHECK = '{CANARY}'\n",
            ".ash/ash_output/custom/rules.yaml": "rules: []\n",
            ".ash/ash_output/notes/readme.md": "notes\n",
        },
    )
    return repo, repo / ".ash" / "ash_output"


def _scan(monkeypatch, tmp_path, repo, output, outcome, exclusions=None):
    no_process(monkeypatch, tmp_path, git_listing=True)
    answer_ls_files(monkeypatch, outcome, ".ash/ash_output")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    return relative_names(
        repo, scan_set(source=str(repo), output=str(output), exclusions=exclusions)
    )


def _assert_named(capture, count_text, *names):
    record = assert_ash_warning_naming(
        capture, "already in ASH's output directory", count_text, *names
    )
    assert "ash.log" not in record.getMessage()
    assert_not_echoed(ash_messages(capture))
    return record


def test_control_git_lists_the_committed_files_and_they_are_scanned(
    tmp_path, monkeypatch, capture
):
    repo, output = _repo(tmp_path)

    scanned = _scan(
        monkeypatch, tmp_path, repo, output, GitAnswer(0, nul_joined(*COMMITTED))
    )

    assert scanned == WITH_COMMITTED
    found = ash_warnings(capture)
    assert len(found) == 1, [record.getMessage() for record in found]
    assert "holds 3 files committed to git" in found[0].getMessage()


@pytest.mark.parametrize(
    "outcome, base_warning",
    [
        pytest.param(
            FileNotFoundError(2, "No such file or directory", "git"),
            "git could not be run",
            id="missing-field",
        ),
        pytest.param(GitAnswer(0, b""), None, id="empty-field"),
        pytest.param(
            GitAnswer(128, b"", (GIT_ERROR + "\n").encode()),
            "Expected git repo version <= 1, found 99",
            id="out-of-range-exit-status",
        ),
        pytest.param(
            subprocess.TimeoutExpired(["git"], 30),
            "did not answer within 30 seconds",
            id="out-of-range-timeout",
        ),
    ],
)
def test_files_left_out_when_git_cannot_list_are_named(
    tmp_path, monkeypatch, capture, outcome, base_warning
):
    repo, output = _repo(tmp_path)

    scanned = _scan(monkeypatch, tmp_path, repo, output, outcome)

    assert scanned == SOURCE_ONLY
    if base_warning is not None:
        assert_ash_warning_naming(capture, base_warning)
    _assert_named(
        capture, "3 files", "custom/check.py", "custom/rules.yaml", "notes/readme.md"
    )


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_committed_link_is_never_a_committed_file_and_is_named(
    tmp_path, monkeypatch, capture
):
    repo, output = _repo(tmp_path)
    (output / "custom" / "link.py").symlink_to(os.path.join("..", "..", "..", "app.py"))

    scanned = _scan(
        monkeypatch,
        tmp_path,
        repo,
        output,
        GitAnswer(0, nul_joined(*COMMITTED, b".ash/ash_output/custom/link.py")),
    )

    assert scanned == WITH_COMMITTED
    _assert_named(capture, "1 file", "custom/link.py")


def test_at_most_the_cap_is_named_and_the_rest_counted(tmp_path, monkeypatch, capture):
    repo, output = _repo(tmp_path)
    cap = getattr(gss, "_NAMED_IN_A_WARNING", 10)
    for name in ("check.py", "rules.yaml"):
        os.remove(output / "custom" / name)
    os.remove(output / "notes" / "readme.md")
    names = [f"f{index:02d}.py" for index in range(cap + 1)]
    for name in names:
        write_in(output / "custom" / name, "x = 1\n")

    scanned = _scan(monkeypatch, tmp_path, repo, output, GitAnswer(128, b"", b"x"))

    assert scanned == SOURCE_ONLY
    record = _assert_named(
        capture, f"{cap + 1} files", *(f"custom/{n}" for n in names[:cap])
    )
    assert f"custom/{names[cap]}" not in record.getMessage()
    assert "and 1 more" in record.getMessage()


_WARNING_SHAPE = re.compile(
    r"^(?P<count>\d+) files? (?:was|were) already in ASH's output directory .*?"
    r"left out of the scan set: (?P<names>.*?)\. ASH does not scan"
)


def _count_and_listed(message: str) -> tuple[int, int]:
    """The number the warning states, and how many files it names or counts as more."""
    match = _WARNING_SHAPE.match(message)
    assert match, message
    names, more = re.fullmatch(r"(.*?)(?: and (\d+) more)?", match["names"]).groups()
    return int(match["count"]), len(names.split(", ")) + int(more or 0)


def test_the_count_and_the_names_of_the_files_left_out_come_from_one_listing(
    tmp_path, monkeypatch, capture
):
    repo, output = _repo(tmp_path)
    # More files than the warning names, so its "and N more" is part of the check.
    for index in range(gss._NAMED_IN_A_WARNING):
        write_in(output / "custom" / f"more-{index:02d}.py", "x = 1\n")
    real = gss._files_in_own_output
    listings: list[str] = []

    def one_more_file_each_time(directory, committed=()):
        # A file written to the directory between two listings of it.
        listings.append(directory)
        late = [
            os.path.join(directory, f"late-{number}.py")
            for number in range(1, len(listings) + 1)
        ]
        return [*real(directory, committed), *late]

    monkeypatch.setattr(gss, "_files_in_own_output", one_more_file_each_time)
    exclusions: dict = {}

    _scan(
        monkeypatch,
        tmp_path,
        repo,
        output,
        GitAnswer(128, b"", b"x"),
        exclusions=exclusions,
    )

    record = assert_ash_warning_naming(capture, "already in ASH's output directory")
    stated, listed = _count_and_listed(record.getMessage())
    assert stated > gss._NAMED_IN_A_WARNING
    assert listed == stated, record.getMessage()
    assert exclusions["output_dir_file_count"] == stated
    assert_not_echoed(ash_messages(capture))


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="the filesystem must hold a file name that is not UTF-8",
)
def test_a_name_that_is_not_utf8_is_named_in_a_readable_form(
    tmp_path, monkeypatch, capture
):
    repo, output = _repo(tmp_path)
    odd = os.fsdecode(b"caf" + bytes([0xE9]) + b".py")
    write_in(output / "custom" / odd, "x = 1\n")

    scanned = _scan(monkeypatch, tmp_path, repo, output, GitAnswer(128, b"", b"x"))

    assert scanned == SOURCE_ONLY
    needle = str(shown_on_one_line("custom/caf" + chr(0xDCE9) + ".py"))
    _assert_named(capture, "4 files", needle)


def test_a_refusal_names_what_is_at_the_results_paths_when_git_cannot_answer(
    tmp_path, monkeypatch
):
    repo, output = _repo(tmp_path)
    write_in(output / "reports" / "ash.sarif", "{}\n")
    before = (output / "reports" / "ash.sarif").read_bytes()
    answer_ls_files(
        monkeypatch, GitAnswer(128, b"", (GIT_ERROR + "\n").encode()), ".ash/ash_output"
    )
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))

    with pytest.raises(CommittedOutputFilesError) as excinfo:
        committed_entries_in_the_way(output)

    assert_refusal(
        excinfo,
        UnverifiedOutputFilesError,
        "ash.log",
        "reports/ash.sarif",
        "Expected git repo version <= 1, found 99",
    )
    assert_bytes_unchanged(output / "reports" / "ash.sarif", before)


def test_a_committed_results_file_is_refused_by_name_when_git_answers(
    tmp_path, monkeypatch
):
    repo, output = _repo(tmp_path)
    write_in(output / "reports" / "ash.sarif", "{}\n")
    answer_ls_files(
        monkeypatch,
        GitAnswer(0, nul_joined(b".ash/ash_output/reports/ash.sarif")),
        ".ash/ash_output",
    )
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))

    with pytest.raises(CommittedOutputFilesError) as excinfo:
        refuse_committed_entries(output)

    assert_refusal(excinfo, CommittedOutputFilesError, "1 file", "reports/ash.sarif")
    assert "ash.log" not in str(excinfo.value)
