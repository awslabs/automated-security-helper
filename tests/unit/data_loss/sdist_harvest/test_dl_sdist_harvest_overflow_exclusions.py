"""The scanners are not told to leave out a harvested overflow lockfile.

A harvest can write ``overflow-<n>/<lockfile>`` beside a lockfile it also writes, in
the converted directory that syft, grype and trivy are each handed whole. ASH adds
exclusion values of its own to what those scanners read (``link_exclusions``): the
links that leave the tree and the paths an operator ignores. With neither, no value
names an overflow lockfile or a directory that holds one, so a scanner reads it as it
reads the lockfile beside it.

An ignore path that names the overflow directory, or one of its lockfiles, is turned
into a value that does. The two control rows show that the first row's check can
fail: it does not pass because the functions return nothing whatever they are given.
"""

import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.utils.link_exclusions import (
    syft_excludes,
    trivy_skip_dirs,
    trivy_skip_files,
    walked_files,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        sys.platform == "win32", reason="these exclusion values are POSIX-only"
    ),
]

#: The converted directory below the source directory, and the harvest inside it.
CONVERTED = ".ash/ash_output/converted"
HARVEST = "sdist-lock-harvester/sdist-locks/p/1.0"
OVERFLOW = f"{HARVEST}/overflow-1"
HARVESTED = [
    f"{HARVEST}/package-lock.json",
    f"{HARVEST}/Cargo.lock",
    f"{HARVEST}/harvest-manifest.json",
    f"{OVERFLOW}/package-lock.json",
    f"{OVERFLOW}/Cargo.lock",
]


def _converted_tree(tmp_path):
    """A source directory whose converted directory holds a harvest and its overflow.

    Returns the source directory and the converted directory the scanners are handed.
    """
    source = Path(os.path.realpath(tmp_path)) / "source"
    work = source / CONVERTED
    for name in HARVESTED:
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n", encoding="utf-8")
    return source, work


def _ignoring(path):
    """The ignore paths of a scan whose operator ignores *path* and nothing else."""
    return [IgnorePathWithReason(path=path, reason="control")]


def _exclusions(source, work, ignore_paths):
    """The values syft and grype, and trivy, are given for the converted directory."""
    return {
        "syft": syft_excludes(work, source, ignore_paths),
        "trivy_dirs": trivy_skip_dirs(work, source, ignore_paths),
        "trivy_files": trivy_skip_files(work, source, ignore_paths),
    }


def test_no_exclusion_value_names_an_overflow_lockfile_or_its_directory(tmp_path):
    source, work = _converted_tree(tmp_path)

    files, links = walked_files(work)
    assert files == sorted(HARVESTED)
    assert links == []
    assert _exclusions(source, work, []) == {
        "syft": [],
        "trivy_dirs": [],
        "trivy_files": [],
    }


def test_control_an_ignored_overflow_directory_is_given_to_syft_and_trivy(tmp_path):
    source, work = _converted_tree(tmp_path)

    assert _exclusions(source, work, _ignoring(f"{CONVERTED}/{OVERFLOW}/")) == {
        "syft": [f"./{OVERFLOW}/**"],
        "trivy_dirs": [OVERFLOW],
        "trivy_files": [],
    }


def test_control_an_ignored_overflow_lockfile_is_given_to_syft_and_trivy(tmp_path):
    source, work = _converted_tree(tmp_path)
    ignoring = _ignoring(f"{CONVERTED}/{OVERFLOW}/package-lock.json")

    assert _exclusions(source, work, ignoring) == {
        "syft": [f"./{OVERFLOW}/package-lock.json"],
        "trivy_dirs": [],
        "trivy_files": [f"{OVERFLOW}/package-lock.json"],
    }
