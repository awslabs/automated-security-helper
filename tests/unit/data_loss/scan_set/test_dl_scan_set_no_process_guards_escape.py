"""A guard that fires inside the code under test fails the test; the code cannot handle it.

The scan-set tests keep a process from starting by standing a function in for the one
the code calls. A guard that raised AssertionError could be caught by a broad
``except Exception`` around that call, and ``scan_output_dirs._index_listing`` has one:
it answered "git could not be run", the very answer several cases expect, so a started
process or a changed command line passed as a handled failure. Both guards fail with
``pytest.fail`` now, which no ``except Exception`` catches.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils import scan_output_dirs
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    GitAnswer,
    answer_ls_files,
    no_process,
)

pytestmark = pytest.mark.unit


def test_a_process_started_on_the_spawn_route_fails_the_test(tmp_path, monkeypatch):
    no_process(monkeypatch, tmp_path)

    with pytest.raises(pytest.fail.Exception, match="a process was started"):
        scan_output_dirs._index_listing(tmp_path, ".")


def test_a_changed_command_on_the_listing_route_fails_the_test(tmp_path, monkeypatch):
    no_process(monkeypatch, tmp_path, git_listing=True)
    calls = answer_ls_files(monkeypatch, GitAnswer(0, b""), ".ash/ash_output")

    with pytest.raises(pytest.fail.Exception, match="elsewhere"):
        scan_output_dirs._index_listing(tmp_path, "elsewhere")

    assert len(calls) == 1


def test_control_the_listing_the_stand_in_expects_is_answered(tmp_path, monkeypatch):
    no_process(monkeypatch, tmp_path, git_listing=True)
    calls = answer_ls_files(monkeypatch, GitAnswer(0, b""), ".ash/ash_output")

    names, error, could_not_run = scan_output_dirs._index_listing(
        tmp_path, ".ash/ash_output"
    )

    assert (names, error, could_not_run) == ([], None, False)
    assert len(calls) == 1
