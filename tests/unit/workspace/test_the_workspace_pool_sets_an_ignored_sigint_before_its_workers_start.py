# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The workspace pool sets an ignored SIGINT again before it is built and before it is fed.

Why this exists
---------------
Importing polars puts a SIGINT handler in place from native code while
``signal.getsignal`` still reads ``SIG_IGN``, and exec resets a caught signal to its
default, so in a process started with SIGINT ignored (a script's ``ash scan &``) a child
started after the import began with SIGINT at its default. Only the main thread can set
a disposition, and the workspace's project workers start every tool of a workspace scan
off the main thread, so ``_run_projects`` calls
``subprocess_utils.keep_an_ignored_sigint_ignored`` on its own thread, the main one,
before its pool starts: the disposition belongs to the process, and it holds for the
children the workers start.

What a unit run can pin is the call and its order. The call has to be made, and made
before the pool is built and before the first project is handed to a worker: a call
after the first submit leaves a worker free to start a tool in the window the call
exists to close. An integration test (``test_an_interrupted_scan_exits_130.py``) runs a
workspace scan with SIGINT ignored and reads what the tools' children see. It asserts
the effect, and it is marked integration, while no unit test records the call, so
dropping it or moving it after the submits changed nothing a unit run reads. This file
records the call and the order the pool is built and fed in.

The pool here is a recording one over a real executor, and the scan of each project is
a stand-in that returns at once, so no tool runs and no signal is touched: the function
that sets the disposition is replaced by a recorder.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, List

import pytest

from automated_security_helper.workspace import execution
from automated_security_helper.workspace.execution import (
    ProjectScanSettings,
    _run_projects,
)
from automated_security_helper.workspace.plan import ProjectPlan

pytestmark = pytest.mark.unit

SIGINT_SET = "keep_an_ignored_sigint_ignored"
POOL_BUILT = "pool built"
HANDED_A_PROJECT = "a project handed to the pool"


class _RecordingPool:
    """A pool that says when it was built and when it was handed work, and runs the
    work on a real executor."""

    def __init__(self, events: List[str], max_workers: int) -> None:
        events.append(POOL_BUILT)
        self._events = events
        self.max_workers = max_workers
        self._pool = ThreadPoolExecutor(max_workers=max_workers)

    def submit(self, fn: Any, *args: Any, **kwargs: Any):
        self._events.append(HANDED_A_PROJECT)
        return self._pool.submit(fn, *args, **kwargs)

    def shutdown(self, wait: bool = True) -> None:
        self._pool.shutdown(wait=wait)


def _project(tmp_path, key):
    project_dir = tmp_path / "workspace" / key
    project_dir.mkdir(parents=True, exist_ok=True)
    return ProjectPlan(
        key=key,
        relative_path=key,
        path=project_dir.as_posix(),
        label=key,
        display_label=key,
    )


def _settings(tmp_path) -> ProjectScanSettings:
    return ProjectScanSettings(output_dir=tmp_path / "out", phases=("scan",))


def _a_scan_that_returns_at_once(
    project, settings, factory, abandoned=None, module_names=None
):
    return execution._failed_outcome(project, settings, "returned")


def _the_events_of_a_run(tmp_path, monkeypatch, keys, bound) -> List[str]:
    events: List[str] = []
    monkeypatch.setattr(
        execution, "keep_an_ignored_sigint_ignored", lambda: events.append(SIGINT_SET)
    )
    monkeypatch.setattr(
        execution,
        "ThreadPoolExecutor",
        lambda max_workers: _RecordingPool(events, max_workers),
    )
    monkeypatch.setattr(execution, "_scan_one_project", _a_scan_that_returns_at_once)

    collected = _run_projects(
        [_project(tmp_path, key) for key in keys],
        _settings(tmp_path),
        None,
        bound,
    )

    assert sorted(collected) == sorted(keys), "the run did not collect every project"
    return events


def test_the_pool_sets_an_ignored_sigint_again_before_it_is_built(
    tmp_path, monkeypatch
):
    events = _the_events_of_a_run(tmp_path, monkeypatch, ["api", "web"], bound=2)

    assert SIGINT_SET in events, events
    assert POOL_BUILT in events, events
    assert events.index(SIGINT_SET) < events.index(POOL_BUILT), events


def test_the_pool_sets_an_ignored_sigint_again_before_its_first_project_is_handed_over(
    tmp_path, monkeypatch
):
    events = _the_events_of_a_run(tmp_path, monkeypatch, ["api", "web"], bound=2)

    assert events.count(HANDED_A_PROJECT) == 2, events
    assert events.index(SIGINT_SET) < events.index(HANDED_A_PROJECT), events


def test_the_pool_sets_an_ignored_sigint_again_once_for_a_run(tmp_path, monkeypatch):
    events = _the_events_of_a_run(
        tmp_path, monkeypatch, ["api", "web", "worker"], bound=2
    )

    assert events.count(SIGINT_SET) == 1, events
    # The call is the first thing the pool's setup does: nothing precedes it.
    assert events[0] == SIGINT_SET, events


def test_control_a_run_with_no_project_to_scan_starts_no_pool(tmp_path, monkeypatch):
    """Green on both sides: with nothing to scan the function returns before it sets
    a disposition or builds a pool, so the order is only read where a pool is built."""
    events = _the_events_of_a_run(tmp_path, monkeypatch, [], bound=1)

    assert events == []
