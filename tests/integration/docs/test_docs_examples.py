# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every runnable block in the docs runs, and exits the way its marker says.

One test per session of a page that has a runnable block: an unmarked or ``run`` shell
block in bash, sh, shell or console, or an unmarked or ``run`` python block. A session's
blocks run in order in one copy of a fixture project (see docs_runner.py), and a page is
one session until a block is marked ``fresh``, names another fixture, or runs in another
lane. A failure names every failing block with its line, the command, the exit code it
got and the one it expected, and the end of its output.

One run covers one lane, the base lane unless ASH_DOCS_LANE or ``--docs-lane`` names
another (scripts/docs_checks.py, DOC_LANES): a block that says ``needs=<capability>`` is
a case of the lane that provides it and of no other. A lane's workflow leg sets the
variable, and the lane's blocks run there and nowhere else.

The pages are the docs corpus of scripts/verify_docs_freshness.py, so a page the
static checks see is a page this runs. ``.md.template`` files are left to the page
they render, which has the same blocks with the version filled in.

Here rather than in the unit suite because the examples run real commands, ``ash``
among them, and that belongs in the Linux integration-test job, not on every unit leg.

To run a docs tree's examples against another tree's code, run this directory with
that tree's interpreter and name the docs tree (conftest.py adds the option):

    <code-tree>/.venv/bin/pytest <docs-tree>/tests/integration/docs \
        --run-integration --docs-root <docs-tree>
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.skipif(
        os.name == "nt",
        reason="the docs runner is documented POSIX-only (docs_runner.py:41-47):"
        " bash shell blocks, os.killpg, POSIX session PATH; its tests skip on"
        " Windows",
    ),
]

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


runner = _load("_ash_docs_runner", HERE / "docs_runner.py")
gate = _load(
    "_ash_docs_gate_for_runner", REPO_ROOT / "scripts" / "verify_docs_freshness.py"
)
checks = runner.load_docs_checks()


def docs_root_of(config) -> Path:
    """The docs tree: --docs-root (see conftest.py), or the checkout this file is in."""
    value = config.getoption("--docs-root", default=None)
    return Path(value).resolve() if value else REPO_ROOT


def pages_to_run(paths, docs_root: Path) -> list:
    """The pages with a block a session handles: one to run, or one to save.

    Templates (.md.template) are left out; the page each one renders is run instead.
    """
    pages = []
    for path in paths:
        if path.suffix != ".md":
            continue
        page = checks.parse_page(path, docs_root)
        if runner.session_blocks(page):
            pages.append(page)
    return pages


def pages_with_examples(docs_root: Path) -> list:
    if docs_root != gate.REPO_ROOT:
        gate._use_trees(docs_root)
    return pages_to_run(gate.collect_md_files(), docs_root)


def lane_of(config) -> str:
    """The lane this run selects: ``--docs-lane``, else ASH_DOCS_LANE, else the base lane.

    The variable is read here, in the tests, because the workflow leg of a lane sets it
    and nothing in the code under test reads it.
    """
    return runner.selected_lane(
        config.getoption("--docs-lane", default=None), os.environ.get("ASH_DOCS_LANE")
    )


def session_cases(pages, lane: str) -> list[tuple[object, int]]:
    """(page, session number) for every session of ``pages`` that runs in ``lane``.

    A page is a case for each of its sessions that holds blocks of the lane, so a page
    with one block that needs the network is a case of the online lane for that block's
    session and of the base lane for the rest.
    """
    return [
        (page, number) for page in pages for number in runner.lane_sessions(page, lane)
    ]


def require_lane_prerequisites(lane: str) -> None:
    """End the run, naming what is missing, when the lane's commands are not on the PATH
    a session gets, rather than fail in the middle of a page with exit 127."""
    problem = runner.lane_prerequisite_problem(lane)
    if problem:
        pytest.exit(problem, returncode=4)


@pytest.fixture(scope="session")
def lane_prerequisites(request):
    """Checked once per pytest session, before the first case that runs a block."""
    require_lane_prerequisites(lane_of(request.config))


def pytest_generate_tests(metafunc):
    if "page" in metafunc.fixturenames:
        pages = pages_with_examples(docs_root_of(metafunc.config))
        cases = session_cases(pages, lane_of(metafunc.config))
        metafunc.parametrize(
            ("page", "session"),
            cases,
            ids=[f"{page.rel}#session-{number}" for page, number in cases],
        )


@pytest.mark.integration
def test_the_docs_have_runnable_examples(request):
    """No sessions would mean no parametrized tests below, which passes by running
    nothing. A lane a workflow runs holds a block, so an empty lane is an error too."""
    lane = lane_of(request.config)
    pages = pages_with_examples(docs_root_of(request.config))
    assert session_cases(pages, lane), (
        f"no docs page has a runnable block in lane {lane}; the parser or the corpus is "
        "broken, or the lane's leg was added before its first block"
    )


@pytest.mark.e2e
def test_doc_examples_run(page, session, tmp_path, request, lane_prerequisites):
    # Set by the docs examples job, which then reads the coverage this run collects
    # (scripts/docs_feature_coverage.py); unset, the runner measures nothing and
    # writes no record.
    results = runner.PageRunner(
        page,
        tmp_path,
        docs_root=docs_root_of(request.config),
        coverage=runner.DocsCoverage.from_environment(),
    ).run(session=session)
    assert results, (
        f"{page.rel} session {session} was selected for a block to run or save but "
        "none did"
    )
    if not all(result.ok for result in results):
        pytest.fail(runner.failure_report(results), pytrace=False)
