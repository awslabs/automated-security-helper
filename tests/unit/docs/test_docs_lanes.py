# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every capability has a lane, and a workflow cannot run a lane that does not exist.

WHY THIS EXISTS
---------------
``<!-- doctest: run needs=<capability>[,<capability>] -->`` sends a block to the lane that
provides what it needs, and each lane is a leg of a CI workflow, which names the lane in
``ASH_DOCS_LANE``. Three lists have to agree, and nothing makes them:

* the capabilities a page may name,
* the lanes that provide them,
* the workflows that run the lanes.

A capability that no lane provides is a block that runs nowhere. A set of capabilities
that two lanes of one size provide has no single lane, so which of them runs a block
would depend on the order of a table. A leg that names a lane the registry lacks runs
the examples of no lane, or, where the variable reads as unset, those of the base lane
under another lane's name.

A registered lane that no workflow runs is not an error. It is inactive, and the corpus
census (tests/unit/test_docs_corpus_census.py) counts its blocks as unrun, so a lane's
unit adds its leg and its blocks together.

Each case plants the defect the check exists for and requires it to be reported, with a
clean control beside it, so a check that reports everything, or nothing, fails one of
the two. Nothing here runs a docs command: the workflows are planted under tmp_path and
read as text.
"""

from __future__ import annotations

import importlib.util
import itertools
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECKS_PATH = REPO_ROOT / "scripts" / "docs_checks.py"
UNIFIED_CI = ".github/workflows/ash-unified-ci.yml"
PLANTED = ".github/workflows/lanes.yml"


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def checks():
    return _load("_ash_docs_checks", CHECKS_PATH)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


def _capability_sets(dc):
    """Every non-empty set of the registered capabilities, each as a sorted tuple."""
    names = sorted(dc.DOC_CAPABILITIES)
    return [
        subset
        for size in range(1, len(names) + 1)
        for subset in itertools.combinations(names, size)
    ]


def _undecided(dc):
    """The sets that more than one lane of the smallest size provides."""
    return [
        subset for subset in _capability_sets(dc) if len(dc.lanes_serving(subset)) > 1
    ]


@pytest.mark.unit
def test_every_lane_provides_only_registered_capabilities():
    dc = checks()
    assert dc.DOC_BASE_LANE in dc.DOC_LANES
    for name, lane in dc.DOC_LANES.items():
        unknown = sorted(lane.provides - set(dc.DOC_CAPABILITIES))
        assert not unknown, f"lane {name} provides {unknown}, which no capability names"


@pytest.mark.unit
def test_every_capability_maps_to_a_lane():
    dc = checks()
    assert len(dc.DOC_CAPABILITIES) >= 7
    for capability in dc.DOC_CAPABILITIES:
        assert dc.lane_for_needs([capability]) in dc.DOC_LANES, capability


@pytest.mark.unit
def test_the_base_lane_is_offline_and_every_other_lane_has_the_network():
    dc = checks()
    assert "network" not in dc.DOC_LANES[dc.DOC_BASE_LANE].provides
    others = [name for name in dc.DOC_LANES if name != dc.DOC_BASE_LANE]
    assert others, "only the base lane is registered"
    for name in others:
        assert "network" in dc.DOC_LANES[name].provides, name


@pytest.mark.unit
def test_every_lane_names_the_commands_its_sessions_need():
    dc = checks()
    for name, lane in dc.DOC_LANES.items():
        assert lane.commands, f"lane {name} names no command"
        assert len(set(lane.commands)) == len(lane.commands), name


@pytest.mark.unit
def test_no_set_of_capabilities_is_served_by_two_lanes_of_one_size():
    dc = checks()
    sets = _capability_sets(dc)
    assert len(sets) == 2 ** len(dc.DOC_CAPABILITIES) - 1
    assert _undecided(dc) == []


@pytest.mark.unit
def test_two_lanes_of_one_size_that_provide_a_set_are_found(monkeypatch):
    """The planted defect for the check above: a second lane that provides the network
    and nothing more."""
    dc = checks()
    twin = dc.DocLane(
        provides=frozenset({"network"}), commands=("bash", "git"), summary="a twin"
    )
    assert _undecided(dc) == []
    monkeypatch.setattr(dc, "DOC_LANES", {**dc.DOC_LANES, "docs-examples-twin": twin})
    assert _undecided(dc) == [("network",)]
    assert dc.lane_for_needs(["network"]) is None


@pytest.mark.unit
def test_each_lane_is_the_lane_for_exactly_what_it_provides():
    dc = checks()
    for name, lane in dc.DOC_LANES.items():
        assert dc.lane_for_needs(sorted(lane.provides)) == name, name


ROUTED = [
    ([], "docs-examples"),
    (["aws-local"], "docs-examples"),
    (["network"], "docs-examples-online"),
    (["container"], "docs-examples-container"),
    (["network", "container"], "docs-examples-container"),
    (["secret:SNYK_TOKEN"], "docs-examples-secrets"),
    (["os:windows"], "docs-examples-windows"),
    (["os:macos"], "docs-examples-macos"),
    (["os:macos", "network"], "docs-examples-macos"),
    (["network", "os:macos"], "docs-examples-macos"),
    (["nix"], "docs-examples-nix"),
]
REFUSED = [
    ["container", "os:windows"],
    ["aws-local", "network"],
    ["secret:SNYK_TOKEN", "nix"],
    ["gpu"],
    [""],
]


@pytest.mark.unit
@pytest.mark.parametrize(
    "needs,lane", ROUTED, ids=[",".join(needs) or "none" for needs, _lane in ROUTED]
)
def test_a_set_of_capabilities_goes_to_the_smallest_lane_that_provides_it(needs, lane):
    assert checks().lane_for_needs(needs) == lane


@pytest.mark.unit
@pytest.mark.parametrize("needs", REFUSED, ids=[",".join(needs) for needs in REFUSED])
def test_a_set_no_single_lane_serves_has_no_lane(needs):
    assert checks().lane_for_needs(needs) is None


@pytest.mark.unit
def test_the_smallest_lane_wins_whatever_the_order_of_the_registry(monkeypatch):
    """A rule that took the first lane that provides a set would send the network to
    whichever lane the table lists first."""
    dc = checks()
    monkeypatch.setattr(dc, "DOC_LANES", dict(reversed(list(dc.DOC_LANES.items()))))
    assert dc.lane_for_needs(["network"]) == "docs-examples-online"
    assert dc.lane_for_needs([]) == dc.DOC_BASE_LANE


# ---------------------------------------------------------------------------
# The workflows
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_workflows_run_the_base_lane_and_no_other():
    dc = checks()
    workflows = list((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
    assert len(workflows) > 10, "the workflows were not found"
    legs, refused = dc.docs_lane_legs(REPO_ROOT)
    assert refused == []
    assert [(leg.workflow, leg.job, leg.lane) for leg in legs] == [
        (UNIFIED_CI, "docs-examples", dc.DOC_BASE_LANE)
    ]
    assert dc.docs_lane_problems(REPO_ROOT) == []
    assert dc.active_docs_lanes(REPO_ROOT) == frozenset({dc.DOC_BASE_LANE})


@pytest.mark.unit
def test_every_registered_lane_but_the_base_is_inactive_until_it_has_a_leg():
    dc = checks()
    active = dc.active_docs_lanes(REPO_ROOT)
    others = sorted(name for name in dc.DOC_LANES if name != dc.DOC_BASE_LANE)
    assert sorted(set(dc.DOC_LANES) - active) == others


BASE_JOB = """\
  docs-examples:
    runs-on: ubuntu-latest
    steps:
      - run: |
          uv run pytest \\
            tests/integration/docs \\
            --run-integration
"""

MATRIX = (
    "    strategy:\n"
    "      matrix:\n"
    "        lane: [docs-examples-online, docs-examples-container]\n"
)


def _leg(job: str, lane: str, matrix: str = "") -> str:
    """A job that runs the docs examples with ASH_DOCS_LANE set from ``lane``."""
    return (
        f"  {job}:\n"
        "    runs-on: ubuntu-latest\n"
        f"{matrix}"
        "    env:\n"
        f"      ASH_DOCS_LANE: {lane}\n"
        "    steps:\n"
        "      - run: uv run pytest tests/integration/docs --run-integration\n"
    )


def _job_running(command: str) -> str:
    return f"  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {command}\n"


def _workflow(root: Path, *jobs: str, top: str = "") -> Path:
    text = f"name: planted\non: [push]\n{top}jobs:\n{''.join(jobs)}"
    return _write(root, PLANTED, text)


@pytest.mark.unit
def test_a_job_that_runs_the_docs_examples_and_sets_no_lane_is_a_base_leg(tmp_path):
    dc = checks()
    _workflow(tmp_path, BASE_JOB)
    legs, refused = dc.docs_lane_legs(tmp_path)
    assert refused == []
    assert [(leg.workflow, leg.job, leg.lane) for leg in legs] == [
        (PLANTED, "docs-examples", dc.DOC_BASE_LANE)
    ]
    assert dc.active_docs_lanes(tmp_path) == frozenset({dc.DOC_BASE_LANE})


@pytest.mark.unit
def test_a_job_that_names_a_registered_lane_is_a_leg_of_that_lane(tmp_path):
    dc = checks()
    _workflow(tmp_path, BASE_JOB, _leg("online", "docs-examples-online"))
    assert dc.docs_lane_problems(tmp_path) == []
    assert dc.active_docs_lanes(tmp_path) == frozenset(
        {dc.DOC_BASE_LANE, "docs-examples-online"}
    )


@pytest.mark.unit
def test_a_leg_that_names_an_unknown_lane_is_refused(tmp_path):
    """The planted defect for the census of legs: this one runs the examples of no lane."""
    dc = checks()
    _workflow(tmp_path, _leg("bogus", "docs-examples-bogus"))
    problems = dc.docs_lane_problems(tmp_path)
    assert [(problem.path, problem.check) for problem in problems] == [
        (PLANTED, "lanes")
    ]
    assert "docs-examples-bogus" in problems[0].message
    assert "not a registered lane" in problems[0].message
    assert "bogus" in problems[0].message
    assert dc.active_docs_lanes(tmp_path) == frozenset()


@pytest.mark.unit
def test_a_matrix_of_lanes_is_one_leg_for_each_lane(tmp_path):
    dc = checks()
    _workflow(tmp_path, _leg("lanes", "${{ matrix.lane }}", MATRIX))
    legs, refused = dc.docs_lane_legs(tmp_path)
    assert refused == []
    assert sorted(leg.lane for leg in legs) == [
        "docs-examples-container",
        "docs-examples-online",
    ]
    assert dc.docs_lane_problems(tmp_path) == []


@pytest.mark.unit
def test_a_matrix_that_lists_an_unknown_lane_is_refused(tmp_path):
    dc = checks()
    matrix = MATRIX.replace("docs-examples-container", "docs-examples-nope")
    _workflow(tmp_path, _leg("lanes", "${{ matrix.lane }}", matrix))
    problems = dc.docs_lane_problems(tmp_path)
    assert len(problems) == 1
    assert "docs-examples-nope" in problems[0].message


@pytest.mark.unit
def test_a_lane_taken_from_a_matrix_key_the_matrix_lacks_is_refused(tmp_path):
    dc = checks()
    _workflow(tmp_path, _leg("lanes", "${{ matrix.lane }}"))
    _legs, refused = dc.docs_lane_legs(tmp_path)
    assert len(refused) == 1
    assert "matrix.lane" in refused[0].message


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["${{ inputs.lane }}", "${{ matrix.lane }}-x", "[docs-examples-online]"],
    ids=["an input", "an expression with text around it", "a list"],
)
def test_a_lane_the_census_cannot_read_is_refused(tmp_path, value):
    dc = checks()
    _workflow(tmp_path, _leg("lanes", value, MATRIX))
    _legs, refused = dc.docs_lane_legs(tmp_path)
    assert len(refused) == 1
    assert "cannot read" in refused[0].message


@pytest.mark.unit
def test_a_lane_set_for_the_whole_workflow_is_refused(tmp_path):
    dc = checks()
    top = "env:\n  ASH_DOCS_LANE: docs-examples-online\n"
    _workflow(tmp_path, BASE_JOB, top=top)
    _legs, refused = dc.docs_lane_legs(tmp_path)
    assert len(refused) == 1
    assert "whole workflow" in refused[0].message


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        "uv run pytest tests/integration/docs --docs-lane docs-examples-online",
        "ASH_DOCS_LANE=docs-examples-online uv run pytest tests/integration/docs",
    ],
    ids=["the option", "the variable"],
)
def test_a_lane_named_in_a_command_line_is_refused(tmp_path, command):
    dc = checks()
    _workflow(tmp_path, _job_running(command))
    legs, refused = dc.docs_lane_legs(tmp_path)
    assert len(refused) == 1
    assert "env:" in refused[0].message
    assert "docs-examples-online" not in [leg.lane for leg in legs]


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        "uv run pytest tests --ignore=tests/integration/docs",
        "uv run pytest tests/integration/docs/test_docs_ci_runners.py",
        "uv run pytest tests/unit/docs",
    ],
    ids=["ignored", "another test of the directory", "the unit tests of the docs"],
)
def test_a_job_that_does_not_run_the_docs_examples_is_no_leg(tmp_path, command):
    dc = checks()
    _workflow(tmp_path, _job_running(command))
    assert dc.docs_lane_legs(tmp_path) == ([], [])


@pytest.mark.unit
def test_a_workflow_that_does_not_parse_and_names_a_lane_is_refused(tmp_path):
    dc = checks()
    _write(tmp_path, PLANTED, "env:\n  ASH_DOCS_LANE: [\n")
    _legs, refused = dc.docs_lane_legs(tmp_path)
    assert [finding.path for finding in refused] == [PLANTED]
    # The control: a workflow that does not parse and names no lane is not this check's.
    _write(tmp_path, PLANTED, "env: [\n")
    assert dc.docs_lane_legs(tmp_path) == ([], [])


@pytest.mark.unit
def test_a_registered_lane_with_no_leg_is_inactive(tmp_path):
    dc = checks()
    _workflow(tmp_path, BASE_JOB)
    active = dc.active_docs_lanes(tmp_path)
    others = sorted(name for name in dc.DOC_LANES if name != dc.DOC_BASE_LANE)
    assert "docs-examples-online" not in active
    assert sorted(set(dc.DOC_LANES) - active) == others
