# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The shared CI matrix reader (scripts/_ci_matrix.py) reads a workflow the way GitHub does.

Four test modules used to expand a job's matrix each their own way. These tests hold the
one reader they now share to GitHub's rules on planted workflows, so a change to the
reader fails here and not as a moved leg count in some other module. They also hold what
the reader refuses to a named error: an expression it does not know, a condition it
cannot evaluate and a runner label that is not in its table are never read as a match,
as true, or as a known runner.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import sys
from collections.abc import Iterable
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any

import pytest
import yaml

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
MODULE = REPO_ROOT / "scripts" / "_ci_matrix.py"


def _workflow_files(directory: Path) -> list[Path]:
    """The workflow files directly under ``directory``: GitHub reads both extensions."""
    found = [*directory.glob("*.yml"), *directory.glob("*.yaml")]
    return sorted(path for path in found if path.is_file())


WORKFLOW_FILES = _workflow_files(WORKFLOWS)


def _load() -> Any:
    """scripts/_ci_matrix.py, loaded by path under a name of its own for this file, so the
    modules that share the reader under another name do not share this copy.

    The helper is imported here and not at the top, so a broken helper fails the tests
    that use it with its own error and not this whole file at collection."""
    from tests.utils.ci_matrix_loader import load_by_path

    return load_by_path("_ash_ci_matrix_under_test", MODULE)


class _Reader:
    """The module under test, loaded on first use, so a missing or broken module fails
    each test with its own error and not once at collection."""

    def __getattr__(self, name: str) -> Any:
        return getattr(_load(), name)


ci = _Reader()


def _job(matrix: dict[str, Any] | None = None, **fields: Any) -> dict[str, Any]:
    job: dict[str, Any] = {"runs-on": "ubuntu-latest", **fields}
    if matrix is not None:
        job["strategy"] = {"matrix": matrix}
    return job


def _overlay(value: str) -> str:
    """The one event-conditioned matrix entry the workflows use."""
    return "${{ github.event_name == 'pull_request' && '" + value + "' || '' }}"


PLANTED = """\
name: planted
on:
  pull_request:
    paths:
      - "docs/**"
  workflow_dispatch:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


class TestLoadingAWorkflow:
    def test_a_plain_on_key_reads_as_on_and_not_true(self):
        workflow = ci.parse_workflow(PLANTED)
        assert "on" in workflow
        assert True not in workflow
        # The control: the loader a test would otherwise reach for reads it as True.
        assert True in yaml.safe_load(PLANTED)

    def test_the_events_and_the_path_filter_are_read(self):
        found = ci.triggers(ci.parse_workflow(PLANTED))
        assert set(found) == {"pull_request", "workflow_dispatch"}
        assert found["pull_request"].path_filtered is True
        assert found["workflow_dispatch"].path_filtered is False

    @pytest.mark.parametrize(
        "on, events",
        [
            ("push", {"push"}),
            ("[push, pull_request]", {"push", "pull_request"}),
        ],
    )
    def test_the_short_forms_of_on_name_their_events(self, on, events):
        text = f"on: {on}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        found = ci.triggers(ci.parse_workflow(text))
        assert set(found) == events
        assert not [t for t in found.values() if t.path_filtered]

    def test_paths_ignore_filters_and_an_empty_filter_does_not(self):
        text = (
            "on:\n  push:\n    paths-ignore: ['docs/**']\n  pull_request:\n"
            "    paths: []\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        )
        found = ci.triggers(ci.parse_workflow(text))
        assert found["push"].path_filtered is True
        assert found["pull_request"].path_filtered is False

    def test_a_document_read_with_yaml_safe_load_is_refused_by_triggers(self):
        with pytest.raises(ci.WorkflowError, match="load_workflow"):
            ci.triggers(yaml.safe_load(PLANTED))

    @pytest.mark.parametrize(
        "text, why",
        [
            ("jobs: [unclosed\n", "does not parse"),
            ("name: no jobs\non: push\n", "no jobs mapping"),
            ("", "not one YAML mapping"),
            ("on: push\njobs: {}\n---\non: push\njobs: {}\n", "not one YAML mapping"),
            ("- a\n- b\n", "not one YAML mapping"),
        ],
    )
    def test_a_workflow_that_is_not_one_mapping_with_jobs_is_refused(self, text, why):
        with pytest.raises(ci.WorkflowError, match=why) as caught:
            ci.parse_workflow(text, source="the planted file")
        assert "the planted file" in str(caught.value)

    def test_load_workflow_reads_a_file_and_names_it_in_a_refusal(self, tmp_path):
        good = tmp_path / "good.yml"
        good.write_text(PLANTED, encoding="utf-8")
        assert ci.load_workflow(good) == ci.parse_workflow(PLANTED)
        bad = tmp_path / "bad.yml"
        bad.write_text("jobs: [unclosed\n", encoding="utf-8")
        with pytest.raises(ci.WorkflowError, match="bad.yml"):
            ci.load_workflow(bad)


class TestExpansion:
    def test_a_job_without_a_matrix_is_one_empty_leg(self):
        assert ci.cells({"runs-on": "ubuntu-latest"}) == [{}]
        assert ci.cells(_job({})) == [{}]

    def test_the_axes_multiply_in_the_order_written(self):
        job = _job({"os": ["a", "b"], "py": ["1", "2"]})
        assert ci.cells(job) == [
            {"os": "a", "py": "1"},
            {"os": "a", "py": "2"},
            {"os": "b", "py": "1"},
            {"os": "b", "py": "2"},
        ]

    def test_an_exclude_drops_the_cells_it_matches(self):
        matrix = {"os": ["a", "b"], "py": ["1", "2"]}
        whole = _job({**matrix, "exclude": [{"os": "a", "py": "2"}]})
        assert ci.cells(whole) == [
            {"os": "a", "py": "1"},
            {"os": "b", "py": "1"},
            {"os": "b", "py": "2"},
        ]
        partial = _job({**matrix, "exclude": [{"os": "b"}]})
        assert ci.cells(partial) == [{"os": "a", "py": "1"}, {"os": "a", "py": "2"}]

    def test_one_flipped_exclude_changes_the_count(self):
        """The must-flag control: an exclude that stops matching puts its cell back."""
        matrix = {"os": ["a", "b", "c"], "py": ["1", "2"]}
        base = _job({**matrix, "exclude": [{"os": "a", "py": "1"}]})
        flipped = _job({**matrix, "exclude": [{"os": "z", "py": "1"}]})
        assert len(ci.cells(base)) == 5
        assert len(ci.cells(flipped)) == 6
        back = [cell for cell in ci.cells(flipped) if cell not in ci.cells(base)]
        assert back == [{"os": "a", "py": "1"}]

    @pytest.mark.parametrize(
        "event, legs",
        [
            ("push", 2),
            ("merge_group", 2),
            ("workflow_dispatch", 2),
            ("pull_request", 1),
        ],
    )
    def test_an_overlay_drops_a_cell_only_on_a_pull_request(self, event, legs):
        job = _job({"os": ["a", "b"], "exclude": [{"os": _overlay("a")}]})
        assert len(ci.cells(job, event)) == legs
        if event == "pull_request":
            assert ci.cells(job, event) == [{"os": "b"}]

    def test_an_entry_with_one_void_value_matches_nothing(self):
        matrix = {
            "os": ["a", "b"],
            "py": ["1", "2"],
            "exclude": [{"os": _overlay("a"), "py": "1"}],
        }
        job = _job(matrix)
        # Off a pull request the os value is void, so the entry drops nothing at all,
        # not even the cells its py value alone would match.
        assert len(ci.cells(job, "push")) == 4
        assert ci.cells(job, "pull_request") == [
            {"os": "a", "py": "2"},
            {"os": "b", "py": "1"},
            {"os": "b", "py": "2"},
        ]

    def test_resolve_overlay_reads_the_one_shape_and_leaves_the_rest(self):
        expression = _overlay("ubuntu-latest")
        assert ci.resolve_overlay(expression, "pull_request") == "ubuntu-latest"
        assert ci.resolve_overlay(expression, "push") is None
        assert ci.resolve_overlay(expression, "merge_group") is None
        assert ci.resolve_overlay("ubuntu-latest", "push") == "ubuntu-latest"
        assert ci.resolve_overlay(3, "pull_request") == 3
        assert ci.PULL_REQUEST_OVERLAY.match(expression)

    def test_an_include_merges_into_every_cell_it_matches(self):
        job = _job(
            {
                "os": ["a", "b"],
                "py": ["1", "2"],
                "include": [{"os": "a", "extra": True}],
            }
        )
        assert ci.cells(job) == [
            {"os": "a", "py": "1", "extra": True},
            {"os": "a", "py": "2", "extra": True},
            {"os": "b", "py": "1"},
            {"os": "b", "py": "2"},
        ]

    def test_an_include_that_matches_no_cell_is_a_cell_of_its_own(self):
        job = _job(
            {
                "os": ["a", "b"],
                "include": [{"os": "a", "extra": 1}, {"os": "c"}],
            }
        )
        assert ci.cells(job) == [
            {"os": "a", "extra": 1},
            {"os": "b"},
            {"os": "c"},
        ]

    def test_an_include_cannot_overwrite_an_axis_value(self):
        job = _job({"os": ["a"], "py": ["1"], "include": [{"os": "a", "py": "9"}]})
        assert ci.cells(job) == [{"os": "a", "py": "1"}, {"os": "a", "py": "9"}]

    def test_a_later_include_overwrites_a_value_an_earlier_one_added(self):
        job = _job(
            {
                "os": ["a"],
                "include": [{"os": "a", "extra": 1}, {"os": "a", "extra": 2}],
            }
        )
        assert ci.cells(job) == [{"os": "a", "extra": 2}]

    def test_an_exclude_runs_before_an_include(self):
        job = _job(
            {
                "os": ["a", "b"],
                "exclude": [{"os": "a"}],
                "include": [{"os": "a", "extra": 1}],
            }
        )
        assert ci.cells(job) == [{"os": "b"}, {"os": "a", "extra": 1}]

    def test_a_matrix_of_includes_alone_is_those_entries(self):
        job = _job({"include": [{"os": "a"}, {"os": "b", "x": 1}]})
        assert ci.cells(job) == [{"os": "a"}, {"os": "b", "x": 1}]

    def test_expanding_changes_nothing_it_was_given(self):
        job = _job(
            {
                "os": ["a", "b"],
                "exclude": [{"os": _overlay("a")}],
                "include": [{"os": "a", "extra": 1}, {"os": "c"}],
            }
        )
        before = copy.deepcopy(job)
        for event in ("push", "pull_request"):
            for cell in ci.cells(job, event):
                cell["touched"] = True
        assert job == before

    def test_an_unknown_event_is_refused_and_not_read_as_the_static_matrix(self):
        job = _job({"os": ["a", "b"], "exclude": [{"os": _overlay("a")}]})
        with pytest.raises(ValueError, match="pull-request"):
            ci.cells(job, "pull-request")
        with pytest.raises(ValueError, match="schedule"):
            ci.resolve_overlay(_overlay("a"), "schedule")

    def test_axis_cells_is_the_product_less_the_excludes_and_nothing_more(self):
        matrix = {
            "os": ["a", "b"],
            "exclude": [{"os": _overlay("a")}],
            "include": [{"os": "c"}],
        }
        assert ci.axis_cells(matrix, "push") == [{"os": "a"}, {"os": "b"}]
        assert ci.axis_cells(matrix, "pull_request") == [{"os": "b"}]
        assert ci.axis_cells({"include": [{"os": "c"}]}) == []
        assert ci.axis_cells({}) == []

    def test_a_planted_workflow_text_expands_per_event(self):
        text = (
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  legs:\n"
            "    runs-on: ${{ matrix.os }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-latest, macos-15]\n"
            '        python-version: ["3.11", "3.12"]\n'
            "        exclude:\n"
            "          - os: ${{ github.event_name == 'pull_request' && 'macos-15' || '' }}\n"
            "          - python-version: ${{ github.event_name == 'pull_request' && '3.11' || '' }}\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        job = ci.parse_workflow(text)["jobs"]["legs"]
        assert len(ci.cells(job, "push")) == 4
        assert ci.cells(job, "pull_request") == [
            {"os": "ubuntu-latest", "python-version": "3.12"}
        ]

    @pytest.mark.parametrize("where", ["axis", "exclude", "include"])
    def test_an_expression_it_does_not_read_is_refused_and_not_matched(self, where):
        expression = "${{ github.event_name == 'push' && 'a' || '' }}"
        matrix: dict[str, Any] = {"os": ["a", "b"]}
        if where == "axis":
            matrix["os"] = [expression, "b"]
        elif where == "exclude":
            matrix["exclude"] = [{"os": expression}]
        else:
            matrix["include"] = [{"os": "a", "extra": expression}]
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.cells(_job(matrix))
        assert caught.value.shape == "matrix expression"
        assert "github.event_name == 'push'" in str(caught.value)

    def test_the_overlay_is_read_in_an_exclude_and_refused_anywhere_else(self):
        matrix = {"os": ["a"], "include": [{"os": "a", "extra": _overlay("x")}]}
        with pytest.raises(ci.UnsupportedExpression):
            ci.cells(_job(matrix))
        with pytest.raises(ci.UnsupportedExpression):
            ci.cells(_job({"os": [_overlay("a"), "b"]}))

    def test_an_overlay_with_text_around_it_is_not_the_overlay(self):
        around = "x " + _overlay("a")
        with pytest.raises(ci.UnsupportedExpression):
            ci.cells(_job({"os": ["a"], "exclude": [{"os": around}]}))

    def test_a_matrix_it_cannot_expand_is_refused(self):
        dynamic = _job("${{ fromJSON(needs.plan.outputs.matrix) }}")
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.cells(dynamic)
        assert caught.value.shape == "matrix expression"
        with pytest.raises(ci.UnsupportedMatrix, match="axis os is not a list"):
            ci.cells(_job({"os": "ubuntu-latest"}))
        with pytest.raises(ci.UnsupportedMatrix, match="exclude is not a list"):
            ci.cells(_job({"os": ["a"], "exclude": ["a"]}))
        with pytest.raises(ci.UnsupportedMatrix, match="include is not a list"):
            ci.cells(_job({"os": ["a"], "include": {"os": "a"}}))
        with pytest.raises(ci.UnsupportedMatrix, match="not a mapping"):
            ci.cells({"strategy": ["a"]})
        with pytest.raises(ci.UnsupportedMatrix, match="not a mapping"):
            ci.cells({"strategy": {"matrix": ["a"]}})

    def test_an_exclude_key_that_names_no_axis_is_refused_and_not_ignored(self):
        """GitHub rejects the workflow. An entry that matched nothing would leave the leg
        count looking right for a typo in a key."""
        matrix = {"os": ["a", "b"], "python-version": ["1"]}
        typo = _job({**matrix, "exclude": [{"python_version": "1"}]})
        with pytest.raises(ci.UnsupportedMatrix, match="'python_version'") as caught:
            ci.cells(typo)
        assert "the axes are os, python-version" in str(caught.value)
        with pytest.raises(ci.UnsupportedMatrix, match="'python_version'"):
            ci.axis_cells(typo["strategy"]["matrix"])
        # The key is judged with the entry's other keys, not only when it is the first.
        second = _job({**matrix, "exclude": [{"os": "a", "python_version": "1"}]})
        with pytest.raises(ci.UnsupportedMatrix, match="'python_version'"):
            ci.cells(second)

    @pytest.mark.parametrize("event", ["push", "pull_request"])
    def test_an_exclude_key_that_names_no_axis_is_refused_on_every_event(self, event):
        """An entry with a void value matches nothing, and GitHub reads its key anyway."""
        job = _job({"os": ["a", "b"], "exclude": [{"oss": _overlay("a")}]})
        with pytest.raises(ci.UnsupportedMatrix, match="'oss'"):
            ci.cells(job, event)

    def test_a_key_only_an_include_adds_is_not_an_axis_to_exclude_on(self):
        matrix = {
            "os": ["a"],
            "include": [{"os": "a", "extra": 1}],
            "exclude": [{"extra": 1}],
        }
        with pytest.raises(ci.UnsupportedMatrix, match="'extra'"):
            ci.cells(_job(matrix))

    def test_an_exclude_in_a_matrix_with_no_axis_is_refused(self):
        with pytest.raises(ci.UnsupportedMatrix, match="'os'"):
            ci.axis_cells({"include": [{"os": "a"}], "exclude": [{"os": "a"}]})

    @pytest.mark.parametrize(
        "excludes",
        [[{}], [{}, {"os": "a"}], [{"os": "a"}, {}]],
        ids=["alone", "first", "last"],
    )
    def test_an_empty_exclude_entry_is_refused_wherever_it_stands(self, excludes):
        """An entry with no key names no axis. Asking whether every key of an entry
        matches a leg holds for every leg when there is no key, so reading the entry
        as a match drops all of them and the job's count reads zero, with no error."""
        matrix = {"os": ["a", "b"], "python-version": ["1"]}
        job = _job({**matrix, "exclude": excludes})
        with pytest.raises(ci.UnsupportedMatrix, match="empty") as caught:
            ci.cells(job)
        assert "the axes are os, python-version" in str(caught.value)
        with pytest.raises(ci.UnsupportedMatrix, match="empty"):
            ci.axis_cells(job["strategy"]["matrix"])

    @pytest.mark.parametrize("event", ["push", "pull_request"])
    def test_an_empty_exclude_entry_is_refused_on_every_event(self, event):
        job = _job({"os": ["a", "b"], "exclude": [{}]})
        with pytest.raises(ci.UnsupportedMatrix, match="empty"):
            ci.cells(job, event)

    def test_an_empty_exclude_entry_is_refused_in_a_matrix_with_no_axis(self):
        with pytest.raises(ci.UnsupportedMatrix, match="the axes are none"):
            ci.axis_cells({"include": [{"os": "a"}], "exclude": [{}]})

    def test_an_exclude_with_no_entry_is_not_an_empty_entry(self):
        """The control: no exclude, and an exclude of no entries, drop nothing."""
        matrix = {"os": ["a", "b"]}
        legs = [{"os": "a"}, {"os": "b"}]
        assert ci.cells(_job(matrix)) == legs
        assert ci.cells(_job({**matrix, "exclude": []})) == legs

    def test_matrix_values_name_what_the_matrix_names_whether_or_not_a_leg_runs_it(
        self,
    ):
        job = _job(
            {
                "os": ["a", "b"],
                "exclude": [{"os": "b"}],
                "include": [{"os": "c"}, {"py": "1"}],
            }
        )
        assert ci.matrix_values(job, "os") == ["a", "b", "c"]
        assert ci.matrix_values(job, "py") == ["1"]
        assert ci.matrix_values(job, "absent") == []
        assert ci.matrix_values({"runs-on": "x"}, "os") == []


#: The conditions the validator steps of install-validation carry, in their two spellings:
#: wrapped in ${{ }} with a status function, and bare.
UVX_ONLY_ON_3_12 = "${{ !cancelled() && matrix.method == 'bundle' && matrix.python-version == '3.12' }}"
ANY_CONTAINER_RUNTIME = "matrix.method == 'podman' || matrix.method == 'finch' || matrix.method == 'nerdctl'"

#: Condition shapes the evaluator refuses, with the name it must refuse them by.
REFUSED = [
    ("matrix.method != 'uvx'", "the != operator"),
    ("github.event_name == 'push'", "the github context (github.event_name)"),
    ("inputs.legs == 'all'", "the inputs context (inputs.legs)"),
    ("env.ACT == 'x'", "the env context (env.ACT)"),
    (
        "steps.install.outcome == 'success'",
        "the steps context (steps.install.outcome)",
    ),
    ("!env.ACT", "negation (!) of anything but cancelled()"),
    ("!(matrix.a == 'x')", "negation (!) of anything but cancelled()"),
    ("!matrix.a == 'x'", "negation (!) of anything but cancelled()"),
    ("startsWith(matrix.runner, 'jenkinsfile-')", "a call to startsWith()"),
    ("contains(fromJSON('[\"a\"]'), matrix.os)", "a call to contains()"),
    ("format('{0}', matrix.os) == 'x'", "a call to format()"),
    ("always()", "a call to always()"),
    ("success()", "a call to success()"),
    ("failure()", "a call to failure()"),
    ("cancelled()", "a call to cancelled()"),
    ("matrix.flag", "a value that is not compared with =="),
    ("'a'", "a value that is not compared with =="),
    (
        "matrix.a == 'x' && matrix.b == 'y' || matrix.c == 'z'",
        "&& and || mixed without parentheses",
    ),
    (
        "matrix.a == 'x' || matrix.b == 'y' && matrix.c == 'z'",
        "&& and || mixed without parentheses",
    ),
    ("matrix.shard == 1", "a non-string literal"),
    ("matrix.flag == true", "a non-string literal"),
    ("matrix.flag == null", "a non-string literal"),
    ("matrix['method'] == 'x'", "index access ([ ])"),
    ("matrix.a.b == 'x'", "a nested matrix property (matrix.a.b)"),
    ("matrix == 'x'", "a matrix reference that is not matrix.<key>"),
    ("", "an empty condition"),
    ("   ", "an empty condition"),
    ("${{ }}", "an empty condition"),
    ("matrix.a == 'x", "an unterminated string literal"),
    ('matrix.a == "x"', "the character '\"'"),
    (
        "matrix.a == 'x' matrix.b == 'y'",
        "two operands with no && or || between them",
    ),
    ("(matrix.a == 'x'", "an unclosed parenthesis"),
    ("matrix.a == 'x')", "an unmatched closing parenthesis"),
    (
        "${{ matrix.a == 'x' }} && ${{ matrix.b == 'y' }}",
        "a ${{ }} wrapper inside the expression",
    ),
    ("matrix.a == 'x' &&", "an incomplete condition"),
    ("&& matrix.a == 'x'", "the operator '&&'"),
]


class TestTheConditionEvaluator:
    @pytest.mark.parametrize(
        "expression, cell, expected",
        [
            ("matrix.method == 'bundle'", {"method": "bundle"}, True),
            ("matrix.method == 'bundle'", {"method": "pip"}, False),
            ("${{ matrix.method == 'bundle' }}", {"method": "bundle"}, True),
            ("${{matrix.method=='bundle'}}", {"method": "bundle"}, True),
            ("'bundle' == matrix.method", {"method": "bundle"}, True),
            ("matrix.a == matrix.b", {"a": "x", "b": "x"}, True),
            ("matrix.a == matrix.b", {"a": "x", "b": "y"}, False),
            ("matrix.python-version == '3.12'", {"python-version": "3.12"}, True),
            ("matrix.method == 'it''s'", {"method": "it's"}, True),
            ("${{ !cancelled() }}", {}, True),
            ("!cancelled() && matrix.a == 'x'", {"a": "y"}, False),
            (UVX_ONLY_ON_3_12, {"method": "bundle", "python-version": "3.12"}, True),
            (UVX_ONLY_ON_3_12, {"method": "bundle", "python-version": "3.11"}, False),
            (UVX_ONLY_ON_3_12, {"method": "homebrew", "python-version": "3.12"}, False),
            (ANY_CONTAINER_RUNTIME, {"method": "podman"}, True),
            (ANY_CONTAINER_RUNTIME, {"method": "nerdctl"}, True),
            (ANY_CONTAINER_RUNTIME, {"method": "bundle"}, False),
            (
                "(matrix.a == 'x' && matrix.b == 'y') || matrix.c == 'z'",
                {"a": "x", "b": "y", "c": "n"},
                True,
            ),
            (
                "(matrix.a == 'x' && matrix.b == 'y') || matrix.c == 'z'",
                {"a": "x", "b": "n", "c": "z"},
                True,
            ),
            (
                "(matrix.a == 'x' && matrix.b == 'y') || matrix.c == 'z'",
                {"a": "x", "b": "n", "c": "n"},
                False,
            ),
            (
                "matrix.a == 'x' && (matrix.b == 'y' || matrix.c == 'z')",
                {"a": "n", "b": "y", "c": "z"},
                False,
            ),
            (
                "matrix.a == 'x' && (matrix.b == 'y' || matrix.c == 'z')",
                {"a": "x", "b": "n", "c": "z"},
                True,
            ),
        ],
    )
    def test_the_shapes_it_reads_evaluate_over_the_cell(
        self, expression, cell, expected
    ):
        assert ci.evaluate_condition(expression, cell) is expected

    @pytest.mark.parametrize(
        "expression, cell, expected",
        [
            # GitHub ignores case when it compares strings.
            ("matrix.os == 'Ubuntu-Latest'", {"os": "ubuntu-latest"}, True),
            # Operands of different types are compared as numbers.
            ("matrix.shard == '1'", {"shard": 1}, True),
            ("matrix.shard == '2'", {"shard": 1}, False),
            # An unquoted 3.10 is the number 3.1 in YAML, which '3.10' also reads as.
            ("matrix.python-version == '3.10'", {"python-version": 3.1}, True),
            # The same value written as a string is not.
            ("matrix.python-version == '3.10'", {"python-version": "3.1"}, False),
            # A boolean is 1 or 0, and 'true' is not a number.
            ("matrix.flag == 'true'", {"flag": True}, False),
            ("matrix.flag == '1'", {"flag": True}, True),
            # A key the cell does not carry is null: 0 as a number, so '' matches it.
            ("matrix.absent == 'x'", {}, False),
            ("matrix.absent == ''", {}, True),
        ],
    )
    def test_equality_is_githubs_loose_equality(self, expression, cell, expected):
        assert ci.evaluate_condition(expression, cell) is expected

    @pytest.mark.parametrize("expression, shape", REFUSED)
    def test_every_other_shape_is_refused_by_name(self, expression, shape):
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.evaluate_condition(expression, {"a": "x", "b": "y", "method": "bundle"})
        assert caught.value.shape == shape
        assert shape in str(caught.value)

    @pytest.mark.parametrize("expression, shape", REFUSED)
    def test_a_refused_shape_is_never_read_as_true_or_false(self, expression, shape):
        """Whatever the cell holds, the answer is a refusal and never a boolean."""
        for cell in ({}, {"a": "x", "b": "y", "c": "z", "method": "bundle"}):
            with pytest.raises(ci.UnsupportedExpression):
                ci.evaluate_condition(expression, cell)

    def test_a_refusal_is_not_hidden_by_an_operand_that_is_already_decided(self):
        cell = {"method": "bundle"}
        with pytest.raises(ci.UnsupportedExpression, match="github context"):
            ci.evaluate_condition(
                "matrix.method == 'nope' && github.event_name == 'push'", cell
            )
        with pytest.raises(ci.UnsupportedExpression, match="startsWith"):
            ci.evaluate_condition(
                "matrix.method == 'bundle' || startsWith(matrix.os, 'u')", cell
            )

    def test_a_step_without_an_if_runs_and_a_step_with_one_follows_it(self):
        cell = {"method": "bundle", "python-version": "3.12"}
        assert ci.step_runs({"run": "echo"}, cell) is True
        assert ci.step_runs({"if": None}, cell) is True
        assert ci.step_runs({"if": "matrix.method == 'pip'"}, cell) is False
        assert ci.step_runs({"if": UVX_ONLY_ON_3_12}, cell) is True
        with pytest.raises(ci.UnsupportedExpression, match="not a string"):
            ci.step_runs({"if": True}, cell)
        with pytest.raises(ci.UnsupportedExpression, match="env context"):
            ci.step_runs({"if": "${{ !cancelled() && env.ACT == 'x' }}"}, cell)


#: The rows of RUNNER_LABELS as GitHub's runner reference gives them for these labels:
#: (OS family, architecture, image version or None where the label names none).
LABEL_FACTS = {
    "ubuntu-latest": ("linux", "x86_64", None),
    "ubuntu-24.04": ("linux", "x86_64", "24.04"),
    "ubuntu-24.04-arm": ("linux", "arm64", "24.04"),
    "ubuntu-slim": ("linux", "x86_64", None),
    "macos-latest": ("macos", "arm64", None),
    "macos-15": ("macos", "arm64", "15"),
    "windows-latest": ("windows", "x86_64", None),
}

FINCH_OVERRIDE = (
    "${{ (matrix.method == 'finch' && matrix.os == 'ubuntu-latest') "
    "&& 'ubuntu-24.04' || matrix.os }}"
)


def _planted(job_lines: str, header: str = "on: push\n") -> dict[str, Any]:
    return ci.parse_workflow(f"{header}jobs:\n  j:\n{job_lines}")


CALLEE_USES = "./.github/workflows/callee.yml"
CALLER_USES = "./.github/workflows/caller.yml"

#: A reusable workflow whose one job runs on the runner label its caller gives it.
CALLEE = """\
on:
  workflow_call:
    inputs:
      runner:
        type: string
        default: ubuntu-latest
      note:
        type: string
        default: plain text
jobs:
  work:
    runs-on: ${{ inputs.runner }}
    steps:
      - run: echo hi
"""


#: The same workflow with the runner declared required and given no default, so its
#: label is the one each call passes.
CALLEE_REQUIRING_A_RUNNER = CALLEE.replace(
    "        default: ubuntu-latest\n", "        required: true\n"
)

#: What the check names the refusal of a runs-on input in a workflow that runs on
#: another event as well as on a call.
MIXED_SHAPE = "a runs-on input in a workflow with an event besides workflow_call"

#: Events a reusable workflow can run on besides workflow_call, each as the lines it
#: adds to the ``on:`` mapping. A run of any of them has no caller, so ``inputs.runner``
#: there is a dispatch input, or empty.
OTHER_EVENTS = [
    pytest.param("  workflow_dispatch: {}\n", id="workflow_dispatch"),
    pytest.param(
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      runner:\n"
        "        type: string\n"
        "        default: plan9\n",
        id="workflow_dispatch_with_a_runner_input_of_its_own",
    ),
    pytest.param("  push:\n    branches: [main]\n", id="push"),
    pytest.param("  pull_request: {}\n", id="pull_request"),
    pytest.param("  schedule:\n    - cron: '0 6 * * 1'\n", id="schedule"),
]


def _also_on(callee: str, events: str) -> str:
    """``callee`` with ``events``, lines of its ``on:`` mapping, written before its
    workflow_call."""
    head = "on:\n  workflow_call:\n"
    assert callee.startswith(head), callee
    return callee.replace(head, f"on:\n{events}  workflow_call:\n", 1)


def _caller(with_text: str = "") -> dict[str, Any]:
    """A workflow whose job ``call`` calls CALLEE, with the ``with:`` block it is given."""
    return ci.parse_workflow(
        f"on: push\njobs:\n  call:\n    uses: {CALLEE_USES}\n{with_text}"
    )


def _called(
    workflow: dict[str, Any], root: Path = REPO_ROOT
) -> dict[str, dict[str, Any]]:
    """The reusable workflows of the checkout at ``root`` that ``workflow`` calls, by
    ``uses:``."""
    return {
        job["uses"]: ci.load_workflow(root / job["uses"])
        for job in workflow["jobs"].values()
        if str(job.get("uses", "")).startswith("./")
    }


def _uses_of(path: Path, root: Path) -> str:
    """The text a ``uses:`` calls the workflow file ``path`` of the checkout at ``root``
    with."""
    return "./" + path.relative_to(root).as_posix()


def _repository_sites(root: Path) -> dict[str, Any]:
    """The calls each workflow file of the checkout at ``root`` receives, from the
    reader's call_sites over every workflow file there. It reads the tree as it is when
    it is asked, so a tree that is rewritten and asked again is read again."""
    workflows = {
        _uses_of(path, root): ci.load_workflow(path)
        for path in _workflow_files(root / ".github" / "workflows")
    }
    return ci.call_sites(workflows)


def _check_file(path: Path, sites: dict[str, Any], root: Path = REPO_ROOT) -> set[str]:
    """The check of one workflow file as the test of the real workflows runs it: the
    labels the file names, read with the workflows it calls and the calls it gets in
    ``sites``, the calls of every workflow file of the checkout (_repository_sites)."""
    workflow = ci.load_workflow(path)
    return ci.check_runner_labels(
        workflow,
        called=_called(workflow, root),
        sites=sites[_uses_of(path, root)],
    )


def _check_repository(root: Path) -> dict[str, set[str]]:
    """The labels each workflow file of the checkout at ``root`` names, by file name,
    from _check_file run on each file in turn, with the calls read once for the run."""
    sites = _repository_sites(root)
    return {
        path.name: _check_file(path, sites, root)
        for path in _workflow_files(root / ".github" / "workflows")
    }


@pytest.fixture(scope="module")
def checkout_sites() -> dict[str, Any]:
    """The calls each workflow file of this checkout receives, read once for the
    module. A workflow that cannot be read stops this read, and the error names it."""
    return _repository_sites(REPO_ROOT)


class TestRunnerLabels:
    def test_the_table_holds_the_rows_the_runner_reference_gives(self):
        found = {
            label: (row.os_family, row.architecture, row.image_version)
            for label, row in ci.RUNNER_LABELS.items()
        }
        assert found == LABEL_FACTS

    def test_every_row_is_keyed_by_its_label_and_names_a_version_only_when_the_label_does(
        self,
    ):
        assert ci.RUNNER_LABELS
        for label, row in ci.RUNNER_LABELS.items():
            assert row.label == label
            assert row.os_family in {"linux", "macos", "windows"}, row
            assert row.architecture in {"x86_64", "arm64"}, row
            assert label.startswith(
                {"linux": "ubuntu", "macos": "macos", "windows": "windows"}[
                    row.os_family
                ]
            ), row
            names_a_version = any(char.isdigit() for char in label)
            assert (row.image_version is not None) is names_a_version, row
            if row.image_version is not None:
                assert row.image_version in label, row
            if label.endswith("-arm"):
                assert row.architecture == "arm64", row

    def test_a_known_label_resolves_and_an_unknown_one_is_named(self):
        row = ci.runner_label("ubuntu-24.04-arm")
        assert (row.os_family, row.architecture, row.image_version) == (
            "linux",
            "arm64",
            "24.04",
        )
        with pytest.raises(ci.UnknownRunnerLabel, match="ubuntu-18.04"):
            ci.runner_label("ubuntu-18.04")

    def test_a_literal_label_in_the_table_passes_and_is_reported_as_checked(self):
        workflow = _planted("    runs-on: ubuntu-latest\n")
        assert ci.check_runner_labels(workflow) == {"ubuntu-latest"}

    def test_a_literal_label_not_in_the_table_is_refused_by_job_and_label(self):
        workflow = _planted("    runs-on: windows-2019\n")
        with pytest.raises(ci.UnknownRunnerLabel, match=r"j \(runs-on\): windows-2019"):
            ci.check_runner_labels(workflow)

    def test_the_matrix_os_values_are_checked_whether_or_not_a_leg_runs_them(self):
        lines = (
            "    runs-on: ${{ matrix.os }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-latest, solaris-11]\n"
            "        exclude:\n"
            "          - os: solaris-11\n"
        )
        with pytest.raises(ci.UnknownRunnerLabel, match="solaris-11"):
            ci.check_runner_labels(_planted(lines))

    def test_a_matrix_os_value_is_checked_when_runs_on_is_a_literal(self):
        lines = (
            "    runs-on: ubuntu-latest\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-latest, beos-5]\n"
        )
        with pytest.raises(ci.UnknownRunnerLabel, match=r"j \(matrix os\): beos-5"):
            ci.check_runner_labels(_planted(lines))

    def test_an_include_row_os_value_is_checked_too(self):
        lines = (
            "    runs-on: ${{ matrix.os }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        include:\n"
            "          - os: ubuntu-latest\n"
            "          - os: amiga-3\n"
        )
        with pytest.raises(ci.UnknownRunnerLabel, match="amiga-3"):
            ci.check_runner_labels(_planted(lines))

    def test_every_label_in_a_matrix_is_reported_when_all_are_known(self):
        lines = (
            "    runs-on: ${{ matrix.os }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-latest, macos-15, windows-latest]\n"
        )
        assert ci.check_runner_labels(_planted(lines)) == {
            "ubuntu-latest",
            "macos-15",
            "windows-latest",
        }

    def test_the_label_an_override_names_is_checked_and_the_axis_labels_stay_in(self):
        known = f"    runs-on: {FINCH_OVERRIDE}\n    strategy:\n      matrix:\n"
        axes = "        os: [ubuntu-latest]\n        method: [finch, pip]\n"
        assert ci.check_runner_labels(_planted(known + axes)) == {
            "ubuntu-latest",
            "ubuntu-24.04",
        }
        unknown = known.replace("'ubuntu-24.04'", "'ubuntu-23.04'")
        with pytest.raises(ci.UnknownRunnerLabel, match="ubuntu-23.04"):
            ci.check_runner_labels(_planted(unknown + axes))

    def test_a_reusable_workflow_takes_the_default_of_the_input_it_names(self):
        header = (
            "on:\n  workflow_call:\n    inputs:\n      runner:\n        type: string\n"
            "        default: {default}\n"
        )
        lines = "    runs-on: ${{ inputs.runner }}\n"
        ok = _planted(lines, header.format(default="ubuntu-latest"))
        assert ci.check_runner_labels(ok) == {"ubuntu-latest"}
        bad = _planted(lines, header.format(default="plan9"))
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(bad)
        none = _planted(lines, "on:\n  workflow_call: {}\n")
        with pytest.raises(ci.UnsupportedExpression, match="no string default"):
            ci.check_runner_labels(none)

    @pytest.mark.parametrize(
        "runs_on, shape",
        [
            ("${{ matrix.os == 'a' && 'b' || 'c' }}", "runs-on expression"),
            ("${{ github.event_name }}", "runs-on expression"),
            ("[self-hosted, linux]", "a runs-on that is not a string"),
        ],
    )
    def test_a_runs_on_it_does_not_read_is_refused_by_name(self, runs_on, shape):
        workflow = _planted(f"    runs-on: {runs_on}\n")
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(workflow)
        assert caught.value.shape == shape

    def test_a_job_that_calls_a_reusable_workflow_names_no_runner(self):
        workflow = _planted("    uses: ./.github/workflows/other.yml\n")
        assert ci.check_runner_labels(workflow) == set()

    def test_runs_on_resolves_each_leg_to_the_label_it_runs_on(self):
        matrix = {"os": ["ubuntu-latest", "macos-15"], "method": ["finch", "pip"]}
        job = _job(matrix, **{"runs-on": FINCH_OVERRIDE})
        assert ci.runs_on(job, {"os": "ubuntu-latest", "method": "finch"}) == (
            "ubuntu-24.04"
        )
        assert ci.runs_on(job, {"os": "ubuntu-latest", "method": "pip"}) == (
            "ubuntu-latest"
        )
        assert ci.runs_on(job, {"os": "macos-15", "method": "finch"}) == "macos-15"
        by_axis = _job(matrix, **{"runs-on": "${{ matrix.os }}"})
        assert ci.runs_on(by_axis, {"os": "macos-15"}) == "macos-15"
        assert ci.runs_on(_job(), {}) == "ubuntu-latest"
        with pytest.raises(ci.CiMatrixError, match="no runner"):
            ci.runs_on({"uses": "./.github/workflows/other.yml"}, {})
        with pytest.raises(ci.CiMatrixError, match="os"):
            ci.runs_on(by_axis, {})

    @pytest.mark.parametrize(
        "cell, label",
        [
            ({"os": "ubuntu-latest", "method": "Finch"}, "ubuntu-24.04"),
            ({"os": "ubuntu-latest", "method": "FINCH"}, "ubuntu-24.04"),
            ({"os": "Ubuntu-Latest", "method": "finch"}, "ubuntu-24.04"),
            # The controls: another method, and another image, are not overridden.
            ({"os": "ubuntu-latest", "method": "pip"}, "ubuntu-latest"),
            ({"os": "macos-15", "method": "Finch"}, "macos-15"),
        ],
    )
    def test_the_override_compares_strings_the_way_github_does(self, cell, label):
        """GitHub's == ignores case, so a leg whose method or image differs from the
        override's text only in case is still overridden."""
        job = _job(**{"runs-on": FINCH_OVERRIDE})
        assert ci.runs_on(job, cell) == label

    def test_a_matrix_key_the_matrix_does_not_define_is_refused(self):
        """Without this a typo in the key names no label, and the empty set passes."""
        lines = (
            "    runs-on: ${{ matrix.runner }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-latest]\n"
        )
        workflow = _planted(lines)
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.runner"):
            ci.check_runner_labels(workflow)
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.runner"):
            ci.runs_on_labels(workflow["jobs"]["j"])

    def test_a_runs_on_that_reads_a_matrix_the_job_does_not_have_is_refused(self):
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.os"):
            ci.check_runner_labels(_planted("    runs-on: ${{ matrix.os }}\n"))

    @pytest.mark.parametrize(
        "matrix_lines", ["        os: []\n", "        include: []\n"]
    )
    def test_a_matrix_with_no_legs_has_no_runner_to_read_and_is_refused(
        self, matrix_lines
    ):
        """No leg lacks the key when there is no leg, so the key has to be named."""
        head = "    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        lines = head + matrix_lines
        job = _planted(lines)["jobs"]["j"]
        assert ci.cells(job, "push") == []
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.os"):
            ci.check_runner_labels(_planted(lines))

    def test_a_leg_with_no_value_for_the_key_runs_on_nothing_and_is_refused(self):
        lines = (
            "    runs-on: ${{ matrix.runner }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [a, b]\n"
            "        include:\n"
            "          - os: c\n"
            "            runner: ubuntu-latest\n"
        )
        with pytest.raises(ci.CiMatrixError, match="no value for it") as caught:
            ci.check_runner_labels(_planted(lines))
        assert "'os': 'a'" in str(caught.value)

    def test_a_leg_that_lacks_the_key_on_a_pull_request_only_is_refused(self):
        """The overlay drops the leg an include merged into, so on a pull request that
        include is a leg of its own, and it has no runner."""
        lines = (
            "    runs-on: ${{ matrix.runner }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [a, b]\n"
            "        runner: [ubuntu-latest]\n"
            "        exclude:\n"
            f"          - os: {_overlay('a')}\n"
            "        include:\n"
            "          - os: a\n"
            "            extra: 1\n"
        )
        job = _planted(lines)["jobs"]["j"]
        assert all("runner" in leg for leg in ci.cells(job, "push"))
        with pytest.raises(ci.CiMatrixError, match="on pull_request") as caught:
            ci.check_runner_labels(_planted(lines))
        assert "'extra': 1" in str(caught.value)

    def test_the_override_needs_the_axis_it_compares_and_an_os_in_every_leg(self):
        head = f"    runs-on: {FINCH_OVERRIDE}\n    strategy:\n      matrix:\n"
        no_os = _planted(head + "        method: [finch, pip]\n")
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.os"):
            ci.check_runner_labels(no_os)
        no_axis = _planted(head + "        os: [ubuntu-latest]\n")
        with pytest.raises(ci.CiMatrixError, match=r"matrix\.method"):
            ci.check_runner_labels(no_axis)
        lines = head + (
            "        os: [ubuntu-latest]\n"
            "        method: [finch]\n"
            "        include:\n"
            "          - method: pip\n"
        )
        with pytest.raises(ci.CiMatrixError, match="no value for it"):
            ci.check_runner_labels(_planted(lines))

    def test_an_axis_only_some_legs_carry_is_not_refused(self):
        """The override compares matrix.method, and a leg with no method is not a finch
        leg: it falls through to its os. The scan-validation job is built this way."""
        lines = (
            f"    runs-on: {FINCH_OVERRIDE}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        include:\n"
            "          - { os: ubuntu-latest, method: finch }\n"
            "          - { os: macos-15 }\n"
        )
        assert ci.check_runner_labels(_planted(lines)) == {
            "ubuntu-latest",
            "ubuntu-24.04",
            "macos-15",
        }

    @pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda path: path.name)
    def test_every_label_a_workflow_names_is_in_the_table(self, path, checkout_sites):
        assert _check_file(path, checkout_sites) <= set(ci.RUNNER_LABELS)

    def test_the_workflows_were_actually_read(self, checkout_sites):
        """The denominator for the test above: it read many workflows and many labels."""
        assert len(WORKFLOW_FILES) >= 20, WORKFLOW_FILES
        seen: set[str] = set()
        for path in WORKFLOW_FILES:
            seen |= _check_file(path, checkout_sites)
        assert {
            "ubuntu-latest",
            "ubuntu-24.04-arm",
            "macos-15",
            "windows-latest",
        } <= seen

    def test_a_workflow_file_with_the_yaml_extension_is_listed_and_checked(
        self, tmp_path
    ):
        """GitHub runs a .yaml workflow as it runs a .yml one, so the listing has to name
        it, and the check has to refuse what it names."""
        text = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        odd = text.replace("ubuntu-latest", "plan9")
        (tmp_path / "ok.yml").write_text(text, encoding="utf-8")
        (tmp_path / "odd.yaml").write_text(odd, encoding="utf-8")
        (tmp_path / "notes.txt").write_text(text, encoding="utf-8")
        (tmp_path / "ok.yml.bak").write_text(text, encoding="utf-8")
        (tmp_path / "nested.yml").mkdir()
        by_name = {path.name: path for path in _workflow_files(tmp_path)}
        assert list(by_name) == ["odd.yaml", "ok.yml"]
        ok = ci.load_workflow(by_name["ok.yml"])
        assert ci.check_runner_labels(ok) == {"ubuntu-latest"}
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(ci.load_workflow(by_name["odd.yaml"]))


class TestACallToAReusableWorkflow:
    """What a caller passes in ``with:`` reaches the ``runs-on`` of the workflow it calls,
    so it is held to the same table as a runs-on written in the workflow itself."""

    def test_a_label_the_caller_passes_is_checked_against_the_table(self):
        called = {CALLEE_USES: ci.parse_workflow(CALLEE)}
        ok = _caller("    with:\n      runner: ubuntu-24.04-arm\n")
        assert ci.check_runner_labels(ok, called=called) == {"ubuntu-24.04-arm"}
        bad = _caller("    with:\n      runner: windows-2019\n")
        with pytest.raises(
            ci.UnknownRunnerLabel, match=r"call \(with runner\): windows-2019"
        ):
            ci.check_runner_labels(bad, called=called)

    def test_an_input_that_does_not_feed_a_runs_on_is_not_read_as_a_label(self):
        called = {CALLEE_USES: ci.parse_workflow(CALLEE)}
        caller = _caller("    with:\n      note: plan9\n      runner: ubuntu-latest\n")
        assert ci.check_runner_labels(caller, called=called) == {"ubuntu-latest"}

    def test_an_input_the_caller_leaves_out_names_no_label_here(self):
        """The called workflow's own default is read when that workflow is checked."""
        called = {CALLEE_USES: ci.parse_workflow(CALLEE)}
        caller = _caller("    with:\n      note: plan9\n")
        assert ci.check_runner_labels(caller, called=called) == set()
        assert ci.check_runner_labels(ci.parse_workflow(CALLEE)) == {"ubuntu-latest"}

    def test_an_input_with_no_default_is_read_from_the_caller(self):
        assert "required: true" in CALLEE_REQUIRING_A_RUNNER
        called = {CALLEE_USES: ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)}
        ok = _caller("    with:\n      runner: macos-15\n")
        assert ci.check_runner_labels(ok, called=called) == {"macos-15"}
        bad = _caller("    with:\n      runner: plan9\n")
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(bad, called=called)

    def test_a_required_input_is_read_from_the_calls_of_the_workflow(self):
        """A required input with no default is the label each call passes. The workflow
        is accepted with its calls, and returns the labels they pass, and it is refused
        when the calls are not given, as an input with no default is when it is not
        required. The check of each call reads what it passes too."""
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        job = callee["jobs"]["work"]
        ok = _caller("    with:\n      runner: macos-15\n")
        sites = ci.call_sites({CALLEE_USES: callee, CALLER_USES: ok})[CALLEE_USES]
        assert ci.check_runner_labels(callee, sites=sites) == {"macos-15"}
        assert ci.runs_on_labels(job, callee, sites) == {"macos-15"}
        with pytest.raises(ci.UnsupportedExpression, match="no string default"):
            ci.check_runner_labels(callee)
        with pytest.raises(ci.UnsupportedExpression, match="no string default"):
            ci.runs_on_labels(job, callee)
        # Each call carries its own label: a known one passes, an unknown one is named.
        called = {CALLEE_USES: callee}
        assert ci.check_runner_labels(ok, called=called) == {"macos-15"}
        bad = _caller("    with:\n      runner: plan9\n")
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(bad, called=called)

    @pytest.mark.parametrize(
        "declared",
        ["        required: false\n", ""],
        ids=["not_required", "no_required_key"],
    )
    def test_an_input_a_caller_may_leave_out_is_still_read_for_its_default(
        self, declared
    ):
        """GitHub's reference gives a string input with no default the value "", so a
        runs-on that reads one a call leaves out would be empty, and no call passes a
        label for the check to read. Only an input declared required, with no default,
        is read from the calls, and calls that all pass the input change nothing for
        any other."""
        optional = CALLEE.replace("        default: ubuntu-latest\n", declared)
        assert "required: true" not in optional
        callee = ci.parse_workflow(optional)
        passing = _caller("    with:\n      runner: macos-15\n")
        sites = ci.call_sites({CALLEE_USES: callee, CALLER_USES: passing})[CALLEE_USES]
        assert sites.calls, "the call passes the input"
        for given in (None, sites):
            with pytest.raises(ci.UnsupportedExpression, match="no string default"):
                ci.check_runner_labels(callee, sites=given)

    def test_runs_on_names_no_label_for_an_input_only_the_caller_gives(self):
        """runs_on names the label of one leg, and the callee holds none for it."""
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        with pytest.raises(ci.UnsupportedExpression, match="no string default"):
            ci.runs_on(callee["jobs"]["work"], {}, callee)

    @pytest.mark.parametrize(
        "with_text, shape",
        [
            (
                "    with:\n      runner: ${{ matrix.runner }}\n",
                "a runner input given as an expression",
            ),
            ("    with:\n      runner: 3\n", "a runner input that is not a string"),
            (
                "    with:\n      runner: [a, b]\n",
                "a runner input that is not a string",
            ),
            ("    with:\n      - runner\n", "a with: that is not a mapping"),
        ],
    )
    def test_a_value_it_cannot_read_is_refused_by_name(self, with_text, shape):
        called = {CALLEE_USES: ci.parse_workflow(CALLEE)}
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(_caller(with_text), called=called)
        assert caught.value.shape == shape

    def test_a_call_whose_workflow_was_not_given_is_refused_when_it_passes_inputs(self):
        shape = "a call that passes inputs to a reusable workflow that was not given"
        caller = _caller("    with:\n      runner: ubuntu-latest\n")
        other = {"./.github/workflows/other.yml": ci.parse_workflow(CALLEE)}
        for kwargs in ({}, {"called": {}}, {"called": other}):
            with pytest.raises(ci.UnsupportedExpression) as caught:
                ci.check_runner_labels(caller, **kwargs)
            assert caught.value.shape == shape
            assert CALLEE_USES in str(caught.value)

    def test_a_call_that_passes_no_input_has_nothing_to_look_up(self):
        assert ci.check_runner_labels(_caller()) == set()
        assert ci.check_runner_labels(_caller("    with: {}\n")) == set()

    def test_the_called_workflows_runs_on_is_read_with_the_same_refusals(self):
        callee = CALLEE.replace("${{ inputs.runner }}", "${{ inputs.runner || 'x' }}")
        called = {CALLEE_USES: ci.parse_workflow(callee)}
        caller = _caller("    with:\n      runner: ubuntu-latest\n")
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(caller, called=called)
        assert caught.value.shape == "runs-on expression"

    def test_the_real_calls_are_read_and_a_wrong_label_in_one_is_refused(self):
        workflow = ci.load_workflow(WORKFLOWS / "ash-repo-scan.yml")
        called = _called(workflow)
        assert called, "ash-repo-scan.yml calls reusable workflows"
        labels = ci.check_runner_labels(workflow, called=called)
        passing = [
            job_id
            for job_id, job in workflow["jobs"].items()
            if "runner" in (job.get("with") or {})
        ]
        assert passing, "ash-repo-scan.yml passes a runner to a called workflow"
        for job_id in passing:
            assert workflow["jobs"][job_id]["with"]["runner"] in labels
            planted = copy.deepcopy(workflow)
            planted["jobs"][job_id]["with"]["runner"] = "windows-2019"
            with pytest.raises(
                ci.UnknownRunnerLabel, match=rf"{job_id} \(with runner\): windows-2019"
            ):
                ci.check_runner_labels(planted, called=called)


PLAIN_WORKFLOW = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
NOTE_ONLY = "    with:\n      note: plain text\n"
PASSES_A_LABEL = "    with:\n      runner: macos-15\n"
PASSES_ANOTHER_LABEL = "    with:\n      runner: ubuntu-latest\n"
PASSES_AN_UNKNOWN_LABEL = "    with:\n      runner: plan9\n"


def _calling(*blocks: str, uses: str = CALLEE_USES) -> str:
    """A workflow whose jobs ``call``, ``call_2`` and so on each call ``uses``. Each job
    has the ``with:`` block at its place in ``blocks`` ("" for none)."""
    jobs = ""
    for number, block in enumerate(blocks, start=1):
        job_id = "call" if number == 1 else f"call_{number}"
        jobs += f"  {job_id}:\n    uses: {uses}\n{block}"
    return f"on: push\njobs:\n{jobs}"


def _repository(
    root: Path, callers: dict[str, str], callee: str = CALLEE_REQUIRING_A_RUNNER
) -> None:
    """The workflows of a checkout at ``root``: the callee, and the workflows of
    ``callers`` (file name to text)."""
    workflows = {"callee.yml": callee, **callers}
    _plant(
        root, {f".github/workflows/{name}": text for name, text in workflows.items()}
    )


NO_WITH = _calling("")
PASSES_THE_RUNNER = _calling(PASSES_A_LABEL)

#: A call of the callee as another repository publishes it: the job's ``uses:`` names a
#: repository and a ref, so it is no ``./`` call of this one.
CALLING_A_PUBLISHED_COPY = (
    "on: push\n"
    "jobs:\n"
    "  published:\n"
    "    uses: octo/repo/.github/workflows/callee.yml@v1\n"
)


class TestARequiredRunnerInputIsTheCallers:
    """A runs-on that reads an input its workflow declares required, with no default,
    has the label each call of the workflow passes, in a workflow whose one event is
    workflow_call. The workflow is accepted when every call in the repository passes
    it, and refused when one call leaves the input out. With no call in the repository
    it is accepted with no label: its callers are in other repositories, GitHub refuses
    a call there that leaves a required input out, and the label is theirs. Each case
    builds a repository in a temporary tree and runs the check of each of its workflow
    files, as the check of this repository's own workflows does."""

    @pytest.mark.parametrize(
        "callers, first, absent",
        [
            pytest.param(
                {"a.yml": NO_WITH},
                "a.yml job call",
                None,
                id="a_call_with_no_with",
            ),
            pytest.param(
                {"a.yml": _calling("    with: {}\n")},
                "a.yml job call",
                None,
                id="a_call_with_an_empty_with",
            ),
            pytest.param(
                {"a.yml": _calling(NOTE_ONLY)},
                "a.yml job call",
                None,
                id="a_call_whose_with_names_only_another_input",
            ),
            pytest.param(
                {"a.yml": PASSES_THE_RUNNER, "b.yml": NO_WITH},
                "b.yml job call",
                "a.yml",
                id="one_call_passes_and_one_leaves_it_out",
            ),
            pytest.param(
                {"a.yml": _calling(PASSES_A_LABEL, "")},
                "a.yml job call_2",
                None,
                id="the_second_job_of_a_workflow_leaves_it_out",
            ),
            pytest.param(
                {"a.yml": NO_WITH, "b.yml": NO_WITH},
                "a.yml job call",
                "b.yml",
                id="the_first_of_two_calls_that_leave_it_out_is_named",
            ),
            pytest.param(
                {
                    "a.yml": _calling(
                        "", uses="./.github/workflows/../workflows/callee.yml"
                    )
                },
                "a.yml job call",
                None,
                id="a_call_spelled_with_a_dot_dot",
            ),
        ],
    )
    def test_a_call_that_leaves_the_input_out_is_refused_by_name(
        self, tmp_path, callers, first, absent
    ):
        _repository(tmp_path, callers)
        with pytest.raises(ci.UnsupportedExpression) as caught:
            _check_repository(tmp_path)
        message = str(caught.value)
        assert caught.value.shape == "a required runs-on input that a call leaves out"
        assert CALLEE_USES in message
        assert "inputs.runner" in message
        assert f"./.github/workflows/{first}" in message
        if absent is not None:
            assert absent not in message

    @pytest.mark.parametrize(
        "callers, labels",
        [
            pytest.param({}, {}, id="no_other_workflow"),
            pytest.param(
                {"plain.yml": PLAIN_WORKFLOW},
                {"plain.yml": {"ubuntu-latest"}},
                id="a_workflow_that_calls_nothing",
            ),
            pytest.param(
                {"docs.yml": CALLING_A_PUBLISHED_COPY},
                {"docs.yml": set()},
                id="a_call_to_a_published_copy_of_it",
            ),
        ],
    )
    def test_a_workflow_no_call_reaches_is_accepted_with_no_label(
        self, tmp_path, callers, labels
    ):
        """The repository publishes it to others, whose calls GitHub holds to the
        required input, and the label is the caller's, not this repository's to read."""
        _repository(tmp_path, callers)
        assert _check_repository(tmp_path) == {"callee.yml": set(), **labels}

    def test_the_reader_names_no_label_for_a_workflow_no_call_reaches(self):
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        sites = ci.call_sites({CALLEE_USES: callee})[CALLEE_USES]
        assert sites.calls == ()
        assert ci.check_runner_labels(callee, sites=sites) == set()
        assert ci.runs_on_labels(callee["jobs"]["work"], callee, sites) == set()
        # The control: with the calls not given, the input has no default to read.
        with pytest.raises(ci.UnsupportedExpression, match="no string default"):
            ci.check_runner_labels(callee)

    def test_every_call_passing_a_known_label_is_accepted(self, tmp_path):
        callers = {
            "a.yml": PASSES_THE_RUNNER,
            "b.yml": _calling(PASSES_ANOTHER_LABEL, PASSES_A_LABEL),
        }
        _repository(tmp_path, callers)
        assert _check_repository(tmp_path) == {
            "a.yml": {"macos-15"},
            "b.yml": {"macos-15", "ubuntu-latest"},
            "callee.yml": {"macos-15", "ubuntu-latest"},
        }

    def test_a_call_that_passes_an_unknown_label_is_still_refused(self, tmp_path):
        callers = {
            "a.yml": PASSES_THE_RUNNER,
            "b.yml": _calling(PASSES_AN_UNKNOWN_LABEL),
        }
        _repository(tmp_path, callers)
        with pytest.raises(ci.UnknownRunnerLabel, match=r"call \(with runner\): plan9"):
            _check_repository(tmp_path)

    def test_the_check_of_the_callee_names_a_label_it_does_not_list_and_its_call(self):
        """The check of the called workflow reads the label of each call itself, so a
        label no row of the table names is refused there too, and the call that passed
        it is named."""
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        odd_caller = "./.github/workflows/b.yml"
        workflows = {
            CALLEE_USES: callee,
            CALLER_USES: ci.parse_workflow(PASSES_THE_RUNNER),
            odd_caller: ci.parse_workflow(_calling(PASSES_AN_UNKNOWN_LABEL)),
        }
        sites = ci.call_sites(workflows)[CALLEE_USES]
        with pytest.raises(ci.UnknownRunnerLabel) as caught:
            ci.check_runner_labels(callee, sites=sites)
        message = str(caught.value)
        assert f"work (runs-on from {odd_caller} job call): plan9" in message
        assert "macos-15" not in message

    @pytest.mark.parametrize(
        "with_text, shape",
        [
            (
                "    with:\n      runner: ${{ matrix.runner }}\n",
                "a runner input given as an expression",
            ),
            ("    with:\n      runner: 3\n", "a runner input that is not a string"),
        ],
        ids=["an_expression", "a_number"],
    )
    def test_a_label_the_callee_cannot_read_from_a_call_is_refused_there(
        self, with_text, shape
    ):
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        caller = ci.parse_workflow(_calling(with_text))
        sites = ci.call_sites({CALLEE_USES: callee, CALLER_USES: caller})[CALLEE_USES]
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(callee, sites=sites)
        assert caught.value.shape == shape
        assert "job call with.runner" in str(caught.value)

    def test_the_check_of_the_callee_reports_the_calls_of_the_sites_it_was_given(self):
        """The labels the check returns are the ones the calls it was given pass, so the
        calls of another workflow show in them and are not taken for this one's."""
        elsewhere = "./.github/workflows/elsewhere.yml"
        callee = ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER)
        workflows = {
            CALLEE_USES: callee,
            elsewhere: ci.parse_workflow(CALLEE_REQUIRING_A_RUNNER),
            CALLER_USES: ci.parse_workflow(PASSES_THE_RUNNER),
            "./.github/workflows/b.yml": ci.parse_workflow(
                _calling(PASSES_ANOTHER_LABEL, uses=elsewhere)
            ),
        }
        sites = ci.call_sites(workflows)
        mine, theirs = sites[CALLEE_USES], sites[elsewhere]
        assert ci.check_runner_labels(callee, sites=mine) == {"macos-15"}
        assert ci.check_runner_labels(callee, sites=theirs) == {"ubuntu-latest"}

    def test_a_required_input_no_runs_on_reads_is_not_held_to_the_calls(self, tmp_path):
        """Only an input that a runs-on reads is the callers' label. A workflow that
        requires another input, and has no call at all, is read as it was."""
        callee = CALLEE.replace(
            "        default: plain text\n", "        required: true\n"
        )
        assert "required: true" in callee
        _repository(tmp_path, {}, callee=callee)
        assert _check_repository(tmp_path) == {"callee.yml": {"ubuntu-latest"}}


class TestAWorkflowThatRunsWithNoCaller:
    """A workflow whose one event is workflow_call runs only when a workflow calls it,
    so the label each call passes, or the default of its input, is the label it runs
    on. A workflow that another event runs as well, a dispatch, a push or a schedule,
    also runs with no caller. There ``inputs.<name>`` is a dispatch input, which the
    check does not read, or empty, so no call's label and no ``workflow_call`` default
    is the label of that run, and an input its runs-on reads is refused whatever the
    calls pass."""

    @pytest.mark.parametrize("events", OTHER_EVENTS)
    def test_a_required_input_every_local_call_passes_is_refused(
        self, tmp_path, events
    ):
        text = _also_on(CALLEE_REQUIRING_A_RUNNER, events)
        callee = ci.parse_workflow(text)
        ok = _caller("    with:\n      runner: macos-15\n")
        sites = ci.call_sites({CALLEE_USES: callee, CALLER_USES: ok})[CALLEE_USES]
        assert sites.calls, "every call passes the input"
        for given in (sites, None):
            with pytest.raises(ci.UnsupportedExpression) as caught:
                ci.check_runner_labels(callee, sites=given)
            assert caught.value.shape == MIXED_SHAPE
        # The same through a repository, as the check of the real workflows runs it.
        _repository(tmp_path, {"a.yml": PASSES_THE_RUNNER}, callee=text)
        with pytest.raises(ci.UnsupportedExpression) as caught:
            _check_repository(tmp_path)
        assert caught.value.shape == MIXED_SHAPE
        assert "inputs.runner" in str(caught.value)

    def test_the_order_of_the_events_does_not_matter(self):
        text = CALLEE_REQUIRING_A_RUNNER.replace(
            "jobs:\n", "  push:\n    branches: [main]\njobs:\n", 1
        )
        callee = ci.parse_workflow(text)
        assert list(ci.triggers(callee)) == ["workflow_call", "push"]
        ok = _caller("    with:\n      runner: macos-15\n")
        sites = ci.call_sites({CALLEE_USES: callee, CALLER_USES: ok})[CALLEE_USES]
        assert sites.calls, "every call passes the input"
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(callee, sites=sites)
        assert caught.value.shape == MIXED_SHAPE

    @pytest.mark.parametrize("events", OTHER_EVENTS)
    def test_a_default_is_not_the_label_of_a_run_that_no_call_made(self, events):
        """The default is the value of a call that leaves the input out."""
        callee = ci.parse_workflow(_also_on(CALLEE, events))
        job = callee["jobs"]["work"]
        runner = callee["on"]["workflow_call"]["inputs"]["runner"]
        assert runner["default"] == "ubuntu-latest"
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(callee)
        assert caught.value.shape == MIXED_SHAPE
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.runs_on_labels(job, callee)
        assert caught.value.shape == MIXED_SHAPE
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.runs_on(job, {}, callee)
        assert caught.value.shape == MIXED_SHAPE
        # The control: with workflow_call alone, the default is the label.
        alone = ci.parse_workflow(CALLEE)
        assert ci.check_runner_labels(alone) == {"ubuntu-latest"}
        assert ci.runs_on(alone["jobs"]["work"], {}, alone) == "ubuntu-latest"

    @pytest.mark.parametrize("events", OTHER_EVENTS)
    def test_a_runs_on_that_reads_no_input_is_read_as_before(self, events):
        literal = CALLEE.replace("${{ inputs.runner }}", "ubuntu-latest")
        assert "runs-on: ubuntu-latest" in literal
        ok = ci.parse_workflow(_also_on(literal, events))
        assert ci.check_runner_labels(ok) == {"ubuntu-latest"}
        odd = literal.replace("runs-on: ubuntu-latest", "runs-on: plan9")
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(ci.parse_workflow(_also_on(odd, events)))

    @pytest.mark.parametrize("events", OTHER_EVENTS)
    def test_a_label_a_call_passes_is_still_read_at_the_call(self, events):
        callee = ci.parse_workflow(_also_on(CALLEE_REQUIRING_A_RUNNER, events))
        called = {CALLEE_USES: callee}
        ok = _caller("    with:\n      runner: macos-15\n")
        assert ci.check_runner_labels(ok, called=called) == {"macos-15"}
        bad = _caller("    with:\n      runner: plan9\n")
        with pytest.raises(ci.UnknownRunnerLabel, match="plan9"):
            ci.check_runner_labels(bad, called=called)

    def test_an_input_only_a_dispatch_declares_is_still_an_input_with_no_default(self):
        header = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      runner:\n"
            "        type: string\n"
            "        default: ubuntu-latest\n"
        )
        workflow = _planted("    runs-on: ${{ inputs.runner }}\n", header)
        with pytest.raises(ci.UnsupportedExpression) as caught:
            ci.check_runner_labels(workflow)
        assert caught.value.shape == "a runs-on input with no string default"


class TestTheCallsOfAWorkflow:
    """call_sites lists, for each workflow of a repository, the jobs that call it."""

    def test_each_workflow_has_the_calls_that_name_it_in_order(self):
        a = "./.github/workflows/a.yml"
        b = "./.github/workflows/b.yml"
        other = "./.github/workflows/other.yml"
        workflows = {
            CALLEE_USES: ci.parse_workflow(CALLEE),
            b: ci.parse_workflow(_calling(PASSES_A_LABEL, NOTE_ONLY)),
            a: ci.parse_workflow(_calling("", uses=other)),
            other: ci.parse_workflow(PLAIN_WORKFLOW),
        }
        sites = ci.call_sites(workflows)
        assert list(sites) == list(workflows)
        assert sites[CALLEE_USES] == ci.CallSites(
            CALLEE_USES,
            (
                ci.Call(b, "call", {"runner": "macos-15"}),
                ci.Call(b, "call_2", {"note": "plain text"}),
            ),
        )
        assert sites[other] == ci.CallSites(other, (ci.Call(a, "call", None),))
        assert sites[a] == ci.CallSites(a, ())
        assert sites[b] == ci.CallSites(b, ())

    def test_a_job_that_calls_no_workflow_of_the_repository_is_not_listed(self):
        text = (
            "on: push\n"
            "jobs:\n"
            "  action:\n    uses: actions/checkout@v4\n"
            "  elsewhere:\n    uses: octo/repo/.github/workflows/x.yml@main\n"
            "  missing:\n    uses: ./.github/workflows/missing.yml\n"
            "  plain:\n    runs-on: ubuntu-latest\n"
        )
        workflows = {
            CALLEE_USES: ci.parse_workflow(CALLEE),
            CALLER_USES: ci.parse_workflow(text),
        }
        sites = ci.call_sites(workflows)
        assert [site.calls for site in sites.values()] == [(), ()]

    def test_a_job_that_is_not_a_mapping_is_refused_by_the_workflow_it_is_in(self):
        # A job written with no body, ``a:`` and nothing after it, reads as None.
        workflows = {
            CALLEE_USES: ci.parse_workflow(CALLEE),
            CALLER_USES: {"on": "push", "jobs": {"a": None}},
        }
        with pytest.raises(ci.WorkflowError) as caught:
            ci.call_sites(workflows)
        assert f"{CALLER_USES}: job a is not a mapping" in str(caught.value)

    def test_a_workflow_with_no_jobs_mapping_is_refused_by_name(self):
        workflows = {
            CALLEE_USES: ci.parse_workflow(CALLEE),
            CALLER_USES: {"on": "push"},
        }
        with pytest.raises(ci.WorkflowError) as caught:
            ci.call_sites(workflows)
        assert f"{CALLER_USES} has no jobs mapping" in str(caught.value)

    @pytest.mark.parametrize(
        "spelled",
        [
            "./.github/workflows/../workflows/callee.yml",
            "./.github//workflows/callee.yml",
            "././.github/workflows/callee.yml",
        ],
    )
    def test_a_path_is_folded_before_it_is_compared(self, spelled):
        caller = ci.parse_workflow(_calling("", uses=spelled))
        workflows = {CALLEE_USES: ci.parse_workflow(CALLEE), CALLER_USES: caller}
        calls = ci.call_sites(workflows)[CALLEE_USES].calls
        assert [call.caller for call in calls] == [CALLER_USES]


CONSUMERS = [
    "tests/unit/test_unified_ci_job_counts.py",
    "tests/unit/test_ci_matrix_agreement.py",
    "tests/unit/test_oci_runner_ci_coverage.py",
    "tests/unit/docs/test_page_claims.py",
    "tests/unit/test_pre_commit_hooks_manifest.py",
    "tests/unit/test_unit_test_shards.py",
]

#: The consumers that load the reader inside a function, when a test asks for it, so
#: that importing the module again does not reach it. Every other consumer loads the
#: reader as the module is imported.
LOADS_ON_DEMAND = {"tests/unit/docs/test_page_claims.py"}
LOADS_WHEN_IMPORTED = [path for path in CONSUMERS if path not in LOADS_ON_DEMAND]

#: The one place a test loads the reader, and this file, which holds the loaders the
#: scan below is tried on. Neither is read for a loader of its own.
LOADER_HELPER = "tests/utils/ci_matrix_loader.py"
THIS_FILE = Path(__file__).resolve().relative_to(REPO_ROOT).as_posix()


#: The spellings by which a module names the reader: its file, the module name the
#: shared helper registers it under, the module name the file has when it is imported
#: from the scripts directory, and the helper's two constants that hold the first two.
READER_FILE = "_ci_matrix.py"
READER_NAME = "_ash_ci_matrix"
READER_MODULE = "_ci_matrix"
HELPER_CONSTANTS = frozenset({"CI_MATRIX_NAME", "CI_MATRIX_PATH"})

#: The functions a module loads another module with: from a file, with a file loader,
#: by running a file, and by name. The scan reads the bytes of a module before it
#: parses the module: ``ci_matrix`` in any case, which every spelling above holds
#: (``_ci_matrix.py``, ``_ash_ci_matrix``, ``CI_MATRIX_NAME``), and the name of one of
#: these functions or an ``import``.
LOADER_FUNCTIONS = frozenset(
    {"spec_from_file_location", "SourceFileLoader", "run_path", "import_module"}
)
LOADER_BYTES = (*(name.encode() for name in sorted(LOADER_FUNCTIONS)), b"import")
READER_BYTES = b"ci_matrix"


def _is_the_module(dotted: str) -> bool:
    """Whether the dotted module name ``dotted`` ends in the reader's own name."""
    return dotted.rsplit(".", 1)[-1] == READER_MODULE


def _is_the_reader(value: str) -> bool:
    """Whether the string ``value`` spells the reader: its file name, a path that ends
    in it, the module name the helper registers it under, or its module name as an
    import writes it (``_ci_matrix``, ``scripts._ci_matrix``)."""
    return (
        value in (READER_FILE, READER_NAME)
        or value.endswith("/" + READER_FILE)
        or _is_the_module(value)
    )


def _is_a_spelling(part: ast.AST, aliases: set[str]) -> bool:
    """Whether the node ``part`` is one spelling of the reader: a string that spells it,
    a constant of the shared helper read as an attribute, or a name of ``aliases``."""
    if isinstance(part, ast.Constant):
        return isinstance(part.value, str) and _is_the_reader(part.value)
    if isinstance(part, ast.Attribute):
        return part.attr in HELPER_CONSTANTS
    return isinstance(part, ast.Name) and part.id in aliases


def _names_the_reader(node: ast.AST, aliases: set[str]) -> bool:
    """Whether the expression ``node`` names the reader: any part of it is a spelling
    of it (_is_a_spelling)."""
    return any(_is_a_spelling(part, aliases) for part in ast.walk(node))


def _reader_aliases(tree: ast.AST) -> set[str]:
    """The bare names a module uses for the reader: the helper's constants as it imports
    them, under their own names or others, and each name it sets from an expression that
    names the reader (``READER = ROOT / "scripts" / "_ci_matrix.py"``). A name set from
    another such name is one too, so the names are widened until no assignment adds
    one."""
    aliases: set[str] = set()
    assigned: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            aliases.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name in HELPER_CONSTANTS
            )
        elif isinstance(node, ast.Assign):
            assigned.extend(
                (target.id, node.value)
                for target in node.targets
                if isinstance(target, ast.Name)
            )
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
        ):
            assigned.append((node.target.id, node.value))
    widened = True
    while widened:
        widened = False
        for name, value in assigned:
            if name not in aliases and _names_the_reader(value, aliases):
                aliases.add(name)
                widened = True
    return aliases


def _loader_names(tree: ast.AST) -> set[str]:
    """The bare names a module calls a loader by: the loaders' own names, and the names
    it imports them as."""
    names = set(LOADER_FUNCTIONS)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name in LOADER_FUNCTIONS
            )
    return names


def _calls_a_loader(node: ast.Call, bare: set[str]) -> bool:
    """Whether the call ``node`` is one of LOADER_FUNCTIONS: the function's name as an
    attribute, or the bare name the module calls it by."""
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in LOADER_FUNCTIONS
    return isinstance(node.func, ast.Name) and node.func.id in bare


def _imports_the_reader(node: ast.AST) -> bool:
    """Whether the statement ``node`` imports the reader by its module name:
    ``import _ci_matrix``, ``import scripts._ci_matrix``, ``from scripts import
    _ci_matrix`` or ``from scripts._ci_matrix import cells``."""
    if isinstance(node, ast.Import):
        return any(_is_the_module(alias.name) for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return _is_the_module(node.module or "") or any(
            alias.name == READER_MODULE for alias in node.names
        )
    return False


def _own_loader_lines(source: bytes | str, filename: str) -> list[int]:
    """The lines where a test module loads the reader with a loader of its own.

    A module has one when it calls one of LOADER_FUNCTIONS and gives the call the
    reader: an argument of the call, positional or by keyword, names it
    (_names_the_reader), by a string that spells it, by a constant of the helper, or by
    a name the module sets from an expression that does (_reader_aliases). The call is
    the function's name as an attribute, or the bare name it is imported as. A module
    that names the reader elsewhere and loads another script is not found. An import of
    the reader's module name loads it too (_imports_the_reader). The lines are those of
    the calls and the imports. ``filename`` names the module in a SyntaxError.
    """
    tree = ast.parse(source, filename=filename)
    aliases = _reader_aliases(tree)
    bare = _loader_names(tree)
    found: set[int] = set()
    for node in ast.walk(tree):
        if _imports_the_reader(node):
            found.add(node.lineno)
        elif isinstance(node, ast.Call) and _calls_a_loader(node, bare):
            arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
            if any(_names_the_reader(argument, aliases) for argument in arguments):
                found.add(node.lineno)
    return sorted(found)


def _own_loaders(root: Path, modules: Iterable[Path]) -> dict[str, list[int]]:
    """The modules among ``modules`` that load the reader with their own loader, by
    path below ``root``, each with the lines of its loader calls and imports.

    The loader helper and this file are not read. A module whose bytes name no loader
    and no import, or no reader, is not parsed, so a fixture that is not Python does not
    stop the scan until it names the reader and a loader."""
    found: dict[str, list[int]] = {}
    for path in modules:
        name = path.relative_to(root).as_posix()
        if name in (LOADER_HELPER, THIS_FILE):
            continue
        data = path.read_bytes()
        names_a_loader = any(word in data for word in LOADER_BYTES)
        if not (names_a_loader and READER_BYTES in data.lower()):
            continue
        lines = _own_loader_lines(data, name)
        if lines:
            found[name] = lines
    return found


def _test_modules() -> list[Path]:
    """Every ``tests/**/*.py`` file of the checkout, in path order.

    Walked with the repository's own walker, which leaves the tests' scratch tree out
    before it descends: ``rglob`` over tests/ races the directories other workers make
    there (tests/unit/test_repo_walkers_skip_scratch.py). It asks git nothing, so the
    scan runs in the unit tier, on a tree that is not a checkout too.
    """
    from tests.utils.helpers import iter_repo_files

    walked = iter_repo_files(
        REPO_ROOT / "tests", skip_dirs=frozenset({"__pycache__", "node_modules"})
    )
    return sorted(path for path in walked if path.suffix == ".py" and path.is_file())


def _plant(root: Path, sources: dict[str, str]) -> list[Path]:
    """Write each module of ``sources`` below ``root``, at the path it is keyed by."""
    paths: list[Path] = []
    for name, source in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        paths.append(path)
    return paths


#: Test modules that load the reader with a loader of their own, or import it by its
#: module name, by the shape of it. They are parsed and never run, so ROOT and where
#: name nothing.
PLANTED_LOADERS = {
    "path_in_the_call": (
        "import importlib.util\n"
        "spec = importlib.util.spec_from_file_location(\n"
        "    'reader', ROOT / 'scripts' / '_ci_matrix.py'\n"
        ")\n"
    ),
    "module_name_in_the_call": (
        "import importlib.util\n"
        "spec = importlib.util.spec_from_file_location('_ash_ci_matrix', where)\n"
    ),
    "path_and_name_in_constants": (
        "import importlib.util\n"
        "READER = ROOT / 'scripts' / '_ci_matrix.py'\n"
        "def load():\n"
        "    name = '_ash_ci_matrix'\n"
        "    return importlib.util.spec_from_file_location(name, READER)\n"
    ),
    "the_function_imported_bare": (
        "from importlib.util import spec_from_file_location\n"
        "spec = spec_from_file_location('_ash_ci_matrix', where)\n"
    ),
    "inside_a_class": (
        "import importlib.util\n"
        "class Loader:\n"
        "    def load(self):\n"
        "        return importlib.util.spec_from_file_location(\n"
        "            'x', 'scripts/_ci_matrix.py'\n"
        "        )\n"
    ),
    "the_helpers_constants_in_the_call": (
        "import importlib.util\n"
        "import sys\n"
        "from tests.utils.ci_matrix_loader import CI_MATRIX_NAME, CI_MATRIX_PATH\n"
        "spec = importlib.util.spec_from_file_location(\n"
        "    CI_MATRIX_NAME, CI_MATRIX_PATH\n"
        ")\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "sys.modules[CI_MATRIX_NAME] = module\n"
        "spec.loader.exec_module(module)\n"
    ),
    "the_helpers_constant_imported_under_another_name": (
        "import importlib.util\n"
        "from tests.utils.ci_matrix_loader import CI_MATRIX_PATH as WHERE\n"
        "spec = importlib.util.spec_from_file_location('reader', WHERE)\n"
    ),
    "the_helpers_constant_read_from_its_module": (
        "import importlib.util\n"
        "from tests.utils import ci_matrix_loader\n"
        "spec = importlib.util.spec_from_file_location(\n"
        "    'reader', ci_matrix_loader.CI_MATRIX_PATH\n"
        ")\n"
    ),
    "the_function_imported_under_another_name": (
        "from importlib.util import spec_from_file_location as find_spec\n"
        "spec = find_spec('_ash_ci_matrix', where)\n"
    ),
    "a_name_set_from_the_helpers_constant": (
        "import importlib.util\n"
        "from tests.utils.ci_matrix_loader import CI_MATRIX_PATH\n"
        "where = CI_MATRIX_PATH\n"
        "spec = importlib.util.spec_from_file_location('reader', where)\n"
    ),
    "sys_path_then_an_import": (
        "import sys\nsys.path.insert(0, str(ROOT / 'scripts'))\nimport _ci_matrix\n"
    ),
    "an_import_from_the_scripts_directory": "from scripts import _ci_matrix\n",
    "an_import_of_a_name_from_its_module": "from scripts._ci_matrix import cells\n",
    "an_import_by_name": (
        "import importlib\nreader = importlib.import_module('scripts._ci_matrix')\n"
    ),
    "a_file_loader": (
        "from importlib.machinery import SourceFileLoader\n"
        "loader = SourceFileLoader('reader', ROOT / 'scripts' / '_ci_matrix.py')\n"
        "module = loader.load_module()\n"
    ),
    "a_run_of_the_file": (
        "import runpy\nnamespace = runpy.run_path('scripts/_ci_matrix.py')\n"
    ),
}

#: Test modules that do not load the reader by themselves: two that load another
#: script (one calls the function by another name), two that use the helper (one reads
#: its constant), two that only name the reader in prose, and two that name the reader
#: or the helper's constant outside any loader call and load another script.
PLANTED_FINE = {
    "loads_another_script": (
        "import importlib.util\n"
        "spec = importlib.util.spec_from_file_location('other', where)\n"
    ),
    "loads_another_script_under_another_name": (
        "from importlib.util import spec_from_file_location as find_spec\n"
        "spec = find_spec('other', where)\n"
    ),
    "uses_the_helper": (
        '"""Reads scripts/_ci_matrix.py through the helper."""\n'
        "from tests.utils.ci_matrix_loader import load_ci_matrix\n"
        "ci = load_ci_matrix()\n"
    ),
    "uses_the_helper_and_reads_its_constant": (
        "from tests.utils.ci_matrix_loader import CI_MATRIX_NAME, load_ci_matrix\n"
        "ci = load_ci_matrix()\n"
        "assert ci.__name__ == CI_MATRIX_NAME\n"
    ),
    "names_the_reader_in_a_docstring_and_a_comment": (
        '"""Compares scripts/_ci_matrix.py (_ash_ci_matrix) with other.py."""\n'
        "import importlib.util\n"
        "# scripts/_ci_matrix.py is loaded by the helper, not here.\n"
        "spec = importlib.util.spec_from_file_location('other', where)\n"
    ),
    "names_the_reader_in_a_function_docstring": (
        "import importlib.util\n"
        "def load():\n"
        "    '''Loads scripts/_ci_matrix.py.'''\n"
        "    return importlib.util.spec_from_file_location('other', where)\n"
    ),
    "names_the_reader_and_loads_another_script": (
        "import importlib.util\n"
        "import sys\n"
        "sys.modules.pop('_ash_ci_matrix', None)\n"
        "spec = importlib.util.spec_from_file_location('other', where)\n"
    ),
    "imports_the_helpers_name_and_loads_another_script": (
        "import importlib.util\n"
        "from tests.utils.ci_matrix_loader import CI_MATRIX_NAME\n"
        "assert CI_MATRIX_NAME\n"
        "spec = importlib.util.spec_from_file_location(name, ROOT / relative)\n"
    ),
}


@pytest.fixture(scope="module")
def checkout_loaders() -> dict[str, list[int]]:
    """The test modules of this checkout that load the reader with their own loader."""
    return _own_loaders(REPO_ROOT, _test_modules())


class TestTheByPathLoader:
    """tests/utils/ci_matrix_loader.py is the one place a test loads the reader.

    The scan below holds that to the loads it reads: a call of spec_from_file_location,
    SourceFileLoader, runpy.run_path or import_module that is given the reader, and an
    import of its module name. A load by another route, such as an exec of its source,
    is not read."""

    def test_a_module_that_fails_to_load_is_not_left_in_sys_modules(self, tmp_path):
        from tests.utils.ci_matrix_loader import load_by_path

        broken = tmp_path / "broken.py"
        broken.write_text("READY = True\nraise RuntimeError('boom')\n", "utf-8")
        name = "_ash_ci_matrix_loader_probe_broken"
        try:
            with pytest.raises(RuntimeError, match="boom"):
                load_by_path(name, broken)
            assert name not in sys.modules
            # Asked again it fails again, and does not hand out a half-built module.
            with pytest.raises(RuntimeError, match="boom"):
                load_by_path(name, broken)
        finally:
            sys.modules.pop(name, None)

    def test_a_module_that_loads_is_registered_and_loaded_once(self, tmp_path):
        from tests.utils.ci_matrix_loader import load_by_path

        good = tmp_path / "good.py"
        good.write_text("LOADS = []\nLOADS.append(1)\n", encoding="utf-8")
        name = "_ash_ci_matrix_loader_probe_good"
        try:
            first = load_by_path(name, good)
            assert sys.modules[name] is first
            assert load_by_path(name, good) is first
            assert first.LOADS == [1]
        finally:
            sys.modules.pop(name, None)

    def test_a_module_that_defines_a_dataclass_loads(self, tmp_path):
        """The module is registered before it runs: a frozen dataclass reads its own
        module's namespace to resolve its annotations, as the reader's do."""
        from tests.utils.ci_matrix_loader import load_by_path

        text = (
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "\n"
            "@dataclass(frozen=True)\n"
            "class Row:\n"
            "    label: str\n"
        )
        source = tmp_path / "rows.py"
        source.write_text(text, encoding="utf-8")
        name = "_ash_ci_matrix_loader_probe_rows"
        try:
            assert load_by_path(name, source).Row("x").label == "x"
        finally:
            sys.modules.pop(name, None)

    def test_the_reader_is_loaded_once_under_the_name_the_test_modules_share(self):
        from tests.utils.ci_matrix_loader import load_ci_matrix

        reader = load_ci_matrix()
        assert load_ci_matrix() is reader
        assert sys.modules["_ash_ci_matrix"] is reader
        assert reader.__file__ is not None
        assert Path(reader.__file__).resolve() == MODULE
        assert reader.cells({"runs-on": "ubuntu-latest"}) == [{}]

    @pytest.mark.parametrize("relative", CONSUMERS)
    def test_a_test_module_that_reads_the_reader_loads_it_through_the_helper(
        self, relative
    ):
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        assert "from tests.utils.ci_matrix_loader import load_ci_matrix" in text
        assert not _own_loader_lines(text, relative)

    @pytest.mark.parametrize("relative", LOADS_WHEN_IMPORTED)
    def test_a_reader_that_fails_to_load_is_not_left_in_sys_modules_by_a_test_module(
        self, relative, monkeypatch
    ):
        """The module is imported again, with the reader raising as it runs.

        A module that registers the reader before it runs and leaves it there when it
        raises hands the next test module a half-built reader. That module then fails
        on a name the reader lacks, and the error that broke the load is not the one
        reported.
        """
        from tests.utils.ci_matrix_loader import CI_MATRIX_NAME

        original = SourceFileLoader.exec_module

        def fail_the_reader(loader, module):
            if module.__name__ == CI_MATRIX_NAME:
                raise RuntimeError("the reader failed to load")
            original(loader, module)

        name = f"_ash_probe_{Path(relative).stem}"
        spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relative)
        assert spec and spec.loader, f"cannot load {relative}"
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setattr(SourceFileLoader, "exec_module", fail_the_reader)
        monkeypatch.delitem(sys.modules, CI_MATRIX_NAME, raising=False)
        monkeypatch.setitem(sys.modules, name, module)
        with pytest.raises(RuntimeError, match="the reader failed to load"):
            spec.loader.exec_module(module)
        left_behind = CI_MATRIX_NAME in sys.modules
        assert not left_behind, f"{relative} left the unfinished reader in sys.modules"

    @pytest.mark.parametrize(
        "source", list(PLANTED_LOADERS.values()), ids=list(PLANTED_LOADERS)
    )
    def test_a_loader_of_the_reader_is_found_whatever_its_shape(self, source):
        assert _own_loader_lines(source, "planted.py"), source

    @pytest.mark.parametrize(
        "source", list(PLANTED_FINE.values()), ids=list(PLANTED_FINE)
    )
    def test_a_module_that_does_not_load_the_reader_by_itself_is_not_found(
        self, source
    ):
        assert _own_loader_lines(source, "planted.py") == []

    @pytest.mark.parametrize(
        "source", list(PLANTED_LOADERS.values()), ids=list(PLANTED_LOADERS)
    )
    def test_the_scan_of_a_tree_finds_a_loader_whatever_its_shape(
        self, source, tmp_path
    ):
        """The scan reads the bytes of a module before it parses it, so each shape is
        tried through the scan of a tree too, which starts there."""
        paths = _plant(tmp_path, {"tests/unit/test_planted.py": source})
        assert list(_own_loaders(tmp_path, paths)) == ["tests/unit/test_planted.py"]

    @pytest.mark.parametrize(
        "source", list(PLANTED_FINE.values()), ids=list(PLANTED_FINE)
    )
    def test_the_scan_of_a_tree_leaves_a_module_that_loads_no_reader_alone(
        self, source, tmp_path
    ):
        paths = _plant(tmp_path, {"tests/unit/test_planted.py": source})
        assert _own_loaders(tmp_path, paths) == {}

    def test_the_helper_and_every_consumer_are_not_found(self):
        """The shared loader is the one module the scan does not read, and no consumer
        has a loader of its own."""
        modules = [REPO_ROOT / name for name in (LOADER_HELPER, *CONSUMERS)]
        assert _own_loaders(REPO_ROOT, modules) == {}

    def test_the_scan_finds_a_loader_in_any_directory_and_skips_the_exempt_files(
        self, tmp_path
    ):
        own = PLANTED_LOADERS["path_in_the_call"]
        paths = _plant(
            tmp_path,
            {
                "tests/unit/test_new.py": own,
                "tests/integration/deeper/still/test_nested.py": own,
                "tests/unit/test_fine.py": PLANTED_FINE["uses_the_helper"],
                LOADER_HELPER: own,
                THIS_FILE: own,
            },
        )
        assert _own_loaders(tmp_path, paths) == {
            "tests/unit/test_new.py": [2],
            "tests/integration/deeper/still/test_nested.py": [2],
        }

    def test_a_module_that_is_not_python_is_skipped_unless_it_names_both(
        self, tmp_path
    ):
        """A fixture that is not Python does not matter to the scan until its text
        names a loader and the reader. Then it cannot be said to hold no loader, and
        the scan stops and names it."""
        quiet = _plant(tmp_path, {"tests/data/not_python.py": "def (:\n"})
        assert _own_loaders(tmp_path, quiet) == {}
        text = "spec_from_file_location('_ash_ci_matrix', where\n"
        broken = _plant(tmp_path, {"tests/test_broken.py": text})
        with pytest.raises(SyntaxError) as caught:
            _own_loaders(tmp_path, broken)
        # str() of a SyntaxError holds the file's base name only, so the path is read
        # from the error.
        assert caught.value.filename == "tests/test_broken.py"

    def test_the_scan_reads_the_test_modules_of_the_checkout(self):
        """The denominator: a walk that found none would find no loader."""
        modules = {path.relative_to(REPO_ROOT).as_posix() for path in _test_modules()}
        assert len(modules) > 1000, len(modules)
        assert {THIS_FILE, LOADER_HELPER, *CONSUMERS} <= modules

    def test_no_test_module_loads_the_reader_with_a_loader_of_its_own(
        self, checkout_loaders
    ):
        assert not checkout_loaders, (
            f"{checkout_loaders} load scripts/_ci_matrix.py with a loader of their "
            "own: use load_ci_matrix() from tests/utils/ci_matrix_loader.py"
        )


VALIDATOR = "./.github/actions/validate-"


def _validator_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        step for step in job["steps"] if str(step.get("uses", "")).startswith(VALIDATOR)
    ]


class TestTheRealWorkflows:
    def test_unified_ci_runs_on_every_event_with_no_path_filter(self):
        found = ci.triggers(ci.load_workflow(WORKFLOWS / "ash-unified-ci.yml"))
        assert {event: t.path_filtered for event, t in found.items()} == {
            "push": False,
            "pull_request": False,
            "merge_group": False,
            "workflow_dispatch": False,
        }

    @pytest.mark.parametrize(
        "name", ["ash-install-methods.yml", "ash-docs-ci-runners.yml"]
    )
    def test_a_path_filtered_workflow_runs_on_a_filtered_pull_request_and_a_dispatch(
        self, name
    ):
        """No push or merge-queue run backs these up, so a cell they drop on a pull
        request has no later run (the note on the install-methods cover)."""
        found = ci.triggers(ci.load_workflow(WORKFLOWS / name))
        assert {event: t.path_filtered for event, t in found.items()} == {
            "pull_request": True,
            "workflow_dispatch": False,
        }

    @pytest.mark.parametrize(
        "name",
        ["ash-unified-ci.yml", "ash-install-methods.yml", "ash-docs-ci-runners.yml"],
    )
    @pytest.mark.parametrize(
        "event", ["push", "pull_request", "merge_group", "workflow_dispatch"]
    )
    def test_every_job_of_the_matrix_workflows_expands_on_every_event(
        self, name, event
    ):
        jobs = ci.load_workflow(WORKFLOWS / name)["jobs"]
        legs = {job_id: len(ci.cells(job, event)) for job_id, job in jobs.items()}
        assert legs
        assert all(count >= 1 for count in legs.values()), legs

    def test_every_leg_of_install_methods_runs_exactly_one_validator_step(self):
        job = ci.load_workflow(WORKFLOWS / "ash-install-methods.yml")["jobs"][
            "validate"
        ]
        legs = ci.cells(job, "workflow_dispatch")
        assert len(legs) >= 50, len(legs)
        for leg in legs:
            running = [
                s.get("uses") for s in _validator_steps(job) if ci.step_runs(s, leg)
            ]
            assert len(running) == 1, (leg, running)

    def test_the_bundle_leg_runs_uvx_on_python_3_12_only(self):
        job = ci.load_workflow(WORKFLOWS / "ash-unified-ci.yml")["jobs"][
            "install-validation"
        ]
        legs = ci.cells(job, "push")
        bundle = [leg for leg in legs if leg["method"] == "bundle"]
        assert len(bundle) >= 10, len(bundle)
        for leg in bundle:
            running = {
                step["id"]
                for step in _validator_steps(job)
                if "id" in step and ci.step_runs(step, leg)
            }
            expected = {"pipx", "pip", "mcp", "precommit"}
            if leg["python-version"] == "3.12":
                expected = expected | {"uvx"}
            assert running == expected, (leg, running)
        # Every other leg is one validator: Homebrew, or a container runtime.
        others = [leg for leg in legs if leg["method"] != "bundle"]
        assert others
        for leg in others:
            running = [
                s.get("uses") for s in _validator_steps(job) if ci.step_runs(s, leg)
            ]
            assert len(running) == 1, (leg, running)
