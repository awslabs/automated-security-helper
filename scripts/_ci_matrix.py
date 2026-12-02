# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""One reader for the GitHub Actions matrices in .github/workflows.

Tests and generators that read a workflow's matrix need the same answers: which legs a
job has on an event, which runner each leg runs on, and which steps run in it. Four test
modules each expanded the matrix their own way. This file is the one expansion they
share, and the one the support-matrix generators read.

* load_workflow, parse_workflow and triggers read a workflow as GitHub does (a plain
  top-level ``on:`` is the trigger key, not true) and name the events it runs on.
* cells and axis_cells give the jobs GitHub creates for one entry under ``jobs:``, per
  event. PULL_REQUEST_OVERLAY is the one event-conditioned matrix entry the workflows use.
* RUNNER_LABELS, runs_on and check_runner_labels say what each runner label is, and fail
  on a label a workflow names that the table does not list: in a runs-on, in a matrix
  ``os`` or in the ``with:`` of a call to a reusable workflow that feeds it to a runs-on.
  A runs-on that reads an input its workflow requires, with no default, gets the label
  each call passes, when workflow_call is the one event the workflow runs on.
  call_sites lists the calls a repository makes to a workflow, and check_runner_labels
  reads the label each call passes, as a plain string, and accepts the workflow when
  every call passes the input, and when the repository has no call of it, since its
  callers are other repositories'. A workflow that another event runs as well has runs
  with no caller, and a runs-on that reads an input of it is refused.
* evaluate_condition and step_runs say whether a step's ``if:`` holds in a leg, for the
  few condition shapes the validator steps use.

The file refuses what it cannot read. A matrix, a runs-on or a condition in a shape it
does not know raises a CiMatrixError that names the shape, and so does a runs-on that
reads a matrix key some leg lacks and an exclude entry that is empty or names a key no
axis has. Nothing is read as true, or as a match, because it could not be read.

scripts/ is not a package. A caller loads this file by path, and this file loads
scripts/_ci_pipelines.py the same way for its workflow parser.
"""

from __future__ import annotations

import importlib.util
import itertools
import math
import posixpath
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: The events a matrix is expanded for. Every one of them reads the static axes except
#: ``pull_request``, where the overlay entries (PULL_REQUEST_OVERLAY) take effect.
EVENTS = ("push", "pull_request", "merge_group", "workflow_dispatch")


# -- What this file refuses ---------------------------------------------------------


class CiMatrixError(ValueError):
    """Base of every refusal this file makes."""


class WorkflowError(CiMatrixError):
    """A workflow that does not load as one mapping with jobs."""


class UnsupportedMatrix(CiMatrixError):
    """A matrix this file cannot expand: not a mapping, or an axis that is not a list."""


class UnsupportedExpression(CiMatrixError):
    """A ``${{ }}`` form, condition or runs-on this file does not read.

    ``shape`` names what was refused ("the != operator", "a call to startsWith()") and
    ``text`` is the text it was found in.
    """

    def __init__(self, shape: str, text: str, where: str = "") -> None:
        self.shape = shape
        self.text = text
        prefix = f"{where}: " if where else ""
        super().__init__(f"{prefix}refused {shape}: {text!r}")


class UnknownRunnerLabel(CiMatrixError):
    """A runner label that is not in RUNNER_LABELS."""


# -- Loading a workflow -------------------------------------------------------------


def _ci_pipelines() -> Any:
    """scripts/_ci_pipelines.py, loaded by path for its workflow parser."""
    name = "_ash_ci_matrix_pipelines"
    module = sys.modules.get(name)
    if module is None:
        path = Path(__file__).resolve().parent / "_ci_pipelines.py"
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        # Registered first, so the dataclasses the module defines can resolve.
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return module


def parse_workflow(text: str, source: str = "the workflow") -> dict[str, Any]:
    """The workflow in ``text`` as one mapping, read as GitHub reads it.

    The top-level plain ``on:`` key comes back as "on". PyYAML reads it as True, and
    GitHub reads no spelling of it but on. ``source`` names the text in a refusal.
    """
    document, error = _ci_pipelines()._parse_workflow(text)
    if error is not None:
        raise WorkflowError(f"{source} {error}")
    if not isinstance(document, dict):
        raise WorkflowError(
            f"{source} is not one YAML mapping (found {type(document).__name__})"
        )
    if not isinstance(document.get("jobs"), dict):
        raise WorkflowError(f"{source} has no jobs mapping")
    return document


def load_workflow(path: Path | str) -> dict[str, Any]:
    """The workflow file at ``path``, read by parse_workflow."""
    return parse_workflow(Path(path).read_text(encoding="utf-8"), str(path))


@dataclass(frozen=True)
class Trigger:
    """One event a workflow runs on, and whether a path filter narrows it."""

    event: str
    path_filtered: bool


def triggers(workflow: Mapping[str, Any]) -> dict[str, Trigger]:
    """The events ``workflow`` runs on, by name.

    ``workflow`` has to come from load_workflow or parse_workflow: a document read with
    yaml.safe_load has True where the ``on`` key belongs, and is refused. An event is path
    filtered when its ``paths`` or ``paths-ignore`` is not empty.
    """
    if "on" not in workflow:
        raise WorkflowError(
            "the workflow has no `on` key. yaml.safe_load reads a plain `on:` as True; "
            "read the workflow with load_workflow or parse_workflow."
        )
    on = workflow["on"]
    if isinstance(on, str):
        configs: dict[str, Any] = {on: None}
    elif isinstance(on, list):
        configs = dict.fromkeys(str(event) for event in on)
    elif isinstance(on, Mapping):
        configs = {str(event): config for event, config in on.items()}
    else:
        raise WorkflowError(f"`on` is not an event, a list or a mapping: {on!r}")
    return {
        event: Trigger(event, _is_path_filtered(config))
        for event, config in configs.items()
    }


def _is_path_filtered(config: Any) -> bool:
    return isinstance(config, Mapping) and any(
        config.get(key) for key in ("paths", "paths-ignore")
    )


# -- Expanding a matrix -------------------------------------------------------------

#: The one shape of event-conditioned matrix entry the workflows use: the value on a
#: pull request, the empty string (matching no combination) on every other event.
PULL_REQUEST_OVERLAY = re.compile(
    r"^\$\{\{ github\.event_name == 'pull_request' && '([^']*)' \|\| '' \}\}$"
)


def _check_event(event: str) -> None:
    if event not in EVENTS:
        raise ValueError(f"unknown event {event!r}; the events are {EVENTS}")


def resolve_overlay(value: Any, event: str) -> Any:
    """The value a matrix entry has under ``event``; None when the entry is void.

    A plain value is itself on every event. The overlay expression is its quoted value on a
    pull request and void everywhere else, because GitHub evaluates it to '' there and no
    combination has an empty axis value. A string that is not the overlay comes back as
    written: cells refuses it before this is asked.
    """
    _check_event(event)
    if isinstance(value, str):
        match = PULL_REQUEST_OVERLAY.match(value)
        if match:
            return match.group(1) if event == "pull_request" else None
    return value


def _matrix_of(job: Mapping[str, Any]) -> Mapping[str, Any]:
    """The job's ``strategy.matrix``, or an empty mapping when it has none."""
    strategy = job.get("strategy")
    if not strategy:
        return {}
    if not isinstance(strategy, Mapping):
        raise UnsupportedMatrix(f"a strategy that is not a mapping: {strategy!r}")
    matrix = strategy.get("matrix")
    if not matrix:
        return {}
    if isinstance(matrix, str) and "${{" in matrix:
        raise UnsupportedExpression("matrix expression", matrix, "strategy.matrix")
    if not isinstance(matrix, Mapping):
        raise UnsupportedMatrix(f"a matrix that is not a mapping: {matrix!r}")
    return matrix


def _axes(matrix: Mapping[str, Any]) -> dict[str, list[Any]]:
    axes = {k: v for k, v in matrix.items() if k not in ("include", "exclude")}
    for name, values in axes.items():
        if not isinstance(values, list):
            raise UnsupportedMatrix(f"axis {name} is not a list: {values!r}")
    return axes


def _entries(matrix: Mapping[str, Any], name: str) -> list[Mapping[str, Any]]:
    entries = matrix.get(name) or []
    if not isinstance(entries, list) or not all(
        isinstance(entry, Mapping) for entry in entries
    ):
        raise UnsupportedMatrix(f"{name} is not a list of mappings: {entries!r}")
    return entries


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _refuse_unread_expressions(matrix: Mapping[str, Any]) -> None:
    """Refuse a ``${{ }}`` form in the matrix other than the overlay in an exclude.

    The expansion compares every other string as the plain value it is, so an expression
    it cannot evaluate would be compared as its own text and match nothing.
    """
    for name, part in matrix.items():
        for text in _strings(part):
            if "${{" not in text:
                continue
            if name == "exclude" and PULL_REQUEST_OVERLAY.match(text):
                continue
            raise UnsupportedExpression("matrix expression", text, f"matrix {name}")


def axis_cells(matrix: Mapping[str, Any], event: str = "push") -> list[dict[str, Any]]:
    """The axes' product, less the cells an ``exclude`` entry matches on ``event``.

    An ``include`` entry is not applied here: cells applies them. A matrix with no axis has
    no product, so this is empty for one that only includes. An exclude entry with a void
    value (see resolve_overlay) matches nothing.

    An exclude entry names axes. A key it names that is no axis (a typo, or a key only an
    ``include`` adds) is refused with UnsupportedMatrix, on every event and for a void
    entry too: GitHub rejects the workflow, and an entry that matched nothing would leave
    the legs looking right. An entry with no key at all is refused too, on every event:
    it would match every leg, since every one of no keys matches, and drop them all.
    """
    _check_event(event)
    _refuse_unread_expressions(matrix)
    axes = _axes(matrix)
    excludes = _entries(matrix, "exclude")
    for excluded in excludes:
        if not excluded:
            raise UnsupportedMatrix(
                "an empty matrix exclude entry names no axis and would match every "
                f"leg (the axes are {', '.join(map(str, axes)) or 'none'}): "
                f"{list(excludes)!r}"
            )
        for key in excluded:
            if key not in axes:
                raise UnsupportedMatrix(
                    f"matrix exclude key {key!r} does not match any axis of the "
                    f"matrix (the axes are {', '.join(map(str, axes)) or 'none'}): "
                    f"{dict(excluded)!r}"
                )
    legs = (
        [dict(zip(axes, combo)) for combo in itertools.product(*axes.values())]
        if axes
        else []
    )
    for excluded in excludes:
        resolved = {
            key: resolve_overlay(value, event) for key, value in excluded.items()
        }
        if any(value is None for value in resolved.values()):
            continue
        legs = [
            leg
            for leg in legs
            if not all(leg.get(key) == value for key, value in resolved.items())
        ]
    return legs


def cells(job: Mapping[str, Any], event: str = "push") -> list[dict[str, Any]]:
    """The jobs GitHub creates for one entry under ``jobs:``, as matrix cells, on ``event``.

    The axes' product, less the cells an ``exclude`` entry matches (axis_cells). An
    ``include`` entry merges into every cell whose axis values it matches, adding none, and
    is a cell of its own only when it matches none; a later include may overwrite a value an
    earlier one added, never an axis value (the matrix rules in GitHub's workflow syntax
    reference). A job with no matrix is one empty cell.
    """
    _check_event(event)
    matrix = _matrix_of(job)
    if not matrix:
        return [{}]
    legs = axis_cells(matrix, event)
    axes = _axes(matrix)
    added: list[dict[str, Any]] = []
    for included in _entries(matrix, "include"):
        matching = [
            leg
            for leg in legs
            if all(leg[key] == value for key, value in included.items() if key in axes)
        ]
        for leg in matching:
            leg.update(included)
        if not matching:
            added.append(dict(included))
    return legs + added


def matrix_values(job: Mapping[str, Any], key: str) -> list[Any]:
    """Every value ``key`` takes in the job's matrix: its axis values, then the value of
    each ``include`` entry that sets it.

    Excludes are not applied, so a value no leg runs still counts: this asks what a matrix
    names, not what it runs.
    """
    matrix = _matrix_of(job)
    if not matrix:
        return []
    _refuse_unread_expressions(matrix)
    values: list[Any] = []
    if key not in ("include", "exclude") and key in matrix:
        values.extend(_axes(matrix)[key])
    values.extend(entry[key] for entry in _entries(matrix, "include") if key in entry)
    return values


# -- Evaluating a step's if: --------------------------------------------------------
#
# The grammar is the one the validator steps use:
#
#     condition  := expression, alone or as the whole of one ${{ }}
#     expression := operand ('&&' operand)*   or   operand ('||' operand)*
#     operand    := comparison | '(' expression ')' | '!cancelled()'
#     comparison := value '==' value
#     value      := a single-quoted string | matrix.<key>
#
# && and || are not mixed without parentheses: GitHub's reference does not say which binds
# tighter, so a reading here would be a guess. ``!cancelled()`` is the one status function
# read, as true: a leg that runs is not cancelled. Everything else is refused by name.

_WRAPPED = re.compile(r"^\s*\$\{\{(?P<body>.*)\}\}\s*$", re.DOTALL)
_CONDITION_TOKEN = re.compile(
    r"""
    \s*
    (?:
        (?P<string>'(?:[^']|'')*')
      | (?P<number>[0-9][0-9A-Za-z.+-]*)
      | (?P<name>[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*)
      | (?P<operator>&&|\|\||==|!=|!|\(|\)|\[|\]|\.|,)
      | (?P<other>\S)
    )
    """,
    re.VERBOSE,
)
_NON_STRING_LITERALS = frozenset({"true", "false", "null", "NaN", "Infinity"})
_Token = tuple[str, str]


def _refused(shape: str, text: str) -> UnsupportedExpression:
    return UnsupportedExpression(shape, text, "condition")


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    position = 0
    while position < len(text):
        match = _CONDITION_TOKEN.match(text, position)
        if match is None:
            break
        position = match.end()
        kind = match.lastgroup or "other"
        value = match.group(kind)
        if kind == "other":
            if value in ("$", "{", "}"):
                raise _refused("a ${{ }} wrapper inside the expression", text)
            if value == "'":
                raise _refused("an unterminated string literal", text)
            raise _refused(f"the character {value!r}", text)
        tokens.append((kind, value))
    return tokens


class _ConditionParser:
    """Reads the grammar above into nested tuples: ("equals", left, right),
    ("and", operands), ("or", operands) and ("cancelled",)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens = _tokenize(text)
        self.at = 0

    def peek(self) -> _Token | None:
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def take(self) -> _Token:
        token = self.peek()
        if token is None:
            raise _refused("an incomplete condition", self.text)
        self.at += 1
        return token

    def parse(self) -> tuple[Any, ...]:
        if not self.tokens:
            raise _refused("an empty condition", self.text)
        node = self.expression()
        leftover = self.peek()
        if leftover is not None:
            if leftover[1] == ")":
                raise _refused("an unmatched closing parenthesis", self.text)
            if leftover[0] in ("name", "string", "number"):
                raise _refused("two operands with no && or || between them", self.text)
            raise _refused(f"the operator {leftover[1]!r}", self.text)
        return node

    def expression(self) -> tuple[Any, ...]:
        operands = [self.operand()]
        connective = None
        while True:
            token = self.peek()
            if token is None or token[1] not in ("&&", "||"):
                break
            if connective is not None and token[1] != connective:
                raise _refused("&& and || mixed without parentheses", self.text)
            connective = token[1]
            self.at += 1
            operands.append(self.operand())
        if connective is None:
            return operands[0]
        return ("and" if connective == "&&" else "or", tuple(operands))

    def operand(self) -> tuple[Any, ...]:
        kind, text = self.take()
        if kind == "operator" and text == "(":
            node = self.expression()
            closing = self.peek()
            if closing is None or closing[1] != ")":
                raise _refused("an unclosed parenthesis", self.text)
            self.at += 1
            return node
        if kind == "operator" and text == "!":
            wanted = [("name", "cancelled"), ("operator", "("), ("operator", ")")]
            if self.tokens[self.at : self.at + 3] != wanted:
                raise _refused("negation (!) of anything but cancelled()", self.text)
            self.at += 3
            return ("cancelled",)
        self.at -= 1
        return self.comparison()

    def comparison(self) -> tuple[Any, ...]:
        left = self.value()
        token = self.peek()
        if token is not None and token[1] == "!=":
            raise _refused("the != operator", self.text)
        if token is None or token[1] != "==":
            raise _refused("a value that is not compared with ==", self.text)
        self.at += 1
        return ("equals", left, self.value())

    def value(self) -> tuple[str, str]:
        kind, text = self.take()
        if kind == "string":
            return ("string", text[1:-1].replace("''", "'"))
        if kind == "number":
            raise _refused("a non-string literal", self.text)
        if kind == "name":
            return self.reference(text)
        raise _refused(f"the operator {text!r}", self.text)

    def reference(self, name: str) -> tuple[str, str]:
        following = self.peek()
        if following is not None and following[1] == "(":
            raise _refused(f"a call to {name}()", self.text)
        if following is not None and following[1] == "[":
            raise _refused("index access ([ ])", self.text)
        if name in _NON_STRING_LITERALS:
            raise _refused("a non-string literal", self.text)
        parts = name.split(".")
        if parts[0] != "matrix":
            raise _refused(f"the {parts[0]} context ({name})", self.text)
        if len(parts) == 1:
            raise _refused("a matrix reference that is not matrix.<key>", self.text)
        if len(parts) > 2:
            raise _refused(f"a nested matrix property ({name})", self.text)
        return ("matrix", parts[1])


def _kind(value: Any) -> str:
    """The type GitHub's expressions give a value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "object"


_JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def _as_number(value: Any) -> float:
    """A value as GitHub coerces it to a number when the types of an == differ: null is 0,
    a boolean is 1 or 0, a string is the number it spells (0 when empty), anything else is
    NaN."""
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        if value == "":
            return 0.0
        if _JSON_NUMBER.fullmatch(value):
            return float(value)
    return math.nan


def _loosely_equal(left: Any, right: Any) -> bool:
    """GitHub's ==: strings compare without regard to case, values of one type compare as
    themselves (an array or object only equals itself), and values of two types compare as
    numbers, where NaN equals nothing."""
    left_kind, right_kind = _kind(left), _kind(right)
    if left_kind != right_kind:
        return _as_number(left) == _as_number(right)
    if left_kind == "string":
        return left.lower() == right.lower()
    if left_kind == "object":
        return left is right
    return bool(left == right)


def _operand(node: tuple[Any, ...], cell: Mapping[str, Any]) -> Any:
    return node[1] if node[0] == "string" else cell.get(node[1])


def _evaluate(node: tuple[Any, ...], cell: Mapping[str, Any]) -> bool:
    tag = node[0]
    if tag == "cancelled":
        return True
    if tag == "and":
        return all(_evaluate(child, cell) for child in node[1])
    if tag == "or":
        return any(_evaluate(child, cell) for child in node[1])
    return _loosely_equal(_operand(node[1], cell), _operand(node[2], cell))


def evaluate_condition(expression: str, cell: Mapping[str, Any]) -> bool:
    """Whether the condition ``expression`` holds in the leg ``cell``.

    A key the cell does not carry is null, as in GitHub. A shape outside the grammar above
    raises UnsupportedExpression naming it, whatever the cell holds and whichever operand
    would have decided the answer.
    """
    if not isinstance(expression, str):
        raise UnsupportedExpression(
            "a condition that is not a string", repr(expression), "condition"
        )
    wrapped = _WRAPPED.match(expression)
    text = (wrapped.group("body") if wrapped else expression).strip()
    return _evaluate(_ConditionParser(text).parse(), cell)


def step_runs(step: Mapping[str, Any], cell: Mapping[str, Any]) -> bool:
    """Whether a step runs in the leg ``cell``. A step with no ``if:`` always does: its
    default is success(), which holds in a run that has not failed or been cancelled."""
    condition = step.get("if")
    if condition is None:
        return True
    return evaluate_condition(condition, cell)


# -- Runner labels ------------------------------------------------------------------


@dataclass(frozen=True)
class RunnerLabel:
    """What a ``runs-on`` label is: its OS family ("linux", "macos" or "windows"), its
    architecture ("x86_64" or "arm64") and the image version the label names, or None when
    it names none (``-latest``, ``ubuntu-slim``)."""

    label: str
    os_family: str
    architecture: str
    image_version: str | None


#: The labels the workflows name, each as GitHub's runner reference lists it for a public
#: repository:
#: https://docs.github.com/en/actions/reference/runners/github-hosted-runners
#: A label joins the table, with its row read from that page, when a workflow first names
#: it; check_runner_labels fails on one that is not here.
RUNNER_LABELS: dict[str, RunnerLabel] = {
    row.label: row
    for row in (
        RunnerLabel("ubuntu-latest", "linux", "x86_64", None),
        RunnerLabel("ubuntu-24.04", "linux", "x86_64", "24.04"),
        RunnerLabel("ubuntu-24.04-arm", "linux", "arm64", "24.04"),
        RunnerLabel("ubuntu-slim", "linux", "x86_64", None),
        RunnerLabel("macos-latest", "macos", "arm64", None),
        RunnerLabel("macos-15", "macos", "arm64", "15"),
        RunnerLabel("windows-latest", "windows", "x86_64", None),
    )
}


def runner_label(label: str) -> RunnerLabel:
    """The RUNNER_LABELS row for ``label``."""
    try:
        return RUNNER_LABELS[label]
    except KeyError:
        raise UnknownRunnerLabel(
            f"runner label {label!r} is not in RUNNER_LABELS; add its row from "
            "GitHub's runner reference"
        ) from None


_RUNS_ON_MATRIX = re.compile(r"^\$\{\{ matrix\.([A-Za-z_][A-Za-z0-9_-]*) \}\}$")
_RUNS_ON_INPUT = re.compile(r"^\$\{\{ inputs\.([A-Za-z_][A-Za-z0-9_-]*) \}\}$")
#: ``(matrix.<axis> == '<value>' && matrix.os == '<os>') && '<label>' || matrix.os``: the
#: legs of one method on one image run on another label (the finch legs, on ubuntu-24.04).
_RUNS_ON_OVERRIDE = re.compile(
    r"^\$\{\{ \(matrix\.(?P<axis>[A-Za-z_][A-Za-z0-9_-]*) == '(?P<value>[^']+)' && "
    r"matrix\.os == '(?P<os>[^']+)'\) && '(?P<label>[^']+)' \|\| matrix\.os \}\}$"
)


def _declared_runs_on(job: Mapping[str, Any]) -> str | None:
    declared = job.get("runs-on")
    if declared is None:
        return None
    if not isinstance(declared, str):
        raise UnsupportedExpression(
            "a runs-on that is not a string", repr(declared), "runs-on"
        )
    return declared


def _declared_input(
    workflow: Mapping[str, Any] | None, name: str
) -> Mapping[str, Any] | None:
    """The ``workflow_call`` input ``name`` as ``workflow`` declares it, or None."""
    on = workflow.get("on") if workflow is not None else None
    call = on.get("workflow_call") if isinstance(on, Mapping) else None
    inputs = call.get("inputs") if isinstance(call, Mapping) else None
    declared = inputs.get(name) if isinstance(inputs, Mapping) else None
    return declared if isinstance(declared, Mapping) else None


def _only_called(workflow: Mapping[str, Any] | None) -> bool:
    """Whether ``workflow`` runs only when a workflow calls it: ``workflow_call`` is its
    one event.

    A workflow that runs on another event as well (a dispatch, a push, a schedule) also
    runs with no caller. In such a run ``inputs.<name>`` is a dispatch input, which this
    file does not read, or empty, so neither the default of a ``workflow_call`` input
    nor the label a call passes is what the run reads.
    """
    return workflow is not None and set(triggers(workflow)) == {"workflow_call"}


def _input_default(workflow: Mapping[str, Any] | None, name: str, text: str) -> str:
    """The string default of the ``workflow_call`` input ``name``.

    Refused for a workflow that runs on another event as well (_only_called): the
    default is the value of a call that leaves the input out, and a run of another
    event makes no call.
    """
    declared = _declared_input(workflow, name)
    if declared is not None and not _only_called(workflow):
        raise UnsupportedExpression(
            "a runs-on input in a workflow with an event besides workflow_call",
            text,
            "runs-on",
        )
    default = declared.get("default") if declared is not None else None
    if not isinstance(default, str):
        raise UnsupportedExpression(
            "a runs-on input with no string default", text, "runs-on"
        )
    return default


@dataclass(frozen=True)
class Call:
    """One job of a workflow of a repository that calls a reusable workflow of it.

    ``caller`` is the calling workflow as call_sites was given it, ``job`` is the job's
    id, and ``given`` is the job's ``with:`` as the workflow has it, None when it has
    none.
    """

    caller: str
    job: str
    given: Any


@dataclass(frozen=True)
class CallSites:
    """The calls a repository makes to the reusable workflow ``uses``, in the order
    call_sites lists them. A workflow that nothing calls has none."""

    uses: str
    calls: tuple[Call, ...]


def call_sites(workflows: Mapping[str, Mapping[str, Any]]) -> dict[str, CallSites]:
    """The calls that the jobs of ``workflows`` make to each of them.

    ``workflows`` holds the workflows of one repository, each under the text a ``uses:``
    calls it with (``./.github/workflows/x.yml``), as load_workflow or parse_workflow
    reads it. A call is a job whose ``uses:`` starts with ``./`` and names one of them,
    once ``.``, ``..`` and doubled slashes are folded as a path is. Every workflow
    has an entry, with no calls when no job calls it. The calls come in the order of the
    callers' names, and of the jobs in each. A workflow with no jobs mapping, or a job
    that is not a mapping, raises a WorkflowError that names the workflow.
    """
    by_path = {posixpath.normpath(uses): uses for uses in workflows}
    found: dict[str, list[Call]] = {uses: [] for uses in workflows}
    for caller in sorted(workflows):
        jobs = workflows[caller].get("jobs")
        if not isinstance(jobs, Mapping):
            raise WorkflowError(f"{caller} has no jobs mapping")
        for job_id, job in jobs.items():
            if not isinstance(job, Mapping):
                raise WorkflowError(f"{caller}: job {job_id} is not a mapping")
            uses = job.get("uses")
            if not (isinstance(uses, str) and uses.startswith("./")):
                continue
            target = by_path.get(posixpath.normpath(uses))
            if target is not None:
                found[target].append(Call(caller, str(job_id), job.get("with")))
    return {uses: CallSites(uses, tuple(calls)) for uses, calls in found.items()}


def _label_comes_from_calls(workflow: Mapping[str, Any] | None, name: str) -> bool:
    """Whether a runs-on that reads the ``workflow_call`` input ``name`` has the label
    each call of ``workflow`` passes, and not a default.

    That holds for an input declared required, with no string default, in a workflow
    that runs only when it is called (_only_called). check_runner_labels then reads the
    label in each call (_labels_the_calls_pass), so the workflow read on its own names
    none.

    False for any other input, whose default is read. An input not declared required is
    "" when a call leaves it out, as GitHub's workflow syntax reference says of a string
    input with no default, so its runs-on can be empty and no call names a label for it:
    https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
    False too for a workflow that another event runs as well: that event's run has no
    caller, so no call's label is the one it reads, and _input_default refuses the
    input.
    """
    declared = _declared_input(workflow, name)
    return (
        declared is not None
        and declared.get("required") is True
        and not isinstance(declared.get("default"), str)
        and _only_called(workflow)
    )


def _labels_the_calls_pass(name: str, sites: CallSites) -> set[tuple[str, str]]:
    """The ``(where, label)`` pairs the calls in ``sites`` pass for the required input
    ``name``, one for each call, with ``where`` naming the call.

    A required input has no default to read, so a call that leaves it out is refused,
    naming the first that does. A label is read as _called_labels reads the one a caller
    passes: a plain string, never an expression. A workflow with no call in this
    repository has no pair and names no label: the repository publishes it to others,
    GitHub refuses a call there that leaves a required input out, and the label is the
    caller's, in a repository this file does not read.
    """
    named: set[tuple[str, str]] = set()
    for call in sites.calls:
        where = f"runs-on from {call.caller} job {call.job}"
        if not (isinstance(call.given, Mapping) and name in call.given):
            raise UnsupportedExpression(
                "a required runs-on input that a call leaves out",
                f"inputs.{name}, left out by {call.caller} job {call.job}",
                sites.uses,
            )
        value = call.given[name]
        if not isinstance(value, str):
            raise UnsupportedExpression(
                "a runner input that is not a string",
                repr(value),
                f"{where} with.{name}",
            )
        if "${{" in value:
            raise UnsupportedExpression(
                "a runner input given as an expression",
                value,
                f"{where} with.{name}",
            )
        named.add((where, value))
    return named


def _matrix_labels(job: Mapping[str, Any], key: str) -> set[str]:
    """Every label ``matrix.<key>`` gives the legs of ``job``.

    A matrix that names no ``key``, or a leg without one on any event, is refused: GitHub
    reads that leg's runs-on as empty, and a set with no label for it would pass the
    check of the table.
    """
    values = matrix_values(job, key)
    if not values:
        raise CiMatrixError(
            f"runs-on reads matrix.{key}, and the job's matrix names no {key}"
        )
    for event in EVENTS:
        for cell in cells(job, event):
            if key not in cell:
                raise CiMatrixError(
                    f"runs-on reads matrix.{key}, and on {event} the leg "
                    f"{dict(cell)!r} has no value for it"
                )
    return {str(value) for value in values}


def _runs_on_named(
    job: Mapping[str, Any],
    workflow: Mapping[str, Any] | None,
    sites: CallSites | None,
) -> set[tuple[str, str]]:
    """The ``(where, label)`` pairs the job's ``runs-on`` can name (the shapes
    runs_on_labels reads). ``where`` is "runs-on", or names the call whose label an
    input of ``workflow`` carries."""
    declared = _declared_runs_on(job)
    if declared is None:
        return set()
    if "${{" not in declared:
        return {("runs-on", declared)}
    by_key = _RUNS_ON_MATRIX.match(declared)
    if by_key:
        return {("runs-on", label) for label in _matrix_labels(job, by_key.group(1))}
    override = _RUNS_ON_OVERRIDE.match(declared)
    if override:
        axis = override.group("axis")
        if not matrix_values(job, axis):
            raise CiMatrixError(
                f"runs-on compares matrix.{axis}, and the job's matrix names no {axis}"
            )
        labels = _matrix_labels(job, "os") | {override.group("label")}
        return {("runs-on", label) for label in labels}
    from_input = _RUNS_ON_INPUT.match(declared)
    if from_input:
        name = from_input.group(1)
        if sites is not None and _label_comes_from_calls(workflow, name):
            return _labels_the_calls_pass(name, sites)
        return {("runs-on", _input_default(workflow, name, declared))}
    raise UnsupportedExpression("runs-on expression", declared, "runs-on")


def runs_on_labels(
    job: Mapping[str, Any],
    workflow: Mapping[str, Any] | None = None,
    sites: CallSites | None = None,
) -> set[str]:
    """Every label the job's ``runs-on`` can name, whichever leg runs.

    Read: a literal label, ``${{ matrix.<key> }}``, the override shape above, and
    ``${{ inputs.<name> }}``. That is the default of the ``workflow_call`` input of
    ``workflow``, or, when the input is declared required with no default and the
    workflow runs only when it is called (_label_comes_from_calls), the label each call
    of ``workflow`` in ``sites`` passes (_labels_the_calls_pass). Without ``sites`` such
    an input is refused for having no default. A workflow that another event runs as
    well has neither: an input its runs-on reads is refused. A job that calls a reusable
    workflow names none: check_runner_labels reads what its ``with:`` passes. Anything
    else raises. So does a matrix key that the job's matrix does not name or that a leg
    lacks. The override needs the axis it compares to be named, and an ``os`` in every
    leg.
    """
    return {label for _, label in _runs_on_named(job, workflow, sites)}


def _leg_value(cell: Mapping[str, Any], key: str) -> str:
    if key not in cell:
        raise CiMatrixError(f"the leg has no value for matrix.{key}: {dict(cell)!r}")
    return str(cell[key])


def runs_on(
    job: Mapping[str, Any],
    cell: Mapping[str, Any],
    workflow: Mapping[str, Any] | None = None,
) -> str:
    """The label the leg ``cell`` of ``job`` runs on (the shapes runs_on_labels reads).

    The override compares as GitHub's == does (see _loosely_equal): a leg whose value
    differs from the override's text only in case is still overridden. A runs-on that
    reads an input with no string default is refused, required or not: the label of a
    leg is the caller's there, and this function does not hold the caller. So is one
    that reads an input of a workflow that another event runs as well (_input_default).
    """
    declared = _declared_runs_on(job)
    if declared is None:
        raise CiMatrixError("the job names no runner (it calls a reusable workflow)")
    if "${{" not in declared:
        return declared
    by_key = _RUNS_ON_MATRIX.match(declared)
    if by_key:
        return _leg_value(cell, by_key.group(1))
    override = _RUNS_ON_OVERRIDE.match(declared)
    if override:
        axis_matches = _loosely_equal(
            cell.get(override.group("axis")), override.group("value")
        )
        os_matches = _loosely_equal(cell.get("os"), override.group("os"))
        if axis_matches and os_matches:
            return override.group("label")
        return _leg_value(cell, "os")
    from_input = _RUNS_ON_INPUT.match(declared)
    if from_input:
        return _input_default(workflow, from_input.group(1), declared)
    raise UnsupportedExpression("runs-on expression", declared, "runs-on")


def _runs_on_input_names(workflow: Mapping[str, Any]) -> set[str]:
    """The ``workflow_call`` inputs a job of ``workflow`` reads as its ``runs-on``.

    A runs-on in a shape this file does not read is refused here as runs_on_labels refuses
    it, so an input that reaches a runner through such a shape is never skipped. Whether the
    input has a default does not matter: the caller's value is the one that is read.
    """
    jobs = workflow.get("jobs")
    if not isinstance(jobs, Mapping):
        raise WorkflowError("the called workflow has no jobs mapping")
    names: set[str] = set()
    for job in jobs.values():
        declared = _declared_runs_on(job)
        if declared is None or "${{" not in declared:
            continue
        from_input = _RUNS_ON_INPUT.match(declared)
        if from_input:
            names.add(from_input.group(1))
        elif not (_RUNS_ON_MATRIX.match(declared) or _RUNS_ON_OVERRIDE.match(declared)):
            raise UnsupportedExpression("runs-on expression", declared, "runs-on")
    return names


def _called_labels(
    job_id: str, job: Mapping[str, Any], called: Mapping[str, Mapping[str, Any]]
) -> set[tuple[str, str]]:
    """The ``(where, label)`` pairs ``job`` passes in ``with:`` to the ``runs-on`` of the
    reusable workflow it calls.

    Only an input the called workflow feeds to a runs-on is a label. An input ``job`` leaves
    out names none here. The called workflow's own default is read with that workflow,
    and an input it requires with no default is held to every call in the check of that
    workflow (_labels_the_calls_pass), which refuses a call that leaves it out.
    """
    uses = job.get("uses")
    given = job.get("with")
    if not isinstance(uses, str) or not given:
        return set()
    where = f"job {job_id}"
    if not isinstance(given, Mapping):
        raise UnsupportedExpression("a with: that is not a mapping", repr(given), where)
    callee = called.get(uses)
    if callee is None:
        raise UnsupportedExpression(
            "a call that passes inputs to a reusable workflow that was not given",
            uses,
            where,
        )
    named: set[tuple[str, str]] = set()
    for name in sorted(_runs_on_input_names(callee) & set(given)):
        value = given[name]
        if not isinstance(value, str):
            raise UnsupportedExpression(
                "a runner input that is not a string",
                repr(value),
                f"{where} with.{name}",
            )
        if "${{" in value:
            raise UnsupportedExpression(
                "a runner input given as an expression", value, f"{where} with.{name}"
            )
        named.add((f"with {name}", value))
    return named


def check_runner_labels(
    workflow: Mapping[str, Any],
    called: Mapping[str, Mapping[str, Any]] | None = None,
    sites: CallSites | None = None,
) -> set[str]:
    """Fail on a runner label ``workflow`` names that RUNNER_LABELS does not list.

    Every job's runs-on labels and every value of its matrix ``os`` are checked, whether or
    not a leg runs them. So is every label a job passes in ``with:`` to an input that the
    reusable workflow it calls feeds to a runs-on. ``called`` holds the workflows the jobs
    call, by the ``uses:`` text that names them, each read by load_workflow or
    parse_workflow. A job that passes inputs to a workflow ``called`` does not hold is
    refused, because which of them reach a runner cannot be told; a ``with:`` value that is
    not a plain string is refused too.

    ``sites`` holds the calls the repository makes to ``workflow`` itself (call_sites). A
    runs-on that reads an input ``workflow`` declares required, with no default, gets the
    label each call passes, in a workflow whose one event is workflow_call: the check
    reads each of those labels, as a plain string, and names the call of one the table
    does not list. ``workflow`` is accepted when every call passes the input, and
    refused, naming the first call that does not, when one leaves it out. With no call
    in the repository it is accepted with no label, as a workflow published to other
    repositories is: the label is the caller's. A workflow that another event runs as
    well has runs with no caller, so its input is refused whatever the calls pass.
    Without ``sites`` the calls are not known, and such an input is refused.

    Raises UnknownRunnerLabel naming each unknown label and its job, and otherwise returns
    the labels it checked, so a caller can see it read some.
    """
    jobs = workflow.get("jobs")
    if not isinstance(jobs, Mapping):
        raise WorkflowError("the workflow has no jobs mapping")
    checked: set[str] = set()
    unknown: list[str] = []
    for job_id, job in jobs.items():
        named = _runs_on_named(job, workflow, sites)
        named |= {("matrix os", str(value)) for value in matrix_values(job, "os")}
        named |= _called_labels(job_id, job, called or {})
        for where, label in sorted(named):
            checked.add(label)
            if label not in RUNNER_LABELS:
                unknown.append(f"{job_id} ({where}): {label}")
    if unknown:
        raise UnknownRunnerLabel(
            "runner labels that are not in RUNNER_LABELS (add each row from GitHub's "
            "runner reference): " + "; ".join(unknown)
        )
    return checked
