# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The fail-closed gate on where the results model is validated, and how.

Why this exists
---------------
A results file that another ASH version wrote can hold a support notice this version
cannot read: a later ASH adds a moment, a fact or a path kind, or retires one. A reader
that validates the file with no context refuses the whole of it for that one advisory
record. A reader that passes the context of ``warning_of_dropped_keys`` drops what it
cannot read and counts it in one warning. Which readers pass it used to be settled by
looking for the validation calls, ``from_json``, ``model_validate`` and
``model_validate_json``, one at a time. The look missed five readers, and a sixth that
validates by calling the model with the file's mapping, ``AshAggregatedResults(**raw)``,
which no search for those names finds. This gate is the look, run on every change.

One AST pass over ``automated_security_helper/`` finds every validation of the results
model: a call of ``from_json``, ``model_validate``, ``model_validate_json``,
``model_validate_strings`` or ``load_model`` on ``AshAggregatedResults`` (by the name the
module binds it to, by an alias, by a module-qualified name, or as ``cls`` inside the
class), and a call of the class with a ``**`` mapping. Each is a read, and each read is
in a listed scope (a function, or a method with its class) that says how it reads:

* ``tolerant``: it passes the context a ``with warning_of_dropped_keys(...) as context:``
  block made (``load_model`` is such a read by its own definition);
* ``strict by definition``: the model's own ``from_json``, for code that builds the
  model from text it made;
* ``strict, written here``: it reads a file this process wrote moments ago, so no other
  version's notice can be in it;
* ``known gap``: it reads a file another run wrote and passes no context. Each gap is
  named by its site, and it leaves the list by being made tolerant.

Fail-closed in both directions. A read in an unlisted scope fails, naming the file and
line. A listed scope whose reads are not the kind it is listed as fails: a tolerant one
that passes no context, and a strict one that now passes it (list it as tolerant). A
listed scope with no read fails too, because a stale list is also drift. And the scanner
is proven live by planted sources, each form of read that must be found and each source
that must not be, so a dead scanner reads red, never green.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "automated_security_helper"

#: The class whose validation this gate lists.
MODEL = "AshAggregatedResults"

#: The calls on the model that turn text or a mapping into a model. ``load_model`` reads a
#: path and reads it as ``ash report`` does.
VALIDATING = frozenset(
    {
        "from_json",
        "model_validate",
        "model_validate_json",
        "model_validate_strings",
        "load_model",
    }
)

TOLERANT = "tolerant"
STRICT_BY_DEFINITION = "strict by definition"
WRITTEN_HERE = "strict, written here"
KNOWN_GAP = "known gap"


@dataclass(frozen=True)
class Listed:
    """How one scope reads the results model: the kind, how many reads, and why."""

    kind: str
    reads: int
    why: str


#: Every scope that validates the results model, keyed ``<file>::<scope>``.
LISTED = {
    "automated_security_helper/cli/inspect/inspect_findings_app.py::findings_command": Listed(
        TOLERANT, 1, "ash inspect findings reads the file through load_model"
    ),
    "automated_security_helper/cli/mcp_tools.py::_read_results_file": Listed(
        TOLERANT,
        1,
        "explain_finding, diff_scan_results and suggest_suppression read through it",
    ),
    "automated_security_helper/cli/merge.py::load_shard_results": Listed(
        TOLERANT, 1, "ash merge reads each shard's results"
    ),
    "automated_security_helper/cli/report.py::report_command": Listed(
        TOLERANT, 1, "ash report reads the results it reports on"
    ),
    "automated_security_helper/core/orchestrator.py::ASHScanOrchestrator._build_engine": Listed(
        TOLERANT, 1, "--use-existing: the first read, when the scan is initialized"
    ),
    "automated_security_helper/core/orchestrator.py::ASHScanOrchestrator._execute_scan": Listed(
        TOLERANT, 1, "--use-existing: the reload, when the scan executes"
    ),
    "automated_security_helper/core/resource_management/scan_tracking.py::_results_model_of": Listed(
        TOLERANT,
        1,
        "the coverage of a scan: the MCP scan registry and the progress view",
    ),
    "automated_security_helper/core/resource_management/scan_tracking.py::get_scan_results": Listed(
        TOLERANT, 1, "the results of a scan, for the MCP tools"
    ),
    "automated_security_helper/interactions/run_ash_scan.py::_read_back_inner_results": Listed(
        KNOWN_GAP,
        1,
        "the results of a container or nix run's inner ASH, which can be another "
        "version than the one reading them",
    ),
    "automated_security_helper/models/asharp_model.py::AshAggregatedResults.from_json": Listed(
        STRICT_BY_DEFINITION,
        2,
        "the model's own strict reader, for text a caller made; no code of the "
        "package calls it",
    ),
    "automated_security_helper/models/asharp_model.py::AshAggregatedResults.load_model": Listed(
        TOLERANT, 2, "reads a path as ash report does: the helper the readers call"
    ),
    "automated_security_helper/utils/scan_results_file.py::parse_full_scan_results": Listed(
        KNOWN_GAP,
        1,
        "the baseline, ash diff and ash trend, which read results of past runs, often "
        "of another version",
    ),
    "automated_security_helper/workspace/execution.py::_remask_results_file": Listed(
        WRITTEN_HERE, 1, "the results file this run wrote moments ago, masked again"
    ),
    "automated_security_helper/workspace/reporting.py::_load_workspace_model": Listed(
        WRITTEN_HERE, 1, "the unified file the workspace aggregation just wrote"
    ),
}

#: The reads that are known gaps. Naming them here as well keeps a third from being added
#: with the list's other edits: it needs this test changed too.
KNOWN_GAPS = frozenset(
    {
        "automated_security_helper/interactions/run_ash_scan.py::_read_back_inner_results",
        "automated_security_helper/utils/scan_results_file.py::parse_full_scan_results",
    }
)


@dataclass(frozen=True)
class Read:
    """One validation of the results model found in a source."""

    scope: str
    line: int
    call: str
    tolerant: bool


def _opens_the_dropping_context(expression: ast.expr) -> bool:
    """Whether ``expression`` is a call of ``warning_of_dropped_keys``."""
    if not isinstance(expression, ast.Call):
        return False
    function = expression.func
    if isinstance(function, ast.Name):
        return function.id == "warning_of_dropped_keys"
    return isinstance(function, ast.Attribute) and (
        function.attr == "warning_of_dropped_keys"
    )


def _names_of_the_model(tree: ast.AST) -> set[str]:
    """The names a module binds the model to: its own name, an import alias, an assignment."""
    names = {MODEL}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(
                alias.asname
                for alias in node.names
                if alias.name == MODEL and alias.asname
            )
        elif (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Name)
            and node.value.id in names
        ):
            names.update(
                target.id for target in node.targets if isinstance(target, ast.Name)
            )
    return names


class _Reads(ast.NodeVisitor):
    def __init__(self, names: set[str]) -> None:
        self.reads: list[Read] = []
        self._names = names
        self._scopes: list[str] = []
        self._classes: list[str] = []
        self._contexts: list[set[str]] = []

    def _enter(self, node: ast.AST, name: str) -> None:
        self._scopes.append(name)
        self.generic_visit(node)
        self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter(node, node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter(node, node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._classes.append(node.name)
        self._enter(node, node.name)
        self._classes.pop()

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        """Visit a ``with`` block, with the names its dropping contexts are bound to."""
        bound: set[str] = set()
        for item in node.items:
            self.visit(item)
            if _opens_the_dropping_context(item.context_expr) and isinstance(
                item.optional_vars, ast.Name
            ):
                bound.add(item.optional_vars.id)
        self._contexts.append(bound)
        for statement in node.body:
            self.visit(statement)
        self._contexts.pop()

    def visit_With(self, node: ast.With) -> None:
        self._visit_with(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_with(node)

    def _is_the_model(self, expression: ast.expr) -> bool:
        if isinstance(expression, ast.Name):
            return expression.id in self._names or (
                expression.id == "cls" and self._classes[-1:] == [MODEL]
            )
        return isinstance(expression, ast.Attribute) and expression.attr == MODEL

    def _passes_the_context(self, call: ast.Call) -> bool:
        bound = set().union(*self._contexts)
        return any(
            keyword.arg == "context"
            and isinstance(keyword.value, ast.Name)
            and keyword.value.id in bound
            for keyword in call.keywords
        )

    def _record(self, node: ast.Call, call: str, tolerant: bool) -> None:
        scope = ".".join(self._scopes) or "<module>"
        self.reads.append(Read(scope, node.lineno, call, tolerant))

    def visit_Call(self, node: ast.Call) -> None:
        function = node.func
        if (
            isinstance(function, ast.Attribute)
            and function.attr in VALIDATING
            and self._is_the_model(function.value)
        ):
            self._record(
                node,
                function.attr,
                function.attr == "load_model" or self._passes_the_context(node),
            )
        elif self._is_the_model(function) and any(
            keyword.arg is None for keyword in node.keywords
        ):
            # The constructor validates the mapping it is given, and takes no context.
            self._record(node, "constructor", False)
        self.generic_visit(node)


def reads_in(source: str) -> list[Read]:
    """Every validation of the results model in ``source``."""
    tree = ast.parse(source)
    visitor = _Reads(_names_of_the_model(tree))
    visitor.visit(tree)
    return visitor.reads


def _package_files() -> list[Path]:
    files = sorted((REPO_ROOT / PACKAGE).rglob("*.py"))
    assert len(files) > 100, "the package tree went missing from the scan"
    return files


def _reads_by_scope() -> dict[str, list[Read]]:
    found: dict[str, list[Read]] = {}
    for path in _package_files():
        relative = path.relative_to(REPO_ROOT).as_posix()
        for read in reads_in(path.read_text(encoding="utf-8")):
            found.setdefault(f"{relative}::{read.scope}", []).append(read)
    return found


def _where(reads: list[Read]) -> str:
    return ", ".join(f"line {read.line} ({read.call})" for read in reads)


def test_every_validation_of_the_results_model_is_a_listed_read_of_its_kind() -> None:
    found = _reads_by_scope()
    offenders: list[str] = []
    for site, reads in sorted(found.items()):
        listed = LISTED.get(site)
        if listed is None:
            offenders.append(
                f"{site}: validates the results model and is not listed: "
                f"{_where(reads)}"
            )
            continue
        if len(reads) != listed.reads:
            offenders.append(
                f"{site}: {len(reads)} read(s) where the list says {listed.reads}: "
                f"{_where(reads)}"
            )
        passing = [read.tolerant for read in reads]
        if listed.kind == TOLERANT and not all(passing):
            offenders.append(
                f"{site}: listed as tolerant, and a read passes no context of "
                f"warning_of_dropped_keys: {_where(reads)}"
            )
        if listed.kind != TOLERANT and any(passing):
            offenders.append(
                f"{site}: listed as '{listed.kind}', and it now passes the context: "
                f"list it as tolerant: {_where(reads)}"
            )
    offenders.extend(
        f"{site}: listed, and it validates nothing; a stale list is also drift, "
        "remove it"
        for site in sorted(set(LISTED) - set(found))
    )
    assert not offenders, (
        "the results model is validated outside the listed reads, or a listed read is "
        "not what the list says. A reader of a file another run wrote passes the "
        "context of warning_of_dropped_keys (open `with warning_of_dropped_keys(path) "
        "as context:` and pass `context=context`), or reads through "
        "AshAggregatedResults.load_model; list it as tolerant. A file this process wrote "
        "moments ago may stay strict, and says so in LISTED.\n" + "\n".join(offenders)
    )


def test_the_known_gaps_are_the_two_readers_held_for_a_follow_up() -> None:
    gaps = {site for site, listed in LISTED.items() if listed.kind == KNOWN_GAP}
    assert gaps == KNOWN_GAPS, (
        "a known gap is a reader of a file another run wrote that refuses the whole "
        f"file for one notice; the two held for a follow-up are {sorted(KNOWN_GAPS)}, "
        f"and the list names {sorted(gaps)}"
    )


def test_every_listed_scope_names_a_file_of_the_package() -> None:
    missing = [
        site for site in LISTED if not (REPO_ROOT / site.split("::", 1)[0]).is_file()
    ]
    assert not missing, f"listed files that do not exist: {missing}"


# ---------------------------------------------------------------------------
# Planted controls: the scanner is proven live in both directions, so a zero from a
# dead scanner cannot read as a pass.
# ---------------------------------------------------------------------------

_IMPORT = (
    "from automated_security_helper.models.asharp_model import AshAggregatedResults\n"
)

_FROM_JSON = (
    _IMPORT
    + """
def read(path):
    return AshAggregatedResults.from_json(path.read_text())
"""
)

_VALIDATE_JSON_WITH_NO_CONTEXT = (
    _IMPORT
    + """
def read(text):
    return AshAggregatedResults.model_validate_json(text)
"""
)

_VALIDATE_A_MAPPING_WITH_NO_CONTEXT = (
    _IMPORT
    + """
def read(data):
    return AshAggregatedResults.model_validate(data)
"""
)

_VALIDATE_STRINGS = (
    _IMPORT
    + """
def read(data):
    return AshAggregatedResults.model_validate_strings(data)
"""
)

_CONSTRUCTOR_WITH_A_MAPPING = (
    _IMPORT
    + """
def read(raw):
    return AshAggregatedResults(**raw)
"""
)

_ALIASED = """
from automated_security_helper.models.asharp_model import AshAggregatedResults as Results

def read(data):
    return Results.model_validate(data)
"""

_ASSIGNED_ALIAS = (
    _IMPORT
    + """
Model = AshAggregatedResults

def read(data):
    return Model.model_validate(data)
"""
)

_MODULE_QUALIFIED = """
from automated_security_helper.models import asharp_model

def read(text):
    return asharp_model.AshAggregatedResults.model_validate_json(text)
"""

_INSIDE_THE_CLASS = """
class AshAggregatedResults:
    @classmethod
    def from_text(cls, text):
        return cls.model_validate_json(text)
"""

_A_CONTEXT_THAT_DROPS_NOTHING = (
    _IMPORT
    + """
def read(text):
    return AshAggregatedResults.model_validate_json(text, context={})
"""
)

_A_CONTEXT_FROM_A_BLOCK_THAT_HAS_ENDED = (
    _IMPORT
    + """
def read(path, text):
    with warning_of_dropped_keys(path) as context:
        pass
    return AshAggregatedResults.model_validate_json(text, context=context)
"""
)

_TOLERANT = (
    _IMPORT
    + """
def read(path, text):
    with warning_of_dropped_keys(path) as context:
        return AshAggregatedResults.model_validate_json(text, context=context)
"""
)

_TOLERANT_BESIDE_OTHER_ITEMS = (
    _IMPORT
    + """
def read(path):
    with (
        open(path, encoding="utf-8") as handle,
        warning_of_dropped_keys(path) as context,
    ):
        return AshAggregatedResults.model_validate_json(handle.read(), context=context)
"""
)

_TOLERANT_UNDER_OTHER_BLOCKS = (
    _IMPORT
    + """
def read(path):
    with open(path, encoding="utf-8") as handle:
        with warning_of_dropped_keys(path) as context:
            return AshAggregatedResults.model_validate(handle.read(), context=context)
"""
)

_LOAD_MODEL = (
    _IMPORT
    + """
def read(path):
    return AshAggregatedResults.load_model(path)
"""
)

_NOT_A_VALIDATION = (
    _IMPORT
    + """
from automated_security_helper.models.asharp_model import ReportMetadata
from automated_security_helper.schemas.sarif import SarifReport

class AshAggregatedResults:
    @classmethod
    def model_validate(cls, *args, **kwargs):
        return super().model_validate(*args, **kwargs)

class Other:
    @classmethod
    def from_json(cls, text):
        return cls.model_validate_json(text)

def build(config, raw):
    fresh = AshAggregatedResults()
    named = AshAggregatedResults(name="scan", ash_config=config)
    sarif = SarifReport.model_validate(raw)
    metadata = ReportMetadata.model_validate(raw)
    schema = AshAggregatedResults.model_json_schema()
    return fresh, named, sarif, metadata, schema
"""
)


def _kinds(source: str) -> list[tuple[str, str, bool]]:
    """``(scope, call, tolerant)`` of each read in ``source``, in order."""
    return [(read.scope, read.call, read.tolerant) for read in reads_in(source)]


@pytest.mark.parametrize(
    "source, call",
    [
        (_FROM_JSON, "from_json"),
        (_VALIDATE_JSON_WITH_NO_CONTEXT, "model_validate_json"),
        (_VALIDATE_A_MAPPING_WITH_NO_CONTEXT, "model_validate"),
        (_VALIDATE_STRINGS, "model_validate_strings"),
        (_CONSTRUCTOR_WITH_A_MAPPING, "constructor"),
        (_ALIASED, "model_validate"),
        (_ASSIGNED_ALIAS, "model_validate"),
        (_MODULE_QUALIFIED, "model_validate_json"),
        (_A_CONTEXT_THAT_DROPS_NOTHING, "model_validate_json"),
        (_A_CONTEXT_FROM_A_BLOCK_THAT_HAS_ENDED, "model_validate_json"),
    ],
    ids=[
        "from_json",
        "model_validate_json",
        "model_validate",
        "model_validate_strings",
        "the constructor with a mapping",
        "an import alias",
        "an assigned alias",
        "a module-qualified name",
        "a context that drops nothing",
        "a context from a block that has ended",
    ],
)
def test_a_planted_read_with_no_dropping_context_is_found_and_is_not_tolerant(
    source, call
):
    assert _kinds(source) == [("read", call, False)]


@pytest.mark.parametrize(
    "source, call",
    [
        (_TOLERANT, "model_validate_json"),
        (_TOLERANT_BESIDE_OTHER_ITEMS, "model_validate_json"),
        (_TOLERANT_UNDER_OTHER_BLOCKS, "model_validate"),
        (_LOAD_MODEL, "load_model"),
    ],
    ids=[
        "a context of its block",
        "a context beside other with-items",
        "a context under other blocks",
        "load_model",
    ],
)
def test_a_planted_tolerant_read_is_found_and_is_tolerant(source, call):
    assert _kinds(source) == [("read", call, True)]


def test_a_planted_read_inside_the_model_class_is_found_by_cls():
    assert _kinds(_INSIDE_THE_CLASS) == [
        ("AshAggregatedResults.from_text", "model_validate_json", False)
    ]


def test_planted_sources_that_do_not_validate_the_model_are_not_found():
    assert reads_in(_NOT_A_VALIDATION) == []
