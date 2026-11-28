"""The CI deploy-pattern matrices: CI systems, reusable workflows and CI recipes.

Three matrices built from the code and the docs the project already holds, so that a CI
system, a reusable workflow or a recipe added to ASH has a row the next time the
generator runs, and a fact the code no longer supports fails the run instead of staying
on a page. The collector reads files and runs no workflow.

* ``ci-systems``: one row for every member of ``CI_KINDS`` in the docs checks. The local
  runner and the events it emulates come from ``CI_RUNNERS`` and ``CI_EVENTS`` there.
  Whether the docs examples run comes from the docs checks' runner census
  (``ci_runner_census``) of the guide pages and every page a Docs CI Runners leg names:
  a pipeline on a runner's leg is run, and one its marker leaves to no runner is read by
  the static checks only. Whether ASH's own CI tests a runner is read from the Docs CI
  Runners workflow through the matrix reader (``_ci_matrix.py``): the legs it creates on
  pull requests. A kind with no local runner reads "static checks only": Azure Pipelines
  and the YAML Jenkins definition.
* ``reusable-workflows``: one row for every workflow under .github/workflows whose
  ``on:`` holds ``workflow_call``. Inputs and defaults are read with the docs checks'
  ``github_inputs_section``, the runner label is looked up in the matrix reader's
  ``RUNNER_LABELS``, and container mode reads "declared, not tested" until a caller in
  this repository passes it.
* ``ci-recipes``: one row for each CI kind whose guide page shows a complete pipeline,
  the first pipeline of that kind on the page that is not a fragment of another. Image,
  Python, extras, tools and runtimes come from the block through the docs checks' page
  and command parsers, and the scanner set from the install-route reader
  (``_install_routes.py``), whose scanner-set renderer is called here and not copied.
  Whether ASH's CI runs the pipeline is the census's answer for that block: one marked
  as run by no runner reads "documented, not run in ASH's CI", and one on a runner's leg
  is judged by the workflow's legs for its page.

What runs
---------
Which pipelines run is for the docs checks to say, and this file asks them.
``ci_runner_census`` puts each CI block on the legs of its kind's runners, finds that
its marker leaves it to no runner, or finds that its kind has no local runner. The
recipe's tested cell and the docs examples cell are read from that answer. This file
does not read a block's runner marker itself and keeps no copy of the census's rules.

The census is read over the guide pages and every page a leg of the Docs CI Runners
workflow names (``RunnerEvidence.legs``), because a runner runs the pipelines of those
pages and not only the ones on the guide page of its CI system. This file keeps no list
of pages: the workflow's legs say which pages the runners run. A recipe's cell reads
the census record of its own block, so a second page cannot move it.

Where a cell comes from
-----------------------
Every cell is derived from one of those readers, or is a hand fact held in ``FACTS`` as
(text, path, needle): the needle has to occur in the file, with runs of white space read
as one space, or the run fails and names the row the fact belongs to. A recipe's Python,
or a runtime its block does not install, can come from such a fact when the page states
it in prose. Nothing here widens the closed vocabulary of state phrases; counts and
named values are value cells with a pattern of their own.

Three readings this file takes, each visible in the rows
--------------------------------------------------------
* ASH installs the tools of its uv-run scanners itself, from PyPI, during the scan (the
  CI pages say so), so a host recipe names no install step for them. The install-route
  reader counts a scanner whose tool is not in the environment's tool list as missing,
  so this file adds the names of the uv-run scanners to the list it passes. The names
  come from the operational facets, not from a list kept here.
* A recipe is read as running on Linux x86-64, the platform the pinned downloads of
  every tool exist for. A CI system that runs it on arm64 may differ.
* ``ash-repo-docs`` is a ``workflow_call`` workflow that publishes this repository's
  documentation site. It is declared internal, with the sentence that says so, and has
  no row; a ``workflow_call`` workflow that is neither a row nor declared internal fails
  the run.

A limit: a caller that passes ``ash-mode`` through ``ash-args`` is not read, and a call
the matrix reader cannot evaluate (a job condition, an expression) reads "not measured".
"""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from _support_model import (
    DOCS,
    NAME,
    README,
    STATE,
    VALUE,
    CollectContext,
    Column,
    Matrix,
    ModelError,
    Row,
    SecondSource,
)

COLLECTOR_NAME = "deploy-ci"
SYSTEMS = "ci-systems"
WORKFLOWS = "reusable-workflows"
RECIPES = "ci-recipes"

#: The workflow whose legs run the documented pipelines, the job that holds the legs and
#: the event that gates a change: a pull request.
DOCS_RUNNERS_WORKFLOW = ".github/workflows/ash-docs-ci-runners.yml"
DOCS_RUNNERS_JOB = "legs"
GATING_EVENT = "pull_request"
WORKFLOWS_DIR = ".github/workflows"

#: A recipe is read on this platform (see the module docstring).
RECIPE_OS = "linux"
RECIPE_ARCH = "amd64"

CI_DIR = "docs/content/how-to/ci"
_OTHER_CI = f"{CI_DIR}/other-ci.md"
_GITHUB_PAGE = f"{CI_DIR}/github-actions.md"

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})

_ROW_KEY = re.compile(r"[a-z0-9][a-z0-9-]*")


# --- the data this module declares --------------------------------------------------


@dataclass(frozen=True)
class Cited:
    """A hand fact a cell or a note rests on, with the text that supports it.

    ``needle`` must occur in the file at ``path``, white space read as one space. A fact
    may also say which runtimes the environment it describes has, or what Python it
    states, for a recipe whose block does not name them.
    """

    text: str
    path: str
    needle: str
    runtimes: frozenset[str] = frozenset()
    python: str | None = None

    def __post_init__(self) -> None:
        parts = self.path.split("/")
        if not self.path or self.path.startswith("/") or ".." in parts or "" in parts:
            raise ModelError(
                f"cited fact {self.text!r}: {self.path!r} is not a repository-relative "
                "path with forward slashes and no '..'"
            )
        if not self.needle.strip():
            raise ModelError(f"cited fact {self.text!r} has an empty needle")
        object.__setattr__(self, "runtimes", frozenset(self.runtimes))


@dataclass(frozen=True)
class CiSystem:
    """How a CI kind is shown: its display name, its guide page, and whether that page
    holds a recipe row of this kind."""

    label: str
    guide: str
    recipe: bool


@dataclass(frozen=True)
class Registries:
    """What the docs checks declare about CI: the kinds, the local runner of each and the
    events a runner can be given."""

    kinds: frozenset[str]
    runners: Mapping[str, tuple[str, ...]]
    events: Mapping[str, tuple[str, ...]]


#: The display table: one row for each CI kind, declared once. A CI kind with no row
#: here, or a row for a name that is no CI kind, fails the run.
CI_SYSTEMS: dict[str, CiSystem] = {
    "github-actions": CiSystem("GitHub Actions", _GITHUB_PAGE, False),
    "gitlab-ci": CiSystem("GitLab CI/CD", f"{CI_DIR}/gitlab-ci.md", True),
    "jenkinsfile": CiSystem("Jenkins (Jenkinsfile)", _OTHER_CI, True),
    "jenkins": CiSystem("Jenkins (YAML definition)", _OTHER_CI, False),
    "buildspec": CiSystem("AWS CodeBuild", _OTHER_CI, True),
    "azure-pipelines": CiSystem("Azure Pipelines", _OTHER_CI, True),
    "circleci": CiSystem("CircleCI", _OTHER_CI, True),
}

#: The reusable workflows with a row: the file name without its extension, and the guide.
REUSABLE_WORKFLOWS: dict[str, str] = {
    "run-ash-security-scan": _GITHUB_PAGE,
    "upload-ash-sarif": _GITHUB_PAGE,
}

#: A ``workflow_call`` workflow that is not offered to other repositories, and the
#: sentence that says what it is for.
INTERNAL_WORKFLOWS: dict[str, Cited] = {
    "ash-repo-docs": Cited(
        "publishes this repository's documentation site, and a release calls it with "
        "the tag as its ref input",
        f"{WORKFLOWS_DIR}/ash-repo-docs.yml",
        "A release is published by calling this workflow with the tag as `ref`",
    ),
}

#: Hand facts by the row they support ("<matrix>/<row>"), or by the matrix alone.
FACTS: dict[str, tuple[Cited, ...]] = {
    SYSTEMS: (
        Cited(
            "The {workflow} workflow is path-filtered and is not a required check, so a "
            "pull request that changes none of the paths it lists does not run it.",
            DOCS_RUNNERS_WORKFLOW,
            "this path-filtered workflow is not a required check",
        ),
    ),
    f"{RECIPES}/jenkinsfile": (
        Cited(
            "the page asks for an agent with Python 3.11 or later, git, Node.js, npm "
            "and Ruby",
            _OTHER_CI,
            "Python 3.11 or later, git, Node.js, npm, and Ruby",
            runtimes=frozenset({"node", "npm", "ruby"}),
            python="3.11 or later",
        ),
    ),
    f"{RECIPES}/circleci": (
        Cited(
            "the image is CircleCI's Python image with Node.js added",
            _OTHER_CI,
            "CircleCI's Python image with Node.js added",
            runtimes=frozenset({"node", "npm"}),
        ),
    ),
    f"{WORKFLOWS}/run-ash-security-scan": (
        Cited(
            "GitHub's Ubuntu runners include Node.js and npm",
            _GITHUB_PAGE,
            "use the Node.js and npm that GitHub's Ubuntu runners include",
            runtimes=frozenset({"node", "npm"}),
        ),
    ),
}


def default_registries() -> Registries:
    """The CI kinds, runners and events the docs checks declare."""
    checks = _docs_checks()
    return Registries(
        kinds=frozenset(checks.CI_KINDS),
        runners={kind: tuple(names) for kind, names in checks.CI_RUNNERS.items()},
        events={kind: tuple(names) for kind, names in checks.CI_EVENTS.items()},
    )


# --- loading the sibling scripts ----------------------------------------------------


@contextlib.contextmanager
def _scripts_on_path() -> Iterator[None]:
    """Have scripts/ on ``sys.path`` while a sibling script loads, then leave it as found."""
    added = str(_SCRIPTS) not in sys.path
    if added:
        sys.path.insert(0, str(_SCRIPTS))
    try:
        yield
    finally:
        if added:
            with contextlib.suppress(ValueError):
                sys.path.remove(str(_SCRIPTS))


def _load(name: str, path: Path) -> Any:
    """``path`` loaded once under ``name``, registered before it runs."""
    module = sys.modules.get(name)
    if module is None:
        with _scripts_on_path():
            spec = importlib.util.spec_from_file_location(name, path)
            if spec is None or spec.loader is None:
                raise RuntimeError(f"cannot load {path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            try:
                spec.loader.exec_module(module)
            except BaseException:
                sys.modules.pop(name, None)
                raise
    return module


def _docs_checks() -> Any:
    return _load("_ash_docs_checks", _SCRIPTS / "docs_checks.py")


def _ci_matrix() -> Any:
    return _load("_ash_ci_matrix", _SCRIPTS / "_ci_matrix.py")


def _routes() -> Any:
    return _load("_ash_install_routes", _SCRIPTS / "_install_routes.py")


def _generator() -> Any:
    return _load("_ash_support_matrices", _SCRIPTS / "generate_support_matrices.py")


# --- cited facts --------------------------------------------------------------------


def _collapse(text: str) -> str:
    return " ".join(text.split())


def check_cited(facts: Mapping[str, Sequence[Cited]], root: Path) -> list[str]:
    """One line for each fact whose needle is gone or whose file cannot be read.

    Each line starts with the key of the row (or matrix) the fact supports, then a colon.
    """
    failures: list[str] = []
    texts: dict[str, str | None] = {}
    for key in sorted(facts):
        for fact in facts[key]:
            if fact.path not in texts:
                try:
                    texts[fact.path] = _collapse(
                        (Path(root) / fact.path).read_text(encoding="utf-8")
                    )
                except OSError:
                    texts[fact.path] = None
            text = texts[fact.path]
            if text is None:
                failures.append(
                    f"{key}: the file {fact.path}, cited for {fact.text!r}, cannot be read"
                )
            elif _collapse(fact.needle) not in text:
                failures.append(
                    f"{key}: {fact.path} no longer holds {fact.needle!r}, which "
                    f"supports {fact.text!r}"
                )
    return failures


# --- the Docs CI Runners legs, read through the matrix reader ----------------------


@dataclass(frozen=True)
class RunnerEvidence:
    """What ASH's CI runs for the documented pipelines: the workflow, the event that
    gates a change, whether a path filter narrows it, and its legs as (runner, page)."""

    workflow: str
    event: str
    path_filtered: bool
    legs: frozenset[tuple[str, str]]


def read_runner_evidence(root: Path) -> RunnerEvidence:
    """The Docs CI Runners legs on pull requests, read with the matrix reader."""
    ci = _ci_matrix()
    path = Path(root) / DOCS_RUNNERS_WORKFLOW
    try:
        workflow = ci.load_workflow(path)
        triggers = ci.triggers(workflow)
        trigger = triggers.get(GATING_EVENT)
        if trigger is None:
            events = ", ".join(sorted(triggers)) or "no event"
            raise ModelError(
                f"{DOCS_RUNNERS_WORKFLOW} does not run on {GATING_EVENT} (it runs on "
                f"{events}), so its legs say nothing about what a pull request gets"
            )
        job = workflow["jobs"].get(DOCS_RUNNERS_JOB)
        if not isinstance(job, Mapping):
            raise ModelError(
                f"{DOCS_RUNNERS_WORKFLOW} has no job {DOCS_RUNNERS_JOB!r}, the one "
                "whose matrix has a leg for each local runner"
            )
        ci.check_runner_labels(workflow)
        legs: set[tuple[str, str]] = set()
        for cell in ci.cells(job, GATING_EVENT):
            runner, page = cell.get("runner"), cell.get("page")
            if not isinstance(runner, str) or not isinstance(page, str):
                raise ModelError(
                    f"a leg of {DOCS_RUNNERS_WORKFLOW} names no runner or no page: "
                    f"{dict(cell)!r}"
                )
            legs.add((runner, page))
    except OSError as error:
        raise ModelError(f"{DOCS_RUNNERS_WORKFLOW} cannot be read: {error}") from error
    except ci.CiMatrixError as error:
        raise ModelError(f"{DOCS_RUNNERS_WORKFLOW}: {error}") from error
    name = workflow.get("name")
    return RunnerEvidence(
        workflow=name if isinstance(name, str) and name.strip() else path.stem,
        event=GATING_EVENT,
        path_filtered=trigger.path_filtered,
        legs=frozenset(legs),
    )


def tested_cell(
    runners: Sequence[str], evidence: RunnerEvidence, page: str | None = None
) -> str:
    """The "Tested in CI" cell for a kind (or, with ``page``, a recipe on that page).

    "tested on <event> in <workflow>" when the workflow has a leg for every runner of the
    kind (on that page, for a recipe), "declared, not tested" when a runner has none, and
    "not tested" for a kind with no runner.
    """
    if not runners:
        return "not tested"
    for runner in runners:
        if not any(
            leg_runner == runner and (page is None or leg_page == page)
            for leg_runner, leg_page in evidence.legs
        ):
            return "declared, not tested"
    cell = f"tested on {evidence.event} in {evidence.workflow}"
    return f"{cell}, path-filtered" if evidence.path_filtered else cell


# --- what the runner census says runs -------------------------------------------------

#: How the census classes a CI block: on the legs of its kind's runners, left to no
#: runner by its marker, or of a kind with no local runner.
RUNS = "runs"
NOT_RUN = "not run"
STATIC_ONLY = "static only"
#: The tested cell of a pipeline a page shows and no runner runs.
NOT_RUN_CELL = "documented, not run in ASH's CI"


@dataclass(frozen=True)
class BlockRun:
    """How the census classes one CI block, and the runners whose legs run it."""

    kind: str
    state: str
    runners: tuple[str, ...]


@dataclass(frozen=True)
class DocsRuns:
    """The docs checks' runner census of the pages it was read over: one record for each
    CI block, by its page and its fence line."""

    blocks: Mapping[tuple[str, int], BlockRun]

    def of_block(self, page: str, line: int) -> BlockRun:
        """The census's record of the CI block fenced at ``line`` of ``page``."""
        found = self.blocks.get((page, line))
        if found is None:
            raise ModelError(
                f"the runner census holds no CI block at {page}:{line}, so what runs it "
                "is unknown"
            )
        return found

    def of_kind(self, kind: str) -> str | None:
        """RUNS when a block of the kind is on a runner's leg, else NOT_RUN when a block
        of the kind is left to no runner, else None."""
        states = {block.state for block in self.blocks.values() if block.kind == kind}
        if RUNS in states:
            return RUNS
        return NOT_RUN if NOT_RUN in states else None


def read_docs_runs(pages: Sequence[Any]) -> DocsRuns:
    """The docs checks' runner census of ``pages``, as one record for each CI block."""
    census = _docs_checks().ci_runner_census(list(pages))
    blocks: dict[tuple[str, int], BlockRun] = {}
    for (runner, page), entries in census.legs.items():
        for entry in entries:
            known = blocks.get((page, entry.line))
            runners = (*known.runners, runner) if known is not None else (runner,)
            blocks[(page, entry.line)] = BlockRun(entry.kind, RUNS, runners)
    for state, entries in (
        (NOT_RUN, census.runner_none),
        (STATIC_ONLY, census.static_only),
    ):
        for entry in entries:
            blocks[(entry.page, entry.line)] = BlockRun(entry.kind, state, ())
    return DocsRuns(blocks)


def recipe_tested_cell(run: BlockRun, evidence: RunnerEvidence, page: str) -> str:
    """The "Tested in CI" cell of a recipe, from how the census classes its pipeline.

    A pipeline no runner runs reads "documented, not run in ASH's CI". Otherwise the
    runners whose legs run it are judged by the workflow's legs for ``page``
    (``tested_cell``), and a pipeline of a kind with no local runner reads "not tested".
    """
    if run.state == NOT_RUN:
        return NOT_RUN_CELL
    return tested_cell(run.runners, evidence, page=page)


# --- cell forms ---------------------------------------------------------------------

_OS_WORDS = {"linux": "Linux", "macos": "macOS", "windows": "Windows"}
_ARCH_WORDS = {"x86_64": "x86-64", "arm64": "arm64"}
#: The ASH platform words for the matrix reader's.
_ASH_OS = {"linux": "linux", "macos": "darwin", "windows": "windows"}
_ASH_ARCH = {"x86_64": "amd64", "arm64": "arm64"}


def runner_cell(label: str, row: Any) -> str:
    """A runner label with what it is: "`ubuntu-latest`: GitHub's current image, Linux
    x86-64". A ``-latest`` label is GitHub's current image, a numbered one names its image.

    ``row`` is the label's ``RUNNER_LABELS`` row (os_family, architecture, image_version).
    """
    if label.endswith("-latest"):
        image = "GitHub's current image"
    elif row.image_version:
        image = f"image {row.image_version}"
    else:
        image = "image set by the label"
    try:
        system = f"{_OS_WORDS[row.os_family]} {_ARCH_WORDS[row.architecture]}"
    except KeyError as error:
        raise ModelError(
            f"runner label {label!r}: no words for {row.os_family}/{row.architecture}"
        ) from error
    return f"`{label}`: {image}, {system}"


def _code_list(items: Sequence[str], none: str = "none") -> str:
    return ", ".join(f"`{item}`" for item in items) if items else none


_NAMES = r"`[a-z0-9][a-z0-9-]*`(?:, `[a-z0-9][a-z0-9-]*`)*"
_EVENT_NAMES = r"`[a-z][a-z_]*`(?:, `[a-z][a-z_]*`)*"
_SCANNER_ITEM = r"`[a-z0-9][a-z0-9-]*`(?: \([^()`|<>]*\))?"
_SCANNER_LIST = rf"{_SCANNER_ITEM}(?:, {_SCANNER_ITEM})*"
_SCANNER_SET = r"all built-in|[0-9]+ of [0-9]+ built-in|runs no scan"
_VERSIONS = r"`[0-9][0-9.]*`(?:, `[0-9][0-9.]*`)*"


@dataclass(frozen=True)
class ScannerCells:
    """The install-route reader's answer for one environment, as its renderer words it:
    the count, the built-in names (a missing one with its reason) and the alpha names."""

    count: str
    builtin: tuple[str, ...]
    alpha: tuple[str, ...]


NO_SCAN = ScannerCells("runs no scan", (), ())


def _scanner_cells(cells: ScannerCells) -> dict[str, str]:
    if cells is NO_SCAN:
        return {
            "scanner_set": NO_SCAN.count,
            "builtin": NO_SCAN.count,
            "alpha": NO_SCAN.count,
        }
    return {
        "scanner_set": cells.count,
        "builtin": ", ".join(cells.builtin),
        "alpha": ", ".join(cells.alpha) if cells.alpha else "none",
    }


# --- notes --------------------------------------------------------------------------


def _used(matrix_rows: Sequence[Row], key: str) -> set[str]:
    """The phrases a state column uses, with every "tested on ..." read as one."""
    return {
        "tested on <event>"
        if row.cells[key].startswith("tested on ")
        else row.cells[key]
        for row in matrix_rows
    }


def _notes(
    used: set[str], table: Mapping[str, str], extra: Sequence[str]
) -> tuple[str, ...]:
    """One sentence for each phrase of ``table`` the rows use, in the table's order, then
    ``extra``. A phrase a row uses with no sentence in ``table`` is refused."""
    unexplained = sorted(used - set(table))
    if unexplained:
        raise ModelError(f"the notes do not explain {unexplained}; add a sentence each")
    return (
        *(f"`{phrase}`: {text}" for phrase, text in table.items() if phrase in used),
        *extra,
    )


_SYSTEM_PHRASES = {
    "tested on <event>": (
        "the workflow has a leg on that event for every local runner of the CI system, "
        "so a change that reaches the workflow runs the documented pipelines."
    ),
    "declared, not tested": (
        "the docs checks name a local runner for the CI system, and the workflow has no "
        "leg for it on a pull request."
    ),
    NOT_RUN_CELL: (
        "every pipeline of the CI system on the guide page and on the pages the Docs CI "
        "Runners workflow runs is marked as run by no runner, so only the static checks "
        "read them and nothing in ASH's CI runs them."
    ),
    "not tested": (
        "the CI system has no local runner, so nothing in ASH's CI runs its pipelines."
    ),
}

_RECIPE_PHRASES = {
    **_SYSTEM_PHRASES,
    "tested on <event>": (
        "the workflow has a leg on that event for every local runner of the CI system "
        "on this recipe's page."
    ),
    NOT_RUN_CELL: (
        "the recipe's pipeline is marked as run by no runner, so only the static checks "
        "read it and nothing in ASH's CI runs it."
    ),
}

_WORKFLOW_PHRASES = {
    "yes": "the input exists and is true when the caller sets none.",
    "off by default": "the input exists and is false when the caller sets none.",
    "tested on <event>": (
        "a workflow of this repository passes container to the workflow, on the events "
        "that workflow runs on."
    ),
    "declared, not tested": (
        "the workflow takes the input, and no workflow of this repository passes it "
        "container."
    ),
    "not measured": (
        "a workflow of this repository passes the input in a form the reader cannot "
        "evaluate, a job condition or an expression."
    ),
    "not declared": "the workflow has no such input.",
}


# --- CI systems ---------------------------------------------------------------------


def _check_kinds(registries: Registries, display: Mapping[str, CiSystem]) -> None:
    if not registries.kinds:
        raise ModelError("the docs checks declare no CI kind")
    missing = sorted(registries.kinds - set(display))
    extra = sorted(set(display) - registries.kinds)
    if missing:
        raise ModelError(
            f"CI kinds with no display row in CI_SYSTEMS: {missing}; add a row for each "
            "in scripts/_matrix_deploy_ci.py"
        )
    if extra:
        raise ModelError(
            f"display rows in CI_SYSTEMS for names that are no CI kind: {extra}; the "
            f"kinds are {sorted(registries.kinds)}"
        )
    for where, mapping in (
        ("CI_RUNNERS", registries.runners),
        ("CI_EVENTS", registries.events),
    ):
        stray = sorted(set(mapping) - registries.kinds)
        if stray:
            raise ModelError(f"{where} names {stray}, which are no CI kind")


def _systems_columns(display: Mapping[str, CiSystem]) -> tuple[Column, ...]:
    labels = "|".join(re.escape(system.label) for system in display.values())
    return (
        Column(
            key="system",
            header="CI system",
            views=_BOTH,
            kind=NAME,
            source="The CI kind, a member of CI_KINDS in the docs checks.",
        ),
        Column(
            key="label",
            header="Name",
            views=_BOTH,
            kind=VALUE,
            pattern=labels,
            source="The display name this collector declares once for each CI kind.",
        ),
        Column(
            key="runner",
            header="Local runner",
            views=_BOTH,
            kind=VALUE,
            pattern=f"{_NAMES}|none",
            source=(
                "CI_RUNNERS in the docs checks: the local runners that run the "
                "documented pipelines of the kind, or none."
            ),
        ),
        Column(
            key="events",
            header="Events emulated",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_EVENT_NAMES}|none",
            source=(
                "CI_EVENTS in the docs checks: the events a documented pipeline of the "
                "kind can be run for, or none."
            ),
        ),
        Column(
            key="docs_examples",
            header="Docs examples",
            views=_BOTH,
            kind=VALUE,
            pattern="run by its local runner|static checks only",
            source=(
                "Run by its local runner when CI_RUNNERS lists one for the kind and the "
                "docs checks' runner census puts one of its pipelines on that runner's "
                "leg, on the guide pages or on a page a Docs CI Runners leg names. "
                "Otherwise only the static checks read the pipelines."
            ),
        ),
        Column(
            key="tested",
            header="Tested in CI",
            views=_BOTH,
            kind=STATE,
            source=(
                "The Docs CI Runners workflow, read through the matrix reader: its "
                "legs on a pull request, for each local runner of the kind. When the "
                "runner census leaves every pipeline of the kind to no runner, the cell "
                "says they are documented and not run."
            ),
        ),
    )


def systems_matrix(
    registries: Registries,
    evidence: RunnerEvidence,
    docs: DocsRuns,
    display: Mapping[str, CiSystem] | None = None,
    facts: Mapping[str, Sequence[Cited]] | None = None,
) -> Matrix:
    """The CI systems matrix: a row for each CI kind, in the display table's order.

    The docs examples of a kind with a local runner run when the census puts one of its
    pipelines on a runner's leg. When it puts none there and a pipeline of the kind is
    left to no runner, the examples are read by the static checks only, and the tested
    cell says they are documented and not run.
    """
    display = CI_SYSTEMS if display is None else display
    facts = FACTS if facts is None else facts
    _check_kinds(registries, display)
    rows = []
    for kind, system in display.items():
        runners = tuple(registries.runners.get(kind, ()))
        events = tuple(registries.events.get(kind, ()))
        state = docs.of_kind(kind) if runners else None
        examples = "run by its local runner" if state == RUNS else "static checks only"
        tested = NOT_RUN_CELL if state == NOT_RUN else tested_cell(runners, evidence)
        cells = {
            "system": kind,
            "label": system.label,
            "runner": _code_list(runners),
            "events": _code_list(events),
            "docs_examples": examples,
            "tested": tested,
        }
        rows.append(Row(key=kind, cells=cells, anchor=kind, page=system.guide))
    cited = [
        fact.text.replace("{workflow}", evidence.workflow)
        for fact in facts.get(SYSTEMS, ())
    ]
    return Matrix(
        name=SYSTEMS,
        title="CI systems",
        columns=_systems_columns(display),
        rows=tuple(rows),
        members=frozenset(display),
        intro=(
            "One row for every CI system the docs checks know. The documented "
            "pipelines of a system with a local runner are run by that runner in the "
            f"{evidence.workflow} workflow, except the ones a page marks as run by no "
            "runner. A system with no local runner has its pipelines read by the "
            "static checks only."
        ),
        notes=_notes(_used(rows, "tested"), _SYSTEM_PHRASES, cited),
    )


# --- reusable workflows -------------------------------------------------------------


@dataclass(frozen=True)
class WorkflowInput:
    """Everything the reusable workflows matrix says about one workflow, read once."""

    key: str
    guide: str
    file: str
    runner: str
    mode: str
    python: str
    installs: tuple[str, ...]
    betterleaks: str
    container: str
    scanners: ScannerCells


def _workflow_columns() -> tuple[Column, ...]:
    return (
        Column(
            key="workflow",
            header="Workflow",
            views=_BOTH,
            kind=NAME,
            source="The workflow's file name, without its extension.",
        ),
        Column(
            key="file",
            header="Workflow file",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=r"`\.github/workflows/[a-z0-9._-]+`",
            source="The path of the workflow file in this repository.",
        ),
        Column(
            key="runner",
            header="Runner input",
            views=_BOTH,
            kind=VALUE,
            pattern=(
                r"`[A-Za-z0-9._-]+`: (?:GitHub's current image|image [0-9][0-9.]*|"
                r"image set by the label), (?:Linux|macOS|Windows) (?:x86-64|arm64)"
                r"|no runner input"
            ),
            source=(
                "The value of the workflow's runner input when the caller sets none, "
                "with what the matrix reader's runner table says that label is."
            ),
        ),
        Column(
            key="mode",
            header="Mode input",
            views=_BOTH,
            kind=VALUE,
            pattern=r"`[a-z]+`|no mode input",
            source="The value of the workflow's ash-mode input when the caller sets none.",
        ),
        Column(
            key="python",
            header="Python input",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=rf"{_VERSIONS}|no Python input",
            source=(
                "The value of the workflow's python-version input when the caller "
                "sets none."
            ),
        ),
        Column(
            key="installs",
            header="Tool installs on",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_NAMES}|none",
            source=(
                "The tools whose install input is true when the caller sets none: "
                "each input of the workflow whose name starts with install-."
            ),
        ),
        Column(
            key="betterleaks",
            header="Betterleaks input",
            views=_DOCS_ONLY,
            kind=STATE,
            source="The workflow's use-betterleaks input, when it has one.",
        ),
        Column(
            key="container",
            header="Container mode",
            views=_BOTH,
            kind=STATE,
            source=(
                "Whether a workflow of this repository passes ash-mode container to "
                "the workflow, read through the matrix reader's call sites."
            ),
        ),
        Column(
            key="scanner_set",
            header="Scanner set",
            views=_BOTH,
            kind=VALUE,
            pattern=_SCANNER_SET,
            source=(
                "The install-route reader's count of the built-in scanners the "
                "workflow runs with its install inputs, extras and runtimes."
            ),
        ),
        Column(
            key="builtin",
            header="Built-in scanners",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_SCANNER_LIST}|runs no scan",
            source=(
                "Every built-in scanner, a missing one with the reason the "
                "install-route reader gives."
            ),
        ),
        Column(
            key="alpha",
            header="Alpha scanners",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_SCANNER_LIST}|none|runs no scan",
            source="The alpha scanners the workflow can run once their module is listed.",
        ),
    )


def workflows_matrix(inputs: Sequence[WorkflowInput]) -> Matrix:
    """The reusable workflows matrix: a row for each workflow, by name."""
    rows = []
    for item in sorted(inputs, key=lambda entry: entry.key):
        cells = {
            "workflow": item.key,
            "file": f"`{item.file}`",
            "runner": item.runner,
            "mode": item.mode,
            "python": item.python,
            "installs": _code_list(item.installs),
            "betterleaks": item.betterleaks,
            "container": item.container,
            **_scanner_cells(item.scanners),
        }
        rows.append(Row(key=item.key, cells=cells, anchor=item.key, page=item.guide))
    used = _used(rows, "container") | _used(rows, "betterleaks")
    extra = [
        (
            "Each input column shows the value the workflow uses when the caller sets "
            "none. A `-latest` runner label is GitHub's current image for that "
            "operating system, and a numbered one names its image."
        ),
        (
            "`runs no scan`: the workflow installs no scanner and runs none, so it has "
            "no scanner set."
        ),
        "A workflow that calls another repository's copy of this one is not read.",
    ]
    return Matrix(
        name=WORKFLOWS,
        title="Reusable workflows",
        columns=_workflow_columns(),
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "One row for every workflow of this repository that other workflows can "
            "call, which is every workflow whose on: key holds workflow_call and that "
            "is not declared internal."
        ),
        notes=_notes(used, _WORKFLOW_PHRASES, extra),
    )


# --- CI recipes ---------------------------------------------------------------------


@dataclass(frozen=True)
class RecipeInput:
    """Everything the recipes matrix says about one recipe, read once from its block."""

    kind: str
    guide: str
    images: tuple[str, ...]
    vm_images: tuple[str, ...]
    labels: tuple[str, ...]
    runtime_versions: tuple[tuple[str, str], ...]
    python: tuple[str, ...]
    python_text: str | None
    extras: tuple[str, ...]
    tools: tuple[str, ...]
    scanners: ScannerCells
    tested: str


def _environment_cell(item: RecipeInput) -> str:
    if item.images:
        return _code_list(item.images)
    if item.vm_images:
        return f"{_code_list(item.vm_images)} (Microsoft-hosted agent)"
    if item.labels:
        return f"agent label {_code_list(item.labels)}"
    if item.runtime_versions:
        pairs = ", ".join(
            f"{name} {version}" for name, version in item.runtime_versions
        )
        return f"runtime-versions {pairs}"
    return "not declared"


def _python_cell(item: RecipeInput) -> str:
    if item.python:
        return _code_list(item.python)
    return item.python_text or "not declared"


def _recipe_columns() -> tuple[Column, ...]:
    return (
        Column(
            key="recipe",
            header="Recipe",
            views=_BOTH,
            kind=NAME,
            source="The CI kind of the pipeline the guide page shows.",
        ),
        Column(
            key="runs_on",
            header="Runs on",
            views=_BOTH,
            kind=VALUE,
            pattern=(
                r"`[^`]+`(?:, `[^`]+`)*(?: \(Microsoft-hosted agent\))?"
                r"|agent label `[^`]+`(?:, `[^`]+`)*"
                r"|runtime-versions [A-Za-z0-9_.-]+ [0-9][0-9.]*"
                r"(?:, [A-Za-z0-9_.-]+ [0-9][0-9.]*)*"
                r"|not declared"
            ),
            source=(
                "The image, agent or runtime versions the pipeline names, as the page "
                "writes them."
            ),
        ),
        Column(
            key="python",
            header="Python",
            views=_BOTH,
            kind=VALUE,
            pattern=rf"{_VERSIONS}|[0-9][0-9.]* or later|not declared",
            source=(
                "The Python the pipeline names in its image, agent step or runtime "
                "versions, or the version the page states in prose."
            ),
        ),
        Column(
            key="extras",
            header="ASH extras",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_NAMES}|none",
            source="The extras of the install specification the pipeline installs.",
        ),
        Column(
            key="tools",
            header="Tool installs",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_NAMES}|none",
            source=(
                "The tools named with --tool in the pipeline's tool-install command, "
                "read by the docs checks' command parser."
            ),
        ),
        Column(
            key="scanner_set",
            header="Scanner set",
            views=_BOTH,
            kind=VALUE,
            pattern=_SCANNER_SET,
            source=(
                "The install-route reader's count of the built-in scanners the "
                "pipeline runs with its tools, extras and runtimes."
            ),
        ),
        Column(
            key="builtin",
            header="Built-in scanners",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=_SCANNER_LIST,
            source=(
                "Every built-in scanner, a missing one with the reason the "
                "install-route reader gives."
            ),
        ),
        Column(
            key="alpha",
            header="Alpha scanners",
            views=_DOCS_ONLY,
            kind=VALUE,
            pattern=f"{_SCANNER_LIST}|none",
            source="The alpha scanners the pipeline can run once their module is listed.",
        ),
        Column(
            key="tested",
            header="Tested in CI",
            views=_BOTH,
            kind=STATE,
            source=(
                "The Docs CI Runners workflow, read through the matrix reader: its "
                "legs on a pull request for this page and each local runner of the kind. "
                "A pipeline the runner census leaves to no runner is documented and "
                "not run."
            ),
        ),
    )


def recipes_matrix(inputs: Sequence[RecipeInput]) -> Matrix:
    """The CI recipes matrix: a row for each kind that has a recipe, in the order given."""
    rows = []
    for item in inputs:
        cells = {
            "recipe": item.kind,
            "runs_on": _environment_cell(item),
            "python": _python_cell(item),
            "extras": _code_list(item.extras),
            "tools": _code_list(item.tools),
            **_scanner_cells(item.scanners),
            "tested": item.tested,
        }
        rows.append(
            Row(
                key=item.kind,
                cells=cells,
                anchor=f"{item.kind}-recipe",
                page=item.guide,
            )
        )
    extra = [
        (
            "Each row is the first complete pipeline of its kind on its guide page; a "
            "fragment that extends another pipeline is skipped. Variants further down "
            "the page are not rows."
        ),
        (
            "The scanner set is read for the pipeline on Linux x86-64 with the tools "
            "it names with --tool, the extras of its install specification and the "
            "runtimes it installs or its page states. ASH installs the tools of its "
            "uv-run scanners itself, from PyPI, during the scan."
        ),
        "`not declared`: the pipeline and its page name no value for this fact.",
    ]
    return Matrix(
        name=RECIPES,
        title="CI recipes",
        columns=_recipe_columns(),
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "One row for every CI kind whose guide page shows a complete pipeline: what "
            "the pipeline runs on, which Python it uses, what it installs and which "
            "scanners that leaves ASH able to run."
        ),
        notes=_notes(_used(rows, "tested"), _RECIPE_PHRASES, extra),
    )


# --- reading a recipe's block -------------------------------------------------------

#: apt packages, and the runtime each one provides.
_APT_RUNTIMES = {
    "nodejs": "node",
    "npm": "npm",
    "ruby": "ruby",
    "ruby-dev": "ruby",
    "ruby-full": "ruby",
}
#: CodeBuild runtime-versions keys, and the runtimes each one provides. Node.js ships npm.
_VERSION_RUNTIMES = {"nodejs": ("node", "npm"), "ruby": ("ruby",)}
_APT_INSTALL = re.compile(r"\bapt(?:-get)?\s+install\b([^\n]*)")
_PYTHON_IMAGE = re.compile(r"(?:^|/)python:([0-9]+(?:\.[0-9]+)*)")
_VERSION_SPEC = re.compile(r"versionSpec:\s*['\"]?([0-9]+(?:\.[0-9]+)*)")
_AGENT_LABEL = re.compile(r"agent\s*\{\s*label\s+['\"]([^'\"]+)['\"]")


def _walk(node: Any) -> Iterator[tuple[Any, Any]]:
    """Every (key, value) of every mapping under ``node``, at any depth."""
    if isinstance(node, Mapping):
        for key, value in node.items():
            yield key, value
            yield from _walk(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk(item)


def _distinct(items: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _runtime_versions(text: str) -> tuple[tuple[str, str], ...]:
    """The ``name: version`` pairs under a ``runtime-versions:`` key, version as written."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        opener = re.match(r"^(\s*)runtime-versions:\s*$", line)
        if opener is None:
            continue
        indent = len(opener.group(1))
        found = []
        for inner in lines[index + 1 :]:
            if not inner.strip():
                continue
            if len(inner) - len(inner.lstrip()) <= indent:
                break
            pair = re.match(
                r"^\s*([A-Za-z0-9_.-]+):\s*['\"]?([0-9][0-9.]*)['\"]?\s*$", inner
            )
            if pair:
                found.append((pair.group(1), pair.group(2)))
        return tuple(found)
    return ()


def _tools_of(block: Any, root: Path) -> tuple[str, ...]:
    """The tools named with ``--tool`` in the block's tool-install commands, by the docs
    checks' command parser. Only a ``dependencies install`` command is read."""
    found, _problems = _docs_checks().block_invocations(block, root, root)
    tools: set[str] = set()
    for invocation in found:
        args = list(invocation.args)
        if args[:2] != ["dependencies", "install"]:
            continue
        for index, word in enumerate(args):
            if word == "--tool" and index + 1 < len(args):
                tools.add(args[index + 1])
            elif word.startswith("--tool="):
                tools.add(word.partition("=")[2])
    return tuple(sorted(tools))


def _extras_of(text: str) -> tuple[str, ...]:
    package = re.escape(_docs_checks().ASH_PACKAGE)
    extras: set[str] = set()
    for match in re.finditer(rf"{package}\[([^\]]*)\]", text):
        extras.update(
            word.strip() for word in match.group(1).split(",") if word.strip()
        )
    return tuple(sorted(extras))


def _apt_runtimes(text: str) -> set[str]:
    found: set[str] = set()
    for match in _APT_INSTALL.finditer(text):
        for word in match.group(1).split():
            runtime = _APT_RUNTIMES.get(word.strip("'\"`;&|)"))
            if runtime:
                found.add(runtime)
    return found


def _recipe_block(page: Any, kind: str) -> Any | None:
    """The first block of ``kind`` on ``page`` that is not a fragment of another."""
    checks = _docs_checks()
    for block in page.blocks:
        marker = checks.ci_marker(block)
        if marker is not None and marker.kind == kind and marker.extends is None:
            return block
    return None


def _read_block(kind: str, block: Any, root: Path) -> dict[str, Any]:
    """The facts one recipe block states, before any cited fact is added."""
    text = block.body
    document: Any = None
    if block.lang in ("yaml", "yml"):
        document, error = _docs_checks().parse_config_text(text, block.lang)
        if error is not None:
            raise ModelError(f"the {kind} block at line {block.fence_line}: {error}")
    images: list[str] = []
    vm_images: list[str] = []
    if kind in ("gitlab-ci", "circleci"):
        for key, value in _walk(document):
            if key == "image" and isinstance(value, str):
                images.append(value)
            elif key == "image" and isinstance(value, Mapping) and "name" in value:
                images.append(str(value["name"]))
    if kind == "azure-pipelines":
        vm_images = [
            value
            for key, value in _walk(document)
            if key == "vmImage" and isinstance(value, str)
        ]
    versions = _runtime_versions(text) if kind == "buildspec" else ()
    python = [m.group(1) for image in images if (m := _PYTHON_IMAGE.search(image))]
    if "UsePythonVersion" in text:
        python += _VERSION_SPEC.findall(text)
    python += [version for name, version in versions if name == "python"]
    runtimes = _apt_runtimes(text)
    for name, _version in versions:
        runtimes.update(_VERSION_RUNTIMES.get(name, ()))
    return {
        "images": _distinct(images),
        "vm_images": _distinct(vm_images),
        "labels": _distinct(_AGENT_LABEL.findall(text))
        if kind == "jenkinsfile"
        else (),
        "runtime_versions": versions,
        "python": _distinct(python),
        "extras": _extras_of(text),
        "tools": _tools_of(block, root),
        "runtimes": runtimes,
    }


# --- the install-route reader -------------------------------------------------------


class _Scanners:
    """The install-route reader, loaded once, with the cells it gives for a host."""

    def __init__(self) -> None:
        self.routes = _routes()
        try:
            self.registers = self.routes.Registers.read()
        except self.routes.RouteError as error:
            raise ModelError(
                f"the install-route reader cannot read the registers: {error}"
            ) from error
        # ASH installs these scanners' tools from PyPI during the scan, so no install
        # step names them; the reader would count each as missing without the name.
        uv_python = self.routes.opsf.RuntimeKind.UV_PYTHON
        self.uv_tools = frozenset(
            name
            for name, facets in self.registers.facets.items()
            if facets.runtime.kind is uv_python
        )

    def module_of(self, scanner: str) -> frozenset[str]:
        return frozenset(
            manifest.plugin_module
            for manifest in self.registers.manifests
            if manifest.name == scanner
        )

    def cells(
        self,
        *,
        os_name: str,
        arch: str,
        mode: str,
        extras: Sequence[str],
        tools: Sequence[str],
        runtimes: set[str],
        alpha_modules: frozenset[str] = frozenset(),
    ) -> ScannerCells:
        try:
            run_mode = self.routes.RunMode(mode)
        except ValueError as error:
            raise ModelError(f"{mode!r} is not a run mode of ASH") from error
        provision = self.routes.Provision(
            "host",
            extras=frozenset(extras),
            tools=frozenset(tools) | self.uv_tools,
            runtimes=frozenset(runtimes),
            alpha_with_tools=alpha_modules,
        )
        try:
            availability = self.routes.scanners_for(
                self.routes.Env(os_name, arch, run_mode, provision), self.registers
            )
            names = self.routes.scanner_names(availability)
            count = self.routes.scanner_set_cell(availability)
        except (self.routes.RouteError, ValueError) as error:
            raise ModelError(
                f"the install-route reader refused {os_name}/{arch} in {mode} mode: "
                f"{error}"
            ) from error
        return ScannerCells(
            count=count, builtin=tuple(names.builtin), alpha=tuple(names.alpha)
        )


@functools.lru_cache(maxsize=1)
def _scanners() -> _Scanners:
    """The install-route reader, read once per process: its registers do not change."""
    return _Scanners()


def _read_guides(root: Path, display: Mapping[str, CiSystem]) -> dict[str, Any]:
    """Every guide page of the display table, parsed once, by repository path."""
    checks = _docs_checks()
    return {
        guide: checks.parse_page(root / guide, root)
        for guide in dict.fromkeys(system.guide for system in display.values())
    }


def _read_census_pages(
    root: Path, guides: Mapping[str, Any], evidence: RunnerEvidence
) -> list[Any]:
    """The pages the runner census is read over: the guide pages and every page a leg of
    the Docs CI Runners workflow names, each parsed once.

    The legs say which pages the runners run, so no list of pages is kept here. A leg
    that names a page that does not exist is refused: what runs on it cannot be read.
    """
    checks = _docs_checks()
    pages = dict(guides)
    for _runner, page in sorted(evidence.legs):
        if page in pages:
            continue
        if not (root / page).is_file():
            raise ModelError(
                f"a leg of {DOCS_RUNNERS_WORKFLOW} names the page {page}, which does "
                "not exist"
            )
        pages[page] = checks.parse_page(root / page, root)
    return list(pages.values())


def _read_recipes(
    root: Path,
    display: Mapping[str, CiSystem],
    evidence: RunnerEvidence,
    facts: Mapping[str, Sequence[Cited]],
    scanners: _Scanners,
    guides: Mapping[str, Any],
    docs: DocsRuns,
) -> list[RecipeInput]:
    inputs = []
    for kind, system in display.items():
        if not system.recipe:
            continue
        page = guides[system.guide]
        block = _recipe_block(page, kind)
        if block is None:
            raise ModelError(
                f"{system.guide} holds no complete {kind} pipeline, which CI_SYSTEMS "
                f"says it shows as the {kind} recipe"
            )
        read = _read_block(kind, block, root)
        cited = facts.get(f"{RECIPES}/{kind}", ())
        runtimes = set(read["runtimes"])
        python_text = None
        for fact in cited:
            runtimes.update(fact.runtimes)
            python_text = python_text or fact.python
        inputs.append(
            RecipeInput(
                kind=kind,
                guide=system.guide,
                images=read["images"],
                vm_images=read["vm_images"],
                labels=read["labels"],
                runtime_versions=read["runtime_versions"],
                python=read["python"],
                python_text=python_text,
                extras=read["extras"],
                tools=read["tools"],
                scanners=scanners.cells(
                    os_name=RECIPE_OS,
                    arch=RECIPE_ARCH,
                    mode="local",
                    extras=read["extras"],
                    tools=read["tools"],
                    runtimes=runtimes,
                ),
                tested=recipe_tested_cell(
                    docs.of_block(page.rel, block.fence_line), evidence, system.guide
                ),
            )
        )
    return inputs


# --- reading the reusable workflows -------------------------------------------------


def _load_workflows(ci: Any, root: Path) -> dict[str, Any]:
    """Every workflow file under .github/workflows, by repository path."""
    directory = root / WORKFLOWS_DIR
    loaded: dict[str, Any] = {}
    if directory.is_dir():
        for path in sorted(directory.iterdir()):
            if path.suffix in (".yml", ".yaml") and path.is_file():
                loaded[path.relative_to(root).as_posix()] = ci.load_workflow(path)
    return loaded


def _reusable_found(ci: Any, loaded: Mapping[str, Any]) -> dict[str, str]:
    """The workflows whose triggers hold ``workflow_call``: stem to repository path."""
    found: dict[str, str] = {}
    for rel, workflow in loaded.items():
        if "workflow_call" not in ci.triggers(workflow):
            continue
        stem = PurePosixPath(rel).stem
        if not _ROW_KEY.fullmatch(stem):
            raise ModelError(
                f"{rel} is a reusable workflow whose name is not lower-case words "
                "joined by hyphens, which a row key has to be"
            )
        if stem in found:
            raise ModelError(
                f"{found[stem]} and {rel} are reusable workflows of one name"
            )
        found[stem] = rel
    return found


def _check_workflow_totality(
    found: Mapping[str, str],
    workflows: Mapping[str, str],
    internal: Mapping[str, Cited],
) -> None:
    both = sorted(set(workflows) & set(internal))
    if both:
        raise ModelError(
            f"{both} are both rows and declared internal; they are one or the other"
        )
    unplaced = sorted(set(found) - set(workflows) - set(internal))
    if unplaced:
        raise ModelError(
            f"workflow_call workflows with no row: {unplaced}; add each to "
            "REUSABLE_WORKFLOWS with its guide page, or to INTERNAL_WORKFLOWS with the "
            "sentence that says it is not offered to other repositories"
        )
    gone = sorted((set(workflows) | set(internal)) - set(found))
    if gone:
        raise ModelError(
            f"{gone} are declared in scripts/_matrix_deploy_ci.py but no workflow of "
            "that name holds a workflow_call trigger"
        )


def _steps(workflow: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    for job in workflow["jobs"].values():
        steps = job.get("steps") if isinstance(job, Mapping) else None
        for step in steps if isinstance(steps, list) else ():
            if isinstance(step, Mapping):
                yield step


def _ruby_is_set_up(workflow: Mapping[str, Any], defaults: Mapping[str, str]) -> bool:
    """Whether a setup-ruby step runs when the caller sets no input: it has no ``if``,
    or its ``if`` is one input whose default is true."""
    for step in _steps(workflow):
        uses = step.get("uses")
        if not (isinstance(uses, str) and uses.startswith("ruby/setup-ruby")):
            continue
        condition = step.get("if")
        if condition is None:
            return True
        text = re.sub(r"^\s*\$\{\{(.*)\}\}\s*$", r"\1", str(condition)).strip()
        named = re.fullmatch(r"inputs\.([A-Za-z0-9_-]+)", text)
        if named and defaults.get(named.group(1)) == "true":
            return True
    return False


def _uvx_extras(workflow: Mapping[str, Any]) -> tuple[str, ...]:
    """The extras of the ``ASH_UVX_SOURCE`` the workflow installs ASH from."""
    package = re.escape(_docs_checks().ASH_PACKAGE)
    for key, value in _walk(workflow):
        if key == "ASH_UVX_SOURCE" and isinstance(value, str):
            match = re.search(rf"{package}\[([^\]]*)\]", value)
            if match:
                return tuple(
                    sorted({w.strip() for w in match.group(1).split(",") if w.strip()})
                )
    return ()


def _container_cell(
    ci: Any,
    uses: str,
    sites: Mapping[str, Any],
    loaded_by_uses: Mapping[str, Any],
) -> str:
    """ "tested on <events>" when a caller passes container with no job condition,
    "not measured" when a call passes it in a form that cannot be evaluated, else
    "declared, not tested"."""
    tested: set[str] = set()
    unread = False
    for call in sites[uses].calls:
        given = call.given if isinstance(call.given, Mapping) else {}
        value = str(given.get("ash-mode", "")).strip()
        if "${{" in value:
            unread = True
        elif value == "container":
            caller = loaded_by_uses[call.caller]
            if "if" in caller["jobs"][call.job]:
                unread = True
            else:
                tested.update(ci.triggers(caller))
    if tested:
        return "tested on " + ", ".join(sorted(tested))
    return "not measured" if unread else "declared, not tested"


def _default_of(
    rel: str, declared: set[str], defaults: Mapping[str, str], name: str
) -> str | None:
    """The default of the input ``name`` as the workflow ``rel`` declares it, None when
    it has no such input. An input with no one default to state (it is required, or its
    two declarations differ) is refused, so no cell reads "no <name> input" for it."""
    if name not in declared:
        return None
    if name not in defaults:
        raise ModelError(
            f"{rel}: the input {name!r} has no one default the matrix can state; it "
            "is required, or its workflow_call and workflow_dispatch declarations differ"
        )
    return defaults[name]


def _read_workflows(
    ci: Any,
    root: Path,
    loaded: Mapping[str, Any],
    found: Mapping[str, str],
    workflows: Mapping[str, str],
    facts: Mapping[str, Sequence[Cited]],
    scanners: _Scanners,
) -> list[WorkflowInput]:
    checks = _docs_checks()
    by_uses = {f"./{rel}": workflow for rel, workflow in loaded.items()}
    sites = ci.call_sites(by_uses)
    inputs = []
    for stem, guide in workflows.items():
        rel = found[stem]
        uses = f"./{rel}"
        workflow = loaded[rel]
        ci.check_runner_labels(workflow, sites=sites[uses])
        section, error = checks.github_inputs_section(f"github-inputs:{rel}", root)
        if section is None:
            raise ModelError(error or f"{rel}: its inputs cannot be read")
        declared = set(section.keys)
        defaults = {
            name: spec.default
            for name, spec in section.keys.items()
            if not spec.required and spec.compare and isinstance(spec.default, str)
        }
        label = _default_of(rel, declared, defaults, "runner")
        if label is None:
            runner, label_row = "no runner input", None
        else:
            label_row = ci.runner_label(label)
            runner = runner_cell(label, label_row)
        mode = _default_of(rel, declared, defaults, "ash-mode")
        python = _default_of(rel, declared, defaults, "python-version")
        installs = tuple(
            sorted(
                name.removeprefix("install-")
                for name, default in defaults.items()
                if name.startswith("install-") and default == "true"
            )
        )
        flag = _default_of(rel, declared, defaults, "use-betterleaks")
        betterleaks = {"true": "yes", "false": "off by default"}.get(
            str(flag), "not declared"
        )
        cited = facts.get(f"{WORKFLOWS}/{stem}", ())
        if "ash-mode" in declared:
            container = _container_cell(ci, uses, sites, by_uses)
            if mode is None or label_row is None:
                raise ModelError(
                    f"{rel} takes ash-mode but has no mode or no runner default, so the "
                    "environment of its scanner set is unknown"
                )
            runtimes = {"ruby"} if _ruby_is_set_up(workflow, defaults) else set()
            for fact in cited:
                runtimes.update(fact.runtimes)
            alpha = scanners.module_of("betterleaks") if flag == "true" else frozenset()
            cells = scanners.cells(
                os_name=_ASH_OS[label_row.os_family],
                arch=_ASH_ARCH[label_row.architecture],
                mode=mode,
                extras=_uvx_extras(workflow),
                tools=installs,
                runtimes=runtimes,
                alpha_modules=alpha,
            )
        else:
            container, cells = "not declared", NO_SCAN
        inputs.append(
            WorkflowInput(
                key=stem,
                guide=guide,
                file=rel,
                runner=runner,
                mode="no mode input" if mode is None else f"`{mode}`",
                python="no Python input" if python is None else f"`{python}`",
                installs=installs,
                betterleaks=betterleaks,
                container=container,
                scanners=cells,
            )
        )
    return inputs


# --- the whole collection -----------------------------------------------------------


def _check_guides(
    root: Path, display: Mapping[str, CiSystem], workflows: Mapping[str, str]
) -> None:
    guides = {system.guide: kind for kind, system in display.items()}
    guides.update({guide: stem for stem, guide in workflows.items()})
    for guide, owner in sorted(guides.items()):
        if not (root / guide).is_file():
            raise ModelError(f"the guide page {guide} of {owner!r} does not exist")


def _check_fact_keys(
    facts: Mapping[str, Sequence[Cited]], matrices: Sequence[Matrix]
) -> None:
    """Refuse a hand fact filed under a matrix or a row that does not exist, so a fact
    left behind by a removed row fails the run instead of sitting unread."""
    known = {matrix.name for matrix in matrices} | {
        f"{matrix.name}/{row.key}" for matrix in matrices for row in matrix.rows
    }
    stale = sorted(set(facts) - known)
    if stale:
        raise ModelError(
            f"hand facts filed under {stale}, which are no matrix or row of the CI "
            "deploy matrices; move or delete each in scripts/_matrix_deploy_ci.py"
        )


def deploy_ci_matrices(
    root: Path,
    *,
    registries: Registries | None = None,
    display: Mapping[str, CiSystem] | None = None,
    workflows: Mapping[str, str] | None = None,
    internal: Mapping[str, Cited] | None = None,
    facts: Mapping[str, Sequence[Cited]] | None = None,
) -> tuple[Matrix, Matrix, Matrix]:
    """The CI systems, reusable workflows and CI recipes matrices of the tree at ``root``.

    The keyword arguments default to the registries the docs checks declare and the
    tables of this module; a test gives smaller ones to read a small tree against.
    """
    root = Path(root)
    registries = default_registries() if registries is None else registries
    display = CI_SYSTEMS if display is None else display
    workflows = REUSABLE_WORKFLOWS if workflows is None else workflows
    internal = INTERNAL_WORKFLOWS if internal is None else internal
    facts = FACTS if facts is None else facts
    ci = _ci_matrix()
    try:
        failures = check_cited(
            {
                **facts,
                **{f"internal/{stem}": (fact,) for stem, fact in internal.items()},
            },
            root,
        )
        if failures:
            raise ModelError("cited facts that no longer hold: " + "; ".join(failures))
        _check_guides(root, display, workflows)
        evidence = read_runner_evidence(root)
        guides = _read_guides(root, display)
        docs = read_docs_runs(_read_census_pages(root, guides, evidence))
        systems = systems_matrix(registries, evidence, docs, display, facts)
        loaded = _load_workflows(ci, root)
        found = _reusable_found(ci, loaded)
        _check_workflow_totality(found, workflows, internal)
        scanners = _scanners()
        reusable = workflows_matrix(
            _read_workflows(ci, root, loaded, found, workflows, facts, scanners)
        )
        recipes = recipes_matrix(
            _read_recipes(root, display, evidence, facts, scanners, guides, docs)
        )
        _check_fact_keys(facts, (systems, reusable, recipes))
    except ci.CiMatrixError as error:
        raise ModelError(f"a workflow cannot be read: {error}") from error
    except OSError as error:
        raise ModelError(f"{error.filename}: {error.strerror}") from error
    return systems, reusable, recipes


# --- the second sources -------------------------------------------------------------


def _registered_matrices() -> frozenset[str]:
    """The matrices some page of the destination registry renders."""
    registry = _generator().load_destinations(_SCRIPTS)
    return frozenset(name for page in registry.pages for name in page["sections"])


def workflow_call_names(root: Path, internal: Mapping[str, Cited]) -> dict[str, str]:
    """The workflows that hold a ``workflow_call`` key, by a text scan of the files.

    This is a different statement of the set from the matrix reader's: it reads the
    text, not the parsed triggers, and leaves out the workflows declared internal.
    """
    found: dict[str, str] = {}
    directory = Path(root) / WORKFLOWS_DIR
    paths = sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")])
    for path in paths:
        text = path.read_text(encoding="utf-8")
        if (
            re.search(r"^\s*workflow_call\s*:", text, re.MULTILINE)
            and path.stem not in internal
        ):
            found[path.stem] = f"a workflow_call trigger in {WORKFLOWS_DIR}/{path.name}"
    return found


def recipe_marker_names(root: Path, display: Mapping[str, CiSystem]) -> dict[str, str]:
    """The CI kinds with a recipe whose guide page carries a marker of that kind, by a
    text scan of the page."""
    found: dict[str, str] = {}
    for kind, system in display.items():
        path = Path(root) / system.guide
        if not system.recipe or not path.is_file():
            continue
        marker = rf"doctest:\s*config\b[^>]*\bkind={re.escape(kind)}(?![\w-])"
        if re.search(marker, path.read_text(encoding="utf-8")):
            found[kind] = f"a {kind} marker on {system.guide}"
    return found


class _DeployCiCollector:
    """The collector the generator finds in this module."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        *,
        registered: Callable[[], frozenset[str]] | None = None,
        registries: Registries | None = None,
        display: Mapping[str, CiSystem] | None = None,
        internal: Mapping[str, Cited] | None = None,
        root: Path | None = None,
    ) -> None:
        self._registered = registered or _registered_matrices
        self._registries = registries
        self._display = display
        self._internal = internal
        self._root = root

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        return list(
            deploy_ci_matrices(
                context.docs_root,
                registries=self._registries,
                display=self._display,
                internal=self._internal,
            )
        )

    def _kind_names(self) -> dict[str, str]:
        """The CI kinds the docs checks declare, which every row of the systems matrix
        has to be one of."""
        registries = (
            default_registries() if self._registries is None else self._registries
        )
        return dict.fromkeys(
            sorted(registries.kinds), "CI_KINDS in scripts/docs_checks.py"
        )

    def _workflow_names(self) -> dict[str, str]:
        internal = INTERNAL_WORKFLOWS if self._internal is None else self._internal
        return workflow_call_names(self._tree(), internal)

    def _recipe_names(self) -> dict[str, str]:
        display = CI_SYSTEMS if self._display is None else self._display
        return recipe_marker_names(self._tree(), display)

    def _tree(self) -> Path:
        return _SCRIPTS.parent if self._root is None else self._root

    def second_sources(self) -> Sequence[SecondSource]:
        """The independent inventories, for each matrix a page of the registry renders.

        A second source compares the committed page with an inventory, and the gate
        counts a source whose matrix no page renders as a failure. The registry says
        which pages exist, so until a page names a matrix its source is not offered,
        and the day a page does, the comparison starts with no edit here.
        """
        registered = self._registered()
        sources = []
        if SYSTEMS in registered:
            sources.append(
                SecondSource(
                    label="CI systems support matrix",
                    matrix=SYSTEMS,
                    header_cell="CI system",
                    names=self._kind_names,
                )
            )
        if WORKFLOWS in registered:
            sources.append(
                SecondSource(
                    label="Reusable workflows support matrix",
                    matrix=WORKFLOWS,
                    header_cell="Workflow",
                    names=self._workflow_names,
                )
            )
        if RECIPES in registered:
            sources.append(
                SecondSource(
                    label="CI recipes support matrix",
                    matrix=RECIPES,
                    header_cell="Recipe",
                    names=self._recipe_names,
                )
            )
        return sources


COLLECTOR = _DeployCiCollector()
