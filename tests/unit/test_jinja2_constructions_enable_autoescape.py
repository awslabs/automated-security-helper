# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every Jinja2 environment or template this repository builds turns autoescaping on.

Why this file exists
--------------------
Jinja2 leaves autoescaping off unless the code that builds the environment asks for
it, so a value rendered into an HTML or XML template is written out exactly as it was
given. Nothing stopped a new environment in this repository from leaving the argument
out. This reads the Python files in the checkout and fails on any jinja2
``Environment`` or ``Template`` construction whose ``autoescape=`` is not ``True`` or a
``select_autoescape(...)`` call that leaves HTML escaping on, unless the construction
is named in ``_EXEMPT`` with the reason.

What counts as turning escaping on
----------------------------------
``autoescape=True``, or ``autoescape=`` given a call to jinja2's ``select_autoescape``
whose arguments can be read and leave HTML escaping on:

* no ``*sequence`` or ``**mapping`` among its arguments;
* ``enabled_extensions``, when given, is a literal list, tuple or set of extension
  names that includes ``html`` or ``xml``; a bare ``select_autoescape()`` passes,
  because its defaults escape ``.html``, ``.htm`` and ``.xml``;
* ``default_for_string``, when given, is ``True``. ``False`` leaves every template
  built from a string unescaped.

Anything else given to ``autoescape=``, a ``**mapping`` passed to the constructor, and a
file that mentions jinja2 but does not parse are reported rather than assumed to be
fine.

The binding forms it follows
----------------------------
A construction is a call whose callee resolves to one of the classes in
``_CONSTRUCTORS``, through these bindings and no others: ``import jinja2``,
``import jinja2 as j``, ``import jinja2.sandbox``, ``from jinja2 import Environment``
with or without ``as``, ``from jinja2... import *``, an assignment of a resolved name to
a plain name (``Env = jinja2.Environment``), and the module returned by
``pytest.importorskip``, ``importlib.import_module`` or ``__import__`` given a literal
``"jinja2"``. That last form is not hypothetical:
tests/unit/test_generated_docs_freshness.py binds the module with
``pytest.importorskip("jinja2")``, and a check that only followed import statements
would not see its environment. Bindings are collected for the whole module rather than
per scope, which can add a construction but never hide one.

Out of scope, and not seen: a subclass of a jinja2 environment and calls to it,
``functools.partial`` over a constructor, an assignment to an attribute
(``self.env_cls = jinja2.Environment``), tuple unpacking and ``:=`` assignments, a
module name assembled at run time, ``env.overlay(autoescape=...)``, an assignment to
``env.autoescape`` after construction, and a constructor re-exported through another
module of this repository. A file is parsed only when its bytes contain ``jinja2``,
which every binding form above spells, so a file that only imports a re-export is not
read at all.

Why an AST check and not a grep
-------------------------------
The same reason as tests/unit/test_repo_walkers_skip_scratch.py gives: a pattern over
source lines matches prose and string literals, including the snippets this file
plants below, and cannot follow ``import jinja2 as j``. Matching ``ast.Call`` nodes
makes prose invisible and resolves the binding. Jinja2 itself is never imported here;
``test_this_file_never_imports_jinja2`` holds that.

How the files are found
-----------------------
The sweep is in the unit tier, which starts no subprocess (the tier list in
tests/conftest.py), so it does not ask git which files are tracked. It walks the
checkout with ``tests.utils.helpers.iter_repo_files``, which prunes the tests' scratch
tree and the names in ``_SKIP_DIRS`` during the walk. Two more kinds of directory are
dropped from what the walk yields, without pruning its descent: any directory that
holds a ``pyvenv.cfg``, which is a virtualenv whatever it is named, and the names in
``_ROOT_SKIP_DIRS``, only at the top of the checkout, so a tracked file under a deeper
directory of the same name is still read. A test in the integration tier, which may
start git, lists the tracked Python files with ``git ls-files`` and fails if any of them
is missing from what the sweep read
(``test_the_walk_reads_every_tracked_python_file``).

Exemptions
----------
A construction that leaves autoescaping off on purpose is named in ``_EXEMPT`` by file,
enclosing function and class, with the number of constructions the entry covers and the
reason. ``test_every_exemption_matches_its_constructions_exactly`` fails when the count
under an entry differs, so a second construction added in an exempted scope is reported,
and the list cannot turn into a blanket permission.
"""

from __future__ import annotations

import ast
import functools
import subprocess
import textwrap
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tests.utils.helpers import CHILD_TIMEOUT_SECONDS, iter_repo_files

REPO_ROOT = Path(__file__).resolve().parents[2]

#: The classes whose construction is checked, by the module that defines them. The
#: top-level ``jinja2`` names are the same classes, re-exported.
_CONSTRUCTORS = frozenset(
    {
        "jinja2.Environment",
        "jinja2.Template",
        "jinja2.environment.Environment",
        "jinja2.environment.Template",
        "jinja2.sandbox.SandboxedEnvironment",
        "jinja2.sandbox.ImmutableSandboxedEnvironment",
        "jinja2.nativetypes.NativeEnvironment",
        "jinja2.nativetypes.NativeTemplate",
    }
)

#: The function whose call, as the value of ``autoescape=``, can turn escaping on.
_SELECT_AUTOESCAPE = frozenset(
    {"jinja2.select_autoescape", "jinja2.utils.select_autoescape"}
)

#: ``select_autoescape``'s parameters in positional order (Jinja2 3.x).
_SELECT_AUTOESCAPE_PARAMETERS = (
    "enabled_extensions",
    "disabled_extensions",
    "default_for_string",
    "default",
)

#: Extensions whose presence in ``enabled_extensions`` leaves HTML escaping on.
_ESCAPED_EXTENSIONS = frozenset({"html", "xml"})

#: Calls that return a module when their first argument names it as a literal.
#: ``__import__`` is read as returning the top-level package, which is what it
#: returns when no fromlist is given.
_MODULE_LOADERS = frozenset({"importorskip", "import_module", "__import__"})

#: Directories pruned at any depth: virtualenvs under the usual names, caches, tool
#: state and generated output. A virtualenv holds jinja2's own source, which is not
#: this repository's to change.
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".claude",
        ".ash",
        ".previews",
        "playwright-report",
        "htmlcov",
        ".tox",
        "cdk.out",
        ".eggs",
        "test-results",
    }
)

#: Build and site output, dropped only at the top of the checkout.
_ROOT_SKIP_DIRS = frozenset({"build", "dist", "site", "public"})

#: Constructions that leave autoescaping off on purpose, by (file, enclosing function,
#: class), with the number of constructions each entry covers and the reason. See
#: test_every_exemption_matches_its_constructions_exactly.
_EXEMPT = {
    (
        "ash-agent-plugins/agentic-coding/transpiler/transpiler/jinja_renderer.py",
        "<module>",
        "Environment",
    ): (
        1,
        (
            "Its select_autoescape escapes .html, .htm and .xml templates and sets "
            "default_for_string=False on purpose: the templates emit Markdown, YAML "
            "and JSON, where escaping would corrupt the output. The module renders "
            "only named templates (ENV.get_template in render()) and never a template "
            "built from a string, so default_for_string does not apply to anything "
            "it renders."
        ),
    ),
    (
        "tests/unit/test_generated_docs_freshness.py",
        "test_plugin_data_render_is_readable_by_jinja",
        "Environment",
    ): (
        1,
        (
            "It reads the generated plugin-data header the way MkDocs reads theme "
            "templates, and MkDocs builds its theme environment without autoescaping. "
            "Its templates are named .html, so escaping would change the text the "
            "test compares against, and the test would no longer measure what MkDocs "
            "sees."
        ),
    ),
}

#: The construction the positive control expects to find.
_TRANSPILER_RENDERER = (
    "ash-agent-plugins/agentic-coding/transpiler/transpiler/jinja_renderer.py"
)

#: Floor for the positive controls. The checkout holds about 4,000 Python files; this
#: is far under that and far above zero, so it fails if the walk stops reaching the
#: tree without tracking the exact count.
_MINIMUM_PYTHON_FILES = 1000


@dataclass(frozen=True)
class Construction:
    """One call that builds a jinja2 environment or template."""

    path: str
    line: int
    function: str
    name: str
    #: Why the call leaves autoescaping off, or None when it turns it on.
    problem: str | None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.path, self.function, self.name)

    def describe(self) -> str:
        return f"{self.path}:{self.line} {self.function} {self.name}(): {self.problem}"


def _is_jinja2(module: str) -> bool:
    return module == "jinja2" or module.startswith("jinja2.")


def _loaded_module(call: ast.Call) -> str | None:
    """The jinja2 module a loader call returns, or None for any other call."""
    func = call.func
    if isinstance(func, ast.Name):
        loader = func.id
    elif isinstance(func, ast.Attribute):
        loader = func.attr
    else:
        return None
    if loader not in _MODULE_LOADERS or not call.args:
        return None
    first = call.args[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        return None
    if not _is_jinja2(first.value):
        return None
    return "jinja2" if loader == "__import__" else first.value


def _qualified(node: ast.AST, bindings: dict[str, str]) -> str | None:
    """The dotted jinja2 name an expression refers to, or None."""
    if isinstance(node, ast.Name):
        return bindings.get(node.id)
    if isinstance(node, ast.Attribute):
        owner = _qualified(node.value, bindings)
        return f"{owner}.{node.attr}" if owner else None
    if isinstance(node, ast.Call):
        return _loaded_module(node)
    return None


def _bindings(tree: ast.Module) -> dict[str, str]:
    """Every name the module binds to jinja2 or to something in it."""
    bindings: dict[str, str] = {}
    assignments: list[ast.Assign | ast.AnnAssign] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if not _is_jinja2(alias.name):
                    continue
                if alias.asname:
                    bindings[alias.asname] = alias.name
                else:
                    # `import jinja2.sandbox` binds the name jinja2.
                    bindings["jinja2"] = "jinja2"
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module or not _is_jinja2(node.module):
                continue
            for alias in node.names:
                if alias.name == "*":
                    for qualified in _CONSTRUCTORS | _SELECT_AUTOESCAPE:
                        module, _, name = qualified.rpartition(".")
                        if module == node.module:
                            bindings[name] = qualified
                else:
                    bound = alias.asname or alias.name
                    bindings[bound] = f"{node.module}.{alias.name}"
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            assignments.append(node)
    # An assignment can depend on another (`j = pytest.importorskip("jinja2")`, then
    # `Env = j.Environment`), so they are applied until a pass binds nothing new. A
    # name keeps the first jinja2 value it is given, which makes this terminate.
    changed = True
    while changed:
        changed = False
        for node in assignments:
            qualified = _qualified(node.value, bindings)
            if qualified is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and target.id not in bindings:
                    bindings[target.id] = qualified
                    changed = True
    return bindings


def _literal_strings(node: ast.AST) -> list[str] | None:
    """The strings of a literal list, tuple or set of strings, or None."""
    if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return None
    strings = []
    for element in node.elts:
        if not (isinstance(element, ast.Constant) and isinstance(element.value, str)):
            return None
        strings.append(element.value)
    return strings


def _select_autoescape_problem(call: ast.Call) -> str | None:
    """Why a select_autoescape(...) call leaves HTML escaping off or cannot be read."""
    if any(isinstance(argument, ast.Starred) for argument in call.args) or any(
        keyword.arg is None for keyword in call.keywords
    ):
        return (
            "passes select_autoescape a *sequence or a **mapping, so its arguments "
            "cannot be read"
        )
    arguments: dict[str, ast.expr] = dict(zip(_SELECT_AUTOESCAPE_PARAMETERS, call.args))
    arguments.update(
        {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
    )
    enabled = arguments.get("enabled_extensions")
    if enabled is not None:
        extensions = _literal_strings(enabled)
        if extensions is None:
            return (
                f"select_autoescape gets enabled_extensions={ast.unparse(enabled)}, "
                "which is not a literal list, tuple or set of extension names"
            )
        named = {extension.lstrip(".").lower() for extension in extensions}
        if not named & _ESCAPED_EXTENSIONS:
            return (
                f"select_autoescape gets enabled_extensions={ast.unparse(enabled)}, "
                "which names neither html nor xml"
            )
    for_string = arguments.get("default_for_string")
    if for_string is not None and not (
        isinstance(for_string, ast.Constant) and for_string.value is True
    ):
        if isinstance(for_string, ast.Constant) and for_string.value is False:
            return (
                "select_autoescape gets default_for_string=False, which leaves "
                "templates built from a string unescaped"
            )
        return (
            f"select_autoescape gets default_for_string={ast.unparse(for_string)}, "
            "which is not True"
        )
    return None


def _problem(call: ast.Call, bindings: dict[str, str]) -> str | None:
    """Why a construction leaves autoescaping off, or None when it turns it on."""
    for keyword in call.keywords:
        if keyword.arg != "autoescape":
            continue
        value = keyword.value
        if isinstance(value, ast.Constant) and value.value is True:
            return None
        if (
            isinstance(value, ast.Call)
            and _qualified(value.func, bindings) in _SELECT_AUTOESCAPE
        ):
            return _select_autoescape_problem(value)
        return (
            f"autoescape={ast.unparse(value)} is neither True nor a call to "
            "jinja2's select_autoescape"
        )
    if any(keyword.arg is None for keyword in call.keywords):
        return "passes a **mapping, so whether it sets autoescape cannot be read"
    return "passes no autoescape=, and Jinja2 leaves autoescaping off by default"


class _Finder(ast.NodeVisitor):
    """Collects the jinja2 constructions in one module, with the enclosing scope."""

    def __init__(self, path: str, bindings: dict[str, str]) -> None:
        self.path = path
        self.bindings = bindings
        self.scope: list[str] = []
        self.found: list[Construction] = []

    def _visit_scope(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
    ) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope

    def visit_Call(self, node: ast.Call) -> None:
        qualified = _qualified(node.func, self.bindings)
        if qualified in _CONSTRUCTORS:
            self.found.append(
                Construction(
                    path=self.path,
                    line=node.lineno,
                    function=".".join(self.scope) or "<module>",
                    name=qualified.rpartition(".")[2],
                    problem=_problem(node, self.bindings),
                )
            )
        self.generic_visit(node)


def _constructions(source: str | bytes, path: str) -> list[Construction]:
    """Every jinja2 construction in one module's source, in source order."""
    tree = ast.parse(source, filename=path)
    finder = _Finder(path, _bindings(tree))
    finder.visit(tree)
    return finder.found


def _offenders(
    constructions: list[Construction], exempt: dict[tuple[str, str, str], tuple]
) -> list[Construction]:
    """Flagged constructions no exemption covers, counting each entry's limit."""
    flagged = [found for found in constructions if found.problem is not None]
    counts = Counter(found.key for found in flagged)
    return [
        found
        for found in flagged
        if found.key not in exempt or counts[found.key] > exempt[found.key][0]
    ]


def _mismatched_exemptions(
    constructions: list[Construction], exempt: dict[tuple[str, str, str], tuple]
) -> dict[tuple[str, str, str], tuple[int, int]]:
    """{entry: (count it names, flagged constructions it matches)} where they differ."""
    counts = Counter(found.key for found in constructions if found.problem is not None)
    return {
        key: (expected, counts[key])
        for key, (expected, _reason) in exempt.items()
        if counts[key] != expected
    }


@functools.cache
def _holds_a_virtualenv(directory: Path) -> bool:
    return (directory / "pyvenv.cfg").is_file()


def _is_dropped(rel: Path) -> bool:
    """Whether a file the walk yielded is under a directory the sweep does not read."""
    if rel.parts[0] in _ROOT_SKIP_DIRS:
        return True
    return any(
        _holds_a_virtualenv(REPO_ROOT.joinpath(*rel.parts[:depth]))
        for depth in range(1, len(rel.parts))
    )


@dataclass
class _Sweep:
    files: int = 0
    paths: set[str] = field(default_factory=set)
    constructions: list[Construction] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def _sweep() -> _Sweep:
    """The constructions in every Python file the walk reaches."""
    result = _Sweep()
    for path in iter_repo_files(REPO_ROOT, skip_dirs=_SKIP_DIRS):
        if path.suffix != ".py":
            continue
        rel = path.relative_to(REPO_ROOT)
        if _is_dropped(rel) or path.is_symlink() or not path.is_file():
            continue
        result.files += 1
        result.paths.add(rel.as_posix())
        data = path.read_bytes()
        if b"jinja2" not in data:
            continue
        try:
            result.constructions.extend(_constructions(data, rel.as_posix()))
        except (SyntaxError, ValueError) as error:
            result.unreadable.append(f"{rel.as_posix()}: {error}")
    return result


@pytest.fixture(scope="module")
def sweep() -> _Sweep:
    return _sweep()


def _planted(source: str) -> list[Construction]:
    """The constructions in a snippet, through the same reading the walk applies."""
    return _constructions(textwrap.dedent(source), "planted.py")


def _flagged(source: str) -> dict[str, str | None]:
    """{enclosing function: problem} for the constructions in a snippet."""
    return {found.function: found.problem for found in _planted(source)}


@pytest.mark.unit
class TestEveryConstructionTurnsAutoescapingOn:
    def test_the_walk_reaches_the_tree(self, sweep):
        """Anti-vacuity: an empty walk would make every assertion below pass."""
        assert sweep.files >= _MINIMUM_PYTHON_FILES, (
            f"only {sweep.files} Python files read"
        )
        assert any(
            found.path == _TRANSPILER_RENDERER and found.name == "Environment"
            for found in sweep.constructions
        ), [found.describe() for found in sweep.constructions]

    def test_every_file_that_mentions_jinja2_parses(self, sweep):
        assert sweep.unreadable == [], (
            "these files mention jinja2 but do not parse, so their constructions "
            "cannot be read:\n" + "\n".join(sweep.unreadable)
        )

    def test_every_construction_turns_autoescaping_on(self, sweep):
        offenders = _offenders(sweep.constructions, _EXEMPT)
        assert offenders == [], (
            "these jinja2 constructions leave autoescaping off. Pass "
            "autoescape=True, or autoescape=select_autoescape(...) with HTML escaping "
            "left on. One that must stay off goes in _EXEMPT with its count and the "
            "reason:\n" + "\n".join(found.describe() for found in offenders)
        )

    def test_every_exemption_matches_its_constructions_exactly(self, sweep):
        """A count that differs means a stale entry or a new construction in scope."""
        mismatched = _mismatched_exemptions(sweep.constructions, _EXEMPT)
        assert mismatched == {}, (
            "these _EXEMPT entries name a different number of flagged constructions "
            f"than they match, as (expected, found): {mismatched}"
        )


@pytest.mark.integration
def test_the_walk_reads_every_tracked_python_file(sweep):
    """The sweep's directory rules drop no tracked file. Lists files with git."""
    listed = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "-z", "--", "*.py"],
        capture_output=True,
        check=True,
        timeout=CHILD_TIMEOUT_SECONDS,
    ).stdout.decode("utf-8")
    tracked = {
        rel
        for rel in filter(None, listed.split("\0"))
        if (REPO_ROOT / rel).is_file() and not (REPO_ROOT / rel).is_symlink()
    }
    assert len(tracked) >= _MINIMUM_PYTHON_FILES, f"git listed only {len(tracked)}"
    missed = sorted(tracked - sweep.paths)
    assert missed == [], f"the sweep never read these tracked files: {missed}"


@pytest.mark.unit
class TestTheDetector:
    """Planted snippets: what is flagged, and what passes."""

    def test_a_bare_environment_is_flagged(self):
        flagged = _flagged(
            """
            import jinja2

            def bare():
                return jinja2.Environment()

            def with_a_loader(loader):
                return jinja2.Environment(loader=loader)
            """
        )
        assert set(flagged) == {"bare", "with_a_loader"}, flagged
        for problem in flagged.values():
            assert problem is not None
            assert "passes no autoescape=" in problem

    def test_autoescape_false_is_flagged(self):
        flagged = _flagged(
            """
            from jinja2 import Environment

            def off():
                return Environment(autoescape=False)
            """
        )
        assert set(flagged) == {"off"}, flagged
        assert "autoescape=False" in (flagged["off"] or "")

    def test_a_template_is_flagged(self):
        flagged = _flagged(
            """
            from jinja2 import Template

            def direct():
                return Template("{{ x }}")
            """
        )
        assert set(flagged) == {"direct"}, flagged
        assert "passes no autoescape=" in (flagged["direct"] or "")

    def test_the_hardened_forms_pass(self):
        found = _planted(
            """
            import jinja2
            from jinja2 import Environment, Template, select_autoescape

            def a():
                return Environment(autoescape=True)

            def b():
                return Environment(autoescape=select_autoescape(["html", "xml"]))

            def c():
                return jinja2.Environment(autoescape=jinja2.select_autoescape())

            def d():
                return Template("{{ x }}", autoescape=True)

            def e(loader):
                return jinja2.Environment(
                    loader=loader,
                    autoescape=select_autoescape(
                        enabled_extensions=("html", "htm", "xml"),
                        default=False,
                    ),
                )

            def f():
                return Environment(
                    autoescape=select_autoescape(
                        (".HTML",),
                        disabled_extensions=("txt",),
                        default_for_string=True,
                    )
                )
            """
        )
        assert [each.function for each in found] == ["a", "b", "c", "d", "e", "f"]
        assert [each.problem for each in found] == [None] * 6, [
            each.describe() for each in found
        ]

    def test_a_select_autoescape_that_leaves_escaping_off_is_flagged(self):
        flagged = _flagged(
            """
            from jinja2 import Environment, select_autoescape

            def nothing_enabled():
                return Environment(autoescape=select_autoescape(enabled_extensions=()))

            def markdown_only():
                return Environment(autoescape=select_autoescape(("md",)))

            def strings_unescaped():
                return Environment(
                    autoescape=select_autoescape(default_for_string=False)
                )

            def html_but_strings_unescaped():
                return Environment(
                    autoescape=select_autoescape(
                        enabled_extensions=("html", "htm", "xml"),
                        default_for_string=False,
                        default=False,
                    )
                )

            def one_string():
                return Environment(
                    autoescape=select_autoescape(enabled_extensions="html")
                )
            """
        )
        assert set(flagged) == {
            "nothing_enabled",
            "markdown_only",
            "strings_unescaped",
            "html_but_strings_unescaped",
            "one_string",
        }, flagged
        assert "neither html nor xml" in (flagged["nothing_enabled"] or "")
        assert "neither html nor xml" in (flagged["markdown_only"] or "")
        for name in ("strings_unescaped", "html_but_strings_unescaped"):
            assert "default_for_string=False" in (flagged[name] or ""), flagged
        assert "not a literal list" in (flagged["one_string"] or "")

    def test_a_select_autoescape_that_cannot_be_read_is_flagged(self):
        flagged = _flagged(
            """
            from jinja2 import Environment, select_autoescape

            def starred(extensions):
                return Environment(autoescape=select_autoescape(*extensions))

            def splat(options):
                return Environment(autoescape=select_autoescape(**options))

            def named_extensions(extensions):
                return Environment(
                    autoescape=select_autoescape(enabled_extensions=extensions)
                )

            def named_default(flag):
                return Environment(
                    autoescape=select_autoescape(default_for_string=flag)
                )
            """
        )
        assert set(flagged) == {
            "starred",
            "splat",
            "named_extensions",
            "named_default",
        }, flagged
        for name in ("starred", "splat"):
            assert "cannot be read" in (flagged[name] or ""), flagged
        assert "not a literal list" in (flagged["named_extensions"] or "")
        assert "default_for_string=flag" in (flagged["named_default"] or "")

    def test_every_binding_spelling_is_followed(self):
        flagged = _flagged(
            """
            import importlib

            import pytest

            import jinja2 as j
            import jinja2.sandbox
            from jinja2 import Environment as Env
            from jinja2.nativetypes import *
            from jinja2.sandbox import SandboxedEnvironment

            def alias():
                return j.Environment()

            def renamed():
                return Env()

            def submodule():
                return jinja2.sandbox.SandboxedEnvironment()

            def sandboxed():
                return SandboxedEnvironment()

            def star():
                return NativeEnvironment()

            def skipped():
                jinja = pytest.importorskip("jinja2")
                return jinja.Environment()

            def loaded():
                return importlib.import_module("jinja2").Template("x")

            def dunder():
                return __import__("jinja2").Environment()

            def chained():
                klass = j.Environment
                return klass()
            """
        )
        assert set(flagged) == {
            "alias",
            "renamed",
            "submodule",
            "sandboxed",
            "star",
            "skipped",
            "loaded",
            "dunder",
            "chained",
        }, flagged
        assert None not in flagged.values(), flagged

    def test_what_cannot_be_read_is_flagged(self):
        flagged = _flagged(
            """
            from jinja2 import Environment

            def named(flag):
                return Environment(autoescape=flag)

            def splat(options):
                return Environment(**options)

            def lookalike():
                return Environment(autoescape=select_autoescape())
            """
        )
        assert set(flagged) == {"named", "splat", "lookalike"}, flagged
        assert "autoescape=flag" in (flagged["named"] or "")
        assert "**mapping" in (flagged["splat"] or "")
        assert "autoescape=select_autoescape()" in (flagged["lookalike"] or "")

    def test_what_is_not_a_jinja2_construction_is_not_counted(self):
        found = _planted(
            '''
            from string import Template

            def stdlib():
                return Template("$x").substitute(x=1)

            def prose():
                """jinja2.Environment() with no autoescape."""
                return "from jinja2 import Template; Template('x')"

            def own(Environment):
                return Environment()
            '''
        )
        assert found == [], [each.describe() for each in found]

    def test_the_enclosing_scope_names_the_construction(self):
        found = _planted(
            """
            import jinja2

            ENV = jinja2.Environment()

            class Renderer:
                def build(self):
                    return jinja2.Template("x")
            """
        )
        assert [(each.function, each.name, each.line) for each in found] == [
            ("<module>", "Environment", 4),
            ("Renderer.build", "Template", 8),
        ]

    def test_an_exemption_covers_only_its_count(self):
        found = _planted(
            """
            import jinja2

            def render():
                first = jinja2.Environment()
                second = jinja2.Environment()
                return first, second
            """
        )
        exempt_one = {("planted.py", "render", "Environment"): (1, "planted")}
        assert [each.line for each in _offenders(found, exempt_one)] == [5, 6]
        assert _mismatched_exemptions(found, exempt_one) == {
            ("planted.py", "render", "Environment"): (1, 2)
        }
        exempt_two = {("planted.py", "render", "Environment"): (2, "planted")}
        assert _offenders(found, exempt_two) == []
        assert _mismatched_exemptions(found, exempt_two) == {}
        stale = {("planted.py", "other", "Environment"): (1, "planted")}
        assert _mismatched_exemptions(found, stale) == {
            ("planted.py", "other", "Environment"): (1, 0)
        }

    def test_this_file_never_imports_jinja2(self):
        tree = ast.parse(Path(__file__).read_bytes())
        assert _bindings(tree) == {}
