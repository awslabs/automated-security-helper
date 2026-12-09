"""The modes collector: run modes, Nix systems, wrappers and shells, sandbox backends
and pre-commit hooks.

A collector that rendered whatever it read would pass every positive test below, so the
tests plant what must be refused or shown and require the result to name the thing: a
sixth Nix system the flake lists and no job tests, a flake shape the parser does not
know, a hook id that nothing runs, a threshold reworded in a copy of the PowerShell
helper, a runner label the workflow reader does not list, a cited fact whose needle left
its file. They then hold each family to the enumeration it is built from (the run mode
enum, the sandbox mode enum, the manifest's hook ids, the flake's systems) and to the
shared scanner-set renderer, and check what the second sources and the README budget
need. A last section plants every other refusal a reader makes, and requires the
collection itself to consult every cited fact.

Every test imports the script it checks inside the test, so a script that is missing
fails its own tests and no others. The tests that read the real tree read it at the
checkout they run in. A copy of the files the collector reads is edited for the tests
that plant a defect, so the checkout itself is never written.
"""

from __future__ import annotations

import ast
import dataclasses
import functools
import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
SUPPORT_PAGE = "docs/content/reference/support-matrix.md"

NIX_WORKFLOW = ".github/workflows/ash-install-methods.yml"
FLAKE = "flake.nix"
HOOKS = ".pre-commit-hooks.yaml"
POWERSHELL_HELPER = "utils/ash_helpers.ps1"
PRE_COMMIT_SH = ".github/actions/validate-install/pre-commit.sh"
RUN_CONTAINER_PY = "automated_security_helper/interactions/run_ash_container.py"
SCAN_ACTION = ".github/actions/run-scan-test/action.yml"

MATRIX_NAMES = (
    "run-modes",
    "nix-systems",
    "wrappers-and-shells",
    "sandbox-backends",
    "pre-commit-hooks",
)

#: A flake with the four systems of today and one the flake adds.
FIXTURE_FLAKE = """\
{
  # systems is also said in this comment: systems = [ "not-a-system" ];
  outputs = { self, nixpkgs }:
    let
      note = "systems = [ \\"inside-a-string\\" ];";
      systems = [
        "x86_64-linux"
        "aarch64-linux" # a trailing comment
        /* a block comment */
        "x86_64-darwin"
        "aarch64-darwin"
        "riscv64-linux"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system);
    in {
      packages = forAll (system: { });
      shell = ''
        echo "systems = [ ''${self} ];"
      '';
    };
}
"""


# ---------------------------------------------------------------------------
# Loading what the tests check
# ---------------------------------------------------------------------------


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def modes():
    return _script("_matrix_modes")


def model():
    return _script("_support_model")


def gen():
    return _script("generate_support_matrices")


def routes():
    """scripts/_install_routes.py, the scanner-set renderer the deploy tables share."""
    return _script("_install_routes")


def ci_matrix():
    """The workflow reader, under the one name the tests and the collector share."""
    from tests.utils.ci_matrix_loader import load_ci_matrix

    return load_ci_matrix()


def gate():
    """scripts/verify_docs_freshness.py, loaded by path as the other tests load it."""
    name = "_ash_docs_gate_for_modes"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, SCRIPTS / "verify_docs_freshness.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def context(root: Path):
    return model().CollectContext(docs_root=root)


@functools.lru_cache(maxsize=1)
def real_matrices():
    """The five matrices of this checkout, collected once for the tests that read them."""
    found = modes().COLLECTOR.collect(context(REPO_ROOT))
    return {matrix.name: matrix for matrix in found}


def column(matrix, key):
    return {row.key: row.cells[key] for row in matrix.rows}


def edit(root: Path, rel: str, old: str, new: str) -> None:
    """Replace ``old`` by ``new`` in a copied file, and require that ``old`` was there."""
    path = root / rel
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{rel} has no {old!r} to replace"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.fixture
def tree(tmp_path):
    """A copy of the files the collector reads or cites, and every workflow."""
    root = tmp_path / "tree"
    names = set(modes().SOURCE_FILES)
    for path in (REPO_ROOT / ".github" / "workflows").glob("*.y*ml"):
        names.add(path.relative_to(REPO_ROOT).as_posix())
    for rel in sorted(names):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((REPO_ROOT / rel).read_bytes())
    return root


def obs(workflow, event, label, filtered=False, **cell):
    return modes().Observation(
        workflow=workflow, event=event, path_filtered=filtered, label=label, cell=cell
    )


# ---------------------------------------------------------------------------
# The collector and its five matrices
# ---------------------------------------------------------------------------


def test_the_module_exposes_one_collector_named_modes():
    m = modes()
    assert m.COLLECTOR.name == "modes"
    assert callable(m.COLLECTOR.collect)
    assert callable(m.COLLECTOR.second_sources)


def test_the_collector_returns_the_five_matrices_in_order():
    assert tuple(real_matrices()) == MATRIX_NAMES


@pytest.mark.parametrize("name", MATRIX_NAMES)
def test_each_matrix_has_both_views_and_fits_the_readme_budget(name):
    matrix = real_matrices()[name]
    mod = model()
    assert matrix.columns_in(mod.README), name
    assert matrix.columns_in(mod.DOCS), name
    mod.check_readme_budget(
        len(matrix.columns_in(mod.README)), len(matrix.rows), where=name
    )


def test_the_module_imports_no_ash_code_at_module_level():
    tree_ = ast.parse((SCRIPTS / "_matrix_modes.py").read_text(encoding="utf-8"))
    for node in tree_.body:
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            continue
        assert not any(name.startswith("automated_security_helper") for name in names)


def test_every_declared_source_file_exists_in_the_checkout():
    m = modes()
    missing = [rel for rel in m.SOURCE_FILES if not (REPO_ROOT / rel).is_file()]
    assert missing == []
    cited = {fact.path for _where, fact in m.declared_facts()}
    assert cited <= set(m.SOURCE_FILES)


# ---------------------------------------------------------------------------
# Cited facts
# ---------------------------------------------------------------------------


def test_every_declared_fact_has_its_needle_in_the_checkout():
    m = modes()
    facts = m.declared_facts()
    assert facts, "no fact is declared, so nothing would be checked"
    for where, fact in facts:
        assert m.check_cited(REPO_ROOT, fact, where) == fact.text


def test_a_fact_whose_needle_left_its_file_fails_naming_its_row(tree):
    m = modes()
    for where, fact in m.declared_facts():
        path = tree / fact.path
        original = path.read_text(encoding="utf-8")
        path.write_text(original.replace(fact.needle, "gone"), encoding="utf-8")
        try:
            with pytest.raises(model().ModelError) as error:
                m.check_cited(tree, fact, where)
        finally:
            path.write_text(original, encoding="utf-8")
        assert where in str(error.value), (where, str(error.value))
        assert fact.path in str(error.value), (where, str(error.value))


def test_a_fact_whose_file_is_missing_fails_naming_its_row(tree):
    m = modes()
    where, fact = m.declared_facts()[0]
    (tree / fact.path).unlink()
    with pytest.raises(model().ModelError) as error:
        m.check_cited(tree, fact, where)
    assert where in str(error.value)


def test_collecting_a_tree_that_lost_a_needle_is_refused_naming_the_row(tree):
    m = modes()
    where, fact = m.declared_facts()[0]
    edit(tree, fact.path, fact.needle, "gone")
    with pytest.raises(model().ModelError) as error:
        m.COLLECTOR.collect(context(tree))
    assert where in str(error.value)


# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------


def test_run_modes_has_one_row_per_run_mode_member():
    from automated_security_helper.core.enums import RunMode

    matrix = real_matrices()["run-modes"]
    assert {row.key for row in matrix.rows} == {mode.value for mode in RunMode}
    assert matrix.members == {mode.value for mode in RunMode}


def test_a_planted_run_mode_appears_as_a_row():
    m = modes()
    inputs = m.read_mode_inputs(REPO_ROOT)
    planted = m.ModeInput(
        value="remote",
        where="on a remote host",
        needs="a remote host",
        scanner_set="all built-in",
        scanners="`bandit`",
    )
    matrix = m.run_modes_matrix([*inputs, planted])
    assert "remote" in {row.key for row in matrix.rows}
    assert column(matrix, "selected")["remote"] == "`--mode remote`"


def test_a_run_mode_with_no_declared_facts_is_refused_naming_it(monkeypatch):
    import automated_security_helper.core.enums as enums

    class Planted(enums.Enum):
        precommit = "precommit"
        container = "container"
        local = "local"
        nix = "nix"
        remote = "remote"

    monkeypatch.setattr(enums, "RunMode", Planted)
    with pytest.raises(model().ModelError) as error:
        modes().read_mode_inputs(REPO_ROOT)
    assert "remote" in str(error.value)


def test_the_run_modes_selection_is_the_mode_option_spelled_with_its_value():
    cells = column(real_matrices()["run-modes"], "selected")
    assert cells["container"] == "`--mode container`"
    assert cells["nix"] == "`--mode nix`"


def test_the_nix_row_says_linux_and_macos_only_and_windows_through_wsl2():
    needs = column(real_matrices()["run-modes"], "needs")["nix"]
    assert "Linux and macOS only" in needs
    assert "WSL2" in needs


def test_the_container_row_lists_the_runtimes_in_discovery_order():
    needs = column(real_matrices()["run-modes"], "needs")["container"]
    source = ast.parse(
        (
            REPO_ROOT / "automated_security_helper/interactions/run_ash_container.py"
        ).read_text(encoding="utf-8")
    )
    runners = None
    for node in source.body:
        if isinstance(node, ast.Assign) and [
            t.id for t in node.targets if isinstance(t, ast.Name)
        ] == ["_OCI_RUNNER_CANDIDATES"]:
            runners = ast.literal_eval(node.value)
    assert runners, "the runner candidates were not found"
    positions = [needs.index(runner) for runner in runners]
    assert positions == sorted(positions), needs


@pytest.mark.parametrize("mode_value", ["precommit", "container", "local", "nix"])
def test_the_scanner_set_cell_of_each_mode_is_the_shared_renderers_answer(mode_value):
    m = modes()
    shared = routes()
    from automated_security_helper.core.enums import RunMode

    env = m.mode_environment(RunMode(mode_value))
    assert env is not None
    availability = shared.scanners_for(env)
    cells = column(real_matrices()["run-modes"], "scanner_set")
    # The count is the renderer's; a count that depends on the machine then says which.
    assert cells[mode_value].split(" on ")[0] == shared.scanner_set_cell(availability)


def test_the_precommit_row_scanner_set_reads_the_precommit_constant_when_asked():
    from automated_security_helper.core import constants

    cell = column(real_matrices()["run-modes"], "scanner_set")["precommit"]
    assert cell == f"{len(constants.PRECOMMIT_MODE_SCANNERS)} (the precommit set)"


def test_the_precommit_row_scanner_set_follows_a_patched_constant(monkeypatch):
    from automated_security_helper.core import constants

    monkeypatch.setattr(
        constants, "PRECOMMIT_MODE_SCANNERS", ("bandit", "detect-secrets")
    )
    inputs = modes().read_mode_inputs(REPO_ROOT)
    cells = {item.value: item.scanner_set for item in inputs}
    assert cells["precommit"] == "2 (the precommit set)"


def docs_checks():
    """scripts/docs_checks.py, loaded by path under the name the scanners collector uses."""
    name = "_ash_docs_checks"
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, SCRIPTS / "docs_checks.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def test_the_names_of_the_run_modes_pass_the_scanner_name_check():
    checks = docs_checks()
    shipped = checks.shipped_scanners(checks.load_config_models())
    cells = column(real_matrices()["run-modes"], "scanners")
    assert cells
    for mode_value, cell in cells.items():
        items = checks.scanner_cell_items(cell)
        assert items, mode_value
        for item in items:
            assert item.lower() in shipped, (mode_value, item)


def test_the_scanner_set_and_names_columns_are_not_named_like_each_other():
    matrix = real_matrices()["run-modes"]
    headers = {col.key: col.header for col in matrix.columns}
    assert headers["scanner_set"] == "Scanner set"
    assert headers["scanners"] == "Scanners"
    mod = model()
    readme = {col.key for col in matrix.columns_in(mod.README)}
    docs = {col.key for col in matrix.columns_in(mod.DOCS)}
    assert "scanners" in docs and "scanners" not in readme
    assert "scanner_set" in readme and "scanner_set" in docs


def rendered_cell(matrix, selected, header, view):
    """The cell under ``header`` in the rendered row that holds ``selected``.

    The generator renders the table, as it does for a page and a block, so this reads
    the text a reader of that view sees.
    """
    g = gen()
    target = g.Target(file=SUPPORT_PAGE, support_page=SUPPORT_PAGE, anchors=True)
    lines = g.render_table(matrix, view, target)

    def cells(line):
        return [part.strip() for part in line.strip().strip("|").split("|")]

    heads = cells(lines[0])
    (row,) = [cells(line) for line in lines[2:] if selected in cells(line)]
    return row[heads.index(header)]


@pytest.mark.parametrize("view_name", ["README", "DOCS"])
def test_the_local_scanner_set_cell_names_the_machine_it_counts(view_name):
    m = modes()
    shared = routes()
    env = m.mode_environment("local")
    counted = shared.scanner_set_cell(shared.scanners_for(env))
    cell = rendered_cell(
        real_matrices()["run-modes"],
        "`--mode local`",
        "Scanner set",
        getattr(model(), view_name),
    )
    assert cell.startswith(f"{counted} on Linux x86-64 with "), cell
    assert "every tool" in cell, cell
    for extra in env.provision.extras:
        assert f"the {extra} extra" in cell, cell
    for runtime in env.provision.runtimes:
        assert runtime in cell.lower(), cell
    assert cell.endswith(" installed"), cell


@pytest.mark.parametrize("mode_value", ["precommit", "container", "local", "nix"])
def test_a_count_that_differs_by_machine_names_the_machine(mode_value):
    from automated_security_helper.base.scanner_operational_facets import PLATFORMS_ALL

    m = modes()
    shared = routes()
    env = m.mode_environment(mode_value)
    answers = {}
    for pair in PLATFORMS_ALL:
        os_name, arch = pair.split("/")
        other = dataclasses.replace(env, os=os_name, arch=arch)
        answers[pair] = shared.scanner_set_cell(shared.scanners_for(other))
    cell = column(real_matrices()["run-modes"], "scanner_set")[mode_value]
    if len(set(answers.values())) > 1:
        assert " on Linux x86-64" in cell, (mode_value, answers, cell)
    else:
        assert " on " not in cell, (mode_value, cell)


def test_a_scanner_set_that_changes_with_the_machine_but_not_its_count_names_no_machine(
    monkeypatch,
):
    m = modes()
    shared = routes()
    real = shared.scanners_for
    system_index = {"linux": 0, "darwin": 1, "windows": 2}

    def one_missing_each(env, regs=None):
        """The same count on every machine, with a different scanner missing on each."""
        availability = real(env, regs)
        builtin = [row for row in availability.rows if row.builtin]
        missing = builtin[system_index[env.os]].scanner
        rows = tuple(
            dataclasses.replace(
                row,
                status=(
                    shared.Status.MISSING
                    if row.scanner == missing
                    else shared.Status.AVAILABLE
                ),
                reason="not on this machine" if row.scanner == missing else "",
            )
            if row.builtin
            else row
            for row in availability.rows
        )
        return dataclasses.replace(availability, rows=rows)

    monkeypatch.setattr(shared, "scanners_for", one_missing_each)
    cell, _listed, availability = m._scanner_cells("local", registers())
    assert cell == shared.scanner_set_cell(availability)
    assert " on " not in cell, cell


def test_the_local_scanners_cell_names_the_machine_its_list_holds_for():
    m = modes()
    env = m.mode_environment("local")
    cell = rendered_cell(
        real_matrices()["run-modes"], "`--mode local`", "Scanners", model().DOCS
    )
    assert cell.startswith(f"({m.host_clause(env)}) "), cell


SCANNER_CELL_READS = {
    "scanner_set": lambda shared, availability: shared.scanner_set_cell(availability),
    "scanners": lambda shared, availability: shared.scanner_names(availability),
}


@pytest.mark.parametrize("key", sorted(SCANNER_CELL_READS))
@pytest.mark.parametrize("matrix_name", ["run-modes", "pre-commit-hooks"])
def test_every_scanner_cell_that_differs_by_machine_names_the_machine(matrix_name, key):
    from automated_security_helper.base.scanner_operational_facets import PLATFORMS_ALL

    m = modes()
    shared = routes()
    matrix = real_matrices()[matrix_name]
    if matrix_name == "run-modes":
        mode_of = {row.key: row.key for row in matrix.rows}
    else:
        mode_of = {
            row: cell.removeprefix("`--mode ").removesuffix("`")
            for row, cell in column(matrix, "mode").items()
        }
    cells = column(matrix, key)
    assert cells
    for row, cell in cells.items():
        env = m.mode_environment(mode_of[row])
        answers = {}
        for pair in PLATFORMS_ALL:
            os_name, arch = pair.split("/")
            other = dataclasses.replace(env, os=os_name, arch=arch)
            answers[pair] = SCANNER_CELL_READS[key](shared, shared.scanners_for(other))
        where = (matrix_name, row, key, answers, cell)
        assert (m.host_clause(env) in cell) == (len(set(answers.values())) > 1), where


def test_the_scanner_name_check_reads_the_machine_note_as_a_note():
    checks = docs_checks()
    m = modes()
    env = m.mode_environment("local")
    cell = column(real_matrices()["run-modes"], "scanners")["local"]
    bare = cell.removeprefix(f"({m.host_clause(env)}) ")
    assert bare != cell, cell
    assert checks.scanner_cell_items(cell) == checks.scanner_cell_items(bare)


def test_the_names_grammar_takes_a_list_with_the_machine_it_holds_for():
    m = modes()
    first = m.read_mode_inputs(REPO_ROOT)[0]

    def planted(cell):
        item = dataclasses.replace(first, value="remote", scanners=cell)
        return m.run_modes_matrix([item])

    cell = (
        "(on Windows arm64 with every tool installed) `bandit`, "
        "`grype` (missing: no windows/arm64 release asset)"
    )
    assert column(planted(cell), "scanners")["remote"] == cell
    for refused in (
        "(on) `bandit`",
        "(on Windows) `bandit`",
        "(with every tool installed) `bandit`",
        "(on Windows arm64 with every tool installed)",
        "(on Windows arm64 with every tool installed)`bandit`",
    ):
        with pytest.raises(model().ModelError):
            planted(refused)


HOST_WORDS = {
    "darwin/amd64": "on macOS x86-64",
    "darwin/arm64": "on macOS arm64",
    "linux/amd64": "on Linux x86-64",
    "linux/arm64": "on Linux arm64",
    "windows/amd64": "on Windows x86-64",
    "windows/arm64": "on Windows arm64",
}


def test_every_machine_the_reader_knows_has_words_in_the_cell():
    from automated_security_helper.base.scanner_operational_facets import PLATFORMS_ALL

    m = modes()
    env = m.mode_environment("local")
    assert set(HOST_WORDS) == set(PLATFORMS_ALL)
    for pair, words in HOST_WORDS.items():
        os_name, arch = pair.split("/")
        clause = m.host_clause(dataclasses.replace(env, os=os_name, arch=arch))
        assert clause.startswith(f"{words} with "), (pair, clause)


def test_every_runtime_the_reader_judges_has_a_word():
    assert set(modes()._RUNTIME_WORDS) == set(routes().HOST_RUNTIMES)


def test_the_words_for_a_machine_follow_what_the_provision_installs():
    m = modes()
    shared = routes()
    base = m.mode_environment("local")
    lean = dataclasses.replace(
        base,
        provision=shared.Provision(kind="host", tools=frozenset({"bandit", "semgrep"})),
    )
    assert m.host_clause(lean) == "on Linux x86-64 with bandit and semgrep installed"
    bare = dataclasses.replace(base, provision=shared.Provision(kind="host"))
    assert m.host_clause(bare) == "on Linux x86-64"


def test_the_scanner_set_grammar_takes_a_count_with_the_machine_it_is_for():
    m = modes()
    first = m.read_mode_inputs(REPO_ROOT)[0]

    def planted(cell):
        item = dataclasses.replace(first, value="remote", scanner_set=cell)
        return m.run_modes_matrix([item])

    cell = "13 of 17 built-in on Windows arm64 with every tool installed"
    assert column(planted(cell), "scanner_set")["remote"] == cell
    for refused in (
        "all built-in on",
        "all built-in on Windows",
        "all built-in with every tool installed",
    ):
        with pytest.raises(model().ModelError):
            planted(refused)


# ---------------------------------------------------------------------------
# Nix systems
# ---------------------------------------------------------------------------


def test_the_flake_parser_reads_the_systems_of_the_real_flake():
    text = (REPO_ROOT / FLAKE).read_text(encoding="utf-8")
    assert modes().flake_systems(text) == (
        "x86_64-linux",
        "aarch64-linux",
        "x86_64-darwin",
        "aarch64-darwin",
    )


def test_the_flake_parser_skips_comments_and_strings_that_say_systems():
    assert modes().flake_systems(FIXTURE_FLAKE) == (
        "x86_64-linux",
        "aarch64-linux",
        "x86_64-darwin",
        "aarch64-darwin",
        "riscv64-linux",
    )


@pytest.mark.parametrize(
    "binding",
    [
        "systems = nixpkgs.lib.systems.flakeExposed;",
        'systems = [ "x86_64-linux" ] ++ extra;',
        "systems = [ system ];",
        'systems = [ "x86_64-${kernel}" ];',
        'systems = [ "x86_64-linux" ]',
        'systems = [ "x86_64-linux" "x86_64-linux" ];',
        'systems = [ "linux" ];',
        "systems = [ ];",
        'systems = [ "x86_64-linux" 7 ];',
    ],
)
def test_a_flake_shape_the_parser_does_not_know_is_refused(binding):
    text = "{ outputs = { self }: let\n  " + binding + "\nin { }; }\n"
    with pytest.raises(model().ModelError) as error:
        modes().flake_systems(text)
    assert "systems" in str(error.value)


def test_a_flake_with_no_systems_binding_is_refused():
    with pytest.raises(model().ModelError):
        modes().flake_systems("{ outputs = { self }: { }; }\n")


def test_a_flake_with_two_systems_bindings_is_refused():
    text = (
        'let systems = [ "x86_64-linux" ]; in let systems = [ "aarch64-linux" ]; in 1'
    )
    with pytest.raises(model().ModelError):
        modes().flake_systems(text)


def test_a_flake_with_an_unterminated_string_is_refused():
    with pytest.raises(model().ModelError):
        modes().flake_systems('let note = "never closed;\n systems = [ ]; in 1')


def test_the_nix_matrix_has_one_row_per_flake_system():
    matrix = real_matrices()["nix-systems"]
    assert {row.key for row in matrix.rows} == {
        "x86-64-linux",
        "aarch64-linux",
        "x86-64-darwin",
        "aarch64-darwin",
    }
    assert column(matrix, "nix_system")["x86-64-linux"] == "`x86_64-linux`"


def test_a_fifth_system_in_a_fixture_flake_renders_declared_not_tested(tree):
    m = modes()
    (tree / FLAKE).write_text(FIXTURE_FLAKE, encoding="utf-8")
    matrix = m.nix_matrix(m.read_nix_inputs(tree))
    assert "riscv64-linux" in {row.key for row in matrix.rows}
    assert column(matrix, "tested")["riscv64-linux"] == "declared, not tested"
    assert column(matrix, "nix_system")["riscv64-linux"] == "`riscv64-linux`"


def test_the_system_no_apple_silicon_runner_tests_is_declared_not_tested():
    tested = column(real_matrices()["nix-systems"], "tested")
    assert tested["x86-64-darwin"] == "declared, not tested"
    for key in ("x86-64-linux", "aarch64-linux", "aarch64-darwin"):
        assert tested[key].startswith("tested on "), (key, tested[key])


def test_both_macos_labels_are_apple_silicon_so_both_test_the_arm_system():
    tested = column(real_matrices()["nix-systems"], "tested")["aarch64-darwin"]
    assert "macos-15" in tested
    assert "macos-latest (GitHub's current image" in tested


def test_the_nix_evidence_names_the_workflow_and_its_path_filter():
    tested = column(real_matrices()["nix-systems"], "tested")["aarch64-linux"]
    assert "in Install Method Validation" in tested
    assert "path-filtered pull request" in tested
    assert "manual run" in tested


def test_a_label_the_workflow_reader_does_not_list_fails_through_it(tree, monkeypatch):
    m = modes()
    reader = ci_matrix()
    assert m.read_nix_inputs(tree), "the control must read before the label goes"
    monkeypatch.delitem(reader.RUNNER_LABELS, "macos-15")
    with pytest.raises(model().ModelError) as error:
        m.read_nix_inputs(tree)
    assert "macos-15" in str(error.value)


def test_a_nix_leg_on_a_system_the_flake_does_not_declare_is_refused(tree):
    m = modes()
    edit(
        tree,
        NIX_WORKFLOW,
        "          - { os: windows-latest, method: nix }\n",
        "",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_nix_inputs(tree)
    assert "windows-latest" in str(error.value)


# ---------------------------------------------------------------------------
# What the workflow evidence says
# ---------------------------------------------------------------------------


def test_the_evidence_phrase_of_no_observation_is_none():
    assert modes().evidence_phrase([]) is None


def test_the_evidence_phrase_names_labels_events_and_workflow():
    phrase = modes().evidence_phrase(
        [
            obs("Install Method Validation", "pull_request", "ubuntu-24.04-arm", True),
            obs("Install Method Validation", "workflow_dispatch", "ubuntu-24.04-arm"),
        ]
    )
    assert phrase == (
        "tested on ubuntu-24.04-arm (path-filtered pull request, manual run) "
        "in Install Method Validation"
    )


def test_a_path_filtered_push_is_named_as_one():
    phrase = modes().evidence_phrase(
        [
            obs("CI", "push", "ubuntu-24.04", True),
            obs("CI", "pull_request", "ubuntu-24.04"),
        ]
    )
    assert phrase == "tested on ubuntu-24.04 (path-filtered push, pull request) in CI"


def test_an_event_is_path_filtered_only_when_every_leg_on_it_is():
    phrase = modes().evidence_phrase(
        [
            obs("CI", "push", "ubuntu-24.04", True),
            obs("CI", "push", "ubuntu-24.04"),
        ]
    )
    assert phrase == "tested on ubuntu-24.04 (push) in CI"


def test_the_tested_on_note_explains_a_path_filtered_push_as_well():
    note = modes()._STATE_NOTES["tested on <runner label>"]
    assert "path-filtered" in note
    assert "push" in note
    assert "pull request" in note


def test_a_latest_label_reads_as_githubs_current_image():
    phrase = modes().evidence_phrase(
        [
            obs("CI", "merge_group", "ubuntu-latest"),
            obs("CI", "push", "ubuntu-latest"),
        ]
    )
    assert phrase == (
        "tested on ubuntu-latest (GitHub's current image; push, merge queue entry) "
        "in CI"
    )


def test_the_evidence_phrase_groups_by_workflow_and_adds_the_python_versions():
    phrase = modes().evidence_phrase(
        [
            obs("Second", "push", "windows-latest", **{"python-version": "3.12"}),
            obs("First", "push", "macos-15", **{"python-version": "3.12"}),
        ]
    )
    assert phrase == (
        "tested on macos-15 (push) in First; windows-latest (GitHub's current image; "
        "push) in Second with Python 3.12"
    )


def test_the_evidence_phrase_leaves_python_out_when_a_leg_names_none():
    phrase = modes().evidence_phrase(
        [
            obs("CI", "push", "ubuntu-24.04", **{"python-version": "3.12"}),
            obs("CI", "push", "macos-15"),
        ]
    )
    assert "Python" not in phrase


def test_the_evidence_phrase_is_a_state_phrase_of_the_closed_set():
    phrase = modes().evidence_phrase([obs("CI", "pull_request", "ubuntu-latest", True)])
    assert model().state_problem(phrase) is None


# ---------------------------------------------------------------------------
# Wrappers and shells
# ---------------------------------------------------------------------------


def test_the_wrapper_rows_are_the_three_files_and_each_powershell_branch():
    matrix = real_matrices()["wrappers-and-shells"]
    assert {row.key for row in matrix.rows} == {
        "ash-bash",
        "helper-sh",
        "helper-ps1-7",
        "helper-ps1-7-0",
        "helper-ps1-5-1",
    }


def test_the_shell_of_each_script_is_read_from_its_first_line():
    m = modes()
    assert m.shebang_of(REPO_ROOT, "ash") == "#!/bin/bash"
    assert m.shebang_of(REPO_ROOT, "utils/ash_helpers.sh") == "#!/bin/sh"


def test_a_script_whose_first_line_changed_is_refused_naming_its_row(tree):
    m = modes()
    edit(tree, "ash", "#!/bin/bash", "#!/bin/zsh")
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert "ash-bash" in str(error.value)


def test_the_bash_and_sh_helper_and_pwsh_legs_test_their_wrappers_on_linux_only():
    tested = column(real_matrices()["wrappers-and-shells"], "tested")
    for key in ("ash-bash", "helper-sh", "helper-ps1-7"):
        assert tested[key].startswith("tested on "), (key, tested[key])
        assert "ubuntu-24.04-arm" in tested[key], key
        assert "macos" not in tested[key] and "windows" not in tested[key], key


def test_windows_powershell_five_is_declared_and_not_tested():
    tested = column(real_matrices()["wrappers-and-shells"], "tested")
    assert tested["helper-ps1-5-1"] == "declared, not tested"


def test_powershell_before_7_3_is_declared_and_not_tested():
    matrix = real_matrices()["wrappers-and-shells"]
    tested = column(matrix, "tested")
    assert tested["helper-ps1-7-0"] == "declared, not tested"
    assert tested["helper-ps1-7"].startswith("tested on "), tested["helper-ps1-7"]


def test_the_tested_powershell_row_states_no_limit_of_a_branch_no_job_runs():
    matrix = real_matrices()["wrappers-and-shells"]
    limit = column(matrix, "limit")
    shell = column(matrix, "shell")
    assert shell["helper-ps1-7"] == "PowerShell 7.3 and later"
    assert shell["helper-ps1-7-0"] == "PowerShell 7.0 to 7.2"
    assert "before 7.3" not in limit["helper-ps1-7"], limit["helper-ps1-7"]
    assert "before 7.3" in limit["helper-ps1-7-0"], limit["helper-ps1-7-0"]


def test_a_reworded_powershell_threshold_fails_the_binding(tree):
    m = modes()
    assert m.read_wrapper_inputs(tree), "the control must read before the edit"
    edit(tree, POWERSHELL_HELPER, "[version]'7.3'", "[version]'7.4'")
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert "helper-ps1-7-0" in str(error.value)
    assert POWERSHELL_HELPER in str(error.value)


def test_a_reworded_powershell_five_branch_fails_the_binding(tree):
    m = modes()
    edit(
        tree,
        POWERSHELL_HELPER,
        "$PSVersionTable.PSVersion.Major -le 5",
        "$PSVersionTable.PSVersion.Major -le 4",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert "helper-ps1-5-1" in str(error.value)


def test_both_powershell_thresholds_are_in_the_real_helper():
    text = (REPO_ROOT / POWERSHELL_HELPER).read_text(encoding="utf-8")
    assert "[version]'7.3'" in text
    assert "$PSVersionTable.PSVersion.Major -le 5" in text


def test_a_scan_method_nobody_classified_is_refused_naming_it(tree):
    m = modes()
    edit(
        tree,
        ".github/workflows/ash-unified-ci.yml",
        "          - { os: ubuntu-latest, method: python-local, config-file: alpha }\n",
        "          - { os: ubuntu-latest, method: python-local, config-file: alpha }\n"
        "          - { os: ubuntu-latest, method: zsh-helper, config-file: default }\n",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert "zsh-helper" in str(error.value)


def test_a_scan_step_that_stops_passing_the_matrix_method_is_refused(tree):
    m = modes()
    edit(
        tree,
        ".github/workflows/ash-unified-ci.yml",
        "          method: ${{ matrix.method }}\n          os: ${{ matrix.os }}\n",
        "          method: bash\n          os: ${{ matrix.os }}\n",
    )
    with pytest.raises(model().ModelError):
        m.read_wrapper_inputs(tree)


#: A scan step of the scan action rewritten under its own name. Each keeps the line that
#: names the step, and either its call is another program or its gate names another
#: method. ``(row, the text rewritten, what it becomes)``.
SCAN_STEP_REWRITES = [
    pytest.param(
        "ash-bash",
        "else\n          ./ash scan fs . --build-target ci --verbose",
        "else\n          ashv3 scan fs . --build-target ci --verbose",
        id="bash-step-calls-another-program",
    ),
    pytest.param(
        "helper-sh",
        "else\n          invoke-ash scan fs . --build-target ci --verbose",
        "else\n          ./ash scan fs . --build-target ci --verbose",
        id="sh-helper-step-skips-the-helper",
    ),
    pytest.param(
        "helper-ps1-7",
        "} else {\n            Invoke-ASH -BuildTarget ci",
        "} else {\n            & ./ash --build-target ci",
        id="powershell-step-skips-the-helper",
    ),
    pytest.param(
        "ash-bash",
        "      if: inputs.method == 'bash'\n      shell: bash\n",
        "      if: inputs.method == 'sh-helper'\n      shell: bash\n",
        id="bash-step-gated-on-another-method",
    ),
    pytest.param(
        "helper-sh",
        "      if: inputs.method == 'sh-helper'\n      shell: bash\n",
        "      if: inputs.method == 'bash'\n      shell: bash\n",
        id="sh-helper-step-gated-on-another-method",
    ),
    pytest.param(
        "helper-ps1-7",
        "      if: inputs.method == 'powershell'\n      shell: pwsh -File {0}\n",
        "      if: inputs.method == 'bash'\n      shell: pwsh -File {0}\n",
        id="powershell-step-gated-on-another-method",
    ),
]


@pytest.mark.parametrize(("row", "old", "new"), SCAN_STEP_REWRITES)
def test_a_scan_step_rewritten_under_its_own_name_is_refused_naming_its_row(
    tree, row, old, new
):
    m = modes()
    assert m.read_wrapper_inputs(tree), "the control must read before the edit"
    edit(tree, SCAN_ACTION, old, new)
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert row in str(error.value)
    assert SCAN_ACTION in str(error.value)


def test_every_wrapper_a_workflow_runs_binds_its_methods_gate_and_more_than_a_name():
    tested = [wrapper for wrapper in modes()._WRAPPERS if wrapper.method is not None]
    assert tested, "no wrapper names a scan method, so nothing would be checked"
    for wrapper in tested:
        needles = [fact.needle for fact in wrapper.binding]
        gate = f"if: inputs.method == '{wrapper.method}'\n"
        assert any(gate in needle for needle in needles), wrapper.key
        assert len(needles) > 1, wrapper.key


def test_a_planted_wrapper_appears_as_a_row():
    m = modes()
    inputs = m.read_wrapper_inputs(REPO_ROOT)
    planted = m.WrapperInput(
        key="ash-zsh",
        entry="`./ash`",
        shell="bash",
        limit="not declared",
        tested="declared, not tested",
    )
    matrix = m.wrappers_matrix([*inputs, planted])
    assert "ash-zsh" in {row.key for row in matrix.rows}


# ---------------------------------------------------------------------------
# Sandbox backends
# ---------------------------------------------------------------------------


def _sandbox_modes():
    from automated_security_helper.core.enums import SandboxMode

    return {mode.value for mode in SandboxMode} - {"off", "auto"}


def test_the_sandbox_matrix_has_one_row_per_backend_beyond_off_and_auto():
    matrix = real_matrices()["sandbox-backends"]
    assert {row.key for row in matrix.rows} == _sandbox_modes()
    assert matrix.members == _sandbox_modes()


def test_a_planted_backend_appears_as_a_row():
    m = modes()
    inputs = m.read_backend_inputs()
    planted = m.BackendInput(
        name="gvisor",
        platforms=("linux",),
        architectures=("x86-64",),
        needs="the gvisor program",
        auto=(),
    )
    matrix = m.sandbox_matrix([*inputs, planted])
    assert "gvisor" in {row.key for row in matrix.rows}
    assert column(matrix, "auto")["gvisor"] == "not tried by auto"


def test_a_sandbox_mode_with_no_backend_is_refused_naming_it(monkeypatch):
    import automated_security_helper.core.enums as enums

    class Planted(enums.Enum):
        off = "off"
        auto = "auto"
        bwrap = "bwrap"
        firejail = "firejail"
        landlock = "landlock"
        sandbox_exec = "sandbox-exec"
        gvisor = "gvisor"

    monkeypatch.setattr(enums, "SandboxMode", Planted)
    with pytest.raises(model().ModelError) as error:
        modes().read_backend_inputs()
    assert "gvisor" in str(error.value)


@pytest.mark.parametrize("table", ["_BACKEND_FACTS", "_BACKEND_BINDINGS"])
def test_a_declaration_for_a_backend_no_sandbox_mode_selects_is_refused_naming_it(
    monkeypatch, table
):
    m = modes()
    declared = getattr(m, table)
    monkeypatch.setitem(declared, "gvisor", next(iter(declared.values())))
    with pytest.raises(model().ModelError) as error:
        m.read_backend_inputs()
    assert "gvisor" in str(error.value)
    assert table in str(error.value)


def test_a_linux_backend_nobody_classified_for_the_socket_filter_is_refused(
    monkeypatch,
):
    m = modes()
    monkeypatch.setattr(
        m, "_SOCKET_FILTER_BACKENDS", m._SOCKET_FILTER_BACKENDS - {"firejail"}
    )
    with pytest.raises(model().ModelError) as error:
        m.read_backend_inputs()
    assert "firejail" in str(error.value)
    assert "_SOCKET_FILTER_BACKENDS" in str(error.value)


def test_a_linux_backend_declared_not_to_run_the_socket_filter_shows_no_architecture(
    monkeypatch,
):
    m = modes()
    monkeypatch.setattr(
        m, "_SOCKET_FILTER_BACKENDS", m._SOCKET_FILTER_BACKENDS - {"firejail"}
    )
    monkeypatch.setattr(m, "_NO_SOCKET_FILTER_BACKENDS", frozenset({"firejail"}))
    inputs = {item.name: item for item in m.read_backend_inputs()}
    assert inputs["firejail"].architectures == ()
    assert inputs["bwrap"].architectures == inputs["landlock"].architectures
    assert inputs["bwrap"].architectures != ()


def test_each_backends_platform_and_auto_position_come_from_the_backend_tables():
    from automated_security_helper.utils.sandbox import backends

    words = {"linux": "Linux", "darwin": "macOS", "windows": "Windows"}
    matrix = real_matrices()["sandbox-backends"]
    platforms = column(matrix, "platform")
    auto = column(matrix, "auto")
    for name, backend in backends.BACKENDS.items():
        assert platforms[name] == " and ".join(words[p] for p in backend.platforms)
        wanted = [
            f"{order.index(name) + 1} of {len(order)} on {words[platform]}"
            for platform, order in backends.AUTO_ORDER.items()
            if name in order
        ]
        assert auto[name] == (" and ".join(wanted) or "not tried by auto")


def test_the_landlock_requirement_names_the_abi_floor_from_the_backend_module():
    from automated_security_helper.utils.sandbox import backends

    needs = column(real_matrices()["sandbox-backends"], "needs")["landlock"]
    assert f"Landlock ABI {backends.MIN_LANDLOCK_ABI}" in needs
    assert "Linux 6.2" in needs


def test_the_linux_backends_share_the_seccomp_architectures_and_macos_declares_none():
    arches = column(real_matrices()["sandbox-backends"], "architecture")
    assert arches["bwrap"] == arches["firejail"] == arches["landlock"]
    assert arches["landlock"] == "x86-64 and arm64"
    assert arches["sandbox-exec"] == "not declared"


def test_the_architectures_collapse_the_names_that_share_an_audit_architecture():
    m = modes()
    assert m.sandbox_architectures(
        {"x86_64": (0xC000003E,), "aarch64": (0xC00000B7,), "arm64": (0xC00000B7,)}
    ) == ("x86-64", "arm64")
    assert m.sandbox_architectures({"riscv64": (243,)}) == ("riscv64",)


def test_the_architecture_table_is_read_without_importing_the_wrapper_script(tmp_path):
    m = modes()
    real = m.read_seccomp_arches(
        REPO_ROOT / "automated_security_helper/utils/sandbox/landlock_exec.py"
    )
    assert {"x86_64", "aarch64"} <= set(real)
    planted = tmp_path / "landlock_exec.py"
    planted.write_text("ARCHES = dict(x86_64=(1,))\n", encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        m.read_seccomp_arches(planted)
    assert "ARCHES" in str(error.value)


def test_the_sandbox_note_says_which_platforms_have_no_backend():
    from automated_security_helper.utils.sandbox import backends

    notes = " ".join(real_matrices()["sandbox-backends"].notes)
    for platform, order in backends.AUTO_ORDER.items():
        if not order:
            assert platform.capitalize() in notes


# ---------------------------------------------------------------------------
# Pre-commit hooks
# ---------------------------------------------------------------------------


def _hook_ids(root: Path) -> list[str]:
    text = (root / HOOKS).read_text(encoding="utf-8")
    return re.findall(r"^- id: (\S+)", text, re.MULTILINE)


def test_the_hooks_matrix_has_one_row_per_manifest_hook():
    matrix = real_matrices()["pre-commit-hooks"]
    assert {row.key for row in matrix.rows} == set(_hook_ids(REPO_ROOT))
    assert {"ash", "ash-simple-scan", "ash-full-scan"} <= set(matrix.members)


def test_a_planted_hook_id_fails_totality_naming_it(tree):
    m = modes()
    path = tree / HOOKS
    path.write_text(
        path.read_text(encoding="utf-8")
        + "- id: ash-nightly\n"
        + "  name: Nightly\n"
        + "  entry: ashv3 --mode=precommit --staged\n"
        + "  language: python\n"
        + "  pass_filenames: false\n",
        encoding="utf-8",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-nightly" in str(error.value)


def test_a_hook_the_check_dropped_fails_totality_naming_it(tree):
    m = modes()
    edit(
        tree,
        ".github/actions/validate-install/pre-commit.sh",
        'run_hook ash-full-scan "$clean"',
        'echo ash-full-scan "$clean"',
    )
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-full-scan" in str(error.value)


def test_each_hooks_mode_is_read_from_its_entry():
    modes_ = column(real_matrices()["pre-commit-hooks"], "mode")
    assert modes_["ash"] == "`--mode precommit`"
    assert modes_["ash-simple-scan"] == "`--mode precommit`"
    assert modes_["ash-full-scan"] == "`--mode container`"


def test_a_hook_with_no_mode_in_its_entry_is_refused_naming_it(tree):
    m = modes()
    edit(
        tree,
        HOOKS,
        "entry: ashv3 scan fs --mode=container --simple",
        "entry: ashv3 scan fs --simple",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-full-scan" in str(error.value)


def test_a_hook_naming_a_mode_the_enum_lacks_is_refused(tree):
    m = modes()
    edit(
        tree,
        HOOKS,
        "entry: ashv3 scan fs --mode=container --simple",
        "entry: ashv3 scan fs --mode=remote",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "remote" in str(error.value)


def test_the_extra_dependency_of_a_hook_reads_from_the_manifest():
    extras = column(real_matrices()["pre-commit-hooks"], "extras")
    assert extras["ash"] == "`.[cdk]`"
    assert extras["ash-full-scan"] == "none"


def test_the_hook_scanner_sets_are_the_shared_renderers_answers():
    cells = column(real_matrices()["pre-commit-hooks"], "scanner_set")
    modes_ = column(real_matrices()["run-modes"], "scanner_set")
    assert cells["ash"] == cells["ash-simple-scan"] == modes_["precommit"]
    assert cells["ash-full-scan"] == modes_["container"]


def test_the_hook_scanner_set_follows_a_patched_precommit_constant(monkeypatch):
    from automated_security_helper.core import constants

    monkeypatch.setattr(constants, "PRECOMMIT_MODE_SCANNERS", ("bandit",))
    inputs = {item.id: item for item in modes().read_hook_inputs(REPO_ROOT)}
    assert inputs["ash"].scanner_set == "1 (the precommit set)"


def test_the_hook_evidence_follows_the_run_by_the_check_and_the_stub():
    tested = column(real_matrices()["pre-commit-hooks"], "tested")
    assert tested["ash"].startswith("tested on "), tested["ash"]
    assert "windows-latest" in tested["ash"]
    assert "with Python 3.12" in tested["ash"]
    assert tested["ash-simple-scan"] == "declared, not tested"
    assert tested["ash-full-scan"] == "stub runtime: build and run calls checked"


def test_the_hooks_that_run_for_real_run_on_python_312_on_three_latest_images():
    m = modes()
    workflows = m.read_workflows(REPO_ROOT)
    seen = m.hook_observations(workflows)
    labels = {item.label for item in seen}
    assert labels == {"ubuntu-latest", "macos-latest", "windows-latest"}
    assert {item.cell["python-version"] for item in seen} == {"3.12"}


def test_a_pull_request_runs_the_hooks_on_windows_only():
    m = modes()
    seen = m.hook_observations(m.read_workflows(REPO_ROOT))
    on_pull_request = {item.label for item in seen if item.event == "pull_request"}
    assert on_pull_request == {"windows-latest"}


def test_the_run_hooks_expression_reads_one_shape():
    m = modes()
    expression = (
        "${{ matrix.python-version == '3.12' && "
        'contains(fromJSON(\'["ubuntu-latest", "macos-latest", "windows-latest"]\'), '
        "matrix.os) }}"
    )
    assert m.run_hooks_holds(
        expression, {"os": "windows-latest", "python-version": "3.12"}
    )
    assert not m.run_hooks_holds(
        expression, {"os": "windows-latest", "python-version": "3.13"}
    )
    assert not m.run_hooks_holds(
        expression, {"os": "ubuntu-24.04-arm", "python-version": "3.12"}
    )


@pytest.mark.parametrize(
    "expression",
    [
        "${{ matrix.python-version == '3.12' || matrix.os == 'windows-latest' }}",
        "${{ matrix.python-version != '3.12' }}",
        "true",
        "${{ matrix.os == 'windows-latest' }}",
        True,
        None,
    ],
)
def test_a_run_hooks_expression_of_another_shape_is_refused(expression):
    with pytest.raises(model().ModelError):
        modes().run_hooks_holds(expression, {"os": "windows-latest"})


def test_the_hook_step_is_checked_to_run_the_hooks_only_when_asked(tree):
    m = modes()
    edit(
        tree,
        ".github/actions/validate-install/action.yml",
        "inputs.method == 'pre-commit' && inputs.pre-commit-run-hooks == 'true'",
        "inputs.method == 'pre-commit'",
    )
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert ".github/actions/validate-install/action.yml" in str(error.value)


def test_a_planted_hook_appears_as_a_row_with_its_mode():
    m = modes()
    inputs = m.read_hook_inputs(REPO_ROOT)
    planted = m.HookInput(
        id="ash-nightly",
        mode="precommit",
        language="python",
        extras=(".[cdk]",),
        needs="Node.js and npm",
        scanner_set="5 (the precommit set)",
        scanners="`bandit`",
        tested="declared, not tested",
    )
    matrix = m.hooks_matrix([*inputs, planted])
    assert "ash-nightly" in {row.key for row in matrix.rows}
    assert column(matrix, "mode")["ash-nightly"] == "`--mode precommit`"


# ---------------------------------------------------------------------------
# The second sources
# ---------------------------------------------------------------------------


def registry_directory(tmp_path, sections):
    folder = tmp_path / "registry"
    folder.mkdir()
    (folder / "_matrix_destinations.py").write_text(
        "PAGES = ({'file': 'docs/x.md', 'title': 'T', 'source': 's', "
        f"'intro': 'i', 'sections': {tuple(sections)!r}}},)\nBLOCKS = ()\n",
        encoding="utf-8",
    )
    return folder


def test_no_second_source_is_offered_for_a_matrix_no_page_renders(tmp_path):
    m = modes()
    folder = registry_directory(tmp_path, ())
    assert m.ModesCollector(registry_directory=folder).second_sources() == []


def test_the_real_collector_offers_exactly_the_sources_the_real_registry_renders():
    registry = gen().load_destinations(SCRIPTS)
    rendered = {name for spec in registry.pages for name in spec["sections"]}
    offered = {source.matrix for source in modes().COLLECTOR.second_sources()}
    assert offered <= set(MATRIX_NAMES)
    assert offered == (rendered & {"run-modes", "sandbox-backends", "pre-commit-hooks"})


def test_a_registered_family_offers_its_second_source(tmp_path):
    m = modes()
    folder = registry_directory(
        tmp_path, ("run-modes", "sandbox-backends", "pre-commit-hooks")
    )
    sources = m.ModesCollector(registry_directory=folder).second_sources()
    assert {source.matrix for source in sources} == {
        "run-modes",
        "sandbox-backends",
        "pre-commit-hooks",
    }
    for source in sources:
        assert source.header_cell == real_matrices()[source.matrix].columns[0].header


def _second_source_failures(tmp_path, section, drop_last_row=False, monkeypatch=None):
    m, g = modes(), gen()
    folder = registry_directory(tmp_path, (section,))
    collector = m.ModesCollector(registry_directory=folder)
    registry = g.Destinations(
        pages=(
            {
                "file": SUPPORT_PAGE,
                "title": "Support matrix",
                "source": "the code",
                "intro": "How to read a cell.",
                "sections": (section,),
            },
        ),
        blocks=(),
    )
    root = tmp_path / "pages"
    if drop_last_row:
        real = g.render_table
        monkeypatch.setattr(
            g,
            "render_table",
            lambda mx, view, target, rows=None: real(mx, view, target, rows)[:-1],
        )
    g.write_all(root, g.render_all(real_matrices(), registry))
    return g.second_source_failures(
        root, gate().compare_inventories, collectors=[collector], destinations=registry
    )


@pytest.mark.parametrize(
    "section", ["run-modes", "sandbox-backends", "pre-commit-hooks"]
)
def test_the_second_source_is_green_when_the_page_has_every_row(tmp_path, section):
    assert _second_source_failures(tmp_path, section) == []


@pytest.mark.parametrize(
    "section", ["run-modes", "sandbox-backends", "pre-commit-hooks"]
)
def test_the_second_source_goes_red_when_the_renderer_drops_a_row(
    tmp_path, monkeypatch, section
):
    failures = _second_source_failures(
        tmp_path, section, drop_last_row=True, monkeypatch=monkeypatch
    )
    last = real_matrices()[section].rows[-1].key
    assert any(last in failure for failure in failures), failures


def test_the_second_source_for_run_modes_reads_the_enum_not_the_rows():
    from automated_security_helper.core.enums import RunMode

    sources = {
        source.matrix: source
        for source in modes()
        .ModesCollector(registry_directory=None)
        .all_second_sources()
    }
    assert set(sources["run-modes"].names()) == {mode.value for mode in RunMode}
    assert set(sources["sandbox-backends"].names()) == _sandbox_modes()
    assert set(sources["pre-commit-hooks"].names()) == set(_hook_ids(REPO_ROOT))


# ---------------------------------------------------------------------------
# The generator takes the collector
# ---------------------------------------------------------------------------


def test_the_generator_discovers_the_collector_and_collects_five_matrices():
    g = gen()
    found = g.discover_collectors(SCRIPTS)
    assert "modes" in [collector.name for collector in found]
    matrices = g.collect_matrices(
        [collector for collector in found if collector.name == "modes"],
        context(REPO_ROOT),
    )
    assert tuple(matrices) == MATRIX_NAMES


def test_each_matrix_renders_in_both_views_with_the_generators_tables():
    g = gen()
    mod = model()
    target = g.Target(file=SUPPORT_PAGE, support_page=SUPPORT_PAGE, anchors=True)
    for name, matrix in real_matrices().items():
        for view in (mod.README, mod.DOCS):
            lines = g.render_table(matrix, view, target)
            assert len(lines) == len(matrix.rows) + 2, (name, view)


def test_collecting_twice_gives_the_same_rows():
    again = {m.name: m for m in modes().COLLECTOR.collect(context(REPO_ROOT))}
    assert tuple(again) == MATRIX_NAMES
    for name, matrix in real_matrices().items():
        assert [dict(row.cells) for row in again[name].rows] == [
            dict(row.cells) for row in matrix.rows
        ], name


# ---------------------------------------------------------------------------
# Refusals: what each reader stops instead of rendering
# ---------------------------------------------------------------------------
#
# A reader that met a shape it does not know and rendered a row anyway would publish a
# wrong table. The tests above plant the main shapes a reader must refuse. These plant
# the rest, one for each refusal a reader makes, so that a refusal that is deleted, or
# one whose message cannot be built, fails a test and not a reader of the page.

RUN_HOOKS_TEMPLATE = (
    "${{ matrix.python-version == '3.12' && contains(fromJSON('LABELS'), matrix.os) }}"
)
HOOK_BODY = "  entry: ashv3 --mode=precommit\n  language: python\n"
TWIN_HEAD = "kept for configurations that use this id\n"
TWIN_ENTRY = "  entry: ashv3 scan fs --mode=precommit --staged\n"
OCI_RUNNERS = '_OCI_RUNNER_CANDIDATES = ["finch", "docker", "nerdctl", "podman"]'


@functools.lru_cache(maxsize=1)
def registers():
    """The scanner registers of this checkout, read once for the tests that use them."""
    return routes().Registers.read()


def test_every_declared_fact_is_consulted_when_the_matrices_are_collected(
    tree, monkeypatch
):
    m = modes()
    cached_registers = registers()
    cached_workflows = m.read_workflows(tree)
    monkeypatch.setattr(m, "_registers", lambda: cached_registers)
    monkeypatch.setattr(m, "read_workflows", lambda _root: cached_workflows)
    assert m.COLLECTOR.collect(context(tree)), "the control must collect first"
    facts = m.declared_facts()
    for where, fact in facts:
        path = tree / fact.path
        original = path.read_text(encoding="utf-8")
        edited = original.replace(fact.needle, "gone")
        # Two rows can rest on one sentence of one file, so the refusal may name either.
        broken = [
            name
            for name, other in facts
            if other.path == fact.path and other.needle not in edited
        ]
        path.write_text(edited, encoding="utf-8")
        try:
            with pytest.raises(model().ModelError) as error:
                m.COLLECTOR.collect(context(tree))
        finally:
            path.write_text(original, encoding="utf-8")
        assert where in broken, where
        assert any(name in str(error.value) for name in broken), (
            where,
            str(error.value),
        )


def test_the_scanner_registers_that_cannot_be_read_are_refused_naming_the_cause(
    monkeypatch,
):
    shared = routes()

    def unreadable():
        raise shared.RouteError("a scanner class cannot be loaded")

    monkeypatch.setattr(shared.Registers, "read", staticmethod(unreadable))
    with pytest.raises(model().ModelError) as error:
        modes().read_mode_inputs(REPO_ROOT)
    assert "the scanner registers cannot be read" in str(error.value)
    assert "a scanner class cannot be loaded" in str(error.value)


# -- the workflow evidence ---------------------------------------------------


def test_an_event_with_no_word_is_refused_by_the_evidence_phrase():
    with pytest.raises(model().ModelError) as error:
        modes().evidence_phrase([obs("CI", "schedule", "ubuntu-latest")])
    assert "schedule" in str(error.value)


@pytest.mark.parametrize(
    "files",
    [{}, {"other.yml": "name: Other\non: push\njobs: {}\n"}],
    ids=["no workflow", "a workflow with no validator"],
)
def test_a_tree_whose_workflows_run_no_validator_is_refused(tmp_path, files):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_workflows(tmp_path)
    assert "no workflow under .github/workflows" in str(error.value)


@pytest.mark.parametrize(
    "content",
    [
        "name: Broken\non: push\njobs: []\n# ./.github/actions/validate-nix\n",
        b"\xff\xfe ./.github/actions/validate-nix",
    ],
    ids=["a workflow the reader refuses", "a workflow that is not text"],
)
def test_a_workflow_that_names_a_validator_and_cannot_be_read_is_refused_naming_it(
    tmp_path, content
):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    path = folder / "broken.yml"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_workflows(tmp_path)
    assert "broken.yml" in str(error.value)


@pytest.mark.parametrize("labels", ["[a]", "[1]", '[""]', '["windows-latest", 2]'])
def test_run_hooks_runner_labels_that_are_not_a_list_of_names_are_refused(labels):
    expression = RUN_HOOKS_TEMPLATE.replace("LABELS", labels)
    with pytest.raises(model().ModelError) as error:
        modes().run_hooks_holds(expression, {"os": "windows-latest"})
    assert "runner labels" in str(error.value)


def test_an_empty_list_of_runner_labels_runs_the_hooks_nowhere():
    expression = RUN_HOOKS_TEMPLATE.replace("LABELS", "[]")
    cell = {"os": "windows-latest", "python-version": "3.12"}
    assert modes().run_hooks_holds(expression, cell) is False


def test_a_validate_install_step_with_a_method_expression_of_its_own_is_refused():
    step = {"with": {"method": "${{ inputs.method }}"}}
    with pytest.raises(model().ModelError) as error:
        modes()._runs_hooks(step, {"os": "windows-latest"})
    assert "inputs.method" in str(error.value)


def test_a_validate_install_step_runs_the_hooks_for_the_pre_commit_method_only():
    m = modes()
    guard = RUN_HOOKS_TEMPLATE.replace("LABELS", '["windows-latest"]')
    leg = {"os": "windows-latest", "python-version": "3.12", "method": "pre-commit"}
    step = {"with": {"method": "${{ matrix.method }}", "pre-commit-run-hooks": guard}}
    assert m._runs_hooks(step, leg) is True
    assert m._runs_hooks(step, {**leg, "method": "python-local"}) is False
    assert m._runs_hooks({"with": {"method": "pre-commit"}}, leg) is False
    assert m._runs_hooks({}, leg) is False


# -- run modes ---------------------------------------------------------------


@pytest.mark.parametrize(
    "assignment",
    [
        '_OCI_RUNNER_CANDIDATES = "docker"',
        "_OCI_RUNNER_CANDIDATES = []",
        '_OCI_RUNNER_CANDIDATES = ["docker", 3]',
        '_OCI_RUNNER_CANDIDATES = ["docker", ""]',
    ],
)
def test_a_container_runtime_list_that_is_not_a_list_of_names_is_refused(
    tree, assignment
):
    edit(tree, RUN_CONTAINER_PY, OCI_RUNNERS, assignment)
    with pytest.raises(model().ModelError) as error:
        modes().read_mode_inputs(tree, registers())
    assert "_OCI_RUNNER_CANDIDATES" in str(error.value)


def test_the_container_row_follows_the_order_of_the_runtimes_the_code_lists(tree):
    edit(
        tree,
        RUN_CONTAINER_PY,
        OCI_RUNNERS,
        '_OCI_RUNNER_CANDIDATES = ["podman", "finch"]',
    )
    inputs = {item.value: item for item in modes().read_mode_inputs(tree, registers())}
    assert inputs["container"].needs.endswith("podman or finch, tried in that order")


def test_a_second_container_requirement_of_a_run_mode_is_shown_after_the_runtimes(
    monkeypatch,
):
    m = modes()
    facts = m._MODE_FACTS["container"]
    extra = m.Cited(
        "a second requirement",
        m.SCAN_PY,
        "'container' builds the ASH container",
    )
    planted = dataclasses.replace(facts, needs=(*facts.needs, extra))
    monkeypatch.setitem(m._MODE_FACTS, "container", planted)
    inputs = {item.value: item for item in m.read_mode_inputs(REPO_ROOT, registers())}
    needs = inputs["container"].needs
    assert "tried in that order" in needs, needs
    assert needs.endswith("; a second requirement"), needs


def test_a_second_container_requirement_of_a_hook_is_shown_after_the_runtimes(
    monkeypatch,
):
    m = modes()
    group = m._HOOK_NEEDS["container"]
    extra = m.Cited(
        "a second requirement",
        HOOKS,
        "the host needs a container runtime (finch, docker, nerdctl or podman)",
    )
    monkeypatch.setitem(m._HOOK_NEEDS, "container", (*group, extra))
    inputs = {item.id: item for item in m.read_hook_inputs(REPO_ROOT)}
    needs = inputs["ash-full-scan"].needs
    assert "tried in that order" in needs, needs
    assert needs.endswith("; a second requirement"), needs


def test_a_third_landlock_requirement_is_shown_in_the_needs_cell(monkeypatch):
    m = modes()
    extra = m.Cited("a third requirement", m.BACKENDS_PY, "MIN_LANDLOCK_ABI = 3")
    monkeypatch.setitem(
        m._BACKEND_FACTS, "landlock", (*m._BACKEND_FACTS["landlock"], extra)
    )
    needs = {item.name: item.needs for item in m.read_backend_inputs()}["landlock"]
    assert needs.endswith("and a third requirement"), needs


def test_a_run_mode_with_no_provisioning_recipe_is_refused_naming_it(monkeypatch):
    m = modes()
    monkeypatch.delitem(m._MODE_PROVISIONS, "nix")
    with pytest.raises(model().ModelError) as error:
        m.read_mode_inputs(REPO_ROOT, registers())
    assert "'nix'" in str(error.value)
    assert "_MODE_PROVISIONS" in str(error.value)


def test_declared_facts_for_a_mode_the_enumeration_lost_are_refused_naming_it(
    monkeypatch,
):
    m = modes()
    monkeypatch.setitem(m._MODE_FACTS, "remote", m._MODE_FACTS["nix"])
    with pytest.raises(model().ModelError) as error:
        m.read_mode_inputs(REPO_ROOT, registers())
    assert "remote" in str(error.value)


def test_a_refusal_of_the_scanner_reader_is_refused_naming_the_mode(monkeypatch):
    shared = routes()

    def failing(env, regs=None):
        raise shared.RouteError("the register has no row for it")

    monkeypatch.setattr(shared, "scanners_for", failing)
    with pytest.raises(model().ModelError) as error:
        modes().read_mode_inputs(REPO_ROOT, registers())
    assert "the register has no row for it" in str(error.value)
    assert "run mode" in str(error.value)


def test_a_mode_for_which_the_reader_names_no_scanner_is_refused(monkeypatch):
    shared = routes()
    monkeypatch.setattr(
        shared, "scanner_names", lambda _availability: shared.Names((), ())
    )
    with pytest.raises(model().ModelError) as error:
        modes().read_mode_inputs(REPO_ROOT, registers())
    assert "names no scanner" in str(error.value)


def _cdk_nag_availability(*reasons, status=None):
    """An availability with one cdk-nag row for each reason, missing unless told."""
    status = routes().Status.MISSING if status is None else status
    return SimpleNamespace(
        rows=[
            SimpleNamespace(scanner="cdk-nag", status=status, reason=text)
            for text in reasons
        ]
    )


def test_the_nix_sentence_about_the_cdk_extra_is_refused_when_the_reader_drops_it():
    m = modes()
    m._expect_nix_cdk(
        _cdk_nag_availability("it needs the cdk extra, which the shell lacks")
    )
    for refused in (
        _cdk_nag_availability("it is not installed"),
        _cdk_nag_availability(),
        _cdk_nag_availability("the cdk extra", "the cdk extra"),
    ):
        with pytest.raises(model().ModelError) as error:
            m._expect_nix_cdk(refused)
        assert "cdk-nag" in str(error.value)


@pytest.mark.parametrize("reason", [None, ""])
def test_a_cdk_nag_row_with_no_reason_is_refused_and_does_not_crash(reason):
    with pytest.raises(model().ModelError) as error:
        modes()._expect_nix_cdk(_cdk_nag_availability(reason))
    assert "cdk-nag" in str(error.value)


def test_a_cdk_nag_row_that_reads_available_is_refused_whatever_its_reason_says():
    available = routes().Status.AVAILABLE
    refused = _cdk_nag_availability("it needs the cdk extra", status=available)
    with pytest.raises(model().ModelError) as error:
        modes()._expect_nix_cdk(refused)
    assert "cdk-nag" in str(error.value)


# -- the flake ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ('let note = "never closed;\n', "a string that is never closed"),
        ("let note = ''never closed;\n", "a string that is never closed"),
        ('let note = "${ never closed', "an interpolation that is never closed"),
        ("let /* never closed\n", "a comment that is never closed"),
    ],
)
def test_a_flake_that_leaves_a_string_an_interpolation_or_a_comment_open_is_refused(
    text, fragment
):
    with pytest.raises(model().ModelError) as error:
        modes().flake_systems(text)
    assert fragment in str(error.value)
    assert "flake.nix: line 1" in str(error.value)


def test_a_flake_refusal_names_the_line_the_open_string_began_on():
    with pytest.raises(model().ModelError) as error:
        modes().flake_systems('let\n  a = 1;\n  note = "never closed;\n')
    assert "flake.nix: line 3" in str(error.value)


def test_a_flake_systems_binding_through_an_attribute_path_is_refused():
    with pytest.raises(model().ModelError) as error:
        modes().flake_systems('{ lib.systems = [ "x86_64-linux" ]; }')
    assert "attribute path" in str(error.value)


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("systems =", "the end of the file"),
        ('systems = [ "x86_64-linux"', "never closed"),
        ('systems = [ "x86_64-linux" ]', "the end of the file"),
    ],
)
def test_a_flake_cut_off_inside_the_systems_binding_is_refused(text, fragment):
    with pytest.raises(model().ModelError) as error:
        modes().flake_systems(text)
    assert fragment in str(error.value)


def test_the_flake_lexer_reads_strings_and_comments_inside_an_interpolation():
    text = (
        'note = "${ builtins.toString "}" # } is not the end\n'
        '  }";\n'
        'systems = [ "x86_64-linux" ];\n'
    )
    assert modes().flake_systems(text) == ("x86_64-linux",)


def test_a_quoted_systems_name_is_the_binding_too():
    text = '{ "systems" = [ "x86_64-linux" ]; }'
    assert modes().flake_systems(text) == ("x86_64-linux",)


def test_a_runner_label_is_a_machine_of_one_nix_system():
    m = modes()
    assert m._runner_system("ubuntu-latest") == "x86_64-linux"
    assert m._runner_system("ubuntu-24.04-arm") == "aarch64-linux"
    assert m._runner_system("macos-15") == "aarch64-darwin"
    assert m._runner_system("windows-latest") is None


def test_a_runner_architecture_with_no_nix_word_is_refused(monkeypatch):
    reader = ci_matrix()
    monkeypatch.setitem(
        reader.RUNNER_LABELS,
        "ubuntu-riscv",
        reader.RunnerLabel("ubuntu-riscv", "linux", "riscv64", None),
    )
    with pytest.raises(model().ModelError) as error:
        modes()._runner_system("ubuntu-riscv")
    assert "riscv64" in str(error.value)


def test_a_nix_leg_on_a_system_the_flake_does_not_declare_is_refused_naming_it(tree):
    flake = (
        "{ outputs = { self }: let\n"
        '  systems = [ "x86_64-linux" "aarch64-linux" ];\n'
        "in { }; }\n"
    )
    (tree / FLAKE).write_text(flake, encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_nix_inputs(tree)
    assert "aarch64-darwin" in str(error.value)
    assert FLAKE in str(error.value)


# -- the wrappers ------------------------------------------------------------


def test_a_script_that_cannot_be_read_is_refused_naming_it(tmp_path, tree):
    m = modes()
    with pytest.raises(model().ModelError) as error:
        m.shebang_of(tmp_path, "missing.sh")
    assert "missing.sh" in str(error.value)
    (tree / "ash").unlink()
    with pytest.raises(model().ModelError) as error:
        m.read_wrapper_inputs(tree)
    assert "ash" in str(error.value)


# -- the sandbox -------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "fragment"),
    [
        ("ARCHES = {\n", "cannot be read as Python"),
        ("OTHER = 1\n", "has no top-level assignment of ARCHES"),
        ("ARCHES: dict\n", "has no top-level assignment of ARCHES"),
        ("ARCHES = {}\nARCHES = {}\n", "assigns ARCHES more than once"),
        ("ARCHES = [1, 2]\n", "ARCHES is not a table of architectures"),
        ("ARCHES = {}\n", "ARCHES is not a table of architectures"),
        ("ARCHES = {'x86_64': 1}\n", "is not a tuple that starts with the audit"),
        ("ARCHES = {'x86_64': ()}\n", "is not a tuple that starts with the audit"),
        ("ARCHES = {'x86_64': ('a',)}\n", "is not a tuple that starts with the audit"),
        ("ARCHES = {1: (1,)}\n", "is not a tuple that starts with the audit"),
    ],
)
def test_the_architecture_reader_refuses_what_is_not_a_table(
    tmp_path, source, fragment
):
    planted = tmp_path / "landlock_exec.py"
    planted.write_text(source, encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_seccomp_arches(planted)
    assert fragment in str(error.value)


def test_the_architecture_reader_refuses_a_file_that_is_not_there(tmp_path):
    with pytest.raises(model().ModelError) as error:
        modes().read_seccomp_arches(tmp_path / "gone.py")
    assert "gone.py" in str(error.value)


def test_a_backend_no_sandbox_mode_selects_is_refused_naming_it(monkeypatch):
    from automated_security_helper.utils.sandbox import backends

    monkeypatch.setitem(backends.BACKENDS, "gvisor", backends.BACKENDS["bwrap"])
    with pytest.raises(model().ModelError) as error:
        modes().read_backend_inputs()
    assert "gvisor" in str(error.value)


def test_a_backend_with_no_declared_requirement_is_refused_naming_it(monkeypatch):
    m = modes()
    monkeypatch.delitem(m._BACKEND_FACTS, "firejail")
    with pytest.raises(model().ModelError) as error:
        m.read_backend_inputs()
    assert "firejail" in str(error.value)


def test_an_auto_order_that_names_no_backend_is_refused(monkeypatch):
    from automated_security_helper.utils.sandbox import backends

    monkeypatch.setitem(
        backends.AUTO_ORDER, "linux", (*backends.AUTO_ORDER["linux"], "gvisor")
    )
    with pytest.raises(model().ModelError) as error:
        modes().read_backend_inputs()
    assert "AUTO_ORDER for linux" in str(error.value)
    assert "gvisor" in str(error.value)


def test_a_platform_the_table_has_no_word_for_is_refused_naming_it():
    m = modes()
    planted = m.BackendInput(
        name="plan9fs", platforms=("plan9",), architectures=(), needs="a plan", auto=()
    )
    with pytest.raises(model().ModelError) as error:
        m.sandbox_matrix([planted])
    assert "plan9" in str(error.value)


# -- the pre-commit hooks ----------------------------------------------------


@pytest.mark.parametrize(
    ("manifest", "fragment"),
    [
        ("id: ash\n", "is not a list of hooks"),
        ("[]\n", "is not a list of hooks"),
        ("- ash\n", "hook 1 is not a mapping"),
        ("- name: no id\n" + HOOK_BODY, "hook 1 has no usable id (None)"),
        ("- id: Ash_Hook\n" + HOOK_BODY, "no usable id ('Ash_Hook')"),
        ("- id: ash\n" + HOOK_BODY + "- id: ash\n" + HOOK_BODY, "'ash' is given twice"),
        ("- id: ash\n  language: python\n", "the hook 'ash' has no entry"),
        (
            "- id: ash\n  entry: ashv3 --mode=precommit\n",
            "the hook 'ash' has no language",
        ),
        ("- id: ash\n  entry: ''\n  language: python\n", "the hook 'ash' has no entry"),
        (
            "- id: ash\n" + HOOK_BODY + "  additional_dependencies: .[cdk]\n",
            "not a list of names",
        ),
        (
            "- id: ash\n" + HOOK_BODY + "  additional_dependencies: [1]\n",
            "not a list of names",
        ),
        ("- id: [unclosed\n", "not valid YAML"),
    ],
)
def test_a_hook_manifest_the_reader_cannot_use_is_refused(tree, manifest, fragment):
    (tree / HOOKS).write_text(manifest, encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_hook_inputs(tree)
    assert fragment in str(error.value)


def test_a_twin_hook_the_check_runs_is_refused(tree):
    path = tree / PRE_COMMIT_SH
    script = path.read_text(encoding="utf-8")
    path.write_text(script + '\nrun_hook ash-simple-scan "$clean"\n', encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_hook_inputs(tree)
    assert "ash-simple-scan" in str(error.value)
    assert "twin" in str(error.value)


def test_a_hook_the_check_runs_and_the_manifest_lacks_is_refused(tree):
    path = tree / PRE_COMMIT_SH
    script = path.read_text(encoding="utf-8")
    path.write_text(script + '\nrun_hook ash-ghost "$clean"\n', encoding="utf-8")
    with pytest.raises(model().ModelError) as error:
        modes().read_hook_inputs(tree)
    assert "ash-ghost" in str(error.value)
    assert "does not define" in str(error.value)


def test_a_declared_check_for_a_hook_the_manifest_lost_is_refused(tree, monkeypatch):
    m = modes()
    monkeypatch.setitem(m._HOOK_CHECKS, "ash-ghost", m._HOOK_CHECKS["ash"])
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-ghost" in str(error.value)
    assert "no longer defines" in str(error.value)


def test_a_twin_of_a_hook_the_manifest_lacks_is_refused(tree, monkeypatch):
    m = modes()
    twin = dataclasses.replace(m._HOOK_CHECKS["ash-simple-scan"], twin_of="ash-ghost")
    monkeypatch.setitem(m._HOOK_CHECKS, "ash-simple-scan", twin)
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-ghost" in str(error.value)


@pytest.mark.parametrize(
    ("old", "new", "key"),
    [
        (
            TWIN_HEAD + TWIN_ENTRY,
            TWIN_HEAD + TWIN_ENTRY.replace("--staged", "--staged --quiet"),
            "entry",
        ),
        (
            TWIN_HEAD + TWIN_ENTRY + "  language: python\n",
            TWIN_HEAD + TWIN_ENTRY + "  language: system\n",
            "language",
        ),
        (
            "  pass_filenames: false\n  args: []\n# `language: python`, not",
            "  pass_filenames: true\n  args: []\n# `language: python`, not",
            "pass_filenames",
        ),
        *[
            (
                "  pass_filenames: false\n  args: []\n# `language: python`, not",
                (
                    f"  pass_filenames: false\n  args: []\n  {key}: {value}\n"
                    "# `language: python`, not"
                ),
                key,
            )
            for key, value in (
                ("stages", "[pre-push]"),
                ("files", "src"),
                ("types", "[python]"),
                ("exclude", "tests"),
                ("always_run", "true"),
            )
        ],
    ],
)
def test_a_twin_that_differs_from_its_original_is_refused_naming_the_key(
    tree, old, new, key
):
    edit(tree, HOOKS, old, new)
    with pytest.raises(model().ModelError) as error:
        modes().read_hook_inputs(tree)
    assert f"their {key} differ" in str(error.value)


def test_a_twin_may_differ_from_its_original_in_its_name_and_description_only(tree):
    edit(
        tree,
        HOOKS,
        "  description: Same hook as `ash`; kept for configurations that use this id\n",
        "  description: A different sentence for a reader of the manifest\n",
    )
    inputs = {item.id: item for item in modes().read_hook_inputs(tree)}
    assert inputs["ash-simple-scan"].tested == "declared, not tested"


def test_a_twin_of_a_hook_the_check_does_not_run_is_refused(tree, monkeypatch):
    m = modes()
    path = tree / HOOKS
    path.write_text(
        path.read_text(encoding="utf-8")
        + "- id: ash-nightly\n"
        + "  name: Use ASH for SAST/IaC/Secrets scanning\n"
        + "  description: Same hook as `ash-simple-scan`\n"
        + TWIN_ENTRY
        + "  language: python\n"
        + '  additional_dependencies: [".[cdk]"]\n'
        + "  pass_filenames: false\n"
        + "  args: []\n",
        encoding="utf-8",
    )
    chain = dataclasses.replace(
        m._HOOK_CHECKS["ash-simple-scan"], twin_of="ash-simple-scan"
    )
    monkeypatch.setitem(m._HOOK_CHECKS, "ash-nightly", chain)
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "ash-nightly" in str(error.value)
    assert "does not run" in str(error.value)


def test_a_mode_with_no_declared_host_needs_is_refused_naming_it(tree, monkeypatch):
    m = modes()
    monkeypatch.delitem(m._HOOK_NEEDS, "precommit")
    with pytest.raises(model().ModelError) as error:
        m.read_hook_inputs(tree)
    assert "'precommit'" in str(error.value)
    assert "_HOOK_NEEDS" in str(error.value)


# -- the state phrases and the registry --------------------------------------


def test_a_state_phrase_no_note_explains_is_refused(monkeypatch):
    m = modes()
    notes = {key: text for key, text in m._STATE_NOTES.items() if key != m.UNTESTED}
    monkeypatch.setattr(m, "_STATE_NOTES", notes)
    with pytest.raises(model().ModelError) as error:
        m.nix_matrix(m.read_nix_inputs(REPO_ROOT))
    assert m.UNTESTED in str(error.value)


def _registry_with(tmp_path, text):
    folder = tmp_path / "registry"
    folder.mkdir()
    (folder / "_matrix_destinations.py").write_text(text, encoding="utf-8")
    return folder


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("PAGES = {}\n", "PAGES is not a tuple of entries"),
        ("PAGES = ({'file': 'x.md'},)\n", "a PAGES entry has no sections"),
        ("PAGES = ('x',)\n", "a PAGES entry has no sections"),
        ("PAGES = ({'sections': 'run-modes'},)\n", "a PAGES entry has no sections"),
        ("BLOCKS = ()\n", "has no top-level assignment of PAGES"),
        ("PAGES = (\n", "cannot be read as Python"),
    ],
)
def test_a_registry_the_collector_cannot_read_is_refused(tmp_path, text, fragment):
    folder = _registry_with(tmp_path, text)
    with pytest.raises(model().ModelError) as error:
        modes().ModesCollector(registry_directory=folder).second_sources()
    assert fragment in str(error.value)


def test_a_section_that_is_not_a_name_is_left_out_of_what_a_page_renders(tmp_path):
    folder = _registry_with(tmp_path, "PAGES = ({'sections': ('run-modes', 7)},)\n")
    sources = modes().ModesCollector(registry_directory=folder).second_sources()
    assert [source.matrix for source in sources] == ["run-modes"]
