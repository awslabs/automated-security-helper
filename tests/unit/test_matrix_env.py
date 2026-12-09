# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environments collector: platforms, Python versions, install channels, extras and
ASH version upgrades.

``scripts/_matrix_env.py`` turns what the repository states about where ASH runs into
five matrices for the support-matrix generator. Several of those facts have no source in
code (the install page's platform sentence, the status of each install channel, the
purpose of each extra), so the module declares them once and these tests bind each
declaration to what it describes. A collector that accepted any workflow, any method and
any extra would pass every positive test below, so the tests first plant what must be
refused (an install method no channel row names, an extra with no purpose, a runner
label the CI matrix reader does not list, a job the reader cannot read) and then show
the shipped tree passes. The CI evidence is read only through scripts/_ci_matrix.py,
and every test that plants a change to a workflow edits a copy of it in a temporary
tree.

Each test imports the script it checks inside the test, so a script that is missing
fails its own tests and no others.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from tests.utils.ci_matrix_loader import load_ci_matrix

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
SUPPORT_PAGE = "docs/content/reference/support-matrix.md"

UNIFIED = ".github/workflows/ash-unified-ci.yml"
METHODS = ".github/workflows/ash-install-methods.yml"
UPGRADES = ".github/workflows/ash-upgrade-paths.yml"
PYPROJECT = "pyproject.toml"
FORMULA = "Formula/ash.rb"
DOCKERFILE = "Dockerfile"
RECORD = "scripts/platform_wheels.json"
#: The files of the repository the collector reads, copied into a planted tree.
TREE_FILES = (PYPROJECT, FORMULA, DOCKERFILE, RECORD, UNIFIED, METHODS, UPGRADES)

MATRIX_NAMES = (
    "ash-platforms",
    "python-versions",
    "ash-install-channels",
    "extras",
    "ash-version-upgrades",
)

#: Text of the files above that a test plants a change into, as the files hold it.
OS_AXIS = (
    "os: [ubuntu-latest, ubuntu-24.04-arm, macos-latest, macos-15, windows-latest]"
)
METHODS_AXIS = (
    "method: [pip, pipx, uvx, homebrew, pre-commit, podman, finch, nerdctl, mcp, nix]"
)
UNIFIED_AXIS = "method: [bundle, homebrew, podman, finch, nerdctl]"
VALIDATE_STEP = (
    "|| matrix.method == 'pre-commit'\n        uses: ./.github/actions/validate-install"
)
CLASSIFIER_310 = '"Programming Language :: Python :: 3.10",'
CLASSIFIER_311 = '"Programming Language :: Python :: 3.11",'


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def env():
    return _script("_matrix_env")


def model():
    return _script("_support_model")


def gen():
    return _script("generate_support_matrices")


def gate():
    """scripts/verify_docs_freshness.py, loaded by path as the other tests load it."""
    name = "_ash_docs_gate_for_env_matrices"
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


# ---------------------------------------------------------------------------
# Planted trees and small readers
# ---------------------------------------------------------------------------


def planted_tree(tmp_path, edits=None):
    """A copy of the files the collector reads, with each ``(old, new)`` edit applied.

    An edit whose ``old`` text is not in the file exactly once fails the test, so a
    plant that matched nothing cannot leave a control reading the shipped tree.
    """
    root = tmp_path / "tree"
    for rel in TREE_FILES:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for old, new in (edits or {}).get(rel, ()):
            assert text.count(old) == 1, f"the plant {old!r} is not once in {rel}"
            text = text.replace(old, new)
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def plant_record(root, mutate):
    """Change the copied platform wheels record: ``mutate`` gets its ``sets``."""
    path = root / RECORD
    record = json.loads(path.read_text(encoding="utf-8"))
    mutate(record["sets"])
    path.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def by_name(matrices):
    return {matrix.name: matrix for matrix in matrices}


def rows_of(matrix):
    return {row.key: dict(row.cells) for row in matrix.rows}


def collect(root, scanner_pins=None):
    """The five matrices of the tree at ``root`` by name, with the pins planted."""
    return by_name(
        env().environment_matrices(
            root, scanner_pins={} if scanner_pins is None else scanner_pins
        )
    )


def groups_of(cell):
    """A ``tested on`` cell as ``{workflow: [event words]}``."""
    assert cell.startswith("tested on "), cell
    groups = {}
    for group in cell.removeprefix("tested on ").split("; "):
        match = re.fullmatch(r"(.+) \((ash-[a-z-]+\.yml)\)", group)
        assert match, f"{group!r} in {cell!r}"
        groups[match.group(2)] = match.group(1).split(", ")
    return groups


@pytest.fixture(scope="module")
def shipped():
    """The matrices of this checkout, the scanner pins read from the real facets."""
    return by_name(env().environment_matrices(REPO_ROOT))


# ---------------------------------------------------------------------------
# The collector and its five matrices
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_collector_returns_the_five_environment_matrices_in_order(shipped):
    assert tuple(shipped) == MATRIX_NAMES
    assert env().MATRIX_NAMES == MATRIX_NAMES
    assert [matrix.title for matrix in shipped.values()] == [
        "ASH platforms",
        "Python versions",
        "ASH install channels",
        "Extras",
        "ASH version upgrades",
    ]


@pytest.mark.unit
def test_the_generator_finds_the_collector_and_collects_its_matrices():
    g, m, e = gen(), model(), env()
    found = [c for c in g.discover_collectors(SCRIPTS) if c.name == "environments"]
    assert len(found) == 1
    matrices = g.collect_matrices(found, m.CollectContext(docs_root=REPO_ROOT))
    assert tuple(matrices) == e.MATRIX_NAMES


@pytest.mark.unit
def test_every_matrix_has_both_views_and_stays_inside_the_readme_budget(shipped):
    m = model()
    for matrix in shipped.values():
        assert matrix.columns_in(m.README), matrix.name
        assert matrix.columns_in(m.DOCS), matrix.name
        m.check_readme_budget(
            len(matrix.columns_in(m.README)), len(matrix.rows), where=matrix.name
        )


@pytest.mark.unit
def test_two_collections_render_the_same_bytes():
    g, m, e = gen(), model(), env()

    def rendered():
        text = []
        for matrix in e.environment_matrices(REPO_ROOT, scanner_pins={}):
            for view, anchors in ((m.README, False), (m.DOCS, True)):
                target = g.Target(
                    file=SUPPORT_PAGE if anchors else "README.md",
                    support_page=SUPPORT_PAGE,
                    anchors=anchors,
                )
                text += g.render_table(matrix, view, target)
        return text

    assert rendered() == rendered()


@pytest.mark.unit
def test_the_module_reads_the_platform_only_through_the_workflows():
    source = Path(env().__file__).read_text(encoding="utf-8")
    assert model().platform_reads(source) == []


@pytest.mark.unit
def test_loading_the_module_imports_no_ash():
    tree = ast.parse(Path(env().__file__).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            continue
        assert not any(name.startswith("automated_security_helper") for name in names)


@pytest.mark.unit
def test_no_matrix_says_upgrade_paths_and_the_upgrades_matrix_is_titled_for_versions(
    shipped,
):
    matrix = shipped["ash-version-upgrades"]
    assert matrix.title == "ASH version upgrades"
    texts = [matrix.title, matrix.intro, *matrix.notes]
    texts += [column.header for column in matrix.columns]
    texts += [column.source for column in matrix.columns]
    texts += [cell for row in matrix.rows for cell in row.cells.values()]
    assert not [t for t in texts if re.search(r"upgrade paths", t, re.IGNORECASE)]


@pytest.mark.unit
def test_declared_status_and_ci_evidence_never_share_a_column(shipped):
    e = env()
    for matrix in shipped.values():
        roles = e.COLUMN_ROLES[matrix.name]
        assert set(roles) == {column.key for column in matrix.columns}, matrix.name
        for column in matrix.columns:
            role = roles[column.key]
            assert role in ("name", "declared", "evidence", "measured"), column.key
            for row in matrix.rows:
                cell = row.cells[column.key]
                where = f"{matrix.name}/{row.key}/{column.key}: {cell!r}"
                if role == "evidence":
                    if column.kind == "state":
                        assert cell.startswith(("tested on ", "not tested")), where
                else:
                    assert "tested" not in cell, where
                    assert ".yml" not in cell, where
                    assert "current image" not in cell, where
                if role == "declared" and column.kind == "state":
                    assert cell in ("yes", "no", "not declared"), where


# ---------------------------------------------------------------------------
# CI evidence: the cell, the runner labels and the CI matrix reader
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_a_ci_cell_names_each_workflow_with_its_events_in_a_fixed_order():
    e = env()
    cell = e.ci_cell(
        {
            "ash-install-methods.yml": {"workflow_dispatch", "pull_request"},
            "ash-unified-ci.yml": {"merge_group", "push", "pull_request"},
        },
        {("ash-install-methods.yml", "pull_request"): True},
    )
    assert cell == (
        "tested on push, merge queue, pull requests (ash-unified-ci.yml); "
        "path-filtered pull requests, manual runs (ash-install-methods.yml)"
    )
    assert e.ci_cell({}, {}) == "not tested"
    assert e.ci_cell({"ash-unified-ci.yml": set()}, {}) == "not tested"


@pytest.mark.unit
def test_a_latest_label_is_the_label_with_githubs_current_image_and_no_version():
    e = env()
    assert e.image_word("ubuntu-latest") == "ubuntu-latest (GitHub's current image)"
    assert e.image_word("windows-latest") == "windows-latest (GitHub's current image)"
    assert e.image_word("ubuntu-24.04") == "ubuntu-24.04"
    assert e.image_word("macos-15") == "macos-15"


@pytest.mark.unit
@pytest.mark.parametrize(
    "label,platform",
    [
        ("ubuntu-latest", "linux-x86-64"),
        ("ubuntu-24.04", "linux-x86-64"),
        ("ubuntu-24.04-arm", "linux-arm64"),
        ("macos-latest", "macos-apple-silicon"),
        ("macos-15", "macos-apple-silicon"),
        ("windows-latest", "windows-x86-64"),
    ],
)
def test_each_runner_label_the_workflows_use_is_one_platform_row(label, platform):
    assert env().platform_of_label(label) == platform


@pytest.mark.unit
def test_a_runner_for_intel_macs_or_windows_on_arm_would_make_those_rows_tested(
    monkeypatch,
):
    e, ci = env(), load_ci_matrix()
    monkeypatch.setitem(
        ci.RUNNER_LABELS,
        "macos-13",
        ci.RunnerLabel("macos-13", "macos", "x86_64", "13"),
    )
    monkeypatch.setitem(
        ci.RUNNER_LABELS,
        "windows-11-arm",
        ci.RunnerLabel("windows-11-arm", "windows", "arm64", "11"),
    )
    assert e.platform_of_label("macos-13") == "macos-intel"
    assert e.platform_of_label("windows-11-arm") == "windows-arm64"


@pytest.mark.unit
def test_a_linux_image_with_no_recorded_c_library_is_refused(monkeypatch):
    e, m, ci = env(), model(), load_ci_matrix()
    monkeypatch.setitem(
        ci.RUNNER_LABELS,
        "debian-12",
        ci.RunnerLabel("debian-12", "linux", "x86_64", "12"),
    )
    with pytest.raises(m.ModelError, match="debian-12"):
        e.platform_of_label("debian-12")


@pytest.mark.unit
def test_a_runs_on_label_missing_from_the_runner_table_fails_in_the_reader(tmp_path):
    e, m, ci = env(), model(), load_ci_matrix()
    root = planted_tree(
        tmp_path,
        {
            METHODS: [
                (
                    OS_AXIS,
                    OS_AXIS.replace("windows-latest]", "windows-latest, windows-9000]"),
                )
            ]
        },
    )
    with pytest.raises(m.ModelError, match="windows-9000") as excinfo:
        e.read_ci(root)
    assert isinstance(excinfo.value.__cause__, ci.UnknownRunnerLabel)
    e.read_ci(REPO_ROOT)


@pytest.mark.unit
def test_an_evidence_job_with_a_job_level_condition_is_refused(tmp_path):
    e, m = env(), model()
    root = planted_tree(
        tmp_path,
        {
            UNIFIED: [
                (
                    "  unit-test-linux:\n    name:",
                    "  unit-test-linux:\n    if: github.event_name == 'push'\n    name:",
                )
            ]
        },
    )
    with pytest.raises(m.ModelError, match="unit-test-linux"):
        e.read_ci(root)


@pytest.mark.unit
def test_an_evidence_job_that_runs_in_a_container_is_refused(tmp_path):
    e, m = env(), model()
    root = planted_tree(
        tmp_path,
        {
            METHODS: [
                (
                    "  validate:\n    name:",
                    "  validate:\n    container: python:3.12-alpine\n    name:",
                )
            ]
        },
    )
    with pytest.raises(m.ModelError, match="container"):
        e.read_ci(root)


@pytest.mark.unit
def test_an_evidence_job_pattern_that_matches_no_job_is_refused(tmp_path):
    e, m = env(), model()
    root = planted_tree(
        tmp_path,
        {
            UNIFIED: [
                ("  install-validation:\n    name:", "  install-checks:\n    name:")
            ]
        },
    )
    with pytest.raises(m.ModelError, match="install-validation"):
        e.read_ci(root)


@pytest.mark.unit
def test_a_leg_validates_the_methods_whose_steps_run_in_it():
    legs = env().read_ci(REPO_ROOT).legs
    macos_push = [
        leg.methods
        for leg in legs
        if (leg.workflow, leg.job, leg.event)
        == (
            "ash-unified-ci.yml",
            "install-validation",
            "push",
        )
        and leg.label == "macos-15"
        and leg.python == "3.12"
    ]
    assert set(macos_push) == {
        frozenset({"pipx", "pip", "mcp", "pre-commit", "uvx"}),
        frozenset({"homebrew"}),
    }
    macos_old = [
        leg.methods
        for leg in legs
        if (leg.workflow, leg.job, leg.event)
        == (
            "ash-unified-ci.yml",
            "install-validation",
            "push",
        )
        and leg.label == "macos-15"
        and leg.python == "3.11"
    ]
    assert macos_old == [frozenset({"pipx", "pip", "mcp", "pre-commit"})]


@pytest.mark.unit
def test_the_pull_request_cover_and_the_finch_image_override_are_read_per_event():
    legs = env().read_ci(REPO_ROOT).legs
    install = [
        leg
        for leg in legs
        if (leg.workflow, leg.job) == ("ash-unified-ci.yml", "install-validation")
        and leg.event == "pull_request"
    ]
    assert {leg.methods for leg in install if leg.label == "ubuntu-latest"} == {
        frozenset({"podman"}),
        frozenset({"nerdctl"}),
    }
    assert {leg.methods for leg in install if leg.label == "ubuntu-24.04"} == {
        frozenset({"finch"})
    }
    assert not [leg for leg in install if leg.label == "macos-latest"]
    assert not [leg for leg in install if leg.python in ("3.11", "3.13")]


# ---------------------------------------------------------------------------
# ASH platforms
# ---------------------------------------------------------------------------

DECLARED_PLATFORMS = {
    "linux-x86-64": "yes",
    "linux-arm64": "yes",
    "linux-musl": "not declared",
    "macos-apple-silicon": "yes",
    "macos-intel": "yes",
    "windows-x86-64": "yes",
    "windows-arm64": "not declared",
}


@pytest.mark.unit
def test_the_platform_rows_are_the_install_pages_platforms(shipped):
    rows = rows_of(shipped["ash-platforms"])
    assert {key: cells["declared"] for key, cells in rows.items()} == DECLARED_PLATFORMS
    assert [r.key for r in shipped["ash-platforms"].rows] == list(DECLARED_PLATFORMS)
    assert rows["linux-musl"]["libc"] == "musl"
    assert rows["linux-x86-64"]["libc"] == "glibc"
    assert rows["macos-intel"]["libc"] == "not applicable"


@pytest.mark.unit
def test_the_declared_platform_sentence_is_on_the_install_page():
    text = (REPO_ROOT / "docs/content/how-to/install.md.template").read_text(
        encoding="utf-8"
    )
    if "BEGIN generated: support/environments" in text:
        pytest.skip("the install page is generated from the platform rows")
    flat = " ".join(text.split())
    assert env().PLATFORM_STATEMENT in flat
    assert "Intel Macs and Windows on arm64 are not tested." in flat


@pytest.mark.unit
def test_macos_intel_and_windows_arm64_render_not_tested(shipped):
    rows = rows_of(shipped["ash-platforms"])
    for key in ("macos-intel", "windows-arm64"):
        assert rows[key]["ci"] == "not tested", key
        assert rows[key]["images"] == "none", key
    for key in ("linux-x86-64", "linux-arm64", "macos-apple-silicon", "windows-x86-64"):
        assert rows[key]["ci"].startswith("tested on "), key


@pytest.mark.unit
def test_linux_musl_is_not_declared_and_not_tested(shipped):
    row = rows_of(shipped["ash-platforms"])["linux-musl"]
    assert (row["declared"], row["ci"]) == ("not declared", "not tested")


@pytest.mark.unit
def test_the_platform_evidence_names_each_workflow_and_the_events_it_runs_on(shipped):
    rows = rows_of(shipped["ash-platforms"])
    for key in ("linux-x86-64", "linux-arm64", "macos-apple-silicon", "windows-x86-64"):
        groups = groups_of(rows[key]["ci"])
        assert groups["ash-unified-ci.yml"] == [
            "push",
            "merge queue",
            "pull requests",
            "manual runs",
        ], key
        assert groups["ash-install-methods.yml"] == [
            "path-filtered pull requests",
            "manual runs",
        ], key


@pytest.mark.unit
def test_the_runner_images_are_the_labels_with_latest_ones_marked(shipped):
    rows = rows_of(shipped["ash-platforms"])
    latest = " (GitHub's current image)"
    assert rows["linux-x86-64"]["images"] == f"ubuntu-24.04, ubuntu-latest{latest}"
    assert rows["linux-arm64"]["images"] == "ubuntu-24.04-arm"
    assert rows["macos-apple-silicon"]["images"] == f"macos-15, macos-latest{latest}"
    assert rows["windows-x86-64"]["images"] == f"windows-latest{latest}"


@pytest.mark.unit
def test_a_new_runner_for_intel_macs_turns_the_row_from_not_tested_to_tested(
    tmp_path, monkeypatch
):
    ci = load_ci_matrix()
    monkeypatch.setitem(
        ci.RUNNER_LABELS,
        "macos-13",
        ci.RunnerLabel("macos-13", "macos", "x86_64", "13"),
    )
    root = planted_tree(
        tmp_path,
        {
            METHODS: [
                (
                    OS_AXIS,
                    OS_AXIS.replace("windows-latest]", "windows-latest, macos-13]"),
                )
            ]
        },
    )
    row = rows_of(collect(root)["ash-platforms"])["macos-intel"]
    assert row["ci"] == (
        "tested on path-filtered pull requests, manual runs (ash-install-methods.yml)"
    )
    assert row["images"] == "macos-13"
    assert row["declared"] == "yes"


# ---------------------------------------------------------------------------
# Python versions
# ---------------------------------------------------------------------------


def python_key(minor):
    return "python-" + minor.replace(".", "-")


@pytest.mark.unit
def test_the_python_rows_are_the_minors_of_requires_python(shipped):
    rows = rows_of(shipped["python-versions"])
    assert list(rows) == [
        python_key(minor) for minor in ("3.11", "3.12", "3.13", "3.14")
    ]
    for cells in rows.values():
        assert cells["requires"] == "yes"
        assert cells["classifier"] == "yes"


@pytest.mark.unit
def test_a_planted_3_15_in_requires_python_appears_as_a_row(tmp_path):
    root = planted_tree(
        tmp_path,
        {
            PYPROJECT: [
                ('requires-python = ">=3.11,<3.15"', 'requires-python = ">=3.11,<3.16"')
            ]
        },
    )
    matrices = collect(root)
    row = rows_of(matrices["python-versions"])["python-3-15"]
    assert (row["requires"], row["classifier"]) == ("yes", "no")
    assert row["ci_linux"] == "not tested"
    assert "python-3-15" in env().python_names(root)
    assert "python-3-15" not in env().python_names(REPO_ROOT)


@pytest.mark.unit
def test_a_classifier_for_a_minor_requires_python_refuses_is_refused(tmp_path):
    root = planted_tree(
        tmp_path,
        {PYPROJECT: [(CLASSIFIER_311, f"{CLASSIFIER_310} {CLASSIFIER_311}")]},
    )
    with pytest.raises(model().ModelError, match="3.10"):
        collect(root)


@pytest.mark.unit
def test_a_requires_python_in_a_shape_the_reader_does_not_know_is_refused(tmp_path):
    root = planted_tree(
        tmp_path,
        {
            PYPROJECT: [
                ('requires-python = ">=3.11,<3.15"', 'requires-python = "~=3.11"')
            ]
        },
    )
    with pytest.raises(model().ModelError, match="requires-python"):
        collect(root)


@pytest.mark.unit
def test_each_channel_that_brings_its_own_interpreter_is_named_on_its_minor(shipped):
    rows = rows_of(shipped["python-versions"])
    assert rows["python-3-12"]["interpreters"] == "`container-image`, `homebrew`"
    for minor in ("3.11", "3.13", "3.14"):
        assert rows[python_key(minor)]["interpreters"] == "none", minor


@pytest.mark.unit
def test_a_planted_formula_or_image_interpreter_moves_to_its_own_minor(tmp_path):
    root = planted_tree(
        tmp_path,
        {
            FORMULA: [('depends_on "python@3.12"', 'depends_on "python@3.13"')],
            DOCKERFILE: [
                (
                    "ARG BASE_IMAGE=public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                    "ARG BASE_IMAGE=public.ecr.aws/docker/library/python:3.14-slim-bookworm",
                )
            ],
        },
    )
    rows = rows_of(collect(root)["python-versions"])
    assert rows["python-3-12"]["interpreters"] == "none"
    assert rows["python-3-13"]["interpreters"] == "`homebrew`"
    assert rows["python-3-14"]["interpreters"] == "`container-image`"


@pytest.mark.unit
def test_an_interpreter_that_requires_python_does_not_admit_is_refused(tmp_path):
    root = planted_tree(
        tmp_path,
        {FORMULA: [('depends_on "python@3.12"', 'depends_on "python@3.10"')]},
    )
    with pytest.raises(model().ModelError, match="3.10"):
        collect(root)


@pytest.mark.unit
@pytest.mark.parametrize(
    "request_text,minor,admitted",
    [
        (">=3.10,<3.14", "3.13", True),
        (">=3.10,<3.14", "3.14", False),
        (">=3.10,<3.15", "3.14", True),
        (">=3.10,<3.15", "3.15", False),
        (">=3.12", "3.11", False),
    ],
)
def test_a_pinned_interpreter_request_admits_a_minor_as_pep_440_says(
    request_text, minor, admitted
):
    assert env().request_admits(request_text, minor) is admitted


@pytest.mark.unit
def test_a_scanner_whose_pinned_interpreter_excludes_a_minor_is_named_on_it(tmp_path):
    root = planted_tree(tmp_path)
    pins = {"planted-scanner": ">=3.11,<3.13", "open-scanner": ">=3.10,<3.15"}
    rows = rows_of(collect(root, pins)["python-versions"])
    assert rows["python-3-11"]["scanner_pins"] == "none"
    assert rows["python-3-12"]["scanner_pins"] == "none"
    assert rows["python-3-13"]["scanner_pins"] == "`planted-scanner`"
    assert rows["python-3-14"]["scanner_pins"] == "`planted-scanner`"


@pytest.mark.unit
def test_the_real_scanner_pins_are_the_pin_rows_of_the_runtime_compat_facets(shipped):
    from automated_security_helper import plugin_manifests
    from automated_security_helper.base.plugin_manifest import resolve_ref
    from automated_security_helper.base.scanner_operational_facets import (
        CompatResolution,
        RuntimeName,
        declared_runtime_compat,
    )
    from automated_security_helper.utils.runtime_compat_ranges import parse_range

    rows = rows_of(shipped["python-versions"])
    minors = [key.removeprefix("python-").replace("-", ".") for key in rows]
    expected = {minor: set() for minor in minors}
    for manifest in plugin_manifests.scanner_manifests():
        facet = declared_runtime_compat(resolve_ref(manifest.entry_points.scanner))
        pins = [
            row.runtime_request
            for row in (facet.rows if facet else ())
            if row.runtime is RuntimeName.PYTHON
            and row.resolution is CompatResolution.PIN
        ]
        for minor in minors:
            if not all(parse_range("python", pin).contains(minor) for pin in pins):
                expected[minor].add(manifest.name)
    for minor in minors:
        cell = rows[python_key(minor)]["scanner_pins"]
        assert set(re.findall(r"`([^`]+)`", cell)) == expected[minor], minor


@pytest.mark.unit
def test_python_evidence_follows_the_pull_request_cover_per_operating_system(shipped):
    rows = rows_of(shipped["python-versions"])
    for column in ("ci_linux", "ci_macos", "ci_windows"):
        old = groups_of(rows["python-3-11"][column])
        assert old["ash-unified-ci.yml"] == ["push", "merge queue", "manual runs"]
        assert old["ash-install-methods.yml"] == ["manual runs"]
        current = groups_of(rows["python-3-12"][column])
        assert current["ash-unified-ci.yml"] == [
            "push",
            "merge queue",
            "pull requests",
            "manual runs",
        ]
        assert current["ash-install-methods.yml"] == [
            "path-filtered pull requests",
            "manual runs",
        ]


@pytest.mark.unit
def test_dropping_a_minors_row_turns_the_second_source_against_requires_python_red(
    tmp_path, monkeypatch, shipped
):
    g, e = gen(), env()
    root = tmp_path / "tree"
    names = list(MATRIX_NAMES)
    monkeypatch.setattr(e, "registered_matrices", lambda *a, **k: frozenset(names))
    registry = g.Destinations(
        pages=(
            {
                "file": SUPPORT_PAGE,
                "title": "Support matrix",
                "source": "the test",
                "intro": "How to read a cell.",
                "sections": tuple(names),
            },
        ),
        blocks=(),
    )
    g.write_all(root, g.render_all(shipped, registry))
    green = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[e.COLLECTOR],
        destinations=registry,
    )
    assert green == []
    real = g.render_table

    def dropping(matrix, view, target, rows=None):
        return real(matrix, view, target, rows)[:-1]

    monkeypatch.setattr(g, "render_table", dropping)
    g.write_all(root, g.render_all(shipped, registry))
    red = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[e.COLLECTOR],
        destinations=registry,
    )
    assert any("python-3-14" in failure for failure in red), red
    assert any("symbols" in failure for failure in red), red
    assert any("from-prev-commit" in failure for failure in red), red


# ---------------------------------------------------------------------------
# ASH install channels
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_shipped_workflows_pass_the_channel_totality_check():
    e = env()
    e.check_channel_totality(e.read_ci(REPO_ROOT))


@pytest.mark.unit
@pytest.mark.parametrize(
    "workflow,old,new",
    [
        (METHODS, METHODS_AXIS, METHODS_AXIS.replace("nix]", "nix, conda]")),
        (UNIFIED, UNIFIED_AXIS, UNIFIED_AXIS.replace("nerdctl]", "nerdctl, conda]")),
    ],
)
def test_a_planted_method_on_either_install_matrix_with_no_channel_row_fails(
    tmp_path, workflow, old, new
):
    root = planted_tree(tmp_path, {workflow: [(old, new)]})
    with pytest.raises(model().ModelError, match="conda"):
        env().environment_matrices(root, scanner_pins={})


@pytest.mark.unit
def test_a_planted_validator_step_for_a_method_with_no_channel_row_fails(tmp_path):
    root = planted_tree(
        tmp_path,
        {
            UNIFIED: [
                (
                    "        with:\n          method: uvx\n",
                    "        with:\n          method: conda\n",
                )
            ]
        },
    )
    with pytest.raises(model().ModelError, match="conda"):
        env().environment_matrices(root, scanner_pins={})


@pytest.mark.unit
def test_every_method_either_names_one_channel_or_is_not_a_way_to_install_ash():
    e = env()
    methods = [method for channel in e.CHANNELS for method in channel.methods]
    assert len(methods) == len(set(methods))
    assert set(e.CHANNEL_OF_METHOD) == set(methods)
    assert not set(e.CHANNEL_OF_METHOD) & set(e.NOT_A_CHANNEL)
    assert "mcp" in e.NOT_A_CHANNEL and "uv-tool" in e.CHANNEL_OF_METHOD
    keys = [channel.key for channel in e.CHANNELS]
    assert len(keys) == len(set(keys)) == 9


@pytest.mark.unit
def test_the_declared_channel_rows_transcribe_the_install_pages_table():
    text = (REPO_ROOT / "docs/content/how-to/install.md.template").read_text(
        encoding="utf-8"
    )
    if "BEGIN generated: support/channels" in text:
        pytest.skip("the install page is generated from the channel rows")
    link = re.compile(r"\[([^\]]+)\]\([^)]*\)")
    lines = text.splitlines()
    start = lines.index("| Method | Use it when | Status |") + 2
    page = {}
    for line in lines[start:]:
        if not line.startswith("|"):
            break
        method, use_when, status = (
            link.sub(r"\1", cell.strip()) for cell in line.strip("|").split("|")
        )
        page[method] = (use_when, status)
    declared = {c.label: (c.use_when, c.status) for c in env().CHANNELS}
    assert page == declared


@pytest.mark.unit
def test_uv_tool_install_renders_not_tested_while_its_status_stays_recommended(shipped):
    row = rows_of(shipped["ash-install-channels"])["uv-tool-install"]
    assert row["status"] == "recommended"
    assert row["ci"] == "not tested"
    assert (row["ci_platforms"], row["ci_python"]) == ("none", "none")


@pytest.mark.unit
def test_a_uv_tool_method_that_ci_starts_to_run_turns_the_row_into_evidence(tmp_path):
    root = planted_tree(
        tmp_path,
        {
            METHODS: [
                (METHODS_AXIS, METHODS_AXIS.replace("nix]", "nix, uv-tool]")),
                (
                    VALIDATE_STEP,
                    VALIDATE_STEP.replace(
                        "'pre-commit'\n", "'pre-commit' || matrix.method == 'uv-tool'\n"
                    ),
                ),
            ]
        },
    )
    row = rows_of(collect(root)["ash-install-channels"])["uv-tool-install"]
    assert row["ci"].startswith("tested on ")
    assert "ash-install-methods.yml" in row["ci"]
    assert "ash-unified-ci.yml" not in row["ci"]
    assert row["status"] == "recommended"


@pytest.mark.unit
def test_channel_evidence_reads_the_step_conditions_of_the_bundle_leg(
    shipped, tmp_path
):
    rows = rows_of(shipped["ash-install-channels"])
    assert rows["uvx"]["ci_python"] == "3.12"
    assert rows["pipx"]["ci_python"] == "3.11, 3.12, 3.13, 3.14"
    root = planted_tree(
        tmp_path,
        {
            UNIFIED: [
                (
                    "matrix.method == 'bundle' && matrix.python-version == '3.12' }}",
                    "matrix.method == 'bundle' }}",
                )
            ]
        },
    )
    planted = rows_of(collect(root)["ash-install-channels"])
    assert planted["uvx"]["ci_python"] == "3.11, 3.12, 3.13, 3.14"


@pytest.mark.unit
def test_channel_evidence_follows_the_matrix_excludes(shipped, tmp_path):
    rows = rows_of(shipped["ash-install-channels"])
    assert rows["homebrew"]["ci_platforms"] == "`linux-x86-64`, `macos-apple-silicon`"
    assert rows["container-image"]["ci_platforms"] == "`linux-x86-64`, `linux-arm64`"
    assert rows["container-image"]["ci_python"] == "3.12"
    root = planted_tree(
        tmp_path,
        {UNIFIED: [("          - { os: windows-latest, method: homebrew }\n", "")]},
    )
    planted = rows_of(collect(root)["ash-install-channels"])
    assert "`windows-x86-64`" in planted["homebrew"]["ci_platforms"]


@pytest.mark.unit
def test_nix_is_tested_only_by_the_path_filtered_workflow_and_a_clone_is_not_a_method(
    shipped,
):
    rows = rows_of(shipped["ash-install-channels"])
    assert groups_of(rows["nix"]["ci"]) == {
        "ash-install-methods.yml": ["path-filtered pull requests", "manual runs"]
    }
    assert rows["from-a-clone"]["ci"] == "not tested"
    assert rows["pre-commit"]["ci"].startswith("tested on ")


# ---------------------------------------------------------------------------
# Extras
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_extra_rows_read_pyproject_and_the_declared_purposes(shipped):
    rows = rows_of(shipped["extras"])
    assert list(rows) == ["cdk", "symbols"]
    assert rows["cdk"]["packages"] == "`aws-cdk-lib`, `cdk-nag`, `constructs`"
    assert rows["cdk"]["purpose"] == "the cdk-nag scanner, which also needs Node.js"
    assert rows["symbols"]["packages"] == (
        "`tree-sitter`, `tree-sitter-java`, `tree-sitter-javascript`, "
        "`tree-sitter-python`, `tree-sitter-typescript`"
    )
    assert rows["symbols"]["purpose"] == "`symbol` in suppressions"


@pytest.mark.unit
def test_the_symbols_caveat_is_read_from_the_platform_wheels_record(shipped):
    rows = rows_of(shipped["extras"])
    assert rows["cdk"]["caveat"] == "none"
    caveat = rows["symbols"]["caveat"]
    assert caveat == (
        "Linux arm64 with musl: builds from source, no wheel for tree-sitter"
    )
    assert "macOS Intel" not in caveat and "Windows arm64" not in caveat


@pytest.mark.unit
def test_a_planted_record_cell_changes_the_extras_caveat(tmp_path):
    root = planted_tree(tmp_path)
    plant_record(
        root,
        lambda sets: sets["core+cdk"]["linux-x86_64-musl"].update(
            {"3.12": "fail: aws-cdk-lib"}
        ),
    )
    rows = rows_of(collect(root)["extras"])
    assert rows["cdk"]["caveat"] == (
        "Linux x86-64 with musl on Python 3.12: builds from source, "
        "no wheel for aws-cdk-lib"
    )
    assert rows["symbols"]["caveat"] == (
        "Linux arm64 with musl: builds from source, no wheel for tree-sitter"
    )


@pytest.mark.unit
def test_a_backtracked_cell_is_a_caveat_that_names_the_package_without_an_arrow(
    tmp_path,
):
    root = planted_tree(tmp_path)
    plant_record(
        root,
        lambda sets: sets["core+cdk"]["macos-aarch64"].update(
            {"3.13": "backtracked: constructs 10.9.0 -> 10.8.0"}
        ),
    )
    caveat = rows_of(collect(root)["extras"])["cdk"]["caveat"]
    assert caveat == (
        "macOS Apple silicon on Python 3.13: installs older releases of constructs"
    )


@pytest.mark.unit
def test_a_failure_the_base_install_has_too_is_not_the_extras_caveat(tmp_path):
    root = planted_tree(tmp_path)

    def both(sets):
        sets["core"]["windows-x86_64"]["3.12"] = "fail: cryptography"
        sets["core+cdk"]["windows-x86_64"]["3.12"] = "fail: cryptography"

    plant_record(root, both)
    assert rows_of(collect(root)["extras"])["cdk"]["caveat"] == "none"


@pytest.mark.unit
def test_a_record_platform_with_no_label_is_refused(tmp_path):
    root = planted_tree(tmp_path)

    def planted(sets):
        for rows in sets.values():
            rows["linux-riscv64-glibc"] = dict.fromkeys(
                ("3.11", "3.12", "3.13", "3.14"), "ok"
            )

    plant_record(root, planted)
    with pytest.raises(model().ModelError, match="linux-riscv64-glibc"):
        collect(root)


@pytest.mark.unit
def test_a_record_with_no_base_row_is_refused(tmp_path):
    root = planted_tree(tmp_path)
    plant_record(root, lambda sets: sets.pop("core"))
    with pytest.raises(model().ModelError, match="core"):
        collect(root)


@pytest.mark.unit
def test_a_planted_extra_is_refused_until_it_has_a_purpose_row(tmp_path, monkeypatch):
    e, m = env(), model()
    root = planted_tree(
        tmp_path,
        {
            PYPROJECT: [
                (
                    'symbols = [\n    "tree-sitter>=0.26,<0.27",',
                    'planted-extra = ["left-pad>=1"]\nsymbols = [\n    "tree-sitter>=0.26,<0.27",',
                )
            ]
        },
    )
    with pytest.raises(m.ModelError, match="planted-extra"):
        collect(root)
    monkeypatch.setattr(
        e,
        "EXTRA_PURPOSES",
        {**e.EXTRA_PURPOSES, "planted-extra": "the planted extra"},
    )
    row = rows_of(collect(root)["extras"])["planted-extra"]
    assert row["packages"] == "`left-pad`"
    assert row["purpose"] == "the planted extra"
    assert row["caveat"] == "not measured"
    assert "planted-extra" in e.extra_names(root)
    assert "planted-extra" not in e.extra_names(REPO_ROOT)


@pytest.mark.unit
def test_a_purpose_row_for_an_extra_pyproject_does_not_have_is_refused(monkeypatch):
    e, m = env(), model()
    monkeypatch.setattr(e, "EXTRA_PURPOSES", {**e.EXTRA_PURPOSES, "ghost": "nothing"})
    with pytest.raises(m.ModelError, match="ghost"):
        e.environment_matrices(REPO_ROOT, scanner_pins={})


@pytest.mark.unit
def test_the_packages_of_an_extra_follow_pyproject(tmp_path):
    root = planted_tree(
        tmp_path,
        {PYPROJECT: [('"cdk-nag>=3.0,<4.0.0",', '"cdk-nag-next>=3.0,<4.0.0",')]},
    )
    assert rows_of(collect(root)["extras"])["cdk"]["packages"] == (
        "`aws-cdk-lib`, `cdk-nag-next`, `constructs`"
    )


# ---------------------------------------------------------------------------
# ASH version upgrades
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_there_is_one_upgrade_row_for_each_arm_of_the_upgrade_workflow(shipped):
    rows = rows_of(shipped["ash-version-upgrades"])
    assert list(rows) == ["direct", "from-release", "from-prev-commit"]
    assert {key: cells["starts_from"] for key, cells in rows.items()} == {
        "direct": "a clean environment",
        "from-release": "the latest release tag",
        "from-prev-commit": "the previous commit",
    }
    for cells in rows.values():
        assert groups_of(cells["ci"]) == {
            "ash-upgrade-paths.yml": ["merge queue", "pull requests", "manual runs"]
        }


@pytest.mark.unit
def test_a_planted_upgrade_arm_appears_as_a_row_with_no_declared_start(tmp_path):
    e = env()
    root = planted_tree(
        tmp_path,
        {
            UPGRADES: [
                (
                    "          - from: from-prev-commit\n",
                    "          - from: from-prev-commit\n          - from: from-lockfile\n",
                )
            ]
        },
    )
    rows = rows_of(collect(root)["ash-version-upgrades"])
    assert list(rows) == ["direct", "from-release", "from-prev-commit", "from-lockfile"]
    assert rows["from-lockfile"]["starts_from"] == "not declared"
    assert rows["from-lockfile"]["ci"].startswith("tested on ")
    assert "from-lockfile" in e.upgrade_names(root)
    assert "from-lockfile" not in e.upgrade_names(REPO_ROOT)


# ---------------------------------------------------------------------------
# Second sources wait for a page that renders their matrix
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_second_sources_are_offered_only_for_matrices_a_page_renders(monkeypatch):
    e = env()
    monkeypatch.setattr(
        e, "registered_matrices", lambda *a, **k: frozenset({"scanners"})
    )
    assert e.COLLECTOR.second_sources() == []
    monkeypatch.setattr(
        e, "registered_matrices", lambda *a, **k: frozenset(e.MATRIX_NAMES)
    )
    sources = e.COLLECTOR.second_sources()
    assert {s.matrix: s.header_cell for s in sources} == {
        "python-versions": "Python",
        "extras": "Extra",
        "ash-version-upgrades": "Upgrade",
    }


@pytest.mark.unit
def test_the_second_sources_name_what_requires_python_pyproject_and_the_workflow_say():
    e = env()
    sources = {s.matrix: s for s in e.second_sources(REPO_ROOT)}
    assert set(sources["python-versions"].names()) == {
        python_key(minor) for minor in ("3.11", "3.12", "3.13", "3.14")
    }
    assert set(sources["extras"].names()) == {"cdk", "symbols"}
    assert set(sources["ash-version-upgrades"].names()) == {
        "direct",
        "from-release",
        "from-prev-commit",
    }


@pytest.mark.unit
def test_the_registry_is_read_as_data_and_a_block_does_not_count_as_a_page(tmp_path):
    e, m = env(), model()
    (tmp_path / "_matrix_destinations.py").write_text(
        "PAGES = ({'file': 'a.md', 'title': 'A', 'source': 's', 'intro': 'i',\n"
        "          'sections': ('scanners', 'extras')},)\n"
        "BLOCKS = ({'file': 'b.md', 'block': 'b', 'matrix': 'python-versions',\n"
        "           'view': 'readme'},)\n"
        "raise SystemExit('imported')\n",
        encoding="utf-8",
    )
    assert e.registered_matrices(tmp_path) == frozenset({"scanners", "extras"})
    (tmp_path / "_matrix_destinations.py").write_text(
        "PAGES = make_pages()\nBLOCKS = ()\n", encoding="utf-8"
    )
    with pytest.raises(m.ModelError, match="PAGES"):
        e.registered_matrices(tmp_path)
    (tmp_path / "_matrix_destinations.py").write_text("PAGES = (\n", encoding="utf-8")
    with pytest.raises(m.ModelError, match="_matrix_destinations"):
        e.registered_matrices(tmp_path)


@pytest.mark.unit
def test_the_registry_this_checkout_has_is_read_as_the_generator_reads_it():
    g, e = gen(), env()
    pages = g.load_destinations(SCRIPTS).pages
    assert e.registered_matrices(SCRIPTS) == frozenset(
        name for page in pages for name in page["sections"]
    )
