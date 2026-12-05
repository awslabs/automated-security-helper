# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Nix runtime snapshot module names its scanner with ``--only-scanners``.

tests/snapshot/container/runtime/test_snapshot_container_nix_runtime.py scans the
fixture repository in Nix mode with one scanner, and its stored snapshot holds an empty
``stderr`` for the outer scan. ``--scanners`` (and ``ASH_SCANNERS``) makes the CLI print
a DeprecationWarning line on stderr, so the module states its selection with
``--only-scanners``, which names the whole selection and prints nothing.

That module needs Nix, which a unit leg does not have. This file reads the arguments it
hands the scan from its source, and drives the CLI in-process with ``run_ash_scan``
replaced, in the pattern test_scanner_selection_flags.py uses for the deprecation line.
Nothing here starts Nix, a scan or a subprocess. The replacement sits above the Nix-mode
platform refusal in ``run_ash_nix``, so every host gives the same answer.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions.run_ash_scan import (
    ScanOptions,
    _selection_layers,
)
from automated_security_helper.models.asharp_model import AshAggregatedResults

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
RUNTIME_TESTS = REPO_ROOT / "tests" / "snapshot" / "container" / "runtime"
MODULE = RUNTIME_TESTS / "test_snapshot_container_nix_runtime.py"
TEST_FUNCTION = "test_nix_scan_of_the_fixture"
DEPRECATED_VARIABLE = "ASH_SCANNERS"


def _the_test_function(tree: ast.AST) -> ast.FunctionDef:
    found = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == TEST_FUNCTION
    ]
    assert len(found) == 1, f"expected one {TEST_FUNCTION}, found {len(found)}"
    return found[0]


def scan_arguments(source: str) -> List[str]:
    """The list the module's test assigns to ``args``: what it hands ``run_cli`` and
    sets ``sys.argv`` to."""
    assigned = []
    for node in ast.walk(_the_test_function(ast.parse(source))):
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if "args" in names:
                assigned.append(node.value)
    assert len(assigned) == 1, f"expected one `args = [...]` in {TEST_FUNCTION}"
    arguments = ast.literal_eval(assigned[0])
    assert isinstance(arguments, list)
    assert all(isinstance(argument, str) for argument in arguments)
    return arguments


def _unsets(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "delenv"
    )


def environment_uses(source: str, name: str) -> List[int]:
    """The line of every mention of the variable ``name`` in ``source`` other than a
    ``delenv`` call, which removes it."""
    tree = ast.parse(source)
    parent = {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }
    return sorted(
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and node.value == name
        and not _unsets(parent[node])
    )


def deprecated_selection_in(source: str) -> List[str]:
    """What the module's source does to select scanners with the deprecated spelling."""
    found = [
        f"the argument {argument!r}"
        for argument in scan_arguments(source)
        if argument == "--scanners" or argument.startswith("--scanners=")
    ]
    lines = environment_uses(source, DEPRECATED_VARIABLE)
    return found + [f"{DEPRECATED_VARIABLE} at line {line}" for line in lines]


def _module_source() -> str:
    return MODULE.read_text(encoding="utf-8")


def test_the_module_selects_its_scanner_without_the_deprecated_spelling():
    found = deprecated_selection_in(_module_source())

    assert found == [], (
        "the CLI prints a DeprecationWarning line on stderr for --scanners and "
        "ASH_SCANNERS, and the module's stored snapshot holds an empty stderr; name "
        f"the scanner with --only-scanners. Found: {found}"
    )


def test_the_reader_finds_each_deprecated_spelling_and_none_of_the_others():
    def module(flag: str, setup: str = "") -> str:
        arguments = f'["scan", "--mode", "nix", "{flag}", "bandit"]'
        return f"def {TEST_FUNCTION}(monkeypatch):\n{setup}    args = {arguments}\n"

    setenv = '    monkeypatch.setenv("ASH_SCANNERS", "bandit")\n'
    assign = '    os.environ["ASH_SCANNERS"] = "bandit"\n'
    delenv = '    monkeypatch.delenv("ASH_SCANNERS", raising=False)\n'

    separate = deprecated_selection_in(module("--scanners"))
    assert separate == ["the argument '--scanners'"]
    joined = deprecated_selection_in(module("--scanners=bandit"))
    assert joined == ["the argument '--scanners=bandit'"]
    assert deprecated_selection_in(module("--only-scanners")) == []
    assert deprecated_selection_in(module("--add-scanners")) == []
    by_setenv = deprecated_selection_in(module("--only-scanners", setenv))
    assert by_setenv == ["ASH_SCANNERS at line 2"]
    by_assignment = deprecated_selection_in(module("--only-scanners", assign))
    assert by_assignment == ["ASH_SCANNERS at line 2"]
    assert deprecated_selection_in(module("--only-scanners", delenv)) == []


def test_the_reader_refuses_a_module_it_cannot_read():
    with pytest.raises(AssertionError, match="expected one"):
        scan_arguments("def test_something_else():\n    args = []\n")
    with pytest.raises(AssertionError, match="expected one"):
        scan_arguments(f"def {TEST_FUNCTION}():\n    pass\n")


@pytest.fixture
def in_project(monkeypatch, tmp_path):
    """A working directory holding the ``src`` the module scans, and an environment
    that selects no mode, runner, scanner or configuration."""
    for name in (
        "ASH_CONFIG",
        "ASH_EXCLUDED_SCANNERS",
        "ASH_IN_CONTAINER",
        "ASH_IN_NIX",
        "ASH_MODE",
        "ASH_NIX_FLAKE_REF",
        "ASH_OUTPUT_DIR",
        "ASH_SCANNERS",
        "ASH_SOURCE_DIR",
        "ASH_WORKSPACE",
        "OCI_RUNNER",
        "OCI_RUNNER_WRAPPER",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    return tmp_path


def _run_the_modules_scan(monkeypatch):
    """Run the CLI in-process on the module's arguments with ``run_ash_scan``
    replaced: what the CLI printed, and what it handed the scan."""
    from automated_security_helper.cli import scan as scan_module
    from automated_security_helper.cli.main import app

    handed: Dict[str, Any] = {}

    def fake_run_ash_scan(**kwargs):
        handed.update(kwargs)
        return AshAggregatedResults()

    monkeypatch.setattr(scan_module, "run_ash_scan", fake_run_ash_scan)
    result = CliRunner().invoke(app, scan_arguments(_module_source()))
    assert handed, f"the CLI stopped before it handed the scan on: {result.output}"
    return result, handed


def test_the_modules_arguments_make_the_cli_print_no_deprecation_line(
    in_project, monkeypatch
):
    result, _ = _run_the_modules_scan(monkeypatch)

    assert "DeprecationWarning" not in result.output, result.output


def test_the_modules_arguments_select_exactly_bandit_in_nix_mode(
    in_project, monkeypatch
):
    _, handed = _run_the_modules_scan(monkeypatch)

    assert handed["mode"] == RunMode.nix
    assert handed["scanners"] == []
    options = ScanOptions(
        source_dir=in_project / "src",
        output_dir=in_project / "out",
        mode=handed["mode"],
        scanners=handed["scanners"],
        only_scanners=handed["only_scanners"],
        add_scanners=handed["add_scanners"],
    )
    assert _selection_layers(options, None).fold().names == ["bandit"]
