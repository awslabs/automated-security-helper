# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The two extra trivy runs of a scan stay inside the scan's one timeout.

A trivy scan can run trivy twice more after its own run: an image scan's layer pass
(trivy's JSON report names the layer of each result) and the misconfiguration resource
pass (the JSON report names the resource of each result). The operator bounded the scan
with one ``scan_timeout``, so each extra run gets what is left of it: the timeout less
the time since the scan started, measured on the monotonic clock from where the scan's
own clock starts (the pre-scan step), and never less than one second. A step of the wall
clock changes neither run's timeout, a scan with no timeout leaves both runs unbounded,
and a scan that never started its clock leaves both with the whole timeout.
"""

from __future__ import annotations

import json
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_base import PluginBase
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.models.vocab import TargetType
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport

pytestmark = pytest.mark.unit

TESTS = Path(__file__).resolve().parents[3]
IMAGE_CAPTURES = TESTS / "test_data" / "images" / "captured"
MISCONFIG_CAPTURES = TESTS / "test_data" / "scanners" / "trivy" / "captured"
MISCONFIG_STEM = "trivy-0.76.2-misconfig-terraform"

#: A reference that carries its digest, which the layer pass reads on its own.
PINNED_REF = "registry.example.com/team/app@sha256:" + "a" * 64
#: The command the misconfiguration pass is given, as the scan ran it.
FINAL_ARGS = [
    "/bin/trivy",
    "repository",
    "--format",
    "sarif",
    "--output",
    "/r/results_sarif.sarif",
    "/src",
]

#: The scan's timeout, the seconds its own run took on the monotonic clock, and a
#: different number of seconds by which the wall clock stepped in the same time.
BUDGET = 600.0
SPENT = 240.0
WALL_STEP = 500.0
#: What the real clock adds while a test runs, far below the gaps the tests leave.
TOLERANCE = 2.0

KINDS = ["trivy", "trivy-repo"]


@pytest.fixture
def scan_clock(monkeypatch):
    """``time.monotonic`` moved forward by the test and in no other way."""
    real = time.monotonic
    clock = SimpleNamespace(shift=0.0)
    monkeypatch.setattr(time, "monotonic", lambda: real() + clock.shift)
    return clock


def a_scanner(kind: str, tmp_path: Path):
    """The image scanner (``trivy``) or the tree scanner (``trivy-repo``)."""
    PluginContext.model_rebuild()
    source = tmp_path / "src"
    source.mkdir(parents=True, exist_ok=True)
    output = tmp_path / "out"
    output.mkdir(parents=True, exist_ok=True)
    context = PluginContext(source_dir=source, output_dir=output, config=AshConfig())
    if kind == "trivy":
        scanner = TrivyScanner(
            context=context,
            config=TrivyScannerConfig(options={"scanners": ["secret"]}),
        )
    else:
        scanner = TrivyRepoScanner(context=context)
    scanner.results_dir = tmp_path / "results" / kind
    scanner.results_dir.mkdir(parents=True, exist_ok=True)
    return scanner


def with_a_scan_timeout(monkeypatch, scanner, seconds) -> None:
    monkeypatch.setattr(type(scanner), "_effective_scan_timeout", lambda self: seconds)


def start_the_scan(scanner, monkeypatch) -> None:
    """Run the pre-scan step every scan starts with, which starts the scan's clocks.

    The dependency probe is left out: it would run the tool.
    """
    monkeypatch.setattr(
        type(scanner), "validate_plugin_dependencies_once", lambda self: None
    )
    scanner._pre_scan(
        target=Path(scanner.context.source_dir),
        target_type=TargetType.IMAGE,
        config=None,
        config_applied=True,
    )
    assert scanner.start_time is not None


def run_the_layer_pass(scanner, tmp_path, monkeypatch) -> dict:
    """Run the layer pass with trivy replaced; what that run was given."""
    seen: dict = {}

    def run(argv, **kwargs):
        seen.update(kwargs)
        seen["argv"] = list(argv)
        return SimpleNamespace(returncode=2, stdout="", stderr="")

    monkeypatch.setattr(
        "automated_security_helper.utils.subprocess_utils.spawn_run", run
    )
    scanner._image_layers_json = tmp_path / "layers.json"
    argv = ["trivy", "image", "--format", "sarif", "--output", "/o.sarif", PINNED_REF]
    report = SarifReport.model_validate_json(
        (IMAGE_CAPTURES / "trivy-0.76.2-secret-image.sarif").read_text(encoding="utf-8")
    )
    scanner._attach_image_layers(report, argv)
    assert "argv" in seen, "the layer pass ran trivy"
    return seen


def run_the_misconfig_pass(scanner, monkeypatch) -> dict:
    """Run the misconfiguration pass with trivy replaced; what that run was given."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    seen: dict = {}

    def run(self, command, **kwargs):
        seen.update(kwargs)
        target = Path(command[command.index("--output") + 1])
        target.write_text(
            (MISCONFIG_CAPTURES / f"{MISCONFIG_STEM}.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        return {"returncode": 0}

    report = SarifReport.model_validate(
        json.loads(
            (MISCONFIG_CAPTURES / f"{MISCONFIG_STEM}.sarif").read_text(encoding="utf-8")
        )
    )
    with (
        patch.object(
            type(scanner), "_effective_scanners", return_value=["vuln", "misconfig"]
        ),
        patch.object(PluginBase, "_run_subprocess", autospec=True) as double,
    ):
        double.side_effect = run
        scanner._attach_misconfig_resources(report, FINAL_ARGS)
    assert double.call_count == 1, "the misconfiguration pass ran trivy"
    return seen


def test_the_layer_pass_gets_what_the_monotonic_clock_says_is_left(
    tmp_path, monkeypatch, scan_clock
):
    """The wall clock stepped by another amount, and the timeout did not follow it."""
    scanner = a_scanner("trivy", tmp_path)
    with_a_scan_timeout(monkeypatch, scanner, BUDGET)
    start_the_scan(scanner, monkeypatch)
    scan_clock.shift = SPENT
    scanner.start_time -= timedelta(seconds=WALL_STEP)
    seen = run_the_layer_pass(scanner, tmp_path, monkeypatch)
    assert seen["timeout"] == pytest.approx(BUDGET - SPENT, abs=TOLERANCE)


def test_the_layer_pass_keeps_one_second_when_the_timeout_is_spent(
    tmp_path, monkeypatch, scan_clock
):
    scanner = a_scanner("trivy", tmp_path)
    with_a_scan_timeout(monkeypatch, scanner, BUDGET)
    start_the_scan(scanner, monkeypatch)
    scan_clock.shift = BUDGET * 10
    seen = run_the_layer_pass(scanner, tmp_path, monkeypatch)
    assert seen["timeout"] == 1.0


@pytest.mark.parametrize("kind", KINDS)
def test_the_misconfig_pass_gets_what_the_monotonic_clock_says_is_left(
    kind, tmp_path, monkeypatch, scan_clock
):
    """Not the whole timeout again, and not what a stepped wall clock says is left."""
    scanner = a_scanner(kind, tmp_path)
    with_a_scan_timeout(monkeypatch, scanner, BUDGET)
    start_the_scan(scanner, monkeypatch)
    scan_clock.shift = SPENT
    scanner.start_time -= timedelta(seconds=WALL_STEP)
    seen = run_the_misconfig_pass(scanner, monkeypatch)
    assert seen["timeout"] == pytest.approx(BUDGET - SPENT, abs=TOLERANCE)


@pytest.mark.parametrize("kind", KINDS)
def test_the_misconfig_pass_keeps_one_second_when_the_timeout_is_spent(
    kind, tmp_path, monkeypatch, scan_clock
):
    scanner = a_scanner(kind, tmp_path)
    with_a_scan_timeout(monkeypatch, scanner, BUDGET)
    start_the_scan(scanner, monkeypatch)
    scan_clock.shift = BUDGET * 10
    seen = run_the_misconfig_pass(scanner, monkeypatch)
    assert seen["timeout"] == 1.0


def test_a_scan_with_no_timeout_leaves_both_passes_unbounded(
    tmp_path, monkeypatch, scan_clock
):
    """The control: no timeout means none, however long the scan has run."""
    layers = a_scanner("trivy", tmp_path / "image")
    with_a_scan_timeout(monkeypatch, layers, None)
    start_the_scan(layers, monkeypatch)
    resources = a_scanner("trivy-repo", tmp_path / "tree")
    with_a_scan_timeout(monkeypatch, resources, None)
    start_the_scan(resources, monkeypatch)
    scan_clock.shift = SPENT
    assert run_the_layer_pass(layers, tmp_path, monkeypatch)["timeout"] is None
    assert run_the_misconfig_pass(resources, monkeypatch)["timeout"] is None


def test_a_scan_that_never_started_its_clock_leaves_both_passes_the_whole_timeout(
    tmp_path, monkeypatch, scan_clock
):
    """The control: with no start to measure from, nothing is taken off."""
    layers = a_scanner("trivy", tmp_path / "image")
    with_a_scan_timeout(monkeypatch, layers, BUDGET)
    resources = a_scanner("trivy-repo", tmp_path / "tree")
    with_a_scan_timeout(monkeypatch, resources, BUDGET)
    scan_clock.shift = SPENT
    assert run_the_layer_pass(layers, tmp_path, monkeypatch)["timeout"] == BUDGET
    assert run_the_misconfig_pass(resources, monkeypatch)["timeout"] == BUDGET


@pytest.mark.parametrize("kind", KINDS)
def test_the_next_scan_of_the_same_scanner_measures_from_its_own_start(
    kind, tmp_path, monkeypatch, scan_clock
):
    """The control: a second target does not inherit the first one's elapsed time."""
    scanner = a_scanner(kind, tmp_path)
    with_a_scan_timeout(monkeypatch, scanner, BUDGET)
    start_the_scan(scanner, monkeypatch)
    scan_clock.shift = SPENT
    start_the_scan(scanner, monkeypatch)
    if kind == "trivy":
        seen = run_the_layer_pass(scanner, tmp_path, monkeypatch)
    else:
        seen = run_the_misconfig_pass(scanner, monkeypatch)
    assert seen["timeout"] == pytest.approx(BUDGET, abs=TOLERANCE)
