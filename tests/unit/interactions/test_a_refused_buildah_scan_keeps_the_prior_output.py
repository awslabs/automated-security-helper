# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A buildah scan that cannot start is refused before it clears the previous output.

``_run_container_mode`` clears what an earlier run left in the output directory
before the container starts, so that a results file found afterwards is this run's,
and every refusal is asked before that clear. A scan that builds with buildah looks
up buildah and its run engine first, as ``run_ash_container`` does: buildah missing
from PATH, no run engine at all, and a run engine the usual order finds that cannot
read buildah's image refuse the scan there, before the dropped-sandbox notice (which
says that the scan continues) and before the sweeps and the clear. The refusal is
the one ``run_ash_container`` makes, and no other call looks anything up for it.

Nothing is started: ``run_cmd_direct`` and ``_execute_container`` fail the test if
they are reached, and a stand-in lookup answers for the host's tools.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from automated_security_helper.core.enums import BuildEngine, RunMode
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.interactions import run_ash_scan as ras

pytestmark = pytest.mark.unit

#: Where the stand-in lookup says each tool on the planted PATH is.
PROGRAMS = "/nonexistent/ash-test"

#: What an earlier run leaves in the output directory, which a scan clears first.
PRIOR_RUN = ("ash_aggregated_results.json", "reports/ash.sarif")
PRIOR_TEXT = "from the previous run"


def _host_with(monkeypatch: pytest.MonkeyPatch, *tools: str) -> Dict[str, List[Any]]:
    """A host whose PATH holds *tools* only, where nothing can be started.

    The sweeps, the dropped-sandbox notice and the scan's printed lines are recorded
    in place of being done; the configuration asks for a sandbox.
    """
    seen: Dict[str, List[Any]] = {"swept": [], "dirs": [], "notice": [], "shown": []}

    def find(name: str) -> str | None:
        return PROGRAMS + "/" + name if name in tools else None

    def started(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("a program was started")

    def swept(runner: Any) -> List[str]:
        seen["swept"].append(runner)
        return []

    def swept_dirs(*_args: Any, **_kwargs: Any) -> List[str]:
        seen["dirs"].append(True)
        return []

    def said(modes: List[str]) -> None:
        seen["notice"].append(list(modes))

    def shown(message: str, **_style: Any) -> None:
        seen["shown"].append(message)

    monkeypatch.setattr(rac, "_find_runner", find)
    monkeypatch.setattr(rac, "run_cmd_direct", started)
    monkeypatch.setattr(rac, "_execute_container", started)
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", swept)
    monkeypatch.setattr(ras, "sweep_env_dirs", swept_dirs)
    monkeypatch.setattr(ras, "_report_a_dropped_sandbox", said)
    monkeypatch.setattr(ras, "_sandbox_modes_requested", lambda opts: ["bwrap"])
    monkeypatch.setattr(ras, "secho", shown)
    for name in ("ASH_CONFIG", "OCI_RUNNER", "OCI_RUNNER_WRAPPER"):
        monkeypatch.delenv(name, raising=False)
    return seen


def _options(tmp_path: Path, **updates: Any) -> ras.ScanOptions:
    """A container scan that builds with buildah and runs, with *updates* put in."""
    (tmp_path / "src").mkdir(exist_ok=True)
    options = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        mode=RunMode.container,
        build=True,
        run=True,
        progress=False,
        show_summary=False,
        build_engine=BuildEngine.BUILDAH,
    )
    return options.model_copy(update=updates)


def _prior_run(output: Path) -> None:
    for name in PRIOR_RUN:
        (output / name).parent.mkdir(parents=True, exist_ok=True)
        (output / name).write_text(PRIOR_TEXT, encoding="utf-8")


def _the_prior_run_is_kept(output: Path) -> None:
    for name in PRIOR_RUN:
        assert (output / name).read_text(encoding="utf-8") == PRIOR_TEXT, name


def _refused(tmp_path: Path, **updates: Any) -> Any:
    """The scan's exit code, with an earlier run's output in place first."""
    _prior_run(tmp_path / "out")
    with pytest.raises(SystemExit) as stopped:
        ras._run_container_mode(_options(tmp_path, **updates), MagicMock())
    return stopped.value.code


def test_a_run_engine_the_usual_order_finds_keeps_the_previous_run(
    monkeypatch, tmp_path
):
    """No podman, so the usual order finds docker, which cannot read buildah's image."""
    seen = _host_with(monkeypatch, "buildah", "docker")

    code = _refused(tmp_path)

    _the_prior_run_is_kept(tmp_path / "out")
    assert code == 3
    assert seen["swept"] == []
    assert seen["dirs"] == []
    assert any("docker" in line and "podman" in line for line in seen["shown"])


def test_buildah_missing_from_path_keeps_the_previous_run(monkeypatch, tmp_path):
    seen = _host_with(monkeypatch, "podman")

    code = _refused(tmp_path)

    _the_prior_run_is_kept(tmp_path / "out")
    assert code == 1
    assert seen["swept"] == []
    assert any("buildah" in line and "PATH" in line for line in seen["shown"])


def test_no_run_engine_at_all_keeps_the_previous_run(monkeypatch, tmp_path):
    seen = _host_with(monkeypatch, "buildah")

    code = _refused(tmp_path)

    _the_prior_run_is_kept(tmp_path / "out")
    assert code == 1
    assert seen["swept"] == []
    assert "Unable to resolve an OCI runner" in seen["shown"]


def test_a_named_podman_that_is_not_installed_keeps_the_previous_run(
    monkeypatch, tmp_path
):
    seen = _host_with(monkeypatch, "buildah", "docker")

    code = _refused(tmp_path, oci_runner="podman")

    _the_prior_run_is_kept(tmp_path / "out")
    assert code == 1
    assert seen["swept"] == []
    assert "Unable to resolve an OCI runner" in seen["shown"]


def test_a_refused_buildah_scan_says_nothing_of_the_sandbox(monkeypatch, tmp_path):
    """The notice says that the scan continues, and a refused scan does not."""
    seen = _host_with(monkeypatch, "buildah", "docker")

    code = _refused(tmp_path)

    assert seen["notice"] == []
    assert code == 3


def test_the_scan_asks_the_refusal_the_container_run_makes(monkeypatch, tmp_path):
    """For each host, the scan's early answer is the one run_ash_container gives."""
    (tmp_path / "src").mkdir()
    for tools in (("buildah", "docker"), ("podman",), ("buildah",)):
        _host_with(monkeypatch, *tools)

        refusal = rac.buildah_lookup_refusal(
            BuildEngine.BUILDAH, None, build=True, run=True
        )
        result = rac.run_ash_container(
            source_dir=str(tmp_path / "src"),
            output_dir=str(tmp_path / "out"),
            build=True,
            run=True,
            build_engine=BuildEngine.BUILDAH,
            ash_revision_to_install="v3.7.0",
        )

        assert refusal is not None, tools
        assert not rac.container_was_started(result), tools
        assert refusal == (result.returncode, result.stderr), tools


def test_any_other_call_is_not_refused_and_looks_nothing_up(monkeypatch):
    asked: List[str] = []

    def find(name: str) -> str | None:
        asked.append(name)
        return None

    monkeypatch.setattr(rac, "_find_runner", find)
    calls = (
        (BuildEngine.RUNNER, None, True, True),
        ("runner", "docker", True, True),
        (BuildEngine.BUILDAH, None, False, True),
        (BuildEngine.BUILDAH, None, True, False),
        ("no-such-engine", None, True, True),
        (None, None, True, True),
    )
    for engine, runner, build, run in calls:
        refusal = rac.buildah_lookup_refusal(engine, runner, build=build, run=run)

        assert refusal is None, (engine, runner, build, run)
    assert asked == []


def test_the_look_ahead_logs_the_runner_at_debug_only(monkeypatch):
    """The run's own lookup follows and logs the runner it finds; the look ahead does
    not log it a second time."""
    said: List[Any] = []
    _host_with(monkeypatch, "buildah", "podman")
    monkeypatch.setattr(
        rac.ASH_LOGGER, "info", lambda message, *_a, **_k: said.append(message)
    )

    refusal = rac.buildah_lookup_refusal(
        BuildEngine.BUILDAH, None, build=True, run=True
    )

    assert refusal is None
    assert said == []
