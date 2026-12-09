"""A trivy scanner offline only by its own option stays offline in its layer pass.

An image scan runs trivy twice. After the SARIF run, the scanner repeats the
invocation with ``--format json`` to read which layer holds each result
(``TrivyScanner._attach_image_layers``).

Under the scanner sandbox a child starts from the sandbox plan's environment, and
the allowlist behind it has no place for the variables that keep each tool off the
network (``utils/offline_tool_env.py``). The spawn sets them again only for an
offline run or inside an ``offline_tool_scope``. ``PluginBase._run_subprocess``
opens that scope around the scanner's first run, a scanner that is offline only
through its own ``offline`` option while ASH runs online included. The layer pass
is started by the scanner itself, through ``spawn_run``, and needs the same scope.

These tests run the real layer pass of such a scanner through the real sandbox
plan, filter and spawn environment, and stand in only for the two runners under
``spawn_run``. No process starts, and neither trivy nor a sandbox tool has to be
on the host.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.constants import is_offline_mode
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
    TrivyScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.offline_tool_env import OFFLINE_TOOL_ENVIRONMENT
from automated_security_helper.utils.sandbox import scope as scope_module
from automated_security_helper.utils.sandbox.backends import SandboxBackend, SpawnPlan
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

PluginContext.model_rebuild()


@pytest.fixture
def online(monkeypatch):
    """ASH runs online and the host's environment sets none of the variables."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in OFFLINE_TOOL_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)


class _FilteringBackend(SandboxBackend):
    """A sandbox backend that plans the environment as every real one does.

    bwrap, firejail, Landlock and sandbox-exec each start the child from
    ``policy.filter_env(env)``, the sandbox's allowlist. This one does that and
    nothing else, so the environment a test reads is the real filter's answer on a
    host that has no sandbox tool.
    """

    name = "filtering"
    platforms = ("linux", "darwin", "windows")

    def _probe(self):
        return None

    def plan(self, argv, env, policy):
        return SpawnPlan(argv=list(argv), env=policy.filter_env(env))


def _sandbox(scanner: TrivyScanner) -> scope_module.SandboxScope:
    """The scope the executor opens around the scanner's scan, over the stand-in.

    The strictest requirements, so that no declared prefix lets an offline variable
    through the allowlist by itself, and ASH's own offline mode as the flag, as
    ``scanner_sandbox_scope`` reads it.
    """
    context = scanner.context
    results = Path(context.output_dir) / "scanners" / "trivy"
    results.mkdir(parents=True, exist_ok=True)
    return scope_module.SandboxScope(
        backend=_FilteringBackend(),
        scanner_name="trivy",
        requirements=SandboxRequirements(),
        source_dir=Path(context.source_dir),
        output_dir=Path(context.output_dir),
        results_dir=results,
        scan_target=Path(context.source_dir),
        offline=is_offline_mode(),
    )


def _trivy(tmp_path: Path, **options) -> TrivyScanner:
    """A real trivy scanner over empty source and output directories."""
    source = tmp_path / "src"
    source.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    context = PluginContext(source_dir=source, output_dir=output, config=AshConfig())
    return TrivyScanner(
        context=context,
        config=TrivyScannerConfig(options=TrivyScannerConfigOptions(**options)),
    )


def _missing(env):
    """The offline variables ``env`` lacks, or holds with another value, by name."""
    missing = []
    for name, value in OFFLINE_TOOL_ENVIRONMENT.items():
        if env.get(name) != value:
            missing.append(name)
    return sorted(missing)


def _present(env):
    """The offline variables ``env`` holds, by name."""
    return [name for name in OFFLINE_TOOL_ENVIRONMENT if name in env]


@pytest.fixture
def layer_pass(monkeypatch, capture, tmp_path):
    """Run a scanner's real image-layer pass; give back its child's environment.

    The pass reads an image payload (``--input``), the case where it runs. Only the
    two runners under ``spawn_run`` are replaced, ``_run_plain`` for a spawn made
    with no sandbox scope and ``_run_stoppable`` for one made inside a scope, so the
    scanner's own code, the sandbox's plan and filter and the spawn's environment
    are the ones a scan runs. The interpreter stands in for trivy's program and
    ``-c pass`` says it runs nothing: no process starts, and no program is looked
    up that a host might lack.
    """
    seen = []

    def run(args, **kwargs):
        seen.append(dict(kwargs["env"]))
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess_utils, "_run_plain", run)
    monkeypatch.setattr(subprocess_utils, "_run_stoppable", run)

    def start(scanner, sandboxed):
        archive = tmp_path / "image.tar"
        layers = tmp_path / "layers.json"
        layers.write_text("{}", encoding="utf-8")
        scanner._image_layers_json = layers
        final_args = [
            sys.executable,
            "-c",
            "pass",
            "image",
            "--format",
            "sarif",
            "--output",
            (tmp_path / "results.sarif").as_posix(),
            f"--input={archive.as_posix()}",
        ]
        report = SarifReport(version="2.1.0", runs=[])
        scope = _sandbox(scanner) if sandboxed else None

        with scope_module.sandbox_scope(scope):
            scanner._attach_image_layers(report, final_args)

        logged = [record.getMessage() for record in capture.records]
        assert len(seen) == 1, f"the pass started {len(seen)} processes: {logged}"
        return seen[0]

    return start


@pytest.mark.unit
def test_the_layer_pass_of_a_sandboxed_scanner_offline_only_by_its_option_gets_them(
    online, layer_pass, tmp_path
):
    """The sandbox's allowlist drops the variables the pass's environment carries,
    and the spawn sets them again only for an offline run or inside an
    ``offline_tool_scope``. A scanner whose own ``offline`` option is set while ASH
    is online is such a run too, so its layer pass needs the scope its scan has.
    """
    scanner = _trivy(tmp_path, offline=True)

    env = layer_pass(scanner, sandboxed=True)

    assert _missing(env) == []


@pytest.mark.unit
def test_control_the_layer_pass_of_a_sandboxed_scanner_that_is_online_gets_none(
    online, layer_pass, tmp_path
):
    """Behavior is unchanged for a scanner that is not offline: its layer pass is
    started with none of the variables.
    """
    scanner = _trivy(tmp_path)

    env = layer_pass(scanner, sandboxed=True)

    assert _present(env) == []


@pytest.mark.unit
def test_control_the_same_scanner_gets_them_in_its_layer_pass_without_the_sandbox(
    online, layer_pass, tmp_path
):
    """The same scanner and stand-ins with no sandbox scope: the variables are there,
    so what the first test finds missing is what the sandbox's allowlist took.
    """
    scanner = _trivy(tmp_path, offline=True)

    env = layer_pass(scanner, sandboxed=False)

    assert _missing(env) == []
