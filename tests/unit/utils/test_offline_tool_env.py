# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline, every process ASH starts gets the variables that turn tool checks off.

``utils/offline_tool_env.py`` lists them; these tests check where they are applied:
every spawn through ``subprocess_utils`` (version probes included), and every
scanner command through ``PluginBase._run_subprocess``, including a scanner whose
own ``offline`` option is set while ASH runs online. Online nothing is added.

Under the scanner sandbox the child starts from the sandbox plan's environment, the
dict reduced to the sandbox's allowlist, and the allowlist has no place for these
variables. The spawn sets them over that environment
(``subprocess_utils._spawn_env``) when ASH is offline or an enclosing
``offline_tool_scope`` says so, so a scanner that is offline only through its own
option needs that scope around its launch. The last group of tests runs such a
scanner's command through the real sandbox plan, filter and spawn environment, and
stands in only for the runners underneath, so it starts no process and needs no
sandbox tool on the host.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.constants import is_offline_mode
from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
    SyftScanner,
    SyftScannerConfig,
    SyftScannerConfigOptions,
)
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.offline_tool_env import (
    OFFLINE_TOOL_ENVIRONMENT,
    offline_tool_environment,
    with_offline_tool_environment,
)
from automated_security_helper.utils.sandbox import scope as scope_module
from automated_security_helper.utils.sandbox.backends import SandboxBackend, SpawnPlan
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from tests.utils.helpers import CHILD_TIMEOUT_SECONDS


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setenv("ASH_OFFLINE", "YES")
    return monkeypatch


@pytest.fixture
def online(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in OFFLINE_TOOL_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


#: What offline mode must set, written out rather than read from the module, so that
#: dropping an entry there fails here. Each is a measured network contact or a
#: setting that can turn one on; see utils/offline_tool_env.py for which.
EXPECTED_OFFLINE_ENVIRONMENT = {
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "SEMGREP_SEND_METRICS": "off",
    "CKV_SKIP_PACKAGE_UPDATE_CHECK": "true",
    "npm_config_update_notifier": "false",
    "TRIVY_SKIP_VERSION_CHECK": "true",
    "TRIVY_DISABLE_TELEMETRY": "true",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "SYFT_GOLANG_SEARCH_REMOTE_LICENSES": "false",
    "SYFT_JAVA_USE_NETWORK": "false",
    "SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES": "false",
    "SYFT_PYTHON_SEARCH_REMOTE_LICENSES": "false",
    "SYFT_CPP_VCPKG_ALLOW_GIT_CLONE": "false",
    "SYFT_GOLANG_USE_PACKAGES_LIB": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "GRYPE_DB_AUTO_UPDATE": "false",
    "GRYPE_EXTERNAL_SOURCES_ENABLE": "false",
    "GOPROXY": "off",
    "GOTOOLCHAIN": "local",
    "GIT_ALLOW_PROTOCOL": "file",
}


@pytest.mark.unit
def test_offline_adds_every_variable(offline):
    assert offline_tool_environment() == EXPECTED_OFFLINE_ENVIRONMENT


@pytest.mark.unit
def test_online_adds_nothing(online):
    assert offline_tool_environment() == {}
    assert with_offline_tool_environment(None) is None
    assert with_offline_tool_environment({"A": "1"}) == {"A": "1"}


@pytest.mark.unit
def test_offline_overrides_a_value_the_environment_sets(offline):
    """Offline wins over a variable that turns a check back on."""
    env = with_offline_tool_environment({"SEMGREP_ENABLE_VERSION_CHECK": "1"})

    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"


def _print_variables(names):
    """A ``python -c`` program that prints ``names`` from its environment as JSON."""
    return (
        "import json, os; "
        f"print(json.dumps({{n: os.environ.get(n) for n in {names!r}}}))"
    )


@pytest.mark.integration
def test_every_spawn_gets_them_offline(offline, tmp_path):
    """A real child started through run_command_with_output_handling, the helper
    behind scanner commands, version probes and the detect-secrets worker."""
    names = sorted(EXPECTED_OFFLINE_ENVIRONMENT)
    response = subprocess_utils.run_command_with_output_handling(
        command=[
            sys.executable,
            "-c",
            _print_variables(names),
        ],
        stdout_preference="return",
        stderr_preference="return",
        cwd=tmp_path,
        # Windows starts no interpreter without SYSTEMROOT, so it is passed along.
        env={
            "PATH": os.environ.get("PATH", ""),
            **{k: v for k, v in os.environ.items() if k.upper() == "SYSTEMROOT"},
        },
        timeout=CHILD_TIMEOUT_SECONDS,
    )

    seen = json.loads(response["stdout"])
    assert seen == EXPECTED_OFFLINE_ENVIRONMENT


@pytest.mark.integration
def test_spawn_run_gets_them_offline(offline, tmp_path):
    names = sorted(EXPECTED_OFFLINE_ENVIRONMENT)
    result = subprocess_utils.spawn_run(
        [
            sys.executable,
            "-c",
            _print_variables(names),
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=CHILD_TIMEOUT_SECONDS,
    )

    assert json.loads(result.stdout) == EXPECTED_OFFLINE_ENVIRONMENT


@pytest.mark.integration
def test_spawns_are_unchanged_online(online, tmp_path):
    result = subprocess_utils.spawn_run(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ.get('CKV_SKIP_PACKAGE_UPDATE_CHECK'))",
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=CHILD_TIMEOUT_SECONDS,
    )

    assert result.stdout.strip() == "None"


def _recorded_scanner_env(scanner, monkeypatch):
    recorded = {}

    def record(command, *args, **kwargs):
        recorded["env"] = kwargs.get("env")
        return {"returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", record)
    scanner._run_subprocess(command=["syft", "version"], results_dir=None)
    return recorded["env"]


def _syft(tmp_path, **options):
    context = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    Path(context.source_dir).mkdir(parents=True)
    return SyftScanner(
        context=context,
        config=SyftScannerConfig(options=SyftScannerConfigOptions(**options)),
    )


@pytest.mark.unit
def test_a_scanner_forced_offline_by_its_own_option_gets_them(
    online, tmp_path, monkeypatch
):
    env = _recorded_scanner_env(_syft(tmp_path, offline=True), monkeypatch)

    assert env is not None
    for name, value in EXPECTED_OFFLINE_ENVIRONMENT.items():
        assert env.get(name) == value, name


@pytest.mark.unit
def test_an_online_scanner_gets_none_of_them(online, tmp_path, monkeypatch):
    env = _recorded_scanner_env(_syft(tmp_path), monkeypatch)

    assert env is None or not any(name in env for name in OFFLINE_TOOL_ENVIRONMENT)


# ---------------------------------------------------------------------------
# Under the scanner sandbox
# ---------------------------------------------------------------------------


class _FilteringBackend(SandboxBackend):
    """A sandbox backend that plans the environment as every real one does.

    bwrap, firejail, Landlock and sandbox-exec each start the child from
    ``policy.filter_env(env)``, the sandbox's allowlist. This one does that and
    nothing else, so the environment a test reads is the real filter's answer on
    a host that has no sandbox tool.
    """

    name = "filtering"
    platforms = ("linux", "darwin", "windows")

    def _probe(self):
        return None

    def plan(self, argv, env, policy):
        return SpawnPlan(argv=list(argv), env=policy.filter_env(env))


def _sandbox(scanner):
    """The scope the executor opens around ``scanner``'s scan, over the stand-in.

    The strictest requirements, so that no declared prefix lets an offline variable
    through the allowlist by itself, and ASH's own offline mode as the flag, as
    ``scanner_sandbox_scope`` reads it.
    """
    context = scanner.context
    results = Path(context.output_dir) / "scanners" / "syft"
    results.mkdir(parents=True, exist_ok=True)
    return scope_module.SandboxScope(
        backend=_FilteringBackend(),
        scanner_name="syft",
        requirements=SandboxRequirements(),
        source_dir=Path(context.source_dir),
        output_dir=Path(context.output_dir),
        results_dir=results,
        scan_target=Path(context.source_dir),
        offline=is_offline_mode(),
    )


def _stand_in_for_the_runners(monkeypatch):
    """Record the environment each runner is handed; no process starts.

    ``run_command_with_output_handling`` gives its child to ``_run_plain`` when no
    sandbox is active and to ``_run_stoppable`` when one is
    (``subprocess_utils._runner``). Replacing the two, and nothing above them,
    leaves the scanner's ``_run_subprocess``, the sandbox's plan and filter, and
    ``_spawn_env`` to run as they run in a scan.
    """
    seen = []

    def run(args, **kwargs):
        seen.append(dict(kwargs["env"]))
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess_utils, "_run_plain", run)
    monkeypatch.setattr(subprocess_utils, "_run_stoppable", run)
    return seen


def _child_environment(scanner, monkeypatch, sandboxed):
    """The environment ``scanner``'s tool command is started with."""
    seen = _stand_in_for_the_runners(monkeypatch)
    scope = _sandbox(scanner) if sandboxed else None

    with scope_module.sandbox_scope(scope):
        scanner._run_subprocess(
            [sys.executable, "-c", "pass"],
            stdout_preference="return",
            stderr_preference="return",
        )

    assert len(seen) == 1, f"the command was started {len(seen)} times"
    return seen[0]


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


@pytest.mark.unit
def test_a_sandboxed_scanner_offline_only_by_its_option_gets_them(
    online, tmp_path, monkeypatch
):
    """The sandbox's allowlist drops the variables a scanner's dict carries, and the
    spawn sets them again only for an offline run. A scanner whose own ``offline``
    option is set while ASH is online is such a run too."""
    scanner = _syft(tmp_path, offline=True)

    env = _child_environment(scanner, monkeypatch, sandboxed=True)

    assert _missing(env) == []


@pytest.mark.unit
def test_control_the_same_scanner_gets_them_without_the_sandbox(
    online, tmp_path, monkeypatch
):
    """The same scanner and stand-ins with no sandbox scope: the variables are there,
    so what the test above finds missing is what the sandbox's allowlist took."""
    scanner = _syft(tmp_path, offline=True)

    env = _child_environment(scanner, monkeypatch, sandboxed=False)

    assert _missing(env) == []


@pytest.mark.unit
def test_control_a_sandboxed_scanner_that_is_online_gets_none_of_them(
    online, tmp_path, monkeypatch
):
    scanner = _syft(tmp_path)

    env = _child_environment(scanner, monkeypatch, sandboxed=True)

    assert _present(env) == []


@pytest.mark.unit
def test_control_ash_offline_gives_a_sandboxed_scanner_all_of_them(
    offline, tmp_path, monkeypatch
):
    scanner = _syft(tmp_path)

    env = _child_environment(scanner, monkeypatch, sandboxed=True)

    assert _missing(env) == []


@pytest.mark.unit
def test_the_marking_ends_with_the_run(online, tmp_path, monkeypatch):
    """A scanner offline only by its option marks its own launch and not the next:
    the scanner that runs after it in this thread starts with none of the variables,
    and nothing is marked once the run has returned."""
    by_option = _syft(tmp_path / "by-option", offline=True)
    plain = _syft(tmp_path / "plain")

    _child_environment(by_option, monkeypatch, sandboxed=True)
    after = offline_tool_environment()
    env = _child_environment(plain, monkeypatch, sandboxed=True)

    assert after == {}
    assert _present(env) == []


def _marked_when_the_uv_launch_runs(scanner, monkeypatch):
    """What ``offline_tool_environment()`` answers while ``scanner``'s uv launch runs.

    That answer is what ``_spawn_env`` adds to each spawn the launch makes, a
    sandboxed one included. The launch is replaced, so this reads the mark the
    scanner's ``_run_subprocess`` puts around it and nothing the launch does.
    """
    seen = []

    def launch(self, command, working_dir, **kwargs):
        seen.append(offline_tool_environment())
        return {"returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(type(scanner), "_try_uv_tool_execution", launch)
    scanner.use_uv_tool = True
    scanner.command = "syft"

    scanner._run_subprocess(
        ["syft", "version"], stdout_preference="return", stderr_preference="return"
    )

    assert len(seen) == 1, f"the uv launch ran {len(seen)} times"
    return seen[0]


@pytest.mark.unit
def test_the_uv_launch_of_a_scanner_offline_only_by_its_option_is_marked_offline(
    online, tmp_path, monkeypatch
):
    scanner = _syft(tmp_path, offline=True)

    marked = _marked_when_the_uv_launch_runs(scanner, monkeypatch)

    assert marked == dict(OFFLINE_TOOL_ENVIRONMENT)


@pytest.mark.unit
def test_control_the_uv_launch_of_an_online_scanner_is_not_marked_offline(
    online, tmp_path, monkeypatch
):
    scanner = _syft(tmp_path)

    marked = _marked_when_the_uv_launch_runs(scanner, monkeypatch)

    assert marked == {}
