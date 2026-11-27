"""A workspace override the configuration drops is named in the tool's reply.

An override at a top-level key the configuration does not declare passes the
workspace gate when the allowlist covers its path, and the configuration then
ignores it. Both workspace tools say so in a ``warnings`` list of their reply,
and the list never holds the override's value.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
import yaml

from automated_security_helper.cli.mcp import workspace as workspace_module
from automated_security_helper.config.resolve_config import LoggedResolutionWarning
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

pytestmark = pytest.mark.unit

UNDECLARED_KEY = "projct_name"

# Setting the key writes /projct_name; appending to it writes /projct_name/-.
ALLOWED_PATHS = [f"/{UNDECLARED_KEY}", f"/{UNDECLARED_KEY}/-"]

UNDECLARED_KEY_OVERRIDES = [
    pytest.param(f"{UNDECLARED_KEY}={CANARY}", id="set"),
    pytest.param(f"{UNDECLARED_KEY}+={CANARY}", id="append"),
]

WORKSPACE_TOOLS = ["mcp_resolve_workspace", "mcp_scan_workspace"]


@pytest.fixture(autouse=True)
def _workspace_environment(monkeypatch, tmp_path):
    from automated_security_helper.cli.mcp.profile_registry import (
        clear_all_session_state,
        clear_profile_registry,
    )

    monkeypatch.delenv("ASH_MCP_ALLOWED_ROOTS", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    clear_profile_registry()
    clear_all_session_state()
    yield
    clear_profile_registry()
    clear_all_session_state()


@pytest.fixture
def isolated_registry(monkeypatch):
    from automated_security_helper.core.resource_management import (
        scan_registry as scan_registry_module,
    )

    fresh = scan_registry_module.ScanRegistry()
    monkeypatch.setattr(scan_registry_module, "_scan_registry", fresh)
    return fresh


@pytest.fixture
def executions(monkeypatch) -> List[Tuple[Any, Any]]:
    """Record every ``execute_workspace`` call and hand back a finished result."""
    from automated_security_helper.models.workspace import (
        ProjectRunStatus,
        WorkspaceProjectResult,
        WorkspaceResults,
    )
    from automated_security_helper.workspace import execution as execution_module
    from automated_security_helper.workspace.execution import WorkspaceRunResult

    calls: List[Tuple[Any, Any]] = []

    def _record(plan, settings, **kwargs):
        calls.append((plan, settings))
        payload = WorkspaceResults(
            workspace_file=plan.workspace_file,
            workspace_root=plan.workspace_root,
            status="completed",
            exit_code=0,
            projects=[
                WorkspaceProjectResult(
                    project=project.key,
                    relative_path=project.relative_path,
                    display_label=project.display_label,
                    status=ProjectRunStatus.COMPLETED,
                    severity_threshold=project.gate_threshold,
                    output_path=f"projects/{project.key}",
                    finding_count=0,
                    actionable_finding_count=0,
                )
                for project in plan.projects
            ],
            unconvertible_finding_paths=0,
        )
        return WorkspaceRunResult(
            results_path=Path(settings.output_dir) / "ash_workspace_results.json",
            exit_code=0,
            payload=payload,
        )

    monkeypatch.setattr(execution_module, "execute_workspace", _record)
    monkeypatch.setattr(workspace_module, "execute_workspace", _record)
    return calls


@pytest.fixture
def handed_to_resolution(monkeypatch) -> List[List[str]]:
    """The overrides the tool passes on to the workspace resolution."""
    handed: List[List[str]] = []
    resolve = workspace_module._resolve

    def recording(*args, **kwargs):
        handed.append(list(args[3] or []))
        return resolve(*args, **kwargs)

    monkeypatch.setattr(workspace_module, "_resolve", recording)
    return handed


def _workspace(tmp_path: Path) -> str:
    root = tmp_path / "ws"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
    folders = {"folders": [{"path": "app"}]}
    definition = root / "dev.code-workspace"
    definition.write_text(json.dumps(folders), encoding="utf-8")
    return str(definition)


def _bind_profile(tmp_path: Path, allowed_paths: List[str]) -> None:
    """Register a profile whose allowlist covers ``allowed_paths``, and bind it."""
    from automated_security_helper.cli.mcp.profile_registry import (
        register_profiles,
        set_profile_registry,
    )
    from automated_security_helper.cli.mcp_tools import mcp_select_profile

    overrides = {"enabled": True, "allowed_paths": allowed_paths}
    document = {
        "project_name": "operator",
        "global_settings": {"mcp": {"runtime_overrides": overrides}},
    }
    profile = tmp_path / "profile.yaml"
    profile.write_text(yaml.safe_dump(document), encoding="utf-8")
    set_profile_registry(register_profiles([f"op={profile}"]))
    bound = mcp_select_profile("op")
    assert bound["success"] is True, bound


def _assert_the_reply_names_the_key(reply: Dict[str, Any]) -> None:
    warnings = reply.get("warnings")
    assert warnings, "the reply does not say the configuration dropped the override"
    assert any(UNDECLARED_KEY in warning for warning in warnings), warnings
    assert all(type(warning) is str for warning in warnings), warnings
    assert_not_echoed([json.dumps(reply, default=str)])


@pytest.mark.asyncio
@pytest.mark.parametrize("override", UNDECLARED_KEY_OVERRIDES)
async def test_the_resolve_tool_names_an_override_the_configuration_drops(
    tmp_path, handed_to_resolution, override
):
    _bind_profile(tmp_path, ALLOWED_PATHS)

    reply = await workspace_module.mcp_resolve_workspace(
        _workspace(tmp_path), config_overrides=[override]
    )

    assert reply["success"] is True, reply
    assert handed_to_resolution == [[override]]
    _assert_the_reply_names_the_key(reply)


@pytest.mark.asyncio
@pytest.mark.parametrize("override", UNDECLARED_KEY_OVERRIDES)
async def test_the_scan_tool_names_an_override_the_configuration_drops(
    tmp_path, isolated_registry, executions, override
):
    _bind_profile(tmp_path, ALLOWED_PATHS)

    reply = await workspace_module.mcp_scan_workspace(
        _workspace(tmp_path), config_overrides=[override]
    )

    assert reply["success"] is True, reply
    assert len(executions) == 1, "the scan did not run"
    _assert_the_reply_names_the_key(reply)


@pytest.mark.asyncio
async def test_an_override_at_a_declared_key_beside_a_dropped_one_is_handed_on(
    tmp_path, handed_to_resolution
):
    _bind_profile(tmp_path, ["/project_name", f"/{UNDECLARED_KEY}"])
    overrides = ["project_name=renamed", f"{UNDECLARED_KEY}={CANARY}"]

    reply = await workspace_module.mcp_resolve_workspace(
        _workspace(tmp_path), config_overrides=overrides
    )

    assert reply["success"] is True, reply
    assert handed_to_resolution == [overrides]
    _assert_the_reply_names_the_key(reply)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", WORKSPACE_TOOLS)
async def test_an_override_at_a_declared_key_adds_no_warnings_to_the_reply(
    tmp_path, isolated_registry, executions, tool
):
    _bind_profile(tmp_path, ["/project_name"])

    reply = await getattr(workspace_module, tool)(
        _workspace(tmp_path), config_overrides=["project_name=renamed"]
    )

    assert reply["success"] is True, reply
    assert "warnings" not in reply, reply["warnings"]


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", WORKSPACE_TOOLS)
async def test_a_call_without_overrides_adds_no_warnings_to_the_reply(
    tmp_path, isolated_registry, executions, tool
):
    _bind_profile(tmp_path, ALLOWED_PATHS)

    reply = await getattr(workspace_module, tool)(_workspace(tmp_path))

    assert reply["success"] is True, reply
    assert "warnings" not in reply, reply["warnings"]


def test_a_warning_the_base_already_had_is_not_reported_again():
    added = workspace_module._warnings_added(["a", "b"], ["b", "a", "c"])
    assert added == ["c"]


def test_a_repeat_of_a_warning_the_base_had_once_is_reported():
    added = workspace_module._warnings_added(["a"], ["a", "b", "a"])
    assert added == ["b", "a"]


def test_a_reported_warning_is_plain_text():
    added = workspace_module._warnings_added([], [LoggedResolutionWarning("w")])
    assert added == ["w"]
    assert [type(warning) for warning in added] == [str]
