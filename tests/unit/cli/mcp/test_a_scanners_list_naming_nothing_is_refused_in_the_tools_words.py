"""The workspace scan tool refuses a ``scanners`` list that names no scanner.

Why this file exists
--------------------
``scanners: [""]``, ``["", "  "]`` and ``[","]`` were given, and each splits, as
the engine splits a selection, into nothing but empty names. Read as "not
given", such a list would run every scanner. Read as an allowlist, it is judged
a misspelled scanner name ("None of the requested scanners exist"), or it
reaches the selection's fold and is refused there in the Python API's words,
naming ``only_scanners``, a name the MCP client never used. So the tool refuses
it first, before any project work, in its own words: "the scanners parameter
needs at least one value; omit it to use the configured list." The command line
and ``run_ash_scan`` refuse an empty list the same way, each naming its own
spelling. The refusal is answered as every selection refusal is: ``success``
False, the usage-error exit code, and the text in ``error`` and told to the
client as an error.

Not refused: ``scanners`` omitted or given as ``[]`` (no narrowing), a list with
a real name beside blank ones (the blank ones are dropped), and an
``excluded_scanners`` that names nothing (it excludes nothing).

Every cell drives the registered tool, with ``execute_workspace`` replaced by a
stand-in that records its call and raises, so no cell can start a project scan
whether or not the refusal comes first.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterator, List, Tuple
from unittest.mock import AsyncMock, MagicMock

import pytest

from automated_security_helper.cli import mcp_server
from automated_security_helper.core.constants import ASH_EXIT_CODES
from automated_security_helper.models.workspace import WorkspaceExitCode

pytestmark = pytest.mark.unit

#: The usage-error code the command line exits with for the same mistake.
USAGE = int(WorkspaceExitCode.USAGE_ERROR)

#: The whole refusal, naming the tool's own parameter.
REFUSAL = (
    "the scanners parameter needs at least one value; "
    "omit it to use the configured list."
)

#: Names the refusal must not use: the Python API's parameter and the command
#: line's flags, none of which an MCP client sends.
FOREIGN_NAMES = (
    "only_scanners",
    "--scanners",
    "--only-scanners",
    "--add-scanners",
    "--exclude-scanners",
)


@pytest.fixture
def workspace(tmp_path, monkeypatch) -> Iterator[Dict[str, Any]]:
    """A one-project workspace the session may scan, with the MCP state isolated
    and ``execute_workspace`` replaced by a stand-in that records its call and
    raises.

    The tool resolves a session from the headers, and a session's config inputs
    are confined, so the workspace sits inside a granted root: the cells are
    about the selection, and a confinement refusal would shadow it. The profile
    and session registries are cleared and ASH_CONFIG is unset, so state cannot
    leak between tests and a developer's own config cannot change what is
    selectable; the session workspace root points into tmp_path, and the scan
    registry is this test's own.

    The stand-in takes the place of the name the tool calls and of the function
    that name was imported from, so a selection that gets through stops there,
    before any project is scanned.
    """
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.cli.mcp import workspace as workspace_module
    from automated_security_helper.cli.mcp.sessions import (
        reset_default_registry_for_tests,
    )
    from automated_security_helper.core.resource_management import (
        scan_registry as scan_registry_module,
    )
    from automated_security_helper.workspace import execution as execution_module

    profile_registry.clear_profile_registry()
    profile_registry.clear_all_session_state()
    reset_default_registry_for_tests()
    for name in ("ASH_MCP_ALLOWED_CONFIG_ROOTS", "ASH_MCP_TRANSPORT", "ASH_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    registry = scan_registry_module.ScanRegistry()
    monkeypatch.setattr(scan_registry_module, "_scan_registry", registry)

    reached: List[Tuple[Any, Any]] = []

    def stand_in(plan, settings, **kwargs: Any):
        reached.append((plan, settings))
        raise RuntimeError("the stand-in for execute_workspace was reached")

    monkeypatch.setattr(workspace_module, "execute_workspace", stand_in)
    monkeypatch.setattr(execution_module, "execute_workspace", stand_in)

    root = tmp_path / "work"
    (root / "api").mkdir(parents=True)
    (root / "api" / "app.py").write_text("x = 1\n", encoding="utf-8")
    workspace_file = root / "dev.code-workspace"
    workspace_file.write_text(
        json.dumps({"folders": [{"path": "api"}]}), encoding="utf-8"
    )
    yield {
        "workspace_file": workspace_file,
        "output": tmp_path / "out",
        "registry": registry,
        "reached": reached,
    }
    profile_registry.clear_profile_registry()
    profile_registry.clear_all_session_state()
    reset_default_registry_for_tests()


def _ctx() -> MagicMock:
    ctx = MagicMock()
    ctx.headers = {"mcp-session-id": "client-one"}
    for name in ("info", "debug", "warning", "error", "report_progress"):
        setattr(ctx, name, AsyncMock())
    return ctx


async def _scan(workspace, **selection: Any) -> Tuple[Dict[str, Any], MagicMock]:
    ctx = _ctx()
    response = await mcp_server.run_ash_workspace_scan(
        ctx,
        workspace_file=str(workspace["workspace_file"]),
        output_dir=str(workspace["output"]),
        **selection,
    )
    return response, ctx


def _told(ctx: MagicMock) -> List[str]:
    """What the client was told as errors, in order."""
    return [str(call.args[0]) for call in ctx.error.await_args_list]


def _settled(workspace) -> Any:
    """The selection the execution was handed, settled as the execution settles it.

    The stand-in stands where the execution would settle its settings, so the
    settle runs here, on what reached it.
    """
    from automated_security_helper.workspace.execution import (
        settled_scanner_selection,
    )

    plan, settings = workspace["reached"][0]
    return settled_scanner_selection(plan, settings)


def _named(names) -> List[str]:
    """*names* without the blank ones."""
    return [name for name in names if name.strip()]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "given",
    [[""], ["", "  "], [","]],
    ids=["an-empty-name", "blank-names", "a-lone-comma"],
)
async def test_a_scanners_list_naming_no_scanner_is_refused_in_the_tools_words(
    workspace, given
) -> None:
    """A ``scanners`` list whose every name is blank once split is refused before
    any project work, in the tool's own words, as a usage error.

    The whole text is compared, in the response and in what the client was told.
    An answer that calls the blank name a misspelled scanner ("None of the
    requested scanners exist: (an empty name). ..."), or that names the Python
    API's ``only_scanners``, speaks of something the client never sent and fails
    here.
    """
    response, ctx = await _scan(workspace, scanners=given)

    assert response.get("success") is False, response
    assert response.get("error") == REFUSAL, response.get("error")
    assert _told(ctx) == [REFUSAL], _told(ctx)
    assert response.get("exit_code") == USAGE, response
    assert response.get("exit_code_meaning") == ASH_EXIT_CODES[USAGE], response
    for name in FOREIGN_NAMES:
        assert name not in str(response.get("error")), name
    # Before any project work: the execution was never reached, nothing was
    # registered, and no output directory was made.
    assert workspace["reached"] == [], workspace["reached"]
    assert workspace["registry"].list_scans() == [], workspace["registry"].list_scans()
    assert not workspace["output"].exists(), "the refused call made the output tree"
    assert not response.get("scan_ids"), response


@pytest.mark.asyncio
async def test_control_a_real_name_beside_blank_ones_reaches_the_execution(
    workspace,
) -> None:
    """Control: the refusal is for a list that names nothing, not for a list that
    holds a blank name. ``["", "bandit"]`` gets past the tool's checks to the
    execution, which is handed bandit as the one scanner it names.

    The registry the refusal cells read is the one the tool writes to: a
    selection that gets through registers its project there.
    """
    response, _ctx = await _scan(workspace, scanners=["", "bandit"])

    assert workspace["reached"], (
        f"the selection never reached the execution: {response}"
    )
    assert response.get("exit_code") != USAGE, response
    settled = _settled(workspace)
    assert _named(settled.enabled_scanners) == ["bandit"], settled.enabled_scanners
    assert workspace["registry"].list_scans(), "the tool registered no entry here"


@pytest.mark.asyncio
async def test_control_an_exclusion_naming_nothing_is_not_refused(workspace) -> None:
    """Control: an ``excluded_scanners`` that names nothing excludes nothing, and
    is not refused. Beside ``scanners=["bandit"]`` the call gets past the tool's
    checks to the execution, which is handed bandit and no scanner to exclude.
    """
    response, _ctx = await _scan(workspace, scanners=["bandit"], excluded_scanners=[""])

    assert workspace["reached"], (
        f"the selection never reached the execution: {response}"
    )
    assert response.get("exit_code") != USAGE, response
    settled = _settled(workspace)
    assert _named(settled.enabled_scanners) == ["bandit"], settled.enabled_scanners
    assert _named(settled.excluded_scanners) == [], settled.excluded_scanners
