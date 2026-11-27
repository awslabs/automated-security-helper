"""One workspace project outside the permitted roots refuses the whole
workspace and names only that project. The refusal stays as it is.
"""

import pytest

from automated_security_helper.cli.mcp import workspace
from automated_security_helper.cli.mcp.scan_target import ASH_MCP_ALLOWED_ROOTS_ENV

pytestmark = pytest.mark.unit


def projects_in(tmp_path, monkeypatch, *, second_inside: bool):
    allowed = tmp_path / "allowed"
    for name in ("alpha", "gamma"):
        (allowed / name).mkdir(parents=True)
    second = (allowed / "beta") if second_inside else (tmp_path / "elsewhere" / "beta")
    second.mkdir(parents=True)
    monkeypatch.setenv(ASH_MCP_ALLOWED_ROOTS_ENV, str(allowed))
    return [
        ("alpha", allowed / "alpha"),
        ("beta", second),
        ("gamma", allowed / "gamma"),
    ]


def test_projects_inside_the_permitted_roots_are_accepted(tmp_path, monkeypatch):
    projects = projects_in(tmp_path, monkeypatch, second_inside=True)
    assert (
        workspace._refuse_project_paths_outside_the_permitted_roots(
            projects, "dl.code-workspace"
        )
        is None
    )


def test_the_middle_project_outside_the_roots_refuses_the_workspace_naming_only_it(
    tmp_path, monkeypatch
):
    projects = projects_in(tmp_path, monkeypatch, second_inside=False)
    refusal = workspace._refuse_project_paths_outside_the_permitted_roots(
        projects, "dl.code-workspace"
    )
    assert refusal is not None
    message = str(refusal)
    assert "1 of 3 project(s) resolve outside the permitted roots" in message
    assert "beta at" in message
    assert refusal.context["refused_projects"] == ["beta"]
    assert "alpha" not in message
    assert "gamma" not in message
