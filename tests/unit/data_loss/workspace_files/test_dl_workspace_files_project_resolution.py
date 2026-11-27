"""Resolving the projects a workspace definition names.

Every case starts from a three-project workspace, makes ONE folder entry wrong,
and pins that the workspace is refused naming it, with no project's config read,
or that the project is left out and recorded where the missing-projects flag
asks for that. Every refusal goes through ``_refused``, which also asserts that
no project's config was read.
"""

import os
import sys

import pytest

from automated_security_helper.core.exceptions import (
    ASHConfigValidationError,
    WorkspaceDefinitionError,
)
from automated_security_helper.models.workspace import SkippedProjectReason
from automated_security_helper.workspace import resolver
from automated_security_helper.workspace.resolver import resolve_workspace
from tests.unit.data_loss.dl_kit.dl_mutations import (
    json_escape_of,
    json_text,
    with_item,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning, assert_refusal
from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
    DEFINITION,
    PROJECTS,
    make_projects,
    recorder,
    write_definition,
)

pytestmark = pytest.mark.unit


def _setup(tmp_path, document=DEFINITION, *, made=PROJECTS):
    root = tmp_path / "ws"
    make_projects(root, made)
    return root, write_definition(root, document)


def _refused(path, monkeypatch, **kwargs):
    """The refusal of resolving *path*, once it is shown that no project's config
    was read: every check that refuses runs before the first project is resolved."""
    calls = recorder(monkeypatch, resolver, "_resolve_project_config")
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace(path, **kwargs)
    assert calls == []
    return excinfo


def test_the_unmutated_workspace_resolves_every_project(tmp_path, capture, monkeypatch):
    _, path = _setup(tmp_path)
    calls = recorder(monkeypatch, resolver, "_resolve_project_config")

    plan = resolve_workspace(path)

    assert [p.key for p in plan.projects] == list(PROJECTS)
    assert [p.key for p in plan.active_projects] == list(PROJECTS)
    # The control of every refusal below: with nothing to refuse, the recorder sees
    # one read of a project's config for each project, in order.
    assert [args[0].key for args, _keywords in calls] == list(PROJECTS)
    assert_no_ash_warning(capture)


def test_a_missing_directory_refuses_the_workspace_before_any_config_is_read(
    tmp_path, monkeypatch
):
    _, path = _setup(tmp_path, with_value_at(DEFINITION, "/folders/1/path", "absent"))

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "names projects that cannot be scanned",
        "'absent' does not exist as a directory",
    )


def test_a_missing_directory_is_left_out_and_recorded_when_the_flag_asks(tmp_path):
    _, path = _setup(tmp_path, with_value_at(DEFINITION, "/folders/1/path", "absent"))

    plan = resolve_workspace(path, allow_missing_projects=True)

    assert [p.key for p in plan.projects] == ["api", "absent", "docs"]
    assert [p.key for p in plan.active_projects] == ["api", "docs"]
    assert len(plan.skipped_projects) == 1
    assert plan.skipped_projects[0].project == "absent"
    assert plan.skipped_projects[0].reason is SkippedProjectReason.ERROR
    assert "absent" in plan.skipped_projects[0].detail


@pytest.mark.parametrize("allow_missing", [False, True])
def test_a_path_outside_the_root_is_refused_even_with_the_missing_projects_flag(
    tmp_path, monkeypatch, allow_missing
):
    (tmp_path / "shared").mkdir()
    _, path = _setup(
        tmp_path, with_value_at(DEFINITION, "/folders/1/path", "../shared")
    )

    excinfo = _refused(path, monkeypatch, allow_missing_projects=allow_missing)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "contains a '..' component",
        "(parent-traversal)",
    )


def test_an_absolute_path_outside_the_root_is_refused(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    _, path = _setup(
        tmp_path, with_value_at(DEFINITION, "/folders/1/path", str(outside))
    )

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "resolves outside", "(outside-root)"
    )


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_project_that_is_a_link_is_refused(tmp_path, monkeypatch):
    root, path = _setup(tmp_path, made=("api", "docs", "web-real"))
    (root / "web").symlink_to(root / "web-real", target_is_directory=True)

    excinfo = _refused(path, monkeypatch)

    assert_refusal(excinfo, WorkspaceDefinitionError, "is a symlink", "(symlink)")


def test_the_workspace_root_cannot_be_a_project(tmp_path, monkeypatch):
    _, path = _setup(tmp_path, with_value_at(DEFINITION, "/folders/1/path", "."))

    excinfo = _refused(path, monkeypatch)

    assert_refusal(excinfo, WorkspaceDefinitionError, "names the workspace root itself")


def test_two_entries_for_one_directory_are_refused(tmp_path, monkeypatch):
    _, path = _setup(tmp_path, with_item(DEFINITION, "/folders", 2, {"path": "./web"}))

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "has overlapping folder entries",
        "resolve to the same directory",
        "'web'",
        "'./web'",
    )


def test_a_project_nested_inside_another_is_refused(tmp_path, monkeypatch):
    root, path = _setup(
        tmp_path, with_item(DEFINITION, "/folders", 2, {"path": "web/sub"})
    )
    (root / "web" / "sub").mkdir()

    excinfo = _refused(path, monkeypatch)

    assert_refusal(excinfo, WorkspaceDefinitionError, "is inside", "scanned twice")


def test_two_projects_reducing_to_one_key_are_refused(tmp_path, monkeypatch):
    document = {"folders": [{"path": "a/b"}, {"path": "a-b"}, {"path": "docs"}]}
    root = tmp_path / "ws"
    make_projects(root, ("a/b", "a-b", "docs"))
    path = write_definition(root, text=json_text(document))

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "has colliding project keys",
        "reduce to the same project key 'a-b'",
    )


_NAME_LIMIT_DEPENDS_ON_HOST = pytest.mark.skipif(
    os.name == "nt",
    reason="the error for a name past the limit depends on the host's "
    "long-path setting",
)


@_NAME_LIMIT_DEPENDS_ON_HOST
def test_a_name_past_the_file_system_limit_is_refused_as_not_examinable(
    tmp_path, monkeypatch
):
    _, path = _setup(tmp_path, with_value_at(DEFINITION, "/folders/1/path", "a" * 300))

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "names projects that cannot be scanned",
        "cannot be examined",
    )


@_NAME_LIMIT_DEPENDS_ON_HOST
def test_a_name_past_the_file_system_limit_is_left_out_when_the_flag_asks(tmp_path):
    _, path = _setup(tmp_path, with_value_at(DEFINITION, "/folders/1/path", "a" * 300))

    plan = resolve_workspace(path, allow_missing_projects=True)

    assert [p.key for p in plan.active_projects] == ["api", "docs"]
    assert len(plan.skipped_projects) == 1
    skipped = plan.skipped_projects[0]
    assert skipped.project == "a" * 300
    assert skipped.reason is SkippedProjectReason.ERROR
    assert "cannot be examined" in skipped.detail


@pytest.mark.skipif(
    sys.platform != "linux", reason="needs a file system that stores names as bytes"
)
def test_a_folder_whose_path_is_not_utf8_is_refused_before_any_config_is_read(
    tmp_path, monkeypatch
):
    root = tmp_path / "ws"
    make_projects(root, ("api", "docs"))
    (root / os.fsdecode(b"web\xff")).mkdir()
    text = json_text(DEFINITION).replace(
        '"web"', '"web' + json_escape_of(chr(0xDCFF)) + '"'
    )
    path = write_definition(root, text=text)

    excinfo = _refused(path, monkeypatch)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "lists folders whose path is not UTF-8",
        "Rename each of them",
    )


def test_a_project_whose_config_is_invalid_refuses_naming_the_project(tmp_path):
    root, path = _setup(tmp_path)
    (root / "web" / ".ash.yaml").write_text(
        "global_settings:\n  severity_threshold: BOGUS\n", encoding="utf-8"
    )

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_workspace(path)

    assert "Project 'web'" in str(excinfo.value)
    assert "has an invalid configuration" in str(excinfo.value)


def test_the_callers_gate_runs_before_any_project_config_is_read(tmp_path, monkeypatch):
    _, path = _setup(tmp_path)

    def gate(*_args, **_kwargs):
        raise WorkspaceDefinitionError("refused by the caller")

    excinfo = _refused(path, monkeypatch, project_gate=gate)

    assert "refused by the caller" in str(excinfo.value)
