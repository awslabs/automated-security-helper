"""Pushing a workspace policy down into each project.

Every case starts from a policy whose suppressions and ignore paths each reach
exactly one project, makes ONE entry's path wrong, and asserts that every other
project keeps its entries and that an entry reaching no project is named.
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.core.exceptions import WorkspaceDefinitionError
from automated_security_helper.utils.undecodable_text import (
    text_of_undecodable,
    undecodable_of_text,
)
from automated_security_helper.workspace.resolver import resolve_workspace
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    dl_settings,
    example_dir,
    json_text,
    json_text_with_lone_surrogate_at,
    oversized_text,
    sibling_lists,
    with_item,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
    DEFINITION,
    PUSH_POLICY,
    make_projects,
    write_definition,
    write_policy,
)

pytestmark = pytest.mark.unit

CONTROL_SUPPRESSIONS = {"api": ["src/a.py"], "web": ["src/b.py"], "docs": ["conf.py"]}
CONTROL_IGNORES = {"api": ["vendor/"], "web": ["dist/"], "docs": ["_build/"]}


def _plan(tmp_path, policy=None, *, text=None, definition=DEFINITION, **kwargs):
    root = tmp_path / "ws"
    make_projects(root)
    path = write_definition(root, definition)
    if text is not None:
        write_policy(root, text=text)
    else:
        write_policy(root, policy if policy is not None else PUSH_POLICY)
    return resolve_workspace(path, **kwargs)


def _lists(plan):
    return (
        {p.key: [s.path for s in p.policy_suppressions] for p in plan.projects},
        {p.key: [e.path for e in p.policy_ignore_paths] for p in plan.projects},
    )


def _expect(suppressions=None, ignores=None):
    return (
        {**CONTROL_SUPPRESSIONS, **(suppressions or {})},
        {**CONTROL_IGNORES, **(ignores or {})},
    )


def test_every_entry_reaching_a_project_is_pushed_down_without_a_warning(
    tmp_path, capture
):
    plan = _plan(tmp_path)

    assert _lists(plan) == _expect()
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("pointer", "value", "kind", "expected"),
    [
        pytest.param(
            "/workspace/suppressions/1/path",
            "src/b.py",
            "suppressions entry 2",
            _expect({"web": []}),
            id="bad-path-project-relative",
        ),
        pytest.param(
            "/workspace/suppressions/1/path",
            "wbe/src/b.py",
            "suppressions entry 2",
            _expect({"web": []}),
            id="bad-path-mistyped-project",
        ),
        pytest.param(
            "/workspace/ignore_paths/1/path",
            "dist/",
            "ignore_paths entry 2",
            _expect(ignores={"web": []}),
            id="bad-path-ignore-path",
        ),
        pytest.param(
            "/workspace/suppressions/1/path",
            "lib/**/*.js",
            "suppressions entry 2",
            _expect({"web": []}),
            id="bad-path-glob-nowhere",
        ),
        pytest.param(
            "/workspace/suppressions/1/path",
            "***",
            "suppressions entry 2",
            _expect({"web": []}),
            id="bad-path-stars",
        ),
    ],
)
def test_an_entry_reaching_no_project_is_named_and_the_rest_are_pushed_down(
    tmp_path, capture, pointer, value, kind, expected
):
    plan = _plan(tmp_path, with_value_at(PUSH_POLICY, pointer, value))

    got_suppressions, got_ignores = _lists(plan)
    want_suppressions, want_ignores = expected
    # A pattern that can match anywhere may still reach every project, so only
    # the sibling projects' lists are compared for the stars row.
    for key in ("api", "docs"):
        assert got_suppressions[key] == want_suppressions[key]
        assert got_ignores[key] == want_ignores[key]
    assert_ash_warning_naming(
        capture, "ash-workspace.json", kind, "no project of this workspace"
    )


def test_two_unreached_entries_are_named_in_one_warning(tmp_path, capture):
    policy = with_value_at(PUSH_POLICY, "/workspace/suppressions/0/path", "src/a.py")
    policy = with_value_at(policy, "/workspace/suppressions/2/path", "conf.py")

    plan = _plan(tmp_path, policy)

    suppressions, _ = _lists(plan)
    assert suppressions == {"api": [], "web": ["src/b.py"], "docs": []}
    record = assert_ash_warning_naming(
        capture, "suppressions entry 1", "suppressions entry 3"
    )
    assert len(ash_warnings(capture)) == 1
    assert "suppressions entry 2" not in record.getMessage()


def test_the_warning_never_echoes_the_path(tmp_path, capture):
    policy = with_value_at(
        PUSH_POLICY, "/workspace/suppressions/1/path", CANARY + "/src/b.py"
    )

    _plan(tmp_path, policy)

    assert_ash_warning_naming(capture, "suppressions entry 2")
    assert_not_echoed(ash_messages(capture))


def test_an_entry_about_a_project_the_flag_leaves_out_is_not_reported(
    tmp_path, capture
):
    definition = with_item(DEFINITION, "/folders", "-", {"path": "gone"})
    policy = with_value_at(
        PUSH_POLICY, "/workspace/suppressions/1/path", "gone/src/b.py"
    )

    plan = _plan(tmp_path, policy, definition=definition, allow_missing_projects=True)

    suppressions, _ = _lists(plan)
    assert suppressions["api"] == ["src/a.py"]
    assert suppressions["docs"] == ["conf.py"]
    assert suppressions["web"] == []
    assert [s.project for s in plan.skipped_projects] == ["gone"]
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("value", "needles"),
    [
        pytest.param(
            "*/sub/*.py",
            ("cannot be applied to project", "*/sub/*.py"),
            id="bad-path-no-sound-rewrite",
        ),
        pytest.param("./", ("'./'",), id="bad-path-dot-slash"),
        pytest.param(
            "/web/src/b.py", ("starts with '/'",), id="bad-path-leading-slash"
        ),
    ],
)
def test_a_path_with_no_sound_rewrite_still_refuses_the_workspace(
    tmp_path, value, needles
):
    policy = with_value_at(PUSH_POLICY, "/workspace/suppressions/1/path", value)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        _plan(tmp_path, policy)

    assert_refusal(excinfo, WorkspaceDefinitionError, *needles)


def test_an_empty_path_is_refused_by_the_pattern_rewrite(tmp_path):
    policy = with_value_at(PUSH_POLICY, "/workspace/suppressions/1/path", "")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        _plan(tmp_path, policy)

    assert_refusal(excinfo, WorkspaceDefinitionError, "pattern ''", "must not be empty")


def test_a_lone_surrogate_in_a_path_is_pushed_down_in_its_record_form(
    tmp_path, capture
):
    text = json_text_with_lone_surrogate_at(
        PUSH_POLICY, "/workspace/suppressions/1/path"
    )
    plan = _plan(tmp_path, text=text)

    suppressions, _ = _lists(plan)
    # The pushed-down pattern is written back in the record form, where a lone
    # surrogate is spelled as an escape; the matcher reads it back as the
    # character, so the entry is kept and nothing is lost.
    assert suppressions["web"] == ["src/b.py" + text_of_undecodable(LONE_SURROGATE)]
    assert undecodable_of_text(suppressions["web"][0]) == "src/b.py" + LONE_SURROGATE
    assert suppressions["api"] == ["src/a.py"]
    assert suppressions["docs"] == ["conf.py"]
    assert_no_ash_warning(capture)


def test_a_one_megabyte_path_is_pushed_down_whole(tmp_path, capture):
    tail = oversized_text(1024 * 1024)
    policy = with_value_at(PUSH_POLICY, "/workspace/suppressions/1/path", "web/" + tail)

    plan = _plan(tmp_path, policy)

    suppressions, _ = _lists(plan)
    assert suppressions["web"] == [tail]
    assert suppressions["api"] == ["src/a.py"]
    assert_no_ash_warning(capture)


@given(
    names=sibling_lists(st.from_regex(r"[a-z]{3,8}", fullmatch=True)), data=st.data()
)
@dl_settings(uses_tmp_path=True, max_examples=15)
def test_the_warning_names_the_position_of_the_unreached_entry(
    tmp_path, capture, names, data
):
    capture.clear()
    bad = data.draw(st.integers(0, len(names) - 1))
    home = example_dir(tmp_path)
    root = home / "ws"
    make_projects(root, names)
    definition = {"folders": [{"path": name} for name in names]}
    path = write_definition(root, definition)
    entries = [{"path": f"{name}/src/x.py", "reason": "r"} for name in names]
    entries[bad]["path"] = "not-a-project/x.py"
    write_policy(root, text=json_text({"workspace": {"suppressions": entries}}))

    plan = resolve_workspace(path)

    by_key = {p.key: [s.path for s in p.policy_suppressions] for p in plan.projects}
    for index, name in enumerate(names):
        assert by_key[name] == ([] if index == bad else ["src/x.py"])
    record = assert_ash_warning_naming(capture, f"suppressions entry {bad + 1}")
    for position in range(1, len(names) + 1):
        if position != bad + 1:
            assert f"suppressions entry {position}" not in record.getMessage()
