"""A .code-workspace definition with one element out of spec.

Every case starts from a three-folder definition, makes ONE element wrong, and
asserts that the other folders survive and the bad one is refused or named.
"""

import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.core.exceptions import (
    WorkspaceDefinitionError,
    WorkspacePathNotUtf8Error,
)
from automated_security_helper.workspace import resolver
from automated_security_helper.workspace.resolver import resolve_workspace
from automated_security_helper.workspace.workspace_file import (
    discover_workspace_file,
    load_workspace_file,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    dl_settings,
    example_dir,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    sibling_lists,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_refusal,
    assert_siblings_survive,
)
from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
    DEFINITION,
    PROJECTS,
    make_projects,
    recorder,
    write_definition,
)

pytestmark = pytest.mark.unit

_NO_DIGIT_LIMIT = not getattr(sys, "get_int_max_str_digits", lambda: 0)()


def _folders(definition):
    return [folder.path for folder in definition.folders]


def _refused(path):
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load_workspace_file(path)
    return excinfo


def test_the_unmutated_definition_loads_every_folder(tmp_path, capture):
    path = write_definition(tmp_path / "ws")

    definition = load_workspace_file(path)

    assert _folders(definition) == list(PROJECTS)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("document", "needles"),
    [
        pytest.param(
            with_value_at(DEFINITION, "/folders/1/path", 7),
            ("has unusable folder entries", "entry 1 has no usable 'path'"),
            id="wrong-type",
        ),
        pytest.param(
            without_member(DEFINITION, "/folders/1/path"),
            ("has unusable folder entries", "entry 1 has no usable 'path'"),
            id="missing-field-path",
        ),
        pytest.param(
            without_member(DEFINITION, "/folders"),
            ("has no 'folders' key",),
            id="missing-field-folders",
        ),
        pytest.param(
            with_value_at(DEFINITION, "/folders/1/path", ""),
            ("entry 1 has no usable 'path'",),
            id="empty-field-path",
        ),
        pytest.param(
            with_value_at(DEFINITION, "/folders", []),
            ("lists no folders",),
            id="empty-field-folders",
        ),
        pytest.param(
            with_value_at(DEFINITION, "/folders/1/path", "we" + chr(0) + "b"),
            ("entry 1 contains a null character",),
            id="bad-path",
        ),
    ],
)
def test_a_bad_element_is_refused_naming_it(tmp_path, document, needles):
    path = write_definition(tmp_path / "ws", document)

    excinfo = _refused(path)

    assert_refusal(excinfo, WorkspaceDefinitionError, "dev.code-workspace", *needles)


@pytest.mark.skipif(
    _NO_DIGIT_LIMIT, reason="no integer digit limit on this interpreter"
)
def test_an_integer_past_the_digit_limit_in_the_definition_is_refused(tmp_path):
    text = json_text(DEFINITION).replace(
        '"build": true', '"build": ' + "9" * (sys.get_int_max_str_digits() + 1)
    )
    path = write_definition(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "dev.code-workspace",
        "is not valid JSON (ValueError)",
    )


def test_undecodable_bytes_are_refused_by_offset(tmp_path):
    data = (
        json_text(DEFINITION)
        .encode("ascii")
        .replace(b'"web"', b'"we' + UNDECODABLE_UTF8 + b'b"')
    )
    path = write_definition(tmp_path / "ws", data=data)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "could not be parsed",
        "(not UTF-8 at byte offset",
    )


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(cut_inside(json_text(DEFINITION), '"web"'), id="truncated-inside"),
        pytest.param(
            json_text(DEFINITION)[
                : json_text(DEFINITION).rindex(
                    "{", 0, json_text(DEFINITION).index('"docs"')
                )
            ],
            id="truncated-at-an-entry",
        ),
    ],
)
def test_a_truncated_definition_is_refused(tmp_path, text):
    path = write_definition(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "is not valid JSON (JSONDecodeError",
        "VS Code accepts comments and trailing commas",
    )


def test_a_huge_value_in_a_section_ash_never_reads_loads_whole(tmp_path, capture):
    document = with_member(DEFINITION, "/settings", "blob", oversized_text(1024 * 1024))
    path = write_definition(tmp_path / "ws", document)

    definition = load_workspace_file(path)

    assert _folders(definition) == list(PROJECTS)
    assert_no_ash_warning(capture)


def test_a_lone_surrogate_in_a_folder_path_is_kept_as_written(tmp_path, capture):
    text = json_text_with_lone_surrogate_at(DEFINITION, "/folders/1/path")
    path = write_definition(tmp_path / "ws", text=text)

    definition = load_workspace_file(path)

    assert _folders(definition) == ["api", "web" + LONE_SURROGATE, "docs"]
    assert_no_ash_warning(capture)


def test_a_lone_surrogate_in_a_folder_path_is_refused_by_the_resolver(tmp_path):
    root = tmp_path / "ws"
    make_projects(root)
    text = json_text_with_lone_surrogate_at(DEFINITION, "/folders/1/path")
    path = write_definition(root, text=text)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "lists folder entries that cannot be used",
        "could not be resolved as a path",
    )


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            with_member(DEFINITION, "/folders/1", "name", "Web"), id="element"
        ),
        pytest.param(
            with_member(DEFINITION, "", "extensions", {"recommendations": []}),
            id="top-level",
        ),
    ],
)
def test_keys_ash_does_not_read_are_another_tools_and_change_nothing(
    tmp_path, capture, document
):
    path = write_definition(tmp_path / "ws", document)

    definition = load_workspace_file(path)

    assert_siblings_survive(list(PROJECTS), _folders(definition), bad_index=None)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("pointer", "second", "needles"),
    [
        pytest.param(
            "/folders",
            [{"path": CANARY}],
            ("'folders' appears more than once", "at the top level"),
            id="repeated-key-folders",
        ),
        pytest.param(
            "/folders/1/path",
            CANARY,
            ("'path' appears more than once", "in the object at /folders/1"),
            id="repeated-key-entry-path",
        ),
        pytest.param(
            "/folders/1/name",
            "Web again",
            ("'name' appears more than once", "in the object at /folders/1"),
            id="repeated-key-entry-name",
        ),
    ],
)
def test_a_repeated_key_in_folders_is_refused_naming_the_key_and_where(
    tmp_path, pointer, second, needles
):
    document = with_member(DEFINITION, "/folders/1", "name", "Web")
    text = json_text_with_repeated_member(document, pointer, second)
    path = write_definition(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(excinfo, WorkspaceDefinitionError, "dev.code-workspace", *needles)


@pytest.mark.parametrize(
    ("document", "pointer", "second"),
    [
        pytest.param(
            DEFINITION,
            "/settings/files.exclude",
            {"dist": True},
            id="repeated-key-in-settings",
        ),
        pytest.param(
            with_member(
                DEFINITION, "", "launch", {"version": "0.2.0", "configurations": []}
            ),
            "/launch/version",
            "0.1.0",
            id="repeated-key-in-launch",
        ),
        pytest.param(
            with_member(DEFINITION, "", "tasks", {"version": "2.0.0", "tasks": []}),
            "/tasks/version",
            "2.1.0",
            id="repeated-key-in-tasks",
        ),
    ],
)
def test_a_repeated_key_in_a_section_ash_never_reads_is_read_as_json_reads_it(
    tmp_path, capture, document, pointer, second
):
    text = json_text_with_repeated_member(document, pointer, second)
    path = write_definition(tmp_path / "ws", text=text)

    definition = load_workspace_file(path)

    assert_siblings_survive(list(PROJECTS), _folders(definition), bad_index=None)
    assert_no_ash_warning(capture)


def test_a_repeated_folders_key_never_reaches_the_resolver_checks(
    tmp_path, monkeypatch
):
    root = tmp_path / "ws"
    make_projects(root)
    text = json_text_with_repeated_member(DEFINITION, "/folders", [{"path": "docs"}])
    path = write_definition(root, text=text)
    calls = recorder(monkeypatch, resolver, "_validate_containment")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "dev.code-workspace",
        "'folders' appears more than once",
        "at the top level",
    )
    assert calls == []


def test_the_resolver_checks_run_when_nothing_refuses_the_file(tmp_path, monkeypatch):
    """The control of the test above: with no repeat to refuse, the recorder sees
    the one call that a refusal keeps from happening."""
    root = tmp_path / "ws"
    make_projects(root)
    path = write_definition(root)
    calls = recorder(monkeypatch, resolver, "_validate_containment")

    resolve_workspace(path)

    assert len(calls) == 1
    (definition,), _keywords = calls[0]
    assert _folders(definition) == list(PROJECTS)


@given(
    names=sibling_lists(st.from_regex(r"[a-z]{3,8}", fullmatch=True)),
    data=st.data(),
)
@dl_settings(uses_tmp_path=True)
def test_the_pointer_tracks_the_position_of_the_repeated_path(tmp_path, names, data):
    bad = data.draw(st.integers(0, len(names) - 1))
    document = {"folders": [{"path": name} for name in names]}
    text = json_text_with_repeated_member(document, f"/folders/{bad}/path", "other-dir")
    path = write_definition(example_dir(tmp_path), text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        f"in the object at /folders/{bad}",
        "'path' appears more than once",
    )


def test_two_definitions_in_one_directory_are_refused_not_ranked(tmp_path):
    root = tmp_path / "ws"
    write_definition(root, name="one.code-workspace")
    write_definition(root, name="two.code-workspace")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        discover_workspace_file(root)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "one.code-workspace",
        "two.code-workspace",
        "needs exactly one",
    )


@pytest.mark.skipif(
    sys.platform != "linux", reason="needs a file system that stores names as bytes"
)
def test_a_definition_whose_name_is_not_utf8_is_refused_before_it_is_read(tmp_path):
    import os

    root = tmp_path / "ws"
    root.mkdir()
    name = os.fsdecode(b"ws-" + UNDECODABLE_UTF8 + b".code-workspace")
    # The file holds no JSON, so code that read it before judging its name would
    # refuse with a parse error instead of the name's refusal.
    path = write_definition(root, name=name, text="{")

    with pytest.raises(WorkspacePathNotUtf8Error) as excinfo:
        load_workspace_file(path)

    assert "has a name that is not UTF-8" in str(excinfo.value)
