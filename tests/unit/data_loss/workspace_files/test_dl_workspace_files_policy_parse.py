"""A workspace policy file with one element out of spec.

Every case starts from a policy holding a ceiling, three suppressions, three
ignore paths and three added scanners, makes ONE element wrong, and asserts that
the siblings survive or the whole file is refused naming the bad element. One case
is the exception: a YAML file cut at a line boundary loads as a shorter policy,
because YAML has no end marker, so its assertion is a strict expected failure.
"""

import os
import sys

import pytest

from automated_security_helper.core.exceptions import (
    ASHConfigInputNotPermittedError,
    WorkspaceDefinitionError,
)
from automated_security_helper.workspace import resolver
from automated_security_helper.workspace.policy import (
    load_workspace_policy,
    resolve_workspace_policy,
)
from automated_security_helper.workspace.resolver import resolve_workspace
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_before,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
    yaml_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    ash_messages,
    captured_messages,
    assert_siblings_survive,
)
from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
    POLICY,
    PROJECTS,
    make_projects,
    recorder,
    write_definition,
    write_policy,
)

pytestmark = pytest.mark.unit

_NO_DIGIT_LIMIT = not getattr(sys, "get_int_max_str_digits", lambda: 0)()
_SUPPRESSIONS = [(s["path"], s["reason"]) for s in POLICY["workspace"]["suppressions"]]
_IGNORE_PATHS = [(s["path"], s["reason"]) for s in POLICY["workspace"]["ignore_paths"]]


def _refused(path, **kwargs):
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load_workspace_policy(path, **kwargs)
    return excinfo


def _pairs(entries):
    return [(entry.path, entry.reason) for entry in entries]


def _assert_siblings_intact(config, *, bad_suppression=None):
    block = config.workspace
    assert block.max_severity_threshold == "MEDIUM"
    assert_siblings_survive(
        _SUPPRESSIONS,
        _pairs(block.suppressions),
        bad_index=bad_suppression,
    )
    assert _pairs(block.ignore_paths) == _IGNORE_PATHS
    assert list(block.additional_scanners) == ["bandit", "semgrep", "checkov"]


def test_the_unmutated_policy_loads_every_entry(tmp_path, capture):
    path = write_policy(tmp_path / "ws")

    config = load_workspace_policy(path)

    _assert_siblings_intact(config)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("document", "needles"),
    [
        pytest.param(
            with_value_at(POLICY, "/workspace/suppressions/1/reason", 7),
            ("is not valid", "suppressions.1.reason"),
            id="wrong-type",
        ),
        pytest.param(
            without_member(POLICY, "/workspace/suppressions/1/reason"),
            ("is not valid", "suppressions.1.reason"),
            id="missing-field",
        ),
        pytest.param(
            with_value_at(POLICY, "/workspace/suppressions", None),
            ("is not valid", "workspace.suppressions"),
            id="empty-field",
        ),
        pytest.param(
            with_value_at(POLICY, "/workspace/max_severity_threshold", "medium"),
            ("is not valid", "max_severity_threshold"),
            id="bad-enum",
        ),
        pytest.param(
            with_member(POLICY, "/workspace/suppressions/1", "ruleId", "B101"),
            ("is not valid", "Unknown key 'ruleId'"),
            id="unknown-field-element",
        ),
        pytest.param(
            with_member(POLICY, "/workspace", "max_severity_threshhold", "HIGH"),
            ("is not valid", "max_severity_threshhold"),
            id="unknown-field-block",
        ),
        pytest.param(
            with_member(POLICY, "", "polcy", {}),
            ("is not valid", "polcy"),
            id="unknown-field-top-level",
        ),
    ],
)
def test_a_bad_element_refuses_the_file_naming_it(tmp_path, document, needles):
    path = write_policy(tmp_path / "ws", document)

    excinfo = _refused(path)

    assert_refusal(excinfo, WorkspaceDefinitionError, "ash-workspace.json", *needles)


@pytest.mark.skipif(
    _NO_DIGIT_LIMIT, reason="no integer digit limit on this interpreter"
)
def test_an_integer_past_the_digit_limit_is_refused(tmp_path):
    text = json_text(POLICY).replace(
        '"MEDIUM"', "9" * (sys.get_int_max_str_digits() + 1)
    )
    path = write_policy(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "could not be parsed (ValueError)"
    )


def test_a_policy_path_that_is_a_directory_is_refused(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "ash-workspace.json").mkdir()

    excinfo = _refused(root / "ash-workspace.json")

    assert_refusal(excinfo, WorkspaceDefinitionError, "is not a file")


def test_a_huge_reason_loads_whole_beside_its_siblings(tmp_path, capture):
    document = with_value_at(
        POLICY, "/workspace/suppressions/1/reason", oversized_text(1024 * 1024)
    )
    path = write_policy(tmp_path / "ws", document)

    config = load_workspace_policy(path)

    assert len(config.workspace.suppressions[1].reason) == 1024 * 1024 + 1
    assert [s.path for s in config.workspace.suppressions] == [
        p for p, _ in _SUPPRESSIONS
    ]
    assert _pairs(config.workspace.ignore_paths) == _IGNORE_PATHS
    assert config.workspace.max_severity_threshold == "MEDIUM"
    assert list(config.workspace.additional_scanners) == [
        "bandit",
        "semgrep",
        "checkov",
    ]
    assert_no_ash_warning(capture)


def test_a_lone_surrogate_in_a_reason_is_kept_as_written(tmp_path, capture):
    text = json_text_with_lone_surrogate_at(POLICY, "/workspace/suppressions/1/reason")
    path = write_policy(tmp_path / "ws", text=text)

    config = load_workspace_policy(path)

    assert config.workspace.suppressions[1].reason == "generated" + LONE_SURROGATE
    assert config.workspace.suppressions[0].reason == "vendored copy"
    assert config.workspace.suppressions[2].reason == "sample code"
    assert_no_ash_warning(capture)


def test_undecodable_bytes_are_refused_by_offset(tmp_path):
    data = (
        json_text(POLICY)
        .encode("ascii")
        .replace(b'"generated"', b'"gener' + UNDECODABLE_UTF8 + b'ated"')
    )
    path = write_policy(tmp_path / "ws", data=data)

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
        pytest.param(
            cut_inside(json_text(POLICY), '"generated"'), id="truncated-inside"
        ),
        pytest.param(
            cut_before(json_text(POLICY), '"ignore_paths"'), id="truncated-at-a-key"
        ),
    ],
)
def test_a_truncated_json_policy_is_refused(tmp_path, text):
    path = write_policy(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "could not be parsed (JSONDecodeError"
    )


@pytest.mark.parametrize(
    ("pointer", "second", "needles"),
    [
        pytest.param(
            "/workspace/max_severity_threshold",
            "CRITICAL",
            (
                "'max_severity_threshold' appears more than once",
                "in the object at /workspace",
            ),
            id="repeated-key-ceiling",
        ),
        pytest.param(
            "/workspace/suppressions",
            [{"path": "api/" + CANARY + ".py", "reason": "other"}],
            ("'suppressions' appears more than once", "in the object at /workspace"),
            id="repeated-key-suppressions",
        ),
        pytest.param(
            "/workspace",
            {"max_severity_threshold": "CRITICAL"},
            ("'workspace' appears more than once", "at the top level"),
            id="repeated-key-workspace",
        ),
        pytest.param(
            "/workspace/suppressions/1/reason",
            "other",
            (
                "'reason' appears more than once",
                "in the object at /workspace/suppressions/1",
            ),
            id="repeated-key-in-an-entry",
        ),
    ],
)
def test_a_repeated_key_refuses_the_file_naming_the_key_and_where(
    tmp_path, pointer, second, needles
):
    text = json_text_with_repeated_member(POLICY, pointer, second)
    path = write_policy(tmp_path / "ws", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.json",
        "could not be parsed",
        *needles,
    )


def test_a_repeated_ceiling_never_plans_a_project(tmp_path, monkeypatch):
    root = tmp_path / "ws"
    make_projects(root)
    path = write_definition(root)
    text = json_text_with_repeated_member(
        POLICY, "/workspace/max_severity_threshold", "CRITICAL"
    )
    write_policy(root, text=text)
    calls = recorder(monkeypatch, resolver, "policy_for_project")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.json",
        "'max_severity_threshold' appears more than once",
        "in the object at /workspace",
    )
    assert calls == []


def test_a_policy_with_no_repeat_is_planned_for_every_project(tmp_path, monkeypatch):
    """The control of the test above: with no repeat to refuse, the recorder sees
    one call for each project that a refusal keeps from happening."""
    root = tmp_path / "ws"
    make_projects(root)
    path = write_definition(root)
    write_policy(root)
    calls = recorder(monkeypatch, resolver, "policy_for_project")

    resolve_workspace(path)

    assert [keywords["project_prefix"] for _args, keywords in calls] == list(PROJECTS)


def _yaml_policy_text():
    text = yaml_text(POLICY)
    assert "reason: generated" in text
    return text


def test_a_yaml_policy_cut_inside_a_key_is_refused(tmp_path):
    text = cut_inside(_yaml_policy_text(), "reason: gen")
    path = write_policy(tmp_path / "ws", name="ash-workspace.yaml", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.yaml",
        "could not be parsed (ScannerError at line",
    )


def test_a_yaml_policy_cut_inside_a_quoted_value_is_refused(tmp_path):
    text = _yaml_policy_text().replace("reason: generated", "reason: 'generated'")
    assert "'generated'" in text
    path = write_policy(
        tmp_path / "ws", name="ash-workspace.yaml", text=cut_inside(text, "'generated'")
    )

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.yaml",
        "could not be parsed (ScannerError at line",
    )


def test_a_yaml_policy_cut_inside_the_top_key_is_refused(tmp_path):
    path = write_policy(
        tmp_path / "ws",
        name="ash-workspace.yaml",
        text=cut_inside(_yaml_policy_text(), "workspace"),
    )

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "must contain a mapping at the top level, found str",
    )


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "YAML has no end marker, so a policy cut at a line boundary is a valid, "
        "shorter policy"
    ),
)
def test_a_yaml_policy_cut_at_a_line_boundary_is_refused_or_named(tmp_path, capture):
    text = cut_before(_yaml_policy_text(), "  additional_scanners:")
    path = write_policy(tmp_path / "ws", name="ash-workspace.yaml", text=text)

    refused = False
    try:
        load_workspace_policy(path)
    except WorkspaceDefinitionError:
        refused = True

    named = any(path.name in message for message in captured_messages(capture))
    assert refused or named, (
        "the file loaded as a shorter policy and nothing said it was cut"
    )


# ---------------------------------------------------------------------------
# Refusals of hostile or ambiguous input stay refusals.


def test_two_policy_files_are_refused_never_ranked(tmp_path):
    root = tmp_path / "ws"
    write_policy(root)
    write_policy(root, name="ash-workspace.yaml", text=yaml_text(POLICY))

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(root)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.json",
        "ash-workspace.yaml",
        "there must be exactly one",
    )


def test_a_directory_at_a_policy_name_is_refused_not_read_as_no_policy(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "ash-workspace.json").mkdir()

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(root)

    assert_refusal(excinfo, WorkspaceDefinitionError, "is a directory, not a file")


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_dangling_link_at_a_policy_name_is_refused_not_read_as_no_policy(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "ash-workspace.json").symlink_to(root / "not-there.json")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(root)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "is a link to a file that is not there"
    )


def test_a_project_config_cannot_be_the_policy_file(tmp_path):
    root = tmp_path / "ws"
    make_projects(root)
    config = root / "api" / ".ash.yaml"
    config.write_text(yaml_text(POLICY), encoding="utf-8")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(root, explicit=config)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "is named like an ASH project config"
    )


def test_the_permit_gate_runs_before_any_read(tmp_path, capture):
    root = tmp_path / "ws"
    document = with_value_at(POLICY, "/workspace/suppressions/1/reason", CANARY)
    # The file holds the canary and stops at a key, so it cannot be parsed: code
    # that read it before the gate would refuse with a parse error instead.
    text = cut_before(json_text(document), '"ignore_paths"')
    path = write_policy(root, text=text)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(
            root, explicit=path, permit_base=lambda candidate: False
        )

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "is outside the directories this caller may read config from",
    )
    assert isinstance(excinfo.value.__cause__, ASHConfigInputNotPermittedError)
    assert_not_echoed(ash_messages(capture))


def test_a_clients_file_has_its_values_withheld(tmp_path, capture):
    document = with_value_at(POLICY, "/workspace/max_severity_threshold", CANARY)
    path = write_policy(tmp_path / "ws", document)

    excinfo = _refused(path, quote_values=False)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "The values are not shown because an MCP client supplied the file",
        "max_severity_threshold",
    )
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    "load",
    [
        pytest.param(
            lambda root, path: load_workspace_policy(path, quote_values=False),
            id="loaded-with-values-withheld",
        ),
        pytest.param(
            lambda root, path: resolve_workspace_policy(
                root, explicit=path, client_supplied=lambda candidate: True
            ),
            id="resolved-as-a-clients-file",
        ),
    ],
)
def test_a_repeated_key_in_a_clients_file_names_neither_the_key_nor_where(
    tmp_path, capture, load
):
    root = tmp_path / "ws"
    key = "key-" + CANARY
    document = with_member(POLICY, "/workspace", key, "first")
    text = json_text_with_repeated_member(document, "/workspace/" + key, "second")
    path = write_policy(root, text=text)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load(root, path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "ash-workspace.json",
        "could not be parsed",
        "an object in it writes a key twice",
        "not shown because an MCP client supplied the file",
    )
    refusal = str(excinfo.value)
    assert "appears more than once" not in refusal
    assert "in the object at" not in refusal
    assert_not_echoed(ash_messages(capture))


def test_yaml_aliases_are_refused(tmp_path):
    text = (
        "workspace:\n"
        "  suppressions:\n"
        "    - &first\n"
        "      path: api/src/a.py\n"
        "      reason: vendored copy\n"
        "    - *first\n"
    )
    path = write_policy(tmp_path / "ws", name="ash-workspace.yaml", text=text)

    excinfo = _refused(path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "could not be parsed (ComposerError at line",
    )
