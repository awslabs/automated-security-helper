"""`select_profile` with patch ops that add an undeclared top-level key.

A refused call leaves the binding a session already holds, and the files that
binding wrote, as they were.
"""

import errno
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List

import pytest

from automated_security_helper.cli.mcp.profile_registry import (
    clear_all_session_state,
    clear_profile_registry,
    get_session_state,
)
from automated_security_helper.cli.mcp_tools import mcp_select_profile
from automated_security_helper.config.ash_config import AshConfig
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed
from tests.unit.data_loss.runtime_patch.dl_runtime_patch import (
    install_profile,
    install_profiles,
    profile_with_open_overrides,
    valid_ops,
    with_bad_op_between,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _isolate_state():
    clear_profile_registry()
    clear_all_session_state()
    yield
    clear_profile_registry()
    clear_all_session_state()


@pytest.fixture
def operator(tmp_path):
    install_profile("operator", tmp_path, profile_with_open_overrides())


def test_valid_patch_ops_bind_a_session_with_every_change(operator):
    result = mcp_select_profile("operator", patch_ops=valid_ops(), session_id="client")
    assert result["success"] is True, result
    state = get_session_state("client")
    assert state.bound_config.project_name == "renamed"
    assert state.bound_config.global_settings.severity_threshold == "LOW"


def test_an_add_at_an_undeclared_top_level_key_binds_nothing_and_says_so(operator):
    ops = with_bad_op_between({"op": "add", "path": "/projct_name", "value": CANARY})
    result = mcp_select_profile("operator", patch_ops=ops, session_id="client")
    assert result["success"] is False, result
    for needle in ("patch denied", "'add' at '/projct_name'", "not a top-level"):
        assert needle in result["error"], result["error"]
    assert_not_echoed([result["error"]])
    assert get_session_state("client") is None


def test_the_override_route_refuses_the_same_key_and_binds_nothing(operator):
    result = mcp_select_profile(
        "operator", override_yaml="projct_name: typo\n", session_id="client"
    )
    assert result["success"] is False, result
    assert "projct_name" in result["error"]
    assert get_session_state("client") is None


def test_an_add_without_a_value_binds_nothing(operator):
    ops = with_bad_op_between({"op": "add", "path": "/project_name"})
    result = mcp_select_profile("operator", patch_ops=ops, session_id="client")
    assert result["success"] is False, result
    assert "patch denied" in result["error"]
    assert get_session_state("client") is None


def test_an_oversized_patch_binds_nothing(operator):
    from automated_security_helper.config import runtime_patch

    ops = [
        {
            "op": "replace",
            "path": "/project_name",
            "value": "x" * (runtime_patch._MAX_PATCH_BYTES + 1),
        }
    ]
    result = mcp_select_profile("operator", patch_ops=ops, session_id="client")
    assert result["success"] is False, result
    assert "patch denied" in result["error"]
    assert get_session_state("client") is None


@pytest.mark.parametrize(
    "op",
    [
        pytest.param({"op": "move", "from": "/project_name", "path": "/x"}, id="move"),
        pytest.param({"op": "copy", "from": "/project_name", "path": "/x"}, id="copy"),
        pytest.param({"op": "replace", "path": "", "value": {}}, id="root"),
    ],
)
def test_a_refused_op_kind_binds_nothing(operator, op):
    result = mcp_select_profile("operator", patch_ops=[op], session_id="client")
    assert result["success"] is False, result
    assert "patch denied" in result["error"]
    assert get_session_state("client") is None


def test_a_profile_with_runtime_overrides_off_refuses_a_patch(tmp_path):
    install_profile("closed", tmp_path, AshConfig(project_name="demo"))
    result = mcp_select_profile("closed", patch_ops=valid_ops(), session_id="client")
    assert result["success"] is False, result
    assert get_session_state("client") is None


# What a refused call leaves of a binding the session already holds. The cases above
# start from no binding and check that none is made, so a refusal that cleared an
# earlier binding, or half-overwrote the files it wrote, would pass them.


def rebound_ops() -> List[Dict[str, Any]]:
    """A rebind that applies: each op changes what ``valid_ops`` bound.

    Fresh dicts on every call, as ``valid_ops`` makes them: a call that edits an op
    it was handed must not change what a later case is handed."""
    return [
        {"op": "replace", "path": "/project_name", "value": "rebound"},
        {
            "op": "replace",
            "path": "/global_settings/severity_threshold",
            "value": "MEDIUM",
        },
    ]


UNDECLARED_KEY_ADD = {"op": "add", "path": "/projct_name", "value": CANARY}
ADD_WITHOUT_A_VALUE = {"op": "add", "path": "/project_name"}


def _around(bad: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The two ops of ``rebound_ops`` with a copy of ``bad`` between them."""
    first, last = rebound_ops()
    return [first, deepcopy(bad), last]


def _oversized_ops() -> List[Dict[str, Any]]:
    from automated_security_helper.config import runtime_patch

    return [
        {
            "op": "replace",
            "path": "/project_name",
            "value": "x" * (runtime_patch._MAX_PATCH_BYTES + 1),
        }
    ]


def _snapshot(workspace: Path) -> Dict[str, Any]:
    """The binding ``client`` holds and every file under the workspace, as they are.

    The binding is read from the session's state and the files from the disk, so
    what a call left in memory and what it left on disk are both in the result.
    The ops are copied: the state keeps its own dicts, and a call that edited one
    in place would otherwise change the snapshot with it and be compared with itself.
    """
    state = get_session_state("client")
    assert state is not None, "the session no longer holds a binding"
    return {
        "config": state.bound_config.model_dump(),
        "profile_name": state.profile_name,
        "patch_ops": deepcopy(state.patch_ops),
        "override_yaml": state.override_yaml,
        "config_path": state.config_path,
        "trusted_config_path": state.trusted_config_path,
        "config_sha256": state.config_sha256,
        "trusted_config_sha256": state.trusted_config_sha256,
        "files": {
            path.relative_to(workspace).as_posix(): path.read_bytes()
            for path in sorted(workspace.rglob("*"))
            if path.is_file()
        },
    }


def _assert_unchanged(before: Dict[str, Any], after: Dict[str, Any]) -> None:
    """The binding, its paths and the bytes of every file are the earlier ones, and
    no file sits beside them that did not before (a partial copy, say)."""
    added_or_gone = set(after["files"]) ^ set(before["files"])
    assert not added_or_gone, f"files were added or removed: {sorted(added_or_gone)}"
    for name, data in before["files"].items():
        assert after["files"][name] == data, f"{name} changed"
    assert after == before


@pytest.fixture
def bound_session(tmp_path, monkeypatch):
    """``client`` bound to ``operator`` with ``valid_ops``, in a workspace of this
    test's own. The registry holds ``operator`` and ``closed`` (runtime overrides
    off). The value is the workspace root."""
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(workspace))
    install_profiles(
        tmp_path,
        {
            "operator": profile_with_open_overrides(),
            "closed": AshConfig(project_name="demo"),
        },
    )
    first = mcp_select_profile("operator", patch_ops=valid_ops(), session_id="client")
    assert first["success"] is True, first
    # The setup took: the copies are under this test's workspace and both are
    # there, so a refused call is compared against files that exist.
    assert Path(first["config_path"]).resolve().is_relative_to(workspace.resolve())
    snapshot = _snapshot(workspace)
    expected = {"client/config/ash.yaml", "client/client-config/ash.yaml"}
    assert expected <= set(snapshot["files"]), sorted(snapshot["files"])
    assert snapshot["config"]["project_name"] == "renamed"
    return workspace


REFUSED_REBINDS = [
    pytest.param(
        "operator",
        {"patch_ops": _around(UNDECLARED_KEY_ADD)},
        ("patch denied", "'add' at '/projct_name'", "not a top-level"),
        id="add-at-an-undeclared-top-level-key",
    ),
    pytest.param(
        "operator",
        {"override_yaml": "projct_name: typo\n"},
        ("override_yaml validation error", "projct_name"),
        id="override-of-an-undeclared-top-level-key",
    ),
    pytest.param(
        "operator",
        {"patch_ops": _around(ADD_WITHOUT_A_VALUE)},
        ("patch denied",),
        id="add-without-a-value",
    ),
    pytest.param(
        "operator",
        {"patch_ops": _oversized_ops()},
        ("patch denied",),
        id="oversized-patch",
    ),
    pytest.param(
        "operator",
        {"patch_ops": [{"op": "move", "from": "/project_name", "path": "/x"}]},
        ("patch denied",),
        id="move",
    ),
    pytest.param(
        "operator",
        {"patch_ops": [{"op": "copy", "from": "/project_name", "path": "/x"}]},
        ("patch denied",),
        id="copy",
    ),
    pytest.param(
        "operator",
        {"patch_ops": [{"op": "replace", "path": "", "value": {}}]},
        ("patch denied",),
        id="replace-the-root",
    ),
    pytest.param(
        "closed",
        {"patch_ops": rebound_ops()},
        ("patch denied",),
        id="profile-with-runtime-overrides-off",
    ),
]


@pytest.mark.parametrize(("profile", "arguments", "words"), REFUSED_REBINDS)
def test_a_refused_rebind_leaves_the_binding_and_its_files_as_they_were(
    bound_session, profile, arguments, words
):
    before = _snapshot(bound_session)
    result = mcp_select_profile(profile, session_id="client", **arguments)
    assert result["success"] is False, result
    for word in words:
        assert word in result["error"], result["error"]
    assert_not_echoed([result["error"]])
    _assert_unchanged(before, _snapshot(bound_session))


def test_a_rebind_that_applies_replaces_the_binding_and_its_client_copy(bound_session):
    # The control for the cases above: what they compare does change when a call
    # is accepted, so an unchanged snapshot after a refusal says something.
    before = _snapshot(bound_session)
    result = mcp_select_profile(
        "operator", patch_ops=rebound_ops(), session_id="client"
    )
    assert result["success"] is True, result
    after = _snapshot(bound_session)
    assert after != before
    assert after["config"]["project_name"] == "rebound"
    assert after["trusted_config_path"] == before["trusted_config_path"]
    client_copy = "client/client-config/ash.yaml"
    assert after["files"][client_copy] != before["files"][client_copy]
    assert b"rebound" in after["files"][client_copy]


def test_the_snapshot_sees_a_stored_op_edited_in_place(bound_session):
    # The control for the snapshot itself: the state keeps its own op dicts, and the
    # snapshot copies them, so an edit made to one in place shows between two
    # snapshots. A refusal that made such an edit would fail the cases above.
    before = _snapshot(bound_session)
    get_session_state("client").patch_ops[0]["value"] = "edited in place"
    after = _snapshot(bound_session)
    assert after["patch_ops"] != before["patch_ops"]
    assert after != before


@pytest.mark.parametrize(
    "failing_copy",
    [
        pytest.param("client", id="client-copy"),
        pytest.param("operator", id="operator-copy"),
    ],
)
def test_a_rebind_whose_copy_cannot_be_written_leaves_the_binding_and_its_files(
    bound_session, monkeypatch, failing_copy
):
    """The disk fills while one copy of the new binding is staged: the call
    reports it, the earlier binding and its files stand, and no partial is left.
    The client's copy is staged first, so the operator's failing leaves a staged
    client copy that has to be cleaned up."""
    real_save = AshConfig.save
    reached = []

    def save_that_runs_out_of_room(self, config_path, exclude_unset=False, **kwargs):
        # The client's copy is saved whole; the operator's with exclude_unset.
        copy = "operator" if exclude_unset else "client"
        reached.append(copy)
        if copy == failing_copy:
            # Part of the copy is on disk when the error comes, as on a full disk.
            Path(config_path).write_text("project_name: half", encoding="utf-8")
            raise OSError(errno.ENOSPC, "No space left on device", str(config_path))
        return real_save(self, config_path, exclude_unset=exclude_unset, **kwargs)

    before = _snapshot(bound_session)
    monkeypatch.setattr(AshConfig, "save", save_that_runs_out_of_room)
    result = mcp_select_profile(
        "operator", patch_ops=rebound_ops(), session_id="client"
    )
    # The failure was injected: the call reached the save made to fail, and made
    # no save after it.
    assert reached[-1:] == [failing_copy], reached
    assert result["success"] is False, result
    reason = "Profile resolved, but its config could not be written"
    assert reason in result["error"], result["error"]
    _assert_unchanged(before, _snapshot(bound_session))
