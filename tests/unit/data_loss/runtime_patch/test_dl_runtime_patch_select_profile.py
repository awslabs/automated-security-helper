"""`select_profile` with patch ops that add an undeclared top-level key."""

import pytest

from automated_security_helper.cli.mcp.profile_registry import (
    clear_all_session_state,
    clear_profile_registry,
    get_session_state,
)
from automated_security_helper.cli.mcp_tools import mcp_select_profile
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed
from tests.unit.data_loss.runtime_patch.dl_runtime_patch import (
    install_profile,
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
    from automated_security_helper.config.ash_config import AshConfig

    install_profile("closed", tmp_path, AshConfig(project_name="demo"))
    result = mcp_select_profile("closed", patch_ops=valid_ops(), session_id="client")
    assert result["success"] is False, result
    assert get_session_state("client") is None
