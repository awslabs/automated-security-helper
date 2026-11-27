"""A runtime patch `add` at a top-level key the configuration does not declare."""

import pytest

from automated_security_helper.config.ash_config import (
    AshConfig,
    RuntimeOverridesConfig,
)
from automated_security_helper.config.runtime_patch import (
    RuntimePatchDeniedError,
    apply_runtime_override,
    apply_runtime_patch,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_mapping_survives,
    assert_not_echoed,
    assert_refusal,
)
from tests.unit.data_loss.runtime_patch.dl_runtime_patch import (
    OPEN_OVERRIDES,
    base_config,
    valid_ops,
    with_bad_op_between,
)

pytestmark = pytest.mark.unit


def test_a_patch_of_declared_keys_applies_every_op():
    patched = apply_runtime_patch(base_config(), valid_ops(), allowlist=OPEN_OVERRIDES)
    assert patched.project_name == "renamed"
    assert patched.global_settings.severity_threshold == "LOW"


def test_an_add_at_an_undeclared_top_level_key_is_refused_by_name():
    base = base_config()
    before = base.model_dump()
    ops = with_bad_op_between({"op": "add", "path": "/projct_name", "value": CANARY})
    with pytest.raises(RuntimePatchDeniedError) as excinfo:
        apply_runtime_patch(base, ops, allowlist=OPEN_OVERRIDES)
    assert_refusal(
        excinfo, RuntimePatchDeniedError, "'add' at '/projct_name'", "not a top-level"
    )
    assert_not_echoed([str(excinfo.value)])
    assert_mapping_survives(before, base.model_dump(), bad_key=None)


def test_an_override_of_declared_keys_applies_every_change():
    base = base_config()
    after = AshConfig(
        project_name="renamed", global_settings={"severity_threshold": "LOW"}
    )
    patched = apply_runtime_override(base, after, allowlist=OPEN_OVERRIDES)
    assert patched.project_name == "renamed"
    assert patched.global_settings.severity_threshold == "LOW"


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/global-settings", id="hyphen-spelling-of-a-declared-key"),
        pytest.param("/-", id="array-append-marker"),
        pytest.param("/Project_Name", id="wrong-case"),
    ],
)
def test_an_add_at_a_spelling_the_model_does_not_declare_is_refused(path):
    ops = with_bad_op_between({"op": "add", "path": path, "value": 1})
    with pytest.raises(RuntimePatchDeniedError) as excinfo:
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)
    assert "not a top-level" in str(excinfo.value)


def test_an_add_at_a_plugin_section_below_a_declared_key_is_kept():
    ops = [{"op": "add", "path": "/scanners/banditt", "value": {"enabled": False}}]
    patched = apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)
    assert patched.project_name == "demo"
    assert patched.model_dump()["scanners"]["banditt"]["enabled"] is False


def test_a_replace_at_a_missing_top_level_key_is_still_refused():
    ops = [{"op": "replace", "path": "/projct_name", "value": "x"}]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_a_value_the_model_refuses_is_refused_without_echoing_it():
    ops = [
        valid_ops()[0],
        {
            "op": "replace",
            "path": "/global_settings/severity_threshold",
            "value": {"level": CANARY},
        },
    ]
    with pytest.raises(RuntimePatchDeniedError) as excinfo:
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)
    assert_not_echoed([str(excinfo.value)])


def test_an_add_without_a_value_is_refused():
    ops = with_bad_op_between({"op": "add", "path": "/project_name"})
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_a_replace_of_the_root_is_refused():
    ops = [{"op": "replace", "path": "", "value": {}}]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_an_unknown_op_name_is_refused():
    ops = with_bad_op_between({"op": "frobnicate", "path": "/project_name", "value": 1})
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_an_out_of_range_value_is_refused():
    ops = [
        {
            "op": "replace",
            "path": "/mcp_resource_management/max_concurrent_scans",
            "value": 101,
        }
    ]
    with pytest.raises(RuntimePatchDeniedError) as excinfo:
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)
    assert "max_concurrent_scans" in str(excinfo.value)


def test_a_path_outside_the_allowed_paths_is_refused():
    allowlist = RuntimeOverridesConfig(
        enabled=True, allowed_paths=["/project_name"], denied_paths=[]
    )
    ops = [
        {"op": "replace", "path": "/global_settings/severity_threshold", "value": "LOW"}
    ]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=allowlist)


def test_an_op_that_goes_into_text_is_refused():
    ops = [{"op": "add", "path": "/project_name/0", "value": "x"}]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_an_oversized_patch_is_refused():
    from automated_security_helper.config import runtime_patch

    ops = [
        {
            "op": "replace",
            "path": "/project_name",
            "value": "x" * (runtime_patch._MAX_PATCH_BYTES + 1),
        }
    ]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


@pytest.mark.parametrize(
    "op",
    [
        pytest.param({"op": "move", "from": "/project_name", "path": "/x"}, id="move"),
        pytest.param({"op": "copy", "from": "/project_name", "path": "/x"}, id="copy"),
    ],
)
def test_move_and_copy_are_refused(op):
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), [op], allowlist=OPEN_OVERRIDES)


def test_the_plugin_module_list_stays_denied_under_an_open_allowlist():
    ops = [{"op": "add", "path": "/ash_plugin_modules/-", "value": "some.module"}]
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), ops, allowlist=OPEN_OVERRIDES)


def test_runtime_overrides_off_by_default_refuse_any_patch():
    allowlist = RuntimeOverridesConfig()
    assert allowlist.enabled is False
    with pytest.raises(RuntimePatchDeniedError):
        apply_runtime_patch(base_config(), valid_ops(), allowlist=allowlist)
