"""A runtime patch value holding a lone surrogate."""

import pytest

from automated_security_helper.config.runtime_patch import apply_runtime_patch
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.runtime_patch.dl_runtime_patch import (
    OPEN_OVERRIDES,
    base_config,
)

pytestmark = pytest.mark.unit


def test_a_lone_surrogate_value_is_applied_whole_beside_its_sibling_op():
    base = base_config()
    ops = [
        {"op": "replace", "path": "/project_name", "value": "demo" + LONE_SURROGATE},
        {
            "op": "replace",
            "path": "/global_settings/severity_threshold",
            "value": "LOW",
        },
    ]
    patched = apply_runtime_patch(base, ops, allowlist=OPEN_OVERRIDES)
    assert patched.project_name == "demo" + LONE_SURROGATE
    assert patched.global_settings.severity_threshold == "LOW"
    assert base.project_name == "demo"
