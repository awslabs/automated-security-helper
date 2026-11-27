"""A runtime patch value holding a lone surrogate."""

import pytest

from automated_security_helper.config.runtime_patch import (
    RuntimePatchDeniedError,
    apply_runtime_patch,
)
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed, assert_refusal
from tests.unit.data_loss.runtime_patch.dl_runtime_patch import (
    OPEN_OVERRIDES,
    base_config,
)

pytestmark = pytest.mark.unit


def test_a_lone_surrogate_value_refuses_the_whole_patch_naming_the_field():
    """The patched document is validated as the model reads a string, which is as
    UTF-8, and a lone surrogate is not: the patch is refused whole, naming the
    field and not the value, and the base keeps every setting."""
    base = base_config()
    before = base.model_dump()
    ops = [
        {"op": "replace", "path": "/project_name", "value": "demo" + LONE_SURROGATE},
        {
            "op": "replace",
            "path": "/global_settings/severity_threshold",
            "value": "LOW",
        },
    ]
    with pytest.raises(RuntimePatchDeniedError) as excinfo:
        apply_runtime_patch(base, ops, allowlist=OPEN_OVERRIDES)
    assert_refusal(
        excinfo,
        RuntimePatchDeniedError,
        "patched config failed validation",
        "project_name",
    )
    assert_not_echoed([str(excinfo.value)], LONE_SURROGATE)
    assert base.model_dump() == before
