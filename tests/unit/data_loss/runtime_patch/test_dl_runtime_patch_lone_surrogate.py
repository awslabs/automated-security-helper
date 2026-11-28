"""A runtime patch value holding a lone surrogate."""

import pytest
from pydantic import ValidationError

from automated_security_helper.config.ash_config import AshConfig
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

# Two shapes an echo of the value could take besides the character itself: the
# escaped spelling that a console or repr writes for a lone surrogate, and the
# replacement character that a lossy decode writes for bytes it cannot read.
# Both are built from ASCII source.
ESCAPED_LONE_SURROGATE = LONE_SURROGATE.encode("unicode_escape").decode("ascii")
REPLACEMENT_CHARACTER = chr(0xFFFD)


def test_a_lone_surrogate_value_refuses_the_whole_patch_naming_the_field():
    """AshConfig sets str_strip_whitespace in its model_config (ash_config.py), the
    strip refuses a lone surrogate in a str field, and project_name is one, so the
    patched document fails validation: the patch is refused whole, naming the field
    and not the value, and the base keeps every setting."""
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
    # The message holds no echo of the value in any shape one takes: the
    # character, its escaped spelling (the hex digits in either case) or the
    # replacement character.
    text = str(excinfo.value)
    assert_not_echoed([text], LONE_SURROGATE)
    assert_not_echoed([text.lower()], ESCAPED_LONE_SURROGATE)
    assert_not_echoed([text], REPLACEMENT_CHARACTER)
    assert base.model_dump() == before


def _config_data(project_name: str, reason: str) -> dict:
    suppression = {"rule_id": "B101", "path": "src/one.py", "reason": reason}
    return {
        "project_name": project_name,
        "global_settings": {"suppressions": [suppression]},
    }


def test_project_name_refuses_a_lone_surrogate_and_a_suppression_reason_keeps_it():
    """The boundary the case above rests on, pinned on the model itself. AshConfig
    strips its string fields (str_strip_whitespace), and the strip refuses a lone
    surrogate, so project_name does. AshSuppression sets no strip, so a reason
    keeps the same character as given. A change on either side fails this case."""
    with pytest.raises(ValidationError) as excinfo:
        AshConfig.model_validate(_config_data("demo" + LONE_SURROGATE, "reviewed"))
    assert [error["loc"] for error in excinfo.value.errors()] == [("project_name",)]

    reason = "reviewed" + LONE_SURROGATE
    config = AshConfig.model_validate(_config_data("demo", reason))
    assert config.global_settings.suppressions[0].reason == reason
