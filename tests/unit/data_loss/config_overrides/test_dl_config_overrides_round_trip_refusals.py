"""An override the rebuilt configuration refuses is refused naming its key, and
the configuration it was applied to is left as it was.

These cases pin what the base already does; none is expected to fail.
"""

import pytest

from automated_security_helper.config.resolve_config import (
    apply_config_overrides,
    load_config_file_for_run,
)
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.data_loss.config_yaml_model.dl_config_documents import write_document
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    path = write_document(tmp_path)
    monkeypatch.chdir(tmp_path)
    config = load_config_file_for_run(path)[1]
    return config, config.model_dump(mode="json", by_alias=True)


@pytest.mark.parametrize(
    "override, needles",
    [
        pytest.param(
            "fail_on_findings=maybe",
            (
                (
                    "Configuration is invalid after applying the requested "
                    "overrides for 'fail_on_findings'"
                ),
            ),
            id="wrong-type",
        ),
        pytest.param(
            f"global_settings.severity_threshold=MEDUIM-{CANARY}",
            ("'global_settings.severity_threshold'",),
            id="bad-enum",
        ),
        pytest.param(
            "mcp_resource_management.max_concurrent_scans=-1",
            ("max_concurrent_scans",),
            id="out-of-range",
        ),
        pytest.param(
            "global_settings.suppresions=[]", ("suppresions",), id="unknown-field"
        ),
        pytest.param(
            " reporters.x=1",
            ("A dot-separated part of the key is empty",),
            id="missing-field-leading-space",
        ),
        pytest.param(
            "a..b=1",
            ("A dot-separated part of the key is empty",),
            id="missing-field-empty-part",
        ),
        pytest.param(
            "novalue", ("Expected format: key.path=value",), id="missing-value"
        ),
    ],
)
def test_a_refused_override_names_its_key_and_changes_nothing(
    loaded, override, needles
):
    config, before = loaded

    with pytest.raises(ASHConfigValidationError) as excinfo:
        apply_config_overrides(config, [override])

    assert_refusal(excinfo, ASHConfigValidationError, *needles)
    assert config.model_dump(mode="json", by_alias=True) == before


def test_a_number_is_typed_back_to_the_text_that_was_written(loaded):
    config, _ = loaded

    updated = apply_config_overrides(config, ["project_name=007"])

    assert updated.project_name == "007"
