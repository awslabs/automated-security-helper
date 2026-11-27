"""Two extras sections that name one plugin: one is read and the other is named
in a warning, once."""

import pytest

from automated_security_helper.config.ash_config import AshConfig
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
)

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()

DOC = {
    "project_name": "dl-demo",
    "scanners": {
        "bandit": {"enabled": True},
        "trivy-repo": {"enabled": True},
        "Trivy_Repo": {"enabled": False},
    },
}


def test_repeated_key_the_section_that_is_not_read_is_named_once(capture):
    config = AshConfig.model_validate(DOC)

    first = config.get_plugin_config("scanner", "trivy-repo")
    config.get_plugin_config("scanner", "trivy-repo")

    # A plugin's section is the mapping the document wrote, not a model.
    assert first["enabled"] is True
    assert_ash_warning_naming(
        capture, "name the same scanner", "Only scanners.trivy-repo is read"
    )
    assert len(ash_warnings(capture)) == 1


def test_control_one_section_per_plugin_warns_of_nothing(capture):
    document = {
        "project_name": "dl-demo",
        "scanners": {"bandit": {"enabled": True}, "trivy-repo": {"enabled": True}},
    }
    config = AshConfig.model_validate(document)

    config.get_plugin_config("scanner", "trivy-repo")

    assert ash_warnings(capture) == []
