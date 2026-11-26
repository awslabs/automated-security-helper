"""A plugin section no loaded plugin reads is named at WARNING, and every section
a loaded plugin does read stays checked and silent."""

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.plugin_option_check import (
    refuse_unknown_plugin_options,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, with_member
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()

DOC = {
    "project_name": "dl-demo",
    "scanners": {
        "bandit": {"enabled": True},
        "checkov": {"enabled": False},
        "trivy-repo": {"options": {"ignore_unfixed": True}},
    },
}

PLUGINS = {"scanner": [TrivyRepoScanner]}


def _siblings_survive(config):
    extras = config.scanners.model_extra or {}
    assert config.scanners.bandit.enabled is True
    assert config.scanners.checkov.enabled is False
    assert extras["trivy-repo"]["options"]["ignore_unfixed"] is True


def test_control_every_section_is_read_and_nothing_is_warned(capture):
    config = AshConfig.model_validate(DOC)

    assert refuse_unknown_plugin_options(config, PLUGINS) is None

    _siblings_survive(config)
    assert_no_ash_warning(capture)


def test_bad_enum_another_spelling_of_the_loaded_plugin_is_read_not_warned(capture):
    document = {
        "project_name": "dl-demo",
        "scanners": {"TrivyRepo": {"options": {"ignore_unfixed": True}}},
    }
    config = AshConfig.model_validate(document)

    refuse_unknown_plugin_options(config, PLUGINS)

    assert_no_ash_warning(capture)


def test_empty_field_an_empty_section_for_a_name_no_plugin_reads_is_named(capture):
    config = AshConfig.model_validate(with_member(DOC, "/scanners", "trivy-rep", {}))

    refuse_unknown_plugin_options(config, PLUGINS)

    _siblings_survive(config)
    assert_ash_warning_naming(
        capture, "scanners.trivy-rep", "were not checked", "no loaded scanner plugin"
    )


def test_repeated_key_a_second_spelling_beside_the_read_one_is_named(capture):
    document = with_member(DOC, "/scanners", "trivy_repo", {"enabled": False})
    config = AshConfig.model_validate(document)

    refuse_unknown_plugin_options(config, PLUGINS)

    assert_ash_warning_naming(capture, "scanners.trivy_repo", "were not checked")


def test_unknown_field_a_section_no_plugin_reads_is_named_without_its_values(
    capture,
):
    document = with_member(
        DOC, "/scanners", "trivy-rep", {"enabled": False, "options": {"note": CANARY}}
    )
    config = AshConfig.model_validate(document)

    refuse_unknown_plugin_options(config, PLUGINS)

    _siblings_survive(config)
    assert_ash_warning_naming(
        capture,
        "scanners.trivy-rep",
        "were not checked",
        "no loaded scanner plugin reads that section",
    )
    assert_not_echoed(ash_messages(capture))
