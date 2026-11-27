"""A loaded plugin's bad options refuse the config once the plugins are loaded,
naming the plugin and the option."""

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.plugin_option_check import (
    refuse_unknown_plugin_options,
)
from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
)
from tests.unit.data_loss.dl_kit.dl_mutations import with_member
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_refusal,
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


def _check(document):
    return refuse_unknown_plugin_options(AshConfig.model_validate(document), PLUGINS)


def _with_section(section):
    document = {**DOC, "scanners": dict(DOC["scanners"])}
    document["scanners"]["trivy-repo"] = section
    return document


def test_control_the_valid_document_is_accepted(capture):
    assert _check(DOC) is None
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("options", [{}, None], ids=["empty", "none"])
def test_empty_field_no_options_is_accepted(options):
    assert _check(_with_section({"options": options})) is None


@pytest.mark.parametrize(
    ("section", "needles"),
    [
        (
            {"options": {"ignore_unfixed": "sometimes"}},
            ("scanners.trivy-repo.options.ignore_unfixed",),
        ),
        (
            {"options": {"scan_timeout": 0}},
            ("scanners.trivy-repo.options.scan_timeout",),
        ),
        (
            {"options": {"skip_dirs": ["x"]}},
            ("scanners.trivy-repo.options", "scanner 'trivy-repo'", "skip_dirs"),
        ),
        (
            {"options": {"ignore_unfix": True}},
            ("scanners.trivy-repo.options", "did you mean 'ignore_unfixed'"),
        ),
    ],
    ids=["wrong-type", "out-of-range", "unknown-option", "typo-option"],
)
def test_a_bad_option_refuses_naming_the_plugin_and_option(section, needles):
    with pytest.raises(ASHConfigValidationError) as excinfo:
        _check(_with_section(section))

    assert_refusal(excinfo, ASHConfigValidationError, *needles)


def test_a_key_beside_enabled_the_config_does_not_declare_is_refused():
    with pytest.raises(ASHConfigValidationError) as excinfo:
        _check(_with_section({"enabled": True, "bogus_key": 1}))

    assert_refusal(
        excinfo, ASHConfigValidationError, "bogus_key", "scanners.trivy-repo"
    )


@pytest.mark.parametrize("spelling", ["trivy_repo", "TrivyRepo"])
def test_repeated_key_another_spelling_holding_an_unknown_option_is_refused(spelling):
    document = {
        "project_name": "dl-demo",
        "scanners": {spelling: {"options": {"skip_dirs": ["x"]}}},
    }

    with pytest.raises(ASHConfigValidationError) as excinfo:
        _check(document)

    assert_refusal(
        excinfo,
        ASHConfigValidationError,
        f"scanners.{spelling}.options",
        "skip_dirs",
    )


def test_the_siblings_of_a_refused_section_are_not_mistaken_for_it(capture):
    document = with_member(
        _with_section({"options": {"skip_dirs": ["x"]}}),
        "/scanners",
        "extra-plugin",
        {"enabled": True},
    )

    with pytest.raises(ASHConfigValidationError) as excinfo:
        _check(document)

    assert_refusal(excinfo, ASHConfigValidationError, "scanners.trivy-repo.options")
    assert "extra-plugin" not in str(excinfo.value)
    # The section no loaded plugin reads is named as not checked, apart from the
    # refusal of the section that is read.
    assert_ash_warning_naming(
        capture, "Options in scanners.extra-plugin were not checked"
    )
