"""A repository file's default_scanners section is ignored (the operator chooses
the scanners). A key the section does not define is named in the scan's warning,
and the settings around it are unchanged."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    write_text,
    yaml_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit

DOC = {
    "project_name": "dl-demo",
    "fail_on_findings": False,
    "global_settings": {"severity_threshold": "LOW"},
}


@pytest.fixture(autouse=True)
def _no_operator_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _resolve(tmp_path, section=None):
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    document = dict(DOC)
    if section is not None:
        document["default_scanners"] = section
    write_text(repo / ".ash.yaml", yaml_text(document))
    return resolve_config(source_dir=repo)


def _siblings_survive(config):
    assert config.project_name == "dl-demo"
    assert config.fail_on_findings is False
    assert config.global_settings.severity_threshold == "LOW"
    assert list(config.default_scanners.only) == []


def test_control_no_section_resolves_without_a_warning(tmp_path, capture):
    config = _resolve(tmp_path)

    _siblings_survive(config)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "section", [{}, {"only": []}], ids=["empty-section", "empty-list"]
)
def test_empty_field_an_empty_section_ignores_nothing(tmp_path, capture, section):
    config = _resolve(tmp_path, section)

    _siblings_survive(config)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("section", "needle"),
    [
        ({"only": "bandit"}, "default_scanners.only"),
        ({"only": ["bandt"]}, "default_scanners.only"),
        (["bandit"], "default_scanners"),
    ],
    ids=["string-list", "typo-name", "scalar-section"],
)
def test_wrong_type_a_written_selection_is_ignored_and_named(
    tmp_path, capture, section, needle
):
    config = _resolve(tmp_path, section)

    _siblings_survive(config)
    assert_ash_warning_naming(capture, "Ignoring", needle)


def test_unknown_field_an_unknown_key_is_named_and_its_values_are_not(
    tmp_path, capture
):
    config = _resolve(tmp_path, {"onyl": ["dl" + CANARY]})

    _siblings_survive(config)
    assert_ash_warning_naming(
        capture, "default_scanners.onyl", "is not a default_scanners key", ".ash.yaml"
    )
    assert_not_echoed(ash_messages(capture))


def test_unknown_field_an_unknown_key_beside_a_known_one_is_named_in_one_warning(
    tmp_path, capture
):
    config = _resolve(tmp_path, {"only": ["trivy"], "onyl": ["dl" + CANARY]})

    _siblings_survive(config)
    assert_ash_warning_naming(capture, "default_scanners.only", "default_scanners.onyl")
    assert_not_echoed(ash_messages(capture))
