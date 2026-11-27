"""The sandbox section an operator's own config file writes is applied, or its
refusal is said.

A section that validated in the chain is validated again over the trusted
settings. These cases write a valid section and measure that every part of it
is used. A section a repository wrote is never used, whatever it holds.
"""

import pytest
import yaml

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.resolve_config import (
    _with_own_sandbox,
    reset_dropped_own_sandbox_warnings,
)
from automated_security_helper.config.sandbox_grants import scanned_trees
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fresh_warnings():
    reset_dropped_own_sandbox_warnings()
    yield
    reset_dropped_own_sandbox_warnings()


def _from_operators_file(tmp_path, written, operations=()):
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    root = tmp_path / "cfg" / "root.yaml"
    root.parent.mkdir(parents=True, exist_ok=True)
    root.write_text(
        yaml.safe_dump(
            {"sandbox": written, "patch": list(operations)}, sort_keys=False
        ),
        encoding="utf-8",
    )
    trusted = AshConfig.model_validate({"project_name": "op"})
    merged, wrote_mode = _with_own_sandbox(
        trusted, root, repo, [], scanned_trees(repo), None
    )
    return trusted, merged, wrote_mode, root


def test_the_hyphen_spelling_of_a_list_and_a_grant_list_are_applied(tmp_path, capture):
    _, merged, _, _ = _from_operators_file(
        tmp_path,
        {
            "mode": "bwrap",
            "network-scanners": ["semgrep"],
            "extra_read_paths": ["/opt/rules"],
        },
    )

    assert merged.sandbox.network_scanners == ["semgrep"]
    assert merged.sandbox.extra_read_paths == ["/opt/rules"]
    assert [r for r in capture.records if r.levelname == "WARNING"] == []


def test_an_environment_list_with_an_unquoted_off_mode_is_applied(tmp_path):
    _, merged, _, _ = _from_operators_file(
        tmp_path, {"mode": "off", "environment": ["NAME_A", "NAME_B=1"]}
    )

    assert merged.sandbox.environment == ["NAME_A", "NAME_B=1"]


def test_a_patched_list_is_held_to_the_trusted_list(tmp_path):
    trusted, merged, _, _ = _from_operators_file(
        tmp_path,
        {"mode": "bwrap", "extra_read_paths": ["rules"]},
        [{"op": "add", "path": "/sandbox/env_scanners", "value": ["semgrep"]}],
    )

    assert merged.sandbox.env_scanners == trusted.sandbox.env_scanners


def test_a_value_read_from_the_environment_is_applied(tmp_path, monkeypatch):
    monkeypatch.setenv("ASH_VAR_RULES", "/opt/rules")

    _, merged, _, _ = _from_operators_file(
        tmp_path, {"mode": "bwrap", "extra_read_paths": ["${ASH_VAR_RULES}"]}
    )

    assert merged.sandbox.extra_read_paths == ["/opt/rules"]


def test_a_section_the_repository_wrote_grants_nothing(tmp_path):
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    inside = repo / "root.yaml"
    inside.write_text(
        yaml.safe_dump({"sandbox": {"mode": "bwrap", "network-scanners": ["semgrep"]}}),
        encoding="utf-8",
    )
    trusted = AshConfig.model_validate({"project_name": "op"})

    merged, wrote_mode = _with_own_sandbox(
        trusted, inside, repo, [], scanned_trees(repo), None
    )

    assert merged is trusted
    assert wrote_mode is False
