"""The sandbox section an operator's own config file writes is applied, or its
refusal is said.

A section that validated in the chain is validated again over the trusted
settings. These cases write a valid section and measure that every part of it
is used. A section a repository wrote is never used, whatever it holds. The
helper that judges the operator's own file leaves such a section out without a
word, and the resolution says so: one confinement warning names the file and
the settings it ignored, and never a value.
"""

import pytest
import yaml

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.resolve_config import (
    _with_own_sandbox,
    reset_dropped_own_sandbox_warnings,
    resolve_config,
)
from automated_security_helper.config.sandbox_grants import scanned_trees
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import ash_warnings, assert_not_echoed
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fresh_warnings():
    reset_dropped_own_sandbox_warnings()
    yield
    reset_dropped_own_sandbox_warnings()


def _operators_config(tmp_path, text):
    """An operator's config file, outside the checkout, holding *text* as written."""
    root = tmp_path / "cfg" / "root.yaml"
    root.parent.mkdir(parents=True, exist_ok=True)
    root.write_text(text, encoding="utf-8")
    return root


def _judged(tmp_path, root, trusted_sandbox=None):
    """The trusted settings, what ``_with_own_sandbox`` makes of them with the
    section *root* writes, and whether the file wrote its own mode."""
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    document = {"project_name": "op"}
    if trusted_sandbox is not None:
        document["sandbox"] = trusted_sandbox
    trusted = AshConfig.model_validate(document)
    merged, wrote_mode = _with_own_sandbox(
        trusted, root, repo, [], scanned_trees(repo), None
    )
    return trusted, merged, wrote_mode


def _from_operators_file(tmp_path, written, operations=()):
    root = _operators_config(
        tmp_path,
        yaml.safe_dump(
            {"sandbox": written, "patch": list(operations)}, sort_keys=False
        ),
    )
    trusted, merged, wrote_mode = _judged(tmp_path, root)
    return trusted, merged, wrote_mode, root


def _written_by_the_repository(tmp_path):
    """A config file inside the checkout it is scanned from. A grant list holds the
    canary, which no text about the file may repeat. Every key is spelled as the
    model reads it: a key it does not read is refused as an extra input, and the
    resolution would end there, before the confinement says anything."""
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    inside = repo / "root.yaml"
    inside.write_text(
        yaml.safe_dump(
            {
                "project_name": "repo",
                "sandbox": {
                    "mode": "bwrap",
                    "network_scanners": ["semgrep"],
                    "extra_read_paths": [f"/opt/{CANARY}"],
                },
            }
        ),
        encoding="utf-8",
    )
    return repo, inside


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
    """The bare word ``off`` loads as a YAML boolean, and the section is applied
    only when that is read back as the mode "off". The trusted settings are in
    another mode, so the mode shows it, and the file is recorded as having written
    its own mode."""
    root = _operators_config(
        tmp_path, "sandbox:\n  mode: off\n  environment: [NAME_A, NAME_B=1]\n"
    )

    _, merged, wrote_mode = _judged(tmp_path, root, trusted_sandbox={"mode": "bwrap"})

    assert merged.sandbox.mode == "off"
    assert merged.sandbox.environment == ["NAME_A", "NAME_B=1"]
    assert wrote_mode is True


def test_a_patched_list_is_held_to_the_trusted_list(tmp_path, capture):
    """The patch writes a grant list the file does not, so that list is held to
    the trusted one while the rest of the section is applied: the mode, the
    anchored path and the file's own mode."""
    trusted, merged, wrote_mode, root = _from_operators_file(
        tmp_path,
        {"mode": "bwrap", "extra_read_paths": ["rules"]},
        [{"op": "add", "path": "/sandbox/env_scanners", "value": ["semgrep"]}],
    )

    assert merged.sandbox.env_scanners == trusted.sandbox.env_scanners
    assert merged.sandbox.mode == "bwrap"
    assert merged.sandbox.extra_read_paths == [str((root.parent / "rules").resolve())]
    assert wrote_mode is True
    [limited] = [
        record.getMessage()
        for record in ash_warnings(capture)
        if "env_scanners" in record.getMessage()
    ]
    assert root.as_posix() in limited


def test_a_value_read_from_the_environment_is_applied(tmp_path, monkeypatch):
    monkeypatch.setenv("ASH_VAR_RULES", "/opt/rules")

    _, merged, _, _ = _from_operators_file(
        tmp_path, {"mode": "bwrap", "extra_read_paths": ["${ASH_VAR_RULES}"]}
    )

    assert merged.sandbox.extra_read_paths == ["/opt/rules"]


def test_a_section_the_repository_wrote_grants_nothing(tmp_path):
    repo, inside = _written_by_the_repository(tmp_path)
    trusted = AshConfig.model_validate({"project_name": "op"})

    merged, wrote_mode = _with_own_sandbox(
        trusted, inside, repo, [], scanned_trees(repo), None
    )

    assert merged is trusted
    assert wrote_mode is False


def test_a_section_the_repository_wrote_is_refused_in_one_warning_naming_the_file(
    tmp_path, monkeypatch, capture
):
    """``_with_own_sandbox`` leaves the section out without a word, because the
    confinement warning of the resolution names the file. That warning is the
    refusal: the file, the settings it ignored, and nothing the section wrote."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    repo, inside = _written_by_the_repository(tmp_path)

    config = resolve_config(inside, source_dir=repo, fallback_to_default=False)

    refusals = [
        record.getMessage()
        for record in ash_warnings(capture)
        if record.getMessage().startswith("Ignoring sandbox.")
    ]
    assert len(refusals) == 1, refusals
    assert inside.name in refusals[0]
    assert "sandbox.extra_read_paths" in refusals[0]
    assert "sandbox.network_scanners" in refusals[0]
    assert_not_echoed(refusals)
    assert_not_echoed(refusals, "semgrep")
    # What the section wrote grants nothing: no path, and no network list.
    assert config.sandbox.extra_read_paths == []
    assert config.sandbox.network_scanners is None
