"""A config file a client delivered may not set the fields the policy denies: such
a file is refused naming each denied field, and the entries it may set survive."""

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.client_config_policy import (
    apply_client_config_rules,
)
from automated_security_helper.core.exceptions import ASHConfigFieldDeniedError
from tests.unit.data_loss.dl_kit.dl_mutations import write_text, yaml_text

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()

DELIVERED = {
    "project_name": "c",
    "global_settings": {
        "suppressions": [{"path": "app.py", "reason": "delivered"}],
        "ignore_paths": [{"path": "vendor/**", "reason": "delivered"}],
    },
}


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)


def _delivered(tmp_path, monkeypatch, document):
    root = tmp_path / "ash-mcp"
    path = root / "session-a" / "source" / "ash.yaml"
    path.parent.mkdir(parents=True)
    write_text(path, yaml_text(document))
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    return path


def _apply(path, document):
    return apply_client_config_rules(
        AshConfig.model_validate(document),
        {path: document},
        rules=None,
        trusted_config_path=None,
        source_dir=None,
        permit_base=None,
    )


def test_control_the_delivered_suppression_and_ignore_path_are_honored(
    tmp_path, monkeypatch
):
    path = _delivered(tmp_path, monkeypatch, DELIVERED)

    config = _apply(path, DELIVERED)

    assert [s.path for s in config.global_settings.suppressions] == ["app.py"]
    assert [i.path for i in config.global_settings.ignore_paths] == ["vendor/**"]


def test_empty_field_an_empty_delivered_document_is_applied(tmp_path, monkeypatch):
    path = _delivered(tmp_path, monkeypatch, {})

    config = _apply(path, {})

    assert config is not None


def test_wrong_type_a_denied_field_refuses_the_file_naming_it(tmp_path, monkeypatch):
    document = {**DELIVERED, "fail_on_findings": False}
    path = _delivered(tmp_path, monkeypatch, document)

    with pytest.raises(ASHConfigFieldDeniedError, match="fail_on_findings"):
        _apply(path, document)


def test_every_denied_field_is_named_in_one_refusal(tmp_path, monkeypatch):
    document = {
        "fail_on_findings": False,
        "reporters": {"BedrockSummary": {"options": {"aws_region": "r"}}},
    }
    path = _delivered(tmp_path, monkeypatch, document)

    with pytest.raises(ASHConfigFieldDeniedError) as excinfo:
        _apply(path, document)

    message = str(excinfo.value)
    assert "fail_on_findings" in message
    assert "aws_region" in message
