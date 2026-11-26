"""A JSON config that writes a key twice, or holds a number JSON does not have,
is refused naming where; every other JSON config loads with its siblings."""

import pytest

from automated_security_helper.config.config_sources import (
    parse_config_text_literally,
    read_config_file,
    read_config_text,
)
from automated_security_helper.config.config_validator import ConfigValidator
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from automated_security_helper.utils.repeated_keys import RepeatedKeyError
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_repeated_member,
    with_value_at,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
)

pytestmark = pytest.mark.unit

REFUSED = (ASHConfigValidationError, ASHConfigSourceError)

DOC = {
    "project_name": "dl-demo",
    "global_settings": {
        "severity_threshold": "LOW",
        "suppressions": [
            {"rule_id": "B101", "path": "tests/**", "reason": "asserts in tests"},
            {"rule_id": "B105", "path": "src/settings.py", "reason": "known constant"},
            {"rule_id": "B602", "path": "tools/**", "reason": "reviewed"},
        ],
    },
    "scanners": {
        "bandit": {"enabled": True},
        "checkov": {"enabled": False},
        "cdk-nag": {"enabled": True},
    },
    "workspace": {"project_timeout": 600},
}

REPEATS = [
    pytest.param(
        "/global_settings",
        {"severity_threshold": "HIGH"},
        "key 'global_settings' appears more than once at the top level",
        id="section",
    ),
    pytest.param(
        "/global_settings/suppressions",
        [{"rule_id": "B999", "path": "x", "reason": CANARY}],
        "key 'suppressions' appears more than once in the object at /global_settings",
        id="list",
    ),
    pytest.param(
        "/scanners/bandit/enabled",
        False,
        "key 'enabled' appears more than once in the object at /scanners/bandit",
        id="flag",
    ),
]


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def test_control_the_valid_document_loads_with_every_sibling(tmp_path, capture):
    cfg = write_text(tmp_path / "ash.json", json_text(DOC))

    config = resolve_config(config_path=cfg)

    assert config.project_name == "dl-demo"
    assert [s.rule_id for s in config.global_settings.suppressions] == [
        "B101",
        "B105",
        "B602",
    ]
    assert config.scanners.bandit.enabled is True
    assert config.scanners.checkov.enabled is False
    assert config.workspace.project_timeout == 600
    assert_no_ash_warning(capture)


def test_control_a_leading_byte_order_mark_still_loads(tmp_path):
    cfg = write_text(tmp_path / "ash.json", chr(0xFEFF) + json_text(DOC))

    config = resolve_config(config_path=cfg)

    assert config.project_name == "dl-demo"


@pytest.mark.parametrize(("pointer", "second", "message"), REPEATS)
def test_repeated_key_the_scan_view_refuses_and_names_the_key(
    tmp_path, pointer, second, message
):
    cfg = write_text(
        tmp_path / "ash.json", json_text_with_repeated_member(DOC, pointer, second)
    )

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "ash.json could not be parsed", message)


@pytest.mark.parametrize(("pointer", "second", "message"), REPEATS)
def test_repeated_key_a_base_is_refused_naming_it_and_the_key(
    tmp_path, pointer, second, message
):
    write_text(
        tmp_path / "base.json", json_text_with_repeated_member(DOC, pointer, second)
    )
    write_text(tmp_path / ".ash.yaml", "extends: base.json\nproject_name: child\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=tmp_path)

    assert_refusal(
        excinfo,
        REFUSED,
        "Base config ",
        "base.json",
        "extended by",
        "could not be parsed",
        message,
    )


@pytest.mark.parametrize(("pointer", "second", "message"), REPEATS)
def test_repeated_key_the_direct_and_literal_readers_refuse(
    tmp_path, pointer, second, message
):
    cfg = write_text(
        tmp_path / "ash.json", json_text_with_repeated_member(DOC, pointer, second)
    )

    with pytest.raises(RepeatedKeyError) as direct:
        read_config_file(cfg)
    with pytest.raises(RepeatedKeyError) as literal:
        parse_config_text_literally(cfg, read_config_text(cfg))

    assert str(direct.value) == message
    assert str(literal.value) == message


@pytest.mark.parametrize(("pointer", "second", "message"), REPEATS)
def test_repeated_key_the_check_view_reports_the_key_as_an_error(
    tmp_path, pointer, second, message
):
    cfg = write_text(
        tmp_path / "ash.json", json_text_with_repeated_member(DOC, pointer, second)
    )

    check = ConfigValidator.check_config_file(cfg)

    assert any(message in error for error in check.errors), check.errors
    assert_not_echoed(check.errors)


@pytest.mark.parametrize("token", ["Infinity", "-Infinity", "1e400", "NaN"])
def test_out_of_range_a_number_json_does_not_have_is_refused_naming_where(
    tmp_path, token
):
    text = json_text(with_value_at(DOC, "/workspace/project_timeout", "DLTOKEN"))
    cfg = write_text(tmp_path / "ash.json", text.replace('"DLTOKEN"', token))

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert "project_timeout" in str(excinfo.value)


def test_out_of_range_infinity_is_refused_as_not_finite(tmp_path):
    text = json_text(with_value_at(DOC, "/workspace/project_timeout", "DLTOKEN"))
    cfg = write_text(tmp_path / "ash.json", text.replace('"DLTOKEN"', "Infinity"))

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(
        excinfo,
        REFUSED,
        "ash.json could not be parsed",
        "/workspace/project_timeout",
        "is not finite",
    )


def test_out_of_range_a_whole_document_that_is_not_finite_says_the_top_level(
    tmp_path,
):
    cfg = write_text(tmp_path / "ash.json", "NaN")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "the top level", "is not finite")


def test_empty_field_an_empty_file_is_refused_as_not_parsed(tmp_path):
    cfg = write_text(tmp_path / "ash.json", "")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "ash.json could not be parsed")


def test_empty_field_an_empty_object_loads_the_defaults(tmp_path, capture):
    cfg = write_text(tmp_path / "ash.json", "{}")

    config = resolve_config(config_path=cfg)

    assert config.fail_on_findings is not None
    assert_no_ash_warning(capture)


def test_truncated_a_document_cut_inside_a_value_is_refused(tmp_path):
    text = json_text(DOC)
    cut = text[: text.index('"src/settings.py"') + 6]
    cfg = write_text(tmp_path / "ash.json", cut)

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed (JSONDecodeError")
