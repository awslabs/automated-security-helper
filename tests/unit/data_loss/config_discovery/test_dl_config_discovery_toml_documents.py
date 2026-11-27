"""A TOML config keeps its refusals: a document that does not parse is refused
naming how, a client-delivered file may not read the environment, and a valid
file loads with every sibling."""

import sys

import pytest

from automated_security_helper.config.config_sources import read_config_file
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_refusal,
)

pytestmark = pytest.mark.unit

REFUSED = (ASHConfigValidationError, ASHConfigSourceError, OSError)

BODY = (
    'project_name = "dl-demo"\nfail_on_findings = false\n'
    '[global_settings]\nseverity_threshold = "LOW"\n'
)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _cfg(tmp_path, text=BODY):
    folder = tmp_path / "cfg"
    folder.mkdir()
    return write_text(folder / "ash.toml", text)


def test_control_the_valid_file_loads_with_every_sibling(tmp_path, capture):
    config = resolve_config(config_path=_cfg(tmp_path))

    assert config.project_name == "dl-demo"
    assert config.fail_on_findings is False
    assert config.global_settings.severity_threshold == "LOW"
    assert_no_ash_warning(capture)


def test_empty_field_an_empty_file_loads_the_defaults(tmp_path, capture):
    config = resolve_config(config_path=_cfg(tmp_path, ""))

    assert config.fail_on_findings is not None
    assert_no_ash_warning(capture)


def test_out_of_range_an_integer_past_the_digit_limit_is_refused(tmp_path):
    cfg = _cfg(tmp_path, BODY + "dl_number = " + "9" * 6000 + "\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed (ValueError)")


def test_oversized_a_file_past_the_cap_is_refused(tmp_path):
    padding = "# " + "x" * ASH_CONFIG_MAX_FILE_BYTES + "\n"
    cfg = _cfg(tmp_path, BODY + padding)

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "is larger than")


def test_lone_surrogate_escape_is_refused(tmp_path):
    cfg = _cfg(
        tmp_path,
        BODY.replace('"dl-demo"', '"dl' + json_escape_of(LONE_SURROGATE) + '"'),
    )

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed (TOMLDecodeError")


def test_undecodable_bytes_are_refused_with_their_offset(tmp_path):
    prefix = b'project_name = "dl'
    folder = tmp_path / "cfg"
    folder.mkdir()
    cfg = write_bytes(folder / "ash.toml", prefix + UNDECODABLE_UTF8 + b'"\n')

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(
        excinfo,
        REFUSED,
        f"could not be parsed (not UTF-8 at byte offset {len(prefix)})",
    )


def test_repeated_key_a_table_header_written_twice_is_refused(tmp_path):
    cfg = _cfg(tmp_path, BODY + "[global_settings]\nsuppressions = []\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed (TOMLDecodeError")


def test_truncated_a_document_cut_inside_a_value_is_refused(tmp_path):
    cfg = _cfg(tmp_path, cut_inside(BODY, '"dl-demo"'))

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed (TOMLDecodeError")


def test_nesting_past_the_recursion_limit_is_refused(tmp_path):
    depth = sys.getrecursionlimit() + 50
    cfg = _cfg(tmp_path, "a = " + "[" * depth + "]" * depth + "\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "could not be parsed")


def test_a_client_delivered_file_may_not_read_the_environment(tmp_path, monkeypatch):
    root = tmp_path / "ash-mcp"
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    folder = root / "session-a" / "source"
    folder.mkdir(parents=True)
    path = write_text(folder / "ash.toml", 'project_name = "${ASH_DL_NAME:demo}"\n')

    with pytest.raises(ASHConfigSourceError) as excinfo:
        read_config_file(path)

    assert_refusal(excinfo, ASHConfigSourceError, "ash.toml", "key")
