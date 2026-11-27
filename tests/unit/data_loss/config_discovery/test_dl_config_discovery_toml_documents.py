"""A TOML config keeps its refusals: a document that does not parse is refused
naming how, a client-delivered file may not read the environment, and a valid
file loads with every sibling."""

import sys

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.config_sources import read_config_file
from automated_security_helper.config.resolve_config import (
    find_config_file,
    resolve_config,
)
from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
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


@pytest.mark.parametrize(
    "text",
    ["", "  \n\n", "# every setting was here\n"],
    ids=["empty", "blank", "comment"],
)
def test_empty_field_a_file_with_no_settings_loads_the_defaults_and_says_so(
    tmp_path, capture, text
):
    config = resolve_config(config_path=_cfg(tmp_path, text))

    default = AshConfig.model_fields["fail_on_findings"].default
    assert config.fail_on_findings == default
    assert_ash_warning_naming(
        capture, "ash.toml", "holds no settings", "defaults apply"
    )


def test_empty_field_a_base_with_no_settings_is_named(tmp_path, capture):
    write_text(tmp_path / "base.toml", "")
    write_text(tmp_path / ".ash.yaml", "extends: base.toml\nproject_name: child\n")

    config = resolve_config(source_dir=tmp_path)

    assert config.project_name == "child"
    assert_ash_warning_naming(capture, "base.toml", "holds no settings")


def test_control_a_pyproject_without_an_ash_table_is_as_it_was(tmp_path, capture):
    repo = tmp_path / "repo"
    repo.mkdir()
    write_text(repo / "pyproject.toml", '[project]\nname = "demo"\nversion = "0.1.0"\n')

    assert find_config_file(repo) is None
    assert_no_ash_warning(capture)


def test_out_of_range_an_integer_past_the_digit_limit_is_refused(tmp_path):
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("this interpreter has no limit on the digits of an integer")
    cfg = _cfg(tmp_path, BODY + "dl_number = " + "9" * (limit + 1) + "\n")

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
    monkeypatch.setenv("ASH_DL_NAME", "dl-" + CANARY)
    root = tmp_path / "ash-mcp"
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    folder = root / "session-a" / "source"
    folder.mkdir(parents=True)
    path = write_text(folder / "ash.toml", 'project_name = "${ASH_DL_NAME:demo}"\n')

    with pytest.raises(ASHConfigSourceError) as excinfo:
        read_config_file(path)

    assert_refusal(
        excinfo,
        ASHConfigSourceError,
        "ash.toml uses !ENV (key project_name)",
        "is not resolved in a config an MCP client delivered",
    )


def test_control_the_same_file_outside_the_delivery_root_reads_the_environment(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ASH_DL_NAME", "dl-" + CANARY)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "ash-mcp"))
    folder = tmp_path / "elsewhere"
    folder.mkdir()
    path = write_text(folder / "ash.toml", 'project_name = "${ASH_DL_NAME:demo}"\n')

    document = read_config_file(path)

    assert document["project_name"] == "dl-" + CANARY
