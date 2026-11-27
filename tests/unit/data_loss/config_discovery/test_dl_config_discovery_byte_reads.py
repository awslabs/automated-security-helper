"""The byte read of a config file keeps its refusals: a directory, a file past the
size cap, bytes that are not UTF-8 and a file swapped after it was checked are
each refused naming the reason, and a file at the cap loads."""

import os

import pytest

from automated_security_helper.config.config_sources import (
    ConfigFileChangedError,
    read_config_bytes,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    SURROGATE_AS_UTF8,
    UNDECODABLE_UTF8,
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
    "project_name: dl-demo\nfail_on_findings: false\n"
    "global_settings:\n  severity_threshold: LOW\n"
)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _cfg(tmp_path):
    folder = tmp_path / "cfg"
    folder.mkdir()
    return folder / "ash.yaml"


def _padded_to(size):
    comment = "# "
    padding = size - len(BODY.encode("utf-8")) - len(comment) - 1
    return BODY + comment + "x" * padding + "\n"


def test_control_the_valid_file_loads_with_every_sibling(tmp_path, capture):
    cfg = write_text(_cfg(tmp_path), BODY)

    config = resolve_config(config_path=cfg)

    assert config.project_name == "dl-demo"
    assert config.fail_on_findings is False
    assert config.global_settings.severity_threshold == "LOW"
    assert_no_ash_warning(capture)


def test_empty_field_an_empty_file_is_refused_naming_it(tmp_path):
    cfg = write_text(_cfg(tmp_path), "")

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(
        excinfo,
        ASHConfigValidationError,
        "Configuration validation failed for",
        "ash.yaml",
    )


def test_bad_path_a_directory_at_the_config_path_is_refused(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.mkdir()

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(excinfo, REFUSED, "is not a regular file")


def test_oversized_a_file_one_byte_past_the_cap_is_refused(tmp_path):
    cfg = write_text(_cfg(tmp_path), _padded_to(ASH_CONFIG_MAX_FILE_BYTES + 1))
    assert cfg.stat().st_size == ASH_CONFIG_MAX_FILE_BYTES + 1

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(
        excinfo, REFUSED, f"is larger than {ASH_CONFIG_MAX_FILE_BYTES} bytes"
    )


def test_oversized_a_file_exactly_at_the_cap_loads(tmp_path):
    cfg = write_text(_cfg(tmp_path), _padded_to(ASH_CONFIG_MAX_FILE_BYTES))
    assert cfg.stat().st_size == ASH_CONFIG_MAX_FILE_BYTES

    config = resolve_config(config_path=cfg)

    assert config.project_name == "dl-demo"


@pytest.mark.parametrize(
    "bad", [UNDECODABLE_UTF8, SURROGATE_AS_UTF8], ids=["undecodable", "surrogate"]
)
def test_undecodable_bytes_in_a_value_are_refused_with_their_offset(tmp_path, bad):
    prefix = b"project_name: dl"
    cfg = write_bytes(_cfg(tmp_path), prefix + bad + b"\nfail_on_findings: false\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(config_path=cfg)

    assert_refusal(
        excinfo,
        REFUSED,
        f"could not be parsed (not UTF-8 at byte offset {len(prefix)})",
    )


def test_a_file_swapped_after_it_was_checked_is_not_read(tmp_path):
    cfg = write_text(_cfg(tmp_path), BODY)
    checked = os.stat(cfg)
    identity = (checked.st_dev, checked.st_ino)

    # The control: the file the identity was taken from is read.
    assert read_config_bytes(cfg, expect=identity) == BODY.encode("utf-8")

    replacement = write_text(cfg.with_name("ash.yaml.new"), BODY + "# swapped\n")
    os.replace(replacement, cfg)

    with pytest.raises(ConfigFileChangedError) as excinfo:
        read_config_bytes(cfg, expect=identity)

    assert "changed after it was checked" in str(excinfo.value)
