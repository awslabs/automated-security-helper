"""The whole document is validated strictly: one value of the wrong kind refuses
the file, naming its field, and never echoes the value.

These cases pin what the base already does.
"""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    DOCUMENT,
    document,
    survivors,
    survivors_of,
    write_config,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    with_value_at,
    yaml_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning, assert_refusal

pytestmark = pytest.mark.unit


def _resolve(tmp_path, monkeypatch, plain):
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


def _with_section(name, content):
    plain = document()
    plain[name] = content
    return plain


def _with_unknown_in_global_settings():
    plain = document()
    plain["global_settings"]["suppresions"] = []
    return plain


_BAD_DOCUMENTS = [
    pytest.param(
        _with_section("fail_on_findings", CANARY),
        "fail_on_findings",
        id="wrong-type",
    ),
    pytest.param(
        with_value_at(
            document(), "/global_settings/severity_threshold", f"MEDUIM-{CANARY}"
        ),
        "severity_threshold",
        id="bad-enum",
    ),
    pytest.param(
        _with_section("mcp_resource_management", {"scan_timeout_seconds": 86401}),
        "scan_timeout_seconds",
        id="out-of-range",
    ),
    pytest.param(
        _with_section("mcp_resource_management", {"max_scans": 1}),
        "max_scans",
        id="unknown-field-in-a-forbid-section",
    ),
    pytest.param(
        _with_unknown_in_global_settings(),
        "suppresions",
        id="unknown-field-in-settings",
    ),
    pytest.param(
        with_value_at(document(), "/global_settings/ignore_paths", "build/"),
        "ignore_paths",
        id="wrong-type-ignore-paths",
    ),
]


@pytest.mark.parametrize("plain, needle", _BAD_DOCUMENTS)
def test_one_bad_value_refuses_the_whole_file_naming_its_field(
    tmp_path, monkeypatch, plain, needle
):
    with pytest.raises(ASHConfigValidationError) as excinfo:
        _resolve(tmp_path, monkeypatch, plain)

    assert_refusal(
        excinfo, ASHConfigValidationError, "Configuration validation failed for", needle
    )


def test_a_suppression_that_is_not_a_mapping_is_refused_naming_its_list(
    tmp_path, monkeypatch
):
    plain = with_value_at(
        document(), "/global_settings/suppressions/1", f"B105-{CANARY}"
    )

    with pytest.raises(ASHConfigValidationError) as excinfo:
        _resolve(tmp_path, monkeypatch, plain)

    assert_refusal(excinfo, ASHConfigValidationError, "suppressions")


def test_an_empty_global_settings_reads_as_the_defaults_without_a_warning(
    tmp_path, monkeypatch, capture
):
    plain = with_value_at(document(), "/global_settings", {})

    config = _resolve(tmp_path, monkeypatch, plain)

    assert config.global_settings.suppressions == []
    assert_no_ash_warning(capture)


def test_the_valid_document_loads_with_every_element(tmp_path, monkeypatch, capture):
    config = _resolve(tmp_path, monkeypatch, document())

    assert survivors(config) == survivors_of(DOCUMENT)
    assert_no_ash_warning(capture)
