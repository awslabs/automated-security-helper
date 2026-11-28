"""A document that writes both spellings of an aliased setting, merged through
`extends` or `patch`: the alias spelling is read and the other spelling's
settings are named as left out."""

import pytest

from automated_security_helper.config.ash_config import MCPResourceManagementConfig
from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

#: Not the model's default (3): a value read from the alias spelling is told
#: apart from the default a dropped alias would leave.
KEPT = 7

BOTH = """\
project_name: dl-demo
fail_on_findings: false
global_settings:
  severity_threshold: LOW
{lead}mcp_resource_management:
  scan_timeout_seconds: 600
mcp-resource-management:
  max_concurrent_scans: 7
"""


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _default(field):
    return MCPResourceManagementConfig.model_fields[field].default


def test_control_the_kept_value_is_not_the_default():
    assert KEPT != _default("max_concurrent_scans")


def _assert_rule_result(config):
    assert config.project_name == "dl-demo"
    assert config.fail_on_findings is False
    assert config.global_settings.severity_threshold == "LOW"
    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert config.mcp_resource_management.scan_timeout_seconds == _default(
        "scan_timeout_seconds"
    )


def test_repeated_key_a_patch_file_with_both_spellings_names_what_is_left_out(
    tmp_path, capture
):
    write_text(tmp_path / ".ash.yaml", BOTH.format(lead="patch: []\n"))

    config = resolve_config(source_dir=tmp_path)

    _assert_rule_result(config)
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "mcp_resource_management",
        "mcp-resource-management",
        "scan_timeout_seconds",
        "Keep one spelling",
    )


def test_repeated_key_an_extending_file_with_both_spellings_names_what_is_left_out(
    tmp_path, capture
):
    write_text(tmp_path / "base.yaml", "project_name: dl-base\n")
    write_text(tmp_path / ".ash.yaml", BOTH.format(lead="extends: base.yaml\n"))

    config = resolve_config(source_dir=tmp_path)

    _assert_rule_result(config)
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "mcp_resource_management",
        "mcp-resource-management",
        "scan_timeout_seconds",
        "Keep one spelling",
    )


@pytest.mark.parametrize(
    "tail",
    [
        (
            "mcp_resource_management:\n  scan_timeout_seconds: 600\n"
            "mcp-resource-management:\n  max_concurrent_scans: 7\n"
        ),
        (
            "mcp-resource-management:\n  max_concurrent_scans: 7\n"
            "mcp_resource_management:\n  scan_timeout_seconds: 600\n"
        ),
    ],
    ids=["name-first", "alias-first"],
)
def test_repeated_key_a_single_file_with_both_spellings_names_what_is_left_out(
    tmp_path, capture, tail
):
    write_text(
        tmp_path / ".ash.yaml",
        "project_name: dl-demo\nfail_on_findings: false\n"
        "global_settings:\n  severity_threshold: LOW\n" + tail,
    )

    config = resolve_config(source_dir=tmp_path)

    _assert_rule_result(config)
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "mcp_resource_management",
        "mcp-resource-management",
        "scan_timeout_seconds",
        "Keep one spelling",
    )


def test_repeated_key_a_base_with_both_spellings_names_what_is_left_out(
    tmp_path, capture
):
    write_text(tmp_path / "base.yaml", BOTH.format(lead=""))
    write_text(tmp_path / ".ash.yaml", "extends: base.yaml\n")

    config = resolve_config(source_dir=tmp_path)

    _assert_rule_result(config)
    assert_ash_warning_naming(
        capture,
        "Base config ",
        "base.yaml",
        "mcp_resource_management",
        "mcp-resource-management",
        "scan_timeout_seconds",
    )


def _both_spellings(left_out, kept):
    return (
        f"mcp_resource_management:\n  max_concurrent_scans: {left_out}\n"
        f"mcp-resource-management:\n  max_concurrent_scans: {kept}\n"
    )


@pytest.mark.parametrize("lead", ["patch: []\n", ""], ids=["patch-file", "single-file"])
def test_repeated_key_two_spellings_that_set_equal_values_leave_nothing_out(
    tmp_path, capture, lead
):
    write_text(tmp_path / ".ash.yaml", lead + _both_spellings(KEPT, KEPT))

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("lead", ["patch: []\n", ""], ids=["patch-file", "single-file"])
def test_control_two_spellings_that_set_different_values_are_still_named(
    tmp_path, capture, lead
):
    write_text(tmp_path / ".ash.yaml", lead + _both_spellings(KEPT + 1, KEPT))

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "writes both mcp_resource_management and mcp-resource-management",
        "leaves out what mcp_resource_management sets (max_concurrent_scans)",
        "Keep one spelling",
    )


def test_wrong_type_a_value_that_is_not_a_mapping_is_named_as_left_out(
    tmp_path, capture
):
    write_text(
        tmp_path / ".ash.yaml",
        "patch: []\nmcp_resource_management: 5\n"
        "mcp-resource-management:\n  max_concurrent_scans: 7\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "writes both mcp_resource_management and mcp-resource-management",
        "leaves out mcp_resource_management's value",
        "Keep one spelling",
    )


def test_empty_field_an_empty_section_leaves_nothing_out(tmp_path, capture):
    write_text(
        tmp_path / ".ash.yaml",
        "patch: []\nmcp_resource_management: {}\n"
        "mcp-resource-management:\n  max_concurrent_scans: 7\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert_no_ash_warning(capture)


def test_control_two_documents_each_writing_one_spelling_merge_key_by_key(
    tmp_path, capture
):
    write_text(
        tmp_path / "base.yaml",
        "mcp_resource_management:\n  scan_timeout_seconds: 600\n",
    )
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nmcp-resource-management:\n  max_concurrent_scans: 7\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.scan_timeout_seconds == 600
    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert_no_ash_warning(capture)


def _section(spelling, settings):
    lines = "".join(f"  {key}: {value}\n" for key, value in settings.items())
    return f"{spelling}:\n{lines}"


def _both_spellings_with(left_out, kept):
    """The two spellings, each holding the settings it is given. The scan reads
    mcp-resource-management (the alias, which the model reads after the name)
    and leaves mcp_resource_management out."""
    left = _section("mcp_resource_management", left_out)
    read = _section("mcp-resource-management", kept)
    return left + read


@pytest.mark.parametrize("lead", ["patch: []\n", ""], ids=["patch-file", "single-file"])
def test_repeated_key_a_subset_of_the_kept_spelling_leaves_nothing_out(
    tmp_path, capture, lead
):
    text = _both_spellings_with(
        {"max_concurrent_scans": KEPT},
        {"max_concurrent_scans": KEPT, "scan_timeout_seconds": 600},
    )
    write_text(tmp_path / ".ash.yaml", lead + text)

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert config.mcp_resource_management.scan_timeout_seconds == 600
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("lead", ["patch: []\n", ""], ids=["patch-file", "single-file"])
def test_repeated_key_extra_keys_of_the_left_out_spelling_are_the_ones_named(
    tmp_path, capture, lead
):
    text = _both_spellings_with(
        {"max_concurrent_scans": KEPT, "scan_timeout_seconds": 600},
        {"max_concurrent_scans": KEPT},
    )
    write_text(tmp_path / ".ash.yaml", lead + text)

    config = resolve_config(source_dir=tmp_path)

    assert config.mcp_resource_management.max_concurrent_scans == KEPT
    assert config.mcp_resource_management.scan_timeout_seconds == _default(
        "scan_timeout_seconds"
    )
    reports = [
        record.getMessage()
        for record in ash_warnings(capture)
        if "mcp_resource_management" in record.getMessage()
    ]
    assert len(reports) == 1, f"expected one report of the left-out spelling: {reports}"
    report = reports[0]
    assert "sets (scan_timeout_seconds). Keep one spelling." in report, (
        f"the report does not name exactly scan_timeout_seconds: {report}"
    )
    assert "max_concurrent_scans" not in report, (
        f"the report names a key the scan reads: {report}"
    )
