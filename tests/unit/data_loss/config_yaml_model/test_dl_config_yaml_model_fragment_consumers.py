"""Readers of a configuration fragment refuse a key written twice.

The MCP override text, a profile file, the workspace policy and the two
tool-native files (a cfn-lint config and an actionlint config) all read their
YAML through the shared loaders. Each starts from a valid file, writes one key a
second time, and checks that the reader says so instead of using the second
value alone.
"""

import logging
import shutil
from pathlib import Path

import pytest
import yaml

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.cli.mcp.profile_registry import (
    clear_all_session_state,
    clear_profile_registry,
    get_session_state,
    register_profiles,
    set_profile_registry,
)
from automated_security_helper.cli.mcp_tools import mcp_select_profile
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.config.session_profiles import ProfileRegistryError
from automated_security_helper.core.exceptions import (
    ScannerError,
    WorkspaceDefinitionError,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    actionlint_scanner as actionlint_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.actionlint_scanner import (
    ActionlintScanner,
    ActionlintScannerConfig,
    ActionlintScannerConfigOptions,
    IgnorePatternsUnlisted,
    config_ignore_patterns,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_lint_scanner import (
    CfnLintScanner,
)
from automated_security_helper.utils.config_trust import record_provenance
from automated_security_helper.workspace.policy import load_workspace_policy
from tests.unit.data_loss.config_yaml_model.dl_config_documents import line_of
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    with_value_at,
    write_text,
    yaml_text,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

pytestmark = pytest.mark.unit

_WORKFLOWS_REPO = (
    Path(__file__).resolve().parents[3]
    / "test_data"
    / "scanners"
    / "actionlint"
    / "repo"
)


def _actionlint_scanner(source, config_file):
    """An actionlint scanner whose config file is the operator's own, named
    ``config_file`` under the scanned tree."""
    output = source.parent / "ash_output"
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig(), config_overrides=[])
    return ActionlintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=ActionlintScannerConfig(
            enabled=True,
            options=ActionlintScannerConfigOptions(config_file=config_file),
        ),
    )


_PROFILE = {
    "project_name": "profile-name",
    "global_settings": {
        "severity_threshold": "MEDIUM",
        "mcp": {
            "runtime_overrides": {
                "enabled": True,
                "allowed_paths": [
                    "/global_settings/severity_threshold",
                    "/project_name",
                ],
                "denied_paths": [],
            }
        },
    },
}


@pytest.fixture(autouse=True)
def _isolate_state():
    clear_profile_registry()
    clear_all_session_state()
    yield
    clear_profile_registry()
    clear_all_session_state()


def test_an_override_that_writes_a_section_twice_is_refused(tmp_path):
    write_text(tmp_path / "default.yaml", yaml_text(_PROFILE))
    set_profile_registry(register_profiles([f"default={tmp_path / 'default.yaml'}"]))
    document = with_value_at(_PROFILE, "/global_settings/severity_threshold", "HIGH")
    override = yaml_text_with_repeated_key(
        document, "/global_settings", _PROFILE["global_settings"]
    )
    first = line_of(override, "global_settings:", 1)
    again = line_of(override, "global_settings:", 2)

    result = mcp_select_profile("default", override_yaml=override)

    assert result["success"] is False
    assert result["error"].startswith(
        "override_yaml parse error: found key 'global_settings' a second time "
        f"(first written at line {first})"
    )
    assert f"line {again}" in result["error"]
    assert get_session_state() is None or get_session_state().bound_config is None


def test_an_override_that_writes_a_nested_key_twice_is_refused(tmp_path):
    write_text(tmp_path / "default.yaml", yaml_text(_PROFILE))
    set_profile_registry(register_profiles([f"default={tmp_path / 'default.yaml'}"]))
    override = yaml_text_with_repeated_key(
        _PROFILE, "/global_settings/mcp", _PROFILE["global_settings"]["mcp"]
    )

    result = mcp_select_profile("default", override_yaml=override)

    assert result["success"] is False
    assert "found key 'mcp' a second time" in result["error"]


def test_an_override_with_no_repeat_still_binds(tmp_path):
    write_text(tmp_path / "default.yaml", yaml_text(_PROFILE))
    set_profile_registry(register_profiles([f"default={tmp_path / 'default.yaml'}"]))
    override = yaml_text(with_value_at(_PROFILE, "/project_name", "override-name"))

    result = mcp_select_profile("default", override_yaml=override)

    assert result["success"] is True
    assert get_session_state().bound_config.project_name == "override-name"


def test_a_profile_file_that_writes_a_section_twice_is_refused(tmp_path):
    text = yaml_text_with_repeated_key(
        _PROFILE, "/global_settings", _PROFILE["global_settings"]
    )
    path = write_text(tmp_path / "default.yaml", text)
    first = line_of(text, "global_settings:", 1)
    again = line_of(text, "global_settings:", 2)

    with pytest.raises(ProfileRegistryError) as excinfo:
        register_profiles([f"default={path}"])

    message = str(excinfo.value)
    assert "--profile 'default'" in message
    assert "appears more than once at the top level" in message
    assert f"(lines {first} and {again})" in message


def test_a_workspace_policy_that_writes_a_list_twice_is_refused(tmp_path):
    policy = {
        "workspace": {
            "suppressions": [
                {"path": "api/**", "reason": "r1"},
                {"path": "web/**", "reason": "r2"},
                {"path": "lib/**", "reason": "r3"},
            ]
        }
    }
    text = yaml_text_with_repeated_key(
        policy,
        "/workspace/suppressions",
        [{"path": "dlcanary/**", "reason": "r"}],
    )
    path = write_text(tmp_path / "ash-workspace.yaml", text)
    again = line_of(text, "suppressions:", 2)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load_workspace_policy(path)

    message = str(excinfo.value)
    assert "ash-workspace.yaml" in message
    assert "ConstructorError at line" in message
    assert f"line {again}" in message
    assert_not_echoed([message])


def test_a_workspace_policy_that_repeats_a_key_inside_a_merge_value_names_the_line(
    tmp_path,
):
    # The parent mapping writes the key too, so once the merge value is folded in
    # the parent holds three writings of it where the merge value wrote two.
    text = (
        "workspace:\n"
        "  <<:\n"
        "    suppressions: []\n"
        f"    suppressions: [{{path: dlcanary/**, reason: {CANARY}}}]\n"
        "  suppressions: []\n"
    )
    path = write_text(tmp_path / "ash-workspace.yaml", text)
    again = line_of(text, "suppressions:", 2)

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load_workspace_policy(path)

    message = str(excinfo.value)
    assert "ash-workspace.yaml" in message
    assert "ConstructorError at line" in message
    assert f"line {again}" in message
    assert_not_echoed([message])


def test_a_workspace_policy_with_no_repeat_keeps_every_entry_in_order(tmp_path):
    policy = {
        "workspace": {
            "suppressions": [
                {"path": "api/**", "reason": "r1"},
                {"path": "web/**", "reason": "r2"},
                {"path": "lib/**", "reason": "r3"},
            ]
        }
    }
    path = write_text(tmp_path / "ash-workspace.yaml", yaml_text(policy))

    loaded = load_workspace_policy(path).workspace

    assert [entry.path for entry in loaded.suppressions] == [
        "api/**",
        "web/**",
        "lib/**",
    ]


def test_a_cfn_lint_config_that_writes_a_key_twice_stops_the_scan_naming_the_file(
    tmp_path,
):
    text = yaml_text_with_repeated_key(
        {"ignore_checks": ["W2001"], "regions": ["us-east-1"]},
        "/ignore_checks",
        [CANARY],
    )
    path = write_text(tmp_path / ".cfnlintrc", text)

    with pytest.raises(ScannerError) as excinfo:
        CfnLintScanner._config_file_settings(None, path)

    assert ".cfnlintrc" in str(excinfo.value)
    assert "ConstructorError" in str(excinfo.value)
    assert "found key 'ignore_checks' a second time" in str(excinfo.value.__cause__)
    assert_not_echoed([str(excinfo.value)])


def test_an_actionlint_config_that_writes_a_key_twice_is_listed_as_unreadable(
    tmp_path,
):
    config = {"paths": {".github/workflows/**/*.yaml": {"ignore": ["shellcheck"]}}}
    text = yaml_text_with_repeated_key(
        config, "/paths", {".github/workflows/**/*.yaml": {"ignore": [CANARY]}}
    )
    path = write_text(tmp_path / "actionlint.yaml", text)
    first = line_of(text, "paths:", 1)
    again = line_of(text, "paths:", 2)

    with pytest.raises(IgnorePatternsUnlisted) as excinfo:
        config_ignore_patterns(path)

    # The listing refusal carries the file's problem, the key and the lines of both
    # writings included, and so does its cause. Neither names the file: the scan's
    # warning, in the next case, does.
    cause = str(excinfo.value.__cause__)
    assert "found key 'paths' a second time" in cause
    assert f"line {again}" in cause
    assert "found key 'paths' a second time" in str(excinfo.value)
    assert f"(first written at line {first})" in str(excinfo.value)
    assert f"(line {again})" in str(excinfo.value)
    assert_not_echoed([str(excinfo.value), cause])


def test_an_actionlint_scan_says_it_could_not_list_the_ignored_findings(
    tmp_path, monkeypatch, capture
):
    """The scan goes on and says the listing failed, naming the config file and
    the key; it does not list the second writing's patterns as the ones ignored."""
    repo = tmp_path / "repo"
    shutil.copytree(_WORKFLOWS_REPO, repo)
    (repo / "ci").mkdir()
    config = {"paths": {".github/workflows/**/*.yaml": {"ignore": ["shellcheck"]}}}
    text = yaml_text_with_repeated_key(
        config, "/paths", {".github/workflows/**/*.yaml": {"ignore": [CANARY]}}
    )
    write_text(repo / "ci" / "actionlint.yaml", text)
    again = line_of(text, "paths:", 2)
    scanner = _actionlint_scanner(repo, config_file="ci/actionlint.yaml")
    monkeypatch.setattr(
        actionlint_module,
        "find_absolute_executable",
        lambda name: "/opt/fake/bin/actionlint" if name == "actionlint" else None,
    )

    def no_process(command, **kwargs):
        scanner.exit_code = 0
        return {"returncode": 0, "stdout": '{"version":"1","errors":[]}'}

    monkeypatch.setattr(scanner, "_run_subprocess", no_process)

    scanner.scan(target=repo, target_type="source")

    warnings = [r.getMessage() for r in capture.records if r.levelno >= logging.WARNING]
    could_not_list = [w for w in warnings if "could not list" in w]
    assert len(could_not_list) == 1, warnings
    assert "actionlint.yaml" in could_not_list[0]
    assert "'paths'" in could_not_list[0]
    assert f"(line {again})" in could_not_list[0]
    assert not [w for w in warnings if "ignores findings matching" in w], warnings
    assert_not_echoed(warnings)


def test_an_actionlint_config_with_no_repeat_lists_its_patterns(tmp_path):
    config = {"paths": {".github/workflows/**/*.yaml": {"ignore": ["shellcheck"]}}}
    path = write_text(tmp_path / "actionlint.yaml", yaml.safe_dump(config))

    assert config_ignore_patterns(path) == ["shellcheck"]
