# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for FerretScanScanner plugin."""

import json
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open

from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
    FerretScanScanner,
    FerretScannerConfig,
    FerretScannerConfigOptions,
    UNSUPPORTED_FERRET_OPTIONS,
)
from automated_security_helper.core.exceptions import (
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from tests.utils.env_assertions import environ_value
from tests.utils.helpers import checkout_env
from tests.utils.fake_tool_paths import fake_tool_path


@pytest.mark.unit
class TestFerretScannerConfig:
    """Test configuration handling for FerretScanScanner."""

    def test_default_config_initialization(self):
        """Test default configuration values."""
        config = FerretScannerConfig()

        assert config.name == "ferret-scan"
        assert config.enabled is True
        assert isinstance(config.options, FerretScannerConfigOptions)

        # Test default options
        options = config.options
        assert options.confidence_levels == "all"
        assert options.checks == "all"
        assert options.recursive is True
        assert options.config_file is None
        assert options.profile is None
        assert options.exclude_patterns == []
        assert options.show_match is False
        assert options.enable_preprocessors is True

    def test_custom_config_initialization(self, custom_ferret_config):
        """Test custom configuration values."""
        config = custom_ferret_config

        assert config.name == "ferret-scan"
        assert config.enabled is True

        options = config.options
        assert options.confidence_levels == "high,medium"
        assert options.checks == "CREDIT_CARD,SECRETS,SSN"
        assert options.recursive is True
        assert options.profile == "security-audit"

    def test_scanner_initialization_with_default_config(self, mock_plugin_context):
        """Test scanner initialization with default configuration."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        assert scanner.config is not None
        assert isinstance(scanner.config, FerretScannerConfig)
        assert scanner.command == "ferret-scan"
        assert scanner.tool_type == "SECRETS"

    def test_scanner_initialization_with_custom_config(
        self, mock_plugin_context, custom_ferret_config
    ):
        """Test scanner initialization with custom configuration."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=custom_ferret_config
        )

        assert scanner.config == custom_ferret_config
        assert scanner.config.options.confidence_levels == "high,medium"
        assert scanner.config.options.checks == "CREDIT_CARD,SECRETS,SSN"


@pytest.mark.unit
class TestFerretScanScannerUnsupportedOptions:
    """Test validation of unsupported options."""

    def test_unsupported_option_format_raises_error(self):
        """Test that using 'format' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(format="json")

        assert "Unsupported option 'format'" in str(exc_info.value)
        assert "ASH requires SARIF format" in str(exc_info.value)

    def test_unsupported_option_debug_raises_error(self):
        """Test that using bare 'debug' option raises an error (must use ferret_debug)."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(debug=True)

        assert "Unsupported option 'debug'" in str(exc_info.value)
        assert "ferret_debug" in str(exc_info.value)

    def test_unsupported_option_verbose_raises_error(self):
        """Test that using bare 'verbose' option raises an error (must use ferret_verbose)."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(verbose=True)

        assert "Unsupported option 'verbose'" in str(exc_info.value)
        assert "ferret_verbose" in str(exc_info.value)

    def test_unsupported_option_web_raises_error(self):
        """Test that using 'web' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(web=True)

        assert "Unsupported option 'web'" in str(exc_info.value)
        assert "Web server mode is not supported" in str(exc_info.value)

    def test_unsupported_option_port_raises_error(self):
        """Test that using 'port' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(port=8080)

        assert "Unsupported option 'port'" in str(exc_info.value)

    def test_unsupported_option_enable_redaction_raises_error(self):
        """Test that using 'enable_redaction' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(enable_redaction=True)

        assert "Unsupported option 'enable_redaction'" in str(exc_info.value)
        assert "Redaction is not supported" in str(exc_info.value)

    def test_unsupported_option_generate_suppressions_raises_error(self):
        """Test that using 'generate_suppressions' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(generate_suppressions=True)

        assert "Unsupported option 'generate_suppressions'" in str(exc_info.value)
        assert "ASH manages suppressions centrally" in str(exc_info.value)

    def test_unsupported_option_show_suppressed_raises_error(self):
        """Test that using 'show_suppressed' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(show_suppressed=True)

        assert "Unsupported option 'show_suppressed'" in str(exc_info.value)

    def test_unsupported_option_extract_text_raises_error(self):
        """Test that using 'extract_text' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(extract_text=True)

        assert "Unsupported option 'extract_text'" in str(exc_info.value)
        assert "Text extraction mode is not supported" in str(exc_info.value)

    def test_unsupported_option_preprocess_only_raises_error(self):
        """Test that using 'preprocess_only' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(preprocess_only=True)

        assert "Unsupported option 'preprocess_only'" in str(exc_info.value)
        assert "no SARIF results" in str(exc_info.value)

    def test_unsupported_option_pre_commit_mode_raises_error(self):
        """Test that using 'pre_commit_mode' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(pre_commit_mode=True)

        assert "Unsupported option 'pre_commit_mode'" in str(exc_info.value)

    def test_unsupported_option_list_profiles_raises_error(self):
        """Test that using 'list_profiles' option raises an error."""
        with pytest.raises(ValueError) as exc_info:
            FerretScannerConfigOptions(list_profiles=True)

        assert "Unsupported option 'list_profiles'" in str(exc_info.value)

    def test_all_unsupported_options_documented(self):
        """Test that all unsupported options have documentation."""
        for option, message in UNSUPPORTED_FERRET_OPTIONS.items():
            assert isinstance(message, str)
            assert len(message) > 10  # Meaningful error message

    def test_unsupported_option_rejected_from_raw_dict_config(
        self, mock_plugin_context
    ):
        """Regression test for Bug 3: unsupported options must be rejected even when
        config arrives as a raw dict (the get_plugin_config code path for alpha plugins)."""
        raw_config = {
            "name": "ferret-scan",
            "enabled": True,
            "options": {"debug": True},
        }
        with pytest.raises(Exception, match="Unsupported option.*debug"):
            FerretScanScanner(config=raw_config, context=mock_plugin_context)

    def test_valid_options_accepted_from_raw_dict_config(self, mock_plugin_context):
        """Verify that valid custom options work when config is a raw dict."""
        raw_config = {
            "name": "ferret-scan",
            "enabled": True,
            "options": {"confidence_levels": "high", "profile": "ci"},
        }
        scanner = FerretScanScanner(config=raw_config, context=mock_plugin_context)
        assert scanner.config.options.confidence_levels == "high"
        assert scanner.config.options.profile == "ci"


@pytest.mark.unit
class TestFerretScannerConfigProcessing:
    """Test configuration option processing."""

    def test_process_config_options_default(
        self, mock_plugin_context, default_ferret_config
    ):
        """Test processing of default configuration options."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=default_ferret_config
        )
        scanner._process_config_options()

        extra_args = scanner.args.extra_args

        # Should have recursive flag
        recursive_arg = next(
            (arg for arg in extra_args if arg.key == "--recursive"), None
        )
        assert recursive_arg is not None

        # Should have no-color flag (always added for ASH compatibility)
        no_color_arg = next(
            (arg for arg in extra_args if arg.key == "--no-color"), None
        )
        assert no_color_arg is not None

        # Should have enable-preprocessors flag (default is True)
        preprocessors_arg = next(
            (arg for arg in extra_args if arg.key == "--enable-preprocessors"), None
        )
        assert preprocessors_arg is not None

        # Should NOT have confidence arg (default is "all")
        confidence_arg = next(
            (arg for arg in extra_args if arg.key == "--confidence"), None
        )
        assert confidence_arg is None

        # Should NOT have checks arg (default is "all")
        checks_arg = next((arg for arg in extra_args if arg.key == "--checks"), None)
        assert checks_arg is None

    def test_finding_limit_default_is_unlimited(
        self, mock_plugin_context, default_ferret_config
    ):
        """By default the plugin passes --limit 0 so ferret-scan's 200-cap never
        silently truncates the SARIF report."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=default_ferret_config
        )
        scanner._process_config_options()

        limit_arg = next(
            (arg for arg in scanner.args.extra_args if arg.key == "--limit"), None
        )
        assert limit_arg is not None
        assert limit_arg.value == "0"

    def test_finding_limit_custom_value(self, mock_plugin_context):
        """A positive finding_limit is passed through as --limit <n>."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(finding_limit=500)
        )
        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()

        limit_arg = next(
            (arg for arg in scanner.args.extra_args if arg.key == "--limit"), None
        )
        assert limit_arg is not None
        assert limit_arg.value == "500"

    def test_fail_on_incomplete_default_off(
        self, mock_plugin_context, default_ferret_config
    ):
        """By default the plugin does not pass --fail-on-incomplete."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=default_ferret_config
        )
        scanner._process_config_options()

        arg = next(
            (a for a in scanner.args.extra_args if a.key == "--fail-on-incomplete"),
            None,
        )
        assert arg is None

    def test_fail_on_incomplete_when_enabled(self, mock_plugin_context):
        """fail_on_incomplete=True adds the --fail-on-incomplete flag."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(fail_on_incomplete=True)
        )
        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()

        arg = next(
            (a for a in scanner.args.extra_args if a.key == "--fail-on-incomplete"),
            None,
        )
        assert arg is not None
        assert arg.value is None

    def test_incomplete_exit_code_is_accepted(self, mock_plugin_context):
        """Exit 0 (normal) and 3 (--fail-on-incomplete) are accepted; 1 (error) is not."""
        scanner = FerretScanScanner(context=mock_plugin_context)
        assert 3 in scanner.success_exit_codes
        assert 0 in scanner.success_exit_codes
        assert 1 not in scanner.success_exit_codes

    def test_track_b_options_default_off(
        self, mock_plugin_context, default_ferret_config
    ):
        """None of the Track B opt-in flags are emitted by default."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=default_ferret_config
        )
        scanner._process_config_options()
        keys = {a.key for a in scanner.args.extra_args}
        for flag in (
            "--respect-gitignore",
            "--disable-ip-types",
            "--explain",
            "--validator-budget",
            "--max-live-bytes",
        ):
            assert flag not in keys

    def test_track_b_options_emitted_when_set(self, mock_plugin_context):
        """Each Track B option maps to its ferret-scan flag with the right value."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(
                respect_gitignore=True,
                disable_ip_types="copyright,trade_secret",
                explain=True,
                validator_budget="all=2m",
                max_live_bytes="256MB",
            )
        )
        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()
        args = {a.key: a.value for a in scanner.args.extra_args}
        assert "--respect-gitignore" in args and args["--respect-gitignore"] is None
        assert args.get("--disable-ip-types") == "copyright,trade_secret"
        assert "--explain" in args and args["--explain"] is None
        assert args.get("--validator-budget") == "all=2m"
        assert args.get("--max-live-bytes") == "256MB"

    def test_process_config_options_custom(
        self, mock_plugin_context, custom_ferret_config
    ):
        """Test processing of custom configuration options."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=custom_ferret_config
        )
        scanner._process_config_options()

        extra_args = scanner.args.extra_args

        # Should have custom confidence levels
        confidence_arg = next(
            (arg for arg in extra_args if arg.key == "--confidence"), None
        )
        assert confidence_arg is not None
        assert confidence_arg.value == "high,medium"

        # Should have custom checks
        checks_arg = next((arg for arg in extra_args if arg.key == "--checks"), None)
        assert checks_arg is not None
        assert checks_arg.value == "CREDIT_CARD,SECRETS,SSN"

        # Should have profile
        profile_arg = next((arg for arg in extra_args if arg.key == "--profile"), None)
        assert profile_arg is not None
        assert profile_arg.value == "security-audit"

    def test_process_exclude_patterns(self, mock_plugin_context):
        """Test exclude patterns processing."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(
                exclude_patterns=["*.log", "node_modules/**", "vendor/**"]
            )
        )

        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        exclude_args = [arg for arg in extra_args if arg.key == "--exclude"]

        # Should have exactly 1 exclude arg with comma-separated patterns
        assert len(exclude_args) == 1
        assert "*.log" in exclude_args[0].value
        assert "node_modules/**" in exclude_args[0].value
        assert "vendor/**" in exclude_args[0].value

    def test_process_show_match_option(self, mock_plugin_context):
        """Test show_match option processing."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(show_match=True)
        )

        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        show_match_arg = next(
            (arg for arg in extra_args if arg.key == "--show-match"), None
        )
        assert show_match_arg is not None

    def test_process_enable_preprocessors_disabled(self, mock_plugin_context):
        """Test enable_preprocessors option when disabled."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(enable_preprocessors=False)
        )

        scanner = FerretScanScanner(context=mock_plugin_context, config=config)
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        preprocessors_arg = next(
            (arg for arg in extra_args if arg.key == "--enable-preprocessors"), None
        )
        assert preprocessors_arg is None

    def test_process_config_options_no_duplication_on_repeated_calls(
        self, mock_plugin_context, default_ferret_config
    ):
        """Test that calling _process_config_options multiple times does not duplicate arguments."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=default_ferret_config
        )

        # Call multiple times
        scanner._process_config_options()
        scanner._process_config_options()
        scanner._process_config_options()

        extra_args = scanner.args.extra_args

        # Each flag should appear exactly once
        recursive_args = [arg for arg in extra_args if arg.key == "--recursive"]
        assert len(recursive_args) == 1

        no_color_args = [arg for arg in extra_args if arg.key == "--no-color"]
        assert len(no_color_args) == 1

        preprocessor_args = [
            arg for arg in extra_args if arg.key == "--enable-preprocessors"
        ]
        assert len(preprocessor_args) == 1


@pytest.mark.unit
class TestFerretScanScannerASHConventions:
    """Test ASH convention compliance."""

    def test_always_uses_sarif_format(self, mock_plugin_context):
        """Test that SARIF format is always used."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        assert scanner.args.format_arg == "--format"
        assert scanner.args.format_arg_value == "sarif"

    def test_always_adds_no_color_flag(self, mock_plugin_context):
        """Test that --no-color is always added."""
        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        no_color_arg = next(
            (arg for arg in extra_args if arg.key == "--no-color"), None
        )
        assert no_color_arg is not None

    def test_never_passes_debug_or_verbose_to_ferret_scan(self, mock_plugin_context):
        """Test that --debug and --verbose are not passed by default.

        When ferret_debug/ferret_verbose are not set (defaults to False),
        the flags should not appear in the CLI args.
        """
        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        debug_arg = next((arg for arg in extra_args if arg.key == "--debug"), None)
        verbose_arg = next((arg for arg in extra_args if arg.key == "--verbose"), None)

        assert debug_arg is None
        assert verbose_arg is None

    def test_ferret_debug_passes_debug_flag(self, mock_plugin_context):
        """Test that ferret_debug=True passes --debug to ferret-scan."""
        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.config.options.ferret_debug = True
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        debug_arg = next((arg for arg in extra_args if arg.key == "--debug"), None)
        assert debug_arg is not None

    def test_ferret_verbose_passes_verbose_flag(self, mock_plugin_context):
        """Test that ferret_verbose=True passes --verbose to ferret-scan."""
        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.config.options.ferret_verbose = True
        scanner._process_config_options()

        extra_args = scanner.args.extra_args
        verbose_arg = next((arg for arg in extra_args if arg.key == "--verbose"), None)
        assert verbose_arg is not None


@pytest.mark.unit
class TestFerretScannerConfigFileDiscovery:
    """Test configuration file discovery."""

    def test_find_config_file_explicit(self, mock_plugin_context, tmp_path):
        """An explicitly specified config file outside the source tree is used."""
        explicit = tmp_path / "operator" / "ferret.yaml"
        explicit.parent.mkdir()
        explicit.write_text("defaults:\n  format: sarif\n")
        scanner = FerretScanScanner(context=mock_plugin_context)

        result = scanner._find_config_file(explicit)
        assert result == explicit.resolve()

    def test_find_config_file_in_source_tree_is_not_used(
        self, mock_plugin_context, mock_ferret_config_file
    ):
        """A config file inside the scanned tree, named or found by name, is not used.

        The bundled default is used instead; see config/path_trust.py.
        """
        scanner = FerretScanScanner(context=mock_plugin_context)

        for requested in (mock_ferret_config_file, None):
            result = scanner._find_config_file(requested)
            assert result != mock_ferret_config_file
            assert result is not None and "ferret-config.yaml" in str(result)

    def test_find_config_file_not_found(self, mock_plugin_context):
        """Test when no config file is found in source dir, falls back to default."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        result = scanner._find_config_file(None)
        # Should return the default config bundled with the plugin
        assert result is not None
        assert "ferret-config.yaml" in str(result)

    def test_find_config_file_disabled_default(self, mock_plugin_context):
        """Test when default config is disabled and no source config exists."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(use_default_config=False)
        )
        scanner = FerretScanScanner(context=mock_plugin_context, config=config)

        result = scanner._find_config_file(None)
        assert result is None

    def test_find_config_file_nonexistent_explicit(self, mock_plugin_context):
        """Test when explicitly specified config file doesn't exist."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        result = scanner._find_config_file("nonexistent.yaml")
        assert result is None


@pytest.mark.unit
class TestFerretScanScannerDependencies:
    """Test dependency validation for FerretScanScanner."""

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_validate_dependencies_success(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test successful dependency validation when ferret-scan is available.

        The version check is stubbed like the family's other dependency
        cells: unstubbed, validate_plugin_dependencies spawned
        ``<mocked path> --version`` for real, so the verdict depended on
        whatever binary the HOST had at that path -- a hermeticity hole,
        and a unit test executing a host binary."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)
        with patch.object(
            scanner, "_check_version_compatibility", return_value=(True, "2.5.2", None)
        ):
            result = scanner.validate_plugin_dependencies()

        assert result is True
        assert scanner.dependencies_satisfied is True
        # find_executable still probes availability itself.
        assert mock_find_executable.call_count >= 1

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_validate_dependencies_failure_not_found(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test dependency validation failure when ferret-scan is not found."""
        mock_find_executable.return_value = None

        scanner = FerretScanScanner(context=mock_plugin_context)
        result = scanner.validate_plugin_dependencies()

        assert result is False
        mock_find_executable.assert_called_once_with("ferret-scan")

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_validate_dependencies_failure_empty_string(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test dependency validation failure when find_executable returns empty string."""
        mock_find_executable.return_value = ""

        scanner = FerretScanScanner(context=mock_plugin_context)
        result = scanner.validate_plugin_dependencies()

        assert result is False
        mock_find_executable.assert_called_once_with("ferret-scan")


@pytest.mark.unit
class TestFerretScanScannerArgumentResolution:
    """Test argument resolution for FerretScanScanner."""

    def test_resolve_arguments_default(
        self, mock_plugin_context, mock_target_directory
    ):
        """Test argument resolution with default config."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        args = scanner._resolve_arguments(target=mock_target_directory)

        assert args[0] == "ferret-scan"
        assert "--format" in args
        assert "sarif" in args
        assert "--file" in args
        assert Path(mock_target_directory).as_posix() in args[-1]

    def test_resolve_arguments_with_options(
        self, mock_plugin_context, mock_target_directory, custom_ferret_config
    ):
        """Test argument resolution with custom options."""
        scanner = FerretScanScanner(
            context=mock_plugin_context, config=custom_ferret_config
        )

        args = scanner._resolve_arguments(target=mock_target_directory)

        assert "ferret-scan" in args
        assert "--confidence" in args
        assert "high,medium" in args
        assert "--checks" in args
        assert "--profile" in args
        assert "security-audit" in args

    def test_resolve_arguments_always_includes_sarif(
        self, mock_plugin_context, mock_target_directory
    ):
        """Test that SARIF format is always included in arguments."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        args = scanner._resolve_arguments(target=mock_target_directory)

        format_index = args.index("--format")
        assert args[format_index + 1] == "sarif"


@pytest.mark.unit
class TestFerretScanScannerScanning:
    """Test scanning workflow for FerretScanScanner."""

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_scan_successful_execution(
        self,
        mock_find_executable,
        mock_plugin_context,
        mock_target_directory,
        mock_sarif_response,
        mock_results_directory,
    ):
        """Test successful scan execution with valid target."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"
        results_dir, source_dir = mock_results_directory

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess") as mock_subprocess,
            patch.object(scanner, "_plugin_log"),
            # The results file is read as bytes, as the tolerant JSON reader takes it.
            patch(
                "builtins.open",
                mock_open(read_data=json.dumps(mock_sarif_response).encode("utf-8")),
            ),
            patch("pathlib.Path.exists", return_value=True),
        ):
            mock_subprocess.return_value = {"returncode": 0, "stdout": "", "stderr": ""}

            result = scanner.scan(target=mock_target_directory, target_type="source")

            assert result is not None
            mock_subprocess.assert_called_once()

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_scan_with_config_override(
        self,
        mock_find_executable,
        mock_plugin_context,
        mock_target_directory,
        mock_sarif_response,
        mock_results_directory,
    ):
        """Test scan() with a runtime config parameter triggers _pre_scan re-validation."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"
        results_dir, source_dir = mock_results_directory

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        override_config = FerretScannerConfig(
            options=FerretScannerConfigOptions(confidence_levels="high")
        )

        with (
            patch.object(scanner, "_pre_scan", return_value=True) as mock_pre_scan,
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess", return_value={"returncode": 0}),
            patch.object(scanner, "_plugin_log"),
            # The results file is read as bytes, as the tolerant JSON reader takes it.
            patch(
                "builtins.open",
                mock_open(read_data=json.dumps(mock_sarif_response).encode("utf-8")),
            ),
            patch("pathlib.Path.exists", return_value=True),
        ):
            result = scanner.scan(
                target=mock_target_directory,
                target_type="source",
                config=override_config,
            )

            assert result is not None
            # Verify _pre_scan received the override config
            mock_pre_scan.assert_called_once_with(
                target=mock_target_directory,
                target_type="source",
                config=override_config,
            )

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_scan_pre_scan_failure(
        self, mock_find_executable, mock_plugin_context, mock_target_directory
    ):
        """Test scan behavior when pre-scan validation fails."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with (
            patch.object(scanner, "_pre_scan", return_value=False),
            patch.object(scanner, "_post_scan") as mock_post_scan,
        ):
            result = scanner.scan(target=mock_target_directory, target_type="source")

            assert result is False
            mock_post_scan.assert_called_once()

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_scan_dependencies_not_satisfied(
        self, mock_find_executable, mock_plugin_context, mock_target_directory
    ):
        """Test scan behavior when dependencies are not satisfied."""
        mock_find_executable.return_value = None

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.dependencies_satisfied = False

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan") as mock_post_scan,
        ):
            result = scanner.scan(target=mock_target_directory, target_type="source")

            assert result is False
            mock_post_scan.assert_called_once()

    def test_scan_scanner_error_propagation(
        self, mock_plugin_context, mock_target_directory
    ):
        """Test that ScannerError exceptions are properly propagated."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        with patch.object(scanner, "_pre_scan", side_effect=ScannerError("Test error")):
            with pytest.raises(ScannerError, match="Test error"):
                scanner.scan(target=mock_target_directory, target_type="source")


@pytest.mark.unit
class TestFerretScanScannerTargetValidation:
    """Test target validation for FerretScanScanner."""

    def test_scan_empty_directory(self, mock_plugin_context, mock_empty_directory):
        """Test scan behavior with empty target directory."""
        scanner = FerretScanScanner(context=mock_plugin_context)

        with (
            patch.object(scanner, "_plugin_log") as mock_log,
            patch.object(scanner, "_post_scan") as mock_post_scan,
        ):
            result = scanner.scan(target=mock_empty_directory, target_type="source")

            assert result is True  # Empty directory returns True (skip)
            mock_post_scan.assert_called_once()

            # Verify appropriate logging
            mock_log.assert_called()
            log_message = mock_log.call_args[0][0]
            assert "empty or doesn't exist" in log_message

    def test_scan_nonexistent_directory(self, mock_plugin_context, tmp_path):
        """Test scan behavior with non-existent target directory."""
        nonexistent_dir = tmp_path / "does_not_exist"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with (
            patch.object(scanner, "_plugin_log"),
            patch.object(scanner, "_post_scan") as mock_post_scan,
        ):
            result = scanner.scan(target=nonexistent_dir, target_type="source")

            assert result is True  # Non-existent directory returns True (skip)
            mock_post_scan.assert_called_once()


@pytest.mark.unit
class TestFerretScanScannerErrorHandling:
    """Test comprehensive error handling for FerretScanScanner."""

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_json_parse_error(
        self,
        mock_find_executable,
        mock_plugin_context,
        mock_target_directory,
        mock_results_directory,
    ):
        """Test handling of JSON parse errors from ferret-scan output.

        A results file that is not JSON is refused with the reason, so the row
        says why. It used to be logged and returned as None, which the executor
        graded as "returned no result" with the cause only in the scanner's log.
        """
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"
        results_dir, source_dir = mock_results_directory

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess") as mock_subprocess,
            patch.object(scanner, "_plugin_log"),
            patch("builtins.open", mock_open(read_data=b"not valid json")),
            patch("pathlib.Path.exists", return_value=True),
        ):
            mock_subprocess.return_value = {"returncode": 0, "stdout": "", "stderr": ""}

            with pytest.raises(ScannerError) as raised:
                scanner.scan(target=mock_target_directory, target_type="source")

        assert "not SARIF ASH can read" in str(raised.value)
        assert "not valid JSON" in str(raised.value)

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_missing_output_file(
        self,
        mock_find_executable,
        mock_plugin_context,
        mock_target_directory,
        mock_results_directory,
    ):
        """Test handling when output file is not created.

        A run that ended with a code ferret-scan is accepted for and wrote no results
        file is refused with the reason, so the row says the tool wrote none. It used
        to return None, which the executor graded as "returned no result" with the
        cause only in the scanner's log.
        """
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"
        results_dir, source_dir = mock_results_directory

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess") as mock_subprocess,
            patch.object(scanner, "_plugin_log"),
        ):
            mock_subprocess.return_value = {"returncode": 0, "stdout": "", "stderr": ""}

            with pytest.raises(ScannerError) as raised:
                scanner.scan(target=mock_target_directory, target_type="source")

        assert reason_of(raised.value) == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)
        assert "ended without writing its results file" in str(raised.value)

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_general_exception_handling(
        self,
        mock_find_executable,
        mock_plugin_context,
        mock_target_directory,
        mock_results_directory,
    ):
        """Test handling of general exceptions during scan."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"
        results_dir, source_dir = mock_results_directory

        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(
                scanner, "_resolve_arguments", side_effect=Exception("Test error")
            ),
        ):
            with pytest.raises(ScannerError) as exc_info:
                scanner.scan(target=mock_target_directory, target_type="source")

            assert "Ferret scan failed: Test error" in str(exc_info.value)


@pytest.mark.unit
class TestFerretScanScannerVersionSupport:
    """Test version compatibility support for FerretScanScanner."""

    def test_version_constants_defined(self):
        """Test that version constants are properly defined."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            MIN_SUPPORTED_VERSION,
            MAX_SUPPORTED_VERSION,
            DEFAULT_VERSION_CONSTRAINT,
            RECOMMENDED_VERSION,
        )

        assert MIN_SUPPORTED_VERSION is not None
        assert MAX_SUPPORTED_VERSION is not None
        assert DEFAULT_VERSION_CONSTRAINT is not None
        assert RECOMMENDED_VERSION is not None

        # Verify format
        assert "." in MIN_SUPPORTED_VERSION
        assert "." in MAX_SUPPORTED_VERSION
        assert ">=" in DEFAULT_VERSION_CONSTRAINT or "==" in DEFAULT_VERSION_CONSTRAINT

    def test_parse_version_simple(self):
        """Test parsing simple version strings."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            parse_version,
        )

        # A release carries a trailing 0, the place a pre-release's -1 takes.
        assert parse_version("1.0.0") == (1, 0, 0, 0)
        assert parse_version("2.3.4") == (2, 3, 4, 0)
        assert parse_version("10.20.30") == (10, 20, 30, 0)

    def test_parse_version_with_prerelease(self):
        """Test parsing version strings with pre-release suffixes."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            parse_version,
        )

        # A pre-release sorts below its release: a -1 marks it where the release
        # carries 0, and the numbers in its label follow, so rc1 is older than rc2.
        assert parse_version("1.0.0-beta") == (1, 0, 0, -1)
        assert parse_version("2.0.0-rc1") == (2, 0, 0, -1, 1)
        assert parse_version("1.2.3-alpha.1") == (1, 2, 3, -1, 1)
        # Build metadata ranks with its release.
        assert parse_version("1.0.0+build123") == (1, 0, 0, 0)

    def test_compare_versions(self):
        """Test version comparison."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            compare_versions,
        )

        # Equal versions
        assert compare_versions("1.0.0", "1.0.0") == 0
        assert compare_versions("2.3.4", "2.3.4") == 0

        # Less than
        assert compare_versions("1.0.0", "2.0.0") == -1
        assert compare_versions("1.0.0", "1.1.0") == -1
        assert compare_versions("1.0.0", "1.0.1") == -1

        # Greater than
        assert compare_versions("2.0.0", "1.0.0") == 1
        assert compare_versions("1.1.0", "1.0.0") == 1
        assert compare_versions("1.0.1", "1.0.0") == 1

    def test_compare_versions_different_lengths(self):
        """Test version comparison with different version lengths."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            compare_versions,
        )

        assert compare_versions("1.0", "1.0.0") == 0
        assert compare_versions("1.0.0", "1.0") == 0
        assert compare_versions("1.0", "1.0.1") == -1
        assert compare_versions("1.0.1", "1.0") == 1

    def test_is_version_compatible(self):
        """Test version compatibility checking."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            is_version_compatible,
        )

        # Within range
        assert is_version_compatible("1.0.0", "0.1.0", "2.0.0") is True
        assert is_version_compatible("1.5.0", "1.0.0", "2.0.0") is True
        assert is_version_compatible("1.9.9", "1.0.0", "2.0.0") is True

        # At minimum boundary (inclusive)
        assert is_version_compatible("1.0.0", "1.0.0", "2.0.0") is True

        # At maximum boundary (exclusive)
        assert is_version_compatible("2.0.0", "1.0.0", "2.0.0") is False

        # Below minimum
        assert is_version_compatible("0.9.0", "1.0.0", "2.0.0") is False

        # Above maximum
        assert is_version_compatible("2.1.0", "1.0.0", "2.0.0") is False

    def test_tool_version_option_in_config(self):
        """Test that tool_version option is available in config."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(tool_version=">=1.0.0,<1.5.0")
        )

        assert config.options.tool_version == ">=1.0.0,<1.5.0"

    def test_skip_version_check_option_in_config(self):
        """Test that skip_version_check option is available in config."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(skip_version_check=True)
        )

        assert config.options.skip_version_check is True

    def test_get_tool_version_constraint_default(self, mock_plugin_context):
        """Test _get_tool_version_constraint returns default when not configured."""
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            DEFAULT_VERSION_CONSTRAINT,
        )

        scanner = FerretScanScanner(context=mock_plugin_context)

        constraint = scanner._get_tool_version_constraint()
        assert constraint == DEFAULT_VERSION_CONSTRAINT

    def test_get_tool_version_constraint_custom(self, mock_plugin_context):
        """Test _get_tool_version_constraint returns custom value when configured."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(tool_version="==1.2.3")
        )

        scanner = FerretScanScanner(context=mock_plugin_context, config=config)

        constraint = scanner._get_tool_version_constraint()
        assert constraint == "==1.2.3"

    def test_installation_command_applies_the_declared_constraint(
        self, mock_plugin_context
    ):
        """The declared range has to reach the install command, not just a log line.

        The plugin declared a supported range and installed nothing, so callers
        ran `pip install ferret-scan` and got whatever was newest. On
        2026-08-20 that was 2.3.3, whose new API_KEY_OR_SECRET detector failed
        the self-scan on two false positives. The plugin now pins to the lines it
        has been run against (>=2.4.5,<2.7.0), so the CI-breaking 2.3.3 and any
        future 2.7.x are excluded until explicitly tested.
        """
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            DEFAULT_VERSION_CONSTRAINT,
        )

        scanner = FerretScanScanner(context=mock_plugin_context)

        commands = scanner.get_installation_commands("linux", "amd64")
        install_cmds = [c for c in commands if "install" in c]
        assert install_cmds, "the plugin must emit an install command"

        specs = [c[-1] for c in install_cmds if c[-1].startswith("ferret-scan")]
        assert specs == [f"ferret-scan{DEFAULT_VERSION_CONSTRAINT}"]

        # The point of the constraint is excluding the version that broke CI
        # while admitting the version we actually test against.
        packaging_requirements = pytest.importorskip("packaging.requirements")
        specifier = packaging_requirements.Requirement(specs[0]).specifier
        assert "2.3.3" not in specifier
        assert "2.4.5" in specifier
        assert "2.5.2" in specifier
        assert "2.5.3" in specifier
        assert "2.6.0" in specifier
        assert "2.7.0" not in specifier

    def test_installation_command_honours_a_user_pin(self, mock_plugin_context):
        """An explicit tool_version must win over the plugin default."""
        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(tool_version="==1.9.0")
        )

        scanner = FerretScanScanner(context=mock_plugin_context, config=config)

        commands = scanner.get_installation_commands("linux", "amd64")
        specs = [c[-1] for c in commands if c and str(c[-1]).startswith("ferret-scan")]
        assert specs == ["ferret-scan==1.9.0"]

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_get_installed_version_success(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _get_installed_version returns version when available."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        # Mock the spawn to return a version
        with patch(
            "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.spawn_run"
        ) as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0, stdout="ferret-scan version 1.2.3"
            )

            version = scanner._get_installed_version()

        assert version == "1.2.3"

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_get_installed_version_not_found(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _get_installed_version returns None when not installed."""
        mock_find_executable.return_value = None

        scanner = FerretScanScanner(context=mock_plugin_context)
        version = scanner._get_installed_version()

        assert version is None

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_get_installed_version_parse_error(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _get_installed_version handles parse errors gracefully."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        # Mock the spawn to raise an exception
        with patch(
            "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.spawn_run"
        ) as mock_run:
            mock_run.side_effect = OSError("Command failed")

            version = scanner._get_installed_version()

        assert version is None

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_check_version_compatibility_compatible(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _check_version_compatibility with compatible version."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with patch.object(scanner, "_get_installed_version", return_value="2.4.5"):
            is_compatible, version, warning = scanner._check_version_compatibility()

            assert is_compatible is True
            assert version == "2.4.5"
            assert warning is None

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_check_version_compatibility_too_old(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _check_version_compatibility with version too old."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with patch.object(scanner, "_get_installed_version", return_value="0.0.1"):
            is_compatible, version, warning = scanner._check_version_compatibility()

            assert is_compatible is False
            assert version == "0.0.1"
            assert warning is not None
            assert "older than the minimum" in warning

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_check_version_compatibility_too_new(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test _check_version_compatibility with version too new."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with patch.object(scanner, "_get_installed_version", return_value="99.0.0"):
            is_compatible, version, warning = scanner._check_version_compatibility()

            assert is_compatible is False
            assert version == "99.0.0"
            assert warning is not None
            assert "newer than the maximum" in warning

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_validate_dependencies_with_version_check(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test validate_plugin_dependencies performs version check."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        scanner = FerretScanScanner(context=mock_plugin_context)

        with patch.object(
            scanner, "_check_version_compatibility", return_value=(True, "1.0.0", None)
        ) as mock_check:
            result = scanner.validate_plugin_dependencies()

            assert result is True
            mock_check.assert_called_once()

    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_validate_dependencies_skip_version_check(
        self, mock_find_executable, mock_plugin_context
    ):
        """Test validate_plugin_dependencies respects skip_version_check."""
        mock_find_executable.return_value = "/usr/local/bin/ferret-scan"

        config = FerretScannerConfig(
            options=FerretScannerConfigOptions(skip_version_check=True)
        )
        scanner = FerretScanScanner(context=mock_plugin_context, config=config)

        with (
            patch.object(
                scanner,
                "_check_version_compatibility",
                return_value=(False, "99.0.0", "Version too new"),
            ),
            patch.object(scanner, "_plugin_log") as mock_log,
        ):
            result = scanner.validate_plugin_dependencies()

            # Should still pass because skip_version_check is True
            assert result is True

            # Should log warning about skipping
            log_calls = [str(call) for call in mock_log.call_args_list]
            assert any("skip_version_check=true" in call for call in log_calls)


@pytest.mark.integration
class TestFerretPluginValidation:
    """Run the pre-push validation script as a test to catch regressions."""

    def test_validate_ferret_plugin_passes(self):
        """Ensure all validation checks pass.

        This runs scripts/validate_ferret_plugin.py which checks for known
        CI failure patterns: SECRET-SECRET-KEYWORD variable names, hardcoded
        PII, hex entropy strings, glob exclude syntax, Windows paths, multiple
        --exclude args, ferret in .ash.yaml, and config override conflicts.
        """
        import subprocess  # nosec B404 — test validates subprocess behavior
        import sys

        result = subprocess.run(  # nosec B603 B607 — test invokes ferret-scan binary
            [sys.executable, "scripts/validate_ferret_plugin.py"],
            env=checkout_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, (
            f"Validation script failed:\n{result.stdout}\n{result.stderr}"
        )


def _ferret_version_output(version: str) -> str:
    """The first line ``ferret-scan --version`` prints, in the 2.4.5/2.5.2 format."""
    return (
        f"ferret-scan v{version} (commit: 0000000, built: 2026-09-24T20:48:16Z, "
        "go: go1.27.1, platform: linux/amd64)"
    )


@pytest.mark.unit
class TestFerretVersionWindowBoundaries:
    """The supported window, at its edges, through every path that enforces it.

    Three things apply the window and each could drift on its own: the runtime
    check on the installed binary (fed from the real ``--version`` line), the
    install constraint pip resolves, and the constants the docs restate. 2.4.4 and
    2.7.0 sit just outside; 2.4.5 and 2.5.2 are the two binaries ASH was run
    against end to end, and 2.6.0 was verified on the plugin's invocation
    surface (SARIF shape, exclude semantics, 0/3 exit codes) when the window
    admitted it.
    """

    CASES = [
        ("2.4.4", False),
        ("2.4.5", True),
        ("2.5.0", True),
        ("2.5.2", True),
        ("2.5.3", True),
        ("2.6.0", True),
        ("2.7.0", False),
    ]

    @pytest.mark.parametrize(("version", "supported"), CASES)
    @patch("automated_security_helper.utils.subprocess_utils._run_plain")
    @patch(
        "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner.find_executable"
    )
    def test_runtime_check_on_installed_binary(
        self, mock_find_executable, mock_run, mock_plugin_context, version, supported
    ):
        # The version probe spawns this path, so ASH's lookup has to count it as
        # anchored; on Windows a bare POSIX path has no drive and is refused before the
        # mocked runner is reached, and the installed version reads as unknown.
        mock_find_executable.return_value = fake_tool_path("/usr/local/bin/ferret-scan")
        mock_run.return_value = MagicMock(
            returncode=0, stdout=_ferret_version_output(version) + "\n"
        )

        scanner = FerretScanScanner(context=mock_plugin_context)
        is_compatible, installed, warning = scanner._check_version_compatibility()

        assert installed == version
        assert is_compatible is supported
        if supported:
            assert warning is None
        elif version == "2.4.4":
            assert "older than the minimum" in warning
        else:
            assert "newer than the maximum" in warning

    @pytest.mark.parametrize(("version", "supported"), CASES)
    def test_install_constraint_agrees_with_runtime_check(self, version, supported):
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            DEFAULT_VERSION_CONSTRAINT,
            MAX_SUPPORTED_VERSION,
            MIN_SUPPORTED_VERSION,
            is_version_compatible,
        )

        packaging_specifiers = pytest.importorskip("packaging.specifiers")
        specifier = packaging_specifiers.SpecifierSet(DEFAULT_VERSION_CONSTRAINT)

        assert (version in specifier) is supported
        assert (
            is_version_compatible(version, MIN_SUPPORTED_VERSION, MAX_SUPPORTED_VERSION)
            is supported
        )

    def test_recommended_version_is_inside_the_window(self):
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            MAX_SUPPORTED_VERSION,
            MIN_SUPPORTED_VERSION,
            RECOMMENDED_VERSION,
            is_version_compatible,
        )

        assert RECOMMENDED_VERSION == "2.5.3"
        assert is_version_compatible(
            RECOMMENDED_VERSION, MIN_SUPPORTED_VERSION, MAX_SUPPORTED_VERSION
        )


def _ferret_result(rule_id: str, location: dict, line: int) -> dict:
    return {
        "ruleId": rule_id,
        "level": "error",
        "message": {"text": f"{rule_id} detected at line {line}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": location,
                    "region": {"startLine": line, "startColumn": 1, "endColumn": 20},
                }
            }
        ],
        "properties": {"confidence": 100, "confidenceLevel": "HIGH"},
    }


# (rule id, path relative to the scan target, line). The paths cover a nested file
# and a directory name with a space, the two cases where a base-relative URI and
# an absolute one are easiest to get out of step.
_FERRET_FINDINGS = [
    ("VISA", "sample.txt", 8),
    ("API_KEY_OR_SECRET", "src/model.py", 9),
    ("PERSON_NAME", "src/nested/deep/customer.txt", 2),
    ("API_KEY_OR_SECRET", "src/my dir/note.py", 2),
]


def _ferret_sarif(target: Path, version: str) -> dict:
    """SARIF in the location shape each ferret-scan line actually writes.

    Taken from real runs of both binaries over the same tree: 2.4.5 writes an
    absolute file URI per result and no base; 2.5.2 writes the path relative to
    the scan target with ``uriBaseId: %SRCROOT%`` and declares that base in
    ``run.originalUriBaseIds``.
    """
    run: dict = {
        "tool": {
            "driver": {
                "name": "Ferret Scan",
                "version": f"v{version}",
                "informationUri": "https://github.com/awslabs/ferret-scan",
                "rules": [],
            }
        },
        "results": [],
    }
    for rule_id, rel, line in _FERRET_FINDINGS:
        if version.startswith("2.4."):
            location = {"uri": (target / rel).as_uri()}
        else:
            location = {"uri": rel, "uriBaseId": "%SRCROOT%"}
        run["results"].append(_ferret_result(rule_id, location, line))
    if not version.startswith("2.4."):
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": target.as_uri() + "/"}}
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/refs/heads/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


@pytest.mark.unit
class TestFerretSarifShapeAcrossVersions:
    """ASH has to report the same paths whichever supported ferret-scan wrote the SARIF."""

    def _scan_with_sarif(self, mock_plugin_context, tmp_path, sarif: dict):
        target = mock_plugin_context.source_dir
        results_dir = tmp_path / "results"
        scanner = FerretScanScanner(context=mock_plugin_context)
        scanner.results_dir = results_dir
        scanner.dependencies_satisfied = True

        def fake_run(command, **kwargs):
            out = Path(command[command.index("--output") + 1])
            out.write_text(json.dumps(sarif), encoding="utf-8")
            scanner.exit_code = 0
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with (
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess", side_effect=fake_run) as run,
        ):
            report = scanner.scan(target=target, target_type="source")
        return report, run

    def _reported_locations(self, report, source_dir):
        from automated_security_helper.schemas.sarif_schema_model import SarifReport
        from automated_security_helper.utils.sarif_utils import sanitize_sarif_paths

        assert isinstance(report, SarifReport)
        sanitized = sanitize_sarif_paths(report, source_dir)
        rows = []
        for result in sanitized.runs[0].results:
            artifact = result.locations[0].physicalLocation.root.artifactLocation
            rows.append(
                (
                    result.ruleId,
                    artifact.uri,
                    artifact.uriBaseId,
                    result.locations[0].physicalLocation.root.region.startLine,
                )
            )
        return sorted(rows)

    def _make_tree(self, source_dir: Path):
        for _, rel, _ in _FERRET_FINDINGS:
            path = source_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("placeholder\n", encoding="utf-8")

    @pytest.mark.parametrize("version", ["2.4.5", "2.5.2"])
    def test_each_supported_shape_reports_source_relative_paths(
        self, mock_plugin_context, tmp_path, version
    ):
        source_dir = mock_plugin_context.source_dir
        self._make_tree(source_dir)
        report, _ = self._scan_with_sarif(
            mock_plugin_context, tmp_path, _ferret_sarif(source_dir, version)
        )

        rows = self._reported_locations(report, source_dir)

        expected = sorted(
            (rule_id, rel, None, line) for rule_id, rel, line in _FERRET_FINDINGS
        )
        assert len(rows) == len(_FERRET_FINDINGS) > 0
        assert rows == expected

    def test_2_5_shape_leaves_no_dangling_base_reference(
        self, mock_plugin_context, tmp_path
    ):
        """Without resolution the URIs keep %SRCROOT% while ASH's runs never define it."""
        source_dir = mock_plugin_context.source_dir
        self._make_tree(source_dir)
        report, _ = self._scan_with_sarif(
            mock_plugin_context, tmp_path, _ferret_sarif(source_dir, "2.5.2")
        )

        dumped = json.loads(report.model_dump_json(by_alias=True, exclude_none=True))
        assert "%SRCROOT%" not in json.dumps(dumped)
        assert "originalUriBaseIds" not in dumped["runs"][0]
        uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in dumped["runs"][0]["results"]
        ]
        assert len(uris) == len(_FERRET_FINDINGS)
        assert all(uri.startswith(source_dir.as_uri() + "/") for uri in uris)

    def test_undeclared_base_is_left_as_written(self):
        from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
            _resolve_sarif_uri_base_ids,
        )

        sarif = {
            "runs": [
                {
                    "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///scan/root/"}},
                    "results": [
                        _ferret_result(
                            "VISA", {"uri": "a.txt", "uriBaseId": "%SRCROOT%"}, 1
                        ),
                        _ferret_result(
                            "VISA", {"uri": "b.txt", "uriBaseId": "OTHERROOT"}, 2
                        ),
                    ],
                }
            ]
        }

        _resolve_sarif_uri_base_ids(sarif)

        run = sarif["runs"][0]
        first, second = (
            r["locations"][0]["physicalLocation"]["artifactLocation"]
            for r in run["results"]
        )
        assert first == {"uri": "file:///scan/root/a.txt"}
        assert second == {"uri": "b.txt", "uriBaseId": "OTHERROOT"}
        # Still referenced by the second location, so the table has to stay.
        assert "originalUriBaseIds" in run

    def test_scan_opts_out_of_ferret_precommit_mode(
        self, mock_plugin_context, tmp_path, monkeypatch
    ):
        """PRE_COMMIT=1 in ASH's environment must not reach ferret-scan as pre-commit mode."""
        monkeypatch.setenv("PRE_COMMIT", "1")
        source_dir = mock_plugin_context.source_dir
        self._make_tree(source_dir)
        _, run = self._scan_with_sarif(
            mock_plugin_context, tmp_path, _ferret_sarif(source_dir, "2.5.2")
        )

        env = run.call_args.kwargs["env"]
        assert env["FERRET_PRECOMMIT"] == "0"
        # The opt-out is added on top of the inherited environment, not instead of it.
        assert env["PRE_COMMIT"] == "1"
        # The one value, not the mapping: a failure would print the whole environment.
        passed_path = env.get("PATH")
        assert passed_path == environ_value("PATH")
