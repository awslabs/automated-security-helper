# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared fixtures for Trivy plugin tests."""

from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.base import scanner_plugin
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _trivy_scanner_base,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.utils import subprocess_utils
from tests.utils.trivy_help import help_text, is_the_help_probe

# Rebuild models to resolve forward references
AshConfig.model_rebuild()


@pytest.fixture(autouse=True)
def _the_help_probe_reads_the_trivy_the_tests_patch(monkeypatch):
    """What a test patches for trivy is what the probe of trivy's help reads.

    An online trivy-repo scan asks the trivy it found for ``<trivy> repository
    --help`` and reads the default ``--misconfig-scanners`` list from the answer
    (``trivy_default_misconfig_scanners``). When that list cannot be read, the scan
    runs without the misconfiguration scanner. Two things kept these tests from ever
    meeting the case where it can:

    * The unit tests' tool guard (tests/unit/conftest.py, ``stub_tool_probes``) puts
      a memo in front of the probe that answers "unknown" for every trivy. Every
      online scan here took the fallback, so the commands these tests read were
      those of a trivy whose help cannot be read, not those of the trivy a scan
      normally meets.
    * A test says where trivy is by patching ``scanner_plugin.find_executable``,
      while the probe looks trivy up through ``_trivy_scanner_base.find_executable``.

    So the probe's lookup follows the one the tests patch, the memo is a real and
    empty one, and ``<trivy> repository --help`` is answered with trivy 0.75.0's
    help text, as trivy would, with nothing started. A test of a trivy whose help
    cannot be read, or whose list is another, answers the probe itself: it patches
    ``subprocess_utils.run_command`` again, after this does.
    """
    real_run_command = subprocess_utils.run_command

    def run_command(command, *args, **kwargs):
        if is_the_help_probe(command):
            return SimpleNamespace(stdout=help_text(), stderr="", returncode=0)
        return real_run_command(command, *args, **kwargs)

    monkeypatch.setattr(
        _trivy_scanner_base,
        "find_executable",
        lambda *args, **kwargs: scanner_plugin.find_executable(*args, **kwargs),
    )
    monkeypatch.setattr(_trivy_scanner_base, "_DEFAULT_MISCONFIG_SCANNERS", {})
    monkeypatch.setattr(subprocess_utils, "run_command", run_command)


@pytest.fixture
def mock_plugin_context(tmp_path):
    """Create a mock plugin context for testing."""
    context = MagicMock(spec=PluginContext)
    context.source_dir = tmp_path / "source"
    context.output_dir = tmp_path / "output"
    context.source_dir.mkdir(exist_ok=True)
    context.output_dir.mkdir(exist_ok=True)
    context.global_ignore_paths = []
    return context


@pytest.fixture
def default_trivy_config():
    """Create default Trivy scanner configuration."""
    return TrivyRepoScannerConfig()


@pytest.fixture
def custom_trivy_config():
    """Create custom Trivy scanner configuration."""
    return TrivyRepoScannerConfig(
        enabled=True,
        options=TrivyRepoScannerConfigOptions(
            scanners=["vuln", "secret"],
            license_full=False,
            ignore_unfixed=False,
            disable_telemetry=True,
        ),
    )


@pytest.fixture
def mock_sarif_response():
    """Create a mock SARIF response from Trivy."""
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "version": "0.45.0",
                        "informationUri": "https://github.com/aquasecurity/trivy",
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2023-1234",
                        "level": "error",
                        "message": {"text": "High severity vulnerability found"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "package.json"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


@pytest.fixture
def mock_empty_sarif_response():
    """Create a mock empty SARIF response from Trivy."""
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "version": "0.45.0",
                        "informationUri": "https://github.com/aquasecurity/trivy",
                    }
                },
                "results": [],
            }
        ],
    }


@pytest.fixture
def mock_target_directory(tmp_path):
    """Create a mock target directory with some files."""
    target_dir = tmp_path / "test_project"
    target_dir.mkdir()

    # Create some test files
    (target_dir / "package.json").write_text('{"name": "test"}')
    (target_dir / "requirements.txt").write_text("requests==2.28.0")
    (target_dir / "Dockerfile").write_text("FROM ubuntu:20.04")

    return target_dir


@pytest.fixture
def mock_empty_directory(tmp_path):
    """Create an empty directory for testing."""
    empty_dir = tmp_path / "empty_project"
    empty_dir.mkdir()
    return empty_dir


@pytest.fixture
def mock_results_directory(tmp_path):
    """Create a mock results directory structure."""
    results_dir = tmp_path / "results"
    results_dir.mkdir()

    source_dir = results_dir / "source"
    source_dir.mkdir()

    return results_dir, source_dir
