# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An online trivy-repo scan builds the same command wherever its test lives.

An online trivy-repo scan asks trivy for its default ``--misconfig-scanners`` list and
passes that list without ``terraform``. The unit tests' tool guard answers the probes
ASH runs without starting a process, and it answered this one with "unknown": every
online scan under tests/unit took the fallback, the command of a trivy whose help
cannot be read, with ``misconfig`` taken out of ``--scanners``. Only the tests under
``ash_trivy_plugins/`` and ``characterization/``, which each put a real probe back with
a fixture of their own, ever met the trivy a scan normally meets, so moving a test
file from one directory to another changed what it covered.

This module is in neither directory and answers nothing itself. Its scan reads a trivy
whose help gives the default list, as the guard answers it for every test that does
not say otherwise; a test of the fallback opts in to a trivy whose help cannot be read
(``tests/utils/tool_guard.the_help_cannot_be_read``).
"""

import json
from pathlib import Path
from typing import List
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from tests.utils.trivy_help import WITHOUT_TERRAFORM

pytestmark = pytest.mark.unit

EMPTY_SARIF = {
    "version": "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "runs": [
        {
            "tool": {"driver": {"name": "Trivy", "version": "0.1.0", "rules": []}},
            "results": [],
        }
    ],
}


@pytest.fixture(autouse=True)
def online_with_no_trivy_setting_in_the_environment(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in (
        "TRIVY_CONFIG",
        "TRIVY_IGNOREFILE",
        "TRIVY_SECRET_CONFIG",
        "TRIVY_SCANNERS",
        "TRIVY_MISCONFIG_SCANNERS",
    ):
        monkeypatch.delenv(name, raising=False)


def _online_scan(tmp_path: Path):
    """trivy-repo's online scan of one target with a trivy that writes an empty
    report, and nothing in this module answering trivy's help. Returns the report
    and the argv trivy ran with."""
    ctx = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (ctx.source_dir, ctx.output_dir, ctx.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (ctx.source_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    scanner = TrivyRepoScanner(
        context=ctx,
        config=TrivyRepoScannerConfig(options=TrivyRepoScannerConfigOptions()),
    )
    scanner.dependencies_satisfied = True
    ran: List[List[str]] = []

    def run(*, command, results_dir=None, **kwargs):
        ran.append([str(part) for part in command])
        destination = Path(command[command.index("--output") + 1])
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(EMPTY_SARIF), encoding="utf-8")
        return {"stdout": "", "stderr": "", "returncode": 0}

    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_run_subprocess", side_effect=run),
    ):
        report = scanner.scan(target=ctx.source_dir, target_type="source")
    (argv,) = ran
    return report, argv


def test_an_online_scan_that_answers_nothing_itself_keeps_every_check_but_terraform(
    tmp_path,
):
    report, argv = _online_scan(tmp_path)

    scanners = [
        value
        for index, arg in enumerate(argv)
        if arg == "--scanners"
        for value in argv[index + 1].split(",")
    ]
    chosen = [
        arg.split("=", 1)[1] for arg in argv if arg.startswith("--misconfig-scanners=")
    ]
    assert "misconfig" in scanners, argv
    assert chosen == [",".join(WITHOUT_TERRAFORM)], argv
    # Nothing was left out, so the report has nothing to say about it.
    assert not (report.runs[0].invocations[0].toolExecutionNotifications or [])
