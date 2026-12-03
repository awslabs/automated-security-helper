# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run trivy-repo's scan over a Terraform tree and record each trivy child it starts.

``run_scan`` calls ``TrivyRepoScanner.scan`` with the operator's module fetch on or
off. No process is started: the runner a spawn is handed (``_run_plain`` outside a
sandbox, ``_run_stoppable`` inside one) is replaced by a recorder, so a child's argv
and environment are read where the spawn layer hands them to the process, after
``subprocess_utils._spawn_env`` has built them. The recorder answers as a trivy that
found Terraform misconfigurations: it writes a captured SARIF report for the scan,
which makes the scanner start its second, JSON run, and a captured JSON report for
that run.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import patch

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _trivy_scanner_base as trivy_base,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins import (
    trivy_repo_scanner,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.config_trust import record_provenance
from tests.utils.env_assertions import NamesOnlyEnvironment

CAPTURED = (
    Path(__file__).resolve().parents[1]
    / "test_data"
    / "scanners"
    / "trivy"
    / "captured"
)
STEM = "trivy-0.76.2-misconfig-terraform"

#: trivy's own list of misconfiguration scanners, which a scan reads from its help.
FULL_DEFAULTS = [
    "azure-arm",
    "cloudformation",
    "dockerfile",
    "helm",
    "kubernetes",
    "terraform",
    "terraformplan-json",
    "terraformplan-snapshot",
    "ansible",
]

MODULE_SOURCES = (
    'module "registry" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
    'module "git" {\n'
    '  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc.git"\n'
    "}\n"
    'resource "aws_s3_bucket" "b" {\n  bucket = "example"\n}\n'
)

#: The flag whose presence the argv checks read.
EXCLUDE_DOWNLOADED_MODULES = "--tf-exclude-downloaded-modules"


def option(argv: List[str], long: str, short: Optional[str] = None) -> Optional[str]:
    """The value of a flag in either spelling: ``--flag value`` or ``--flag=value``."""
    for index, token in enumerate(argv):
        name, equals, value = token.partition("=")
        if equals and name == long:
            return value
        if token in (long, short) and index + 1 < len(argv):
            return argv[index + 1]
    return None


def argv_shape(argv: List[str], directory: Path) -> List[str]:
    """An argv in a form two runs of one test can compare.

    The program is kept as its name: the spawn layer replaces it with the file it
    found on the child's PATH. A flag, a token that starts with ``-``, is kept as the
    text before its ``=``. Every other token is kept with ``directory``, the test's
    own temporary directory, written as ``<tmp>``, and with ``/`` as its separator.
    """
    spellings = {
        str(directory),
        directory.as_posix(),
        os.path.realpath(directory),
        Path(os.path.realpath(directory)).as_posix(),
    }
    program = os.path.splitext(os.path.basename(argv[0]))[0] if argv else ""
    shape = [program]
    for token in argv[1:]:
        if token.startswith("-"):
            shape.append(token.partition("=")[0])
            continue
        for spelling in sorted(spellings, key=len, reverse=True):
            token = token.replace(spelling, "<tmp>")
        shape.append(token.replace("\\", "/"))
    return shape


@dataclass
class Child:
    """One trivy process the spawn layer was about to start."""

    argv: List[str]
    #: Held as a ``NamesOnlyEnvironment``, so a failure shows its names only.
    env: Dict[str, str]

    def option(self, long: str, short: Optional[str] = None) -> Optional[str]:
        return option(self.argv, long, short)

    def count(self, flag: str) -> int:
        """How often ``flag`` is in the argv, in either spelling."""
        return sum(1 for token in self.argv if token.partition("=")[0] == flag)


class ChildRecorder:
    """The runner of a spawn, replaced: records each child and answers as trivy."""

    def __init__(self) -> None:
        self.children: List[Child] = []

    def __call__(self, args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
        argv = [str(part) for part in args]
        env = NamesOnlyEnvironment(kwargs.get("env") or {})
        self.children.append(Child(argv, env))
        report = option(argv, "--format", "-f")
        output = option(argv, "--output", "-o")
        if report in ("sarif", "json") and output:
            target = Path(output)
            target.parent.mkdir(parents=True, exist_ok=True)
            captured = CAPTURED / f"{STEM}.{report}"
            target.write_text(captured.read_text(encoding="utf-8"), encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def scans(self) -> List[Child]:
        """The children that write a report: the scan and its second, JSON run."""
        return [child for child in self.children if child.option("--format", "-f")]


def build_scanner(tmp_path: Path, *, fetch: bool) -> TrivyRepoScanner:
    """trivy-repo over ``tmp_path/repo``, with the operator's module fetch on or off.

    The run's config comes from no file in the scanned tree, so the operator's own
    setting is the one that counts.
    """
    context = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (context.source_dir / "tf").mkdir()
    (context.source_dir / "tf" / "main.tf").write_text(MODULE_SOURCES)
    record_provenance(context.config, in_tree=[])
    scanner = TrivyRepoScanner(
        context=context,
        config=TrivyRepoScannerConfig(
            options=TrivyRepoScannerConfigOptions(fetch_terraform_modules=fetch)
        ),
    )
    scanner.dependencies_satisfied = True
    return scanner


def run_scan(monkeypatch: Any, scanner: TrivyRepoScanner) -> List[Child]:
    """Scan the source tree; return the trivy children that wrote a report.

    A sandbox scope that is active when this is called plans each spawn, and the
    recorder stands in for ``_run_stoppable``, the runner of a sandboxed spawn.
    With no scope the recorder stands in for ``_run_plain``.
    """
    recorder = ChildRecorder()
    monkeypatch.setattr(trivy_base, "prepare_content_db", lambda *a, **k: None)
    monkeypatch.setattr(
        trivy_repo_scanner,
        "trivy_default_misconfig_scanners",
        lambda *args, **kwargs: list(FULL_DEFAULTS),
        raising=False,
    )
    monkeypatch.setattr(subprocess_utils, "_run_plain", recorder)
    monkeypatch.setattr(subprocess_utils, "_run_stoppable", recorder)
    monkeypatch.setattr(subprocess_utils, "_refuse_unresolved_on_windows", False)
    with patch.object(scanner, "_pre_scan", return_value=True):
        scanner.scan(target=scanner.context.source_dir, target_type="source")
    return recorder.scans()


def git_block(env: Mapping[str, str]) -> List[Tuple[str, str]]:
    """The ``GIT_CONFIG_COUNT`` block of an environment, in the order git applies it."""
    count = int(env.get("GIT_CONFIG_COUNT", "0"))
    return [
        (env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"])
        for index in range(count)
    ]


def missing_fetch_settings(env: Mapping[str, str]) -> List[str]:
    """The settings of the fetch that ``env`` does not carry, by name.

    git reads no system or global configuration and does not prompt, its credential
    helper and askpass program are empty, its ssh command uses no agent or key, and
    the cloud SDKs do not ask the instance metadata service for credentials.
    """
    expected = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "AWS_EC2_METADATA_DISABLED": "true",
    }
    missing = sorted(name for name, value in expected.items() if env.get(name) != value)
    effective = {key.lower(): value for key, value in git_block(env)}
    missing.extend(
        key for key in ("credential.helper", "core.askpass") if effective.get(key) != ""
    )
    if "-o IdentityAgent=none" not in env.get("GIT_SSH_COMMAND", ""):
        missing.append("GIT_SSH_COMMAND")
    return missing
