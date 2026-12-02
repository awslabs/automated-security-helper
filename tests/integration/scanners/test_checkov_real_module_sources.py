# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Real checkov reads a module directory above the scanned directory.

ASH refuses to run checkov on a target whose Terraform module source leaves the
repository (``utils/terraform_module_sources.py``), and it keeps a source inside
the repository, such as a monorepo's shared module directory above the scanned
directory. This runs the checkov ASH uses on that kept source. It pins the premise
of the refusal: checkov follows a module source out of the directory it was
pointed at and reports what it finds there. A checkov release that stops doing so
fails here, and so does a refusal that fires on a source inside the checkout.
"""

import os
import shutil
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
    CheckovScannerConfigOptions,
)
from tests.utils.helpers import mark_git_checkout

PluginContext.model_rebuild()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.name == "nt", reason="POSIX paths"),
    pytest.mark.skipif(
        shutil.which("checkov") is None, reason="checkov is not installed"
    ),
]

# Fails CKV_AWS_20 (public-read ACL).
_INSECURE_BUCKET = """
resource "aws_s3_bucket" "b" {
  bucket = "example"
  acl    = "public-read"
}
"""


def _scanner(source: Path, output: Path) -> CheckovScanner:
    return CheckovScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=AshConfig(),
        ),
        config=CheckovScannerConfig(
            options=CheckovScannerConfigOptions(frameworks=["terraform"])
        ),
    )


def _rule_ids(document) -> set:
    return {r["ruleId"] for run in document["runs"] for r in run.get("results", [])}


def test_a_shared_module_above_the_scanned_directory_is_scanned(tmp_path):
    repo = tmp_path / "repo"
    module = repo / "modules" / "bucket"
    app = repo / "app"
    module.mkdir(parents=True)
    app.mkdir()
    mark_git_checkout(repo)
    (module / "main.tf").write_text(_INSECURE_BUCKET, encoding="utf-8")
    (app / "main.tf").write_text(
        'module "b" {\n  source = "../modules/bucket"\n}\n', encoding="utf-8"
    )

    scanner = _scanner(app, tmp_path / "out")
    scanner.scan(target=app, target_type="source")

    results = scanner.results_dir / "source" / "results_sarif.sarif"
    assert "CKV_AWS_20" in _rule_ids(scanner._read_results_file(results))
