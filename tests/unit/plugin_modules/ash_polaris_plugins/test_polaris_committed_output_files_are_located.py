"""Polaris finds an object in a file committed under ASH's output directory.

Polaris's report has no file name and no line, so ASH finds each object by reading the
YAML under the scanned tree (``PolarisScanner._index_target``) and drops a check failure
whose object no file defines. The default output directory, ``.ash/ash_output``, is a
fixed path inside the tree, and a repository can commit files to it. The index left out
the run's whole output directory (``ScannerPluginBase._output_dir_inside``), so a
Deployment defined in a manifest committed under ``.ash/ash_output/hidden/`` had no
location, and every failure Polaris reported on it was dropped. The index now skips what
``_ash_output_dirs_inside`` names alone: the output directory whole when git lists no
committed file under it, and ASH's own directories in it otherwise.

Two tests fail when the index leaves out the run's whole output directory:

- ``test_a_file_committed_under_the_output_dir_is_an_indexed_location``
- ``test_a_finding_on_an_object_a_committed_file_defines_is_kept``

The third passes either way: with nothing committed there, the output directory is
skipped whole and nothing under it is a location.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_polaris_plugins import (
    polaris_scanner as ps,
)
from automated_security_helper.plugin_modules.ash_polaris_plugins.polaris_scanner import (
    PolarisScanner,
    PolarisScannerConfig,
    PolarisScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.unit.workspace.test_execution import _git

#: Every test here runs git.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

DEFAULT_OUTPUT = ".ash/ash_output"

#: Committed to git under ASH's default output directory, in a directory ASH never
#: creates there.
COMMITTED = ".ash/ash_output/hidden/deploy.yaml"
#: A copy ASH wrote under a directory it creates there: in no index.
ASH_WROTE = ".ash/ash_output/converted/copy.yaml"

#: The Deployment ``web``; ``metadata.name`` is on line 4.
COMMITTED_YAML = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: demo
spec:
  replicas: 1
"""
#: The Deployment ``generated``, which only ASH's copy defines.
ASH_WROTE_YAML = COMMITTED_YAML.replace("name: web", "name: generated")


def _entry(name: str) -> Dict[str, Any]:
    """One audited object with one failed check, as Polaris writes it."""
    return {
        "Name": name,
        "Namespace": "demo",
        "Kind": "Deployment",
        "Results": {
            "deploymentMissingReplicas": {
                "ID": "deploymentMissingReplicas",
                "Message": "Only one replica is scheduled",
                "Details": None,
                "Success": False,
                "Severity": "warning",
                "Category": "Reliability",
                "Mutations": None,
            }
        },
        "CreatedTime": "0001-01-01T00:00:00Z",
    }


REPORT: Dict[str, Any] = {
    "PolarisOutputVersion": "1.0",
    "AuditTime": "2026-11-19T15:44:52Z",
    "SourceType": "Path",
    "SourceName": ".",
    "DisplayName": ".",
    "ClusterInfo": {
        "Version": "unknown",
        "Nodes": 0,
        "Pods": 0,
        "Namespaces": 0,
        "Controllers": 2,
    },
    "Results": [_entry("web"), _entry("generated")],
    "Score": 40,
}


@pytest.fixture(autouse=True)
def on_path(monkeypatch):
    monkeypatch.setattr(ps, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _tree(root: Path, *, commit_output: bool = True) -> Path:
    """``repo/``, a git checkout holding both files under the output directory.

    With *commit_output* the manifest is staged. The copy ASH wrote never is.
    """
    source = root / "repo"
    for relative, text in ((COMMITTED, COMMITTED_YAML), (ASH_WROTE, ASH_WROTE_YAML)):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert _git(source, "init", "-q").returncode == 0
    if commit_output:
        added = _git(source, "add", "--", COMMITTED)
        assert added.returncode == 0, added.stderr
    return source


def _scanner(source: Path, output: Path) -> PolarisScanner:
    return PolarisScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=PolarisScannerConfig(
            enabled=True, options=PolarisScannerConfigOptions()
        ),
    )


def _scan(scanner: PolarisScanner, monkeypatch) -> SarifReport:
    """The scan with the subprocess replaced by one that writes ``REPORT``."""

    def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
        written = next(a for a in command if a.startswith("--output-file="))
        path = Path(written.split("=", 1)[1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(REPORT), encoding="utf-8")
        scanner.exit_code = 0
        return {"returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _findings(report: SarifReport) -> List[tuple]:
    """(ruleId, uri, line) of every result, in order."""
    found = []
    for result in report.get_all_results():
        location = result.locations[0].physicalLocation.root
        found.append(
            (result.ruleId, location.artifactLocation.uri, location.region.startLine)
        )
    return found


def test_a_file_committed_under_the_output_dir_is_an_indexed_location(tmp_path):
    source = _tree(tmp_path)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    index = scanner._index_target(source)

    assert index.get(("Deployment", "web")) == [("demo", COMMITTED, 4)], index
    # The control: the copy ASH wrote under one of its own directories is not one.
    assert ("Deployment", "generated") not in index, index


def test_a_finding_on_an_object_a_committed_file_defines_is_kept(tmp_path, monkeypatch):
    """The object only the committed manifest defines is located there, and the one
    only ASH's copy defines is still dropped as no file's."""
    source = _tree(tmp_path)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    report = _scan(scanner, monkeypatch)

    assert _findings(report) == [("deploymentMissingReplicas", COMMITTED, 4)]


def test_without_a_committed_file_nothing_under_the_output_dir_is_a_location(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path, commit_output=False)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    assert scanner._index_target(source) == {}
    assert _findings(_scan(scanner, monkeypatch)) == []
