"""gosec keeps a finding in a file committed under ASH's output directory.

The default output directory, ``.ash/ash_output``, is a fixed path inside the scanned
tree, and a repository can commit files to it. gosec carried its own copy of the drop
of results under the output directory, and the copy removed every result there, so a
finding in a Go file committed under ``.ash/ash_output/hidden/`` never reached the
report. The drop every other scanner shares keeps such a result
(``ScannerPluginBase._drop_results_under_output_dir``), and gosec now takes that one.

gosec exits 1 both when it finds issues and when it hit a processing error, so a run
that exits 1 with no result is no clean scan. The check for that read the report as
gosec wrote it, before the drop, so a run whose only results were files ASH wrote came
out of the drop empty with exit 1 and read as clean. The check now reads what is left
after the drop.

These tests run the scan with the subprocess replaced by one that writes a report, so
no gosec binary and no Go toolchain is needed.

Three tests fail with the former drop and the former check:

- ``test_a_finding_in_a_file_committed_under_the_output_dir_is_kept``
- ``test_exit_one_with_only_files_ash_wrote_is_not_a_clean_scan``
- ``test_exit_one_with_only_a_committed_file_is_a_finding_and_not_an_error``

The others pass with either. They pin what must not weaken: a result in a file ASH
wrote under the output directory is still dropped, a run that exits 0 stays clean, and
outside a git checkout, where nothing counts as committed, everything under the output
directory is still ASH's.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_gosec_plugins import (
    gosec_scanner as gs,
)
from automated_security_helper.plugin_modules.ash_gosec_plugins.gosec_scanner import (
    GosecScanner,
    GosecScannerConfig,
    GosecScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.unit.workspace.test_execution import _git

#: Every test here reads what git tracks.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

DEFAULT_OUTPUT = ".ash/ash_output"

#: A Go file outside ASH's output directory.
SOURCE = "main.go"
#: Committed to git under ASH's default output directory, in a directory ASH never
#: creates there.
COMMITTED = ".ash/ash_output/hidden/app.go"
#: A copy ASH wrote under a directory it creates there. Git does not track it.
ASH_WROTE = ".ash/ash_output/reports/copied.go"

GO_FILE = "package main\n\nfunc main() {}\n"

RULE: Dict[str, Any] = {
    "id": "G104",
    "name": "G104",
    "shortDescription": {"text": "Errors unhandled"},
    "properties": {"tags": ["security", "LOW"], "precision": "high"},
}


@pytest.fixture(autouse=True)
def on_path(monkeypatch):
    monkeypatch.setattr(gs, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _result(uri: str) -> Dict[str, Any]:
    return {
        "ruleId": "G104",
        "ruleIndex": 0,
        "level": "warning",
        "message": {"text": "Errors unhandled"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": 3,
                        "endLine": 3,
                        "startColumn": 1,
                        "endColumn": 10,
                        "snippet": {"text": "code"},
                    },
                }
            }
        ],
    }


def _sarif(*uris: str) -> str:
    """A gosec report with one result in each named file."""
    return json.dumps(
        {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0-rtm.5.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "gosec",
                            "version": "v2.30.0",
                            "semanticVersion": "2.30.0",
                            "informationUri": "https://github.com/securego/gosec/",
                            "rules": [RULE],
                        }
                    },
                    "results": [_result(uri) for uri in uris],
                }
            ],
        }
    )


def _tree(root: Path, *, checkout: bool = True) -> Path:
    """``repo/``: a Go module, a file committed under the output directory, a copy.

    With *checkout* the tree is a git checkout in which ``go.mod``, ``main.go`` and
    the committed file are staged. The copy ASH wrote is not.
    """
    source = root / "repo"
    source.mkdir(parents=True, exist_ok=True)
    (source / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n")
    for relative in (SOURCE, COMMITTED, ASH_WROTE):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GO_FILE, encoding="utf-8")
    if checkout:
        assert _git(source, "init", "-q").returncode == 0
        added = _git(source, "add", "--", "go.mod", SOURCE, COMMITTED)
        assert added.returncode == 0, added.stderr
    return source


def _scanner(source: Path) -> GosecScanner:
    """A scanner whose output directory is the default one, inside the tree."""
    output = source / DEFAULT_OUTPUT
    return GosecScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GosecScannerConfig(enabled=True, options=GosecScannerConfigOptions()),
    )


def _scan(
    scanner: GosecScanner, monkeypatch, sarif_text: str, exit_code: int
) -> SarifReport:
    """The scan with the subprocess replaced by one that writes ``sarif_text``."""

    def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
        written = next(a for a in command if a.startswith("-out="))
        path = Path(written.split("=", 1)[1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(sarif_text, encoding="utf-8")
        scanner.exit_code = exit_code
        return {"returncode": exit_code, "stdout": "", "stderr": ""}

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _uris(report: SarifReport) -> List[str]:
    """The file each result is located in, in the report's order."""
    return [
        result.locations[0].physicalLocation.root.artifactLocation.uri
        for result in report.get_all_results()
    ]


def test_a_finding_in_a_file_committed_under_the_output_dir_is_kept(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)
    sarif = _sarif(SOURCE, COMMITTED, ASH_WROTE)

    report = _scan(_scanner(source), monkeypatch, sarif, exit_code=1)

    assert _uris(report) == [SOURCE, COMMITTED]


def test_a_finding_in_a_file_ash_wrote_under_the_output_dir_is_dropped(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)

    report = _scan(
        _scanner(source), monkeypatch, _sarif(SOURCE, ASH_WROTE), exit_code=1
    )

    assert _uris(report) == [SOURCE]


def test_exit_one_with_only_files_ash_wrote_is_not_a_clean_scan(tmp_path, monkeypatch):
    """gosec exits 1 for a processing error too. With nothing left after the drop,
    the run has shown no finding in the tree, so it is refused as it is when the
    report holds no result at all."""
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source), monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    assert "not treated as clean" in str(raised.value), raised.value


def test_exit_one_with_only_a_committed_file_is_a_finding_and_not_an_error(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)

    report = _scan(_scanner(source), monkeypatch, _sarif(COMMITTED), exit_code=1)

    assert _uris(report) == [COMMITTED]


def test_exit_zero_with_only_files_ash_wrote_is_clean(tmp_path, monkeypatch):
    source = _tree(tmp_path)

    report = _scan(_scanner(source), monkeypatch, _sarif(ASH_WROTE), exit_code=0)

    assert _uris(report) == []


def test_outside_a_git_checkout_everything_under_the_output_dir_is_dropped(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path, checkout=False)
    sarif = _sarif(SOURCE, COMMITTED, ASH_WROTE)

    report = _scan(_scanner(source), monkeypatch, sarif, exit_code=1)

    assert _uris(report) == [SOURCE]
