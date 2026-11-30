"""Kingfisher keeps a result in a file the repository committed under ASH's output.

Kingfisher is handed the whole target, so when ASH's output directory is inside it
(the default ``.ash/ash_output``) it reads ASH's own files, and the scanner drops the
results located under that directory after the scan. A repository can commit files to
the default output directory. A result in one of those is about the repository, so the
drop keeps it, and what git does not track there stays ASH's and is dropped.

The test builds a git checkout, stages one file under the output directory, and runs
the scanner's post-processing over a report with one result in each kind of file.
What the drop does where git cannot list the tracked files is pinned beside the
documentation sentence that says it, in the page-claim tests for the Kingfisher page.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_kingfisher_plugins.kingfisher_scanner import (
    KingfisherScanner,
    KingfisherScannerConfig,
    KingfisherScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.workspace.test_execution import _git

#: Every test here reads what git tracks.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

DEFAULT_OUTPUT = ".ash/ash_output"

#: A file outside ASH's output directory.
SOURCE = "creds.txt"
#: Committed to git under ASH's default output directory, in a directory ASH never
#: creates there.
COMMITTED = ".ash/ash_output/hidden/keys.txt"
#: A copy ASH wrote under a directory it creates there. Git does not track it.
ASH_WROTE = ".ash/ash_output/reports/copied.txt"


def _result(uri: str) -> Dict[str, Any]:
    return {
        "ruleId": "kingfisher.github.1",
        "message": {"text": "GitHub token"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }
        ],
    }


def _report(*uris: str) -> SarifReport:
    """A Kingfisher report with one result in each named file."""
    return SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": "kingfisher", "semanticVersion": "2.19.1"}
                    },
                    "results": [_result(uri) for uri in uris],
                }
            ],
        }
    )


def _tree(root: Path) -> Path:
    """``repo/``: a git checkout holding a file, a committed file and a copy ASH wrote.

    The file outside the output directory and the committed file are staged. The copy
    ASH wrote is not.
    """
    source = root / "repo"
    for relative in (SOURCE, COMMITTED, ASH_WROTE):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("nothing to see\n", encoding="utf-8")
    assert _git(source, "init", "-q").returncode == 0
    added = _git(source, "add", "--", SOURCE, COMMITTED)
    assert added.returncode == 0, added.stderr
    return source


def _scanner(source: Path) -> KingfisherScanner:
    """A scanner whose output directory is the default one, inside the tree."""
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig())
    output = source / DEFAULT_OUTPUT
    return KingfisherScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=KingfisherScannerConfig(
            enabled=True, options=KingfisherScannerConfigOptions()
        ),
    )


def _uris(report: SarifReport) -> List[str]:
    """The file each result is located in, in the report's order."""
    return [
        result.locations[0].physicalLocation.root.artifactLocation.uri
        for result in report.get_all_results()
    ]


def test_a_result_in_a_file_committed_under_the_output_dir_is_kept(tmp_path):
    source = _tree(tmp_path)
    report = _report(SOURCE, COMMITTED, ASH_WROTE)

    processed = _scanner(source)._post_process_sarif(report, [], source)

    assert _uris(processed) == [SOURCE, COMMITTED]
