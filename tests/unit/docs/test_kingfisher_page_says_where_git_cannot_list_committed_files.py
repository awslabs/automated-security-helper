"""The Kingfisher page says what is dropped where git cannot list the committed files.

kingfisher-plugin.md (What is scanned) says ASH drops every result under its own output
directory, except for a file the repository committed there. Which files those are comes
from git. Where git cannot list the files it tracks, because the scan is outside a git
checkout or git could not read the repository, no file counts as committed and every
result under the directory goes. The test pins both sentences, then runs the scanner's
post-processing over a tree that is no checkout.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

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
from tests.unit.docs.test_page_claims import KINGFISHER_PLUGIN, assert_on_page

#: The tree built here is no git checkout, and none is above it.
pytestmark = [
    pytest.mark.unit,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

#: Inside ASH's default output directory, in a directory ASH never creates there. In a
#: checkout where git tracked it, a result here would be kept.
UNLISTED = ".ash/ash_output/hidden/keys.txt"


def _result(uri: str) -> dict:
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


def _uris(report: SarifReport) -> List[str]:
    """The file each result is located in, in the report's order."""
    return [
        result.locations[0].physicalLocation.root.artifactLocation.uri
        for result in report.get_all_results()
    ]


def test_the_page_says_every_result_under_the_output_dir_goes_where_git_cannot_answer(
    tmp_path: Path,
) -> None:
    assert_on_page(
        KINGFISHER_PLUGIN,
        "ASH drops every result under it, except for a file the repository committed "
        "there.",
    )
    assert_on_page(
        KINGFISHER_PLUGIN,
        "Where git cannot list the files it tracks, because the scan is outside a git "
        "checkout or git could not read the repository, ASH reads the directory as "
        "holding no committed file and drops every result under it.",
    )

    source = tmp_path / "tree"
    output = source / ".ash" / "ash_output"
    for relative in ("creds.txt", UNLISTED):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("nothing to see\n", encoding="utf-8")
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig())
    scanner = KingfisherScanner(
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
    report = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": "kingfisher", "semanticVersion": "2.19.1"}
                    },
                    "results": [_result("creds.txt"), _result(UNLISTED)],
                }
            ],
        }
    )

    processed = scanner._post_process_sarif(report, [], source)

    assert _uris(processed) == ["creds.txt"]
