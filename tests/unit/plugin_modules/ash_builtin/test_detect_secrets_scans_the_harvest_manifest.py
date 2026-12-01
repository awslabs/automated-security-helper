"""detect-secrets reports nothing in the manifest the sdist harvester writes.

The harvester writes ``harvest-manifest.json`` beside each lockfile it extracts, into
the output directory, and ASH's own scan of its repository reads that directory. The
manifest used to hold the sdist's sha256 digest as a bare quoted string of hex digits,
which detect-secrets' hex detector reports as a high-entropy string, so every harvested
package needed its own suppression. The digest is written with its algorithm now
(``sha256:<hex>``, as ``uv.lock`` spells it), which the detector does not match.

These tests run the real detector (``DetectSecretsScanner`` over a converted target) on
the manifest the product writes. The control is the same manifest with a bare digest:
it shows that the scan finds a digest where one is written that way.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
)
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    HarvestManifest,
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("no_tool_probes")]


@pytest.fixture
def scanner(tmp_path):
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    return DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())


def _digest() -> str:
    # Computed, so this file holds no literal run of hex digits for a scan to report.
    return hashlib.sha256(b"fixturepkg-0.1.0").hexdigest()


def _manifest_text() -> str:
    return HarvestManifest(
        package="fixturepkg",
        version="0.1.0",
        parent_purl="pkg:pypi/fixturepkg@0.1.0",
        sdist_url="https://files.test.invalid/fixturepkg-0.1.0.tar.gz",
        sdist_sha256=_digest(),
        lockfiles=["Cargo.lock"],
    ).to_json()


def _write_manifest(work_dir: Path, text: str) -> Path:
    path = work_dir.joinpath(
        "sdist-lock-harvester",
        HARVEST_DIR_NAME,
        "fixturepkg",
        "0.1.0",
        HARVEST_MANIFEST_NAME,
    )
    path.parent.mkdir(parents=True)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def test_a_scan_reports_nothing_in_the_manifest_the_harvester_writes(scanner):
    _write_manifest(scanner.context.work_dir, _manifest_text())

    report = scanner.scan(target=scanner.context.work_dir, target_type="converted")

    assert report.runs[0].results == []


def test_a_scan_reports_the_digest_of_a_manifest_that_writes_it_bare(scanner):
    # The control: the manifest as the harvester wrote it before, with the same keys
    # in the same order, so the digest is on the same line.
    bare = json.dumps(
        {**json.loads(_manifest_text()), "sdist_sha256": _digest()}, indent=2
    )
    path = _write_manifest(scanner.context.work_dir, bare)
    assert '"sdist_sha256"' in path.read_text(encoding="utf-8").splitlines()[5]

    report = scanner.scan(target=scanner.context.work_dir, target_type="converted")

    results = report.runs[0].results
    assert [result.ruleId for result in results] == ["SECRET-HEX-HIGH-ENTROPY-STRING"]
    region = results[0].locations[0].physicalLocation.root.region
    assert region.startLine == 6
