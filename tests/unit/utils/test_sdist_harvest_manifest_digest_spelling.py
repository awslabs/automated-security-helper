"""The harvest manifest writes its sdist digest the way uv.lock does.

``HarvestManifest.to_json`` wrote the digest as bare hex, ``"sdist_sha256": "<hex>"``.
detect-secrets' hex detector reads a quoted string made entirely of hex digits, so
each manifest the harvester wrote was one finding of a scan of this repository, and
the configuration carried an entry for every manifest and every output directory to
excuse it. A suppression names a line, and the line moves with the serializer.

uv.lock spells the same digest ``sha256:<hex>``. The manifest now writes that
spelling, which is not a string of hex digits, and the reader strips the prefix when
it reads, so the field stays bare hex for every consumer. A manifest an older version
wrote, with bare hex, still reads.

The detector is measured here and not assumed. A control line in the old spelling is
reported by the plugin, run as the default scan runs it, and the line ``to_json``
writes is not. The digest is computed at run time, so this file holds no hex literal
for a scan of this repository to report.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    HarvestManifest,
    harvest_manifests_under,
)

pytestmark = pytest.mark.unit

#: Made at run time: a literal digest in this file would be a finding too.
DIGEST = hashlib.sha256(b"harvest manifest digest spelling").hexdigest()


def _manifest() -> HarvestManifest:
    return HarvestManifest(
        package="example",
        version="1.0.0",
        parent_purl="pkg:pypi/example@1.0.0",
        sdist_url="https://files.example.invalid/example-1.0.0.tar.gz",
        sdist_sha256=DIGEST,
        lockfiles=["Cargo.lock"],
    )


def _hex_findings(lines: list[str]) -> list[int]:
    """The 1-based numbers of the lines detect-secrets' hex detector reports.

    The plugin runs on each line as the default scan runs it, at its own limit. The
    scan's filters come after the plugin and are not applied here: the question is
    whether the detector reads the line at all.
    """
    from detect_secrets.plugins.high_entropy_strings import HexHighEntropyString

    plugin = HexHighEntropyString()
    return [
        number
        for number, line in enumerate(lines, start=1)
        if plugin.analyze_line(
            filename=HARVEST_MANIFEST_NAME, line=line, line_number=number
        )
    ]


def _write_manifest(target: Path, text: str) -> None:
    directory = target.joinpath(
        "sdist-lock-harvester", HARVEST_DIR_NAME, "example", "1.0.0"
    )
    directory.mkdir(parents=True)
    directory.joinpath(HARVEST_MANIFEST_NAME).write_text(text, encoding="utf-8")


def test_the_hex_detector_reports_a_digest_in_the_old_spelling():
    """The control: the detector reads the spelling the manifest used to have.

    Without it, a line the detector passes proves nothing about the manifest: the
    plugin might not be reading anything at all.
    """
    line = f'  "sdist_sha256": "{DIGEST}",'

    assert _hex_findings([line]) == [1]


def test_the_manifest_writes_the_digest_in_the_locks_own_spelling():
    """The digest line carries the ``sha256:`` prefix uv.lock gives the same digest."""
    lines = _manifest().to_json().splitlines()

    digest_lines = [line for line in lines if '"sdist_sha256"' in line]

    assert digest_lines == [f'  "sdist_sha256": "sha256:{DIGEST}",']


def test_the_hex_detector_reports_nothing_in_the_manifest():
    """No line of the manifest as ``to_json`` writes it is a hex finding.

    So the repository needs no suppression for a manifest, and none can go stale
    when a key is added above the digest.
    """
    lines = _manifest().to_json().splitlines()

    assert _hex_findings(lines) == []


def test_a_manifest_in_the_locks_spelling_reads_back_as_bare_hex(tmp_path):
    """What ``to_json`` writes reads back as the digest, with no prefix."""
    _write_manifest(tmp_path, _manifest().to_json())

    manifests = harvest_manifests_under(tmp_path)

    assert manifests[("example", "1.0.0")].sdist_sha256 == DIGEST


def test_a_manifest_that_carries_the_prefix_reads_back_as_bare_hex(tmp_path):
    """The reader strips the prefix, so every consumer of the field sees bare hex."""
    document = json.loads(_manifest().to_json())
    document["sdist_sha256"] = f"sha256:{DIGEST}"
    _write_manifest(tmp_path, json.dumps(document, indent=2))

    manifests = harvest_manifests_under(tmp_path)

    assert manifests[("example", "1.0.0")].sdist_sha256 == DIGEST


def test_a_manifest_an_older_version_wrote_still_reads(tmp_path):
    """A manifest written with bare hex, as before, reads as the same digest."""
    document = json.loads(_manifest().to_json())
    document["sdist_sha256"] = DIGEST
    _write_manifest(tmp_path, json.dumps(document, indent=2))

    manifests = harvest_manifests_under(tmp_path)

    assert manifests[("example", "1.0.0")].sdist_sha256 == DIGEST
