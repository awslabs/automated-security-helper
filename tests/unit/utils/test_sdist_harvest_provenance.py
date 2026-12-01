# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Provenance stamping of harvested SBOM components (A7 row 5).

Every component whose syft location falls under a
``sdist-locks/<package>/<version>/`` directory carries three CycloneDX
properties read from that directory's harvest manifest, so each harvested
component is auditable back to the sdist that produced it; components located
anywhere else are untouched. The merge dedups a component reported by both the
source pass and the harvest by purl, whatever their bom-refs are, so a harvested
crate appears exactly once.

The manifest names the sdist's digest with its algorithm (``sha256:<hex>``), the way
``uv.lock`` spells it, so a secret scan of the output directory the harvest writes
into does not report the digest as a high-entropy string. The property stamped onto a
component carries the bare digest, and a manifest written before that spelling, which
holds the bare digest, is read the same way.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from automated_security_helper.utils.sbom_merge import merge_cyclonedx_reports
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    PROPERTY_PARENT_PURL,
    PROPERTY_SDIST_SHA256,
    PROPERTY_SOURCE_URL,
    HarvestManifest,
    harvest_manifests_under,
    stamp_harvested_components,
)

pytestmark = pytest.mark.unit

SDIST_SHA256 = "a" * 64
SDIST_URL = "https://files.test.invalid/fixturepkg-0.1.0.tar.gz"


def _manifest_directory(target: Path) -> Path:
    directory = target.joinpath(
        "sdist-lock-harvester", HARVEST_DIR_NAME, "fixturepkg", "0.1.0"
    )
    directory.mkdir(parents=True)
    directory.joinpath("Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    return directory


def _write_manifest(target: Path, recorded_digest: str = SDIST_SHA256) -> None:
    """A manifest in the harvest layout, holding ``recorded_digest`` as its digest."""
    _manifest_directory(target).joinpath(HARVEST_MANIFEST_NAME).write_text(
        json.dumps(
            {
                "package": "fixturepkg",
                "version": "0.1.0",
                "parent_purl": "pkg:pypi/fixturepkg@0.1.0",
                "sdist_url": SDIST_URL,
                "sdist_sha256": recorded_digest,
                "lockfiles": ["Cargo.lock"],
            }
        ),
        encoding="utf-8",
    )


def _manifest(digest: str = SDIST_SHA256) -> HarvestManifest:
    return HarvestManifest(
        package="fixturepkg",
        version="0.1.0",
        parent_purl="pkg:pypi/fixturepkg@0.1.0",
        sdist_url=SDIST_URL,
        sdist_sha256=digest,
        lockfiles=["Cargo.lock"],
    )


#: syft's cargo bom-ref: the purl and a package-id hash that differs between runs.
CRATE_PURL = "pkg:cargo/fixturecrate@0.1.0"


def _report(
    location: str, crate_ref: str = f"{CRATE_PURL}?package-id=bbbb"
) -> CycloneDXReport:
    return CycloneDXReport.model_validate(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": crate_ref,
                    "name": "fixturecrate",
                    "version": "0.1.0",
                    "purl": "pkg:cargo/fixturecrate@0.1.0",
                    "properties": [
                        {"name": "syft:package:language", "value": "rust"},
                        {"name": "syft:location:0:path", "value": location},
                    ],
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:pypi/requests@2.32.0",
                    "name": "requests",
                    "version": "2.32.0",
                    "purl": "pkg:pypi/requests@2.32.0",
                    "properties": [
                        {"name": "syft:location:0:path", "value": "/requirements.txt"}
                    ],
                },
            ],
        }
    )


def _properties_of(report: CycloneDXReport, name: str) -> dict[str, str]:
    (component,) = [c for c in report.components or [] if c.name == name]
    return {p.name: p.value for p in component.properties or []}


def test_components_under_a_harvest_dir_gain_the_three_properties(
    tmp_path: Path,
) -> None:
    _write_manifest(tmp_path)
    report = _report(
        f"/work/sdist-lock-harvester/{HARVEST_DIR_NAME}/fixturepkg/0.1.0/Cargo.lock"
    )

    stamped = stamp_harvested_components(report, tmp_path)

    assert stamped == 1
    properties = _properties_of(report, "fixturecrate")
    assert properties[PROPERTY_SDIST_SHA256] == SDIST_SHA256
    assert properties[PROPERTY_PARENT_PURL] == "pkg:pypi/fixturepkg@0.1.0"
    assert properties[PROPERTY_SOURCE_URL] == SDIST_URL


def test_components_outside_a_harvest_dir_are_untouched(tmp_path: Path) -> None:
    _write_manifest(tmp_path)
    report = _report(
        f"/work/sdist-lock-harvester/{HARVEST_DIR_NAME}/fixturepkg/0.1.0/Cargo.lock"
    )

    stamp_harvested_components(report, tmp_path)

    properties = _properties_of(report, "requests")
    assert PROPERTY_SDIST_SHA256 not in properties
    assert PROPERTY_PARENT_PURL not in properties


def test_stamping_is_idempotent(tmp_path: Path) -> None:
    _write_manifest(tmp_path)
    report = _report(
        f"/work/sdist-lock-harvester/{HARVEST_DIR_NAME}/fixturepkg/0.1.0/Cargo.lock"
    )

    assert stamp_harvested_components(report, tmp_path) == 1
    assert stamp_harvested_components(report, tmp_path) == 0
    properties = [
        p.name
        for c in report.components or []
        if c.name == "fixturecrate"
        for p in c.properties or []
    ]
    assert properties.count(PROPERTY_SDIST_SHA256) == 1


def test_a_location_under_no_manifest_is_not_stamped(tmp_path: Path) -> None:
    """A path that looks harvested but has no manifest gets no invented provenance."""
    _write_manifest(tmp_path)
    report = _report(f"/work/other/{HARVEST_DIR_NAME}/otherpkg/9.9.9/Cargo.lock")

    assert stamp_harvested_components(report, tmp_path) == 0


def test_merged_sbom_carries_a_harvested_component_exactly_once(
    tmp_path: Path,
) -> None:
    """The source pass and the harvest pass name one crate under bom-refs that
    differ in syft's package-id suffix, as syft writes them; the merge folds the
    harvested one onto the one already listed."""
    _write_manifest(tmp_path)
    harvested = _report(
        f"/work/sdist-lock-harvester/{HARVEST_DIR_NAME}/fixturepkg/0.1.0/Cargo.lock",
        f"{CRATE_PURL}?package-id=bbbb",
    )
    stamp_harvested_components(harvested, tmp_path)
    source_pass = _report("/some/source/Cargo.lock", f"{CRATE_PURL}?package-id=aaaa")

    merged = merge_cyclonedx_reports(source_pass, harvested)

    crates = [c for c in merged.components or [] if c.purl == CRATE_PURL]
    assert len(crates) == 1
    assert crates[0].bom_ref.root == f"{CRATE_PURL}?package-id=aaaa"


def test_suppression_glob_matches_the_harvest_layout() -> None:
    """The ``.ash.yaml`` rustls entries glob over the harvest layout; this
    pins that the glob and the materialized path shape agree, so a polars bump
    (a new version segment) keeps matching (A6, carried limit 4)."""
    from automated_security_helper.utils.suppression_matcher import ignore_path_matches

    layout = (
        "converted/sdist-lock-harvester/"
        f"{HARVEST_DIR_NAME}/polars-runtime-32/1.44.2/Cargo.lock"
    )
    glob = f"**/{HARVEST_DIR_NAME}/polars-runtime-32/*/Cargo.lock"
    assert ignore_path_matches(layout, glob)
    assert not ignore_path_matches(f"{HARVEST_DIR_NAME}/otherpkg/1.0/Cargo.lock", glob)


# The digest field of the manifest.

#: The shape detect-secrets' hex detector reports: a quoted string of hex digits only.
BARE_HEX = re.compile(r"[0-9a-fA-F]{16,}")


def _a_digest() -> str:
    # Computed, so this file holds no literal run of hex digits for a scan to report.
    return hashlib.sha256(b"fixturepkg-0.1.0").hexdigest()


def test_the_manifest_names_its_digest_with_the_algorithm() -> None:
    digest = _a_digest()

    written = json.loads(_manifest(digest).to_json())

    assert written["sdist_sha256"] == f"sha256:{digest}"


def test_no_value_the_manifest_writes_is_a_bare_run_of_hex_digits() -> None:
    digest = _a_digest()
    # Control: the digest on its own is the shape the check looks for.
    assert BARE_HEX.fullmatch(digest)

    written = json.loads(_manifest(digest).to_json())

    bare = [
        key
        for key, value in written.items()
        if isinstance(value, str) and BARE_HEX.fullmatch(value)
    ]
    assert bare == []


def test_a_component_gets_the_bare_digest_of_a_manifest_that_names_the_algorithm(
    tmp_path: Path,
) -> None:
    _write_manifest(tmp_path, f"sha256:{SDIST_SHA256}")
    report = _report(
        f"/work/sdist-lock-harvester/{HARVEST_DIR_NAME}/fixturepkg/0.1.0/Cargo.lock"
    )

    assert stamp_harvested_components(report, tmp_path) == 1

    properties = _properties_of(report, "fixturecrate")
    assert properties[PROPERTY_SDIST_SHA256] == SDIST_SHA256


def test_a_manifest_written_with_a_bare_digest_is_read_as_before(
    tmp_path: Path,
) -> None:
    _write_manifest(tmp_path, SDIST_SHA256)

    manifests = harvest_manifests_under(tmp_path)

    assert manifests[("fixturepkg", "0.1.0")].sdist_sha256 == SDIST_SHA256


def test_the_manifest_the_harvester_writes_reads_back_as_the_digest_it_was_given(
    tmp_path: Path,
) -> None:
    digest = _a_digest()
    _manifest_directory(tmp_path).joinpath(HARVEST_MANIFEST_NAME).write_text(
        _manifest(digest).to_json() + "\n", encoding="utf-8"
    )

    manifests = harvest_manifests_under(tmp_path)

    assert manifests[("fixturepkg", "0.1.0")].sdist_sha256 == digest
