# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A finding of an image scan keeps the package grype names in its message.

grype writes the package of a finding in the finding's message, and ASH reads the name
and the version from there, because the rule's own fields are per rule and not per
result. For a directory the message reads "... package: <name>, version <version> was
found at: <path>". For an image grype adds the image it scanned: "... was found in image
<reference> at: <path>". The reader once matched only the first form, so a finding of an
image scan kept its report and lost the one thing that said which package copy it was
about: no package name, no version, and with them no fix state and no package-scoped
suppression.

The case takes grype's captured report, whose messages are the directory form, and says
each of them the image way. Reading either must name the same package for every finding.
The scan this exercises is the scanner's own post-processing of a report it has read.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
    GrypeScanner,
    GrypeScannerConfig,
    GrypeScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.unit.data_loss.scanner_outputs.formats import TEST_DATA, _context

pytestmark = pytest.mark.unit

_CAPTURE = (
    TEST_DATA / "scanners" / "grype" / "captured" / "grype-0.122.1-from-syft-sbom.sarif"
)

#: How an image can be named to grype, each as the user typed it.
_IMAGES = [
    "alpine:3.19",
    "docker.io/library/alpine:3.19",
    "registry.example.com:5000/team/app:1.0",
    "alpine@sha256:" + "0" * 64,
    "docker-archive:/tmp/an image/app.tar",
]


def _scanner(work: Path) -> GrypeScanner:
    return GrypeScanner(
        context=_context(work),
        config=GrypeScannerConfig(
            enabled=True, options=GrypeScannerConfigOptions(offline=True)
        ),
    )


def _read(scanner: GrypeScanner, document: dict[str, Any]) -> SarifReport:
    report = SarifReport.model_validate(copy.deepcopy(document))
    return scanner._post_process_sarif(report, [], scanner.context.source_dir)


def _packages(report: SarifReport) -> list[tuple[Any, Any, Any]]:
    """The package each result is about and whether a fix is known, in order."""
    found = []
    for result in report.runs[0].results:
        bag = (
            result.properties.model_dump(exclude_none=True) if result.properties else {}
        )
        found.append(
            (
                bag.get("package_name"),
                bag.get("package_version"),
                bag.get("fix_available"),
            )
        )
    return found


def _as_an_image_scan(document: dict[str, Any], image: str) -> dict[str, Any]:
    imaged = copy.deepcopy(document)
    for result in imaged["runs"][0]["results"]:
        message = result["message"]
        message["text"] = message["text"].replace(
            " was found at: ", f" was found in image {image} at: "
        )
    return imaged


def _document() -> dict[str, Any]:
    return json.loads(_CAPTURE.read_text(encoding="utf-8"))


def test_the_captured_directory_messages_name_a_package_for_every_finding(
    work: Callable[[], Path],
) -> None:
    """The control of the cases below."""
    document = _document()

    found = _packages(_read(_scanner(work()), document))

    assert len(found) == len(document["runs"][0]["results"]) > 0
    assert all(name and version for name, version, _ in found), found


@pytest.mark.parametrize("image", _IMAGES)
def test_a_finding_of_an_image_scan_names_the_same_package_as_a_directory_one(
    image: str, work: Callable[[], Path]
) -> None:
    document = _document()
    owed = _packages(_read(_scanner(work()), document))

    imaged = _as_an_image_scan(document, image)
    assert all(
        f" was found in image {image} at: " in result["message"]["text"]
        for result in imaged["runs"][0]["results"]
    ), "the case did not change the messages"

    assert _packages(_read(_scanner(work()), imaged)) == owed
