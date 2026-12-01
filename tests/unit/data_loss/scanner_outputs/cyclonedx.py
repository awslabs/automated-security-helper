# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The CycloneDX 1.6 SBOM syft writes (F25), read by a directory scan and an image scan.

syft is asked for CycloneDX 1.6 and the report model refuses any key outside it, so one
component with a key a newer syft writes, an external reference of a type added after
1.6, or a number where the model wants text refused the whole SBOM and every component
with it. The directory scan and the image scan read the SBOM in two places, so every
case runs through both.

The start document is syft's snapshot fixture, padded with components of its own so
that the one a case breaks has others on both sides. A component is identified by its
``bom-ref``, which no case changes.
"""

from __future__ import annotations

import copy
import importlib
import io
import json
import os
import tarfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.core.exceptions import ScannerError
from tests.unit.data_loss.scanner_outputs.documents import (
    DocCase,
    DocFormat,
    DocOutcome,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    BAD,
    BIG_MESSAGE,
    DROPPED,
    KEPT,
    LEFT_OUT_COMPONENT,
    REWRITTEN,
    repaired,
)

TEST_DATA = Path(__file__).resolve().parents[3] / "test_data"
FIXTURE = "snapshot_fixture/scanner_outputs/syft.cdx.json"
_SYFT = "automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner"

#: The component a case breaks: the third of four.
K = 2

_REFUSAL = "not CycloneDX ASH can read"


def start_sbom() -> dict[str, Any]:
    """A fresh copy of the snapshot fixture's SBOM, padded to four components."""
    document = json.loads((TEST_DATA / FIXTURE).read_text(encoding="utf-8"))
    components = document["components"]
    while len(components) < 4:
        padded = copy.deepcopy(components[0])
        number = len(components)
        padded["bom-ref"] = f"pkg:pypi/suite-package-{number}@1.0.{number}"
        padded["name"] = f"suite-package-{number}"
        padded["purl"] = padded["bom-ref"]
        padded["version"] = f"1.0.{number}"
        components.append(padded)
    return document


def _component(document: dict[str, Any]) -> dict[str, Any]:
    return document["components"][K]


def _at(*tail: str | int) -> str:
    return "/".join(["components", str(K), *map(str, tail)])


def _unknown_key(document: dict[str, Any]) -> str:
    _component(document)["foundBy"] = BAD
    return _at("*")


def _reference_type_unknown(document: dict[str, Any]) -> str:
    _component(document)["externalReferences"] = [
        {"type": "homepage-x", "url": "https://example.com/a"},
        {"type": "website", "url": "https://example.com/b"},
    ]
    return _at("externalReferences", 0)


def _purl_number(document: dict[str, Any]) -> str:
    _component(document)["purl"] = 5
    return _at("purl")


#: The three parts below break a field the component cannot be read without, so the
#: component is left out whole and the record names it, not the field that broke it.
def _type_unknown(document: dict[str, Any]) -> str:
    _component(document)["type"] = BAD
    return _at()


def _type_missing(document: dict[str, Any]) -> str:
    del _component(document)["type"]
    return _at()


def _name_missing(document: dict[str, Any]) -> str:
    del _component(document)["name"]
    return _at()


def _description_big(document: dict[str, Any]) -> str:
    _component(document)["description"] = "x" * BIG_MESSAGE
    return _at("description")


def _description_surrogate(document: dict[str, Any]) -> str:
    _component(document)["description"] = "a" + chr(0xDC80) + "b"
    return _at("description")


CDX_CASES: tuple[DocCase, ...] = (
    DocCase(
        "N-unknown-key-on-component",
        "N",
        _unknown_key,
        repaired(DROPPED, "unknown_key"),
        bad=BAD,
    ),
    DocCase(
        "E-external-reference-type-added-after-1.6",
        "E",
        _reference_type_unknown,
        repaired(DROPPED, "externalReferences_entry_unreadable"),
    ),
    DocCase("T-purl-number", "T", _purl_number, repaired(REWRITTEN, "number_as_text")),
    DocCase(
        "E-component-type-unknown",
        "E",
        _type_unknown,
        LEFT_OUT_COMPONENT,
        words=_REFUSAL,
        bad=BAD,
    ),
    DocCase(
        "M-component-type-missing",
        "M",
        _type_missing,
        LEFT_OUT_COMPONENT,
        words=_REFUSAL,
    ),
    DocCase(
        "M-component-name-missing",
        "M",
        _name_missing,
        LEFT_OUT_COMPONENT,
        words=_REFUSAL,
    ),
    DocCase("O-description-5mb", "O", _description_big, KEPT),
    DocCase("S-lone-surrogate-in-description", "S", _description_surrogate, KEPT),
)


def _archive(base: Path) -> Path:
    path = base / "image.tar"
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"[]"))
    return path


def read_sbom(kind: str) -> Callable[[Any, Callable[[], Path]], DocOutcome]:
    """The adapter that gives the SBOM to syft's scan of a directory or an image, with
    the tool's own run stubbed to write it where syft is told to."""

    def read(document: Any, work: Callable[[], Path]) -> DocOutcome:
        module = importlib.import_module(_SYFT)
        base = work()
        context = PluginContext(
            source_dir=base / "src",
            output_dir=base / "out",
            work_dir=base / "out" / "converted",
            config=get_default_config(),
        )
        for path in (context.source_dir, context.output_dir, context.work_dir):
            path.mkdir(parents=True, exist_ok=True)
        (context.source_dir / "requirements.txt").write_text("requests==2.19.0\n")
        scanner = module.SyftScanner(context=context, config=module.SyftScannerConfig())
        scanner.dependencies_satisfied = True
        archive = _archive(base)

        def run(command: list[str], **kwargs: Any) -> dict[str, Any]:
            (value,) = [a for a in command if str(a).startswith("cyclonedx-json@")]
            destination = Path(str(value).split("=", 1)[1])
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(document), encoding="utf-8")
            return {"returncode": 0}

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"ASH_OFFLINE": "YES"}))
            stack.enter_context(patch.object(scanner, "_pre_scan", return_value=True))
            stack.enter_context(patch.object(scanner, "_post_scan"))
            stack.enter_context(
                patch.object(scanner, "_run_subprocess", side_effect=run)
            )
            try:
                if kind == "directory":
                    report = scanner.scan(
                        target=Path(context.source_dir), target_type="source"
                    )
                else:
                    report = scanner.scan_image(ImageLocator(oci_archive=archive))
            except ScannerError as error:
                return DocOutcome(
                    refused=True,
                    error=str(error),
                    record=scanner.output_ingest_record,
                )
        components = report.model_dump(mode="json", exclude_none=True)["components"]
        return DocOutcome(
            findings=[component.get("bom-ref") for component in components],
            record=scanner.output_ingest_record,
        )

    return read


SBOM_FORMATS: tuple[DocFormat, ...] = (
    DocFormat(
        id="F25",
        name="syft-directory",
        what="syft CycloneDX SBOM of a directory",
        start=start_sbom,
        read=read_sbom("directory"),
        cases=CDX_CASES,
    ),
    DocFormat(
        id="F25",
        name="syft-image",
        what="syft CycloneDX SBOM of an image",
        start=start_sbom,
        read=read_sbom("image"),
        cases=CDX_CASES,
    ),
)
