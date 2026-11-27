"""Fixtures and readers shared by the SBOM data-loss modules.

Every SBOM is built here as a plain dict and validated with the CycloneDX model;
nothing is written to disk.
"""

from __future__ import annotations

from typing import Any

from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY


def lib(name: str, version: str, *, ref: str | None = "same", **extra: Any) -> dict:
    """A library component of the pypi ecosystem.

    ``ref="same"``: the bom-ref equals the purl. ``ref=None``: no bom-ref. Any
    other text is the bom-ref.
    """
    purl = f"pkg:pypi/{name}@{version}"
    component: dict[str, Any] = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": purl,
        **extra,
    }
    if ref is not None:
        component["bom-ref"] = purl if ref == "same" else ref
    return component


HELD: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
    "metadata": {"component": {"type": "application", "name": "source tree"}},
    "components": [
        lib("requests", "2.31.0"),
        lib("flask", "3.0.0"),
        lib("click", "8.1.7"),
    ],
    "dependencies": [
        {"ref": "pkg:pypi/flask@3.0.0", "dependsOn": ["pkg:pypi/click@8.1.7"]}
    ],
}

INCOMING: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "serialNumber": "urn:uuid:22222222-2222-4222-8222-222222222222",
    "metadata": {"component": {"type": "application", "name": "converted tree"}},
    "components": [
        lib("idna", "3.6"),
        lib("jinja2", "3.1.4"),
        lib("markupsafe", "2.1.5"),
    ],
    "dependencies": [
        {"ref": "pkg:pypi/jinja2@3.1.4", "dependsOn": ["pkg:pypi/markupsafe@2.1.5"]}
    ],
}

#: A purl-only generator: no bom-refs, so it cannot write a dependency entry.
HELD_PURL_ONLY: dict[str, Any] = {
    key: value
    for key, value in {
        **HELD,
        "components": [
            lib(name, version, ref=None)
            for name, version in (
                ("requests", "2.31.0"),
                ("flask", "3.0.0"),
                ("click", "8.1.7"),
            )
        ],
    }.items()
    if key != "dependencies"
}

#: A stored SBOM that lists no component but holds other lists.
LISTS_NO_COMPONENTS: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "serialNumber": "urn:uuid:33333333-3333-4333-8333-333333333333",
    "metadata": {"timestamp": "2026-11-20T00:00:00Z"},
    "components": [],
    "dependencies": [
        {"ref": "app-1", "dependsOn": ["lib-1"]},
        {"ref": "lib-1", "dependsOn": ["lib-2"]},
        {"ref": "lib-2"},
    ],
    "services": [{"name": "orders-" + CANARY}],
    "vulnerabilities": [
        {"id": "DL-" + CANARY, "affects": [{"ref": "lib-1"}]},
    ],
}


def report(document: dict) -> CycloneDXReport:
    return CycloneDXReport.model_validate(document)


def dump(component: Any) -> dict:
    """A component the way the SBOM writes it."""
    return component.model_dump(by_alias=True, exclude_none=True, mode="json")


def component_dumps(sbom: CycloneDXReport) -> list[dict]:
    return [dump(component) for component in sbom.components or []]


def component_key(component_dump: dict) -> tuple:
    """What names a component in a comparison: name, version and purl."""
    return (
        component_dump.get("name"),
        component_dump.get("version"),
        component_dump.get("purl"),
    )


def dependencies_of(sbom: CycloneDXReport) -> dict[str, list[str]]:
    """The dependency entries by ref, each with its dependsOn refs in order."""
    return {
        dependency.ref.root.root: [ref.root.root for ref in dependency.dependsOn or []]
        for dependency in sbom.dependencies or []
    }


def names_of(sbom: CycloneDXReport) -> list[str]:
    return [str(component.name) for component in sbom.components or []]
