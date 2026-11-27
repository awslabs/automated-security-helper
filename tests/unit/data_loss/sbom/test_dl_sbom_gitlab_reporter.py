"""An SBOM with lists and no components becomes the minimal GitLab document, and says so.

The document the reporter writes for it is the one the snapshots pin; what is
added is a warning that names each list the minimal document leaves out, so the
loss is no longer visible at debug level only.
"""

from __future__ import annotations

import json

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig  # noqa: F401
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.gitlab_cyclonedx_reporter import (
    GitLabCycloneDXReporter,
    GitLabCycloneDXReporterConfig,
)
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from tests.unit.data_loss.dl_kit.dl_mutations import (
    oversized_text,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.sbom.dl_sbom import LISTS_NO_COMPONENTS, lib

pytestmark = pytest.mark.unit

AshAggregatedResults.model_rebuild()

_CONTROL = with_value_at(
    LISTS_NO_COMPONENTS,
    "/components",
    [lib("requests", "2.31.0"), lib("flask", "3.0.0"), lib("click", "8.1.7")],
)


def _reporter(tmp_path) -> GitLabCycloneDXReporter:
    context = PluginContext(source_dir=tmp_path, output_dir=tmp_path)
    return GitLabCycloneDXReporter(
        context=context, config=GitLabCycloneDXReporterConfig()
    )


def _model(document: dict) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.cyclonedx = CycloneDXReport.model_validate(document)
    return model


def _stored(model: AshAggregatedResults) -> dict:
    return model.cyclonedx.model_dump(by_alias=True, exclude_none=True, mode="json")


def test_an_sbom_with_components_writes_every_component_with_no_warning(
    tmp_path, capture
):
    document = json.loads(_reporter(tmp_path).report(_model(_CONTROL)))

    assert sorted(c["name"] for c in document["components"]) == [
        "click",
        "flask",
        "requests",
    ]
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            without_member(LISTS_NO_COMPONENTS, "/components"),
            id="missing-field-components",
        ),
        pytest.param(LISTS_NO_COMPONENTS, id="empty-field-components"),
    ],
)
def test_the_lists_the_minimal_document_leaves_out_are_named(
    tmp_path, capture, document
):
    reporter = _reporter(tmp_path)
    model = _model(document)
    before = _stored(model)

    written = json.loads(reporter.report(model))

    # The document is the minimal one, as before; the stored SBOM is untouched.
    assert written == json.loads(
        json.dumps(
            reporter._build_minimal_empty_sbom(
                inventory_known=True, options=reporter.config.options
            )
        )
    )
    assert _stored(model) == before
    assert_ash_warning_naming(
        capture,
        "minimal document",
        "dependencies (3 entries)",
        "services (1 entry)",
        "vulnerabilities (1 entry)",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_header_only_sbom_gets_the_minimal_document_with_no_warning(
    tmp_path, capture
):
    """The infrastructure-only case the minimal document exists for."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"timestamp": "2026-11-20T00:00:00Z"},
        "components": [],
    }
    reporter = _reporter(tmp_path)

    written = json.loads(reporter.report(_model(document)))

    assert written["components"] == []
    assert_no_ash_warning(capture)


def test_components_with_no_known_ecosystem_are_written_by_name(tmp_path, capture):
    document = with_value_at(
        _CONTROL,
        "/components",
        [
            {"type": "library", "name": name, "purl": f"pkg:conan/{name}@1.0"}
            for name in ("zlib", "openssl", "bzip2")
        ],
    )

    written = json.loads(_reporter(tmp_path).report(_model(document)))

    assert sorted(c["name"] for c in written["components"]) == [
        "bzip2",
        "openssl",
        "zlib",
    ]
    assert_ash_warning_naming(capture, "no component maps to a known ecosystem")


def test_a_one_megabyte_description_is_written_whole(tmp_path, capture):
    text = oversized_text(2**20)
    document = with_member(_CONTROL, "/components/1", "description", text)

    written = json.loads(_reporter(tmp_path).report(_model(document)))

    flask = [c for c in written["components"] if c["name"] == "flask"][0]
    assert flask["description"] == text
    assert_no_ash_warning(capture)
