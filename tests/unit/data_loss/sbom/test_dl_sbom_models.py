"""The CycloneDX models refuse one bad component loudly and name where it is.

The refusal is whole-input (the model validates the whole SBOM), and the error
never repeats the bad value.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import (
    CycloneDXReport,
    Version,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal
from tests.unit.data_loss.sbom.dl_sbom import INCOMING

pytestmark = pytest.mark.unit


def _max_version_length() -> int:
    for item in Version.model_fields["root"].metadata:
        limit = getattr(item, "max_length", None)
        if limit is not None:
            return limit
    raise AssertionError("Version carries no max_length")


def test_the_sbom_as_written_validates_and_dumps_back_equal():
    model = CycloneDXReport.model_validate(INCOMING)

    dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")

    assert [c["name"] for c in dumped["components"]] == [
        "idna",
        "jinja2",
        "markupsafe",
    ]


@pytest.mark.parametrize(
    ("document", "where"),
    [
        pytest.param(
            with_value_at(INCOMING, "/components/1/name", 5),
            "components.1.name",
            id="wrong-type",
        ),
        pytest.param(
            without_member(INCOMING, "/components/1/name"),
            "components.1.name",
            id="missing-field",
        ),
        pytest.param(
            with_value_at(INCOMING, "/components/1/bom-ref", ""),
            "components.1.bom-ref",
            id="empty-field",
        ),
        pytest.param(
            with_value_at(INCOMING, "/components/1/type", CANARY),
            "components.1.type",
            id="bad-enum",
        ),
        pytest.param(
            with_value_at(INCOMING, "/version", 0), "version", id="out-of-range"
        ),
        pytest.param(
            with_value_at(
                INCOMING,
                "/serialNumber",
                "urn:uuid:22222222-2222-4222-8222-22222222222A",
            ),
            "serialNumber",
            id="bad-path",
        ),
        pytest.param(
            with_member(INCOMING, "/components/1", "colour", "red"),
            "components.1.colour",
            id="unknown-field",
        ),
    ],
)
def test_a_document_out_of_spec_is_refused_naming_the_element(document, where):
    with pytest.raises(ValidationError) as excinfo:
        CycloneDXReport.model_validate(document)

    assert_refusal(excinfo, ValidationError, where)


def test_a_version_past_its_cap_is_refused_naming_the_element():
    document = with_value_at(
        INCOMING, "/components/1/version", "1" * (_max_version_length() + 1)
    )

    with pytest.raises(ValidationError) as excinfo:
        CycloneDXReport.model_validate(document)

    assert_refusal(excinfo, ValidationError, "components.1.version")


def test_a_document_cut_inside_a_component_is_refused():
    text = cut_inside(json_text(INCOMING), '"jinja2"')

    with pytest.raises(ValidationError):
        CycloneDXReport.model_validate_json(text)


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(
            lambda: json_text_with_lone_surrogate_at(INCOMING, "/components/1/name"),
            id="lone-surrogate",
        ),
        pytest.param(
            lambda: (
                json_text(with_value_at(INCOMING, "/components/1/name", "dl-marker"))
                .encode("utf-8")
                .replace(b"dl-marker", b"dl-" + UNDECODABLE_UTF8 + b"marker")
            ),
            id="undecodable-bytes",
        ),
    ],
)
def test_invalid_unicode_never_arrives_as_a_different_valid_name(build):
    """Either the model refuses it, or it keeps the text; it never turns it into
    another valid-looking name. What it does is recorded by this case."""
    text = build()
    try:
        model = CycloneDXReport.model_validate_json(text)
    except (ValidationError, ValueError):
        return
    names = [str(component.name) for component in model.components or []]
    assert names[0] == "idna" and names[2] == "markupsafe"
    assert names[1] not in {"jinja2", "markup"}
