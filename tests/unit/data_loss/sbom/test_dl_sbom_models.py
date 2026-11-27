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
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal
from tests.unit.data_loss.sbom.dl_sbom import (
    INCOMING,
    component_key,
    dependencies_of,
)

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

    assert [component_key(c) for c in dumped["components"]] == [
        component_key(c) for c in INCOMING["components"]
    ]
    assert dependencies_of(model) == {
        "pkg:pypi/jinja2@3.1.4": ["pkg:pypi/markupsafe@2.1.5"]
    }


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


_PLANTED_BYTES = b"dl-" + UNDECODABLE_UTF8 + b"marker"


@pytest.mark.parametrize(
    ("build", "unchanged"),
    [
        pytest.param(
            lambda: json_text_with_lone_surrogate_at(INCOMING, "/components/1/name"),
            {"jinja2"},
            id="lone-surrogate",
        ),
        pytest.param(
            lambda: (
                json_text(with_value_at(INCOMING, "/components/1/name", "dl-marker"))
                .encode("utf-8")
                .replace(b"dl-marker", _PLANTED_BYTES)
            ),
            {"jinja2", "dl-marker"},
            id="undecodable-bytes",
        ),
    ],
)
def test_invalid_unicode_is_refused_or_kept_never_silently_changed(build, unchanged):
    """Either the model refuses it, or it keeps the text it was given; it never
    turns it into the name before the plant or into the name with the plant dropped."""
    text = build()
    if isinstance(text, bytes):
        assert _PLANTED_BYTES in text
    try:
        model = CycloneDXReport.model_validate_json(text)
    except (ValidationError, ValueError):
        return
    names = [str(component.name) for component in model.components or []]
    assert names[0] == "idna" and names[2] == "markupsafe"
    assert names[1] not in unchanged


def test_a_repeated_version_in_one_component_is_refused_or_keeps_the_last():
    """MEASURE: the first run records which. A model that kept the FIRST value
    would fail here; one that keeps the last silently is recorded as passing."""
    text = json_text_with_repeated_member(INCOMING, "/components/1/version", "9.9.9")
    try:
        model = CycloneDXReport.model_validate_json(text)
    except (ValidationError, ValueError):
        return
    jinja = model.components[1]
    assert jinja.version is not None and jinja.version.root == "9.9.9"
