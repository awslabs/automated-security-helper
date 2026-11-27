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


_HEADER = ("bomFormat", "specVersion", "version", "serialNumber", "metadata")


def _as_written(component: dict) -> tuple:
    """What a component carries that a merge and the readers go by."""
    return (component.get("type"), component.get("bom-ref"), *component_key(component))


def test_the_sbom_as_written_validates_and_dumps_back_equal():
    model = CycloneDXReport.model_validate(INCOMING)

    # Every field of the report, its metadata and a component that INCOMING does
    # not set defaults to None, so the dump without Nones holds what it sets.
    dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")

    assert [_as_written(c) for c in dumped["components"]] == [
        _as_written(c) for c in INCOMING["components"]
    ]
    assert {name: dumped.get(name) for name in _HEADER} == {
        name: INCOMING[name] for name in _HEADER
    }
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


def _text_with_undecodable_name() -> bytes:
    text = json_text(with_value_at(INCOMING, "/components/1/name", "dl-marker"))
    planted = text.encode("utf-8").replace(b"dl-marker", _PLANTED_BYTES)
    assert _PLANTED_BYTES in planted
    return planted


def _second_name(model: CycloneDXReport) -> str:
    return model.components[1].name


def _second_version(model: CycloneDXReport) -> str | None:
    version = model.components[1].version
    return None if version is None else version.root


def _what_the_model_did(text: str | bytes, read) -> tuple[CycloneDXReport | None, str]:
    """The model, or None, and a text that names the outcome: "refused", or the
    value read back from the second component through ascii()."""
    try:
        model = CycloneDXReport.model_validate_json(text)
    except ValidationError:
        return None, "refused"
    return model, ascii(read(model))


@pytest.mark.parametrize(
    ("build", "read", "expected"),
    [
        pytest.param(
            lambda: json_text_with_lone_surrogate_at(INCOMING, "/components/1/name"),
            _second_name,
            "refused",
            id="lone-surrogate",
        ),
        pytest.param(
            _text_with_undecodable_name,
            _second_name,
            "refused",
            id="undecodable-bytes",
        ),
        pytest.param(
            lambda: json_text_with_repeated_member(
                INCOMING, "/components/1/version", "9.9.9"
            ),
            _second_version,
            ascii("9.9.9"),
            id="repeated-key",
        ),
    ],
)
def test_the_model_gives_the_outcome_pinned_for_one_out_of_spec_text(
    build, read, expected
):
    """One text out of spec in the second component, one outcome per case: the
    model refuses a lone surrogate escape and undecodable bytes, and keeps the
    last of two equal keys. For the repeated key that means the first value is
    lost with no warning and no error; refusing a repeated key is the job of the
    parse that reads the SBOM before it reaches the model, not of the model. Any
    other outcome is named in the failure."""
    model, observed = _what_the_model_did(build(), read)

    assert observed == expected, f"the model gave {observed}, expected {expected}"
    if model is not None:
        dumped = model.model_dump(by_alias=True, exclude_none=True, mode="json")
        siblings = (dumped["components"][0], dumped["components"][2])
        assert [component_key(c) for c in siblings] == [
            component_key(INCOMING["components"][0]),
            component_key(INCOMING["components"][2]),
        ]
