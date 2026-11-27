"""A second SBOM merged into a held one keeps every package and names what it leaves out.

Each case starts from two valid SBOMs, makes one element of one of them out of
spec, and asserts that every other valid element survives and that the bad one
is reported.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils.sbom_merge import merge_cyclonedx_reports
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    oversized_text,
    with_item,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)
from tests.unit.data_loss.sbom.dl_sbom import (
    HELD,
    HELD_PURL_ONLY,
    INCOMING,
    component_dumps,
    component_key,
    dependencies_of,
    lib,
    names_of,
    report,
)

pytestmark = pytest.mark.unit


def _merge(held: dict, incoming: dict):
    merged = merge_cyclonedx_reports(report(held), report(incoming))
    assert merged is not None
    return merged


def _survive(held: dict, incoming: dict, merged) -> None:
    """Every component of both SBOMs is in the merge, in order, unchanged."""
    expected = component_dumps(report(held)) + component_dumps(report(incoming))
    assert_siblings_survive(
        expected,
        component_dumps(merged),
        bad_index=None,
        key=component_key,
    )


def test_two_sboms_of_one_namespace_merge_with_no_warning(capture):
    merged = _merge(HELD, INCOMING)

    assert names_of(merged) == [
        "requests",
        "flask",
        "click",
        "idna",
        "jinja2",
        "markupsafe",
    ]
    _survive(HELD, INCOMING, merged)
    assert dependencies_of(merged) == {
        "pkg:pypi/flask@3.0.0": ["pkg:pypi/click@8.1.7"],
        "pkg:pypi/jinja2@3.1.4": ["pkg:pypi/markupsafe@2.1.5"],
    }
    assert_no_ash_warning(capture)


# ----------------------------------------------------------- a key in two namespaces


def test_a_purl_that_is_a_stale_bom_ref_of_another_package_keeps_both(capture):
    """The held flask carries a bom-ref left from an older version; the incoming
    flask 2.3.3 has no bom-ref, so its purl is its key. The two are different
    packages and both stay."""
    held = with_value_at(HELD, "/components/1/bom-ref", "pkg:pypi/flask@2.3.3")
    held = with_value_at(held, "/dependencies/0/ref", "pkg:pypi/flask@2.3.3")
    incoming = with_item(INCOMING, "/components", 1, lib("flask", "2.3.3", ref=None))

    merged = _merge(held, incoming)

    _survive(held, incoming, merged)
    assert_no_ash_warning(capture)


def test_a_bom_ref_that_is_the_purl_of_another_package_keeps_both(capture):
    """The held SBOM has no bom-refs; the incoming flask 3.1.0 carries the bom-ref
    that is the held flask 3.0.0's purl. Different packages: both stay, and the
    dependency entry that uses the bom-ref names the component that carries it."""
    incoming = with_item(
        INCOMING,
        "/components",
        1,
        lib("flask", "3.1.0", ref="pkg:pypi/flask@3.0.0"),
    )
    incoming = with_item(
        incoming,
        "/dependencies",
        "-",
        {"ref": "pkg:pypi/flask@3.0.0", "dependsOn": ["pkg:pypi/markupsafe@2.1.5"]},
    )

    merged = _merge(HELD_PURL_ONLY, incoming)

    _survive(HELD_PURL_ONLY, incoming, merged)
    carriers = [
        component
        for component in merged.components or []
        if component.bom_ref is not None
        and component.bom_ref.root == "pkg:pypi/flask@3.0.0"
    ]
    assert [str(component.version.root) for component in carriers] == ["3.1.0"]
    assert "pkg:pypi/flask@3.0.0" in dependencies_of(merged)
    assert_no_ash_warning(capture)


def test_a_repeat_whose_first_copy_has_no_bom_ref_names_the_edges_it_strands(capture):
    """The same package under a purl-only first SBOM: listed once, the first copy
    kept whole. The second SBOM's dependency entry for it names no component of
    the result, and the merge says so."""
    incoming = with_item(
        INCOMING,
        "/components",
        1,
        lib("flask", "3.0.0", description="stranded " + CANARY),
    )
    incoming = with_item(
        incoming,
        "/dependencies",
        "-",
        {"ref": "pkg:pypi/flask@3.0.0", "dependsOn": ["pkg:pypi/jinja2@3.1.4"]},
    )

    merged = _merge(HELD_PURL_ONLY, incoming)

    assert names_of(merged).count("flask") == 1
    assert names_of(merged) == [
        "requests",
        "flask",
        "click",
        "idna",
        "jinja2",
        "markupsafe",
    ]
    assert dependencies_of(merged)["pkg:pypi/flask@3.0.0"] == ["pkg:pypi/jinja2@3.1.4"]
    assert_ash_warning_naming(
        capture, "SBOM merge", "'pkg:pypi/flask@3.0.0'", "name no component"
    )
    assert_not_echoed(ash_messages(capture))


# ------------------------------------------------------------- a header-less report


def test_a_header_less_first_sbom_keeps_its_dependencies(capture):
    held = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
        "dependencies": [
            {"ref": "app-1", "dependsOn": ["lib-1", "lib-2"]},
            {"ref": "lib-1"},
            {"ref": "lib-2"},
        ],
    }

    merged = _merge(held, INCOMING)

    assert dependencies_of(merged) == {
        "app-1": ["lib-1", "lib-2"],
        "lib-1": [],
        "lib-2": [],
        "pkg:pypi/jinja2@3.1.4": ["pkg:pypi/markupsafe@2.1.5"],
    }
    assert names_of(merged) == ["idna", "jinja2", "markupsafe"]
    # The header rule holds: the first SBOM's header is the result's.
    assert merged.metadata is None
    assert_ash_warning_naming(capture, "not carried from the second SBOM", "metadata")


def test_a_first_sbom_of_services_alone_keeps_them(capture):
    held = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
        "services": [
            {"name": "orders-api"},
            {"name": "billing-api"},
            {"name": "search-api"},
        ],
    }

    merged = _merge(held, INCOMING)

    assert [str(service.name) for service in merged.services or []] == [
        "orders-api",
        "billing-api",
        "search-api",
    ]
    assert names_of(merged) == ["idna", "jinja2", "markupsafe"]
    assert merged.metadata is None
    assert_ash_warning_naming(capture, "not carried from the second SBOM", "metadata")


def test_a_header_less_second_sbom_keeps_its_dependencies(capture):
    incoming = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
        "dependencies": [
            {
                "ref": "pkg:pypi/click@8.1.7",
                "dependsOn": ["pkg:pypi/requests@2.31.0"],
            }
        ],
    }

    merged = _merge(HELD, incoming)

    assert dependencies_of(merged) == {
        "pkg:pypi/flask@3.0.0": ["pkg:pypi/click@8.1.7"],
        "pkg:pypi/click@8.1.7": ["pkg:pypi/requests@2.31.0"],
    }
    assert names_of(merged) == ["requests", "flask", "click"]
    assert_no_ash_warning(capture)


def test_the_empty_default_report_is_replaced_by_the_second_sbom(capture):
    from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import (
        CycloneDXReport,
    )

    merged = merge_cyclonedx_reports(CycloneDXReport(), report(INCOMING))

    assert merged is not None
    assert merged.model_dump(by_alias=True, exclude_none=True, mode="json") == (
        report(INCOMING).model_dump(by_alias=True, exclude_none=True, mode="json")
    )
    assert_no_ash_warning(capture)


# ------------------------------------------------- pins of rules the merge keeps


def test_a_second_spelling_of_a_held_purl_is_listed_twice_in_view(capture):
    incoming = with_item(
        INCOMING,
        "/components",
        1,
        {
            "type": "library",
            "name": "flask",
            "version": "3.0.0",
            "purl": "pkg:pypi/flask@3.0.0?extension=whl",
        },
    )

    merged = _merge(HELD, incoming)

    assert names_of(merged).count("flask") == 2
    _survive(HELD, incoming, merged)
    assert_no_ash_warning(capture)


def test_a_one_megabyte_description_is_kept_whole(capture):
    text = oversized_text(2**20)
    incoming = with_member(INCOMING, "/components/1", "description", text)

    merged = _merge(HELD, incoming)

    by_name = {str(c.name): c for c in merged.components or []}
    assert by_name["jinja2"].description == text
    _survive(HELD, incoming, merged)
    assert_no_ash_warning(capture)


def test_one_bom_ref_written_twice_by_the_second_sbom_keeps_both_packages(capture):
    incoming = with_value_at(
        INCOMING,
        "/components",
        [
            lib("idna", "3.6", ref="lib-1"),
            lib("jinja2", "3.1.4", ref="lib-1"),
            lib("markupsafe", "2.1.5"),
        ],
    )

    merged = _merge(HELD, incoming)

    assert names_of(merged) == [
        "requests",
        "flask",
        "click",
        "idna",
        "jinja2",
        "markupsafe",
    ]
    jinja = [c for c in merged.components or [] if str(c.name) == "jinja2"][0]
    assert jinja.bom_ref is not None and jinja.bom_ref.root.startswith("lib-1-")
    assert_ash_warning_naming(capture, "SBOM merge", "'lib-1'")


# ------------------------------------------- lists the second SBOM brings and loses


@pytest.mark.parametrize(
    ("field", "value", "needle"),
    [
        pytest.param(
            "services",
            [{"name": "orders-" + CANARY}, {"name": "billing-api"}],
            "services (2 entries)",
            id="unknown-field-services",
        ),
        pytest.param(
            "vulnerabilities",
            [
                {
                    "id": "DL-" + CANARY,
                    "affects": [{"ref": "pkg:pypi/idna@3.6"}],
                }
            ],
            "vulnerabilities (1 entry)",
            id="unknown-field-vulnerabilities",
        ),
        pytest.param(
            "properties",
            [{"name": "converted-only", "value": "1"}],
            "properties (1 entry)",
            id="unknown-field-properties",
        ),
    ],
)
def test_a_list_the_second_sbom_brings_is_named_and_the_rule_is_kept(
    capture, field, value, needle
):
    incoming = with_member(INCOMING, "", field, value)

    merged = _merge(HELD, incoming)

    # The documented rule: the first SBOM's list (here none) is the result's.
    assert getattr(merged, field) is None
    assert names_of(merged) == [
        "requests",
        "flask",
        "click",
        "idna",
        "jinja2",
        "markupsafe",
    ]
    assert dependencies_of(merged) == {
        "pkg:pypi/flask@3.0.0": ["pkg:pypi/click@8.1.7"],
        "pkg:pypi/jinja2@3.1.4": ["pkg:pypi/markupsafe@2.1.5"],
    }
    assert_ash_warning_naming(capture, "not carried from the second SBOM", needle)
    assert_not_echoed(ash_messages(capture))


def test_a_header_the_first_sbom_lacks_is_named_and_the_rule_is_kept(capture):
    held = without_member(HELD, "/metadata")

    merged = _merge(held, INCOMING)

    assert merged.metadata is None
    assert names_of(merged) == [
        "requests",
        "flask",
        "click",
        "idna",
        "jinja2",
        "markupsafe",
    ]
    assert_ash_warning_naming(capture, "not carried from the second SBOM", "metadata")
