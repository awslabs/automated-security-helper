"""How the provenance stamp reads harvest manifests, as it reads them today.

These cases record the current rules so a later change to them is visible: where
manifests are read from, which directory names a manifest is keyed by, which
fields are checked, and what happens to a manifest that cannot be read. One
manifest of three is rewritten in each case. A manifest that cannot be read is
skipped with a debug line, the others are kept, and the components of the
skipped one stay in the SBOM.
"""

import json
import logging
from dataclasses import asdict

import pytest

from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    PROPERTY_PARENT_PURL,
    PROPERTY_SDIST_SHA256,
    PROPERTY_SOURCE_URL,
    HarvestManifest,
    _harvest_owner_of,
    harvest_manifests_under,
    stamp_harvested_components,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    json_text_with_repeated_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_mapping_survives,
    assert_no_ash_warning,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    sdist_url,
    sha256_of,
)

pytestmark = pytest.mark.unit

PACKAGES = [("alphapkg", "1.0.0"), ("betapkg", "2.0.0"), ("gammapkg", "3.0.0")]
BAD = ("betapkg", "2.0.0")


def _good(name, version):
    return HarvestManifest(
        package=name,
        version=version,
        parent_purl=f"pkg:pypi/{name}@{version}",
        sdist_url=sdist_url(name, version),
        sdist_sha256=sha256_of(name),
        lockfiles=["Cargo.lock"],
    )


GOOD = {key: _good(*key) for key in PACKAGES}


def _view(found):
    return {f"{p}/{v}": asdict(m) for (p, v), m in found.items()}


def _manifest_path(work, name, version):
    return work.joinpath(
        "sdist-lock-harvester", HARVEST_DIR_NAME, name, version, HARVEST_MANIFEST_NAME
    )


@pytest.fixture
def work(tmp_path):
    root = tmp_path / "work"
    for (name, version), manifest in GOOD.items():
        path = _manifest_path(root, name, version)
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text(path, manifest.to_json() + "\n")
    return root


def _bad_document():
    return json.loads(GOOD[BAD].to_json())


def _debug_messages(capture):
    return [
        record.getMessage()
        for record in capture.records
        if record.levelno == logging.DEBUG
    ]


SKIPPED = {
    "wrong-type": (lambda: "[]\n", "TypeError"),
    "wrong-type-lockfiles": (
        lambda: json.dumps({**_bad_document(), "lockfiles": 5}),
        "TypeError",
    ),
    "missing-field": (
        lambda: json.dumps(
            {k: v for k, v in _bad_document().items() if k != "sdist_sha256"}
        ),
        "KeyError",
    ),
    "truncated": (
        lambda: cut_inside(GOOD[BAD].to_json(), "sdist_sha256"),
        "JSONDecodeError",
    ),
}


@pytest.mark.parametrize("case", sorted(SKIPPED))
def test_a_manifest_that_cannot_be_read_is_skipped_at_debug_and_the_others_kept(
    work, capture, case
):
    build, error_type = SKIPPED[case]
    write_text(_manifest_path(work, *BAD), build())
    capture.set_level(logging.DEBUG, logger=ASH_LOGGER.name)

    found = harvest_manifests_under(work)

    assert_mapping_survives(_view(GOOD), _view(found), bad_key="betapkg/2.0.0")
    assert "betapkg/2.0.0" not in _view(found)
    assert any(
        f"is not the recorded shape ({error_type})" in message
        for message in _debug_messages(capture)
    )
    assert not [r for r in capture.records if r.levelno >= logging.WARNING]


def test_a_manifest_with_bytes_that_are_not_utf8_is_skipped(work, capture):
    text = GOOD[BAD].to_json()
    at = text.index("pkg:pypi") + len("pkg:")
    data = text[:at].encode() + UNDECODABLE_UTF8 + text[at:].encode()
    write_bytes(_manifest_path(work, *BAD), data)
    capture.set_level(logging.DEBUG, logger=ASH_LOGGER.name)

    found = harvest_manifests_under(work)

    assert_mapping_survives(_view(GOOD), _view(found), bad_key="betapkg/2.0.0")
    assert "betapkg/2.0.0" not in _view(found)
    assert any(
        "is not the recorded shape (UnicodeDecodeError)" in message
        for message in _debug_messages(capture)
    )


def test_a_manifest_one_level_too_shallow_is_not_read(work, capture):
    shallow = work.joinpath(
        "sdist-lock-harvester", HARVEST_DIR_NAME, "betapkg", HARVEST_MANIFEST_NAME
    )
    shallow.parent.mkdir(parents=True, exist_ok=True)
    write_text(shallow, GOOD[BAD].to_json() + "\n")
    _manifest_path(work, *BAD).unlink()

    found = harvest_manifests_under(work)

    assert_mapping_survives(_view(GOOD), _view(found), bad_key="betapkg/2.0.0")
    assert "betapkg/2.0.0" not in _view(found)
    assert_no_ash_warning(capture)


def test_manifests_with_the_same_package_and_version_in_two_directories_are_both_read(
    work, capture
):
    later_directory = "2.0.0-0123456789ab"
    later = HarvestManifest(
        package="betapkg",
        version="2.0.0",
        parent_purl="pkg:pypi/betapkg@2.0.0",
        sdist_url="https://mirror.test.invalid/betapkg-2.0.0.tar.gz",
        sdist_sha256=sha256_of("betapkg-later"),
        lockfiles=["go.sum"],
    )
    path = _manifest_path(work, "betapkg", later_directory)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, later.to_json() + "\n")

    found = harvest_manifests_under(work)

    expected = _view(GOOD)
    expected[f"betapkg/{later_directory}"] = asdict(later)
    assert _view(found) == expected
    assert_no_ash_warning(capture)


def test_a_manifest_is_keyed_by_the_directory_that_holds_it(work, capture):
    document = _bad_document()
    document.update(package="gammapkg", version="9.9.9")
    write_text(_manifest_path(work, "alphapkg", "1.0.0"), json.dumps(document))

    found = harvest_manifests_under(work)

    expected = _view(GOOD)
    expected["alphapkg/1.0.0"] = document
    assert _view(found) == expected
    assert_no_ash_warning(capture)


def _kept(work, capture, edit):
    document = _bad_document()
    edit(document)
    write_text(_manifest_path(work, *BAD), json.dumps(document))
    found = harvest_manifests_under(work)
    expected = _view(GOOD)
    expected["betapkg/2.0.0"] = document
    assert _view(found) == expected
    assert_no_ash_warning(capture)


def test_no_field_value_is_checked_an_empty_digest_is_kept_as_written(work, capture):
    _kept(work, capture, lambda doc: doc.update(sdist_sha256=""))


def test_no_length_is_checked_a_very_long_value_is_kept_as_written(work, capture):
    def lengthen(doc):
        doc["parent_purl"] = doc["parent_purl"] + "x" * (1 << 20)

    _kept(work, capture, lengthen)


def test_a_lone_surrogate_escape_is_kept_as_written(work, capture):
    text = GOOD[BAD].to_json()
    marker = "pkg:pypi/betapkg@2.0.0"
    write_text(
        _manifest_path(work, *BAD),
        text.replace(marker, marker + json_escape_of(LONE_SURROGATE)),
    )

    found = harvest_manifests_under(work)

    assert found[BAD].parent_purl.endswith(LONE_SURROGATE)
    others = {k: v for k, v in _view(found).items() if k != "betapkg/2.0.0"}
    expected = {k: v for k, v in _view(GOOD).items() if k != "betapkg/2.0.0"}
    assert others == expected
    assert_no_ash_warning(capture)


def test_a_key_written_twice_keeps_the_last_writing(work, capture):
    text = json_text_with_repeated_member(_bad_document(), "/sdist_sha256", "f" * 64)
    write_text(_manifest_path(work, *BAD), text)

    found = harvest_manifests_under(work)

    assert found[BAD].sdist_sha256 == "f" * 64
    assert_no_ash_warning(capture)


def test_a_field_the_reader_does_not_know_is_ignored(work, capture):
    _kept_view = _view(GOOD)
    document = _bad_document()
    document["flavor"] = "x"
    write_text(_manifest_path(work, *BAD), json.dumps(document))

    found = harvest_manifests_under(work)

    assert _view(found) == _kept_view
    assert_no_ash_warning(capture)


def test_the_unmodified_manifests_are_all_read_without_a_report(work, capture):
    found = harvest_manifests_under(work)

    assert _view(found) == _view(GOOD)
    assert_no_ash_warning(capture)


def _report_with_a_package_at(location):
    """An SBOM model with one npm package, located where syft lists it."""
    return CycloneDXReport.model_validate(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": "pkg:npm/left-pad@1.1.3",
                    "name": "left-pad",
                    "version": "1.1.3",
                    "purl": "pkg:npm/left-pad@1.1.3",
                    "properties": [
                        {"name": "syft:location:0:path", "value": location},
                    ],
                }
            ],
        }
    )


def test_a_manifest_in_an_overflow_directory_is_not_read_and_stamps_nothing(
    tmp_path, capture
):
    work = tmp_path / "work"
    overflow = work / "sdist-lock-harvester" / HARVEST_DIR_NAME / "p" / "1.0"
    overflow = overflow / "overflow-1"
    overflow.mkdir(parents=True)
    write_text(overflow / HARVEST_MANIFEST_NAME, _good("p", "1.0").to_json() + "\n")
    write_text(overflow / "package-lock.json", "{}\n")
    location = "/" + (overflow / "package-lock.json").relative_to(work).as_posix()

    assert harvest_manifests_under(work) == {}
    report = _report_with_a_package_at(location)

    assert stamp_harvested_components(report, work) == 0
    (component,) = report.components
    assert not [
        prop for prop in component.properties if prop.name == PROPERTY_SDIST_SHA256
    ]
    assert_no_ash_warning(capture)


def test_an_overflow_lockfile_belongs_to_the_directory_that_holds_its_manifest(
    work, capture
):
    overflow = _manifest_path(work, *BAD).parent / "overflow-1" / "package-lock.json"
    overflow.parent.mkdir()
    write_text(overflow, "{}\n")
    location = "/" + overflow.relative_to(work).as_posix()

    found = harvest_manifests_under(work)

    assert _view(found) == _view(GOOD)
    assert _harvest_owner_of(location) == BAD
    report = _report_with_a_package_at(location)
    assert stamp_harvested_components(report, work) == 1
    (component,) = report.components
    stamped = {prop.name: prop.value for prop in component.properties}
    assert stamped[PROPERTY_SDIST_SHA256] == GOOD[BAD].sdist_sha256
    assert stamped[PROPERTY_PARENT_PURL] == GOOD[BAD].parent_purl
    assert stamped[PROPERTY_SOURCE_URL] == GOOD[BAD].sdist_url
    assert_no_ash_warning(capture)
