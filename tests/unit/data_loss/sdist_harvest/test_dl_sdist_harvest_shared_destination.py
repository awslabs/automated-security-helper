"""Two lock entries for one name and version that pin different sdists.

The first is harvested into ``sdist-locks/<name>/<version>/``. A later one goes
to ``sdist-locks/<name>/<version>-<pin12>/`` with a manifest of its own, so both
archives are read, no harvest writes over another's files, and each file's
provenance comes from the manifest in its own directory. The later entry is named
in a warning. An entry whose two directories are both held by other pins is
recorded as skipped and written nowhere. An entry that is skipped for any other
reason holds no directory, so the first harvest is left alone. An entry whose
write fails part-way still holds the directory it was writing: a later pin goes
to a directory of its own, the warning says the earlier harvest did not complete,
and what the failed write left is scanned with no manifest from that entry. A
repeat of the pin whose write failed writes the same directory in full. Each
converter test asserts the exact URLs fetched, so a fetch it did not expect fails
it.
"""

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    PROPERTY_PARENT_PURL,
    PROPERTY_SDIST_SHA256,
    PROPERTY_SOURCE_URL,
    harvest_manifests_under,
    stamp_harvested_components,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    expected_manifest,
    fail_one_write,
    harvest_dir,
    harvester,
    lock_entry,
    manifest_of,
    regular,
    sdist_bytes,
    sdist_for,
    sdist_url,
    sha256_of,
    uv_lock_text,
)

pytestmark = pytest.mark.unit

A = cargo_sdist("alphapkg", "1.0.0", "A")
S1 = cargo_sdist("samepkg", "1.0.0", "S1")
S2 = cargo_sdist("samepkg", "1.0.0", "S2")
S3 = cargo_sdist("samepkg", "1.0.0", "S3")
UPPER = cargo_sdist("Samepkg", "1.0.0", "U")
C = cargo_sdist("gammapkg", "3.0.0", "C")
GO_SUM = b"example.test/mod v1.0.0 h1:abc=\n"
GO_ONLY = sdist_bytes([regular("samepkg-1.0.0/go.sum", GO_SUM)])
NPM_LOCK = b'{"lockfileVersion": 3}\n'
NPM_ONLY = sdist_bytes([regular("samepkg-1.0.0/package-lock.json", NPM_LOCK)])
CARGO_AND_NPM = sdist_bytes(
    [
        regular("samepkg-1.0.0/Cargo.lock", cargo_lock_of("CN")),
        regular("samepkg-1.0.0/package-lock.json", NPM_LOCK),
    ]
)
NO_LOCKFILE = sdist_bytes(
    [regular("samepkg-1.0.0/PKG-INFO", b"Metadata-Version: 2.1\n")]
)
URL_S1 = sdist_url("samepkg", "1.0.0")
URL_S2 = "https://mirror.test.invalid/samepkg-1.0.0.tar.gz"
URL_S3 = "https://third.test.invalid/samepkg-1.0.0.tar.gz"
URL_UPPER = sdist_url("Samepkg", "1.0.0")
URL_A = sdist_url("alphapkg", "1.0.0")
URL_C = sdist_url("gammapkg", "3.0.0")


def _entry(name, version, payload, url=None):
    return lock_entry(name, version, sdist=sdist_for(name, version, payload, url))


def _served():
    return ServedSdists({URL_A: A, URL_S1: S1, URL_S2: S2, URL_C: C})


def _two_lockfiles():
    return {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", S2, URL_S2),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }


def _first_and_later(later_sdist):
    """uv.lock pins S1 for samepkg 1.0.0, and sub/uv.lock pins another sdist."""
    return {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text(
            [lock_entry("samepkg", "1.0.0", sdist=later_sdist)]
        ),
    }


def _disjoint_lockfiles():
    """The later archive ships only a go.sum, the first one only a Cargo.lock."""
    return _first_and_later(sdist_for("samepkg", "1.0.0", GO_ONLY, URL_S2))


def _pin_directory(payload, version="1.0.0"):
    """The directory a later pin of *version* goes to: the version, a hyphen and
    the first 12 hex digits of the sdist's sha256."""
    return f"{version}-{sha256_of(payload)[:12]}"


def _entry_text(lock, payload):
    """How a warning names the entry in *lock* that pinned *payload*."""
    return f"the entry in {lock} (pin {sha256_of(payload)[:12]}...)"


def _assert_others(converter):
    for name, version, url, payload, label in (
        ("alphapkg", "1.0.0", URL_A, A, "A"),
        ("gammapkg", "3.0.0", URL_C, C, "C"),
    ):
        directory = harvest_dir(converter, name, version)
        assert (directory / "Cargo.lock").read_bytes() == cargo_lock_of(label), name
        assert manifest_of(converter, name, version) == expected_manifest(
            name, version, url, payload
        ), name


def _assert_directories(converter, name, *expected):
    """The package directory of *name* holds exactly the version directories."""
    parent = converter.results_dir.joinpath(HARVEST_DIR_NAME, name)
    assert sorted(p.name for p in parent.iterdir()) == sorted(expected)


def _assert_holds(converter, name, directory_name, files, manifest):
    """The harvest directory holds exactly *files* (name to bytes) and *manifest*."""
    directory = harvest_dir(converter, name, directory_name)
    assert sorted(path.name for path in directory.iterdir()) == sorted(
        [*files, HARVEST_MANIFEST_NAME]
    )
    for file_name, data in files.items():
        assert (directory / file_name).read_bytes() == data, file_name
    assert manifest_of(converter, name, directory_name) == manifest


def _assert_first_harvest(converter):
    """samepkg 1.0.0 as the first lock entry harvested it: S1's file, S1's manifest."""
    _assert_holds(
        converter,
        "samepkg",
        "1.0.0",
        {"Cargo.lock": cargo_lock_of("S1")},
        expected_manifest("samepkg", "1.0.0", URL_S1, S1),
    )


def _assert_later_harvest(converter, payload, url, files, name="samepkg"):
    """The pin-qualified directory of *payload* holds *files* and its own manifest."""
    _assert_holds(
        converter,
        name,
        _pin_directory(payload),
        files,
        expected_manifest(name, "1.0.0", url, payload, lockfiles=sorted(files)),
    )


def _split_warnings(capture):
    """The warnings that say a harvest was written beside another pin's."""
    return [
        record
        for record in ash_warnings(capture)
        if "sdist harvest of" in record.getMessage()
    ]


def _assert_beside_named(capture, name, later, earlier):
    """One warning names the later entry, the entry it sits beside and its directory.

    *later* and *earlier* are each (lock display, sdist payload).
    """
    later_lock, later_payload = later
    earlier_lock, earlier_payload = earlier
    pin = sha256_of(later_payload)[:12]
    return assert_ash_warning_naming(
        capture,
        f"sdist harvest of {name} 1.0.0",
        f"the lock entry in {later_lock} (pin {pin}...)",
        f"pins a different sdist from {_entry_text(earlier_lock, earlier_payload)}",
        f"harvested into sdist-locks/{name}/1.0.0-{pin}/",
        "with its own manifest",
        "both archives are harvested",
    )


def test_a_later_pin_for_the_same_name_and_version_is_harvested_into_its_own_directory(
    tmp_path, monkeypatch, capture
):
    served = _served()
    converter = harvester(tmp_path, monkeypatch, _two_lockfiles(), served=served)

    converter.convert()

    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", S2), ("uv.lock", S1))
    assert len(_split_warnings(capture)) == 1
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


def test_a_later_pin_inside_one_lockfile_gets_its_own_directory(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
                _entry("samepkg", "1.0.0", S2, URL_S2),
            ]
        ),
        "sub/uv.lock": uv_lock_text([_entry("gammapkg", "3.0.0", C)]),
    }
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("uv.lock", S2), ("uv.lock", S1))
    assert len(_split_warnings(capture)) == 1
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


def test_archives_that_ship_different_lockfiles_each_keep_their_own_directory(
    tmp_path, monkeypatch, capture
):
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, _disjoint_lockfiles(), served=served)

    converter.convert()

    _assert_first_harvest(converter)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(GO_ONLY))
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", GO_ONLY), ("uv.lock", S1))
    assert len(_split_warnings(capture)) == 1
    assert served.calls == [URL_S1, URL_S2]


def test_three_pins_of_one_name_and_version_give_three_directories(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", GO_ONLY, URL_S2)]),
        "other/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", NPM_ONLY, URL_S3),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = ServedSdists(
        {URL_A: A, URL_S1: S1, URL_S2: GO_ONLY, URL_S3: NPM_ONLY, URL_C: C}
    )
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_later_harvest(converter, NPM_ONLY, URL_S3, {"package-lock.json": NPM_LOCK})
    _assert_directories(
        converter,
        "samepkg",
        "1.0.0",
        _pin_directory(GO_ONLY),
        _pin_directory(NPM_ONLY),
    )
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", GO_ONLY), ("uv.lock", S1))
    _assert_beside_named(
        capture, "samepkg", ("other/uv.lock", NPM_ONLY), ("uv.lock", S1)
    )
    assert len(_split_warnings(capture)) == 2
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_S3, URL_C]


def test_a_third_pin_that_ships_the_first_lockfile_does_not_write_over_it(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", GO_ONLY, URL_S2)]),
        "other/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", S3, URL_S3),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = ServedSdists({URL_A: A, URL_S1: S1, URL_S2: GO_ONLY, URL_S3: S3, URL_C: C})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_later_harvest(converter, S3, URL_S3, {"Cargo.lock": cargo_lock_of("S3")})
    _assert_directories(
        converter, "samepkg", "1.0.0", _pin_directory(GO_ONLY), _pin_directory(S3)
    )
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", GO_ONLY), ("uv.lock", S1))
    _assert_beside_named(capture, "samepkg", ("other/uv.lock", S3), ("uv.lock", S1))
    assert len(_split_warnings(capture)) == 2
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_S3, URL_C]


def test_the_same_directories_are_chosen_again_on_a_run_served_from_the_cache(
    tmp_path, monkeypatch, capture
):
    first_served = _served()
    harvester(tmp_path, monkeypatch, _two_lockfiles(), served=first_served).convert()
    assert first_served.calls == [URL_A, URL_S1, URL_S2, URL_C]
    capture.clear()
    served = ServedSdists({})
    converter = harvester(tmp_path, monkeypatch, _two_lockfiles(), served=served)

    converter.convert()

    assert served.calls == []
    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", S2), ("uv.lock", S1))
    assert len(_split_warnings(capture)) == 1


def _assert_the_first_harvest_alone(converter, capture, later_payload, cause):
    """The first harvest is as it was, no directory exists for the later pin, the
    later entry has its own record, and no warning says it was harvested."""
    _assert_first_harvest(converter)
    _assert_directories(converter, "samepkg", "1.0.0")
    (record,) = converter.refused_inputs
    assert record.path == "sub/uv.lock"
    assert record.reason == (
        f"ash-sbom-harvest-skipped: {cause}; the SBOM does not cover the embedded "
        f"lockfiles of: samepkg 1.0.0 ({sha256_of(later_payload)[:12]}...)"
    )
    assert not _split_warnings(capture)


def test_a_later_pin_whose_download_does_not_match_leaves_the_first_harvest_alone(
    tmp_path, monkeypatch, capture
):
    tampered = bytes([S2[0] ^ 1]) + S2[1:]
    served = ServedSdists({URL_S1: S1, URL_S2: tampered})
    lockfiles = _first_and_later(sdist_for("samepkg", "1.0.0", S2, URL_S2))
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_the_first_harvest_alone(
        converter,
        capture,
        S2,
        "the fetched sdist did not match the lock's sha256 pin; nothing was extracted",
    )
    assert served.calls == [URL_S1, URL_S2]


def test_a_later_pin_claimed_over_the_size_bound_leaves_the_first_harvest_alone(
    tmp_path, monkeypatch, capture
):
    limit_mb = get_default_config().scanners.syft.options.sdist_harvest.max_sdist_mb
    claimed = {
        **sdist_for("samepkg", "1.0.0", S2, URL_S2),
        "size": limit_mb * 1024 * 1024 + 1,
    }
    lockfiles = _first_and_later(claimed)
    served = ServedSdists({URL_S1: S1})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_the_first_harvest_alone(
        converter,
        capture,
        S2,
        "its pinned sdist is larger than the configured bound "
        "(scanners.syft.options.sdist_harvest.max_sdist_mb)",
    )
    assert served.calls == [URL_S1]


def test_a_later_pin_whose_sdist_ships_no_lockfile_leaves_the_first_harvest_alone(
    tmp_path, monkeypatch, capture
):
    served = ServedSdists({URL_S1: S1, URL_S2: NO_LOCKFILE})
    lockfiles = _first_and_later(sdist_for("samepkg", "1.0.0", NO_LOCKFILE, URL_S2))
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_the_first_harvest_alone(
        converter,
        capture,
        NO_LOCKFILE,
        "its sdist ships no recognized embedded lockfile "
        "(Cargo.lock, go.sum, package-lock.json)",
    )
    assert served.calls == [URL_S1, URL_S2]


def test_names_that_differ_only_by_case_are_one_destination_and_both_are_harvested(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("Samepkg", "1.0.0", UPPER, URL_UPPER)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S2, URL_S2)]),
    }
    served = ServedSdists({URL_UPPER: UPPER, URL_S2: S2})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_holds(
        converter,
        "Samepkg",
        "1.0.0",
        {"Cargo.lock": cargo_lock_of("U")},
        expected_manifest("Samepkg", "1.0.0", URL_UPPER, UPPER),
    )
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    assert converter.refused_inputs == []
    _assert_beside_named(capture, "samepkg", ("sub/uv.lock", S2), ("uv.lock", UPPER))
    assert len(_split_warnings(capture)) == 1
    assert served.calls == [URL_UPPER, URL_S2]


def test_an_entry_whose_two_directories_are_held_by_other_pins_is_recorded_not_written(
    tmp_path, monkeypatch, capture
):
    crafted = _pin_directory(S3)
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", crafted, GO_ONLY, URL_S2)]),
        "other/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S3, URL_S3)]),
    }
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_first_harvest(converter)
    _assert_holds(
        converter,
        "samepkg",
        crafted,
        {"go.sum": GO_SUM},
        expected_manifest("samepkg", crafted, URL_S2, GO_ONLY, lockfiles=("go.sum",)),
    )
    _assert_directories(converter, "samepkg", "1.0.0", crafted)
    (record,) = converter.refused_inputs
    assert record.path == "other/uv.lock"
    assert record.reason == (
        "ash-sbom-harvest-skipped: the two harvest directories it could use are "
        "already held by other sdist pins, so nothing was written over them; the "
        "SBOM does not cover the embedded lockfiles of: "
        f"samepkg 1.0.0 ({sha256_of(S3)[:12]}...)"
    )
    assert_ash_warning_naming(
        capture, "Skipped converter input 'other/uv.lock'", "ash-sbom-harvest-skipped"
    )
    assert not _split_warnings(capture)
    assert served.calls == [URL_S1, URL_S2]


def _report_with_crates_at(*placed):
    """An SBOM model with one crate per (name, location), as syft lists them."""
    return CycloneDXReport.model_validate(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": f"pkg:cargo/{name}@0.1.0",
                    "name": name,
                    "version": "0.1.0",
                    "purl": f"pkg:cargo/{name}@0.1.0",
                    "properties": [
                        {"name": "syft:package:language", "value": "rust"},
                        {"name": "syft:location:0:path", "value": location},
                    ],
                }
                for name, location in placed
            ],
        }
    )


def _location(converter, path):
    """*path* as syft spells a location: from the root of the converted target."""
    return "/" + path.relative_to(converter.results_dir).as_posix()


def _properties_of(report, name):
    (component,) = [c for c in report.components or [] if c.name == name]
    return {prop.name: prop.value for prop in component.properties or []}


def _assert_stamped_as(properties, payload, url):
    assert properties[PROPERTY_SDIST_SHA256] == sha256_of(payload)
    assert properties[PROPERTY_PARENT_PURL] == "pkg:pypi/samepkg@1.0.0"
    assert properties[PROPERTY_SOURCE_URL] == url


LATER_ARCHIVES = {
    "other-lockfile-name": (GO_ONLY, "go.sum", GO_SUM),
    "same-lockfile-name": (S2, "Cargo.lock", cargo_lock_of("S2")),
}


@pytest.mark.parametrize("case", sorted(LATER_ARCHIVES))
def test_each_directory_is_stamped_from_its_own_manifest(tmp_path, monkeypatch, case):
    later, file_name, data = LATER_ARCHIVES[case]
    lockfiles = _first_and_later(sdist_for("samepkg", "1.0.0", later, URL_S2))
    served = ServedSdists({URL_S1: S1, URL_S2: later})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    first = harvest_dir(converter, "samepkg", "1.0.0")
    second = harvest_dir(converter, "samepkg", _pin_directory(later))
    assert (first / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert (second / file_name).read_bytes() == data
    report = _report_with_crates_at(
        ("firstcrate", _location(converter, first / "Cargo.lock")),
        ("latercrate", _location(converter, second / file_name)),
    )

    assert stamp_harvested_components(report, converter.results_dir) == 2

    assert [c.name for c in report.components] == ["firstcrate", "latercrate"]
    _assert_stamped_as(_properties_of(report, "firstcrate"), S1, URL_S1)
    _assert_stamped_as(_properties_of(report, "latercrate"), later, URL_S2)
    assert served.calls == [URL_S1, URL_S2]


def test_the_manifests_of_both_directories_are_read_under_their_directory_names(
    tmp_path, monkeypatch
):
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, _disjoint_lockfiles(), served=served)

    converter.convert()

    found = harvest_manifests_under(converter.results_dir)

    later = ("samepkg", _pin_directory(GO_ONLY))
    assert sorted(found) == sorted([("samepkg", "1.0.0"), later])
    assert found[("samepkg", "1.0.0")].sdist_sha256 == sha256_of(S1)
    assert found[later].sdist_sha256 == sha256_of(GO_ONLY)
    assert found[later].version == "1.0.0"
    assert served.calls == [URL_S1, URL_S2]


FIRST_FILE = {"Cargo.lock": cargo_lock_of("CN")}
BOTH_FILES = {**FIRST_FILE, "package-lock.json": NPM_LOCK}
#: The write that fails once, by the file it writes, and what the harvest has
#: written into its directory by then: the first of the archive's two lockfiles,
#: or both of them when the manifest, which comes last, is the write that fails.
FAILED_WRITES = {
    "second-lockfile": ("package-lock.json", FIRST_FILE),
    "manifest": (HARVEST_MANIFEST_NAME, BOTH_FILES),
}


def _warning_texts(capture):
    """The text of every WARNING-or-higher record the ash logger wrote."""
    return [record.getMessage() for record in ash_warnings(capture)]


def _assert_leftover(converter, name, directory_name, files):
    """The harvest directory holds exactly *files* (name to bytes) and no manifest."""
    directory = harvest_dir(converter, name, directory_name)
    assert sorted(path.name for path in directory.iterdir()) == sorted(files)
    for file_name, data in files.items():
        assert (directory / file_name).read_bytes() == data, file_name


def _assert_both_files_harvested(converter, directory_name, url):
    """The directory holds both lockfiles of the two-lockfile archive, and a
    manifest that lists them."""
    _assert_holds(
        converter,
        "samepkg",
        directory_name,
        BOTH_FILES,
        expected_manifest(
            "samepkg", "1.0.0", url, CARGO_AND_NPM, lockfiles=sorted(BOTH_FILES)
        ),
    )


def _assert_failed_entry_recorded(converter, capture, lock, payload):
    """The entry whose write failed has its own record, which names the error's
    type and nothing it said."""
    (record,) = converter.refused_inputs
    assert record.path == lock
    assert record.reason == (
        "ash-sbom-harvest-skipped: the harvest raised OSError; the SBOM does not "
        "cover the embedded lockfiles of: "
        f"samepkg 1.0.0 ({sha256_of(payload)[:12]}...)"
    )
    assert_ash_warning_naming(
        capture, f"Skipped converter input '{lock}'", "the harvest raised OSError"
    )
    assert_not_echoed(ash_messages(capture))


def _assert_beside_named_after_a_failure(capture, name, later, earlier):
    """One warning names the later entry, the entry whose write failed and the
    later entry's directory, and says that harvest did not complete.

    *later* and *earlier* are each (lock display, sdist payload).
    """
    later_lock, later_payload = later
    earlier_lock, earlier_payload = earlier
    pin = sha256_of(later_payload)[:12]
    record = assert_ash_warning_naming(
        capture,
        f"sdist harvest of {name} 1.0.0",
        f"the lock entry in {later_lock} (pin {pin}...)",
        f"pins a different sdist from {_entry_text(earlier_lock, earlier_payload)}",
        f"harvested into sdist-locks/{name}/1.0.0-{pin}/",
        "with its own manifest",
        "the earlier entry's harvest did not complete",
        "recorded as skipped on its own",
        f"any file it wrote stays in sdist-locks/{name}/1.0.0/",
    )
    assert "both archives" not in record.getMessage()
    return record


@pytest.mark.parametrize("failing", sorted(FAILED_WRITES))
def test_a_later_pin_is_not_written_beside_the_files_an_earlier_failed_write_left(
    tmp_path, monkeypatch, capture, failing
):
    file_name, leftover = FAILED_WRITES[failing]
    failed = fail_one_write(
        monkeypatch, ("samepkg", "1.0.0", file_name), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", GO_ONLY, URL_S2),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = ServedSdists({URL_A: A, URL_S1: CARGO_AND_NPM, URL_S2: GO_ONLY, URL_C: C})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == [file_name]
    _assert_others(converter)
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(GO_ONLY))
    _assert_leftover(converter, "samepkg", "1.0.0", leftover)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_failed_entry_recorded(converter, capture, "uv.lock", CARGO_AND_NPM)
    _assert_beside_named_after_a_failure(
        capture, "samepkg", ("sub/uv.lock", GO_ONLY), ("uv.lock", CARGO_AND_NPM)
    )
    assert len(_split_warnings(capture)) == 1
    assert all("both archives" not in text for text in _warning_texts(capture))
    left_in = harvest_dir(converter, "samepkg", "1.0.0")
    later_in = harvest_dir(converter, "samepkg", _pin_directory(GO_ONLY))
    leftover_location = _location(converter, left_in / "Cargo.lock")
    report = _report_with_crates_at(
        ("leftovercrate", leftover_location),
        ("latercrate", _location(converter, later_in / "go.sum")),
    )

    assert stamp_harvested_components(report, converter.results_dir) == 1

    assert [c.name for c in report.components] == ["leftovercrate", "latercrate"]
    assert _properties_of(report, "leftovercrate") == {
        "syft:package:language": "rust",
        "syft:location:0:path": leftover_location,
    }
    _assert_stamped_as(_properties_of(report, "latercrate"), GO_ONLY, URL_S2)
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


@pytest.mark.parametrize("failing", sorted(FAILED_WRITES))
def test_a_repeat_of_the_pin_whose_write_failed_writes_the_same_directory_in_full(
    tmp_path, monkeypatch, capture, failing
):
    file_name = FAILED_WRITES[failing][0]
    failed = fail_one_write(
        monkeypatch, ("samepkg", "1.0.0", file_name), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = ServedSdists({URL_A: A, URL_S1: CARGO_AND_NPM, URL_C: C})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == [file_name]
    _assert_others(converter)
    _assert_both_files_harvested(converter, "1.0.0", URL_S1)
    _assert_directories(converter, "samepkg", "1.0.0")
    _assert_failed_entry_recorded(converter, capture, "uv.lock", CARGO_AND_NPM)
    assert not _split_warnings(capture)
    assert served.calls == [URL_A, URL_S1, URL_C]


def test_a_later_pins_failed_first_write_still_gets_its_split_named_once(
    tmp_path, monkeypatch, capture
):
    pin_directory = _pin_directory(CARGO_AND_NPM)
    failed = fail_one_write(
        monkeypatch, ("samepkg", pin_directory, "package-lock.json"), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text(
            [_entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S2)]
        ),
        "other/uv.lock": uv_lock_text(
            [_entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S2)]
        ),
    }
    served = ServedSdists({URL_S1: S1, URL_S2: CARGO_AND_NPM})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == ["package-lock.json"]
    _assert_first_harvest(converter)
    _assert_both_files_harvested(converter, pin_directory, URL_S2)
    _assert_directories(converter, "samepkg", "1.0.0", pin_directory)
    _assert_failed_entry_recorded(converter, capture, "sub/uv.lock", CARGO_AND_NPM)
    _assert_beside_named(
        capture, "samepkg", ("other/uv.lock", CARGO_AND_NPM), ("uv.lock", S1)
    )
    assert len(_split_warnings(capture)) == 1
    assert served.calls == [URL_S1, URL_S2]


def test_a_directory_a_repeat_wrote_in_full_is_named_as_a_complete_harvest(
    tmp_path, monkeypatch, capture
):
    failed = fail_one_write(
        monkeypatch, ("samepkg", "1.0.0", "package-lock.json"), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1)]),
        "sub/uv.lock": uv_lock_text(
            [_entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1)]
        ),
        "other/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", GO_ONLY, URL_S2)]),
    }
    served = ServedSdists({URL_S1: CARGO_AND_NPM, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == ["package-lock.json"]
    _assert_both_files_harvested(converter, "1.0.0", URL_S1)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_directories(converter, "samepkg", "1.0.0", _pin_directory(GO_ONLY))
    _assert_failed_entry_recorded(converter, capture, "uv.lock", CARGO_AND_NPM)
    _assert_beside_named(
        capture, "samepkg", ("other/uv.lock", GO_ONLY), ("sub/uv.lock", CARGO_AND_NPM)
    )
    assert len(_split_warnings(capture)) == 1
    assert all("did not complete" not in text for text in _warning_texts(capture))
    assert served.calls == [URL_S1, URL_S2]


def test_the_same_pin_twice_is_one_harvest_and_no_report(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", S1, URL_S1),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert converter.refused_inputs == []
    assert served.calls == [URL_A, URL_S1, URL_C]
    assert_no_ash_warning(capture)


def test_distinct_entries_harvest_without_any_report(tmp_path, monkeypatch, capture):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("alphapkg", "1.0.0", A),
                _entry("samepkg", "1.0.0", S1, URL_S1),
            ]
        ),
        "sub/uv.lock": uv_lock_text([_entry("gammapkg", "3.0.0", C)]),
    }
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert converter.refused_inputs == []
    assert served.calls == [URL_A, URL_S1, URL_C]
    assert_no_ash_warning(capture)
