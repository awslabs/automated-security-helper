"""Two or more lock entries for one name and version that pin different sdists.

A name and version whose lock entries pin one sdist is harvested into
``sdist-locks/<name>/<version>/``. When they pin more than one, every pin is
harvested into ``sdist-locks/<name>/<version>~<prefix>/`` with a manifest of its
own, whatever happened to the other entries and in whatever order the lock files
are read, so every archive is read, no harvest writes over another's files, and
each file's provenance comes from the manifest in its own directory. Each entry
written there is named in one warning. A directory is held from the moment a
harvest starts writing it: an entry whose write fails part-way leaves what it
wrote with no manifest, a repeat of its pin writes the directory in full, and a
repeat of a pin whose directory is complete writes nothing. An entry that is
skipped for any reason holds no directory. Were one directory ever given to two
pins, the second is recorded as skipped and written nowhere. Each converter test
asserts the exact URLs fetched, so a fetch it did not expect fails it.
"""

import json

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.converters import (
    sdist_lock_harvester as harvester_module,
)
from automated_security_helper.schemas.cyclonedx_bom_1_6_schema import CycloneDXReport
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
    PACKAGE_IDENTIFIER_RE,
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
    ANY_COMPONENT,
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    expected_manifest,
    expected_manifest_for_pin,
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
    warm_cache_entry,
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
URL_UPPER_REPEAT = "https://mirror.test.invalid/Samepkg-1.0.0.tar.gz"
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


def _qualified(pin, version="1.0.0", length=12):
    """The directory a pin gets when the lock entries pin its name and version more
    than once: the version, a ``~`` and the first *length* hex digits of the pin."""
    return f"{version}~{pin[:length]}"


def _pin_directory(payload, version="1.0.0"):
    """The directory the pin of *payload* gets: its first 12 hex digits name it,
    because no two payloads here share them."""
    return _qualified(sha256_of(payload), version)


def _old_style_name(payload, version="1.0.0"):
    """The directory name an earlier harvest chose; a version can spell it."""
    return f"{version}-{sha256_of(payload)[:12]}"


def _qualified_text(name, lock, pin, count, *, prefix_length=12, version="1.0.0"):
    """The warning for the entry in *lock* that pins *pin* and was written into its
    pin-qualified directory, when the lock entries pin *count* different sdists."""
    prefix = pin[:prefix_length]
    return (
        f"sdist harvest of {name} {version}: the lock entries pin {count} "
        "different sdists for this name and version, so the entry in "
        f"{lock} (pin {pin[:12]}...) was harvested into "
        f"{HARVEST_DIR_NAME}/{name}/{version}~{prefix}/ with its own manifest"
    )


def _warning_for(lock, payload, count=2, name="samepkg"):
    return _qualified_text(name, lock, sha256_of(payload), count)


def _harvest_warnings(capture):
    """The text of each warning that names a harvest, in the order it was written."""
    texts = [record.getMessage() for record in ash_warnings(capture)]
    return [text for text in texts if text.startswith("sdist harvest of")]


def _assert_harvest_warnings(capture, *expected):
    assert _harvest_warnings(capture) == list(expected)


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
    """samepkg 1.0.0 as the first lock entry harvested it, in the directory its pin
    gets: S1's file, S1's manifest."""
    _assert_holds(
        converter,
        "samepkg",
        _pin_directory(S1),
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


def test_each_pin_of_a_name_and_version_is_harvested_into_its_own_directory(
    tmp_path, monkeypatch, capture
):
    served = _served()
    converter = harvester(tmp_path, monkeypatch, _two_lockfiles(), served=served)

    converter.convert()

    _assert_others(converter)
    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    _assert_directories(converter, "samepkg", _pin_directory(S1), _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("sub/uv.lock", S2)
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


def test_two_pins_inside_one_lockfile_each_get_their_own_directory(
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
    _assert_directories(converter, "samepkg", _pin_directory(S1), _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("uv.lock", S2)
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


def test_archives_that_ship_different_lockfiles_each_keep_their_own_directory(
    tmp_path, monkeypatch, capture
):
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, _disjoint_lockfiles(), served=served)

    converter.convert()

    _assert_first_harvest(converter)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_directories(
        converter, "samepkg", _pin_directory(S1), _pin_directory(GO_ONLY)
    )
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("sub/uv.lock", GO_ONLY)
    )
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
        _pin_directory(S1),
        _pin_directory(GO_ONLY),
        _pin_directory(NPM_ONLY),
    )
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture,
        _warning_for("uv.lock", S1, 3),
        _warning_for("sub/uv.lock", GO_ONLY, 3),
        _warning_for("other/uv.lock", NPM_ONLY, 3),
    )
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
        converter,
        "samepkg",
        _pin_directory(S1),
        _pin_directory(GO_ONLY),
        _pin_directory(S3),
    )
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture,
        _warning_for("uv.lock", S1, 3),
        _warning_for("sub/uv.lock", GO_ONLY, 3),
        _warning_for("other/uv.lock", S3, 3),
    )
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
    _assert_directories(converter, "samepkg", _pin_directory(S1), _pin_directory(S2))
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("sub/uv.lock", S2)
    )


def _assert_the_first_harvest_alone(converter, capture, later_payload, cause):
    """The first pin is harvested into its own directory, no directory exists for
    the later pin, the later entry has its own record, and the one warning names
    the first pin's harvest: the later pin counts in the group even though it is
    skipped."""
    _assert_first_harvest(converter)
    _assert_directories(converter, "samepkg", _pin_directory(S1))
    (record,) = converter.refused_inputs
    assert record.path == "sub/uv.lock"
    assert record.reason == (
        f"ash-sbom-harvest-skipped: {cause}; the SBOM does not cover the embedded "
        f"lockfiles of: samepkg 1.0.0 ({sha256_of(later_payload)[:12]}...)"
    )
    _assert_harvest_warnings(capture, _warning_for("uv.lock", S1))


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


def test_a_pin_gets_the_same_directory_when_an_earlier_pin_fails_to_fetch(
    tmp_path, monkeypatch, capture
):
    tampered = bytes([S1[0] ^ 1]) + S1[1:]
    served = ServedSdists({URL_S1: tampered, URL_S2: S2})
    lockfiles = _first_and_later(sdist_for("samepkg", "1.0.0", S2, URL_S2))
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_directories(converter, "samepkg", _pin_directory(S2))
    assert not harvest_dir(converter, "samepkg", "1.0.0").exists()
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    (record,) = converter.refused_inputs
    assert record.path == "uv.lock"
    assert record.reason == (
        "ash-sbom-harvest-skipped: the fetched sdist did not match the lock's sha256 "
        "pin; nothing was extracted; the SBOM does not cover the embedded lockfiles "
        f"of: samepkg 1.0.0 ({sha256_of(S1)[:12]}...)"
    )
    _assert_harvest_warnings(capture, _warning_for("sub/uv.lock", S2))
    assert served.calls == [URL_S1, URL_S2]


def _directories_by_pin(converter, name="samepkg"):
    """The version directories of *name*, each read through its manifest: the sdist
    pin it was written for, mapped to its directory's name."""
    parent = converter.results_dir.joinpath(HARVEST_DIR_NAME, name)
    found = {}
    for directory in sorted(parent.iterdir()):
        manifest = json.loads(
            (directory / HARVEST_MANIFEST_NAME).read_text(encoding="utf-8")
        )
        found[manifest["sdist_sha256"]] = directory.name
    return found


def test_a_pin_gets_the_same_directory_in_either_order_of_the_lock_files(
    tmp_path, monkeypatch
):
    locks = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S2, URL_S2)]),
    }
    found = {}
    for label, order in (
        ("forward", ["uv.lock", "sub/uv.lock"]),
        ("reverse", ["sub/uv.lock", "uv.lock"]),
    ):
        base = tmp_path / label
        base.mkdir()
        served = ServedSdists({URL_S1: S1, URL_S2: S2})
        converter = harvester(
            base, monkeypatch, {name: locks[name] for name in order}, served=served
        )
        converter.convert()
        found[label] = _directories_by_pin(converter)

    assert found["forward"] == {
        sha256_of(S1): _pin_directory(S1),
        sha256_of(S2): _pin_directory(S2),
    }
    assert found["reverse"] == found["forward"]


def test_names_that_differ_only_by_case_share_one_group_and_each_pin_is_harvested(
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
        _pin_directory(UPPER),
        {"Cargo.lock": cargo_lock_of("U")},
        expected_manifest("Samepkg", "1.0.0", URL_UPPER, UPPER),
    )
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture,
        _qualified_text("Samepkg", "uv.lock", sha256_of(UPPER), 2),
        _warning_for("sub/uv.lock", S2),
    )
    assert served.calls == [URL_UPPER, URL_S2]


def test_names_that_differ_only_by_case_with_one_pin_share_the_holders_directory(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("Samepkg", "1.0.0", UPPER, URL_UPPER)]),
        "sub/uv.lock": uv_lock_text(
            [_entry("samepkg", "1.0.0", UPPER, URL_UPPER_REPEAT)]
        ),
    }
    served = ServedSdists({URL_UPPER: UPPER})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    sdist_locks = converter.results_dir.joinpath(HARVEST_DIR_NAME)
    assert sorted(p.name for p in sdist_locks.iterdir()) == ["Samepkg"]
    _assert_directories(converter, "Samepkg", "1.0.0")
    _assert_holds(
        converter,
        "Samepkg",
        "1.0.0",
        {"Cargo.lock": cargo_lock_of("U")},
        expected_manifest("Samepkg", "1.0.0", URL_UPPER, UPPER),
    )
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)
    assert served.calls == [URL_UPPER]


def test_a_version_that_spells_an_old_style_pin_name_gets_its_own_directory(
    tmp_path, monkeypatch, capture
):
    crafted = _old_style_name(S3)
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", crafted, GO_ONLY, URL_S2)]),
        "other/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S3, URL_S3)]),
    }
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY, URL_S3: S3})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S3, URL_S3, {"Cargo.lock": cargo_lock_of("S3")})
    _assert_holds(
        converter,
        "samepkg",
        crafted,
        {"go.sum": GO_SUM},
        expected_manifest("samepkg", crafted, URL_S2, GO_ONLY, lockfiles=("go.sum",)),
    )
    _assert_directories(
        converter, "samepkg", _pin_directory(S1), _pin_directory(S3), crafted
    )
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("other/uv.lock", S3)
    )
    assert served.calls == [URL_S1, URL_S2, URL_S3]


def test_a_version_spelling_an_old_style_name_does_not_block_a_pin_after_a_failure(
    tmp_path, monkeypatch, capture
):
    crafted = _old_style_name(GO_ONLY)
    failed = fail_one_write(
        monkeypatch, ("samepkg", ANY_COMPONENT, "package-lock.json"), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", crafted, S2, URL_S2)]),
        "sub/uv.lock": uv_lock_text(
            [_entry("samepkg", "1.0.0", CARGO_AND_NPM, URL_S1)]
        ),
        "other/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", GO_ONLY, URL_S3)]),
    }
    served = ServedSdists({URL_S2: S2, URL_S1: CARGO_AND_NPM, URL_S3: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == ["package-lock.json"]
    leftover_directory = _pin_directory(CARGO_AND_NPM)
    _assert_directories(
        converter,
        "samepkg",
        crafted,
        leftover_directory,
        _pin_directory(GO_ONLY),
    )
    _assert_later_harvest(converter, GO_ONLY, URL_S3, {"go.sum": GO_SUM})
    _assert_holds(
        converter,
        "samepkg",
        crafted,
        {"Cargo.lock": cargo_lock_of("S2")},
        expected_manifest("samepkg", crafted, URL_S2, S2),
    )
    _assert_leftover(converter, "samepkg", leftover_directory, FIRST_FILE)
    _assert_failed_entry_recorded(
        converter, capture, "sub/uv.lock", sha256_of(CARGO_AND_NPM)
    )
    _assert_harvest_warnings(capture, _warning_for("other/uv.lock", GO_ONLY))
    assert all(
        harvester_module._NO_FREE_DIRECTORY not in text
        for text in ash_messages(capture)
    )
    crafted_in = harvest_dir(converter, "samepkg", crafted)
    leftover_in = harvest_dir(converter, "samepkg", leftover_directory)
    later_in = harvest_dir(converter, "samepkg", _pin_directory(GO_ONLY))
    leftover_location = _location(converter, leftover_in / "Cargo.lock")
    report = _report_with_crates_at(
        ("craftedcrate", _location(converter, crafted_in / "Cargo.lock")),
        ("latercrate", _location(converter, later_in / "go.sum")),
        ("leftovercrate", leftover_location),
    )

    assert stamp_harvested_components(report, converter.results_dir) == 2

    _assert_stamped_as(
        _properties_of(report, "craftedcrate"), S2, URL_S2, version=crafted
    )
    _assert_stamped_as(_properties_of(report, "latercrate"), GO_ONLY, URL_S3)
    assert _properties_of(report, "leftovercrate") == {
        "syft:package:language": "rust",
        "syft:location:0:path": leftover_location,
    }
    assert served.calls == [URL_S2, URL_S1, URL_S3]


def test_a_version_that_spells_a_pins_old_style_name_keeps_its_own_manifest(
    tmp_path, monkeypatch, capture
):
    crafted = _old_style_name(S2)
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S2, URL_S2)]),
        "other/uv.lock": uv_lock_text([_entry("samepkg", crafted, S2, URL_S3)]),
    }
    served = ServedSdists({URL_S1: S1, URL_S2: S2})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_first_harvest(converter)
    _assert_later_harvest(converter, S2, URL_S2, {"Cargo.lock": cargo_lock_of("S2")})
    _assert_holds(
        converter,
        "samepkg",
        crafted,
        {"Cargo.lock": cargo_lock_of("S2")},
        expected_manifest("samepkg", crafted, URL_S3, S2),
    )
    _assert_directories(
        converter, "samepkg", _pin_directory(S1), _pin_directory(S2), crafted
    )
    assert converter.refused_inputs == []
    _assert_harvest_warnings(
        capture, _warning_for("uv.lock", S1), _warning_for("sub/uv.lock", S2)
    )
    pin_in = harvest_dir(converter, "samepkg", _pin_directory(S2))
    crafted_in = harvest_dir(converter, "samepkg", crafted)
    report = _report_with_crates_at(
        ("pincrate", _location(converter, pin_in / "Cargo.lock")),
        ("craftedcrate", _location(converter, crafted_in / "Cargo.lock")),
    )

    assert stamp_harvested_components(report, converter.results_dir) == 2

    _assert_stamped_as(_properties_of(report, "pincrate"), S2, URL_S2)
    _assert_stamped_as(
        _properties_of(report, "craftedcrate"), S2, URL_S3, version=crafted
    )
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


def _properties(component):
    return {prop.name: prop.value for prop in component.properties or []}


def _properties_of(report, name):
    (component,) = [c for c in report.components or [] if c.name == name]
    return _properties(component)


def _assert_stamped_as(properties, payload, url, version="1.0.0"):
    assert properties[PROPERTY_SDIST_SHA256] == sha256_of(payload)
    assert properties[PROPERTY_PARENT_PURL] == f"pkg:pypi/samepkg@{version}"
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

    first = harvest_dir(converter, "samepkg", _pin_directory(S1))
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

    first = ("samepkg", _pin_directory(S1))
    later = ("samepkg", _pin_directory(GO_ONLY))
    assert sorted(found) == sorted([first, later])
    assert found[first].sdist_sha256 == sha256_of(S1)
    assert found[later].sdist_sha256 == sha256_of(GO_ONLY)
    assert found[later].version == "1.0.0"
    assert served.calls == [URL_S1, URL_S2]


def _lock_listing_x(label):
    """A Cargo.lock that lists the crate x 0.1.0, and says which archive it is in."""
    text = f'# {label}\nversion = 3\n\n[[package]]\nname = "x"\nversion = "0.1.0"\n'
    return text.encode()


def _report_with_crate_x_in(*locations):
    """An SBOM model that lists the crate x 0.1.0 once per location.

    The components share one purl and each has a bom-ref of its own, with the
    ``package-id`` suffix syft gives a package it finds more than once.
    """
    return CycloneDXReport.model_validate(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": f"pkg:cargo/x@0.1.0?package-id={index:016x}",
                    "name": "x",
                    "version": "0.1.0",
                    "purl": "pkg:cargo/x@0.1.0",
                    "properties": [
                        {"name": "syft:package:language", "value": "rust"},
                        {"name": "syft:location:0:path", "value": location},
                    ],
                }
                for index, location in enumerate(locations)
            ],
        }
    )


def test_one_crate_in_two_harvest_directories_is_stamped_from_each_own_manifest(
    tmp_path, monkeypatch
):
    first = sdist_bytes([regular("samepkg-1.0.0/Cargo.lock", _lock_listing_x("one"))])
    second = sdist_bytes([regular("samepkg-1.0.0/Cargo.lock", _lock_listing_x("two"))])
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", first, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", second, URL_S2)]),
    }
    served = ServedSdists({URL_S1: first, URL_S2: second})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    # Each directory is found from its manifest, never from a computed name.
    found = harvest_manifests_under(converter.results_dir)
    assert len(found) == 2
    keys = {manifest.sdist_sha256: key for key, manifest in found.items()}
    locations = []
    for payload in (first, second):
        package_directory, version_directory = keys[sha256_of(payload)]
        harvested = converter.results_dir.joinpath(
            HARVEST_DIR_NAME, package_directory, version_directory, "Cargo.lock"
        )
        locations.append(_location(converter, harvested))
    report = _report_with_crate_x_in(*locations)

    assert stamp_harvested_components(report, converter.results_dir) == 2

    stamped_first, stamped_second = report.components
    _assert_stamped_as(_properties(stamped_first), first, URL_S1)
    _assert_stamped_as(_properties(stamped_second), second, URL_S2)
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


def _assert_failed_entry_recorded(converter, capture, lock, pin):
    """The entry whose write failed has its own record, which names the error's
    type and nothing it said. *pin* is the sha256 its lock entry gives."""
    (record,) = converter.refused_inputs
    assert record.path == lock
    assert record.reason == (
        "ash-sbom-harvest-skipped: the harvest raised OSError; the SBOM does not "
        "cover the embedded lockfiles of: "
        f"samepkg 1.0.0 ({pin[:12]}...)"
    )
    assert_ash_warning_naming(
        capture, f"Skipped converter input '{lock}'", "the harvest raised OSError"
    )
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("failing", sorted(FAILED_WRITES))
def test_a_later_pin_is_not_written_beside_the_files_an_earlier_failed_write_left(
    tmp_path, monkeypatch, capture, failing
):
    file_name, leftover = FAILED_WRITES[failing]
    failed = fail_one_write(
        monkeypatch, ("samepkg", ANY_COMPONENT, file_name), OSError(CANARY)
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
    left_directory = _pin_directory(CARGO_AND_NPM)
    _assert_directories(converter, "samepkg", left_directory, _pin_directory(GO_ONLY))
    _assert_leftover(converter, "samepkg", left_directory, leftover)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_failed_entry_recorded(
        converter, capture, "uv.lock", sha256_of(CARGO_AND_NPM)
    )
    _assert_harvest_warnings(capture, _warning_for("sub/uv.lock", GO_ONLY))
    left_in = harvest_dir(converter, "samepkg", left_directory)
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
    _assert_failed_entry_recorded(
        converter, capture, "uv.lock", sha256_of(CARGO_AND_NPM)
    )
    assert not _harvest_warnings(capture)
    assert served.calls == [URL_A, URL_S1, URL_C]


def test_the_repeat_that_completes_a_later_pins_failed_write_is_the_entry_named(
    tmp_path, monkeypatch, capture
):
    pin_directory = _pin_directory(CARGO_AND_NPM)
    failed = fail_one_write(
        monkeypatch, ("samepkg", ANY_COMPONENT, "package-lock.json"), OSError(CANARY)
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
    _assert_directories(converter, "samepkg", _pin_directory(S1), pin_directory)
    _assert_failed_entry_recorded(
        converter, capture, "sub/uv.lock", sha256_of(CARGO_AND_NPM)
    )
    _assert_harvest_warnings(
        capture,
        _warning_for("uv.lock", S1),
        _warning_for("other/uv.lock", CARGO_AND_NPM),
    )
    assert served.calls == [URL_S1, URL_S2]


def test_the_repeat_that_completes_the_first_pins_failed_write_is_the_entry_named(
    tmp_path, monkeypatch, capture
):
    failed = fail_one_write(
        monkeypatch, ("samepkg", ANY_COMPONENT, "package-lock.json"), OSError(CANARY)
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
    _assert_both_files_harvested(converter, _pin_directory(CARGO_AND_NPM), URL_S1)
    _assert_later_harvest(converter, GO_ONLY, URL_S2, {"go.sum": GO_SUM})
    _assert_directories(
        converter, "samepkg", _pin_directory(CARGO_AND_NPM), _pin_directory(GO_ONLY)
    )
    _assert_failed_entry_recorded(
        converter, capture, "uv.lock", sha256_of(CARGO_AND_NPM)
    )
    _assert_harvest_warnings(
        capture,
        _warning_for("sub/uv.lock", CARGO_AND_NPM),
        _warning_for("other/uv.lock", GO_ONLY),
    )
    assert served.calls == [URL_S1, URL_S2]


# Pins that no served archive has, so a row can choose them: two that share their
# first 12 hex digits and differ at the 13th, and two that share nothing.
SHARED = "0123456789ab"
PIN_H = "f" * 64
PIN_E = "e" * 64
PIN_P = SHARED + "0" + "c" * 51
PIN_Q = SHARED + "1" + "c" * 51
PIN_FILES = {"Cargo.lock": cargo_lock_of("P"), "package-lock.json": NPM_LOCK}
Q_FILES = {"Cargo.lock": cargo_lock_of("Q")}
GO_FILES = {"go.sum": GO_SUM}
#: Each shape lists its entries in walk order as (pin, the files its warm cache
#: entry holds, a tag for its URL). The one whose files include package-lock.json
#: is the entry whose write fails part-way.
SHAPES = {
    "a-held-pin-a-failed-pin-and-its-twin": (
        (PIN_H, GO_FILES, "h"),
        (PIN_P, PIN_FILES, "p"),
        (PIN_Q, Q_FILES, "q"),
    ),
    "c-a-failed-pin-a-completed-twin-and-its-twin": (
        (PIN_E, PIN_FILES, "e"),
        (PIN_P, GO_FILES, "p"),
        (PIN_Q, Q_FILES, "q"),
    ),
}


def _pinned(pin, tag):
    """A lock entry for samepkg 1.0.0 whose sdist is pinned by *pin* and served
    nowhere: its cache entry is warm, so nothing is fetched."""
    return lock_entry(
        "samepkg",
        "1.0.0",
        sdist={"url": _pinned_url(tag), "hash": f"sha256:{pin}", "size": 1234},
    )


def _pinned_url(tag):
    return f"https://files.test.invalid/samepkg-1.0.0-{tag}.tar.gz"


def _prefix_length(pin):
    """A pin that shares its first 12 digits with another is named by 13."""
    return 13 if pin.startswith(SHARED) else 12


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_two_pins_that_share_twelve_digits_each_get_a_directory_whatever_came_first(
    tmp_path, monkeypatch, capture, shape
):
    entries = SHAPES[shape]
    for pin, files, _tag in entries:
        warm_cache_entry(tmp_path, pin, files)
    failed = fail_one_write(
        monkeypatch, ("samepkg", ANY_COMPONENT, "package-lock.json"), OSError(CANARY)
    )
    lockfiles = {
        "uv.lock": uv_lock_text([_pinned(pin, tag) for pin, _f, tag in entries])
    }
    served = ServedSdists({})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    assert [path.name for path in failed] == ["package-lock.json"]
    directories = {
        pin: _qualified(pin, length=_prefix_length(pin)) for pin, _f, _t in entries
    }
    _assert_directories(converter, "samepkg", *directories.values())
    completed = []
    for pin, files, tag in entries:
        if "package-lock.json" in files:
            failing_pin = pin
            _assert_leftover(
                converter,
                "samepkg",
                directories[pin],
                {"Cargo.lock": files["Cargo.lock"]},
            )
            continue
        _assert_holds(
            converter,
            "samepkg",
            directories[pin],
            files,
            expected_manifest_for_pin(
                "samepkg", "1.0.0", _pinned_url(tag), pin, lockfiles=sorted(files)
            ),
        )
        completed.append(
            _qualified_text(
                "samepkg", "uv.lock", pin, 3, prefix_length=_prefix_length(pin)
            )
        )
    _assert_failed_entry_recorded(converter, capture, "uv.lock", failing_pin)
    assert all(
        harvester_module._NO_FREE_DIRECTORY not in text
        for text in ash_messages(capture)
    )
    _assert_harvest_warnings(capture, *completed)
    assert served.calls == []


def test_a_name_and_version_with_several_pins_never_uses_a_name_a_version_can_spell(
    tmp_path, monkeypatch
):
    in_group = sha256_of(S2)
    crafted = (
        (f"1.0.0-{in_group[:12]}", GO_ONLY),
        (f"1.0.0-{sha256_of(S1)}", NPM_ONLY),
        (f"1.0.0+{in_group}", CARGO_AND_NPM),
    )
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _entry("samepkg", "1.0.0", S1, URL_S1),
                _entry("samepkg", "1.0.0", S2, URL_S2),
                *[_entry("samepkg", version, payload) for version, payload in crafted],
            ]
        )
    }
    payloads = {URL_S1: S1, URL_S2: S2}
    payloads.update({sdist_url("samepkg", version): body for version, body in crafted})
    served = ServedSdists(payloads)
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    found = {}
    parent = converter.results_dir.joinpath(HARVEST_DIR_NAME, "samepkg")
    for directory in sorted(parent.iterdir()):
        record = json.loads(
            (directory / HARVEST_MANIFEST_NAME).read_text(encoding="utf-8")
        )
        found[directory.name] = (record["version"], record["sdist_sha256"])
    group = {name: pin for name, (version, pin) in found.items() if version == "1.0.0"}
    assert sorted(group.values()) == sorted([sha256_of(S1), sha256_of(S2)])
    assert not [name for name in group if PACKAGE_IDENTIFIER_RE.fullmatch(name)]
    for version, payload in crafted:
        assert found[version] == (version, sha256_of(payload))
    assert len(found) == 5


def test_a_directory_held_by_another_pin_is_recorded_and_not_written_over(
    tmp_path, monkeypatch, capture
):
    monkeypatch.setattr(
        harvester_module._HarvestDirectories,
        "version_directory",
        lambda self, package, pin: package.version,
        raising=False,
    )
    lockfiles = _first_and_later(sdist_for("samepkg", "1.0.0", S2, URL_S2))
    served = ServedSdists({URL_S1: S1})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_directories(converter, "samepkg", "1.0.0")
    _assert_holds(
        converter,
        "samepkg",
        "1.0.0",
        {"Cargo.lock": cargo_lock_of("S1")},
        expected_manifest("samepkg", "1.0.0", URL_S1, S1),
    )
    (record,) = converter.refused_inputs
    assert record.path == "sub/uv.lock"
    assert record.reason == (
        f"ash-sbom-harvest-skipped: {harvester_module._NO_FREE_DIRECTORY}; the SBOM "
        "does not cover the embedded lockfiles of: samepkg 1.0.0 "
        f"({sha256_of(S2)[:12]}...)"
    )
    assert not [
        text for text in _harvest_warnings(capture) if sha256_of(S2)[:12] in text
    ]
    assert served.calls == [URL_S1]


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
