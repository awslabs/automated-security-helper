"""Two lock entries for one name and version share one harvest directory.

The second entry pins different sdist bytes than the first, so its harvest
replaces the first one's in the shared directory, as a scan has always read it.
Every other entry is harvested unchanged, nothing is read less than before, and
the replacement is named.
"""

import pytest

from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    expected_manifest,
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
C = cargo_sdist("gammapkg", "3.0.0", "C")
GO_ONLY = sdist_bytes(
    [regular("samepkg-1.0.0/go.sum", b"example.test/mod v1.0.0 h1:abc=\n")]
)
URL_S1 = sdist_url("samepkg", "1.0.0")
URL_S2 = "https://mirror.test.invalid/samepkg-1.0.0.tar.gz"
URL_A = sdist_url("alphapkg", "1.0.0")
URL_C = sdist_url("gammapkg", "3.0.0")


def _entry(name, version, payload, url=None):
    return lock_entry(name, version, sdist=sdist_for(name, version, payload, url))


def _served(second=S2):
    return ServedSdists({URL_A: A, URL_S1: S1, URL_S2: second, URL_C: C})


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


def _assert_same_pin_text(capture, earlier_lock, later_lock, pin_a, pin_b):
    assert_ash_warning_naming(
        capture,
        "sdist harvest of samepkg 1.0.0",
        f"the lock entry in {later_lock} (pin {pin_b[:12]}...)",
        f"replaced the harvest of the entry in {earlier_lock} (pin {pin_a[:12]}...)",
        "the scan reads the later one",
    )


def test_a_later_pin_for_the_same_name_and_version_replaces_the_harvest_and_is_named(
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
                _entry("samepkg", "1.0.0", S2, URL_S2),
                _entry("gammapkg", "3.0.0", C),
            ]
        ),
    }
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S2")
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL_S2, S2
    )
    assert converter.refused_inputs == []
    _assert_same_pin_text(
        capture, "uv.lock", "sub/uv.lock", sha256_of(S1), sha256_of(S2)
    )
    assert sorted(served.calls) == sorted([URL_A, URL_S1, URL_S2, URL_C])


def test_a_later_pin_inside_one_lockfile_is_named_with_that_lockfile(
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
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=_served())

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S2")
    assert converter.refused_inputs == []
    _assert_same_pin_text(capture, "uv.lock", "uv.lock", sha256_of(S1), sha256_of(S2))


def test_when_the_archives_ship_different_lockfiles_the_kept_file_is_named(
    tmp_path, monkeypatch, capture
):
    lockfiles = {
        "uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", S1, URL_S1)]),
        "sub/uv.lock": uv_lock_text([_entry("samepkg", "1.0.0", GO_ONLY, URL_S2)]),
    }
    served = ServedSdists({URL_S1: S1, URL_S2: GO_ONLY})
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert (target / "go.sum").read_bytes() == b"example.test/mod v1.0.0 h1:abc=\n"
    manifest = manifest_of(converter, "samepkg", "1.0.0")
    assert manifest["sdist_url"] == URL_S2
    assert manifest["lockfiles"] == ["go.sum"]
    assert_ash_warning_naming(
        capture,
        "Cargo.lock from the earlier archive stays beside it",
        "the kept files now carry the later archive's provenance",
    )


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
    assert served.calls.count(URL_S1) == 1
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
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=_served())

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)
