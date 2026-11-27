"""Two lock entries for one name and version share one harvest directory.

A later entry that pins different sdist bytes replaces the earlier harvest in
the shared directory, as a scan has always read it. Every other entry is
harvested unchanged and nothing is read less than before. The replacement is
named: in a warning, and in a record for each earlier entry whose files it
replaced. Each converter test asserts the exact URLs fetched, so a fetch it did
not expect fails it.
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
S3 = cargo_sdist("samepkg", "1.0.0", "S3")
C = cargo_sdist("gammapkg", "3.0.0", "C")
GO_SUM = b"example.test/mod v1.0.0 h1:abc=\n"
GO_ONLY = sdist_bytes([regular("samepkg-1.0.0/go.sum", GO_SUM)])
NPM_LOCK = b'{"lockfileVersion": 3}\n'
NPM_ONLY = sdist_bytes([regular("samepkg-1.0.0/package-lock.json", NPM_LOCK)])
URL_S1 = sdist_url("samepkg", "1.0.0")
URL_S2 = "https://mirror.test.invalid/samepkg-1.0.0.tar.gz"
URL_S3 = "https://third.test.invalid/samepkg-1.0.0.tar.gz"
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


def _assert_replacement_named(capture, earlier_lock, later_lock, pin_a, pin_b):
    assert_ash_warning_naming(
        capture,
        "sdist harvest of samepkg 1.0.0",
        f"the lock entry in {later_lock} (pin {pin_b[:12]}...)",
        f"replaced the harvest of the entry in {earlier_lock} (pin {pin_a[:12]}...)",
        "the scan reads the later one",
    )


def _assert_recorded_replacement(converter, lock, payload, replaced):
    """One record, for the entry in *lock* that pinned *payload*, naming the
    files of it that were replaced."""
    (record,) = converter.refused_inputs
    assert record.path == lock
    assert record.reason == (
        "ash-sbom-harvest-skipped: a later lock entry of the same name and version "
        "pins a different sdist, and its harvest replaced this entry's "
        f"{replaced}; the SBOM does not cover the embedded lockfiles of: "
        f"samepkg 1.0.0 ({sha256_of(payload)[:12]}...)"
    )


def test_a_later_pin_for_the_same_name_and_version_replaces_the_harvest_and_is_named(
    tmp_path, monkeypatch, capture
):
    served = _served()
    converter = harvester(tmp_path, monkeypatch, _two_lockfiles(), served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S2")
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL_S2, S2
    )
    _assert_recorded_replacement(converter, "uv.lock", S1, "Cargo.lock")
    assert_ash_warning_naming(
        capture,
        "Skipped converter input 'uv.lock'",
        "ash-sbom-harvest-skipped",
        f"samepkg 1.0.0 ({sha256_of(S1)[:12]}...)",
    )
    _assert_replacement_named(
        capture, "uv.lock", "sub/uv.lock", sha256_of(S1), sha256_of(S2)
    )
    assert_ash_warning_naming(
        capture, f"Cargo.lock from {_entry_text('uv.lock', S1)} was replaced"
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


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
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S2")
    _assert_recorded_replacement(converter, "uv.lock", S1, "Cargo.lock")
    _assert_replacement_named(
        capture, "uv.lock", "uv.lock", sha256_of(S1), sha256_of(S2)
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_C]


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
    assert (target / "go.sum").read_bytes() == GO_SUM
    manifest = manifest_of(converter, "samepkg", "1.0.0")
    assert manifest["sdist_url"] == URL_S2
    assert manifest["lockfiles"] == ["go.sum"]
    assert converter.refused_inputs == []
    _assert_replacement_named(
        capture, "uv.lock", "sub/uv.lock", sha256_of(S1), sha256_of(GO_ONLY)
    )
    record = assert_ash_warning_naming(
        capture,
        f"Cargo.lock from {_entry_text('uv.lock', S1)} stays beside it",
        "the kept files now carry the later archive's provenance",
    )
    assert "was replaced" not in record.getMessage()
    assert "were replaced" not in record.getMessage()
    assert served.calls == [URL_S1, URL_S2]


def test_a_third_pin_names_both_earlier_files_that_stay_beside_it(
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
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S1")
    assert (target / "go.sum").read_bytes() == GO_SUM
    assert (target / "package-lock.json").read_bytes() == NPM_LOCK
    manifest = manifest_of(converter, "samepkg", "1.0.0")
    assert manifest["sdist_url"] == URL_S3
    assert manifest["sdist_sha256"] == sha256_of(NPM_ONLY)
    assert manifest["lockfiles"] == ["package-lock.json"]
    assert converter.refused_inputs == []
    assert_ash_warning_naming(
        capture,
        "the lock entry in other/uv.lock",
        f"replaced the harvest of {_entry_text('sub/uv.lock', GO_ONLY)}",
        f"Cargo.lock from {_entry_text('uv.lock', S1)}, "
        f"go.sum from {_entry_text('sub/uv.lock', GO_ONLY)} stay beside it",
    )
    assert_ash_warning_naming(
        capture,
        "the lock entry in sub/uv.lock",
        f"Cargo.lock from {_entry_text('uv.lock', S1)} stays beside it",
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_S3, URL_C]


def test_a_third_pin_over_the_first_lockfile_records_the_first_entry(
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
    served = ServedSdists(
        {
            URL_A: A,
            URL_S1: S1,
            URL_S2: GO_ONLY,
            URL_S3: S3,
            URL_C: C,
        }
    )
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_others(converter)
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S3")
    assert (target / "go.sum").read_bytes() == GO_SUM
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL_S3, S3
    )
    _assert_recorded_replacement(converter, "uv.lock", S1, "Cargo.lock")
    assert_ash_warning_naming(
        capture,
        "the lock entry in other/uv.lock",
        f"replaced the harvest of {_entry_text('sub/uv.lock', GO_ONLY)}",
        f"Cargo.lock from {_entry_text('uv.lock', S1)} was replaced",
        f"go.sum from {_entry_text('sub/uv.lock', GO_ONLY)} stays beside it",
    )
    assert served.calls == [URL_A, URL_S1, URL_S2, URL_S3, URL_C]


def test_a_replacement_is_named_again_on_a_run_served_from_the_cache(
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
    target = harvest_dir(converter, "samepkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == cargo_lock_of("S2")
    _assert_recorded_replacement(converter, "uv.lock", S1, "Cargo.lock")
    _assert_replacement_named(
        capture, "uv.lock", "sub/uv.lock", sha256_of(S1), sha256_of(S2)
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
