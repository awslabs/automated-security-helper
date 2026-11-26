"""Two lock entries for one name and version share one harvest directory.

The second entry pins different sdist bytes than the first. Both harvests would
write to the same directory, so the later one replaces the earlier one's
lockfiles and manifest. The first harvest and every other entry must survive,
and the entry that cannot be harvested must be named.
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
URL_S1 = sdist_url("samepkg", "1.0.0")
URL_S2 = "https://mirror.test.invalid/samepkg-1.0.0.tar.gz"
URL_A = sdist_url("alphapkg", "1.0.0")
URL_C = sdist_url("gammapkg", "3.0.0")


def _entry(name, version, payload, url=None):
    return lock_entry(name, version, sdist=sdist_for(name, version, payload, url))


def _served():
    return ServedSdists({URL_A: A, URL_S1: S1, URL_S2: S2, URL_C: C})


def _assert_survivors(converter, *, samepkg_payload, samepkg_url, samepkg_label):
    for name, version, url, payload, label in (
        ("alphapkg", "1.0.0", URL_A, A, "A"),
        ("gammapkg", "3.0.0", URL_C, C, "C"),
        ("samepkg", "1.0.0", samepkg_url, samepkg_payload, samepkg_label),
    ):
        directory = harvest_dir(converter, name, version)
        assert (directory / "Cargo.lock").read_bytes() == cargo_lock_of(label), name
        assert manifest_of(converter, name, version) == expected_manifest(
            name, version, url, payload
        ), name


def test_a_second_entry_with_the_same_name_and_version_is_named_not_merged(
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

    _assert_survivors(
        converter, samepkg_payload=S1, samepkg_url=URL_S1, samepkg_label="S1"
    )
    (record,) = converter.refused_inputs
    assert record.path == "sub/uv.lock"
    assert "ash-sbom-harvest-skipped" in record.reason
    assert "already harvested" in record.reason
    assert f"samepkg 1.0.0 ({sha256_of(S2)[:12]}...)" in record.reason
    assert_ash_warning_naming(
        capture, "sub/uv.lock", "already harvested", "samepkg 1.0.0"
    )
    assert served.calls == [URL_A, URL_S1, URL_C]


def test_a_second_entry_in_the_same_lockfile_is_named_with_that_lockfile(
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

    _assert_survivors(
        converter, samepkg_payload=S1, samepkg_url=URL_S1, samepkg_label="S1"
    )
    (record,) = converter.refused_inputs
    assert record.path == "uv.lock"
    assert "already harvested" in record.reason
    assert f"samepkg 1.0.0 ({sha256_of(S2)[:12]}...)" in record.reason
    assert_ash_warning_naming(capture, "uv.lock", "already harvested", "samepkg 1.0.0")
    assert URL_S2 not in served.calls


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

    _assert_survivors(
        converter, samepkg_payload=S1, samepkg_url=URL_S1, samepkg_label="S1"
    )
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

    _assert_survivors(
        converter, samepkg_payload=S1, samepkg_url=URL_S1, samepkg_label="S1"
    )
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)
