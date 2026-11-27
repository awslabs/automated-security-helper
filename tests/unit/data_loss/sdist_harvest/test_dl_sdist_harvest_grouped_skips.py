"""One skip record for skips that come from several lockfiles.

Skips share a record per cause. When the packages come from different
lockfiles, the record names each package with its own lockfile; a record that
covers one lockfile keeps its exact text. Nothing is fetched for a skipped
package.
"""

import pytest

from automated_security_helper.config.default_config import get_default_config
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ABSENT,
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    harvest_dir,
    harvester,
    lock_entry,
    sdist_for,
    sdist_url,
    sha256_of,
    uv_lock_text,
)

pytestmark = pytest.mark.unit

A = cargo_sdist("alphapkg", "1.0.0", "A")
C = cargo_sdist("gammapkg", "3.0.0", "C")
E = cargo_sdist("epsilonpkg", "5.0.0", "E")
URLS = {
    "alphapkg": sdist_url("alphapkg", "1.0.0"),
    "gammapkg": sdist_url("gammapkg", "3.0.0"),
    "epsilonpkg": sdist_url("epsilonpkg", "5.0.0"),
}


def _good(name, version, payload):
    return lock_entry(name, version, sdist=sdist_for(name, version, payload))


def _served():
    return ServedSdists(
        {URLS["alphapkg"]: A, URLS["gammapkg"]: C, URLS["epsilonpkg"]: E}
    )


def _assert_good_ones_harvested(converter):
    for name, version, label in (
        ("alphapkg", "1.0.0", "A"),
        ("gammapkg", "3.0.0", "C"),
        ("epsilonpkg", "5.0.0", "E"),
    ):
        target = harvest_dir(converter, name, version)
        assert (target / "Cargo.lock").read_bytes() == cargo_lock_of(label), name


def _lockfiles(bad_one, bad_two):
    return {
        "uv.lock": uv_lock_text([_good("alphapkg", "1.0.0", A), bad_one]),
        "sub/uv.lock": uv_lock_text([_good("gammapkg", "3.0.0", C), bad_two]),
        "other/uv.lock": uv_lock_text([_good("epsilonpkg", "5.0.0", E)]),
    }


def _bound_mb():
    return get_default_config().scanners.syft.options.sdist_harvest.max_sdist_mb


def _oversized(name, version):
    return lock_entry(
        name,
        version,
        sdist={
            "url": sdist_url(name, version),
            "hash": "sha256:" + sha256_of(name),
            "size": _bound_mb() * 1024 * 1024 + 1,
        },
    )


MD5 = {"hash": "md5:" + "0" * 32}


def _md5(name, version):
    return lock_entry(
        name,
        version,
        sdist={"url": sdist_url(name, version), **MD5, "size": 1234},
    )


ROWS = {
    "bad-path": (
        lambda: (lock_entry("beta/pkg", "2.0.0"), lock_entry("delta/pkg", "4.0.0")),
        "not a valid package identifier",
        ("uv.lock: beta/pkg 2.0.0 (", "sub/uv.lock: delta/pkg 4.0.0 ("),
    ),
    "bad-enum": (
        lambda: (_md5("betapkg", "2.0.0"), _md5("deltapkg", "4.0.0")),
        "pins no sdist by sha256",
        (
            "uv.lock: betapkg 2.0.0 (no sdist sha256 pin)",
            "sub/uv.lock: deltapkg 4.0.0 (no sdist sha256 pin)",
        ),
    ),
    "missing-field": (
        lambda: (
            lock_entry("betapkg", "2.0.0", sdist=ABSENT),
            lock_entry("deltapkg", "4.0.0", sdist=ABSENT),
        ),
        "pins no sdist by sha256",
        (
            "uv.lock: betapkg 2.0.0 (no sdist sha256 pin)",
            "sub/uv.lock: deltapkg 4.0.0 (no sdist sha256 pin)",
        ),
    ),
    "oversized": (
        lambda: (_oversized("betapkg", "2.0.0"), _oversized("deltapkg", "4.0.0")),
        "larger than the configured bound",
        ("uv.lock: betapkg 2.0.0 (", "sub/uv.lock: deltapkg 4.0.0 ("),
    ),
}


@pytest.mark.parametrize("case", sorted(ROWS))
def test_a_skip_cause_shared_by_two_lockfiles_names_each_lockfile(
    tmp_path, monkeypatch, capture, case
):
    build, cause, named = ROWS[case]
    bad_one, bad_two = build()
    served = _served()
    converter = harvester(
        tmp_path, monkeypatch, _lockfiles(bad_one, bad_two), served=served
    )

    converter.convert()

    _assert_good_ones_harvested(converter)
    (record,) = converter.refused_inputs
    assert record.path == "uv.lock"
    assert cause in record.reason
    for needle in named:
        assert needle in record.reason
    assert_ash_warning_naming(capture, "Skipped converter input 'uv.lock'", *named)
    assert sorted(served.calls) == sorted(URLS.values())


def test_skips_from_one_lockfile_keep_their_exact_text(tmp_path, monkeypatch):
    lockfiles = {
        "uv.lock": uv_lock_text(
            [
                _good("alphapkg", "1.0.0", A),
                lock_entry("betapkg", "2.0.0", sdist=ABSENT),
                lock_entry("zetapkg", "6.0.0", sdist=ABSENT),
            ]
        ),
        "sub/uv.lock": uv_lock_text([_good("gammapkg", "3.0.0", C)]),
        "other/uv.lock": uv_lock_text([_good("epsilonpkg", "5.0.0", E)]),
    }
    served = _served()
    converter = harvester(tmp_path, monkeypatch, lockfiles, served=served)

    converter.convert()

    _assert_good_ones_harvested(converter)
    (record,) = converter.refused_inputs
    assert record.path == "uv.lock"
    assert record.reason == (
        "ash-sbom-harvest-skipped: its lock entry pins no sdist by sha256, so no "
        "fetch is authorized; the SBOM does not cover the embedded lockfiles of: "
        "betapkg 2.0.0 (no sdist sha256 pin), zetapkg 6.0.0 (no sdist sha256 pin)"
    )
    assert served.calls == [URLS["alphapkg"], URLS["gammapkg"], URLS["epsilonpkg"]]
