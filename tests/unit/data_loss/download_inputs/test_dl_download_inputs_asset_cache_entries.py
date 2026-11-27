"""The release-asset cache among three entries: one that no longer matches its
pin is discarded and named, the others restore, and a cache root that is a link
is not used.
"""

import hashlib
import sys

import pytest

from automated_security_helper.utils import download_utils
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

ASSETS = {
    "tool-a.tar.gz": b"alpha-archive",
    "tool-b.tar.gz": b"bravo-archive",
    "tool-c.tar.gz": b"charlie-archive",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def cache(tmp_path, monkeypatch):
    root = tmp_path / "cache"
    monkeypatch.setenv(download_utils._TOOL_DOWNLOAD_CACHE_ENV, str(root))
    for name, data in ASSETS.items():
        archive = tmp_path / f"src-{name}"
        archive.write_bytes(data)
        download_utils._store_cached_asset(archive, name)
    return root


def restore(tmp_path, name):
    staging = tmp_path / ("stage-" + name)
    staging.mkdir()
    return download_utils._restore_cached_asset(name, sha(ASSETS[name]), staging)


def test_the_three_cached_assets_restore_with_their_bytes(tmp_path, cache, capture):
    for name, data in ASSETS.items():
        staged = restore(tmp_path, name)
        assert staged is not None
        assert staged.read_bytes() == data
    assert_no_ash_warning(capture)


def test_an_entry_that_no_longer_matches_its_pin_is_discarded_and_named(
    tmp_path, cache, capture
):
    (cache / "tool-b.tar.gz").write_bytes(b"something else")
    assert restore(tmp_path, "tool-b.tar.gz") is None
    assert_ash_warning_naming(
        capture, "Discarding cached", "tool-b.tar.gz", "Downloading it again"
    )
    assert not (cache / "tool-b.tar.gz").exists()
    for name in ("tool-a.tar.gz", "tool-c.tar.gz"):
        assert_bytes_unchanged(cache / name, ASSETS[name])
        assert restore(tmp_path, name).read_bytes() == ASSETS[name]


@pytest.mark.skipif(
    sys.platform == "win32", reason="symbolic links need privileges on Windows"
)
def test_a_cache_root_that_is_a_link_is_not_used(tmp_path, monkeypatch, capture):
    real = tmp_path / "real-cache"
    real.mkdir()
    (real / "tool-a.tar.gz").write_bytes(ASSETS["tool-a.tar.gz"])
    link = tmp_path / "linked-cache"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv(download_utils._TOOL_DOWNLOAD_CACHE_ENV, str(link))
    assert restore(tmp_path, "tool-a.tar.gz") is None
    assert_ash_warning_naming(
        capture, "is not a plain directory", "not using the tool download cache"
    )
    assert_bytes_unchanged(real / "tool-a.tar.gz", ASSETS["tool-a.tar.gz"])
