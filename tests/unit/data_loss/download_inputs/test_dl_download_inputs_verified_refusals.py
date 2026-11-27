"""A verified download that is out of spec is refused loudly, and nothing in the
destination changes: the files already there keep their bytes and no new entry
appears. Every refusal here protects what gets installed, and stays a refusal.

The URL opener is replaced by in-memory responses; nothing is fetched.
"""

import hashlib

import pytest

from automated_security_helper.core.exceptions import ToolDownloadIntegrityError
from automated_security_helper.utils import download_utils
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged
from tests.unit.data_loss.download_inputs.dl_express_download_doubles import (
    FakeResponse,
    fake_open,
)

pytestmark = pytest.mark.unit

URL = "https://downloads.example.com/tool.tar.gz"
FILES = {"a.bin": b"one", "b.bin": b"two", "c.bin": b"three"}


@pytest.fixture
def destination(tmp_path, monkeypatch):
    monkeypatch.setenv("ASH_DOWNLOAD_MAX_ATTEMPTS", "1")
    monkeypatch.setenv("ASH_DOWNLOAD_RETRY_DELAY", "0")
    dest = tmp_path / "dl"
    dest.mkdir()
    for name, data in FILES.items():
        (dest / name).write_bytes(data)
    return dest


def serve(monkeypatch, *responses):
    opener = fake_open(*responses)
    monkeypatch.setattr(download_utils, "_open_url", opener)
    return opener


def assert_destination_untouched(dest) -> None:
    for name, data in FILES.items():
        assert_bytes_unchanged(dest / name, data)
    assert sorted(path.name for path in dest.iterdir()) == sorted(FILES)


def test_a_download_that_matches_its_pin_lands(destination, monkeypatch):
    body = b"pinned"
    serve(monkeypatch, FakeResponse(body, declared=len(body), landing=URL))
    landed = download_utils.download_file(
        URL, destination, expected_sha256=hashlib.sha256(body).hexdigest()
    )
    assert landed.read_bytes() == body


def test_a_body_that_does_not_match_the_pin_is_refused(destination, monkeypatch):
    serve(monkeypatch, FakeResponse(b"other", declared=5, landing=URL))
    with pytest.raises(ToolDownloadIntegrityError) as excinfo:
        download_utils.download_file(
            URL, destination, expected_sha256=hashlib.sha256(b"pinned").hexdigest()
        )
    assert "SHA256 mismatch for" in str(excinfo.value)
    assert "Refusing to install." in str(excinfo.value)
    assert_destination_untouched(destination)


def test_a_declared_body_over_the_bound_is_refused_before_it_is_read(
    destination, monkeypatch
):
    serve(monkeypatch, FakeResponse(b"x" * 100, declared=100, landing=URL))
    with pytest.raises(download_utils.DownloadTooLargeError) as excinfo:
        download_utils.download_file(URL, destination, max_bytes=50)
    assert (
        "declares a body of 100 bytes, over the caller's bound of 50; nothing was read"
        in str(excinfo.value)
    )
    assert_destination_untouched(destination)


def test_an_undeclared_body_past_the_bound_is_aborted(destination, monkeypatch):
    serve(monkeypatch, FakeResponse(b"x" * 100, declared=None, landing=URL))
    with pytest.raises(download_utils.DownloadTooLargeError) as excinfo:
        download_utils.download_file(URL, destination, max_bytes=50)
    assert "passed the caller's bound of 50 bytes and was aborted" in str(excinfo.value)
    assert_destination_untouched(destination)


def test_a_url_that_is_not_https_is_refused_before_anything_is_made(tmp_path):
    missing = tmp_path / "not-yet"
    with pytest.raises(ValueError, match="Invalid URL:"):
        download_utils.download_file(
            "http://downloads.example.com/tool.tar.gz", missing
        )
    assert not missing.exists()


def test_a_download_that_lands_off_https_is_refused(destination, monkeypatch):
    serve(
        monkeypatch,
        FakeResponse(b"x", declared=1, landing="http://mirror.example.com/tool.tar.gz"),
    )
    with pytest.raises(download_utils.InsecureRedirectError) as excinfo:
        download_utils.download_file(URL, destination)
    assert "Refusing" in str(excinfo.value)
    assert "redirected the download" in str(excinfo.value)
    assert_destination_untouched(destination)


def test_a_body_cut_short_is_refused_as_a_lost_connection(destination, monkeypatch):
    serve(monkeypatch, FakeResponse(b"x" * 60, declared=100, landing=URL))
    with pytest.raises(ConnectionError) as excinfo:
        download_utils.download_file(URL, destination)
    assert "the connection closed after 60 of 100 bytes" in str(excinfo.value)
    assert_destination_untouched(destination)
