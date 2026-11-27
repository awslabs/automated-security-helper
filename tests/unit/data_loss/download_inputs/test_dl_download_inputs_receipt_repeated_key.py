"""One install receipt out of spec among three: the other receipts keep
reading, and the bad one is named, never trusted on a guess."""

import hashlib
import os
import sys

import pytest

from automated_security_helper.utils import download_utils
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.download_inputs.dl_express_download_doubles import (
    installed_tool,
)

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("receipt_home")]

NAMES = ("tool-a", "tool-b", "tool-c")
DATA = {"tool-a": b"alpha", "tool-b": b"bravo", "tool-c": b"charlie"}


def url_of(name: str) -> str:
    return f"https://downloads.example.com/{name}.tar.gz"


def archive_sha_of(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


@pytest.fixture
def store(tmp_path):
    destination = tmp_path / "bin"
    receipts = {
        name: installed_tool(
            destination, name, DATA[name], url_of(name), archive_sha_of(name)
        )
        for name in NAMES
    }
    return destination, receipts


def rewrite_b(destination, text: str = None, data: bytes = None, mode: int = 0o600):
    path = download_utils.receipt_path(destination, "tool-b")
    if data is not None:
        write_bytes(path, data)
    else:
        write_text(path, text)
    if sys.platform != "win32":
        os.chmod(path, mode)
    return path


def assert_neighbors_read(destination, receipts):
    for name in ("tool-a", "tool-c"):
        assert_mapping_survives(
            receipts[name], download_utils.read_receipt(destination, name), bad_key=None
        )
        assert download_utils._already_installed(
            destination, name, url_of(name), archive_sha_of(name)
        )


def test_the_three_receipts_read_whole(store, capture):
    destination, receipts = store
    for name in NAMES:
        assert_mapping_survives(
            receipts[name], download_utils.read_receipt(destination, name), bad_key=None
        )
        assert download_utils._already_installed(
            destination, name, url_of(name), archive_sha_of(name)
        )
    assert_no_ash_warning(capture)


def test_a_receipt_that_repeats_a_digest_is_refused_by_name(store, capture):
    destination, receipts = store
    text = json_text_with_repeated_member(
        receipts["tool-b"], "/installed_sha256", CANARY + "0" * 56
    )
    rewrite_b(destination, text)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(
        capture,
        "tool-b",
        "installed_sha256",
        "appears more than once",
        "cannot be trusted",
    )
    assert_not_echoed(ash_messages(capture))
    assert_neighbors_read(destination, receipts)


def test_a_repeated_digest_that_matches_the_file_is_not_trusted(store, capture):
    destination, receipts = store
    first = with_value_at(receipts["tool-b"], "/installed_sha256", "0" * 64)
    text = json_text_with_repeated_member(
        first, "/installed_sha256", receipts["tool-b"]["installed_sha256"]
    )
    rewrite_b(destination, text)
    assert not download_utils._already_installed(
        destination, "tool-b", url_of("tool-b"), archive_sha_of("tool-b")
    )
    assert_ash_warning_naming(
        capture, "tool-b", "installed_sha256", "appears more than once"
    )
    assert_neighbors_read(destination, receipts)


def test_a_digest_of_the_wrong_type_reinstalls_and_says_so(store, capture):
    destination, receipts = store
    rewrite_b(
        destination,
        json_text(with_value_at(receipts["tool-b"], "/installed_sha256", 5)),
    )
    assert not download_utils._already_installed(
        destination, "tool-b", url_of("tool-b"), archive_sha_of("tool-b")
    )
    assert_ash_warning_naming(
        capture, "tool-b", "no longer matches the digest recorded"
    )
    assert_neighbors_read(destination, receipts)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            lambda r: without_member(r, "/installed_sha256"), id="missing-field"
        ),
        pytest.param(
            lambda r: with_value_at(r, "/installed_sha256", ""), id="empty-field"
        ),
        pytest.param(
            lambda r: with_value_at(r, "/url", "https://other.example.com/x.tar.gz"),
            id="bad-path-url",
        ),
    ],
)
def test_a_receipt_that_cannot_vouch_reinstalls_as_documented(store, capture, mutate):
    destination, receipts = store
    rewrite_b(destination, json_text(mutate(receipts["tool-b"])))
    assert not download_utils._already_installed(
        destination, "tool-b", url_of("tool-b"), archive_sha_of("tool-b")
    )
    assert_no_ash_warning(capture)
    assert_neighbors_read(destination, receipts)


def test_a_lone_surrogate_in_the_digest_reinstalls_and_says_so(store, capture):
    destination, receipts = store
    rewrite_b(
        destination,
        json_text_with_lone_surrogate_at(receipts["tool-b"], "/installed_sha256"),
    )
    assert not download_utils._already_installed(
        destination, "tool-b", url_of("tool-b"), archive_sha_of("tool-b")
    )
    assert_ash_warning_naming(
        capture, "tool-b", "no longer matches the digest recorded"
    )
    assert_neighbors_read(destination, receipts)


def test_undecodable_bytes_make_the_receipt_read_as_absent_and_say_so(store, capture):
    destination, receipts = store
    url = url_of("tool-b").encode("utf-8")
    data = (
        json_text(receipts["tool-b"])
        .encode("utf-8")
        .replace(url, url + UNDECODABLE_UTF8)
    )
    rewrite_b(destination, data=data)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(
        capture, "tool-b", "its bytes are not UTF-8 text", "installed again"
    )
    assert_neighbors_read(destination, receipts)


def test_a_receipt_cut_inside_a_member_reads_as_absent_and_says_so(store, capture):
    destination, receipts = store
    rewrite_b(
        destination, cut_inside(json_text(receipts["tool-b"]), '"installed_sha256"')
    )
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(capture, "tool-b", "it is not valid JSON")
    assert_neighbors_read(destination, receipts)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("[]", id="wrong-type-list"),
        pytest.param('"x"', id="wrong-type-string"),
        pytest.param("3", id="wrong-type-number"),
        pytest.param("null", id="wrong-type-null"),
    ],
)
def test_a_receipt_that_is_not_an_object_reads_as_absent_and_says_so(
    store, capture, text
):
    destination, receipts = store
    rewrite_b(destination, text)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(capture, "tool-b", "it is not a JSON object")
    assert_neighbors_read(destination, receipts)


def test_an_empty_receipt_reads_as_absent_and_says_so(store, capture):
    destination, receipts = store
    rewrite_b(destination, "")
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(capture, "tool-b", "it is not valid JSON")
    assert_neighbors_read(destination, receipts)


def test_a_receipt_nested_past_the_parser_reads_as_absent_and_says_so(store, capture):
    destination, receipts = store
    rewrite_b(destination, "[" * 200000 + "]" * 200000)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(capture, "tool-b", "it is nested too deeply to read")
    assert_neighbors_read(destination, receipts)


def test_a_receipt_cut_short_never_echoes_its_content(store, capture):
    destination, receipts = store
    text = json_text(with_value_at(receipts["tool-b"], "/url", CANARY))
    rewrite_b(destination, cut_inside(text, '"installed_sha256"'))
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_not_echoed(ash_messages(capture))
    assert_neighbors_read(destination, receipts)


def test_an_unknown_member_is_ignored(store, capture):
    destination, receipts = store
    rewrite_b(
        destination, json_text(with_member(receipts["tool-b"], "", "colour", "blue"))
    )
    assert download_utils._already_installed(
        destination, "tool-b", url_of("tool-b"), archive_sha_of("tool-b")
    )
    assert_no_ash_warning(capture)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_a_group_writable_receipt_is_not_trusted(store, capture):
    destination, receipts = store
    path = download_utils.receipt_path(destination, "tool-b")
    os.chmod(path, 0o664)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(capture, "cannot be trusted")
    assert_neighbors_read(destination, receipts)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX named pipes")
def test_a_named_pipe_at_the_receipt_path_reads_as_absent(store):
    destination, receipts = store
    path = download_utils.receipt_path(destination, "tool-b")
    os.unlink(path)
    os.mkfifo(path)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_neighbors_read(destination, receipts)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symbolic links")
def test_a_link_at_the_receipt_path_reads_as_absent_and_says_so(store, capture):
    destination, receipts = store
    path = download_utils.receipt_path(destination, "tool-b")
    copy = destination.parent / "receipt-copy.json"
    copy.write_bytes(path.read_bytes())
    os.chmod(copy, 0o600)
    os.unlink(path)
    os.symlink(copy, path)
    assert download_utils.read_receipt(destination, "tool-b") is None
    assert_ash_warning_naming(
        capture, "tool-b", "it could not be opened", "installed again"
    )
    assert_neighbors_read(destination, receipts)
