"""Image payload gates and tar member listing: refusals that stay loud (pins)."""

from __future__ import annotations

import gzip
import io
import tarfile

import pytest

from automated_security_helper.utils import tar_listing
from automated_security_helper.utils.image_payload_refusals import (
    image_archive_refusal,
    image_layout_refusal,
)

pytestmark = pytest.mark.unit

_NAMES = ["a.txt", "b.txt", "c.txt"]


def _member(name: str, text: str = "benign\n") -> bytes:
    """One member as tar writes it: its header block and its padded data."""
    data = text.encode("utf-8")
    info = tarfile.TarInfo(name)
    info.size = len(data)
    header = info.tobuf(format=tarfile.USTAR_FORMAT)
    padding = b"\0" * (-len(data) % 512)
    return header + data + padding


def _whole_tar(names=_NAMES) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in names:
            data = b"benign\n"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# the gates
# ---------------------------------------------------------------------------


def test_a_valid_tar_and_a_marked_layout_pass(tmp_path):
    archive = tmp_path / "image.tar"
    archive.write_bytes(_whole_tar())
    layout = tmp_path / "layout"
    layout.mkdir()
    (layout / "oci-layout").write_text("{}", encoding="utf-8")

    archive_reason = image_archive_refusal(archive)
    layout_reason = image_layout_refusal(layout)

    assert archive_reason is None
    assert layout_reason is None


def test_a_path_to_nothing_is_refused_by_name(tmp_path):
    archive_reason = image_archive_refusal(tmp_path / "missing.tar")
    layout_reason = image_layout_refusal(tmp_path / "missing-layout")

    assert archive_reason == f"Image archive does not exist: {tmp_path / 'missing.tar'}"
    assert (
        layout_reason == f"Image layout does not exist: {tmp_path / 'missing-layout'}"
    )


def test_a_directory_as_an_archive_and_a_file_as_a_layout_are_refused(tmp_path):
    directory = tmp_path / "dir"
    directory.mkdir()
    plain = tmp_path / "plain"
    plain.write_text("x", encoding="utf-8")

    archive_reason = image_archive_refusal(directory)
    layout_reason = image_layout_refusal(plain)

    assert archive_reason is not None and "is not a file" in archive_reason
    assert layout_reason is not None and "is not a directory" in layout_reason


def test_a_path_holding_a_nul_is_refused(tmp_path):
    reason = image_archive_refusal(str(tmp_path) + "/a" + chr(0) + "b")

    assert reason is not None and "is not a valid path" in reason


def test_a_gzip_tar_and_a_text_file_are_not_tar_archives(tmp_path):
    zipped = tmp_path / "image.tar.gz"
    zipped.write_bytes(gzip.compress(_whole_tar()))
    text = tmp_path / "notes.txt"
    text.write_text("not a tar\n", encoding="utf-8")

    zipped_reason = image_archive_refusal(zipped)
    text_reason = image_archive_refusal(text)

    assert zipped_reason is not None and "is not a tar archive" in zipped_reason
    assert "gzip-compressed" in zipped_reason
    # The path is under a directory named after this test, so the reason is
    # compared whole: it carries no hint about gzip, and holds only the path.
    assert text_reason == f"Image archive is not a tar archive: {text}"


@pytest.mark.parametrize("marker", ["absent", "directory"])
def test_a_layout_without_its_marker_file_is_refused(tmp_path, marker):
    layout = tmp_path / "layout"
    layout.mkdir()
    if marker == "directory":
        (layout / "oci-layout").mkdir()

    reason = image_layout_refusal(layout)

    assert reason is not None and "has no oci-layout marker file" in reason


# ---------------------------------------------------------------------------
# the member listing
# ---------------------------------------------------------------------------


def test_a_valid_tar_lists_its_members_in_order():
    names = tar_listing.tar_names(io.BytesIO(_whole_tar()))

    assert names == _NAMES


def test_a_tar_cut_after_a_member_is_refused_with_its_offset():
    data = b"".join(_member(name) for name in _NAMES)

    with pytest.raises(tar_listing.TarCutShort) as excinfo:
        tar_listing.tar_names(io.BytesIO(data))

    assert excinfo.value.offset == len(data)


def test_a_header_that_cannot_be_read_names_its_offset():
    first = _member("a.txt")
    data = first + b"x" * 512 + _member("b.txt") + b"\0" * 1024

    with pytest.raises(tar_listing.UnreadableTarHeader) as excinfo:
        tar_listing.tar_names(io.BytesIO(data))

    assert excinfo.value.offset == len(first)


def test_skipping_too_many_blocks_stops_the_listing():
    skipped = b"\0" * (tar_listing.SKIPPED_BYTES_LIMIT + 1024)
    data = _member("a.txt") + skipped + _member("b.txt") + b"\0" * 1024

    with pytest.raises(tar_listing.TarListingStopped):
        tar_listing.tar_names(io.BytesIO(data))


def test_more_members_than_the_limit_are_refused(monkeypatch):
    monkeypatch.setattr(tar_listing, "MAX_LISTED_MEMBERS", 3)
    data = _whole_tar(["a.txt", "b.txt", "c.txt", "d.txt"])

    with pytest.raises(tar_listing.TooManyTarMembers) as excinfo:
        tar_listing.tar_names(io.BytesIO(data))

    assert excinfo.value.limit == 3
