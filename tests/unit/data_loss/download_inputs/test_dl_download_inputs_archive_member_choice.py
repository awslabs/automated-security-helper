"""An archive with two members of the executable's name, or none, is refused
and the installed files are left as they were; the refusal never guesses.
"""

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from automated_security_helper.core.exceptions import ToolDownloadIntegrityError
from automated_security_helper.utils import download_utils
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged

pytestmark = pytest.mark.unit

EXTRA = {"tool-1.0/README.txt": b"readme\n", "tool-1.0/NOTES.txt": b"notes\n"}


def make_tar(path: Path, members: dict) -> Path:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def make_zip(path: Path, members: dict) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


@pytest.fixture
def destination(tmp_path):
    dest = tmp_path / "bin"
    dest.mkdir()
    (dest / "tool").write_bytes(b"old\n")
    (dest / "other-a").write_bytes(b"a\n")
    (dest / "other-b").write_bytes(b"b\n")
    return dest


def assert_installed_files_unchanged(dest: Path) -> None:
    assert_bytes_unchanged(dest / "tool", b"old\n")
    assert_bytes_unchanged(dest / "other-a", b"a\n")
    assert_bytes_unchanged(dest / "other-b", b"b\n")


def test_one_member_of_the_name_is_extracted_with_its_bytes(tmp_path, destination):
    archive = make_tar(
        tmp_path / "tool-1.0.tar.gz", {**EXTRA, "tool-1.0/bin/tool": b"new\n"}
    )
    download_utils._extract_single_member(archive, "tool", destination / "tool")
    assert (destination / "tool").read_bytes() == b"new\n"
    assert_bytes_unchanged(destination / "other-a", b"a\n")
    assert_bytes_unchanged(destination / "other-b", b"b\n")


@pytest.mark.parametrize("maker,suffix", [(make_tar, ".tar.gz"), (make_zip, ".zip")])
def test_two_members_of_the_name_refuse_the_archive(
    tmp_path, destination, maker, suffix
):
    archive = maker(
        tmp_path / ("tool-1.0" + suffix),
        {
            **EXTRA,
            "tool-1.0/bin/tool": b"new\n",
            "tool-1.0/extras/tool": b"other\n",
        },
    )
    with pytest.raises(ToolDownloadIntegrityError) as excinfo:
        download_utils._extract_single_member(archive, "tool", destination / "tool")
    assert (
        "contains 2 members named tool; refusing to guess which is the executable"
        in str(excinfo.value)
    )
    assert_installed_files_unchanged(destination)


def test_no_member_of_the_name_refuses_the_archive(tmp_path, destination):
    archive = make_tar(tmp_path / "tool-1.0.tar.gz", dict(EXTRA))
    with pytest.raises(ToolDownloadIntegrityError) as excinfo:
        download_utils._extract_single_member(archive, "tool", destination / "tool")
    assert "contains no member named tool" in str(excinfo.value)
    assert_installed_files_unchanged(destination)
