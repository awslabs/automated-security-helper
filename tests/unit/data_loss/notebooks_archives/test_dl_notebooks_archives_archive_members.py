"""How the archive converter treats one out-of-spec member of an archive.

These cases pin today's outcomes. A member that could write outside the
destination, or that is a link, a special file or a nested archive, is refused
alone and named, and the members beside it are extracted. An archive over a
limit, or one whose data is damaged, is refused whole and named. None of these
refusals is loosened here.
"""

import io
import tarfile
import zipfile

import pytest

import os

from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_builtin.converters import (
    archive_converter as module,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.notebooks_archives.dl_converter_world import (
    ARCHIVE,
    archive_converter,
    files_extracted,
    plugin_context,
    use_scan_set,
    write_files,
)

pytestmark = pytest.mark.unit

A = b"alpha = 1\n"
B = b"beta = 2\n"
C = b"gamma = 3\n"
SIBLINGS = {"a.py": A, "c.py": C}


def _tar(members, **options) -> bytes:
    """A tar of ``(name, data, kind)`` members; kind is None for a file, else a
    tarfile type letter. *options* go to ``tarfile.open``."""
    buffer = io.BytesIO()
    options.setdefault("format", tarfile.PAX_FORMAT)
    with tarfile.open(fileobj=buffer, mode="w", **options) as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind is None:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.type = kind
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    info.linkname = "a.py"
                archive.addfile(info)
    return buffer.getvalue()


def _zip(members, *, compression=zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, data in members:
            archive.writestr(name, data)
    return buffer.getvalue()


def _convert(tmp_path, monkeypatch, name, data, ignore_paths=None, **limits):
    context = plugin_context(tmp_path, monkeypatch)
    if ignore_paths:
        context.config.global_settings.ignore_paths = list(ignore_paths)
    (path,) = write_files(context, {name: data})
    use_scan_set(monkeypatch, ARCHIVE, [path])
    converter = archive_converter(context, **limits)
    converter.convert()
    return converter


def _three(middle_name="b.py", middle=B, kind=None):
    return [("a.py", A, None), (middle_name, middle, kind), ("c.py", C, None)]


def _refused_alone(converter, reason, member="b.py"):
    (refused,) = converter.refused_inputs
    assert refused.path == "vendor/bundle.tar"
    assert refused.member == member
    assert refused.reason == reason
    assert converter.failed_inputs == []
    extracted = files_extracted(converter)
    assert extracted == SIBLINGS


def test_control_every_member_of_a_tar_and_a_zip_is_extracted(
    tmp_path, monkeypatch, capture
):
    tar = _convert(tmp_path / "tar", monkeypatch, "vendor/bundle.tar", _tar(_three()))
    zipped = _convert(
        tmp_path / "zip",
        monkeypatch,
        "vendor/bundle.zip",
        _zip([("a.py", A), ("b.py", B), ("c.py", C)]),
    )

    for converter in (tar, zipped):
        assert files_extracted(converter) == {"a.py": A, "b.py": B, "c.py": C}
        assert converter.refused_inputs == []
        assert converter.failed_inputs == []
    assert_no_ash_warning(capture)


def test_a_symbolic_link_member_is_refused_alone_and_named(
    tmp_path, monkeypatch, capture
):
    data = _tar(_three(kind=tarfile.SYMTYPE, middle=b""))
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    _refused_alone(converter, module._MEMBER_LINK)
    assert_ash_warning_naming(capture, "Skipped member 'b.py'", "vendor/bundle.tar")


def test_a_member_with_a_parent_component_is_refused_alone_and_named(
    tmp_path, monkeypatch, capture
):
    data = _tar(_three(middle_name="../b.py"))
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    _refused_alone(converter, module._MEMBER_PARENT, member="../b.py")
    # The member's name would climb out of its archive's directory under work/, so
    # a file that escaped would not be at tmp_path/b.py: look for the name anywhere.
    assert not any(path.name == "b.py" for path in tmp_path.rglob("*"))
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


@pytest.mark.parametrize(
    ("name", "reason"),
    [("/b.py", module._MEMBER_ABSOLUTE), ("C:/b.py", module._MEMBER_ABSOLUTE)],
    ids=["absolute", "drive-letter"],
)
def test_an_absolute_member_is_refused_alone_and_named(
    name, reason, tmp_path, monkeypatch, capture
):
    data = _tar(_three(middle_name=name))
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    _refused_alone(converter, reason, member=name)
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


def test_a_special_file_member_is_refused_alone_and_named(
    tmp_path, monkeypatch, capture
):
    data = _tar(_three(kind=tarfile.FIFOTYPE, middle=b""))
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    _refused_alone(converter, module._MEMBER_NOT_REGULAR)
    assert_ash_warning_naming(capture, "Skipped member 'b.py'", "vendor/bundle.tar")


def test_a_nested_archive_member_is_refused_alone_and_named(
    tmp_path, monkeypatch, capture
):
    inner = _zip([("x.py", b"x = 1\n")])
    data = _tar(_three(middle_name="b.zip", middle=inner))
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    _refused_alone(converter, module._MEMBER_NESTED_ARCHIVE, member="b.zip")
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


def test_an_archive_with_more_members_than_the_limit_is_refused_whole(
    tmp_path, monkeypatch, capture
):
    converter = _convert(
        tmp_path, monkeypatch, "vendor/bundle.tar", _tar(_three()), max_members=2
    )

    (refused,) = converter.refused_inputs
    assert refused.path == "vendor/bundle.tar"
    assert refused.limit == "max_members"
    assert files_extracted(converter) == {}
    assert_ash_warning_naming(capture, "vendor/bundle.tar", "max_members")


def test_an_archive_with_a_member_over_the_size_limit_is_refused_whole(
    tmp_path, monkeypatch, capture
):
    data = _tar(_three(middle=b"x" * 65))
    converter = _convert(
        tmp_path, monkeypatch, "vendor/bundle.tar", data, max_member_bytes=64
    )

    (refused,) = converter.refused_inputs
    assert refused.limit == "max_member_bytes"
    assert "b.py" in refused.reason
    assert files_extracted(converter) == {}
    assert_ash_warning_naming(capture, "vendor/bundle.tar", "max_member_bytes")


def test_a_member_written_twice_is_kept_both_times_and_the_rename_is_named(
    tmp_path, monkeypatch, capture
):
    again = b"beta_again = 2\n"
    data = _tar(
        [("a.py", A, None), ("b.py", B, None), ("b.py", again, None), ("c.py", C, None)]
    )
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", data)

    contents = sorted(
        path.read_bytes()
        for path in converter.results_dir.rglob("*.py")
        if path.is_file()
    )
    assert contents == sorted([A, B, again, C])
    assert_ash_warning_naming(capture, "Archive member 'b.py'", "vendor/bundle.tar")


def test_a_zip_with_a_damaged_member_checksum_is_refused_whole_and_named(
    tmp_path, monkeypatch, capture
):
    raw = bytearray(_zip([("a.py", A), ("b.py", B), ("c.py", C)]))
    # The second central directory record is b.py's; its CRC-32 sits 16 bytes in.
    record = raw.index(b"PK\x01\x02", raw.index(b"PK\x01\x02") + 1)
    raw[record + 16 : record + 20] = bytes([0xEF, 0xBE, 0xAD, 0xDE])
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.zip", bytes(raw))

    (failed,) = converter.failed_inputs
    assert failed.path == "vendor/bundle.zip"
    assert failed.kind == "input"
    assert "b.py" in failed.reason
    assert files_extracted(converter) == {}
    assert_ash_warning_naming(capture, "vendor/bundle.zip")


def test_a_zip_member_with_an_unreadable_compression_method_is_refused_alone(
    tmp_path, monkeypatch, capture
):
    raw = bytearray(_zip([("a.py", A), ("b.py", B), ("c.py", C)]))
    # The second central directory record is b.py's; the compression method is
    # the two bytes 10 in.
    record = raw.index(b"PK\x01\x02", raw.index(b"PK\x01\x02") + 1)
    raw[record + 10 : record + 12] = (99).to_bytes(2, "little")
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.zip", bytes(raw))

    (refused,) = converter.refused_inputs
    assert refused.path == "vendor/bundle.zip"
    assert refused.member == "b.py"
    assert "99" in refused.reason
    assert converter.failed_inputs == []
    assert files_extracted(converter) == SIBLINGS
    assert_ash_warning_naming(capture, "Skipped member 'b.py'", "vendor/bundle.zip")


def test_a_member_name_that_is_not_utf8_is_refused_alone_with_an_escaped_name(
    tmp_path, monkeypatch, capture
):
    odd = "b" + chr(0xDCFF) + chr(0xDCFE) + ".py"
    data = _tar(
        _three(middle_name=odd),
        format=tarfile.USTAR_FORMAT,
        encoding="utf-8",
        errors="surrogateescape",
    )
    converter = _convert(
        tmp_path,
        monkeypatch,
        "vendor/bundle.tar",
        data,
        ignore_paths=[
            IgnorePathWithReason(path="no/such/path/**", reason="not in the archive")
        ],
    )

    (refused,) = converter.refused_inputs
    assert refused.path == "vendor/bundle.tar"
    assert refused.reason == module.MEMBER_NOT_UTF_8
    assert not any(0xD800 <= ord(char) <= 0xDFFF for char in refused.member)
    assert files_extracted(converter) == SIBLINGS
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


def test_a_backslash_parent_member_is_refused_alone_and_named(
    tmp_path, monkeypatch, capture
):
    name = ".." + chr(92) + "b.py"
    converter = _convert(
        tmp_path, monkeypatch, "vendor/bundle.tar", _tar(_three(middle_name=name))
    )

    _refused_alone(converter, module._MEMBER_PARENT, member=name)
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


def test_a_tar_cut_inside_a_members_data_is_named_as_a_failed_input(
    tmp_path, monkeypatch, capture
):
    big = b"y" * 1500
    full = _tar(
        [("a.py", A, None), ("b.py", big, None), ("c.py", C, None)],
        format=tarfile.USTAR_FORMAT,
    )
    # a.py's header and data take 1024 bytes; b.py's header 512 more.
    cut = full[: 1024 + 512 + 100]
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.tar", cut)

    (failed,) = converter.failed_inputs
    assert failed.path == "vendor/bundle.tar"
    assert failed.kind == "input"
    assert converter.refused_inputs == []
    # Whole-archive removal or an extraction in part: either is loud; a silent
    # partial file is the only failure. What was extracted is not changed.
    assert files_extracted(converter) in ({}, {"a.py": A})
    assert_ash_warning_naming(capture, "vendor/bundle.tar")


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
def test_an_archive_linking_out_of_the_tree_is_refused_and_nothing_is_extracted(
    tmp_path, monkeypatch, capture
):
    outside = tmp_path / "elsewhere" / "bundle.tar"
    outside.parent.mkdir()
    outside.write_bytes(_tar(_three()))
    context = plugin_context(tmp_path, monkeypatch)
    link = tmp_path / "src" / "vendor" / "bundle.tar"
    link.parent.mkdir(parents=True)
    link.symlink_to(outside)
    use_scan_set(monkeypatch, ARCHIVE, [link])
    converter = archive_converter(context)
    converter.convert()

    (refused,) = converter.refused_inputs
    assert refused.path == "vendor/bundle.tar"
    assert files_extracted(converter) == {}
    assert_ash_warning_naming(capture, "Skipped converter input", "vendor/bundle.tar")


def test_an_empty_archive_file_is_refused_whole_and_named(
    tmp_path, monkeypatch, capture
):
    converter = _convert(tmp_path, monkeypatch, "vendor/bundle.zip", b"")

    (failed,) = converter.failed_inputs
    assert failed.path == "vendor/bundle.zip"
    assert failed.kind == "input"
    assert files_extracted(converter) == {}
    assert_ash_warning_naming(capture, "vendor/bundle.zip")
