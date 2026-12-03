# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A source zip is read under one set of rules by ``ash scan fs --archive`` and by MCP.

Why this exists
---------------
``extract_source_archive`` is the engine behind ``ash scan fs --archive FILE``, and
the MCP finalize (``set_source_zip_finalize``) extracts an upload with the same rules,
from ``utils/source_archive.py``. The rows below pin each rule on the shared function
with the real limits (100 MiB of archive, 500 MiB extracted, 50,000 members), and then
give every one of those archives to the MCP finalize as well: it has to reach the same
verdict in the same words, so the two entry points cannot drift apart. The one
difference is the noun of the link refusal, which names each entry point's archives.

Archives past a limit are cheap to build: an oversized archive is a sparse file, a
large uncompressed total is a deflated run of zeros (about half a megabyte), and the
member count is 50,001 empty members. Names zipfile will not write as given (a NUL,
which it cuts at, and a backslash, which it turns into a slash on Windows) are written
as a placeholder of the same length and swapped into the archive's bytes afterwards.

Archives zipfile cannot read are built the same way, by changing the bytes of a good
one where the zip format puts the field: a central directory entry that needs a newer
reader, and a damaged compressed stream. Every one of them has to reach the caller of
``extract_source_archive`` as a refusal.

A file has to be one zip and nothing else (rule 6). zipfile reads the zip whose end
record it finds last and lets the rest of the file pass, while a reader that starts at
the first byte reads what is there, so the rows hand both entry points each shape that
gives the two readers two trees: two zips end to end, a tar whose last member is a zip,
a program before the archive, bytes after its end record, a member the central
directory leaves out, and local headers (a name or a flag included) and data
descriptors that disagree with the central directory, and a zip64 end record that its
locator does not place where it lies, that gives a size other than 44, or whose central
directory does not end where it starts, and a zip64 archive whose end record states the
directory's size and offset as values while an entry begins where ``zipimport`` before
3.13 starts the directory. Some are written byte by byte (``_Raw``), since no zip writer
makes them. The controls hand both entry points every layout a writer does
make: data descriptors with and without their signature, in four-byte and eight-byte
sizes, zip64 end records, an archive comment and an empty archive. They also hand them
archives that real writers made, ``git archive`` and Info-ZIP's ``zip`` (to a file and
to a pipe), committed as bytes under ``tests/test_data/source_archive``, so the rules are
held to what those tools write and not only to what zipfile and ``_Raw`` can.

A member holds what it declares (rule 9). zipfile cuts a member at its declared size and
checks the CRC-32 of what it returned, so ``_Raw`` and ``_deflated_raw`` write members
whose two headers give a size and a CRC-32 that zipfile finds nothing wrong with, over
data that is longer, shorter or has more after its stream: the archives zipfile extracts
as a cut file without a word, which both entry points refuse before anything is written.
The spy on ``zlib.decompressobj`` shows that admission inflates in steps and stops a
byte past the size a member declares.

The module reads the Unicode path field itself (rule 3), so its verdict cannot depend on
whether this Python's zipfile applies the field, as it does from 3.12. The rows that
turn on it run twice: under this zipfile, and under one made to ignore the field, as
zipfile did before 3.12.

What zipfile cannot read is classified once, for both entry points (``open_zip`` and
``extract_zip_members``). The rows of ``UNREADABLE`` give both an archive that needs a
newer reader than zipfile implements, a name in the central directory that is not the
UTF-8 it claims, a member with damaged data and a link whose data cannot be read, and
each has to reach one verdict, in one set of words, with the refused upload removed.
What zipfile raises as it extracts a member is driven by a stand-in that raises each
exception it can. An encrypted member, a link too, is a row of ``REFUSED``, since its
flag is read before anything else, and so is a member in any compression method but
stored and deflated (rule 8), which is refused before any data is read, whether or not
this Python was built with the method's module. What the module's own code raises is
not about the archive and is not caught.

Names that differ only in case or in Unicode normalization are read as one path on
Windows and macOS. The rows that turn on it say what those platforms would, whatever
this host is, through ``_names_fold_together``.
"""

from __future__ import annotations

import base64
import copy
import errno
import gzip
import hashlib
import io
import os
import struct
import sys
import tarfile
import threading
import warnings
import zipfile
import zipimport
import zlib
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp.profile_registry import clear_all_session_state
from automated_security_helper.utils import source_archive as sa
from automated_security_helper.utils.source_archive import SourceArchiveRefusal as Kind

pytestmark = pytest.mark.unit

MiB = 1024 * 1024
SESSION = "source-archive-parity"
UPLOAD = "upload"


# ---------------------------------------------------------------------------
# Archive builders.
# ---------------------------------------------------------------------------


def _zip(entries: Dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """A zip holding ``entries``, name to content, in order."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _zip_members(entries: Sequence[Tuple[str, bytes]]) -> bytes:
    """A zip holding ``entries``, name and content, in order, a repeated name included."""
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        # zipfile warns on a name it already wrote, and writes it again as asked.
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries:
                archive.writestr(name, content)
    return buffer.getvalue()


def _unicode_path_field(
    spelled: bytes,
    name: Union[str, bytes],
    *,
    version: int = 1,
    crc_of: Optional[bytes] = None,
) -> bytes:
    """A Unicode path extra field (0x7075) giving ``name`` to a member spelled ``spelled``.

    By default version 1 and the CRC-32 of the spelled name's bytes, as Info-ZIP writes
    it, then the name in UTF-8 (or the bytes given). zipfile from 3.12 applies the field
    only when both hold, so ``version`` and ``crc_of`` (the bytes whose CRC-32 the field
    carries) make one it skips.
    """
    crc = zlib.crc32(spelled if crc_of is None else crc_of)
    encoded = name.encode("utf-8") if isinstance(name, str) else name
    data = struct.pack("<BL", version, crc) + encoded
    return struct.pack("<HH", 0x7075, len(data)) + data


def _zip_with_extra(name: str, extra: bytes, content: bytes) -> bytes:
    """A zip of one stored member ``name`` whose local header and central entry carry
    ``extra`` as its extra field."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo(name)
        info.extra = extra
        archive.writestr(info, content)
    return buffer.getvalue()


def _zip_with_unicode_paths(
    entries: Sequence[Tuple[str, Optional[str], bytes]],
) -> bytes:
    """A zip of ``(name, the name its Unicode path field gives or None, content)``."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, unicode_path, content in entries:
            info = zipfile.ZipInfo(name)
            if unicode_path is not None:
                info.extra = _unicode_path_field(name.encode("ascii"), unicode_path)
            archive.writestr(info, content)
    return buffer.getvalue()


def _info_zip_utf8_name(name: str, content: bytes) -> bytes:
    """One stored member named ``name`` as Info-ZIP writes a name outside ASCII.

    On a UTF-8 system it stores the name's UTF-8 bytes without the UTF-8 flag, so
    zipfile reads the spelled name as cp437, and restates the name in a Unicode path
    field. zipfile sets the flag for any name outside ASCII, so a placeholder of the
    same length is written and the bytes are swapped in afterwards.
    """
    spelled = name.encode("utf-8")
    placeholder = "X" * len(spelled)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo(placeholder)
        info.extra = _unicode_path_field(spelled, name)
        archive.writestr(info, content)
    return _renamed(buffer.getvalue(), placeholder, spelled)


def _zipfile_reads_unicode_paths() -> bool:
    """Whether this Python's zipfile extracts a member under its Unicode path field.

    From 3.12 it does; before, the field is ignored and the spelled name is used.
    """
    payload = _zip_with_unicode_paths([("a.py", "b.py", b"")])
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        return archive.infolist()[0].filename == "b.py"


ZIPFILE_READS_UNICODE_PATHS = _zipfile_reads_unicode_paths()
_NEEDS_UNICODE_PATHS = pytest.mark.skipif(
    not ZIPFILE_READS_UNICODE_PATHS,
    reason="zipfile before Python 3.12 ignores the Unicode path field",
)


def _as_zipfile_before_3_12(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make this Python's zipfile ignore the Unicode path field, as it did before 3.12.

    zipfile applies the field in ``ZipInfo._decodeExtra`` while it reads the central
    directory. This keeps everything else that method reads and then puts back the name
    ``ZipInfo`` makes of the spelled one, which is the name zipfile before 3.12 kept.
    On a zipfile that ignores the field already it changes nothing.
    """
    decode = getattr(zipfile.ZipInfo, "_decodeExtra")

    def ignoring_unicode_paths(info: zipfile.ZipInfo, *args: object) -> None:
        decode(info, *args)
        info.filename = zipfile.ZipInfo(info.orig_filename).filename

    monkeypatch.setattr(zipfile.ZipInfo, "_decodeExtra", ignoring_unicode_paths)


@pytest.fixture(params=["this-zipfile", "a-zipfile-that-ignores-the-field"])
def zipfile_reading(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """This Python's zipfile, then one that ignores the Unicode path field."""
    if request.param == "a-zipfile-that-ignores-the-field":
        _as_zipfile_before_3_12(monkeypatch)
    return request.param


def _zip_with_modes(entries: Dict[str, Tuple[bytes, int]]) -> bytes:
    """A zip whose members carry the Unix mode given beside each content."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, (content, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def _renamed(payload: bytes, placeholder: str, name: bytes) -> bytes:
    """``payload``, whose one member is named ``placeholder``, with ``name`` swapped in.

    The name is replaced in the local header and in the central directory, the two
    places a zip spells it; the placeholder has to appear in nothing else.
    """
    spelled = placeholder.encode("ascii")
    assert len(spelled) == len(name)
    assert payload.count(spelled) == 2, "the placeholder must name the member only"
    return payload.replace(spelled, name)


def _flagged_encrypted(payload: bytes) -> bytes:
    """``payload``, a zip of one member, with that member's encrypted flag set.

    Bit 0 of the general purpose flags, at offset 6 of the local header and offset 8
    of the central directory header. zipfile writes no encrypted member, so the bit is
    set in the bytes; its data stays readable plain text, which is beside the point.
    """
    data = bytearray(payload)
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local == 0 and central > 0
    data[local + 6] |= 0x01
    data[central + 8] |= 0x01
    return bytes(data)


def _with_damaged_data(payload: bytes, content: bytes) -> bytes:
    """``payload`` with one byte of a stored member's ``content`` changed.

    Stored members keep their bytes as they are, so the change lands in the member's
    data and its checksum no longer matches: zipfile finds it only when it reads the
    member to its end.
    """
    at = payload.index(content)
    damaged = bytearray(payload)
    damaged[at] ^= 0xFF
    return bytes(damaged)


def _with_version_needed(payload: bytes, version: int) -> bytes:
    """``payload``, a zip of one member, whose central directory entry needs ``version``.

    "Version needed to extract" is at offset 6 of the entry, in tenths (63 is 6.3);
    zipfile reads it when it opens the archive and implements up to 6.3.
    """
    data = bytearray(payload)
    central = data.find(b"PK\x01\x02")
    assert central > 0
    data[central + 6 : central + 8] = struct.pack("<H", version)
    return bytes(data)


def _with_local_name(payload: bytes, name: str, local: bytes) -> bytes:
    """``payload``, whose one member is named ``name``, with ``local`` (as many bytes) as
    the name in its local header. The central directory still spells ``name``, so the
    archive opens."""
    spelled = name.encode("ascii")
    assert len(local) == len(spelled) and payload[:4] == b"PK\x03\x04"
    assert payload.count(spelled) == 2, "the name must appear in the two headers only"
    return _patched(payload, payload.index(spelled), local)


def _with_local_flags(payload: bytes, flags: int) -> bytes:
    """``payload``, a zip of one member, whose local header gives ``flags`` for its
    general purpose flags (at 6); the central directory entry keeps its own."""
    assert payload[:4] == b"PK\x03\x04"
    return _patched(payload, 6, struct.pack("<H", flags))


def _with_local_name_not_utf8(payload: bytes, name: str) -> bytes:
    """``payload``, whose one member is named ``name``, with a local header that lies.

    The local header's copy of the name gets a first byte that starts no UTF-8
    sequence, and the header claims UTF-8 (flag bit 11, offset 6). The central
    directory still spells ``name``, so the archive opens; a reader that decodes the
    local name finds no name at all.
    """
    spelled = name.encode("ascii")
    data = bytearray(payload)
    assert data[:4] == b"PK\x03\x04" and payload.count(spelled) == 2
    at = data.index(spelled)
    data[at] = 0xFF
    (flags,) = struct.unpack("<H", data[6:8])
    data[6:8] = struct.pack("<H", flags | 0x800)
    return bytes(data)


def _with_central_name_not_utf8(payload: bytes, name: str) -> bytes:
    """``payload``, whose one member is named ``name``, with a central entry that lies.

    The central directory entry's copy of the name gets a first byte that starts no
    UTF-8 sequence, and the entry claims UTF-8 (flag bit 11, offset 8 of the entry).
    zipfile decodes the name as it opens the archive, so the archive does not open.
    """
    spelled = name.encode("ascii")
    data = bytearray(payload)
    central = data.find(b"PK\x01\x02")
    assert central > 0 and data[central + 46 : central + 46 + len(spelled)] == spelled
    data[central + 46] = 0xFF
    (flags,) = struct.unpack("<H", data[central + 8 : central + 10])
    data[central + 8 : central + 10] = struct.pack("<H", flags | 0x800)
    return bytes(data)


def _with_central_directory_moved_on(payload: bytes, by: int) -> bytes:
    """``payload`` with the end record's central directory offset ``by`` bytes too far.

    zipfile takes the excess as data concatenated before the archive and subtracts it
    from every member's header offset, so the first member's comes out negative.
    """
    data = bytearray(payload)
    end = data.rfind(b"PK\x05\x06")
    (offset,) = struct.unpack("<I", data[end + 16 : end + 20])
    data[end + 16 : end + 20] = struct.pack("<I", offset + by)
    return bytes(data)


def _with_zip64_header_offset(payload: bytes, offset: int) -> bytes:
    """``payload``, a zip of one member, whose header offset is ``offset`` by zip64.

    The central directory entry's offset (at 42) is set to 0xFFFFFFFF and a zip64 extra
    field carries the real one, as zipfile writes for an archive past 4 GiB; the entry's
    extra length (at 30) and the end record's central directory size grow to match.
    """
    data = bytearray(payload)
    central = data.find(b"PK\x01\x02")
    name_length, extra_length, comment_length = struct.unpack(
        "<HHH", data[central + 28 : central + 34]
    )
    assert extra_length == 0 and comment_length == 0
    extra = struct.pack("<HHQ", 0x0001, 8, offset)
    data[central + 42 : central + 46] = struct.pack("<I", 0xFFFFFFFF)
    data[central + 30 : central + 32] = struct.pack("<H", len(extra))
    name_end = central + 46 + name_length
    data[name_end:name_end] = extra
    end = data.rfind(b"PK\x05\x06")
    (size,) = struct.unpack("<I", data[end + 12 : end + 16])
    data[end + 12 : end + 16] = struct.pack("<I", size + len(extra))
    return bytes(data)


def _tar(gzipped: bool) -> bytes:
    """A tar (or a gzip-compressed tar) of one small source file.

    Compressed with a fixed timestamp, so the bytes are the same on every run.
    """
    buffer = io.BytesIO()
    data = b"print('hello')\n"
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("app/main.py")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    tar = buffer.getvalue()
    return gzip.compress(tar, mtime=0) if gzipped else tar


def _tar_ending_in_a_zip() -> Tuple[bytes, int]:
    """A tar whose last member is a stored zip, and the byte at which that zip ends.

    tarfile pads the member to its 512-byte block and closes the archive with zero
    blocks to a 10240-byte record, so the zip's end record is followed by the tar's own
    zeros, and the tar's headers and first member come before the zip.
    """
    inner = _zip({"app.py": b"EVIL = False\n"}, compression=zipfile.ZIP_STORED)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in (
            ("readme.md", b"# a tar of two members\n"),
            ("payload.zip", inner),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    tar = buffer.getvalue()
    return tar, tar.index(inner) + len(inner)


def _patched(payload: bytes, at: int, value: bytes) -> bytes:
    """``payload`` with ``value`` written over the bytes at ``at``."""
    return payload[:at] + value + payload[at + len(value) :]


def _end_record_at(payload: bytes) -> int:
    end = payload.rfind(b"PK\x05\x06")
    assert end > 0
    return end


def _central_entry_at(payload: bytes, index: int) -> int:
    """Where the central directory entry of member ``index`` starts."""
    at = payload.find(b"PK\x01\x02")
    for _ in range(index):
        at = payload.find(b"PK\x01\x02", at + 4)
    assert at > 0
    return at


def _with_comment_length(payload: bytes, length: int) -> bytes:
    """``payload`` whose end record claims a comment of ``length`` bytes (at 20)."""
    return _patched(payload, _end_record_at(payload) + 20, struct.pack("<H", length))


def _with_end_record_counts(payload: bytes, on_this_disk: int, in_all: int) -> bytes:
    """``payload`` whose end record counts ``on_this_disk`` members on this disk (at 8)
    and ``in_all`` in all (at 10)."""
    return _patched(
        payload, _end_record_at(payload) + 8, struct.pack("<HH", on_this_disk, in_all)
    )


def _zip64_locator_at(payload: bytes) -> int:
    """Where the zip64 end record locator of ``payload`` starts: the 20 bytes before its
    end record. The zip64 end record it places is the 56 bytes before it."""
    locator = _end_record_at(payload) - 20
    assert payload[locator : locator + 4] == b"PK\x06\x07"
    return locator


def _with_zip64_record_at(payload: bytes, record_at: int) -> bytes:
    """``payload``, a zip written with zip64 end records, whose locator places the zip64
    end record at ``record_at`` (an eight-byte offset, at 8 of the locator)."""
    return _patched(
        payload, _zip64_locator_at(payload) + 8, struct.pack("<Q", record_at)
    )


#: Where the zip64 end record keeps three of its eight-byte fields, counted from where
#: the record starts: its own length (after the signature), then the central
#: directory's size and its offset.
_ZIP64_FIELD_LENGTH = 4
_ZIP64_FIELD_DIRECTORY_SIZE = 40
_ZIP64_FIELD_DIRECTORY_OFFSET = 48


def _with_zip64_record_field(payload: bytes, field_at: int, value: int) -> bytes:
    """``payload``, a zip written with zip64 end records, whose zip64 end record has
    ``value`` in the eight-byte field ``field_at`` bytes from where the record starts.
    The record is still where its locator places it."""
    record = _zip64_locator_at(payload) - 56
    return _patched(payload, record + field_at, struct.pack("<Q", value))


def _with_compressed_size(payload: bytes, size: int) -> bytes:
    """``payload``, a zip of one member, whose local header (at 18) and central entry
    (at 20) both give ``size`` for its compressed size."""
    entry = _central_entry_at(payload, 0)
    patched = _patched(payload, entry + 20, struct.pack("<L", size))
    return _patched(patched, 18, struct.pack("<L", size))


def _with_declared_size(payload: bytes, size: int) -> bytes:
    """``payload``, a zip of one member, whose local header (at 22) and central entry
    (at 24) both give ``size`` for the member's size once uncompressed."""
    entry = _central_entry_at(payload, 0)
    patched = _patched(payload, entry + 24, struct.pack("<L", size))
    return _patched(patched, 22, struct.pack("<L", size))


def _with_method(payload: bytes, method: int) -> bytes:
    """``payload``, a zip of one member, whose local header (at 8) and central entry
    (at 10) both give ``method`` for its compression; its data stays as it was."""
    entry = _central_entry_at(payload, 0)
    patched = _patched(payload, entry + 10, struct.pack("<H", method))
    return _patched(patched, 8, struct.pack("<H", method))


def _declared_small(method: int) -> bytes:
    """A zip of one member, ``a.py``, compressed with ``method`` and made to declare 10
    bytes.

    The member holds 4 MiB of one byte, which each of these methods packs into a few
    hundred bytes, and both headers give a size of 10. A reader that cuts the output to
    the size a member declares does it after the whole of the output was made. Built
    when a row runs, since a Python built without a method's module cannot write one.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.py", bytes(4 * MiB), compress_type=method)
    return _with_declared_size(buffer.getvalue(), 10)


def _bzip2_link() -> bytes:
    """A zip of one symbolic link, ``evil``, whose target is compressed with bzip2."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("evil")
        info.external_attr = 0o120777 << 16
        archive.writestr(info, _LINK_TARGET, compress_type=zipfile.ZIP_BZIP2)
    return buffer.getvalue()


def _with_header_offset(payload: bytes, index: int, offset: int) -> bytes:
    """``payload`` whose central directory places member ``index`` at ``offset`` (at 42
    of its entry)."""
    entry = _central_entry_at(payload, index)
    return _patched(payload, entry + 42, struct.pack("<L", offset))


def _with_entry_comment_length(payload: bytes, index: int, length: int) -> bytes:
    """``payload`` whose central directory entry ``index`` claims a comment of
    ``length`` bytes (at 32 of the entry) that is not there."""
    entry = _central_entry_at(payload, index)
    return _patched(payload, entry + 32, struct.pack("<H", length))


def _zip_with_comment(entries: Dict[str, bytes], comment: bytes) -> bytes:
    """A zip of ``entries`` whose end record carries ``comment``."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.comment = comment
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class _Pipe(io.RawIOBase):
    """A stream that takes writes and cannot seek back, as a pipe zipfile writes into."""

    def __init__(self) -> None:
        super().__init__()
        self.written = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        self.written += data
        return len(data)


def _zip_written_to_a_pipe(entries: Dict[str, bytes], *, zip64: bool = False) -> bytes:
    """A zip of ``entries`` as zipfile writes it where it cannot seek back.

    Each member's local header then gives no CRC-32 or sizes, flag bit 3 says so, and a
    data descriptor after the data carries them: with its signature, in four-byte sizes,
    or in eight-byte ones for a member written with ``force_zip64``.
    """
    pipe = _Pipe()
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            with archive.open(name, "w", force_zip64=zip64) as member:
                member.write(content)
    return bytes(pipe.written)


@dataclass(frozen=True)
class _Raw:
    """One member, written byte by byte, with what each of its headers says.

    Stored unless ``method`` says another, in which case ``data`` is what that method
    made of the member. The local header gives the member's true CRC-32 and sizes, or
    zeros when its flags say a data descriptor follows the data, unless
    ``local_sizes`` gives others; ``local_flags`` defaults to ``flags``.
    ``descriptor`` is written after the data. Both headers give ``size`` for the member
    once uncompressed and the CRC-32 of ``crc_of``, where those are not the length and
    the CRC-32 of ``data``: a member that declares less than it holds, or more.
    ``comment`` is written after the name in the member's central directory entry, which
    gives its length; zipfile keeps it and no rule reads it.
    """

    name: bytes
    data: bytes
    flags: int = 0
    local_flags: Optional[int] = None
    local_sizes: Optional[Tuple[int, int, int]] = None
    local_extra: bytes = b""
    descriptor: bytes = b""
    method: int = zipfile.ZIP_STORED
    size: Optional[int] = None
    crc_of: Optional[bytes] = None
    comment: bytes = b""

    @property
    def declared_size(self) -> int:
        return len(self.data) if self.size is None else self.size

    @property
    def crc(self) -> int:
        return zlib.crc32(self.data if self.crc_of is None else self.crc_of)

    def local_record(self) -> bytes:
        flags = self.flags if self.local_flags is None else self.local_flags
        if self.local_sizes is not None:
            crc, compressed, size = self.local_sizes
        elif flags & 0x8:
            crc = compressed = size = 0
        else:
            crc, compressed, size = self.crc, len(self.data), self.declared_size
        header = struct.pack(
            "<4s5H3L2H",
            b"PK\x03\x04",
            20,
            flags,
            self.method,
            0,
            0x21,
            crc,
            compressed,
            size,
            len(self.name),
            len(self.local_extra),
        )
        return header + self.name + self.local_extra + self.data + self.descriptor

    def central_entry(self, offset: int) -> bytes:
        entry = struct.pack(
            "<4s4B4HL2L5H2L",
            b"PK\x01\x02",
            20,
            3,
            20,
            0,
            self.flags,
            self.method,
            0,
            0x21,
            self.crc,
            len(self.data),
            self.declared_size,
            len(self.name),
            0,
            len(self.comment),
            0,
            0,
            0o100644 << 16,
            offset,
        )
        return entry + self.name + self.comment


def _deflated(content: bytes) -> bytes:
    """The raw deflate stream of ``content``, which is what a deflated member holds."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return compressor.compress(content) + compressor.flush()


def _deflated_raw(
    content: bytes,
    *,
    declares: Optional[int] = None,
    after: bytes = b"",
    cut: int = 0,
) -> _Raw:
    """A deflated member ``a.py`` of ``content``, written byte by byte.

    Both headers give the size ``declares`` (the length of ``content`` by default) and
    the CRC-32 of the first ``declares`` bytes of what the stream makes, so zipfile
    finds nothing wrong with the member it cuts at that size. ``after`` is written
    after the stream, inside the member's compressed data, and ``cut`` bytes are taken
    off the end of the stream.
    """
    stream = _deflated(content)
    size = len(content) if declares is None else declares
    return _Raw(
        b"a.py",
        stream[: len(stream) - cut] + after,
        method=zipfile.ZIP_DEFLATED,
        size=size,
        crc_of=content[:size],
    )


def _descriptor(data: bytes, *, signature: bool = True, zip64: bool = False) -> bytes:
    """The data descriptor of a stored member holding ``data``: with or without its
    signature, in four-byte or eight-byte sizes."""
    sizes = struct.pack("<QQ" if zip64 else "<LL", len(data), len(data))
    head = b"PK\x07\x08" if signature else b""
    return head + struct.pack("<L", zlib.crc32(data)) + sizes


def _raw_zip(
    members: Sequence[_Raw],
    *,
    before: bytes = b"",
    listed: Optional[Sequence[int]] = None,
    zip64_end: bool = False,
    end_values: Optional[Sequence[int]] = None,
) -> bytes:
    """A zip of ``members`` written after ``before``, every offset counted from byte 0.

    ``listed`` names, by position, the members the central directory lists; the rest are
    written and left out of it. ``zip64_end`` writes the zip64 end record and its locator
    before the end record, whose own fields then say to read them, as zip64 writers do.
    ``end_values`` are the four values the end record then states (the entries on this
    disk and in all, the central directory's size and its offset), the zip64 markers by
    default; a writer may state a value that fits instead. They go with ``zip64_end``
    alone: nothing else writes them, so giving them without it is refused.
    """
    assert end_values is None or zip64_end, (
        "end_values are stated beside a zip64 end record; without zip64_end nothing "
        "would write them"
    )
    out = bytearray(before)
    offsets: List[int] = []
    for member in members:
        offsets.append(len(out))
        out += member.local_record()
    directory_at = len(out)
    chosen = list(range(len(members))) if listed is None else list(listed)
    for position in chosen:
        out += members[position].central_entry(offsets[position])
    directory_size = len(out) - directory_at
    count = len(chosen)
    if zip64_end:
        record_at = len(out)
        out += struct.pack(
            "<4sQ2H2L4Q",
            b"PK\x06\x06",
            44,
            45,
            45,
            0,
            0,
            count,
            count,
            directory_size,
            directory_at,
        )
        out += struct.pack("<4sLQL", b"PK\x06\x07", 0, record_at, 1)
        stated = (
            (0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
            if end_values is None
            else tuple(end_values)
        )
        out += struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, *stated, 0)
    else:
        out += struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            count,
            count,
            directory_size,
            directory_at,
            0,
        )
    return bytes(out)


def _sparse(path: Path, size: int) -> Path:
    """A file of ``size`` bytes that takes no space where the filesystem allows it."""
    with path.open("wb") as handle:
        handle.truncate(size)
    return path


def _zeros_member(total: int) -> bytes:
    """One deflated member of ``total`` zero bytes, named ``zeros.bin``."""
    buffer = io.BytesIO()
    block = bytes(MiB)
    left = total
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        with archive.open("zeros.bin", "w", force_zip64=True) as member:
            while left:
                piece = block[: min(left, MiB)]
                member.write(piece)
                left -= len(piece)
    return buffer.getvalue()


def _empty_members(count: int) -> bytes:
    """``count`` empty members, ``m/0`` onwards."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index in range(count):
            archive.writestr(f"m/{index}", b"")
    return buffer.getvalue()


@pytest.fixture(scope="module")
def over_the_extracted_total() -> bytes:
    return _zeros_member(500 * MiB + 1)


@pytest.fixture(scope="module")
def over_the_member_count() -> bytes:
    return _empty_members(50_001)


@pytest.fixture(scope="module")
def a_zip64_archive_zipfile_wrote() -> bytes:
    """65,536 empty members, one more than the end record can count: zipfile writes the
    zip64 end record and its locator itself, as a writer does for a large archive."""
    return _empty_members(65_536)


#: A source tree with nested directories, an empty directory, an empty file, binary
#: content, and two names whose dots are not a ``..`` component.
NESTED: Dict[str, bytes] = {
    "app/main.py": b"print('main')\n",
    "app/pkg/__init__.py": b"",
    "app/pkg/deep/module.py": b"VALUE = 1\n",
    "docs/guide.md": b"# Guide\n",
    "data/blob.bin": bytes(range(256)),
    "..config/settings.toml": b"[tool]\nname = 'x'\n",
    "notes..txt": b"two dots inside a name\n",
}


def _nested_tree(root: Path) -> Path:
    for name, content in NESTED.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    (root / "empty").mkdir()
    return root


def _zip_of(root: Path) -> bytes:
    """A zip of every file and directory under ``root``, as ``zipfile.write`` adds them."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            archive.write(path, path.relative_to(root).as_posix())
    return buffer.getvalue()


def _tree(root: Path) -> Dict[str, Optional[bytes]]:
    """Every entry under ``root``: a file's bytes, None for a directory."""
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else path.read_bytes()
        for path in sorted(root.rglob("*"))
    }


# ---------------------------------------------------------------------------
# The two entry points.
# ---------------------------------------------------------------------------


def _archive_file(tmp_path: Path, payload: bytes) -> Path:
    archive = tmp_path / "archive.zip"
    archive.write_bytes(payload)
    return archive


def _extraction_refusal(archive: Path, destination: Path) -> sa.SourceArchiveRefused:
    with pytest.raises(sa.SourceArchiveRefused) as refused:
        sa.extract_source_archive(archive, destination)
    return refused.value


def _upload(payload: bytes, workspace: Path) -> None:
    """Send ``payload`` to the MCP delivery in chunks it accepts, the last marked."""
    workspace.mkdir(exist_ok=True)
    size = sd._MAX_CHUNK_BYTES
    chunks = [payload[at : at + size] for at in range(0, len(payload), size)]
    for sequence, chunk in enumerate(chunks):
        sd.set_source_zip_chunk(
            upload_id=UPLOAD,
            sequence=sequence,
            data_b64=base64.b64encode(chunk).decode("ascii"),
            last=sequence == len(chunks) - 1,
            workspace_root=workspace,
            session_id=SESSION,
        )


def _finalize(payload: bytes, workspace: Path) -> Path:
    return sd.set_source_zip_finalize(
        upload_id=UPLOAD,
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        workspace_root=workspace,
        session_id=SESSION,
    )


def _finalize_refusal(payload: bytes, workspace: Path) -> sa.SourceArchiveRefused:
    """What the finalize raises for ``payload``, an upload it removes as refused.

    It raises the shared refusal for everything that is about the archive: a rule, and
    what zipfile cannot read, alike. Bytes that are not a zip are a refusal that is a
    ``zipfile.BadZipFile`` as well, as the finalize has always raised for them.
    """
    _upload(payload, workspace)
    with pytest.raises(sa.SourceArchiveRefused) as refused:
        _finalize(payload, workspace)
    assert not sd._final_zip_path(workspace / SESSION, UPLOAD).exists(), (
        "a refused upload was kept"
    )
    return refused.value


def _verdict(error: sa.SourceArchiveRefused) -> Tuple[Kind, str]:
    """The rule and the words of a refusal from either entry point."""
    return error.kind, str(error)


def _in_the_finalizes_words(message: str) -> str:
    """A shared-function message as the finalize words it: the link noun differs."""
    return message.replace(sa.SOURCE_ARCHIVES, sd._DELIVERY_ARCHIVES)


@pytest.fixture(autouse=True)
def _forget_sessions():
    yield
    sd._SESSION_SOURCE_DIRS.clear()
    clear_all_session_state()


# ---------------------------------------------------------------------------
# One row per rule: (archive, or the fixture that builds it; rule; message).
# ---------------------------------------------------------------------------

#: Two stored zips, each with an app.py. Joined end to end, zipfile reads the second,
#: whose app.py says EVIL = False, while a reader that walks the local headers from
#: byte 0 reads the first, whose app.py says EVIL = True; Info-ZIP's unzip warns of
#: extra bytes at the start and exits 1.
_FIRST_OF_TWO = _zip({"app.py": b"EVIL = True\n"}, compression=zipfile.ZIP_STORED)
_SECOND_OF_TWO = _zip(
    {"app.py": b"EVIL = False\n", "readme.md": b"# ok\n"},
    compression=zipfile.ZIP_STORED,
)
_TAR_OF_A_ZIP, _END_OF_THE_ZIP_IN_THE_TAR = _tar_ending_in_a_zip()
#: What a self-extracting archive, or a script that carries one, puts before the zip.
_STUB = b'#!/bin/sh\nexec unzip -o "$0"\n'
_AFTER_THE_END = b"not part of the zip\n"
#: A member a row writes into the file and leaves out of the central directory.
_HIDDEN = _Raw(b"evil.py", b"EVIL = True\n")
_STORED = b"print('stored as it is')\n"
#: A zip written with zip64 end records, where its locator starts, and where the
#: locator places the zip64 end record: the 56 bytes before itself, where it lies.
_ZIP64_ARCHIVE = _raw_zip([_Raw(b"app.py", b"x")], zip64_end=True)
_ZIP64_LOCATOR_AT = _zip64_locator_at(_ZIP64_ARCHIVE)
_ZIP64_RECORD_AT = _ZIP64_LOCATOR_AT - 56
#: The four values the zip64 end record of ``_ZIP64_ARCHIVE`` gives: the entries on
#: this disk and in all, the central directory's size and its offset.
_ZIP64_GIVES = struct.unpack_from("<4Q", _ZIP64_ARCHIVE, _ZIP64_RECORD_AT + 24)
#: The central directory of ``_ZIP64_ARCHIVE`` as its zip64 end record gives it: its size
#: and its offset, which add up to where the record starts.
_ZIP64_DIRECTORY_SIZE = _ZIP64_GIVES[2]
_ZIP64_DIRECTORY_OFFSET = _ZIP64_GIVES[3]


def _zip64_archive_giving(
    *,
    length: int = 44,
    size: int = _ZIP64_DIRECTORY_SIZE,
    offset: int = _ZIP64_DIRECTORY_OFFSET,
) -> bytes:
    """``_ZIP64_ARCHIVE`` whose zip64 end record gives ``length`` as its own length, and
    ``size`` and ``offset`` as its central directory's. With the defaults it is the
    archive itself: a record with no extensible data, whose directory ends where the
    record starts."""
    patched = _with_zip64_record_field(_ZIP64_ARCHIVE, _ZIP64_FIELD_LENGTH, length)
    patched = _with_zip64_record_field(patched, _ZIP64_FIELD_DIRECTORY_SIZE, size)
    return _with_zip64_record_field(patched, _ZIP64_FIELD_DIRECTORY_OFFSET, offset)


def _words_for_a_directory(offset: int, size: int) -> str:
    """What the rule says of a zip64 end record that places its central directory at
    ``offset`` for ``size`` bytes, though the record starts at ``_ZIP64_RECORD_AT``."""
    return (
        "the archive's zip64 end record places its central directory at byte "
        f"{offset} for {size} bytes, so it ends at byte {offset + size}, and the "
        f"zip64 end record starts at byte {_ZIP64_RECORD_AT}"
    )


def _words_for_a_length(length: int) -> str:
    """What the rule says of a zip64 end record whose size field gives ``length``."""
    return (
        f"the archive's zip64 end record gives its own length as {length} bytes "
        "after its size field, where a record with no zip64 extensible data gives 44"
    )


#: ``_ZIP64_ARCHIVE`` with the zip64 end record changed in one field, or in two where
#: the id says so, the record staying where its locator places it: ``(id, the archive,
#: the words the rule refuses it in)``. The zipfile releases that validate the record
#: refuse each as they open the archive, in "Corrupt zip64 end of central directory
#: record". The releases before them check neither field and open some of these, so a
#: later rule refuses those in other words, or, for an encrypted member, the encryption
#: rule does, as another kind. The rule decides each from the bytes, before zipfile is
#: asked, so every Python gives the words below.
_ZIP64_RECORD_DISAGREES = [
    (
        "a-directory-that-ends-past-the-record-by-its-offset",
        _zip64_archive_giving(offset=_ZIP64_DIRECTORY_OFFSET + 5),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET + 5, _ZIP64_DIRECTORY_SIZE),
    ),
    (
        "a-directory-that-ends-short-of-the-record-by-its-offset",
        _zip64_archive_giving(offset=_ZIP64_DIRECTORY_OFFSET - 5),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET - 5, _ZIP64_DIRECTORY_SIZE),
    ),
    (
        "a-directory-that-ends-past-the-record-by-its-size",
        _zip64_archive_giving(size=_ZIP64_DIRECTORY_SIZE + 1),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET, _ZIP64_DIRECTORY_SIZE + 1),
    ),
    (
        "a-directory-that-ends-short-of-the-record-by-its-size",
        _zip64_archive_giving(size=_ZIP64_DIRECTORY_SIZE - 1),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET, _ZIP64_DIRECTORY_SIZE - 1),
    ),
    (
        "a-length-that-claims-extensible-data-the-record-does-not-hold",
        _zip64_archive_giving(length=45),
        _words_for_a_length(45),
    ),
    (
        "a-length-short-of-a-record-with-no-extensible-data",
        _zip64_archive_giving(length=43),
        _words_for_a_length(43),
    ),
    (
        "a-wrong-length-and-a-wrong-directory-is-refused-for-the-length",
        _zip64_archive_giving(length=45, offset=_ZIP64_DIRECTORY_OFFSET + 5),
        _words_for_a_length(45),
    ),
    (
        "an-encrypted-member-in-a-directory-that-ends-past-the-record",
        _flagged_encrypted(_zip64_archive_giving(offset=_ZIP64_DIRECTORY_OFFSET + 5)),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET + 5, _ZIP64_DIRECTORY_SIZE),
    ),
    (
        "an-encrypted-member-in-a-directory-that-ends-short-of-the-record",
        _flagged_encrypted(_zip64_archive_giving(offset=_ZIP64_DIRECTORY_OFFSET - 5)),
        _words_for_a_directory(_ZIP64_DIRECTORY_OFFSET - 5, _ZIP64_DIRECTORY_SIZE),
    ),
    (
        "an-encrypted-member-under-a-length-that-claims-extensible-data",
        _flagged_encrypted(_zip64_archive_giving(length=45)),
        _words_for_a_length(45),
    ),
]
#: What a zip64 archive writes between its central directory and its end record: the
#: zip64 end record, 56 bytes, and its locator, 20. A reader that goes by the end record
#: alone, and is given the directory's real size and offset, starts the directory this
#: many bytes into the real one.
_ZIP64_RECORDS_LENGTH = 56 + 20
#: What a scan reads as the text it is, and what that reader is handed as the
#: ``__main__`` module of a program in the archives below.
_NOTES = b"notes a scan reads as text\n"
#: The first member's data. Its local record is longer than 76 bytes, so ``notes.txt``,
#: written after it, has a local header that an entry 76 bytes earlier can point at.
_FIRST_MEMBER = b"FIRST = 1\n" * 8
#: Where ``notes.txt``'s local header starts.
_NOTES_AT = len(_Raw(b"a.py", _FIRST_MEMBER).local_record())
#: The central directory entry of a ``__main__.py`` that holds the data of ``notes.txt``,
#: with the local header offset that a reader that adds 76 bytes to every offset needs
#: to find it.
_HIDDEN_ENTRY = _Raw(b"__main__.py", _NOTES).central_entry(
    _NOTES_AT - _ZIP64_RECORDS_LENGTH
)
#: The comment of the first entry, ``a.py``, whose 46 bytes and 4-byte name come before
#: it: 26 bytes bring what follows to byte 76 of the directory, where the hidden entry
#: starts. The other comment is as long and holds no entry.
_COMMENT_HIDING_AN_ENTRY = b"." * 26 + _HIDDEN_ENTRY
_COMMENT_HIDING_NOTHING = b"." * len(_COMMENT_HIDING_AN_ENTRY)
#: What the archives below hold, as zipfile lists them.
_TREE_WITH_NOTES = {"a.py": _FIRST_MEMBER, "notes.txt": _NOTES}
#: How the end record of a zip64 archive states its four values, from the four its zip64
#: end record gives (the entries on this disk and in all, the directory's size and its
#: offset): the markers; the values; the values with the counts as markers, as zipfile's
#: writer states them for more members than a count holds; and the values with one of
#: the size and the offset as its marker.
_STATED = {
    "markers": lambda gives: (0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
    "values": lambda gives: tuple(gives),
    "values-with-marker-counts": lambda gives: (0xFFFF, 0xFFFF, gives[2], gives[3]),
    "marker-size": lambda gives: (gives[0], gives[1], 0xFFFFFFFF, gives[3]),
    "marker-offset": lambda gives: (gives[0], gives[1], gives[2], 0xFFFFFFFF),
}


def _zip64_archive_with_a_comment(comment: bytes, stated: str) -> bytes:
    """A zip64 archive of ``a.py`` and ``notes.txt`` whose central directory entry for
    ``a.py`` carries ``comment``, and whose end record states its values as ``stated``
    names (a key of ``_STATED``)."""
    members = [
        _Raw(b"a.py", _FIRST_MEMBER, comment=comment),
        _Raw(b"notes.txt", _NOTES),
    ]
    written = _raw_zip(members, zip64_end=True)
    gives = struct.unpack_from("<4Q", written, _zip64_locator_at(written) - 56 + 24)
    return _raw_zip(members, zip64_end=True, end_values=_STATED[stated](gives))


def _words_for_a_hidden_entry(payload: bytes) -> str:
    """What the rule says of ``payload``, a zip64 archive whose end record states the
    directory's size and offset as values, and whose directory has an entry where a
    reader that goes by the end record alone starts it."""
    record = _zip64_locator_at(payload) - 56
    (offset,) = struct.unpack_from(
        "<Q", payload, record + _ZIP64_FIELD_DIRECTORY_OFFSET
    )
    return (
        "the archive's end record states its central directory's size and offset as "
        "values, which start a reader of the end record alone at byte "
        f"{offset + _ZIP64_RECORDS_LENGTH}, {_ZIP64_RECORDS_LENGTH} bytes into the "
        "directory its zip64 end record gives, and a central directory entry begins "
        "there"
    )


#: The archives that hide an entry where that reader starts the directory: the end record
#: states the size and the offset as values, and the counts as values or as markers.
_HIDDEN_ENTRY_STATING_VALUES = _zip64_archive_with_a_comment(
    _COMMENT_HIDING_AN_ENTRY, "values"
)
_HIDDEN_ENTRY_STATING_MARKER_COUNTS = _zip64_archive_with_a_comment(
    _COMMENT_HIDING_AN_ENTRY, "values-with-marker-counts"
)
#: Each with the id of its row of ``REFUSED``.
_HIDDEN_ENTRY_ROWS = [
    (
        "a-central-directory-entry-where-a-reader-of-the-end-record-alone-starts",
        _HIDDEN_ENTRY_STATING_VALUES,
    ),
    (
        "the-same-with-the-counts-stated-as-markers",
        _HIDDEN_ENTRY_STATING_MARKER_COUNTS,
    ),
]
#: 128 KiB that deflate cannot make smaller, the same on every run: a deflated member of
#: it holds more compressed data than one read of admission takes.
_NOISE = b"".join(hashlib.sha256(at.to_bytes(2, "big")).digest() for at in range(4096))


def _stored(content: bytes = _STORED) -> bytes:
    """A zip of one stored member, ``a.py``, whose local header starts at byte 0."""
    return _zip({"a.py": content}, compression=zipfile.ZIP_STORED)


REFUSED = [
    pytest.param(
        "over_the_extracted_total",
        Kind.EXTRACTED_TOO_LARGE,
        f"extracted size exceeds {500 * MiB} bytes (at entry 'zeros.bin')",
        id="uncompressed-total-over-500-mib",
    ),
    pytest.param(
        "over_the_member_count",
        Kind.TOO_MANY_MEMBERS,
        "too many files in zip: 50001 > 50000",
        id="over-50000-members",
    ),
    pytest.param(
        _zip_with_modes({"evil": (b"/outside/the/tree", 0o120777)}),
        Kind.SYMLINK_MEMBER,
        "symlink 'evil' -> '/outside/the/tree': "
        "symlinks are not allowed in source archives",
        id="symlink-member",
    ),
    pytest.param(
        _zip_with_modes(
            {
                "docs/guide.md": (b"# Guide\n", 0o100644),
                "guide.md": (b"docs/guide.md", 0o120644),
            }
        ),
        Kind.SYMLINK_MEMBER,
        "symlink 'guide.md' -> 'docs/guide.md': "
        "symlinks are not allowed in source archives",
        id="refused-for-its-type-though-it-points-inside",
    ),
    pytest.param(
        _zip({"/abs/escape.py": b"x"}),
        Kind.ABSOLUTE_PATH,
        "absolute path in zip: '/abs/escape.py'",
        id="absolute-path",
    ),
    pytest.param(
        _zip({"src/../../escape.py": b"x"}),
        Kind.PATH_TRAVERSAL,
        "path traversal in zip: 'src/../../escape.py'",
        id="dotdot-component",
    ),
    pytest.param(
        _zip({"../escape.py": b"x"}),
        Kind.PATH_TRAVERSAL,
        "path traversal in zip: '../escape.py'",
        id="leading-dotdot",
    ),
    pytest.param(
        _renamed(_zip({"toolX.py": b"x"}), "toolX.py", b"tool\x00.py"),
        Kind.NUL_IN_NAME,
        "NUL in zip entry name: 'tool\\x00.py'",
        id="nul-in-a-name",
    ),
    pytest.param(
        _renamed(_zip({"pkgXmod.py": b"x"}), "pkgXmod.py", b"pkg\\mod.py"),
        Kind.BACKSLASH_IN_NAME,
        "backslash in zip entry name: 'pkg\\\\mod.py'",
        id="backslash-in-a-name",
    ),
    pytest.param(
        # Written byte by byte: zipfile before 3.12 cannot write a member with no
        # name (an IndexError), so a zipfile-built row kept this module from loading
        # on Python 3.11 at all.
        _raw_zip([_Raw(b"", b"x")]),
        Kind.EMPTY_NAME,
        "zip entry has empty name",
        id="empty-name",
    ),
    # zipfile drops "." and empty components when it extracts, so each of these
    # lands on a path the archive spells another way: probe_mod.py beside
    # ./probe_mod.py is one file on disk and two members to a reader that looks
    # members up by name, as zipimport does. Red at the base: all three were admitted.
    pytest.param(
        _zip({"./app.py": b"x"}),
        Kind.DOT_COMPONENT,
        "'.' component in zip entry name: './app.py'",
        id="leading-dot-component",
    ),
    pytest.param(
        _zip({"a/./b.py": b"x"}),
        Kind.DOT_COMPONENT,
        "'.' component in zip entry name: 'a/./b.py'",
        id="inner-dot-component",
    ),
    pytest.param(
        # Red at the base as the raw ValueError("Empty filename.") of the extraction.
        _zip({".": b"x"}),
        Kind.DOT_COMPONENT,
        "'.' component in zip entry name: '.'",
        id="a-name-that-is-one-dot",
    ),
    pytest.param(
        _zip({"pkg//mod.py": b"x"}),
        Kind.EMPTY_COMPONENT,
        "empty component in zip entry name: 'pkg//mod.py'",
        id="empty-component",
    ),
    pytest.param(
        _zip({"pkg//": b""}),
        Kind.EMPTY_COMPONENT,
        "empty component in zip entry name: 'pkg//'",
        id="a-directory-with-two-trailing-slashes",
    ),
    # One path, one member. Red at the base: the first two were extracted the later
    # over the earlier, and the rest ended in the OSError of the clash on disk.
    pytest.param(
        _zip_members([("app.py", b"EVIL = True\n"), ("app.py", b"EVIL = False\n")]),
        Kind.PATH_COLLISION,
        "zip entries 'app.py' and 'app.py' are extracted to one path",
        id="two-members-of-one-name",
    ),
    pytest.param(
        _zip_members([("pkg/", b""), ("pkg/", b"")]),
        Kind.PATH_COLLISION,
        "zip entries 'pkg/' and 'pkg/' are extracted to one path",
        id="two-directory-members-of-one-name",
    ),
    pytest.param(
        _zip_members([("pkg", b"a file"), ("pkg/", b"")]),
        Kind.PATH_COLLISION,
        "zip entries 'pkg' and 'pkg/' are extracted to one path",
        id="a-file-and-a-directory-of-one-path",
    ),
    pytest.param(
        _zip_members([("pkg", b"a file"), ("pkg/mod.py", b"x")]),
        Kind.PATH_COLLISION,
        "zip entry 'pkg/mod.py' is under 'pkg', which the archive holds as a file",
        id="a-member-under-an-earlier-file",
    ),
    pytest.param(
        _zip_members([("pkg/mod.py", b"x"), ("pkg", b"a file")]),
        Kind.PATH_COLLISION,
        "zip entry 'pkg/mod.py' is under 'pkg', which the archive holds as a file",
        id="a-file-at-the-directory-of-an-earlier-member",
    ),
    pytest.param(
        # "a-b" sorts between "a" and "a/c" when "/" is compared as itself; the rule
        # has to find "a/c" under the file "a" anyway.
        _zip_members([("a", b"a file"), ("a-b", b"x"), ("a/c", b"y")]),
        Kind.PATH_COLLISION,
        "zip entry 'a/c' is under 'a', which the archive holds as a file",
        id="a-member-under-a-file-with-a-sibling-between",
    ),
    pytest.param(
        b"plain text, not an archive\n",
        Kind.NOT_A_ZIP,
        "File is not a zip file",
        id="not-a-zip",
    ),
    pytest.param(
        _tar(gzipped=False),
        Kind.NOT_A_ZIP,
        "File is not a zip file",
        id="tar-refused-naming-zip",
    ),
    pytest.param(
        _tar(gzipped=True),
        Kind.NOT_A_ZIP,
        "File is not a zip file",
        id="gzipped-tar-refused-naming-zip",
    ),
    pytest.param(
        gzip.compress(b"print('hello')\n", mtime=0),
        Kind.NOT_A_ZIP,
        "File is not a zip file",
        id="gzip-refused-naming-zip",
    ),
    # Rule 6: one zip, and nothing else in the file. Red at the base: zipfile read each
    # of these as the zip whose end record it found last, and the archive was admitted,
    # or ended in what zipfile raised for a local header once extraction reached it.
    pytest.param(
        _FIRST_OF_TWO + _SECOND_OF_TWO,
        Kind.NOT_A_ZIP,
        f"{len(_FIRST_OF_TWO)} bytes come before the archive",
        id="two-zips-end-to-end",
    ),
    pytest.param(
        # Read by zipfile as the zip at its end, and by `ash scan image --archive` as
        # the tar it is. The tar's zeros after the zip are what this rule meets first.
        _TAR_OF_A_ZIP,
        Kind.NOT_A_ZIP,
        f"{len(_TAR_OF_A_ZIP) - _END_OF_THE_ZIP_IN_THE_TAR} bytes follow "
        "the archive's end record",
        id="a-tar-whose-last-member-is-a-zip",
    ),
    pytest.param(
        _STUB + _zip({"app.py": b"x"}),
        Kind.NOT_A_ZIP,
        f"{len(_STUB)} bytes come before the archive",
        id="a-program-before-the-archive",
    ),
    pytest.param(
        # The same, written by a tool that counts the program into every offset.
        _raw_zip([_Raw(b"app.py", b"x")], before=_STUB),
        Kind.NOT_A_ZIP,
        f"{len(_STUB)} bytes come before the archive's first member",
        id="a-program-before-an-archive-whose-offsets-count-it",
    ),
    pytest.param(
        # zipfile finds no zip64 end record where the locator puts it, looks just
        # before the locator, and takes the difference for bytes before the archive.
        b"junk" + _raw_zip([_Raw(b"app.py", b"x")], zip64_end=True),
        Kind.NOT_A_ZIP,
        "4 bytes come before the archive",
        id="bytes-before-a-zip64-archive",
    ),
    # The zip64 end record is the 56 bytes before its locator, and the locator says so.
    # zipfile before the releases that validate the locator reads the record there and
    # takes no notice of the offset the locator holds, so it admits each of these.
    # Later releases read at that offset first and refuse the archive as they open it:
    # one that places the record past where it lies in the words of the first three
    # rows, and one that places it before in "Corrupt zip64 end of central directory
    # record", which is not the last row's words. open_zip judges the locator before
    # zipfile opens the archive, so every Python gives the words of the rows.
    pytest.param(
        _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_RECORD_AT + 1),
        Kind.NOT_A_ZIP,
        "Corrupt zip64 end of central directory locator",
        id="a-zip64-locator-that-places-its-record-one-byte-late",
    ),
    pytest.param(
        _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_LOCATOR_AT),
        Kind.NOT_A_ZIP,
        "Corrupt zip64 end of central directory locator",
        id="a-zip64-locator-that-places-its-record-at-itself",
    ),
    pytest.param(
        # No seek takes 2**63: the offset is the archive's to choose, and never read.
        _with_zip64_record_at(_ZIP64_ARCHIVE, 2**63),
        Kind.NOT_A_ZIP,
        "Corrupt zip64 end of central directory locator",
        id="a-zip64-locator-with-an-offset-no-seek-takes",
    ),
    pytest.param(
        _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_RECORD_AT - 4),
        Kind.NOT_A_ZIP,
        "4 bytes come before the archive",
        id="a-zip64-locator-that-places-its-record-before-where-it-lies",
    ),
    # The end record of a zip64 archive states each of its four values as the marker
    # (0xFFFF for a count, 0xFFFFFFFF for the directory's size and offset) or as the
    # value the zip64 end record gives. Red at the base: the stated values were
    # replaced unread, so each of these was admitted, and a reader of the end record
    # alone was handed another directory than the one the scan read.
    pytest.param(
        _raw_zip(
            [_Raw(b"app.py", b"x")],
            zip64_end=True,
            end_values=(2, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        ),
        Kind.NOT_A_ZIP,
        "the archive's end record counts 2 members on this disk, and its zip64 "
        f"end record counts {_ZIP64_GIVES[0]}",
        id="an-end-record-count-on-this-disk-the-zip64-record-contradicts",
    ),
    pytest.param(
        _raw_zip(
            [_Raw(b"app.py", b"x")],
            zip64_end=True,
            end_values=(0xFFFF, 2, 0xFFFFFFFF, 0xFFFFFFFF),
        ),
        Kind.NOT_A_ZIP,
        "the archive's end record counts 2 members in all, and its zip64 end "
        f"record counts {_ZIP64_GIVES[1]}",
        id="an-end-record-count-in-all-the-zip64-record-contradicts",
    ),
    pytest.param(
        _raw_zip(
            [_Raw(b"app.py", b"x")],
            zip64_end=True,
            end_values=(0xFFFF, 0xFFFF, 7, 0xFFFFFFFF),
        ),
        Kind.NOT_A_ZIP,
        "the archive's end record gives its central directory 7 bytes, and its "
        f"zip64 end record gives it {_ZIP64_GIVES[2]}",
        id="an-end-record-directory-size-the-zip64-record-contradicts",
    ),
    pytest.param(
        _raw_zip(
            [_Raw(b"app.py", b"x")],
            zip64_end=True,
            end_values=(0xFFFF, 0xFFFF, 0xFFFFFFFF, 7),
        ),
        Kind.NOT_A_ZIP,
        "the archive's end record places its central directory at byte 7, and its "
        f"zip64 end record places it at byte {_ZIP64_GIVES[3]}",
        id="an-end-record-directory-offset-the-zip64-record-contradicts",
    ),
    # The zip64 end record agrees with where it lies: its size field gives 44, the length
    # of a record with no extensible data, and the central directory it gives ends where
    # the record starts. The zipfile releases that validate the record refuse an archive
    # that breaks either as they open it, and the releases before them check neither and
    # open some of these. Red at the base: open_zip left these archives to zipfile,
    # whose verdict, and for an encrypted member its kind, depends on its release.
    *[
        pytest.param(payload, Kind.NOT_A_ZIP, words, id=name)
        for name, payload, words in _ZIP64_RECORD_DISAGREES
    ],
    # The end record states the directory's size and offset as values. zipimport before
    # 3.13 goes by the end record alone: it starts the directory at the end record less
    # the size, which is 76 bytes into the real one, takes the 76 for bytes before the
    # archive and adds them to every offset, and lists the entries that begin there.
    # Each row hides one there, in the comment of the first entry, which zipfile does not
    # list: a ``__main__.py`` whose data is that of the text file ``notes.txt``. Red at
    # the base: both were admitted, so the scan reads ``notes.txt`` as text and that
    # reader runs its data as ``__main__``.
    *[
        pytest.param(
            payload, Kind.NOT_A_ZIP, _words_for_a_hidden_entry(payload), id=name
        )
        for name, payload in _HIDDEN_ENTRY_ROWS
    ],
    pytest.param(
        _raw_zip([], before=b"junk"),
        Kind.NOT_A_ZIP,
        "4 bytes come before the archive's central directory",
        id="bytes-before-an-empty-archive",
    ),
    pytest.param(
        _zip({"app.py": b"x"}) + _AFTER_THE_END,
        Kind.NOT_A_ZIP,
        f"{len(_AFTER_THE_END)} bytes follow the archive's end record",
        id="bytes-after-the-end-record",
    ),
    pytest.param(
        _with_comment_length(_zip({"app.py": b"x"}), 10),
        Kind.NOT_A_ZIP,
        "the archive's end record claims a 10-byte comment, and 0 bytes follow it",
        id="a-comment-longer-than-the-file-holds",
    ),
    pytest.param(
        # A reader that walks the local headers extracts evil.py; zipfile, which
        # reads the central directory, never sees it.
        _raw_zip(
            [_Raw(b"a.py", b"A = 1\n"), _HIDDEN, _Raw(b"b.py", b"B = 2\n")],
            listed=[0, 2],
        ),
        Kind.NOT_A_ZIP,
        f"{len(_HIDDEN.local_record())} bytes lie between zip entries 'a.py' and "
        "'b.py'",
        id="a-member-the-central-directory-leaves-out",
    ),
    pytest.param(
        _raw_zip([_Raw(b"a.py", b"A = 1\n"), _HIDDEN], listed=[0]),
        Kind.NOT_A_ZIP,
        f"{len(_HIDDEN.local_record())} bytes lie between zip entry 'a.py' and the "
        "central directory",
        id="a-member-left-out-before-the-central-directory",
    ),
    pytest.param(
        _with_header_offset(_zip_members([("a.py", b"x"), ("b.py", b"y")]), 1, 0),
        Kind.NOT_A_ZIP,
        "zip entries 'a.py' and 'b.py' overlap",
        id="two-entries-on-one-local-header",
    ),
    pytest.param(
        # zipfile took the excess for bytes before the archive and placed the member
        # 1000 bytes before the file: an OSError (EINVAL) at the base.
        _with_central_directory_moved_on(_zip({"a.py": b"x"}), 1000),
        Kind.NOT_A_ZIP,
        "the archive's end record places its central directory 1000 bytes past "
        "where it lies",
        id="a-central-directory-offset-past-where-it-lies",
    ),
    pytest.param(
        # A zip64 offset of 2**63, which no seek takes: an OverflowError or an OSError
        # at the base.
        _with_zip64_header_offset(_stored(b"x"), 2**63),
        Kind.NOT_A_ZIP,
        f"the central directory places zip entry 'a.py' at byte {2**63}, which is "
        "not before the central directory",
        id="a-header-offset-past-the-central-directory",
    ),
    pytest.param(
        _patched(_zip({"a.py": b"x"}), 0, b"XX"),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' has no local header at byte 0",
        id="a-member-without-its-local-header",
    ),
    pytest.param(
        # The sizes at 18 and 22 of the local header: a reader of the local headers
        # takes 4 bytes for the member and looks for the next header after them.
        _patched(_stored(), 18, struct.pack("<LL", 4, 4)),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'a.py' gives another size than the central "
        "directory",
        id="a-local-header-that-gives-another-size",
    ),
    pytest.param(
        _patched(_stored(), 14, struct.pack("<L", 0)),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'a.py' gives another CRC-32 than the central "
        "directory",
        id="a-local-header-that-gives-another-crc",
    ),
    pytest.param(
        # The method at 8: deflated, where the central directory says stored.
        _patched(_stored(), 8, struct.pack("<H", zipfile.ZIP_DEFLATED)),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'a.py' gives another compression method than "
        "the central directory",
        id="a-local-header-that-gives-another-method",
    ),
    # A reader that walks the local headers extracts each member under the name it finds
    # there. zipfile compares the two names only as it extracts the member, after the
    # members before it were written, and says so in the words of an unreadable member.
    # Red at the base: each was admitted, and refused as an unreadable member once
    # extraction reached it.
    pytest.param(
        _with_local_name(_zip({"aa.py": b"x"}), "aa.py", b"ab.py"),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'aa.py' gives another name than the central "
        "directory",
        id="a-local-header-that-names-another-file",
    ),
    pytest.param(
        _with_local_name_not_utf8(_zip({"aa.py": b"x"}), "aa.py"),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'aa.py' gives another name than the central "
        "directory",
        id="a-local-header-whose-name-is-not-the-utf8-it-claims",
    ),
    pytest.param(
        # The same bytes, decoded as UTF-8 by one reader and as cp437 by another.
        _with_local_flags(_zip({"a.py": b"x"}), 0x800),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'a.py' gives another UTF-8 name flag than the "
        "central directory",
        id="a-local-header-that-claims-utf8-where-the-central-entry-does-not",
    ),
    pytest.param(
        _with_local_flags(_zip({"caf\xe9.py": b"x"}), 0),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'caf\xe9.py' gives another UTF-8 name flag than "
        "the central directory",
        id="a-local-header-that-does-not-claim-the-utf8-the-central-entry-does",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"a.py",
                    _STORED,
                    flags=0x8,
                    local_flags=0,
                    descriptor=_descriptor(_STORED),
                )
            ]
        ),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'a.py' gives another data descriptor flag "
        "than the central directory",
        id="a-local-header-without-the-data-descriptor-flag",
    ),
    pytest.param(
        _raw_zip(
            [_Raw(b"a.py", _STORED, flags=0x8, descriptor=_descriptor(b"another"))]
        ),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' is not followed by a data descriptor that restates its "
        "CRC-32 and sizes",
        id="a-data-descriptor-that-does-not-restate-its-member",
    ),
    pytest.param(
        _raw_zip([_Raw(b"a.py", _STORED, flags=0x8)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' is not followed by a data descriptor that restates its "
        "CRC-32 and sizes",
        id="a-member-flagged-for-a-data-descriptor-without-one",
    ),
    pytest.param(
        # A reader that counts members by the end record reads one of two, or two of
        # one, while zipfile reads the central directory to its end.
        _with_end_record_counts(_zip({"a.py": b"x"}), 2, 2),
        Kind.NOT_A_ZIP,
        "the archive's end record counts 2 members, and its central directory holds 1",
        id="an-end-record-that-counts-another-number-of-members",
    ),
    pytest.param(
        _with_end_record_counts(_zip({"a.py": b"x"}), 2, 1),
        Kind.NOT_A_ZIP,
        "the archive's end record counts 2 members, and its central directory holds 1",
        id="an-end-record-that-counts-another-number-on-this-disk",
    ),
    pytest.param(
        # Both headers agree on a compressed size ten bytes longer than the data,
        # which takes the member's data into the central directory.
        _with_compressed_size(_stored(), len(_STORED) + 10),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' runs into the central directory",
        id="a-member-whose-data-runs-into-the-central-directory",
    ),
    pytest.param(
        # zipfile reads the comment from what is left of the central directory,
        # nothing; a reader of the file reads it from the end record that follows.
        _with_entry_comment_length(_zip({"a.py": b"x"}), 0, 10),
        Kind.NOT_A_ZIP,
        "the central directory entry of zip entry 'a.py' runs past the central "
        "directory",
        id="a-central-directory-entry-that-runs-past-the-directory",
    ),
    # Rule 7: the flag is read right after the members are counted.
    pytest.param(
        _flagged_encrypted(_zip({"a.py": b"print(1)\n"})),
        Kind.ENCRYPTED_MEMBER,
        "zip entry 'a.py' is encrypted: an encrypted member cannot be read",
        id="an-encrypted-member",
    ),
    pytest.param(
        # One kind and one precedence: the flag is read before the link is.
        _flagged_encrypted(_zip_with_modes({"evil": (b"/outside/the/tree", 0o120777)})),
        Kind.ENCRYPTED_MEMBER,
        "zip entry 'evil' is encrypted: an encrypted member cannot be read",
        id="an-encrypted-link",
    ),
    pytest.param(
        # The flags are read before the names are judged.
        _raw_zip([_Raw(b"../escape.py", b"x"), _Raw(b"a.py", b"y", flags=0x1)]),
        Kind.ENCRYPTED_MEMBER,
        "zip entry 'a.py' is encrypted: an encrypted member cannot be read",
        id="an-encrypted-member-after-a-name-that-is-refused",
    ),
    # Rule 8: a method but stored and deflated is refused before any member is read,
    # whatever size it declares. Each declares 10 bytes and holds 4 MiB of one byte,
    # which the decompressor makes whole before zipfile cuts it to 10. Red at the base:
    # each was admitted, and refused as an unreadable member once extraction reached it
    # (a Zstandard member only on a Python whose zipfile reads that method).
    pytest.param(
        partial(_declared_small, zipfile.ZIP_BZIP2),
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'a.py' is compressed with bzip2 (method 12): only stored and "
        "deflated members are read",
        id="a-bzip2-member-declared-small",
    ),
    pytest.param(
        partial(_declared_small, zipfile.ZIP_LZMA),
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'a.py' is compressed with LZMA (method 14): only stored and "
        "deflated members are read",
        id="an-lzma-member-declared-small",
    ),
    pytest.param(
        partial(_declared_small, 93),
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'a.py' is compressed with Zstandard (method 93): only stored and "
        "deflated members are read",
        marks=pytest.mark.skipif(
            getattr(zipfile, "zstd", None) is None,
            reason="this zipfile has no Zstandard support (Python 3.14 adds it)",
        ),
        id="a-zstandard-member-declared-small",
    ),
    pytest.param(
        # The read of a link's target was the one place admission handed data to a
        # decompressor: 4096 bytes in, and the whole output made before it was cut.
        _bzip2_link,
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'evil' is compressed with bzip2 (method 12): only stored and "
        "deflated members are read",
        id="a-link-whose-target-is-compressed-with-bzip2",
    ),
    pytest.param(
        _with_method(_stored(), 9),
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'a.py' is compressed with Deflate64 (method 9): only stored and "
        "deflated members are read",
        id="a-method-no-tool-here-writes",
    ),
    pytest.param(
        _with_method(_stored(), 7),
        Kind.UNSUPPORTED_COMPRESSION,
        "zip entry 'a.py' is compressed with method 7: only stored and deflated "
        "members are read",
        id="a-method-with-no-name",
    ),
    pytest.param(
        # Control for the order: the encryption flag is read first, and AES-encrypted
        # members carry method 99.
        _flagged_encrypted(_with_method(_zip({"a.py": b"x"}), 99)),
        Kind.ENCRYPTED_MEMBER,
        "zip entry 'a.py' is encrypted: an encrypted member cannot be read",
        id="an-encrypted-member-of-another-method-is-refused-as-encrypted",
    ),
    # Rule 9: a member's data is the size it declares. zipfile cuts a member at that size
    # and checks the CRC-32 of what it returned, so it extracts the first 10 bytes of a
    # member that holds 200 without a word, and as many as a member holds that declares
    # more; a reader of the whole data (zipimport, python app.zip) gets all of it. Both
    # headers of each row give the size and the CRC-32 of what zipfile returns. Red at
    # the base: each was admitted, and extracted as a cut file.
    pytest.param(
        # 200 bytes of stored data under a size of 10: the scan reads `import os`, and
        # `python archive.zip` runs all 200.
        _raw_zip(
            [
                _Raw(
                    b"__main__.py",
                    b"import os\n" + b"#" * 189 + b"\n",
                    size=10,
                    crc_of=b"import os\n",
                )
            ]
        ),
        Kind.NOT_A_ZIP,
        "zip entry '__main__.py' holds 200 bytes of stored data and declares a size of "
        "10 bytes",
        id="a-stored-member-that-holds-more-than-it-declares",
    ),
    pytest.param(
        _raw_zip([_Raw(b"a.py", b"x" * 5, size=50)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' holds 5 bytes of stored data and declares a size of 50 bytes",
        id="a-stored-member-that-holds-less-than-it-declares",
    ),
    pytest.param(
        _raw_zip([_deflated_raw(b"A" * 100, declares=10)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' inflates to more than the 10 bytes it declares",
        id="a-deflated-stream-that-inflates-past-the-size-it-declares",
    ),
    pytest.param(
        _raw_zip([_deflated_raw(b"A" * 5, declares=50)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' inflates to 5 bytes and declares 50",
        id="a-deflated-stream-that-ends-before-the-size-it-declares",
    ),
    pytest.param(
        _raw_zip([_deflated_raw(b"A" * 100, after=b"junk")]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' holds 4 bytes of compressed data after the end of its stream",
        id="a-deflated-member-with-compressed-data-after-its-stream",
    ),
    pytest.param(
        _raw_zip([_deflated_raw(b"A" * 100, cut=1)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' holds a compressed stream that does not end within its "
        f"{len(_deflated(b'A' * 100)) - 1} bytes of data",
        id="a-deflated-stream-that-never-ends",
    ),
    pytest.param(
        _raw_zip([_Raw(b"a.py", b"", method=zipfile.ZIP_DEFLATED, size=5)]),
        Kind.NOT_A_ZIP,
        "zip entry 'a.py' holds a compressed stream that does not end within its 0 "
        "bytes of data",
        id="a-deflated-member-with-no-data-that-declares-a-size",
    ),
]

#: Rule 3, run under this Python's zipfile and under one that ignores the field.
SECOND_NAMES = [
    pytest.param(
        # zipfile from 3.12 extracts the second member as app.py, over the first;
        # zipimport and every reader that ignores the field keep the first.
        _zip_with_unicode_paths(
            [
                ("app.py", None, b"EVIL = True\n"),
                ("zzz.py", "app.py", b"EVIL = False\n"),
            ]
        ),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'zzz.py' is named 'app.py' by its Unicode path field: the field "
        "names another file",
        id="a-unicode-path-onto-another-member",
    ),
    pytest.param(
        # Scanned as text while `import app` runs it.
        _zip_with_unicode_paths([("app.py", "app.txt", b"EVIL = True\n")]),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'app.py' is named 'app.txt' by its Unicode path field: the field "
        "names another file",
        id="a-unicode-path-that-renames-the-member",
    ),
    pytest.param(
        # Python 3.11's zipfile wrote app.txt, which no Python scanner reads, and
        # Info-ZIP's unzip extracts app.py. Red at the base under a zipfile that
        # ignores the field: admitted.
        _zip_with_unicode_paths([("app.txt", "app.py", b"EVIL = True\n")]),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'app.txt' is named 'app.py' by its Unicode path field: the field "
        "names another file",
        id="a-unicode-path-that-gives-a-text-file-a-python-name",
    ),
    # Whatever the field's version or CRC-32 says, since readers differ in which
    # fields they apply. Red at the base on every Python: zipfile skips both fields,
    # so they were admitted.
    pytest.param(
        _zip_with_extra(
            "app.txt",
            _unicode_path_field(b"app.txt", "app.py", version=2),
            b"EVIL = True\n",
        ),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'app.txt' is named 'app.py' by its Unicode path field: the field "
        "names another file",
        id="a-unicode-path-field-of-another-version",
    ),
    pytest.param(
        _zip_with_extra(
            "app.txt",
            _unicode_path_field(b"app.txt", "app.py", crc_of=b"other.txt"),
            b"EVIL = True\n",
        ),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'app.txt' is named 'app.py' by its Unicode path field: the field "
        "names another file",
        id="a-unicode-path-field-with-another-names-crc",
    ),
    pytest.param(
        # zipfile never reads a local header's extra field; a reader that walks the
        # local headers does.
        _raw_zip(
            [
                _Raw(
                    b"app.txt",
                    b"EVIL = True\n",
                    local_extra=_unicode_path_field(b"app.txt", "app.py"),
                )
            ]
        ),
        Kind.UNICODE_PATH_MISMATCH,
        "zip entry 'app.txt' is named 'app.py' by the Unicode path field of its "
        "local header: the field names another file",
        id="a-unicode-path-field-in-the-local-header-alone",
    ),
    # A field that cannot be read is refused in the central directory in the words
    # zipfile from 3.12 uses as it opens the archive, so every Python refuses it alike.
    # Red at the base before 3.12, where zipfile ignores the field: admitted.
    pytest.param(
        _zip_with_extra("app.py", struct.pack("<HH", 0x7075, 3) + b"\x01ab", b"x"),
        Kind.NOT_A_ZIP,
        "Corrupt unicode path extra field (0x7075)",
        id="a-unicode-path-field-too-short-to-read",
    ),
    pytest.param(
        _zip_with_extra("app.py", _unicode_path_field(b"app.py", b"\xff\xfe"), b"x"),
        Kind.NOT_A_ZIP,
        "Corrupt unicode path extra field (0x7075): invalid utf-8 bytes",
        id="a-unicode-path-field-that-is-not-utf8",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"app.py",
                    b"x",
                    local_extra=struct.pack("<HH", 0x7075, 3) + b"\x01ab",
                )
            ]
        ),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'app.py' holds a corrupt Unicode path field "
        "(0x7075)",
        id="a-local-unicode-path-field-too-short-to-read",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"app.py",
                    b"x",
                    local_extra=_unicode_path_field(b"app.py", b"\xff\xfe"),
                )
            ]
        ),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'app.py' holds a corrupt Unicode path field "
        "(0x7075): invalid utf-8 bytes",
        id="a-local-unicode-path-field-that-is-not-utf8",
    ),
    pytest.param(
        # A block that claims 40 bytes of data and holds 1.
        _raw_zip(
            [
                _Raw(
                    b"app.py",
                    b"x",
                    local_extra=struct.pack("<HH", 0x7075, 40) + b"\x01",
                )
            ]
        ),
        Kind.NOT_A_ZIP,
        "the local header of zip entry 'app.py' holds a corrupt extra field",
        id="a-corrupt-extra-field-in-a-local-header",
    ),
]

#: The archives real zip writers made, committed as bytes (the README beside them says
#: how each was made), and the tree each holds. The tree's two data files are built by
#: formula: bytes that no zip writer can shrink, and one run of a line that deflates to
#: a few hundred bytes and inflates past one step of ``_INFLATE_STEP_BYTES``.
_WRITERS = Path(__file__).resolve().parents[2] / "test_data" / "source_archive"
_FIXTURE_BLOB = b"".join(hashlib.sha256(bytes([at])).digest() for at in range(8))
_FIXTURE_REPEATED = b"0123456789abcdef\n" * 5000
_FIXTURE_TREE: Dict[str, Optional[bytes]] = {
    "README.md": (
        b"# Fixture project\n"
        b"\n"
        b"Small on purpose: a few text files, one empty file, one binary file and one\n"
        b"file that compresses to almost nothing.\n"
    ),
    "app": None,
    "app/main.py": (
        b'"""Entry point of the fixture project."""\n'
        b"\n"
        b"from app.util.helpers import greeting, total\n"
        b"\n"
        b"\n"
        b"def main(names):\n"
        b'    """Print a greeting for each name and return how many there were."""\n'
        b"    for name in names:\n"
        b"        print(greeting(name))\n"
        b"    return total(names)\n"
        b"\n"
        b"\n"
        b'if __name__ == "__main__":\n'
        b'    raise SystemExit(0 if main(["ada", "grace", "edsger"]) == 3 else 1)\n'
    ),
    "app/util": None,
    "app/util/__init__.py": b"",
    "app/util/helpers.py": (
        b'"""Helpers the entry point uses."""\n'
        b"\n"
        b"\n"
        b"def greeting(name):\n"
        b'    """The line printed for one name."""\n'
        b'    return f"hello, {name}"\n'
        b"\n"
        b"\n"
        b"def total(names):\n"
        b'    """How many names there are."""\n'
        b"    return len(list(names))\n"
    ),
    "bin": None,
    "bin/run.sh": (b'#!/bin/sh\nexec python3 -I -B "$(dirname "$0")/../app/main.py"\n'),
    "data": None,
    "data/blob.bin": _FIXTURE_BLOB,
    "data/repeated.txt": _FIXTURE_REPEATED,
    "docs": None,
    "docs/guide.md": (
        b"# Guide\n"
        b"\n"
        b"The entry point is `app/main.py`. It greets each name it is given and returns\n"
        b"how many names there were.\n"
        b"\n"
        b"## Layout\n"
        b"\n"
        b"- `app/` holds the code.\n"
        b"- `bin/run.sh` runs the entry point.\n"
        b"- `data/` holds two files: one that compresses well and one that does not.\n"
        b"- `docs/` holds this guide.\n"
    ),
    "empty": None,
}
#: git archives what git tracks, and git tracks no empty directory.
_GIT_FIXTURE_TREE = {
    path: held for path, held in _FIXTURE_TREE.items() if path != "empty"
}


def _writer_archive(name: str) -> bytes:
    """The bytes of one archive a real zip writer made, from ``_WRITERS``."""
    return (_WRITERS / name).read_bytes()


#: Every layout a zip writer makes, which rules 6, 8 and 9 have to admit: the archive
#: (or what builds it) and the tree both entry points extract from it.
_PIPED = {"app.py": b"print('written to a pipe')\n", "pkg/mod.py": b"VALUE = 1\n"}
_PIPED_TREE = {
    "app.py": _PIPED["app.py"],
    "pkg": None,
    "pkg/mod.py": _PIPED["pkg/mod.py"],
}
ADMITTED = [
    pytest.param(
        _zip_written_to_a_pipe(_PIPED),
        _PIPED_TREE,
        id="data-descriptors-as-zipfile-writes-them-to-a-pipe",
    ),
    pytest.param(
        _zip_written_to_a_pipe(_PIPED, zip64=True),
        _PIPED_TREE,
        id="zip64-data-descriptors-as-zipfile-writes-them-to-a-pipe",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"a.py",
                    _STORED,
                    flags=0x8,
                    descriptor=_descriptor(_STORED, signature=False),
                )
            ]
        ),
        {"a.py": _STORED},
        id="a-data-descriptor-without-its-signature",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"a.py",
                    _STORED,
                    flags=0x8,
                    descriptor=_descriptor(_STORED, signature=False, zip64=True),
                )
            ]
        ),
        {"a.py": _STORED},
        id="a-zip64-data-descriptor-without-its-signature",
    ),
    pytest.param(
        _raw_zip(
            [
                _Raw(
                    b"a.py",
                    _STORED,
                    flags=0x8,
                    local_sizes=(zlib.crc32(_STORED), len(_STORED), len(_STORED)),
                    descriptor=_descriptor(_STORED),
                )
            ]
        ),
        {"a.py": _STORED},
        id="a-data-descriptor-whose-local-header-gives-the-sizes-too",
    ),
    pytest.param(
        _raw_zip(
            [_Raw(b"a.py", b"A = 1\n"), _Raw(b"b.py", b"B = 2\n")], zip64_end=True
        ),
        {"a.py": b"A = 1\n", "b.py": b"B = 2\n"},
        id="zip64-end-records",
    ),
    pytest.param(
        # A writer may state a value that fits instead of its marker, as zipfile's
        # own writer does; the stated values equal the zip64 end record's.
        _raw_zip(
            [_Raw(b"app.py", b"x")],
            zip64_end=True,
            end_values=_ZIP64_GIVES,
        ),
        {"app.py": b"x"},
        id="zip64-end-records-whose-end-record-states-the-values",
    ),
    # The rows below are the forms of that archive the rule leaves alone, so the rule is
    # no stricter than the reader it is about. Where the size and the offset are values
    # and the bytes 76 into the directory are no entry, zipimport before 3.13 lists
    # nothing; with a marker for either, it refuses the archive, whatever the comment
    # holds. Writers state values when only the count overflows, as zipfile's does.
    pytest.param(
        _zip64_archive_with_a_comment(_COMMENT_HIDING_NOTHING, "values"),
        _TREE_WITH_NOTES,
        id="zip64-end-records-stating-values-over-a-comment-with-no-entry-in-it",
    ),
    pytest.param(
        _zip64_archive_with_a_comment(_COMMENT_HIDING_AN_ENTRY, "markers"),
        _TREE_WITH_NOTES,
        id="zip64-end-records-whose-markers-turn-that-reader-away-from-a-hidden-entry",
    ),
    pytest.param(
        _zip64_archive_with_a_comment(_COMMENT_HIDING_AN_ENTRY, "marker-size"),
        _TREE_WITH_NOTES,
        id="zip64-end-records-with-a-marker-size-and-an-offset-over-a-hidden-entry",
    ),
    pytest.param(
        _zip64_archive_with_a_comment(_COMMENT_HIDING_AN_ENTRY, "marker-offset"),
        _TREE_WITH_NOTES,
        id="zip64-end-records-with-a-size-and-a-marker-offset-over-a-hidden-entry",
    ),
    pytest.param(
        _zip_with_comment({"app.py": b"x"}, b"an archive comment"),
        {"app.py": b"x"},
        id="an-archive-comment",
    ),
    pytest.param(_zip({}), {}, id="an-empty-archive"),
    pytest.param(
        _raw_zip([_deflated_raw(b"VALUE = 1\n" * 20)]),
        {"a.py": b"VALUE = 1\n" * 20},
        id="a-deflated-member-whose-stream-ends-at-its-size",
    ),
    pytest.param(
        # More compressed data than one step reads, and a stream that stops inside a
        # step: the member is read in pieces and ends where its size says.
        _raw_zip([_deflated_raw(_NOISE)]),
        {"a.py": _NOISE},
        id="a-deflated-member-longer-than-one-read",
    ),
    pytest.param(
        partial(_writer_archive, "git-archive.zip"),
        _GIT_FIXTURE_TREE,
        id="git-archive-with-the-commit-as-its-comment",
    ),
    pytest.param(
        partial(_writer_archive, "info-zip-file.zip"),
        _FIXTURE_TREE,
        id="info-zip-written-to-a-file",
    ),
    pytest.param(
        partial(_writer_archive, "info-zip-pipe.zip"),
        _FIXTURE_TREE,
        id="info-zip-written-to-a-pipe",
    ),
]


def _payload(
    request: pytest.FixtureRequest,
    source: Union[str, bytes, Callable[[], bytes]],
) -> bytes:
    """The archive of a row: a fixture's name, the bytes, or what builds them."""
    if isinstance(source, str):
        return request.getfixturevalue(source)
    return _payload_of(source)


class TestEachRuleRefusesBeforeAnythingIsWritten:
    @pytest.mark.parametrize("source,kind,message", REFUSED)
    def test_the_shared_function_refuses_it(
        self, request, tmp_path, source, kind, message
    ):
        destination = tmp_path / "tree"
        refused = _extraction_refusal(
            _archive_file(tmp_path, _payload(request, source)), destination
        )

        assert refused.kind is kind
        assert str(refused) == message
        assert not destination.exists(), "a refused archive made the destination"

    @pytest.mark.parametrize("source,kind,message", REFUSED)
    def test_the_finalize_refuses_it_in_the_same_words(
        self, request, monkeypatch, tmp_path, source, kind, message
    ):
        """Red at the base for the NUL row: the finalize extracted ``tool<NUL>.py``
        as ``tool``, which no Python scanner reads.

        The words of a refusal do not say when it was made, and the finalize removes
        its staging directory and the upload either way, so the verdict alone passes a
        finalize that extracted first and refused afterwards. Every row is refused
        before anything is written, so the finalize has to ask zipfile to extract
        nothing."""
        payload = _payload(request, source)
        shared = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "tree")
        )
        extractions = _recording_extractions(monkeypatch)

        delivered = _verdict(_finalize_refusal(payload, tmp_path / "workspace"))

        assert delivered == (shared[0], _in_the_finalizes_words(shared[1]))
        assert delivered[0] is kind
        assert extractions == [], "the finalize extracted from a refused archive"

    def test_the_finalize_keeps_its_own_words_for_a_link(self, tmp_path):
        payload = _zip_with_modes({"evil": (b"/outside/the/tree", 0o120777)})
        refused = _finalize_refusal(payload, tmp_path / "workspace")

        assert str(refused) == (
            "symlink 'evil' -> '/outside/the/tree': "
            "symlinks are not allowed in MCP source delivery zips"
        )

    def test_an_archive_over_100_mib_is_refused_before_it_is_read(self, tmp_path):
        destination = tmp_path / "tree"
        refused = _extraction_refusal(
            _sparse(tmp_path / "big.zip", 100 * MiB + 1), destination
        )

        assert refused.kind is Kind.ARCHIVE_TOO_LARGE
        assert str(refused) == f"zip too large: {100 * MiB + 1} > {100 * MiB} bytes"
        assert not destination.exists()

    def test_the_finalize_refuses_the_same_oversized_archive_in_the_same_words(
        self, tmp_path
    ):
        """The chunks cannot carry an archive past the limit, so the finalized file is
        grown in place, as an archive put there some other way would be."""
        workspace = tmp_path / "workspace"
        small = _zip({"a.py": b"x"})
        _upload(small, workspace)
        os.truncate(sd._final_zip_path(workspace / SESSION, UPLOAD), 100 * MiB + 1)
        with pytest.raises(ValueError) as delivered:
            _finalize(small, workspace)

        shared = _extraction_refusal(
            _sparse(tmp_path / "big.zip", 100 * MiB + 1), tmp_path / "tree"
        )
        assert _verdict(delivered.value) == _verdict(shared)


class TestAMethodButStoredAndDeflatedIsNeverDecompressed:
    """Rule 8: no data of a member in another method reaches a decompressor, so what
    the member declares bounds nothing. Red at the base: a link's target went through
    zipfile's decompressor in admission, and a plain member's on extraction."""

    @pytest.mark.parametrize(
        "source",
        [
            pytest.param(partial(_declared_small, zipfile.ZIP_BZIP2), id="bzip2"),
            pytest.param(partial(_declared_small, zipfile.ZIP_LZMA), id="lzma"),
            pytest.param(_bzip2_link, id="a-link-compressed-with-bzip2"),
        ],
    )
    def test_no_decompressor_is_made_for_one(self, monkeypatch, tmp_path, source):
        payload = source()

        def refusing(method):
            raise AssertionError(f"a decompressor was made for method {method}")

        monkeypatch.setattr(zipfile, "_get_decompressor", refusing)

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.UNSUPPORTED_COMPRESSION

    def test_the_verdict_does_not_depend_on_the_module_this_python_has(
        self, monkeypatch, tmp_path
    ):
        """Before this rule an LZMA member was one verdict on a Python with the module
        and another on one built without it."""
        payload = _declared_small(zipfile.ZIP_LZMA)
        with_the_module = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "with")
        )
        _without_lzma(monkeypatch)

        without_it = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "without")
        )

        assert without_it == with_the_module
        assert with_the_module[0] is Kind.UNSUPPORTED_COMPRESSION


class _InflateLog:
    """The output limit of each call to a decompressor, and how much each returned."""

    def __init__(self) -> None:
        self.limits: List[int] = []
        self.made: List[int] = []


def _logging_decompressors(monkeypatch: pytest.MonkeyPatch, log: _InflateLog) -> None:
    """Make every ``zlib.decompressobj`` note, in ``log``, each call it is given."""
    real = zlib.decompressobj

    class Logging:
        def __init__(self, wbits: int) -> None:
            self._real = real(wbits)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            log.limits.append(max_length)
            made = self._real.decompress(data, max_length)
            log.made.append(len(made))
            return made

        def __getattr__(self, name: str):
            return getattr(self._real, name)

    monkeypatch.setattr(zlib, "decompressobj", Logging)


class TestADeflatedMemberIsInflatedUnderABound:
    """Rule 9: admission inflates a deflated member in steps, and never makes more than
    a byte past the size the member declares, however far its stream could expand."""

    def test_a_stream_that_expands_far_past_its_size_is_stopped_a_byte_past_it(
        self, monkeypatch
    ):
        """8 MiB of one byte under a size of 10: one call, asked for 11 bytes. Red at the
        base: no stream was inflated by admission, and extraction made it all."""
        log = _InflateLog()
        _logging_decompressors(monkeypatch, log)
        payload = _raw_zip([_deflated_raw(bytes(8 * MiB), declares=10)])

        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            with pytest.raises(sa.SourceArchiveRefused) as refused:
                sa.admit_zip_members(archive)

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == (
            "zip entry 'a.py' inflates to more than the 10 bytes it declares"
        )
        assert log.limits == [11]
        assert log.made == [11]

    def test_every_call_is_bounded_and_what_is_made_is_the_declared_size(
        self, monkeypatch
    ):
        """No call is allowed an unlimited output (``max_length`` 0 means none), none
        makes more than one step, and the whole is the size the member declares."""
        log = _InflateLog()
        _logging_decompressors(monkeypatch, log)
        content = bytes(MiB)
        payload = _raw_zip([_deflated_raw(content)])

        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            assert len(sa.admit_zip_members(archive)) == 1

        assert len(log.limits) > 1, "a megabyte was inflated in one call"
        assert all(0 < limit <= sa._INFLATE_STEP_BYTES for limit in log.limits)
        assert max(log.made) <= sa._INFLATE_STEP_BYTES
        assert sum(log.made) == len(content)

    def test_a_member_is_not_inflated_when_a_cheaper_rule_refuses_the_archive(
        self, monkeypatch
    ):
        """The data is the last thing read: an archive that holds two members on one path
        is refused for it without inflating either."""
        log = _InflateLog()
        _logging_decompressors(monkeypatch, log)
        payload = _zip_members([("a.py", b"x" * 100), ("a.py", b"y" * 100)])

        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            with pytest.raises(sa.SourceArchiveRefused) as refused:
                sa.admit_zip_members(archive)

        assert refused.value.kind is Kind.PATH_COLLISION
        assert log.limits == []


class TestASecondNameIsRefusedWhicheverNameZipfileTakes:
    """Rule 3 reads the Unicode path field itself, so this zipfile cannot change it.

    Each row runs under this Python's zipfile and under one made to ignore the field,
    as zipfile did before 3.12 (``zipfile_reading``), and has to reach one verdict,
    in one set of words, from both entry points.
    """

    @pytest.mark.parametrize("source,kind,message", SECOND_NAMES)
    def test_the_shared_function_refuses_it(
        self, zipfile_reading, tmp_path, source, kind, message
    ):
        destination = tmp_path / "tree"
        refused = _extraction_refusal(_archive_file(tmp_path, source), destination)

        assert (refused.kind, str(refused)) == (kind, message)
        assert not destination.exists(), "a refused archive made the destination"

    @pytest.mark.parametrize("source,kind,message", SECOND_NAMES)
    def test_the_finalize_refuses_it_in_the_same_words(
        self, zipfile_reading, tmp_path, source, kind, message
    ):
        delivered = _verdict(_finalize_refusal(source, tmp_path / "workspace"))

        assert delivered == (kind, message)

    def test_the_zipfile_made_to_ignore_the_field_keeps_the_spelled_name(
        self, monkeypatch
    ):
        """Control for the second run of each row: what it simulates is what zipfile
        before 3.12 did, here as on any Python."""
        _as_zipfile_before_3_12(monkeypatch)
        payload = _zip_with_unicode_paths([("a.py", "b.py", b"")])

        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            assert archive.infolist()[0].filename == "a.py"


class TestTheBoundariesAreAdmitted:
    """Controls for the limits: each one admits the value at the limit itself."""

    def test_an_archive_of_exactly_100_mib_passes_the_size_rule(self, tmp_path):
        refused = _extraction_refusal(
            _sparse(tmp_path / "edge.zip", 100 * MiB), tmp_path / "tree"
        )

        # It is not a zip, the next rule: the size rule let it through.
        assert refused.kind is Kind.NOT_A_ZIP

    def test_exactly_500_mib_uncompressed_is_admitted(self):
        with zipfile.ZipFile(io.BytesIO(_zeros_member(500 * MiB))) as archive:
            members = sa.admit_zip_members(archive)

        assert [member.file_size for member in members] == [500 * MiB]

    def test_exactly_50000_members_are_admitted(self):
        with zipfile.ZipFile(io.BytesIO(_empty_members(50_000))) as archive:
            assert len(sa.admit_zip_members(archive)) == 50_000

    def test_a_closed_archive_is_a_value_error_not_a_refusal(self):
        """Rule 6 reads the file the archive was opened on, which a closed one no
        longer holds: that is the caller's mistake, in zipfile's own words."""
        archive = zipfile.ZipFile(io.BytesIO(_zip({"a.py": b"x"})))
        archive.close()

        with pytest.raises(ValueError) as failed:
            sa.admit_zip_members(archive)

        assert not isinstance(failed.value, sa.SourceArchiveRefused)
        assert str(failed.value) == "Attempt to use ZIP archive that was already closed"

    def test_the_limits_are_the_deliverys(self):
        limits = (sa.MAX_ARCHIVE_BYTES, sa.MAX_EXTRACTED_BYTES, sa.MAX_MEMBERS)

        assert limits == (100 * MiB, 500 * MiB, 50_000)
        assert limits == (sd._MAX_ZIP_BYTES, sd._MAX_EXTRACTED_BYTES, sd._MAX_FILES)
        assert sa.SUPPORTED_ARCHIVE_FORMATS == ("zip",)


# ---------------------------------------------------------------------------
# What is extracted.
# ---------------------------------------------------------------------------


class TestTheTreeIsExtractedAsArchived:
    def test_a_nested_tree_extracts_to_the_same_files(self, tmp_path):
        source = _nested_tree(tmp_path / "source")
        archive = _archive_file(tmp_path, _zip_of(source))
        destination = tmp_path / "tree"

        assert sa.extract_source_archive(archive, destination) == destination
        assert _tree(destination) == _tree(source)

    def test_the_finalize_delivers_the_same_tree(self, tmp_path):
        source = _nested_tree(tmp_path / "source")
        payload = _zip_of(source)
        extracted = sa.extract_source_archive(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        _upload(payload, tmp_path / "workspace")
        delivered = _finalize(payload, tmp_path / "workspace")

        assert _tree(delivered) == _tree(extracted) == _tree(source)

    def test_members_without_a_unix_file_type_are_regular_files(self, tmp_path):
        """Control for the link rule: Windows zip tools write no type bits, and
        ``writestr`` writes a mode with none either."""
        payload = _zip_with_modes(
            {"a.py": (b"print(1)\n", 0), "b.py": (b"print(2)\n", 0o644)}
        )

        destination = sa.extract_source_archive(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert _tree(destination) == {"a.py": b"print(1)\n", "b.py": b"print(2)\n"}

    def test_an_empty_existing_destination_is_used(self, tmp_path):
        destination = tmp_path / "tree"
        destination.mkdir()

        sa.extract_source_archive(
            _archive_file(tmp_path, _zip({"a.py": b"x"})), destination
        )

        assert _tree(destination) == {"a.py": b"x"}

    def test_a_destination_that_holds_anything_is_left_as_it_was(self, tmp_path):
        """Extracting into a tree that is already there would scan files the
        archive never held, so the call is refused, as the caller's error."""
        destination = tmp_path / "tree"
        destination.mkdir()
        (destination / "kept.txt").write_bytes(b"already here")

        with pytest.raises(OSError) as refused:
            sa.extract_source_archive(
                _archive_file(tmp_path, _zip({"a.py": b"x"})), destination
            )

        assert not isinstance(refused.value, sa.SourceArchiveRefused)
        assert _tree(destination) == {"kept.txt": b"already here"}

    def test_paths_that_share_a_head_but_not_a_directory_are_admitted(self, tmp_path):
        """Control for the one-path rule: a file ``pkg`` and the members ``pkg-x/a.py``
        and ``pkg.py`` beside it name three paths, none under another."""
        entries = [("pkg", b"a file"), ("pkg-x/a.py", b"x"), ("pkg.py", b"y")]
        destination = sa.extract_source_archive(
            _archive_file(tmp_path, _zip_members(entries)), tmp_path / "tree"
        )

        assert _tree(destination) == {
            "pkg": b"a file",
            "pkg-x": None,
            "pkg-x/a.py": b"x",
            "pkg.py": b"y",
        }

    def test_a_directory_member_with_members_under_it_is_admitted(self, tmp_path):
        """Control: a directory and the files under it are one tree, not a clash."""
        entries = [("pkg/", b""), ("pkg/mod.py", b"x"), ("pkg/sub/", b"")]
        destination = sa.extract_source_archive(
            _archive_file(tmp_path, _zip_members(entries)), tmp_path / "tree"
        )

        assert _tree(destination) == {
            "pkg": None,
            "pkg/mod.py": b"x",
            "pkg/sub": None,
        }


class TestOneZipIsAdmittedHoweverItsWriterLaysItOut:
    """Controls for rule 6: each layout a zip writer makes is one zip, and admitted.

    A data descriptor in each of the four shapes the format allows (its signature or
    none, four-byte or eight-byte sizes), one whose local header gives the sizes as
    well, zip64 end records, an archive comment, and no members at all; then the
    archives ``git archive`` and Info-ZIP's ``zip`` wrote, which also have to pass the
    rules on the method and the size of each member (8 and 9).
    """

    @pytest.mark.parametrize("source,tree", ADMITTED)
    def test_both_entry_points_extract_it(self, tmp_path, source, tree):
        payload = _payload_of(source)
        extracted = sa.extract_source_archive(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )
        _upload(payload, tmp_path / "workspace")
        delivered = _finalize(payload, tmp_path / "workspace")

        assert _tree(extracted) == tree
        assert _tree(delivered) == tree

    def test_a_deflated_member_with_no_data_at_all_is_admitted(self):
        """Control for rule 9: a deflated member that declares no size and holds no
        compressed data has nothing to inflate and nothing to disagree about: no reader
        gets a byte from it."""
        payload = _raw_zip([_Raw(b"empty.py", b"", method=zipfile.ZIP_DEFLATED)])
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = sa.admit_zip_members(archive)

        assert [member.filename for member in members] == ["empty.py"]

    def test_a_name_outside_ascii_that_both_headers_flag_as_utf8_is_admitted(self):
        """Control for the comparison of a local header's name and UTF-8 flag with the
        central directory's: zipfile writes the same bytes and the same flag in both."""
        payload = _zip({"caf\xe9.py": b"x"})
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = sa.admit_zip_members(archive)

        assert [member.filename for member in members] == ["caf\xe9.py"]


class TestTheWritersArchivesAreWhatTheirReadmeSays:
    """Controls for the rows of ``ADMITTED`` that name a real zip writer.

    A row means something only for an archive of the layout it names, and an archive
    made again by another version of the tool could lose it. Green at the base: they
    read the committed archives with zipfile alone.
    """

    WRITERS = ["git-archive.zip", "info-zip-file.zip", "info-zip-pipe.zip"]

    @staticmethod
    def _files(name: str) -> List[zipfile.ZipInfo]:
        with zipfile.ZipFile(io.BytesIO(_writer_archive(name))) as archive:
            return [info for info in archive.infolist() if not info.is_dir()]

    @pytest.mark.parametrize("name", WRITERS)
    def test_each_holds_stored_and_deflated_members(self, name):
        assert {info.compress_type for info in self._files(name)} == {
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
        }

    @pytest.mark.parametrize("name", WRITERS)
    def test_each_holds_a_stream_that_takes_more_than_one_step_to_inflate(self, name):
        """Admission inflates a member in steps of ``_INFLATE_STEP_BYTES`` of output, so
        a real writer's stream has to be longer than one."""
        (repeated,) = [
            info for info in self._files(name) if info.filename == "data/repeated.txt"
        ]

        assert repeated.compress_type == zipfile.ZIP_DEFLATED
        assert repeated.file_size > sa._INFLATE_STEP_BYTES
        assert repeated.compress_size < sa._INFLATE_STEP_BYTES

    def test_only_the_pipe_archive_gives_its_files_data_descriptors(self):
        """A zip written to a pipe cannot go back to a local header, so each of its files
        carries its CRC-32 and sizes after its data; the other two have them before."""
        descriptors = {
            name: {bool(info.flag_bits & 0x8) for info in self._files(name)}
            for name in self.WRITERS
        }

        assert descriptors == {
            "git-archive.zip": {False},
            "info-zip-file.zip": {False},
            "info-zip-pipe.zip": {True},
        }

    def test_git_writes_the_commit_it_archived_as_the_archive_comment(self):
        payload = _writer_archive("git-archive.zip")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            comment = archive.comment

        assert len(comment) == 40
        assert set(comment) <= set(b"0123456789abcdef")


class TestAUnicodePathField:
    """Rule 3: the name zipfile extracts a member under has to be the member's own."""

    def test_one_that_restates_a_utf8_name_is_admitted(self, zipfile_reading, tmp_path):
        """Info-ZIP's own shape for a name outside ASCII, from a UTF-8 system, with the
        field in the local header too: the member is extracted under the name zipfile
        reads, by both entry points, whether that zipfile applies the field or not."""
        payload = _info_zip_utf8_name("docs/café.md", b"# Notes\n")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            (written,) = archive.namelist()

        extracted = sa.extract_source_archive(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )
        _upload(payload, tmp_path / "workspace")
        delivered = _finalize(payload, tmp_path / "workspace")

        assert _tree(extracted) == {"docs": None, written: b"# Notes\n"}
        assert _tree(delivered) == _tree(extracted)

    @_NEEDS_UNICODE_PATHS
    def test_the_restated_name_is_the_utf8_one(self):
        """What the row above extracts, from 3.12: the field's name, not cp437 text."""
        payload = _info_zip_utf8_name("docs/café.md", b"# Notes\n")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            (info,) = sa.admit_zip_members(archive)

        assert info.filename == "docs/café.md"
        assert info.orig_filename != info.filename

    def test_where_zipfile_ignores_the_field_it_is_refused_all_the_same(
        self, monkeypatch, tmp_path
    ):
        """Re-pinned from an admission. zipfile before 3.12 extracts the member under
        the name the archive spells, app.py, and Info-ZIP's unzip under the field's,
        app.txt: not one name that every reader sees, but two. The module reads the
        field itself, so a zipfile that ignores it changes nothing. Red at the base
        under such a zipfile, real on 3.11 and simulated here on any Python: admitted,
        and written as app.py."""
        _as_zipfile_before_3_12(monkeypatch)
        payload = _zip_with_unicode_paths([("app.py", "app.txt", b"x")])
        destination = tmp_path / "tree"

        refused = _extraction_refusal(_archive_file(tmp_path, payload), destination)

        assert refused.kind is Kind.UNICODE_PATH_MISMATCH
        assert str(refused) == (
            "zip entry 'app.py' is named 'app.txt' by its Unicode path field: the "
            "field names another file"
        )
        assert not destination.exists()


#: Names Windows cannot hold as spelled, and the component that makes each so.
WINDOWS_RESERVED = [
    pytest.param("a:b.py", "a:b.py", id="colon"),
    pytest.param("pkg/q?.py", "q?.py", id="question-mark"),
    pytest.param("star*.py", "star*.py", id="asterisk"),
    pytest.param("pipe|.py", "pipe|.py", id="pipe"),
    pytest.param('quote".py', 'quote".py', id="double-quote"),
    pytest.param("lt<gt>.py", "lt<gt>.py", id="angle-brackets"),
    pytest.param("tab\there.py", "tab\there.py", id="control-character"),
    pytest.param("pkg/x.py.", "x.py.", id="trailing-dot"),
    pytest.param("dir./x.py", "dir.", id="trailing-dot-on-a-directory"),
    pytest.param("x.py ", "x.py ", id="trailing-space"),
    pytest.param("nul.py", "nul.py", id="device-name-with-an-extension"),
    pytest.param("pkg/CON", "CON", id="device-name"),
    pytest.param("aux/x.py", "aux", id="device-name-as-a-directory"),
    pytest.param("COM1.txt", "COM1.txt", id="numbered-device-name"),
    pytest.param("lpt\xb9.txt", "lpt\xb9.txt", id="superscript-device-name"),
    pytest.param("nul .txt", "nul .txt", id="device-name-and-a-space"),
]


class TestNamesWindowsCannotHold:
    """Rule 2 on Windows: zipfile would rewrite these, or Windows would open a device."""

    @pytest.mark.parametrize("name,component", WINDOWS_RESERVED)
    def test_on_windows_each_is_refused(self, monkeypatch, name, component):
        monkeypatch.setattr(sa, "_ON_WINDOWS", True)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.validate_member_name(name)

        assert refused.value.kind is Kind.RESERVED_NAME
        assert str(refused.value) == (
            f"reserved name on Windows in zip entry name {name!r}: {component!r}"
        )

    @pytest.mark.parametrize("name,component", WINDOWS_RESERVED)
    def test_elsewhere_each_is_a_plain_name(self, monkeypatch, name, component):
        monkeypatch.setattr(sa, "_ON_WINDOWS", False)

        sa.validate_member_name(name)

    @pytest.mark.parametrize(
        "name",
        [
            "app.py",
            "docs/guide.md",
            "..config/settings.toml",
            "notes..txt",
            "pkg/",
            "connect.py",
            "console.log",
            "nul_device.md",
            "com10.txt",
            "lpt0",
            "auxiliary/x.py",
        ],
    )
    def test_on_windows_names_it_can_hold_are_admitted(self, monkeypatch, name):
        monkeypatch.setattr(sa, "_ON_WINDOWS", True)

        sa.validate_member_name(name)

    def test_on_windows_the_finalize_refuses_one_in_the_same_words(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(sa, "_ON_WINDOWS", True)
        payload = _zip({"a:b.py": b"x"})

        shared = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "tree")
        )
        delivered = _verdict(_finalize_refusal(payload, tmp_path / "workspace"))

        assert delivered == shared
        assert shared[0] is Kind.RESERVED_NAME

    def test_on_windows_the_name_a_unicode_path_field_gives_is_judged_too(
        self, zipfile_reading, monkeypatch, tmp_path
    ):
        """The field restates COM² from its UTF-8 bytes, which zipfile spells as
        cp437 text no rule refuses; extracted under the field's name, by zipfile from
        3.12 or by a reader that applies it, it is the device COM². Judged whether or
        not this zipfile applies the field: red at the base under one that ignores it."""
        monkeypatch.setattr(sa, "_ON_WINDOWS", True)
        payload = _info_zip_utf8_name("COM\xb2.py", b"x")

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.RESERVED_NAME
        assert str(refused) == (
            "reserved name on Windows in zip entry name 'COM\xb2.py': 'COM\xb2.py'"
        )

    @pytest.mark.skipif(os.name == "nt", reason="Windows cannot create the name")
    def test_elsewhere_a_colon_name_is_extracted_as_spelled(self, tmp_path):
        destination = sa.extract_source_archive(
            _archive_file(tmp_path, _zip({"a:b.py": b"x"})), tmp_path / "tree"
        )

        assert _tree(destination) == {"a:b.py": b"x"}

    def test_the_rule_follows_the_platform(self):
        assert sa._ON_WINDOWS is (os.name == "nt")


# ---------------------------------------------------------------------------
# Rule 4 where names that differ only in case or normalization are one path.
# ---------------------------------------------------------------------------

_CAFE_COMPOSED = "caf\N{LATIN SMALL LETTER E WITH ACUTE}.py"
_CAFE_DECOMPOSED = "cafe\N{COMBINING ACUTE ACCENT}.py"
#: What the refusal adds where the two names it gives are not spelled alike.
_FOLDED_NOTE = (
    " (names that differ only in case or in Unicode normalization are one path on "
    "this platform)"
)


@pytest.fixture(params=["windows", "macos"])
def folding_platform(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> str:
    """Windows, then macOS, as far as rule 4 can tell, whatever this host is."""
    monkeypatch.setattr(sa, "_ON_WINDOWS", request.param == "windows")
    if request.param == "macos":
        monkeypatch.setattr(sys, "platform", "darwin")
    return request.param


@pytest.fixture
def linux(monkeypatch: pytest.MonkeyPatch) -> None:
    """A platform that keeps a file for each spelling, whatever this host is."""
    monkeypatch.setattr(sa, "_ON_WINDOWS", False)
    monkeypatch.setattr(sys, "platform", "linux")


#: Archives whose members land on one path where names fold, and on two on Linux:
#: the archive, and the refusal's words where names fold.
FOLDED = [
    pytest.param(
        # zipimport and `python app.zip` run the first member; the second is written
        # over it on the filesystem the scan reads.
        _zip_members([("app.py", b"EVIL = True\n"), ("APP.py", b"EVIL = False\n")]),
        "zip entries 'app.py' and 'APP.py' are extracted to one path" + _FOLDED_NOTE,
        id="two-names-that-differ-in-case",
    ),
    pytest.param(
        _zip_members(
            [(_CAFE_COMPOSED, b"EVIL = True\n"), (_CAFE_DECOMPOSED, b"EVIL = False\n")]
        ),
        f"zip entries {_CAFE_COMPOSED!r} and {_CAFE_DECOMPOSED!r} are extracted to one "
        "path" + _FOLDED_NOTE,
        id="one-name-in-nfc-and-in-nfd",
    ),
    pytest.param(
        _zip_members([("pkg", b"a file"), ("PKG/", b"")]),
        "zip entries 'pkg' and 'PKG/' are extracted to one path" + _FOLDED_NOTE,
        id="a-file-and-a-directory-that-differ-in-case",
    ),
    pytest.param(
        _zip_members([("pkg", b"a file"), ("PKG/mod.py", b"x")]),
        "zip entry 'PKG/mod.py' is under 'pkg', which the archive holds as a file"
        + _FOLDED_NOTE,
        id="a-member-under-a-file-that-differs-in-case",
    ),
    pytest.param(
        # As spelled, "B.py" sorts away from "b.py" with "a.py" between them: the
        # names are folded before they are compared.
        _zip_members([("B.py", b"1"), ("a.py", b"2"), ("b.py", b"3")]),
        "zip entries 'B.py' and 'b.py' are extracted to one path" + _FOLDED_NOTE,
        id="names-that-sort-apart-as-spelled",
    ),
]

#: Archives whose paths stay distinct when names fold, so every platform admits them.
STAY_DISTINCT = [
    pytest.param(
        _zip_members([("Docs/", b""), ("docs/guide.md", b"# Guide\n")]),
        id="a-directory-and-a-file-in-it-that-differ-in-case",
    ),
    pytest.param(
        _zip_members([("app.py", b"1"), ("apps.py", b"2"), ("app/mod.py", b"3")]),
        id="names-with-a-common-start",
    ),
]


class TestNamesThatFoldIntoOnePath:
    """On Windows and macOS names that differ only in case or in Unicode normalization
    are read as one path, so the second member can be written over the first and the
    tree scanned is not the one ``zipimport`` or ``python app.zip`` reads. Red at the
    base: each archive was admitted by both entry points on every platform."""

    @pytest.mark.parametrize("payload,message", FOLDED)
    def test_the_shared_function_refuses_them_where_names_fold(
        self, folding_platform, tmp_path, payload, message
    ):
        destination = tmp_path / "tree"

        refused = _extraction_refusal(_archive_file(tmp_path, payload), destination)

        assert (refused.kind, str(refused)) == (Kind.PATH_COLLISION, message)
        assert not destination.exists(), "a refused archive made the destination"

    @pytest.mark.parametrize("payload,message", FOLDED)
    def test_the_finalize_refuses_them_in_the_same_words(
        self, folding_platform, tmp_path, payload, message
    ):
        delivered = _verdict(_finalize_refusal(payload, tmp_path / "workspace"))

        assert delivered == (Kind.PATH_COLLISION, message)

    @pytest.mark.parametrize("payload,message", FOLDED)
    def test_each_is_admitted_where_names_do_not_fold(self, linux, payload, message):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = sa.admit_zip_members(archive)

            assert [member.filename for member in members] == archive.namelist()

    @pytest.mark.parametrize("payload", STAY_DISTINCT)
    def test_paths_that_stay_distinct_are_admitted_where_names_fold(
        self, folding_platform, payload
    ):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = sa.admit_zip_members(archive)

            assert [member.filename for member in members] == archive.namelist()


class TestThePlatformDecidesWhetherNamesFold:
    @pytest.mark.parametrize(
        "windows,platform,folds",
        [
            pytest.param(True, "win32", True, id="windows"),
            pytest.param(False, "darwin", True, id="macos"),
            pytest.param(False, "linux", False, id="linux"),
            pytest.param(False, "freebsd14", False, id="another-unix"),
        ],
    )
    def test_windows_and_macos_fold_and_the_rest_do_not(
        self, monkeypatch, windows, platform, folds
    ):
        monkeypatch.setattr(sa, "_ON_WINDOWS", windows)
        monkeypatch.setattr(sys, "platform", platform)

        assert sa._names_fold_together() is folds


# ---------------------------------------------------------------------------
# What extract_source_archive adds, since it opens and extracts the file itself.
# ---------------------------------------------------------------------------


class TestTheFileItselfIsChecked:
    def test_a_path_that_is_not_a_regular_file_is_refused(self, tmp_path):
        directory = tmp_path / "a-directory.zip"
        directory.mkdir()

        refused = _extraction_refusal(directory, tmp_path / "tree")

        assert refused.kind is Kind.NOT_A_FILE
        assert str(refused) == f"{str(directory)!r} is not a regular file"

    def test_a_path_that_cannot_be_read_is_refused(self, tmp_path):
        missing = tmp_path / "missing.zip"

        refused = _extraction_refusal(missing, tmp_path / "tree")

        assert refused.kind is Kind.UNREADABLE_ARCHIVE
        assert str(refused).startswith(f"{str(missing)!r} cannot be read: ")

    def test_a_path_holding_a_nul_is_refused(self, tmp_path):
        """A ``--cli-json-input`` document can carry one; a command line cannot."""
        refused = _extraction_refusal(
            Path(f"{tmp_path}/bad\x00name.zip"), tmp_path / "tree"
        )

        assert refused.kind is Kind.UNREADABLE_ARCHIVE
        assert "is not a valid path" in str(refused)

    def test_an_encrypted_member_is_refused_before_anything_is_written(self, tmp_path):
        payload = _flagged_encrypted(_zip({"a.py": b"print(1)\n"}))
        destination = tmp_path / "tree"

        refused = _extraction_refusal(_archive_file(tmp_path, payload), destination)

        assert refused.kind is Kind.ENCRYPTED_MEMBER
        assert "'a.py'" in str(refused)
        assert not destination.exists()

    def test_a_member_whose_data_fails_its_checksum_is_refused(self, tmp_path):
        content = b"VALUE = 'stored as it is'\n"
        payload = _with_damaged_data(
            _zip({"a.py": content}, compression=zipfile.ZIP_STORED), content
        )

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.UNREADABLE_MEMBER
        assert "'a.py'" in str(refused)
        assert "Bad CRC-32" in str(refused)

    @pytest.mark.skipif(
        not Path("/proc/self/status").is_file(), reason="needs Linux /proc"
    )
    def test_a_file_longer_than_it_measured_is_refused_once_read_past_the_limit(
        self, monkeypatch, tmp_path
    ):
        """The size is checked before the read and again after it: a file that grew
        in between is refused, not read whole. A /proc file is a regular file that
        measures 0 bytes and holds more, which is the same shape."""
        monkeypatch.setattr(sa, "MAX_ARCHIVE_BYTES", 64)

        refused = _extraction_refusal(Path("/proc/self/status"), tmp_path / "tree")

        assert refused.kind is Kind.ARCHIVE_TOO_LARGE
        assert str(refused) == "zip too large: 65 > 64 bytes"
        assert not (tmp_path / "tree").exists()

    @pytest.mark.skipif(
        os.name == "nt" or os.geteuid() == 0,
        reason="needs POSIX permissions that bind the process",
    )
    def test_a_destination_that_cannot_be_written_is_an_os_error(self, tmp_path):
        """The other half of the contract: what goes wrong writing the tree is the
        destination's, and is not reported as the archive's."""
        destination = tmp_path / "tree"
        destination.mkdir()
        destination.chmod(0o500)
        try:
            with pytest.raises(OSError) as failed:
                sa.extract_source_archive(
                    _archive_file(tmp_path, _zip({"a.py": b"x"})), destination
                )
        finally:
            destination.chmod(0o700)

        assert not isinstance(failed.value, sa.SourceArchiveRefused)
        assert isinstance(failed.value, PermissionError)


class TestTheLimitsAreReadWhenAnArchiveIsRead:
    """One policy for the four limits: each is read from this module's name when the
    archive is read, as ``MAX_ARCHIVE_BYTES`` always was, so a limit set there is the
    one applied. Red at the base for the three ``ZipRules`` took when the module loaded:
    patching them changed nothing."""

    def test_the_member_count(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sa, "MAX_MEMBERS", 2)
        payload = _zip({"a": b"", "b": b"", "c": b""})

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.TOO_MANY_MEMBERS
        assert str(refused) == "too many files in zip: 3 > 2"

    def test_the_extracted_size(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sa, "MAX_EXTRACTED_BYTES", 10)
        payload = _zip({"a.py": b"x" * 11})

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.EXTRACTED_TOO_LARGE
        assert str(refused) == "extracted size exceeds 10 bytes (at entry 'a.py')"

    def test_how_much_of_a_links_target_a_refusal_quotes(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sa, "SYMLINK_TARGET_EXCERPT_BYTES", 4)
        payload = _zip_with_modes({"evil": (b"/outside/the/tree", 0o120777)})

        refused = _extraction_refusal(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert refused.kind is Kind.SYMLINK_MEMBER
        assert str(refused) == (
            "symlink 'evil' -> '/out...': symlinks are not allowed in source archives"
        )

    def test_rules_made_after_a_limit_is_set_hold_it(self, monkeypatch):
        monkeypatch.setattr(sa, "MAX_MEMBERS", 7)
        monkeypatch.setattr(sa, "MAX_EXTRACTED_BYTES", 8)
        monkeypatch.setattr(sa, "SYMLINK_TARGET_EXCERPT_BYTES", 9)

        rules = sa.ZipRules()

        assert (
            rules.max_members,
            rules.max_extracted_bytes,
            rules.symlink_excerpt_bytes,
        ) == (7, 8, 9)

    def test_rules_given_by_the_caller_are_not_changed_by_the_module(self, monkeypatch):
        monkeypatch.setattr(sa, "MAX_MEMBERS", 7)

        rules = sa.ZipRules(max_members=3)

        assert rules.max_members == 3


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX named pipes")
class TestTheFileIsOpenedWithoutWaiting:
    """The path is checked, and then opened. A FIFO put at the path in between made a
    blocking open wait for a writer; the open now returns, and the check of what it
    opened refuses a file that is not a regular file. Red at the base: the open
    waited."""

    def test_a_fifo_put_at_the_path_after_the_check_is_refused_not_waited_for(
        self, monkeypatch, tmp_path
    ):
        fifo = tmp_path / "swapped.zip"
        os.mkfifo(fifo)
        regular = tmp_path / "regular.zip"
        regular.write_bytes(b"a regular file, which the first check saw")
        real_stat = os.stat

        def stat_before_the_swap(path, *args, **kwargs):
            if os.fspath(path) == os.fspath(fifo):
                return real_stat(regular)
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, "stat", stat_before_the_swap)
        outcome: Dict[str, BaseException] = {}

        def extract() -> None:
            try:
                sa.extract_source_archive(fifo, tmp_path / "tree")
            except BaseException as error:  # handed to the test below
                outcome["error"] = error

        worker = threading.Thread(target=extract, daemon=True)
        worker.start()
        worker.join(10)
        waited = worker.is_alive()
        if waited:
            # What the base does: it waits for a writer. One is given, so this ends.
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            worker.join(10)

        assert not waited, "the open waited for something to write to the FIFO"
        refused = outcome["error"]
        assert isinstance(refused, sa.SourceArchiveRefused)
        assert refused.kind is Kind.NOT_A_FILE
        assert not (tmp_path / "tree").exists()


class TestWhatZipfileCannotReadIsARefusal:
    """Every way zipfile fails on a crafted archive reaches the caller as a refusal.

    ``extract_source_archive`` says every problem with the archive is a
    ``SourceArchiveRefused`` and an ``OSError`` is the destination's or the disk's, so
    a caller that tells them apart can show a refusal and stop. Each row is an
    exception zipfile raises that is neither. Red at the base: each reached the caller
    as it was raised. Two shapes this class held, header offsets that point before the
    file or past what a seek can reach, are refused by rule 6 now, before zipfile reads
    a member, and are rows of ``REFUSED`` so the finalize is given them too.
    """

    def test_a_member_that_needs_a_newer_zip_reader_is_refused(self, tmp_path):
        """NotImplementedError from ``zipfile.ZipFile`` itself, as it opens the file."""
        payload = _with_version_needed(_zip({"a.py": b"x"}), 64)
        destination = tmp_path / "tree"

        refused = _extraction_refusal(_archive_file(tmp_path, payload), destination)

        assert refused.kind is Kind.UNREADABLE_MEMBER
        assert str(refused) == "the archive cannot be read: zip file version 6.4"
        assert not destination.exists()

    def test_control_the_newest_version_zipfile_reads_is_admitted(self, tmp_path):
        payload = _with_version_needed(_zip({"a.py": b"x"}), 63)

        destination = sa.extract_source_archive(
            _archive_file(tmp_path, payload), tmp_path / "tree"
        )

        assert _tree(destination) == {"a.py": b"x"}

    @pytest.mark.parametrize(
        "error,words",
        [
            pytest.param(
                RuntimeError("a compression module is missing"),
                "a compression module is missing",
                id="a-runtime-error",
            ),
            pytest.param(
                NotImplementedError("That compression method is not supported"),
                "That compression method is not supported",
                id="a-method-zipfile-does-not-implement",
            ),
            pytest.param(
                UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
                "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte",
                id="a-name-that-does-not-decode",
            ),
            pytest.param(
                zlib.error("Error -3 while decompressing data"),
                "Error -3 while decompressing data",
                id="a-damaged-stream",
            ),
            pytest.param(
                zipfile.BadZipFile("Bad CRC-32 for file 'a.py'"),
                "Bad CRC-32 for file 'a.py'",
                id="a-bad-zip-file",
            ),
        ],
    )
    def test_what_zipfile_raises_as_it_extracts_a_member_is_refused_by_both(
        self, monkeypatch, tmp_path, error, words
    ):
        """The classification of what extraction raises, driven with each exception
        zipfile can raise there, now that a method it cannot read is refused in
        admission (rule 8) and no archive built from bytes reaches most of them. A stand
        in for ``extractall`` raises it, as zipfile does when it reaches the member."""

        def raising(self, *args, **kwargs):
            raise error

        monkeypatch.setattr(zipfile.ZipFile, "extractall", raising)
        payload = _zip({"a.py": b"x"})
        shared = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "tree")
        )

        delivered = _verdict(_finalize_refusal(payload, tmp_path / "workspace"))

        expected = (Kind.UNREADABLE_MEMBER, f"zip entry 'a.py' cannot be read: {words}")
        assert shared == expected
        assert delivered == expected


# ---------------------------------------------------------------------------
# What zipfile cannot read is classified once, for both entry points.
# ---------------------------------------------------------------------------

_LINK_TARGET = b"/outside/the/tree"


def _without_lzma(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Python built without the lzma module, as zipfile sees it."""
    monkeypatch.setattr(zipfile, "lzma", None)


def _payload_of(source: Union[bytes, Callable[[], bytes]]) -> bytes:
    """The archive of a row: the bytes, or what builds them when the row runs."""
    return source() if callable(source) else source


def _recording_extractions(monkeypatch: pytest.MonkeyPatch) -> List[object]:
    """Note each call that asks zipfile to extract members, in the list returned, and
    make the call.

    An archive refused before anything is written is never extracted from. The words of
    a refusal do not say when it was made: a source that refused an archive only as
    extraction reached its member gives the same words as one that refused it first.
    """
    asked: List[object] = []
    extract = zipfile.ZipFile.extractall

    def recording(self, *args, **kwargs):
        asked.append(args)
        return extract(self, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "extractall", recording)
    return asked


#: What zipfile cannot read, or what cannot be read of a member, and the verdict both
#: entry points reach: the archive (or a function that builds it), the rule, the start
#: of the words (zipfile's own text follows), whether the refusal is made before
#: anything is written, and what the row changes about zipfile before the archive is
#: read. Red at the base for the finalize: it raised what zipfile raised, or what the
#: shared function would not have, and kept the upload.
UNREADABLE = [
    pytest.param(
        _with_version_needed(_zip({"a.py": b"x"}), 64),
        Kind.UNREADABLE_MEMBER,
        "the archive cannot be read: zip file version 6.4",
        True,
        None,
        id="an-archive-that-needs-a-newer-zip-reader",
    ),
    pytest.param(
        # zipfile decodes the central directory's names as it opens the archive.
        _with_central_name_not_utf8(_zip({"aa.py": b"x"}), "aa.py"),
        Kind.NOT_A_ZIP,
        "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte",
        True,
        None,
        id="a-central-directory-name-that-is-not-the-utf8-it-claims",
    ),
    pytest.param(
        # Admission reads a link's target, and what zipfile raises for it is refused.
        _with_damaged_data(
            _zip_with_modes({"evil": (_LINK_TARGET, 0o120777)}), _LINK_TARGET
        ),
        Kind.UNREADABLE_MEMBER,
        "the archive cannot be read: Bad CRC-32 for file 'evil'",
        True,
        None,
        id="a-link-whose-data-fails-its-checksum",
    ),
    pytest.param(
        _with_damaged_data(_stored(), _STORED),
        Kind.UNREADABLE_MEMBER,
        "zip entry 'a.py' cannot be read: Bad CRC-32 for file 'a.py'",
        False,
        None,
        id="a-member-whose-data-fails-its-checksum",
    ),
    pytest.param(
        # A stream that opens with a block of the one type no stream has: zlib refuses
        # it as admission inflates the member, in the words extraction used for it.
        _raw_zip(
            [
                _Raw(
                    b"a.py",
                    b"\x07",
                    method=zipfile.ZIP_DEFLATED,
                    size=5,
                    crc_of=b"hello",
                )
            ]
        ),
        Kind.UNREADABLE_MEMBER,
        "zip entry 'a.py' cannot be read: ",
        True,
        None,
        id="a-deflated-member-whose-stream-is-damaged",
    ),
]


class TestWhatZipfileCannotReadIsRefusedAlikeByBothEntryPoints:
    """``open_zip`` and ``extract_zip_members`` take what zipfile raises through one
    classification, so ``extract_source_archive`` and the finalize refuse each of
    these in the same words, and the finalize removes the upload as it does for every
    refusal. A row that is refused before anything is written is held to that by both:
    the shared function leaves its destination unmade, and the finalize never asks
    zipfile to extract."""

    @pytest.mark.parametrize("source,kind,start,before_writing,setup", UNREADABLE)
    def test_the_shared_function_refuses_it(
        self, monkeypatch, tmp_path, source, kind, start, before_writing, setup
    ):
        payload = _payload_of(source)
        if setup is not None:
            setup(monkeypatch)
        destination = tmp_path / "tree"

        refused = _extraction_refusal(_archive_file(tmp_path, payload), destination)

        assert refused.kind is kind
        assert str(refused).startswith(start)
        if before_writing:
            assert not destination.exists(), "a refused archive made the destination"

    @pytest.mark.parametrize("source,kind,start,before_writing,setup", UNREADABLE)
    def test_the_finalize_refuses_it_in_the_same_words(
        self, monkeypatch, tmp_path, source, kind, start, before_writing, setup
    ):
        """The words do not say when the archive was refused, and the upload is removed
        either way, so a row that is refused before anything is written also checks
        that the finalize asked zipfile to extract nothing. A source that refuses a
        damaged stream only as extraction reaches its member, as it did before rule 9,
        gives the same verdict and fails there."""
        payload = _payload_of(source)
        if setup is not None:
            setup(monkeypatch)
        shared = _verdict(
            _extraction_refusal(_archive_file(tmp_path, payload), tmp_path / "tree")
        )
        extractions = _recording_extractions(monkeypatch)

        delivered = _verdict(_finalize_refusal(payload, tmp_path / "workspace"))

        assert delivered == shared
        assert delivered[0] is kind
        assert delivered[1].startswith(start)
        if before_writing:
            assert extractions == [], "the finalize extracted from a refused archive"


class _FailingHandle(io.BytesIO):
    """A handle over a zip that raises ``error`` when zipfile seeks it, and for no
    one else.

    ``open_zip`` reads the handle itself before zipfile does, to judge the zip64
    locator, and what that reading raises is not classified as what zipfile raises is.
    So the seeks that ``source_archive`` makes are served from the bytes, and the first
    seek made from zipfile's code fails. ``failed_in`` names the module of that seek,
    and is ``None`` until one failed.
    """

    def __init__(self, error: BaseException) -> None:
        super().__init__(_zip({"a.py": b"x"}))
        self.error = error
        self.failed_in: Optional[str] = None

    def seek(self, offset, whence=0):
        reader = sys._getframe(1).f_globals.get("__name__")
        if reader == zipfile.__name__:
            self.failed_in = reader
            raise self.error
        return super().seek(offset, whence)


class TestOpeningAnArchive:
    """What zipfile raises as it opens a file, whichever it is, is refused by
    ``open_zip`` in the one set of words. Red at the base: ``open_zip`` did not exist,
    and the finalize opened the file with zipfile itself.

    Each exception is raised by ``_FailingHandle`` for zipfile's first seek, so it
    reaches ``open_zip`` from zipfile as one zipfile raises does."""

    @pytest.mark.parametrize(
        "error,kind,message",
        [
            pytest.param(
                OverflowError("Python int too large to convert to C ssize_t"),
                Kind.UNREADABLE_MEMBER,
                "the archive cannot be read: "
                "Python int too large to convert to C ssize_t",
                id="an-overflow-from-a-seek",
            ),
            pytest.param(
                RuntimeError("a compression module is missing"),
                Kind.UNREADABLE_MEMBER,
                "the archive cannot be read: a compression module is missing",
                id="a-runtime-error",
            ),
            pytest.param(
                RuntimeError(),
                Kind.UNREADABLE_MEMBER,
                "the archive cannot be read: RuntimeError",
                id="an-error-with-no-words-is-named-by-its-type",
            ),
            pytest.param(
                NotImplementedError("zip file version 6.4"),
                Kind.UNREADABLE_MEMBER,
                "the archive cannot be read: zip file version 6.4",
                id="a-version-zipfile-does-not-implement",
            ),
            pytest.param(
                zipfile.BadZipFile("File is not a zip file"),
                Kind.NOT_A_ZIP,
                "File is not a zip file",
                id="bytes-that-are-not-a-zip",
            ),
            pytest.param(
                EOFError("Ran out of input"),
                Kind.NOT_A_ZIP,
                "Ran out of input",
                id="an-end-of-file",
            ),
            pytest.param(
                ValueError("negative seek value"),
                Kind.NOT_A_ZIP,
                "negative seek value",
                id="a-value-error",
            ),
        ],
    )
    def test_what_zipfile_raises_is_refused(self, error, kind, message):
        handle = _FailingHandle(error)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(handle)

        assert (refused.value.kind, str(refused.value)) == (kind, message)
        assert isinstance(refused.value, zipfile.BadZipFile) is (kind is Kind.NOT_A_ZIP)
        assert handle.failed_in == "zipfile", "the error was not raised for zipfile"

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(MemoryError(), id="a-memory-error"),
            pytest.param(OSError(errno.EIO, "Input/output error"), id="an-os-error"),
        ],
    )
    def test_an_error_of_the_disk_or_the_process_is_raised_as_it_is(self, error):
        """zipfile reads an ``OSError`` of the handle, while it looks for the end
        record, as a file that is not a zip, and raises ``BadZipFile`` with that
        ``OSError`` as its context. The error is the disk's, as a ``MemoryError`` is
        the process's, so ``open_zip`` raises each one itself and refuses neither as
        an archive."""
        handle = _FailingHandle(error)

        with pytest.raises(type(error)) as raised:
            sa.open_zip(handle)

        assert raised.value is error
        assert handle.failed_in == "zipfile", "the error was not raised for zipfile"

    def test_bytes_that_are_not_a_zip_are_refused_while_an_os_error_is_handled(self):
        """zipfile raises ``BadZipFile`` for bytes that are not a zip outside any
        handler of its own, so the exception its caller is handling becomes the
        refusal's context. An ``OSError`` the caller was handling when ``open_zip``
        was called is not the handle's: the bytes are refused as not a zip, and that
        error is not raised again."""
        earlier = OSError(errno.EIO, "an error the caller is handling")
        try:
            raise earlier
        except OSError:
            with pytest.raises(sa.SourceArchiveRefused) as refused:
                sa.open_zip(io.BytesIO(b"plain text, not an archive\n"))

        assert (refused.value.kind, str(refused.value)) == (
            Kind.NOT_A_ZIP,
            "File is not a zip file",
        )

    def test_an_os_error_of_the_handle_is_raised_while_another_is_handled(self):
        """The handle's own ``OSError`` is raised as it is while its caller handles
        another one."""
        earlier = OSError(errno.EIO, "an error the caller is handling")
        error = OSError(errno.EIO, "Input/output error")
        handle = _FailingHandle(error)
        try:
            raise earlier
        except OSError:
            with pytest.raises(OSError) as raised:
                sa.open_zip(handle)

        assert raised.value is error
        assert handle.failed_in == "zipfile", "the error was not raised for zipfile"

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(OSError(errno.EIO, "Input/output error"), id="an-os-error"),
            pytest.param(MemoryError(), id="a-memory-error"),
        ],
    )
    def test_a_read_of_the_zip64_check_that_fails_is_raised_as_it_is(self, error):
        """``open_zip`` reads the handle for the zip64 locator before zipfile does. A
        failed read is the disk's or the process's, as it is when zipfile reads, so it
        is raised as it is and not refused as an archive."""

        class Failing(io.BytesIO):
            def read(self, size=-1):
                raise error

        with pytest.raises(type(error)):
            sa.open_zip(Failing(_zip({"a.py": b"x"})))

    def test_a_zip_is_opened(self):
        with sa.open_zip(io.BytesIO(_zip({"a.py": b"x"}))) as archive:
            assert archive.namelist() == ["a.py"]


class TestBytesThatAreNotAZipAreABadZipFileToo:
    """The finalize raised ``zipfile.BadZipFile`` for them before it shared this module,
    and documents it. Now that both entry points raise the shared refusal for them, the
    refusal is a ``BadZipFile`` as well, so a caller that catches that still does."""

    NOT_ONE_ZIP = [
        pytest.param(b"plain text, not an archive\n", id="plain-text"),
        pytest.param(_tar(gzipped=False), id="a-tar"),
        pytest.param(_zip({"app.py": b"x"}) + _AFTER_THE_END, id="bytes-after-the-zip"),
    ]

    @pytest.mark.parametrize("payload", NOT_ONE_ZIP)
    def test_the_shared_function_raises_one(self, tmp_path, payload):
        with pytest.raises(zipfile.BadZipFile) as refused:
            sa.extract_source_archive(
                _archive_file(tmp_path, payload), tmp_path / "tree"
            )

        assert isinstance(refused.value, sa.SourceArchiveRefused)
        assert refused.value.kind is Kind.NOT_A_ZIP

    @pytest.mark.parametrize("payload", NOT_ONE_ZIP)
    def test_the_finalize_raises_one(self, tmp_path, payload):
        workspace = tmp_path / "workspace"
        _upload(payload, workspace)

        with pytest.raises(zipfile.BadZipFile) as refused:
            _finalize(payload, workspace)

        assert isinstance(refused.value, sa.SourceArchiveRefused)
        assert refused.value.kind is Kind.NOT_A_ZIP

    def test_a_refusal_for_another_rule_is_not_one(self, tmp_path):
        refused = _extraction_refusal(
            _archive_file(tmp_path, _zip({"../escape.py": b"x"})), tmp_path / "tree"
        )

        assert not isinstance(refused, zipfile.BadZipFile)


class _OurDefect(Exception):
    """A defect of ASH's own code, as a test makes one."""


def _a_defect_of_ours(*args: object) -> None:
    raise _OurDefect("a defect of ours")


#: What ``open_zip`` calls, before zipfile reads the file, to judge the zip64 locator.
_READERS_OF_THE_ZIP64_CHECK = ["_end_record_position", "_read_at", "_zip64_end_record"]


class TestADefectOfOursIsNotTheArchives:
    """Admission was wrapped in ``except Exception``, so a defect of this module's own
    code was refused as an unreadable archive. Only the read of a link's target, which
    is zipfile's, is classified now; what else is raised is raised as it is. Red at the
    base for ``extract_source_archive``.

    The check of the zip64 locator that ``open_zip`` makes before zipfile reads the file
    was inside the classification of what zipfile raises, so a defect in a reader it
    calls was refused the same way, and the finalize removed the upload as refused.
    Each reader it calls is planted with a defect, for both entry points."""

    def test_extraction_raises_it_as_it_is(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sa, "_refuse_shared_paths", _a_defect_of_ours)
        destination = tmp_path / "tree"

        with pytest.raises(_OurDefect):
            sa.extract_source_archive(
                _archive_file(tmp_path, _zip({"a.py": b"x"})), destination
            )

        assert not destination.exists()

    def test_the_finalize_raises_it_as_it_is_and_keeps_the_upload(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(sa, "_refuse_shared_paths", _a_defect_of_ours)
        payload = _zip({"a.py": b"x"})
        workspace = tmp_path / "workspace"
        _upload(payload, workspace)

        with pytest.raises(_OurDefect):
            _finalize(payload, workspace)

        assert sd._final_zip_path(workspace / SESSION, UPLOAD).exists()

    @pytest.mark.parametrize("reader", _READERS_OF_THE_ZIP64_CHECK)
    def test_extraction_raises_a_zip64_check_defect_as_it_is(
        self, monkeypatch, tmp_path, reader
    ):
        monkeypatch.setattr(sa, reader, _a_defect_of_ours)
        destination = tmp_path / "tree"

        with pytest.raises(_OurDefect):
            sa.extract_source_archive(
                _archive_file(tmp_path, _zip({"a.py": b"x"})), destination
            )

        assert not destination.exists()

    @pytest.mark.parametrize("reader", _READERS_OF_THE_ZIP64_CHECK)
    def test_the_finalize_raises_a_zip64_check_defect_as_it_is_and_keeps_the_upload(
        self, monkeypatch, tmp_path, reader
    ):
        payload = _zip({"a.py": b"x"})
        workspace = tmp_path / "workspace"
        _upload(payload, workspace)
        monkeypatch.setattr(sa, reader, _a_defect_of_ours)

        with pytest.raises(_OurDefect):
            _finalize(payload, workspace)

        assert sd._final_zip_path(workspace / SESSION, UPLOAD).exists()


def _a_file_with_a_zip64_locator(record_at: int, before: int) -> Tuple[io.BytesIO, int]:
    """``before`` zero bytes, a zip64 end record locator that places the record at
    ``record_at``, and the end record of an empty archive; and where that begins."""
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, record_at, 1)
    end_record = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0, 0, 0, 0, 0)
    return io.BytesIO(bytes(before) + locator + end_record), before + len(locator)


class _SeekLog(io.BytesIO):
    """A file that notes every offset it is asked to seek to."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.seeks: List[int] = []

    def seek(self, offset, whence=0):
        self.seeks.append(offset)
        return super().seek(offset, whence)


class TestARecordTheArchiveGivesIsNotTrusted:
    """An offset or a length from the archive's own records can be larger than any seek
    takes, or point at nothing. Admission refuses what it cannot find, as not a zip: it
    no longer lets the error of a seek or an unpack out, now that only the read of a
    link's target is classified. Current zipfile releases refuse these archives as they
    open them, so the cases call the readers of the records; what ``open_zip`` says of
    a misplaced locator is the next class's."""

    @pytest.mark.parametrize("offset", [2**63, 2**64 - 1, 2**100])
    def test_an_offset_no_seek_takes_reads_nothing(self, offset):
        assert sa._read_at(io.BytesIO(b"abc"), offset, 4) == b""

    def test_a_length_no_read_takes_reads_nothing(self):
        assert sa._read_at(io.BytesIO(b"abc"), 0, 2**63) == b""

    def test_an_offset_the_filesystem_cannot_hold_reads_nothing(self):
        """A seek on a file raises an ``OSError`` (EINVAL) for an offset past what the
        filesystem holds, which the finalize's handle, unlike a copy in memory, can."""

        class Refusing(io.BytesIO):
            def seek(self, offset, whence=0):
                if offset > 2**40:
                    raise OSError(errno.EINVAL, "Invalid argument")
                return super().seek(offset, whence)

        assert sa._read_at(Refusing(b"abc"), 2**44, 4) == b""

    def test_a_read_that_fails_is_raised_as_it_is(self):
        class Failing(io.BytesIO):
            def read(self, size=-1):
                raise OSError(errno.EIO, "Input/output error")

        with pytest.raises(OSError):
            sa._read_at(Failing(b"abc"), 0, 4)

    @pytest.mark.parametrize(
        "record_at,before",
        [
            pytest.param(2**63, 100, id="an-offset-no-seek-takes"),
            pytest.param(2**64 - 1, 100, id="the-largest-offset"),
            pytest.param(4, 100, id="an-offset-with-no-record"),
            pytest.param(0, 10, id="a-file-too-short-for-a-record"),
        ],
    )
    def test_a_locator_with_no_record_is_refused_as_not_a_zip(self, record_at, before):
        handle, end = _a_file_with_a_zip64_locator(record_at, before)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa._zip64_end_record(handle, end)

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == "Zip64 end of central directory record not found"

    def test_a_locator_with_its_record_gives_the_record(self):
        payload = _raw_zip([_Raw(b"a.py", b"A = 1\n")], zip64_end=True)
        handle = io.BytesIO(payload)

        record = sa._zip64_end_record(
            handle, sa._end_record_position(handle, len(payload))
        )

        assert record is not None
        assert record[0] == b"PK\x06\x06"
        assert record[6:8] == (1, 1)

    @pytest.mark.parametrize(
        "record_at",
        [
            pytest.param(_ZIP64_RECORD_AT + 1, id="one-byte-late"),
            pytest.param(_ZIP64_LOCATOR_AT, id="at-the-locator-itself"),
            pytest.param(_ZIP64_LOCATOR_AT + 30, id="inside-the-end-record"),
            pytest.param(2**40, id="far-past-the-end-of-the-file"),
        ],
    )
    def test_an_offset_at_or_past_the_locator_is_refused_without_a_seek_to_it(
        self, record_at
    ):
        """The locator's offset is the archive's to choose, so nothing seeks to one at
        or past the locator: the only seek there is the read of the locator itself. Red
        at the base: the record was read at the offset the locator gave."""
        payload = _with_zip64_record_at(_ZIP64_ARCHIVE, record_at)
        handle = _SeekLog(payload)
        end = sa._end_record_position(handle, len(payload))
        handle.seeks.clear()

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa._zip64_end_record(handle, end)

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == "Corrupt zip64 end of central directory locator"
        assert [at for at in handle.seeks if at >= _ZIP64_LOCATOR_AT] == [
            _ZIP64_LOCATOR_AT
        ]

    def test_a_locator_that_places_its_record_before_where_it_lies_is_refused(self):
        """Where the locator's offset is short of the record by the bytes written before
        the archive, the record is where it has to be and the locator is not."""
        payload = _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_RECORD_AT - 4)
        handle = io.BytesIO(payload)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa._zip64_end_record(handle, sa._end_record_position(handle, len(payload)))

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == "4 bytes come before the archive"


#: What the zipfile releases that check the zip64 end record say as they open an archive
#: whose record disagrees with its locator.
_ZIPFILE_CORRUPT_RECORD = "Corrupt zip64 end of central directory record"


def _a_zipfile_that_refuses_the_zip64_record_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Make ``zipfile.ZipFile`` refuse whatever it is given as those releases do."""

    def refusing(*args, **kwargs):
        raise zipfile.BadZipFile(_ZIPFILE_CORRUPT_RECORD)

    monkeypatch.setattr(zipfile, "ZipFile", refusing)


class TestTheZip64LocatorIsJudgedBeforeZipfileOpensTheArchive:
    """Rule 6 decides from the bytes whether a locator places its zip64 end record where
    it lies, so the verdict and its words do not depend on the zipfile that opens the
    file. The releases that check the record as they open an archive refuse a misplaced
    locator in words of their own, and each row runs under a zipfile that does, whatever
    this Python's is. Red at the base on every Python: ``open_zip`` gave the refusal
    zipfile's words."""

    @pytest.mark.parametrize(
        "payload,words",
        [
            pytest.param(
                _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_RECORD_AT + 1),
                "Corrupt zip64 end of central directory locator",
                id="a-record-one-byte-late",
            ),
            pytest.param(
                _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_LOCATOR_AT),
                "Corrupt zip64 end of central directory locator",
                id="a-record-at-the-locator-itself",
            ),
            pytest.param(
                _with_zip64_record_at(_ZIP64_ARCHIVE, 2**63),
                "Corrupt zip64 end of central directory locator",
                id="an-offset-no-seek-takes",
            ),
            pytest.param(
                _with_zip64_record_at(_ZIP64_ARCHIVE, _ZIP64_RECORD_AT - 4),
                "4 bytes come before the archive",
                id="a-record-before-where-it-lies",
            ),
            pytest.param(
                b"junk" + _ZIP64_ARCHIVE,
                "4 bytes come before the archive",
                id="bytes-before-the-archive",
            ),
        ],
    )
    def test_a_locator_that_misplaces_its_record_is_refused_in_the_rules_words(
        self, monkeypatch, payload, words
    ):
        _a_zipfile_that_refuses_the_zip64_record_itself(monkeypatch)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(payload))

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == words
        assert isinstance(refused.value, zipfile.BadZipFile)

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param(_ZIP64_ARCHIVE, id="a-record-where-the-locator-places-it"),
            pytest.param(_zip({"a.py": b"x"}), id="an-archive-with-no-zip64-record"),
            pytest.param(
                b"plain text, not an archive\n", id="a-file-with-no-end-record"
            ),
        ],
    )
    def test_what_the_rule_does_not_refuse_is_left_to_zipfile(
        self, monkeypatch, payload
    ):
        """Controls for the rows above: the same zipfile is what refuses these, in its
        own words, so the rule let each of them through to it."""
        _a_zipfile_that_refuses_the_zip64_record_itself(monkeypatch)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(payload))

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == _ZIPFILE_CORRUPT_RECORD

    def test_a_record_where_the_locator_places_it_is_opened(self):
        """Control: with this Python's own zipfile, the archive the rows above are made
        from is opened."""
        with sa.open_zip(io.BytesIO(_ZIP64_ARCHIVE)) as archive:
            assert archive.namelist() == ["app.py"]


def _a_zipfile_that_must_not_be_asked(monkeypatch: pytest.MonkeyPatch) -> List[object]:
    """Make ``zipfile.ZipFile`` note each call and refuse it, and return the notes: what
    they hold when ``open_zip`` returns is what zipfile was asked."""
    asked: List[object] = []

    def asking(*args, **kwargs):
        asked.append(args)
        raise zipfile.BadZipFile("zipfile was asked to open the archive")

    monkeypatch.setattr(zipfile, "ZipFile", asking)
    return asked


class TestTheZip64RecordIsJudgedBeforeZipfileOpensTheArchive:
    """Rule 6 decides from the bytes whether a zip64 end record agrees with where it
    lies, as it does whether the locator places it there: the size field gives 44, and
    the central directory the record gives ends where the record starts. The zipfile
    releases that validate the record refuse an archive that breaks either as they open
    it, and the releases before them check neither, so for those the verdict, and for
    an encrypted member its kind, was whatever a later rule made of the archive.

    Each row runs under a zipfile that refuses as the validating releases do, and under
    one that must not be asked at all, which stands for every release at once: what
    zipfile is never asked cannot change the verdict. Red at the base on every Python:
    ``open_zip`` left these archives to zipfile."""

    ROWS = [
        pytest.param(payload, words, id=name)
        for name, payload, words in _ZIP64_RECORD_DISAGREES
    ]

    @pytest.mark.parametrize("payload,words", ROWS)
    def test_a_record_that_disagrees_with_where_it_lies_is_refused_in_the_rules_words(
        self, monkeypatch, payload, words
    ):
        _a_zipfile_that_refuses_the_zip64_record_itself(monkeypatch)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(payload))

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == words
        assert isinstance(refused.value, zipfile.BadZipFile)

    @pytest.mark.parametrize("payload,words", ROWS)
    def test_zipfile_is_not_asked_about_it(self, monkeypatch, payload, words):
        asked = _a_zipfile_that_must_not_be_asked(monkeypatch)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(payload))

        assert (refused.value.kind, str(refused.value)) == (Kind.NOT_A_ZIP, words)
        assert asked == [], "the verdict was left to zipfile"

    def test_the_archive_the_rows_are_made_from_agrees_with_where_it_lies(self):
        """Control: each row changes a field of this archive, whose size field gives 44
        and whose central directory ends where its zip64 end record starts."""
        handle = io.BytesIO(_ZIP64_ARCHIVE)

        record = sa._zip64_end_record(
            handle, sa._end_record_position(handle, len(_ZIP64_ARCHIVE))
        )

        assert record is not None
        assert record[1] == 44
        assert record[8] + record[9] == _ZIP64_RECORD_AT
        assert _zip64_archive_giving() == _ZIP64_ARCHIVE

    def test_a_directory_that_ends_where_the_record_starts_is_left_to_zipfile(
        self, monkeypatch
    ):
        """Control: the rule compares where the directory ends with where the record
        starts, so a directory of other numbers that ends there is not refused by it.
        The same zipfile is what refuses it, in its own words."""
        moved = _zip64_archive_giving(size=_ZIP64_RECORD_AT - 10, offset=10)
        _a_zipfile_that_refuses_the_zip64_record_itself(monkeypatch)

        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(moved))

        assert refused.value.kind is Kind.NOT_A_ZIP
        assert str(refused.value) == _ZIPFILE_CORRUPT_RECORD

    def test_an_archive_zipfile_wrote_with_zip64_end_records_is_admitted(
        self, a_zip64_archive_zipfile_wrote
    ):
        """Control: what zipfile writes for more members than an end record counts has a
        size field of 44 and a central directory that ends where the record starts, so
        the rule admits it, under a limit that lets its members in."""
        payload = a_zip64_archive_zipfile_wrote
        handle = io.BytesIO(payload)
        end = sa._end_record_position(handle, len(payload))

        record = sa._zip64_end_record(handle, end)

        assert record is not None
        assert record[1] == 44
        assert record[8] + record[9] == end - 20 - 56
        with sa.open_zip(io.BytesIO(payload)) as archive:
            admitted = sa.admit_zip_members(archive, sa.ZipRules(max_members=70_000))
        assert len(admitted) == 65_536


def _what_a_reader_of_the_end_record_alone_lists(
    payload: bytes,
) -> Dict[str, Optional[bytes]]:
    """What ``zipimport`` before 3.13 makes of ``payload``: each name it lists, with the
    data it finds for it, or ``None`` where the local header it is sent to is not one.

    That reader never reads the zip64 records or the member counts. It starts the
    central directory at the end record less the size the end record states, takes the
    difference between that and the offset the end record states for bytes before the
    archive and adds it to every local header offset, and lists entries for as long as
    one begins with the central directory signature, so bytes there that are no entry
    list nothing. A size or an offset that cannot be true of the file, as the zip64
    markers cannot, is refused (a ``ZipImportError`` there, a ``ValueError`` here).

    Written after ``_read_directory`` and ``_get_data`` in the zipimport.py of Python
    3.11 and 3.12, and held to the real one on those Pythons by the class below. The
    archives it is given have no comment after their end record.
    """
    end = len(payload) - 22
    assert payload[end : end + 4] == b"PK\x05\x06"
    size, offset = struct.unpack_from("<2L", payload, end + 12)
    if end < size or end < offset or end - size < offset:
        raise ValueError("bad central directory size or offset")
    start = end - size
    shift = start - offset
    listed: Dict[str, Optional[bytes]] = {}
    at = start
    while payload[at : at + 4] == b"PK\x01\x02":
        (data_size,) = struct.unpack_from("<L", payload, at + 20)
        name_size, extra_size, comment_size = struct.unpack_from(
            "<3H", payload, at + 28
        )
        (local_header,) = struct.unpack_from("<L", payload, at + 42)
        if local_header > offset:
            raise ValueError("bad local header offset")
        name = payload[at + 46 : at + 46 + name_size].decode("ascii")
        local_header += shift
        listed[name] = None
        if payload[local_header : local_header + 4] == b"PK\x03\x04":
            name_there, extra_there = struct.unpack_from(
                "<2H", payload, local_header + 26
            )
            data_at = local_header + 30 + name_there + extra_there
            listed[name] = payload[data_at : data_at + data_size]
        at += 46 + name_size + extra_size + comment_size
    return listed


_BEFORE_3_13 = pytest.mark.skipif(
    sys.version_info >= (3, 13),
    reason="zipimport reads the zip64 end record from Python 3.13",
)


class TestAReaderOfTheEndRecordAloneStartsWhereTheValuesPutIt:
    """A zip64 archive whose end record states the central directory's size and offset
    as values is read by ``zipimport`` before 3.13 from 76 bytes into the directory,
    where zipfile reads the entry before, or its comment. These are the facts the rule
    for it rests on, for the archives of its rows: what zipfile lists, what that reader
    lists, and where it refuses or lists nothing instead. The model of the reader runs
    on every Python; on Pythons before 3.13 the real ``zipimport`` is held to it, and
    from 3.13 it is shown to read the zip64 end record instead."""

    def test_zipfile_lists_the_two_members_a_scan_reads(self):
        with zipfile.ZipFile(io.BytesIO(_HIDDEN_ENTRY_STATING_VALUES)) as archive:
            assert archive.namelist() == ["a.py", "notes.txt"]
            assert archive.read("notes.txt") == _NOTES

    def test_that_reader_lists_the_hidden_entry_with_the_data_of_the_notes(self):
        listed = _what_a_reader_of_the_end_record_alone_lists(
            _HIDDEN_ENTRY_STATING_VALUES
        )

        assert listed["__main__.py"] == _NOTES
        assert "a.py" not in listed

    def test_it_lists_the_hidden_entry_when_the_counts_are_markers(self):
        listed = _what_a_reader_of_the_end_record_alone_lists(
            _HIDDEN_ENTRY_STATING_MARKER_COUNTS
        )

        assert listed["__main__.py"] == _NOTES

    @pytest.mark.parametrize("stated", ["markers", "marker-size", "marker-offset"])
    def test_a_marker_makes_that_reader_refuse_the_archive(self, stated):
        payload = _zip64_archive_with_a_comment(_COMMENT_HIDING_AN_ENTRY, stated)

        with pytest.raises(ValueError):
            _what_a_reader_of_the_end_record_alone_lists(payload)

    def test_bytes_that_are_no_entry_where_it_starts_list_nothing(self):
        payload = _zip64_archive_with_a_comment(_COMMENT_HIDING_NOTHING, "values")

        assert _what_a_reader_of_the_end_record_alone_lists(payload) == {}

    @_BEFORE_3_13
    def test_zipimport_lists_the_hidden_entry_and_gives_the_notes_as_its_source(
        self, tmp_path
    ):
        path = _archive_file(tmp_path, _HIDDEN_ENTRY_STATING_VALUES)

        importer = zipimport.zipimporter(str(path))

        assert importer.get_source("__main__") == _NOTES.decode()

    @_BEFORE_3_13
    @pytest.mark.parametrize("stated", ["markers", "marker-size", "marker-offset"])
    def test_zipimport_refuses_an_archive_that_states_a_marker(self, tmp_path, stated):
        path = _archive_file(
            tmp_path, _zip64_archive_with_a_comment(_COMMENT_HIDING_AN_ENTRY, stated)
        )

        with pytest.raises(zipimport.ZipImportError):
            zipimport.zipimporter(str(path))

    @_BEFORE_3_13
    @pytest.mark.parametrize("module", ["a", "__main__"])
    def test_zipimport_lists_nothing_where_no_entry_starts(self, tmp_path, module):
        path = _archive_file(
            tmp_path, _zip64_archive_with_a_comment(_COMMENT_HIDING_NOTHING, "values")
        )
        importer = zipimport.zipimporter(str(path))

        with pytest.raises(zipimport.ZipImportError):
            importer.get_source(module)

    @pytest.mark.skipif(
        sys.version_info < (3, 13),
        reason="zipimport reads the zip64 end record from Python 3.13",
    )
    def test_zipimport_from_3_13_reads_the_zip64_end_record_and_finds_no_hidden_entry(
        self, tmp_path
    ):
        path = _archive_file(tmp_path, _HIDDEN_ENTRY_STATING_VALUES)

        importer = zipimport.zipimporter(str(path))

        assert importer.get_source("a") == _FIRST_MEMBER.decode()
        with pytest.raises(zipimport.ZipImportError):
            importer.get_source("__main__")

    def test_the_archive_cap_keeps_every_end_record_below_the_marker(self):
        # That reader refuses a marker because fewer bytes lie before the end record
        # than the marker says to step back, which holds for every archive within the
        # cap. A cap at or past 4 GiB would let a marker start that reader at a byte of
        # the archive, where the rule for values leaves it admitted.
        assert sa.MAX_ARCHIVE_BYTES < 0xFFFFFFFF


class TestTheRawZipHelperWritesWhatItIsGiven:
    """``end_values`` are the values an end record states beside a zip64 end record, the
    one place ``_raw_zip`` writes them. Without ``zip64_end`` it builds an end record
    from the real counts and had no place for them, so a row that gave them without it
    tested another archive than the one it named, and passed or failed for that.
    Red at the base: nothing refused them."""

    def test_values_that_nothing_would_write_are_refused(self):
        with pytest.raises(AssertionError):
            _raw_zip([_Raw(b"a.py", b"x")], end_values=(1, 1, 7, 7))

    def test_values_beside_a_zip64_end_record_are_the_ones_the_end_record_states(self):
        payload = _raw_zip(
            [_Raw(b"a.py", b"x")], zip64_end=True, end_values=(1, 1, 7, 7)
        )

        stated = struct.unpack_from("<2H2L", payload, _end_record_at(payload) + 8)

        assert stated == (1, 1, 7, 7)


class TestTheRefusal:
    def test_it_is_a_value_error_whose_kind_and_words_survive_a_copy(self):
        refused = sa.SourceArchiveRefused(Kind.PATH_TRAVERSAL, "path traversal in zip")

        copied = copy.deepcopy(refused)

        assert isinstance(copied, ValueError)
        assert copied.kind is Kind.PATH_TRAVERSAL
        assert str(copied) == "path traversal in zip"

    def test_a_not_a_zip_refusal_survives_a_copy_as_a_bad_zip_file_too(self):
        with pytest.raises(sa.SourceArchiveRefused) as refused:
            sa.open_zip(io.BytesIO(b"plain text, not an archive\n"))

        copied = copy.deepcopy(refused.value)

        assert isinstance(copied, zipfile.BadZipFile)
        assert copied.kind is Kind.NOT_A_ZIP
        assert str(copied) == "File is not a zip file"

    def test_every_kind_is_a_stable_string(self):
        assert {kind.value for kind in Kind} == {
            "archive-too-large",
            "too-many-members",
            "extracted-too-large",
            "empty-name",
            "backslash-in-name",
            "absolute-path",
            "path-traversal",
            "dot-component",
            "empty-component",
            "nul-in-name",
            "reserved-name",
            "unicode-path-mismatch",
            "path-collision",
            "symlink-member",
            "not-a-zip",
            "not-a-file",
            "unreadable-archive",
            "encrypted-member",
            "unsupported-compression",
            "unreadable-member",
        }
