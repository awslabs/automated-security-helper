"""A zip delivery whose members collide: two members that would extract to one
path are refused by name, the previous delivery is kept, and the archive is
never delivered with one of them silently lost.
"""

import io
import struct
import sys
import unicodedata
import warnings
import zipfile
import zlib

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_refusal,
)
from tests.unit.data_loss.mcp_deliveries.dl_express_delivery_doubles import (
    deliver_zip,
    read_tree,
    with_name_bytes_replaced,
    zip_bytes,
)

pytestmark = pytest.mark.unit

SESSION = "dl-zip-session"

README = ("README.md", b"hello\n")
APP_ONE = ("src/app.py", b"print('one')  # dlcanary\n")
GUIDE = ("docs/guide.md", b"guide\n")


@pytest.fixture
def previous(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    deliver_zip(
        zip_bytes([("README.md", b"old\n")]),
        session_id=SESSION,
        workspace_root=workspace,
    )
    bound = sd.get_session_source_dir(SESSION)
    yield workspace, bound
    sd.clear_source(SESSION, workspace_root=workspace)


def assert_previous_kept(workspace, bound) -> None:
    assert sd.get_session_source_dir(SESSION) == bound
    assert read_tree(bound) == {"README.md": b"old\n"}
    assert list((workspace / SESSION / "incoming").glob("*.zip")) == []


class NotRefused(AssertionError):
    """The archive was delivered where it had to be refused."""


def duplicate_members(second_name: str) -> bytes:
    """README, the first app.py, a second member under *second_name*, then the
    guide. An exact repeat makes zipfile warn about the duplicate name, which
    is the point of the fixture, so that warning is expected here."""
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", message="Duplicate name", category=UserWarning
        )
        return zip_bytes([README, APP_ONE, (second_name, b"print('two')\n"), GUIDE])


def test_the_unmutated_archive_is_delivered_whole(previous, capture):
    workspace, _ = previous
    data = zip_bytes([README, APP_ONE, GUIDE])
    bound = deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_mapping_survives(
        dict((README, APP_ONE, GUIDE)),
        read_tree(bound),
        bad_key=None,
    )
    assert_no_ash_warning(capture)


def test_a_member_repeated_exactly_refuses_the_archive_by_name(previous):
    workspace, bound = previous
    data = duplicate_members("src/app.py")
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "'src/app.py'", "both extract to")
    assert_previous_kept(workspace, bound)


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param("./src/app.py", id="bad-path-dot-prefix"),
        pytest.param("src//app.py", id="bad-path-empty-segment"),
        pytest.param("src/./app.py", id="bad-path-dot-segment"),
    ],
)
def test_a_member_spelled_another_way_to_one_path_refuses_the_archive(
    previous, spelling
):
    workspace, bound = previous
    data = duplicate_members(spelling)
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "'src/app.py'", "both extract to")
    assert_previous_kept(workspace, bound)


def test_a_name_cut_at_a_nul_is_refused_naming_the_member(previous):
    # The reader cuts the name at the NUL, so extraction would write this member
    # over src/app.py.
    workspace, bound = previous
    data = zip_bytes([README, APP_ONE, ("src/app.pyQx", b"print('two')\n"), GUIDE])
    data = with_name_bytes_replaced(
        data, b"src/app.pyQx", b"src/app.py" + bytes([0]) + b"x"
    )
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "NUL in zip entry name", "src/app.py")
    assert_previous_kept(workspace, bound)


def test_a_parent_part_hidden_by_a_nul_is_refused_naming_the_member(previous):
    # The member-name check once read the name as the archive spells it, where
    # the last part is "..", a NUL and an "x", so it passed. Extraction reads the
    # name cut at the NUL, drops the ".." and writes over src/app.py.
    workspace, bound = previous
    spelled = b"src/app.py/.." + bytes([0]) + b"x"
    data = zip_bytes([README, APP_ONE, ("src/app.py/..Qx", b"print('two')\n"), GUIDE])
    data = with_name_bytes_replaced(data, b"src/app.py/..Qx", spelled)
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "NUL in zip entry name", "src/app.py/..")
    assert_previous_kept(workspace, bound)


def test_a_member_whose_name_is_cut_to_a_directory_by_a_nul_is_refused(previous):
    # Cut at the NUL the name is "docs/", a directory: extraction makes the
    # directory and drops the member's data, so the archive names one file more
    # than it delivers.
    workspace, bound = previous
    data = zip_bytes([README, ("docs/Qx", b"data the member carries\n"), GUIDE])
    data = with_name_bytes_replaced(data, b"docs/Qx", b"docs/" + bytes([0]) + b"x")
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "NUL in zip entry name", "docs/")
    assert_previous_kept(workspace, bound)


def test_a_directory_entry_that_carries_data_is_refused_naming_it(previous):
    # A name ending in "/" is a directory to extraction, which never reads the
    # member, so its data would be dropped.
    workspace, bound = previous
    data = zip_bytes([README, ("docs0", b"data the member carries\n"), GUIDE])
    data = with_name_bytes_replaced(data, b"docs0", b"docs/")
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "'docs/'", "directory entry", "carries")
    assert_previous_kept(workspace, bound)


def test_an_empty_directory_entry_is_still_delivered(previous):
    workspace, _ = previous
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(README[0], README[1])
        archive.mkdir("docs")
        archive.writestr(GUIDE[0], GUIDE[1])
    bound = deliver_zip(buffer.getvalue(), session_id=SESSION, workspace_root=workspace)
    tree = read_tree(bound)
    assert tree[README[0]] == README[1]
    assert tree[GUIDE[0]] == GUIDE[1]


@pytest.mark.skipif(
    sys.platform in ("darwin", "win32"),
    reason="only case-folding volumes merge the two names",
)
def test_names_that_differ_only_in_case_are_both_kept_where_the_volume_keeps_both(
    previous,
):
    workspace, _ = previous
    data = zip_bytes(
        [README, ("docs/Notes.md", b"first\n"), ("docs/notes.md", b"second\n")]
    )
    bound = deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    tree = read_tree(bound)
    assert tree["docs/Notes.md"] == b"first\n"
    assert tree["docs/notes.md"] == b"second\n"


@pytest.mark.skipif(
    sys.platform not in ("darwin", "win32"),
    reason="only case-folding volumes merge the two names",
)
@pytest.mark.xfail(
    strict=True,
    raises=NotRefused,
    reason=(
        "whether names that differ only in letter case are refused on every "
        "platform or only where the volume folds them is the owner's call"
    ),
)
def test_names_that_differ_only_in_case_are_refused_naming_both(previous):
    workspace, bound = previous
    data = zip_bytes(
        [README, ("docs/Notes.md", b"first\n"), ("docs/notes.md", b"second\n")]
    )
    refused = refusal_of(data, workspace)
    assert "'docs/Notes.md'" in refused and "'docs/notes.md'" in refused
    assert_previous_kept(workspace, bound)


@pytest.mark.skipif(
    sys.platform != "darwin", reason="only a normalizing volume merges the two names"
)
@pytest.mark.xfail(
    strict=True,
    raises=NotRefused,
    reason=(
        "whether names that differ only in Unicode normalization are refused on "
        "every platform or only where the volume folds them is the owner's call"
    ),
)
def test_names_that_differ_only_in_normalization_are_refused_naming_both(previous):
    workspace, bound = previous
    composed = unicodedata.normalize("NFC", "docs/café.md")
    decomposed = unicodedata.normalize("NFD", composed)
    data = zip_bytes([README, (composed, b"first\n"), (decomposed, b"second\n")])
    refused = refusal_of(data, workspace)
    assert repr(composed) in refused and repr(decomposed) in refused
    assert_previous_kept(workspace, bound)


def refusal_of(data: bytes, workspace) -> str:
    """The text of the refusal. A delivery that raises nothing is a NotRefused,
    the one type the strict xfail markers expect, so a missing refusal reads XFAIL
    and a later fix reads XPASS(strict). Any other failure in a case body (a
    refusal that names one member, a previous tree that was lost) is a failure,
    not an XFAIL."""
    try:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    except ValueError as exc:
        return str(exc)
    raise NotRefused("the archive was delivered with one of two names lost")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows maps names on extraction")
@pytest.mark.parametrize(
    "first,second,key",
    [
        pytest.param("docs/a?.md", "docs/a_.md", "docs/a_.md", id="illegal-character"),
        pytest.param("docs/notes.", "docs/notes", "docs/notes", id="trailing-dot"),
        pytest.param("docs/notes ", "docs/notes", "docs/notes", id="trailing-space"),
        pytest.param("docs /a.md", "docs/a.md", "docs/a.md", id="directory-space"),
        pytest.param("C:foo", "foo", "foo", id="drive-letter"),
    ],
)
def test_names_windows_extraction_maps_to_one_file_refuse_the_archive(
    previous, first, second, key
):
    workspace, bound = previous
    data = zip_bytes([README, (first, b"first\n"), (second, b"second\n")])
    refused = refusal_of(data, workspace)
    assert repr(first) in refused and repr(second) in refused and repr(key) in refused
    assert_previous_kept(workspace, bound)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX keeps both names")
@pytest.mark.parametrize(
    "first,second",
    [
        pytest.param("docs/a?.md", "docs/a_.md", id="illegal-character"),
        pytest.param("docs/notes ", "docs/notes", id="trailing-space"),
    ],
)
def test_names_windows_would_map_to_one_file_are_both_kept_elsewhere(
    previous, first, second
):
    workspace, _ = previous
    data = zip_bytes([README, (first, b"first\n"), (second, b"second\n")])
    tree = read_tree(deliver_zip(data, session_id=SESSION, workspace_root=workspace))
    assert tree[first] == b"first\n"
    assert tree[second] == b"second\n"


DEVICE_NAMES = ["docs/nul", "docs/con.txt", "aux.c", "COM1", "docs/lpt9.md"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows opens device names")
@pytest.mark.parametrize(
    "name",
    [pytest.param(name, id=name.replace("/", "-")) for name in DEVICE_NAMES],
)
def test_a_member_named_like_a_windows_device_is_refused_naming_it(previous, name):
    workspace, bound = previous
    data = zip_bytes([README, (name, b"data the member carries\n"), GUIDE])
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "device name", repr(name))
    assert_previous_kept(workspace, bound)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX keeps these names")
def test_members_named_like_windows_devices_are_delivered_elsewhere(previous):
    workspace, _ = previous
    data = zip_bytes([README, ("aux.c", b"int aux;\n"), ("docs/nul", b"nul\n"), GUIDE])
    tree = read_tree(deliver_zip(data, session_id=SESSION, workspace_root=workspace))
    assert tree["aux.c"] == b"int aux;\n"
    assert tree["docs/nul"] == b"nul\n"
    assert tree[GUIDE[0]] == GUIDE[1]


def unicode_path_extra(primary: bytes, unicode_name: str) -> bytes:
    """A Unicode Path extra field (0x7075): version 1, the CRC32 of the primary
    name's bytes, and the name in UTF-8."""
    body = b"\x01" + struct.pack("<L", zlib.crc32(primary)) + unicode_name.encode()
    return struct.pack("<HH", 0x7075, len(body)) + body


def archive_naming_member(
    placeholder: str, primary: bytes, unicode_name: str, data: bytes
) -> bytes:
    """README, a member stored under *placeholder* (ASCII, the same length as
    *primary*) that carries a 0x7075 field naming *unicode_name* for the bytes
    *primary*, then the guide. The placeholder is replaced by *primary*."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(README[0], README[1])
        info = zipfile.ZipInfo(placeholder)
        info.extra = unicode_path_extra(primary, unicode_name)
        archive.writestr(info, data)
        archive.writestr(GUIDE[0], GUIDE[1])
    return with_name_bytes_replaced(buffer.getvalue(), placeholder.encode(), primary)


def field_was_adopted(data: bytes) -> bool:
    """Whether this interpreter's reader gave a member the name its 0x7075 field
    carries."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return any(info.filename != info.orig_filename for info in archive.infolist())


MEMBER_DATA = b"data the member carries\n"


def assert_adopted_name_refused(data, primary, workspace, bound, *needles):
    """A reader that adopted the field makes extraction open the field's name,
    so the archive is refused by name. A reader that did not (Python before
    3.12) opens the primary name, which is delivered whole."""
    if field_was_adopted(data):
        with pytest.raises(ValueError) as excinfo:
            deliver_zip(data, session_id=SESSION, workspace_root=workspace)
        assert_refusal(excinfo, ValueError, *needles)
        assert_previous_kept(workspace, bound)
    else:
        tree = read_tree(
            deliver_zip(data, session_id=SESSION, workspace_root=workspace)
        )
        assert tree[primary.decode("ascii")] == MEMBER_DATA


@pytest.mark.parametrize(
    "unicode_name,needles",
    [
        pytest.param(
            "docs\\x.md", ("backslash in zip entry name",), id="backslash-in-field"
        ),
        pytest.param(
            "/etc/x.md", ("absolute path in zip", "/etc/x.md"), id="absolute-in-field"
        ),
        pytest.param(
            "../x.md", ("path traversal in zip", "../x.md"), id="parent-in-field"
        ),
    ],
)
def test_a_name_a_unicode_path_field_gives_a_member_is_judged_like_any_name(
    previous, unicode_name, needles
):
    workspace, bound = previous
    data = archive_naming_member("docs/x.md", b"docs/x.md", unicode_name, MEMBER_DATA)
    assert_adopted_name_refused(data, b"docs/x.md", workspace, bound, *needles)


@pytest.mark.skipif(
    sys.version_info < (3, 12),
    reason="a Unicode Path extra field names a member only from Python 3.12 on",
)
def test_a_unicode_path_field_with_a_clean_name_is_delivered_whole(
    previous, monkeypatch
):
    # The primary name is ASCII and differs from the name the field gives, so the
    # reader adopts the field's name, the finalize judges that name a second time,
    # and extraction opens it: the member is delivered under the field's name.
    workspace, _ = previous
    primary_name = "docs/cafQ.md"
    unicode_name = "docs/caf" + chr(0xE9) + ".md"
    data = archive_naming_member(
        primary_name, primary_name.encode("ascii"), unicode_name, MEMBER_DATA
    )
    assert field_was_adopted(data)
    real = sd._validate_zip_member
    checked: list[str] = []

    def record_then_check(name: str) -> None:
        checked.append(name)
        real(name)

    monkeypatch.setattr(sd, "_validate_zip_member", record_then_check)
    tree = read_tree(deliver_zip(data, session_id=SESSION, workspace_root=workspace))
    assert checked == [README[0], primary_name, unicode_name, GUIDE[0]]
    assert len(tree) == 3
    assert tree[README[0]] == README[1]
    assert tree[GUIDE[0]] == GUIDE[1]
    assert tree[unicode_name] == MEMBER_DATA
    assert primary_name not in tree


@pytest.mark.skipif(sys.platform != "win32", reason="Windows opens device names")
def test_a_drive_relative_device_name_is_refused_naming_it(previous):
    # The drive is stripped when the member is written, so "C:nul" is opened as
    # "nul", the device.
    workspace, bound = previous
    data = zip_bytes([README, ("C:nul", MEMBER_DATA), GUIDE])
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "device name", "'C:nul'")
    assert_previous_kept(workspace, bound)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows opens device names")
def test_a_device_name_given_by_a_unicode_path_field_is_refused_naming_it(previous):
    workspace, bound = previous
    data = archive_naming_member("docs/x", b"docs/x", "docs/nul", MEMBER_DATA)
    assert_adopted_name_refused(
        data, b"docs/x", workspace, bound, "device name", "'docs/nul'"
    )


def test_a_member_with_an_empty_name_refuses_the_archive(previous):
    workspace, bound = previous
    data = zip_bytes([README, ("", b"x"), GUIDE])
    with pytest.raises(ValueError) as excinfo:
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_refusal(excinfo, ValueError, "empty name")
    assert_previous_kept(workspace, bound)


QUIDE = b"docs/gQide.md"
NOT_UTF8 = b"docs/g" + bytes([0xFF]) + b"ide.md"


def archive_with_odd_name() -> bytes:
    """README, a member named QUIDE, the guide; the name's bytes are then
    replaced by NOT_UTF8 (same length)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(README[0], README[1])
        archive.writestr(QUIDE.decode("ascii"), b"x")
        archive.writestr(GUIDE[0], GUIDE[1])
    return with_name_bytes_replaced(buffer.getvalue(), QUIDE, NOT_UTF8)


def with_utf8_flag(data: bytes, name: bytes) -> bytes:
    """*data* with the UTF-8 name flag set on the local and central headers of
    the member called *name*. ZipFile.writestr clears the flag it is given, so
    the bits are set in the bytes."""
    patched = bytearray(data)
    found = 0
    start = 0
    while (at := data.find(name, start)) != -1:
        start = at + 1
        if data[at - 30 : at - 26] == b"PK\x03\x04":
            flag_at = at - 30 + 6
        elif data[at - 46 : at - 42] == b"PK\x01\x02":
            flag_at = at - 46 + 8
        else:
            continue
        patched[flag_at + 1] |= 0x08
        found += 1
    assert found == 2, "the name must have a local and a central header"
    return bytes(patched)


def test_a_member_name_that_is_not_utf8_refuses_the_archive(previous):
    # The archive says the names are UTF-8, one of them is not, and the reader
    # cannot decode it: refused as a ValueError before anything is extracted.
    workspace, bound = previous
    data = with_utf8_flag(archive_with_odd_name(), NOT_UTF8)
    with pytest.raises(ValueError):
        deliver_zip(data, session_id=SESSION, workspace_root=workspace)
    assert_previous_kept(workspace, bound)


def test_a_member_name_with_an_odd_byte_and_no_utf8_flag_is_delivered_whole(previous):
    # Without the flag the reader decodes the name as cp437, where every byte is
    # a character: nothing is refused and every member is delivered.
    workspace, _ = previous
    bound = deliver_zip(
        archive_with_odd_name(), session_id=SESSION, workspace_root=workspace
    )
    tree = read_tree(bound)
    assert len(tree) == 3
    assert tree[README[0]] == README[1]
    assert tree[GUIDE[0]] == GUIDE[1]
    assert b"x" in tree.values()


def test_an_archive_cut_before_its_end_record_is_refused(previous):
    workspace, bound = previous
    data = zip_bytes([README, APP_ONE, GUIDE])
    with pytest.raises((zipfile.BadZipFile, ValueError)):
        deliver_zip(data[:-30], session_id=SESSION, workspace_root=workspace)
    assert_previous_kept(workspace, bound)
