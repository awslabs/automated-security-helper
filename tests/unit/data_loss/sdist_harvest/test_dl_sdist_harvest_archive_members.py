"""Archive members the sdist harvest leaves out.

A member that is refused (a link, a non-regular member, an absolute or climbing
path) or is over the size cap is left out as before, but is now named, and when
a deeper copy of the same lockfile is harvested in its place that is named too.
The refusals themselves are unchanged.
"""

import tarfile

import pytest

from automated_security_helper.utils import sdist_harvest
from automated_security_helper.utils.sdist_harvest import (
    MAX_LOCKFILE_MEMBER_BYTES,
    harvest_lockfiles_from_sdist,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    ash_warnings,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ServedSdists,
    directory,
    harvest_dir,
    harvester,
    hardlink,
    lock_entry,
    regular,
    sdist_bytes,
    sdist_for,
    sdist_url,
    symlink,
    uv_lock_text,
    write_sdist,
    zeros,
)

pytestmark = pytest.mark.unit

ROOT = b"# root lockfile\nversion = 3\n"
VENDORED = b"# vendored lockfile\nversion = 3\n"
GO_SUM = b"example.test/mod v1.0.0 h1:abc=\n"
NPM_LOCK = b'{"lockfileVersion": 3}\n'
WANTED = ["Cargo.lock", "go.sum", "package-lock.json"]
ROOT_NAME = "pkg-1.0.0/Cargo.lock"
VENDORED_NAME = "pkg-1.0.0/vendor/dep/Cargo.lock"
STAND_IN = (
    f"member '{VENDORED_NAME}' is harvested as Cargo.lock in place of "
    f"'{ROOT_NAME}', which was left out"
)


def _members(root=None, *, vendored=True, before=()):
    members = [regular("pkg-1.0.0/PKG-INFO", b"Metadata-Version: 2.1\nName: pkg\n")]
    members.extend(before)
    members.append(root if root is not None else regular(ROOT_NAME, ROOT))
    if vendored:
        members.append(regular(VENDORED_NAME, VENDORED))
    members.append(regular("pkg-1.0.0/go.sum", GO_SUM))
    members.append(regular("pkg-1.0.0/package-lock.json", NPM_LOCK))
    return members


def _harvest(tmp_path, members):
    archive = write_sdist(tmp_path / "pkg-1.0.0.tar.gz", members)
    out = tmp_path / "out"
    written = harvest_lockfiles_from_sdist(archive, WANTED, out)
    return written, out


def _assert_others(out):
    assert (out / "go.sum").read_bytes() == GO_SUM
    assert (out / "package-lock.json").read_bytes() == NPM_LOCK


def _assert_nothing_else_written(tmp_path):
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "out",
        "pkg-1.0.0.tar.gz",
    ]


@pytest.mark.parametrize(
    ("root", "why"),
    [
        (symlink(ROOT_NAME, "vendor/dep/Cargo.lock"), "it is a link"),
        (hardlink(ROOT_NAME, "pkg-1.0.0/PKG-INFO"), "it is a link"),
        (directory(ROOT_NAME), "it is not a regular file"),
    ],
    ids=["wrong-type", "wrong-type-hardlink", "wrong-type-directory"],
)
def test_a_root_lockfile_that_is_not_a_regular_file_is_named_and_the_deeper_copy_too(
    tmp_path, capture, root, why
):
    written, out = _harvest(tmp_path, _members(root))

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == VENDORED
    _assert_others(out)
    assert_ash_warning_naming(
        capture,
        "sdist pkg-1.0.0.tar.gz",
        f"member '{ROOT_NAME}' is not read: {why}",
    )
    assert_ash_warning_naming(capture, STAND_IN)


def test_a_link_for_the_root_lockfile_is_named_through_the_converter(
    tmp_path, monkeypatch, capture
):
    payload = sdist_bytes(_members(symlink(ROOT_NAME, "vendor/dep/Cargo.lock")))
    url = sdist_url("pkg", "1.0.0")
    lockfiles = {
        "uv.lock": uv_lock_text(
            [lock_entry("pkg", "1.0.0", sdist=sdist_for("pkg", "1.0.0", payload))]
        )
    }
    converter = harvester(
        tmp_path, monkeypatch, lockfiles, served=ServedSdists({url: payload})
    )

    converter.convert()

    target = harvest_dir(converter, "pkg", "1.0.0")
    assert (target / "Cargo.lock").read_bytes() == VENDORED
    assert_ash_warning_naming(
        capture, f"member '{ROOT_NAME}' is not read: it is a link"
    )
    assert_ash_warning_naming(capture, STAND_IN)


def test_with_no_root_lockfile_the_deeper_copy_is_the_documented_choice(
    tmp_path, capture
):
    members = [
        m for m in _members() if m.name != ROOT_NAME
    ]  # the root member is simply absent

    written, out = _harvest(tmp_path, members)

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == VENDORED
    assert_no_ash_warning(capture)


def test_an_empty_root_lockfile_is_kept_as_written(tmp_path, capture):
    written, out = _harvest(tmp_path, _members(regular(ROOT_NAME, b"")))

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == b""
    assert_no_ash_warning(capture)


def test_the_unmutated_archive_harvests_the_root_without_a_report(tmp_path, capture):
    written, out = _harvest(tmp_path, _members())

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == ROOT
    _assert_others(out)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("bad_name", "why"),
    [
        ("../Cargo.lock", "its path climbs with .."),
        ("/abs/Cargo.lock", "its path is absolute"),
    ],
    ids=["bad-path", "bad-path-absolute"],
)
def test_a_path_that_leaves_the_package_is_refused_and_named_not_stood_in_for(
    tmp_path, capture, bad_name, why
):
    members = _members(before=[regular(bad_name, b"outside\n")])

    written, out = _harvest(tmp_path, members)

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == ROOT
    _assert_others(out)
    _assert_nothing_else_written(tmp_path)
    assert_ash_warning_naming(capture, f"member '{bad_name}' is not read: {why}")
    assert not [r for r in ash_warnings(capture) if "in place of" in r.getMessage()]


def test_an_oversized_root_lockfile_is_named_and_the_deeper_copy_too(tmp_path, capture):
    cap = sdist_harvest.MAX_LOCKFILE_MEMBER_BYTES
    members = _members(zeros(ROOT_NAME, cap + 1))

    written, out = _harvest(tmp_path, members)

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == VENDORED
    _assert_others(out)
    assert_ash_warning_naming(
        capture,
        f"member '{ROOT_NAME}' is larger than {cap} bytes and is not harvested",
    )
    assert_ash_warning_naming(capture, STAND_IN)


def test_an_oversized_lockfile_with_no_other_copy_is_named_and_nothing_stands_in(
    tmp_path, capture
):
    cap = MAX_LOCKFILE_MEMBER_BYTES
    members = _members(zeros(ROOT_NAME, cap + 1), vendored=False)

    written, out = _harvest(tmp_path, members)

    assert written == ["go.sum", "package-lock.json"]
    assert not (out / "Cargo.lock").exists()
    _assert_others(out)
    assert_ash_warning_naming(
        capture, f"member '{ROOT_NAME}' is larger than {cap} bytes"
    )
    assert not [r for r in ash_warnings(capture) if "in place of" in r.getMessage()]


def test_a_link_with_a_name_that_is_not_utf8_is_named_with_the_byte_escaped(
    tmp_path, capture
):
    odd = "pkg-1.0.0/x" + chr(0xDCFF) + "/Cargo.lock"
    members = _members(before=[symlink(odd, "Cargo.lock")])
    archive = write_sdist(tmp_path / "pkg-1.0.0.tar.gz", members)
    with tarfile.open(archive) as handle:
        assert odd in handle.getnames()
    out = tmp_path / "out"

    written = harvest_lockfiles_from_sdist(archive, WANTED, out)

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == ROOT
    assert_ash_warning_naming(
        capture,
        "member 'pkg-1.0.0/x" + chr(92) + "udcff/Cargo.lock' is not read: it is a link",
    )


def test_a_second_copy_at_the_same_path_is_named_and_the_first_is_kept(
    tmp_path, capture
):
    members = _members()
    members.insert(2, regular(ROOT_NAME, b"# second copy\nversion = 3\n"))

    written, out = _harvest(tmp_path, members)

    assert written == WANTED
    assert (out / "Cargo.lock").read_bytes() == ROOT
    _assert_others(out)
    assert_ash_warning_naming(
        capture,
        f"member '{ROOT_NAME}' appears more than once; later copies are not read",
    )


def test_an_archive_cut_in_half_is_refused_whole(tmp_path):
    data = sdist_bytes(_members())
    archive = tmp_path / "pkg-1.0.0.tar.gz"
    archive.write_bytes(data[: len(data) // 2])
    out = tmp_path / "out"

    with pytest.raises((EOFError, tarfile.TarError, OSError)):
        harvest_lockfiles_from_sdist(archive, WANTED, out)

    assert not out.exists() or list(out.iterdir()) == []
