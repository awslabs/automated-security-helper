"""Every copy of a lockfile at one path in an sdist is read, and its packages kept.

An archive can ship one lockfile at one path more than once. The harvest reads
every copy it can, within a bound, and keeps the packages of all of them. The first
copy is the lockfile; the Cargo.lock tables and the go.sum lines that a later copy
adds are appended to it, and the package-lock.json keys it adds are added. Where a
later copy gives a package-lock.json key another record, the lockfile keeps the
first copy's record and the other record is written beside it as an overflow
lockfile, at its own key, so no record is dropped. Each later copy is named, and so
is each key given more than one record.

A number JSON cannot hold (``1e999``, which every parser reads as infinity) cannot
be written back. A merge that would write one is not made: the first copy stays as
it is, so a strict parser still reads it, and each later copy is harvested whole
beside it.

A copy that cannot be read is harvested whole beside the lockfile, and a merge that
fails with a ``ValueError`` or a ``RecursionError`` leaves its own copies whole:
no other lockfile of the archive is lost for it. A Cargo.lock copy with an integer
of more than 4300 digits is such a copy: ``tomllib`` refuses it with a plain
``ValueError``, which is not a ``TOMLDecodeError``.
"""

import errno
import json
import tarfile
import tomllib
import zlib

import pytest

from automated_security_helper.utils import sdist_harvest
from automated_security_helper.utils.sdist_harvest import (
    LOGGED_WARNING_LIMIT,
    harvest_lockfiles_from_sdist,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_not_echoed,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import regular, write_sdist

pytestmark = pytest.mark.unit

WANTED = ["Cargo.lock", "go.sum", "package-lock.json"]
CARGO_BOTH = (
    b"version = 3\n\n"
    b'[[package]]\nname = "left-pad"\nversion = "1.3.0"\n\n'
    b'[[package]]\nname = "once"\nversion = "1.4.0"\n'
)
CARGO_ONE = b'version = 3\n\n[[package]]\nname = "left-pad"\nversion = "1.3.0"\n'
CARGO_OTHER = b'version = 3\n\n[[package]]\nname = "left-pad"\nversion = "1.1.3"\n'
GO_BOTH = b"example.test/a v1.0.0 h1:aaa=\nexample.test/b v1.0.0 h1:bbb=\n"
GO_ONE = b"example.test/a v1.0.0 h1:aaa=\n"
GO_OTHER = b"example.test/a v1.1.0 h1:ccc=\n"
ROOT_ENTRY = {"name": "pkg", "version": "1.0.0"}
LEFT_PAD = "node_modules/left-pad"
ONCE = "node_modules/once"
NPM_BOTH = {
    "lockfileVersion": 3,
    "packages": {
        "": ROOT_ENTRY,
        LEFT_PAD: {"version": "1.3.0"},
        ONCE: {"version": "1.4.0"},
    },
}
NPM_ONE = {
    "lockfileVersion": 3,
    "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.3.0"}},
}
NPM_OTHER = {
    "lockfileVersion": 3,
    "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.1.3"}},
}
NPM_THIRD = {
    "lockfileVersion": 3,
    "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.2.0"}},
}
#: Copies with a ``"@number"`` value, which ``_npm_holding`` replaces by a raw number.
NPM_HOLDING_FIRST = {
    "lockfileVersion": 3,
    "packages": {
        "": ROOT_ENTRY,
        LEFT_PAD: {"version": "1.3.0", "weight": "@number"},
    },
}
NPM_ADDING_ONCE = {
    "lockfileVersion": 3,
    "packages": {"": ROOT_ENTRY, ONCE: {"version": "1.4.0"}},
}
NPM_ADDING_ONCE_HOLDING = {
    "lockfileVersion": 3,
    "packages": {"": ROOT_ENTRY, ONCE: {"version": "1.4.0", "weight": "@number"}},
}
NPM_OTHER_HOLDING = {
    "lockfileVersion": 3,
    "packages": {
        "": ROOT_ENTRY,
        LEFT_PAD: {"version": "1.1.3", "weight": "@number"},
    },
}
#: What the harvest writes for CARGO_BOTH and CARGO_OTHER: the first copy's text, then
#: the package only the other copy holds.
MERGED_CARGO = CARGO_BOTH + b'\n[[package]]\nname = "left-pad"\nversion = "1.1.3"\n'
#: A decimal integer one digit past the 4300 that CPython turns into a string by
#: default. ``tomllib`` refuses it with a plain ``ValueError``, which is not a
#: ``TOMLDecodeError``. It is built here, so that no file of this size is kept.
BIG_INTEGER = "1" * 4301
#: Two Cargo.lock copies for the rows that hold it. Each starts with a comment that
#: carries the canary, so a message that quotes the head of a copy shows it.
CARGO_PLAIN = b"# " + CANARY.encode() + b"\n" + CARGO_BOTH
#: A copy that is TOML but for one package field, which holds BIG_INTEGER.
CARGO_BIG = b"".join(
    [
        b"# " + CANARY.encode() + b"\n",
        b'version = 3\n\n[[package]]\nname = "left-pad"\nversion = "1.1.3"\n',
        b"weight = " + BIG_INTEGER.encode() + b"\n",
    ]
)
#: A Cargo.lock copy for the rows in which one copy's read fails. It starts with a
#: comment that carries the canary and holds a package no other copy holds, so a
#: harvest that read it would show it.
CARGO_UNREAD = b"".join(
    [
        b"# " + CANARY.encode() + b"\n",
        b'version = 3\n\n[[package]]\nname = "unread"\nversion = "9.9.9"\n',
    ]
)
#: The go.sum copy for the same rows: one line that no other copy holds, with the
#: canary in it.
GO_UNREAD = f"example.test/unread v9.9.9 h1:{CANARY}=\n".encode()
SUBJECT = "sdist pkg-1.0.0.tar.gz"
NPM_NAME = "pkg-1.0.0/package-lock.json"
CARGO_NAME = "pkg-1.0.0/Cargo.lock"
GO_NAME = "pkg-1.0.0/go.sum"


def _npm(document, indent=2):
    """A package-lock.json copy: the document as npm writes it, then a newline."""
    return (json.dumps(document, indent=indent) + "\n").encode()


def _written_as_json(document):
    """The bytes the harvest writes for a re-written or overflow lockfile."""
    return (json.dumps(document, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def _npm_holding(token, document):
    """A package-lock.json copy in which every ``"@number"`` value is the raw *token*.

    ``json.dumps`` cannot write ``1e999``, so the copy is dumped with a placeholder
    string and the token is put in its place.
    """
    return _npm(document).replace(b'"@number"', token)


def _strict(data):
    """*data* as a strict parser reads it: ``NaN`` and ``Infinity`` are refused."""

    def refuse(name):
        raise ValueError(f"{name} is not a JSON number")

    return json.loads(data, parse_constant=refuse)


def _harvest(tmp_path, basename, *copies):
    """Harvest an sdist that ships *basename* at one path once for each of *copies*."""
    members = [regular(f"pkg-1.0.0/{basename}", data) for data in copies]
    archive = write_sdist(tmp_path / "pkg-1.0.0.tar.gz", members)
    out = tmp_path / "out"
    written = harvest_lockfiles_from_sdist(archive, WANTED, out)
    return written, out


def _messages(capture):
    return [record.getMessage() for record in ash_warnings(capture)]


def _duplicates(capture):
    """The lines that name a later copy at the harvested path."""
    return [text for text in _messages(capture) if "appears more than once" in text]


def _collisions(capture):
    """The lines that name a key given more than one record."""
    return [text for text in _messages(capture) if "gives key" in text]


def _wholes(capture):
    """The lines that name a copy harvested whole, as an overflow lockfile."""
    return [text for text in _messages(capture) if "is harvested whole in" in text]


def _harvest_members(tmp_path, members):
    """Harvest an sdist that ships *members*, a list of (name, data) pairs."""
    archive = write_sdist(
        tmp_path / "pkg-1.0.0.tar.gz", [regular(name, data) for name, data in members]
    )
    out = tmp_path / "out"
    written = harvest_lockfiles_from_sdist(archive, WANTED, out)
    return written, out


def test_a_cargo_lock_whose_last_copy_is_a_subset_keeps_every_package(
    tmp_path, capture
):
    written, out = _harvest(tmp_path, "Cargo.lock", CARGO_BOTH, CARGO_ONE)

    assert written == ["Cargo.lock"]
    assert (out / "Cargo.lock").read_bytes() == CARGO_BOTH
    assert len(_duplicates(capture)) == 1


def test_a_go_sum_whose_last_copy_is_a_subset_keeps_every_line(tmp_path, capture):
    written, out = _harvest(tmp_path, "go.sum", GO_BOTH, GO_ONE)

    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_BOTH
    assert len(_duplicates(capture)) == 1


def test_a_package_lock_whose_last_copy_is_a_subset_keeps_every_key(tmp_path, capture):
    written, out = _harvest(
        tmp_path, "package-lock.json", _npm(NPM_BOTH), _npm(NPM_ONE)
    )

    assert written == ["package-lock.json"]
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    assert not (out / "overflow-1").exists()
    assert len(_duplicates(capture)) == 1
    assert not _collisions(capture)


def test_cargo_lock_copies_that_disagree_keep_every_package(tmp_path, capture):
    written, out = _harvest(tmp_path, "Cargo.lock", CARGO_BOTH, CARGO_OTHER)

    assert written == ["Cargo.lock"]
    merged = (out / "Cargo.lock").read_bytes()
    assert (
        merged == CARGO_BOTH + b'\n[[package]]\nname = "left-pad"\nversion = "1.1.3"\n'
    )
    packages = tomllib.loads(merged.decode())["package"]
    assert [(unit["name"], unit["version"]) for unit in packages] == [
        ("left-pad", "1.3.0"),
        ("once", "1.4.0"),
        ("left-pad", "1.1.3"),
    ]
    assert len(_duplicates(capture)) == 1


def test_go_sum_copies_that_disagree_keep_every_line(tmp_path, capture):
    written, out = _harvest(tmp_path, "go.sum", GO_BOTH, GO_OTHER)

    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_BOTH + GO_OTHER
    assert len(_duplicates(capture)) == 1


def test_a_package_lock_key_with_two_records_keeps_the_first_and_overflows_the_other(
    tmp_path, capture
):
    written, out = _harvest(
        tmp_path, "package-lock.json", _npm(NPM_BOTH), _npm(NPM_OTHER)
    )

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    lockfile = json.loads((out / "package-lock.json").read_bytes())
    assert lockfile["packages"][LEFT_PAD] == {"version": "1.3.0"}
    assert lockfile["packages"][ONCE] == {"version": "1.4.0"}
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    overflow = {
        "lockfileVersion": 3,
        "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.1.3"}},
    }
    overflow_bytes = (out / "overflow-1" / "package-lock.json").read_bytes()
    assert json.loads(overflow_bytes) == overflow
    assert overflow_bytes == _written_as_json(overflow)
    assert len(_duplicates(capture)) == 1
    assert _collisions(capture) == [
        (
            f"{SUBJECT}: member '{NPM_NAME}' gives key '{LEFT_PAD}' of packages more "
            "than one record: copy 1's is in package-lock.json, copy 2's in "
            "overflow-1/package-lock.json"
        )
    ]


def test_two_later_records_at_one_key_each_get_an_overflow_lockfile(tmp_path, capture):
    written, out = _harvest(
        tmp_path,
        "package-lock.json",
        _npm(NPM_BOTH),
        _npm(NPM_OTHER),
        _npm(NPM_THIRD),
    )

    assert written == [
        "overflow-1/package-lock.json",
        "overflow-2/package-lock.json",
        "package-lock.json",
    ]
    first = json.loads((out / "overflow-1" / "package-lock.json").read_bytes())
    second = json.loads((out / "overflow-2" / "package-lock.json").read_bytes())
    assert first["packages"][LEFT_PAD] == {"version": "1.1.3"}
    assert second["packages"][LEFT_PAD] == {"version": "1.2.0"}
    assert len(_duplicates(capture)) == 2
    (collision,) = _collisions(capture)
    assert collision.endswith(
        ", copy 2's in overflow-1/package-lock.json, "
        "copy 3's in overflow-2/package-lock.json"
    )


def test_an_equal_later_record_is_not_written_twice(tmp_path, capture):
    written, out = _harvest(
        tmp_path,
        "package-lock.json",
        _npm(NPM_BOTH),
        _npm(NPM_OTHER),
        _npm(NPM_OTHER, indent=4),
    )

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    assert not (out / "overflow-2").exists()
    (collision,) = _collisions(capture)
    assert collision.endswith(
        ", copy 2's in overflow-1/package-lock.json, "
        "copy 3's in overflow-1/package-lock.json"
    )


def test_a_later_copy_adds_its_new_keys_to_the_lockfile(tmp_path, capture):
    written, out = _harvest(
        tmp_path,
        "package-lock.json",
        _npm(NPM_ONE),
        _npm(
            {
                "lockfileVersion": 3,
                "packages": {"": ROOT_ENTRY, ONCE: {"version": "1.4.0"}},
            }
        ),
    )

    assert written == ["package-lock.json"]
    merged = {
        "lockfileVersion": 3,
        "packages": {
            "": ROOT_ENTRY,
            LEFT_PAD: {"version": "1.3.0"},
            ONCE: {"version": "1.4.0"},
        },
    }
    lockfile = (out / "package-lock.json").read_bytes()
    assert json.loads(lockfile) == merged
    assert lockfile == _written_as_json(merged)
    assert not (out / "overflow-1").exists()
    assert len(_duplicates(capture)) == 1
    assert not _collisions(capture)


def test_a_colliding_key_is_shown_escaped_and_no_record_is_echoed(tmp_path, capture):
    key = "node_modules/a\nb"
    first = {
        "lockfileVersion": 3,
        "packages": {"": ROOT_ENTRY, key: {"version": "1.0.0"}},
    }
    second = {
        "lockfileVersion": 3,
        "packages": {"": ROOT_ENTRY, key: {"version": CANARY}},
    }

    _, out = _harvest(tmp_path, "package-lock.json", _npm(first), _npm(second))

    assert_ash_warning_naming(capture, "key 'node_modules/a" + chr(92) + "x0ab'")
    assert_not_echoed(ash_messages(capture))
    overflow = json.loads((out / "overflow-1" / "package-lock.json").read_bytes())
    assert overflow["packages"][key] == {"version": CANARY}


def test_copies_past_the_copy_bound_are_named_and_the_last_is_read(tmp_path, capture):
    limit = sdist_harvest.MAX_LOCKFILE_COPIES
    copies = [
        f"example.test/m{number} v1.0.0 h1:x=\n".encode()
        for number in range(1, limit + 3)
    ]

    written, out = _harvest(tmp_path, "go.sum", *copies)

    assert written == ["go.sum"]
    kept = [*copies[: limit - 1], copies[-1]]
    assert (out / "go.sum").read_bytes() == b"".join(kept)
    assert len(_duplicates(capture)) == len(copies) - 1
    over = [text for text in _messages(capture) if "is not read: the copies" in text]
    assert len(over) == 2
    assert all(f"already reach {limit} copies or" in text for text in over)
    assert all("member 'pkg-1.0.0/go.sum'" in text for text in over)


def test_copies_past_the_byte_bound_are_named_and_the_last_is_read(
    tmp_path, capture, monkeypatch
):
    copies = [
        f"example.test/m{number} v1.0.0 h1:x=\n".encode() for number in range(1, 7)
    ]
    bound = 3 * len(copies[0])
    monkeypatch.setattr(sdist_harvest, "MAX_LOCKFILE_COPIES_BYTES", bound)

    written, out = _harvest(tmp_path, "go.sum", *copies)

    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == copies[0] + copies[1] + copies[5]
    over = [text for text in _messages(capture) if "is not read: the copies" in text]
    assert len(over) == 3
    assert all(f"copies or {bound} bytes" in text for text in over)


def test_colliding_keys_past_the_limit_are_counted(tmp_path, capture):
    extra = 3
    keys = [f"node_modules/k{number}" for number in range(LOGGED_WARNING_LIMIT + extra)]
    first = {
        "lockfileVersion": 3,
        "packages": {"": ROOT_ENTRY, **{key: {"version": "1.0.0"} for key in keys}},
    }
    second = {
        "lockfileVersion": 3,
        "packages": {"": ROOT_ENTRY, **{key: {"version": "2.0.0"} for key in keys}},
    }

    written, out = _harvest(tmp_path, "package-lock.json", _npm(first), _npm(second))

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    overflow = json.loads((out / "overflow-1" / "package-lock.json").read_bytes())
    assert set(overflow["packages"]) == {"", *keys}
    assert len(_collisions(capture)) == LOGGED_WARNING_LIMIT
    assert_ash_warning_naming(
        capture,
        SUBJECT,
        f"{extra} more lock keys given more than one record were counted but not "
        "logged one by one",
    )


def test_a_later_copy_of_another_lockfile_version_is_harvested_whole(tmp_path, capture):
    version_one = (
        b'{"lockfileVersion": 1, "dependencies": {"left-pad": {"version": "1.1.3"}}}\n'
    )

    written, out = _harvest(tmp_path, "package-lock.json", _npm(NPM_BOTH), version_one)

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    assert (out / "overflow-1" / "package-lock.json").read_bytes() == version_one
    (whole,) = _wholes(capture)
    assert whole.endswith(
        "is harvested whole in overflow-1/package-lock.json: "
        "its lockfileVersion is not copy 1's"
    )


def test_a_later_package_lock_that_is_not_json_is_harvested_whole(tmp_path, capture):
    written, out = _harvest(
        tmp_path, "package-lock.json", _npm(NPM_BOTH), b"not json\n"
    )

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    assert (out / "overflow-1" / "package-lock.json").read_bytes() == b"not json\n"
    (whole,) = _wholes(capture)
    assert whole.endswith(
        "is harvested whole in overflow-1/package-lock.json: "
        "it is not a package-lock.json the harvest can read (JSONDecodeError)"
    )


def test_a_first_cargo_lock_that_is_not_toml_keeps_the_later_copy_beside_it(
    tmp_path, capture
):
    written, out = _harvest(tmp_path, "Cargo.lock", b"not toml [\n", CARGO_ONE)

    assert written == ["Cargo.lock", "overflow-1/Cargo.lock"]
    assert (out / "Cargo.lock").read_bytes() == b"not toml [\n"
    assert (out / "overflow-1" / "Cargo.lock").read_bytes() == CARGO_ONE
    (whole,) = _wholes(capture)
    assert whole.endswith(
        "copy 2 is harvested whole in overflow-1/Cargo.lock: "
        "copy 1 is not a Cargo.lock the harvest can read (TOMLDecodeError)"
    )


def test_cargo_packages_that_do_not_read_back_are_harvested_whole(tmp_path, capture):
    static_array = b'version = 3\npackage = [{ name = "a", version = "1.0.0" }]\n'

    written, out = _harvest(tmp_path, "Cargo.lock", static_array, CARGO_ONE)

    assert written == ["Cargo.lock", "overflow-1/Cargo.lock"]
    assert (out / "Cargo.lock").read_bytes() == static_array
    assert (out / "overflow-1" / "Cargo.lock").read_bytes() == CARGO_ONE
    (whole,) = _wholes(capture)
    assert whole.endswith(
        "is harvested whole in overflow-1/Cargo.lock: its packages could not be "
        "merged into one Cargo.lock that reads back the same"
    )


def _assert_the_first_copy_is_kept_and_the_later_one_is_whole(
    tmp_path, capture, first, later, why
):
    """The lockfile is the first copy as it is, which a strict parser reads and which
    holds every key the copy has, and the later copy is harvested whole beside it."""
    written, out = _harvest(tmp_path, "package-lock.json", first, later)

    assert written == ["overflow-1/package-lock.json", "package-lock.json"]
    lockfile = (out / "package-lock.json").read_bytes()
    assert lockfile == first
    assert set(_strict(lockfile)["packages"]) >= set(_strict(first)["packages"])
    assert (out / "overflow-1" / "package-lock.json").read_bytes() == later
    (whole,) = _wholes(capture)
    assert whole.endswith(
        f"copy 2 is harvested whole in overflow-1/package-lock.json: {why}"
    )
    assert len(_duplicates(capture)) == 1
    assert not _collisions(capture)


@pytest.mark.parametrize(
    ("first", "later"),
    [
        pytest.param(
            _npm_holding(b"1e999", NPM_HOLDING_FIRST),
            _npm(NPM_ADDING_ONCE),
            id="in-the-first-copy",
        ),
        pytest.param(
            _npm(NPM_ONE),
            _npm_holding(b"1e999", NPM_ADDING_ONCE_HOLDING),
            id="in-a-key-a-later-copy-adds",
        ),
        pytest.param(
            _npm(NPM_ONE),
            _npm_holding(b"-1e999", NPM_ADDING_ONCE_HOLDING),
            id="negative-in-a-key-a-later-copy-adds",
        ),
        pytest.param(
            _npm(NPM_ONE),
            _npm_holding(b"1e999", NPM_OTHER_HOLDING),
            id="in-a-second-record-of-a-key",
        ),
    ],
)
def test_a_number_json_cannot_hold_is_never_written_into_the_lockfile(
    tmp_path, capture, first, later
):
    _assert_the_first_copy_is_kept_and_the_later_one_is_whole(
        tmp_path,
        capture,
        first,
        later,
        "the copies of package-lock.json at that path could not be merged "
        "(a number JSON cannot hold)",
    )


@pytest.mark.parametrize(
    "literal",
    [b"NaN", b"Infinity", b"-Infinity"],
    ids=["nan", "infinity", "negative-infinity"],
)
def test_a_later_copy_with_nan_or_infinity_written_out_is_harvested_whole(
    tmp_path, capture, literal
):
    _assert_the_first_copy_is_kept_and_the_later_one_is_whole(
        tmp_path,
        capture,
        _npm(NPM_ONE),
        _npm_holding(literal, NPM_ADDING_ONCE_HOLDING),
        "it is not a package-lock.json the harvest can read (ValueError)",
    )


def test_tomllib_refuses_the_huge_integer_with_a_plain_value_error():
    """The control for the rows below: the parser refuses the integer, and the error is
    a ValueError that is not a TOMLDecodeError. Where CPython sets no limit on the
    digits of an integer, the rows below fail, and this one says why."""
    with pytest.raises(ValueError) as refused:
        tomllib.loads(f"weight = {BIG_INTEGER}\n")

    assert not isinstance(refused.value, tomllib.TOMLDecodeError)


def _assert_the_refused_copy_is_whole_and_the_other_lockfiles_are_written(
    tmp_path, capture, first, later, why
):
    """Cargo.lock ships twice and ``tomllib`` refuses one copy.

    The lockfile is the first copy as it is, the later copy is harvested whole beside
    it, and the go.sum and the package-lock.json, one path each, are written as they
    are. One line names the later copy, and it holds no byte of either copy.
    """
    written, out = _harvest_members(
        tmp_path,
        [
            (CARGO_NAME, first),
            (CARGO_NAME, later),
            (GO_NAME, GO_BOTH),
            (NPM_NAME, _npm(NPM_BOTH)),
        ],
    )

    assert written == [
        "Cargo.lock",
        "go.sum",
        "overflow-1/Cargo.lock",
        "package-lock.json",
    ]
    assert (out / "Cargo.lock").read_bytes() == first
    assert (out / "overflow-1" / "Cargo.lock").read_bytes() == later
    assert (out / "go.sum").read_bytes() == GO_BOTH
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    assert _wholes(capture) == [
        (
            f"{SUBJECT}: member '{CARGO_NAME}' copy 2 is harvested whole in "
            f"overflow-1/Cargo.lock: {why}"
        )
    ]
    assert len(_duplicates(capture)) == 1
    texts = ash_messages(capture)
    assert_not_echoed(texts, CANARY)
    assert_not_echoed(texts, BIG_INTEGER[:40])


def test_a_later_cargo_lock_copy_with_a_huge_integer_is_harvested_whole(
    tmp_path, capture
):
    _assert_the_refused_copy_is_whole_and_the_other_lockfiles_are_written(
        tmp_path,
        capture,
        CARGO_PLAIN,
        CARGO_BIG,
        "it is not a Cargo.lock the harvest can read (ValueError)",
    )


def test_a_first_cargo_lock_copy_with_a_huge_integer_keeps_the_later_copy_beside_it(
    tmp_path, capture
):
    _assert_the_refused_copy_is_whole_and_the_other_lockfiles_are_written(
        tmp_path,
        capture,
        CARGO_BIG,
        CARGO_PLAIN,
        "copy 1 is not a Cargo.lock the harvest can read (ValueError)",
    )


@pytest.mark.parametrize(
    ("helper", "basename", "expected"),
    [
        pytest.param(
            "_merged_cargo_lock",
            "Cargo.lock",
            {
                "Cargo.lock": CARGO_BOTH,
                "go.sum": GO_BOTH + GO_OTHER,
                "overflow-1/Cargo.lock": CARGO_OTHER,
                "package-lock.json": _npm(NPM_BOTH),
            },
            id="cargo-lock",
        ),
        pytest.param(
            "_merged_go_sum",
            "go.sum",
            {
                "Cargo.lock": MERGED_CARGO,
                "go.sum": GO_BOTH,
                "overflow-1/go.sum": GO_OTHER,
                "package-lock.json": _npm(NPM_BOTH),
            },
            id="go-sum",
        ),
    ],
)
def test_a_value_error_in_one_merge_keeps_its_copies_whole_and_the_rest_merged(
    tmp_path, capture, monkeypatch, helper, basename, expected
):
    """A ValueError from one basename's merge leaves that basename unmerged and nothing
    else: its first copy is the lockfile, its later copy is harvested whole beside it,
    and every other basename is merged as it would have been. The error's text is not
    echoed."""

    def refuse(*_args, **_kwargs):
        raise ValueError(CANARY)

    monkeypatch.setattr(sdist_harvest, helper, refuse)

    written, out = _harvest_members(
        tmp_path,
        [
            (CARGO_NAME, CARGO_BOTH),
            (CARGO_NAME, CARGO_OTHER),
            (GO_NAME, GO_BOTH),
            (GO_NAME, GO_OTHER),
            (NPM_NAME, _npm(NPM_ONE)),
            (NPM_NAME, _npm(NPM_ADDING_ONCE)),
        ],
    )

    assert written == sorted(expected)
    for name, data in expected.items():
        assert (out / name).read_bytes() == data
    assert _wholes(capture) == [
        (
            f"{SUBJECT}: member 'pkg-1.0.0/{basename}' copy 2 is harvested whole in "
            f"overflow-1/{basename}: the copies of {basename} at that path could not "
            "be merged (ValueError)"
        )
    ]
    assert len(_duplicates(capture)) == 3
    assert not _collisions(capture)
    assert_not_echoed(ash_messages(capture), CANARY)


def _fail_the_read_of_copy(monkeypatch, name, number, error):
    """Make the read of one copy of the member *name* raise *error*, and no other read.

    The copy is the *number*-th member of that name in the archive, counted from 1.
    It is found by its place in the archive, never by its bytes. Every other member
    is read by the real ``extractfile``. Returns the numbers of the copies whose read
    raised, so a row can check that it fired.
    """
    real_extractfile = tarfile.TarFile.extractfile
    raised = []

    def read_and_fail(*_args, **_kwargs):
        raised.append(number)
        raise error

    def extractfile_and_fail(self, member):
        handle = real_extractfile(self, member)
        named = [found for found in self.getmembers() if found.name == name]
        failing = named[number - 1] if number <= len(named) else None
        if handle is not None and member is failing:
            handle.read = read_and_fail
        return handle

    monkeypatch.setattr(tarfile.TarFile, "extractfile", extractfile_and_fail)
    return raised


def _failed_reads(capture):
    """The lines that name a copy dropped because its read raised."""
    return [
        text
        for text in _messages(capture)
        if "is not harvested: reading it raised" in text
    ]


def _assert_the_failed_copy_is_named(capture, name, number, error_type):
    """One line names the copy whose read raised: its member, its number and the
    error's type. No message holds the canary, which is in the copy's bytes and in
    the error's text."""
    assert _failed_reads(capture) == [
        (
            f"{SUBJECT}: member '{name}' copy {number} is not harvested: "
            f"reading it raised {error_type}"
        )
    ]
    assert_not_echoed(ash_messages(capture))


def test_a_middle_copy_whose_read_fails_is_dropped_and_the_others_are_merged(
    tmp_path, capture, monkeypatch
):
    """The second of three go.sum copies cannot be read: it is dropped and named,
    and the first and the third are merged."""
    error = tarfile.ReadError(f"unexpected end of data {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, GO_NAME, 2, error)

    written, out = _harvest(tmp_path, "go.sum", GO_ONE, GO_UNREAD, GO_OTHER)

    assert raised == [2]
    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_ONE + GO_OTHER
    _assert_the_failed_copy_is_named(capture, GO_NAME, 2, "tarfile.ReadError")


def test_a_last_copy_whose_read_fails_is_dropped_and_the_others_are_merged(
    tmp_path, capture, monkeypatch
):
    """The read of the third of three Cargo.lock copies fails with an OSError: the
    copy is dropped and named, and the first and the second are merged."""
    error = OSError(errno.EIO, f"Input/output error {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, CARGO_NAME, 3, error)
    copies = [CARGO_BOTH, CARGO_OTHER, CARGO_UNREAD]

    written, out = _harvest(tmp_path, "Cargo.lock", *copies)

    assert raised == [3]
    assert written == ["Cargo.lock"]
    assert (out / "Cargo.lock").read_bytes() == MERGED_CARGO
    _assert_the_failed_copy_is_named(capture, CARGO_NAME, 3, "OSError")


def test_a_first_copy_whose_read_fails_is_dropped_and_the_others_are_merged(
    tmp_path, capture, monkeypatch
):
    """The first of three Cargo.lock copies cannot be read: it is dropped and named,
    and the second is the lockfile, with the third's package merged into it."""
    error = tarfile.ReadError(f"unexpected end of data {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, CARGO_NAME, 1, error)
    copies = [CARGO_UNREAD, CARGO_BOTH, CARGO_OTHER]

    written, out = _harvest(tmp_path, "Cargo.lock", *copies)

    assert raised == [1]
    assert written == ["Cargo.lock"]
    assert (out / "Cargo.lock").read_bytes() == MERGED_CARGO
    _assert_the_failed_copy_is_named(capture, CARGO_NAME, 1, "tarfile.ReadError")


def test_a_copy_whose_read_fails_leaves_the_other_lockfiles_harvested(
    tmp_path, capture, monkeypatch
):
    """The second of two Cargo.lock copies cannot be read, beside a package-lock.json
    that reads cleanly: the copy is dropped and named, and both lockfiles are
    harvested."""
    error = tarfile.ReadError(f"unexpected end of data {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, CARGO_NAME, 2, error)

    written, out = _harvest_members(
        tmp_path,
        [
            (CARGO_NAME, CARGO_BOTH),
            (CARGO_NAME, CARGO_UNREAD),
            (NPM_NAME, _npm(NPM_BOTH)),
        ],
    )

    assert raised == [2]
    assert written == ["Cargo.lock", "package-lock.json"]
    assert (out / "Cargo.lock").read_bytes() == CARGO_BOTH
    assert (out / "package-lock.json").read_bytes() == _npm(NPM_BOTH)
    _assert_the_failed_copy_is_named(capture, CARGO_NAME, 2, "tarfile.ReadError")


def test_an_error_that_is_not_a_read_error_still_leaves_the_harvest(
    tmp_path, capture, monkeypatch
):
    """A copy whose read raises neither ``tarfile.ReadError`` nor ``OSError`` is not
    dropped: the error leaves the harvest, and no line says a copy was dropped."""
    raised = _fail_the_read_of_copy(monkeypatch, GO_NAME, 2, RuntimeError(CANARY))

    with pytest.raises(RuntimeError):
        _harvest(tmp_path, "go.sum", GO_ONE, GO_OTHER)

    assert raised == [2]
    assert _failed_reads(capture) == []


def test_a_middle_copy_whose_read_raises_eof_error_is_dropped_and_the_others_merged(
    tmp_path, capture, monkeypatch
):
    """The read of the second of three go.sum copies meets a compressed stream cut
    before its end: the copy is dropped and named, and the first and the third are
    merged."""
    error = EOFError(f"Compressed file ended before the end of the stream {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, GO_NAME, 2, error)

    written, out = _harvest(tmp_path, "go.sum", GO_ONE, GO_UNREAD, GO_OTHER)

    assert raised == [2]
    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_ONE + GO_OTHER
    _assert_the_failed_copy_is_named(capture, GO_NAME, 2, "EOFError")


def test_a_middle_copy_whose_read_raises_zlib_error_is_dropped_and_the_others_merged(
    tmp_path, capture, monkeypatch
):
    """The read of the second of three go.sum copies meets corrupt deflate data: the
    copy is dropped and named, and the first and the third are merged."""
    error = zlib.error(f"Error -3 while decompressing data {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, GO_NAME, 2, error)

    written, out = _harvest(tmp_path, "go.sum", GO_ONE, GO_UNREAD, GO_OTHER)

    assert raised == [2]
    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_ONE + GO_OTHER
    _assert_the_failed_copy_is_named(capture, GO_NAME, 2, "zlib.error")


def test_a_middle_copy_whose_read_raises_lzma_error_is_dropped_and_the_others_merged(
    tmp_path, capture, monkeypatch
):
    """The read of the second of three go.sum copies meets corrupt xz data: the copy
    is dropped and named, and the first and the third are merged."""
    lzma = pytest.importorskip("lzma")
    error = lzma.LZMAError(f"Corrupt input data {CANARY}")
    raised = _fail_the_read_of_copy(monkeypatch, GO_NAME, 2, error)

    written, out = _harvest(tmp_path, "go.sum", GO_ONE, GO_UNREAD, GO_OTHER)

    assert raised == [2]
    assert written == ["go.sum"]
    assert (out / "go.sum").read_bytes() == GO_ONE + GO_OTHER
    _assert_the_failed_copy_is_named(capture, GO_NAME, 2, "_lzma.LZMAError")
