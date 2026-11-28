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
"""

import json
import tomllib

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
SUBJECT = "sdist pkg-1.0.0.tar.gz"
NPM_NAME = "pkg-1.0.0/package-lock.json"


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
