"""Cached harvests that a different version of the harvest wrote.

A cache entry keeps the lockfiles of one pinned sdist beside an index. The index
names the format of the harvest that wrote it and the lockfile names that harvest
looked for. An entry that verifies is current when it names this format and every
name the run asks for. Any other entry that verifies is stale: an online run
fetches the sdist again and replaces it, and a run that is offline, or whose fetch
does not complete, serves it as it was cached and names it in one warning. A stale
entry is never evicted for being stale, and an entry whose files no longer match
their digests is evicted as before. Each converter test asserts the exact URLs
fetched, so a fetch it did not expect fails it.
"""

import json

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.converters import (
    sdist_lock_harvester as harvester_module,
)
from automated_security_helper.utils.sdist_harvest import HARVEST_MANIFEST_NAME
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_not_echoed,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    EVERY_LOCKFILE,
    NO_FIELD,
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    expected_manifest,
    harvest_dir,
    harvester,
    lock_entry,
    manifest_of,
    regular,
    sdist_bytes,
    sdist_for,
    sdist_url,
    sha256_of,
    uv_lock_text,
    warm_cache_entry,
)

pytestmark = pytest.mark.unit

FIRST_COPY = cargo_lock_of("first")
LAST_COPY = cargo_lock_of("last") + b'[[package]]\nname = "more"\nversion = "0.1.0"\n'
#: What the harvest writes for the two copies: the first copy's text, then the
#: package only the last copy holds.
UNION = FIRST_COPY + b'\n[[package]]\nname = "more"\nversion = "0.1.0"\n'
GO_SUM = b"example.test/mod v1.0.0 h1:abc=\n"
#: An sdist that ships its root Cargo.lock twice. The harvest keeps the packages
#: of both copies.
TWICE = sdist_bytes(
    [
        regular("samepkg-1.0.0/Cargo.lock", FIRST_COPY),
        regular("samepkg-1.0.0/Cargo.lock", LAST_COPY),
    ]
)
CARGO_AND_GO = sdist_bytes(
    [
        regular("samepkg-1.0.0/Cargo.lock", cargo_lock_of("CG")),
        regular("samepkg-1.0.0/go.sum", GO_SUM),
    ]
)
CARGO_ONLY = cargo_sdist("samepkg", "1.0.0", "S")
URL = sdist_url("samepkg", "1.0.0")
PIN = sha256_of(TWICE)
EARLIER_VERSION = (
    "was written by an earlier version of the harvest, which can have read "
    "only one copy of a lockfile that appears more than once in the archive"
)
NOT_THE_PIN = (
    "the fetched sdist did not match the lock's sha256 pin; nothing was extracted"
)
#: The words of the stale-entry warning that say the entry's files are used.
USED_AS_CACHED = "is used as it was cached"
#: The words of the warning that names a lockfile copy the harvest does not read.
DUPLICATE_COPY = "appears more than once"
#: The words of the warning a cache entry is evicted with.
EVICTING = "Evicting the sdist-harvest cache entry"
#: Index fields that make an entry stale, each given to ``warm_cache_entry``.
NOT_CURRENT = {
    "no-format": {"index_format": NO_FIELD},
    "older-format": {"index_format": 1},
    "newer-format": {"index_format": 4},
    "last-copy-format": {"index_format": 2},
    "format-as-text": {"index_format": "3"},
    "no-looked-for": {"looked_for": NO_FIELD},
    "looked-for-as-text": {"looked_for": "Cargo.lock"},
    "looked-for-with-a-number": {"looked_for": ["Cargo.lock", 7]},
    "looked-for-empty": {"looked_for": []},
}
CARGO_BOTH = (
    b"version = 3\n\n"
    b'[[package]]\nname = "left-pad"\nversion = "1.3.0"\n\n'
    b'[[package]]\nname = "once"\nversion = "1.4.0"\n'
)
CARGO_ONE = b'version = 3\n\n[[package]]\nname = "left-pad"\nversion = "1.3.0"\n'
GO_BOTH = b"example.test/a v1.0.0 h1:aaa=\nexample.test/b v1.0.0 h1:bbb=\n"
GO_ONE = b"example.test/a v1.0.0 h1:aaa=\n"
ROOT_ENTRY = {"name": "samepkg", "version": "1.0.0"}
LEFT_PAD = "node_modules/left-pad"
ONCE = "node_modules/once"
NPM_BOTH = (
    json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": ROOT_ENTRY,
                LEFT_PAD: {"version": "1.3.0"},
                ONCE: {"version": "1.4.0"},
            },
        },
        indent=2,
    )
    + "\n"
).encode()
NPM_ONE = (
    json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.3.0"}},
        },
        indent=2,
    )
    + "\n"
).encode()
NPM_OTHER = (
    json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.1.3"}},
        },
        indent=2,
    )
    + "\n"
).encode()
#: The overflow lockfile NPM_OTHER's second record at LEFT_PAD is written to.
OVERFLOW = "overflow-1/package-lock.json"
OVERFLOW_BYTES = (
    json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {"": ROOT_ENTRY, LEFT_PAD: {"version": "1.1.3"}},
        },
        indent=2,
        ensure_ascii=True,
    )
    + "\n"
).encode("ascii")
#: An sdist that ships one lockfile twice, by case: the lockfile's name, its two
#: copies, and every file the harvest writes for them, by name and bytes.
TWO_COPIES = {
    "cargo-subset": ("Cargo.lock", (CARGO_BOTH, CARGO_ONE), {"Cargo.lock": CARGO_BOTH}),
    "go-sum-subset": ("go.sum", (GO_BOTH, GO_ONE), {"go.sum": GO_BOTH}),
    "package-lock-subset": (
        "package-lock.json",
        (NPM_BOTH, NPM_ONE),
        {"package-lock.json": NPM_BOTH},
    ),
    "package-lock-two-records": (
        "package-lock.json",
        (NPM_BOTH, NPM_OTHER),
        {"package-lock.json": NPM_BOTH, OVERFLOW: OVERFLOW_BYTES},
    ),
}
#: A decimal integer one digit past the 4300 that CPython turns into a string by
#: default. ``tomllib`` refuses it with a plain ``ValueError``, which is not a
#: ``TOMLDecodeError``. It is built here, so that no file of this size is kept.
BIG_INTEGER = "1" * 4301
#: Two copies of one Cargo.lock. Each starts with a comment that carries the canary,
#: so a message that quotes the head of a copy shows it. The second holds BIG_INTEGER
#: in a package field.
CARGO_PLAIN = b"# " + CANARY.encode() + b"\n" + CARGO_BOTH
CARGO_BIG = b"".join(
    [
        b"# " + CANARY.encode() + b"\n",
        b'version = 3\n\n[[package]]\nname = "left-pad"\nversion = "1.1.3"\n',
        b"weight = " + BIG_INTEGER.encode() + b"\n",
    ]
)


def _build(
    tmp_path, monkeypatch, payload, *, served_bytes=None, offline=False, **claimed
):
    """A converter whose lock pins *payload* for samepkg 1.0.0, and what it is served.

    The sdist is served at URL as *payload*, or as *served_bytes* when a row serves
    other bytes. *claimed* overrides a field of the lock's sdist table.
    """
    served = ServedSdists({URL: payload if served_bytes is None else served_bytes})
    sdist = {**sdist_for("samepkg", "1.0.0", payload), **claimed}
    entry = lock_entry("samepkg", "1.0.0", sdist=sdist)
    lockfiles = {"uv.lock": uv_lock_text([entry])}
    converter = harvester(
        tmp_path, monkeypatch, lockfiles, served=served, offline=offline
    )
    return converter, served


def _earlier_entry(tmp_path, pin, files):
    """The entry an earlier version of the harvest wrote: no format, no looked_for."""
    return warm_cache_entry(
        tmp_path, pin, files, index_format=NO_FIELD, looked_for=NO_FIELD
    )


def _index_of(entry):
    """The index of a cache entry, as the harvest reads it."""
    index = entry.joinpath("cached-lockfiles.json")
    return json.loads(index.read_text(encoding="utf-8"))


def _named(why, cause, pin):
    """The warning for a stale entry that is served as it was cached."""
    return (
        "sdist harvest of samepkg 1.0.0: the cached harvest of its pinned sdist "
        f"(pin {pin[:12]}...) {why}, and {USED_AS_CACHED} because {cause}; "
        "a later online run harvests the sdist again"
    )


def _stale_warnings(capture):
    """The warnings that name a cache entry served as it was cached."""
    texts = [record.getMessage() for record in ash_warnings(capture)]
    return [text for text in texts if "the cached harvest of its pinned sdist" in text]


def _record_text(cause, pin):
    """The record a skip leaves for samepkg 1.0.0, whose lock pins *pin*."""
    return (
        f"ash-sbom-harvest-skipped: {cause}; the SBOM does not cover the embedded "
        f"lockfiles of: samepkg 1.0.0 ({pin[:12]}...)"
    )


def test_an_entry_from_an_earlier_harvest_is_fetched_again_online(
    tmp_path, monkeypatch, capture
):
    entry = _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    converter, served = _build(tmp_path, monkeypatch, TWICE)

    converter.convert()

    assert served.calls == [URL]
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == UNION
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL, TWICE
    )
    assert entry.joinpath("Cargo.lock").read_bytes() == UNION
    index = _index_of(entry)
    assert index["format"] == 3
    assert index["looked_for"] == list(EVERY_LOCKFILE)
    assert index["lockfiles"] == ["Cargo.lock"]
    assert converter.refused_inputs == []
    assert not _stale_warnings(capture)
    # The refresh names the superseded root copy once, and neither serves the entry
    # as it was cached nor evicts it.
    texts = [record.getMessage() for record in ash_warnings(capture)]
    assert len([text for text in texts if DUPLICATE_COPY in text]) == 1
    assert not [text for text in texts if USED_AS_CACHED in text]
    assert not [text for text in texts if EVICTING in text]


def test_an_entry_from_an_earlier_harvest_is_served_offline_and_named(
    tmp_path, monkeypatch, capture
):
    _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    converter, served = _build(tmp_path, monkeypatch, TWICE, offline=True)

    converter.convert()

    assert served.calls == []
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == FIRST_COPY
    assert converter.refused_inputs == []
    assert _stale_warnings(capture) == [
        _named(EARLIER_VERSION, "the run is offline", PIN)
    ]


def test_a_fetch_that_does_not_match_the_pin_leaves_the_earlier_entry_served(
    tmp_path, monkeypatch, capture
):
    entry = _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    tampered = bytes([TWICE[0] ^ 1]) + TWICE[1:]
    converter, served = _build(tmp_path, monkeypatch, TWICE, served_bytes=tampered)

    converter.convert()

    assert served.calls == [URL]
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == FIRST_COPY
    assert converter.refused_inputs == []
    assert _stale_warnings(capture) == [_named(EARLIER_VERSION, NOT_THE_PIN, PIN)]
    assert "format" not in _index_of(entry)


def test_an_entry_written_for_fewer_lockfiles_is_fetched_again_online(
    tmp_path, monkeypatch, capture
):
    pin = sha256_of(CARGO_AND_GO)
    entry = warm_cache_entry(
        tmp_path, pin, {"Cargo.lock": cargo_lock_of("CG")}, looked_for=["Cargo.lock"]
    )
    converter, served = _build(tmp_path, monkeypatch, CARGO_AND_GO)

    converter.convert()

    assert served.calls == [URL]
    both = ["Cargo.lock", "go.sum"]
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert sorted(path.name for path in harvested.iterdir()) == sorted(
        [*both, HARVEST_MANIFEST_NAME]
    )
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL, CARGO_AND_GO, lockfiles=both
    )
    index = _index_of(entry)
    assert index["lockfiles"] == both
    assert index["looked_for"] == list(EVERY_LOCKFILE)
    assert converter.refused_inputs == []
    assert not _stale_warnings(capture)


def test_an_entry_written_for_other_lockfiles_is_not_an_empty_answer_offline(
    tmp_path, monkeypatch, capture
):
    pin = sha256_of(CARGO_ONLY)
    warm_cache_entry(tmp_path, pin, {}, looked_for=["package-lock.json"])
    converter, served = _build(tmp_path, monkeypatch, CARGO_ONLY, offline=True)

    results = converter.convert()

    assert results == []
    assert served.calls == []
    (record,) = converter.refused_inputs
    assert record.reason == _record_text(
        "offline mode is active and the cached harvest of its pinned sdist was "
        "written for fewer lockfiles than this run asks for",
        pin,
    )
    assert "ships no recognized embedded lockfile" not in record.reason
    # Nothing of the entry is used, so the stale-entry warning is not owed. The
    # skip record is logged on its own, at WARNING, with the record's reason.
    texts = [warning.getMessage() for warning in ash_warnings(capture)]
    assert not [text for text in texts if USED_AS_CACHED in text]
    assert f"Skipped converter input 'uv.lock': {record.reason}" in texts


def test_an_entry_the_harvest_wrote_is_current_on_the_next_run(
    tmp_path, monkeypatch, capture
):
    first, served = _build(tmp_path, monkeypatch, TWICE)
    first.convert()
    assert served.calls == [URL]
    second, served_again = _build(tmp_path, monkeypatch, TWICE)

    second.convert()

    assert served_again.calls == []
    harvested = harvest_dir(second, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == UNION
    assert second.refused_inputs == []
    assert not _stale_warnings(capture)


def test_a_stale_entry_whose_bytes_do_not_match_is_still_evicted(
    tmp_path, monkeypatch, capture
):
    entry = _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    entry.joinpath("Cargo.lock").write_bytes(b"not what was cached\n")
    converter, served = _build(tmp_path, monkeypatch, TWICE, offline=True)

    results = converter.convert()

    assert results == []
    assert served.calls == []
    assert not entry.exists()
    assert not harvest_dir(converter, "samepkg", "1.0.0").exists()
    (record,) = converter.refused_inputs
    assert record.reason == _record_text(
        "offline mode is active and the harvest cache holds no entry for its "
        "pinned sdist",
        PIN,
    )
    assert not _stale_warnings(capture)


def test_an_entry_written_for_fewer_lockfiles_is_served_offline_and_named(
    tmp_path, monkeypatch, capture
):
    pin = sha256_of(CARGO_AND_GO)
    warm_cache_entry(
        tmp_path,
        pin,
        {"Cargo.lock": cargo_lock_of("CG")},
        looked_for=["Cargo.lock", CANARY],
    )
    converter, served = _build(tmp_path, monkeypatch, CARGO_AND_GO, offline=True)

    converter.convert()

    assert served.calls == []
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert sorted(path.name for path in harvested.iterdir()) == [
        "Cargo.lock",
        HARVEST_MANIFEST_NAME,
    ]
    assert converter.refused_inputs == []
    assert _stale_warnings(capture) == [
        _named(
            "was written for Cargo.lock and not for go.sum, package-lock.json",
            "the run is offline",
            pin,
        )
    ]
    assert_not_echoed(ash_messages(capture))


def test_a_harvest_that_raises_leaves_the_earlier_entry_served_and_unchanged(
    tmp_path, monkeypatch, capture
):
    entry = _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    before = {path.name: path.read_bytes() for path in entry.iterdir()}

    def raising(*_args, **_kwargs):
        raise RuntimeError(CANARY)

    converter, served = _build(tmp_path, monkeypatch, TWICE)
    monkeypatch.setattr(harvester_module, "harvest_lockfiles_from_sdist", raising)

    converter.convert()

    assert served.calls == [URL]
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == FIRST_COPY
    assert converter.refused_inputs == []
    assert _stale_warnings(capture) == [
        _named(EARLIER_VERSION, "the harvest raised RuntimeError", PIN)
    ]
    assert {path.name: path.read_bytes() for path in entry.iterdir()} == before
    assert_not_echoed(ash_messages(capture))


def test_a_size_claim_over_the_bound_leaves_the_earlier_entry_served(
    tmp_path, monkeypatch, capture
):
    limit_mb = get_default_config().scanners.syft.options.sdist_harvest.max_sdist_mb
    _earlier_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY})
    converter, served = _build(
        tmp_path, monkeypatch, TWICE, size=limit_mb * 1024 * 1024 + 1
    )

    converter.convert()

    assert served.calls == []
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == FIRST_COPY
    assert converter.refused_inputs == []
    assert _stale_warnings(capture) == [
        _named(
            EARLIER_VERSION,
            "its pinned sdist is larger than the configured bound "
            "(scanners.syft.options.sdist_harvest.max_sdist_mb)",
            PIN,
        )
    ]


def test_a_cold_miss_whose_fetch_fails_is_still_a_record_and_names_no_entry(
    tmp_path, monkeypatch, capture
):
    tampered = bytes([TWICE[0] ^ 1]) + TWICE[1:]
    converter, served = _build(tmp_path, monkeypatch, TWICE, served_bytes=tampered)

    results = converter.convert()

    assert results == []
    assert served.calls == [URL]
    (record,) = converter.refused_inputs
    assert record.reason == _record_text(NOT_THE_PIN, PIN)
    assert not _stale_warnings(capture)
    cache = tmp_path.joinpath("xdg-cache")
    assert not list(cache.glob("**/cached-lockfiles.json"))


@pytest.mark.parametrize("kind", sorted(NOT_CURRENT))
def test_an_entry_whose_index_is_not_current_is_fetched_again_online(
    tmp_path, monkeypatch, kind
):
    warm_cache_entry(tmp_path, PIN, {"Cargo.lock": FIRST_COPY}, **NOT_CURRENT[kind])
    converter, served = _build(tmp_path, monkeypatch, TWICE)

    converter.convert()

    assert served.calls == [URL]
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == UNION


def test_an_entry_looked_for_at_least_what_the_run_asks_is_current(
    tmp_path, monkeypatch, capture
):
    warm_cache_entry(
        tmp_path,
        PIN,
        {"Cargo.lock": FIRST_COPY},
        looked_for=[*EVERY_LOCKFILE, "yarn.lock"],
    )
    converter, served = _build(tmp_path, monkeypatch, TWICE)

    converter.convert()

    assert served.calls == []
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    assert harvested.joinpath("Cargo.lock").read_bytes() == FIRST_COPY
    assert converter.refused_inputs == []
    assert not _stale_warnings(capture)


def _two_copies(basename, copies):
    """An sdist of samepkg 1.0.0 that ships *basename* once for each of *copies*."""
    return sdist_bytes([regular(f"samepkg-1.0.0/{basename}", data) for data in copies])


def _entry_of(tmp_path, payload):
    """The cache entry of the sdist *payload*, where the harvest keeps it."""
    return tmp_path.joinpath("xdg-cache", "ash", "sdist-harvest", sha256_of(payload))


def _assert_harvest_holds(converter, payload, files):
    """The harvest directory holds exactly *files* (name to bytes) and its manifest."""
    harvested = harvest_dir(converter, "samepkg", "1.0.0")
    for name, data in files.items():
        assert harvested.joinpath(name).read_bytes() == data
    held = sorted(
        path.relative_to(harvested).as_posix()
        for path in harvested.rglob("*")
        if path.is_file()
    )
    assert held == sorted([*files, HARVEST_MANIFEST_NAME])
    assert manifest_of(converter, "samepkg", "1.0.0") == expected_manifest(
        "samepkg", "1.0.0", URL, payload, lockfiles=sorted(files)
    )
    assert converter.refused_inputs == []


def _assert_entry_holds(entry, files):
    """The cache entry holds *files*, names them in its index and has this format."""
    for name, data in files.items():
        assert entry.joinpath(name).read_bytes() == data
    index = _index_of(entry)
    assert index["format"] == 3
    assert index["lockfiles"] == sorted(files)


@pytest.mark.parametrize("kind", sorted(TWO_COPIES))
def test_a_first_harvest_keeps_the_packages_of_every_copy(
    tmp_path, monkeypatch, capture, kind
):
    basename, copies, files = TWO_COPIES[kind]
    payload = _two_copies(basename, copies)
    converter, served = _build(tmp_path, monkeypatch, payload)

    converter.convert()

    assert served.calls == [URL]
    _assert_harvest_holds(converter, payload, files)
    _assert_entry_holds(_entry_of(tmp_path, payload), files)
    assert not _stale_warnings(capture)
    texts = [record.getMessage() for record in ash_warnings(capture)]
    assert len([text for text in texts if DUPLICATE_COPY in text]) == 1


def test_a_cargo_lock_copy_with_a_huge_integer_does_not_stop_the_first_harvest(
    tmp_path, monkeypatch, capture
):
    payload = sdist_bytes(
        [
            regular("samepkg-1.0.0/Cargo.lock", CARGO_PLAIN),
            regular("samepkg-1.0.0/Cargo.lock", CARGO_BIG),
            regular("samepkg-1.0.0/go.sum", GO_BOTH),
            regular("samepkg-1.0.0/package-lock.json", NPM_BOTH),
        ]
    )
    converter, served = _build(tmp_path, monkeypatch, payload)

    converter.convert()

    texts = [record.getMessage() for record in ash_warnings(capture)]
    assert converter.refused_inputs == []
    assert converter.failed_inputs == []
    assert not [text for text in texts if "not https" in text]
    assert served.calls == [URL]
    _assert_harvest_holds(
        converter,
        payload,
        {
            "Cargo.lock": CARGO_PLAIN,
            "go.sum": GO_BOTH,
            "overflow-1/Cargo.lock": CARGO_BIG,
            "package-lock.json": NPM_BOTH,
        },
    )
    assert_not_echoed(texts, CANARY)
    assert_not_echoed(texts, BIG_INTEGER[:40])


@pytest.mark.parametrize("kind", sorted(TWO_COPIES))
def test_an_entry_that_held_the_first_copy_is_refreshed_with_every_copy(
    tmp_path, monkeypatch, capture, kind
):
    basename, copies, files = TWO_COPIES[kind]
    payload = _two_copies(basename, copies)
    entry = _earlier_entry(tmp_path, sha256_of(payload), {basename: copies[0]})
    converter, served = _build(tmp_path, monkeypatch, payload)

    converter.convert()

    assert served.calls == [URL]
    _assert_harvest_holds(converter, payload, files)
    _assert_entry_holds(entry, files)
    assert not _stale_warnings(capture)
    texts = [record.getMessage() for record in ash_warnings(capture)]
    assert len([text for text in texts if DUPLICATE_COPY in text]) == 1
    assert not [text for text in texts if USED_AS_CACHED in text]
    assert not [text for text in texts if EVICTING in text]


def test_a_current_entry_serves_the_overflow_lockfile_beside_the_lockfile(
    tmp_path, monkeypatch, capture
):
    basename, copies, files = TWO_COPIES["package-lock-two-records"]
    payload = _two_copies(basename, copies)
    first, served = _build(tmp_path, monkeypatch, payload)
    first.convert()
    assert served.calls == [URL]
    # Put other bytes where the first run wrote the overflow lockfile, so the
    # second run's result shows what it served.
    harvest_dir(first, "samepkg", "1.0.0").joinpath(OVERFLOW).write_bytes(b"stale\n")
    second, served_again = _build(tmp_path, monkeypatch, payload)

    second.convert()

    assert served_again.calls == []
    _assert_harvest_holds(second, payload, files)
    assert not _stale_warnings(capture)
