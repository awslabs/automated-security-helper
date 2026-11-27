"""uv.lock entries of the wrong shape.

One entry among three is made wrong. Every other platform entry is still
flagged, and the one that cannot be read is named by its place in the file and
by its package name when that name is a valid identifier. No value is printed.
"""

import copy

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.utils.sdist_harvest import (
    LOGGED_WARNING_LIMIT,
    FlaggedPackage,
    flagged_packages_in_uv_lock,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    assert_siblings_survive,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ABSENT,
    ServedSdists,
    cargo_sdist,
    harvester,
    lock_entry,
    pure_wheel_url,
    sdist_for,
    sdist_url,
    sha256_of,
    uv_lock_text,
    with_line_after,
)

pytestmark = pytest.mark.unit

NAMES = ["alphapkg", "betapkg", "gammapkg", "deltapkg", "epsilonpkg", "zetapkg"]


def _flagged(name, version="1.0.0"):
    return FlaggedPackage(
        name=name,
        version=version,
        lock_display="uv.lock",
        sdist_url=sdist_url(name, version),
        sdist_sha256=sha256_of(name),
        sdist_size=1234,
    )


def _entries(names, versions=None):
    versions = versions or {}
    return [lock_entry(name, versions.get(name, "1.0.0")) for name in names]


def _pure():
    return lock_entry(
        "purepkg", "4.0.0", wheels=[{"url": pure_wheel_url("purepkg", "4.0.0")}]
    )


def _run(entries):
    text = uv_lock_text(entries + [_pure()])
    return flagged_packages_in_uv_lock(text.encode(), "uv.lock")


def _mutated(names, index, mutate):
    entries = _entries(names)
    entries[index] = mutate(copy.deepcopy(entries[index]))
    return entries


def _set(key, value):
    def apply(entry):
        entry[key] = value
        return entry

    return apply


def _not_a_table(_entry):
    return "dlcanary"


WRONG_SHAPE_ROWS = {
    "wrong-type": (
        _set("version", [CANARY]),
        ("package entry 2 ('betapkg') is left out of the sdist harvest",),
        "its version is missing or not a string",
    ),
    "wrong-type-name": (
        _set("name", [CANARY]),
        ("package entry 2 is left out of the sdist harvest",),
        "its name is missing or not a string",
    ),
    "wrong-type-wheels": (
        _set("wheels", CANARY),
        ("package entry 2 ('betapkg')",),
        "its wheels value is not an array",
    ),
    "wrong-type-entry": (
        _not_a_table,
        ("package entry 2 is left out of the sdist harvest",),
        "it is not a table",
    ),
    "wrong-type-wheel": (
        _set("wheels", [CANARY]),
        ("wheel 1 of package entry 2 ('betapkg') is not read",),
        "it is not a table",
    ),
    "wrong-type-wheel-url": (
        _set("wheels", [{"url": [CANARY]}]),
        ("wheel 1 of package entry 2 ('betapkg') is not read",),
        "its url is not a string",
    ),
    "missing-field": (
        _set("name", ABSENT),
        ("package entry 2 is left out of the sdist harvest",),
        "its name is missing or not a string",
    ),
    "missing-field-version": (
        _set("version", ABSENT),
        ("package entry 2 ('betapkg')",),
        "its version is missing or not a string",
    ),
}


@pytest.mark.parametrize("case", sorted(WRONG_SHAPE_ROWS))
def test_a_wrong_shaped_entry_is_named_and_its_siblings_are_flagged(capture, case):
    mutate, places, why = WRONG_SHAPE_ROWS[case]
    names = NAMES[:3]

    actual = _run(_mutated(names, 1, mutate))

    assert_siblings_survive(
        [_flagged(n) for n in names], actual, bad_index=1, key=lambda p: p.name
    )
    assert_ash_warning_naming(capture, "uv.lock", *places, why)
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    ("count", "bad"),
    [(3, 0), (3, 2), (6, 0), (6, 3), (6, 5)],
    ids=[
        "wrong-type-at-1-of-3",
        "wrong-type-at-3-of-3",
        "wrong-type-at-1-of-6",
        "wrong-type-at-4-of-6",
        "wrong-type-at-6-of-6",
    ],
)
def test_the_position_of_the_wrong_entry_does_not_matter(capture, count, bad):
    names = NAMES[:count]

    actual = _run(_mutated(names, bad, _set("version", [CANARY])))

    assert_siblings_survive(
        [_flagged(n) for n in names], actual, bad_index=bad, key=lambda p: p.name
    )
    assert_ash_warning_naming(
        capture,
        f"package entry {bad + 1} ('{names[bad]}') is left out of the sdist harvest",
        "its version is missing or not a string",
    )
    assert_not_echoed(ash_messages(capture))


def test_elements_past_the_limit_are_counted_and_the_siblings_are_flagged(capture):
    extra = 7
    entries = (
        [lock_entry("alphapkg", "1.0.0")]
        + [CANARY] * (LOGGED_WARNING_LIMIT + extra)
        + [lock_entry("gammapkg", "1.0.0")]
    )

    actual = _run(entries)

    assert actual == [_flagged("alphapkg"), _flagged("gammapkg")]
    messages = [record.getMessage() for record in ash_warnings(capture)]
    named = [text for text in messages if "is left out of the sdist harvest" in text]
    assert len(named) == LOGGED_WARNING_LIMIT
    assert "package entry 2 is left out" in named[0]
    assert f"package entry {LOGGED_WARNING_LIMIT + 1} is left out" in named[-1]
    first_counted = f"package entry {LOGGED_WARNING_LIMIT + 2} "
    assert not [text for text in messages if first_counted in text]
    assert_ash_warning_naming(
        capture,
        "uv.lock",
        f"{extra} more lock elements the harvest cannot read were counted but not "
        "logged one by one",
    )
    assert len(messages) == LOGGED_WARNING_LIMIT + 1
    assert_not_echoed(messages)


def test_an_entry_with_no_wheels_is_not_a_candidate_and_is_not_named(capture):
    names = NAMES[:3]
    entries = _entries(names)
    entries[1]["version"] = ABSENT
    entries[1]["wheels"] = ABSENT

    actual = _run(entries)

    assert_siblings_survive(
        [_flagged(n) for n in names], actual, bad_index=1, key=lambda p: p.name
    )
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("size", [-1, float("nan")], ids=["negative", "nan"])
def test_an_unreadable_size_claim_is_named_and_the_entry_is_kept(capture, size):
    names = NAMES[:3]
    entries = _entries(names)
    entries[1]["sdist"]["size"] = size

    actual = _run(entries)

    expected = [_flagged(n) for n in names]
    assert actual[1].sdist_size is None
    assert actual[1].name == "betapkg"
    assert actual[1].sdist_sha256 == expected[1].sdist_sha256
    assert actual[0] == expected[0]
    assert actual[2] == expected[2]
    assert_ash_warning_naming(
        capture,
        "package entry 2 ('betapkg') keeps no sdist size claim",
        "its sdist size is not a non-negative integer",
    )


def test_an_empty_version_is_flagged_but_rejected(capture):
    names = NAMES[:3]

    actual = _run(_mutated(names, 1, _set("version", "")))

    assert [p.name for p in actual] == names
    assert "not a valid package identifier" in (actual[1].rejected_reason or "")
    assert actual[0] == _flagged("alphapkg")
    assert actual[2] == _flagged("gammapkg")


def test_a_hash_that_is_not_sha256_leaves_the_entry_without_a_pin(capture):
    names = NAMES[:3]
    bad = {
        "url": sdist_url("betapkg", "1.0.0"),
        "hash": "sha512:" + "0" * 128,
        "size": 1234,
    }

    actual = _run(_mutated(names, 1, _set("sdist", bad)))

    assert [p.name for p in actual] == names
    assert actual[1].sdist_sha256 is None
    assert actual[0] == _flagged("alphapkg")
    assert actual[2] == _flagged("gammapkg")


def test_a_name_that_climbs_is_rejected_and_never_used(capture):
    names = NAMES[:3]

    actual = _run(_mutated(names, 1, _set("name", "beta/pkg")))

    assert "not a valid package identifier" in (actual[1].rejected_reason or "")
    assert actual[0] == _flagged("alphapkg")
    assert actual[2] == _flagged("gammapkg")


def test_a_whole_lockfile_that_is_not_toml_is_refused_by_name():
    names = NAMES[:3]
    text = uv_lock_text(_entries(names))
    broken = cut_inside(text, 'name = "betapkg"')

    with pytest.raises(ValueError) as excinfo:
        flagged_packages_in_uv_lock(broken.encode(), "uv.lock")

    assert_refusal(excinfo, ValueError, "uv.lock", "TOMLDecodeError")


def test_a_key_written_twice_in_the_lockfile_refuses_it_by_name():
    text = uv_lock_text(_entries(NAMES[:3], {"betapkg": "2.0.0"}))
    twice = with_line_after(text, 'version = "2.0.0"', 'version = "2.0.1"')

    with pytest.raises(ValueError) as excinfo:
        flagged_packages_in_uv_lock(twice.encode(), "uv.lock")

    assert_refusal(excinfo, ValueError, "uv.lock", "TOMLDecodeError")


def test_bytes_that_are_not_utf8_refuse_the_lockfile_by_name():
    text = uv_lock_text(_entries(NAMES[:3], {"betapkg": "2.0.0"}))
    anchor = b'version = "2.0.0'
    data = text.encode()
    at = data.index(anchor) + len(anchor)
    broken = data[:at] + UNDECODABLE_UTF8 + data[at:]

    with pytest.raises(ValueError) as excinfo:
        flagged_packages_in_uv_lock(broken, "uv.lock")

    assert_refusal(excinfo, ValueError, "uv.lock", "UnicodeDecodeError")


def test_an_escape_that_is_not_a_character_refuses_the_lockfile_by_name():
    names = NAMES[:3]
    entries = _mutated(names, 1, _set("version", "2.0.0" + LONE_SURROGATE))
    text = uv_lock_text(entries)

    with pytest.raises(ValueError) as excinfo:
        flagged_packages_in_uv_lock(text.encode(), "uv.lock")

    assert_refusal(excinfo, ValueError, "uv.lock", "TOMLDecodeError")


def test_a_character_above_the_basic_plane_is_read_and_its_entry_is_rejected(capture):
    names = NAMES[:3]
    beyond = chr(0x10000)
    text = uv_lock_text(_mutated(names, 1, _set("version", "2.0.0" + beyond)))

    actual = flagged_packages_in_uv_lock(text.encode(), "uv.lock")

    assert [p.name for p in actual] == names
    assert "not a valid package identifier" in (actual[1].rejected_reason or "")
    assert actual[0] == _flagged("alphapkg")
    assert actual[2] == _flagged("gammapkg")


def test_keys_uv_adds_later_are_ignored(capture):
    names = NAMES[:3]
    entries = _entries(names)
    entries[1]["flavor"] = "dlcanary"
    text = with_line_after(
        uv_lock_text(entries + [_pure()]), "version = 1", 'flavor = "x"'
    )

    actual = flagged_packages_in_uv_lock(text.encode(), "uv.lock")

    assert actual == [_flagged(n) for n in names]
    assert_no_ash_warning(capture)


def test_a_well_formed_lockfile_is_flagged_without_a_report(capture):
    names = NAMES[:3]

    actual = _run(_entries(names))

    assert actual == [_flagged(n) for n in names]
    assert_no_ash_warning(capture)


# ---------------------------------------------------------------------------
# The same lockfile through the converter: the refusals that protect the fetch.


def _converter_lock(tmp_path, monkeypatch, entries, served):
    return harvester(
        tmp_path, monkeypatch, {"uv.lock": uv_lock_text(entries)}, served=served
    )


def test_a_name_that_climbs_is_recorded_and_nothing_is_fetched(tmp_path, monkeypatch):
    payload = cargo_sdist("alphapkg", "1.0.0", "A")
    served = ServedSdists({sdist_url("alphapkg", "1.0.0"): payload})
    entries = [
        lock_entry("alphapkg", "1.0.0", sdist=sdist_for("alphapkg", "1.0.0", payload)),
        lock_entry("beta/pkg", "2.0.0"),
    ]
    converter = _converter_lock(tmp_path, monkeypatch, entries, served)

    converter.convert()

    (record,) = converter.refused_inputs
    assert "not a valid package identifier" in record.reason
    assert "beta/pkg 2.0.0" in record.reason
    assert served.calls == [sdist_url("alphapkg", "1.0.0")]


def test_a_pinned_sdist_over_plain_http_is_recorded_and_not_fetched(
    tmp_path, monkeypatch
):
    plain = "http://files.test.invalid/betapkg-2.0.0.tar.gz"
    sdist = {"url": plain, "hash": "sha256:" + sha256_of("betapkg"), "size": 1234}
    served = ServedSdists({})
    converter = _converter_lock(
        tmp_path, monkeypatch, [lock_entry("betapkg", "2.0.0", sdist=sdist)], served
    )

    converter.convert()

    (record,) = converter.refused_inputs
    assert "its sdist URL is not https, so it was not fetched" in record.reason
    assert "betapkg 2.0.0" in record.reason
    assert served.calls == []


def test_an_sdist_claimed_over_the_bound_is_recorded_before_any_fetch(
    tmp_path, monkeypatch
):
    limit_mb = get_default_config().scanners.syft.options.sdist_harvest.max_sdist_mb
    sdist = {
        "url": sdist_url("betapkg", "2.0.0"),
        "hash": "sha256:" + sha256_of("betapkg"),
        "size": limit_mb * 1024 * 1024 + 1,
    }
    served = ServedSdists({})
    converter = _converter_lock(
        tmp_path, monkeypatch, [lock_entry("betapkg", "2.0.0", sdist=sdist)], served
    )

    converter.convert()

    (record,) = converter.refused_inputs
    assert "larger than the configured bound" in record.reason
    assert "betapkg 2.0.0" in record.reason
    assert served.calls == []
