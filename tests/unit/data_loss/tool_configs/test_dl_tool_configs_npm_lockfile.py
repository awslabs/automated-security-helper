"""One bad element of an npm lockfile must not drop every entry's identity,
unless the element makes the identity ambiguous: a lockfile that writes a key
twice gives no identity, and says so."""

import copy
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.utils.package_identity import (
    NpmLockEntry,
    load_npm_lock_entries,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    dl_settings,
    example_dir,
    json_text,
    json_text_with_repeated_member,
    oversized_text,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import line_of

pytestmark = [pytest.mark.unit]

_MODE = {"tree": False}


@pytest.fixture(autouse=True, params=["no-scan-root", "tree-scan-root"])
def _scan_root_mode(request):
    """Run every case with no scan root and with the production call's, where
    the lockfile is read under the scanned-tree rule."""
    _MODE["tree"] = request.param == "tree-scan-root"


_DOC = {
    "name": "demo",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo"},
        "node_modules/alpha": {"version": "1.0.0"},
        "node_modules/beta": {"version": "2.0.0", "description": "beta package"},
        "node_modules/gamma": {"version": "3.0.0"},
    },
}
_KEYS = ["node_modules/alpha", "node_modules/beta", "node_modules/gamma"]
_VERSIONS = {
    "node_modules/alpha": "1.0.0",
    "node_modules/beta": "2.0.0",
    "node_modules/gamma": "3.0.0",
}


def _expected(text: str, versions=None) -> list:
    versions = versions or _VERSIONS
    return [
        NpmLockEntry(
            key=key,
            name=key.split("/", 1)[1],
            version=versions.get(key),
            line=line_of(text, f'"{key}"'),
        )
        for key in _KEYS
    ]


def _load(tmp_path, content):
    path = tmp_path / "tree" / "package-lock.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8", newline="")
    scan_root = path.parent if _MODE["tree"] else None
    return load_npm_lock_entries(path, scan_root)


def _by_key(entries) -> dict:
    return {entry.key: entry for entry in entries}


def test_control_the_fixture_gives_three_entries_with_lines(tmp_path, capture):
    text = json_text(_DOC)
    entries = _load(tmp_path, text)
    assert entries is not None
    assert_siblings_survive(
        _expected(text), entries, bad_index=None, key=lambda e: e.key
    )
    assert [e.line for e in entries] == [line_of(text, f'"{k}"') for k in _KEYS]
    assert_no_ash_warning(capture)


def test_an_entry_that_is_not_an_object_is_named_and_the_rest_stay(tmp_path, capture):
    doc = with_value_at(_DOC, "/packages/node_modules~1beta", ["2.0.0", CANARY])
    text = json_text(doc)
    entries = _load(tmp_path, text)
    assert entries is not None
    assert_siblings_survive(_expected(text), entries, bad_index=1, key=lambda e: e.key)
    assert_ash_warning_naming(
        capture, "package-lock.json", "'node_modules/beta'", "not an object"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_version_that_is_not_text_is_named(tmp_path, capture):
    doc = with_value_at(_DOC, "/packages/node_modules~1beta/version", 2)
    text = json_text(doc)
    entries = _load(tmp_path, text)
    assert entries is not None
    versions = dict(_VERSIONS, **{"node_modules/beta": None})
    assert_siblings_survive(
        _expected(text, versions), entries, bad_index=None, key=lambda e: e.key
    )
    assert_ash_warning_naming(capture, "'node_modules/beta'", "version")


@pytest.mark.parametrize(
    "beta",
    [
        pytest.param({"name": "beta"}, id="missing-version"),
        pytest.param({}, id="empty"),
    ],
)
def test_a_missing_version_is_in_spec(tmp_path, beta):
    text = json_text(with_value_at(_DOC, "/packages/node_modules~1beta", beta))
    entries = _load(tmp_path, text)
    assert entries is not None
    assert _by_key(entries)["node_modules/beta"].version is None
    assert _by_key(entries)["node_modules/beta"].name == "beta"


def test_an_oversized_description_is_kept(tmp_path):
    doc = copy.deepcopy(_DOC)
    doc["packages"]["node_modules/beta"]["description"] = oversized_text(1024 * 1024)
    text = json_text(doc)
    entries = _load(tmp_path, text)
    assert_siblings_survive(
        _expected(text), entries, bad_index=None, key=lambda e: e.key
    )


def test_a_key_a_megabyte_long_is_named_by_its_start_and_cut(tmp_path, capture):
    # The key is all the warning shows of a left-out entry, so it is cut, and
    # the warning stays short whatever the key's length. The tail of the key
    # holds the canary: only the start is named.
    key = "node_modules/" + "k" * (1024 * 1024) + CANARY
    doc = copy.deepcopy(_DOC)
    doc["packages"][key] = ["2.0.0"]
    text = json_text(doc)
    entries = _load(tmp_path, text)
    assert entries is not None
    assert_siblings_survive(
        _expected(text), entries, bad_index=None, key=lambda e: e.key
    )
    record = assert_ash_warning_naming(
        capture, "package-lock.json", "not an object", key[:40], "cut"
    )
    length = len(record.getMessage())
    assert length < 1024, f"the warning is {length} characters long"
    assert_not_echoed(ash_messages(capture))


def test_an_unknown_field_is_ignored_without_a_warning(tmp_path, capture):
    doc = copy.deepcopy(_DOC)
    doc["packages"]["node_modules/beta"]["x-note"] = "kept"
    text = json_text(doc)
    entries = _load(tmp_path, text)
    assert_siblings_survive(
        _expected(text), entries, bad_index=None, key=lambda e: e.key
    )
    assert_no_ash_warning(capture)


def test_an_undecodable_byte_gives_no_identity_and_is_named(tmp_path, capture):
    # A package-scoped suppression matches on package_path, so a lockfile the
    # base read as None must not gain identity: no entry is given, so a finding
    # located in it stays reported at least as often as before.
    doc = copy.deepcopy(_DOC)
    doc["packages"]["node_modules/beta"]["description"] = CANARY + "@@"
    text = json_text(doc)
    data = text.encode("utf-8").replace(b"@@", bytes([0xE9]))
    assert _load(tmp_path, data) is None
    assert_ash_warning_naming(
        capture,
        "package-lock.json",
        "not UTF-8",
        f"line {line_of(text, CANARY)}",
        "gives no package identity",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_packages_key_gives_no_identity_and_is_named(tmp_path, capture):
    text = json_text_with_repeated_member(
        _DOC, "/packages", {"node_modules/alpha": {"version": "9.9.9"}}
    )
    assert _load(tmp_path, text) is None
    assert_ash_warning_naming(
        capture, "package-lock.json", "'packages'", "more than once"
    )


def _last_writing_entry_count(text: str) -> int:
    """How many entries a reader that keeps the last writing of a repeated
    member finds in *text*: every key with an object value, the root key left
    out."""
    data = json.loads(text)
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return 0
    return sum(1 for key, entry in packages.items() if key and isinstance(entry, dict))


def test_a_packages_key_written_twice_is_named_and_gives_no_entries(tmp_path, capture):
    # A reader that keeps the last "packages" block would give its four entries,
    # while each line comes from the key's first written occurrence, so an entry
    # could be paired with another's location. The lockfile is refused instead:
    # no entry is given, and one warning names the file and the key. A package
    # scoped suppression then matches nothing in it, and dependency results
    # located in it carry no package path.
    second = {
        **_DOC["packages"],
        "node_modules/delta": {"version": "4.0.0", "description": CANARY},
    }
    text = json_text_with_repeated_member(_DOC, "/packages", second)
    last_writing_count = _last_writing_entry_count(text)
    given_count = len(_load(tmp_path, text) or [])
    assert last_writing_count == 4
    assert given_count == 0, (
        f"{given_count} entries given; the last writing holds {last_writing_count}"
    )
    assert_ash_warning_naming(
        capture,
        "package-lock.json",
        "'packages'",
        "more than once",
        "no package identity",
    )
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize(
    "last",
    [
        pytest.param(None, id="null"),
        pytest.param(["node_modules/alpha"], id="list"),
        pytest.param(7, id="number"),
    ],
)
def test_a_packages_key_whose_last_writing_is_not_an_object_gives_no_entries(
    tmp_path, last
):
    # The last writing is the one a reader keeps, and it is not a mapping, so
    # the lockfile has no entries. The first block's entries must not be given
    # in its place: identity the last writing does not carry could make a
    # package scoped suppression match. The answer is exactly None.
    text = json_text_with_repeated_member(_DOC, "/packages", last)
    given = _load(tmp_path, text)
    assert given is None, (
        f"{len(given or [])} entries given; the last writing holds "
        f"{_last_writing_entry_count(text)}"
    )


def test_a_repeated_entry_key_gives_no_identity_and_is_named(tmp_path, capture):
    # An entry left out would let the name and version lookup see one copy of a
    # package where the file holds two (see the suppression tests beside this
    # file), so the lockfile gives no entries at all.
    text = json_text_with_repeated_member(
        _DOC,
        "/packages/node_modules~1beta",
        {"version": "2.1.0", "description": CANARY},
    )
    given = _load(tmp_path, text)
    assert given is None, f"{len(given or [])} entries given"
    assert_ash_warning_naming(
        capture,
        "package-lock.json",
        "'node_modules/beta'",
        "more than once",
        "no package identity",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_truncated_lockfile_answers_none_and_is_named(tmp_path, capture):
    text = json_text(_DOC)
    cut = cut_inside(text, '"3.0.0"')
    with pytest.raises(json.JSONDecodeError) as caught:
        json.loads(cut)
    assert _load(tmp_path, cut) is None
    assert_ash_warning_naming(
        capture, "package-lock.json", f"line {caught.value.lineno}"
    )


def test_a_lockfile_nested_past_the_reader_answers_none_and_is_named(
    tmp_path, capture, monkeypatch
):
    nested = "[" * 50 + "]" * 50
    text = '{"packages": {"node_modules/a": {"version": "1"}}, "deep": ' + nested + "}"
    real_loads = json.loads

    def _loads(s, *args, **kwargs):
        if isinstance(s, str) and s.endswith(nested + "}"):
            raise RecursionError("maximum recursion depth exceeded while decoding")
        return real_loads(s, *args, **kwargs)

    monkeypatch.setattr(json, "loads", _loads)
    assert _load(tmp_path, text) is None
    assert_ash_warning_naming(capture, "package-lock.json", "nests deeper")


@dl_settings(uses_tmp_path=True, max_examples=20)
@given(
    names=st.lists(
        st.sampled_from(["alpha", "beta", "gamma", "delta", "omega", "sigma"]),
        min_size=3,
        max_size=6,
        unique=True,
    ),
    bad=st.integers(min_value=0, max_value=5),
    value=st.sampled_from([["2.0.0"], 7, "text", None]),
)
def test_the_bad_entry_decides_nothing_about_the_others(
    tmp_path, capture, names, bad, value
):
    # An entry that is not an object is left out, and the others keep their
    # version and line. The entry is also named in a warning, so its absence is
    # reported and not silent.
    index = bad % len(names)
    packages = {"": {"name": "demo"}}
    for position, name in enumerate(names):
        packages[f"node_modules/{name}"] = {"version": f"{position + 1}.0.0"}
    packages[f"node_modules/{names[index]}"] = value
    text = json_text({"name": "demo", "lockfileVersion": 3, "packages": packages})
    capture.clear()
    entries = _load(example_dir(tmp_path), text)
    assert entries is not None
    by_key = _by_key(entries)
    for position, name in enumerate(names):
        key = f"node_modules/{name}"
        if position == index:
            continue
        assert by_key[key].version == f"{position + 1}.0.0"
        assert by_key[key].line == line_of(text, f'"{key}"')
    assert_ash_warning_naming(
        capture, "package-lock.json", f"'node_modules/{names[index]}'", "not an object"
    )
