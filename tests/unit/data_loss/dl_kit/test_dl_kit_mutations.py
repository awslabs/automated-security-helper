import json

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.utils.repeated_keys import (
    KeyPairs,
    RepeatedKey,
    repeated_json_key,
    repeated_yaml_key,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    SURROGATE_AS_UTF8,
    UNDECODABLE_UTF8,
    cut_before,
    cut_inside,
    dl_settings,
    example_dir,
    get_at,
    json_escape_of,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_bytes,
    oversized_text,
    sibling_lists,
    with_item,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
    yaml_text,
    yaml_text_with_lone_surrogate_at,
    yaml_text_with_repeated_key,
)

pytestmark = pytest.mark.unit

_BACKSLASH = chr(92)


def _document():
    return {
        "a": {"list": [{"n": 1}, {"n": 2}, {"n": 3}], "k": "v"},
        "a/b~c": {"x": 1},
        "top": [1, 2, 3],
    }


# Pointers.


def test_get_at_reads_nested_values_and_escaped_keys():
    document = _document()
    assert get_at(document, "") is document
    assert get_at(document, "/a/list/1/n") == 2
    assert get_at(document, "/a~1b~0c/x") == 1
    assert get_at(document, "/top/2") == 3


@pytest.mark.parametrize(
    "pointer, error",
    [
        pytest.param("a/b", ValueError, id="no-leading-slash"),
        pytest.param("/a/missing", KeyError, id="missing-key"),
        pytest.param("/top/3", IndexError, id="index-past-the-end"),
        pytest.param("/top/01", ValueError, id="leading-zero-index"),
        pytest.param("/top/x", ValueError, id="word-as-index"),
        pytest.param("/top/1/deeper", TypeError, id="step-into-a-number"),
    ],
)
def test_get_at_refuses_a_pointer_that_does_not_resolve(pointer, error):
    with pytest.raises(error):
        get_at(_document(), pointer)


def test_with_value_at_replaces_one_value_and_leaves_the_input_alone():
    document = _document()
    before = json.dumps(document)
    changed = with_value_at(document, "/a/list/1/n", 99)
    assert changed["a"]["list"][1] == {"n": 99}
    assert changed["a"]["list"][0] == {"n": 1}
    assert json.dumps(document) == before
    assert with_value_at(document, "/a~1b~0c/x", 5)["a/b~c"] == {"x": 5}
    assert with_value_at(document, "", [1]) == [1]
    changed["a"]["list"][0]["n"] = 7
    assert document["a"]["list"][0] == {"n": 1}


def test_with_value_at_needs_an_existing_target():
    with pytest.raises(KeyError):
        with_value_at(_document(), "/a/new", 1)
    with pytest.raises(IndexError):
        with_value_at(_document(), "/top/3", 1)


def test_without_member_removes_a_key_or_a_list_item():
    document = _document()
    before = json.dumps(document)
    assert "k" not in without_member(document, "/a/k")["a"]
    assert without_member(document, "/top/1")["top"] == [1, 3]
    assert "a/b~c" not in without_member(document, "/a~1b~0c")
    assert json.dumps(document) == before
    with pytest.raises(KeyError):
        without_member(document, "/a/new")
    with pytest.raises(ValueError):
        without_member(document, "")


def test_with_member_adds_a_new_key_only():
    document = _document()
    before = json.dumps(document)
    added = with_member(document, "/a", "fresh", [1])
    assert added["a"]["fresh"] == [1]
    assert list(added["a"])[-1] == "fresh"
    assert json.dumps(document) == before
    with pytest.raises(ValueError):
        with_member(document, "/a", "k", 1)
    with pytest.raises(TypeError):
        with_member(document, "/top", "k", 1)


def test_with_item_inserts_or_appends():
    document = _document()
    before = json.dumps(document)
    assert with_item(document, "/top", 1, 9)["top"] == [1, 9, 2, 3]
    assert with_item(document, "/top", "-", 9)["top"] == [1, 2, 3, 9]
    assert with_item(document, "/top", "3", 9)["top"] == [1, 2, 3, 9]
    assert json.dumps(document) == before
    with pytest.raises(IndexError):
        with_item(document, "/top", 4, 9)
    with pytest.raises(TypeError):
        with_item(document, "/a", 0, 9)


# Repeated members in JSON text.

_REPEAT_POINTERS = [
    pytest.param("/a", id="depth-0"),
    pytest.param("/b/k", id="depth-1"),
    pytest.param("/b/items/1/n", id="depth-3"),
]


def _repeat_document():
    return {"a": 1, "b": {"before": 0, "k": "first", "items": [{"n": 1}, {"n": 2}]}}


def _parent_pointer(pointer):
    return pointer.rsplit("/", 1)[0]


@pytest.mark.parametrize("pointer", _REPEAT_POINTERS)
def test_a_json_member_is_written_twice_and_the_last_one_wins(pointer):
    document = _repeat_document()
    text = json_text_with_repeated_member(document, pointer, {"second": [1, 2]})
    assert json.loads(text) == with_value_at(document, pointer, {"second": [1, 2]})
    found = repeated_json_key(json.loads(text, object_pairs_hook=KeyPairs))
    assert found == RepeatedKey(pointer.rsplit("/", 1)[1], _parent_pointer(pointer))


def test_the_second_writing_comes_right_after_the_first():
    document = _repeat_document()
    text = json_text_with_repeated_member(document, "/b/k", "second")
    tree = json.loads(text, object_pairs_hook=KeyPairs)
    assert [key for key, _ in tree["b"].pairs] == ["before", "k", "k", "items"]
    assert [value for key, value in tree["b"].pairs if key == "k"] == [
        "first",
        "second",
    ]


def test_a_repeated_member_needs_a_member_of_an_object():
    document = _repeat_document()
    for pointer in ("", "/b/items/1", "/b/missing"):
        with pytest.raises((ValueError, KeyError)):
            json_text_with_repeated_member(document, pointer, 1)


def test_a_document_with_no_repeat_has_none_in_its_text():
    tree = json.loads(json_text(_repeat_document()), object_pairs_hook=KeyPairs)
    assert repeated_json_key(tree) is None


# Repeated keys in YAML text.


@pytest.mark.parametrize("pointer", _REPEAT_POINTERS)
def test_a_yaml_key_is_written_twice_and_the_last_one_wins(pointer):
    document = _repeat_document()
    text = yaml_text_with_repeated_key(document, pointer, {"second": [1, 2]})
    assert yaml.safe_load(text) == with_value_at(document, pointer, {"second": [1, 2]})
    found = repeated_yaml_key(yaml.compose(text, Loader=yaml.SafeLoader))
    assert (found.key, found.pointer) == (
        pointer.rsplit("/", 1)[1],
        _parent_pointer(pointer),
    )
    assert len(found.lines) == 2
    assert found.lines[0] < found.lines[1]


def test_a_document_with_no_yaml_repeat_has_none():
    text = yaml_text(_repeat_document())
    assert yaml.safe_load(text) == _repeat_document()
    assert repeated_yaml_key(yaml.compose(text, Loader=yaml.SafeLoader)) is None


def test_a_yaml_repeat_needs_a_key_of_a_mapping():
    with pytest.raises(ValueError):
        yaml_text_with_repeated_key(_repeat_document(), "", 1)
    with pytest.raises(ValueError):
        yaml_text_with_repeated_key(_repeat_document(), "/b/items/1", 1)
    with pytest.raises(KeyError):
        yaml_text_with_repeated_key(_repeat_document(), "/b/missing", 1)


# Invalid Unicode.


def test_json_escape_of_gives_the_six_characters_of_the_escape():
    assert json_escape_of("A") == _BACKSLASH + "u0041"
    assert json_escape_of(LONE_SURROGATE) == _BACKSLASH + "ud800"
    assert len(json_escape_of(chr(0xE9))) == 6
    for bad in ("", "ab", chr(0x1F600)):
        with pytest.raises(ValueError):
            json_escape_of(bad)


def test_a_lone_surrogate_in_json_text_is_an_escape_that_loads_as_the_character():
    document = {"items": [{"name": "one"}, {"name": "two"}]}
    text = json_text_with_lone_surrogate_at(document, "/items/1/name")
    assert text.isascii()
    assert json_escape_of(LONE_SURROGATE) in text
    loaded = json.loads(text)
    assert loaded["items"][1]["name"] == "two" + LONE_SURROGATE
    assert LONE_SURROGATE in loaded["items"][1]["name"]
    assert loaded["items"][0] == {"name": "one"}
    with pytest.raises(TypeError):
        json_text_with_lone_surrogate_at(document, "/items")


def test_a_lone_surrogate_in_yaml_text_is_decoded_by_safe_load_not_refused():
    document = {"items": [{"name": "one"}, {"name": "two"}]}
    text = yaml_text_with_lone_surrogate_at(document, "/items/1/name")
    assert text.isascii()
    assert (_BACKSLASH + "ud800") in text.lower()
    loaded = yaml.safe_load(text)
    assert loaded["items"][1]["name"] == "two" + LONE_SURROGATE
    assert loaded["items"][0] == {"name": "one"}
    with pytest.raises(TypeError):
        yaml_text_with_lone_surrogate_at(document, "/items")


def test_the_undecodable_constants_are_refused_by_a_strict_utf8_decode():
    assert UNDECODABLE_UTF8 == bytes([0xFF, 0xFE])
    assert SURROGATE_AS_UTF8 == bytes([0xED, 0xA0, 0x80])
    with pytest.raises(UnicodeDecodeError):
        UNDECODABLE_UTF8.decode("utf-8")
    with pytest.raises(UnicodeDecodeError):
        SURROGATE_AS_UTF8.decode("utf-8")
    assert CANARY == "dlcanary"


# Truncation.


def test_a_cut_inside_a_json_member_does_not_parse():
    text = json_text({"alpha": 1, "beta": "some words", "gamma": [1, 2]})
    cut = cut_inside(text, '"some words"')
    assert text.startswith(cut)
    assert len(cut) < len(text)
    with pytest.raises(json.JSONDecodeError):
        json.loads(cut)


def test_a_cut_inside_a_quoted_yaml_scalar_does_not_parse():
    text = 'first: 1\nname: "a long quoted scalar"\nlast: 2\n'
    cut = cut_inside(text, '"a long quoted scalar"')
    assert cut.endswith('"a long quo')
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(cut)


def test_cut_inside_refuses_a_missing_or_short_needle():
    with pytest.raises(ValueError):
        cut_inside("abc", "zz")
    with pytest.raises(ValueError):
        cut_inside("abc", "a")


def test_cut_before_stops_at_an_element_boundary():
    text = "- one\n- two\n- three\n"
    assert cut_before(text, "- ") == ""
    assert cut_before(text, "- ", 2) == "- one\n"
    assert cut_before(text, "- ", 3) == "- one\n- two\n"
    assert yaml.safe_load(cut_before(text, "- ", 3)) == ["one", "two"]
    with pytest.raises(ValueError):
        cut_before(text, "- ", 4)
    with pytest.raises(ValueError):
        cut_before(text, "- ", 0)
    with pytest.raises(ValueError):
        cut_before(text, "", 1)


# Oversized values and files.


def test_oversized_values_are_one_past_the_limit():
    assert len(oversized_text(10)) == 11
    assert len(oversized_text(10, "ab")) == 11
    assert set(oversized_text(3)) == {"x"}
    assert len(oversized_text(0)) == 1
    assert len(oversized_bytes(10)) == 11
    assert isinstance(oversized_bytes(2), bytes)
    with pytest.raises(ValueError):
        oversized_text(-1)
    with pytest.raises(ValueError):
        oversized_bytes(-1)
    with pytest.raises(ValueError):
        oversized_text(3, "")


def test_write_text_keeps_line_endings_as_built(tmp_path):
    path = write_text(tmp_path / "crlf.txt", "a\r\nb\nc\r")
    assert path == tmp_path / "crlf.txt"
    assert path.read_bytes() == b"a\r\nb\nc\r"
    assert write_text(tmp_path / "u.txt", chr(0xE9)).read_bytes() == bytes([0xC3, 0xA9])


def test_write_bytes_writes_exactly_the_bytes(tmp_path):
    path = write_bytes(tmp_path / "raw.bin", UNDECODABLE_UTF8)
    assert path.read_bytes() == UNDECODABLE_UTF8


# hypothesis helpers.


def test_dl_settings_is_deterministic_without_a_database_or_a_deadline():
    plain = dl_settings(uses_tmp_path=False)
    assert plain.derandomize is True
    assert plain.database is None
    assert plain.deadline is None
    assert plain.max_examples == 25
    assert list(plain.suppress_health_check) == []


def test_dl_settings_allows_a_function_scoped_fixture_only_when_asked():
    from hypothesis import HealthCheck

    with_tmp = dl_settings(uses_tmp_path=True, max_examples=50)
    assert with_tmp.max_examples == 50
    assert list(with_tmp.suppress_health_check) == [HealthCheck.function_scoped_fixture]


@pytest.mark.parametrize("count", [0, 51, 1000])
def test_dl_settings_refuses_a_count_outside_one_to_fifty(count):
    with pytest.raises(ValueError):
        dl_settings(uses_tmp_path=False, max_examples=count)


@dl_settings(uses_tmp_path=False, max_examples=20)
@given(sibling_lists(st.fixed_dictionaries({"id": st.integers(0, 3)})))
def test_sibling_lists_are_three_to_six_distinct_elements(items):
    assert 3 <= len(items) <= 6
    assert len({json.dumps(item) for item in items}) == len(items)


@dl_settings(uses_tmp_path=False, max_examples=20)
@given(sibling_lists(st.integers(), min_size=1, max_size=2))
def test_sibling_lists_take_their_own_bounds(items):
    assert 1 <= len(items) <= 2


def test_example_dir_gives_a_fresh_directory_each_call(tmp_path):
    first = example_dir(tmp_path)
    second = example_dir(tmp_path)
    assert first != second
    assert first.is_dir() and second.is_dir()
    assert first.parent == tmp_path and second.parent == tmp_path
