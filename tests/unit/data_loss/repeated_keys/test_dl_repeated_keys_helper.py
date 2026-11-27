import json
import pickle

import pytest
import yaml
import yaml.constructor

from automated_security_helper.config.ash_config import _repeated_key
from automated_security_helper.utils.repeated_keys import (
    KeyPairs,
    RefusesRepeatedKeys,
    RepeatedKey,
    RepeatedKeyError,
    loads_refusing_repeated_keys,
    refuse_repeated_mapping_keys,
    repeated_json_key,
    repeated_yaml_key,
)

pytestmark = pytest.mark.unit

_BACKSLASH = chr(92)


class _Loader(RefusesRepeatedKeys, yaml.SafeLoader):
    pass


def _only_plain_containers(value):
    if isinstance(value, dict):
        assert type(value) is dict
        for item in value.values():
            _only_plain_containers(item)
    elif isinstance(value, list):
        assert type(value) is list
        for item in value:
            _only_plain_containers(item)


def _pairs_tree(text):
    return json.loads(text, object_pairs_hook=KeyPairs)


def _composed(text):
    return yaml.compose(text, Loader=yaml.SafeLoader)


# 1. The helper reads a document with no repeat exactly as json.loads does.

_REPEAT_FREE = [
    pytest.param(
        '{"outer": [{"a": 1, "b": {"c": [1, 2, {"d": null}]}}, {"a": 2}]}',
        id="objects-in-lists",
    ),
    pytest.param(
        '{"items": [[1, 2], [3, [4, 5]], []], "n": {}}', id="lists-in-objects"
    ),
    pytest.param(
        json.dumps({"text": "caf" + chr(0xE9) + chr(0x4E2D), "pair": chr(0x1F600)}),
        id="unicode-text",
    ),
    pytest.param(
        '{"i": 1, "f": 2.5, "neg": -3, "big": 12345678901234567890, "e": 1e3}',
        id="numbers",
    ),
    pytest.param("{}", id="empty-object"),
    pytest.param('[{"a": 1}, {"a": 2}, [{"a": 3}]]', id="top-level-list"),
]


@pytest.mark.parametrize("text", _REPEAT_FREE)
def test_a_document_with_no_repeat_loads_as_json_loads_does(text):
    result = loads_refusing_repeated_keys(text)
    assert result == json.loads(text)
    _only_plain_containers(result)


# 2 to 6. The refusal names the key and the place.


def test_a_repeat_at_the_top_level_is_refused_and_named():
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys('{"folders": 1, "other": 2, "folders": 3}')
    assert str(raised.value) == "key 'folders' appears more than once at the top level"
    assert raised.value.repeat == RepeatedKey("folders", "", ())
    assert (raised.value.key, raised.value.pointer, raised.value.lines) == (
        "folders",
        "",
        (),
    )


def test_a_repeat_in_a_nested_object_is_named_by_pointer():
    text = '{"a": [{"x": 1}, {"b": {"k": 1, "j": 2, "k": 3}}]}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.pointer == "/a/1/b"
    assert str(raised.value) == "key 'k' appears more than once in the object at /a/1/b"


def test_the_first_repeat_in_document_order_is_the_one_reported():
    text = '{"a": {"k": 1, "k": 2}, "z": 1, "z": 2}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.repeat == RepeatedKey("z", "", ())
    later = '{"a": {"p": {"k": 1, "k": 2}}, "b": {"m": 1, "m": 2}}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(later)
    assert raised.value.repeat == RepeatedKey("k", "/a/p", ())


def test_a_pointer_segment_is_escaped_as_rfc_6901():
    text = '{"a/b~c": {"x": 1, "x": 2}}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.pointer == "/a~1b~0c"


def test_a_key_holding_a_newline_is_shown_escaped():
    text = '{"a' + _BACKSLASH + 'nb": 1, "a' + _BACKSLASH + 'nb": 2}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.key == "a\nb"
    assert str(raised.value) == (
        "key 'a" + _BACKSLASH + "nb' appears more than once at the top level"
    )
    assert "\n" not in str(raised.value)


def test_a_key_with_a_lone_surrogate_is_shown_as_its_escape():
    escape = _BACKSLASH + "ud800"
    text = '{"' + escape + '": 1, "' + escape + '": 2}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.key == chr(0xD800)
    assert escape in str(raised.value)
    str(raised.value).encode("utf-8")


def test_a_key_holding_a_quote_is_still_named_in_full():
    text = '{"it' + "'" + 's": 1, "it' + "'" + 's": 2}'
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(text)
    assert raised.value.key == "it's"
    assert str(raised.value) == ("key 'it's' appears more than once at the top level")


def test_the_error_survives_pickling():
    error = RepeatedKeyError(RepeatedKey("k", "/a", (4, 9)))
    copy = pickle.loads(pickle.dumps(error))
    assert copy.repeat == error.repeat
    assert str(copy) == str(error)


# 7 to 9. Everything else behaves as json.loads does.


def test_a_refusing_parse_constant_still_fires_before_any_repeat_is_reported():
    def refuse(name):
        raise ValueError("constant refused: " + name)

    with pytest.raises(ValueError, match="constant refused: NaN") as raised:
        loads_refusing_repeated_keys('{"a": NaN}', parse_constant=refuse)
    assert not isinstance(raised.value, RepeatedKeyError)
    with pytest.raises(ValueError, match="constant refused: NaN") as raised:
        loads_refusing_repeated_keys('{"a": 1, "a": NaN}', parse_constant=refuse)
    assert not isinstance(raised.value, RepeatedKeyError)


def test_other_json_loads_arguments_are_passed_through():
    result = loads_refusing_repeated_keys('{"a": 1.5}', parse_float=str)
    assert result == {"a": "1.5"}
    with pytest.raises(RepeatedKeyError):
        loads_refusing_repeated_keys('{"a": 1.5, "a": 2.5}', parse_float=str)


@pytest.mark.parametrize("name", ["object_pairs_hook", "object_hook"])
def test_passing_a_hook_is_a_type_error_naming_it(name):
    with pytest.raises(TypeError, match=name):
        loads_refusing_repeated_keys("{}", **{name: dict})


def test_a_truncated_document_raises_the_json_decode_error_itself():
    with pytest.raises(json.JSONDecodeError) as raised:
        loads_refusing_repeated_keys('{"a": 1, "b"')
    assert type(raised.value) is json.JSONDecodeError
    with pytest.raises(json.JSONDecodeError) as raised:
        loads_refusing_repeated_keys('{"a": 1, "a": 2, "b"')
    assert type(raised.value) is json.JSONDecodeError


def test_bytes_input_parses_as_the_same_text_does():
    text = '{"a": [1, 2], "b": {"c": "' + chr(0xE9) + '"}}'
    assert loads_refusing_repeated_keys(
        text.encode("utf-8")
    ) == loads_refusing_repeated_keys(text)
    assert loads_refusing_repeated_keys(bytearray(text.encode("utf-8"))) == json.loads(
        text
    )
    with pytest.raises(RepeatedKeyError) as raised:
        loads_refusing_repeated_keys(b'{"a": 1, "a": 2}')
    assert raised.value.key == "a"


# 10. repeated_json_key over a tree with its pairs kept.


def test_a_pairs_tree_with_no_repeat_has_none():
    assert (
        repeated_json_key(_pairs_tree('{"a": [{"b": 1}, {"b": 2}], "c": {"d": 3}}'))
        is None
    )


def test_a_pairs_tree_with_one_repeat_names_it():
    found = repeated_json_key(_pairs_tree('{"a": [{"b": 1}, {"b": 2, "b": 3}]}'))
    assert found == RepeatedKey("b", "/a/1", ())


def test_the_first_key_counted_more_than_once_wins_by_first_appearance():
    found = repeated_json_key(_pairs_tree('{"a": 1, "b": 2, "b": 3, "a": 4}'))
    assert found == RepeatedKey("a", "", ())


def test_a_plain_dict_is_not_searched():
    assert repeated_json_key({"a": 1}) is None
    assert repeated_json_key([{"a": 1}]) is None
    assert repeated_json_key("text") is None


# 11. repeated_yaml_key over a composed document.

_NESTED = (
    "global_settings:\n"  # 1
    "  a: 1\n"  # 2
    "  b: 2\n"  # 3
    "  suppressions: []\n"  # 4
    "  c: 3\n"  # 5
    "  d: 4\n"  # 6
    "  e: 5\n"  # 7
    "  f: 6\n"  # 8
    "  suppressions: []\n"  # 9
)


def test_a_nested_yaml_repeat_reports_both_lines():
    found = repeated_yaml_key(_composed(_NESTED))
    assert found == RepeatedKey("suppressions", "/global_settings", (4, 9))
    assert found.describe() == (
        "key 'suppressions' appears more than once in the mapping at "
        "/global_settings (lines 4 and 9)"
    )


def test_three_writings_report_three_lines():
    text = _NESTED + "  g: 7\n  h: 8\n  suppressions: []\n"
    found = repeated_yaml_key(_composed(text))
    assert found.lines == (4, 9, 12)
    assert found.describe().endswith("(lines 4, 9 and 12)")


def test_a_top_level_yaml_repeat_says_so():
    found = repeated_yaml_key(_composed("a: 1\nb: 2\na: 3\n"))
    assert found == RepeatedKey("a", "", (1, 3))
    assert found.describe() == (
        "key 'a' appears more than once at the top level (lines 1 and 3)"
    )


def test_a_node_shared_by_an_alias_is_searched_once_at_its_first_place():
    text = "first: &b\n  k: 1\n  k: 2\nsecond: *b\n"
    found = repeated_yaml_key(_composed(text))
    assert found == RepeatedKey("k", "/first", (2, 3))
    clean = repeated_yaml_key(
        _composed("first: &b\n  k: 1\nsecond: *b\nthird: [*b, *b]\n")
    )
    assert clean is None


def test_a_recursive_alias_composes_and_does_not_loop():
    text = "&a\n- *a\n- x: 1\n  x: 2\n"
    found = repeated_yaml_key(_composed(text))
    assert found == RepeatedKey("x", "/1", (3, 4))
    assert repeated_yaml_key(_composed("&a\n- *a\n- x: 1\n")) is None


def test_a_mapping_used_as_a_key_is_ignored():
    assert repeated_yaml_key(_composed("? {a: 1, a: 2}\n: value\n")) is None
    assert repeated_yaml_key(_composed("? [1]\n: one\n? [1]\n: two\n")) is None


def test_a_sequence_index_and_a_complex_key_appear_in_the_pointer():
    text = "items:\n- name: a\n- k: 1\n  k: 2\n"
    assert repeated_yaml_key(_composed(text)).pointer == "/items/1"
    complex_key = "? [x]\n: {k: 1, k: 2}\n"
    assert repeated_yaml_key(_composed(complex_key)).pointer == "/?0"


def test_a_yaml_key_holding_a_newline_is_shown_escaped():
    text = '"a' + _BACKSLASH + 'nb": 1\n"a' + _BACKSLASH + 'nb": 2\n'
    found = repeated_yaml_key(_composed(text))
    assert found.key == "a\nb"
    assert "\n" not in found.describe()
    assert found.describe().startswith("key 'a" + _BACKSLASH + "nb' appears")


# 12. The loader refusal.


def test_a_literal_repeat_is_refused_by_the_loader_with_both_places():
    with pytest.raises(yaml.constructor.ConstructorError) as raised:
        yaml.load("a: 1\nb: 2\na: 3\n", Loader=_Loader)  # nosec B506 - a SafeLoader
    text = str(raised.value)
    assert "found key 'a' a second time (first written at line 1)" in text
    assert "line 3" in text


def test_the_loader_refusal_names_no_value():
    canary = "dlcanary"
    with pytest.raises(yaml.constructor.ConstructorError) as raised:
        yaml.load(  # nosec B506 - a SafeLoader
            f"k: {canary}\nj: 1\nk: {canary}two\n", Loader=_Loader
        )
    assert canary not in str(raised.value)


def test_keys_that_build_equal_values_are_refused_when_constructed_and_not_when_text():
    text = "true: 1\nyes: 2\n"
    with pytest.raises(
        yaml.constructor.ConstructorError, match="found key 'yes' a second"
    ):
        yaml.load(text, Loader=_Loader)  # nosec B506 - a SafeLoader
    loader = yaml.SafeLoader(text)
    node = loader.get_single_node()
    refuse_repeated_mapping_keys(loader, node, compare="text")
    with pytest.raises(yaml.constructor.ConstructorError):
        refuse_repeated_mapping_keys(loader, node, compare="constructed")


def test_a_number_and_a_string_of_the_same_digits_are_two_keys():
    loaded = yaml.load("1: a\n'1': b\n", Loader=_Loader)  # nosec B506 - a SafeLoader
    assert loaded == {1: "a", "1": "b"}


def test_an_explicit_key_that_overrides_a_merged_key_is_not_a_repeat():
    text = "base: &x\n  k: 1\n  j: 2\nchild:\n  <<: *x\n  k: 9\n"
    loaded = yaml.load(text, Loader=_Loader)  # nosec B506 - a SafeLoader
    assert loaded["child"] == {"k": 9, "j": 2}


_CHAINED_MERGES = (
    "defaults: &d\n"
    "  a: 1\n"
    "services:\n"
    "  web: &w\n"
    "    <<: *d\n"
    "    a: 2\n"
    "worker:\n"
    "  <<: *w\n"
)

# In the three documents below the anchored node sits deeper than the mapping
# that merges it. PyYAML builds shallow mappings first, so the merging mapping
# folds the deeper node in place before that node's own turn.
_MERGE_TWO_LEVELS = (
    "base: &b\n  k: 1\n  j: 2\n"
    "lvl1:\n  lvl2:\n    one: &o\n      <<: *b\n      k: 3\n"
    "top:\n  <<: *o\n  z: 0\n"
)

_MERGE_THREE_LEVELS = (
    "base: &b\n  k: 1\n  j: 2\n"
    "lvl1:\n  lvl2:\n    one: &o\n      <<: *b\n      k: 2\n"
    "    two: &t\n      <<: *o\n      k: 3\n"
    "top:\n  <<: *t\n  z: 0\n"
)

_MERGE_LISTED_AND_NESTED = (
    "src: &s\n  q: 1\n"
    "holder:\n  inner:\n    a: &a\n      <<: *s\n      q: 2\n"
    "m:\n  <<: [*a, *s]\n  k: 5\n"
)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(_CHAINED_MERGES, id="chained-merges"),
        pytest.param(_MERGE_TWO_LEVELS, id="merge-two-levels"),
        pytest.param(_MERGE_THREE_LEVELS, id="merge-three-levels"),
        pytest.param(_MERGE_LISTED_AND_NESTED, id="merge-list-in-nested-mapping"),
    ],
)
def test_a_document_that_chains_merges_loads_as_safe_load_does(text):
    loaded = yaml.load(text, Loader=_Loader)  # nosec B506 - a SafeLoader
    assert loaded == yaml.safe_load(text)


def test_the_chained_merge_example_keeps_the_overriding_value():
    loaded = yaml.load(_CHAINED_MERGES, Loader=_Loader)  # nosec B506 - a SafeLoader
    assert loaded["worker"] == {"a": 2}
    assert loaded["services"] == {"web": {"a": 2}}


@pytest.mark.parametrize(
    "text, line",
    [
        pytest.param("base: &x\n  k: 1\n  k: 2\nchild:\n  <<: *x\n", 2, id="anchor"),
        pytest.param(
            "base: &x\n  k: 1\nchild:\n  <<: *x\n  j: 1\n  j: 2\n", 5, id="merging"
        ),
        pytest.param(
            "a: &x\n  k: 1\nb: &y\n  <<: *x\n  k: 2\nc:\n  <<: *y\n  q: 1\n  q: 2\n",
            8,
            id="after-a-chain",
        ),
        # A node reachable only as a merge source is never built as a mapping
        # of its own, so only the check inside flatten_mapping can refuse these
        # two (one merge source, and one inside a merge list).
        pytest.param("a:\n  <<: {x: 1, x: 2}\n  y: 3\n", 2, id="merge-only-source"),
        pytest.param(
            "q:\n  <<: [&x {k: 1, k: 2}]\n",
            2,
            id="merge-only-source-in-a-merge-list",
        ),
        # This node is also a value of ``outer``, so it is built on its own one
        # round after ``q`` flattens; the check inside construct_mapping alone
        # refuses it, before flatten_mapping has changed anything.
        pytest.param(
            "outer:\n  x: &x\n    k: 1\n    k: 2\nq:\n  <<: *x\n",
            3,
            id="first-seen-while-another-flattens",
        ),
    ],
)
def test_a_genuine_repeat_in_a_merged_document_is_still_refused(text, line):
    with pytest.raises(yaml.constructor.ConstructorError) as raised:
        yaml.load(text, Loader=_Loader)  # nosec B506 - a SafeLoader
    assert f"first written at line {line}" in str(raised.value)


def test_a_plain_equals_key_loads_as_safe_load_does():
    text = "=: 1\nother: 2\n"
    assert yaml.load(text, Loader=_Loader) == yaml.safe_load(text)  # nosec B506 - a SafeLoader
    assert yaml.safe_load(text) == {"=": 1, "other": 2}


def test_a_repeated_plain_equals_key_is_refused_by_its_text():
    with pytest.raises(yaml.constructor.ConstructorError) as raised:
        yaml.load("=: 1\nother: 2\n=: 3\n", Loader=_Loader)  # nosec B506 - a SafeLoader
    assert "found key '=' a second time (first written at line 1)" in str(raised.value)


def test_a_plain_equals_key_and_a_quoted_one_are_the_same_key():
    with pytest.raises(yaml.constructor.ConstructorError, match="found key '=' a"):
        yaml.load("=: 1\n'=': 2\n", Loader=_Loader)  # nosec B506 - a SafeLoader


def test_a_document_with_no_repeat_loads_as_safe_load_does():
    text = (
        "a: 1\nb: [1, 2, {c: d}]\ne: &x\n  f: g\nh: *x\n"
        "i: 2026-01-02\nj: null\nk: 'text'\n"
    )
    assert yaml.load(text, Loader=_Loader) == yaml.safe_load(text)  # nosec B506 - a SafeLoader


def test_a_nested_repeat_is_refused_with_its_own_line():
    with pytest.raises(yaml.constructor.ConstructorError) as raised:
        yaml.load(_NESTED, Loader=_Loader)  # nosec B506 - a SafeLoader
    assert "first written at line 4" in str(raised.value)
    assert "line 9" in str(raised.value)


def test_a_key_that_builds_an_unhashable_value_is_skipped_by_the_check():
    class _ListKeyLoader(yaml.SafeLoader):
        pass

    _ListKeyLoader.add_constructor(
        "!lst", lambda loader, node: [loader.construct_scalar(node)]
    )
    loader = _ListKeyLoader("!lst a: 1\n!lst a: 2\n")
    node = loader.get_single_node()
    refuse_repeated_mapping_keys(loader, node, compare="constructed")


def test_an_unknown_comparison_is_a_value_error():
    loader = yaml.SafeLoader("a: 1\n")
    node = loader.get_single_node()
    with pytest.raises(ValueError, match="compare"):
        refuse_repeated_mapping_keys(loader, node, compare="loose")


# 13. The detectors moved out of the config module answer as they did before.

_MOVED_TABLE = [
    pytest.param(
        '{"folders": 1, "folders": 2}',
        True,
        False,
        "folders",
        id="json-top-level-repeat",
    ),
    pytest.param(
        '{"global_settings": {"suppressions": [], "suppressions": []}}',
        True,
        False,
        "suppressions",
        id="json-nested-repeat",
    ),
    pytest.param(
        "global_settings:\n  suppressions: []\nglobal_settings:\n  suppressions: []\n",
        False,
        False,
        "global_settings",
        id="yaml-repeated-global-settings",
    ),
    pytest.param(
        "global_settings:\n  suppressions: []\n  suppressions: []\n",
        False,
        False,
        "suppressions",
        id="yaml-repeated-suppressions",
    ),
    pytest.param(
        "scanners:\n  bandit:\n    enabled: true\n    enabled: false\n",
        False,
        True,
        "enabled",
        id="yaml-nested-repeat-any-depth",
    ),
    pytest.param(
        "global_settings:\n  suppressions: []\nscanners:\n  bandit:\n    enabled: true\n",
        False,
        True,
        None,
        id="yaml-no-repeat",
    ),
]


@pytest.mark.parametrize("text, is_json, any_depth, expected", _MOVED_TABLE)
def test_the_moved_detectors_answer_as_they_did_before_the_move(
    text, is_json, any_depth, expected
):
    assert _repeated_key(text, is_json, any_depth) == expected
