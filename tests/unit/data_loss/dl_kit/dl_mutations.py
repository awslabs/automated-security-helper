"""Builders for out-of-spec input: one element of a valid fixture made wrong.

The builders are pure. write_text, write_bytes and example_dir (a new directory
under tmp_path) are the only I/O; nothing here reaches the network or starts a
process. Import by dotted path:

    from tests.unit.data_loss.dl_kit.dl_mutations import json_text_with_repeated_member
"""

import copy
import json
import tempfile
from pathlib import Path
from typing import Any, Union

import yaml
import yaml.representer
from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.strategies import SearchStrategy

LONE_SURROGATE = chr(0xD800)
UNDECODABLE_UTF8 = bytes([0xFF, 0xFE])
"""No UTF-8 sequence starts with either byte."""
SURROGATE_AS_UTF8 = bytes([0xED, 0xA0, 0x80])
"""U+D800 as a lenient encoder writes it; strict UTF-8 refuses it."""
CANARY = "dlcanary"
"""Put it inside a bad value to prove no message echoes the value."""

_MAX_EXAMPLES = 50


# --------------------------------------------------------------------------
# JSON pointers (RFC 6901). "" is the whole document.


def _tokens(pointer: str) -> list:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"not a JSON pointer: {pointer!r}")
    return [
        part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")
    ]


def _list_index(token: str, length: int, *, allow_end: bool = False) -> int:
    if not (token.isascii() and token.isdigit()) or (
        len(token) > 1 and token.startswith("0")
    ):
        raise ValueError(f"not a list index: {token!r}")
    index = int(token)
    if index > length or (index == length and not allow_end):
        raise IndexError(f"index {index} is outside a list of {length}")
    return index


def _child(container: Any, token: str) -> Any:
    if isinstance(container, dict):
        if token not in container:
            raise KeyError(token)
        return container[token]
    if isinstance(container, list):
        return container[_list_index(token, len(container))]
    raise TypeError(f"cannot step into {type(container).__name__} at {token!r}")


def get_at(document: Any, pointer: str) -> Any:
    """The value at *pointer* (not a copy)."""
    value = document
    for token in _tokens(pointer):
        value = _child(value, token)
    return value


def _parent_and_last(document: Any, pointer: str) -> tuple:
    tokens = _tokens(pointer)
    if not tokens:
        raise ValueError("the whole document has no parent")
    return get_at(document, "".join("/" + _escape(t) for t in tokens[:-1])), tokens[-1]


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _fresh_copy(value: Any) -> Any:
    """A copy of *value* in which no object stands at two places.

    ``copy.deepcopy`` keeps one object that the input uses twice as one object,
    so a builder that changed it at one place would change it at the other, and
    YAML text of it would write an anchor and an alias. Here a dict becomes a new
    dict of fresh copies in the same key order, a list a new list and a tuple a
    new tuple; anything else is copied with ``copy.deepcopy``."""
    if isinstance(value, dict):
        return {key: _fresh_copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_fresh_copy(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_fresh_copy(item) for item in value)
    return copy.deepcopy(value)


def with_value_at(document: Any, pointer: str, value: Any) -> Any:
    """A deep copy of *document* with the value at *pointer* replaced. The
    target must exist."""
    if pointer == "":
        return _fresh_copy(value)
    result = _fresh_copy(document)
    parent, last = _parent_and_last(result, pointer)
    if isinstance(parent, dict):
        if last not in parent:
            raise KeyError(last)
        parent[last] = _fresh_copy(value)
    elif isinstance(parent, list):
        parent[_list_index(last, len(parent))] = _fresh_copy(value)
    else:
        raise TypeError(f"cannot set inside {type(parent).__name__}")
    return result


def without_member(document: Any, pointer: str) -> Any:
    """A deep copy of *document* with the key or list item at *pointer* removed."""
    result = _fresh_copy(document)
    parent, last = _parent_and_last(result, pointer)
    if isinstance(parent, dict):
        if last not in parent:
            raise KeyError(last)
        del parent[last]
    elif isinstance(parent, list):
        del parent[_list_index(last, len(parent))]
    else:
        raise TypeError(f"cannot remove from {type(parent).__name__}")
    return result


def with_member(document: Any, object_pointer: str, key: str, value: Any) -> Any:
    """A deep copy of *document* with *key* added to the object at
    *object_pointer*. The key must be new."""
    result = _fresh_copy(document)
    target = get_at(result, object_pointer)
    if not isinstance(target, dict):
        raise TypeError(f"{object_pointer!r} is not an object")
    if key in target:
        raise ValueError(f"key {key!r} already exists at {object_pointer!r}")
    target[key] = _fresh_copy(value)
    return result


def with_item(
    document: Any, list_pointer: str, index: Union[int, str], value: Any
) -> Any:
    """A deep copy of *document* with *value* inserted into the list at
    *list_pointer* before position *index*; ``"-"`` appends."""
    result = _fresh_copy(document)
    target = get_at(result, list_pointer)
    if not isinstance(target, list):
        raise TypeError(f"{list_pointer!r} is not a list")
    if index == "-":
        target.append(_fresh_copy(value))
    else:
        target.insert(
            _list_index(str(index), len(target), allow_end=True), _fresh_copy(value)
        )
    return result


# --------------------------------------------------------------------------
# Text builders. Deterministic; keys are never sorted, so sibling order is the
# fixture's order.


def json_text(document: Any) -> str:
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def json_text_with_repeated_member(
    document: Any, pointer: str, second_value: Any
) -> str:
    """*document* as JSON text in which the object holding the member at
    *pointer* writes that member twice: first with its value from *document*,
    then, immediately after, with *second_value*.

    ``json.loads`` of the result equals ``with_value_at(document, pointer,
    second_value)`` (the last one wins); an ``object_pairs_hook`` sees the key
    twice.
    """
    tokens = _tokens(pointer)
    if not tokens:
        raise ValueError("a repeated member needs a pointer to a member of an object")
    parent_pointer = "".join("/" + _escape(t) for t in tokens[:-1])
    key = tokens[-1]
    parent = get_at(document, parent_pointer)
    if not isinstance(parent, dict) or key not in parent:
        raise ValueError(f"{pointer!r} is not a member of an object")
    marker_key = "dlrepeatkey" + chr(0) + "x"
    marker_value = "dlrepeatvalue" + chr(0) + "x"
    rebuilt: dict = {}
    for name, value in parent.items():
        rebuilt[name] = value
        if name == key:
            rebuilt[marker_key] = marker_value
    text = json_text(with_value_at(document, parent_pointer, rebuilt))
    key_text = json.dumps(marker_key)
    value_text = json.dumps(marker_value)
    if text.count(key_text) != 1 or text.count(value_text) != 1:
        raise ValueError("the document already holds the builder's marker text")
    at = text.index(key_text)
    indent = text[text.rfind("\n", 0, at) + 1 : at]
    second = json.dumps(second_value, indent=2, ensure_ascii=True).replace(
        "\n", "\n" + indent
    )
    return text.replace(key_text, json.dumps(key, ensure_ascii=True)).replace(
        value_text, second
    )


def json_escape_of(character: str) -> str:
    """The six characters of the JSON escape for one BMP code point."""
    if len(character) != 1 or ord(character) > 0xFFFF:
        raise ValueError("one code point in the basic plane")
    return chr(92) + "u%04x" % ord(character)


def json_text_with_lone_surrogate_at(document: Any, pointer: str) -> str:
    """*document* as JSON text with LONE_SURROGATE appended to the string at
    *pointer*; written with ensure_ascii, so it appears as an escape."""
    current = get_at(document, pointer)
    if not isinstance(current, str):
        raise TypeError(f"{pointer!r} is not a string")
    return json_text(with_value_at(document, pointer, current + LONE_SURROGATE))


def yaml_text(document: Any) -> str:
    return yaml.safe_dump(
        _fresh_copy(document),
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=False,
    )


def _represented(document: Any) -> yaml.Node:
    return yaml.representer.SafeRepresenter(sort_keys=False).represent_data(
        _fresh_copy(document)
    )


def _node_child(node: yaml.Node, token: str) -> yaml.Node:
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode) and key_node.value == token:
                return value_node
        raise KeyError(token)
    if isinstance(node, yaml.SequenceNode):
        return node.value[_list_index(token, len(node.value))]
    raise TypeError(f"cannot step into {type(node).__name__} at {token!r}")


def _node_at(node: yaml.Node, pointer: str) -> yaml.Node:
    for token in _tokens(pointer):
        node = _node_child(node, token)
    return node


def _emitted(node: yaml.Node) -> str:
    # The representer already set block style on every node it built;
    # serialize() takes no default_flow_style argument.
    return yaml.serialize(node, Dumper=yaml.SafeDumper)


def yaml_text_with_repeated_key(document: Any, pointer: str, second_value: Any) -> str:
    """*document* as YAML text in which the mapping holding the key at
    *pointer* writes that key twice: first with its value from *document*,
    then, immediately after, with *second_value*.

    ``yaml.compose`` of the result shows the key twice in that mapping;
    ``yaml.safe_load`` equals ``with_value_at(document, pointer, second_value)``.
    """
    tokens = _tokens(pointer)
    if not tokens:
        raise ValueError("a repeated key needs a pointer to a member of a mapping")
    root = _represented(document)
    parent = _node_at(root, "".join("/" + _escape(t) for t in tokens[:-1]))
    if not isinstance(parent, yaml.MappingNode):
        raise ValueError(f"{pointer!r} is not a key of a mapping")
    for position, (key_node, _) in enumerate(parent.value):
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == tokens[-1]:
            again = yaml.ScalarNode(key_node.tag, key_node.value, style=key_node.style)
            parent.value.insert(position + 1, (again, _represented(second_value)))
            return _emitted(root)
    raise KeyError(tokens[-1])


def yaml_text_with_lone_surrogate_at(document: Any, pointer: str) -> str:
    """*document* as YAML text with LONE_SURROGATE appended to the string at
    *pointer*, written as a double-quoted scalar whose escape PyYAML spells
    with four upper-case hex digits.

    Measured with the locked PyYAML: ``yaml.safe_load`` DECODES that escape
    and returns a str holding the lone surrogate; it does not refuse the
    document. A surface that must refuse the character has to check for it
    after loading.
    """
    root = _represented(document)
    target = _node_at(root, pointer)
    if not isinstance(target, yaml.ScalarNode) or target.tag != "tag:yaml.org,2002:str":
        raise TypeError(f"{pointer!r} is not a string")
    target.value += LONE_SURROGATE
    target.style = '"'
    return _emitted(root)


def cut_inside(text: str, needle: str) -> str:
    """*text* up to the middle of the first occurrence of *needle*: a
    truncation inside an element, always mid-token."""
    if len(needle) < 2:
        raise ValueError("the needle must be at least two characters")
    at = text.find(needle)
    if at < 0:
        raise ValueError("the needle is not in the text")
    return text[: at + len(needle) // 2]


def cut_before(text: str, needle: str, occurrence: int = 1) -> str:
    """*text* up to, not including, the *occurrence*-th occurrence of *needle*:
    a truncation at an element boundary."""
    if not needle or occurrence < 1:
        raise ValueError("a needle and an occurrence of one or more")
    at = -1
    for _ in range(occurrence):
        at = text.find(needle, at + 1)
        if at < 0:
            raise ValueError("the needle does not occur that often")
    return text[:at]


def oversized_text(limit: int, unit: str = "x") -> str:
    """A string of ``limit + 1`` characters."""
    if limit < 0 or not unit:
        raise ValueError("a limit of zero or more and a non-empty unit")
    return (unit * (limit + 1))[: limit + 1]


def oversized_bytes(limit: int) -> bytes:
    """A bytes object of ``limit + 1`` bytes."""
    if limit < 0:
        raise ValueError("a limit of zero or more")
    return b"x" * (limit + 1)


def write_text(path: Path, text: str) -> Path:
    """Write *text* as UTF-8 with the line endings exactly as built."""
    path.write_text(text, encoding="utf-8", newline="")
    return path


def write_bytes(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


# --------------------------------------------------------------------------
# hypothesis


def dl_settings(*, uses_tmp_path: bool, max_examples: int = 25) -> settings:
    """Settings for a property test of this suite: deterministic, no example
    database, no deadline, at most 50 examples. A test that takes ``tmp_path``
    passes ``uses_tmp_path=True`` and writes each example under
    ``example_dir(tmp_path)``."""
    if max_examples < 1 or max_examples > _MAX_EXAMPLES:
        raise ValueError(f"max_examples must be from 1 to {_MAX_EXAMPLES}")
    return settings(
        derandomize=True,
        database=None,
        deadline=None,
        max_examples=max_examples,
        suppress_health_check=(
            [HealthCheck.function_scoped_fixture] if uses_tmp_path else []
        ),
    )


def sibling_lists(
    element: SearchStrategy, *, min_size: int = 3, max_size: int = 6
) -> SearchStrategy[list]:
    """Lists of distinct elements, unique by their JSON text."""
    return st.lists(
        element,
        min_size=min_size,
        max_size=max_size,
        unique_by=lambda item: json.dumps(item, sort_keys=True, default=repr),
    )


def example_dir(tmp_path: Path) -> Path:
    """A fresh directory under *tmp_path* for one hypothesis example."""
    return Path(tempfile.mkdtemp(dir=tmp_path))
