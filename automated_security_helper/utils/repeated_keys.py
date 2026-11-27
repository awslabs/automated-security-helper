"""Find and refuse a key that one JSON object or YAML mapping writes twice.

JSON and YAML readers keep only the last of two equal keys, so a repeat
silently decides which of two values a program reads. These helpers make the
repeat visible: they find it, name it by key, location and (for YAML) line, and
refuse it with an error instead of letting one value win.

Imports only json, yaml and the standard library, so any layer may use it.
No message built here contains a value, only keys, pointers and line numbers.
"""

import json
from collections import Counter
from dataclasses import dataclass
from typing import Any, Literal, Optional, Union

import yaml
import yaml.constructor

_MERGE_TAG = "tag:yaml.org,2002:merge"
_VALUE_TAG = "tag:yaml.org,2002:value"


def _shown(text: str) -> str:
    """*text* as a message shows it: as written when it is printable and holds
    no quote or backslash, else with its escapes spelled out, so a message
    never carries a control character or an undecodable one."""
    if text.isprintable() and not any(c in text for c in ("'", '"', chr(92))):
        return text
    return repr(text)[1:-1]


def _segment(key: Any) -> str:
    """One RFC 6901 pointer segment for *key*, shown by the display rule."""
    return _shown(str(key).replace("~", "~0").replace("/", "~1"))


def _place_only(mark: Any) -> Any:
    """*mark* without the source text around it: PyYAML prints a mark's line
    under the position, and that line can hold the key's value."""
    if mark is None:
        return None
    return yaml.Mark(mark.name, mark.index, mark.line, mark.column, None, None)


def _line_list(lines: tuple) -> str:
    if len(lines) == 1:
        return f"line {lines[0]}"
    head = ", ".join(str(line) for line in lines[:-1])
    return f"lines {head} and {lines[-1]}"


@dataclass(frozen=True)
class RepeatedKey:
    """A key one object or mapping writes more than once."""

    key: str
    """The key as the document writes it (YAML: the key scalar's text)."""
    pointer: str
    """RFC 6901 pointer of the object or mapping holding the key twice;
    empty for the top level. A YAML mapping entry whose key is not a scalar
    has no text, so it appears in a pointer as ``?<position>``."""
    lines: tuple[int, ...] = ()
    """1-based line of each writing, in document order (YAML only; JSON
    gives an empty tuple)."""

    def describe(self) -> str:
        where = (
            "at the top level"
            if not self.pointer
            else f"in the {'mapping' if self.lines else 'object'} at {self.pointer}"
        )
        text = f"key '{_shown(self.key)}' appears more than once {where}"
        if self.lines:
            text += f" ({_line_list(self.lines)})"
        return text


class RepeatedKeyError(ValueError):
    """One object or mapping writes a key more than once."""

    def __init__(self, repeat: RepeatedKey) -> None:
        super().__init__(repeat.describe())
        self.repeat = repeat

    def __reduce__(self):
        return (RepeatedKeyError, (self.repeat,))

    @property
    def key(self) -> str:
        return self.repeat.key

    @property
    def pointer(self) -> str:
        return self.repeat.pointer

    @property
    def lines(self) -> tuple[int, ...]:
        return self.repeat.lines


class KeyPairs(dict):
    """A JSON object as parsed, with its key/value pairs kept in order,
    repeats included: a dict keeps only the last of two equal keys."""

    def __init__(self, pairs: list) -> None:
        super().__init__(pairs)
        self.pairs = list(pairs)


def repeated_json_key(document: Any) -> Optional[RepeatedKey]:
    """The first key any object in *document* writes more than once, or None.

    *document* is a tree parsed with ``object_pairs_hook=KeyPairs``. An
    object's own keys are checked first (the first key, in order, that the
    object holds more than once), then each value in pair order, list items in
    order. Objects that are not ``KeyPairs`` are not searched.
    """
    stack: list = [(document, "")]
    while stack:
        node, pointer = stack.pop()
        if isinstance(node, KeyPairs):
            keys = [key for key, _ in node.pairs]
            counts = Counter(keys)
            for key in keys:
                if counts[key] > 1:
                    return RepeatedKey(key, pointer)
            children = [
                (value, f"{pointer}/{_segment(key)}") for key, value in node.pairs
            ]
        elif isinstance(node, list):
            children = [
                (value, f"{pointer}/{index}") for index, value in enumerate(node)
            ]
        else:
            continue
        stack.extend(reversed(children))
    return None


class _RepeatSignal(Exception):
    """Raised by the fast pairs hook when an object holds a repeated key."""


def _dict_unless_repeated(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _RepeatSignal
    return result


def loads_refusing_repeated_keys(
    text: Union[str, bytes, bytearray], **kwargs: Any
) -> Any:
    """``json.loads`` that raises :class:`RepeatedKeyError` when any object in
    *text* writes a key twice.

    *kwargs* go to ``json.loads`` unchanged (``parse_constant``,
    ``parse_float``, ``parse_int``, ``cls``, ``strict``); passing
    ``object_pairs_hook`` or ``object_hook`` is a ``TypeError``, the helper
    owns the hook. Every other error (``json.JSONDecodeError``,
    ``RecursionError``, ``UnicodeDecodeError``, a ``parse_constant`` refusal)
    propagates unchanged. ``RepeatedKeyError`` is a ``ValueError`` but not a
    ``json.JSONDecodeError``, so a caller that catches only the latter adds it.

    The result holds plain ``dict`` and ``list`` objects and equals
    ``json.loads(text, **kwargs)`` for every input with no repeat.
    """
    for name in ("object_pairs_hook", "object_hook"):
        if name in kwargs:
            raise TypeError(f"loads_refusing_repeated_keys owns the {name} argument")
    try:
        return json.loads(text, object_pairs_hook=_dict_unless_repeated, **kwargs)
    except _RepeatSignal:
        pass
    found = repeated_json_key(json.loads(text, object_pairs_hook=KeyPairs, **kwargs))
    if found is None:
        raise ValueError("an object writes a key more than once") from None
    raise RepeatedKeyError(found) from None


def repeated_yaml_key(node: yaml.Node) -> Optional[RepeatedKey]:
    """The first key any mapping in a composed YAML document (``yaml.compose``,
    nothing constructed) writes more than once, or None.

    Same order as :func:`repeated_json_key`. Keys are compared by their
    scalar text; a key that is not a scalar is ignored. An alias is the node
    it names, so a node reached twice is searched once, and a recursive alias
    does not loop. ``lines`` holds the line of every writing of the key in
    the mapping that repeats it.
    """
    seen: set = set()
    stack: list = [(node, "")]
    while stack:
        current, pointer = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, yaml.MappingNode):
            texts = [
                key.value if isinstance(key, yaml.ScalarNode) else None
                for key, _ in current.value
            ]
            counts = Counter(text for text in texts if text is not None)
            for text in texts:
                if text is not None and counts[text] > 1:
                    lines = tuple(
                        key.start_mark.line + 1
                        for (key, _), other in zip(current.value, texts)
                        if other == text
                    )
                    return RepeatedKey(text, pointer, lines)
            children = [
                (
                    value,
                    f"{pointer}/{_segment(text) if text is not None else f'?{index}'}",
                )
                for index, ((_, value), text) in enumerate(zip(current.value, texts))
            ]
        elif isinstance(current, yaml.SequenceNode):
            children = [
                (value, f"{pointer}/{index}")
                for index, value in enumerate(current.value)
            ]
        else:
            continue
        stack.extend(reversed(children))
    return None


def refuse_repeated_mapping_keys(
    constructor: "yaml.constructor.BaseConstructor",
    node: yaml.MappingNode,
    *,
    compare: Literal["text", "constructed"] = "constructed",
) -> None:
    """Raise ``yaml.constructor.ConstructorError`` when *node* writes a key twice.

    Call it on a node before ``flatten_mapping`` has folded merged keys into
    it (on a node already flattened, a merged key and an explicit one would
    look like a repeat); :class:`RefusesRepeatedKeys` does this once per node.
    Merge keys and keys that are not scalars are skipped.

    ``compare="text"``: two keys are equal when their written text is equal.
    ``compare="constructed"``: two keys are equal when the constructor builds
    equal values from them, which is what a dict would overwrite (``true`` and
    ``yes`` both build True; ``1`` and ``'1'`` differ). A key that builds an
    unhashable value is skipped.

    The error names the key and the line of its first writing; PyYAML renders
    the position of the second writing from the marks.
    """
    if compare not in ("text", "constructed"):
        raise ValueError(f"compare must be 'text' or 'constructed', not {compare!r}")
    first_lines: dict = {}
    for key_node, _ in node.value:
        if not isinstance(key_node, yaml.ScalarNode) or key_node.tag == _MERGE_TAG:
            continue
        if compare == "text" or key_node.tag == _VALUE_TAG:
            # A plain ``=`` is tagged "value", which no constructor builds;
            # PyYAML loads it as the string it is, so compare it by its text.
            marker: Any = key_node.value
        else:
            marker = constructor.construct_object(key_node, deep=False)
        try:
            earlier = first_lines.get(marker)
        except TypeError:
            continue
        if earlier is None:
            first_lines[marker] = key_node.start_mark.line + 1
            continue
        raise yaml.constructor.ConstructorError(
            "while constructing a mapping",
            _place_only(node.start_mark),
            f"found key '{_shown(key_node.value)}' a second time "
            f"(first written at line {earlier})",
            _place_only(key_node.start_mark),
        )


class RefusesRepeatedKeys:
    """Mixin for a PyYAML constructor or loader class; put it BEFORE the
    loader in the bases so its methods run first.

    Each mapping node is checked once, before anything changes it. PyYAML
    folds a merged node into the mapping that merges it, in place, and builds
    nested mappings in rounds by depth, so a node can be flattened before its
    own turn comes. The check therefore also runs inside ``flatten_mapping``,
    which PyYAML calls on every mapping it builds as a mapping, and on every
    merged node, before it edits either; a node already checked is not checked
    again, so a chain of merges loads exactly as ``yaml.safe_load`` loads it
    and only a key a mapping really writes twice is refused. A composed
    document is built once: building the same composed node twice starts with
    an empty record of checked nodes, which is not supported."""

    def _check_mapping_once(self, node) -> None:
        checked = self.__dict__.get("_repeat_checked_nodes")
        if checked is None:
            checked = self.__dict__["_repeat_checked_nodes"] = set()
        if node in checked:
            return
        checked.add(node)
        refuse_repeated_mapping_keys(self, node)

    def construct_document(self, node):
        self.__dict__["_repeat_checked_nodes"] = set()
        return super().construct_document(node)

    def flatten_mapping(self, node):
        if isinstance(node, yaml.MappingNode):
            self._check_mapping_once(node)
        return super().flatten_mapping(node)

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            self._check_mapping_once(node)
        return super().construct_mapping(node, deep=deep)
