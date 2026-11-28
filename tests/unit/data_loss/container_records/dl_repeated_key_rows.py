"""Keys a record can write twice, and the text a one-line message holds for each.

A message that names a repeated key gets the key's own escapes spelled out by the
key's description (a control character, an escape, a newline), and the whole
message is then shown once on one line, which doubles the backslash of an escape
it finds written. So the text a message holds for a key is not the key: each row
records it. A key holding a slash is named as it is, a command form is broken at
its first "#", and a key past the bound is cut.
"""

from __future__ import annotations

from typing import Any, NamedTuple

from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text_with_repeated_member,
    with_member,
)

BACKSLASH = chr(92)
HUGE_KEY_LENGTH = 1 << 20


class KeyRow(NamedTuple):
    """A key, what a message holds for it, and texts no message may hold."""

    label: str
    key: str
    shown: str
    raw: tuple[str, ...] = ()


KEY_ROWS = [
    KeyRow(
        "control-character",
        "a" + chr(1) + "b",
        "a" + BACKSLASH * 2 + "x01b",
        (chr(1),),
    ),
    KeyRow(
        "ansi-escape",
        "a" + chr(27) + "[31mb",
        "a" + BACKSLASH * 2 + "x1b[31mb",
        (chr(27),),
    ),
    KeyRow("newline", "a" + chr(10) + "b", "a" + BACKSLASH + "nb", (chr(10),)),
    KeyRow("slash", "a/b", "a/b"),
    KeyRow("command-form", "##vso[x]", BACKSLASH + "x23#vso[x]", ("##vso[",)),
]
KEY_ROW_IDS = [row.label for row in KEY_ROWS]


def text_repeating_a_key(document: Any, key: str, pointer: str = "") -> str:
    """*document* as JSON text whose object at *pointer* writes *key* twice, the
    canary in the value of each writing."""
    spelled = with_member(document, pointer, key, CANARY)
    escaped = key.replace("~", "~0").replace("/", "~1")
    return json_text_with_repeated_member(spelled, f"{pointer}/{escaped}", CANARY + "2")


def huge_key() -> str:
    """A key of HUGE_KEY_LENGTH characters."""
    return "k" * HUGE_KEY_LENGTH


def cut_key(limit: int) -> str:
    """What a message holds for the huge key when the bound is *limit*: its first
    *limit* characters, then its length."""
    return "k" * limit + f"... ({HUGE_KEY_LENGTH} characters)"


def text_repeating_a_key_under_a_huge_key(document: Any, key: str = "x") -> str:
    """*document* as JSON text with an object under the huge key, written twice
    there: the repeat is one level down, below a parent key no bound limits, so the
    pointer to it is as long as the parent key."""
    parent = huge_key()
    return text_repeating_a_key(
        with_member(document, "", parent, {}), key, "/" + parent
    )


def cut_pointer(limit: int) -> str:
    """What a message holds for the pointer to that object when the bound is
    *limit*: its first *limit* characters (the slash and then the parent key's),
    then the pointer's length."""
    pointer = "/" + huge_key()
    return pointer[:limit] + f"... ({len(pointer)} characters)"
