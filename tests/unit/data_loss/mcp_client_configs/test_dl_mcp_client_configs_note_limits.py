"""An MCP client config that makes the reader write more notes than a report holds.

A config may be a megabyte, and one wrong element can repeat for every item of a long
list, so the reader lists the first ``MAX_NOTES`` notes of a file and counts the rest.
A key written many times is listed by its first lines and a count, and its note always
names the last line, the one that is read. The limits change only what is reported:
the entries are the same with or without them.
"""

import pytest

from automated_security_helper.utils.mcp_config import parse_mcp_config_text
from automated_security_helper.utils.mcp_config import readers
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_repeated_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed
from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import (
    entry_fields,
    fields_by_name,
    read,
    writing_lines,
)

pytestmark = pytest.mark.unit

# How many notes past the limit each file below would write.
EXTRA = 25


def _bad_args_text(produced: int) -> str:
    """One server whose list of arguments holds *produced* items that are not text."""
    return json_text(
        {
            "mcpServers": {
                "notes": {"command": "npx", "args": ["-y", *[None] * produced]}
            }
        }
    )


def _not_object_servers_text(produced: int) -> str:
    """*produced* servers whose value is not an object."""
    return json_text({"mcpServers": {f"s{n}": 1 for n in range(produced)}})


def _replaced_block_text(produced: int) -> str:
    """A servers block written twice: the note for the block, then one for each of the
    servers the earlier copy held, make *produced* notes."""
    earlier = {f"s{n}": {"command": "npx"} for n in range(produced - 1)}
    return json_text_with_repeated_member(
        {"mcpServers": earlier}, "/mcpServers", {"keep": {"command": "npx"}}
    )


SHAPES = {
    "bad-args-items": _bad_args_text,
    "servers-that-are-not-objects": _not_object_servers_text,
    "servers-of-a-replaced-block": _replaced_block_text,
}


@pytest.mark.parametrize("shape", list(SHAPES), ids=list(SHAPES))
def test_a_file_with_more_notes_than_the_limit_keeps_the_first_and_counts_the_rest(
    shape,
):
    limit = readers.MAX_NOTES

    _, at_the_limit = read(SHAPES[shape](limit))
    _, over_the_limit = read(SHAPES[shape](limit + EXTRA))

    assert len(at_the_limit) == limit
    assert not any(note.startswith("and ") for note in at_the_limit)
    assert len(over_the_limit) == limit + 1
    assert not any(note.startswith("and ") for note in over_the_limit[:limit])
    assert over_the_limit[limit] == f"and {EXTRA} more notes are not listed"


def test_the_notes_that_are_kept_are_the_first_in_the_order_written():
    limit = readers.MAX_NOTES

    _, notes = read(_bad_args_text(limit + EXTRA))

    for position in (0, limit - 1):
        # The first item of the list is the string "-y"; the null items follow it.
        assert notes[position].startswith(
            f"/mcpServers/notes/args/{position + 1} is not a string, number or boolean"
        )


def test_the_limit_changes_what_is_reported_and_not_what_is_read():
    text = _bad_args_text(readers.MAX_NOTES + EXTRA)

    entries, _ = read(text)

    assert fields_by_name(entries)["notes"][4] == ("-y",)
    assert [entry_fields(entry) for entry in entries] == [
        entry_fields(entry) for entry in parse_mcp_config_text(text, ".mcp.json")
    ]


@pytest.mark.parametrize(
    "extra", [0, 1, 7], ids=["at-the-limit", "one-over", "well-over"]
)
def test_a_key_written_many_times_lists_the_first_lines_and_counts_the_rest(extra):
    cap = readers.MAX_REPEAT_LINES
    writes = cap + extra
    body = [f'      "command": "{CANARY}{n}",' for n in range(writes - 1)]
    body.append(f'      "command": "last-{CANARY}"')
    text = (
        "\n".join(
            ["{", '  "mcpServers": {', '    "notes": {', *body, "    }", "  }", "}"]
        )
        + "\n"
    )

    entries, notes = read(text)
    lines = writing_lines(text, "command")

    assert len(lines) == writes
    if extra == 0:
        listed = ", ".join(str(n) for n in lines[:-1]) + f" and {lines[-1]}"
    else:
        listed = ", ".join(str(n) for n in lines[:cap]) + f" and {extra} more"
    assert notes == [
        (
            f"/mcpServers/notes/command is written more than once (lines {listed}); "
            f"only the one at line {lines[-1]} is read"
        )
    ]
    assert fields_by_name(entries)["notes"][3] == f"last-{CANARY}"
    assert_not_echoed(notes)
