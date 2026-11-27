"""An MCP client config server whose field has the wrong type.

The reader leaves such a field out (or reads a scalar as its text) and carries
on with the rest of the entry; that rule is unchanged. The field it left out
is named, so a server read with no command or no environment does not look
like one written that way.
"""

from pathlib import Path
from typing import NamedTuple

import pytest

from automated_security_helper.utils.mcp_config import parse_mcp_config_text
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    with_member,
    with_value_at,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import (
    DOCUMENT,
    description,
    fields_by_name,
    finding_pointers,
    plugin_context,
    read,
    run_converter,
    run_scanner,
    scripts,
    writing_lines,
)

pytestmark = pytest.mark.unit

NOTES = "/mcpServers/notes"
NOT_A_STRING = "is not a string, number or boolean"

# Positions in the tuple that entry_fields returns for a server.
COMMAND, ARGS, ENV = 3, 4, 5


def _line_in_notes(text: str, key: str) -> int:
    """The line of the first member named *key* written after the notes server
    begins. It is found in the text, with no help from the reader under test."""
    (begins,) = writing_lines(text, "notes")
    return next(line for line in writing_lines(text, key) if line > begins)


def _control() -> dict:
    entries, notes = read(json_text(DOCUMENT))
    assert notes == []
    return fields_by_name(entries)


def _with_notes_field(field: str, value):
    existing = field in DOCUMENT["mcpServers"]["notes"]
    if existing:
        return with_value_at(DOCUMENT, f"{NOTES}/{field}", value)
    return with_member(DOCUMENT, NOTES, field, value)


class Row(NamedTuple):
    """One field of the notes server made the wrong type."""

    id: str
    field: str
    value: object
    pointer: str
    #: What follows the pointer in the note.
    sentence: str
    #: Where the entry the reader returns differs from the control's, as
    #: ``{position in entry_fields: value}``. Every other position is the control's.
    changes: dict
    #: The member whose key the note's line is, and how many lines below that key the
    #: note's own place is (an item of a list is on a line of its own).
    line_key: str
    line_offset: int = 0


FIELDS = [
    Row(
        "command-not-a-string",
        "command",
        {"value": CANARY},
        f"{NOTES}/command",
        "is not a string, so the server is read with no command",
        {COMMAND: None},
        "command",
    ),
    Row(
        "url-empty",
        "url",
        "",
        f"{NOTES}/url",
        "is not a non-empty string, so it is not read as the server's url",
        {},
        "url",
    ),
    Row(
        "url-not-a-string",
        "url",
        7,
        f"{NOTES}/url",
        "is not a non-empty string, so it is not read as the server's url",
        {},
        "url",
    ),
    Row(
        "transport-not-a-string",
        "type",
        5,
        f"{NOTES}/type",
        "is not a non-empty string, so it is not read as the server's transport",
        {},
        "type",
    ),
    Row(
        "args-not-a-list",
        "args",
        "x",
        f"{NOTES}/args",
        "is not a list, so the server is read with no arguments",
        {ARGS: ()},
        "args",
    ),
    Row(
        "args-item-a-list",
        "args",
        ["-y", ["nested"], "notes-server"],
        f"{NOTES}/args/1",
        f"{NOT_A_STRING}, so it is left out of the arguments",
        {},
        "args",
        2,
    ),
    Row(
        "args-item-null",
        "args",
        ["-y", None, "notes-server"],
        f"{NOTES}/args/1",
        f"{NOT_A_STRING}, so it is left out of the arguments",
        {},
        "args",
        2,
    ),
    Row(
        "env-not-an-object",
        "env",
        [1],
        f"{NOTES}/env",
        "is not an object, so the server is read with no environment",
        {ENV: ()},
        "env",
    ),
    Row(
        "env-value-an-object",
        "env",
        {"A_FIRST": "1", "NOTES_MODE": {"x": CANARY}, "Z_LAST": "2"},
        f"{NOTES}/env/NOTES_MODE",
        f"{NOT_A_STRING}, so it is left out of the environment",
        {ENV: (("A_FIRST", "1"), ("Z_LAST", "2"))},
        "NOTES_MODE",
    ),
    Row(
        "env-value-null",
        "env",
        {"A_FIRST": "1", "NOTES_MODE": None, "Z_LAST": "2"},
        f"{NOTES}/env/NOTES_MODE",
        f"{NOT_A_STRING}, so it is left out of the environment",
        {ENV: (("A_FIRST", "1"), ("Z_LAST", "2"))},
        "NOTES_MODE",
    ),
    Row(
        "headers-not-an-object",
        "headers",
        "h",
        f"{NOTES}/headers",
        "is not an object, so the server is read with no headers",
        {},
        "headers",
    ),
]


@pytest.mark.parametrize(
    ("field", "value", "pointer", "sentence", "changes", "line_key", "line_offset"),
    [tuple(row[1:]) for row in FIELDS],
    ids=[row.id for row in FIELDS],
)
def test_a_field_of_the_wrong_type_is_named_and_the_rest_is_read_as_before(
    field, value, pointer, sentence, changes, line_key, line_offset
):
    text = json_text(_with_notes_field(field, value))
    entries, notes = read(text)

    control = _control()
    fields = fields_by_name(entries)
    assert set(fields) == set(control)
    assert_mapping_survives(
        {name: value for name, value in control.items() if name != "notes"},
        {name: value for name, value in fields.items() if name != "notes"},
        bad_key=None,
    )
    # The whole entry, not its first three fields: the field that is the wrong type
    # is left out, and nothing else of the entry goes with it.
    expected = list(control["notes"])
    for position, kept in changes.items():
        expected[position] = kept
    assert fields["notes"] == tuple(expected)
    (notes_entry,) = [entry for entry in entries if entry.server_name == "notes"]
    assert notes_entry.headers == {}
    line = _line_in_notes(text, line_key) + line_offset
    assert notes == [f"{pointer} {sentence} (line {line})"]
    assert_not_echoed(notes)


def test_control_numbers_and_booleans_are_read_as_their_text_with_no_note():
    document = with_value_at(
        with_value_at(DOCUMENT, f"{NOTES}/args", [1, True, "x"]),
        f"{NOTES}/env",
        {"N": 2, "B": False},
    )
    entries, notes = read(json_text(document))

    notes_entry = fields_by_name(entries)["notes"]
    assert notes_entry[4] == ("1", "true", "x")
    assert notes_entry[5] == (("B", "false"), ("N", "2"))
    assert notes == []


def test_the_toml_command_of_the_wrong_type_is_named():
    text = (
        "[mcp_servers.files]\n"
        'command = "npx"\n'
        "[mcp_servers.notes]\n"
        "command = 5\n"
        "[mcp_servers.search]\n"
        'command = "npx"\n'
    )
    notes: list = []
    entries = parse_mcp_config_text(text, ".codex/config.toml", notes=notes)

    by_name = {entry.server_name: entry for entry in entries}
    assert by_name["files"].command == "npx"
    assert by_name["search"].command == "npx"
    assert by_name["notes"].command is None
    assert len(notes) == 1
    assert notes[0].startswith(
        "/mcp_servers/notes/command is not a string, so the server is read with no command"
    )


def test_the_pinned_wrong_types_are_still_dropped_and_each_is_named():
    text = (
        '{"mcpServers": {"a": {"command": 5, "args": "x", "env": [1],'
        ' "url": 7, "headers": "h"}}}'
    )
    entries, notes = read(text)

    (entry,) = entries
    assert entry.command is None and entry.args == [] and entry.env == {}
    assert entry.kind == "stdio" and entry.url is None and entry.headers == {}
    named = sorted(note.split(" ", 1)[0] for note in notes)
    assert named == [
        "/mcpServers/a/args",
        "/mcpServers/a/command",
        "/mcpServers/a/env",
        "/mcpServers/a/headers",
        "/mcpServers/a/url",
    ]


def test_the_pinned_stringification_still_holds_and_names_what_it_drops():
    text = (
        '{"mcpServers": {"a": {"command": "c", "args": [1, true, "x", null],'
        ' "env": {"N": 2, "B": false, "Z": null}}}}'
    )
    entries, notes = read(text)

    (entry,) = entries
    assert entry.args == ["1", "true", "x"]
    assert entry.env == {"N": "2", "B": "false"}
    assert sorted(note.split(" ", 1)[0] for note in notes) == [
        "/mcpServers/a/args/3",
        "/mcpServers/a/env/Z",
    ]


def _write(context, text):
    path = Path(context.source_dir) / ".mcp.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, text)
    return path


def test_the_scanner_names_a_command_of_the_wrong_type_and_still_checks_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    _, control_report = run_scanner(
        control_context, monkeypatch, [_write(control_context, json_text(DOCUMENT))]
    )
    control = finding_pointers(control_report)
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    text = json_text(_with_notes_field("command", {"value": CANARY}))
    _, report = run_scanner(context, monkeypatch, [_write(context, text)])

    pointers = finding_pointers(report)
    assert pointers["/mcpServers/files"] == control["/mcpServers/files"]
    assert pointers["/mcpServers/search"] == control["/mcpServers/search"]
    assert "/mcpServers/notes" not in pointers
    assert ".mcp.json: /mcpServers/notes/command is not a string" in description(report)
    assert_ash_warning_naming(
        capture, ".mcp.json", "/mcpServers/notes/command", "is not a string"
    )
    assert_not_echoed(ash_messages(capture) + [description(report)])


def test_the_converter_names_a_command_of_the_wrong_type_and_writes_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    _, control_results = run_converter(
        control_context, monkeypatch, [_write(control_context, json_text(DOCUMENT))]
    )
    control = scripts(control_results)
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    text = json_text(_with_notes_field("command", {"value": CANARY}))
    _, results = run_converter(context, monkeypatch, [_write(context, text)])

    written = scripts(results)
    assert set(written) == {"files.sh", "search.sh"}
    for name in written:
        assert [
            line for line in written[name].splitlines() if "ash-mcp-span" not in line
        ] == [line for line in control[name].splitlines() if "ash-mcp-span" not in line]
    assert_ash_warning_naming(
        capture, "Converting '.mcp.json'", "/mcpServers/notes/command"
    )
    assert_not_echoed(ash_messages(capture))
