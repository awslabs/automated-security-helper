"""An MCP client config that writes a server, a field or the servers block twice.

The reader keeps the last writing (the pinned rule). What the earlier writing
held must be named, so a reader of the report knows which definition the
policy checks and the converted scripts did not see.
"""

import pytest

from automated_security_helper.utils.mcp_config import McpConfigParseError
from automated_security_helper.utils.mcp_config import json_spans
from automated_security_helper.utils.mcp_config.json_spans import parse_json_with_spans
from automated_security_helper.utils.mcp_config.model import Span
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_repeated_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import (
    DOCUMENT,
    OTHER_FILES,
    SERVERS,
    assert_scripts_match,
    control_fields,
    description,
    entry_fields,
    fields_by_name,
    finding_pointers,
    plugin_context,
    read,
    run_converter,
    run_scanner,
    scripts,
    write_config,
    writing_lines,
)
from automated_security_helper.utils.mcp_config import parse_mcp_config_text
from tests.utils.process_guard import refuse_process_starts

pytestmark = pytest.mark.unit

NOTES_SECOND = {"command": "notes-server-" + CANARY}

# A server name that holds a control character and an ANSI escape sequence: the bell,
# then the sequence that turns the text red. A report is read in viewers that act on
# both, so neither may be written into it as it is.
UNSAFE_NAME = "notes\x07\x1b[31m"
# The same name as a report shows it: each control character as its escape, which is
# text (a backslash, an x and two hex digits) and no control.
SHOWN_NAME = "notes\\x07\\x1b[31m"

# The fixture's servers with the planted value in each command, so a note that
# quotes a value of the copy that is not read shows up.
PLANTED_DOCUMENT = {
    "mcpServers": {
        name: {**server, "command": f"{server['command']}-{CANARY}"}
        for name, server in SERVERS.items()
    }
}


def _not_read(pointer: str, line: int, read: int) -> str:
    return (
        f"{pointer} is written in an earlier copy of /mcpServers (line {line}), "
        f"and the copy at line {read} does not write it, so the server is not read"
    )


def _read_instead(pointer: str, line: int, read: int) -> str:
    return (
        f"{pointer} is written in an earlier copy of /mcpServers (line {line}); "
        f"the one at line {read} is read instead"
    )


def _notes_twice_text() -> str:
    return json_text_with_repeated_member(DOCUMENT, "/mcpServers/notes", NOTES_SECOND)


def _lines_phrase(lines: list) -> str:
    if len(lines) == 2:
        return f"lines {lines[0]} and {lines[1]}"
    return f"lines {', '.join(map(str, lines[:-1]))} and {lines[-1]}"


def test_control_the_fixture_reads_with_no_note():
    entries, notes = read(json_text(DOCUMENT))

    assert [entry.server_name for entry in entries] == ["files", "notes", "search"]
    assert notes == []
    assert parse_json_with_spans(json_text(DOCUMENT)).repeats == []


def test_a_server_written_twice_keeps_the_last_and_names_the_first():
    text = _notes_twice_text()
    entries, notes = read(text)
    control = control_fields()
    first, second = writing_lines(text, "notes")

    fields = fields_by_name(entries)
    assert fields["files"] == control["files"]
    assert fields["search"] == control["search"]
    assert fields["notes"][3] == NOTES_SECOND["command"]
    assert notes == [
        (
            f"/mcpServers/notes is written more than once (lines {first} and "
            f"{second}); only the one at line {second} is read"
        )
    ]
    assert_not_echoed(notes)


def test_the_scanner_names_the_shadowed_server_and_still_checks_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    path = write_config(control_context, json_text(DOCUMENT))
    _, control_report = run_scanner(control_context, monkeypatch, [path])
    control = finding_pointers(control_report)
    assert control["/mcpServers/files"] and control["/mcpServers/search"]
    assert_no_ash_warning(capture)

    text = _notes_twice_text()
    context = plugin_context(tmp_path / "mutated", monkeypatch)
    path = write_config(context, text)
    started = refuse_process_starts(monkeypatch)
    _, report = run_scanner(context, monkeypatch, [path])

    assert started == []
    pointers = finding_pointers(report)
    assert pointers["/mcpServers/files"] == control["/mcpServers/files"]
    assert pointers["/mcpServers/search"] == control["/mcpServers/search"]
    second = writing_lines(text, "notes")[1]
    assert ".mcp.json: /mcpServers/notes is written more than once" in description(
        report
    )
    assert_ash_warning_naming(
        capture, ".mcp.json", "/mcpServers/notes", f"line {second}"
    )
    assert_not_echoed(ash_messages(capture) + [description(report)])


def test_a_server_name_with_a_control_character_is_not_written_raw_into_the_report(
    tmp_path, monkeypatch, capture
):
    others = {name: server for name, server in SERVERS.items() if name != "notes"}
    document = {"mcpServers": {**others, UNSAFE_NAME: SERVERS["notes"]}}
    text = json_text_with_repeated_member(
        document, f"/mcpServers/{UNSAFE_NAME}", NOTES_SECOND
    )
    context = plugin_context(tmp_path, monkeypatch)
    path = write_config(context, text)
    started = refuse_process_starts(monkeypatch)
    _, report = run_scanner(context, monkeypatch, [path])

    assert started == []
    written = description(report)
    # The key holds the bell and the escape sequence, and neither reaches the report
    # as it is.
    assert "\x07" not in written
    assert "\x1b" not in written
    # The note that names the server is still there, with both shown as escapes.
    assert f".mcp.json: /mcpServers/{SHOWN_NAME} is written more than once" in written
    assert_not_echoed(ash_messages(capture) + [written])


def test_the_converter_names_the_shadowed_server_and_still_writes_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    path = write_config(control_context, json_text(DOCUMENT))
    _, control_results = run_converter(control_context, monkeypatch, [path])
    control = scripts(control_results)
    assert set(control) == {"files.sh", "notes.sh", "search.sh"}
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    path = write_config(context, _notes_twice_text())
    started = refuse_process_starts(monkeypatch)
    _, results = run_converter(context, monkeypatch, [path])

    assert started == []
    written = scripts(results)
    # The repeated server still gets its script, and it holds the command of the
    # copy that is read, not the one written before it.
    assert set(written) == {"files.sh", "notes.sh", "search.sh"}
    assert NOTES_SECOND["command"] in written["notes.sh"]
    assert SERVERS["notes"]["command"] not in written["notes.sh"]
    # The servers beside it are written as they are in the control.
    assert_scripts_match(
        {name: written[name] for name in ("files.sh", "search.sh")}, control
    )
    assert_ash_warning_naming(capture, "Converting '.mcp.json'", "/mcpServers/notes")
    assert_not_echoed(ash_messages(capture))


def test_a_servers_block_written_twice_names_every_server_it_shadows():
    text = json_text_with_repeated_member(
        PLANTED_DOCUMENT, "/mcpServers", {"search": SERVERS["search"]}
    )
    entries, notes = read(text)
    first, second = writing_lines(text, "mcpServers")
    (files,) = writing_lines(text, "files")
    (kept,) = writing_lines(text, "notes")
    earlier_search, later_search = writing_lines(text, "search")

    assert [entry.server_name for entry in entries] == ["search"]
    assert fields_by_name(entries)["search"] == control_fields()["search"]
    assert notes == [
        (
            f"/mcpServers is written more than once (lines {first} and {second}); "
            f"only the one at line {second} is read"
        ),
        _not_read("/mcpServers/files", files, second),
        _not_read("/mcpServers/notes", kept, second),
        _read_instead("/mcpServers/search", earlier_search, later_search),
    ]
    assert_not_echoed(notes)


def test_a_servers_block_written_three_times_names_the_servers_of_both_earlier_copies():
    text = (
        "{\n"
        '  "mcpServers": {\n'
        '    "files": {"command": "npx"}\n'
        "  },\n"
        '  "mcpServers": {\n'
        '    "notes": {"command": "npx"}\n'
        "  },\n"
        '  "mcpServers": {\n'
        '    "search": {"command": "npx"}\n'
        "  }\n"
        "}\n"
    )
    entries, notes = read(text)
    first, middle, last = writing_lines(text, "mcpServers")

    assert [entry.server_name for entry in entries] == ["search"]
    assert notes == [
        (
            f"/mcpServers is written more than once (lines {first}, {middle} and "
            f"{last}); only the one at line {last} is read"
        ),
        _not_read("/mcpServers/files", writing_lines(text, "files")[0], last),
        _not_read("/mcpServers/notes", writing_lines(text, "notes")[0], last),
    ]


def test_a_repeat_inside_a_server_a_later_copy_replaced_is_not_reported_as_read():
    text = (
        "{\n"
        '  "mcpServers": {\n'
        '    "notes": {"command": "one", "command": "two"},\n'
        '    "notes": {"command": "three"}\n'
        "  }\n"
        "}\n"
    )
    entries, notes = read(text)
    first, second = writing_lines(text, "notes")

    assert fields_by_name(entries)["notes"][3] == "three"
    assert notes == [
        (
            f"/mcpServers/notes is written more than once (lines {first} and "
            f"{second}); only the one at line {second} is read"
        )
    ]
    assert not any(f"only the one at line {first} is read" in note for note in notes)


def test_a_repeat_inside_a_block_a_later_block_replaced_is_not_reported_as_read():
    text = (
        "{\n"
        '  "mcpServers": {\n'
        '    "notes": {"command": "one"},\n'
        '    "notes": {"command": "two"}\n'
        "  },\n"
        '  "mcpServers": {\n'
        '    "search": {"command": "npx"}\n'
        "  }\n"
        "}\n"
    )
    entries, notes = read(text)
    first, second = writing_lines(text, "mcpServers")
    last_notes_line = writing_lines(text, "notes")[-1]

    assert [entry.server_name for entry in entries] == ["search"]
    assert notes == [
        (
            f"/mcpServers is written more than once (lines {first} and {second}); "
            f"only the one at line {second} is read"
        ),
        _not_read("/mcpServers/notes", last_notes_line, second),
    ]


def test_only_the_repeats_of_the_copy_that_is_read_are_reported():
    text = (
        "{\n"
        '  "mcpServers": {\n'
        '    "a": {"command": "x", "command": "y"}\n'
        "  },\n"
        '  "mcpServers": {\n'
        '    "b": {"command": "x", "command": "y"}\n'
        "  },\n"
        '  "mcpServers": {\n'
        '    "c": {"command": "x", "command": "y"}\n'
        "  }\n"
        "}\n"
    )
    entries, notes = read(text)
    (c_line,) = writing_lines(text, "c")
    shadowed = "is written in an earlier copy of /mcpServers"

    assert [entry.server_name for entry in entries] == ["c"]
    assert any(
        note.startswith("/mcpServers is written more than once") for note in notes
    )
    assert (
        f"/mcpServers/c/command is written more than once (lines {c_line} and "
        f"{c_line}); only the one at line {c_line} is read"
    ) in notes
    assert not any("/mcpServers/a/command" in note for note in notes)
    assert not any("/mcpServers/b/command" in note for note in notes)
    assert any(note.startswith(f"/mcpServers/a {shadowed}") for note in notes)
    assert any(note.startswith(f"/mcpServers/b {shadowed}") for note in notes)


def test_the_span_table_keeps_the_members_of_a_copy_a_later_copy_replaced():
    text = (
        "{\n"
        '  "a": {\n'
        '    "x": 1,\n'
        '    "y": 2,\n'
        '    "x": 3\n'
        "  },\n"
        '  "a": {\n'
        '    "z": 4\n'
        "  }\n"
        "}\n"
    )

    parsed = parse_json_with_spans(text)

    assert parsed.value == {"a": {"z": 4}}
    assert [repeat.pointer for repeat in parsed.repeats] == ["/a"]
    (repeat,) = parsed.repeats
    (y_line,) = writing_lines(text, "y")
    last_x_line = writing_lines(text, "x")[-1]
    assert [(member.pointer, member.key_span.line) for member in repeat.shadowed] == [
        ("/a/y", y_line),
        ("/a/x", last_x_line),
    ]


@pytest.mark.parametrize(
    ("rel_path", "repeated", "control"),
    [
        pytest.param(
            ".mcp.json",
            json_text_with_repeated_member({**DOCUMENT, "extra": 1}, "/extra", 2),
            json_text({**DOCUMENT, "extra": 2}),
            id="top-level-key",
        ),
        pytest.param(
            ".vscode/mcp.json",
            json_text_with_repeated_member(
                {
                    "inputs": [{"id": "token", "type": "promptString"}],
                    **OTHER_FILES[".vscode/mcp.json"],
                },
                "/inputs/0/type",
                "pickString",
            ),
            json_text(
                {
                    "inputs": [{"id": "token", "type": "pickString"}],
                    **OTHER_FILES[".vscode/mcp.json"],
                }
            ),
            id="vscode-inputs",
        ),
    ],
)
def test_a_repeat_outside_the_servers_block_writes_no_note(rel_path, repeated, control):
    entries, notes = read(repeated, rel_path)
    control_entries, control_notes = read(control, rel_path)

    assert control_notes == []
    assert entries
    assert [entry_fields(entry) for entry in entries] == [
        entry_fields(entry) for entry in control_entries
    ]
    assert notes == []


def test_a_repeat_outside_the_servers_block_leaves_the_servers_notes_alone():
    text = (
        "{\n"
        '  "extra": 1,\n'
        '  "extra": 2,\n'
        '  "mcpServers": {\n'
        '    "files": {"command": "npx"},\n'
        '    "notes": {"command": "one"},\n'
        '    "notes": {"command": "two"}\n'
        "  }\n"
        "}\n"
    )
    _, notes = read(text)
    first, second = writing_lines(text, "notes")

    assert notes == [
        (
            f"/mcpServers/notes is written more than once (lines {first} and "
            f"{second}); only the one at line {second} is read"
        )
    ]


def test_a_field_written_twice_names_the_field():
    text = json_text_with_repeated_member(
        DOCUMENT, "/mcpServers/notes/command", "notes-server"
    )
    entries, notes = read(text)
    first, second = writing_lines(text, "command")[1:3]

    notes_entry = fields_by_name(entries)["notes"]
    assert notes_entry[3] == "notes-server"
    assert notes == [
        (
            f"/mcpServers/notes/command is written more than once (lines {first} "
            f"and {second}); only the one at line {second} is read"
        )
    ]


def test_a_server_written_three_times_names_all_three_lines():
    text = (
        "{\n"
        '  "mcpServers": {\n'
        '    "files": {"command": "npx"},\n'
        '    "notes": {"command": "one"},\n'
        '    "notes": {"command": "two"},\n'
        '    "notes": {"command": "three"},\n'
        '    "search": {"command": "npx"}\n'
        "  }\n"
        "}\n"
    )
    entries, notes = read(text)

    assert [entry.server_name for entry in entries] == ["files", "notes", "search"]
    assert fields_by_name(entries)["notes"][3] == "three"
    assert notes == [
        (
            "/mcpServers/notes is written more than once "
            f"({_lines_phrase([4, 5, 6])}); only the one at line 6 is read"
        )
    ]


def test_a_toml_table_declared_twice_is_still_refused_by_the_reader():
    text = (
        "[mcp_servers.files]\n"
        'command = "npx"\n'
        "[mcp_servers.notes]\n"
        'command = "one"\n'
        "[mcp_servers.notes]\n"
        'command = "two"\n'
    )

    with pytest.raises(McpConfigParseError) as excinfo:
        parse_mcp_config_text(text, ".codex/config.toml")

    assert excinfo.value.reason == "invalid TOML"
    assert excinfo.value.line >= 1


def test_the_span_table_records_each_repeat_and_still_keeps_the_last():
    parsed = parse_json_with_spans('{"a": 1, "a": 22}')

    assert parsed.value == {"a": 22}
    assert parsed.spans["/a"] == Span(line=1, col=15, end_line=1, end_col=17)
    assert parsed.repeats == [
        json_spans.RepeatedMember(
            "/a",
            Span(line=1, col=2, end_line=1, end_col=5),
            Span(line=1, col=10, end_line=1, end_col=13),
        )
    ]


def test_the_entry_the_reader_keeps_is_the_last_one_written():
    entries, _ = read(_notes_twice_text())

    (notes_entry,) = [entry for entry in entries if entry.server_name == "notes"]
    assert entry_fields(notes_entry)[3:7] == (NOTES_SECOND["command"], (), (), None)
