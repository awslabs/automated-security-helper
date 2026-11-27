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
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import (
    DOCUMENT,
    SERVERS,
    description,
    entry_fields,
    fields_by_name,
    finding_pointers,
    plugin_context,
    read,
    run_converter,
    run_scanner,
    scripts,
    writing_lines,
)
from automated_security_helper.utils.mcp_config import parse_mcp_config_text
from tests.utils.process_guard import refuse_process_starts

pytestmark = pytest.mark.unit

NOTES_SECOND = {"command": "notes-server-" + CANARY}


def _notes_twice_text() -> str:
    return json_text_with_repeated_member(DOCUMENT, "/mcpServers/notes", NOTES_SECOND)


def _control_fields() -> dict:
    entries, notes = read(json_text(DOCUMENT))
    assert notes == []
    return fields_by_name(entries)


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
    control = _control_fields()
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
    (path,) = _write(control_context, json_text(DOCUMENT))
    _, control_report = run_scanner(control_context, monkeypatch, [path])
    control = finding_pointers(control_report)
    assert control["/mcpServers/files"] and control["/mcpServers/search"]
    assert_no_ash_warning(capture)

    text = _notes_twice_text()
    context = plugin_context(tmp_path / "mutated", monkeypatch)
    (path,) = _write(context, text)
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


def test_the_converter_names_the_shadowed_server_and_still_writes_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    (path,) = _write(control_context, json_text(DOCUMENT))
    _, control_results = run_converter(control_context, monkeypatch, [path])
    control = scripts(control_results)
    assert set(control) == {"files.sh", "notes.sh", "search.sh"}
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    (path,) = _write(context, _notes_twice_text())
    started = refuse_process_starts(monkeypatch)
    _, results = run_converter(context, monkeypatch, [path])

    assert started == []
    written = scripts(results)
    # The span comment names a line, and the repeat moves every later line.
    assert _command(written["files.sh"]) == _command(control["files.sh"])
    assert _command(written["search.sh"]) == _command(control["search.sh"])
    assert_ash_warning_naming(capture, "Converting '.mcp.json'", "/mcpServers/notes")
    assert_not_echoed(ash_messages(capture))


def _command(script: str) -> list:
    """The script's lines that are not span comments."""
    return [line for line in script.splitlines() if not line.startswith("# ash-mcp-")]


def _write(context, text, name=".mcp.json"):
    from pathlib import Path

    path = Path(context.source_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, text)
    return [path]


def test_a_servers_block_written_twice_names_every_server_it_shadows():
    text = json_text_with_repeated_member(
        DOCUMENT, "/mcpServers", {"search": SERVERS["search"]}
    )
    entries, notes = read(text)
    first, second = writing_lines(text, "mcpServers")

    assert [entry.server_name for entry in entries] == ["search"]
    assert notes == [
        (
            f"/mcpServers is written more than once (lines {first} and {second}); "
            f"only the one at line {second} is read"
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
