"""An MCP client config with a server entry, the servers block or the document of the wrong shape.

A server entry that is not an object is left out and named. A servers block that
is not an object holds no readable server, and the file says so. The servers
beside a bad entry are read as they are written.
"""

from pathlib import Path

import pytest

from automated_security_helper.utils.mcp_config import parse_mcp_config_text
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    json_text,
    with_member,
    with_value_at,
    without_member,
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
    OTHER_FILES,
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

pytestmark = pytest.mark.unit


def _control() -> dict:
    entries, notes = read(json_text(DOCUMENT))
    assert notes == []
    return fields_by_name(entries)


def _siblings_survive(entries, *, bad_name):
    control = _control()
    fields = fields_by_name(entries)
    assert_mapping_survives(control, fields, bad_key=bad_name)


def test_control_three_servers_read_with_no_note():
    entries, notes = read(json_text(DOCUMENT))

    assert [entry.server_name for entry in entries] == ["files", "notes", "search"]
    assert notes == []


def test_a_server_that_is_a_string_is_left_out_and_named():
    text = json_text(with_value_at(DOCUMENT, "/mcpServers/notes", "npx -y " + CANARY))
    entries, notes = read(text)
    line = writing_lines(text, "notes")[0]

    _siblings_survive(entries, bad_name="notes")
    assert "notes" not in fields_by_name(entries)
    assert notes == [
        f"/mcpServers/notes is not an object, so the server is not read (line {line})"
    ]
    assert_not_echoed(notes)


@pytest.mark.parametrize(
    "bad",
    [None, 5, ["npx"]],
    ids=["entry-null", "entry-number", "entry-list"],
)
def test_a_server_of_another_type_is_left_out_and_named(bad):
    text = json_text(with_value_at(DOCUMENT, "/mcpServers/notes", bad))
    entries, notes = read(text)
    line = writing_lines(text, "notes")[0]

    _siblings_survive(entries, bad_name="notes")
    assert "notes" not in fields_by_name(entries)
    assert notes == [
        f"/mcpServers/notes is not an object, so the server is not read (line {line})"
    ]


@pytest.mark.parametrize(
    "bad",
    [list(SERVERS.values()), None],
    ids=["block-list", "block-null"],
)
def test_a_servers_block_that_is_not_an_object_is_named(bad):
    text = json_text(with_value_at(DOCUMENT, "/mcpServers", bad))
    entries, notes = read(text)
    line = writing_lines(text, "mcpServers")[0]

    assert entries == []
    assert notes == [
        f"/mcpServers is not an object, so none of its servers is read (line {line})"
    ]


def test_a_document_that_is_not_an_object_is_named():
    entries, notes = read(json_text(list(SERVERS.values())))

    assert entries == []
    assert notes == ["the document is not an object, so no server is read"]


def test_an_absent_servers_block_is_a_valid_config_and_stays_silent():
    entries, notes = read(json_text(without_member(DOCUMENT, "/mcpServers")))

    assert entries == []
    assert notes == []


def test_the_pinned_wrong_shapes_still_read_as_no_servers_and_are_named():
    cases = {
        "{}": [],
        "[]": ["the document is not an object, so no server is read"],
        '{"mcpServers": []}': [
            "/mcpServers is not an object, so none of its servers is read (line 1)"
        ],
        '{"mcpServers": {"a": 1}}': [
            "/mcpServers/a is not an object, so the server is not read (line 1)"
        ],
    }
    for text, expected in cases.items():
        assert parse_mcp_config_text(text, ".mcp.json") == []
        entries, notes = read(text)
        assert entries == []
        assert notes == expected


@pytest.mark.parametrize(
    ("document", "pointer"),
    [
        ({"mcpServers": {"notes": {"command": "npx"}}}, "/mcpServers/notes"),
    ],
    ids=["empty-entry"],
)
def test_an_entry_with_nothing_in_it_is_a_stdio_entry_and_silent(document, pointer):
    entries, notes = read(json_text(with_value_at(document, pointer, {})))

    assert [entry_fields(entry) for entry in entries] == [
        ("notes", "/mcpServers/notes", "stdio", None, (), (), None, None)
    ]
    assert notes == []


def test_an_empty_servers_block_holds_no_server_and_is_silent():
    entries, notes = read(json_text(with_value_at(DOCUMENT, "/mcpServers", {})))

    assert entries == []
    assert notes == []


def test_a_transport_outside_the_known_set_is_kept_as_written():
    text = json_text(
        with_member(DOCUMENT, "/mcpServers/notes", "type", "carrier-pigeon")
    )
    entries, notes = read(text)

    assert fields_by_name(entries)["notes"][7] == "carrier-pigeon"
    assert notes == []


def test_a_server_name_holding_a_lone_surrogate_is_kept_as_written():
    renamed = {
        "mcpServers": {
            "files": SERVERS["files"],
            "notes" + LONE_SURROGATE: SERVERS["notes"],
            "search": SERVERS["search"],
        }
    }
    entries, notes = read(json_text(renamed))

    assert [entry.server_name for entry in entries] == [
        "files",
        "notes" + LONE_SURROGATE,
        "search",
    ]
    assert notes == []


def test_fields_the_reader_does_not_know_are_ignored_by_design():
    document = with_member(DOCUMENT, "/mcpServers/notes", "timeout", 30)
    document = {**document, "inputs": []}
    entries, notes = read(json_text(document))

    assert fields_by_name(entries) == _control()
    assert notes == []


def _write(context, name, text):
    path = Path(context.source_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, text)
    return path


def test_the_scanner_names_a_servers_block_that_is_not_an_object(
    tmp_path, monkeypatch, capture
):
    context = plugin_context(tmp_path, monkeypatch)
    paths = [
        _write(context, name, json_text(document))
        for name, document in OTHER_FILES.items()
    ]
    paths.append(
        _write(
            context,
            ".mcp.json",
            json_text(
                with_value_at(DOCUMENT, "/mcpServers", [*SERVERS.values(), CANARY])
            ),
        )
    )
    _, report = run_scanner(context, monkeypatch, paths)

    pointers = finding_pointers(report)
    assert pointers["/mcpServers/cursor_files"]
    assert pointers["/servers/vscode_files"]
    assert ".mcp.json: /mcpServers is not an object" in description(report)
    assert_ash_warning_naming(capture, ".mcp.json", "/mcpServers is not an object")
    assert_not_echoed(ash_messages(capture) + [description(report)])


def test_the_converter_names_a_server_that_is_not_an_object_and_writes_the_rest(
    tmp_path, monkeypatch, capture
):
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    path = _write(control_context, ".mcp.json", json_text(DOCUMENT))
    _, control_results = run_converter(control_context, monkeypatch, [path])
    control = scripts(control_results)
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    text = json_text(with_value_at(DOCUMENT, "/mcpServers/notes", "npx -y " + CANARY))
    path = _write(context, ".mcp.json", text)
    _, results = run_converter(context, monkeypatch, [path])

    written = scripts(results)
    assert set(written) == {"files.sh", "search.sh"}
    for name in written:
        assert [
            line for line in written[name].splitlines() if "ash-mcp-span" not in line
        ] == [line for line in control[name].splitlines() if "ash-mcp-span" not in line]
    assert_ash_warning_naming(capture, "Converting '.mcp.json'", "/mcpServers/notes")
    assert_not_echoed(ash_messages(capture))
