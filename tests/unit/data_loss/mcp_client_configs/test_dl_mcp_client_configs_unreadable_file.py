"""An MCP client config file the policy scanner cannot read.

The scanner runs with the converter off in some configurations, so its own
report is the only place a skipped file can be named. One unreadable file must
not cost the findings of the files beside it, and it must show up in the
results' list of inputs not scanned as well as in the log.
"""

import os
from pathlib import Path

import pytest

from automated_security_helper.utils.mcp_config import (
    McpConfigParseError,
    parse_mcp_config_text,
)
from automated_security_helper.utils.mcp_config import json_spans
from automated_security_helper.utils.mcp_config.readers import MAX_CONFIG_BYTES
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    write_bytes,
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
    OTHER_FILES,
    description,
    finding_pointers,
    plugin_context,
    run_converter,
    run_scanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner import (
    RULE_UNPINNED_RUNNER,
)

pytestmark = pytest.mark.unit

_PACKAGE = CANARY + "-" + "x" * 30
_RENAMED = {
    "mcpServers": {
        "notes": {"command": "npx", "args": ["-y", _PACKAGE]},
    }
}


def _parse_error_reason(text: str) -> str:
    with pytest.raises(McpConfigParseError) as excinfo:
        parse_mcp_config_text(text, ".mcp.json")
    error = excinfo.value
    return f"{error.reason} at line {error.line}, column {error.col}"


def _stage(context, mcp_json):
    """Write the two other configs and `.mcp.json` (text, bytes, or None to leave
    it for the caller); returns the three paths in the scanner's order."""
    root = Path(context.source_dir)
    paths = []
    for name, document in OTHER_FILES.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text(path, json_text(document))
        paths.append(path)
    target = root / ".mcp.json"
    if isinstance(mcp_json, bytes):
        write_bytes(target, mcp_json)
    elif isinstance(mcp_json, str):
        write_text(target, mcp_json)
    paths.append(target)
    return sorted(paths, key=lambda path: path.relative_to(root).as_posix())


def _others_survive(report):
    pointers = finding_pointers(report)
    assert pointers.get("/mcpServers/cursor_files") == {RULE_UNPINNED_RUNNER}
    assert pointers.get("/servers/vscode_files") == {RULE_UNPINNED_RUNNER}


def test_control_three_clean_files_leave_nothing_unscanned(
    tmp_path, monkeypatch, capture
):
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, json_text(DOCUMENT))
    scanner, report = run_scanner(context, monkeypatch, paths)

    _others_survive(report)
    assert getattr(scanner, "inputs_not_scanned", []) == []
    assert_no_ash_warning(capture)


def _padded(text: str, size: int) -> str:
    return text + " " * (size - len(text.encode()))


def _deep() -> str:
    depth = json_spans.MAX_DEPTH + 5
    return '{"mcpServers": ' + "[" * depth + "]" * depth + "}"


def _truncated() -> str:
    return cut_inside(json_text(_RENAMED), _PACKAGE)


UNREADABLE = {
    "truncated": (_truncated, "unterminated string"),
    "empty-field": (lambda: "", "unexpected end of document at line 1, column 1"),
    "undecodable-bytes": (
        lambda: (
            json_text(_RENAMED)
            .encode()
            .replace(b"-" + b"x" * 30, b"-" + UNDECODABLE_UTF8 + b"x" * 28)
        ),
        "the file is not UTF-8",
    ),
    "oversized": (
        lambda: _padded(json_text(DOCUMENT), MAX_CONFIG_BYTES + 1),
        "the file is too large",
    ),
    "out-of-range": (_deep, "nesting too deep at line 1"),
}


@pytest.mark.parametrize("case", list(UNREADABLE), ids=list(UNREADABLE))
def test_a_file_the_scanner_cannot_read_is_named_in_the_log_and_the_results(
    case, tmp_path, monkeypatch, capture
):
    build, reason_start = UNREADABLE[case]
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, build())
    scanner, report = run_scanner(context, monkeypatch, paths)

    _others_survive(report)
    assert_ash_warning_naming(capture, ".mcp.json", "skipped", reason_start)
    assert f".mcp.json: skipped, {reason_start}" in description(report)
    recorded = getattr(scanner, "inputs_not_scanned", None)
    assert recorded is not None and len(recorded) == 1
    assert recorded[0]["path"] == ".mcp.json"
    assert recorded[0]["reason"].startswith(reason_start)
    assert_not_echoed(ash_messages(capture) + [description(report), str(recorded)])


def test_a_truncated_file_records_the_position_its_parser_gave(
    tmp_path, monkeypatch, capture
):
    text = _truncated()
    expected = _parse_error_reason(text)
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, text)
    scanner, _ = run_scanner(context, monkeypatch, paths)

    assert getattr(scanner, "inputs_not_scanned", None) == [
        {"path": ".mcp.json", "reason": expected}
    ]


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
def test_a_config_linking_out_of_the_tree_is_refused_loudly_and_recorded(
    tmp_path, monkeypatch, capture
):
    outside = tmp_path / "elsewhere" / "mcp.json"
    outside.parent.mkdir()
    write_text(outside, json_text(DOCUMENT))
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, None)
    paths[paths.index(Path(context.source_dir) / ".mcp.json")].symlink_to(outside)
    scanner, report = run_scanner(context, monkeypatch, paths)

    _others_survive(report)
    assert "/mcpServers/files" not in finding_pointers(report)
    assert_ash_warning_naming(
        capture, ".mcp.json", "the path is not read under the scanned-tree rule"
    )
    assert getattr(scanner, "inputs_not_scanned", None) == [
        {
            "path": ".mcp.json",
            "reason": "the path is not read under the scanned-tree rule",
        }
    ]


def test_the_converter_records_the_same_file_as_a_failed_input(
    tmp_path, monkeypatch, capture
):
    text = _truncated()
    expected = _parse_error_reason(text)
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, text)
    converter, results = run_converter(context, monkeypatch, paths)

    (failed,) = converter.failed_inputs
    assert failed.path == ".mcp.json"
    assert failed.kind == "input"
    assert failed.reason == expected
    assert CANARY not in failed.model_dump_json()


def test_the_record_belongs_to_the_source_target_only(tmp_path, monkeypatch, capture):
    context = plugin_context(tmp_path, monkeypatch)
    paths = _stage(context, _truncated())
    scanner, _ = run_scanner(context, monkeypatch, paths)
    assert getattr(scanner, "inputs_not_scanned", None) == [
        {"path": ".mcp.json", "reason": _parse_error_reason(_truncated())}
    ]

    scanner.scan(target=Path(context.source_dir), target_type="converted")

    assert getattr(scanner, "inputs_not_scanned", None) == []
