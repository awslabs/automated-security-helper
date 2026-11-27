"""Shared setup for the MCP client config data-loss tests.

Nothing here starts a process or writes outside the test's tmp_path. Import by
dotted path:

    from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import ...
"""

import json
from pathlib import Path
from typing import Dict, List, Set, Tuple

from automated_security_helper.plugin_modules.ash_builtin.converters.mcp_config_converter import (
    McpConfigConverter,
    McpConfigConverterConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner import (
    McpConfigScanner,
    McpConfigScannerConfig,
    McpConfigScannerConfigOptions,
)
from automated_security_helper.utils.mcp_config import (
    McpServerEntry,
    parse_mcp_config_text,
)
from tests.unit.data_loss.dl_kit.dl_mutations import json_text, write_text
from tests.unit.data_loss.notebooks_archives.dl_converter_world import (  # noqa: F401
    plugin_context,
    use_scan_set,
)

SCANNER = (
    "automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner"
)
CONVERTER = (
    "automated_security_helper.plugin_modules.ash_builtin.converters."
    "mcp_config_converter"
)

SERVERS = {
    "files": {
        "command": "npx",
        "args": ["-y", "files-server"],
        "env": {"FILES_MODE": "read"},
    },
    "notes": {
        "command": "npx",
        "args": ["-y", "notes-server"],
        "env": {"NOTES_MODE": "plain"},
    },
    "search": {
        "command": "npx",
        "args": ["-y", "search-server"],
        "env": {"SEARCH_MODE": "fast"},
    },
}
DOCUMENT = {"mcpServers": SERVERS}

OTHER_FILES = {
    ".cursor/mcp.json": {
        "mcpServers": {
            "cursor_files": {"command": "npx", "args": ["-y", "cursor-files"]}
        }
    },
    ".vscode/mcp.json": {
        "servers": {"vscode_files": {"command": "npx", "args": ["-y", "vscode-files"]}}
    },
}


def read(
    text: str, rel_path: str = ".mcp.json"
) -> Tuple[List[McpServerEntry], List[str]]:
    """The entries of *text* and the notes the reader wrote about it."""
    notes: List[str] = []
    entries = parse_mcp_config_text(text, rel_path, notes=notes)
    return entries, notes


def entry_fields(entry: McpServerEntry) -> tuple:
    return (
        entry.server_name,
        entry.pointer,
        entry.kind,
        entry.command,
        tuple(entry.args),
        tuple(sorted(entry.env.items())),
        entry.url,
        entry.transport,
    )


def fields_by_name(entries: List[McpServerEntry]) -> Dict[str, tuple]:
    return {entry.server_name: entry_fields(entry) for entry in entries}


def control_fields() -> Dict[str, tuple]:
    """The fixture document read on its own: its entries by name, with no note."""
    entries, notes = read(json_text(DOCUMENT))
    assert notes == []
    return fields_by_name(entries)


def write_config(context, text: str, name: str = ".mcp.json") -> Path:
    """Write *text* as the config file *name* under the context's source directory
    and return its path."""
    path = Path(context.source_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, text)
    return path


def run_scanner(context, monkeypatch, paths, **options):
    """Scan *paths* with the scanner's default options, or with *options* changed
    (``require_local=True``, ``remote_url_prefixes=[...]``)."""
    config = McpConfigScannerConfig(options=McpConfigScannerConfigOptions(**options))
    scanner = McpConfigScanner(context=context, config=config)
    use_scan_set(monkeypatch, SCANNER, paths)
    report = scanner.scan(target=Path(context.source_dir), target_type="source")
    return scanner, report


def finding_pointers(report) -> Dict[str, Set[str]]:
    """Server pointer -> the rule ids found at it."""
    found: Dict[str, Set[str]] = {}
    for result in report.runs[0].results:
        pointer = getattr(result.properties, "mcp_server_pointer", None)
        found.setdefault(pointer, set()).add(result.ruleId)
    return found


def description(report) -> str:
    return report.runs[0].invocations[0].exitCodeDescription or ""


def run_converter(context, monkeypatch, paths):
    converter = McpConfigConverter(context=context, config=McpConfigConverterConfig())
    use_scan_set(monkeypatch, CONVERTER, paths)
    results = converter.convert()
    return converter, results


def scripts(results) -> Dict[str, str]:
    """Script file name -> its text."""
    return {Path(path).name: Path(path).read_text("utf-8") for path in results}


SPAN_COMMENT = "# ash-mcp-span: "


def _without_positions(script: str) -> List[str]:
    """The script's lines, the line and column in its span comment taken out.

    The comment names the line and column the server is written at, which a
    mutation of the config can move. Its file and pointer stay in, and no other
    line is dropped.
    """
    lines = []
    for line in script.splitlines():
        if line.startswith(SPAN_COMMENT):
            record = json.loads(line[len(SPAN_COMMENT) :])
            record.pop("line", None)
            record.pop("col", None)
            line = SPAN_COMMENT + json.dumps(record, sort_keys=True)
        lines.append(line)
    return lines


def assert_scripts_match(written: Dict[str, str], control: Dict[str, str]) -> None:
    """Each script in *written* is the script of the same name in *control*, but for
    the position in its span comment. A wrong file or pointer in that comment, or
    any other changed line, fails."""
    for name, script in written.items():
        assert name in control, f"{name} is not a script of the control"
        assert _without_positions(script) == _without_positions(control[name]), name


def writing_lines(text: str, key: str) -> List[int]:
    """1-based numbers of the lines that start by writing *key* as a member."""
    return [
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if line.strip().startswith(f'"{key}":')
    ]
