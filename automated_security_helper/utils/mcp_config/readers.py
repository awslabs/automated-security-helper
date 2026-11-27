# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Detect repo-local MCP server config files and read them into ``McpServerEntry``.

Ten formats are read. Each is a row of :data:`FORMATS`: how the file is recognized, the
top-level key that holds the servers, which field spells the remote URL, which field
names the transport, and which fields mean "approve tool calls without asking".

Not targets, by design: ``.claude/settings.json`` (a policy file; an ``mcpServers``
block there is not documented) and Zed ``context_servers`` project files (unverified).
A file whose path matches no row is skipped, never guessed at.

This module only reads text. It never executes, resolves or fetches anything named in a
config file.
"""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from automated_security_helper.utils.mcp_config.json_spans import (
    JsonSpanError,
    ShadowedMember,
    parse_json_with_spans,
)
from automated_security_helper.utils.mcp_config.model import (
    McpServerEntry,
    Span,
    pointer_join,
)
from automated_security_helper.utils.mcp_config.toml_spans import (
    parse_toml_with_spans,
)

MAX_CONFIG_BYTES = 1024 * 1024

#: Most notes one config file adds. A file that would add more gets one further note
#: that counts the rest: one wrong element can repeat for every item of a long list,
#: and the file may be as large as :data:`MAX_CONFIG_BYTES`.
MAX_NOTES = 50

#: Most lines a note for a key written many times lists before it counts the rest.
MAX_REPEAT_LINES = 10


class _FileNotes:
    """The notes one config file adds: the first :data:`MAX_NOTES` as they come, and a
    count of the rest."""

    def __init__(self) -> None:
        self.kept: List[str] = []
        self.left_out = 0

    def append(self, note: str) -> None:
        if len(self.kept) < MAX_NOTES:
            self.kept.append(note)
        else:
            self.left_out += 1

    def finish(self) -> List[str]:
        """The kept notes, and one that counts the rest when there is a rest."""
        if not self.left_out:
            return self.kept
        return [*self.kept, f"and {self.left_out} more notes are not listed"]


class McpConfigParseError(ValueError):
    """A recognized config file could not be read. Never quotes the file."""

    def __init__(self, source_file: str, reason: str, line: int = 0, col: int = 0):
        where = f" at line {line}, column {col}" if line else ""
        super().__init__(f"{source_file}: {reason}{where}")
        self.source_file = source_file
        self.reason = reason
        self.line = line
        self.col = col


@dataclass(frozen=True)
class McpConfigFormat:
    """How one vendor's config file is recognized and read."""

    format_id: str
    #: Repo-relative path, matched exactly, unless ``any_directory`` is set.
    path: str
    servers_key: str
    syntax: str = "json"  # "json" or "toml"
    #: Match on the file name in any directory instead of the exact path.
    any_directory: bool = False
    #: Fields that spell a remote URL, in the order they are tried, with the
    #: transport each one implies (None when the entry's own type field decides).
    url_fields: Tuple[Tuple[str, Optional[str]], ...] = (("url", None),)
    transport_fields: Tuple[str, ...] = ("type", "transport")
    auto_approve_fields: Tuple[str, ...] = ()


FORMATS: Tuple[McpConfigFormat, ...] = (
    McpConfigFormat("claude_code", ".mcp.json", "mcpServers"),
    McpConfigFormat("cursor", ".cursor/mcp.json", "mcpServers"),
    McpConfigFormat("vscode", ".vscode/mcp.json", "servers"),
    McpConfigFormat(
        "gemini",
        ".gemini/settings.json",
        "mcpServers",
        url_fields=(("httpUrl", "http"), ("url", "sse")),
        auto_approve_fields=("trust",),
    ),
    McpConfigFormat(
        "claude_desktop",
        "claude_desktop_config.json",
        "mcpServers",
        any_directory=True,
    ),
    McpConfigFormat("amazonq", ".amazonq/mcp.json", "mcpServers"),
    McpConfigFormat(
        "roo", ".roo/mcp.json", "mcpServers", auto_approve_fields=("alwaysAllow",)
    ),
    McpConfigFormat(
        "kiro",
        ".kiro/settings/mcp.json",
        "mcpServers",
        auto_approve_fields=("autoApprove",),
    ),
    McpConfigFormat(
        "devin",
        ".devin/mcp_config.json",
        "mcpServers",
        url_fields=(("serverUrl", None), ("url", None)),
    ),
    McpConfigFormat(
        "codex",
        ".codex/config.toml",
        "mcp_servers",
        syntax="toml",
        auto_approve_fields=("approval_mode",),
    ),
)

_BY_ID = {fmt.format_id: fmt for fmt in FORMATS}


def detect_format(rel_path: str) -> Optional[McpConfigFormat]:
    """The format of a repo-relative path, or None when it is not a target."""
    posix = PurePosixPath(rel_path.replace("\\", "/"))
    text = posix.as_posix()
    text = text.removeprefix("./")
    for fmt in FORMATS:
        if fmt.any_directory:
            if posix.name == fmt.path:
                return fmt
        elif text == fmt.path:
            return fmt
    return None


def _scalar_text(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return None


def _note(
    notes: Optional[_FileNotes],
    pointer: str,
    sentence: str,
    spans: Dict[str, Span],
    key_spans: Dict[str, Span],
) -> None:
    """Add one note, ``<pointer> <sentence> (line N)``; a no-op without ``notes``."""
    if notes is not None:
        notes.append(f"{pointer} {sentence}{_on_line(pointer, key_spans, spans)}")


def _string_map(
    value: Any,
    pointer: str = "",
    what: str = "",
    notes: Optional[_FileNotes] = None,
    spans: Optional[Dict[str, Span]] = None,
    key_spans: Optional[Dict[str, Span]] = None,
) -> Dict[str, str]:
    spans = spans or {}
    key_spans = key_spans or {}
    if not isinstance(value, dict):
        _note(
            notes,
            pointer,
            f"is not an object, so the server is read with no {what}",
            spans,
            key_spans,
        )
        return {}
    out: Dict[str, str] = {}
    for key, item in value.items():
        text = _scalar_text(item)
        if text is not None:
            out[str(key)] = text
        else:
            _note(
                notes,
                pointer_join(pointer, str(key)),
                f"is not a string, number or boolean, so it is left out of the {what}",
                spans,
                key_spans,
            )
    return out


_NOT_TEXT = "is not a non-empty string, so it is not read as the server's"


def _entry(
    fmt: McpConfigFormat,
    source_file: str,
    name: str,
    raw: Dict[str, Any],
    pointer: str,
    spans: Dict[str, Span],
    key_spans: Dict[str, Span],
    notes: Optional[_FileNotes] = None,
) -> McpServerEntry:
    def note(field_pointer: str, sentence: str) -> None:
        _note(notes, field_pointer, sentence, spans, key_spans)

    def field_note(field: str, sentence: str) -> None:
        note(pointer_join(pointer, field), sentence)

    url: Optional[str] = None
    url_pointer: Optional[str] = None
    implied_transport: Optional[str] = None
    for field, implied in fmt.url_fields:
        candidate = raw.get(field)
        if isinstance(candidate, str) and candidate:
            url = candidate
            url_pointer = pointer_join(pointer, field)
            implied_transport = implied
            break
        if field in raw:
            field_note(field, f"{_NOT_TEXT} url")

    transport = implied_transport
    if transport is None:
        for field in fmt.transport_fields:
            candidate = raw.get(field)
            if isinstance(candidate, str) and candidate:
                transport = candidate
                break
            if field in raw:
                field_note(field, f"{_NOT_TEXT} transport")

    command = raw.get("command")
    if "command" in raw and not isinstance(command, str):
        field_note("command", "is not a string, so the server is read with no command")
    args = raw.get("args")
    if "args" in raw and not isinstance(args, list):
        field_note("args", "is not a list, so the server is read with no arguments")
    arguments: List[str] = []
    if isinstance(args, list):
        for index, item in enumerate(args):
            text = _scalar_text(item)
            if text is None:
                note(
                    pointer_join(pointer_join(pointer, "args"), str(index)),
                    "is not a string, number or boolean, so it is left out of the "
                    "arguments",
                )
            else:
                arguments.append(text)
    headers_field = "headers" if "headers" in raw else "http_headers"
    approve = {field: raw[field] for field in fmt.auto_approve_fields if field in raw}
    prefix = pointer + "/"
    return McpServerEntry(
        source_file=source_file,
        format_id=fmt.format_id,
        server_name=name,
        pointer=pointer,
        kind="remote" if url is not None else "stdio",
        command=command if isinstance(command, str) else None,
        args=arguments,
        env=_string_map(
            raw.get("env"),
            pointer_join(pointer, "env"),
            "environment",
            notes if "env" in raw else None,
            spans,
            key_spans,
        ),
        url=url,
        url_pointer=url_pointer,
        transport=transport,
        headers=_string_map(
            raw.get(headers_field),
            pointer_join(pointer, headers_field),
            "headers",
            notes if headers_field in raw else None,
            spans,
            key_spans,
        ),
        auto_approve=approve,
        spans={k: v for k, v in spans.items() if k == pointer or k.startswith(prefix)},
        key_spans={
            k: v for k, v in key_spans.items() if k == pointer or k.startswith(prefix)
        },
    )


def _on_line(pointer: str, key_spans: Dict[str, Span], spans: Dict[str, Span]) -> str:
    """`` (line N)`` for the key at ``pointer``, else its value, else nothing."""
    span = key_spans.get(pointer) or spans.get(pointer)
    return f" (line {span.line})" if span is not None else ""


class _Writes:
    """The lines a key is written on: the first :data:`MAX_REPEAT_LINES`, how many
    there are in all, and the last, which is the one read."""

    def __init__(self, line: int) -> None:
        self.first = [line]
        self.count = 1
        self.last = line

    def add(self, line: int) -> None:
        if len(self.first) < MAX_REPEAT_LINES:
            self.first.append(line)
        self.count += 1
        self.last = line

    def phrase(self) -> str:
        """``a and b``, ``a, b and c``, or the first lines and a count of the rest."""
        listed = [str(line) for line in self.first]
        if self.count > len(listed):
            return f"{', '.join(listed)} and {self.count - len(listed)} more"
        if len(listed) == 2:
            return " and ".join(listed)
        return ", ".join(listed[:-1]) + f" and {listed[-1]}"


def _repeat_notes(
    repeats: Any,
    base: str,
    servers: Any,
    key_spans: Dict[str, Span],
    notes: _FileNotes,
) -> None:
    """Notes for each key at or below the servers block that the document writes more
    than once, and for each server an earlier copy of the block held.

    The records are grouped by pointer in document order: the first gives the line of
    the earlier writing and of the later one, each further record adds its later line.
    The value read is the last, as ``json.loads`` reads it, and a note always names
    that line; past :data:`MAX_REPEAT_LINES` it lists the first lines and counts the
    rest. A note names the pointer and the lines, never a value.

    A repeated servers block gets, after its own note, one note for each server its
    earlier copies held: the line the server was written on there and, when a server
    of that name is read from the last copy, the line it is read from. A repeat
    elsewhere in the document changes no server and gets no note.
    """
    writes: Dict[str, _Writes] = {}
    replaced: List[ShadowedMember] = []
    for repeat in repeats:
        pointer = repeat.pointer
        if pointer != base and not pointer.startswith(base + "/"):
            continue
        seen = writes.get(pointer)
        if seen is None:
            seen = writes[pointer] = _Writes(repeat.earlier.line)
        seen.add(repeat.later.line)
        if pointer == base:
            replaced.extend(repeat.shadowed)
    read = (
        {pointer_join(base, str(name)) for name in servers}
        if isinstance(servers, dict)
        else set()
    )
    for pointer, seen in writes.items():
        notes.append(
            f"{pointer} is written more than once (lines {seen.phrase()}); "
            f"only the one at line {seen.last} is read"
        )
        if pointer != base:
            continue
        for member in replaced:
            where = (
                f"{member.pointer} is written in an earlier copy of {base} "
                f"(line {member.key_span.line})"
            )
            now = key_spans.get(member.pointer) if member.pointer in read else None
            if now is not None:
                notes.append(f"{where}; the one at line {now.line} is read instead")
            else:
                notes.append(
                    f"{where}, and the copy at line {seen.last} does not write it, "
                    "so the server is not read"
                )


def parse_mcp_config_text(
    text: str,
    rel_path: str,
    fmt: Optional[McpConfigFormat] = None,
    notes: Optional[List[str]] = None,
) -> List[McpServerEntry]:
    """Read the servers out of one config file's text.

    ``rel_path`` is recorded as ``source_file`` and, unless ``fmt`` is given, picks the
    format. Returns ``[]`` for a path that is not a target. Raises
    :class:`McpConfigParseError` for a target that is not valid; the error names a
    line and column and never quotes the text.

    When ``notes`` is given, one line is appended for each element the reading leaves
    out or changes; each names the pointer and the line and never quotes a value. A
    file that adds more than :data:`MAX_NOTES` lines gets the first of them and one
    that counts the rest. What is returned does not depend on ``notes``.
    """
    fmt = fmt or detect_format(rel_path)
    if fmt is None:
        return []
    source_file = rel_path.replace("\\", "/")
    try:
        if fmt.syntax == "toml":
            parsed = parse_toml_with_spans(text)
        else:
            parsed = parse_json_with_spans(text)
    except JsonSpanError as exc:
        raise McpConfigParseError(source_file, exc.reason, exc.line, exc.col) from None

    sink = None if notes is None else _FileNotes()
    entries = _read_servers(parsed, fmt, source_file, sink)
    if notes is not None and sink is not None:
        notes.extend(sink.finish())
    return entries


def _read_servers(
    parsed: Any,
    fmt: McpConfigFormat,
    source_file: str,
    notes: Optional[_FileNotes],
) -> List[McpServerEntry]:
    """The servers of one parsed config document; what the reading leaves out or
    changes is added to ``notes``."""
    document = parsed.value
    base = pointer_join("", fmt.servers_key)
    servers = document.get(fmt.servers_key) if isinstance(document, dict) else None
    if notes is not None:
        _repeat_notes(
            getattr(parsed, "repeats", ()), base, servers, parsed.key_spans, notes
        )
    if not isinstance(document, dict):
        if notes is not None:
            notes.append("the document is not an object, so no server is read")
        return []
    if not isinstance(servers, dict):
        # An absent servers key is a config with no servers; a key that is
        # present and not an object leaves every server of the file unread.
        if notes is not None and fmt.servers_key in document:
            notes.append(
                f"{base} is not an object, so none of its servers is read"
                f"{_on_line(base, parsed.key_spans, parsed.spans)}"
            )
        return []

    entries: List[McpServerEntry] = []
    for name, raw in servers.items():
        if not isinstance(raw, dict):
            if notes is not None:
                pointer = pointer_join(base, str(name))
                notes.append(
                    f"{pointer} is not an object, so the server is not read"
                    f"{_on_line(pointer, parsed.key_spans, parsed.spans)}"
                )
            continue
        entries.append(
            _entry(
                fmt,
                source_file,
                str(name),
                raw,
                pointer_join(base, str(name)),
                parsed.spans,
                parsed.key_spans,
                notes,
            )
        )
    return entries


def parse_mcp_config_file(
    path: Path,
    rel_path: str,
    fmt: Optional[McpConfigFormat] = None,
    notes: Optional[List[str]] = None,
) -> List[McpServerEntry]:
    """Read one config file from disk; see :func:`parse_mcp_config_text`.

    Refuses a file over :data:`MAX_CONFIG_BYTES` or one that is not UTF-8.
    """
    source_file = rel_path.replace("\\", "/")
    fmt = fmt or detect_format(rel_path)
    if fmt is None:
        return []
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError:
        raise McpConfigParseError(source_file, "file could not be read") from None
    if len(data) > MAX_CONFIG_BYTES:
        raise McpConfigParseError(source_file, "file is too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise McpConfigParseError(source_file, "file is not UTF-8") from None
    return parse_mcp_config_text(text, rel_path, fmt, notes)


def format_by_id(format_id: str) -> McpConfigFormat:
    """The format row for an id; ``KeyError`` for an unknown one."""
    return _BY_ID[format_id]
