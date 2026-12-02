# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The surfaces matrices: the MCP server's transports and tools, the agent platforms,
the report formats and the ways to run the MCP server.

One collector returns five matrices, each built from the code that defines its subject.
A transport, a tool, a backend or a format that is added has a row the next time the
generator runs, and one that is removed loses its row, so no list of them is written
here. What this module does declare (the display name of an agent platform, the
transports that are deprecated, the four ways to run the server) it declares once, beside
a check that binds it to the code it describes.

What each cell is read from
---------------------------
* MCP transports: the ``Transport`` enum (the rows, and "Networked"),
  ``DEFAULT_TRANSPORT`` ("Used when none is named") and ``DEPRECATED_TRANSPORTS`` below,
  whose entry cites the sentence in the MCP command's documentation that calls the
  transport deprecated.
* MCP tools: the tools the MCP server registers, asked of its registry the way the tool
  reference generator asks, so no server starts and no socket opens. A tool's required
  inputs are the ``required`` list of its input schema. A row key holds no underscore, so
  a tool is keyed with hyphens and the "Call name" column holds the name a client passes.
* Agent platforms: one row for each backend in the plugin builder's registry. What a
  backend adds is read from the section class variables that ``BaseBackend`` declares,
  every one of them: ``read_section_names`` reads them from its annotations, so a section
  the builder gains is read the day it appears. Each is worded in ``SECTION_WORDS``
  (``MCP``, ``SKILL``, ``COMMANDS`` and the rest) or left out of the row, with its
  reason, in ``NOT_SHOWN``, and a section set on a backend that is in neither is
  refused. Whether its output carries an MCP server entry is read from the same
  variables: an ``MCP`` section does, and so does an ``MCPB_BUNDLE`` that declares a
  server entry point. Its validator CLIs come from ``CLI_TOOLS``, and whether it is a
  skill release from its format's ``is_format_only_release``. The display name and the
  note of a platform are written once, in ``AGENT_DISPLAY``, and a backend with no entry
  there, or an entry with no backend, is refused.
* Output formats: the ``ExportFormat`` enum and the reporter registry. Every format needs
  a reporter, except the ones the code says no reporter writes, and every reporter needs
  a format; the reporters of a plugin module are the ones that load only when the
  configuration lists their module, and one of those that is also off by default writes
  nothing until it is turned on as well, which its cell says.
* MCP deployments: four declared ways to run the server (``DEPLOYMENTS``), each with its
  transport, how it starts and where its scanner set comes from. The scanner set of the
  uvx row is the install route reader's answer for a Linux x86-64 host in local mode with
  the extras the agent plugin's uvx entry names and no scanner tools, so the count and
  the names are never worded here. Every fact taken from a text of the repository (the
  validation steps, the AWS stacks, the sentence that the uvx install brings no scanner
  tools, the places that define the ``--transport`` option and the ``ASH_MCP_TRANSPORT``
  variable) is a ``Cited`` fact: the collector reads the file and refuses to build while
  the sentence is gone. A fact about the code, the CI workflows, the CDK app or the
  transpiler is read under ``code_root`` (the tree these scripts run from, which is
  where the rows come from) and a fact about a page of the docs under the docs tree the
  collector was given, which the gate may take from another tree. A deployment with no
  facts, and facts for no deployment, are refused. The default transport is read from the
  code, and it has to be the transport of every deployment the MCP install validation
  runs, because that validation names none.

Where the data comes from, in one place
---------------------------------------
The ``read_*`` functions read the world once and build plain inputs. Everything else is a
pure function of those inputs, so a unit test plants any input it likes (a fourth
transport, a backend with no display name, a format with no reporter) and the matrices
for a real tree are the same functions over real inputs. ASH is imported only inside the
readers and the second sources, never at module level, so loading this file costs
nothing.

The transpiler that builds the agent plugins is not part of the ASH package. Its
directory (``ash-agent-plugins/agentic-coding/transpiler``) is put on ``sys.path``, the
package ``transpiler.backends`` is imported (which registers every backend), the registry
is read, and the directory is taken off the path again; that is how
``scripts/check_agentic_plugins_drift.sh`` reaches it too.

The second sources
------------------
The page is rendered from the same rows a matrix holds, so a dropped row would be missing
from the page and from the check that compares the page with the rows. A second source
reads the enumeration again (the reporter registry for the formats, the syntax tree of
the MCP server for the tools, the ``Transport`` enum for the transports, the transpiler's
registry for the backends) and the docs gate compares it with the committed page. The
gate fails a second source whose matrix no registered page renders, so
``second_sources_for`` offers a source only for a matrix some page renders, and
``rendered_matrices`` reads that from the destination registry when the gate asks. The
deployments have no second source: their rows are declared, not enumerated.

What a second source catches depends on what it reads. The tools' source parses the
syntax tree of the MCP server and the formats' source reads the reporter registry, so
each is a list the rows are not built from, and a tool or a reporter that goes missing
from one side shows up as a difference. The transports' source walks the same enum the
rows are built from and the backends' source asks the same registry, so those two catch
a renderer or a committed page that drops or adds a row, and they cannot catch a member
the enum or the registry itself lacks (a backend module that fails to register is
missing from both lists).

Limits
------
* The display names and notes are written by hand. The totality check ties them to the
  registry, not to the facts they state (a platform's shutdown date, a note about an
  operating system), so those sentences can go stale without a check noticing.
* The tools matrix lists names and required inputs. It holds no tool's description,
  because a description is prose written for the tool reference.
* The uvx scanner set is one environment: Linux x86-64, local mode. It says nothing about
  another operating system.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import inspect
import json
import re
import sys
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from _support_model import (
    DOCS,
    NAME,
    README,
    STATE,
    VALUE,
    CollectContext,
    Column,
    Matrix,
    ModelError,
    Row,
    SecondSource,
    ash_command,
    scripts_on_path,
)

TRANSPORTS_MATRIX = "mcp-transports"
TOOLS_MATRIX = "mcp-tools"
PLATFORMS_MATRIX = "agent-platforms"
FORMATS_MATRIX = "output-formats"
DEPLOYMENTS_MATRIX = "mcp-deployments"

#: The matrices this collector returns, in the order it returns them.
MATRIX_NAMES = (
    TRANSPORTS_MATRIX,
    TOOLS_MATRIX,
    PLATFORMS_MATRIX,
    FORMATS_MATRIX,
    DEPLOYMENTS_MATRIX,
)

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})

YES = "yes"
NO = "no"
OFF_BY_DEFAULT = "off by default"
LOADS_WHEN_LISTED = "loads only when its module is listed"
#: A plugin module's reporter that is also off by default: listing its module is not
#: enough, because the reporter writes nothing until it is turned on as well.
OFF_BY_DEFAULT_WHEN_LISTED = "off by default; loads only when its module is listed"
NOT_DECLARED = "not declared"


def _yes_no(flag: bool) -> str:
    return YES if flag else NO


def surface_key(name: str) -> str:
    """The row key of ``name``: the model's keys hold hyphens and never an underscore."""
    return name.replace("_", "-")


def _squash(text: str) -> str:
    return " ".join(text.split())


def _spans(names: Iterable[str]) -> str:
    """``names`` as code spans joined by commas, or an empty string for none."""
    return ", ".join(f"`{name}`" for name in names)


def _refuse_repeats(what: str, names: Sequence[str]) -> None:
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise ModelError(f"the {what} {name!r} is listed twice")
        seen.add(name)


@contextlib.contextmanager
def _transpiler_on_path() -> Iterator[None]:
    """Have the transpiler's directory on ``sys.path``, then leave the path as found.

    The transpiler is the one in the tree these scripts run from, which is also the tree
    the rows of the platforms matrix come from.
    """
    folder = str(_SCRIPTS.parent.joinpath(*TRANSPILER_DIR))
    sys.path.insert(0, folder)
    try:
        yield
    finally:
        with contextlib.suppress(ValueError):
            sys.path.remove(folder)


# --- facts taken from a text of the repository -------------------------------------

#: The transpiler that builds the agent plugins, relative to the repository root.
TRANSPILER_DIR = ("ash-agent-plugins", "agentic-coding", "transpiler")

_MCP_COMMAND_PY = "automated_security_helper/cli/mcp/__init__.py"
_MCP_SANDBOX_PY = "automated_security_helper/config/mcp_sandbox.py"
_ENUMS_PY = "automated_security_helper/core/enums.py"
_VALIDATE_ACTION = ".github/actions/validate-mcp/action.yml"
_CI_WORKFLOW = ".github/workflows/ash-unified-ci.yml"
_MCP_HOWTO = "docs/content/how-to/mcp-server.md.template"
_CDK_APP = "deploy/cdk/bin/ash.ts"
#: The agent plugins' uvx entry, built from ``TRANSPILER_DIR`` so the two cannot differ.
UVX_ENTRY = "/".join((*TRANSPILER_DIR, "_base", "mcp.json"))

#: The tree a cited file is looked for in. The code, the CI workflows, the CDK app and the
#: transpiler are read under ``code_root``, the tree these scripts run from and the one
#: the rows come from; a page of the docs is read under the docs root. A plain run has
#: one tree for both, and the gate has two when it reads docs from one tree and code from
#: another, so a citation says which kind of file it cites.
CODE_TREE = "code"
DOCS_TREE = "docs"


@dataclass(frozen=True)
class Cited:
    """A fact this module states, with the sentence of a repository file that supports it.

    ``needle`` is looked for with every run of whitespace read as one space, so a line
    break or an indent in the file does not matter, and it is not a line number, so an
    unrelated edit above it does not move it. The collector refuses to build while the
    text is gone: the row is then a statement nothing supports, and someone reads the
    file and changes the row or the citation. ``tree`` says whether the file is code
    (``CODE_TREE``, the default) or a page of the docs (``DOCS_TREE``).
    """

    path: str
    needle: str
    tree: str = CODE_TREE

    def __post_init__(self) -> None:
        if self.tree not in (CODE_TREE, DOCS_TREE):
            raise ModelError(
                f"the citation of {self.path} is read from the tree {self.tree!r}, which "
                f"is neither {CODE_TREE!r} nor {DOCS_TREE!r}"
            )
        parts = self.path.split("/")
        if (
            not self.path
            or self.path.startswith("/")
            or ".." in parts
            or "" in parts
            or "\\" in self.path
        ):
            raise ModelError(
                f"the cited path {self.path!r} is not a repository-relative path with "
                "forward slashes and no '..'"
            )
        if not _squash(self.needle):
            raise ModelError(
                f"the citation of {self.path} has an empty needle, which every file "
                "contains"
            )


def check_cited(root: Path, fact: Cited, where: str) -> None:
    """Raise ModelError, naming ``where``, unless ``fact``'s text is in its file under ``root``."""
    path = Path(root) / fact.path
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ModelError(
            f"{where}: {fact.path} not found under {root}, but this row cites it"
        ) from None
    except (OSError, UnicodeDecodeError) as error:
        raise ModelError(f"{where}: {fact.path} cannot be read ({error})") from error
    if _squash(fact.needle) not in _squash(text):
        raise ModelError(
            f"{where}: {fact.path} no longer says {fact.needle!r}, which this row "
            "rests on; read the file, then change the row or its citation"
        )


#: The transports the MCP command's own documentation calls deprecated, each with the
#: sentence that says so.
DEPRECATED_TRANSPORTS: Mapping[str, Cited] = MappingProxyType(
    {"sse": Cited(_MCP_COMMAND_PY, "the SSE transport is deprecated upstream")}
)

#: Where the option and the environment variable that name the transport are defined.
#: The transports' notes and the start command of the streamable-http row spell both, so
#: a rename of either has to fail the collector, which the sentence in the enum's
#: docstring cannot do.
TRANSPORT_OPTION_FACTS: Mapping[str, Cited] = MappingProxyType(
    {
        "--transport": Cited(_MCP_COMMAND_PY, '"--transport",'),
        "ASH_MCP_TRANSPORT": Cited(
            _MCP_SANDBOX_PY, 'ASH_MCP_TRANSPORT_ENV = "ASH_MCP_TRANSPORT"'
        ),
    }
)

#: The facts each deployment row rests on, by row key.
DEPLOYMENT_FACTS: Mapping[str, tuple[Cited, ...]] = MappingProxyType(
    {
        "stdio-installed": (
            Cited(_VALIDATE_ACTION, "run: pip install ."),
            Cited(_VALIDATE_ACTION, "sleep 5 | ash mcp &"),
            Cited(_CI_WORKFLOW, "uses: ./.github/actions/validate-mcp"),
        ),
        "stdio-uvx": (
            Cited(
                _MCP_HOWTO, "The scanner tools are not part of that install", DOCS_TREE
            ),
        ),
        "streamable-http": (
            Cited(_ENUMS_PY, "A transport ``ash mcp --transport`` accepts"),
        ),
        "on-aws": (
            Cited(
                _MCP_HOWTO,
                "AgentCore and Fargate run `ash mcp` over streamable HTTP",
                DOCS_TREE,
            ),
            Cited(_CDK_APP, "new AshAgentCoreStack(app, 'AshAgentCore'"),
            Cited(_CDK_APP, "new AshFargateStack(app, 'AshFargate'"),
        ),
    }
)

#: The deployments the MCP install validation runs: it installs ASH with pip (the facts
#: above) and starts the server with no transport named, so it runs the default transport,
#: which ``deployment_matrix`` checks against the transport of each of them.
VALIDATED_DEPLOYMENTS = frozenset({"stdio-installed"})


def all_cited_facts() -> list[tuple[str, Cited]]:
    """Every cited fact with the name of the row it supports, for the tests and the check."""
    facts = [
        (f"the {name} transport", fact) for name, fact in DEPRECATED_TRANSPORTS.items()
    ]
    facts += [
        (f"the {name} spelling of the transport", fact)
        for name, fact in TRANSPORT_OPTION_FACTS.items()
    ]
    facts += [
        (f"the {key} deployment", fact)
        for key, cited in DEPLOYMENT_FACTS.items()
        for fact in cited
    ]
    return facts


def check_all_cited(code_root: Path, docs_root: Path | None = None) -> None:
    """Refuse to go on while any cited fact is missing from its file.

    A fact whose tree is ``CODE_TREE`` is looked for under ``code_root`` and one whose
    tree is ``DOCS_TREE`` under ``docs_root``, which is ``code_root`` when none is given
    (a plain run reads one tree). So a docs tree that holds no code, and a code tree that
    holds no ``docs/content``, can each be named without the other's files.
    """
    docs = code_root if docs_root is None else docs_root
    for where, fact in all_cited_facts():
        check_cited(docs if fact.tree == DOCS_TREE else code_root, fact, where)


# --- MCP transports ------------------------------------------------------------------


@dataclass(frozen=True)
class TransportInput:
    """One transport of the MCP server, as the ``Transport`` enum states it."""

    value: str
    networked: bool
    selected: bool


TRANSPORT_COLUMNS = (
    Column(
        key="transport",
        header="Transport",
        views=_BOTH,
        kind=NAME,
        source=(
            "The members of the Transport enum in core/enums.py, which is the list of "
            "values the --transport option accepts."
        ),
    ),
    Column(
        key="networked",
        header="Networked",
        views=_BOTH,
        kind=STATE,
        source="Transport.is_networked, which is true for every transport except stdio.",
    ),
    Column(
        key="chosen",
        header="Used when none is named",
        views=_BOTH,
        kind=STATE,
        source="DEFAULT_TRANSPORT in the same module.",
    ),
    Column(
        key="deprecated",
        header="Deprecated",
        views=_BOTH,
        kind=STATE,
        source=(
            "The DEPRECATED_TRANSPORTS table of this collector. Each entry cites the "
            "sentence in the MCP command's documentation that calls the transport "
            "deprecated, and the collector refuses to build when that sentence is gone."
        ),
    ),
)

TRANSPORT_INTRO = (
    "One row for every transport the MCP server accepts. A networked transport carries "
    "callers the server does not trust. A server started without a transport uses the "
    "one whose Used when none is named cell says yes."
)

TRANSPORT_NOTES = (
    (
        "`Networked`: `yes` means the transport carries callers the server does not "
        "trust; `no` means it opens no network port."
    ),
    (
        "`Used when none is named`: `yes` marks the one transport the server uses when "
        "neither the `--transport` option nor the `ASH_MCP_TRANSPORT` variable names "
        "one."
    ),
    (
        "`Deprecated`: `yes` means the MCP command's own documentation calls the "
        "transport deprecated upstream and offers it on a best-effort basis; the server "
        "still starts it."
    ),
)


def transport_matrix(
    inputs: Sequence[TransportInput],
    deprecated: Collection[str] = frozenset(DEPRECATED_TRANSPORTS),
) -> Matrix:
    """The transports matrix of ``inputs``: a row each, in the order given."""
    transports = list(inputs)
    values = [transport.value for transport in transports]
    _refuse_repeats("transport", values)
    chosen = [transport.value for transport in transports if transport.selected]
    if len(chosen) != 1:
        raise ModelError(
            "exactly one transport is the one used when none is named, and "
            f"{len(chosen)} are: {chosen}"
        )
    unknown = sorted(set(deprecated) - set(values))
    if unknown:
        raise ModelError(
            f"the deprecated names {unknown} are not transports of the MCP server "
            f"(its transports are {values})"
        )
    rows = tuple(
        Row(
            key=transport.value,
            cells={
                "transport": transport.value,
                "networked": _yes_no(transport.networked),
                "chosen": _yes_no(transport.selected),
                "deprecated": _yes_no(transport.value in deprecated),
            },
            anchor=f"transport-{transport.value}",
        )
        for transport in transports
    )
    return Matrix(
        name=TRANSPORTS_MATRIX,
        title="MCP transports",
        columns=TRANSPORT_COLUMNS,
        rows=rows,
        members=frozenset(values),
        intro=TRANSPORT_INTRO,
        notes=TRANSPORT_NOTES,
    )


def read_transport_inputs() -> list[TransportInput]:
    """One ``TransportInput`` for each member of the ``Transport`` enum, in its order."""
    from automated_security_helper.core.enums import DEFAULT_TRANSPORT, Transport

    return [
        TransportInput(
            value=member.value,
            networked=member.is_networked,
            selected=member is DEFAULT_TRANSPORT,
        )
        for member in Transport
    ]


# --- MCP tools -----------------------------------------------------------------------

_TOOL_NAME = re.compile(r"[a-z][a-z0-9_-]*")
_CALL_PATTERN = r"`[a-z][a-z0-9_-]*`"
_REQUIRED_PATTERN = r"none|`[A-Za-z_][A-Za-z0-9_.-]*`(?:, `[A-Za-z_][A-Za-z0-9_.-]*`)*"


@dataclass(frozen=True)
class ToolInput:
    """One tool the MCP server registers, with the inputs its schema marks required."""

    name: str
    required: tuple[str, ...] = ()


TOOL_COLUMNS = (
    Column(
        key="tool",
        header="Tool",
        views=_BOTH,
        kind=NAME,
        source=(
            "The name each tool is registered under with the MCP server, with hyphens "
            "in place of underscores because a row name holds no underscore."
        ),
    ),
    Column(
        key="call",
        header="Call name",
        views=_BOTH,
        kind=VALUE,
        pattern=_CALL_PATTERN,
        source="The name a client passes to call the tool, as the MCP server registers it.",
    ),
    Column(
        key="required",
        header="Required inputs",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_REQUIRED_PATTERN,
        source=(
            "The parameters the tool's input schema marks as required, in the order "
            "the schema lists them."
        ),
    ),
)

TOOL_INTRO = (
    "One row for every tool the MCP server registers, found by asking its registry, with "
    "no server started. A row is named with hyphens because a row name holds no "
    "underscore; the Call name column holds the name a client passes to call the tool."
)

TOOL_NOTES = (
    (
        "`Required inputs`: the parameters the tool's input schema marks as required, "
        "in the order the schema lists them; `none` means every parameter is optional."
    ),
)


def tool_matrix(inputs: Sequence[ToolInput]) -> Matrix:
    """The tools matrix of ``inputs``: a row each, by row name."""
    keys: dict[str, ToolInput] = {}
    for tool in inputs:
        if not _TOOL_NAME.fullmatch(tool.name):
            raise ModelError(
                f"the tool name {tool.name!r} is not a lower-case identifier "
                "(letters, digits, underscores and hyphens, starting with a letter)"
            )
        key = surface_key(tool.name)
        if key in keys:
            raise ModelError(
                f"the tools {keys[key].name!r} and {tool.name!r} both become the row "
                f"name {key!r}"
            )
        keys[key] = tool
    rows = tuple(
        Row(
            key=key,
            cells={
                "tool": key,
                "call": f"`{tool.name}`",
                "required": _spans(tool.required) or "none",
            },
            anchor=f"tool-{key}",
        )
        for key, tool in sorted(keys.items())
    )
    return Matrix(
        name=TOOLS_MATRIX,
        title="MCP tools",
        columns=TOOL_COLUMNS,
        rows=rows,
        members=frozenset(keys),
        intro=TOOL_INTRO,
        notes=TOOL_NOTES,
    )


def read_tool_inputs(
    list_tools: Callable[[], Any] | None = None,
) -> list[ToolInput]:
    """One ``ToolInput`` for each tool the MCP server's registry lists, by name.

    ``list_tools`` is a coroutine function returning the registry's tools, which is the
    server's own ``mcp.list_tools``, the call the tool reference generator makes. A tool's
    required inputs are the ``required`` list of its input schema, which may be absent.
    """
    if list_tools is None:
        from automated_security_helper.cli import mcp_server

        list_tools = mcp_server.mcp.list_tools
    tools = asyncio.run(list_tools())
    inputs = []
    for tool in tools:
        schema = getattr(tool, "input_schema", None) or {}
        required = tuple(str(name) for name in schema.get("required") or ())
        inputs.append(ToolInput(name=tool.name, required=required))
    return sorted(inputs, key=lambda tool: tool.name)


# --- agent platforms -----------------------------------------------------------------


@dataclass(frozen=True)
class AgentDisplay:
    """The name a platform is shown under, and an optional note about it.

    Written once here for each backend, because no code states either: the name of a
    backend (``claude``) is not the name of the product (Claude Code), and a note such as
    an operating system a platform does not support is a fact about the platform.
    """

    name: str
    note: str | None = None


#: What each backend adds, as the words a reader sees, in the order they are listed. The
#: keys are the class variables of ``transpiler.core.BaseBackend`` that name a section of
#: a backend's output, apart from the ones ``NOT_SHOWN`` leaves out.
SECTION_WORDS: Mapping[str, str] = MappingProxyType(
    {
        "MCP": "MCP server",
        "SKILL": "skill",
        "COMMANDS": "commands",
        "AGENTS": "agent",
        "INSTRUCTION_FILE": "instructions",
        "RULES_DIR": "rules",
        "CUSTOM_MODES": "custom modes",
        "CONFIG_FILE": "config file",
        "MCPB_BUNDLE": "bundle",
        "EXTENSION_MANIFEST": "extension",
    }
)

#: The section class variables of ``BaseBackend`` that the "What it adds" cell leaves out,
#: each with the reason. ``SECTION_WORDS`` and ``NOT_SHOWN`` together have to name every
#: section the builder declares (``read_section_names`` reads them), so a section added
#: to ``BaseBackend`` is worded or left out on purpose, and never dropped by a lookup that
#: only knows the sections it already had.
NOT_SHOWN: Mapping[str, str] = MappingProxyType(
    {
        "PLUGIN_MANIFEST": (
            "the manifest file that makes the directory a plugin for Claude Code or "
            "Codex CLI; the Directory cell already names that directory, and a manifest "
            "is not something a reader installs on its own"
        ),
        "MARKETPLACE": (
            "the listing a marketplace reads to offer the plugin; it makes the plugin "
            "findable and is not something the plugin adds for a reader to install"
        ),
    }
)

#: Where a backend's directory sits, by ``OUTPUT_ANCHOR``, as the words that follow it.
_ANCHOR_WORDS = MappingProxyType(
    {"plugins": "", "repository": " at the repository root"}
)

#: The display name and note of each backend, keyed by backend name. The two skill
#: releases are separate rows, so a page that shows them as one row says so itself.
AGENT_DISPLAY: Mapping[str, AgentDisplay] = MappingProxyType(
    {
        "aider": AgentDisplay(
            "Aider", "Aider does not support MCP, so it cannot call ASH's tools."
        ),
        "amazonq": AgentDisplay(
            "Amazon Q Developer CLI",
            "Amazon Q Developer CLI is now Kiro CLI. The `install.sh` in its directory "
            "writes the Amazon Q Developer CLI agent location.",
        ),
        "claude": AgentDisplay("Claude Code"),
        "cline": AgentDisplay("Cline", "macOS and Linux only."),
        "codex": AgentDisplay("Codex CLI"),
        "continue": AgentDisplay("Continue"),
        "copilot": AgentDisplay("GitHub Copilot in VS Code"),
        "cursor": AgentDisplay("Cursor"),
        "gemini": AgentDisplay("Gemini CLI"),
        "generic-skill": AgentDisplay(
            "Any Agent Skills client (portable release)",
            "A portable copy of the skill, for you to place in an agent's own skills "
            "directory.",
        ),
        "goose": AgentDisplay("Goose"),
        "kiro": AgentDisplay("Kiro"),
        "mcpb": AgentDisplay("Claude Desktop"),
        "opencode": AgentDisplay("OpenCode"),
        "roo": AgentDisplay(
            "Roo Code",
            "Roo Code's maintainers announced that it would shut down on 2026-05-15.",
        ),
        "skills-root": AgentDisplay(
            "Any Agent Skills client (repository root)",
            "The same skill where the skills CLI looks for it, in the skills directory "
            "at the repository root.",
        ),
        "windsurf": AgentDisplay("Windsurf"),
    }
)


@dataclass(frozen=True)
class BackendInput:
    """One backend of the plugin builder, as its class variables state it.

    ``bundle_server_entry_point`` is the server entry point the backend's
    ``MCPB_BUNDLE`` declares. It is empty for a backend with no bundle, and for a bundle
    that declares none.
    """

    name: str
    output_dir: str
    anchor: str
    sections: tuple[str, ...]
    validators: tuple[str, ...]
    skill_release: bool
    bundle_server_entry_point: str = ""


_WORDS = "|".join(re.escape(word) for word in SECTION_WORDS.values())
_ADDS_PATTERN = rf"(?:{_WORDS})(?:, (?:{_WORDS}))*"
_PLATFORM_PATTERN = r"[A-Za-z0-9][A-Za-z0-9 .+/()'-]*"
_DIRECTORY_PATTERN = (
    r"`[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/`(?: at the repository root)?"
)
_VALIDATORS_PATTERN = r"none|`[a-z0-9][a-z0-9.-]*`(?:, `[a-z0-9][a-z0-9.-]*`)*"
_NOTE_PATTERN = r"none|[A-Za-z][^|<>]*\."

PLATFORM_COLUMNS = (
    Column(
        key="backend",
        header="Backend",
        views=_BOTH,
        kind=NAME,
        source=(
            "The name each backend registers with the plugin builder's BackendRegistry, "
            "which is the list of backends."
        ),
    ),
    Column(
        key="platform",
        header="Platform",
        views=_BOTH,
        kind=VALUE,
        pattern=_PLATFORM_PATTERN,
        source=(
            "The display name this collector declares for the backend, in AGENT_DISPLAY. "
            "A backend with no entry there, or an entry with no backend, is refused."
        ),
    ),
    Column(
        key="kind",
        header="Kind",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern="platform|skill release",
        source=(
            "A skill release when the backend's output format is declared a format-only "
            "release, and a platform otherwise."
        ),
    ),
    Column(
        key="directory",
        header="Directory",
        views=_BOTH,
        kind=VALUE,
        pattern=_DIRECTORY_PATTERN,
        source=(
            "The backend's OUTPUT_DIR, under the plugins directory unless its output "
            "anchor is the repository root."
        ),
    ),
    Column(
        key="adds",
        header="What it adds",
        views=_BOTH,
        kind=VALUE,
        pattern=_ADDS_PATTERN,
        source=(
            "The sections the backend declares, in a fixed order: the MCP, SKILL, "
            "COMMANDS, AGENTS, INSTRUCTION_FILE, RULES_DIR, CUSTOM_MODES, CONFIG_FILE, "
            "MCPB_BUNDLE and EXTENSION_MANIFEST class variables that are set."
        ),
    ),
    Column(
        key="mcp",
        header="MCP server",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "Whether the backend's output carries an MCP server entry: it declares an "
            "MCP section, or a bundle that declares a server entry point."
        ),
    ),
    Column(
        key="validators",
        header="Validator CLIs",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_VALIDATORS_PATTERN,
        source=(
            "The tools in the backend's CLI_TOOLS that declare a command to validate its "
            "output."
        ),
    ),
    Column(
        key="note",
        header="Notes",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_NOTE_PATTERN,
        source="The note this collector declares for the backend, in AGENT_DISPLAY.",
    ),
)

PLATFORM_INTRO = (
    "One row for every agent backend the plugin builder registers: the platforms first, "
    "then the skill releases, each group by display name. A backend adds what its class "
    "declares, listed in a fixed order. A backend with no display name, or a display name "
    "with no backend, is refused."
)

PLATFORM_NOTES = (
    (
        "`Kind`: a skill release is a backend whose output format is declared a "
        "format-only release, the skill alone for a client that reads the Agent Skills "
        "format; every other backend is a platform."
    ),
    (
        "`MCP server`: `yes` means the backend's output carries an MCP server entry, so "
        "the agent can call ASH's tools through it; `no` means it carries none."
    ),
    (
        "`Validator CLIs`: the command-line tools the backend declares for checking its "
        "output; `none` means it declares none."
    ),
)


def _adds_words(backend: BackendInput) -> list[str]:
    unknown = [
        name
        for name in backend.sections
        if name not in SECTION_WORDS and name not in NOT_SHOWN
    ]
    if unknown:
        raise ModelError(
            f"backend {backend.name!r} declares the section {unknown[0]!r}, which this "
            "collector has no word for; add the word to SECTION_WORDS, or leave the "
            "section out of the row with its reason in NOT_SHOWN"
        )
    words = [word for name, word in SECTION_WORDS.items() if name in backend.sections]
    if not words:
        raise ModelError(
            f"backend {backend.name!r} declares no section it shows, so it adds nothing "
            "a reader could install"
        )
    return words


def _directory_cell(backend: BackendInput) -> str:
    try:
        words = _ANCHOR_WORDS[backend.anchor]
    except KeyError:
        raise ModelError(
            f"backend {backend.name!r}: its output anchor {backend.anchor!r} has no "
            f"wording here (the anchors are {sorted(_ANCHOR_WORDS)})"
        ) from None
    return f"`{backend.output_dir}/`{words}"


def _carries_mcp_server(backend: BackendInput) -> bool:
    """Whether the backend's output carries an MCP server entry.

    An ``MCP`` section writes the entry into the agent's own MCP configuration. A bundle
    writes it into its manifest, whose server names an entry point, so a bundle that
    declares one carries the entry too. Both are read from what the backend declares,
    never from its name.
    """
    return "MCP" in backend.sections or bool(backend.bundle_server_entry_point)


def platform_matrix(
    inputs: Sequence[BackendInput],
    display: Mapping[str, AgentDisplay] = AGENT_DISPLAY,
) -> Matrix:
    """The platforms matrix of ``inputs``: platforms first, then skill releases.

    Each group is ordered by display name, ignoring case. A backend with no ``display``
    entry, and an entry with no backend, are both refused, so the table is total over
    the registry in both directions.
    """
    backends = list(inputs)
    names = [backend.name for backend in backends]
    _refuse_repeats("backend", names)
    missing = sorted(set(names) - set(display))
    if missing:
        raise ModelError(
            f"the backends {missing} have no entry in the display table "
            "(AGENT_DISPLAY); declare a display name for each, so a backend added to "
            "the registry is named on purpose"
        )
    ghosts = sorted(set(display) - set(names))
    if ghosts:
        raise ModelError(
            f"the display table names {ghosts}, which no backend registers; remove "
            "each entry, or restore the backend"
        )
    keys: dict[str, str] = {}
    for name in names:
        key = surface_key(name)
        if key in keys:
            raise ModelError(
                f"the backends {keys[key]!r} and {name!r} both become the row key {key!r}"
            )
        keys[key] = name
    ordered = sorted(
        backends,
        key=lambda backend: (
            backend.skill_release,
            display[backend.name].name.casefold(),
            backend.name,
        ),
    )
    rows = []
    for backend in ordered:
        shown = display[backend.name]
        key = surface_key(backend.name)
        rows.append(
            Row(
                key=key,
                cells={
                    "backend": key,
                    "platform": shown.name,
                    "kind": "skill release" if backend.skill_release else "platform",
                    "directory": _directory_cell(backend),
                    "adds": ", ".join(_adds_words(backend)),
                    "mcp": _yes_no(_carries_mcp_server(backend)),
                    "validators": _spans(backend.validators) or "none",
                    "note": shown.note or "none",
                },
                anchor=f"platform-{key}",
            )
        )
    return Matrix(
        name=PLATFORMS_MATRIX,
        title="Agent platforms",
        columns=PLATFORM_COLUMNS,
        rows=tuple(rows),
        members=frozenset(keys),
        intro=PLATFORM_INTRO,
        notes=PLATFORM_NOTES,
    )


def _backend_registry() -> dict[str, type]:
    """The plugin builder's registry: backend name to backend class.

    The transpiler is not a package of ASH, so its directory is on ``sys.path`` only
    while it is imported. Importing ``transpiler.backends`` registers every backend.
    """
    with _transpiler_on_path():
        import transpiler.backends  # noqa: F401
        from transpiler.registry import BackendRegistry

        return BackendRegistry.all()


#: A section class variable of ``BaseBackend``, as its annotation is spelled:
#: ``ClassVar[<section type> | None]``. The annotations are read as the source spells
#: them, which ``from __future__ import annotations`` keeps as text.
_SECTION_ANNOTATION = re.compile(r"ClassVar\[\s*[A-Za-z_]\w*\s*\|\s*None\s*\]")

#: The class variables of ``BaseBackend`` annotated that way which are not a section of a
#: backend's output: ``FORMAT`` names the format a backend produces, for display.
_NOT_SECTION_VARIABLES = frozenset({"FORMAT"})


def read_section_names(base: type | None = None) -> frozenset[str]:
    """The section class variables of ``BaseBackend``, read from its annotations.

    A section is a class variable annotated ``ClassVar[<section type> | None]`` with
    ``None`` for a default, which a backend sets to declare it, apart from
    ``_NOT_SECTION_VARIABLES``. ``base`` is the class to read; the default is the plugin
    builder's own. ``SECTION_WORDS`` and ``NOT_SHOWN`` have to name exactly these, which a
    test holds them to, so a section added to the builder cannot be skipped unseen.
    """
    if base is None:
        with _transpiler_on_path():
            from transpiler.core import BaseBackend

            base = BaseBackend
    names: set[str] = set()
    for name, annotation in inspect.get_annotations(base).items():
        if not isinstance(annotation, str):
            raise ModelError(
                f"the annotation of {base.__name__}.{name} is not text, so the section "
                "class variables cannot be told from the others; this reader takes the "
                "annotations as the source spells them"
            )
        is_section = _SECTION_ANNOTATION.fullmatch(annotation.strip()) is not None
        if is_section and name not in _NOT_SECTION_VARIABLES:
            names.add(name)
    if not names:
        raise ModelError(f"{base.__name__} declares no section class variable")
    return frozenset(names)


def _backend_input(
    name: str, cls: type, section_names: Collection[str] = frozenset(SECTION_WORDS)
) -> BackendInput:
    # Every section the backend sets is passed on, the ones the row does not show
    # included, so the row refuses a section nothing has a word for instead of never
    # seeing it. The order is the one of ``SECTION_WORDS``, then the rest by name.
    ordered = [section for section in SECTION_WORDS if section in section_names]
    ordered += sorted(set(section_names) - set(SECTION_WORDS))
    sections = tuple(
        section for section in ordered if getattr(cls, section, None) is not None
    )
    validators = tuple(
        tool.name
        for tool in getattr(cls, "CLI_TOOLS", ())
        if getattr(tool, "validate_argv_template", ())
    )
    backend_format = getattr(cls, "FORMAT", None)
    bundle = getattr(cls, "MCPB_BUNDLE", None)
    return BackendInput(
        name=name,
        output_dir=cls.OUTPUT_DIR,
        anchor=getattr(cls, "OUTPUT_ANCHOR", "plugins"),
        sections=sections,
        validators=validators,
        skill_release=bool(getattr(backend_format, "is_format_only_release", False)),
        bundle_server_entry_point=getattr(bundle, "server_entry_point", "") or "",
    )


def read_backend_inputs(
    registry: Mapping[str, type] | None = None,
    *,
    section_names: Collection[str] | None = None,
) -> list[BackendInput]:
    """One ``BackendInput`` for each backend of the registry, by name.

    ``registry`` maps a backend name to its class; the default is the plugin builder's.
    ``section_names`` are the class variables that name a section; the default is the
    ones ``BaseBackend`` declares (``read_section_names``). A backend's input holds every
    one of them that the backend sets.
    """
    if registry is None:
        registry = _backend_registry()
    names = read_section_names() if section_names is None else frozenset(section_names)
    return [_backend_input(name, cls, names) for name, cls in sorted(registry.items())]


# --- output formats ------------------------------------------------------------------


@dataclass(frozen=True)
class ReporterInput:
    """One registered reporter: its name, the extension it declares, and where it loads."""

    name: str
    extension: str | None
    enabled: bool
    builtin: bool


@dataclass(frozen=True)
class FormatInputs:
    """The report formats and the reporters that write them.

    ``no_reporter`` is the set of formats the code says no reporter writes, and
    ``module_formats`` the formats whose reporters live in a plugin module, which a scan
    loads only when the configuration lists the module.
    """

    formats: tuple[str, ...]
    no_reporter: frozenset[str]
    module_formats: frozenset[str]
    reporters: tuple[ReporterInput, ...]


_EXTENSION_PATTERN = r"none|`\.[A-Za-z0-9][A-Za-z0-9._-]*`"

FORMAT_COLUMNS = (
    Column(
        key="format",
        header="Format",
        views=_BOTH,
        kind=NAME,
        source=(
            "The members of the ExportFormat enum in core/enums.py, which is the list of "
            "values output_formats and --output-formats accept."
        ),
    ),
    Column(
        key="reporter",
        header="Reporter",
        views=_BOTH,
        kind=STATE,
        source=(
            "The reporter registry: whether a built-in reporter has the format's name, "
            "whether its configuration turns it on, and which formats the code says no "
            "reporter writes or only a plugin module's reporter writes."
        ),
    ),
    Column(
        key="extension",
        header="File extension",
        views=_BOTH,
        kind=VALUE,
        pattern=_EXTENSION_PATTERN,
        source="The extension the reporter's configuration declares for the file it writes.",
    ),
)

FORMAT_INTRO = (
    "One row for every report format ASH accepts in `output_formats`. A format is "
    "written by the reporter that has its name, except the formats the notes say no "
    "reporter writes. The File extension is the one the reporter's configuration "
    "declares for the file it writes."
)

FORMAT_NOTES = (
    (
        "`Reporter`: `yes` means a built-in reporter writes the format and is on when "
        "nothing turns it off; `off by default` means a built-in reporter writes it "
        "only after you turn it on; `no` means no reporter writes the format, so asking "
        "for it writes nothing; `loads only when its module is listed` means the "
        "reporter belongs to a plugin module, which a scan loads only when "
        "`ash_plugin_modules` names it; `off by default; loads only when its module is "
        "listed` means the same, and the reporter writes nothing until you turn it on "
        "as well."
    ),
    (
        "`File extension`: the extension the reporter's configuration declares for the "
        "file it writes; `none` means the reporter declares none, or no reporter writes "
        "the format."
    ),
)


def _extension_cell(reporter: ReporterInput) -> str:
    return f"`.{reporter.extension}`" if reporter.extension else "none"


def format_matrix(inputs: FormatInputs) -> Matrix:
    """The formats matrix of ``inputs``: a row each, in the order the formats are given.

    Every format needs a reporter unless it is one no reporter writes, and every reporter
    needs a format, so a format or a reporter added on one side only is refused.
    """
    formats = list(inputs.formats)
    _refuse_repeats("format", formats)
    known = set(formats)
    for what, declared in (
        ("the formats no reporter writes", inputs.no_reporter),
        ("the formats of the plugin module", inputs.module_formats),
    ):
        ghosts = sorted(set(declared) - known)
        if ghosts:
            raise ModelError(
                f"{what} name {ghosts}, which are no formats (the formats are {formats})"
            )
    both = sorted(inputs.no_reporter & inputs.module_formats)
    if both:
        raise ModelError(
            f"the formats {both} are declared both as written by no reporter and as "
            "written by a plugin module's reporter"
        )
    reporters: dict[str, ReporterInput] = {}
    for reporter in inputs.reporters:
        if reporter.name in reporters:
            raise ModelError(f"the reporter {reporter.name!r} is registered twice")
        reporters[reporter.name] = reporter
    stray = sorted(set(reporters) - known)
    if stray:
        raise ModelError(
            f"the reporters {stray} write no format of the enum; add the format, or fix "
            "the name of the reporter"
        )
    rows = []
    for fmt in formats:
        reporter = reporters.get(fmt)
        if fmt in inputs.no_reporter:
            if reporter is not None:
                raise ModelError(
                    f"the format {fmt!r} is declared as one no reporter writes, but a "
                    f"reporter named {fmt!r} is registered"
                )
            state, extension = NO, "none"
        elif fmt in inputs.module_formats:
            if reporter is None or reporter.builtin:
                found = "none" if reporter is None else "a built-in one"
                raise ModelError(
                    f"the format {fmt!r} is declared as one of the plugin module's, so "
                    f"it needs a reporter that is not built in, and it has {found}"
                )
            state = (
                LOADS_WHEN_LISTED if reporter.enabled else OFF_BY_DEFAULT_WHEN_LISTED
            )
            extension = _extension_cell(reporter)
        else:
            if reporter is None:
                raise ModelError(
                    f"the format {fmt!r} has no reporter and is not declared as one no "
                    "reporter writes, so asking for it would write nothing and say "
                    "nothing"
                )
            if not reporter.builtin:
                raise ModelError(
                    f"the reporter {fmt!r} is not built in, but its format is not "
                    "declared as one of the plugin module's"
                )
            state = YES if reporter.enabled else OFF_BY_DEFAULT
            extension = _extension_cell(reporter)
        rows.append(
            Row(
                key=fmt,
                cells={"format": fmt, "reporter": state, "extension": extension},
                anchor=f"format-{fmt}",
            )
        )
    return Matrix(
        name=FORMATS_MATRIX,
        title="Output formats",
        columns=FORMAT_COLUMNS,
        rows=tuple(rows),
        members=frozenset(formats),
        intro=FORMAT_INTRO,
        notes=FORMAT_NOTES,
    )


def _read_reporters() -> list[ReporterInput]:
    """One ``ReporterInput`` for each reporter any plugin package registers.

    Read through the plugin reference reader, which lists every package, and the reporter
    docs generator's ``config_defaults``, which gives the extension the reporter's
    configuration declares: the same facts the reporter reference page states.
    """
    with scripts_on_path():
        from _plugin_reference import discover
        from generate_reporter_docs import config_defaults

        plugins = discover("reporter")
        reporters = []
        for plugin in plugins:
            if not isinstance(plugin.enabled, bool):
                raise ModelError(
                    f"the reporter {plugin.name!r} has {plugin.enabled!r} for whether it "
                    "is on, which is not a plain yes or no, so no phrase of the "
                    "matrix states it"
                )
            extension = None
            if plugin.config_cls is not None:
                extension = config_defaults(plugin.config_cls)["extension"] or None
            reporters.append(
                ReporterInput(
                    name=plugin.name,
                    extension=extension,
                    enabled=plugin.enabled,
                    builtin=plugin.builtin,
                )
            )
    return reporters


def read_format_inputs(
    reporters: Sequence[ReporterInput] | None = None,
) -> FormatInputs:
    """The formats of ``ExportFormat`` with the reporters registered for them.

    ``reporters`` is the reporter registry; the default reads it from the plugin
    packages.
    """
    from automated_security_helper.core.enums import (
        AWS_PLUGIN_MODULE_FORMATS,
        FORMATS_NO_REPORTER_WRITES,
        ExportFormat,
    )

    return FormatInputs(
        formats=tuple(member.value for member in ExportFormat),
        no_reporter=frozenset(member.value for member in FORMATS_NO_REPORTER_WRITES),
        module_formats=frozenset(member.value for member in AWS_PLUGIN_MODULE_FORMATS),
        reporters=tuple(_read_reporters() if reporters is None else reporters),
    )


# --- MCP deployments -----------------------------------------------------------------

#: How a deployment starts, as the cell words it.
STARTS_INSTALLED = "installed"
STARTS_UVX = "uvx"
STARTS_HTTP = "http"
STARTS_AWS = "aws"

#: Where a deployment's scanner set comes from.
SCANNERS_CHOSEN = "chosen"
SCANNERS_UVX = "uvx"
SCANNERS_AWS = "aws"


@dataclass(frozen=True)
class Deployment:
    """One way to run the MCP server: its row key, its transport and what it declares."""

    key: str
    transport: str
    starts: str
    scanners: str


#: The ways to run the MCP server. Each carries the facts it rests on in
#: ``DEPLOYMENT_FACTS``, and a transport that is not deprecated needs one of them.
DEPLOYMENTS = (
    Deployment("stdio-installed", "stdio", STARTS_INSTALLED, SCANNERS_CHOSEN),
    Deployment("stdio-uvx", "stdio", STARTS_UVX, SCANNERS_UVX),
    Deployment("streamable-http", "streamable-http", STARTS_HTTP, SCANNERS_CHOSEN),
    Deployment("on-aws", "streamable-http", STARTS_AWS, SCANNERS_AWS),
)


@dataclass(frozen=True)
class ScannerCells:
    """The scanner-set cells of one environment: the count and the two lists of names."""

    count: str
    builtin: str
    alpha: str


@dataclass(frozen=True)
class DeploymentInputs:
    """What the deployments matrix needs from the code and the repository's texts.

    ``mcp_command`` is the spelling of the MCP command read from the CLI, ``transports``
    the transports the server accepts, ``default_transport`` the one it uses when none is
    named, ``deprecated`` the ones the code calls deprecated, ``uvx`` the scanner cells of
    the uvx deployment and ``validated`` the deployment keys the MCP install validation
    runs.
    """

    mcp_command: str
    transports: tuple[str, ...]
    default_transport: str
    deprecated: frozenset[str]
    uvx: ScannerCells
    validated: frozenset[str]


_NAME_ITEM = r"`[a-z0-9][a-z0-9-]*`(?: \([^()]+\))?"
_NAMES_PATTERN = (
    rf"{_NAME_ITEM}(?:, {_NAME_ITEM})*"
    r"|\(none\)|\(not declared\)|\(see the AWS target rows\)"
)
_SCANNER_SET_PATTERN = (
    r"all built-in|\d+ of \d+ built-in|not declared|see the AWS target rows"
)

DEPLOYMENT_COLUMNS = (
    Column(
        key="deployment",
        header="Deployment",
        views=_BOTH,
        kind=NAME,
        source=(
            "The ways to run the MCP server that this collector declares, each with the "
            "facts it rests on cited from the repository."
        ),
    ),
    Column(
        key="transport",
        header="Transport",
        views=_BOTH,
        kind=VALUE,
        pattern=r"`[a-z][a-z0-9-]*`",
        source=(
            "The transport the deployment uses, which must be a transport of the MCP "
            "transports matrix."
        ),
    ),
    Column(
        key="starts",
        header="How it starts",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=r"[A-Za-z`][^|<>]*",
        source=(
            "The command that starts the server, spelled as the CLI spells it, or the "
            "target that runs it."
        ),
    ),
    Column(
        key="scanner_set",
        header="Scanner set",
        views=_BOTH,
        kind=VALUE,
        pattern=_SCANNER_SET_PATTERN,
        source=(
            "A count of the built-in scanners, from the install route reader, for the "
            "environment the deployment fixes; a deployment whose set is whatever you "
            "install declares none."
        ),
    ),
    Column(
        key="builtin",
        header="Built-in scanners",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_NAMES_PATTERN,
        source=(
            "The names the install route reader lists for that environment: every "
            "built-in scanner, a missing one with the reason it cannot run."
        ),
    ),
    Column(
        key="alpha",
        header="Alpha scanners",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_NAMES_PATTERN,
        source=(
            "The alpha scanners the install route reader finds can run in that "
            "environment once their module is listed."
        ),
    ),
    Column(
        key="validated",
        header="In MCP install validation",
        views=_BOTH,
        kind=STATE,
        source=(
            "Whether the MCP install validation in CI runs the deployment, from the "
            "facts this collector cites in the validation action and in the workflow "
            "that calls it."
        ),
    ),
)

DEPLOYMENT_INTRO = (
    "One row for every way ASH declares the MCP server is run. A row counts the scanners "
    "it provides only when the way of running fixes the set; an install you choose, and "
    "a server you run yourself, declare none."
)


def _deployment_notes(command: str) -> tuple[str, ...]:
    return (
        (
            "`In MCP install validation`: `yes` means the MCP install validation in the "
            "CI workflow runs the server this way, by installing ASH with pip and "
            f"starting `{command}` over stdio; `no` means it does not."
        ),
        (
            "`Scanner set`: the uvx row counts the built-in scanners that can run on a "
            "Linux x86-64 host in local mode when ASH is installed the way the agent "
            "plugin entry installs it, with no scanner tools and no Node.js or Ruby "
            "runtime. The Built-in scanners column names every built-in scanner there, "
            "a missing one with the reason, and the Alpha scanners column names the "
            "alpha scanners that run once their module is listed. A way of running that "
            "you install yourself declares no scanner set, because the set is whatever "
            "you install, and the AWS row points at the rows for the AWS targets."
        ),
    )


def _starts_cell(deployment: Deployment, command: str) -> str:
    if deployment.starts == STARTS_INSTALLED:
        return f"`{command}`"
    if deployment.starts == STARTS_UVX:
        return f"`uvx` runs `{command}` from the release the agent plugin entry pins"
    if deployment.starts == STARTS_HTTP:
        return f"`{command} --transport {deployment.transport}`"
    if deployment.starts == STARTS_AWS:
        return f"AgentCore and Fargate run `{command}` over streamable HTTP"
    raise ModelError(
        f"the deployment {deployment.key!r} starts as {deployment.starts!r}, which has "
        "no wording"
    )


def _scanner_cells(deployment: Deployment, uvx: ScannerCells) -> tuple[str, str, str]:
    if deployment.scanners == SCANNERS_CHOSEN:
        return NOT_DECLARED, f"({NOT_DECLARED})", f"({NOT_DECLARED})"
    if deployment.scanners == SCANNERS_UVX:
        return uvx.count, uvx.builtin, uvx.alpha
    if deployment.scanners == SCANNERS_AWS:
        pointer = "see the AWS target rows"
        return pointer, f"({pointer})", f"({pointer})"
    raise ModelError(
        f"the deployment {deployment.key!r} takes its scanner set from "
        f"{deployment.scanners!r}, which has no wording"
    )


def deployment_matrix(
    inputs: DeploymentInputs,
    declared: Sequence[Deployment] = DEPLOYMENTS,
    facts: Mapping[str, tuple[Cited, ...]] = DEPLOYMENT_FACTS,
) -> Matrix:
    """The deployments matrix of ``inputs``: a row for each declared deployment.

    A deployment must use a transport the server accepts, a key in ``validated`` must be
    a deployment, and every transport that is not deprecated must be used by some
    deployment, so a transport added to the server has to be given a way to run it. The
    deployments and ``facts`` (the facts each row rests on) must have the same keys, and
    every deployment must cite at least one fact, so a row with nothing behind it, and
    facts for a row that is gone, are refused. The MCP install validation names no
    transport, so each deployment it runs must use ``inputs.default_transport``.
    """
    deployments = list(declared)
    keys = [deployment.key for deployment in deployments]
    _refuse_repeats("deployment", keys)
    uncited = sorted(set(keys) - set(facts))
    if uncited:
        raise ModelError(
            f"the deployments {uncited} have no entry in the table of cited facts "
            "(DEPLOYMENT_FACTS), so nothing supports their rows; cite what each rests on"
        )
    orphaned = sorted(set(facts) - set(keys))
    if orphaned:
        raise ModelError(
            f"the table of cited facts (DEPLOYMENT_FACTS) names {orphaned}, which are no "
            f"deployments (the deployments are {keys}); remove each entry, or restore "
            "the deployment"
        )
    bare = sorted(key for key in keys if not facts[key])
    if bare:
        raise ModelError(
            f"the deployments {bare} cite no fact, so nothing supports their rows"
        )
    stray = sorted(set(inputs.validated) - set(keys))
    if stray:
        raise ModelError(
            f"the MCP install validation is said to run {stray}, which are no "
            f"deployments (the deployments are {keys})"
        )
    for deployment in deployments:
        if deployment.transport not in inputs.transports:
            raise ModelError(
                f"the deployment {deployment.key!r} uses the transport "
                f"{deployment.transport!r}, which the MCP server does not accept (it "
                f"accepts {list(inputs.transports)})"
            )
        if (
            deployment.key in inputs.validated
            and deployment.transport != inputs.default_transport
        ):
            raise ModelError(
                "the MCP install validation starts the server with no transport named, "
                f"so it runs {inputs.default_transport!r}, but the deployment "
                f"{deployment.key!r} it is said to run uses {deployment.transport!r}"
            )
    used = {deployment.transport for deployment in deployments}
    unused = sorted(set(inputs.transports) - set(inputs.deprecated) - used)
    if unused:
        raise ModelError(
            f"no deployment runs the transport {unused[0]!r}, which is not deprecated; "
            "declare a way to run it, or mark it deprecated"
        )
    rows = []
    for deployment in deployments:
        scanner_set, builtin, alpha = _scanner_cells(deployment, inputs.uvx)
        rows.append(
            Row(
                key=deployment.key,
                cells={
                    "deployment": deployment.key,
                    "transport": f"`{deployment.transport}`",
                    "starts": _starts_cell(deployment, inputs.mcp_command),
                    "scanner_set": scanner_set,
                    "builtin": builtin,
                    "alpha": alpha,
                    "validated": _yes_no(deployment.key in inputs.validated),
                },
                anchor=f"deployment-{deployment.key}",
            )
        )
    return Matrix(
        name=DEPLOYMENTS_MATRIX,
        title="MCP deployments",
        columns=DEPLOYMENT_COLUMNS,
        rows=tuple(rows),
        members=frozenset(keys),
        intro=DEPLOYMENT_INTRO,
        notes=_deployment_notes(inputs.mcp_command),
    )


def uvx_extras(args: Sequence[str]) -> frozenset[str]:
    """The extras of ASH that the ``--from`` argument of a uvx entry installs.

    ``--from=SPEC`` and ``--from SPEC`` are both read. A specification that names
    extras (``automated-security-helper[cdk, symbols] @ git+...``) installs them; one
    that is only a URL installs none.
    """
    specs = []
    arguments = list(args)
    for index, argument in enumerate(arguments):
        if argument.startswith("--from="):
            specs.append(argument[len("--from=") :])
        elif argument == "--from" and index + 1 < len(arguments):
            specs.append(arguments[index + 1])
    if not specs:
        raise ModelError(
            f"the uvx entry {arguments} has no --from argument, so what it installs "
            "cannot be read"
        )
    if len(specs) > 1:
        raise ModelError(f"the uvx entry {arguments} has --from more than once")
    match = re.match(r"\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*\[([^\]]*)\]", specs[0])
    if match is None:
        return frozenset()
    return frozenset(
        extra.strip().lower() for extra in match.group(1).split(",") if extra.strip()
    )


def read_uvx_extras(root: Path) -> frozenset[str]:
    """The extras the agent plugins' uvx entry installs, read from its file under ``root``."""
    path = Path(root) / UVX_ENTRY
    try:
        entry = json.loads(path.read_text(encoding="utf-8"))
        server = entry["mcpServers"]["ash"]
        command, args = server["command"], server["args"]
    except FileNotFoundError:
        raise ModelError(f"the uvx entry {UVX_ENTRY} not found under {root}") from None
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ModelError(
            f"the uvx entry {UVX_ENTRY} cannot be read as an ash server entry "
            f"({type(error).__name__}: {error})"
        ) from error
    if command != "uvx" or not isinstance(args, list):
        raise ModelError(
            f"the entry in {UVX_ENTRY} no longer starts the server with uvx and a list "
            f"of arguments (its command is {command!r})"
        )
    return uvx_extras([str(argument) for argument in args])


def scanner_cells(availability: Any) -> ScannerCells:
    """The scanner-set cells for ``availability``, worded by the install route reader."""
    with scripts_on_path():
        import _install_routes as routes

        names = routes.scanner_names(availability)
        count = routes.scanner_set_cell(availability)
    return ScannerCells(
        count=count,
        builtin=", ".join(names.builtin),
        alpha=", ".join(names.alpha) or "(none)",
    )


def read_deployment_inputs(
    docs_root: Path,
    *,
    code_root: Path | None = None,
    availability: Callable[[Any], Any] | None = None,
    extras: Collection[str] | None = None,
) -> DeploymentInputs:
    """The inputs of the deployments matrix, read from a code tree and a docs tree.

    ``code_root`` is the tree these scripts run from unless a caller names another, which
    is where the rows come from: the imported ASH package, the transpiler and the agent
    plugins' uvx entry. The cited facts are checked first, each in its own tree: the
    code, the CI workflows and the CDK app under ``code_root`` and the pages of the docs
    under ``docs_root``, so a docs tree that holds no code, read by the gate beside the
    tree the code is in, is not asked for the code's files. The spelling of the MCP
    command is read from the CLI. The uvx scanner set is ``availability`` (the install
    route reader's ``scanners_for`` by default, called once) for a Linux x86-64 host in
    local mode that installs ``extras`` (read from the agent plugins' uvx entry by
    default) and no scanner tools or runtimes.
    """
    docs_root = Path(docs_root)
    code_root = _SCRIPTS.parent if code_root is None else Path(code_root)
    check_all_cited(code_root, docs_root)
    mcp_command = ash_command(("mcp",))
    installed = read_uvx_extras(code_root) if extras is None else frozenset(extras)
    from automated_security_helper.core.enums import DEFAULT_TRANSPORT, RunMode

    with scripts_on_path():
        import _install_routes as routes

        env = routes.Env(
            os="linux",
            arch="amd64",
            mode=RunMode.local,
            provision=routes.Provision(kind="host", extras=installed),
        )
        answer = (routes.scanners_for if availability is None else availability)(env)
    return DeploymentInputs(
        mcp_command=mcp_command,
        transports=tuple(transport.value for transport in read_transport_inputs()),
        default_transport=DEFAULT_TRANSPORT.value,
        deprecated=frozenset(DEPRECATED_TRANSPORTS),
        uvx=scanner_cells(answer),
        validated=VALIDATED_DEPLOYMENTS,
    )


# --- the second sources --------------------------------------------------------------


def _docs_gate() -> Any:
    """The docs-freshness gate: the module already running this check, else a fresh load.

    The gate rebases its path constants when it is told to read docs from one tree and
    code from another, so the instance that is running is the one whose answer matches
    the matrices. A run with no gate loaded (a test, the generator alone) loads
    ``scripts/verify_docs_freshness.py`` by path under a name of its own.
    """
    path = (_SCRIPTS / "verify_docs_freshness.py").resolve()
    for module in tuple(sys.modules.values()):
        namespace = getattr(module, "__dict__", None)
        if not isinstance(namespace, dict) or "mcp_tool_names" not in namespace:
            continue
        file = namespace.get("__file__")
        if file and Path(file).resolve() == path:
            return module
    name = "_ash_surfaces_docs_gate"
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ModelError(f"{path.name} cannot be loaded as a module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        del sys.modules[name]
        raise
    return module


def _transport_names() -> dict[str, str]:
    from automated_security_helper.core.enums import Transport

    return {member.value: f"Transport.{member.name}" for member in Transport}


def _tool_names() -> dict[str, str]:
    """The tools the MCP server's source registers, found by parsing it, as the gate does."""
    return dict(_docs_gate().mcp_tool_names())


def _backend_names() -> dict[str, str]:
    return dict.fromkeys(_backend_registry(), "BackendRegistry")


def _format_names() -> dict[str, str]:
    """Every registered reporter and every format the code says no reporter writes."""
    inputs = read_format_inputs()
    names = dict.fromkeys(
        (reporter.name for reporter in inputs.reporters), "a reporter"
    )
    names.update(dict.fromkeys(inputs.no_reporter, "FORMATS_NO_REPORTER_WRITES"))
    return names


#: The second source of each matrix that has one: its label, the header of the column
#: the page's table starts with, and the function that reads its inventory. The tools'
#: and the formats' inventories are lists the rows are not built from. The transports'
#: and the backends' read the enum and the registry the rows come from, so they catch a
#: page that drops or adds a row, and not a member the enum or the registry lacks.
_SECOND_SOURCES = (
    (TRANSPORTS_MATRIX, "MCP transports support matrix", "Transport", _transport_names),
    (TOOLS_MATRIX, "MCP tools support matrix", "Tool", _tool_names),
    (PLATFORMS_MATRIX, "Agent platforms support matrix", "Backend", _backend_names),
    (FORMATS_MATRIX, "Output formats support matrix", "Format", _format_names),
)


def second_sources_for(rendered: Collection[str]) -> list[SecondSource]:
    """The second sources of the matrices of ``rendered``, which some page renders.

    The docs gate fails a second source whose matrix no registered page holds, because
    comparing nothing must not read as agreement. So a matrix no page renders yet is
    offered no source, and the one that renders it is the change that registers the page.
    """
    return [
        SecondSource(label=label, matrix=matrix, header_cell=header, names=names)
        for matrix, label, header, names in _SECOND_SOURCES
        if matrix in rendered
    ]


def rendered_matrices() -> frozenset[str]:
    """The matrices some page of the destination registry renders whole."""
    with scripts_on_path():
        import generate_support_matrices

        registry = generate_support_matrices.load_destinations(_SCRIPTS)
    return frozenset(name for page in registry.pages for name in page["sections"])


class _SurfacesCollector:
    """The collector the generator finds in this module."""

    name = "surfaces"

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        deployments = read_deployment_inputs(Path(context.docs_root))
        return [
            transport_matrix(
                read_transport_inputs(), deprecated=set(DEPRECATED_TRANSPORTS)
            ),
            tool_matrix(read_tool_inputs()),
            platform_matrix(read_backend_inputs(), AGENT_DISPLAY),
            format_matrix(read_format_inputs()),
            deployment_matrix(deployments),
        ]

    def second_sources(self) -> Sequence[SecondSource]:
        return second_sources_for(rendered_matrices())


COLLECTOR = _SurfacesCollector()
