# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The surfaces collector: MCP transports and tools, agent platforms, output formats and
MCP deployments, each built from the code that defines it.

A collector that rendered whatever it was given would pass every positive test below,
so each family first plants what it must refuse or must show: a backend with no display
row, a format with no reporter, a reporter with no format, a fourth transport, a tool no
earlier list held, a fact whose source text is gone. The pure builders take their inputs
as plain data, so those plants need no ASH. The readers that import the MCP server, the
agent-plugin transpiler, the reporter registry and the install-route reader run in
process, and a few tests put all five matrices through the generator and the second
sources on a planted page.

The second sources offer themselves only for a matrix some registered page renders,
because the docs gate fails a second source whose matrix no page holds. The tests below
that name a page register it in a planted destination registry; the registry the
repository ships is read in the one test that checks the offer follows it.

Each test imports the script it checks inside the test, so a script that is missing
fails its own tests and no others.
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib.util
import json
import re
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
SUPPORT_PAGE = "docs/content/reference/support-matrix.md"
UVX_ENTRY = "ash-agent-plugins/agentic-coding/transpiler/_base/mcp.json"


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def model():
    return _script("_support_model")


def gen():
    return _script("generate_support_matrices")


def surf():
    return _script("_matrix_surfaces")


def gate():
    """scripts/verify_docs_freshness.py, loaded by path as the other tests load it."""
    name = "_ash_docs_gate_for_surfaces"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, SCRIPTS / "verify_docs_freshness.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def commands():
    """The model with an empty list of spellings read from the CLI, restored after."""
    m = model()
    with m.isolated_commands():
        yield m


def rows_by_key(matrix):
    return {row.key: dict(row.cells) for row in matrix.rows}


def column(matrix, key):
    return next(c for c in matrix.columns if c.key == key)


class PlantedCollector:
    """A collector with its matrices and second sources given."""

    def __init__(self, matrices, second_sources=(), name="planted"):
        self.name = name
        self._matrices = list(matrices)
        self._second_sources = list(second_sources)

    def collect(self, context):
        return list(self._matrices)

    def second_sources(self):
        return list(self._second_sources)


def registry_for(g, names):
    """A destination registry whose one page renders the matrices called ``names``."""
    return g.Destinations(
        pages=(
            {
                "file": SUPPORT_PAGE,
                "title": "Support matrix",
                "source": "the planted matrices",
                "intro": "How to read a cell.",
                "sections": tuple(names),
            },
        ),
        blocks=(),
    )


def failures_on_page(tmp_path, matrices, sources, monkeypatch=None, drop_a_row=False):
    """Render ``matrices`` to a planted page and hold it to ``sources``, both ways."""
    g = gen()
    root = tmp_path / "tree"
    registry = registry_for(g, [matrix.name for matrix in matrices])
    if drop_a_row:
        real = g.render_table

        def dropping(matrix_, view, target, rows=None):
            return real(matrix_, view, target, rows)[:-1]

        monkeypatch.setattr(g, "render_table", dropping)
    g.write_all(root, g.render_all({m.name: m for m in matrices}, registry))
    return g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[PlantedCollector(matrices, sources)],
        destinations=registry,
    )


# ---------------------------------------------------------------------------
# The module and its collector
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_module_exposes_one_collector_for_the_five_matrices():
    s = surf()
    assert s.COLLECTOR.name == "surfaces"
    assert callable(s.COLLECTOR.collect) and callable(s.COLLECTOR.second_sources)
    assert s.MATRIX_NAMES == (
        "mcp-transports",
        "mcp-tools",
        "agent-platforms",
        "output-formats",
        "mcp-deployments",
    )


@pytest.mark.unit
def test_the_generator_finds_the_collector_in_the_scripts_directory():
    g = gen()
    names = [collector.name for collector in g.discover_collectors(SCRIPTS)]
    assert "surfaces" in names, names


# ---------------------------------------------------------------------------
# Cited facts
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_a_cited_fact_passes_when_its_text_is_in_its_file(tmp_path):
    s = surf()
    (tmp_path / "doc.md").write_text(
        "The tools are not part of it.\n", encoding="utf-8"
    )
    s.check_cited(tmp_path, s.Cited("doc.md", "are not part of it"), "stdio-uvx")


@pytest.mark.unit
def test_a_cited_needle_matches_across_a_line_break_and_extra_spaces(tmp_path):
    s = surf()
    (tmp_path / "doc.md").write_text(
        "The scanner tools are\n   not part   of that install.\n", encoding="utf-8"
    )
    s.check_cited(
        tmp_path, s.Cited("doc.md", "tools are not part of that"), "stdio-uvx"
    )


@pytest.mark.unit
def test_a_cited_fact_whose_text_is_gone_is_refused_naming_the_row(tmp_path):
    s, m = surf(), model()
    (tmp_path / "doc.md").write_text("Reworded.\n", encoding="utf-8")
    with pytest.raises(m.ModelError, match="stdio-uvx") as excinfo:
        s.check_cited(
            tmp_path, s.Cited("doc.md", "not part of that install"), "stdio-uvx"
        )
    assert "doc.md" in str(excinfo.value)


@pytest.mark.unit
def test_a_cited_fact_whose_file_is_gone_is_refused_naming_the_row(tmp_path):
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="on-aws") as excinfo:
        s.check_cited(tmp_path, s.Cited("missing.md", "anything"), "on-aws")
    assert "missing.md" in str(excinfo.value)


@pytest.mark.unit
def test_every_fact_the_collector_cites_is_in_the_repository():
    s = surf()
    facts = s.all_cited_facts()
    assert facts, "the collector cites nothing"
    for where, fact in facts:
        s.check_cited(REPO_ROOT, fact, where)
    s.check_all_cited(REPO_ROOT)


@pytest.mark.unit
def test_a_citation_names_the_kind_of_tree_it_is_read_from():
    s, m = surf(), model()
    assert s.Cited("a.md", "x").tree == s.CODE_TREE
    assert s.Cited("a.md", "x", s.DOCS_TREE).tree == s.DOCS_TREE
    with pytest.raises(m.ModelError, match="elsewhere"):
        s.Cited("a.md", "x", "elsewhere")


@pytest.mark.unit
def test_only_the_pages_of_the_docs_are_cited_from_the_docs_tree():
    s = surf()
    cited = {fact.path: fact.tree for _, fact in s.all_cited_facts()}
    docs = {path for path, tree in cited.items() if tree == s.DOCS_TREE}
    assert docs, "no fact is cited from the docs tree"
    assert all(path.startswith("docs/content/") for path in docs), docs
    code = set(cited) - docs
    assert not any(path.startswith("docs/content/") for path in code), code


def copy_cited_docs(surfaces, target):
    """Copy the pages of the docs the collector cites into ``target``, and nothing else."""
    for _, fact in surfaces.all_cited_facts():
        if fact.tree == surfaces.DOCS_TREE:
            page = target / fact.path
            page.parent.mkdir(parents=True, exist_ok=True)
            page.write_text(
                (REPO_ROOT / fact.path).read_text(encoding="utf-8"), encoding="utf-8"
            )
    return target


@pytest.mark.unit
def test_each_cited_fact_is_read_in_its_own_tree(tmp_path):
    s, m = surf(), model()
    docs = copy_cited_docs(s, tmp_path / "docs-only")
    s.check_all_cited(REPO_ROOT, docs)
    with pytest.raises(m.ModelError, match="mcp-server.md.template"):
        s.check_all_cited(REPO_ROOT, tmp_path / "no-docs")
    with pytest.raises(m.ModelError, match="cli/mcp/__init__.py"):
        s.check_all_cited(tmp_path / "no-code", docs)


@pytest.mark.unit
def test_the_deployments_reader_takes_the_code_and_the_docs_from_two_trees(
    tmp_path, commands
):
    s = surf()
    docs = copy_cited_docs(s, tmp_path / "docs-only")
    split = s.read_deployment_inputs(docs, code_root=REPO_ROOT)
    assert split == s.read_deployment_inputs(REPO_ROOT)


# ---------------------------------------------------------------------------
# MCP transports
# ---------------------------------------------------------------------------


def transports(*extra):
    s = surf()
    return [
        s.TransportInput("stdio", networked=False, selected=True),
        s.TransportInput("streamable-http", networked=True, selected=False),
        s.TransportInput("sse", networked=True, selected=False),
        *extra,
    ]


@pytest.mark.unit
def test_a_transport_row_says_whether_it_is_networked_selected_and_deprecated():
    s = surf()
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    assert [c.header for c in matrix.columns] == [
        "Transport",
        "Networked",
        "Used when none is named",
        "Deprecated",
    ]
    assert rows_by_key(matrix) == {
        "stdio": {
            "transport": "stdio",
            "networked": "no",
            "chosen": "yes",
            "deprecated": "no",
        },
        "streamable-http": {
            "transport": "streamable-http",
            "networked": "yes",
            "chosen": "no",
            "deprecated": "no",
        },
        "sse": {
            "transport": "sse",
            "networked": "yes",
            "chosen": "no",
            "deprecated": "yes",
        },
    }


@pytest.mark.unit
def test_a_planted_fourth_transport_appears_as_a_row_and_a_member():
    s = surf()
    matrix = s.transport_matrix(
        transports(s.TransportInput("websocket", networked=True, selected=False)),
        deprecated={"sse"},
    )
    assert "websocket" in matrix.members
    assert rows_by_key(matrix)["websocket"]["networked"] == "yes"
    assert rows_by_key(matrix)["websocket"]["deprecated"] == "no"


@pytest.mark.unit
@pytest.mark.parametrize("selected", [0, 2])
def test_exactly_one_transport_is_the_one_used_when_none_is_named(selected):
    s, m = surf(), model()
    inputs = [
        dataclasses.replace(t, selected=index < selected)
        for index, t in enumerate(transports())
    ]
    with pytest.raises(m.ModelError, match="used when none is named"):
        s.transport_matrix(inputs, deprecated=set())


@pytest.mark.unit
def test_a_deprecated_name_that_is_no_transport_is_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="gopher"):
        s.transport_matrix(transports(), deprecated={"sse", "gopher"})


@pytest.mark.unit
def test_every_phrase_of_the_transport_matrix_is_explained_in_its_notes():
    s = surf()
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    for c in matrix.columns:
        if c.kind == model().STATE:
            assert any(note.startswith(f"`{c.header}`: ") for note in matrix.notes), (
                c.header,
                matrix.notes,
            )


@pytest.mark.unit
def test_the_real_transports_follow_the_enum_and_the_declared_deprecation():
    s = surf()
    from automated_security_helper.core.enums import DEFAULT_TRANSPORT, Transport

    matrix = s.transport_matrix(
        s.read_transport_inputs(), deprecated=set(s.DEPRECATED_TRANSPORTS)
    )
    rows = rows_by_key(matrix)
    assert set(rows) == {member.value for member in Transport}
    assert rows[DEFAULT_TRANSPORT.value]["chosen"] == "yes"
    assert [key for key, cells in rows.items() if cells["chosen"] == "yes"] == [
        DEFAULT_TRANSPORT.value
    ]
    for member in Transport:
        expected = "yes" if member.is_networked else "no"
        assert rows[member.value]["networked"] == expected, member
    assert rows["sse"]["deprecated"] == "yes"
    assert rows["stdio"]["deprecated"] == "no"


def planted_names(source, names):
    """``source`` with its independent inventory replaced by ``names``."""
    return dataclasses.replace(source, names=lambda: dict.fromkeys(names, "planted"))


@pytest.mark.unit
def test_the_transport_second_source_lists_the_enum_members():
    s = surf()
    from automated_security_helper.core.enums import Transport

    (source,) = s.second_sources_for({s.TRANSPORTS_MATRIX})
    assert source.matrix == s.TRANSPORTS_MATRIX
    assert source.header_cell == "Transport"
    assert set(source.names()) == {member.value for member in Transport}


@pytest.mark.unit
def test_the_transport_second_source_is_green_on_a_page_that_agrees(tmp_path):
    s = surf()
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    (source,) = s.second_sources_for({s.TRANSPORTS_MATRIX})
    names = ["stdio", "streamable-http", "sse"]
    assert failures_on_page(tmp_path, [matrix], [planted_names(source, names)]) == []


@pytest.mark.unit
def test_the_transport_second_source_goes_red_when_the_renderer_drops_a_row(
    tmp_path, monkeypatch
):
    s = surf()
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    (source,) = s.second_sources_for({s.TRANSPORTS_MATRIX})
    names = ["stdio", "streamable-http", "sse"]
    failures = failures_on_page(
        tmp_path,
        [matrix],
        [planted_names(source, names)],
        monkeypatch=monkeypatch,
        drop_a_row=True,
    )
    assert any("sse" in failure for failure in failures), failures


@pytest.mark.unit
def test_a_fourth_member_of_the_enum_makes_the_transport_second_source_go_red(tmp_path):
    s = surf()
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    (source,) = s.second_sources_for({s.TRANSPORTS_MATRIX})
    names = ["stdio", "streamable-http", "sse", "websocket"]
    failures = failures_on_page(tmp_path, [matrix], [planted_names(source, names)])
    assert any("websocket" in failure for failure in failures), failures


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

IMAGE_TOOLS = (
    "set_source_image",
    "set_source_image_archive_chunk",
    "set_source_image_archive_finalize",
)


def tool_inputs(*names):
    s = surf()
    return [s.ToolInput(name=name, required=()) for name in names]


@pytest.mark.unit
def test_a_tool_row_is_keyed_by_a_hyphenated_name_and_shows_the_call_name():
    s = surf()
    matrix = s.tool_matrix(
        [
            s.ToolInput("run_ash_scan", required=("source_dir",)),
            s.ToolInput("list_scanners", required=()),
        ]
    )
    assert [c.header for c in matrix.columns] == [
        "Tool",
        "Call name",
        "Required inputs",
    ]
    assert rows_by_key(matrix) == {
        "list-scanners": {
            "tool": "list-scanners",
            "call": "`list_scanners`",
            "required": "none",
        },
        "run-ash-scan": {
            "tool": "run-ash-scan",
            "call": "`run_ash_scan`",
            "required": "`source_dir`",
        },
    }


@pytest.mark.unit
def test_the_required_inputs_are_every_required_parameter_in_order():
    s = surf()
    matrix = s.tool_matrix([s.ToolInput("cancel_scan", required=("scan_id", "reason"))])
    assert rows_by_key(matrix)["cancel-scan"]["required"] == "`scan_id`, `reason`"


@pytest.mark.unit
def test_a_planted_tool_appears_as_a_row_and_a_member():
    s = surf()
    matrix = s.tool_matrix(tool_inputs(*IMAGE_TOOLS, "planted_tool"))
    assert "planted-tool" in matrix.members
    assert rows_by_key(matrix)["planted-tool"]["call"] == "`planted_tool`"


@pytest.mark.unit
def test_the_tools_matrix_lists_the_three_image_tools():
    s = surf()
    matrix = s.tool_matrix(tool_inputs("run_ash_scan", *IMAGE_TOOLS))
    calls = {cells["call"] for cells in rows_by_key(matrix).values()}
    assert {f"`{name}`" for name in IMAGE_TOOLS} <= calls


@pytest.mark.unit
def test_two_tools_that_differ_only_in_underscore_and_hyphen_are_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="get-config"):
        s.tool_matrix(tool_inputs("get_config", "get-config"))


@pytest.mark.unit
@pytest.mark.parametrize("name", ["Get_Config", "get config", "9lives", "", "a|b"])
def test_a_tool_name_outside_the_lower_case_identifier_shape_is_refused(name):
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="tool"):
        s.tool_matrix(tool_inputs("run_ash_scan", name))


@pytest.mark.unit
def test_the_reader_takes_each_tool_name_and_required_inputs_from_the_registry():
    s = surf()

    async def list_tools():
        return [
            types.SimpleNamespace(
                name="b_tool",
                input_schema={"properties": {"x": {}}, "required": ["x", "y"]},
            ),
            types.SimpleNamespace(name="a_tool", input_schema={"properties": {}}),
            types.SimpleNamespace(name="c_tool", input_schema=None),
        ]

    inputs = s.read_tool_inputs(list_tools=list_tools)
    assert [(tool.name, tool.required) for tool in inputs] == [
        ("a_tool", ()),
        ("b_tool", ("x", "y")),
        ("c_tool", ()),
    ]


@pytest.mark.unit
def test_a_tool_the_registry_gains_appears_through_the_reader():
    s = surf()

    async def list_tools():
        return [
            types.SimpleNamespace(name=name, input_schema={})
            for name in (*IMAGE_TOOLS, "planted_tool")
        ]

    matrix = s.tool_matrix(s.read_tool_inputs(list_tools=list_tools))
    assert "planted-tool" in rows_by_key(matrix)


@pytest.mark.unit
def test_the_real_tools_include_the_three_image_tools_and_every_registered_tool():
    s = surf()
    from automated_security_helper.cli import mcp_server

    registered = {tool.name for tool in asyncio.run(mcp_server.mcp.list_tools())}
    assert set(IMAGE_TOOLS) <= registered
    matrix = s.tool_matrix(s.read_tool_inputs())
    calls = {cells["call"].strip("`") for cells in rows_by_key(matrix).values()}
    assert calls == registered


@pytest.mark.unit
def test_the_real_tool_rows_are_the_names_the_gate_reads_from_the_server_source():
    s = surf()
    matrix = s.tool_matrix(s.read_tool_inputs())
    calls = {cells["call"].strip("`") for cells in rows_by_key(matrix).values()}
    assert calls == set(gate().mcp_tool_names())


@pytest.mark.unit
def test_the_tools_second_source_reads_the_server_source_the_way_the_gate_does():
    s = surf()
    (source,) = s.second_sources_for({s.TOOLS_MATRIX})
    assert source.header_cell == "Tool"
    assert set(source.names()) == set(gate().mcp_tool_names())


@pytest.mark.unit
def test_the_tools_second_source_is_green_on_a_page_that_agrees(tmp_path):
    s = surf()
    (source,) = s.second_sources_for({s.TOOLS_MATRIX})
    matrix = s.tool_matrix(tool_inputs(*sorted(source.names())))
    assert failures_on_page(tmp_path, [matrix], [source]) == []


@pytest.mark.unit
def test_the_tools_second_source_goes_red_when_the_renderer_drops_a_row(
    tmp_path, monkeypatch
):
    s = surf()
    (source,) = s.second_sources_for({s.TOOLS_MATRIX})
    names = sorted(source.names())
    matrix = s.tool_matrix(tool_inputs(*names))
    failures = failures_on_page(
        tmp_path, [matrix], [source], monkeypatch=monkeypatch, drop_a_row=True
    )
    assert any(names[-1] in failure for failure in failures), failures


@pytest.mark.unit
def test_the_tools_second_source_goes_red_for_a_tool_the_page_lacks(tmp_path):
    s = surf()
    (source,) = s.second_sources_for({s.TOOLS_MATRIX})
    names = sorted(source.names())
    matrix = s.tool_matrix(tool_inputs(*names[:-1]))
    failures = failures_on_page(tmp_path, [matrix], [source])
    assert any(names[-1] in failure for failure in failures), failures


# ---------------------------------------------------------------------------
# Agent platforms
# ---------------------------------------------------------------------------


def backend(name, **overrides):
    s = surf()
    fields = {
        "name": name,
        "output_dir": name,
        "anchor": "plugins",
        "sections": ("MCP",),
        "validators": (),
        "skill_release": False,
    }
    fields.update(overrides)
    return s.BackendInput(**fields)


def display(**names):
    s = surf()
    return {key: s.AgentDisplay(text) for key, text in names.items()}


@pytest.mark.unit
def test_a_planted_backend_without_a_display_row_fails_totality():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="planted") as excinfo:
        s.platform_matrix(
            [backend("alpha"), backend("planted")], display(alpha="Alpha")
        )
    assert "display" in str(excinfo.value)


@pytest.mark.unit
def test_a_display_row_for_a_backend_nothing_registers_fails_totality():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="ghost"):
        s.platform_matrix([backend("alpha")], display(alpha="Alpha", ghost="Ghost"))


@pytest.mark.unit
def test_every_backend_is_a_row_with_its_display_name_kind_and_directory():
    s = surf()
    matrix = s.platform_matrix(
        [
            backend("beta", output_dir="beta-dir"),
            backend("alpha"),
            backend(
                "skills-root",
                output_dir="skills",
                anchor="repository",
                sections=("SKILL",),
                skill_release=True,
            ),
        ],
        display(alpha="Alpha", beta="Beta", **{"skills-root": "Any skills client"}),
    )
    rows = rows_by_key(matrix)
    assert list(rows) == ["alpha", "beta", "skills-root"]
    assert rows["alpha"]["platform"] == "Alpha"
    assert rows["alpha"]["kind"] == "platform"
    assert rows["alpha"]["directory"] == "`alpha/`"
    assert rows["beta"]["directory"] == "`beta-dir/`"
    assert rows["skills-root"]["kind"] == "skill release"
    assert rows["skills-root"]["directory"] == "`skills/` at the repository root"


@pytest.mark.unit
def test_what_a_backend_adds_follows_its_sections_in_a_fixed_order():
    s = surf()
    matrix = s.platform_matrix(
        [
            backend(
                "alpha",
                sections=("RULES_DIR", "MCP", "SKILL", "CUSTOM_MODES", "AGENTS"),
            )
        ],
        display(alpha="Alpha"),
    )
    assert (
        rows_by_key(matrix)["alpha"]["adds"]
        == "MCP server, skill, agent, rules, custom modes"
    )
    assert rows_by_key(matrix)["alpha"]["mcp"] == "yes"


@pytest.mark.unit
def test_a_backend_without_an_mcp_section_says_no_to_the_mcp_server():
    s = surf()
    matrix = s.platform_matrix(
        [backend("alpha", sections=("INSTRUCTION_FILE", "CONFIG_FILE"))],
        display(alpha="Alpha"),
    )
    cells = rows_by_key(matrix)["alpha"]
    assert cells["mcp"] == "no"
    assert cells["adds"] == "instructions, config file"


@pytest.mark.unit
def test_a_bundle_that_declares_a_server_entry_point_says_yes_to_the_mcp_server():
    s = surf()
    matrix = s.platform_matrix(
        [
            backend(
                "alpha",
                sections=("MCPB_BUNDLE",),
                bundle_server_entry_point="uvx",
            )
        ],
        display(alpha="Alpha"),
    )
    cells = rows_by_key(matrix)["alpha"]
    assert cells["mcp"] == "yes"
    assert cells["adds"] == "bundle"


@pytest.mark.unit
def test_a_bundle_that_declares_no_server_entry_point_says_no_to_the_mcp_server():
    s = surf()
    matrix = s.platform_matrix(
        [backend("alpha", sections=("MCPB_BUNDLE",))], display(alpha="Alpha")
    )
    cells = rows_by_key(matrix)["alpha"]
    assert cells["mcp"] == "no"
    assert cells["adds"] == "bundle"


@pytest.mark.unit
def test_a_backend_that_adds_nothing_is_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="alpha"):
        s.platform_matrix([backend("alpha", sections=())], display(alpha="Alpha"))


@pytest.mark.unit
def test_a_section_the_collector_has_no_word_for_is_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="NEW_SECTION"):
        s.platform_matrix(
            [backend("alpha", sections=("MCP", "NEW_SECTION"))], display(alpha="Alpha")
        )


@pytest.mark.unit
def test_validator_clis_are_listed_or_none_and_a_note_is_shown_or_none():
    s = surf()
    matrix = s.platform_matrix(
        [
            backend("alpha", validators=("claude", "skills-ref")),
            backend("beta"),
        ],
        {
            "alpha": s.AgentDisplay("Alpha", "Alpha is a test platform."),
            "beta": s.AgentDisplay("Beta"),
        },
    )
    rows = rows_by_key(matrix)
    assert rows["alpha"]["validators"] == "`claude`, `skills-ref`"
    assert rows["alpha"]["note"] == "Alpha is a test platform."
    assert rows["beta"]["validators"] == "none"
    assert rows["beta"]["note"] == "none"


@pytest.mark.unit
def test_platforms_come_before_skill_releases_each_by_display_name():
    s = surf()
    matrix = s.platform_matrix(
        [
            backend("zeta", skill_release=True),
            backend("beta"),
            backend("alpha"),
            backend("eta", skill_release=True),
        ],
        display(alpha="Zebra", beta="apple", zeta="Zeta", eta="Eta"),
    )
    assert [row.key for row in matrix.rows] == ["beta", "alpha", "eta", "zeta"]


@pytest.mark.unit
def test_a_backend_name_with_an_underscore_is_keyed_with_a_hyphen():
    s = surf()
    matrix = s.platform_matrix(
        [backend("some_agent")], display(some_agent="Some agent")
    )
    assert list(rows_by_key(matrix)) == ["some-agent"]


def fake_backend_class(name, **overrides):
    """A class carrying the class vars a transpiler backend declares."""
    fields = {
        "NAME": name,
        "OUTPUT_DIR": name,
        "OUTPUT_ANCHOR": "plugins",
        "FORMAT": None,
        "CLI_TOOLS": (),
        "MCP": None,
        "SKILL": None,
        "COMMANDS": None,
        "AGENTS": None,
        "INSTRUCTION_FILE": None,
        "RULES_DIR": None,
        "CUSTOM_MODES": None,
        "CONFIG_FILE": None,
        "MCPB_BUNDLE": None,
        "EXTENSION_MANIFEST": None,
    }
    fields.update(overrides)
    return type(f"Backend_{name}", (), fields)


@pytest.mark.unit
def test_the_reader_derives_sections_validators_and_kind_from_the_class_vars():
    s = surf()
    tool = types.SimpleNamespace
    registry = {
        "alpha": fake_backend_class(
            "alpha",
            MCP=object(),
            SKILL=object(),
            CLI_TOOLS=(
                tool(name="claude", validate_argv_template=("claude", "validate")),
                tool(name="installer", validate_argv_template=()),
                tool(name="skills-ref", validate_argv_template=("skills-ref", "x")),
            ),
        ),
        "beta": fake_backend_class(
            "beta",
            SKILL=object(),
            OUTPUT_ANCHOR="repository",
            OUTPUT_DIR="skills",
            FORMAT=tool(is_format_only_release=True),
        ),
    }
    inputs = {i.name: i for i in s.read_backend_inputs(registry=registry)}
    assert inputs["alpha"].sections == ("MCP", "SKILL")
    assert inputs["alpha"].validators == ("claude", "skills-ref")
    assert inputs["alpha"].skill_release is False
    assert inputs["alpha"].anchor == "plugins"
    assert inputs["beta"].skill_release is True
    assert inputs["beta"].anchor == "repository"
    assert inputs["beta"].output_dir == "skills"


@pytest.mark.unit
def test_the_reader_takes_the_server_entry_point_from_the_backends_bundle():
    s = surf()
    bundle = types.SimpleNamespace
    registry = {
        "alpha": fake_backend_class(
            "alpha", MCPB_BUNDLE=bundle(server_entry_point="uvx")
        ),
        "beta": fake_backend_class("beta", MCPB_BUNDLE=bundle(server_entry_point="")),
        "gamma": fake_backend_class("gamma", SKILL=object()),
    }
    inputs = {i.name: i for i in s.read_backend_inputs(registry=registry)}
    assert inputs["alpha"].sections == ("MCPB_BUNDLE",)
    assert inputs["alpha"].bundle_server_entry_point == "uvx"
    assert inputs["beta"].sections == ("MCPB_BUNDLE",)
    assert inputs["beta"].bundle_server_entry_point == ""
    assert inputs["gamma"].bundle_server_entry_point == ""


@pytest.mark.unit
def test_a_planted_backend_in_the_registry_fails_the_real_display_table():
    s, m = surf(), model()
    registry = {
        name: fake_backend_class(name, MCP=object())
        for name in (*s.AGENT_DISPLAY, "planted")
    }
    with pytest.raises(m.ModelError, match="planted"):
        s.platform_matrix(s.read_backend_inputs(registry=registry), s.AGENT_DISPLAY)


@pytest.mark.unit
def test_the_words_and_the_left_out_sections_are_every_section_the_builder_declares():
    s = surf()
    declared = s.read_section_names()
    shown, hidden = set(s.SECTION_WORDS), set(s.NOT_SHOWN)
    assert not shown & hidden, sorted(shown & hidden)
    assert shown | hidden == declared, (
        sorted(declared - shown - hidden),
        sorted((shown | hidden) - declared),
    )
    assert all(reason.strip() for reason in s.NOT_SHOWN.values())


@pytest.mark.unit
def test_a_section_the_builder_gains_is_read_from_a_backend_and_refused_until_worded():
    s, m = surf(), model()
    registry = {"alpha": fake_backend_class("alpha", MCP=object(), NEWER=object())}
    names = {*s.read_section_names(), "NEWER"}
    inputs = s.read_backend_inputs(registry=registry, section_names=names)
    assert inputs[0].sections == ("MCP", "NEWER")
    with pytest.raises(m.ModelError, match="NEWER"):
        s.platform_matrix(inputs, display(alpha="Alpha"))


@pytest.mark.unit
def test_the_sections_the_row_leaves_out_are_read_and_change_nothing_it_says():
    s = surf()
    inputs = s.read_backend_inputs()
    carrying = [i for i in inputs if set(i.sections) & set(s.NOT_SHOWN)]
    assert carrying, "no backend sets a section the row leaves out"
    rows = rows_by_key(s.platform_matrix(inputs, s.AGENT_DISPLAY))
    for backend_input in carrying:
        words = [
            s.SECTION_WORDS[name]
            for name in backend_input.sections
            if name in s.SECTION_WORDS
        ]
        assert rows[s.surface_key(backend_input.name)]["adds"] == ", ".join(words)


@pytest.mark.unit
def test_a_section_the_row_leaves_out_adds_no_word_and_alone_adds_nothing():
    s, m = surf(), model()
    matrix = s.platform_matrix(
        [backend("alpha", sections=("MCP", "PLUGIN_MANIFEST"))], display(alpha="Alpha")
    )
    assert rows_by_key(matrix)["alpha"]["adds"] == "MCP server"
    with pytest.raises(m.ModelError, match="alpha"):
        s.platform_matrix(
            [backend("alpha", sections=("PLUGIN_MANIFEST", "MARKETPLACE"))],
            display(alpha="Alpha"),
        )


@pytest.mark.unit
def test_the_amazon_q_note_names_its_script_and_the_roo_note_is_in_the_past_tense():
    s = surf()
    amazonq = s.AGENT_DISPLAY["amazonq"].note
    assert "`install.sh`" in amazonq
    assert "The script writes" not in amazonq
    assert (
        REPO_ROOT / "ash-agent-plugins/agentic-coding/plugins/amazonq/install.sh"
    ).is_file()
    roo = s.AGENT_DISPLAY["roo"].note
    assert "announced that it would shut down on 2026-05-15" in roo
    assert "announced its shutdown for" not in roo


TRANSPILER = REPO_ROOT / "ash-agent-plugins" / "agentic-coding" / "transpiler"


def registered_backend_names():
    """``BackendRegistry.names()``, read here the way the drift script reads it."""
    sys.path.insert(0, str(TRANSPILER))
    try:
        import transpiler.backends  # noqa: F401
        from transpiler.registry import BackendRegistry

        return BackendRegistry.names()
    finally:
        sys.path.remove(str(TRANSPILER))


@pytest.mark.unit
def test_the_shipped_registry_renders_exactly_the_registered_names():
    s = surf()
    matrix = s.platform_matrix(s.read_backend_inputs(), s.AGENT_DISPLAY)
    assert sorted(rows_by_key(matrix)) == sorted(registered_backend_names())
    assert set(s.AGENT_DISPLAY) == set(registered_backend_names())


@pytest.mark.unit
def test_the_real_rows_split_into_platforms_and_the_two_skill_releases():
    s = surf()
    rows = rows_by_key(s.platform_matrix(s.read_backend_inputs(), s.AGENT_DISPLAY))
    releases = {key for key, cells in rows.items() if cells["kind"] == "skill release"}
    assert releases == {"generic-skill", "skills-root"}
    assert {cells["kind"] for cells in rows.values()} == {"platform", "skill release"}
    assert rows["skills-root"]["directory"].endswith("at the repository root")
    assert rows["claude"]["platform"] == "Claude Code"


@pytest.mark.unit
def test_the_real_rows_say_which_platforms_have_an_mcp_server():
    s = surf()
    rows = rows_by_key(s.platform_matrix(s.read_backend_inputs(), s.AGENT_DISPLAY))
    assert rows["claude"]["mcp"] == "yes"
    assert "MCP server" in rows["claude"]["adds"]
    assert rows["aider"]["mcp"] == "no"
    assert rows["generic-skill"]["mcp"] == "no"


@pytest.mark.unit
def test_the_mcpb_row_has_an_mcp_server_through_its_bundle():
    s = surf()
    rows = rows_by_key(s.platform_matrix(s.read_backend_inputs(), s.AGENT_DISPLAY))
    assert rows["mcpb"]["adds"] == "bundle"
    assert rows["mcpb"]["mcp"] == "yes"


@pytest.mark.unit
def test_loading_the_transpiler_leaves_sys_path_as_found():
    s = surf()
    before = list(sys.path)
    s.read_backend_inputs()
    assert sys.path == before


@pytest.mark.unit
def test_the_platform_second_source_lists_the_registered_names():
    s = surf()
    (source,) = s.second_sources_for({s.PLATFORMS_MATRIX})
    assert source.header_cell == "Backend"
    assert sorted(source.names()) == sorted(registered_backend_names())


@pytest.mark.unit
def test_the_platform_second_source_is_green_when_the_page_agrees(tmp_path):
    s = surf()
    (source,) = s.second_sources_for({s.PLATFORMS_MATRIX})
    matrix = s.platform_matrix(
        [backend("alpha"), backend("beta")], display(alpha="Alpha", beta="Beta")
    )
    assert (
        failures_on_page(tmp_path, [matrix], [planted_names(source, ["alpha", "beta"])])
        == []
    )


@pytest.mark.unit
def test_the_platform_second_source_goes_red_when_a_row_is_dropped(
    tmp_path, monkeypatch
):
    s = surf()
    (source,) = s.second_sources_for({s.PLATFORMS_MATRIX})
    matrix = s.platform_matrix(
        [backend("alpha"), backend("beta")], display(alpha="Alpha", beta="Beta")
    )
    failures = failures_on_page(
        tmp_path,
        [matrix],
        [planted_names(source, ["alpha", "beta"])],
        monkeypatch=monkeypatch,
        drop_a_row=True,
    )
    assert any("beta" in failure for failure in failures), failures


@pytest.mark.unit
def test_the_platform_second_source_goes_red_for_a_backend_the_page_lacks(tmp_path):
    s = surf()
    (source,) = s.second_sources_for({s.PLATFORMS_MATRIX})
    matrix = s.platform_matrix([backend("alpha")], display(alpha="Alpha"))
    failures = failures_on_page(
        tmp_path, [matrix], [planted_names(source, ["alpha", "planted"])]
    )
    assert any("planted" in failure for failure in failures), failures


# ---------------------------------------------------------------------------
# Output formats
# ---------------------------------------------------------------------------


def format_inputs(
    formats=("sarif", "csv", "aggregated", "aws-security-hub"),
    no_reporter=("aggregated",),
    module=("aws-security-hub",),
    reporters=None,
):
    s = surf()
    if reporters is None:
        reporters = [
            s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
            s.ReporterInput("csv", "csv", enabled=False, builtin=True),
            s.ReporterInput("aws-security-hub", None, enabled=False, builtin=False),
        ]
    return s.FormatInputs(
        formats=tuple(formats),
        no_reporter=frozenset(no_reporter),
        module_formats=frozenset(module),
        reporters=tuple(reporters),
    )


@pytest.mark.unit
def test_a_format_row_says_whether_a_reporter_writes_it_and_its_file_extension():
    s = surf()
    matrix = s.format_matrix(format_inputs())
    assert [c.header for c in matrix.columns] == [
        "Format",
        "Reporter",
        "File extension",
    ]
    assert rows_by_key(matrix) == {
        "sarif": {"format": "sarif", "reporter": "yes", "extension": "`.sarif`"},
        "csv": {"format": "csv", "reporter": "off by default", "extension": "`.csv`"},
        "aggregated": {"format": "aggregated", "reporter": "no", "extension": "none"},
        "aws-security-hub": {
            "format": "aws-security-hub",
            "reporter": "off by default; loads only when its module is listed",
            "extension": "none",
        },
    }


@pytest.mark.unit
def test_a_plugin_module_reporter_says_it_is_off_by_default_only_when_it_is():
    # A user who lists the module of an off-by-default reporter and asks for its format
    # gets no file, so its cell has to say both, and a reporter that is on once its
    # module is listed has to read as that and nothing more.
    s = surf()
    on = format_inputs(
        reporters=[
            s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
            s.ReporterInput("csv", "csv", enabled=False, builtin=True),
            s.ReporterInput("aws-security-hub", None, enabled=True, builtin=False),
        ]
    )
    assert (
        rows_by_key(s.format_matrix(on))["aws-security-hub"]["reporter"]
        == "loads only when its module is listed"
    )
    off = rows_by_key(s.format_matrix(format_inputs()))["aws-security-hub"]
    assert off["reporter"] == "off by default; loads only when its module is listed"
    assert model().state_problem(off["reporter"]) is None


@pytest.mark.unit
def test_the_rows_follow_the_order_the_formats_are_declared_in():
    s = surf()
    matrix = s.format_matrix(
        format_inputs(formats=("csv", "aws-security-hub", "sarif", "aggregated"))
    )
    assert [row.key for row in matrix.rows] == [
        "csv",
        "aws-security-hub",
        "sarif",
        "aggregated",
    ]


@pytest.mark.unit
def test_a_planted_format_with_no_reporter_fails():
    s, m = surf(), model()
    inputs = format_inputs(
        formats=("sarif", "csv", "aggregated", "aws-security-hub", "planted-format")
    )
    with pytest.raises(m.ModelError, match="planted-format") as excinfo:
        s.format_matrix(inputs)
    assert "reporter" in str(excinfo.value)


@pytest.mark.unit
def test_a_reporter_with_no_format_fails():
    s, m = surf(), model()
    inputs = format_inputs(
        reporters=[
            s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
            s.ReporterInput("csv", "csv", enabled=False, builtin=True),
            s.ReporterInput("aws-security-hub", None, enabled=False, builtin=False),
            s.ReporterInput("planted-reporter", "xml", enabled=True, builtin=True),
        ]
    )
    with pytest.raises(m.ModelError, match="planted-reporter") as excinfo:
        s.format_matrix(inputs)
    assert "format" in str(excinfo.value)


@pytest.mark.unit
def test_a_format_no_reporter_writes_may_not_have_a_reporter():
    s, m = surf(), model()
    inputs = format_inputs(no_reporter=("aggregated", "csv"))
    with pytest.raises(m.ModelError, match="csv"):
        s.format_matrix(inputs)


@pytest.mark.unit
def test_a_format_of_the_plugin_module_needs_a_reporter_that_is_not_built_in():
    s, m = surf(), model()
    inputs = format_inputs(module=("aws-security-hub", "csv"))
    with pytest.raises(m.ModelError, match="csv"):
        s.format_matrix(inputs)
    wrong = format_inputs(
        reporters=[
            s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
            s.ReporterInput("csv", "csv", enabled=False, builtin=True),
            s.ReporterInput("aws-security-hub", None, enabled=False, builtin=True),
        ]
    )
    with pytest.raises(m.ModelError, match="aws-security-hub"):
        s.format_matrix(wrong)


@pytest.mark.unit
def test_a_declared_set_that_names_no_format_is_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="ghost"):
        s.format_matrix(format_inputs(no_reporter=("aggregated", "ghost")))
    with pytest.raises(m.ModelError, match="ghost"):
        s.format_matrix(format_inputs(module=("aws-security-hub", "ghost")))


@pytest.mark.unit
def test_a_reporter_is_named_twice_is_refused():
    s, m = surf(), model()
    twice = [
        s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
        s.ReporterInput("sarif", "sarif", enabled=True, builtin=True),
        s.ReporterInput("csv", "csv", enabled=False, builtin=True),
        s.ReporterInput("aws-security-hub", None, enabled=False, builtin=False),
    ]
    with pytest.raises(m.ModelError, match="sarif"):
        s.format_matrix(format_inputs(reporters=twice))


@pytest.mark.unit
def test_every_phrase_of_the_format_matrix_is_explained_in_its_notes():
    s = surf()
    matrix = s.format_matrix(format_inputs())
    assert any(note.startswith("`Reporter`: ") for note in matrix.notes), matrix.notes
    for phrase in (
        "yes",
        "off by default",
        "no",
        "loads only when its module is listed",
        "off by default; loads only when its module is listed",
    ):
        assert any(f"`{phrase}`" in note for note in matrix.notes), (
            phrase,
            matrix.notes,
        )


@pytest.mark.unit
def test_the_real_formats_follow_the_enum_and_the_reporter_registry():
    s = surf()
    from automated_security_helper.core.enums import (
        AWS_PLUGIN_MODULE_FORMATS,
        FORMATS_NO_REPORTER_WRITES,
        ExportFormat,
    )

    inputs = s.read_format_inputs()
    matrix = s.format_matrix(inputs)
    rows = rows_by_key(matrix)
    assert set(rows) == {member.value for member in ExportFormat}
    assert {reporter.name for reporter in inputs.reporters} <= set(rows)
    for member in FORMATS_NO_REPORTER_WRITES:
        assert rows[member.value]["reporter"] == "no", member
        assert rows[member.value]["extension"] == "none", member
    reporters = {reporter.name: reporter for reporter in inputs.reporters}
    for member in AWS_PLUGIN_MODULE_FORMATS:
        expected = (
            "loads only when its module is listed"
            if reporters[member.value].enabled
            else "off by default; loads only when its module is listed"
        )
        assert rows[member.value]["reporter"] == expected, member
    assert rows["sarif"]["reporter"] in {"yes", "off by default"}
    assert rows["sarif"]["extension"] == "`.sarif`"


@pytest.mark.unit
def test_the_formats_second_source_is_the_reporters_and_the_formats_no_reporter_writes():
    s = surf()
    (source,) = s.second_sources_for({s.FORMATS_MATRIX})
    inputs = s.read_format_inputs()
    assert source.header_cell == "Format"
    assert set(source.names()) == {r.name for r in inputs.reporters} | set(
        inputs.no_reporter
    )
    assert set(source.names()) == set(inputs.formats)


@pytest.mark.unit
def test_the_formats_second_source_goes_red_when_the_renderer_drops_a_row(
    tmp_path, monkeypatch
):
    s = surf()
    (source,) = s.second_sources_for({s.FORMATS_MATRIX})
    matrix = s.format_matrix(format_inputs())
    failures = failures_on_page(
        tmp_path,
        [matrix],
        [planted_names(source, ["sarif", "csv", "aggregated", "aws-security-hub"])],
        monkeypatch=monkeypatch,
        drop_a_row=True,
    )
    assert any("aws-security-hub" in failure for failure in failures), failures


@pytest.mark.unit
def test_the_formats_second_source_goes_red_for_a_reporter_the_page_lacks(tmp_path):
    s = surf()
    (source,) = s.second_sources_for({s.FORMATS_MATRIX})
    matrix = s.format_matrix(format_inputs())
    failures = failures_on_page(
        tmp_path,
        [matrix],
        [
            planted_names(
                source, ["sarif", "csv", "aggregated", "aws-security-hub", "yaml"]
            )
        ],
    )
    assert any("yaml" in failure for failure in failures), failures


# ---------------------------------------------------------------------------
# MCP deployments
# ---------------------------------------------------------------------------

DEPLOYMENT_KEYS = ["stdio-installed", "stdio-uvx", "streamable-http", "on-aws"]
UVX_CELLS = (
    "2 of 17 built-in",
    "`cdk-nag` (missing: needs the cdk extra), `detect-secrets`",
    "(none)",
)


def deployment_inputs(**overrides):
    s = surf()
    fields = {
        "mcp_command": "ash mcp",
        "transports": ("stdio", "streamable-http", "sse"),
        "default_transport": "stdio",
        "deprecated": frozenset({"sse"}),
        "uvx": s.ScannerCells(*UVX_CELLS),
        "validated": frozenset({"stdio-installed"}),
    }
    fields.update(overrides)
    return s.DeploymentInputs(**fields)


def read_mcp(commands):
    """Register the ``ash mcp`` spelling the way the reader does, with no ASH loaded."""
    commands.ash_command(("mcp",), exists=lambda path: True)


@pytest.mark.unit
def test_the_deployment_rows_are_the_four_ways_to_run_the_server(commands):
    s = surf()
    read_mcp(commands)
    matrix = s.deployment_matrix(deployment_inputs())
    assert list(rows_by_key(matrix)) == DEPLOYMENT_KEYS
    assert [c.header for c in matrix.columns_in("readme")] == [
        "Deployment",
        "Transport",
        "Scanner set",
        "In MCP install validation",
    ]
    assert [c.header for c in matrix.columns_in("docs")] == [
        "Deployment",
        "Transport",
        "How it starts",
        "Scanner set",
        "Built-in scanners",
        "Alpha scanners",
        "In MCP install validation",
    ]


@pytest.mark.unit
def test_each_deployment_names_its_transport_and_how_it_starts(commands):
    s = surf()
    read_mcp(commands)
    rows = rows_by_key(s.deployment_matrix(deployment_inputs()))
    assert rows["stdio-installed"]["transport"] == "`stdio`"
    assert rows["stdio-installed"]["starts"] == "`ash mcp`"
    assert rows["stdio-uvx"]["transport"] == "`stdio`"
    assert "uvx" in rows["stdio-uvx"]["starts"]
    assert rows["streamable-http"]["transport"] == "`streamable-http`"
    assert rows["streamable-http"]["starts"] == "`ash mcp --transport streamable-http`"
    assert rows["on-aws"]["transport"] == "`streamable-http`"
    assert "AgentCore" in rows["on-aws"]["starts"]
    assert "Fargate" in rows["on-aws"]["starts"]


@pytest.mark.unit
def test_the_uvx_row_carries_the_scanner_set_it_was_given(commands):
    s = surf()
    read_mcp(commands)
    row = rows_by_key(s.deployment_matrix(deployment_inputs()))["stdio-uvx"]
    assert row["scanner_set"] == UVX_CELLS[0]
    assert row["builtin"] == UVX_CELLS[1]
    assert row["alpha"] == UVX_CELLS[2]


@pytest.mark.unit
def test_an_install_you_choose_declares_no_scanner_set_and_the_aws_row_points_at_its_targets(
    commands,
):
    s = surf()
    read_mcp(commands)
    rows = rows_by_key(s.deployment_matrix(deployment_inputs()))
    for key in ("stdio-installed", "streamable-http"):
        assert rows[key]["scanner_set"] == "not declared"
        assert rows[key]["builtin"] == "(not declared)"
        assert rows[key]["alpha"] == "(not declared)"
    assert rows["on-aws"]["scanner_set"] == "see the AWS target rows"
    assert rows["on-aws"]["builtin"] == "(see the AWS target rows)"
    assert rows["on-aws"]["alpha"] == "(see the AWS target rows)"


@pytest.mark.unit
def test_only_the_installed_stdio_server_is_in_the_mcp_install_validation(commands):
    s = surf()
    read_mcp(commands)
    rows = rows_by_key(s.deployment_matrix(deployment_inputs()))
    assert {key: cells["validated"] for key, cells in rows.items()} == {
        "stdio-installed": "yes",
        "stdio-uvx": "no",
        "streamable-http": "no",
        "on-aws": "no",
    }
    none = rows_by_key(s.deployment_matrix(deployment_inputs(validated=frozenset())))
    assert {cells["validated"] for cells in none.values()} == {"no"}


@pytest.mark.unit
def test_a_validated_key_that_is_no_deployment_is_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    with pytest.raises(m.ModelError, match="gopher"):
        s.deployment_matrix(deployment_inputs(validated=frozenset({"gopher"})))


@pytest.mark.unit
def test_the_readme_cells_of_a_deployment_name_no_scanner(commands):
    s = surf()
    read_mcp(commands)
    matrix = s.deployment_matrix(deployment_inputs())
    for row in matrix.rows:
        assert "`" not in row.cells["scanner_set"], row.key


@pytest.mark.unit
def test_a_deployment_that_names_a_transport_nobody_defines_is_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    planted = dataclasses.replace(s.DEPLOYMENTS[0], transport="carrier-pigeon")
    with pytest.raises(m.ModelError, match="carrier-pigeon"):
        s.deployment_matrix(deployment_inputs(), declared=(planted, *s.DEPLOYMENTS[1:]))


@pytest.mark.unit
def test_a_transport_that_is_not_deprecated_and_no_deployment_runs_is_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    with pytest.raises(m.ModelError, match="websocket"):
        s.deployment_matrix(
            deployment_inputs(
                transports=("stdio", "streamable-http", "sse", "websocket")
            )
        )


@pytest.mark.unit
def test_a_deprecated_transport_needs_no_deployment_row(commands):
    s = surf()
    read_mcp(commands)
    matrix = s.deployment_matrix(deployment_inputs())
    assert "sse" not in {
        cells["transport"].strip("`") for cells in rows_by_key(matrix).values()
    }


@pytest.mark.unit
def test_the_default_transport_is_read_from_the_code_and_the_validated_row_uses_it(
    commands,
):
    s = surf()
    from automated_security_helper.core.enums import DEFAULT_TRANSPORT

    inputs = s.read_deployment_inputs(REPO_ROOT)
    assert inputs.default_transport == DEFAULT_TRANSPORT.value
    rows = rows_by_key(s.deployment_matrix(inputs))
    assert inputs.validated
    for key in inputs.validated:
        assert rows[key]["transport"] == f"`{DEFAULT_TRANSPORT.value}`", key


@pytest.mark.unit
def test_a_validated_deployment_that_does_not_use_the_default_transport_is_refused(
    commands,
):
    s, m = surf(), model()
    read_mcp(commands)
    with pytest.raises(m.ModelError, match="stdio-installed") as excinfo:
        s.deployment_matrix(deployment_inputs(default_transport="streamable-http"))
    assert "no transport named" in str(excinfo.value)


@pytest.mark.unit
def test_the_spellings_of_the_transport_option_are_cited_at_their_definitions():
    s = surf()
    spellings = dict(s.TRANSPORT_OPTION_FACTS)
    assert set(spellings) == {"--transport", "ASH_MCP_TRANSPORT"}
    assert set(spellings.values()) <= {fact for _, fact in s.all_cited_facts()}
    notes = " ".join(s.TRANSPORT_NOTES)
    for spelling in spellings:
        assert spelling in notes, spelling
    # The default is read from the code, so no citation rests on how its line is written.
    assert not any(
        "DEFAULT_TRANSPORT" in fact.needle for _, fact in s.all_cited_facts()
    )


@pytest.mark.unit
def test_a_deployment_with_no_entry_in_the_table_of_facts_is_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    fifth = s.Deployment("on-aws-gov", "streamable-http", s.STARTS_AWS, s.SCANNERS_AWS)
    with pytest.raises(m.ModelError, match="on-aws-gov"):
        s.deployment_matrix(deployment_inputs(), declared=(*s.DEPLOYMENTS, fifth))


@pytest.mark.unit
def test_facts_cited_for_a_deployment_that_is_gone_are_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    facts = {**s.DEPLOYMENT_FACTS, "gopher": s.DEPLOYMENT_FACTS["on-aws"]}
    with pytest.raises(m.ModelError, match="gopher"):
        s.deployment_matrix(deployment_inputs(), facts=facts)


@pytest.mark.unit
def test_a_deployment_that_cites_no_fact_is_refused(commands):
    s, m = surf(), model()
    read_mcp(commands)
    facts = {**s.DEPLOYMENT_FACTS, "on-aws": ()}
    with pytest.raises(m.ModelError, match="on-aws"):
        s.deployment_matrix(deployment_inputs(), facts=facts)


@pytest.mark.unit
def test_the_shipped_deployments_and_their_facts_name_the_same_rows():
    s = surf()
    assert {deployment.key for deployment in s.DEPLOYMENTS} == set(s.DEPLOYMENT_FACTS)
    assert all(s.DEPLOYMENT_FACTS.values())


@pytest.mark.unit
def test_ash_command_text_in_a_deployment_must_have_been_read_from_the_cli(commands):
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="not read from the CLI"):
        s.deployment_matrix(deployment_inputs())


@pytest.mark.unit
def test_every_state_column_of_the_deployment_matrix_is_explained_in_its_notes(
    commands,
):
    s, m = surf(), model()
    read_mcp(commands)
    matrix = s.deployment_matrix(deployment_inputs())
    for c in matrix.columns:
        if c.kind == m.STATE:
            assert any(note.startswith(f"`{c.header}`: ") for note in matrix.notes), (
                c.header
            )
    assert any("Scanner set" in note for note in matrix.notes), matrix.notes


@pytest.mark.unit
@pytest.mark.parametrize(
    "args,extras",
    [
        (["--from=git+https://example.invalid/ash@v1", "ash", "mcp"], set()),
        (
            [
                "--from=automated-security-helper[cdk] @ git+https://example.invalid/ash",
                "ash",
                "mcp",
            ],
            {"cdk"},
        ),
        (
            [
                "--from",
                "automated-security-helper[cdk, symbols] @ git+https://x/a",
                "ash",
            ],
            {"cdk", "symbols"},
        ),
        (["--from", "git+https://example.invalid/ash@v1", "ash"], set()),
    ],
)
def test_the_extras_of_a_uvx_entry_are_the_ones_its_from_argument_names(args, extras):
    assert surf().uvx_extras(args) == frozenset(extras)


@pytest.mark.unit
def test_a_uvx_entry_with_no_from_argument_is_refused():
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="--from"):
        s.uvx_extras(["ash", "mcp"])


@pytest.mark.unit
def test_the_uvx_extras_are_the_ones_the_agent_plugin_entry_names():
    s = surf()
    entry = json.loads((REPO_ROOT / UVX_ENTRY).read_text(encoding="utf-8"))
    args = entry["mcpServers"]["ash"]["args"]
    assert entry["mcpServers"]["ash"]["command"] == "uvx"
    assert s.read_uvx_extras(REPO_ROOT) == s.uvx_extras(args)


@pytest.mark.unit
def test_the_uvx_entry_is_built_from_the_transpiler_directory_it_sits_in():
    import ast

    s = surf()
    assert s.UVX_ENTRY == UVX_ENTRY
    tree = ast.parse((SCRIPTS / "_matrix_surfaces.py").read_text(encoding="utf-8"))
    values = {
        ast.unparse(node.targets[0]): node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
    }
    value = values["UVX_ENTRY"]
    assert not isinstance(value, ast.Constant), "UVX_ENTRY is spelled out"
    assert "TRANSPILER_DIR" in ast.unparse(value)


@pytest.mark.unit
def test_the_extras_parameter_does_not_shadow_the_function_that_reads_them():
    import inspect

    parameters = inspect.signature(surf().read_deployment_inputs).parameters
    assert "uvx_extras" not in parameters
    assert "extras" in parameters


@pytest.mark.unit
def test_the_scripts_on_path_helper_is_one_function_the_collectors_share():
    m, s, scan = model(), surf(), _script("_matrix_scan")
    assert s.scripts_on_path is m.scripts_on_path
    assert scan.scripts_on_path is m.scripts_on_path
    assert not hasattr(s, "_scripts_on_path")
    assert not hasattr(scan, "_scripts_on_path")


@pytest.mark.unit
def test_the_module_says_what_the_second_sources_that_share_a_list_cannot_catch():
    text = " ".join((surf().__doc__ or "").split())
    assert "cannot catch a member the enum or the registry itself lacks" in text


def item_names(cell):
    """The scanner names a names cell lists: each name is the one code span of an item."""
    return re.findall(r"`([^`]+)`", cell)


@pytest.mark.unit
def test_the_uvx_row_names_cdk_nag_as_missing_without_the_cdk_extra(commands):
    s = surf()
    inputs = s.read_deployment_inputs(REPO_ROOT, extras=frozenset())
    row = rows_by_key(s.deployment_matrix(inputs))["stdio-uvx"]
    assert "`cdk-nag` (missing: " in row["builtin"], row["builtin"]
    assert "cdk" in row["builtin"].split("`cdk-nag` (missing: ", 1)[1].split(")", 1)[0]


@pytest.mark.unit
def test_the_uvx_row_does_not_call_cdk_nag_missing_for_the_extra_when_it_is_installed(
    commands,
):
    s = surf()
    inputs = s.read_deployment_inputs(REPO_ROOT, extras=frozenset({"cdk"}))
    row = rows_by_key(s.deployment_matrix(inputs))["stdio-uvx"]
    missing = row["builtin"].split("`cdk-nag` (missing: ", 1)
    assert len(missing) == 1 or "the cdk extra" not in missing[1].split(")", 1)[0]


@pytest.mark.unit
def test_the_uvx_row_follows_the_extras_the_agent_plugin_entry_names(commands):
    s = surf()
    inputs = s.read_deployment_inputs(REPO_ROOT)
    row = rows_by_key(s.deployment_matrix(inputs))["stdio-uvx"]
    named = "cdk" in s.read_uvx_extras(REPO_ROOT)
    # cdk-nag can be missing for another reason (a runtime) even with the extra, so the
    # row follows the entry only when the missing reason names the extra exactly when
    # the entry does not.
    reasons = row["builtin"].split("`cdk-nag` (missing: ", 1)
    blames_the_extra = (
        len(reasons) == 2 and "the cdk extra" in reasons[1].split(")", 1)[0]
    )
    assert blames_the_extra != named, (named, row["builtin"])


@pytest.mark.unit
def test_the_reader_refuses_a_tree_where_a_cited_file_is_missing(tmp_path, commands):
    s, m = surf(), model()
    with pytest.raises(m.ModelError, match="not found"):
        s.read_deployment_inputs(
            tmp_path, availability=lambda env: None, extras=frozenset()
        )


@pytest.mark.unit
def test_the_uvx_scanner_set_counts_built_in_scanners_and_names_every_one_once(
    commands,
):
    s = surf()
    from automated_security_helper import plugin_manifests

    inputs = s.read_deployment_inputs(REPO_ROOT)
    row = rows_by_key(s.deployment_matrix(inputs))["stdio-uvx"]
    builtin = sorted(
        manifest.name
        for manifest in plugin_manifests.scanner_manifests()
        if manifest.default_enabled
    )
    assert sorted(item_names(row["builtin"])) == builtin
    assert re.fullmatch(r"all built-in|\d+ of \d+ built-in", row["scanner_set"]), row
    alpha = {
        manifest.name
        for manifest in plugin_manifests.scanner_manifests()
        if not manifest.default_enabled
    }
    assert set(item_names(row["alpha"])) <= alpha


@pytest.mark.unit
def test_the_scanner_cells_come_from_the_install_route_reader_and_say_so_in_the_notes(
    commands,
):
    s = surf()
    inputs = s.read_deployment_inputs(REPO_ROOT)
    matrix = s.deployment_matrix(inputs)
    routes = _script("_install_routes")
    seen = []

    def spy(env, regs=None):
        seen.append(env)
        return routes.scanners_for(env, regs)

    again = s.read_deployment_inputs(REPO_ROOT, availability=spy)
    assert len(seen) == 1
    assert seen[0].provision.kind == "host"
    assert seen[0].provision.tools == frozenset()
    assert again.uvx == inputs.uvx
    assert any("Linux" in note for note in matrix.notes), matrix.notes


@pytest.mark.unit
def test_the_deployment_row_anchors_are_prefixed(commands):
    s = surf()
    read_mcp(commands)
    matrix = s.deployment_matrix(deployment_inputs())
    assert [row.anchor for row in matrix.rows] == [
        f"deployment-{k}" for k in DEPLOYMENT_KEYS
    ]


# ---------------------------------------------------------------------------
# The offer of second sources follows the pages that render the matrices
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_a_second_source_is_offered_only_for_a_matrix_a_page_renders():
    s = surf()
    assert s.second_sources_for(set()) == []
    one = s.second_sources_for({s.TRANSPORTS_MATRIX})
    assert [source.matrix for source in one] == [s.TRANSPORTS_MATRIX]
    everything = s.second_sources_for(set(s.MATRIX_NAMES))
    assert {source.matrix for source in everything} == {
        s.TRANSPORTS_MATRIX,
        s.TOOLS_MATRIX,
        s.PLATFORMS_MATRIX,
        s.FORMATS_MATRIX,
    }
    assert len({source.label for source in everything}) == len(everything)
    assert {source.header_cell for source in everything} == {
        "Transport",
        "Tool",
        "Backend",
        "Format",
    }


@pytest.mark.unit
def test_a_matrix_some_other_collector_renders_gets_no_source_from_this_one():
    s = surf()
    assert s.second_sources_for({"scanners"}) == []


@pytest.mark.unit
def test_the_collector_offers_the_sources_for_what_the_registered_pages_render():
    s, g = surf(), gen()
    sections = {
        name for page in g.load_destinations(SCRIPTS).pages for name in page["sections"]
    }
    offered = {source.matrix for source in s.COLLECTOR.second_sources()}
    assert offered == sections & (set(s.MATRIX_NAMES) - {s.DEPLOYMENTS_MATRIX})


@pytest.mark.unit
def test_the_collector_offers_every_second_source_once_the_pages_render_all_five(
    monkeypatch,
):
    s = surf()
    monkeypatch.setattr(s, "rendered_matrices", lambda: frozenset(s.MATRIX_NAMES))
    assert len(s.COLLECTOR.second_sources()) == 4


@pytest.mark.unit
def test_an_unconditional_second_source_for_an_unrendered_matrix_would_fail_the_gate(
    tmp_path,
):
    """The reason the offer is conditional: the gate fails a source no page holds."""
    s, g = surf(), gen()
    sources = s.second_sources_for(set(s.MATRIX_NAMES))
    matrix = s.transport_matrix(transports(), deprecated={"sse"})
    registry = registry_for(g, [])
    failures = g.second_source_failures(
        tmp_path,
        gate().compare_inventories,
        collectors=[PlantedCollector([matrix], sources)],
        destinations=registry,
    )
    assert len(failures) == len(sources)
    assert all("no page of the destination registry renders" in f for f in failures)


# ---------------------------------------------------------------------------
# The collector over the real code
# ---------------------------------------------------------------------------


_REAL = {}


def real_matrices(fresh=False):
    """The matrices the collector builds from this tree, with the CLI spellings it read
    forgotten again afterwards (the matrices were checked against them as they were built).

    Collected once per process, since each collection reads the MCP server, the
    transpiler, the reporters and the install routes; ``fresh`` collects again."""
    if fresh or not _REAL:
        m, s = model(), surf()
        with m.isolated_commands():
            built = s.COLLECTOR.collect(m.CollectContext(docs_root=REPO_ROOT))
        _REAL.clear()
        _REAL.update({matrix.name: matrix for matrix in built})
    return dict(_REAL)


@pytest.mark.unit
def test_the_collector_returns_the_five_matrices_with_both_views_in_the_readme_budget():
    s, m = surf(), model()
    matrices = real_matrices()
    assert list(matrices) == list(s.MATRIX_NAMES)
    for matrix in matrices.values():
        assert matrix.columns_in(m.README), matrix.name
        assert matrix.columns_in(m.DOCS), matrix.name
        assert len(matrix.columns_in(m.README)) <= m.README_MAX_COLUMNS, matrix.name
        assert matrix.rows, matrix.name


@pytest.mark.unit
def test_the_generator_collects_this_collector_by_its_matrix_names():
    s, g, m = surf(), gen(), model()
    collected = g.collect_matrices([s.COLLECTOR], m.CollectContext(docs_root=REPO_ROOT))
    assert list(collected) == list(s.MATRIX_NAMES)


@pytest.mark.unit
def test_the_matrices_are_the_same_on_a_second_collection():
    g, m = gen(), model()
    target = g.Target(file=SUPPORT_PAGE, support_page=SUPPORT_PAGE, anchors=True)
    first, second = real_matrices(fresh=True), real_matrices(fresh=True)
    for name in first:
        for view in (m.README, m.DOCS):
            assert g.render_table(first[name], view, target) == g.render_table(
                second[name], view, target
            ), (name, view)


@pytest.mark.unit
def test_row_anchors_are_unique_across_the_matrices_and_never_a_matrix_name():
    anchors = [
        row.anchor or row.key
        for matrix in real_matrices().values()
        for row in matrix.rows
    ]
    assert len(anchors) == len(set(anchors))
    assert not set(anchors) & set(surf().MATRIX_NAMES)


@pytest.mark.unit
def test_every_state_cell_the_real_matrices_use_is_explained_in_their_notes():
    m = model()
    for matrix in real_matrices().values():
        for c in matrix.columns:
            if c.kind == m.STATE:
                assert any(
                    note.startswith(f"`{c.header}`: ") for note in matrix.notes
                ), (matrix.name, c.header)


@pytest.mark.unit
def test_the_five_matrices_render_on_a_page_and_every_second_source_agrees(tmp_path):
    s, g = surf(), gen()
    matrices = list(real_matrices().values())
    sources = s.second_sources_for(set(s.MATRIX_NAMES))
    registry = registry_for(g, [matrix.name for matrix in matrices])
    root = tmp_path / "tree"
    rendering = g.render_all({matrix.name: matrix for matrix in matrices}, registry)
    g.write_all(root, rendering)
    page = (root / SUPPORT_PAGE).read_text(encoding="utf-8")
    for matrix in matrices:
        assert f"## {matrix.title}" in page, matrix.name
    ids = [part.split('"', 1)[0] for part in page.split('<a id="')[1:]]
    assert len(ids) == len(set(ids)), "an anchor repeats on the page"
    failures = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[PlantedCollector(matrices, sources)],
        destinations=registry,
    )
    assert failures == []


@pytest.mark.unit
def test_losing_the_last_row_of_every_table_is_noticed_by_the_second_sources(
    tmp_path, monkeypatch
):
    s = surf()
    matrices = list(real_matrices().values())
    sources = s.second_sources_for(set(s.MATRIX_NAMES))
    failures = failures_on_page(
        tmp_path, matrices, sources, monkeypatch=monkeypatch, drop_a_row=True
    )
    assert failures, "dropping the last row of every table was not noticed"
