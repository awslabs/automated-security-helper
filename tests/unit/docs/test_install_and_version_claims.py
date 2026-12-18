"""What the plugin pages say about installing a tool and choosing its version.

Each claim is held in the two halves ``test_page_claims.py`` uses. The page is read
from the repository tree and has to say the sentence, and the code the sentence
describes is read for what makes it true.

- ggshield: the quick-start command also turns the scanner on. Listing the module
  makes ggshield available and leaves it off, because
  ``GgshieldScannerConfig.enabled`` defaults to ``False``.
- Kingfisher: the install command loads the Kingfisher module. The install command
  refuses a tool whose module the run did not load, and ``opt_in_module_for`` names
  the module.
- The alpha index: it does not say a reader installs every tool the container image
  leaves out. The CredSweeper, ggshield and GuardDog scanners install their own tool
  from ``validate_plugin_dependencies``.
- CredSweeper: ``tool_version`` is the operator's to set.
  ``OPERATOR_ONLY_PLUGIN_OPTIONS`` names it, and ``confine_tool_versions`` replaces
  the value any other config sets.

Not pinned: the rest of what each page says about its tool, and the text the install
command prints when it refuses a tool.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import re
import shlex
import textwrap
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
PLUGIN_PACKAGE = "automated_security_helper.plugin_modules"
PLUGIN_MODULES = REPO_ROOT / "automated_security_helper" / "plugin_modules"
ALPHA_PAGES = REPO_ROOT / "docs" / "content" / "docs" / "plugins" / "alpha"

GGSHIELD_README = PLUGIN_MODULES / "ash_ggshield_plugins" / "README.md"
GGSHIELD_PAGE = ALPHA_PAGES / "ggshield-plugin.md"
KINGFISHER_README = PLUGIN_MODULES / "ash_kingfisher_plugins" / "README.md"
ALPHA_INDEX = ALPHA_PAGES / "index.md"
CREDSWEEPER_README = PLUGIN_MODULES / "ash_credsweeper_plugins" / "README.md"
CREDSWEEPER_PAGE = ALPHA_PAGES / "credsweeper-plugin.md"

#: A fence line of a Markdown block, and a span of inline code.
_FENCE = re.compile(r"^\s*(```|~~~)")
_INLINE_CODE = re.compile(r"`([^`]+)`")

#: The alpha scanners that install their own tool when it is missing: the module of
#: each under the plugin package, its scanner class, and how the alpha index names the
#: tool.
_INSTALLS_ITS_OWN_TOOL = (
    (
        "ash_credsweeper_plugins.credsweeper_scanner",
        "CredSweeperScanner",
        "CredSweeper",
    ),
    (
        "ash_ggshield_plugins.ggshield_scanner",
        "GgshieldScanner",
        "ggshield",
    ),
    (
        "ash_guarddog_plugins.guarddog_scanner",
        "GuardDogScanner",
        "GuardDog",
    ),
)

#: What the alpha index no longer says of the tools the container image leaves out.
_THE_READER_INSTALLS_THEM = "for the rest you install the tool yourself"

#: What it says of them instead.
_WHERE_EACH_TOOL_COMES_FROM = (
    "For the rest, the plugin's page says where its tool comes from: you install some "
    "yourself, and ASH itself installs the Python tools CredSweeper, ggshield and "
    "GuardDog, with `uv` from PyPI, when an online scan finds one missing."
)

#: The first words of the sentence on the CredSweeper pages that says how to set
#: ``tool_version``.
_SET_TOOL_VERSION = "Set `scanners.credsweeper.options.tool_version`"

#: What that sentence says of who sets it, and of what becomes of any other value.
_OPERATOR_ONLY = (
    "in the operator's configuration",
    "`--config-overrides`",
    "outside every git checkout and the scanned directory",
    "is replaced by the operator's value or the default, with a warning",
)


def _squashed(path: Path) -> str:
    """The text of ``path`` with every run of whitespace one space."""
    return " ".join(path.read_text(encoding="utf-8").split())


def _commands(text: str, program: str) -> list[str]:
    """The commands of ``text`` that start with ``program``.

    A command is a line of a fenced block, or a span of inline code in the prose, that
    starts with ``program``. A line a backslash continues is joined to the next one.
    """
    candidates: list[str] = []
    fenced = False
    for line in text.replace("\\\n", " ").splitlines():
        if _FENCE.match(line):
            fenced = not fenced
        elif fenced:
            candidates.append(line.strip())
        else:
            candidates.extend(span.strip() for span in _INLINE_CODE.findall(line))
    return [command for command in candidates if command.startswith(program)]


def _config_overrides(command: str) -> list[str]:
    """The ``--config-overrides`` values of ``command``, as a shell reads them."""
    tokens = shlex.split(command)
    return [
        tokens[index + 1]
        for index, token in enumerate(tokens[:-1])
        if token == "--config-overrides"
    ]


@pytest.mark.parametrize(
    "page",
    [
        pytest.param(GGSHIELD_README, id="readme"),
        pytest.param(GGSHIELD_PAGE, id="docs-page"),
    ],
)
def test_the_ggshield_quick_start_turns_the_scanner_on(page: Path) -> None:
    """The ggshield README and ggshield-plugin.md (the ``ash scan`` command).

    ``--ash-plugin-modules`` makes the scanner available and leaves it off:
    ``GgshieldScannerConfig.enabled`` defaults to ``False``, because the scan uploads
    the files it reads. A command that only lists the module does not run ggshield, so
    each ``ash scan`` command that names the module also passes the override that sets
    ``scanners.ggshield.enabled`` to true.
    """
    from automated_security_helper.plugin_modules.ash_ggshield_plugins.ggshield_scanner import (
        GgshieldScannerConfig,
    )

    assert GgshieldScannerConfig().enabled is False
    assert "enabled" in GgshieldScannerConfig.model_fields
    override = f"scanners.{GgshieldScannerConfig().name}.enabled=true"
    commands = [
        command
        for command in _commands(page.read_text(encoding="utf-8"), "ash scan")
        if "ash_ggshield_plugins" in command
    ]
    assert commands, f"{page.name} gives no ash scan command that names the module"
    for command in commands:
        assert override in _config_overrides(command), f"{page.name}: {command}"


def test_the_kingfisher_install_command_loads_the_module() -> None:
    """The Kingfisher README (Installing the tool).

    ``ash dependencies install --tool kingfisher`` stops with ``Unknown tool(s)`` when
    the run did not load the module that provides the scanner, and
    ``opt_in_module_for`` names that module. The command the README gives loads it with
    ``--config-overrides``, as the commands on the ggshield and CredSweeper pages do.
    """
    from automated_security_helper.plugin_manifests import opt_in_module_for

    module = opt_in_module_for("kingfisher")
    assert module == "automated_security_helper.plugin_modules.ash_kingfisher_plugins"
    readme = KINGFISHER_README.read_text(encoding="utf-8")
    commands = [
        command
        for command in _commands(readme, "ash dependencies install")
        if "kingfisher" in shlex.split(command)
    ]
    assert commands, "the README gives no install command for kingfisher"
    for command in commands:
        loads_it = any(
            override.startswith("ash_plugin_modules+=") and module in override
            for override in _config_overrides(command)
        )
        assert loads_it, command


def test_the_alpha_index_says_ash_installs_three_python_tools_itself() -> None:
    """The alpha plugin index (the caution block).

    The block does not tell the reader to install every tool the container image
    leaves out. The ``validate_plugin_dependencies`` of the CredSweeper, ggshield and
    GuardDog scanners calls ``_install_uv_tool``, which installs the tool with ``uv``
    when it is missing, so the block says that ASH installs those three itself.
    """
    for module, class_name, tool in _INSTALLS_ITS_OWN_TOOL:
        loaded = importlib.import_module(f"{PLUGIN_PACKAGE}.{module}")
        method = getattr(loaded, class_name).validate_plugin_dependencies
        tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
        installs = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_install_uv_tool"
            for node in ast.walk(tree)
        )
        assert installs, f"{class_name} no longer installs {tool} itself"
    page = _squashed(ALPHA_INDEX)
    assert _THE_READER_INSTALLS_THEM not in page, "the caution block still says it"
    assert _WHERE_EACH_TOOL_COMES_FROM in page, "the caution block does not say it"


@pytest.mark.parametrize(
    "page",
    [
        pytest.param(CREDSWEEPER_README, id="readme"),
        pytest.param(CREDSWEEPER_PAGE, id="docs-page"),
    ],
)
def test_the_credsweeper_pages_say_tool_version_is_the_operators(page: Path) -> None:
    """The CredSweeper README and credsweeper-plugin.md (Installing CredSweeper).

    ``tool_version`` chooses which release of the tool ASH installs and accepts, and
    ``OPERATOR_ONLY_PLUGIN_OPTIONS`` makes it the operator's: ``confine_tool_versions``
    replaces the value a config inside a git checkout or the scanned directory, or one
    an MCP client delivered, sets with the operator's value or the plugin's default,
    and logs a warning. The sentence that says how to change the constraint says so.
    """
    from automated_security_helper.config.tool_config_trust import (
        OPERATOR_ONLY_PLUGIN_OPTIONS,
    )

    assert "tool_version" in OPERATOR_ONLY_PLUGIN_OPTIONS
    text = _squashed(page)
    assert _SET_TOOL_VERSION in text, f"{page.name} no longer says how to set it"
    sentence = text.partition(_SET_TOOL_VERSION)[2].split(". ")[0]
    for fragment in _OPERATOR_ONLY:
        assert fragment in sentence, f"{page.name}: the sentence lacks {fragment!r}"
