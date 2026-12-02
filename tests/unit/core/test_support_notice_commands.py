"""The commands an upgrade path prints are read from the CLI's own declarations.

Why this exists
---------------
Some upgrade paths of the support register name a ``command_builder``. The CLI builds
the command at run time and prints it; the results and the log files never carry one,
because a command can name the interpreter by its path under the user's home. A
builder that spelled a command in a string would fall behind the day the CLI renames
an option or moves a command, and the notice would then tell a user to type a line
the CLI refuses.

So each builder reads the command's path and its option spellings from the Typer app,
and this file holds each command it prints to the app's parser. The control is a
planted rename: a command line with an option the app no longer has is refused by the
parser used here, so a builder that kept the old spelling would fail the case.
"""

from __future__ import annotations

import importlib
import shlex
from dataclasses import replace

import pytest

# Typer 0.27 vendors click as ``typer._click``: its commands, groups and errors are
# not the installed click's, so ``isinstance`` and ``pytest.raises`` against the
# installed one match nothing (the first run of these cases found a parser that
# accepted every line, because it took the root for no group at all).
from typer._click.core import Command, Context
from typer._click.exceptions import UsageError

from automated_security_helper.base import support_register as sr
from tests.utils.planted_child_host import Recorder

pytestmark = pytest.mark.unit

ASH = "ash"


def notices():
    return importlib.import_module("automated_security_helper.core.support_notices")


def the_root():
    """A fresh click root of the real Typer app: nothing here changes the shared one."""
    import typer.main

    from automated_security_helper.cli.main import app

    return typer.main.get_command(app)


def is_a_group(command: Command) -> bool:
    """Whether *command* holds subcommands, read as the CLI's own code reads it."""
    return hasattr(command, "get_command")


def parse(root: Command, line: str) -> None:
    """Parse *line*, a command as the notice prints it, against *root*, as ASH's CLI
    would, and run nothing. A command or an option the app does not have raises."""
    tokens = shlex.split(line)
    assert tokens[0] == ASH, tokens
    args = tokens[1:]
    assert is_a_group(root), "the root of the app holds no subcommands"
    context = Context(root, info_name=ASH)
    command, info = root, ASH
    while is_a_group(command) and args and not args[0].startswith("-"):
        info = args.pop(0)
        child = command.get_command(context, info)
        if child is None:
            raise UsageError(f"{info!r} is not a command of {command.name!r}")
        if is_a_group(child):
            context = Context(child, info_name=info, parent=context)
        command = child
    assert not is_a_group(command) or not args, (
        "the line ends at a group that would read its arguments as a subcommand",
        line,
    )
    command.make_context(info, args, parent=context)


@pytest.fixture(autouse=True)
def _no_ash_variables_steer_the_parse(monkeypatch):
    import os

    for name in list(os.environ):
        if name.startswith("ASH_"):
            monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _the_app_has_handed_over_its_declarations():
    """The notices read the CLI through what ``cli.main`` registers when it is
    imported, so a case that builds a command from the real app imports it first. A
    case that wants none unregisters them itself."""
    importlib.import_module("automated_security_helper.cli.main")


def facts_for_path(path: sr.UpgradePath) -> sr.HostFacts:
    """Facts on which *path* is offered: the first token of each fact it needs."""
    needs = {name: tokens[0] for name, tokens in path.available_when.constraints()}
    return sr.settle(replace(sr.REFERENCE_FACTS, **needs))


def paths_with_a_builder() -> list[sr.UpgradePath]:
    return [path for path in sr.REGISTER.paths if path.command_builder]


class TestEveryBuilder:
    def test_the_register_and_the_builders_name_the_same_ids(self):
        declared = {path.command_builder for path in paths_with_a_builder()}

        assert declared == set(notices().COMMAND_BUILDERS)

    @pytest.mark.parametrize(
        "path",
        [
            path
            for path in paths_with_a_builder()
            if path.command_builder != "polars-compat-runtime"
        ],
        ids=lambda path: path.id,
    )
    def test_each_ash_command_parses_against_the_typer_app(self, path):
        n = notices()
        lines = n.command_lines(path, facts_for_path(path))

        assert lines, path.id
        root = the_root()
        for line in lines:
            parse(root, line)

    def test_the_commands_name_the_modes_the_register_names(self):
        n = notices()
        by_builder = {
            path.command_builder: n.command_lines(path, facts_for_path(path))
            for path in paths_with_a_builder()
            if path.command_builder != "polars-compat-runtime"
        }

        assert [line.split()[1:] for line in by_builder["container-image"]] == [
            ["scan", "fs", "--mode", "container"]
        ]
        assert [line.split()[1:] for line in by_builder["mode-local"]] == [
            ["scan", "fs", "--mode", "local"]
        ]
        assert [line.split()[1:] for line in by_builder["mode-local-sandboxed"]] == [
            ["scan", "fs", "--mode", "local", "--sandbox", "auto"]
        ]
        assert [line.split()[1:] for line in by_builder["native-image"]] == [
            ["container", "build"]
        ]


class TestTheParserUsedHereCanFail:
    """The control: the check above fails for a command the app does not have."""

    def test_an_option_the_app_does_not_have_is_refused(self):
        with pytest.raises(UsageError):
            parse(the_root(), "ash scan fs --mode local --sandbox-mode auto")

    def test_a_command_the_app_does_not_have_is_refused(self):
        with pytest.raises(UsageError):
            parse(the_root(), "ash scann --mode local")

    def test_a_subject_the_scan_group_does_not_have_is_refused(self):
        with pytest.raises(UsageError):
            parse(the_root(), "ash scan files --mode local")

    def test_a_value_the_option_does_not_take_is_refused(self):
        with pytest.raises(UsageError):
            parse(the_root(), "ash scan fs --mode orbital")


class TestTheBuildersReadTheApp:
    def test_a_renamed_option_is_followed_and_the_old_spelling_is_refused(
        self, monkeypatch
    ):
        n = notices()
        planted = the_root()
        fs = planted.commands.get("scan").commands.get("fs")
        (sandbox,) = [param for param in fs.params if param.name == "sandbox"]
        sandbox.opts = ["--sandbox-mode"]
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local-sandboxed")

        (line,) = n.command_lines(path, facts_for_path(path))

        assert "--sandbox-mode auto" in line
        assert "--sandbox auto" not in line
        parse(planted, line)
        with pytest.raises(UsageError):
            parse(planted, "ash scan fs --mode local --sandbox auto")

    def test_a_renamed_command_is_followed(self, monkeypatch):
        n = notices()
        planted = the_root()
        scan = planted.commands.get("scan")
        scan.commands["files"] = scan.commands.pop("fs")
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local")

        (line,) = n.command_lines(path, facts_for_path(path))

        assert line.split()[:3] == ["ash", "scan", "files"]
        parse(planted, line)
        with pytest.raises(UsageError):
            parse(planted, "ash scan fs --mode local")

    def test_a_renamed_group_is_followed(self, monkeypatch):
        n = notices()
        planted = the_root()
        planted.commands["inspect-scan"] = planted.commands.pop("scan")
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local")

        (line,) = n.command_lines(path, facts_for_path(path))

        assert line.split()[:3] == ["ash", "inspect-scan", "fs"]
        parse(planted, line)
        with pytest.raises(UsageError):
            parse(planted, "ash scan fs --mode local")

    def test_an_option_the_app_lost_gives_no_command(self, monkeypatch):
        n = notices()
        planted = the_root()
        fs = planted.commands.get("scan").commands.get("fs")
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local-sandboxed")
        assert n.command_lines(path, facts_for_path(path)), path.id
        fs.params = [param for param in fs.params if param.name != "sandbox"]

        assert n.command_lines(path, facts_for_path(path)) == ()

    def test_a_value_the_app_no_longer_takes_gives_no_command(self, monkeypatch):
        """The register names a mode of ``--sandbox``; if the app stops taking it, the
        notice prints no line rather than one the CLI would refuse."""
        n = notices()
        planted = the_root()
        fs = planted.commands.get("scan").commands.get("fs")
        (sandbox,) = [param for param in fs.params if param.name == "sandbox"]
        before = [str(name) for name in sandbox.type.choices]
        assert "auto" in before, before
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local-sandboxed")
        assert n.command_lines(path, facts_for_path(path)), path.id
        sandbox.type.choices = [name for name in before if name != "auto"]

        assert n.command_lines(path, facts_for_path(path)) == ()

    def test_the_root_commands_name_is_read_from_the_app(self, monkeypatch):
        n = notices()
        planted = the_root()
        planted.name = "ash-renamed"
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local")

        (line,) = n.command_lines(path, facts_for_path(path))

        assert line.startswith("ash-renamed scan fs ")

    @pytest.mark.parametrize("hidden", ["group", "subject"])
    def test_a_hidden_command_is_never_named(self, hidden, monkeypatch):
        n = notices()
        planted = the_root()
        scan = planted.commands.get("scan")
        command = scan if hidden == "group" else scan.commands.get("fs")
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local")
        assert n.command_lines(path, facts_for_path(path)), path.id
        command.hidden = True

        assert n.command_lines(path, facts_for_path(path)) == ()

    def test_a_group_without_the_subject_gives_no_command(self, monkeypatch):
        """The ``workspace`` subject takes ``--mode`` too. The notice does not name it
        in the place of the subject it looks for, nor the group alone."""
        n = notices()
        planted = the_root()
        commands = planted.commands.get("scan").commands
        assert any(param.name == "mode" for param in commands["workspace"].params)
        monkeypatch.setattr(n, "_cli_root", lambda: planted)
        path = sr.REGISTER.path("mode-local")
        assert n.command_lines(path, facts_for_path(path)), path.id
        commands.pop("fs")

        assert n.command_lines(path, facts_for_path(path)) == ()


class TestTheCliHandsItsDeclarationsOver:
    """The notice module is in the engine layer and does not import the CLI layer
    (``tests/unit/test_layer_dag_boundaries.py`` holds the layers), so what its
    builders read from the app comes through ``register_cli_declarations``."""

    def test_importing_the_app_registers_them(self):
        from automated_security_helper.cli import scan_group

        declarations = notices()._cli()

        assert declarations.scan_function is scan_group.run_ash_scan_fs_cli_command
        assert declarations.container_group_name == "container"
        assert declarations.root().name == ASH

    def test_the_root_is_a_fresh_one_each_time(self):
        declarations = notices()._cli()

        assert declarations.root() is not declarations.root()

    def test_the_notice_module_names_no_module_of_the_cli_layer(self):
        """The edge ``core`` -> ``cli`` stays out, in a function as at the top."""
        import ast
        from pathlib import Path

        tree = ast.parse(Path(notices().__file__).read_text(encoding="utf-8"))
        named = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                named.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                named.append(node.module or "")
                named.extend(f"{node.module}.{alias.name}" for alias in node.names)

        assert not [
            name for name in named if name.startswith("automated_security_helper.cli")
        ], named

    def test_without_them_a_command_that_needs_the_app_gives_none(self, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "_CLI_DECLARATIONS", None)
        needing_the_app = [
            path
            for path in paths_with_a_builder()
            if path.command_builder != "polars-compat-runtime"
        ]
        assert needing_the_app

        for path in needing_the_app:
            assert n.command_lines(path, facts_for_path(path)) == (), path.id

    def test_without_them_a_command_that_needs_no_app_is_still_built(self, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "_CLI_DECLARATIONS", None)
        monkeypatch.setattr(n, "installed_version", lambda name: "9.8.7")
        path = sr.REGISTER.path("polars-compat-runtime")

        (line,) = n.command_lines(path, facts_for_path(path))

        assert "polars[rtcompat]==9.8.7" in line

    def test_without_them_a_notice_still_says_what_it_found_and_why(self, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "_CLI_DECLARATIONS", None)
        facts = sr.settle(
            replace(sr.REFERENCE_FACTS, run_mode="container", sandbox_mode="auto")
        )
        (evaluation,) = [
            item
            for item in sr.REGISTER.evaluate(facts, "ash")
            if item.row.id == "host.sandbox.not-applied-in-container"
        ]

        text = n.render_cli(evaluation)

        assert evaluation.row.message in text
        assert not [
            line for line in text.splitlines() if line.strip().startswith("ash ")
        ]

    def test_a_provider_that_raises_gives_no_command_and_stops_nothing(
        self, monkeypatch
    ):
        n = notices()

        def broken():
            raise RuntimeError("the app could not be read")

        monkeypatch.setattr(n, "_CLI_DECLARATIONS", broken)
        path = sr.REGISTER.path("mode-local")

        assert n.command_lines(path, facts_for_path(path)) == ()


class TestThePolarsCompatibilityRuntime:
    def test_it_is_ashs_own_install_hint_with_the_extra_at_the_installed_version(
        self, monkeypatch
    ):
        from automated_security_helper.utils.ash_install import install_command

        n = notices()
        monkeypatch.setattr(
            n, "installed_version", lambda name: "9.8.7" if name == "polars" else None
        )
        path = sr.REGISTER.path("polars-compat-runtime")

        lines = n.command_lines(path, facts_for_path(path))

        assert lines == (install_command("polars[rtcompat]==9.8.7"),)
        assert "-m uv pip install --no-config --python" in lines[0]

    def test_without_an_installed_polars_there_is_no_command(self, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "installed_version", lambda name: None)
        path = sr.REGISTER.path("polars-compat-runtime")

        assert n.command_lines(path, facts_for_path(path)) == ()

    def test_a_path_with_no_builder_gives_no_command(self):
        n = notices()
        path = sr.REGISTER.path("ci-runner")

        assert path.command_builder is None
        assert n.command_lines(path, facts_for_path(path)) == ()

    @pytest.mark.parametrize("channel", ["brew", "nix", "image"])
    def test_it_is_not_offered_where_ash_must_not_change_the_environment(
        self, channel, monkeypatch
    ):
        n = notices()
        monkeypatch.setattr(n, "installed_version", lambda name: "9.8.7")
        host = sr.settle(
            replace(
                sr.REFERENCE_FACTS, cpu_level="compat-only", install_channel=channel
            )
        )
        (evaluation,) = [
            item
            for item in sr.REGISTER.evaluate(host, "ash", notify=sr.Notify.START)
            if item.row.id == "host.cpu.below-polars-runtime"
        ]

        assert "polars-compat-runtime" not in [path.id for path in evaluation.paths]
        assert "rtcompat" not in n.render_cli(evaluation)
        sink = n.SupportNoticeSink(emitter=Recorder())
        sink.raise_notices([evaluation], raised="start")
        assert "polars-compat-runtime" not in [
            path.id for record in sink.records() for path in record.paths
        ]

    @pytest.mark.parametrize("channel", ["uv-tool", "uvx", "pipx", "pip", "source"])
    def test_it_is_offered_in_an_environment_the_user_owns(self, channel, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "installed_version", lambda name: "9.8.7")
        host = sr.settle(
            replace(
                sr.REFERENCE_FACTS, cpu_level="compat-only", install_channel=channel
            )
        )
        (evaluation,) = [
            item
            for item in sr.REGISTER.evaluate(host, "ash", notify=sr.Notify.START)
            if item.row.id == "host.cpu.below-polars-runtime"
        ]

        assert "polars-compat-runtime" in [path.id for path in evaluation.paths]
        assert "polars[rtcompat]==9.8.7" in n.render_cli(evaluation)


class TestTheInstalledVersion:
    def test_it_is_the_metadata_of_the_installed_distribution(self):
        from importlib.metadata import version

        n = notices()

        assert n.installed_version("packaging") == version("packaging")

    def test_a_distribution_that_is_not_installed_has_none(self):
        n = notices()

        assert n.installed_version("a-distribution-nobody-installed") is None
