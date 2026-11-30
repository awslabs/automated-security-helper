"""Every list-valued parameter of the ``ash`` command tree is a registry row or exempt.

The scan engine's list-valued parameters follow one standard: their spellings, help
and environment variables come from one registry, cli/list_parameters.py, and their
values go through one parser, core/scanner_selection.py's split_values. A
list-valued parameter (an option with ``multiple=True``, or any parameter whose
``nargs`` is not 1) that is not the spelling of a registry row on the scan engine's
commands is one of the registry's exemptions, with a reason from ``ExemptionReason``
and a sentence saying why. The tests walk the real command tree, so a new list option
cannot land outside both.

What is pinned:

* every list-valued parameter of the tree is a row's spelling on a scan-engine command
  (``ash``, ``ash scan`` with no subject, ``ash scan fs``, ``ash scan workspace``) or
  an exemption that names the command it is on;
* every exemption names a list-valued parameter that exists where it says, and every
  row's spelling is a list-valued parameter of every scan-engine command;
* every exemption gives a reason and a non-empty why;
* the scanner row spells the four scanner flags, and the scan engine reads the five
  scanner variables, each named by its value in the registry.

The tree is walked through each group's own ``list_commands`` and ``get_command``, so
the lazily registered commands resolve as an invocation resolves them, and by duck
typing, because typer vendors its own click.
"""

from __future__ import annotations

import pytest
import typer.main

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

#: The commands that run the scan engine, as the walk names them. ``ash scan`` with
#: no subject runs a command the scan group keeps apart from its subjects and hands
#: out through ``legacy_command()``; it takes every option of the engine.
SCAN_ENGINE_PATHS = ("ash", "ash scan", "ash scan fs", "ash scan workspace")

SCANNER_FLAGS = frozenset(
    {"--only-scanners", "--add-scanners", "--exclude-scanners", "--scanners"}
)

SCANNER_VARIABLES = frozenset(
    {
        "ASH_SCANNERS",
        "ASH_ONLY_SCANNERS",
        "ASH_ADD_SCANNERS",
        "ASH_EXCLUDE_SCANNERS",
        "ASH_EXCLUDED_SCANNERS",
    }
)


def _is_list_valued(param) -> bool:
    return bool(getattr(param, "multiple", False)) or getattr(param, "nargs", 1) != 1


def _spellings(param) -> frozenset[str]:
    """What a registry entry calls the parameter: its flags, or the argument's name."""
    if param.param_type_name == "argument":
        return frozenset({param.human_readable_name, param.name})
    return frozenset([*param.opts, *getattr(param, "secondary_opts", [])])


def _entries(commands) -> tuple:
    """An exemption's ``commands``: one entry, or a tuple of them."""
    return (commands,) if isinstance(commands, str) else tuple(commands)


def _scope(commands, scan_engine: str) -> set:
    paths: set = set()
    for entry in _entries(commands):
        if entry == scan_engine:
            paths.update(SCAN_ENGINE_PATHS)
        else:
            paths.add(entry)
    return paths


def _spellings_by_path(click_tree) -> dict:
    by_path: dict = {}
    for path, param in click_tree:
        by_path.setdefault(path, set()).update(_spellings(param))
    return by_path


def _uncovered(click_tree, rows, exemptions, scan_engine: str) -> list:
    """The (path, spellings) of each list-valued parameter nothing covers.

    A parameter is covered on a scan-engine command by a row's spelling, and on any
    command by an exemption that names it there.
    """
    row_spellings = {spelling for row in rows for spelling in row.all_spellings()}
    uncovered = []
    for path, param in click_tree:
        spellings = _spellings(param)
        if path in SCAN_ENGINE_PATHS and spellings & row_spellings:
            continue
        if any(
            exemption.spelling in spellings
            and path in _scope(exemption.commands, scan_engine)
            for exemption in exemptions
        ):
            continue
        uncovered.append((path, sorted(spellings)))
    return uncovered


@pytest.fixture(scope="module")
def click_tree() -> list:
    """Every (command path, parameter) pair whose parameter is list-valued.

    Built from the command tree alone, so a test that imports the registry fails in
    its own body, not here.
    """
    found: list = []
    seen: set = set()

    def walk(command, path: str, parent_ctx) -> None:
        if (path, id(command)) in seen:
            return
        seen.add((path, id(command)))
        ctx = type(command).context_class(
            command, info_name=path.split(" ")[-1], parent=parent_ctx
        )
        found.extend(
            (path, param) for param in command.params if _is_list_valued(param)
        )
        legacy_command = getattr(command, "legacy_command", None)
        if legacy_command is not None:
            walk(legacy_command(), path, parent_ctx)
        if hasattr(command, "list_commands"):
            for name in command.list_commands(ctx):
                sub = command.get_command(ctx, name)
                if sub is not None:
                    walk(sub, f"{path} {name}", ctx)

    walk(typer.main.get_command(app), "ash", None)
    return found


def test_every_list_valued_parameter_has_a_registry_row_or_an_exemption(click_tree):
    """A list option outside the registry and its exemptions fails here, naming it."""
    from automated_security_helper.cli.list_parameters import (
        EXEMPTIONS,
        LIST_PARAMETERS,
        SCAN_ENGINE,
    )

    walked = _spellings_by_path(click_tree)
    # Each kind of list-valued parameter the walk must reach: a subject's option, the
    # form with no subject, a lazily registered command, a nested command, an argument
    # and an option named like a scan option.
    for path, spelling in (
        ("ash scan fs", "--only-scanners"),
        ("ash scan", "--exclude-scanners"),
        ("ash scan workspace", "--add-scanners"),
        ("ash merge", "--results"),
        ("ash results trend", "files"),
        ("ash suppress verify", "--config"),
    ):
        assert spelling in walked.get(path, set()), (path, spelling, sorted(walked))

    uncovered = _uncovered(click_tree, LIST_PARAMETERS, EXEMPTIONS, SCAN_ENGINE)
    assert uncovered == [], (
        "list-valued parameters that are neither a registry row's spelling on a "
        f"scan-engine command nor an exemption of their command: {uncovered}"
    )


def test_control_a_parameter_whose_exemption_is_removed_is_uncovered(click_tree):
    """Control: the check names a parameter once its exemption is gone.

    With the exemption of ``ash config update --set`` removed from a copy of the
    list, the check names that option and nothing else, so it reads every parameter
    the walk found, and the test above passes because each one is covered.
    """
    from automated_security_helper.cli.list_parameters import (
        EXEMPTIONS,
        LIST_PARAMETERS,
        SCAN_ENGINE,
    )

    kept = [exemption for exemption in EXEMPTIONS if exemption.spelling != "--set"]
    assert len(kept) == len(EXEMPTIONS) - 1, "the --set exemption is not in the list"

    uncovered = _uncovered(click_tree, LIST_PARAMETERS, kept, SCAN_ENGINE)

    assert [path for path, spellings in uncovered if "--set" in spellings] == [
        "ash config update"
    ], uncovered
    assert all("--set" in spellings for _path, spellings in uncovered), uncovered


def test_every_exemption_names_a_list_valued_parameter_that_exists(click_tree):
    """An exemption left behind by a renamed or removed option fails here.

    ``SCAN_ENGINE`` stands for every scan-engine command, and an option such as
    ``--image`` is on some of them only, so such an entry needs one command that
    has it.
    """
    from automated_security_helper.cli.list_parameters import EXEMPTIONS, SCAN_ENGINE

    walked = _spellings_by_path(click_tree)
    stale = []
    for exemption in EXEMPTIONS:
        entries = _entries(exemption.commands)
        assert entries, exemption
        for entry in entries:
            paths = SCAN_ENGINE_PATHS if entry == SCAN_ENGINE else (entry,)
            if not any(exemption.spelling in walked.get(path, set()) for path in paths):
                stale.append((exemption.spelling, entry))
    assert stale == [], f"exemptions naming no list-valued parameter: {stale}"


def test_every_registry_spelling_exists_on_every_scan_engine_command(click_tree):
    """A row spelling a scan-engine command does not take fails here."""
    from automated_security_helper.cli.list_parameters import LIST_PARAMETERS

    walked = _spellings_by_path(click_tree)
    assert set(SCAN_ENGINE_PATHS) <= set(walked), sorted(walked)
    missing = [
        (path, spelling)
        for row in LIST_PARAMETERS
        for spelling in row.all_spellings()
        for path in SCAN_ENGINE_PATHS
        if spelling not in walked[path]
    ]
    assert missing == [], f"row spellings no scan-engine command takes: {missing}"


def test_every_exemption_gives_a_reason_and_a_why():
    """An exemption is a decision, so it carries its reason and a sentence of why."""
    from automated_security_helper.cli.list_parameters import (
        EXEMPTIONS,
        ExemptionReason,
    )

    assert EXEMPTIONS, "the tree has list-valued parameters that are not rows"
    unexplained = [
        exemption
        for exemption in EXEMPTIONS
        if not isinstance(exemption.reason, ExemptionReason)
        or not str(exemption.why).strip()
    ]
    assert unexplained == [], unexplained


def test_the_scanner_row_spells_the_four_scanner_flags():
    """The one row this standard starts with is the scanner selection.

    Its spellings are the three standard flags and the deprecated ``--scanners``,
    which the registry carries until it is removed.
    """
    from automated_security_helper.cli.list_parameters import (
        LIST_PARAMETERS,
        SCANNERS,
        SpellingKind,
    )

    assert LIST_PARAMETERS == (SCANNERS,)
    assert set(SCANNERS.all_spellings()) == SCANNER_FLAGS
    assert {kind: SCANNERS.spelling(kind) for kind in SpellingKind} == {
        SpellingKind.ONLY: "--only-scanners",
        SpellingKind.ADD: "--add-scanners",
        SpellingKind.EXCLUDE: "--exclude-scanners",
        SpellingKind.LEGACY: "--scanners",
    }


def test_the_scanner_variables_are_named_by_their_values():
    """The variables are string constants named by their values.

    The declarations in cli/scan.py name them by these constants, and the container's
    exclusion check resolves each name through them, so a constant whose value is
    another string would send the wrong name to both.
    """
    from automated_security_helper.cli.list_parameters import (
        ASH_ADD_SCANNERS,
        ASH_EXCLUDE_SCANNERS,
        ASH_EXCLUDED_SCANNERS,
        ASH_ONLY_SCANNERS,
        ASH_SCANNERS,
        scan_engine_variables,
    )

    assert {
        ASH_ADD_SCANNERS,
        ASH_EXCLUDE_SCANNERS,
        ASH_EXCLUDED_SCANNERS,
        ASH_ONLY_SCANNERS,
        ASH_SCANNERS,
    } == SCANNER_VARIABLES
    assert ASH_ONLY_SCANNERS == "ASH_ONLY_SCANNERS"
    assert ASH_ADD_SCANNERS == "ASH_ADD_SCANNERS"
    assert ASH_EXCLUDE_SCANNERS == "ASH_EXCLUDE_SCANNERS"
    assert ASH_EXCLUDED_SCANNERS == "ASH_EXCLUDED_SCANNERS"
    assert ASH_SCANNERS == "ASH_SCANNERS"
    assert scan_engine_variables() == SCANNER_VARIABLES


def test_every_scan_engine_command_reads_the_scanner_variables(click_tree):
    """Each scanner flag reads its variable on every scan-engine command.

    ``--only-scanners`` reads ASH_ONLY_SCANNERS, ``--add-scanners`` ASH_ADD_SCANNERS,
    ``--exclude-scanners`` the standard ASH_EXCLUDE_SCANNERS first and the older
    ASH_EXCLUDED_SCANNERS after it, and the deprecated ``--scanners`` ASH_SCANNERS.
    Read from the walked options themselves, so it needs no registry import.
    """
    want = {
        "--only-scanners": ["ASH_ONLY_SCANNERS"],
        "--add-scanners": ["ASH_ADD_SCANNERS"],
        "--exclude-scanners": ["ASH_EXCLUDE_SCANNERS", "ASH_EXCLUDED_SCANNERS"],
        "--scanners": ["ASH_SCANNERS"],
    }
    read = {}
    for path, param in click_tree:
        if path not in SCAN_ENGINE_PATHS:
            continue
        for flag in want:
            if flag in param.opts:
                envvar = param.envvar
                read[(path, flag)] = (
                    [envvar] if isinstance(envvar, str) else list(envvar or ())
                )
    assert read == {
        (path, flag): names
        for path in SCAN_ENGINE_PATHS
        for flag, names in want.items()
    }


def test_the_cli_and_the_scan_engine_split_lists_with_one_parser():
    """The CLI and ``run_ash_scan`` split a list with the same function.

    The parser lives below the CLI, in core/scanner_selection.py, so the scan engine
    imports it with no import into the CLI. A copy of the parser in the engine would
    keep tests/unit/test_layer_dag_boundaries.py green too, so this test holds both
    callers to the one function object.
    """
    import importlib

    from automated_security_helper.core.scanner_selection import split_values

    cli_scan = importlib.import_module("automated_security_helper.cli.scan")
    engine = importlib.import_module(
        "automated_security_helper.interactions.run_ash_scan"
    )

    assert cli_scan.split_values is split_values
    assert engine.split_values is split_values
