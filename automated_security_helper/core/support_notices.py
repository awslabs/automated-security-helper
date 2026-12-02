"""The support notices of one run: what they say, where they go, and when.

The support register (``base/support_register.py``) declares each configuration ASH
supports only in part and what ASH does there. This module is the one place a run
turns a matched row into text:

* An unsupported row, and a degraded row whose ``cli`` is true, is written straight to
  stderr with ASH's own ``echo``, so ``--quiet``, ``--simple`` and ``--log-level ERROR``
  cannot hide it. The same notice also goes to the run's log files in a one-line form
  that holds no command.
* Any other degraded row is one WARNING log record.
* Every polyfilled row of one raise is named in one INFO log record.
* Every notice but a row that says ``results=False`` is kept for the results
  (:meth:`SupportNoticeSink.records`), in the shape ``metadata.support_notices`` holds.
  The rows raised at the start come first, in the order raised, and the rows raised
  where a decision was made follow by row id, so two runs that met the same rows write
  the same list however their workers were scheduled.
* A row prints once per run, whether it is raised at the start or where a decision is
  made. The ids already shown are an input, so a caller that knows another process
  showed them can leave them out.
* The notices an engine records are its own. Each engine run records into a scope of
  the run's sink (:func:`engine_run_scope`): the rows raised at the start, and the rows
  raised while that engine ran. A row that another engine of the same process raised,
  such as another project of a workspace, is not in its results. The scope leaves
  printing to the run, so a row still prints once however many engines raise it.

The upgrade paths a notice offers carry commands in the CLI text only. A command can
name the interpreter by its path under the user's home, so it is never in a log record
or in the results, which are shared. Each command is built from the Typer app's own
declarations, so a renamed command or option changes the notice with no edit here. This
module is in the engine layer, which does not import the CLI, so the CLI hands the
declarations over (``cli/support_notice_commands.py``, registered when ``cli.main`` is
imported). A run that did not start from the CLI app prints its notices without the
commands that need them.

This module imports nothing heavy at the top. The express client reaches it on a host
without express, before the CLI is imported, and a scan binds its sink before polars is.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import shlex
import threading
from dataclasses import dataclass, replace
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    Protocol,
    cast,
)

if TYPE_CHECKING:
    from automated_security_helper.base.support_register import (
        Evaluation,
        HostFacts,
        Register,
        UpgradePath,
    )
    from automated_security_helper.models.asharp_model import SupportNotice
    from automated_security_helper.utils.host_facts import HostReading

__all__ = [
    "COMMAND_BUILDERS",
    "CliDeclarations",
    "Emitter",
    "LogEmitter",
    "SupportNoticeSink",
    "check_start",
    "command_lines",
    "current_sink",
    "docs_url",
    "engine_run_scope",
    "express_unavailable_text",
    "found_for",
    "installed_version",
    "nix_on_windows_text",
    "raise_row",
    "register_cli_declarations",
    "render_cli",
    "render_log_line",
    "render_polyfill_line",
    "run_facts",
    "run_support_notices",
    "start_facts",
]

#: The rows this module words a Found line for, by id.
_CPU_ROW = "host.cpu.below-polars-runtime"
_PYTHON_ROW = "host.python.outside-requires"
_EXPRESS_ROW = "host.express.unavailable"
_NIX_ON_WINDOWS_ROW = "host.mode.nix-on-windows"

#: What a notice offers when the register has no path for the host it ran on.
_NO_PATH = "No upgrade path is declared for this configuration."

_THIS_MACHINE = "Upgrade paths on this machine:"
_ELSEWHERE = "Upgrade paths elsewhere (another machine or operating system):"


# ---------------------------------------------------------------------------
# Where a notice goes
# ---------------------------------------------------------------------------


class Emitter(Protocol):
    """The three places a notice can go. A test hands the sink one that records."""

    def stderr(self, text: str) -> None:
        """Write *text* to stderr whatever the log level is."""

    def log(self, level: int, text: str) -> None:
        """One log record, to the console and the log files at the run's levels."""

    def log_file(self, level: int, text: str) -> None:
        """One log record for the run's log files only, never the console."""


class LogEmitter:
    """The emitter of a real run: ASH's console echo and ASH's logger.

    *logger* is the logger to write to, ASH's own when none is given. *write* replaces
    the stderr writer, for a caller that has its own (the express client has no console
    to echo through); it is given the text as it is.
    """

    def __init__(
        self,
        logger: logging.Logger | None = None,
        write: Callable[[str], None] | None = None,
    ) -> None:
        self._logger = logger
        self._write = write

    def _the_logger(self) -> logging.Logger:
        if self._logger is not None:
            return self._logger
        from automated_security_helper.utils.log import ASH_LOGGER

        return ASH_LOGGER

    def stderr(self, text: str) -> None:
        if self._write is not None:
            self._write(text)
            return
        from automated_security_helper.utils.console import echo

        echo(text, err=True)

    def log(self, level: int, text: str) -> None:
        self._the_logger().log(level, text)

    def log_file(self, level: int, text: str) -> None:
        """Hand one record to the logger's file handlers and to nothing else.

        The record is built and filtered as the logger would build and filter it, and
        each file handler takes it at its own level and through its own filters (the
        run-scope filter among them), so it reaches the log of this run and no other.
        The console handler is not asked, which is the point: the same notice is
        already on stderr in full.
        """
        logger = self._the_logger()
        if logger.disabled or not logger.isEnabledFor(level):
            return
        filename, lineno, function, stack = logger.findCaller(False)
        record = logger.makeRecord(
            logger.name, level, filename, lineno, text, (), None, function, None, stack
        )
        if not logger.filter(record):
            return
        for handler in list(logger.handlers):
            if (
                isinstance(handler, logging.FileHandler)
                and record.levelno >= handler.level
            ):
                handler.handle(record)


# ---------------------------------------------------------------------------
# What a notice says
# ---------------------------------------------------------------------------


def docs_url(docs: str) -> str:
    """The link of a row's docs section, from the register's page-and-anchor form.

    ``how-to/supported-configurations.md#host-cpu-below-polars-runtime`` is the section
    ``host-cpu-below-polars-runtime`` of the page
    ``<docs site>/how-to/supported-configurations/``. The register accepts that one page
    for every row, so the page is written out here, where the docs-links check reads it
    and reports it when the page moves, and the row supplies the anchor.
    """
    from automated_security_helper.core.constants import ASH_DOCS_URL

    anchor = docs.partition("#")[2]
    url = f"{ASH_DOCS_URL}/how-to/supported-configurations/"
    return f"{url}#{anchor}" if anchor else url


def installed_version(name: str) -> str | None:
    """The version of the installed distribution *name*, or None when it has none."""
    from importlib import metadata

    try:
        return metadata.version(name)
    except Exception:
        return None


def _what_ash_does(row: Any) -> str:
    """The last line of a notice: what ASH does in this configuration."""
    behavior = row.behavior.value
    if behavior == "refuses":
        return "ASH stops here."
    if behavior == "skips-scanner":
        return f"{row.scope} is skipped."
    if behavior == "scanner-missing":
        return f"{row.scope} is not run."
    if behavior == "scanner-error":
        return f"{row.scope} reports an error."
    return "The scan continues."


def render_cli(evaluation: Evaluation, found: str | None = None) -> str:
    """A notice as the CLI prints it, one line per sentence, ASCII.

    The first line gives the level and the reason. ``Found:`` follows when the row
    recorded what it found. The upgrade paths come in two groups, each left out when
    it holds none: the ones that change this machine, each with the commands its
    builder spells, and the ones elsewhere. A row with no offered path says so in place
    of both groups. ``Details:`` is the row's docs section, and the last line says what
    ASH does.
    """
    row = evaluation.row
    lines = [f"ASH: {row.level.value} configuration: {row.message}"]
    if found:
        lines.append(f"  Found: {found}")
    here = [path for path in evaluation.paths if path.kind.here]
    elsewhere = [path for path in evaluation.paths if not path.kind.here]
    if not here and not elsewhere:
        lines.append(f"  {_NO_PATH}")
    if here:
        lines.append(f"  {_THIS_MACHINE}")
        for path in here:
            lines.append(f"    - {path.summary}")
            lines.extend(
                f"        {command}"
                for command in command_lines(path, evaluation.facts)
            )
    if elsewhere:
        lines.append(f"  {_ELSEWHERE}")
        for path in elsewhere:
            lines.append(f"    - {path.summary}")
            lines.extend(
                f"        {command}"
                for command in command_lines(path, evaluation.facts)
            )
    lines.append(f"  Details: {docs_url(row.docs)}")
    lines.append(f"  {_what_ash_does(row)}")
    return "\n".join(lines)


def render_log_line(evaluation: Evaluation) -> str:
    """A notice as one log line: level, reason, the paths' summaries and the link.

    It holds no command and no ``Found`` text, so it can go in a log file that is
    shared.
    """
    row = evaluation.row
    if evaluation.paths:
        summaries = "; ".join(path.summary.rstrip(".") for path in evaluation.paths)
        paths = f"Upgrade paths: {summaries}."
    else:
        paths = _NO_PATH
    return (
        f"{row.level.value} configuration: {row.message} {paths} "
        f"Details: {docs_url(row.docs)}"
    )


def render_polyfill_line(evaluations: Iterable[Evaluation]) -> str:
    """The one INFO line that names every polyfill in use, with each row's link."""
    items = list(evaluations)
    cells = "; ".join(
        item.polyfill.cell if item.polyfill is not None else item.row.cell
        for item in items
    )
    links = " ".join(docs_url(item.row.docs) for item in items)
    return f"ASH: running with polyfills: {cells}. Details: {links}"


# ---------------------------------------------------------------------------
# The commands an upgrade path prints
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CliDeclarations:
    """What a notice's commands read from the CLI, as the CLI gives it.

    *root* builds a fresh click root of the Typer app, so a builder reads it without
    changing the shared one. *scan_function* and *image_build_function* are the
    functions that the ``fs`` subject of the ``scan`` group and the container build
    command run: a builder finds a command by its function, so a renamed command is
    still found. *container_group_name* is the name the app gives the group of
    container commands, which the app builds only when it is asked for. The ``scan``
    group is built with the app, so a builder finds it by the command it holds, and
    the declarations name no group for it.
    """

    root: Callable[[], Any]
    scan_function: Any
    image_build_function: Any
    container_group_name: str | None


_CLI_DECLARATIONS: Callable[[], CliDeclarations] | None = None


def register_cli_declarations(
    provider: Callable[[], CliDeclarations] | None,
) -> None:
    """Take the CLI's declarations from *provider*, or take none with None.

    This module is in the engine layer, which does not import the CLI, so the CLI
    gives it *provider* when ``cli.main`` is imported, in
    ``cli/support_notice_commands.py``. *provider* is called each time a command is
    built, so it reads the app as it is then; until a command is built it imports
    nothing.
    """
    global _CLI_DECLARATIONS
    _CLI_DECLARATIONS = provider


def _cli() -> CliDeclarations:
    """The CLI's declarations now. Raises when the CLI has given none, which every
    builder takes as a command it cannot build."""
    if _CLI_DECLARATIONS is None:
        raise LookupError("the CLI has not handed over its declarations")
    return _CLI_DECLARATIONS()


def _cli_root() -> Any:
    """A fresh click root of the real Typer app. The builders read it, and a test
    replaces this to plant a renamed option or command."""
    return _cli().root()


def _program_name(root: Any) -> str:
    return getattr(root, "name", None) or "ash"


def _callback_of(command: Any) -> Any:
    callback = getattr(command, "callback", None)
    return getattr(callback, "__wrapped__", callback)


def _visible_command_for(
    commands: dict[str, Any], function: Any
) -> tuple[str, Any] | None:
    """The shown command in *commands* that runs *function*, with its name.

    Read from what is built already (``dict.items``), so a lazy command nobody asked
    for is not imported to answer. A hidden command is a deprecated spelling, never the
    one a notice should name.
    """
    for name, command in dict.items(commands):
        if getattr(command, "hidden", False) or hasattr(command, "commands"):
            continue
        if _callback_of(command) is function:
            return name, command
    return None


def _visible_grouped_command_for(
    commands: dict[str, Any], function: Any
) -> tuple[str, str, Any] | None:
    """The shown command in a shown group of *commands* that runs *function*, as the
    group's name, the command's name and the command.

    Read from what is built already (``dict.items``) at both levels, so a lazy group
    nobody asked for is not imported to answer. A hidden group or command is a
    deprecated spelling, never the one a notice should name.
    """
    for group_name, group in dict.items(commands):
        if getattr(group, "hidden", False) or not hasattr(group, "commands"):
            continue
        found = _visible_command_for(group.commands, function)
        if found is not None:
            return group_name, found[0], found[1]
    return None


def _option_spelling(
    command: Any, parameter: str, value: str
) -> tuple[str, str] | None:
    """The long spelling the command gives *parameter*, with *value*, or None.

    None when the command has no such parameter, or when the parameter takes a closed
    set of values and *value* is not one of them: a notice never prints a line the CLI
    would refuse. A closed set is read from the parameter's type by its shape (a
    ``choices`` list), because Typer carries its own copy of click's types, and the
    installed click's ``Choice`` is not an instance of them.
    """
    for option in getattr(command, "params", ()):
        if getattr(option, "name", None) != parameter:
            continue
        spellings = [name for name in option.opts if name.startswith("--")] or list(
            option.opts
        )
        if not spellings:
            return None
        kind = option.type
        choices = getattr(kind, "choices", None)
        if choices is not None:
            names = [str(choice) for choice in choices]
            if getattr(kind, "case_sensitive", True):
                accepted = value in names
            else:
                accepted = value.lower() in [name.lower() for name in names]
            if not accepted:
                return None
        return spellings[0], value
    return None


def _command_line(root: Any, path: list[str], options: list[tuple[str, str]]) -> str:
    """The program, the command path and each option with its value, as one line."""
    tokens = [_program_name(root), *path]
    for spelling, value in options:
        tokens.extend([spelling, value])
    return " ".join(shlex.quote(token) for token in tokens)


def _scan_line(*wanted: tuple[str, str]) -> tuple[str, ...]:
    """The group and the command that run the scan (``ash scan fs``), with each wanted
    ``(parameter, value)`` as its option."""
    scan_function = _cli().scan_function
    root = _cli_root()
    found = _visible_grouped_command_for(root.commands, scan_function)
    if found is None:
        return ()
    group_name, name, command = found
    options: list[tuple[str, str]] = []
    for parameter, value in wanted:
        spelled = _option_spelling(command, parameter, value)
        if spelled is None:
            return ()
        options.append(spelled)
    return (_command_line(root, [group_name, name], options),)


def _container_build_line() -> tuple[str, ...]:
    """``ash container build``, named by the group and the command the app declares."""
    declarations = _cli()
    group_name = declarations.container_group_name
    if group_name is None:
        return ()
    root = _cli_root()
    group = root.commands.get(group_name)
    if group is None or not hasattr(group, "commands"):
        return ()
    found = _visible_command_for(group.commands, declarations.image_build_function)
    if found is None:
        return ()
    return (_command_line(root, [group_name, found[0]], []),)


def _compat_runtime_line(_facts: HostFacts) -> tuple[str, ...]:
    """ASH's own install hint with polars' compatibility-runtime extra, at the polars
    version ASH uses. Nothing when polars is not installed to read a version from."""
    version = installed_version("polars")
    if version is None:
        return ()
    from automated_security_helper.utils.ash_install import install_command

    return (install_command(f"polars[rtcompat]=={version}"),)


def _mode_line(mode: str) -> Callable[[HostFacts], tuple[str, ...]]:
    def build(_facts: HostFacts) -> tuple[str, ...]:
        from automated_security_helper.core.enums import RunMode

        return _scan_line(("mode", RunMode(mode).value))

    return build


def _local_sandboxed_line(_facts: HostFacts) -> tuple[str, ...]:
    from automated_security_helper.core.enums import RunMode, SandboxMode

    return _scan_line(
        ("mode", RunMode.local.value), ("sandbox", SandboxMode.auto.value)
    )


def _native_image_line(_facts: HostFacts) -> tuple[str, ...]:
    return _container_build_line()


#: The command builder of each upgrade path that names one, by the register's id.
#: ``tests/unit/core/test_support_notice_commands.py`` holds this to the register's
#: declarations and each command to the Typer app's parser.
COMMAND_BUILDERS: dict[str, Callable[[HostFacts], tuple[str, ...]]] = {
    "container-image": _mode_line("container"),
    "mode-local": _mode_line("local"),
    "mode-local-sandboxed": _local_sandboxed_line,
    "native-image": _native_image_line,
    "polars-compat-runtime": _compat_runtime_line,
}


def command_lines(path: UpgradePath, facts: HostFacts) -> tuple[str, ...]:
    """The commands *path* offers on *facts*, built now, or none.

    A path with no builder, a builder that cannot read what it needs and a builder that
    raises all give none: a notice is still worth printing without its command.
    """
    builder = COMMAND_BUILDERS.get(path.command_builder or "")
    if builder is None:
        return ()
    try:
        return tuple(builder(facts))
    except Exception:
        return ()


# ---------------------------------------------------------------------------
# The sink
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Entry:
    evaluation: Evaluation
    raised: str
    found: str | None


class SupportNoticeSink:
    """The notices of one run: each row once, with how it was shown.

    *shown* is the ids a caller knows were shown already. A row in it is not printed
    here but is still recorded for the results and still counts for the end-of-run line.
    One lock covers the sink, because scanners raise rows from worker threads.

    A sink made with a *parent* is a scope of the parent's run (:meth:`scope`). It
    records the rows raised in the scope, so its :meth:`records` are those and no
    others, and it leaves printing and the shown ids to the run's own sink: a row
    prints once in the run however many scopes raise it, and an unsupported row
    raised in a scope counts for the end-of-run line of the run. It writes through the
    emitter of its parent and takes the parent's lock.
    """

    def __init__(
        self,
        shown: Iterable[str] = (),
        emitter: Emitter | None = None,
        *,
        parent: SupportNoticeSink | None = None,
    ) -> None:
        self._parent = parent
        self._lock = parent._lock if parent is not None else threading.RLock()
        self._shown: set[str] = set(shown)
        self._seen: set[str] = set()
        self._entries: list[_Entry] = []
        self._unsupported = False
        self._refusals_said: set[str] = set()
        if emitter is not None:
            self._emitter: Emitter = emitter
        elif parent is not None:
            self._emitter = parent._emitter
        else:
            self._emitter = LogEmitter()

    def _run_sink(self) -> SupportNoticeSink:
        """The sink of the run: this one, or the first ancestor that has no parent."""
        sink = self
        while sink._parent is not None:
            sink = sink._parent
        return sink

    @property
    def shown(self) -> frozenset[str]:
        """The row ids shown in the run: the ones given, and the ones printed."""
        run = self._run_sink()
        with run._lock:
            return frozenset(run._shown)

    @property
    def unsupported_raised(self) -> bool:
        """True once an unsupported row was raised, shown here or before."""
        with self._lock:
            return self._unsupported

    def mark_shown(self, ids: Iterable[str]) -> None:
        run = self._run_sink()
        with run._lock:
            run._shown.update(ids)

    def scope(self) -> SupportNoticeSink:
        """A scope of this run for one engine to record into.

        It starts with the rows this sink raised at the start of the run, which every
        engine of the run reports, and none of the rows raised where a decision was
        made, which belong to the engines that reached the decision.
        """
        scope = SupportNoticeSink(parent=self)
        with self._lock:
            for entry in self._entries:
                if entry.raised == "start":
                    scope._seen.add(entry.evaluation.row.id)
                    scope._entries.append(entry)
                    if entry.evaluation.row.level.value == "unsupported":
                        scope._unsupported = True
        return scope

    def _first_to_show(self, row_id: str) -> bool:
        """Take the right to print *row_id*: True for the first taker in the run."""
        run = self._run_sink()
        with run._lock:
            if row_id in run._shown:
                return False
            run._shown.add(row_id)
            return True

    def _note_unsupported(self) -> None:
        """Say that an unsupported row was raised, here and in every sink above."""
        with self._lock:
            sink: SupportNoticeSink | None = self
            while sink is not None:
                sink._unsupported = True
                sink = sink._parent

    def raise_notices(
        self,
        evaluations: Iterable[Evaluation],
        *,
        raised: str,
        found: Mapping[str, str] | None = None,
    ) -> tuple[Evaluation, ...]:
        """Raise *evaluations*, and return the ones printed by this call.

        *raised* is ``start`` or ``decision``, and is kept with the record. *found* has
        the text a row found, by row id. A row raised before is neither printed nor
        recorded again, whatever moment it came at the second time. In a scope, "before"
        is in the scope for the record and in the run for the printing.
        """
        found = found or {}
        printed: list[Evaluation] = []
        polyfilled: list[Evaluation] = []
        with self._lock:
            for evaluation in evaluations:
                row = evaluation.row
                if row.notify.value == "matrix":
                    continue
                if row.id not in self._seen:
                    self._seen.add(row.id)
                    self._entries.append(_Entry(evaluation, raised, found.get(row.id)))
                if row.level.value == "unsupported":
                    self._note_unsupported()
                if not self._first_to_show(row.id):
                    continue
                printed.append(evaluation)
                if row.level.value == "polyfilled":
                    polyfilled.append(evaluation)
                elif row.cli_on_stderr:
                    self._say(
                        self._emitter.stderr, render_cli(evaluation, found.get(row.id))
                    )
                    self._say(
                        self._emitter.log_file,
                        logging.WARNING,
                        render_log_line(evaluation),
                    )
                else:
                    self._say(
                        self._emitter.log, logging.WARNING, render_log_line(evaluation)
                    )
            if polyfilled:
                self._say(
                    self._emitter.log, logging.INFO, render_polyfill_line(polyfilled)
                )
        return tuple(printed)

    @staticmethod
    def _say(write: Callable[..., None], *arguments: Any) -> None:
        """One write, which never stops the run: a notice is not worth a failed scan."""
        try:
            write(*arguments)
        except Exception:
            pass

    def records(self) -> list[SupportNotice]:
        """The notices for the results, as the model holds them.

        The rows raised at the start come first, in the order raised. The rows raised
        where a decision was made follow, by row id: the workers that reach a decision
        finish in whatever order the scheduler gives them, so the order raised would
        write two identical runs differently.

        A row that says ``results=False`` is left out. Each notice and each upgrade
        path carries the address of its documentation section (``docs_url``), built
        with the link the CLI prints. The model refuses a record whose text names a
        path on this machine, and one refused notice never costs the others: a refused
        ``found`` text is dropped and the rest of the notice is kept, and a notice the
        model refuses for any other reason is left out. Each is said once in a WARNING
        that names the row, never the text, which can be the path.
        """
        with self._lock:
            entries = [entry for entry in self._entries if entry.evaluation.row.results]
        started = [entry for entry in entries if entry.raised == "start"]
        decided = sorted(
            (entry for entry in entries if entry.raised != "start"),
            key=lambda entry: entry.evaluation.row.id,
        )
        notices = []
        for entry in [*started, *decided]:
            notice = self._record_or_none(entry)
            if notice is not None:
                notices.append(notice)
        return notices

    def _record_or_none(self, entry: _Entry) -> SupportNotice | None:
        """The record of one entry, with its found text if the model takes it, without
        it if only the text is refused, and None if the model refuses the notice."""
        try:
            return _record_of(entry)
        except Exception as refusal:
            refused = type(refusal).__name__
        row_id = entry.evaluation.row.id
        if entry.found is not None:
            try:
                notice = _record_of(replace(entry, found=None))
            except Exception:
                pass
            else:
                self._say_refusal_once(
                    row_id,
                    f"Support notice {row_id} is recorded in the results without its "
                    f"Found text: the results model refused the text ({refused}).",
                )
                return notice
        self._say_refusal_once(
            row_id,
            f"Support notice {row_id} is left out of the results: the results model "
            f"refused it ({refused}).",
        )
        return None

    def _say_refusal_once(self, row_id: str, text: str) -> None:
        """Log *text* as a WARNING the first time this sink says it for *row_id*, since
        the engine asks for the records more than once in a run."""
        with self._lock:
            if row_id in self._refusals_said:
                return
            self._refusals_said.add(row_id)
        self._say(self._emitter.log, logging.WARNING, text)


def _record_of(entry: _Entry) -> SupportNotice:
    """The record of *entry* as the results model holds it, or the model's refusal."""
    from automated_security_helper.models.asharp_model import (
        SupportFactNameText,
        SupportLevelText,
        SupportNotice,
        SupportRaisedText,
        UpgradePathNotice,
    )

    row = entry.evaluation.row
    # The model types these as closed lists of words. The register's own enums and
    # fact names hold the same words (a test holds the two equal), and the model checks
    # each one again when it builds the record.
    return SupportNotice(
        id=row.id,
        scope=row.scope,
        dimension=row.dimension,
        level=cast(SupportLevelText, row.level.value),
        behavior=row.behavior.value,
        message=row.message,
        polyfill=row.polyfill,
        found=entry.found,
        facts=cast(dict[SupportFactNameText, str], dict(entry.evaluation.matched)),
        raised=cast(SupportRaisedText, entry.raised),
        docs=row.docs,
        docs_url=docs_url(row.docs),
        paths=[
            UpgradePathNotice(
                id=path.id,
                group="this-machine" if path.kind.here else "elsewhere",
                kind=path.kind.value,
                summary=path.summary,
                docs=path.docs,
                docs_url=docs_url(path.docs),
            )
            for path in entry.evaluation.paths
        ],
    )


# ---------------------------------------------------------------------------
# The run's sink
# ---------------------------------------------------------------------------

_SINK: contextvars.ContextVar[SupportNoticeSink | None] = contextvars.ContextVar(
    "ash_support_notice_sink", default=None
)


def current_sink() -> SupportNoticeSink | None:
    """The sink of the run this code runs in, or None outside every run.

    A thread that was not given a copy of the run's context has none, so a worker pool
    runs its tasks in ``contextvars.copy_context()``, as the scan's own pools do.
    """
    return _SINK.get()


@contextlib.contextmanager
def run_support_notices(
    shown: Iterable[str] = (), emitter: Emitter | None = None
) -> Iterator[SupportNoticeSink]:
    """Bind a sink to the run that is about to start, and take it off when it ends.

    A run inside another run's context (the MCP server hosts several, and a library
    caller may nest one) joins the sink already bound: one run prints each row once.
    What each engine of the run records is a separate matter, settled by
    :func:`engine_run_scope`.
    """
    existing = _SINK.get()
    if existing is not None:
        existing.mark_shown(shown)
        yield existing
        return
    sink = SupportNoticeSink(shown=shown, emitter=emitter)
    token = _SINK.set(sink)
    try:
        yield sink
    finally:
        _SINK.reset(token)


@contextlib.contextmanager
def engine_run_scope() -> Iterator[SupportNoticeSink]:
    """Bind the sink one engine run records into, and take it off when the run ends.

    Inside a run (:func:`run_support_notices`) the engine records into a scope of the
    run's sink: the rows raised at the start of the run, and the rows raised while
    this engine runs. The other engines of the process share the run's sink, and each
    gets a scope of its own, so the results of one project of a workspace do not hold
    a row that only another project reached, nor the text it found there. Printing is
    still the run's: a row prints once however many scopes raise it.

    With no run sink bound (a library caller that started the scan without the CLI's
    run), the scope is a sink of its own that prints as a run does, so a scan records
    the rows it raised and prints each once, however it was started.

    Threads of the engine read the scope the way they read the run's sink: through a
    copy of the context they were started from, as the scan's own pools take it.
    """
    run = _SINK.get()
    sink = run.scope() if run is not None else SupportNoticeSink()
    token = _SINK.set(sink)
    try:
        yield sink
    finally:
        _SINK.reset(token)


# ---------------------------------------------------------------------------
# Raising rows
# ---------------------------------------------------------------------------


def _the_sink(sink: SupportNoticeSink | None) -> SupportNoticeSink:
    """*sink*, else the run's, else a sink of its own that prints as a run does."""
    if sink is not None:
        return sink
    bound = current_sink()
    return bound if bound is not None else SupportNoticeSink()


def start_facts(
    reading: HostReading,
    *,
    run_mode: str = "local",
    sandbox_mode: str = "off",
    express_requested: str = "no",
) -> HostFacts:
    """The facts the start rows match on: the host's reading and the run's own choices."""
    from automated_security_helper.base.support_register import HostFacts, settle
    from automated_security_helper.utils.host_facts import fact_tokens

    return settle(
        HostFacts(
            **fact_tokens(reading),
            os_release=reading.os_release,
            run_mode=run_mode,
            sandbox_mode=sandbox_mode,
            express_requested=express_requested,
        )
    )


def run_facts(
    run_mode: str,
    *,
    sandbox_mode: str = "off",
    express_requested: str = "no",
) -> HostFacts:
    """The facts a row matches on where a site other than the start check raises it:
    this host as the reader answers, with the run's own choices on it.

    The reader answers ``unknown`` for what it cannot read and does not raise, but a
    notice is not worth losing to a reader that does. The facts are then the
    register's reference host, a supported one, with the same choices on it, so a row
    about the run's own choices (the container sandbox, the express flag) still
    matches and a row about the host never does.
    """
    from automated_security_helper.base import support_register

    try:
        from automated_security_helper.utils import host_facts

        return start_facts(
            host_facts.read_host_facts(),
            run_mode=run_mode,
            sandbox_mode=sandbox_mode,
            express_requested=express_requested,
        )
    except Exception:
        return support_register.settle(
            replace(
                support_register.REFERENCE_FACTS,
                run_mode=run_mode,
                sandbox_mode=sandbox_mode,
                express_requested=express_requested,
            )
        )


def _flag_phrase(flags: tuple[str, ...]) -> str:
    if len(flags) == 1:
        return f"{flags[0]} is missing"
    return f"{', '.join(flags[:-1])} and {flags[-1]} are missing"


def found_for(evaluation: Evaluation, reading: HostReading) -> str | None:
    """What a row found on this host, for the rows that can say, or None.

    The processor row names the instructions the host lacks and the runtime polars
    loaded. The Python row names the interpreter's version and the range ASH declares.
    The rest have nothing to add to their reason.
    """
    row_id = evaluation.row.id
    if row_id == _CPU_ROW:
        flags = tuple(reading.cpu_missing_flags)
        if not flags:
            return None
        distribution = (
            f"polars-{reading.polars_runtime}"
            if reading.polars_runtime in ("runtime-32", "runtime-64")
            else None
        )
        version = installed_version(distribution) if distribution else None
        which = f" ({distribution} {version})" if distribution and version else ""
        return f"{_flag_phrase(flags)}{which}."
    if row_id == _PYTHON_ROW:
        version, requires = reading.python_version, reading.requires_python
        if version == "unknown":
            return None
        if requires == "unknown":
            return f"Python {version}."
        return f"Python {version}; ASH declares {requires}."
    return None


def check_start(
    run_mode: str,
    *,
    sandbox_mode: str = "off",
    reading: HostReading | None = None,
    register: Register | None = None,
    sink: SupportNoticeSink | None = None,
) -> tuple[Evaluation, ...]:
    """Raise the start rows this host matches, and return the ones printed.

    The check reads the host once (no process, no network, no polars import) and runs
    before any mode does, so a polars crash on import comes after the text. It never
    stops a scan: a reader or a register that raises raises no notice. A row that
    refuses is left to the code that refuses, which words the refusal from the row.
    """
    try:
        from automated_security_helper.base import support_register

        if reading is None:
            from automated_security_helper.utils import host_facts

            reading = host_facts.read_host_facts()
        facts = start_facts(reading, run_mode=run_mode, sandbox_mode=sandbox_mode)
        rows = register if register is not None else support_register.REGISTER
        evaluations = [
            item
            for item in rows.evaluate(
                facts, "ash", notify=support_register.Notify.START
            )
            if item.row.behavior is not support_register.Behavior.REFUSES
        ]
        if not evaluations:
            return ()
        found = {
            item.row.id: text
            for item in evaluations
            if (text := found_for(item, reading)) is not None
        }
        return _the_sink(sink).raise_notices(evaluations, raised="start", found=found)
    except Exception:
        return ()


def raise_row(
    row_id: str,
    facts: HostFacts,
    *,
    found: str | None = None,
    raised: str = "decision",
    sink: SupportNoticeSink | None = None,
    register: Register | None = None,
) -> bool:
    """Raise one row where a decision is made, and say whether this call printed it.

    False when the facts do not match the row, when the row was shown before, and when
    the register cannot answer. With no run sink bound the notice still prints, once.
    """
    try:
        from automated_security_helper.base import support_register

        rows = register if register is not None else support_register.REGISTER
        row = rows.row(row_id)
        matched = [
            item for item in rows.evaluate(facts, row.scope) if item.row.id == row_id
        ]
        if not matched:
            return False
        printed = _the_sink(sink).raise_notices(
            matched, raised=raised, found={row_id: found} if found else None
        )
        return bool(printed)
    except Exception:
        return False


def _evaluation_of(row_id: str, facts: HostFacts) -> Evaluation | None:
    from automated_security_helper.base import support_register

    for item in support_register.REGISTER.evaluate(
        facts, "ash", notify=support_register.Notify.START
    ):
        if item.row.id == row_id:
            return item
    return None


def express_unavailable_text() -> str | None:
    """Row ``host.express.unavailable`` as the CLI prints it, or None when it cannot.

    For the express client on a host without express, when express was asked for by
    name: the cold run that follows then prints no second copy of it.
    """
    try:
        facts = replace(
            run_facts("local", express_requested="yes"), express_available="no"
        )
        evaluation = _evaluation_of(_EXPRESS_ROW, facts)
        return render_cli(evaluation) if evaluation is not None else None
    except Exception:
        return None


def nix_on_windows_text(found: str | None = None) -> str | None:
    """The refusal of Nix mode on Windows as the CLI prints it, from row
    ``host.mode.nix-on-windows``, or None on any other host.

    Called where ``nix`` is not found: the host is then asked whether it is Windows, and
    only on Windows is the text the row's. Anywhere else the refusal keeps its own text.
    *found* is the ``Found:`` line, given by the caller that owns the sentence (the
    Nix module, whose own refusal starts with the same one). It is the fact that
    ``nix`` is not on PATH and nothing more: the install hint the refusal gives
    elsewhere sends a Windows user to a tool that cannot work on that machine.
    """
    try:
        facts = run_facts("nix")
        evaluation = _evaluation_of(_NIX_ON_WINDOWS_ROW, facts)
        if evaluation is None:
            return None
        return render_cli(evaluation, found=found)
    except Exception:
        return None
