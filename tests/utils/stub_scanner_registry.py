"""Stub scanner classes, and the seams a selection test reads a run's selection through.

Why this exists
---------------
The selection tests ask which scanners a run would start. The engine reads its
scanner classes from the plugin manager's registry, so for one test the registry's
scanner list (``plugin_modules`` for the scanner kind) is replaced by stub classes
that declare a name and have nothing to run. Converters and reporters stay the
registry's own. The scan itself, ``ASHScanOrchestrator.execute_scan``, is replaced
by a recorder, so no phase, scanner or report runs. Everything before it is the
product's own code: the options, the selection layers and their fold, the config
resolution, the engine's construction and its selection refusals.

The registry read is patched on the manager's class, never on its instance: undoing
an instance patch leaves a bound method behind, and
tests/unit/core/phases/test_reporter_checks_only_for_reporters_that_run.py refuses
to run after one.

A stub declares its name the way a scanner's config class does, which
``base.plugin_config.declared_plugin_name`` reads
(``model_fields["config"].annotation.model_fields["name"].default``), as
``_NamedScanner`` in
tests/unit/core/test_execution_engine_selection_defers_to_the_scan_phase.py does.

The selected set is read from the engine after its construction:
``universe if not _init_enabled_scanners else universe & allowlist``, minus
``_init_excluded_scanners``, with names compared stripped and lower-cased.

A probe can also hold one stub that declares no name
(``stub_scanner_declaring_no_name``): its config class's ``name`` default is empty,
so ``declared_plugin_name`` reads none and the engine has no selectable name for
it. The selection read leaves such a class out of the universe it checks, and
``SelectionProbe.classes_declaring_no_name`` shows the engine still holds it.

Every product module is imported inside a function, so importing this module needs
nothing a release has not shipped.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set

#: The scanners a stub registry holds unless a test names others.
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: A name no stub declares.
UNREGISTERED = "stub-delta"

#: The environment variables that feed a scan's selection or its config, cleared
#: for every test that drives the command line.
SELECTION_VARIABLES = (
    "ASH_CONFIG",
    "ASH_SOURCE_DIR",
    "ASH_OUTPUT_DIR",
    "ASH_WORKSPACE",
    "ASH_MODE",
    "ASH_IN_CONTAINER",
    "ASH_SCANNERS",
    "ASH_ONLY_SCANNERS",
    "ASH_ADD_SCANNERS",
    "ASH_EXCLUDE_SCANNERS",
    "ASH_EXCLUDED_SCANNERS",
)

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def key(name: str) -> str:
    """A scanner name as the selection compares it."""
    return str(name).strip().lower()


def keys(names: Iterable[str]) -> Set[str]:
    return {key(name) for name in names if key(name)}


def words(text: str) -> str:
    """Console output as plain words: no color codes, whitespace collapsed.

    Rich wraps a long line at the console width, so a phrase is matched against
    the words, never against the raw lines.
    """
    return " ".join(_ANSI.sub("", text or "").split())


def values(argv: Sequence[str], flag: str) -> List[str]:
    """Every value *argv* gives *flag*, in order (``--flag value`` pairs)."""
    return [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == flag]


def stub_scanner(name: str) -> type:
    """A scanner class that declares *name* and has nothing to run."""
    title = "".join(part.title() for part in re.split(r"[^A-Za-z0-9]+", name))
    config = type(
        f"_{title}StubConfig",
        (),
        {
            "model_fields": {"name": SimpleNamespace(default=name)},
            "__module__": __name__,
        },
    )
    return type(
        f"_{title}StubScanner",
        (),
        {
            "model_fields": {"config": SimpleNamespace(annotation=config)},
            "stub_name": name,
            "__module__": __name__,
        },
    )


def stub_scanner_declaring_no_name() -> type:
    """A scanner class whose config class declares no name, and nothing to run.

    ``declared_plugin_name`` reads a ``name`` default that is not a non-empty
    string as no name, so the engine has no selectable name for this class: no
    allowlist can name it, and a fold leaves it out of the universe it judges.
    """
    config = type(
        "_NamelessStubConfig",
        (),
        {"model_fields": {"name": SimpleNamespace(default="")}, "__module__": __name__},
    )
    return type(
        "_NamelessStubScanner",
        (),
        {
            "model_fields": {"config": SimpleNamespace(annotation=config)},
            "stub_name": "",
            "stub_declares_no_name": True,
            "__module__": __name__,
        },
    )


def install_stub_scanners(
    monkeypatch: Any, names: Sequence[str], nameless: bool = False
) -> List[type]:
    """Make the registry's scanner kind *names*' stubs for one test.

    With *nameless*, one more stub that declares no name is added after them.
    The stubs are returned whatever filter the caller passes: the scan's module
    filter admits the plugin namespace and the modules a run names, and a stub
    lives in neither. Every other kind is the registry's own answer, filter and all.
    """
    from automated_security_helper.plugins import ash_plugin_manager

    manager_class = type(ash_plugin_manager)
    if "plugin_modules" in vars(ash_plugin_manager):
        raise AssertionError(
            "an earlier test patched plugin_modules on the plugin manager "
            "instance; patch type(ash_plugin_manager) instead"
        )
    resolve = manager_class.plugin_modules
    classes = [stub_scanner(name) for name in names]
    if nameless:
        classes.append(stub_scanner_declaring_no_name())

    def with_stub_scanners(self, plugin_type, filter_callback=lambda x: True, *a, **k):
        if str(getattr(plugin_type, "value", plugin_type)) == "scanner":
            return list(classes)
        return resolve(self, plugin_type, filter_callback, *a, **k)

    monkeypatch.setattr(manager_class, "plugin_modules", with_stub_scanners)
    return classes


def effective_selection(
    universe: Iterable[str],
    allowlist: Iterable[str],
    excluded: Iterable[str] = (),
) -> Set[str]:
    """What an engine holding *allowlist* and *excluded* starts from *universe*.

    An empty allowlist narrows nothing: the engine's own contract.
    """
    names = keys(universe)
    allowed = keys(allowlist)
    chosen = names if not allowed else names & allowed
    return chosen - keys(excluded)


def selection_of(engine: Any, names: Sequence[str]) -> Set[str]:
    """The scanners *engine* would start, read after its construction.

    Refuses to answer when the engine does not hold exactly the stub universe
    *names*: a harness that lost a stub on the way would read as a selection. A
    stub that declares no name is not in that universe and is not counted.
    """
    universe = {
        key(getattr(cls, "stub_name", ""))
        for cls in (getattr(engine, "plugins", {}) or {}).get("scanner", [])
        if not getattr(cls, "stub_declares_no_name", False)
    }
    if universe != keys(names):
        raise AssertionError(
            f"the engine holds the scanners {sorted(universe)}, not the stub "
            f"universe {sorted(keys(names))}"
        )
    return effective_selection(
        universe,
        list(getattr(engine, "_init_enabled_scanners", None) or []),
        list(getattr(engine, "_init_excluded_scanners", None) or []),
    )


def exclusion_field() -> str:
    """ScanOptions' name for the excluded scanners."""
    from automated_security_helper.interactions.run_ash_scan import ScanOptions

    fields = getattr(ScanOptions, "model_fields", {})
    return "exclude_scanners" if "exclude_scanners" in fields else "excluded_scanners"


def refusal_text(exited: Optional[BaseException]) -> str:
    """The message a refused run showed, or its exit code when it kept none."""
    if exited is None:
        return ""
    return str(getattr(exited, "message", "") or exited)


def describe(exited: Optional[BaseException]) -> str:
    if exited is None:
        return "the call returned"
    return f"exit {getattr(exited, 'code', None)}: {refusal_text(exited)}"


class RecordingLogger:
    """Only the members the selection code calls; a Mock would fabricate more."""

    def __init__(self) -> None:
        self.records: Dict[str, List[str]] = {
            level: []
            for level in (
                "verbose",
                "debug",
                "info",
                "warning",
                "error",
                "exception",
                "critical",
            )
        }

    def _record(self, level: str, message: Any) -> None:
        self.records[level].append(str(message))

    def verbose(self, message, *args, **kwargs):
        self._record("verbose", message)

    def debug(self, message, *args, **kwargs):
        self._record("debug", message)

    def info(self, message, *args, **kwargs):
        self._record("info", message)

    def warning(self, message, *args, **kwargs):
        self._record("warning", message)

    def error(self, message, *args, **kwargs):
        self._record("error", message)

    def exception(self, message, *args, **kwargs):
        self._record("exception", message)

    def critical(self, message, *args, **kwargs):
        self._record("critical", message)


class _ListHandler(logging.Handler):
    """Keeps the text of every record at WARNING or above."""

    def __init__(self, sink: List[str]) -> None:
        super().__init__(level=logging.WARNING)
        self._sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        self._sink.append(record.getMessage())


class SelectionProbe:
    """One test's stub registry, scan recorder and warning capture.

    Use as a context manager: the warning handler is attached to the ``ash``
    logger on entry and removed on exit; the registry and the recorder are
    monkeypatched and go with the test. With *nameless* the registry also holds
    one stub that declares no name.
    """

    def __init__(
        self,
        monkeypatch: Any,
        tmp_path: Path,
        names: Sequence[str] = UNIVERSE,
        *,
        nameless: bool = False,
    ) -> None:
        from automated_security_helper.core.orchestrator import ASHScanOrchestrator
        from automated_security_helper.models.asharp_model import (
            AshAggregatedResults,
        )

        self.names = tuple(names)
        self.tmp_path = tmp_path
        self.source = tmp_path / "src"
        self.source.mkdir(exist_ok=True)
        self.output = tmp_path / "out"
        cwd = tmp_path / "cwd"
        cwd.mkdir(exist_ok=True)
        monkeypatch.chdir(cwd)
        for name in SELECTION_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        install_stub_scanners(monkeypatch, self.names, nameless=nameless)

        self.scans: List[Any] = []
        scans = self.scans

        def recorded_scan(orchestrator, phases=None, *args, **kwargs):
            scans.append(orchestrator)
            return AshAggregatedResults()

        monkeypatch.setattr(ASHScanOrchestrator, "execute_scan", recorded_scan)
        self.logger = RecordingLogger()
        self.ash_records: List[str] = []
        self._handler = _ListHandler(self.ash_records)
        self._level: Optional[int] = None

    def __enter__(self):
        from automated_security_helper.utils.log import ASH_LOGGER

        self._level = ASH_LOGGER.level
        if ASH_LOGGER.getEffectiveLevel() > logging.WARNING:
            ASH_LOGGER.setLevel(logging.WARNING)
        ASH_LOGGER.addHandler(self._handler)
        return self

    def __exit__(self, *exc_info: object) -> None:
        from automated_security_helper.utils.log import ASH_LOGGER

        ASH_LOGGER.removeHandler(self._handler)
        if self._level is not None:
            ASH_LOGGER.setLevel(self._level)

    # -- inputs ------------------------------------------------------------------

    def config(self, body: str) -> str:
        """An operator config file outside the test's directory, by path.

        Beside it, as tests/unit/interactions/test_container_older_image_usage_error.py
        and tests/unit/workspace/test_policy_scanners.py place theirs: never in
        the scanned tree or the working directory, where a hand-off reads a
        config as the scanned repository's.
        """
        path = self.tmp_path.parent / f"{self.tmp_path.name}-operator" / "ash.yaml"
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"project_name: stub-selection\n{body}", encoding="utf-8")
        return str(path)

    def options(self, **options: Any) -> Any:
        """ScanOptions for the stub source; ``exclude=`` is the exclusion list."""
        from automated_security_helper.interactions.run_ash_scan import ScanOptions

        exclude = options.pop("exclude", None)
        if exclude is not None:
            options[exclusion_field()] = list(exclude)
        settings: Dict[str, Any] = {
            "quiet": True,
            "show_summary": False,
            "progress": False,
            "color": False,
        }
        settings.update(options)
        self.output.mkdir(exist_ok=True)
        return ScanOptions(source_dir=self.source, output_dir=self.output, **settings)

    # -- runs --------------------------------------------------------------------

    @staticmethod
    def _call(function: Callable[..., Any], *args: Any, **kwargs: Any):
        try:
            function(*args, **kwargs)
        except SystemExit as exited:
            return exited
        return None

    def _local_run(self, options: Dict[str, Any]):
        from automated_security_helper.interactions.run_ash_scan import (
            _run_local_mode,
        )

        return self._call(_run_local_mode, self.options(**options), self.logger)

    def _api_run(self, arguments: Dict[str, Any]):
        from automated_security_helper.core.enums import ExecutionStrategy
        from automated_security_helper.interactions.run_ash_scan import run_ash_scan

        settings: Dict[str, Any] = {
            "source_dir": str(self.source),
            "output_dir": str(self.output),
            "strategy": ExecutionStrategy.SEQUENTIAL,
            "progress": False,
            "fail_on_findings": False,
            "fail_on_incomplete_scanners": False,
            "show_summary": False,
            "quiet": True,
            "color": False,
        }
        settings.update(arguments)
        return self._call(run_ash_scan, **settings)

    def _last_engine(self) -> Any:
        if not self.scans:
            raise AssertionError("no scan was started, so no engine was built")
        return self.scans[-1].execution_engine

    def selected(self) -> Set[str]:
        """The selection of the last scan this probe recorded."""
        return selection_of(self._last_engine(), self.names)

    def allowlist(self) -> List[str]:
        """The allowlist the last recorded scan's engine was handed, as it holds it.

        Empty means no narrowing: every scanner the engine holds is selected.
        """
        return [key(name) for name in self._last_engine()._init_enabled_scanners or []]

    def excluded(self) -> List[str]:
        """The exclusions the last recorded scan's engine was handed."""
        return [key(name) for name in self._last_engine()._init_excluded_scanners or []]

    def classes_declaring_no_name(self) -> List[type]:
        """The stubs that declare no name in the last recorded scan's engine."""
        scanners = (self._last_engine().plugins or {}).get("scanner", [])
        return [cls for cls in scanners if getattr(cls, "stub_declares_no_name", False)]

    # Each run is judged by the scans it recorded itself, so a run after an earlier
    # one in the same test never reads as that run's selection or refusal.

    def _selection_after(
        self, scans_before: int, exited: Optional[BaseException]
    ) -> Set[str]:
        if len(self.scans) == scans_before:
            raise AssertionError(
                f"the run was refused before any scan started ({describe(exited)})"
            )
        return self.selected()

    def _refusal_after(
        self, scans_before: int, exited: Optional[BaseException]
    ) -> BaseException:
        if len(self.scans) > scans_before:
            started = sorted(self.selected())
            raise AssertionError(f"the run was not refused: it started {started}")
        if exited is None:
            raise AssertionError("the run neither started a scan nor was refused")
        return exited

    def local(self, **options: Any) -> Set[str]:
        """The scanners a local-mode run of *options* starts (``_run_local_mode``)."""
        scans_before = len(self.scans)
        return self._selection_after(scans_before, self._local_run(options))

    def local_refusal(self, **options: Any) -> BaseException:
        """The SystemExit a local-mode run of *options* is refused with."""
        scans_before = len(self.scans)
        return self._refusal_after(scans_before, self._local_run(options))

    def api(self, **arguments: Any) -> Set[str]:
        """The scanners ``run_ash_scan(**arguments)`` starts."""
        scans_before = len(self.scans)
        return self._selection_after(scans_before, self._api_run(arguments))

    def api_refusal(self, **arguments: Any) -> BaseException:
        """The SystemExit ``run_ash_scan(**arguments)`` is refused with."""
        scans_before = len(self.scans)
        return self._refusal_after(scans_before, self._api_run(arguments))

    # -- what the run said -------------------------------------------------------

    def warnings(self) -> List[str]:
        """The warnings the run logged, through its logger or the ``ash`` logger.

        Kept for a test that needs to show the run warned (or did not); the
        selection itself is read from the engine.
        """
        return [*self.logger.records["warning"], *self.ash_records]


def forwarded_to_the_engine(monkeypatch: Any) -> List[Dict[str, Any]]:
    """Replace the command line's ``run_ash_scan`` and record what it is handed."""
    from automated_security_helper.cli import scan as scan_module
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    calls: List[Dict[str, Any]] = []

    def recorded_run_ash_scan(**kwargs: Any):
        calls.append(kwargs)
        return AshAggregatedResults()

    monkeypatch.setattr(scan_module, "run_ash_scan", recorded_run_ash_scan)
    return calls


def clean_command_line(monkeypatch: Any, cwd: Path) -> None:
    """The environment a command-line test starts from: no selection variable set."""
    for name in SELECTION_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(cwd)


def invoke_scan(*args: str):
    """``ash scan <args>`` through typer's runner."""
    from typer.testing import CliRunner

    from automated_security_helper.cli.main import app

    return CliRunner().invoke(app, ["scan", *args])
