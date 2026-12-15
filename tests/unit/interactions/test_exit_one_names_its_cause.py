"""Every way a finished scan exits 1 is named; only a missing result is a crash.

``_compute_exit_code`` exits 1 for five reasons a scan can have after it finished:
incomplete scanners, no scanner having run at all, incomplete conversion, a rule that
could not be evaluated, and a stale content database. ``print_incompleteness_message``
had arms for three of them. The other two -- every scanner SKIPPED, and an unevaluated
rule -- fell through to "ERROR (1) Exiting due to exception during ASH scan", although
nothing had raised. Reproduced on the base with
``ash scan --exclude-scanners <every scanner>``: the scan completed, wrote its reports,
and ended with that line.

The crash wording stays for the one case it describes: exit 1 with no results.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
from rich.console import Console

import rich

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.interactions.run_ash_scan import (
    ScanIncompleteExit,
    print_incompleteness_message,
    run_ash_scan,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from tests.utils.dropped_plugin_modules import (
    record_of_a_submodule_of_an_operator_package,
    record_of_two_modules_shown_as_value,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def console(monkeypatch):
    console = Console(record=True, width=120, color_system=None)
    monkeypatch.setattr(rich, "_console", console)
    return console


def _text(console) -> str:
    return console.export_text()


def test_no_scanner_ran_has_its_own_message(console):
    print_incompleteness_message(
        [], [], no_scanner_ran=True, observed=[("bandit", "SKIPPED")]
    )
    out = _text(console)

    assert "no scanner ran" in out.lower(), out
    assert "bandit" in out
    assert "exception" not in out.lower(), out


def test_an_unevaluated_rule_has_its_own_message(console):
    print_incompleteness_message([], [], unevaluated_rules=["AwsSolutions-IAM5"])
    out = _text(console)

    assert "AwsSolutions-IAM5" in out, out
    assert "could not be evaluated" in out
    assert "exception" not in out.lower(), out


def test_nothing_recorded_is_the_crash_wording(console):
    print_incompleteness_message([], [])

    assert "exception" in _text(console).lower()


#: A recorded could-not-stop reason, as scanners_that_could_not_stop returns it.
_COULD_NOT_STOP_ROW = (
    "watched",
    "ASH could not stop the tool (pid 4242), which may still be running",
)


def test_a_tool_ash_could_not_stop_has_its_own_message(console):
    """A run that exits 1 only because a tool could not be stopped names that,
    not an exception that never happened. This arm is not behind the
    completeness gate, so it is reached with every gated list empty."""
    print_incompleteness_message([], [], could_not_stop=[_COULD_NOT_STOP_ROW])
    out = _text(console)

    assert "watched" in out, out
    assert "could not be stopped" in out, out
    assert "pid 4242" in out, out
    assert "exception" not in out.lower(), out


def test_the_could_not_stop_line_shows_beside_the_scanner_arm(console):
    """With the gate on, the incomplete-scanner arm's advice (install the tool,
    or decline the gate) does not cover this cause: the run fails whatever the
    gate says, so its line is printed alongside, not hidden behind the arm."""
    print_incompleteness_message(
        [("watched", "ERROR (124)")],
        [],
        could_not_stop=[_COULD_NOT_STOP_ROW],
    )
    out = _text(console)

    assert "did not evaluate everything" in out, out
    assert "could not be stopped" in out, out
    assert "pid 4242" in out, out


#: A MISSING scanner with its recorded reason, which takes the scanner arm's
#: other sentence ("for the reason under it").
_MISSING_ROW = ("watched", "MISSING")
_MISSING_REASONS = {"watched": "the watched tool is not installed"}

#: An ERROR scanner with its first recorded error message.
_ERROR_ROW = ("gitleaks", "ERROR (1)")
_ERROR_REASONS = {"gitleaks": "exit status 1: binary file .certs/server.p12 not allowed"}


@pytest.mark.parametrize(
    "rows,reasons",
    [
        pytest.param([("watched", "ERROR (124)")], None, id="scanner-arm"),
        pytest.param(
            [_MISSING_ROW], _MISSING_REASONS, id="scanner-arm-missing-with-reasons"
        ),
        pytest.param(
            [ras.IncompleteConverter("jupyter", "it failed", ("input",))],
            None,
            id="converter-input-arm",
        ),
        pytest.param(
            [ras.IncompleteConverter("jupyter", "it failed", ("tool",))],
            None,
            id="converter-tool-arm",
        ),
        pytest.param(
            [ras.IncompleteConverter("jupyter", "it never ran")],
            None,
            id="converter-did-not-run-arm",
        ),
    ],
)
def test_the_gate_advice_is_withheld_while_a_tool_could_not_be_stopped(
    console, rows, reasons
):
    """The gated arms advise --no-fail-on-incomplete-scanners only when the
    gate can clear the exit: with a tool ASH could not stop, the run fails
    whatever the gate says, so naming the flag sends the operator to a setting
    that changes nothing here. The rest of each arm's advice stays, in both of
    the scanner arm's sentences."""
    converters = rows if isinstance(rows[0], ras.IncompleteConverter) else []
    scanners = rows if not converters else []
    print_incompleteness_message(
        scanners,
        converters,
        missing_reasons=reasons,
        could_not_stop=[_COULD_NOT_STOP_ROW],
    )
    out = _text(console)

    # The control: both arms printed, with the rest of their advice, and the
    # scanner arm in the sentence its rows take.
    assert "could not be stopped" in out, out
    if scanners:
        assert "did not evaluate everything" in out, out
        assert "--exclude-scanners" in out, out
        if reasons:
            assert "for the reason under it" in out, out
    else:
        assert "conversion was incomplete" in out, out
    assert "--no-fail-on-incomplete-scanners" not in out, out


@pytest.mark.parametrize(
    "rows,reasons,sentence",
    [
        pytest.param(
            [("watched", "ERROR (124)")],
            None,
            "dependencies were unavailable",
            id="scanner-arm",
        ),
        pytest.param(
            [_MISSING_ROW],
            _MISSING_REASONS,
            "for the reason under it",
            id="scanner-arm-missing-with-reasons",
        ),
    ],
)
def test_the_gate_advice_stays_when_every_tool_stopped(
    console, rows, reasons, sentence
):
    """The other side: with nothing left running, declining the gate does
    accept the partial scan, and each of the scanner arm's sentences says so."""
    print_incompleteness_message(rows, [], missing_reasons=reasons)
    out = _text(console)

    # The control: the sentence these rows take.
    assert sentence in out, out
    assert "--no-fail-on-incomplete-scanners" in out, out


#: A stale content database, as scan_incompleteness records it.
_STALE_DATABASE = SimpleNamespace(
    name="grype-db", message=lambda: "grype-db is 40 days old"
)

#: The exit-1 causes other than a tool ASH could not stop that are not behind
#: the completeness gate, each with what the operator opts out with instead.
_UNGATED = {
    "unevaluated-rule": {"unevaluated_rules": ["AwsSolutions-IAM5"]},
    "stale-database": {"stale_database_records": [_STALE_DATABASE]},
}


@pytest.mark.parametrize("cause", sorted(_UNGATED))
@pytest.mark.parametrize(
    "rows,reasons",
    [
        pytest.param([_MISSING_ROW], _MISSING_REASONS, id="missing-scanner"),
        pytest.param([("watched", "ERROR (124)")], None, id="error-scanner"),
        pytest.param(
            [ras.IncompleteConverter("jupyter", "it failed", ("tool",))],
            None,
            id="converter-tool",
        ),
    ],
)
def test_the_gate_advice_is_withheld_while_an_ungated_cause_fails_the_run(
    console, rows, reasons, cause
):
    """A rule that could not be evaluated and a stale content database fail
    the run whatever --fail-on-incomplete-scanners says (_compute_exit_code),
    as a tool ASH could not stop does. A MISSING scanner beside a stale
    grype-db was told to pass --no-fail-on-incomplete-scanners to accept a
    partial scan, which still exits 1. So the gated arms name the flag only
    when declining the gate clears the exit."""
    converters = rows if isinstance(rows[0], ras.IncompleteConverter) else []
    scanners = rows if not converters else []
    print_incompleteness_message(
        scanners, converters, missing_reasons=reasons, **_UNGATED[cause]
    )
    out = _text(console)

    # The control: the gated arm and the cause's own arm both printed, with
    # the rest of the gated arm's advice, still one list ending "or" its last
    # way out.
    if scanners:
        assert "did not evaluate everything" in out, out
        assert "targets, or exclude the scanners with --exclude-scanners." in " ".join(
            out.split()
        ), out
    else:
        assert "conversion was incomplete" in out, out
    assert (
        "could not be evaluated" in out
        if cause == "unevaluated-rule"
        else "past their declared age bound" in out
    ), out
    assert "--no-fail-on-incomplete-scanners" not in out, out


def _all_skipped_model() -> AshAggregatedResults:
    model = AshAggregatedResults()
    for name in ("bandit", "grype"):
        model.scanner_results[name] = ScannerTargetStatusInfo(
            status=ScannerStatus.SKIPPED,
            excluded=True,
            skipped_reason="excluded from this run (--exclude-scanners)",
        )
    model.metadata.expected_scanners = ["bandit", "grype"]
    return model


def test_a_run_where_every_scanner_was_skipped_does_not_claim_an_exception(
    monkeypatch, console, tmp_path
):
    model = _all_skipped_model()
    monkeypatch.setattr(
        ras, "_setup_logger", lambda opts: logging.getLogger("exit-one-cause")
    )
    monkeypatch.setattr(ras, "_run_local_mode", lambda opts, logger: (model, None))
    monkeypatch.setattr(ras, "time", SimpleNamespace(time=lambda: 1_000.0))
    source = tmp_path / "repo"
    (source / ".ash" / "ash_output").mkdir(parents=True)

    with pytest.raises(ScanIncompleteExit) as excinfo:
        run_ash_scan(
            source_dir=source,
            output_dir=source / ".ash" / "ash_output",
            progress=False,
        )

    out = _text(console)
    assert excinfo.value.incompleteness.no_scanner_ran
    assert "exception" not in out.lower(), out
    assert "no scanner ran" in out.lower(), out


def _could_not_stop_model() -> AshAggregatedResults:
    """One scanner that passed, whose recorded run ended with a tool ASH could
    not stop, the shape scanners_that_could_not_stop reads."""
    model = AshAggregatedResults()
    model.scanner_results["watched"] = ScannerTargetStatusInfo(
        status=ScannerStatus.PASSED,
        dependencies_satisfied=True,
        excluded=False,
    )
    model.metadata.expected_scanners = ["watched"]
    model.additional_reports["watched"] = {
        "source": {"could_not_stop": _COULD_NOT_STOP_ROW[1]}
    }
    return model


@pytest.mark.parametrize("gate", [False, True], ids=["gate declined", "gate on"])
def test_a_whole_run_prints_the_could_not_stop_line(
    monkeypatch, console, tmp_path, gate
):
    """Through run_ash_scan itself, so the wiring from the recorded state to the
    console arm is pinned: the arm alone passes with the call site dropping the
    field, and this run does not."""
    model = _could_not_stop_model()
    monkeypatch.setattr(
        ras, "_setup_logger", lambda opts: logging.getLogger("exit-one-cause")
    )
    monkeypatch.setattr(ras, "_run_local_mode", lambda opts, logger: (model, None))
    monkeypatch.setattr(ras, "time", SimpleNamespace(time=lambda: 1_000.0))
    source = tmp_path / "repo"
    (source / ".ash" / "ash_output").mkdir(parents=True)

    with pytest.raises(ScanIncompleteExit) as excinfo:
        run_ash_scan(
            source_dir=source,
            output_dir=source / ".ash" / "ash_output",
            progress=False,
            fail_on_incomplete_scanners=gate,
        )

    out = _text(console)
    assert excinfo.value.incompleteness.could_not_stop, excinfo.value.incompleteness
    assert "could not be stopped" in out, out
    assert "pid 4242" in out, out
    assert "exception" not in out.lower(), out


#: A plugin module a config the operator did not write named and ASH dropped, with
#: its reason, as ``ScanIncompleteness.dropped_plugin_modules`` holds the pair.
_DROPPED_ROW = (
    "automated_security_helper.plugin_modules.ash_kics_plugins",
    "its scanner makes error-report requests of its own that ASH turns off",
)

#: The module that defines a plugin class ASH left out of the scan, with its reason,
#: as the same field holds it. The module was imported and no config need have named
#: it, so the record cannot say that a config named it or that it was not loaded: a
#: message about a key says only what holds of both kinds.
_LEFT_OUT_CLASS_ROW = (
    "acme_ash_plugins.s3_variant",
    "its reporters send findings off the host",
)
_BOTH_KINDS_OF_KEY = pytest.mark.parametrize(
    "row", [_DROPPED_ROW, _LEFT_OUT_CLASS_ROW], ids=["named-module", "left-out-class"]
)


def _left_out_sentence(count: int = 1) -> str:
    """What the console says of ``count`` listed modules, whichever kind of key each
    is: ASH left plugins of them out of the scan, so those plugins may not have run.
    A listed module can be one whose plugins ran (the operator names a package, and
    a submodule of it is still a row), so the sentence does not say they did not."""
    return (
        f"ASH left plugins of {count} plugin module(s) out of the scan, so those "
        "plugins may not have run"
    )


def _flat(console) -> str:
    """The console's text with its wrapping undone, so a phrase is found whole."""
    return " ".join(_text(console).split())


@_BOTH_KINDS_OF_KEY
def test_a_dropped_plugin_module_has_its_own_message(console, row):
    """A run that exits 1 only because a plugin module was dropped names the module
    and why, and the three ways the operator loads it, instead of an exception that
    never happened. Red at the base: ``print_incompleteness_message`` took no such
    rows, so a scan that lost a package's plugins printed nothing about it.
    Red until the wording change: the message says the module was not loaded."""
    print_incompleteness_message([], [], dropped_plugin_modules=[row])
    out = _flat(console)

    assert row[0] in out, out
    assert row[1] in out, out
    assert f"ERROR (1) Exiting because {_left_out_sentence()}" in out, out
    assert "not loaded" not in out, out
    assert "exception" not in out.lower(), out
    # The three routes: an operator config outside the tree and every checkout, the
    # option, and the override that appends the module.
    assert "outside every git checkout and the scanned directory" in out, out
    assert "--ash-plugin-modules" in out, out
    assert "--config-overrides 'ash_plugin_modules+=[" in out, out


def test_the_dropped_module_line_offers_the_gate_when_declining_it_clears_the_exit(
    console,
):
    """The way out the gated arms give: nothing else fails this run, so declining
    the gate accepts the partial scan, and the line says so."""
    print_incompleteness_message([], [], dropped_plugin_modules=[_DROPPED_ROW])

    assert "--no-fail-on-incomplete-scanners" in _flat(console)


def test_the_dropped_module_line_withholds_the_gate_beside_an_ungated_cause(console):
    """A rule that could not be evaluated fails the run whatever the gate says, so
    the flag would change nothing, and is not named."""
    print_incompleteness_message(
        [],
        [],
        unevaluated_rules=["AwsSolutions-IAM5"],
        dropped_plugin_modules=[_DROPPED_ROW],
    )
    out = _flat(console)

    assert _DROPPED_ROW[0] in out, out
    assert "could not be evaluated" in out, out
    assert "--no-fail-on-incomplete-scanners" not in out, out


def test_the_dropped_module_line_shows_beside_the_scanner_arm(console):
    """The scanner arm's advice (install the tool, or decline the gate) does not
    cover a module that was never loaded, so its line is printed alongside."""
    print_incompleteness_message(
        [("watched", "ERROR (124)")], [], dropped_plugin_modules=[_DROPPED_ROW]
    )
    out = _flat(console)

    assert "did not evaluate everything" in out, out
    assert _DROPPED_ROW[0] in out, out


def test_each_dropped_module_has_its_own_line(console):
    other = ("zz_other_plugins", "installed inside the scanned tree")
    print_incompleteness_message([], [], dropped_plugin_modules=[_DROPPED_ROW, other])
    lines = [line.strip() for line in _text(console).splitlines()]

    assert any(line.startswith(_DROPPED_ROW[0]) for line in lines), lines
    assert any(line.startswith(other[0]) for line in lines), lines


def test_a_module_name_with_markup_is_shown_not_read_as_markup(console):
    """The name is the repository's text: ``[/x]`` raised a MarkupError in a rich
    print, and an escape sequence reached the terminal."""
    hostile = ("[/x]\x1b[31mzz_plugins", "boom [/y]")

    print_incompleteness_message([], [], dropped_plugin_modules=[hostile])
    out = _text(console)

    assert "[/x]" in out, out
    assert "[/y]" in out, out
    assert "\x1b" not in out, repr(out)


def test_a_message_for_another_cause_says_nothing_of_plugin_modules(console):
    """Control: with no dropped module recorded, the explanation of another cause
    carries none of the dropped-module sentences, in the old wording or the new.
    Green at the base, and after the change."""
    print_incompleteness_message([], [], unevaluated_rules=["AwsSolutions-IAM5"])
    out = _flat(console)

    assert "could not be evaluated" in out, out
    assert "not loaded" not in out, out
    assert "plugin module(s)" not in out, out


def _dropped_plugin_module_model(
    *, dropped: bool = True, row: tuple[str, str] = _DROPPED_ROW
) -> AshAggregatedResults:
    """One scanner that passed, and, with *dropped*, a results file that records *row*
    as the scan phase writes it: the drop of a plugin module its config named, or the
    module that defines a plugin class the engine left out of the scan."""
    model = AshAggregatedResults()
    model.scanner_results["watched"] = ScannerTargetStatusInfo(
        status=ScannerStatus.PASSED,
        dependencies_satisfied=True,
        excluded=False,
    )
    model.metadata.expected_scanners = ["watched"]
    if dropped:
        model.metadata.dropped_plugin_modules = {row[0]: row[1]}
    return model


def _run_the_dropped_plugin_module_scan(
    monkeypatch, tmp_path, *, gate, dropped: bool = True, row=_DROPPED_ROW
):
    model = _dropped_plugin_module_model(dropped=dropped, row=row)
    monkeypatch.setattr(
        ras, "_setup_logger", lambda opts: logging.getLogger("exit-one-cause")
    )
    monkeypatch.setattr(ras, "_run_local_mode", lambda opts, logger: (model, None))
    monkeypatch.setattr(ras, "time", SimpleNamespace(time=lambda: 1_000.0))
    source = tmp_path / "repo"
    (source / ".ash" / "ash_output").mkdir(parents=True)
    return run_ash_scan(
        source_dir=source,
        output_dir=source / ".ash" / "ash_output",
        progress=False,
        fail_on_incomplete_scanners=gate,
    )


@_BOTH_KINDS_OF_KEY
def test_a_whole_run_with_the_gate_on_fails_and_prints_the_dropped_module(
    monkeypatch, console, tmp_path, row
):
    """Through run_ash_scan itself, so the wiring from the recorded drop to the
    exit code, the exception and the console is pinned: each of the arms alone
    passes with the call site dropping the field, and this run does not.
    Red until the wording change: the console says the module was not loaded."""
    with pytest.raises(ScanIncompleteExit) as excinfo:
        _run_the_dropped_plugin_module_scan(monkeypatch, tmp_path, gate=True, row=row)

    out = _flat(console)
    assert excinfo.value.incompleteness.dropped_plugin_modules == (row,)
    assert row[0] in out, out
    assert row[1] in out, out
    assert f"ERROR (1) Exiting because {_left_out_sentence()}" in out, out
    assert "not loaded" not in out, out
    assert "exception" not in out.lower(), out


@_BOTH_KINDS_OF_KEY
def test_a_whole_run_with_the_gate_declined_passes_and_names_the_dropped_module(
    monkeypatch, console, tmp_path, row
):
    """The gate off accepts a partial scan, so the run passes as it does today, and
    the summary still says what ASH left out, as a note and not as an error.
    Red until the wording change: the note says the module was not loaded."""
    _run_the_dropped_plugin_module_scan(monkeypatch, tmp_path, gate=False, row=row)

    note = (
        f"Note: {_left_out_sentence()}. fail_on_incomplete_scanners is off, so this "
        "does not fail the scan:"
    )
    out = _flat(console)
    assert row[0] in out, out
    assert row[1] in out, out
    assert note in out, out
    assert "not loaded" not in out, out
    assert "ERROR (1)" not in out, out
    assert "exception" not in out.lower(), out


def test_a_whole_run_that_dropped_nothing_prints_no_note(
    monkeypatch, console, tmp_path
):
    """Control: the same run without the record says nothing about plugin modules,
    in the old wording or the new. Green at the base, and after the change."""
    _run_the_dropped_plugin_module_scan(
        monkeypatch, tmp_path, gate=False, dropped=False
    )

    out = _flat(console)
    assert "not loaded" not in out
    assert "plugin module(s)" not in out


# --------------------------------------------------------------------------- #
# A listed module is counted once, and worded for every row it can be
# --------------------------------------------------------------------------- #
#
# The record holds a row per module, so two modules an environment entry names (both
# shown as ``<value>``) are two rows and the count says two. A row can also be a module
# whose plugins ran: a config file in the scanned tree names a submodule of a package
# the operator names with --ash-plugin-modules, and that option clears a module a
# config file named only under its exact name, so the submodule is still recorded. The
# console does not say of a row that its plugins did not run, and its advice names
# every cause a row can have, not only a package that sends data off the host. It
# states the exact-name rule of that option for a module a config file named, and for
# nothing else: the module that defines a plugin class ASH left out is kept once the
# operator names it or a package around it, so no row is told that naming a package
# fails to clear it.

#: What the advice says of the exact-name rule: ``--ash-plugin-modules`` and
#: ``ASH_PLUGIN_MODULES`` clear a module a config file named only under its exact
#: name. Nothing says it of a module that defines a plugin class ASH left out, which
#: naming its package clears, or of the ``--config-overrides`` and ``--config`` ways.
_EXACT_NAME_RULE = (
    "a module that a config file named is cleared by --ash-plugin-modules "
    "(or ASH_PLUGIN_MODULES) only under its exact name"
)

#: The sentence that gives the ways to load a listed module opens with these words, in
#: the message printed with the gate on and in the note printed with it off.
_WAYS_OUT_OPENING = "To load a module that is installed"

#: The one way only the message printed with the gate on has, which ends its list.
_GATE_WAY = "pass --no-fail-on-incomplete-scanners to accept a partial scan"


def _ways_out_sentence(out: str) -> str:
    """The sentence of *out* that gives the ways to load a listed module, without its
    full stop. It holds no other full stop, so it runs to the first one."""
    start = out.find(_WAYS_OUT_OPENING)
    assert start >= 0, out
    return out[start:].partition(".")[0]


def _run_the_scan_that_recorded(monkeypatch, tmp_path, record, *, gate):
    """``run_ash_scan`` over results whose metadata holds ``record``, as the scan
    phase writes it."""
    model = _dropped_plugin_module_model(dropped=False)
    model.metadata.dropped_plugin_modules = dict(record)
    monkeypatch.setattr(
        ras, "_setup_logger", lambda opts: logging.getLogger("exit-one-cause")
    )
    monkeypatch.setattr(ras, "_run_local_mode", lambda opts, logger: (model, None))
    monkeypatch.setattr(ras, "time", SimpleNamespace(time=lambda: 1_000.0))
    source = tmp_path / "repo"
    (source / ".ash" / "ash_output").mkdir(parents=True)
    return run_ash_scan(
        source_dir=source,
        output_dir=source / ".ash" / "ash_output",
        progress=False,
        fail_on_incomplete_scanners=gate,
    )


def test_two_modules_shown_as_value_are_counted_as_two(console):
    """Red at the base: the two modules shared one row, so the heading counted one."""
    rows = list(record_of_two_modules_shown_as_value().items())

    print_incompleteness_message([], [], dropped_plugin_modules=rows)
    out = _flat(console)

    assert len(rows) == 2, rows
    assert f"ERROR (1) Exiting because {_left_out_sentence(2)}" in out, out


def test_a_module_the_operators_package_can_load_is_not_said_not_to_have_run(console):
    """Red at the base: the heading says its plugins did not run, and they may have."""
    rows = list(record_of_a_submodule_of_an_operator_package().items())

    print_incompleteness_message([], [], dropped_plugin_modules=rows)
    out = _flat(console)

    assert rows[0][0] in out, out
    assert "plugins did not run" not in out, out
    assert f"ERROR (1) Exiting because {_left_out_sentence()}" in out, out


def test_the_advice_names_every_cause_a_row_can_have(console):
    """Red at the base: the advice said the cause was a package that sends data off
    the host, for every row, and a row can be a module that lies inside the scanned
    tree or is not installed. --ash-plugin-modules clears a module a config file named
    only under its exact name, and the advice says that of such a module, not of
    every row. The sentence that says what makes a plugin class left out is whole."""
    print_incompleteness_message([], [], dropped_plugin_modules=[_DROPPED_ROW])
    out = _flat(console)

    assert "that it lies inside the scanned tree" in out, out
    assert "that it is not installed" in out, out
    assert "name the module itself" in out, out
    assert _EXACT_NAME_RULE in out, out
    assert "ASH matches module names exactly" not in out, out
    assert "ran without the plugins in it" not in out, out
    assert (
        "and no module the operator names loads it. The plugins of a listed module "
        "may not have run."
    ) in out, out
    # The ways to load it are as they were.
    assert "--ash-plugin-modules" in out, out
    assert "outside every git checkout and the scanned directory" in out, out


def test_a_left_out_class_is_not_told_its_package_fails_to_clear_it(console):
    """Red at the base: the advice said that ASH matches module names exactly, so that
    naming a package does not clear a submodule, whatever row it was printed for. A
    plugin class ASH left out is kept once the operator names its module or a package
    around it (the warning of the same run says to load the package), so the advice
    printed for such a row says the exact-name rule only of a module a config file
    named."""
    print_incompleteness_message([], [], dropped_plugin_modules=[_LEFT_OUT_CLASS_ROW])
    out = _flat(console)

    assert _LEFT_OUT_CLASS_ROW[0] in out, out
    assert _EXACT_NAME_RULE in out, out
    assert "ASH matches module names exactly" not in out, out
    assert "does not clear" not in out, out
    assert "fails to clear" not in out, out


def test_a_declined_gate_counts_two_modules_shown_as_value_as_two(
    monkeypatch, console, tmp_path
):
    """Red at the base: the note counted one module for the two."""
    _run_the_scan_that_recorded(
        monkeypatch, tmp_path, record_of_two_modules_shown_as_value(), gate=False
    )

    note = (
        f"Note: {_left_out_sentence(2)}. fail_on_incomplete_scanners is off, so this "
        "does not fail the scan:"
    )
    assert note in _flat(console)


def test_the_note_does_not_say_a_module_the_operators_package_can_load_did_not_run(
    monkeypatch, console, tmp_path
):
    """Red at the base: the note says its plugins did not run. Its ways to load the
    module were the bare options, so for a submodule of the operator's package it
    asked for the option the operator had passed, with no word that the option clears
    a module a config file named only under its exact name. The note gives the
    ways-out sentence of the message printed with the gate on, less the one way only
    that message has."""
    record = record_of_a_submodule_of_an_operator_package()
    _run_the_scan_that_recorded(monkeypatch, tmp_path, record, gate=False)

    out = _flat(console)
    note = (
        f"Note: {_left_out_sentence()}. fail_on_incomplete_scanners is off, so this "
        "does not fail the scan:"
    )
    assert "plugins did not run" not in out, out
    assert note in out, out

    ways_out = _ways_out_sentence(out)
    assert _EXACT_NAME_RULE in ways_out, ways_out
    assert _GATE_WAY not in ways_out, ways_out
    # The same record, printed with the gate on, ends with the same sentence and the
    # gate's way besides. The "or" that goes before the last way moves with it.
    print_incompleteness_message([], [], dropped_plugin_modules=list(record.items()))
    gated = _ways_out_sentence(_flat(console))
    assert gated.endswith(f", or {_GATE_WAY}"), gated
    without_the_gate_way = gated.removesuffix(f", or {_GATE_WAY}")
    assert without_the_gate_way == ways_out.replace(", or ", ", "), (gated, ways_out)


def test_a_whole_run_with_the_gate_on_still_fails_over_a_module_its_package_can_load(
    monkeypatch, console, tmp_path
):
    """Control, green at the base and after: only what the heading says changed. ASH
    cannot know that the package's own import ran the submodule's plugins, so a
    recorded drop fails the gate closed, as it did."""
    record = record_of_a_submodule_of_an_operator_package()

    with pytest.raises(ScanIncompleteExit) as excinfo:
        _run_the_scan_that_recorded(monkeypatch, tmp_path, record, gate=True)

    found = excinfo.value.incompleteness.dropped_plugin_modules
    assert found == tuple(record.items()), found
    assert "ERROR (1)" in _flat(console)


def test_error_scanner_reason_shown_under_name(console):
    """An ERROR scanner's first recorded error message is printed under its name
    when error_reasons carries one, the same way a MISSING scanner's reason is."""
    print_incompleteness_message(
        [_ERROR_ROW], [], error_reasons=_ERROR_REASONS
    )
    out = _text(console)

    assert "gitleaks" in out, out
    assert "binary file .certs/server.p12 not allowed" in out, out
    assert "did not evaluate everything" in out, out


def test_error_scanner_without_reason_still_prints(console):
    """An ERROR row with no entry in error_reasons still prints its name and
    status; the function does not crash on a missing reason."""
    print_incompleteness_message([_ERROR_ROW], [], error_reasons={})
    out = _text(console)

    assert "gitleaks" in out, out
    assert "ERROR (1)" in out, out
    assert "did not evaluate everything" in out, out


def test_error_and_missing_reasons_both_shown(console):
    """When both a MISSING scanner and an ERROR scanner carry reasons, both are
    shown under their respective names in the same output block."""
    print_incompleteness_message(
        [_ERROR_ROW, _MISSING_ROW],
        [],
        missing_reasons=_MISSING_REASONS,
        error_reasons=_ERROR_REASONS,
    )
    out = _text(console)

    assert "binary file .certs/server.p12 not allowed" in out, out
    assert "the watched tool is not installed" in out, out
