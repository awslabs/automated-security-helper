# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What a scan prints for a configuration ASH supports only in part.

Why this exists
---------------
The support register declares the configurations ASH supports only in part, and the
run's sink (``core/support_notices.py``) turns a matched row into text. This file holds
the places the scan CLI calls the sink from, and what a user sees:

* the start check runs once the logger is up and before any mode runs, so a polars
  crash on import comes after the text; a run that scans nothing evaluates nothing;
* the container-mode sandbox notice is row 9 of the register, with the modes the
  operator asked for and the paths, on stderr whatever the log level is;
* the summary ends with one reminder line, only when an unsupported notice was raised,
  after the configuration warnings and not under ``--quiet``;
* in a child process, with a host planted by a ``sitecustomize`` (the register's text
  cannot be planted any other way), row 1's reason is on stderr exactly once and never
  on stdout, under no quieting, ``--quiet`` and ``--log-level ERROR``, and before polars
  is first imported (the plant writes a marker line to the same stream when that import
  begins); a polyfill and a degraded row without ``cli`` are log records that
  ``--quiet`` hides; nothing is printed for a supported host; and ``--express`` on a
  platform without express prints row 13 once, with the cold run that follows adding
  nothing.

The child process runs the real CLI. Only the host reader, the local scan and the
express platform answer are replaced (``tests/utils/planted_child_host.py``), so no scanner
starts. Each case that checks a text is absent from a child's output first checks that
the child reached the end of its planted scan, so the text is absent from a whole run
and not from one that died early.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import re
import shlex
import stat
import sys
from dataclasses import replace
from types import SimpleNamespace

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.core.enums import ExecutionPhase, RunMode
from automated_security_helper.interactions import run_ash_scan
from tests.utils.helpers import checkout_env
from tests.utils.planted_child_host import (
    DEGRADED_REASON,
    POLARS_AT_STARTUP,
    POLARS_IMPORT_MARKER,
    POLARS_IN_THE_MODE,
    WINDOWS_READING,
    Recorder,
    assert_the_planted_scan_ran_to_its_end,
    child_environment,
    degraded_row_without_cli,
    degraded_support_row,
    host_reading,
    one_line as _one_line,
    plant_in_process,
    planted_evaluation,
    reading,
    run_a_planted_scan,
    run_planted,
    scan_arguments,
    windows_reading,
    write_plant,
)

CPU = "host.cpu.below-polars-runtime"
CONTAINER_SANDBOX = "host.sandbox.not-applied-in-container"
EXPRESS = "host.express.unavailable"
HANDOFF_ENV = "ASH_SUPPORT_NOTICE_HANDOFF"

END_OF_RUN = (
    "This scan ran on an unsupported configuration; the notice above and the "
    "reports list the upgrade paths."
)
POLYFILL_LINE = "ASH: running with polyfills:"


def an_options(tmp_path, **fields):
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    return run_ash_scan.ScanOptions(
        source_dir=source, output_dir=tmp_path / "out", **fields
    )


def notices():
    from automated_security_helper.core import support_notices

    return support_notices


@pytest.fixture(autouse=True)
def _the_app_has_handed_over_its_declarations():
    """The notices build the commands they print from what ``cli.main`` registers when
    it is imported, and nothing else in this module loads it. Each case imports it
    first, as the CLI does before any run, so this file run alone sees what a full run
    sees."""
    importlib.import_module("automated_security_helper.cli.main")


def cpu_evaluation() -> sr.Evaluation:
    """Row 1 as the register raises it for a processor below polars' runtime."""
    host = sr.settle(replace(sr.REFERENCE_FACTS, cpu_level="compat-only"))
    return {
        item.row.id: item
        for item in sr.REGISTER.evaluate(host, "ash", notify=sr.Notify.START)
    }[CPU]


def raised_at_start(tmp_path, monkeypatch, host=None, **fields) -> Recorder:
    plant_in_process(monkeypatch, **(host or {}))
    recorder = Recorder()
    with notices().run_support_notices(emitter=recorder):
        run_ash_scan._check_support_at_start(an_options(tmp_path, **fields))
    return recorder


@pytest.mark.unit
class TestTheStartCheck:
    def test_a_host_below_polars_runtime_is_told_once_before_the_scan(
        self, tmp_path, monkeypatch
    ):
        recorder = raised_at_start(
            tmp_path,
            monkeypatch,
            {"cpu_level": "compat-only", "cpu_missing_flags": ["avx2", "fma"]},
        )

        (text,) = recorder.texts("stderr")
        lines = text.splitlines()
        assert lines[0] == (
            f"ASH: unsupported configuration: {sr.REGISTER.row(CPU).message}"
        )
        assert lines[1].startswith("  Found: avx2 and fma are missing")
        assert lines[-1] == "  The scan continues."

    def test_a_supported_host_is_told_nothing(self, tmp_path, monkeypatch):
        recorder = raised_at_start(tmp_path, monkeypatch)

        assert recorder.calls == []

    def test_a_run_over_saved_results_evaluates_nothing(self, tmp_path, monkeypatch):
        """Saved results keep what their own scan recorded; this machine is not read
        into them. The same host raises its row for a run that scans (the first test
        of this class)."""
        recorder = raised_at_start(
            tmp_path,
            monkeypatch,
            {"cpu_level": "compat-only"},
            existing_results=str(tmp_path / "ash_aggregated_results.json"),
        )

        assert recorder.calls == []

    def test_a_run_without_a_scan_phase_evaluates_nothing(self, tmp_path, monkeypatch):
        recorder = raised_at_start(
            tmp_path,
            monkeypatch,
            {"cpu_level": "compat-only"},
            phases=[ExecutionPhase.REPORT],
        )

        assert recorder.calls == []

    def test_a_container_run_that_only_builds_an_image_evaluates_nothing(
        self, tmp_path, monkeypatch
    ):
        """``--no-run`` builds the image and exits at once; no scanner runs, so the
        host is no business of a notice that ends "The scan continues." The same host
        raises its row for a container run that scans (the control)."""
        host = {"cpu_level": "compat-only", "cpu_missing_flags": ["avx2"]}

        builds = raised_at_start(
            tmp_path, monkeypatch, host, mode=RunMode.container, run=False
        )
        scans = raised_at_start(
            tmp_path, monkeypatch, host, mode=RunMode.container, run=True
        )

        assert builds.calls == []
        assert len(scans.texts("stderr")) == 1

    def test_a_refusal_is_left_to_the_code_that_refuses(self, tmp_path, monkeypatch):
        """Nix mode on Windows is refused where `nix` is looked for, with the row's
        text; the start check does not print it too."""
        recorder = raised_at_start(
            tmp_path, monkeypatch, dict(WINDOWS_READING), mode=RunMode.nix
        )

        assert recorder.calls == []

    @pytest.mark.parametrize("asked_by", ["a config file", "an override"])
    def test_the_sandbox_row_of_container_mode_is_left_to_the_site_that_knows_the_modes(
        self, tmp_path, monkeypatch, asked_by
    ):
        """The start check cannot say which modes the configuration asks for without
        reading it, so row 9 is raised where `_run_container_mode` has them.

        Here the configuration does ask for a sandbox. A start check that learned the
        mode would raise the row first, and a row prints once, so the `Found:` line
        that names the modes would be lost."""
        monkeypatch.delenv("ASH_CONFIG", raising=False)
        fields: dict = {"mode": RunMode.container}
        if asked_by == "a config file":
            source = tmp_path / "src"
            source.mkdir(exist_ok=True)
            (source / ".ash.yaml").write_text(
                "project_name: sandboxed\nsandbox:\n  mode: auto\n", encoding="utf-8"
            )
        else:
            fields["config_overrides"] = ["sandbox.mode=auto"]
        # The control: the reader the container site uses sees the mode, so a start
        # check that read the configuration had a mode to raise the row with.
        visible = run_ash_scan._sandbox_modes_requested(an_options(tmp_path, **fields))
        assert visible == ["auto"], visible
        asked: list[tuple[str, dict]] = []
        the_check = notices().check_start

        def spy(run_mode, **kwargs):
            asked.append((run_mode, kwargs))
            return the_check(run_mode, **kwargs)

        monkeypatch.setattr(notices(), "check_start", spy)

        recorder = raised_at_start(tmp_path, monkeypatch, **fields)

        assert recorder.calls == []
        assert [run_mode for run_mode, _ in asked] == ["container"]
        assert [kwargs.get("sandbox_mode", "off") for _, kwargs in asked] == ["off"]

    def test_a_check_that_fails_never_stops_the_scan(self, tmp_path, monkeypatch):
        def broken(*args, **kwargs):
            raise RuntimeError("a planted failure of the check")

        monkeypatch.setattr(notices(), "check_start", broken)

        assert run_ash_scan._check_support_at_start(an_options(tmp_path)) is None


class _Stop(Exception):
    """Raised by the stand-in of a mode, which ends the run where the mode starts."""


@pytest.fixture
def the_steps_before_the_mode_do_nothing(monkeypatch):
    """Stand-ins for the steps ``_run_with_options`` takes between the logger and the
    mode: the git ignore, the config file read, the two exit-code fields it resolves
    and the report identity read. A case that places the start check among the steps
    that matter to it supplies its own logger, check and mode."""
    for step in (
        "_ignore_output_dir_in_git",
        "_load_config_file_or_its_exit_fields",
        "_resolve_config_fail_on_findings",
        "_resolve_config_fail_on_incomplete_scanners",
        "report_sarif_identity",
    ):
        monkeypatch.setattr(run_ash_scan, step, lambda *args, **kwargs: None)


@pytest.mark.unit
@pytest.mark.usefixtures("the_steps_before_the_mode_do_nothing")
class TestWhereTheStartCheckRuns:
    @pytest.mark.parametrize(
        ("mode", "runner"),
        [
            (RunMode.local, "_run_local_mode"),
            (RunMode.container, "_run_container_mode"),
            (RunMode.nix, "_run_nix_mode"),
        ],
    )
    def test_after_the_logger_and_before_the_mode(
        self, tmp_path, monkeypatch, mode, runner
    ):
        order: list[str] = []

        def the_logger(opts):
            order.append("logger")
            return object()

        def the_check(opts):
            order.append("start-check")

        def the_mode(*args, **kwargs):
            order.append("mode")
            raise _Stop

        monkeypatch.setattr(run_ash_scan, "_setup_logger", the_logger)
        monkeypatch.setattr(run_ash_scan, "_check_support_at_start", the_check)
        monkeypatch.setattr(run_ash_scan, runner, the_mode)

        with pytest.raises(_Stop):
            run_ash_scan._run_with_options(an_options(tmp_path, mode=mode), 0.0)

        assert order == ["logger", "start-check", "mode"]

    def test_the_run_has_one_sink_from_the_start_check_to_the_mode(
        self, tmp_path, monkeypatch
    ):
        """The sink the start check raises into is the one the mode, and every site
        after it, finds bound: one run, one record of what was shown."""
        seen: list[object] = []

        def the_check(opts):
            seen.append(notices().current_sink())

        def the_mode(*args, **kwargs):
            seen.append(notices().current_sink())
            raise _Stop

        monkeypatch.setattr(run_ash_scan, "_setup_logger", lambda opts: object())
        monkeypatch.setattr(run_ash_scan, "_check_support_at_start", the_check)
        monkeypatch.setattr(run_ash_scan, "_run_local_mode", the_mode)

        with pytest.raises(_Stop):
            run_ash_scan._run_with_options(an_options(tmp_path), 0.0)

        assert seen[0] is not None and seen[0] is seen[1]
        assert notices().current_sink() is None, "the run's sink outlived the run"

    @pytest.mark.parametrize("fails", ["on-the-call", "on-entering"])
    def test_a_sink_that_cannot_be_bound_does_not_stop_the_scan(
        self, tmp_path, monkeypatch, fails
    ):
        """Every site that raises a notice refuses to stop a scan. Entering the sink was
        the one place that did not, and a failure there stopped every scan in every
        mode before any guard of a site could run."""

        class CannotEnter:
            def __enter__(self):
                raise RuntimeError("a planted failure of the sink")

            def __exit__(self, *exception):
                return False

        def planted(*args, **kwargs):
            if fails == "on-the-call":
                raise RuntimeError("a planted failure of the sink")
            return CannotEnter()

        monkeypatch.setattr(notices(), "run_support_notices", planted)
        monkeypatch.setattr(
            run_ash_scan, "_run_scan_from_the_logger_on", lambda *a, **k: "ran"
        )

        assert run_ash_scan._run_with_options(an_options(tmp_path), 0.0) == "ran"

    def test_what_the_scan_raises_passes_through_and_the_sink_is_unbound(
        self, tmp_path, monkeypatch
    ):
        def the_scan(*args, **kwargs):
            raise _Stop

        monkeypatch.setattr(run_ash_scan, "_run_scan_from_the_logger_on", the_scan)

        with pytest.raises(_Stop):
            run_ash_scan._run_with_options(an_options(tmp_path), 0.0)

        assert notices().current_sink() is None


@pytest.mark.unit
class TestTheDroppedSandboxOfContainerMode:
    """Row 9: the notice ``_run_container_mode`` printed as a line of its own, with the
    paths a user can take. The container test file holds it end to end, unchanged."""

    def test_it_names_the_modes_asked_for_and_offers_the_paths(self, monkeypatch):
        plant_in_process(monkeypatch)
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder):
            run_ash_scan._report_a_dropped_sandbox(["auto"])

        (text,) = recorder.texts("stderr")
        lines = text.splitlines()
        row = sr.REGISTER.row(CONTAINER_SANDBOX)
        assert lines[0] == f"ASH: degraded configuration: {row.message}"
        (found,) = [line for line in lines if line.startswith("  Found:")]
        assert (
            "(auto, from sandbox.mode in a config file, --config-overrides or the "
            "operator's config)" in found
        )
        assert "  Upgrade paths on this machine:" in lines
        assert "        ash scan --mode local --sandbox auto" in lines
        assert lines[-1] == "  The scan continues."
        assert "Run with --mode local to sandbox each scanner." not in text

    def test_several_modes_are_listed_in_the_order_given(self, monkeypatch):
        plant_in_process(monkeypatch)
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder):
            run_ash_scan._report_a_dropped_sandbox(["bwrap", "firejail"])

        (text,) = recorder.texts("stderr")
        assert "(bwrap, firejail, from sandbox.mode in a config file" in text

    def test_it_is_said_once_and_the_one_line_form_goes_to_the_log_file(
        self, monkeypatch
    ):
        plant_in_process(monkeypatch)
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder) as sink:
            run_ash_scan._report_a_dropped_sandbox(["auto"])
            run_ash_scan._report_a_dropped_sandbox(["landlock"])

        assert len(recorder.texts("stderr")) == 1
        (line,) = recorder.texts("log_file")
        assert "\n" not in line and "ash scan" not in line
        assert [record.id for record in sink.records()] == [CONTAINER_SANDBOX]

    def test_it_still_prints_when_no_run_sink_is_bound(self, monkeypatch, capsys):
        plant_in_process(monkeypatch)
        assert notices().current_sink() is None

        run_ash_scan._report_a_dropped_sandbox(["auto"])

        err = _one_line(capsys.readouterr().err)
        assert err.count(sr.REGISTER.row(CONTAINER_SANDBOX).message) == 1

    def test_a_host_that_cannot_be_read_still_gets_the_notice(
        self, monkeypatch, capsys
    ):
        """The reader answers unknown for what it cannot read and never raises, but a
        notice about a dropped sandbox is not worth losing to one that does."""
        from automated_security_helper.utils import host_facts

        def failing(sources=None, *, express_supported=None):
            raise OSError("a planted failure of the reader")

        monkeypatch.setattr(host_facts, "read_host_facts", failing)

        run_ash_scan._report_a_dropped_sandbox(["auto"])

        err = _one_line(capsys.readouterr().err)
        assert sr.REGISTER.row(CONTAINER_SANDBOX).message in err

    def test_a_notice_that_raises_is_said_in_one_line_and_never_stops_the_scan(
        self, monkeypatch, capsys
    ):
        """The echo this notice replaced could not fail, and the three other notice
        sites of the scan catch what they raise: a failure here must not leave the
        operator, who asked for a sandbox, with a traceback or with no word."""

        def failing(*args, **kwargs):
            raise RuntimeError("a planted failure of the notice")

        monkeypatch.setattr(notices(), "raise_row", failing)

        run_ash_scan._report_a_dropped_sandbox(["bwrap", "firejail"])

        err = _one_line(capsys.readouterr().err)
        assert err.count("WARNING: The scanner sandbox (bwrap, firejail, from") == 1
        assert "is not applied in container mode" in err
        assert "Run with --mode local to sandbox each scanner." in err
        assert "Traceback" not in err

    def test_a_notice_that_cannot_be_raised_is_said_in_one_line_too(
        self, monkeypatch, capsys
    ):
        """``raise_row`` swallows what fails inside it and answers False, as it does for
        a row shown before; with no sign of the row in the run's sink, the word is
        said another way."""
        monkeypatch.setattr(notices(), "raise_row", lambda *args, **kwargs: False)
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder):
            run_ash_scan._report_a_dropped_sandbox(["auto"])

        assert recorder.calls == []
        err = _one_line(capsys.readouterr().err)
        assert "WARNING: The scanner sandbox (auto, from" in err

    def test_a_row_this_run_showed_is_not_said_again_in_one_line(
        self, monkeypatch, capsys
    ):
        plant_in_process(monkeypatch)
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder):
            run_ash_scan._report_a_dropped_sandbox(["auto"])
            run_ash_scan._report_a_dropped_sandbox(["auto"])

        assert len(recorder.texts("stderr")) == 1
        assert "WARNING:" not in capsys.readouterr().err


#: The options of a run over saved results.
SAVED = {"existing_results": "ash_aggregated_results.json"}


class _Reached(Exception):
    """Raised by the stand-in of the container run, which ends the function where the
    container would start."""


def _container_run(tmp_path, monkeypatch, *, refusal=None, **fields):
    """``_run_container_mode`` with its checks stubbed, and what it did, in order.

    *refusal* names the check that refuses (``engine``, ``build`` or ``wrapper``). The
    run ends in :class:`_Reached` where the container would start, or in the refusal's
    ``SystemExit``.
    """
    steps: list[str] = []

    def said(step, answer=None):
        def stand_in(*args, **kwargs):
            steps.append(step)
            return answer

        return stand_in

    def refuses(step, kind):
        answer = (3, f"a planted refusal of the {kind}") if kind == refusal else None
        return said(step, answer)

    monkeypatch.setattr(
        run_ash_scan, "_refuse_a_container_config_that_does_not_parse", said("parse")
    )
    monkeypatch.setattr(
        run_ash_scan, "_workspace_policy_for_the_container", said("policy")
    )
    monkeypatch.setattr(run_ash_scan, "_refuse_container_inputs", said("inputs"))
    monkeypatch.setattr(
        run_ash_scan, "_sandbox_modes_requested", lambda opts: ["bwrap"]
    )
    monkeypatch.setattr(run_ash_scan, "_report_a_dropped_sandbox", said("notice"))
    monkeypatch.setattr(
        run_ash_scan,
        "_container_selection",
        lambda *args, **kwargs: SimpleNamespace(
            scanners=[], only_scanners=[], add_scanners=[], marker=None
        ),
    )
    monkeypatch.setattr(
        run_ash_scan, "build_engine_refusal", refuses("engine-refusal", "engine")
    )
    monkeypatch.setattr(
        run_ash_scan, "container_build_refusal", refuses("build-refusal", "build")
    )
    monkeypatch.setattr(
        run_ash_scan, "oci_wrapper_refusal", refuses("wrapper-refusal", "wrapper")
    )
    monkeypatch.setattr(run_ash_scan, "sweep_leftovers_before_run", said("sweep"))
    monkeypatch.setattr(run_ash_scan, "sweep_env_dirs", said("sweep-dirs"))
    monkeypatch.setattr(run_ash_scan, "_discard_prior_run_artifacts", said("clear"))

    def the_container(**kwargs):
        steps.append("container")
        raise _Reached

    monkeypatch.setattr(run_ash_scan, "run_ash_container", the_container)

    opts = an_options(tmp_path, mode=RunMode.container, **fields)
    try:
        run_ash_scan._run_container_mode(opts, logging.getLogger("test"))
    except (_Reached, SystemExit) as stopped:
        return steps, stopped
    raise AssertionError(f"the run ended another way; steps: {steps}")


@pytest.mark.unit
class TestWhereTheDroppedSandboxIsSaid:
    def test_it_is_said_after_every_refusal_and_before_anything_is_cleared(
        self, tmp_path, monkeypatch
    ):
        steps, stopped = _container_run(tmp_path, monkeypatch)

        assert isinstance(stopped, _Reached)
        assert steps.index("notice") > steps.index("wrapper-refusal")
        assert steps.index("notice") < steps.index("sweep")
        assert steps.index("sweep") < steps.index("clear")
        assert steps.count("notice") == 1

    @pytest.mark.parametrize("refusal", ["engine", "build", "wrapper"])
    def test_a_refused_run_never_says_the_scan_continues(
        self, tmp_path, monkeypatch, refusal
    ):
        steps, stopped = _container_run(tmp_path, monkeypatch, refusal=refusal)

        assert isinstance(stopped, SystemExit)
        assert stopped.code == 3
        assert "notice" not in steps
        assert "sweep" not in steps

    @pytest.mark.parametrize(
        "fields",
        [{"run": False}, SAVED, {"phases": [ExecutionPhase.REPORT]}],
        ids=["no-run", "use-existing", "no-scan-phase"],
    )
    def test_a_run_that_scans_nothing_says_nothing_of_the_sandbox(
        self, tmp_path, monkeypatch, fields
    ):
        """No scanner runs in any of these, so no scanner goes unsandboxed. The same
        configuration says it for a run that scans (the test above)."""
        steps, _ = _container_run(tmp_path, monkeypatch, **fields)

        assert "notice" not in steps


@pytest.mark.unit
class TestTheCatchesSayWhy:
    """A notice never stops a scan, so each site that catches a failure of one says why
    at debug level, with the traceback, where a person who looks for it finds it."""

    def test_the_start_check_and_the_end_of_run_line_log_what_they_caught(
        self, tmp_path, monkeypatch
    ):
        calls: list[dict] = []
        monkeypatch.setattr(
            run_ash_scan,
            "ASH_LOGGER",
            SimpleNamespace(debug=lambda *args, **kwargs: calls.append(kwargs)),
        )

        def broken(*args, **kwargs):
            raise RuntimeError("a planted failure")

        monkeypatch.setattr(notices(), "check_start", broken)
        monkeypatch.setattr(notices(), "current_sink", broken)

        assert run_ash_scan._check_support_at_start(an_options(tmp_path)) is None
        assert run_ash_scan._an_unsupported_notice_was_raised() is False

        assert [call.get("exc_info") for call in calls] == [True, True]


@pytest.mark.unit
class TestTheSharedQuestionOfWhichRunsScan:
    @pytest.mark.parametrize(
        ("mode", "fields", "scans"),
        [
            (RunMode.local, {}, True),
            (RunMode.local, {"run": False}, True),
            (RunMode.nix, {}, True),
            (RunMode.container, {}, True),
            (RunMode.container, {"run": False}, False),
            (RunMode.container, SAVED, False),
            (RunMode.local, SAVED, False),
            (RunMode.local, {"phases": [ExecutionPhase.REPORT]}, False),
            (RunMode.container, {"phases": [ExecutionPhase.CONVERT]}, False),
            (RunMode.local, {"phases": [ExecutionPhase.SCAN]}, True),
        ],
    )
    def test_the_start_check_and_the_sandbox_notice_read_one_answer(
        self, tmp_path, monkeypatch, mode, fields, scans
    ):
        opts = an_options(tmp_path, mode=mode, **fields)
        plant_in_process(monkeypatch, cpu_level="compat-only")
        recorder = Recorder()

        with notices().run_support_notices(emitter=recorder):
            run_ash_scan._check_support_at_start(opts)

        assert run_ash_scan._this_run_scans(opts) is scans
        assert bool(recorder.calls) is scans


@pytest.fixture
def a_run_in_its_own_directory(tmp_path, monkeypatch):
    """What ``_print_summary`` reads of the process: the working directory is the one
    the case made, and no earlier run has named an output directory in the
    environment."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_ACTUAL_OUTPUT_DIR", raising=False)


def _summary(tmp_path, capsys, *, raise_cpu: bool, results=None, **fields) -> str:
    """The text ``_print_summary`` prints for a run in which *raise_cpu* says whether
    an unsupported notice was raised."""
    opts = an_options(tmp_path, **fields)
    with notices().run_support_notices(emitter=Recorder()) as sink:
        if raise_cpu:
            sink.raise_notices([cpu_evaluation()], raised="start")
        run_ash_scan._print_summary(results, opts, 0.0, 0)
    return _one_line(capsys.readouterr().out)


@pytest.mark.unit
@pytest.mark.usefixtures("a_run_in_its_own_directory")
class TestTheEndOfRunLine:
    def test_it_is_said_once_when_an_unsupported_notice_was_raised(
        self, tmp_path, capsys
    ):
        out = _summary(tmp_path, capsys, raise_cpu=True)

        assert out.count(END_OF_RUN) == 1
        assert "Next Steps" in out

    def test_it_comes_after_the_configuration_warnings_and_before_the_next_steps(
        self, tmp_path, capsys
    ):
        from automated_security_helper.models.asharp_model import AshAggregatedResults

        results = AshAggregatedResults()
        results.validation_checkpoints = [
            {"type": "config_warning", "message": "A planted configuration warning."}
        ]

        out = _summary(tmp_path, capsys, raise_cpu=True, results=results)

        warning = out.index("A planted configuration warning.")
        assert warning < out.index(END_OF_RUN) < out.index("Next Steps")

    def test_it_repeats_no_reason(self, tmp_path, capsys):
        out = _summary(tmp_path, capsys, raise_cpu=True)

        assert sr.REGISTER.row(CPU).message not in out

    def test_it_is_not_said_for_a_run_that_raised_nothing(self, tmp_path, capsys):
        out = _summary(tmp_path, capsys, raise_cpu=False)

        assert END_OF_RUN not in out
        assert "Next Steps" in out

    def test_it_is_not_said_for_a_degraded_notice(self, tmp_path, capsys):
        evaluation = planted_evaluation(degraded_support_row(cli=True))
        with notices().run_support_notices(emitter=Recorder()) as sink:
            sink.raise_notices([evaluation], raised="start")
            run_ash_scan._print_summary(None, an_options(tmp_path), 0.0, 0)

        out = _one_line(capsys.readouterr().out)
        assert END_OF_RUN not in out
        assert "Next Steps" in out

    def test_it_is_not_said_under_quiet(self, tmp_path, capsys):
        out = _summary(tmp_path, capsys, raise_cpu=True, quiet=True)

        assert END_OF_RUN not in out

    def test_it_is_not_said_outside_a_run(self, tmp_path, capsys):
        assert notices().current_sink() is None

        run_ash_scan._print_summary(None, an_options(tmp_path), 0.0, 0)

        out = _one_line(capsys.readouterr().out)
        assert END_OF_RUN not in out
        assert "Next Steps" in out


def _plant(tmp_path, host=None, rows=(), express_supported=None, **more):
    return write_plant(tmp_path / "plant", host, rows, express_supported, **more)


def _a_stand_in_nix(tmp_path, pythonpath, *, hand_over):
    """A ``nix`` for PATH that starts the inner scan itself, and the file it records in.

    The stand-in writes the hand-over it was started with to the file, drops
    everything up to ``--command`` and runs the rest, which is the inner ASH. It
    puts the plant back on PYTHONPATH, so the inner interpreter reads the same
    host as the outer run, whatever the outer run passed on. With ``hand_over``
    false it unsets the value before the inner run starts: the control, and what a
    Nix scan was given before the outer run handed anything over.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    record = tmp_path / "nix-record.txt"
    lines = [
        "#!/bin/sh",
        f'printf "%s" "${{{HANDOFF_ENV}-}}" > {shlex.quote(str(record))}',
        f"export PYTHONPATH={shlex.quote(pythonpath)}",
        *([] if hand_over else [f"unset {HANDOFF_ENV}"]),
        'while [ "$#" -gt 0 ] && [ "$1" != "--command" ]; do shift; done',
        "shift",
        'exec "$@"',
        "",
    ]
    stand_in = bin_dir / "nix"
    stand_in.write_text("\n".join(lines), encoding="utf-8")
    stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
    return bin_dir, record


@pytest.mark.integration
class TestTheNoticeOfAScanInAChildProcess:
    @pytest.mark.parametrize(
        "quieting",
        [[], ["--quiet"], ["--log-level", "ERROR"]],
        ids=["default", "quiet", "log-level-error"],
    )
    def test_the_reason_is_on_stderr_once_and_never_on_stdout(self, tmp_path, quieting):
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))

        result = run_a_planted_scan(tmp_path, plant, *quieting)

        assert_the_planted_scan_ran_to_its_end(result)
        reason = sr.REGISTER.row(CPU).message
        assert _one_line(result.stderr).count(reason) == 1, result.stderr
        assert reason not in _one_line(result.stdout), result.stdout

    def test_the_text_names_what_was_found_and_the_paths(self, tmp_path):
        plant = _plant(
            tmp_path,
            reading(cpu_level="compat-only", cpu_missing_flags=["avx2", "bmi2", "fma"]),
        )

        result = run_a_planted_scan(tmp_path, plant)

        err = _one_line(result.stderr)
        assert "Found: avx2, bmi2 and fma are missing" in err
        assert "Upgrade paths on this machine:" in err
        assert "Upgrade paths elsewhere (another machine or operating system):" in err
        assert "Details: https://" in err
        assert "The scan continues." in err

    def test_the_scan_goes_on_after_the_notice(self, tmp_path):
        """The mode runs after the start check: the stand-in's no-results line is
        logged, and nothing stopped the run before it."""
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))

        result = run_a_planted_scan(tmp_path, plant)

        assert sr.REGISTER.row(CPU).message in _one_line(result.stderr), result.stderr
        assert_the_planted_scan_ran_to_its_end(result)

    def test_the_reason_is_on_stderr_before_polars_is_imported(self, tmp_path):
        """A processor below polars' runtime can end the process at the import, so
        the text has to come first. The plant writes a marker line to stderr when
        polars is first looked up, and its own load is in the scan's mode, which
        runs after the start check, so the run writes the marker once. The reason is
        on stderr and the marker comes after it: nothing before the start check
        looks polars up."""
        plant = _plant(
            tmp_path, reading(cpu_level="compat-only"), polars=POLARS_IN_THE_MODE
        )

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        err = _one_line(result.stderr)
        reason = sr.REGISTER.row(CPU).message
        assert reason in err, result.stderr
        assert err.count(POLARS_IMPORT_MARKER) == 1, result.stderr
        assert err.index(reason) < err.index(POLARS_IMPORT_MARKER), result.stderr

    def test_control_a_polars_import_before_the_check_is_read_as_before_the_text(
        self, tmp_path
    ):
        """A load the plant makes as the scan module is imported, which is before the
        start check, puts the marker first. This is the control of the case above:
        it shows that the comparison of the two lines fails when polars is loaded
        before the check, so the case above passes only because the program loads
        it later."""
        plant = _plant(
            tmp_path, reading(cpu_level="compat-only"), polars=POLARS_AT_STARTUP
        )

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        err = _one_line(result.stderr)
        reason = sr.REGISTER.row(CPU).message
        assert reason in err, result.stderr
        assert err.count(POLARS_IMPORT_MARKER) == 1, result.stderr
        assert err.index(POLARS_IMPORT_MARKER) < err.index(reason), result.stderr

    def test_the_command_is_in_the_cli_text_and_not_in_the_log_file(self, tmp_path):
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        assert "polars[rtcompat]==" in result.stderr
        log = (tmp_path / "out" / "ash.log").read_text(encoding="utf-8")
        assert "unsupported configuration: " in log
        assert sr.REGISTER.row(CPU).message in log
        assert "polars[rtcompat]" not in log and "-m uv" not in log

    def test_the_compatibility_runtime_is_not_offered_to_a_homebrew_install(
        self, tmp_path
    ):
        plant = _plant(
            tmp_path, reading(cpu_level="compat-only", install_channel="brew")
        )

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        assert "rtcompat" not in result.stderr + result.stdout
        assert sr.REGISTER.row(CPU).message in _one_line(result.stderr)

    def test_an_unsupported_notice_adds_the_end_of_run_line_once(self, tmp_path):
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        assert _one_line(result.stdout).count(END_OF_RUN) == 1, result.stdout
        assert END_OF_RUN not in _one_line(result.stderr)

    def test_the_end_of_run_line_is_not_said_under_quiet(self, tmp_path):
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))

        result = run_a_planted_scan(tmp_path, plant, "--quiet")

        assert_the_planted_scan_ran_to_its_end(result)
        assert END_OF_RUN not in _one_line(result.stdout + result.stderr)

    def test_a_supported_host_prints_nothing_new(self, tmp_path):
        plant = _plant(tmp_path, reading())

        result = run_a_planted_scan(tmp_path, plant)

        assert_the_planted_scan_ran_to_its_end(result)
        output = _one_line(result.stdout + result.stderr)
        assert not re.search(r"(unsupported|degraded) configuration:", output)
        assert POLYFILL_LINE not in output
        assert END_OF_RUN not in output

    def test_a_polyfill_is_one_log_line_at_the_default_level_and_hidden_by_quiet(
        self, tmp_path
    ):
        plant = _plant(tmp_path, reading(polars_runtime="compat"))

        default = run_a_planted_scan(tmp_path, plant)
        quiet = run_a_planted_scan(tmp_path, plant, "--quiet")

        assert_the_planted_scan_ran_to_its_end(default)
        assert_the_planted_scan_ran_to_its_end(quiet)
        assert _one_line(default.stdout + default.stderr).count(POLYFILL_LINE) == 1
        assert POLYFILL_LINE not in _one_line(default.stderr)
        assert POLYFILL_LINE not in _one_line(quiet.stdout + quiet.stderr)

    def test_a_degraded_row_without_cli_is_a_warning_record_that_quiet_hides(
        self, tmp_path
    ):
        plant = _plant(
            tmp_path,
            reading(install_channel="pipx"),
            [degraded_row_without_cli()],
        )

        default = run_a_planted_scan(tmp_path, plant)
        default_log = (tmp_path / "out" / "ash.log").read_text(encoding="utf-8")
        quiet = run_a_planted_scan(tmp_path, plant, "--quiet")

        assert_the_planted_scan_ran_to_its_end(default)
        assert_the_planted_scan_ran_to_its_end(quiet)
        text = f"degraded configuration: {DEGRADED_REASON}"
        assert _one_line(default.stdout + default.stderr).count(text) == 1
        assert DEGRADED_REASON not in _one_line(default.stderr)
        assert DEGRADED_REASON not in _one_line(quiet.stdout + quiet.stderr)
        assert text in default_log


@pytest.mark.integration
class TestRowThirteenInAChildProcess:
    """``--express`` on a platform without express prints row 13 and runs cold."""

    def test_it_is_printed_once_and_the_cold_run_adds_nothing(self, tmp_path):
        plant = _plant(tmp_path, windows_reading(), express_supported=False)

        result = run_a_planted_scan(tmp_path, plant, express="yes")

        assert_the_planted_scan_ran_to_its_end(result)
        reason = sr.REGISTER.row(EXPRESS).message
        err = _one_line(result.stderr)
        assert err.count(reason) == 1, result.stderr
        assert reason not in _one_line(result.stdout), result.stdout
        assert "needs unix-domain sockets" not in err
        assert sr.REGISTER.path("wsl2").summary in err
        assert sr.REGISTER.path("linux-or-macos-host").summary in err

    def test_a_scan_that_did_not_ask_for_express_says_nothing_of_it(self, tmp_path):
        plant = _plant(tmp_path, windows_reading(), express_supported=False)

        result = run_a_planted_scan(tmp_path, plant, express="default")

        assert_the_planted_scan_ran_to_its_end(result)
        reason = sr.REGISTER.row(EXPRESS).message
        assert reason not in _one_line(result.stdout + result.stderr)


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform == "win32", reason="the stand-in nix is a shell script"
)
class TestANixScanInAChildProcess:
    """``--mode nix`` runs the scan twice: the outer run on the host, and the inner
    run in the shell. Both read the same host. The outer run prints a host row; the
    inner run used to print it again, and now is handed what the outer run showed."""

    def _scan(self, tmp_path, *, hand_over):
        plant = _plant(tmp_path, reading(cpu_level="compat-only"))
        pythonpath = checkout_env(child_environment(tmp_path, plant))["PYTHONPATH"]
        bin_dir, record = _a_stand_in_nix(tmp_path, pythonpath, hand_over=hand_over)
        result = run_planted(
            tmp_path,
            plant,
            *scan_arguments(tmp_path, "--mode", "nix"),
            extra_env={
                "PATH": os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")]),
                "ASH_NIX_FLAKE_REF": "path:/nonexistent",
            },
        )
        return result, record

    def test_the_outer_run_prints_the_row_once_and_the_inner_run_adds_nothing(
        self, tmp_path
    ):
        result, record = self._scan(tmp_path, hand_over=True)

        output = _one_line(result.stdout + result.stderr)
        # The inner run ran: the stand-in scan says it produced nothing.
        assert "produced no results" in output, output
        # The shell got the hand-over, and it names the row the outer run showed.
        handed_over = json.loads(record.read_text(encoding="utf-8"))
        assert CPU in handed_over["shown"]
        reason = sr.REGISTER.row(CPU).message
        assert _one_line(result.stderr).count(reason) == 1, result.stderr
        assert "Traceback" not in result.stdout + result.stderr

    def test_without_the_hand_over_the_inner_run_says_the_row_again(self, tmp_path):
        """The control: the planted host reaches the inner run, so one that is handed
        nothing prints the row too, which is how the scan above could print it twice."""
        result, record = self._scan(tmp_path, hand_over=False)

        assert json.loads(record.read_text(encoding="utf-8"))["shown"]
        reason = sr.REGISTER.row(CPU).message
        assert _one_line(result.stderr).count(reason) == 2, result.stderr
        assert "Traceback" not in result.stdout + result.stderr


@pytest.mark.unit
def test_the_scan_module_imports_the_notices_only_inside_a_function():
    """`ash --version` imports this module and must not import the register or the host
    reader with it: the notices are imported where a scan raises one."""
    import ast
    from pathlib import Path

    tree = ast.parse(Path(run_ash_scan.__file__).read_text(encoding="utf-8"))
    named = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            named.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            named.append(node.module or "")
            named.extend(alias.name for alias in node.names)

    assert not [
        name
        for name in named
        if any(
            word in name
            for word in ("support_notices", "support_register", "host_facts")
        )
    ], named


@pytest.mark.unit
def test_the_host_the_plant_describes_is_one_the_register_calls_supported():
    """The control of the child runs above: with nothing planted below the supported
    configuration, the register raises no start row for the reading they start from."""
    from automated_security_helper.core.support_notices import start_facts

    facts = start_facts(host_reading(), run_mode="local")

    assert sr.REGISTER.evaluate(facts, "ash", notify=sr.Notify.START) == ()
