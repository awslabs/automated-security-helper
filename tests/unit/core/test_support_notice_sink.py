"""The run's support-notice sink: what it prints, logs and records, and when.

Why this exists
---------------
A scan can meet a configuration ASH supports only in part: a processor older than
the one polars' default runtime is built for, a run translated by Rosetta, a scanner
sandbox that container mode does not apply. The support register
(``base/support_register.py``) declares each such row, and the sink in
``core/support_notices.py`` is the one place a run turns a matched row into text:

* an unsupported row, and a degraded row with ``cli=True``, are written straight to
  stderr, so ``--quiet`` and ``--log-level ERROR`` cannot hide them;
* any other degraded row is one WARNING log record, and every polyfilled row of a
  raise is named in one INFO line;
* every notice also goes to the run's log files in a one-line form that holds no
  command, and into the results unless its row says ``results=False``;
* a row prints once per run, and the ids a caller says are shown already are not
  printed again.

Every case here plants what it needs: a host reading, a recording emitter and, where
the shipped register has no row of the shape, a planted row. Nothing reads the machine
it runs on, and nothing is printed to the real stderr except where a case captures it.
"""

from __future__ import annotations

import contextvars
import importlib
import json
import logging
import sys
import threading
from dataclasses import replace
from itertools import count

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.core.constants import ASH_DOCS_URL

pytestmark = pytest.mark.unit

CPU = "host.cpu.below-polars-runtime"
COMPAT_RUNTIME = "host.cpu.polars-compat-runtime"
ROSETTA = "host.translation.rosetta"
EXPRESS = "host.express.unavailable"
NIX_ON_WINDOWS = "host.mode.nix-on-windows"
CONTAINER_SANDBOX = "host.sandbox.not-applied-in-container"

_names = count()


def notices():
    """The module under test, imported when a case runs, so a module that does not
    exist yet fails each case on its own instead of the whole file at collection."""
    return importlib.import_module("automated_security_helper.core.support_notices")


class Recorder:
    """An emitter that keeps what it is given, in order."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, int | None, str]] = []

    def stderr(self, text: str) -> None:
        self.calls.append(("stderr", None, text))

    def log(self, level: int, text: str) -> None:
        self.calls.append(("log", level, text))

    def log_file(self, level: int, text: str) -> None:
        self.calls.append(("log_file", level, text))

    def texts(self, kind: str) -> list[str]:
        return [text for name, _, text in self.calls if name == kind]

    def levels(self, kind: str) -> list[int | None]:
        return [level for name, level, _ in self.calls if name == kind]


def facts(**overrides: str) -> sr.HostFacts:
    """The reference host (Linux, amd64, a full processor) with *overrides* on it."""
    return sr.settle(replace(sr.REFERENCE_FACTS, **overrides))


def reading(**overrides):
    """A host reading of a supported Linux machine, with *overrides* on it."""
    from automated_security_helper.utils.host_facts import HostReading

    fields = {
        "os": "linux",
        "host_os": "linux",
        "os_release": "Planted Linux 1",
        "arch": "amd64",
        "translation": "native",
        "cpu_level": "full",
        "polars_runtime": "runtime-32",
        "libc": "glibc",
        "python_in_range": "yes",
        "python_build": "standard",
        "install_channel": "uv-tool",
        "wsl": "no",
        "express_available": "yes",
    }
    fields.update(overrides)
    return HostReading(**fields)


def windows_reading(**overrides):
    return reading(
        os="windows",
        host_os="windows",
        os_release="Planted Windows 11",
        libc="n/a",
        wsl="n/a",
        express_available="no",
        **overrides,
    )


def start_evaluations(host: sr.HostFacts | None = None, register=None, **overrides):
    """The START rows of the ASH scope that match *host*, by row id."""
    host = host or facts(**overrides)
    return {
        item.row.id: item
        for item in (register or sr.REGISTER).evaluate(
            host, "ash", notify=sr.Notify.START
        )
    }


def cpu_evaluation(**overrides):
    return start_evaluations(cpu_level="compat-only", **overrides)[CPU]


def planted_row(**overrides) -> sr.SupportRow:
    fields = {
        "id": "host.test.planted",
        "scope": "ash",
        "dimension": "platform",
        "match": sr.Match(),
        "level": sr.SupportLevel.UNSUPPORTED,
        "behavior": sr.Behavior.CONTINUES,
        "notify": sr.Notify.START,
        "reason": "A planted configuration that ASH does not support.",
        "cell": "planted configuration",
        "paths": ("ci-runner",),
    }
    fields.update(overrides)
    return sr.SupportRow(**fields)


def planted_evaluation(row: sr.SupportRow, paths=(), polyfill=None):
    return sr.Evaluation(
        row=row, facts=facts(), paths=tuple(paths), polyfill=polyfill, matched={}
    )


def a_degraded_row_without_cli(row_id: str = "host.test.degraded") -> sr.SupportRow:
    return planted_row(
        id=row_id,
        level=sr.SupportLevel.DEGRADED,
        reason="A planted configuration that loses a planted function.",
        lost="A planted configuration that loses a planted function.",
        cli=False,
    )


def matching_facts(row: sr.SupportRow) -> sr.HostFacts:
    """Facts that match *row*: the first token of each fact it constrains."""
    return facts(**{name: tokens[0] for name, tokens in row.match.constraints()})


@pytest.fixture(autouse=True)
def _the_app_has_handed_over_its_declarations():
    """The notices build the commands they print from what ``cli.main`` registers when
    it is imported, and nothing else in this module loads it. Each case imports it
    first, as the CLI does before any run, so this file run alone sees what a full run
    sees."""
    importlib.import_module("automated_security_helper.cli.main")


@pytest.fixture
def an_installed_polars(monkeypatch):
    """Polars at a version that is not the installed one, and an install command that
    names no interpreter, so no case reads the machine it runs on."""
    monkeypatch.setattr(notices(), "installed_version", lambda name: "9.8.7")
    monkeypatch.setattr(
        "automated_security_helper.utils.ash_install.install_command",
        lambda *requirements: "planted-install " + " ".join(requirements),
    )


class TestTheTextTheCliPrints:
    def test_the_notice_is_laid_out_in_the_order_the_text_is_specified(
        self, an_installed_polars
    ):
        n = notices()
        evaluation = cpu_evaluation()
        row = evaluation.row
        found = "avx2, bmi2 and fma are missing (polars-runtime-32 9.8.7)."

        lines = n.render_cli(evaluation, found=found).splitlines()

        here = [path for path in evaluation.paths if path.kind.here]
        elsewhere = [path for path in evaluation.paths if not path.kind.here]
        assert [path.id for path in here] == ["polars-compat-runtime"]
        assert len(elsewhere) == 3
        assert lines[0] == f"ASH: unsupported configuration: {row.message}"
        assert lines[1] == f"  Found: {found}"
        assert lines[2] == "  Upgrade paths on this machine:"
        assert lines[3] == f"    - {here[0].summary}"
        assert lines[4].startswith("        ")
        assert "polars[rtcompat]==9.8.7" in lines[4]
        assert (
            lines[5]
            == "  Upgrade paths elsewhere (another machine or operating system):"
        )
        assert lines[6:9] == [f"    - {path.summary}" for path in elsewhere]
        assert lines[9] == f"  Details: {n.docs_url(row.docs)}"
        assert lines[10] == "  The scan continues."
        assert len(lines) == 11

    def test_a_row_that_records_nothing_found_has_no_found_line(
        self, an_installed_polars
    ):
        n = notices()

        lines = n.render_cli(cpu_evaluation()).splitlines()

        assert not any(line.startswith("  Found:") for line in lines)
        assert lines[1] == "  Upgrade paths on this machine:"

    def test_a_group_with_no_offered_path_is_left_out(self, an_installed_polars):
        n = notices()
        # A processor below polars' compatibility runtime too: that runtime is no
        # way out, so nothing is offered on this machine.
        evaluation = start_evaluations(
            polars_runtime="compat", cpu_level="below-compat"
        )["host.cpu.below-polars-compat"]
        assert not [path for path in evaluation.paths if path.kind.here]

        text = n.render_cli(evaluation)

        assert "Upgrade paths on this machine:" not in text
        assert "Upgrade paths elsewhere (another machine or operating system):" in text

    def test_the_details_link_joins_the_docs_site_and_the_rows_section(self):
        n = notices()
        row = planted_row(id="host.test.anchor")

        assert n.docs_url(row.docs) == (
            f"{ASH_DOCS_URL}/how-to/supported-configurations/#host-test-anchor"
        )
        assert (
            f"  Details: {n.docs_url(row.docs)}"
            in n.render_cli(planted_evaluation(row)).splitlines()
        )

    def test_every_rows_link_is_the_registers_page_at_the_rows_own_section(self):
        # The notice writes the page out as a literal (the docs-links check reads
        # it there), so this holds that literal to the page the register names.
        n = notices()
        page = sr.DOCS_PAGE.removesuffix(".md")

        for row in sr.REGISTER.rows:
            anchor = row.docs.partition("#")[2]
            assert anchor, row.id
            assert n.docs_url(row.docs) == f"{ASH_DOCS_URL}/{page}/#{anchor}", row.id

    def test_a_row_that_offers_no_path_says_so_in_place_of_the_groups(self):
        n = notices()
        evaluation = start_evaluations(express_requested="yes", express_available="no")[
            EXPRESS
        ]
        # The register offers WSL and a Linux or macOS host to a Windows or other
        # host only, so a Linux host is offered nothing.
        assert evaluation.paths == ()

        lines = n.render_cli(evaluation).splitlines()

        assert lines[0] == f"ASH: degraded configuration: {evaluation.row.message}"
        assert "  No upgrade path is declared for this configuration." in lines
        assert not any("Upgrade paths" in line for line in lines)

    @pytest.mark.parametrize(
        ("behavior", "scope", "last_line"),
        [
            (sr.Behavior.CONTINUES, "ash", "The scan continues."),
            (sr.Behavior.REFUSES, "ash", "ASH stops here."),
            (sr.Behavior.SKIPS_SCANNER, "semgrep", "semgrep is skipped."),
            (sr.Behavior.SCANNER_MISSING, "semgrep", "semgrep is not run."),
            (sr.Behavior.SCANNER_ERROR, "semgrep", "semgrep reports an error."),
        ],
    )
    def test_the_last_line_says_what_ash_does(self, behavior, scope, last_line):
        n = notices()
        row = planted_row(behavior=behavior, scope=scope)

        lines = n.render_cli(planted_evaluation(row)).splitlines()

        assert lines[-1] == f"  {last_line}"

    def test_every_start_row_of_the_register_is_ascii_in_both_forms(
        self, an_installed_polars
    ):
        n = notices()
        rows = [
            row
            for row in sr.REGISTER.rows
            if row.scope == "ash" and row.notify is sr.Notify.START
        ]
        assert len(rows) >= 9, [row.id for row in rows]
        for row in rows:
            evaluations = start_evaluations(host=matching_facts(row))
            assert row.id in evaluations, row.id
            evaluation = evaluations[row.id]
            for text in (
                n.render_cli(evaluation, found="a planted found text."),
                n.render_log_line(evaluation),
            ):
                assert text.isascii(), (row.id, text)
        polyfilled = evaluations_of(COMPAT_RUNTIME)
        assert n.render_polyfill_line(polyfilled).isascii()


def evaluations_of(*row_ids: str):
    """The evaluations of *row_ids*, each on facts that match it."""
    found = []
    for row_id in row_ids:
        row = sr.REGISTER.row(row_id)
        found.append(start_evaluations(host=matching_facts(row))[row_id])
    return found


class TestTheOneLineForm:
    def test_it_reads_level_reason_paths_and_link(self, an_installed_polars):
        n = notices()
        evaluation = cpu_evaluation()
        row = evaluation.row
        summaries = "; ".join(path.summary.rstrip(".") for path in evaluation.paths)

        assert n.render_log_line(evaluation) == (
            f"unsupported configuration: {row.message} "
            f"Upgrade paths: {summaries}. Details: {n.docs_url(row.docs)}"
        )

    def test_a_row_with_no_path_says_so(self):
        n = notices()
        evaluation = start_evaluations(express_requested="yes", express_available="no")[
            EXPRESS
        ]

        assert n.render_log_line(evaluation) == (
            f"degraded configuration: {evaluation.row.message} "
            f"No upgrade path is declared for this configuration. "
            f"Details: {n.docs_url(evaluation.row.docs)}"
        )

    def test_it_holds_no_command(self, an_installed_polars):
        n = notices()
        line = n.render_log_line(cpu_evaluation())

        assert "\n" not in line
        # The register's own summary names the extra in words ("its rtcompat extra");
        # what must not reach a log file is the command that installs it.
        for command_text in ("-m uv", "pip install", "polars[rtcompat]", "--python"):
            assert command_text not in line, line

    def test_the_polyfill_line_names_each_stand_in_and_links_each_row(self):
        n = notices()
        (compat,) = evaluations_of(COMPAT_RUNTIME)
        powershell = evaluations_of("host.shell.powershell-5")[0]

        one = n.render_polyfill_line([compat])
        both = n.render_polyfill_line([compat, powershell])

        assert one == (
            f"ASH: running with polyfills: {compat.polyfill.cell}. "
            f"Details: {n.docs_url(compat.row.docs)}"
        )
        assert "\n" not in both
        assert both.startswith("ASH: running with polyfills: ")
        assert compat.polyfill.cell in both and powershell.polyfill.cell in both
        assert n.docs_url(compat.row.docs) in both
        assert n.docs_url(powershell.row.docs) in both


class TestTheChannels:
    def test_an_unsupported_row_goes_to_stderr_and_one_line_to_the_log_file(
        self, an_installed_polars
    ):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        evaluation = cpu_evaluation()
        found = {CPU: "avx2 is missing."}

        raised = sink.raise_notices([evaluation], raised="start", found=found)

        assert raised == (evaluation,)
        assert recorder.texts("stderr") == [n.render_cli(evaluation, found=found[CPU])]
        assert recorder.texts("log_file") == [n.render_log_line(evaluation)]
        assert recorder.levels("log_file") == [logging.WARNING]
        assert recorder.texts("log") == []

    def test_a_degraded_row_with_cli_true_goes_to_stderr_too(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        row = sr.REGISTER.row(ROSETTA)
        assert row.cli is True
        (evaluation,) = evaluations_of(ROSETTA)

        sink.raise_notices([evaluation], raised="start")

        assert recorder.texts("stderr") == [n.render_cli(evaluation)]
        assert recorder.levels("log_file") == [logging.WARNING]
        assert recorder.texts("log") == []

    def test_a_degraded_row_without_cli_is_one_warning_log_record(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        evaluation = planted_evaluation(a_degraded_row_without_cli())

        sink.raise_notices([evaluation], raised="start")

        assert recorder.texts("stderr") == []
        assert recorder.calls == [
            ("log", logging.WARNING, n.render_log_line(evaluation))
        ]

    def test_every_polyfill_of_a_raise_is_one_info_line(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        compat, powershell = evaluations_of(COMPAT_RUNTIME, "host.shell.powershell-5")

        sink.raise_notices([compat, powershell], raised="start")

        assert recorder.calls == [
            ("log", logging.INFO, n.render_polyfill_line([compat, powershell]))
        ]

    def test_a_raise_of_mixed_levels_writes_each_row_by_its_own_channel(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        degraded = planted_evaluation(a_degraded_row_without_cli())
        (compat,) = evaluations_of(COMPAT_RUNTIME)
        unsupported = cpu_evaluation()

        sink.raise_notices([unsupported, degraded, compat], raised="start")

        assert [name for name, _, _ in recorder.calls] == [
            "stderr",
            "log_file",
            "log",
            "log",
        ]
        assert recorder.levels("log") == [logging.WARNING, logging.INFO]


class TestOncePerRun:
    def test_a_row_raised_twice_prints_once_whether_at_start_or_at_a_decision(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        evaluation = cpu_evaluation()

        first = sink.raise_notices([evaluation], raised="start")
        second = sink.raise_notices([evaluation], raised="decision")

        assert (first, second) == ((evaluation,), ())
        assert len(recorder.texts("stderr")) == 1
        (record,) = sink.records()
        assert record.raised == "start"

    def test_an_id_the_caller_says_is_shown_is_not_printed_but_is_recorded(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(shown=[CPU], emitter=recorder)

        raised = sink.raise_notices([cpu_evaluation()], raised="start")

        assert raised == ()
        assert recorder.calls == []
        assert [record.id for record in sink.records()] == [CPU]

    def test_the_shown_ids_are_those_given_and_those_printed(self):
        n = notices()
        sink = n.SupportNoticeSink(shown=["host.other.row"], emitter=Recorder())

        sink.raise_notices([cpu_evaluation()], raised="start")

        assert sink.shown == frozenset({"host.other.row", CPU})


class TestTheRecordsForTheResults:
    def test_a_record_holds_the_row_the_facts_it_matched_and_the_paths(
        self, an_installed_polars
    ):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())
        evaluation = cpu_evaluation()
        row = evaluation.row

        sink.raise_notices(
            [evaluation], raised="start", found={CPU: "avx2 is missing."}
        )

        (record,) = sink.records()
        assert record.id == CPU
        assert record.scope == "ash"
        assert record.dimension == "cpu"
        assert record.level == "unsupported"
        assert record.behavior == "continues"
        assert record.message == row.message
        assert record.polyfill is None
        assert record.found == "avx2 is missing."
        assert record.facts == {
            "arch": "amd64",
            "polars_runtime": "runtime-32",
            "cpu_level": "compat-only",
        }
        assert record.raised == "start"
        assert record.docs == row.docs
        assert [path.id for path in record.paths] == [
            "polars-compat-runtime",
            "x86-host-with-features",
            "arm64-host",
            "ci-runner",
        ]
        assert [path.group for path in record.paths] == [
            "this-machine",
            "elsewhere",
            "elsewhere",
            "elsewhere",
        ]
        for path in record.paths:
            declared = sr.REGISTER.path(path.id)
            assert (path.kind, path.summary, path.docs) == (
                declared.kind.value,
                declared.summary,
                declared.docs,
            )

    def test_a_polyfill_record_names_the_polyfill_and_has_no_paths(self):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())
        (compat,) = evaluations_of(COMPAT_RUNTIME)

        sink.raise_notices([compat], raised="start")

        (record,) = sink.records()
        assert record.level == "polyfilled"
        assert record.polyfill == "polars-compat-runtime"
        assert record.paths == []

    def test_a_decision_row_is_recorded_as_one(self):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())

        sink.raise_notices(
            [planted_evaluation(a_degraded_row_without_cli())], raised="decision"
        )

        assert [record.raised for record in sink.records()] == ["decision"]

    def test_the_start_rows_come_first_and_the_decision_rows_follow_by_row_id(self):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())
        later = planted_evaluation(a_degraded_row_without_cli("host.test.b"))
        earlier = planted_evaluation(a_degraded_row_without_cli("host.test.a"))

        sink.raise_notices([later], raised="decision")
        sink.raise_notices([cpu_evaluation()], raised="start")
        sink.raise_notices([earlier], raised="decision")

        assert [record.id for record in sink.records()] == [
            CPU,
            "host.test.a",
            "host.test.b",
        ]

    def test_two_runs_that_met_the_same_decisions_write_the_same_list(self):
        n = notices()
        ids = ["host.test.c", "host.test.a", "host.test.b"]
        written = []
        for order in (ids, ids[::-1]):
            sink = n.SupportNoticeSink(emitter=Recorder())
            for row_id in order:
                sink.raise_notices(
                    [planted_evaluation(a_degraded_row_without_cli(row_id))],
                    raised="decision",
                )
            written.append([record.id for record in sink.records()])

        assert written[0] == written[1] == sorted(ids)

    def test_the_start_rows_keep_the_order_they_were_raised_in(self):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())
        later = planted_evaluation(a_degraded_row_without_cli("host.test.b"))
        earlier = planted_evaluation(a_degraded_row_without_cli("host.test.a"))

        sink.raise_notices([later], raised="start")
        sink.raise_notices([earlier], raised="start")

        assert [record.id for record in sink.records()] == [
            "host.test.b",
            "host.test.a",
        ]

    def test_a_row_that_keeps_itself_out_of_the_results_is_printed_and_not_recorded(
        self,
    ):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        evaluation = start_evaluations(express_requested="yes", express_available="no")[
            EXPRESS
        ]
        assert evaluation.row.results is False

        sink.raise_notices([evaluation], raised="start")

        assert recorder.texts("stderr") == [n.render_cli(evaluation)]
        assert sink.records() == []

    def test_no_record_holds_a_command_a_host_name_a_user_name_or_a_path(
        self, an_installed_polars, monkeypatch
    ):
        n = notices()
        # The command the CLI prints, planted so that it names an interpreter under a
        # user's home, a user and a host: what must stay out of a shared results file.
        monkeypatch.setattr(
            "automated_security_helper.utils.ash_install.install_command",
            lambda *requirements: (
                "/Users/planted-user/.local/bin/planted-python -m planted-install "
                + " ".join(requirements)
                + " --index https://planted-host.example/simple"
            ),
        )
        evaluation = cpu_evaluation()
        # Control: the planted command is what the CLI text carries, so a record that
        # held the command would hold this.
        assert "planted-install" in n.render_cli(evaluation)
        sink = n.SupportNoticeSink(emitter=Recorder())

        sink.raise_notices([evaluation], raised="start")

        dumped = json.dumps(
            [record.model_dump(mode="json") for record in sink.records()]
        )
        for planted in (
            "planted-install",
            "planted-python",
            "planted-user",
            "planted-host",
            "polars[rtcompat]",
            "uv pip install",
        ):
            assert planted not in dumped, planted
        assert sys.executable not in dumped
        for record in sink.records():
            # Only what the register declares, and what the caller found.
            assert record.message == sr.REGISTER.row(record.id).message
            for path in record.paths:
                assert path.summary == sr.REGISTER.path(path.id).summary

    def test_a_found_text_that_holds_a_local_path_is_dropped_and_the_notice_kept(
        self, tmp_path
    ):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        sink.raise_notices(
            [cpu_evaluation()], raised="start", found={CPU: f"read {tmp_path}"}
        )

        (record,) = sink.records()

        assert record.id == CPU
        assert record.found is None
        (warning,) = recorder.texts("log")
        assert CPU in warning and "without its Found text" in warning
        assert str(tmp_path) not in warning

    def test_a_notice_the_model_refuses_is_left_out_and_the_others_are_kept(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        healthy = planted_evaluation(a_degraded_row_without_cli("host.test.healthy"))
        unrecordable = sr.Evaluation(
            row=a_degraded_row_without_cli("host.test.unrecordable"),
            facts=facts(),
            paths=(),
            polyfill=None,
            matched={"arch": "/Users/planted-user/arch"},
        )
        sink.raise_notices([cpu_evaluation()], raised="start")
        sink.raise_notices([unrecordable], raised="decision")
        sink.raise_notices(
            [healthy], raised="decision", found={"host.test.healthy": "a tool said no."}
        )

        records = sink.records()

        assert [record.id for record in records] == [CPU, "host.test.healthy"]
        assert records[1].found == "a tool said no."
        (warning,) = [
            text for text in recorder.texts("log") if "left out of the results" in text
        ]
        assert "host.test.unrecordable" in warning
        assert "/Users/planted-user" not in warning

    def test_a_refusal_is_said_once_however_often_the_records_are_read(self, tmp_path):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        sink.raise_notices(
            [cpu_evaluation()], raised="start", found={CPU: f"read {tmp_path}"}
        )

        for _ in range(3):
            sink.records()

        assert len(recorder.texts("log")) == 1

    def test_it_says_when_an_unsupported_notice_was_raised(self):
        n = notices()
        sink = n.SupportNoticeSink(emitter=Recorder())
        assert sink.unsupported_raised is False

        sink.raise_notices(
            [planted_evaluation(a_degraded_row_without_cli())], raised="start"
        )
        assert sink.unsupported_raised is False

        sink.raise_notices([cpu_evaluation()], raised="start")
        assert sink.unsupported_raised is True

    def test_an_unsupported_notice_the_host_shown_still_counts_for_the_end_of_run_line(
        self,
    ):
        n = notices()
        sink = n.SupportNoticeSink(shown=[CPU], emitter=Recorder())

        sink.raise_notices([cpu_evaluation()], raised="start")

        assert sink.unsupported_raised is True


class TestTheStartCheck:
    def test_a_supported_host_prints_and_records_nothing(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)

        raised = n.check_start("local", reading=reading(), sink=sink)

        assert raised == ()
        assert recorder.calls == []
        assert sink.records() == []

    def test_a_processor_below_polars_runtime_raises_the_cpu_row_with_what_is_missing(
        self, monkeypatch
    ):
        n = notices()
        monkeypatch.setattr(n, "installed_version", lambda name: "9.8.7")
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        host = reading(
            cpu_level="compat-only", cpu_missing_flags=("avx2", "bmi2", "fma")
        )

        raised = n.check_start("local", reading=host, sink=sink)

        assert [item.row.id for item in raised] == [CPU]
        (text,) = recorder.texts("stderr")
        lines = text.splitlines()
        assert lines[0] == (
            f"ASH: unsupported configuration: {sr.REGISTER.row(CPU).message}"
        )
        assert lines[1] == (
            "  Found: avx2, bmi2 and fma are missing (polars-runtime-32 9.8.7)."
        )

    @pytest.mark.parametrize(
        ("flags", "words"),
        [
            (("avx2",), "avx2 is missing"),
            (("avx2", "fma"), "avx2 and fma are missing"),
            (("avx2", "bmi2", "fma"), "avx2, bmi2 and fma are missing"),
        ],
    )
    def test_the_missing_flags_are_named_as_a_phrase(self, flags, words, monkeypatch):
        n = notices()
        monkeypatch.setattr(n, "installed_version", lambda name: None)
        host = reading(cpu_level="compat-only", cpu_missing_flags=flags)
        (evaluation,) = [
            item
            for item in n.check_start(
                "local", reading=host, sink=n.SupportNoticeSink(emitter=Recorder())
            )
            if item.row.id == CPU
        ]

        assert n.found_for(evaluation, host) == f"{words}."

    def test_the_python_row_names_the_version_and_the_range(self):
        n = notices()
        host = reading(
            python_in_range="no", python_version="3.9.2", requires_python=">=3.11,<3.14"
        )
        evaluation = start_evaluations(host=n.start_facts(host, run_mode="local"))[
            "host.python.outside-requires"
        ]

        assert n.found_for(evaluation, host) == (
            "Python 3.9.2; ASH declares >=3.11,<3.14."
        )

    def test_a_polyfill_is_one_info_line_and_nothing_on_stderr(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        host = reading(polars_runtime="compat")

        raised = n.check_start("local", reading=host, sink=sink)

        assert [item.row.id for item in raised] == [COMPAT_RUNTIME]
        assert recorder.texts("stderr") == []
        assert recorder.levels("log") == [logging.INFO]
        assert recorder.texts("log")[0].startswith("ASH: running with polyfills: ")

    def test_the_run_mode_is_a_fact_of_the_check(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)

        n.check_start("container", reading=reading(), sink=sink)
        assert recorder.calls == []

        raised = n.check_start(
            "container", sandbox_mode="auto", reading=reading(), sink=sink
        )
        assert [item.row.id for item in raised] == [CONTAINER_SANDBOX]

    def test_a_refusal_is_left_to_the_code_that_refuses(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)

        raised = n.check_start("nix", reading=windows_reading(), sink=sink)

        assert raised == ()
        assert recorder.calls == []
        assert sink.records() == []

    def test_a_register_that_raises_stops_nothing_and_raises_no_notice(self):
        n = notices()

        class Broken:
            def evaluate(self, *args, **kwargs):
                raise RuntimeError("a planted evaluation failure")

        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)

        raised = n.check_start("local", reading=reading(), register=Broken(), sink=sink)

        assert raised == ()
        assert recorder.calls == []

    def test_a_reader_that_raises_stops_nothing_and_raises_no_notice(self, monkeypatch):
        n = notices()
        from automated_security_helper.utils import host_facts

        def failing(sources=None, *, express_supported=None):
            raise OSError("a planted read failure")

        monkeypatch.setattr(host_facts, "read_host_facts", failing)
        recorder = Recorder()

        raised = n.check_start("local", sink=n.SupportNoticeSink(emitter=recorder))

        assert raised == ()
        assert recorder.calls == []

    def test_the_check_reads_the_reader_the_module_exposes(self, monkeypatch):
        """A test, or a child process, plants the host by replacing the one reader."""
        n = notices()
        from automated_security_helper.utils import host_facts

        monkeypatch.setattr(
            host_facts,
            "read_host_facts",
            lambda sources=None, *, express_supported=None: reading(
                cpu_level="compat-only"
            ),
        )
        recorder = Recorder()

        raised = n.check_start("local", sink=n.SupportNoticeSink(emitter=recorder))

        assert [item.row.id for item in raised] == [CPU]


class TestARowRaisedWhereTheDecisionIsMade:
    def test_it_prints_once_and_says_whether_it_did(self):
        n = notices()
        recorder = Recorder()
        sink = n.SupportNoticeSink(emitter=recorder)
        host = facts(run_mode="container", sandbox_mode="auto")

        first = n.raise_row(
            CONTAINER_SANDBOX,
            host,
            found="the scanner sandbox (auto) was requested.",
            raised="start",
            sink=sink,
        )
        second = n.raise_row(CONTAINER_SANDBOX, host, raised="start", sink=sink)

        assert (first, second) == (True, False)
        (text,) = recorder.texts("stderr")
        assert text.splitlines()[0] == (
            f"ASH: degraded configuration: {sr.REGISTER.row(CONTAINER_SANDBOX).message}"
        )
        assert "  Found: the scanner sandbox (auto) was requested." in text.splitlines()

    def test_a_row_the_facts_do_not_match_is_not_raised(self):
        n = notices()
        recorder = Recorder()

        raised = n.raise_row(
            CONTAINER_SANDBOX,
            facts(run_mode="local"),
            sink=n.SupportNoticeSink(emitter=recorder),
        )

        assert raised is False
        assert recorder.calls == []

    def test_with_no_run_sink_bound_it_still_prints(self, capsys):
        n = notices()
        assert n.current_sink() is None

        raised = n.raise_row(
            CONTAINER_SANDBOX, facts(run_mode="container", sandbox_mode="named")
        )

        assert raised is True
        assert sr.REGISTER.row(CONTAINER_SANDBOX).message in " ".join(
            capsys.readouterr().err.split()
        )


class TestTheSinkBelongsToTheRun:
    def test_a_run_binds_its_sink_and_a_nested_run_joins_it(self):
        n = notices()
        assert n.current_sink() is None

        with n.run_support_notices(emitter=Recorder()) as outer:
            assert n.current_sink() is outer
            with n.run_support_notices() as inner:
                assert inner is outer
            assert n.current_sink() is outer

        assert n.current_sink() is None

    def test_the_sink_comes_off_when_the_run_raises(self):
        n = notices()

        with pytest.raises(RuntimeError):
            with n.run_support_notices(emitter=Recorder()):
                raise RuntimeError("a run that fails")

        assert n.current_sink() is None

    def test_two_runs_do_not_share_what_one_raised(self):
        n = notices()
        with n.run_support_notices(emitter=Recorder()) as first:
            first.raise_notices([cpu_evaluation()], raised="start")
        with n.run_support_notices(emitter=Recorder()) as second:
            pass

        assert [record.id for record in first.records()] == [CPU]
        assert second.records() == []


class TestAnEngineRecordsIntoAScopeOfTheRun:
    def test_the_scope_is_a_sink_of_its_own_and_the_runs_comes_back(self):
        n = notices()

        with n.run_support_notices(emitter=Recorder()) as run:
            with n.engine_run_scope() as scope:
                assert scope is not run
                assert n.current_sink() is scope
            assert n.current_sink() is run

        assert n.current_sink() is None

    def test_it_holds_the_rows_raised_at_the_start_and_none_raised_at_a_decision(self):
        n = notices()
        before = planted_evaluation(a_degraded_row_without_cli("host.test.before"))
        inside = planted_evaluation(a_degraded_row_without_cli("host.test.inside"))

        with n.run_support_notices(emitter=Recorder()) as run:
            run.raise_notices([cpu_evaluation()], raised="start")
            run.raise_notices([before], raised="decision")
            with n.engine_run_scope() as scope:
                assert [record.id for record in scope.records()] == [CPU]
                scope.raise_notices([inside], raised="decision")
                assert [record.id for record in scope.records()] == [
                    CPU,
                    "host.test.inside",
                ]

            assert [record.id for record in run.records()] == [CPU, "host.test.before"]

    def test_two_scopes_that_raise_one_row_print_it_once_and_each_records_it(self):
        n = notices()
        recorder = Recorder()
        evaluation = planted_evaluation(a_degraded_row_without_cli())

        with n.run_support_notices(emitter=recorder) as run:
            with n.engine_run_scope() as one:
                printed = one.raise_notices([evaluation], raised="decision")
            with n.engine_run_scope() as two:
                printed_again = two.raise_notices([evaluation], raised="decision")

        assert (printed, printed_again) == ((evaluation,), ())
        assert len(recorder.texts("log")) == 1
        assert run.shown == frozenset({evaluation.row.id})
        assert [record.id for record in one.records()] == [evaluation.row.id]
        assert [record.id for record in two.records()] == [evaluation.row.id]

    def test_an_unsupported_row_raised_in_a_scope_counts_for_the_run(self):
        n = notices()

        with n.run_support_notices(emitter=Recorder()) as run:
            with n.engine_run_scope() as scope:
                scope.raise_notices([cpu_evaluation()], raised="decision")
                assert scope.unsupported_raised is True

            assert run.unsupported_raised is True

    def test_with_no_run_sink_bound_the_scope_prints_as_a_run_does(self, capsys):
        n = notices()
        assert n.current_sink() is None

        with n.engine_run_scope() as scope:
            scope.raise_notices([cpu_evaluation()], raised="decision")
            scope.raise_notices([cpu_evaluation()], raised="decision")
            assert [record.id for record in scope.records()] == [CPU]

        said = " ".join(capsys.readouterr().err.split())
        assert said.count("unsupported configuration:") == 1, said
        assert n.current_sink() is None

    def test_a_thread_started_without_the_context_has_no_sink(self):
        n = notices()
        seen: list[object] = []
        with n.run_support_notices(emitter=Recorder()):
            thread = threading.Thread(target=lambda: seen.append(n.current_sink()))
            # Started from an empty context, so whether the interpreter lets a new
            # thread inherit its starter's context (Python 3.14 does on a free-threaded
            # build, and with -X thread_inherit_context=1) does not decide the case.
            contextvars.Context().run(thread.start)
            thread.join(30)

        assert seen == [None]
        assert contextvars.Context().run(n.current_sink) is None

    def test_a_thread_given_a_copy_of_the_context_shares_the_sink(self):
        n = notices()
        seen: list[object] = []
        with n.run_support_notices(emitter=Recorder()) as sink:
            context = contextvars.copy_context()
            thread = threading.Thread(
                target=lambda: context.run(lambda: seen.append(n.current_sink()))
            )
            thread.start()
            thread.join(30)

        assert seen == [sink]

    def test_threads_raising_the_same_row_print_it_once(self):
        n = notices()
        recorder = Recorder()
        host = facts(run_mode="container", sandbox_mode="named")
        arrive_together = threading.Barrier(8)

        def raise_the_row() -> None:
            arrive_together.wait(30)
            # No sink handed over: the row finds the run's sink the way a decision
            # site in a worker pool does, through the context it was started with.
            n.raise_row(CONTAINER_SANDBOX, host, raised="decision")

        with n.run_support_notices(emitter=recorder) as sink:
            # One copy of the context for each thread, made here: one context cannot be
            # entered by two threads at once, and a copy made inside a thread would be
            # that thread's own empty one.
            threads = [
                threading.Thread(
                    target=contextvars.copy_context().run, args=(raise_the_row,)
                )
                for _ in range(8)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)

        assert not any(thread.is_alive() for thread in threads)
        printed = recorder.texts("stderr") + recorder.texts("log")
        assert len(printed) == 1, printed
        assert [record.id for record in sink.records()] == [CONTAINER_SANDBOX]


class TestTheLogFile:
    def _logger(self, tmp_path):
        from automated_security_helper.utils.log import get_logger

        name = f"ash-support-notice-{next(_names)}"
        logger = get_logger(
            name=name,
            level=logging.INFO,
            output_dir=tmp_path,
            show_progress=False,
            use_color=False,
        )
        return name, logger

    def _close(self, logger):
        for handler in list(logger.handlers):
            handler.flush()
            handler.close()
        logger.handlers = []

    def test_the_file_only_form_reaches_the_log_file_and_not_the_console(
        self, tmp_path, capsys
    ):
        n = notices()
        name, logger = self._logger(tmp_path)
        capsys.readouterr()
        try:
            emitter = n.LogEmitter(logger=logger)
            emitter.log_file(logging.WARNING, "FILE-ONLY the one-line form")
            emitter.log(logging.WARNING, "BOTH the log record")
        finally:
            self._close(logger)

        shown = capsys.readouterr().out
        written = (tmp_path / f"{name}.log").read_text(encoding="utf-8")
        assert "FILE-ONLY the one-line form" in written
        assert "BOTH the log record" in written
        assert "FILE-ONLY" not in shown
        assert "BOTH the log record" in shown

    def test_a_file_only_record_below_the_files_level_is_not_written(self, tmp_path):
        n = notices()
        name, logger = self._logger(tmp_path)
        try:
            # get_logger pins the logger itself to TRACE whatever level it is asked for
            # (the level asked for is the handlers'), so the record reaches the
            # emitter's own check of the file handler's level. A change to that pin
            # fails here, where it would otherwise leave this case testing the logger.
            assert logger.isEnabledFor(logging.DEBUG)
            n.LogEmitter(logger=logger).log_file(logging.DEBUG, "TOO-FINE for the file")
        finally:
            self._close(logger)

        assert "TOO-FINE" not in (tmp_path / f"{name}.log").read_text(encoding="utf-8")

    def test_the_default_stderr_writer_shows_text_it_does_not_obey(self, capsys):
        n = notices()

        n.LogEmitter().stderr("a\x1b]52;c;ZXZpbA==\x07b")

        err = capsys.readouterr().err
        assert "\x1b" not in err and "\x07" not in err
        assert err.startswith("a") and err.rstrip().endswith("b")

    def test_a_writer_given_to_the_emitter_gets_the_text_as_it_is(self):
        n = notices()
        written: list[str] = []

        n.LogEmitter(write=written.append).stderr("one\ntwo")

        assert written == ["one\ntwo"]
