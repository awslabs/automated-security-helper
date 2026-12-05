# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the outer run of a container or Nix scan tells the inner run of its notices.

Why this exists
---------------
``--mode container`` and ``--mode nix`` run a second ASH, the inner run, which writes the
results. The outer run is on the user's own host: it reads that host and prints what the
host matches. Before ``interactions/support_notice_handoff.py`` the two runs each
decided what to say:

* the inner run of a Nix scan read the same host, found the same rows and printed them
  a second time;
* a row the outer run raised and the container does not match (the row about a scanner
  sandbox the configuration asks for and container mode drops, or any row about the
  host) never reached the results, although the register says it belongs there.

The outer run owns the printing. It hands the inner run the ids it showed and the rows
it raised, each with the facts it matched on; the inner run records those rows for its
results and prints none of them. This file holds both halves with the real functions the
scan calls, the value that crosses between them, and what a value the inner run cannot
use does (nothing, and the scan goes on). The command lines and environments that carry
the value are in ``test_run_ash_container_decomposed.py`` and ``test_run_ash_nix.py``.
"""

from __future__ import annotations

import importlib
import json
import logging
import re
from types import SimpleNamespace

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.core import support_notices
from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions import run_ash_scan, support_notice_handoff
from tests.utils.env_assertions import environ_names
from tests.utils.planted_child_host import plant_in_process

pytestmark = pytest.mark.unit

CPU = "host.cpu.below-polars-runtime"
SANDBOX = "host.sandbox.not-applied-in-container"
HANDOFF = support_notice_handoff.SUPPORT_NOTICE_HANDOFF_ENV
SLOW_HOST = {"cpu_level": "compat-only", "cpu_missing_flags": ["avx2", "fma"]}

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _one_line(text: str) -> str:
    """The text with its color codes dropped and the console's line wrapping undone."""
    return " ".join(_ANSI.sub("", text).split())


class Recorder:
    """An emitter that keeps what it is given."""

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


@pytest.fixture(autouse=True)
def _the_app_has_handed_over_its_declarations():
    """The notices build the commands they print from what ``cli.main`` registers when
    it is imported; each case imports it first, as the CLI does before any run."""
    importlib.import_module("automated_security_helper.cli.main")


@pytest.fixture(autouse=True)
def _no_hand_over_in_the_environment(monkeypatch):
    monkeypatch.delenv(HANDOFF, raising=False)


def an_options(tmp_path, **fields):
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    return run_ash_scan.ScanOptions(
        source_dir=source, output_dir=tmp_path / "out", **fields
    )


def outer_run(
    tmp_path,
    monkeypatch,
    mode,
    *,
    host=SLOW_HOST,
    sandbox=False,
    run=True,
):
    """Raise what an outer run raises on *host*, and return the value it hands the
    inner run with what it printed."""
    plant_in_process(monkeypatch, **host)
    recorder = Recorder()
    with support_notices.run_support_notices(emitter=recorder):
        with support_notice_handoff.recording():
            options = an_options(tmp_path, mode=mode, run=run)
            run_ash_scan._check_support_at_start(options)
            if sandbox:
                run_ash_scan._report_a_dropped_sandbox(["bwrap"])
            return support_notice_handoff.encode_for_inner(), recorder


def inner_run(tmp_path):
    """The inner run's notices: its sink bound the way every scan binds it, then its
    own start check. Returns what its results would hold and the ids it counts shown.
    """
    with run_ash_scan._the_runs_support_notices():
        run_ash_scan._check_support_at_start(an_options(tmp_path))
        sink = support_notices.current_sink()
        assert sink is not None
        return sink.records(), sink.shown


class TestWhatTheOuterRunHandsOver:
    def test_a_quiet_run_hands_over_nothing(self, tmp_path, monkeypatch):
        text, recorder = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            host={},
        )

        assert text is None
        assert recorder.calls == []

    def test_the_value_names_each_row_with_its_facts(self, tmp_path, monkeypatch):
        text, recorder = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            sandbox=True,
        )

        assert len(recorder.texts("stderr")) == 2
        handoff = support_notice_handoff.decode(text)
        assert handoff is not None
        ids = [row.row_id for row in handoff.rows]
        assert CPU in ids and SANDBOX in ids
        assert ids.index(CPU) < ids.index(SANDBOX)
        assert {CPU, SANDBOX} <= set(handoff.shown)
        by_id = {row.row_id: row for row in handoff.rows}
        assert by_id[CPU].raised == "start"
        assert by_id[CPU].found is not None
        assert by_id[CPU].found.startswith("avx2 and fma are missing")
        assert by_id[CPU].facts["cpu_level"] == "compat-only"
        assert by_id[SANDBOX].raised == "start"
        assert by_id[SANDBOX].facts["run_mode"] == "container"
        assert "bwrap" in (by_id[SANDBOX].found or "")

    def test_the_value_holds_no_machine_text(self, tmp_path, monkeypatch):
        text, _ = outer_run(tmp_path, monkeypatch, RunMode.nix)

        assert text is not None
        assert text.isascii()
        assert len(text.encode("utf-8")) < 16 * 1024
        assert "os_release" not in text
        assert "Planted Linux 1" not in text

    def test_a_build_only_run_hands_over_nothing(self, tmp_path, monkeypatch):
        text, recorder = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            run=False,
        )

        assert text is None
        assert recorder.calls == []

    def test_a_local_run_hands_over_nothing(self, tmp_path, monkeypatch):
        text, recorder = outer_run(tmp_path, monkeypatch, RunMode.local)

        assert text is None
        assert len(recorder.texts("stderr")) == 1

    def test_a_value_too_long_is_not_handed_over(self, tmp_path, monkeypatch):
        monkeypatch.setattr(support_notice_handoff, "_MAX_BYTES", 10)

        text, recorder = outer_run(tmp_path, monkeypatch, RunMode.nix)

        assert text is None
        assert len(recorder.texts("stderr")) == 1

    def test_the_keyword_is_given_only_with_a_row(self, tmp_path, monkeypatch):
        assert run_ash_scan._notices_for_the_inner_run() == {}
        plant_in_process(monkeypatch, **SLOW_HOST)

        with support_notices.run_support_notices(emitter=Recorder()):
            with support_notice_handoff.recording():
                options = an_options(tmp_path, mode=RunMode.nix)
                run_ash_scan._check_support_at_start(options)
                keyword = run_ash_scan._notices_for_the_inner_run()

        assert set(keyword) == {"support_notice_handoff"}
        assert support_notice_handoff.decode(keyword["support_notice_handoff"])


class TestWhatTheInnerRunDoes:
    def test_a_nix_inner_run_prints_nothing(self, tmp_path, monkeypatch, capsys):
        text, _ = outer_run(tmp_path, monkeypatch, RunMode.nix)
        capsys.readouterr()
        monkeypatch.setenv(HANDOFF, text)

        records, shown = inner_run(tmp_path)

        assert capsys.readouterr().err == ""
        assert [record.id for record in records] == [CPU]
        assert records[0].raised == "start"
        assert (records[0].found or "").startswith("avx2 and fma are missing")
        assert CPU in shown

    def test_a_container_inner_run_records_the_rows_it_does_not_match(
        self, tmp_path, monkeypatch, capsys
    ):
        text, _ = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            sandbox=True,
        )
        capsys.readouterr()
        plant_in_process(monkeypatch)
        monkeypatch.setenv(HANDOFF, text)

        records, shown = inner_run(tmp_path)

        assert capsys.readouterr().err == ""
        assert [record.id for record in records] == [CPU, SANDBOX]
        assert {CPU, SANDBOX} <= set(shown)
        by_id = {record.id: record for record in records}
        assert by_id[SANDBOX].facts["run_mode"] == "container"
        assert "bwrap" in (by_id[SANDBOX].found or "")

    def test_without_the_value_the_inner_run_says_the_row_again(
        self, tmp_path, monkeypatch, capsys
    ):
        """The control of the two cases above: what a Nix scan printed before."""
        outer_run(tmp_path, monkeypatch, RunMode.nix)
        capsys.readouterr()

        records, _ = inner_run(tmp_path)

        assert sr.REGISTER.row(CPU).message in _one_line(capsys.readouterr().err)
        assert [record.id for record in records] == [CPU]

    def test_the_value_is_taken_from_the_environment(self, tmp_path, monkeypatch):
        text, _ = outer_run(tmp_path, monkeypatch, RunMode.nix)
        monkeypatch.setenv(HANDOFF, text)

        handed_over = support_notice_handoff.take()

        assert handed_over is not None
        assert CPU in handed_over.shown
        assert HANDOFF not in environ_names()
        assert support_notice_handoff.take() is None


def _tampered(text, change):
    data = json.loads(text)
    change(data)
    return json.dumps(data)


class TestAValueTheInnerRunCannotUse:
    @pytest.mark.parametrize(
        "value",
        ["", "not json", "{'v': 1}", "[]", "{}", '{"v": 2, "rows": []}', '{"v": 1}'],
        ids=["empty", "text", "quotes", "list", "object", "version", "bare"],
    )
    def test_a_value_that_is_not_a_hand_over_is_ignored(self, value):
        handoff = support_notice_handoff.decode(value)

        assert handoff is None or (handoff.rows == () and handoff.shown == ())

    def test_the_scan_goes_on_without_it(self, tmp_path, monkeypatch, capsys):
        plant_in_process(monkeypatch)
        monkeypatch.setenv(HANDOFF, "not json")

        records, _ = inner_run(tmp_path)

        assert records == []
        assert capsys.readouterr().err == ""
        assert HANDOFF not in environ_names()

    def test_a_row_with_an_unknown_word_is_dropped(self, tmp_path, monkeypatch):
        text, _ = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            sandbox=True,
        )

        def change(data):
            data["rows"][0]["raised"] = "later"

        handoff = support_notice_handoff.decode(_tampered(text, change))

        assert handoff is not None
        assert [row.row_id for row in handoff.rows] == [SANDBOX]

    def test_an_unknown_token_is_skipped(self, tmp_path, monkeypatch, capsys):
        text, _ = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            sandbox=True,
        )

        def change(data):
            for row in data["rows"]:
                if row["id"] == CPU:
                    row["facts"]["cpu_level"] = "a level nobody has"

        plant_in_process(monkeypatch)
        monkeypatch.setenv(HANDOFF, _tampered(text, change))

        records, _ = inner_run(tmp_path)

        assert [record.id for record in records] == [SANDBOX]
        assert capsys.readouterr().err == ""

    def test_an_unknown_row_is_skipped(self, tmp_path, monkeypatch, capsys):
        text, _ = outer_run(
            tmp_path,
            monkeypatch,
            RunMode.container,
            sandbox=True,
        )

        def change(data):
            for row in data["rows"]:
                if row["id"] == CPU:
                    row["id"] = "host.no.such-row"

        plant_in_process(monkeypatch)
        monkeypatch.setenv(HANDOFF, _tampered(text, change))

        records, _ = inner_run(tmp_path)

        assert [record.id for record in records] == [SANDBOX]
        assert capsys.readouterr().err == ""


class _Reached(Exception):
    """Raised by the stand-in of a runner, which ends the function where the inner run
    would start."""


#: The checks both outer modes ask before they start the inner run.
_COMMON_CHECKS = (
    "oci_wrapper_refusal",
    "sweep_leftovers_before_run",
    "sweep_env_dirs",
    "_discard_prior_run_artifacts",
)
_NIX_CHECKS = (
    "nix_preflight",
    "_refuse_a_results_file_the_shell_cannot_be_handed",
)
_CONTAINER_CHECKS = (
    "_refuse_a_container_config_that_does_not_parse",
    "_workspace_policy_for_the_container",
    "_refuse_container_inputs",
    "build_engine_refusal",
    "container_build_refusal",
)


def _nothing(*args, **kwargs):
    return None


def _run_to_the_runner(tmp_path, monkeypatch, mode):
    """``_run_nix_mode`` or ``_run_container_mode`` with its checks stubbed, run in the
    sink and the log an outer run has on a host below polars' runtime. Ends in
    :class:`_Reached` where the inner run would start; returns the keywords the
    runner was given."""
    given: dict = {}

    def the_runner(**kwargs):
        given.update(kwargs)
        raise _Reached

    for name in _COMMON_CHECKS:
        monkeypatch.setattr(run_ash_scan, name, _nothing)
    if mode == RunMode.nix:
        for name in _NIX_CHECKS:
            monkeypatch.setattr(run_ash_scan, name, _nothing)
        monkeypatch.setattr(run_ash_scan, "_nix_inner_argv", lambda opts: ["scan"])
        monkeypatch.setattr(run_ash_scan, "run_ash_nix", the_runner)
        start = run_ash_scan._run_nix_mode
    else:
        for name in _CONTAINER_CHECKS:
            monkeypatch.setattr(run_ash_scan, name, _nothing)
        monkeypatch.setattr(
            run_ash_scan, "_sandbox_modes_requested", lambda opts: ["bwrap"]
        )
        monkeypatch.setattr(
            run_ash_scan,
            "_container_selection",
            lambda *args, **kwargs: SimpleNamespace(
                scanners=[], only_scanners=[], add_scanners=[], marker=None
            ),
        )
        monkeypatch.setattr(run_ash_scan, "run_ash_container", the_runner)
        start = run_ash_scan._run_container_mode

    plant_in_process(monkeypatch, **SLOW_HOST)
    options = an_options(tmp_path, mode=mode, run=True)
    with support_notices.run_support_notices(emitter=Recorder()):
        with support_notice_handoff.recording():
            run_ash_scan._check_support_at_start(options)
            with pytest.raises(_Reached):
                start(options, logging.getLogger("test"))
    return given


class TestTheRunnersAreHandedTheValue:
    def test_the_nix_runner_is_handed_the_value(self, tmp_path, monkeypatch):
        given = _run_to_the_runner(tmp_path, monkeypatch, RunMode.nix)

        handoff = support_notice_handoff.decode(given["support_notice_handoff"])
        assert handoff is not None
        assert CPU in handoff.shown
        assert [row.row_id for row in handoff.rows] == [CPU]

    def test_the_container_runner_is_handed_the_value(self, tmp_path, monkeypatch):
        given = _run_to_the_runner(tmp_path, monkeypatch, RunMode.container)

        handoff = support_notice_handoff.decode(given["support_notice_handoff"])
        assert handoff is not None
        ids = [row.row_id for row in handoff.rows]
        assert CPU in ids and SANDBOX in ids
