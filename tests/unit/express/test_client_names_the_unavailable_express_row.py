# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash scan --express`` on a platform without express prints the register's row.

Why this exists
---------------
``--express`` asks for the resident daemon by name. On a platform that has none
(Windows, or anywhere without unix-domain sockets and a peer-credential read) the
client used to print one hand-written sentence and run cold. Row
``host.express.unavailable`` of the support register now says it, in the form every
support notice has: the reason, the ways to a platform that has express mode, and where
the details are. It stays out of the scan results (the row says ``results=False``,
because it changes speed and no finding), and the cold run that follows prints nothing
more about it: the start check asks about the host, never about the flag.

This file holds the client's half: what it prints, when it prints nothing, and that a
failure to build the text never fails the scan. The same row through the real CLI in a
child process is in ``tests/unit/interactions/test_support_notices_in_the_cli.py``.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from automated_security_helper.base import support_register as sr
from automated_security_helper.core import support_notices
from automated_security_helper.express import client, runtime
from tests.utils.planted_child_host import WINDOWS_READING, plant_in_process

pytestmark = pytest.mark.unit

ROW = "host.express.unavailable"
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _one_line(text: str) -> str:
    return " ".join(_ANSI.sub("", text).split())


@pytest.fixture
def no_express(monkeypatch):
    """A platform with no express mode, on a planted Windows host."""
    monkeypatch.setattr(runtime, "express_supported", lambda: False)
    monkeypatch.setattr(
        client, "_connect", lambda *_: pytest.fail("unsupported must not connect")
    )
    plant_in_process(monkeypatch, **WINDOWS_READING)


class TestAskedForByName:
    def test_the_row_is_printed_once_on_stderr(self, no_express, capsys):
        assert client.delegated_exit_code(["scan", "--express"], environ={}) is None

        captured = capsys.readouterr()
        reason = sr.REGISTER.row(ROW).message
        assert _one_line(captured.err).count(reason) == 1, captured.err
        assert captured.out == ""

    def test_the_text_is_the_registers_notice_as_the_cli_prints_it(
        self, no_express, capsys
    ):
        client.delegated_exit_code(["scan", "--express"], environ={})

        err = capsys.readouterr().err
        expected = support_notices.express_unavailable_text()
        assert expected is not None
        assert err == expected + "\n"
        lines = err.splitlines()
        assert (
            lines[0] == f"ASH: degraded configuration: {sr.REGISTER.row(ROW).message}"
        )
        assert lines[-1] == "  The scan continues."

    def test_the_ways_to_a_platform_with_express_are_named(self, no_express, capsys):
        client.delegated_exit_code(["scan", "--express"], environ={})

        lines = capsys.readouterr().err.splitlines()
        assert "  Upgrade paths on this machine:" in lines
        assert f"    - {sr.REGISTER.path('wsl2').summary}" in lines
        assert (
            "  Upgrade paths elsewhere (another machine or operating system):" in lines
        )
        assert f"    - {sr.REGISTER.path('linux-or-macos-host').summary}" in lines

    def test_the_old_sentence_is_gone(self, no_express, capsys):
        client.delegated_exit_code(["scan", "--express"], environ={})

        err = _one_line(capsys.readouterr().err)
        assert "needs unix-domain sockets" not in err
        assert "peer-credential" not in err

    def test_a_flag_inside_a_longer_command_line_is_asked_for_too(
        self, no_express, capsys
    ):
        argv = ["scan", "--source-dir", "src", "--express", "--output-dir", "out"]

        assert client.delegated_exit_code(argv, environ={}) is None

        assert sr.REGISTER.row(ROW).message in _one_line(capsys.readouterr().err)


class TestNotAskedFor:
    def test_a_scan_without_the_flag_runs_cold_and_says_nothing(
        self, no_express, capsys
    ):
        assert client.delegated_exit_code(["scan"], environ={}) is None

        assert capsys.readouterr().err == ""

    def test_no_express_runs_cold_and_says_nothing(self, no_express, capsys):
        assert client.delegated_exit_code(["scan", "--no-express"], environ={}) is None

        assert capsys.readouterr().err == ""

    def test_a_command_that_is_not_a_scan_says_nothing(self, no_express, capsys):
        assert client.delegated_exit_code(["report", "--express"], environ={}) is None

        assert capsys.readouterr().err == ""


class TestAFailureToWordItNeverFailsTheScan:
    """A user who typed ``--express`` is told why the run is cold even when the
    register's text cannot be built: the note falls back to the one sentence it was
    before the register worded it, as the refusal of Nix mode does. Silence there was a
    bug by the client's own account (``test_client_delegation.py`` says the docs
    promise the line)."""

    def test_the_scan_runs_cold_and_the_old_sentence_is_printed(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(runtime, "express_supported", lambda: False)

        def failing():
            raise RuntimeError("a planted failure of the text")

        monkeypatch.setattr(support_notices, "express_unavailable_text", failing)

        assert client.delegated_exit_code(["scan", "--express"], environ={}) is None

        err = capsys.readouterr().err
        assert err == client._EXPRESS_UNAVAILABLE_SENTENCE + "\n"
        assert "needs unix-domain sockets" in err

    def test_a_text_the_notices_answer_none_for_is_replaced_the_same_way(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(runtime, "express_supported", lambda: False)
        monkeypatch.setattr(support_notices, "express_unavailable_text", lambda: None)

        assert client.delegated_exit_code(["scan", "--express"], environ={}) is None

        assert capsys.readouterr().err == client._EXPRESS_UNAVAILABLE_SENTENCE + "\n"

    def test_the_fallback_is_not_said_when_the_register_text_is_built(
        self, no_express, capsys
    ):
        client.delegated_exit_code(["scan", "--express"], environ={})

        assert client._EXPRESS_UNAVAILABLE_SENTENCE not in capsys.readouterr().err

    def test_a_host_that_cannot_be_read_still_gets_the_row(self, monkeypatch):
        from automated_security_helper.utils import host_facts

        def failing(sources=None, *, express_supported=None):
            raise OSError("a planted failure of the reader")

        monkeypatch.setattr(host_facts, "read_host_facts", failing)

        text = support_notices.express_unavailable_text()

        assert text is not None, "the row holds no fact that needs the host's reading"
        assert sr.REGISTER.row(ROW).message in text


def test_the_client_imports_the_notices_only_inside_a_function():
    """The client answers before the CLI is imported, on every ``ash`` command: the
    notice module is imported only on the one path that needs it."""
    tree = ast.parse(Path(client.__file__).read_text(encoding="utf-8"))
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
