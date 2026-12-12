# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A defect in ASH while the express-unavailable note is worded is reported as one.

``delegated_exit_code`` promises that AttributeError, TypeError, NameError and
AssertionError (``client._PROGRAMMING_ERRORS``) are reported as an internal error on
every run, ``--express`` or not, and that the scan runs cold. The note ``ash scan
--express`` prints on a platform without express mode is built from the support
register, and is replaced by the one sentence it was before when that text cannot be
built. A defect is not such a text: it reaches the internal-error report, wherever it
is raised while the note is worded. Any other failure still gives the sentence.
"""

from __future__ import annotations

from typing import Any, Callable

import pytest

from automated_security_helper.core import support_notices
from automated_security_helper.express import client, runtime
from tests.utils.planted_child_host import WINDOWS_READING, plant_in_process

pytestmark = pytest.mark.unit

PLANTED = "a planted defect"

#: Failures that are not a defect in ASH: the note says its one sentence for them.
NOT_DEFECTS = (ImportError, OSError, LookupError, RuntimeError)


def _raising(kind: type) -> Callable[..., Any]:
    """A stand-in that raises *kind* whatever it is given."""

    def answer(*_args: Any, **_kwargs: Any) -> Any:
        raise kind(PLANTED)

    return answer


def _no_express(monkeypatch: pytest.MonkeyPatch) -> None:
    """A planted Windows host on a platform with no express mode."""
    monkeypatch.setattr(runtime, "express_supported", lambda: False)
    monkeypatch.setattr(
        client, "_connect", lambda *_: pytest.fail("unsupported must not connect")
    )
    plant_in_process(monkeypatch, **WINDOWS_READING)


def _the_note(capsys: pytest.CaptureFixture[str]) -> str:
    """What ``ash scan --express`` says on stderr; the scan runs cold."""
    assert client.delegated_exit_code(["scan", "--express"], environ={}) is None
    return capsys.readouterr().err


def _internal_error(kind: type) -> str:
    return "internal error (" + kind.__name__ + ": " + PLANTED + ")"


def test_a_programming_error_in_the_note_is_reported_as_an_internal_error(
    monkeypatch, capsys
):
    _no_express(monkeypatch)
    for kind in client._PROGRAMMING_ERRORS:
        monkeypatch.setattr(support_notices, "express_unavailable_text", _raising(kind))

        err = _the_note(capsys)

        assert _internal_error(kind) in err, err
        assert client._EXPRESS_UNAVAILABLE_SENTENCE not in err, err
    for kind in NOT_DEFECTS:
        monkeypatch.setattr(support_notices, "express_unavailable_text", _raising(kind))

        err = _the_note(capsys)

        assert err.splitlines() == [client._EXPRESS_UNAVAILABLE_SENTENCE], err


def test_a_broken_row_reaches_the_internal_error_report(monkeypatch, capsys):
    """The register's text is rendered inside the notices module: a row that breaks
    the rendering is a defect there too, not a text the register cannot give."""
    _no_express(monkeypatch)
    monkeypatch.setattr(support_notices, "render_cli", _raising(TypeError))

    err = _the_note(capsys)

    assert _internal_error(TypeError) in err, err
    assert client._EXPRESS_UNAVAILABLE_SENTENCE not in err, err


def test_the_notices_module_raises_a_defect_and_answers_none_for_the_rest(
    monkeypatch,
):
    plant_in_process(monkeypatch, **WINDOWS_READING)
    for kind in client._PROGRAMMING_ERRORS:
        monkeypatch.setattr(support_notices, "render_cli", _raising(kind))

        with pytest.raises(kind, match=PLANTED):
            support_notices.express_unavailable_text()
    for kind in NOT_DEFECTS:
        monkeypatch.setattr(support_notices, "render_cli", _raising(kind))

        assert support_notices.express_unavailable_text() is None
