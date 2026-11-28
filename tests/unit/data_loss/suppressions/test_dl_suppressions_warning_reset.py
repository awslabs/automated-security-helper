"""The warning-state reset of the suppression tests is called, not looked for.

When the reset it starts from is renamed or removed, the helper fails the test
that asked for it. It used to look the reset up by name and do nothing when it
was missing, so every test would have started with the warnings of an earlier one.
"""

import pytest

from automated_security_helper.utils import ash_lock
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import (
    forget_warnings_already_said,
)

pytestmark = pytest.mark.unit


def test_a_reset_that_is_gone_fails_the_test_that_asked_for_it(monkeypatch):
    monkeypatch.delattr(ash_lock, "forget_scan_receipts")

    try:
        forget_warnings_already_said()
    except AttributeError as gone:
        assert "forget_scan_receipts" in str(gone)
    else:
        raise AssertionError(
            "forget_warnings_already_said returned with ash_lock.forget_scan_receipts "
            "gone: the reset was skipped silently"
        )


def test_control_the_reset_is_called_once_when_it_is_there(monkeypatch):
    calls = []

    def recorder():
        calls.append("reset")

    monkeypatch.setattr(ash_lock, "forget_scan_receipts", recorder)

    forget_warnings_already_said()

    assert calls == ["reset"]
