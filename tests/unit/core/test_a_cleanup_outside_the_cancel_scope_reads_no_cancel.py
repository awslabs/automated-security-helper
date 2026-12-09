# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A block outside the cancel scope reads no cancel.

The failure this pins
---------------------
The cleanup a cancel sets off ran inside the scope whose cancel was set, where every
spawn is refused: a spawn through ``subprocess_utils`` raises the scope's cancel
instead of starting its child. A cleanup that starts a process therefore raised the
very cancel it was cleaning up after. The history take-back is one. It lists git's
index before it removes a run's record, the listing is a spawn, and with the scan's
cancel set it raised ``ScanCancelled`` and the record of the run the cancel stopped
stayed.

``outside_cancel_scope`` is the block such a cleanup runs in. Inside it
``current_cancel_event()`` is None and ``raise_if_cancelled()`` returns even when the
enclosing scope's event is set. When the block ends, normally or by an exception, the
enclosing scope's event is current again, so the checks after it read the cancel as
before. Outside any scope the block changes nothing: None stays None.
"""

import pytest

pytestmark = pytest.mark.unit


def test_a_block_outside_the_scope_reads_no_cancel():
    """Inside the block the scope's cancel is not visible; after it, it is."""
    from automated_security_helper.core.cancellation import (
        CancelEvent,
        ScanCancelled,
        cancel_scope,
        current_cancel_event,
        outside_cancel_scope,
        raise_if_cancelled,
    )

    event = CancelEvent()
    with cancel_scope(event):
        event.set()
        with outside_cancel_scope():
            assert current_cancel_event() is None
            raise_if_cancelled()
        assert current_cancel_event() is event
        with pytest.raises(ScanCancelled):
            raise_if_cancelled()


def test_the_scope_is_back_after_a_block_that_raises():
    """A block that ends by an exception gives the scope's event back too."""
    from automated_security_helper.core.cancellation import (
        CancelEvent,
        cancel_scope,
        current_cancel_event,
        outside_cancel_scope,
    )

    event = CancelEvent()
    with cancel_scope(event):
        event.set()
        with pytest.raises(ValueError):
            with outside_cancel_scope():
                assert current_cancel_event() is None
                raise ValueError("the cleanup failed")
        assert current_cancel_event() is event


def test_outside_any_scope_the_block_changes_nothing():
    """With no scope there is nothing to switch off, and none appears."""
    from automated_security_helper.core.cancellation import (
        current_cancel_event,
        outside_cancel_scope,
    )

    assert current_cancel_event() is None
    with outside_cancel_scope():
        assert current_cancel_event() is None
    assert current_cancel_event() is None
