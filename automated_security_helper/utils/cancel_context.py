# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The context variable a scan's cancel event is kept in, and what a cancel raises.

Why this exists
---------------
``core/cancellation`` is the cancellation API: the cancel event, the scope that
sets it, the checks and the signal handlers. Some code below ``core`` in the
package's layer order has to leave a scope or catch a cancel too:
``utils/scan_history`` lists git's index outside the scope whose cancel it is
cleaning up after, and keeps the run's record when that listing is refused
because the server is stopping. The layer order does not let a ``utils`` module
import ``core`` (tests/unit/test_layer_dag_boundaries.py), so the variable,
:class:`ScanCancelled` and :func:`outside_cancel_scope` are defined here, and
``core/cancellation`` re-exports them: every name keeps its import path there,
and the two modules read and set one variable.

This module imports nothing from the package (standard library only), so any
module may import it.
"""

from __future__ import annotations

import contextlib
import contextvars
import threading
from typing import Iterator, Optional, Tuple


class ScanCancelled(BaseException):
    """Raised inside a scan whose cancel event was set.

    A ``BaseException``, as ``asyncio.CancelledError`` is. ASH's phases, scanners
    and orchestrator catch ``Exception`` to record a failure and carry on, which
    is right for a scanner that broke and wrong for a cancel: caught there, the
    cancel would become one scanner's error and the scan would continue with the
    next one.

    ``could_not_stop`` carries the tools a stop could not end, as
    ``(tool, pid)`` pairs: data for the exit line, which names each one
    instead of matching the cancel's text. Raise sites that know the scan's
    event pass its accumulated records
    (``core/cancellation.CancelEvent.could_not_stop_records``); others leave it
    empty.
    """

    def __init__(
        self,
        message: str,
        *,
        could_not_stop: Tuple[Tuple[str, int], ...] = (),
    ) -> None:
        super().__init__(message)
        self.could_not_stop = tuple(could_not_stop)


#: The cancel event of the scan running in this context, None outside every
#: scan's scope. ``core/cancellation.cancel_scope`` sets it for a scan, and
#: :func:`outside_cancel_scope` unsets it for a block.
_CANCEL_EVENT: contextvars.ContextVar[Optional[threading.Event]] = (
    contextvars.ContextVar("ash_scan_cancel_event", default=None)
)


@contextlib.contextmanager
def outside_cancel_scope() -> Iterator[None]:
    """Run the enclosed code as code outside every scan's cancel scope.

    For the cleanup a cancel itself sets off, which has to finish while that
    cancel propagates. Inside the cancelled scope every spawn is refused
    (``utils/subprocess_utils.spawn_run`` reads the cancel before it starts a
    child), so a cleanup that has to ask git something first could never run
    there: ``utils/scan_history.discard_run_record`` lists git's index before it
    removes a cancelled run's record. In this block
    ``core/cancellation.raise_if_cancelled`` is a no-op and a spawn runs as one
    outside any scope does, bounded by its own timeout and still refused once
    the server is stopping (``subprocess_utils._begin_spawn``). The enclosing
    scope, if any, is in force again when the block ends, however it ends.
    """
    token = _CANCEL_EVENT.set(None)
    try:
        yield
    finally:
        _CANCEL_EVENT.reset(token)
