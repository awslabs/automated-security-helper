"""Failure text that survives the trip from a test worker to the session.

Every report an xdist worker produces is sent through execnet, which refuses text
that is not UTF-8 encodable ("strings must be utf-8 encodable"). A lone surrogate
in a failure report therefore does more than fail its case: the worker raises an
internal error and the session stops, and every result after it is lost. The text
of a failed ``==`` between two strings, of a message built from a value, and of
the checks in dl_oracle all hold the values they were given as written.

A case that feeds such a value compares ``ascii()`` renders of its values and
runs the checks of dl_oracle through ``ascii_failure``, which raises the same
failure again with every character outside ASCII written as an escape.
"""

from __future__ import annotations

from typing import Any, Callable


def ascii_text(text: str) -> str:
    """*text* with every character outside ASCII written as an escape."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def ascii_failure(check: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Call *check*; a failure is raised again with ASCII-only text.

    The first failure is not kept as the new one's cause or context, because a
    report prints both.
    """
    try:
        return check(*args, **kwargs)
    except AssertionError as error:
        raise AssertionError(ascii_text(str(error))) from None
