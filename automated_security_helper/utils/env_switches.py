"""Say when a yes/no environment switch holds a word no reader of it knows.

Each switch keeps the words it accepts. A value that is neither one of those nor
an off word reads as off, as it always did, and is now said once, naming the
variable and never the value.

This module reads no environment variable: its callers do, literally, so the
generated environment reference still finds each read where it is.
"""

from __future__ import annotations

import threading
from typing import Callable, Optional, Sequence

#: The words that mean off, compared upper-cased: the off set of ``ASH_OFFLINE``.
OFF_WORDS = frozenset({"", "NO", "FALSE", "0", "OFF", "N"})

_SAID: set = set()
_SAID_LOCK = threading.Lock()


def say_once(variable: str, raw: str, message: str) -> None:
    """Log ``message`` at WARNING once per ``(variable, raw)`` in this process.

    The pair is recorded before the message is logged, so a handler that reads a
    switch while the record is emitted cannot report it again.
    """
    with _SAID_LOCK:
        if (variable, raw) in _SAID:
            return
        _SAID.add((variable, raw))
    from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP

    ASH_LOGGER.warning(message, extra=NO_MARKUP)


def switch_is_on(
    variable: str,
    raw: Optional[str],
    on_words: Sequence[str],
    *,
    fold: Callable[[str], str] = str.upper,
    report: Callable[[str, str, str], None] = say_once,
) -> bool:
    """Whether ``raw`` is one of ``on_words`` after ``fold``.

    A value that is neither on nor an off word reads as off and is reported
    once: ``report`` is called with the variable, the raw value and the message,
    and says it at once unless a caller passes another. A caller whose log
    handlers are not attached yet passes a collector and hands what it held to
    ``say_once`` when they are, so the record reaches them and the once-per-value
    memory still holds.
    """
    if raw is None:
        return False
    # Each yes/no reader keeps the words it accepts exactly. A value with a stray
    # blank around an on word is not one of them: it reads as off and is named
    # below. The log-level reader strips such blanks instead, because logging
    # level names are read that way.
    if fold(raw) in on_words:
        return True
    if raw.strip().upper() not in OFF_WORDS:
        if len(on_words) > 1:
            words = ", ".join(on_words[:-1]) + " or " + on_words[-1]
        else:
            words = "".join(on_words)
        on = f"on ({words}, in any case)" if words else "on"
        report(
            variable,
            raw,
            f"{variable} holds a value it reads as neither {on} nor off, so it "
            "reads as off.",
        )
    return False
