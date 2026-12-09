# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What an outer run tells its inner run about the support notices it raised.

``--mode container`` and ``--mode nix`` start a second ASH, the inner run, and the inner
run writes the results. The outer run is the one on the user's own host: it reads that
host, prints what the host matches, and then starts an inner run that answers for a
different machine (the container) or for the same one a second time (the Nix shell).
Left alone the two runs each decided what to say:

* the inner run of a Nix scan read the same host, found the same rows and printed them
  again;
* a row the outer run raised and the container does not match (a row about the host,
  or about a choice only the outer run knows, such as the scanner sandbox the
  configuration asks for and container mode drops) never reached the results the
  inner run writes, although the register says that row belongs there.

So the outer run hands the inner run what it raised, in one environment variable
(:data:`SUPPORT_NOTICE_HANDOFF_ENV`): the ids it showed and, for each row it raised,
the facts the row matched on, the moment it was raised and what it found. The inner run
takes the variable out of its environment when it starts (:func:`take`), marks the ids
shown so nothing prints twice, and raises each row again from the facts it was given
(:func:`adopt`), which records the row for its results without printing it. A row the
inner run's own start check finds again is already recorded and already shown.

The hand-over is advisory. A value that does not parse, a row the inner ASH's register
does not have and a token it does not know are each skipped and the run goes on, so the
worst case is the omission this module closes, or a notice printed twice. The value
holds the register's own row ids and fact tokens and the text a row found: no path, no
command and no setting of the operator's.

This module imports the register and the notices only inside its functions, as the
scan module does, so ``ash --version`` loads neither.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, Iterator, Mapping

from automated_security_helper.utils.log import ASH_LOGGER

if TYPE_CHECKING:
    from automated_security_helper.base.support_register import Evaluation, HostFacts
    from automated_security_helper.core.support_notices import SupportNoticeSink

#: The environment variable that carries the outer run's notices to the inner run.
SUPPORT_NOTICE_HANDOFF_ENV = "ASH_SUPPORT_NOTICE_HANDOFF"

_VERSION = 1
#: Bounds on what an inner run reads: the register has a few dozen rows, and one
#: environment variable holds a few kilobytes on every platform ASH runs on.
_MAX_ROWS = 64
_MAX_BYTES = 16 * 1024
_MAX_TEXT = 2000
_RAISED_WORDS = ("start", "decision")


@dataclass(frozen=True)
class RaisedRow:
    """One row the outer run raised, with what the inner run needs to raise it again."""

    row_id: str
    raised: str
    found: str | None
    facts: Mapping[str, str]


@dataclass(frozen=True)
class Handoff:
    """What the inner run read: the ids the outer run showed and the rows it raised."""

    shown: tuple[str, ...]
    rows: tuple[RaisedRow, ...]


@dataclass
class RaisedRows:
    """The rows this run raised and printed, in the order it raised them."""

    rows: list[RaisedRow] = field(default_factory=list)


_LOG: contextvars.ContextVar[RaisedRows | None] = contextvars.ContextVar(
    "ash_support_notice_handoff_log", default=None
)


@contextlib.contextmanager
def recording() -> Iterator[RaisedRows]:
    """Keep what this run raises, for the length of the block.

    A run nested in this one (the projects of a workspace) joins the log already bound,
    as it joins the run's sink.
    """
    existing = _LOG.get()
    if existing is not None:
        yield existing
        return
    log = RaisedRows()
    token = _LOG.set(log)
    try:
        yield log
    finally:
        _LOG.reset(token)


def _tokens(facts: HostFacts) -> dict[str, str]:
    """The facts a row can match on, as the register's own tokens.

    The free text of the host's release is left out: no row matches on it, and it is
    the one fact that names the machine.
    """
    from automated_security_helper.base.support_register import MATCH_FIELDS

    return {name: getattr(facts, name) for name in MATCH_FIELDS}


def _the_host_reading() -> Any:
    try:
        from automated_security_helper.utils import host_facts

        return host_facts.read_host_facts()
    except Exception:
        return None


def _found_on(item: Evaluation, reading: Any) -> str | None:
    if reading is None:
        return None
    try:
        from automated_security_helper.core import support_notices

        return support_notices.found_for(item, reading)
    except Exception:
        return None


def remember_start(evaluations: Iterable[Evaluation]) -> None:
    """Note the start rows this run printed, with what each found on this host.

    The evaluations are what ``check_start`` returned: the rows it printed.
    """
    log = _LOG.get()
    if log is None:
        return
    try:
        items = tuple(evaluations)
        reading = _the_host_reading() if items else None
        for item in items:
            found = _found_on(item, reading)
            row = RaisedRow(item.row.id, "start", found, _tokens(item.facts))
            log.rows.append(row)
    except Exception:
        ASH_LOGGER.debug("a support notice could not be noted", exc_info=True)


def remember_row(
    row_id: str, facts: HostFacts, *, found: str | None, raised: str
) -> None:
    """Note one row this run printed, raised on *facts* by a site other than the
    start check."""
    log = _LOG.get()
    if log is None:
        return
    try:
        log.rows.append(RaisedRow(row_id, raised, found, _tokens(facts)))
    except Exception:
        ASH_LOGGER.debug("a support notice could not be noted", exc_info=True)


def encode_for_inner() -> str | None:
    """The value to hand the inner run, or None when this run raised nothing to hand.

    None is also the answer when the value would not fit one environment variable: the
    inner run then raises what its own host matches, and may print a row twice.
    """
    log = _LOG.get()
    if log is None or not log.rows:
        return None
    from automated_security_helper.core import support_notices

    sink = support_notices.current_sink()
    shown = set(sink.shown) if sink is not None else set()
    shown.update(row.row_id for row in log.rows)
    rows = []
    for row in log.rows:
        rows.append(
            {
                "id": row.row_id,
                "raised": row.raised,
                "found": row.found,
                "facts": dict(row.facts),
            }
        )
    payload = {"v": _VERSION, "shown": sorted(shown), "rows": rows}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > _MAX_BYTES:
        ASH_LOGGER.debug(
            "the support notices of this run are too long to hand to the inner run"
        )
        return None
    return text


def _items(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _text_map(value: object) -> dict[str, str] | None:
    """*value* when it maps text to text, a copy of it, and None for anything else."""
    if not isinstance(value, dict):
        return None
    tokens: dict[str, str] = {}
    for name, token in value.items():
        if not isinstance(name, str) or not isinstance(token, str):
            return None
        tokens[name] = token
    return tokens


def _row_of(item: object) -> RaisedRow | None:
    if not isinstance(item, dict):
        return None
    row_id, raised = item.get("id"), item.get("raised")
    found, facts = item.get("found"), _text_map(item.get("facts"))
    if not isinstance(row_id, str) or not row_id or raised not in _RAISED_WORDS:
        return None
    if found is not None and (not isinstance(found, str) or len(found) > _MAX_TEXT):
        return None
    if facts is None:
        return None
    return RaisedRow(row_id, raised, found, facts)


def decode(text: str | None) -> Handoff | None:
    """What an outer run handed over, or None for a value that is not one."""
    if not text:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        ASH_LOGGER.debug(
            "the support notices an outer run handed over could not be read",
            exc_info=True,
        )
        return None
    if not isinstance(data, dict) or data.get("v") != _VERSION:
        return None
    shown: list[str] = []
    for item in _items(data.get("shown"))[:_MAX_ROWS]:
        if isinstance(item, str) and item:
            shown.append(item)
    rows: list[RaisedRow] = []
    for item in _items(data.get("rows"))[:_MAX_ROWS]:
        row = _row_of(item)
        if row is not None:
            rows.append(row)
    return Handoff(tuple(shown), tuple(rows))


def take() -> Handoff | None:
    """Remove the hand-over from the environment and return what it holds.

    Called when a run starts, before it starts any process, so none of them inherits it
    (``take_outer_run_id`` does the same for the outer run's ID). None when this is not
    an inner run, or the value is not one.
    """
    try:
        from automated_security_helper.utils.process_env import (
            apply_environ_overrides,
        )

        overrides = apply_environ_overrides({SUPPORT_NOTICE_HANDOFF_ENV: None})
        text = overrides[SUPPORT_NOTICE_HANDOFF_ENV]
    except Exception:
        ASH_LOGGER.debug(
            "the support notices an outer run handed over could not be taken",
            exc_info=True,
        )
        return None
    return decode(text)


def adopt(handoff: Handoff, sink: SupportNoticeSink) -> None:
    """Make *sink* know what the outer run showed and raised.

    The ids are marked shown first, so each row raised again below is recorded for the
    results and printed by nobody. A row this ASH's register does not have, or a token
    it does not know, is skipped.
    """
    from automated_security_helper.base.support_register import HostFacts
    from automated_security_helper.core import support_notices

    sink.mark_shown(handoff.shown)
    for row in handoff.rows:
        try:
            facts = HostFacts(**row.facts)
            support_notices.raise_row(
                row.row_id, facts, found=row.found, raised=row.raised, sink=sink
            )
        except Exception:
            ASH_LOGGER.debug(
                f"the support notice {row.row_id} the outer run raised could not be "
                "raised again",
                exc_info=True,
            )
