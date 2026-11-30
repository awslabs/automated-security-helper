# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A suppression written with SARIF's own ``status`` is kept, and hides its finding
only when it is accepted.

SARIF 2.1.0 names the field that says whether a suppression has taken effect
``status`` (``accepted``, ``underReview`` or ``rejected``). ASH's model was generated
with ``state`` and forbade any other key, so a scanner that wrote a suppression the way
the standard spells it lost its whole report to one unknown key. The model now reads
``status`` as ``state``.

Every SARIF format reaches that model, so the seed runs through every one of them: a
suppression is planted in the middle result of the format's capture, and the report must
be read whole with nothing repaired or recorded (the name is read, not changed), with
the finding hidden in the report when, and only when, the suppression is accepted. A
suppression that gives both names and disagrees is in doubt, and a finding in doubt is
shown.
"""

from __future__ import annotations

from typing import Any, Callable

import pytest

from automated_security_helper.utils.sarif_utils import is_result_suppressed
from tests.unit.data_loss.scanner_outputs.formats import (
    FORMATS,
    Format,
    read_unmutated,
    run_case,
)
from tests.unit.data_loss.scanner_outputs.mutations import (
    KEPT,
    Case,
    Outcome,
    check_costs_only_itself,
)

pytestmark = pytest.mark.unit

#: The suppression planted, and whether the report must hide the finding under it.
_SEEDS = {
    "accepted": ({"kind": "inSource", "status": "accepted"}, True),
    "under-review": ({"kind": "inSource", "status": "underReview"}, False),
    "rejected": ({"kind": "inSource", "status": "rejected"}, False),
    "state-accepted-status-rejected": (
        {"kind": "inSource", "state": "accepted", "status": "rejected"},
        False,
    ),
    "state-rejected-status-accepted": (
        {"kind": "inSource", "state": "rejected", "status": "accepted"},
        False,
    ),
    "no-state-at-all": ({"kind": "external"}, True),
}


def _seeded(name: str) -> Case:
    suppression, _ = _SEEDS[name]

    def build(document: dict[str, Any], k: int) -> str:
        document["runs"][0]["results"][k]["suppressions"] = [dict(suppression)]
        return f"runs/0/results/{k}/suppressions/0"

    return Case(f"S-suppression-{name}", "S", build, KEPT)


def _hidden(outcome: Outcome) -> set[str]:
    """The identities of the results the report hides."""
    return {
        result["correlationGuid"]
        for run in (outcome.report or {}).get("runs") or []
        for result in run.get("results") or []
        if isinstance(result.get("correlationGuid"), str)
        and is_result_suppressed(result)
    }


@pytest.mark.parametrize("name", sorted(_SEEDS))
@pytest.mark.parametrize("fmt", FORMATS, ids=lambda fmt: fmt.label)
def test_a_suppression_is_kept_and_hides_its_finding_only_when_accepted(
    fmt: Format, name: str, work: Callable
) -> None:
    _, hides = _SEEDS[name]
    _, baseline = read_unmutated(fmt, work)
    assert not baseline.refused, baseline.describe()

    trial = run_case(fmt, _seeded(name), work)

    check_costs_only_itself(trial)
    seeded = trial.ids[trial.k]
    owed = _hidden(baseline) - {seeded}
    if hides:
        owed = owed | {seeded}
    assert _hidden(trial.outcome) == owed, (
        f"{fmt.label}: the finding under the {name} suppression is "
        f"{'hidden' if seeded in _hidden(trial.outcome) else 'shown'}"
    )
