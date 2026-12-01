# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A target recorded as unevaluated can carry the reason its result was not graded.

The plugin base keeps the names of the targets its tool never evaluated
(``record_unevaluated_target``), and the executor grades a run that names any of
them ERROR with one reason that counts them. A scanner that knows why a target's
result could not be graded (its results file was empty, held no run, could not be
read, or was never written) had no way to say so, so every such row read "no rule
was evaluated against some of its targets". ``record_unevaluated_target`` now takes
the code, and the plugin keeps it for the run:

* the first code a run records is the one kept, whatever a later target gives;
* a target recorded with no code, or with a value that is not written as a reason
  code, keeps nothing, and a run that keeps no code reads as it always did;
* ``clear_unevaluated_targets`` forgets the code with the names, so one target's
  code is not charged to the next, and a side run put back by ``_run_unrecorded``
  leaves the code as the scan's own run left it.

A reason code is a plain string (``ReasonCode`` is a set of constants, not a type),
so what counts as one is ``is_reason_code``, and an ``isinstance`` test against
``ReasonCode`` would refuse every real code.

The executor's side of the channel is pinned by
``tests/unit/core/phases/test_an_unevaluated_target_names_the_reason_its_scanner_gave.py``.
"""

from __future__ import annotations

import inspect
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_base import PluginBase
from automated_security_helper.core.exceptions import ReasonCode
from tests.unit.base.scanner_support import build_scanner

pytestmark = pytest.mark.unit


def by_keyword(scanner, name, code):
    scanner.record_unevaluated_target(name, reason=code)


def by_position(scanner, name, code):
    scanner.record_unevaluated_target(name, code)


#: The two ways a caller can pass the code: the signature takes either.
WAYS_TO_GIVE_A_CODE = pytest.mark.parametrize(
    "give", [by_keyword, by_position], ids=["keyword", "position"]
)

#: Values a caller can hand over that are not a reason code. The last is a mock, as a
#: plugin double answers any attribute with one.
NOT_A_REASON_CODE = [
    pytest.param(None, id="none"),
    pytest.param("", id="an empty string"),
    pytest.param("x", id="one character"),
    pytest.param("Results Empty", id="words with capitals"),
    pytest.param("results-empty", id="a hyphen"),
    pytest.param("results_empty\n", id="a trailing newline"),
    pytest.param("r" * 49, id="too long"),
    pytest.param(7, id="a number"),
    pytest.param(b"results_empty", id="bytes"),
    pytest.param(["results_empty"], id="a list"),
    pytest.param(MagicMock(), id="a mock"),
]


@pytest.fixture
def scanner(plugin_context):
    return build_scanner(plugin_context)


def test_the_plugin_base_declares_the_reason_as_a_read_only_property():
    declared = inspect.getattr_static(PluginBase, "unevaluated_target_reason")

    assert isinstance(declared, property)
    assert declared.fset is None


def test_a_scanner_starts_with_no_reason_kept(scanner):
    assert scanner.unevaluated_target_reason is None


@WAYS_TO_GIVE_A_CODE
def test_a_target_recorded_with_a_reason_keeps_that_reason(scanner, give):
    give(scanner, "a.yaml", ReasonCode.RESULTS_EMPTY)

    assert scanner.unevaluated_targets == ["a.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_EMPTY


def test_control_a_target_recorded_with_no_reason_is_named_as_before(scanner):
    scanner.record_unevaluated_target("a.yaml")
    scanner.record_unevaluated_target("b.yaml")

    assert scanner.unevaluated_targets == ["a.yaml", "b.yaml"]


def test_a_target_recorded_with_no_reason_keeps_none(scanner):
    scanner.record_unevaluated_target("a.yaml")
    scanner.record_unevaluated_target("b.yaml")

    assert scanner.unevaluated_target_reason is None


def test_the_first_reason_a_run_records_is_the_one_kept(scanner):
    scanner.record_unevaluated_target("a.yaml", reason=ReasonCode.RESULTS_EMPTY)
    scanner.record_unevaluated_target("b.yaml", reason=ReasonCode.RESULTS_UNREADABLE)

    assert scanner.unevaluated_targets == ["a.yaml", "b.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_EMPTY


def test_a_later_target_with_no_reason_leaves_the_reason(scanner):
    scanner.record_unevaluated_target("a.yaml", reason=ReasonCode.RESULTS_NO_RUN)
    scanner.record_unevaluated_target("b.yaml")

    assert scanner.unevaluated_targets == ["a.yaml", "b.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_NO_RUN


def test_the_kept_reason_is_the_first_one_given_not_the_first_targets(scanner):
    """The contract keeps a reason while the run has kept none, so a target recorded
    with no code before a target that has one does not stop that code being kept. A
    row carries one reason, and it is the first code a scanner gave."""
    scanner.record_unevaluated_target("a.yaml")
    scanner.record_unevaluated_target("b.yaml", reason=ReasonCode.RESULTS_NOT_WRITTEN)

    assert scanner.unevaluated_targets == ["a.yaml", "b.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_NOT_WRITTEN


@pytest.mark.parametrize("reason", NOT_A_REASON_CODE)
def test_a_reason_that_is_not_a_reason_code_keeps_nothing(scanner, reason):
    scanner.record_unevaluated_target("a.yaml", reason=reason)

    assert scanner.unevaluated_targets == ["a.yaml"]
    assert scanner.unevaluated_target_reason is None


@pytest.mark.parametrize("reason", NOT_A_REASON_CODE)
def test_a_reason_that_is_not_a_reason_code_does_not_stop_a_later_code_being_kept(
    scanner, reason
):
    """What is kept first must be a code: a value that is not one, given first, would
    otherwise hold the place and keep the real code from being filed."""
    scanner.record_unevaluated_target("a.yaml", reason=reason)
    scanner.record_unevaluated_target("b.yaml", reason=ReasonCode.RESULTS_EMPTY)

    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize(
    "code",
    [
        ReasonCode.RESULTS_EMPTY,
        ReasonCode.RESULTS_NO_RUN,
        ReasonCode.RESULTS_UNREADABLE,
        ReasonCode.RESULTS_NOT_WRITTEN,
        ReasonCode.MODULE_IMPORT_FAILED,
    ],
)
def test_each_code_a_scanner_can_give_is_kept(scanner, code):
    """The four codes for a result that could not be graded, and one a scanner's own
    raise site carries."""
    scanner.record_unevaluated_target("a.yaml", reason=code)

    assert scanner.unevaluated_target_reason == code


def test_clearing_forgets_the_reason_with_the_names(scanner):
    scanner.record_unevaluated_target("a.yaml", reason=ReasonCode.RESULTS_EMPTY)

    scanner.clear_unevaluated_targets()

    assert scanner.unevaluated_targets == []
    assert scanner.unevaluated_target_reason is None


def test_a_run_after_a_clear_keeps_its_own_first_reason(scanner):
    scanner.record_unevaluated_target("a.yaml", reason=ReasonCode.RESULTS_EMPTY)
    scanner.clear_unevaluated_targets()

    scanner.record_unevaluated_target("b.yaml", reason=ReasonCode.RESULTS_UNREADABLE)

    assert scanner.unevaluated_targets == ["b.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_UNREADABLE


def test_the_kept_reason_is_one_of_the_attributes_a_side_run_puts_back():
    assert "_unevaluated_target_reason" in PluginBase._RUN_RECORD_ATTRIBUTES


def test_a_side_run_leaves_the_reason_the_scan_kept(scanner):
    scanner.record_unevaluated_target("a.yaml", reason=ReasonCode.RESULTS_EMPTY)

    def side_run(command, **kwargs):
        scanner.clear_unevaluated_targets()
        scanner.record_unevaluated_target(
            "side.yaml", reason=ReasonCode.RESULTS_UNREADABLE
        )
        return {}

    scanner._run_unrecorded(side_run, ["tool"])

    assert scanner.unevaluated_targets == ["a.yaml"]
    assert scanner.unevaluated_target_reason == ReasonCode.RESULTS_EMPTY


def test_a_side_runs_reason_is_not_left_on_a_scan_that_kept_none(scanner):
    scanner.record_unevaluated_target("a.yaml")

    def side_run(command, **kwargs):
        scanner.record_unevaluated_target("side.yaml", reason=ReasonCode.RESULTS_NO_RUN)
        return {}

    scanner._run_unrecorded(side_run, ["tool"])

    assert scanner.unevaluated_targets == ["a.yaml"]
    assert scanner.unevaluated_target_reason is None
