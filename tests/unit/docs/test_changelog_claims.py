# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What CHANGELOG.md says about results that state no finding, held to the sentence.

Each test pins one sentence of the entry, beside the tests that pin the pages
(``test_page_claims.py``). The file is read once, with every run of whitespace one
space, so a sentence that wraps across lines is the same sentence.
"""

from __future__ import annotations

import functools
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

CHANGELOG = Path(__file__).resolve().parents[3] / "CHANGELOG.md"


@functools.lru_cache(maxsize=None)
def _changelog() -> str:
    """CHANGELOG.md with every run of whitespace one space, read once."""
    return " ".join(CHANGELOG.read_text(encoding="utf-8").split())


def _assert_in_changelog(sentence: str) -> None:
    """Fail unless ``sentence`` is in CHANGELOG.md, and name the sentence that is not."""
    if " ".join(sentence.split()) in _changelog():
        return
    pytest.fail(
        "CHANGELOG.md no longer says what this test pins. If the entry changed on "
        "purpose, update the quote here.\n"
        f"  pinned: {' '.join(sentence.split())}",
        pytrace=False,
    )


def _assert_not_in_changelog(sentence: str) -> None:
    """Fail if ``sentence``, a wording the entry replaced, is back in CHANGELOG.md."""
    if " ".join(sentence.split()) not in _changelog():
        return
    pytest.fail(
        "CHANGELOG.md says again what this test requires it not to say.\n"
        f"  found: {' '.join(sentence.split())}",
        pytrace=False,
    )


def test_the_changelog_gives_no_severity_only_to_the_human_listings():
    """The entry gives the columns of the HTML, Markdown and text listings, which
    show no severity, to those listings alone, and says that the CSV and flat JSON
    rows keep their severity."""
    _assert_not_in_changelog("`result_kind` and no severity: the HTML report")
    _assert_in_changelog(
        "each with its scanner, rule, message, file and `result_kind` and no severity."
    )
    _assert_in_changelog(
        "The CSV and flat JSON rows keep it, with its severity, and gain a "
        "`result_kind` field."
    )


def test_the_changelog_names_the_inputs_whose_exit_code_changes():
    """At the default threshold the exit code changes for a result of these kinds
    that declares no ``issue_severity`` naming an ASH severity: at level ``note``
    with a rule score from 4.0 to 10, at level ``warning`` or ``error`` with a score
    above 0 and below 4.0, and with a ``null`` level; the entry names all three."""
    _assert_not_in_changelog("`MEDIUM`, the exit code does not change.")
    _assert_not_in_changelog("the exit code changes for one input:")
    _assert_in_changelog(
        "At the default threshold, `MEDIUM`, the exit code therefore changes for a "
        "result of these kinds that is not suppressed and declares no "
        "`issue_severity` that names an ASH severity: at level `note` with a rule "
        "score from 4.0 to 10 it now fails that threshold, and at level `warning` or "
        "`error` with a score above 0 and below 4.0 it no longer does. It also "
        "changes for one that sets its level to `null`. It states no finding, yet its "
        "severity reads `MEDIUM`, so it failed that threshold, and it no longer "
        "does."
    )


def test_the_changelog_grades_a_reporting_result_by_its_rules_score():
    """A result of these kinds that reports a problem is graded as a failing result
    is, by its rule's ``security-severity`` when it declares no ASH severity, which
    ASH did not read for these kinds before; the entry says so and no longer says
    that such a result is graded as before."""
    _assert_not_in_changelog("is a finding, graded as before:")
    _assert_in_changelog(
        "A result of such a kind that does report a problem is a finding, graded as "
        "a failing result is: by its `issue_severity` when that names an ASH "
        "severity, otherwise by its rule's `security-severity` score, which ASH now "
        "reads for these kinds too, otherwise by its level."
    )


def test_the_changelog_says_when_junit_writes_an_error():
    """JUnit writes an error only for a kind that asserts a finding or a level of
    ``error`` or ``warning``, and skips every ``notApplicable`` result; the entry
    says so and no longer says that JUnit grades each result by its level."""
    _assert_not_in_changelog("JUnit grades each result by its level")
    _assert_in_changelog(
        "JUnit writes an error only for a result whose kind is `fail`, `open` or "
        "`review` or whose level is `error` or `warning`, and it writes a "
        "`notApplicable` result as a skipped case at any level, so a result of these "
        "kinds that the exit code counts is not written as an error when its level "
        "is `note`, `none` or `null`, or when its kind is "
        "`notApplicable`."
    )


def test_the_changelog_says_where_the_explorer_lists_such_a_result():
    """The entry says that ``ash inspect findings`` lists a result that states no
    finding only under its Show filter's Only information, where no Severity value
    lists it, and that every other view leaves it out."""
    _assert_not_in_changelog("`ash inspect findings` counts it as information. The CSV")
    _assert_in_changelog(
        "`ash inspect findings` counts it as information. It lists such a result only "
        "when its Show filter is set to Only information, and no Severity value lists "
        "one; every other view, the one shown at start included, leaves it out, and "
        "the status bar's `Showing N of M` line names how many it hides."
    )


def test_the_changelog_says_ghas_now_takes_such_a_result_that_reports_a_problem():
    """The entry says the GitHub code scanning file now holds a result of kind pass,
    notApplicable or informational that reports a problem by its level or its
    declared ``issue_severity``, at its level and without its kind."""
    _assert_in_changelog(
        "The GitHub code scanning export now holds a result of kind `pass`, "
        "`notApplicable` or `informational` whose level or `issue_severity` reports "
        "a problem, at its level and without its kind; it used to leave out every "
        "result whose kind is not `fail`."
    )


def test_the_changelog_says_where_suppressed_information_is_named():
    _assert_in_changelog(
        "in no suppressed figure; `ash inspect findings` names how many are suppressed "
        "beside its information figure, as in `2 information (1 suppressed)`, and the "
        "scan summary prints a line for each scanner that holds such results)"
    )
