# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests: the junitxml reporter reads the threshold from the config.

Why this file exists separately from test_junitxml_threshold_ladder.py
---------------------------------------------------------------------
That file drives the threshold by injecting ``properties.severity_threshold``
onto each SARIF result. Nothing in ASH writes that property -- it has one
reader, in the reporter, and no writer anywhere in the repository -- so every
one of its twenty cells exercised a path a real scan never takes. The matrix was
green while the reporter emitted ``<error>`` for every sub-threshold finding in
production, because the property was absent, ``threshold`` was therefore None,
the guard short-circuited, and ``is_actionable`` kept its initial True. The
``Skipped`` branch was unreachable outside those fixtures.

So a green fixture-driven matrix is not evidence that the gate works. The tests
here drive the threshold the way a scan does -- through
``model.ash_config.global_settings.severity_threshold`` -- and set no per-result
property at all. Every assertion below fails on the code as it stood before the
threshold source was fixed.

Per-scanner threshold overrides
-------------------------------
``_compute_exit_code`` grades each result by the threshold governing its own
scanner (``ScannerStatisticsCalculator.get_scanner_threshold_info``, memoized
per scanner), so a scanner the operator tightened or relaxed through
``options.severity_threshold`` was judged by its own setting in the exit code
and the summary table, and by the global setting in this report. An earlier
version of this docstring said the exit code did not consult them; it does, and
``TestScannerThresholdIsRead`` pins the reporter to the same resolver.

What these tests do not cover
-----------------------------
* ``<failure>``. The reporter imports only ``Error`` and ``Skipped``, so a
  qualifying finding is always ``<error>`` and never ``<failure>``. That is
  unchanged here and pinned only incidentally, by asserting on ``error``.
"""

import xml.etree.ElementTree as ET  # nosec B405

import pytest

from automated_security_helper.core.scanner_statistics_calculator import (
    ScannerStatisticsCalculator,
)
from tests.unit.plugin_modules.ash_builtin.reporters.test_junitxml_reporter import (
    ALL_SARIF_LEVELS,
    THRESHOLD_QUALIFYING_LEVELS,
    _get_reporter,
    _make_model,
    _make_result,
    _make_run,
    _outcome,
)
from tests.utils.scanner_thresholds import without_scanner_thresholds

pytestmark = pytest.mark.unit

# THRESHOLD_QUALIFYING_LEVELS and ALL_SARIF_LEVELS are imported rather than
# transcribed again. This file used to carry its own copy, which meant one table
# existed three times -- here, in test_junitxml_threshold_ladder.py, and inside
# run_ash_scan._compute_exit_code -- and the two test copies could have drifted
# apart without any test noticing. The single remaining transcription lives in
# the helper module, tied to the ladder by
# TestQualifyingLevelsMatchTheLadder.


def _render_from_config(tmp_path, level, threshold, issue_severity=None):
    """Report one finding whose threshold comes only from the scan config.

    The result deliberately carries no ``severity_threshold`` and no
    ``below_threshold`` property, so the reporter has nowhere to read a
    threshold from except the config. The threshold is always set explicitly
    rather than left at the default, because ``get_default_config`` honours the
    ``ASH_CONFIG`` environment variable and a defaulted threshold would make
    these assertions depend on the environment.
    """
    result = _make_result(level=level, scanner_name="bandit")
    if issue_severity is not None:
        result.properties.__pydantic_extra__["issue_severity"] = issue_severity

    model = without_scanner_thresholds(_make_model(runs=[_make_run(results=[result])]))
    model.ash_config.global_settings.severity_threshold = threshold

    output = _get_reporter(tmp_path).report(model)
    return ET.fromstring(output).find(".//testcase")  # nosec B314


def _render_kind(tmp_path, level, threshold, kind):
    """Report one finding at an explicit SARIF ``kind`` and return its testcase."""
    result = _make_result(level=level, scanner_name="cdk-nag")
    result.kind = kind
    model = without_scanner_thresholds(_make_model(runs=[_make_run(results=[result])]))
    model.ash_config.global_settings.severity_threshold = threshold
    output = _get_reporter(tmp_path).report(model)
    return ET.fromstring(output).find(".//testcase")  # nosec B314


def _no_finding_outcome(tmp_path, threshold, **properties):
    """The outcome of the case of a `pass` result at level `none`, which states no
    finding, with *properties* set on it, under *threshold* from the scan config."""
    result = _make_result(level="none", scanner_name="bandit", **properties)
    result.kind = "pass"
    model = without_scanner_thresholds(_make_model(runs=[_make_run(results=[result])]))
    model.ash_config.global_settings.severity_threshold = threshold
    output = _get_reporter(tmp_path).report(model)
    return _outcome(ET.fromstring(output).find(".//testcase"))  # nosec B314


class TestConfigThresholdIsRead:
    """The defect, stated as the two cells CI actually hit."""

    def test_note_finding_is_skipped_under_the_configured_medium_threshold(
        self, tmp_path
    ):
        """Bandit's LOW findings are SARIF `note`; six of them turned CI red.

        Before the fix this was ``<error>``: with no per-result property the
        reporter never obtained a threshold, so it never consulted the ladder,
        and ``result.kind`` defaulting to ``Kind.fail`` satisfied the kind check
        before ``level`` was looked at.
        """
        testcase = _render_from_config(tmp_path, level="note", threshold="MEDIUM")
        assert _outcome(testcase) == "below-threshold"
        assert testcase.find("skipped").get("type") == "threshold"

    def test_none_finding_is_skipped_under_the_configured_medium_threshold(
        self, tmp_path
    ):
        """Level `none` maps to INFO, below every threshold except ALL."""
        testcase = _render_from_config(tmp_path, level="none", threshold="MEDIUM")
        assert _outcome(testcase) == "below-threshold"

    def test_a_qualifying_finding_is_still_an_error(self, tmp_path):
        """Positive control: the fix must not skip everything.

        Without this, a helper that returned a falsy threshold -- or an
        ``is_actionable`` wired to False -- would pass every assertion above
        while reporting a critical finding as skipped.
        """
        testcase = _render_from_config(tmp_path, level="error", threshold="MEDIUM")
        assert _outcome(testcase) == "actionable"


class TestConfigThresholdMatrix:
    """All five thresholds against all four levels, driven through config."""

    @pytest.mark.parametrize("threshold", sorted(THRESHOLD_QUALIFYING_LEVELS))
    @pytest.mark.parametrize("level", ALL_SARIF_LEVELS)
    def test_matches_the_exit_code_qualifying_levels(self, tmp_path, level, threshold):
        qualifies = level in THRESHOLD_QUALIFYING_LEVELS[threshold]
        expected = "actionable" if qualifies else "below-threshold"
        actual = _outcome(_render_from_config(tmp_path, level, threshold))
        assert actual == expected, (
            f"threshold={threshold} level={level}: exit code says "
            f"{'qualifying' if qualifies else 'below threshold'}, "
            f"reporter says {actual}"
        )

    def test_both_outcomes_occur(self, tmp_path):
        """Guards against a matrix that is uniformly one value."""
        outcomes = {
            _outcome(_render_from_config(tmp_path, lvl, t))
            for t in THRESHOLD_QUALIFYING_LEVELS
            for lvl in ALL_SARIF_LEVELS
        }
        assert outcomes == {"actionable", "below-threshold"}


class TestIssueSeverityWinsOverLevel:
    """properties.issue_severity decides where a scanner emits it.

    Same precedence as count_actionable_results (aggregation.py:505-513) and the
    exit code (run_ash_scan.py:1098-1106). It is load-bearing because SARIF has
    four levels for ASH's five severities: `error` covers CRITICAL and HIGH.
    """

    def test_high_issue_severity_is_below_a_critical_threshold(self, tmp_path):
        """Judged from level `error` alone this would be actionable."""
        testcase = _render_from_config(
            tmp_path, level="error", threshold="CRITICAL", issue_severity="HIGH"
        )
        assert _outcome(testcase) == "below-threshold"

    def test_critical_issue_severity_is_actionable_at_a_critical_threshold(
        self, tmp_path
    ):
        """The other side of the same cell, so the test above cannot pass by
        gating everything off."""
        testcase = _render_from_config(
            tmp_path, level="error", threshold="CRITICAL", issue_severity="CRITICAL"
        )
        assert _outcome(testcase) == "actionable"

    def test_an_unrecognised_issue_severity_falls_back_to_the_level(self, tmp_path):
        """Checkov omits issue_severity, so the level path must stay live."""
        testcase = _render_from_config(
            tmp_path, level="note", threshold="MEDIUM", issue_severity="not-a-severity"
        )
        assert _outcome(testcase) == "below-threshold"


class TestAResultThatStatesAFindingIsJudgedByTheGateAlone:
    """The exit code reads neither ``below_threshold`` nor a per-result
    ``severity_threshold``, so the report does not either.

    A result that states a finding is an error exactly when its severity fails the
    threshold its scanner is judged against, and a skip below it. The two
    properties choose between a passing case and a skip only for a result that
    states no finding, which the exit code counts nowhere.
    """

    def test_a_threshold_property_does_not_keep_a_finding_the_gate_passes(
        self, tmp_path
    ):
        """A result-level ALL leaves a `none` finding below a MEDIUM gate."""
        result = _make_result(
            level="none", scanner_name="bandit", severity_threshold="ALL"
        )
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"
        output = _get_reporter(tmp_path).report(model)
        testcase = ET.fromstring(output).find(".//testcase")  # nosec B314
        assert _outcome(testcase) == "below-threshold"

    def test_below_threshold_does_not_set_aside_a_finding_the_gate_fails(
        self, tmp_path
    ):
        """A `below_threshold` flag leaves a qualifying level an error."""
        result = _make_result(
            level="error", scanner_name="bandit", below_threshold=True
        )
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"
        output = _get_reporter(tmp_path).report(model)
        testcase = ET.fromstring(output).find(".//testcase")  # nosec B314
        assert _outcome(testcase) == "actionable"

    def test_a_threshold_property_still_chooses_for_a_result_stating_no_finding(
        self, tmp_path
    ):
        """Kind `pass` at level `none` states no finding, so the exit code counts it
        nowhere: a result-level ALL makes it a passing case, where it is a skip
        below the MEDIUM gate without the property."""
        plain = _no_finding_outcome(tmp_path, "MEDIUM")
        own = _no_finding_outcome(tmp_path, "MEDIUM", severity_threshold="ALL")
        assert (plain, own) == ("below-threshold", "silent")

    def test_below_threshold_still_sets_aside_a_result_stating_no_finding(
        self, tmp_path
    ):
        """The same result under ALL is a passing case; the flag makes it a skip."""
        plain = _no_finding_outcome(tmp_path, "ALL")
        flagged = _no_finding_outcome(tmp_path, "ALL", below_threshold=True)
        assert (plain, flagged) == ("silent", "below-threshold")


class TestOptOutStillBypassesTheGate:
    """respect_severity_threshold=False must ignore the config threshold too.

    The opt-out was previously easy to satisfy by accident: with the gate dead,
    disabling it changed nothing. Now that the gate is live, this is a real
    assertion.
    """

    def test_disabled_option_reports_a_sub_threshold_finding_as_an_error(
        self, tmp_path
    ):
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            JUnitXMLReporterConfig,
            JUnitXMLReporterConfigOptions,
        )

        config = JUnitXMLReporterConfig(
            options=JUnitXMLReporterConfigOptions(respect_severity_threshold=False)
        )
        result = _make_result(level="note", scanner_name="bandit")
        model = _make_model(runs=[_make_run(results=[result])])
        model.ash_config.global_settings.severity_threshold = "CRITICAL"
        output = _get_reporter(tmp_path, config=config).report(model)
        testcase = ET.fromstring(output).find(".//testcase")  # nosec B314
        assert _outcome(testcase) == "actionable"


class TestConfiguredSeverityThresholdHelper:
    """The threshold source itself, read directly.

    Asserting on the helper as well as through the reporter is deliberate: a
    reporter-only test cannot distinguish "read the config" from "happened to
    agree with the config's default".
    """

    def test_reads_global_settings(self, tmp_path):
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            _configured_severity_threshold,
        )

        model = _make_model()
        model.ash_config.global_settings.severity_threshold = "HIGH"
        assert _configured_severity_threshold(model) == "HIGH"

    def test_upper_cases_the_value(self):
        """The ladder is case-sensitive and reads an unrecognised value as
        CRITICAL, so a lowercase threshold would silently loosen the gate."""
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            _configured_severity_threshold,
        )

        class _Settings:
            severity_threshold = "low"

        class _Config:
            global_settings = _Settings()

        class _Model:
            ash_config = _Config()

        assert _configured_severity_threshold(_Model()) == "LOW"

    def test_falls_back_to_a_threshold_the_ladder_recognises(self):
        """With no config, the result must be a VALID threshold, not merely the constant.

        This test used to assert equality with ``ASH_DEFAULT_SEVERITY_LEVEL``,
        which could not fail for the reason that matters: it compared the
        function against the same constant the function reads, so it pinned
        *which* constant was used and said nothing about whether the value was
        usable. ``ASH_DEFAULT_SEVERITY_LEVEL`` is an unvalidated
        ``os.environ.get``, and the ladder reads an unrecognised threshold as
        CRITICAL -- so ``ASH_DEFAULT_SEVERITY_LEVEL=INFO``, a plausible way to
        ask for "report everything", would have produced the strictest gate in
        the codebase and this assertion would still have passed.

        Membership in ``SEVERITY_THRESHOLDS`` is the property that actually
        protects the gate.
        """
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            _configured_severity_threshold,
        )
        from automated_security_helper.utils.severity_ladder import (
            SEVERITY_THRESHOLDS,
        )

        class _Model:
            ash_config = None

        assert _configured_severity_threshold(_Model()) in SEVERITY_THRESHOLDS

    def test_an_unrecognised_threshold_is_coerced_to_all_not_to_critical(self):
        """The dangerous direction, pinned.

        An unrecognised threshold reaches the ladder as CRITICAL, the strictest
        gate, so a typo silently hides findings. Coercing to ALL fails toward
        reporting instead. Asserting ALL specifically rather than just "valid" is
        the point: CRITICAL is also valid and would satisfy a weaker assertion
        while being exactly the wrong answer.
        """
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            _configured_severity_threshold,
        )

        class _Settings:
            severity_threshold = "INFO"  # plausible, and not a valid threshold

        class _Config:
            global_settings = _Settings()

        class _Model:
            ash_config = _Config()

        assert _configured_severity_threshold(_Model()) == "ALL"

    def test_an_unrecognised_per_result_property_falls_back_to_config(self, tmp_path):
        """A bad per-result threshold must not gate like CRITICAL either.

        Only a result that states no finding reads the property, so this one is of
        kind `pass` at level `none`."""
        # Under ALL a `none` result is at the threshold, so it is a passing case.
        # Had "INFO" reached the ladder it would have gated like CRITICAL and
        # skipped it.
        outcome = _no_finding_outcome(tmp_path, "ALL", severity_threshold="INFO")
        assert outcome == "silent"


class TestScannerThresholdIsRead:
    """A scanner's own ``options.severity_threshold`` governs its findings.

    The exit code resolves the threshold per result's scanner through
    ``ScannerStatisticsCalculator.get_scanner_threshold_info``; the reporter
    read ``global_settings.severity_threshold`` for every result, so a finding
    the exit code ignored under a scanner's CRITICAL override was still an
    ``<error>`` here (and the reverse under a scanner's LOW override).
    """

    @staticmethod
    def _render(tmp_path, scanner_name, level, scanner_threshold):
        result = _make_result(level=level, scanner_name=scanner_name)
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"
        model.ash_config.scanners.bandit.options.severity_threshold = scanner_threshold
        output = _get_reporter(tmp_path).report(model)
        return ET.fromstring(output).find(".//testcase")  # nosec B314

    def test_a_scanner_relaxed_to_critical_skips_its_warning_finding(self, tmp_path):
        """At the base this was ``<error>``: MEDIUM graded a warning actionable."""
        testcase = self._render(tmp_path, "bandit", "warning", "CRITICAL")
        assert _outcome(testcase) == "below-threshold"

    def test_a_scanner_tightened_to_low_reports_its_note_finding(self, tmp_path):
        """At the base this was skipped: MEDIUM graded a note below threshold."""
        testcase = self._render(tmp_path, "bandit", "note", "LOW")
        assert _outcome(testcase) == "actionable"

    def test_another_scanner_keeps_the_global_threshold(self, tmp_path):
        """The control: bandit's override reaches bandit's findings only."""
        testcase = self._render(tmp_path, "semgrep", "warning", "CRITICAL")
        assert _outcome(testcase) == "actionable"

    @staticmethod
    def _render_cdk_nag(tmp_path, level, scanner_threshold):
        """A finding of the hyphenated scanner ``cdk-nag``, whose configuration
        section is the underscored ``cdk_nag``."""
        result = _make_result(level=level, scanner_name="cdk-nag")
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"
        model.ash_config.scanners.cdk_nag.options.severity_threshold = scanner_threshold
        # The resolver the exit code uses finds the section under the hyphenated
        # name; a reporter that looked the section up by the name as written
        # would read the global threshold instead.
        resolved = ScannerStatisticsCalculator.get_scanner_threshold_info(
            model, "cdk-nag"
        )
        assert resolved == (scanner_threshold, "config"), resolved
        output = _get_reporter(tmp_path).report(model)
        return ET.fromstring(output).find(".//testcase")  # nosec B314

    def test_a_hyphenated_scanner_name_finds_its_underscored_section(self, tmp_path):
        """The mapping a separate lookup would get wrong: cdk-nag relaxed to
        CRITICAL skips its warning finding, which the global MEDIUM would
        have reported."""
        testcase = self._render_cdk_nag(tmp_path, "warning", "CRITICAL")
        assert _outcome(testcase) == "below-threshold"

    def test_a_hyphenated_scanner_tightened_to_low_reports_its_note(self, tmp_path):
        """The other direction, so the case above cannot pass by skipping every
        cdk-nag finding."""
        testcase = self._render_cdk_nag(tmp_path, "note", "LOW")
        assert _outcome(testcase) == "actionable"


class TestActionableSubErrorFindingsAreNotSilentlyPassed:
    """The last silent-pass path in this reporter, and the one case it must keep.

    The emit cascade covers level `error`, kind `fail`, and level `warning`. An
    actionable finding at `note` or `none` whose kind is not `fail` matched none
    of them and fell through with no result element -- which renders as a passing
    test case. The reporter would decide a finding was actionable and then
    publish it as a pass.

    The fix is gated on `kind` rather than applied to every leftover, because
    `kind` is what distinguishes a finding from the absence of one. cdk-nag emits
    level `none` with kind `informational` for a COMPLIANT check, and erroring on
    that would report passed controls as problems -- turning a clean compliance
    scan red under a threshold of ALL, the opposite of the fix's intent.
    """

    @pytest.mark.parametrize("kind", ["open", "review"])
    @pytest.mark.parametrize("level", ["note", "none"])
    def test_a_finding_kind_is_reported_not_passed(self, tmp_path, level, kind):
        testcase = _render_kind(tmp_path, level=level, threshold="ALL", kind=kind)
        error = testcase.find("error")
        assert error is not None, (
            f"level={level} kind={kind} is actionable under ALL and asserts a "
            "finding, so it must not render as a bare passing test case"
        )
        assert error.get("type") == "note"
        assert testcase.find("failure") is None

    @pytest.mark.parametrize("kind", ["pass", "informational"])
    def test_a_non_finding_kind_that_states_no_finding_stays_a_passing_testcase(
        self, tmp_path, kind
    ):
        """The control that keeps the arm above from being over-broad: level
        ``none`` and no declared severity state no finding, so the exit code
        counts the result nowhere."""
        testcase = _render_kind(tmp_path, level="none", threshold="ALL", kind=kind)
        assert testcase.find("error") is None
        assert testcase.find("failure") is None
        assert testcase.find("skipped") is None

    @pytest.mark.parametrize("kind", ["pass", "informational"])
    def test_a_non_finding_kind_at_level_note_is_an_error_when_the_gate_fails_it(
        self, tmp_path, kind
    ):
        """A level of ``note`` reports a problem, which the exit code fails on at
        a threshold of ALL, so the report writes an error of type ``note``."""
        testcase = _render_kind(tmp_path, level="note", threshold="ALL", kind=kind)
        error = testcase.find("error")
        assert error is not None
        assert error.get("type") == "note"
        assert testcase.find("skipped") is None

    @pytest.mark.parametrize(
        "level, threshold",
        [
            ("note", "ALL"),
            ("warning", "ALL"),
            ("warning", "MEDIUM"),
            ("error", "ALL"),
            ("error", "MEDIUM"),
        ],
    )
    def test_a_not_applicable_result_the_gate_fails_is_an_error(
        self, tmp_path, level, threshold
    ):
        """A ``notApplicable`` result whose level reports a problem at or above
        the threshold is counted by the exit code as a finding, so the report
        writes an error of the level's type for it instead of a skipped case."""
        testcase = _render_kind(
            tmp_path, level=level, threshold=threshold, kind="notApplicable"
        )
        error = testcase.find("error")
        assert error is not None
        assert error.get("type") == level
        assert testcase.find("skipped") is None

    @pytest.mark.parametrize(
        "level, threshold",
        [("none", "ALL"), ("none", "MEDIUM"), ("note", "MEDIUM")],
    )
    def test_a_not_applicable_result_is_skipped_not_passed(
        self, tmp_path, level, threshold
    ):
        """SARIF ``notApplicable`` says the rule was NOT evaluated.

        cdk-nag writes it, with level ``none``, for a rule that raised instead
        of reaching an answer, and the exit code fails the scan for that rule
        through the run-level notification. The reporter used to render the
        result as a bare passing test case, so the JUnit artefact said the rule
        passed while the process status said it was never evaluated. Skipped is
        JUnit's own word for a test that did not run.

        A result that states no finding, or one below the threshold, is skipped
        as not evaluated whatever the gate says: under the default MEDIUM gate a
        cdk-nag ``none`` result is not read as "below configured severity
        threshold". Only a result the exit code fails on is an error (see the
        test above).
        """
        testcase = _render_kind(
            tmp_path, level=level, threshold=threshold, kind="notApplicable"
        )
        assert testcase.find("error") is None
        assert testcase.find("failure") is None
        skipped = testcase.find("skipped")
        assert skipped is not None
        assert skipped.get("type") == "not-evaluated"
        assert skipped.get("message") == "Rule was not evaluated for this target"

    @pytest.mark.parametrize("level", ["none", "warning", "error"])
    def test_a_not_applicable_result_is_skipped_with_the_gate_off(
        self, tmp_path, level
    ):
        """``respect_severity_threshold=False`` turns the severity gate off, and
        a result that was never evaluated has no severity to gate. A check placed
        inside the threshold-respecting path would, with the gate off, report a
        ``notApplicable`` result at ``warning`` or ``error`` as an error."""
        from automated_security_helper.plugin_modules.ash_builtin.reporters.junitxml_reporter import (
            JUnitXMLReporterConfig,
            JUnitXMLReporterConfigOptions,
        )

        config = JUnitXMLReporterConfig(
            options=JUnitXMLReporterConfigOptions(respect_severity_threshold=False)
        )
        result = _make_result(level=level, scanner_name="cdk-nag")
        result.kind = "notApplicable"
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"

        output = _get_reporter(tmp_path, config=config).report(model)

        testcase = ET.fromstring(output).find(".//testcase")  # nosec B314
        assert testcase.find("error") is None
        assert testcase.find("failure") is None
        skipped = testcase.find("skipped")
        assert skipped is not None
        assert skipped.get("type") == "not-evaluated"

    def test_a_suppression_in_effect_wins_over_not_applicable(self, tmp_path):
        """Two reasons to skip, one case: the suppression's, because the
        operator accepted that finding."""
        from automated_security_helper.schemas.sarif_schema_model import Suppression

        result = _make_result(
            level="none",
            scanner_name="cdk-nag",
            suppressions=[Suppression(kind="inSource", justification="accepted")],
        )
        result.kind = "notApplicable"
        model = without_scanner_thresholds(
            _make_model(runs=[_make_run(results=[result])])
        )
        model.ash_config.global_settings.severity_threshold = "MEDIUM"

        output = _get_reporter(tmp_path).report(model)

        testcase = ET.fromstring(output).find(".//testcase")  # nosec B314
        skipped = testcase.find("skipped")
        assert skipped is not None
        assert skipped.get("type") == "suppression"
        assert skipped.get("message") == "accepted"

    def test_cdk_nag_compliant_check_is_not_reported_as_a_problem(self, tmp_path):
        """cdk-nag's real compliant shape, named explicitly.

        ``cdk_nag_wrapper._level_and_kind`` returns ``(Level.none,
        Kind.informational)`` for a check whose compliance is anything but
        Non-Compliant. Under a threshold of ALL that finding is actionable, so it
        is exactly the case a blanket error arm would have broken.
        """
        from automated_security_helper.schemas.sarif_schema_model import Kind, Level

        testcase = _render_kind(
            tmp_path, level=Level.none, threshold="ALL", kind=Kind.informational
        )
        assert testcase.find("error") is None
        assert testcase.find("skipped") is None

    def test_below_threshold_still_wins_over_the_new_arm(self, tmp_path):
        """The new arm sits inside `if is_actionable`, so the gate still precedes it."""
        testcase = _render_kind(tmp_path, level="note", threshold="MEDIUM", kind="open")
        assert _outcome(testcase) == "below-threshold"


# ---------------------------------------------------------------------------
# The report follows the gate the exit code applies
# ---------------------------------------------------------------------------

_GATE_KINDS = ["fail", "open", "review", "pass", "informational", "notApplicable"]
_GATE_LEVELS = ["error", "warning", "note", "none", None]
_GATE_SEVERITIES = [None, "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_TYPE_BY_LEVEL = {
    "error": "error",
    "warning": "warning",
    "note": "note",
    "none": "note",
}


def _gate_shapes():
    """``rule id -> (kind, level, declared severity)`` for every combination."""
    return {
        f"{kind}/{level}/{severity}": (kind, level, severity)
        for kind in _GATE_KINDS
        for level in _GATE_LEVELS
        for severity in _GATE_SEVERITIES
    }


def _gate_model(threshold, extra_results=()):
    """One SARIF document that holds a result for every shape, at one threshold."""
    from automated_security_helper.config.default_config import get_default_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.schemas.sarif_schema_model import SarifReport

    results = []
    for rule, (kind, level, severity) in _gate_shapes().items():
        result = {
            "ruleId": rule,
            "kind": kind,
            "level": level,
            "message": {"text": rule},
        }
        if severity is not None:
            result["properties"] = {"issue_severity": severity}
        results.append(result)
    model = AshAggregatedResults()
    model.ash_config = get_default_config()
    model = without_scanner_thresholds(model)
    model.ash_config.global_settings.severity_threshold = threshold
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "bandit"}},
                    "results": results + list(extra_results),
                }
            ],
        }
    )
    return model


def _case_states(tmp_path, model):
    """``rule id -> (state, type)``: error, skipped or pass, with the element's type."""
    output = _get_reporter(tmp_path).report(model)
    states = {}
    for case in ET.fromstring(output).iter("testcase"):  # nosec B314
        error, skipped = case.find("error"), case.find("skipped")
        if error is not None:
            states[case.get("classname")] = ("error", error.get("type"))
        elif skipped is not None:
            states[case.get("classname")] = ("skipped", skipped.get("type"))
        else:
            states[case.get("classname")] = ("pass", None)
    return states


@pytest.mark.parametrize("threshold", ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
def test_a_case_is_an_error_exactly_when_the_gate_fails_the_result(
    tmp_path, monkeypatch, threshold
):
    """The exit code and the report are run on one document, at one threshold."""
    from automated_security_helper.interactions.run_ash_scan import (
        _result_fails_its_scanner_threshold,
        _scanner_threshold_lookup,
    )
    from automated_security_helper.utils.severity_ladder import (
        result_severity,
        severity_fails_threshold,
    )

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    shapes = _gate_shapes()
    model = _gate_model(threshold)
    threshold_for = _scanner_threshold_lookup(model)
    assert threshold_for(None) == threshold
    results = list(model.sarif.runs[0].results)
    failing = {
        result.ruleId
        for result in results
        if _result_fails_its_scanner_threshold(result, threshold_for)
    }
    states = _case_states(tmp_path, model)
    errors = {rule for rule, (state, _) in states.items() if state == "error"}

    assert len(results) == len(states) == len(shapes)
    assert failing and errors and len(failing) < len(results)
    assert sorted(errors - failing) == [], "errors the gate does not fail"
    assert sorted(failing - errors) == [], (
        "results the gate fails but the report passes or skips"
    )
    for rule in errors:
        kind, level, _ = shapes[rule]
        expected_type = _TYPE_BY_LEVEL.get(level) or (
            "error" if kind == "fail" else "note"
        )
        assert states[rule] == ("error", expected_type), rule
    # A result the gate does not fail keeps its outcome: not evaluated, a skip
    # below the threshold, or a bare passing case.
    for result in results:
        rule = result.ruleId
        if rule in failing:
            continue
        if shapes[rule][0] == "notApplicable":
            expected = ("skipped", "not-evaluated")
        elif severity_fails_threshold(result_severity(result), threshold):
            expected = ("pass", None)
        else:
            expected = ("skipped", "threshold")
        assert states[rule] == expected, rule


@pytest.mark.parametrize("kind", ["fail", "pass", "notApplicable"])
def test_a_suppressed_result_stays_a_suppression_case(tmp_path, monkeypatch, kind):
    """A suppression in effect decides the case, whatever the gate says of the result."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    suppressed = {
        "ruleId": "suppressed",
        "kind": kind,
        "level": "error",
        "message": {"text": "suppressed"},
        "suppressions": [
            {"kind": "external", "state": "accepted", "justification": "accepted"}
        ],
    }
    model = _gate_model("MEDIUM", [suppressed])

    states = _case_states(tmp_path, model)

    assert states["suppressed"] == ("skipped", "suppression")


# What a result says of its own threshold is no part of the exit code's rule, so it
# is no part of the report's: each shape is the case the gate decides, with the
# state the case has under a MEDIUM gate.
_PROPERTY_SHAPES = {
    "below-threshold-flag": (
        ("fail", "error", {"below_threshold": True}),
        ("error", "error"),
    ),
    "stricter-own-threshold": (
        (
            "fail",
            "error",
            {"issue_severity": "HIGH", "severity_threshold": "CRITICAL"},
        ),
        ("error", "error"),
    ),
    "looser-own-threshold": (
        ("fail", "note", {"severity_threshold": "ALL"}),
        ("skipped", "threshold"),
    ),
    "not-applicable-flag": (
        ("notApplicable", "warning", {"below_threshold": True}),
        ("error", "warning"),
    ),
}


@pytest.mark.parametrize("rule", sorted(_PROPERTY_SHAPES))
def test_a_property_a_result_carries_does_not_move_a_case_the_gate_decides(
    tmp_path, monkeypatch, rule
):
    """A result that states a finding is an error exactly when the gate fails it."""
    from automated_security_helper.interactions.run_ash_scan import (
        _result_fails_its_scanner_threshold,
        _scanner_threshold_lookup,
    )

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    (kind, level, properties), expected = _PROPERTY_SHAPES[rule]
    shape = {
        "ruleId": rule,
        "kind": kind,
        "level": level,
        "message": {"text": rule},
        "properties": properties,
    }
    model = _gate_model("MEDIUM", [shape])
    threshold_for = _scanner_threshold_lookup(model)
    (result,) = [r for r in model.sarif.runs[0].results if r.ruleId == rule]

    # The gate is the reference: it fails the shapes expected as errors.
    fails = _result_fails_its_scanner_threshold(result, threshold_for)
    assert fails is (expected[0] == "error")
    assert _case_states(tmp_path, model)[rule] == expected
