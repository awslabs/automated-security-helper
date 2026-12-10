# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The JUnit XML reporter.

The per-result projection is a frame (``_junitxml_frame``): each result's outcome
(suppressed, not evaluated, policy-skipped, below the threshold, an error of some
type, or passing) is a ``when/then`` chain over its yes/no columns, and the
grouping of cases into suites is a group-by in first-seen order.

What stays row-wise Python here is what reads one result's own object graph or
the recorded configuration, which is lookup against the model rather than algebra
over rows: the scanner and project of a result, its message, rule and metadata
text, the suppressions in effect, the severity gate (a threshold resolved from five
sources and a shared ladder that logs for an unrecognised one, run once for each
result no earlier flag settled), and the construction and serialization of the
``junitparser`` elements.
"""

import re
from typing import Annotated, Any, Literal, TYPE_CHECKING

from pydantic import Field

if TYPE_CHECKING:
    from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.base.options import ReporterOptionsBase
from automated_security_helper.base.reporter_plugin import (
    ReporterPluginBase,
    ReporterPluginConfigBase,
    ReporterWorkspaceBehaviour,
)
from automated_security_helper.core.constants import ASH_DEFAULT_SEVERITY_LEVEL
from automated_security_helper.core.enums import ThresholdSource
from automated_security_helper.core.scanner_statistics_calculator import (
    ScannerStatisticsCalculator,
)
from automated_security_helper.models.flat_vulnerability import (
    BELOW_THRESHOLD_PROPERTY,
    extract_workspace_project,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters._junitxml_frame import (
    CaseOutcome,
    cases_frame,
    suite_members,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.workspace_section import (
    workspace_policy_gates,
    workspace_project_scanner_thresholds,
    workspace_project_thresholds,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.workspace_skipped_rows import (
    skipped_project_detail,
    skipped_projects,
)
from automated_security_helper.plugins.decorators import ash_reporter_plugin
from automated_security_helper.utils.policy_origin import is_policy_origin
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.sarif_utils import (
    FINDING_KINDS,
    result_message_text,
    result_rule_id,
    suppressions_in_effect,
)
from automated_security_helper.models.vocab import SeverityThreshold
from automated_security_helper.utils.severity_ladder import (
    SEVERITIES,
    SEVERITY_THRESHOLDS,
    result_states_no_finding,
    sarif_level_fails_threshold,
    severity_fails_threshold,
)


import defusedxml
import warnings


# The SARIF `kind` values that assert a finding exists are `sarif_utils.FINDING_KINDS`,
# shared with the other reporters (`fail`, `open` and `review`). The emit cascade
# below gives all three the same arm: an actionable one is an <error>, typed by
# its level, else `error` for `fail` and `note` for the other two.
#
# With the severity threshold respected (the default) the report follows the exit
# code: a result is an <error> exactly when the exit code counts it. That is a
# result that states a finding (`result_states_no_finding` in
# `utils.severity_ladder`, the rule every count, gate and export reads) and whose
# graded severity, its `issue_severity` when that names an ASH severity and the
# level otherwise, is at or above the threshold its scanner is judged against. Its
# kind and level decide only the error's `type`: the level's own type, else
# `error` for `fail` and `note` for any other kind.
#
# A result of kind `pass`, `informational` or `notApplicable` states no finding
# when its level is `none` or not stated and no `issue_severity` it declares is
# above INFO. The exit code counts it nowhere, so it is a passing test case, or a
# skipped one below the threshold. cdk-nag uses `informational` for a COMPLIANT
# check (cdk_nag_wrapper._level_and_kind). A `notApplicable` result the exit code
# does not count is skipped as not evaluated: the rule was NOT evaluated, so a
# bare test case would say it passed (see the emit cascade in `report`).
#
# A result that states a finding is judged by that gate alone. The exit code reads
# neither a `below_threshold` property nor a per-result `severity_threshold`, so
# the report does not either; only a result that states no finding reads them, and
# there they choose between a passing test case and a skipped one.
#
# With the threshold not respected no severity is graded. A result of kind `fail`,
# `open` or `review` is an <error>, and so is a `pass` or `informational` result
# at level `error` or `warning`; every `notApplicable` result is skipped.

#: The ``type`` attribute on a skipped project's ``<skipped>`` element. Distinct
#: from the existing ``suppression`` and ``threshold`` types, which are both about
#: a finding that exists; this one says no scan happened. Named on the module so a
#: consumer and a test can select on it without matching the message text.
SKIPPED_PROJECT_SKIP_TYPE = "project-skipped"

#: The ``classname`` on a skipped project's test case. Not a scanner name, because
#: no scanner ran: attributing the case to one would put a project nothing
#: examined inside a tool's results.
SKIPPED_PROJECT_CLASSNAME = "ash.workspace"


#: The ``type`` of the skip a non-gating policy-origin finding is reported with.
POLICY_NOT_GATING_SKIP_TYPE = CaseOutcome.POLICY_NOT_GATING.value


def _normalized_threshold(value: object) -> str | None:
    """Upper-case *value* if it names a threshold the ladder recognises, else None.

    One validation point for both threshold sources. Returning None for an
    unrecognised value rather than passing it through matters because the ladder
    reads an unknown threshold as CRITICAL, which is the strictest gate -- so a
    typo silently hides findings instead of surfacing an error.
    """
    if not value:
        return None
    upper = str(value).upper()
    return upper if upper in SEVERITY_THRESHOLDS else None


def _configured_severity_threshold(model: "AshAggregatedResults") -> str:
    """The severity threshold this scan was configured with.

    Read from ``global_settings.severity_threshold``, which is where the gate
    actually lives. This is the same field the exit code reads
    (``run_ash_scan._compute_exit_code``) for a finding whose scanner has no
    threshold of its own and whose project recorded none, and the same one
    ``ReportContentEmitter`` falls back to in that case, so the report and the
    exit code cannot describe different runs. The per-project and per-scanner
    gates are read ahead of it in ``report`` (``workspace_project_thresholds``,
    ``_scanner_threshold``).

    Upper-cased because the ladder in ``utils.severity_ladder`` is
    case-SENSITIVE and ``_compute_exit_code`` upper-cases too. Without it a
    lowercase value would gate like CRITICAL here and MEDIUM there. The field is
    a ``Literal`` of upper-case names today, so this is defensive rather than
    load-bearing -- but it is load-bearing the moment anything sets the field
    from outside that Literal, which a per-project workspace threshold would do.

    Validated against ``SEVERITY_THRESHOLDS`` rather than trusted, and this is
    the interesting part. With no config the value comes from
    ``ASH_DEFAULT_SEVERITY_LEVEL``, which is an unvalidated
    ``os.environ.get(..., "MEDIUM")``. The ladder reads an *unrecognised*
    threshold as CRITICAL, so an operator who sets
    ``ASH_DEFAULT_SEVERITY_LEVEL=INFO`` meaning "report everything" would get the
    strictest possible gate and see every finding below ``error`` silently
    skipped -- a failure in the dangerous direction, from a plausible mistake,
    with nothing in the output to say it happened.

    An unrecognised value is therefore coerced to ``ALL`` with a warning rather
    than passed through. ``ALL`` is chosen over raising because a reporter that
    throws mid-report loses the whole artefact, and over ``MEDIUM`` because when
    the configuration is not understood the safe reading is to report everything
    and let a human filter, not to silently drop findings.
    """
    threshold = ASH_DEFAULT_SEVERITY_LEVEL
    config = getattr(model, "ash_config", None)
    if config is not None and getattr(
        getattr(config, "global_settings", None), "severity_threshold", None
    ):
        threshold = config.global_settings.severity_threshold

    normalized = _normalized_threshold(threshold)
    if normalized is None:
        ASH_LOGGER.warning(
            "Unrecognised severity threshold %r; the JUnit XML report will treat "
            "every finding as actionable (ALL) rather than apply an unknown gate. "
            "Valid values are: %s.",
            threshold,
            ", ".join(SEVERITY_THRESHOLDS),
        )
        return SeverityThreshold.ALL.value
    return normalized


def _scanner_threshold(
    model: "AshAggregatedResults", scanner_name: str, cache: dict[str, Any]
) -> str | None:
    """The scanner's own ``options.severity_threshold``, normalized, or None.

    Read through ``ScannerStatisticsCalculator.get_scanner_threshold_info``, the
    resolver the exit code grades each result by and the summary table prints,
    so the report cannot call a finding actionable that the exit code ignores
    (or the reverse). The resolver names three sources: ``config`` (the
    scanner's own ``options.severity_threshold``), ``global`` (the scan's
    ``global_settings``) and ``unavailable`` (no recorded configuration, so
    ASH's default). Only ``config`` counts here: the other two are the one
    value ``_configured_severity_threshold`` already reads, and it validates
    that value and warns where the resolver would pass an unrecognised one
    through. Memoized per scanner because the resolver dumps the whole
    scanners section on every call and a large SARIF carries one result per
    finding.
    """
    if scanner_name not in cache:
        threshold, source = ScannerStatisticsCalculator.get_scanner_threshold_info(
            model, scanner_name
        )
        cache[scanner_name] = (
            _normalized_threshold(threshold)
            if source == ThresholdSource.CONFIG
            else None
        )
    return cache[scanner_name]


#: XML 1.0 forbids these characters in text and attributes (section 2.2): C0
#: controls other than tab, line feed and carriage return, the surrogate range
#: and the two noncharacters. A scanner message, a suppression justification or a
#: property value can carry one (a file name in a scanned repository may), and a
#: document holding one is not well-formed, so no JUnit consumer reads it.
_XML_FORBIDDEN_CLASS = (
    "[\x00-\x08\x0b\x0c\x0e-\x1f"
    + chr(0xD800)
    + "-"
    + chr(0xDFFF)
    + chr(0xFFFE)
    + chr(0xFFFF)
    + "]"
)

#: The text of an escape ``_xml_text`` writes, in the lower-case hex it writes:
#: ``xNN`` for a forbidden code below U+0100, ``uNNNN`` for a surrogate or one of
#: the two noncharacters.
_XML_ESCAPE_TEXT = r"x(?:0[0-8bcef]|1[0-9a-f])|u(?:d[89a-f][0-9a-f]{2}|fffe|ffff)"

#: A forbidden character, or a run of backslashes that comes before text that
#: reads as one of the escapes written for it (or before such a character), which
#: has to be doubled so the written escape stays apart from a literal one.
_XML_TEXT = re.compile(
    rf"(?<!\\)(\\+)(?={_XML_ESCAPE_TEXT}|{_XML_FORBIDDEN_CLASS})|{_XML_FORBIDDEN_CLASS}"
)


def _xml_text(value: object) -> str:
    """*value* as text XML 1.0 admits, each forbidden character written as its escape.

    Written out (``\\x01``, ``\\ufffe``) rather than dropped, so a reader can
    see what the text held; the layout characters XML allows (tab, newline,
    carriage return) are kept as they are, because ``system-out`` is joined
    with newlines. A backslash run before text that reads as one of those
    escapes is doubled, as the other reports do, so a message that holds the
    four characters ``\\x01`` is not taken for one that held U+0001.
    """
    text = "" if value is None else str(value)

    def shown(match: re.Match[str]) -> str:
        run = match.group(1)
        if run:
            return run * 2
        point = ord(match.group(0))
        return f"\\x{point:02x}" if point < 0x100 else f"\\u{point:04x}"

    return _XML_TEXT.sub(shown, text)


def _as_flag(value: object) -> bool | None:
    """*value* as a true or false flag, or None when it states neither.

    A boolean is itself; the strings ``true`` and ``false`` (any case) and the
    integers 1 and 0 are read as those. Anything else is no flag: a string such
    as ``"false"`` is truthy to Python, so negating it hid an actionable finding.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "false"):
            return lowered == "true"
    return None


#: The ``type`` of the ``<error>`` element for each SARIF level; ``none`` is the
#: level of a finding that carries no severity, so it takes the lowest label.
_ERROR_TYPE_BY_LEVEL = {
    "error": "error",
    "warning": "warning",
    "note": "note",
    "none": "note",
}


class JUnitXMLReporterConfigOptions(ReporterOptionsBase):
    respect_severity_threshold: Annotated[
        bool,
        Field(
            description=(
                "When true, the report follows the exit code: a result the scan "
                "fails on is written as an error, and a result below the severity "
                "threshold its scanner is judged against as a skipped test case "
                "(type `threshold`). A result of kind `pass`, `informational` or "
                "`notApplicable` states no finding when its level is `none` or not "
                "stated and no `issue_severity` it declares is above INFO: the scan "
                "does not fail on it, so it is a passing test case, or a skipped one "
                "below the threshold. A `notApplicable` result the scan does not "
                "fail on is skipped as not evaluated. When false, no threshold is "
                "applied: a result of kind `fail`, `open` or `review`, or of kind "
                "`pass` or `informational` at level `error` or `warning`, is written "
                "as an error whatever its severity, and a `notApplicable` result is "
                "skipped as not evaluated. Suppressed findings are skipped either "
                "way."
            )
        ),
    ] = True


class JUnitXMLReporterConfig(ReporterPluginConfigBase):
    name: Literal["junitxml"] = "junitxml"
    extension: str = "junit.xml"
    enabled: bool = True
    options: JUnitXMLReporterConfigOptions = JUnitXMLReporterConfigOptions()


@ash_reporter_plugin
class JunitXmlReporter(ReporterPluginBase[JUnitXMLReporterConfig]):
    """Formats results as JUnitXML.

    Workspace mode: one merged artefact, with the project in the testsuite name
    as ``<project>/<scanner>``.

    A deliberate deviation from the RFC, which said the project *becomes* the
    testsuite name. Taken literally that discards the per-scanner grouping
    single-directory mode has, and every CI front end that renders JUnit XML
    groups by suite name -- so a reader would lose the ability to see that
    bandit failed and checkov did not. The compound name costs nothing, keeps
    the project as the primary sort key (it is the leading segment, so suites
    for one project sort together), and makes the workspace artefact a strict
    refinement of the per-project ones rather than a lossy reshape of them.

    A single-directory scan is unaffected: with no project attribution the suite
    name stays the bare scanner name it has always been.

    A skipped project gets a suite of its own, named after the project with no
    scanner segment -- there is no scanner, since none ran -- holding one test case
    marked ``<skipped>``. That is JUnit's own statement that a test did not run, so
    every CI front end already counts it apart from failures and errors and the
    project cannot turn a job red. Without it a skipped project has no findings, so
    no test cases, so no suite, and vanishes from this artefact in the one way a
    reader cannot notice. See ``workspace_skipped_rows``.
    """

    workspace_behaviour = ReporterWorkspaceBehaviour.MERGED

    def model_post_init(self, context):
        # defuse_stdlib's first call imports defusedxml.cElementTree, which issues a
        # DeprecationWarning; catch_warnings alone restores filters, it does not
        # silence anything.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            defusedxml.defuse_stdlib()
        if self.config is None:
            self.config = JUnitXMLReporterConfig()
        return super().model_post_init(context)

    def report(self, model: "AshAggregatedResults") -> str:
        """Format ASH model in JUnitXML.

        Creates a test suite for each finding type, with individual findings as test cases.
        Failed findings are represented as failed tests with appropriate error messages.
        """
        from junitparser import (
            Error,
            JUnitXml,
            Skipped,
            TestCase,
            TestSuite,
        )

        report = JUnitXml(name="ASH Scan Report")

        # One entry per result, in the order the results came. The decisions go
        # to the frame (see _junitxml_frame); the text of each case stays here,
        # read back by position.
        suite_names: list[str] = []
        names: list[str] = []
        classnames: list[str | None] = []
        skip_messages: list[str | None] = []
        error_messages: list[str] = []
        system_outs: list[str | None] = []
        in_effect_flags: list[bool] = []
        not_applicable_flags: list[bool] = []
        policy_skip_flags: list[bool] = []
        actionable_flags: list[bool | None] = []
        asserts: list[bool] = []
        kind_fail: list[bool] = []
        level_reports: list[bool] = []
        level_types: list[str | None] = []

        # Read once: the global threshold is a property of the scan, not of a
        # finding. A scanner's own threshold is resolved per scanner below and
        # memoized here; a project's gate threshold is read off the workspace
        # block per finding.
        configured_threshold = _configured_severity_threshold(model)
        scanner_thresholds: dict[str, Any] = {}
        project_thresholds = workspace_project_thresholds(model)
        # The per-scanner gates each project's verdict recorded, and whether a
        # policy scanner's findings decided it. Both read off the workspace
        # block: the merged file carries no ash_config to read a scanner's own
        # threshold from, and nothing else says a project's policy findings were
        # excluded from its verdict.
        project_scanner_thresholds = workspace_project_scanner_thresholds(model)
        policy_gates = workspace_policy_gates(model)

        # Process SARIF report @ model.sarif
        if model.sarif is not None:
            all_results = model.sarif.get_all_results()
            # Whether the report follows the exit code's severity gate. Off, no
            # severity is graded and the kind and the level alone decide.
            respect = self._require_config().options.respect_severity_threshold
            for result in all_results:
                # Create test case name from SARIF result details. Every value
                # a scanner or the scanned repository wrote passes through
                # _xml_text, because XML 1.0 forbids a control character in
                # text and attributes and one makes the whole document
                # unreadable to every JUnit consumer.
                message_text = _xml_text(result_message_text(result, default=""))
                named_rule = result_rule_id(result)
                rule_id = _xml_text(named_rule) if named_rule else None
                test_name = (
                    f"{message_text} [{rule_id}]"
                    if rule_id and message_text
                    else message_text or rule_id or ""
                )
                names.append(test_name)
                classnames.append(rule_id)
                error_messages.append(message_text)
                # A result can carry no properties at all (an imported SARIF, a
                # producer that writes none). Every read below goes through
                # getattr so that result still gets its test case instead of
                # losing the whole artefact to an AttributeError.
                props = result.properties

                # The scanner the finding came from, and the workspace project it
                # was attributed to. Both are read before the gate, because the
                # threshold a finding is judged by belongs to its scanner and to
                # its project, not to the scan as a whole.
                actual_scanner = "ash"
                extra = getattr(props, "__pydantic_extra__", None) or {}
                if "scanner_name" in extra:
                    actual_scanner = extra["scanner_name"]
                elif props is not None and getattr(props, "tags", None):
                    for tag in props.tags or ():
                        if tag.startswith("tool_name::"):
                            actual_scanner = tag.split("::")[1]
                            break
                if (
                    actual_scanner == "ash"
                    and props is not None
                    and hasattr(props, "scanner_details")
                    and hasattr(props.scanner_details, "tool_name")
                ):
                    actual_scanner = props.scanner_details.tool_name
                # An imported SARIF can name its scanner with anything (a list,
                # a mapping). The name is a cache key and a suite name below, so
                # a value that is not text falls back to the default suite
                # instead of losing the whole artefact to a TypeError.
                if not isinstance(actual_scanner, str) or not actual_scanner:
                    actual_scanner = "ash"
                # Read through the shared helper rather than inline, so this and
                # the flattening path cannot disagree about where the attribution
                # lives -- which is how a finding ends up under the wrong project
                # in one report and the right one in another.
                project = extract_workspace_project(result)

                # A suppression hides the finding only when it is in effect:
                # one whose state is rejected or underReview (SARIF 3.35.4) was
                # never an approval, so the finding is graded below as the exit
                # code, the per-scanner counts and the workspace verdict grade
                # it. Only the suppressions in effect are rendered as the skip.
                in_effect = suppressions_in_effect(result.suppressions)
                #
                # The case's outcome is decided on the frame below; what is
                # decided here is each flag that cascade reads, in the order it
                # reads them, and the gate's verdict only for a result no earlier
                # flag settled.
                #
                # With the threshold respected the report follows the exit code:
                # a result it counts is one that states a finding (the rule the
                # gate reads first), and it is an <error> when its graded
                # severity is also at or above its scanner's threshold, whatever
                # its kind and level.
                counts_as_finding = respect and not result_states_no_finding(result)
                policy_excluded = bool(
                    project
                    and is_policy_origin(props)
                    and policy_gates.get(project) is False
                )
                skip_message: str | None = None
                is_not_applicable = False
                is_policy_skip = False
                actionable: bool | None = None
                if in_effect:
                    # One <skipped> for the case, however many suppressions
                    # accepted it: JUnit counts each child as a skip, so one
                    # test was counted as two. The justifications are joined.
                    skip_message = _xml_text(
                        "; ".join(
                            suppression.justification
                            for suppression in in_effect
                            if suppression.justification
                        )
                    )
                elif result.kind == "notApplicable" and (
                    policy_excluded or not counts_as_finding
                ):
                    # SARIF 2.1.0 3.27.9: "the rule specified by ruleId was not
                    # evaluated". cdk-nag writes this for a rule that raised
                    # instead of reaching an answer, and the exit code fails the
                    # scan for that rule through the run-level notification. A
                    # bare test case says the rule passed, which it did not;
                    # JUnit's own word for a test that did not run is skipped,
                    # which no CI front end counts as a pass or a failure.
                    #
                    # Decided here, before any threshold grading, for a result
                    # the exit code does not count: one that states no finding
                    # (its level is `none` for a cdk-nag rule, which under every
                    # gate but ALL would have read "below configured severity
                    # threshold"), one in a project whose policy scanners do not
                    # gate, and any one with the threshold not respected. A
                    # `notApplicable` result that does state a finding is graded
                    # below like any other: an <error> when the exit code fails
                    # on it, and skipped as not evaluated when it does not.
                    is_not_applicable = True
                elif policy_excluded:
                    # A finding from a scanner only the workspace policy added, in
                    # a project whose policy_scanners_gate is explicitly off. The
                    # project's verdict reported it and excluded it from the
                    # actionable count (execution.py's gating_results), and the
                    # exit code followed that verdict; an <error> here would say
                    # the finding failed the project when the scan said it did
                    # not. Decided ahead of the threshold, because it is not a
                    # question of severity: the operator added the scanner for
                    # visibility, not as a gate. Skipped rather than a bare
                    # passing case, so the finding is still visible in the report
                    # with the reason it is not red. Only an explicit False takes
                    # this arm: a project whose entry carries no gate (a file
                    # written before the field existed, whose verdict applied the
                    # gate) and a project the workspace block does not list fall
                    # to the threshold grading below, the fail-closed side.
                    is_policy_skip = True
                else:
                    # Determine if the result is actionable based on the severity
                    # threshold
                    is_actionable = True

                    # A result that states a finding is judged by the gate alone:
                    # the threshold its scanner is judged against (below) and its
                    # graded severity. The exit code reads neither a
                    # `below_threshold` property nor a per-result
                    # `severity_threshold`, so a report that read them would write
                    # a skip for a result the exit code fails on, or an error for
                    # one it does not.
                    #
                    # A result that states no finding is counted nowhere by the
                    # exit code, so the two properties are read for it alone, and
                    # there they choose between a passing case and a skip. Read
                    # with getattr because pydantic's extra="allow" exposes extras
                    # as attributes. Nothing in ASH writes either property, so in
                    # a real scan they are absent and the gate below decides.
                    own_properties = respect and bool(props) and not counts_as_finding
                    if own_properties:
                        # Read as a flag: the string "false" is truthy to Python,
                        # and negating it marked a passing result as below
                        # threshold. A value that states neither true nor false
                        # decides nothing, and the gate runs. Only `True` is
                        # decisive; `False` leaves the gate to decide.
                        below_threshold = _as_flag(
                            getattr(props, BELOW_THRESHOLD_PROPERTY, None)
                        )
                        if below_threshold is not None:
                            is_actionable = not below_threshold

                    if is_actionable and respect:
                        # The threshold comes from the scan's configuration, not
                        # from the finding.
                        #
                        # This is the fix. The reporter used to read the
                        # threshold *only* from properties.severity_threshold --
                        # a property nothing in ASH writes. So `threshold` was
                        # None for every real finding, the guard below
                        # short-circuited, is_actionable kept its initializer of
                        # True, and the Skipped branch was unreachable outside
                        # tests that injected the property themselves. Every
                        # sub-threshold finding was reported as a failure: a
                        # level of `note` or `none` still reached `<error>`
                        # because `result.kind` defaults to Kind.fail, which
                        # satisfies the kind check below before level is ever
                        # consulted. Bandit's LOW findings are SARIF `note`,
                        # which is how a clean scan came back red in CI.
                        #
                        # The most specific recorded gate: the threshold
                        # the project's verdict graded this finding's scanner by
                        # (the scanner's own options.severity_threshold, as the
                        # project's outcome recorded it), then the project's gate
                        # (a merged workspace file carries no ash_config, and each
                        # project's outcome was judged against its own recorded
                        # gate threshold, so grading every project against ASH's
                        # default here contradicted the per-project verdicts and
                        # the exit code); then, for a single scan, the scanner's
                        # own options.severity_threshold, which the exit code
                        # grades each result by and this reporter used to ignore;
                        # then the scan's global threshold. The recorded scanner
                        # gate comes before the project gate because that is the
                        # order the verdict resolved them in: a scanner the
                        # project's config tightened or relaxed was judged by its
                        # own setting, and reading the project gate first graded
                        # its findings differently from the verdict.
                        #
                        # A result that states no finding may name a threshold of
                        # its own in `properties.severity_threshold`, which then
                        # comes before all of these. One that states a finding
                        # never does: the exit code reads no such property.
                        threshold = (
                            (
                                _normalized_threshold(
                                    getattr(props, "severity_threshold", None)
                                )
                                if own_properties
                                else None
                            )
                            or (
                                project_scanner_thresholds.get(project, {}).get(
                                    actual_scanner
                                )
                                if project is not None
                                else None
                            )
                            or (
                                project_thresholds.get(project)
                                if project is not None
                                else None
                            )
                            or _scanner_threshold(
                                model, actual_scanner, scanner_thresholds
                            )
                            or configured_threshold
                        )

                        # The gate lives in utils.severity_ladder, shared with
                        # ScanResultsContainer.determine_status and matching the
                        # qualifying-level table the exit code uses, so the
                        # reporter cannot call a finding actionable that the exit
                        # code ignores.
                        #
                        # properties.issue_severity decides when a scanner emits
                        # a severity ASH recognises, and the SARIF level decides
                        # otherwise -- the same precedence, in the same order, as
                        # count_actionable_results (aggregation.py:505-513) and
                        # the exit code (run_ash_scan.py:1098-1106). It matters
                        # because SARIF has four levels for ASH's five
                        # severities: `error` covers CRITICAL and HIGH, so a HIGH
                        # finding judged from its level alone is actionable even
                        # under a CRITICAL threshold. Checkov is the one shipped
                        # scanner that omits issue_severity, and it stays gated
                        # through the level path.
                        #
                        # No `threshold and ...` guard here. Earlier revisions had
                        # one, to stop a falsy threshold reaching the ladder as
                        # "no gate configured" and marking a whole scan below
                        # threshold. That case is now impossible at the source:
                        # _normalized_threshold rejects every value the ladder
                        # would not recognise, including the empty string, and
                        # _configured_severity_threshold substitutes ALL. Keeping
                        # a second guard here would mean neither was exercised.
                        issue_severity = (
                            str(getattr(props, "issue_severity", "") or "")
                            .strip()
                            .upper()
                        )
                        if issue_severity in SEVERITIES:
                            is_actionable = severity_fails_threshold(
                                issue_severity, threshold
                            )
                        else:
                            is_actionable = sarif_level_fails_threshold(
                                result.level, threshold
                            )

                    # Only an actionable finding is marked as an error; the
                    # rest is the frame's cascade (_junitxml_frame).
                    #
                    # The `type` follows the level, so a LOW (`note`) finding is
                    # not ranked above a MEDIUM (`warning`) one. A result that
                    # asserts a finding always yields an <error> once it is
                    # actionable: the level's own type when it names one, else
                    # `error` for `fail` and `note` for the others, so an
                    # actionable `open` or `review` finding at `note` or `none`
                    # is never a PASSING test case, the one direction a security
                    # report must not fail in. With the threshold respected a
                    # result asserts a finding when the exit code counts it,
                    # whatever its kind: `pass`, `informational` and
                    # `notApplicable` results that report a problem by their
                    # level or their `issue_severity` are errors at or above the
                    # threshold, as the exit code counts them. One that states no
                    # finding (cdk-nag uses `informational` with level `none` for
                    # a COMPLIANT check, cdk_nag_wrapper._level_and_kind) keeps a
                    # bare, passing test case. With the threshold not respected
                    # only the kind decides, or a level of `error` or `warning`.
                    #
                    # A result that is not actionable is a skip whatever its
                    # kind, a `notApplicable` one as not evaluated.
                    if result.kind == "notApplicable" and not is_actionable:
                        is_not_applicable = True
                    else:
                        actionable = is_actionable

                level_types.append(_ERROR_TYPE_BY_LEVEL.get(str(result.level)))
                asserts.append(result.kind in FINDING_KINDS or counts_as_finding)
                kind_fail.append(result.kind == "fail")
                level_reports.append(result.level in ("error", "warning"))
                skip_messages.append(skip_message)
                in_effect_flags.append(bool(in_effect))
                not_applicable_flags.append(is_not_applicable)
                policy_skip_flags.append(is_policy_skip)
                actionable_flags.append(actionable)

                # Add additional metadata in system-out
                metadata = []
                if props is not None:
                    for key, value in props.model_dump(by_alias=True).items():
                        metadata.append(f"{key}: {value}")
                system_outs.append(_xml_text("\n".join(metadata)) if metadata else None)

                # In workspace mode the suite is named "<project>/<scanner>".
                # Project leads so that one project's suites sort together in
                # every CI front end that groups by suite name; the scanner is
                # kept because discarding it -- the RFC's literal reading -- would
                # lose a grouping single-directory mode has, for no gain.
                suite_name = _xml_text(
                    f"{project}/{actual_scanner}" if project else actual_scanner
                )
                suite_names.append(suite_name)

        # The outcome of every case and the suite each belongs to, from the
        # frame; the elements are then built from it, a suite at a time in the
        # order its first case appeared.
        frame = cases_frame(
            suite_names,
            in_effect_flags,
            not_applicable_flags,
            policy_skip_flags,
            actionable_flags,
            asserts,
            kind_fail,
            level_reports,
            level_types,
        )
        outcomes = frame["outcome"].to_list()
        error_types = frame["error_type"].to_list()
        for suite_name, members in suite_members(frame):
            test_suite = TestSuite(name=suite_name)
            for i in members:
                test_case = TestCase(name=names[i], classname=classnames[i])
                outcome = outcomes[i]
                if outcome == CaseOutcome.SUPPRESSION:
                    test_case.result = [
                        Skipped(
                            message=skip_messages[i],
                            type_=CaseOutcome.SUPPRESSION.value,
                        )
                    ]
                elif outcome == CaseOutcome.NOT_EVALUATED:
                    test_case.result = [
                        Skipped(
                            message="Rule was not evaluated for this target",
                            type_=CaseOutcome.NOT_EVALUATED.value,
                        )
                    ]
                elif outcome == CaseOutcome.POLICY_NOT_GATING:
                    test_case.result = [
                        Skipped(
                            message=(
                                "Finding is from a workspace-policy scanner that "
                                "does not gate this project"
                            ),
                            type_=POLICY_NOT_GATING_SKIP_TYPE,
                        )
                    ]
                elif outcome == CaseOutcome.THRESHOLD:
                    test_case.result = [
                        Skipped(
                            message="Finding is below configured severity threshold",
                            type_=CaseOutcome.THRESHOLD.value,
                        )
                    ]
                elif outcome == CaseOutcome.ERROR:
                    test_case.result = [
                        Error(message=error_messages[i], type_=error_types[i])
                    ]
                case_out = system_outs[i]
                if case_out is not None:
                    test_case.system_out = case_out
                test_suite.add_testcase(test_case)
            report.add_testsuite(test_suite)

        # One suite per skipped project, added after the finding suites and
        # OUTSIDE the `model.sarif is not None` block above. Both placements are
        # load-bearing: a workspace whose scanned projects came back clean has no
        # results and may have no SARIF at all, and that is exactly the artefact
        # where losing the skip means the file says nothing whatever.
        #
        # Built separately rather than grouped with the finding suites, so a project
        # name can never collide with a grouping key and silently replace a
        # scanner's suite. It cannot today -- every workspace-mode finding suite
        # carries a "<project>/<scanner>" name with a separator in it, and a bare
        # project name has none -- but that is a property of the naming above
        # rather than of anything enforced, and a merge that changed it would be
        # invisible here.
        for entry in skipped_projects(model):
            suite = TestSuite(name=_xml_text(entry.project))
            case = TestCase(
                name=f"project skipped ({entry.reason.value})",
                classname=SKIPPED_PROJECT_CLASSNAME,
            )
            case.result = [
                Skipped(
                    message=_xml_text(skipped_project_detail(entry)),
                    type_=SKIPPED_PROJECT_SKIP_TYPE,
                )
            ]
            suite.add_testcase(case)
            report.add_testsuite(suite)

        # Return the XML string representation of all test suites
        report_bytes: bytes = report.tostring()
        return report_bytes.decode("utf-8")
