"""Behavior tests for ``run_cdk_nag_against_cfn_template``.

The wrapper imports ``cdk_nag``, ``aws_cdk`` and ``constructs`` lazily, from inside the
function body. Without them the call returns at the ``except (ImportError,
FileNotFoundError)`` guard and nothing after it runs, which is why the module measured 27%
covered while the older regression tests all passed: those tests assert on the *source text*
of the module, so they never execute the report-parsing code at all.

These tests install module doubles in ``sys.modules`` for the duration of one call so the
whole body runs. Three properties of the doubles are load-bearing:

* Each one is a real class with exactly the attributes the wrapper touches, so a call to a
  method that does not exist raises ``AttributeError`` instead of quietly succeeding the way a
  bare ``Mock()`` would.
* ``App.synth()`` writes ``validation-report.json``, because that is what CDK's policy
  validation framework does and that file is the wrapper's only input. A synth that emits
  nothing is the "subprocess exits 0 having run nothing" trap in this module, so the report
  payload is supplied by the test and asserted on the way out.
* The payload shape is copied from a real report produced by aws-cdk-lib 2.267.0 and cdk-nag
  3.x, not from the wrapper's parser. Writing doubles from the parser would make them agree
  with it by construction and prove nothing about whether it reads what cdk-nag writes.

WHY THIS FILE WAS REWRITTEN FOR CDK-NAG 3.x
-------------------------------------------

It was originally written against cdk-nag 2.x and modelled that major faithfully, which is
precisely why it failed the moment the wrapper migrated -- the doubles were right and the
interface had moved. Three things changed, and each one invalidated the *subject* of a test
rather than just its plumbing:

1. Packs were ``IAspect`` and were attached with ``Aspects.of(stack).add(...)``. From 3.0.0
   they are ``IPolicyValidationPlugin`` and are attached with
   ``Validations.of(app).add_plugins(...)`` -- note the app, not the stack. ``Aspects`` is
   deliberately absent from the ``aws_cdk`` double below so a regression to the aspect
   registration fails at import rather than attaching nothing and evaluating no rules.
2. Findings arrived in per-pack ``<Pack>-<Stack>-NagReport.json`` files. They now arrive in a
   single ``validation-report.json``, keyed by ``pluginReports[].pluginName``. The stack name
   no longer participates in locating findings at all.
3. The report carries violations only. There is no compliant record and no suppressed record,
   so ``include_compliant_checks`` has nothing left to include and three of the four rows in
   the compliance mapping are unreachable from a real scan. Those rows are tested against
   :func:`_level_and_kind` directly instead of through a faked report, because a report
   containing a "Compliant" row is a payload cdk-nag cannot produce and asserting on one
   would be asserting on fiction.
"""

import base64
import json
import os
import sys
import types
from pathlib import Path

import pytest

from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.schemas.sarif_schema_model import Kind, Kind1, Level
from automated_security_helper.utils import cdk_nag_wrapper
from automated_security_helper.utils.cdk_nag_wrapper import (
    CdkNagWrapperResponse,
    _level_and_kind,
    _normalize_rule_level,
    run_cdk_nag_against_cfn_template,
)
from tests.utils.env_assertions import environ_names, environ_value
from tests.utils.tool_guard import use_the_real_candidate_names

pytestmark = pytest.mark.unit

STACK_NAME = "ASHCDKNagScanner"

# The middle segment of a v3 construct path is the shortened template name that CfnInclude was
# given as its logical id. The wrapper reads only the LAST segment, so this value is arbitrary
# -- it is realistic here so the fixture looks like the real report it was copied from.
TEMPLATE_SEGMENT = "--tmp--secure-s3-template--yaml"

# ``MyDataBucketPolicy`` deliberately precedes ``MyDataBucket`` so that a substring search for
# "MyDataBucket" would hit the *policy* line first. The wrapper places a finding on the
# line that declares the resource under the Resources key (the declaration-key search,
# "A finding is placed on the resource's declaration" below), so the reported line must
# be the later one. See test_finding_line_number_uses_word_boundary_not_substring.
TEMPLATE_YAML = """Resources:
  MyDataBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: placeholder-name
  MyDataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: placeholder-name
"""

BUCKET_DECLARATION_LINE = 6
BUCKET_DECLARATION_COLUMN = 2

DEFAULT_DESCRIPTION = "The S3 Bucket has server access logs disabled."


def _construct_path(logical_id="MyDataBucket", stack=STACK_NAME):
    """Build a construct path in the shape CfnInclude produces under a validation plugin."""
    return f"{stack}/{TEMPLATE_SEGMENT}/{logical_id}"


def _violation(
    rule_name="AwsSolutions-S1",
    description=DEFAULT_DESCRIPTION,
    severity="error",
    construct_paths=None,
    violating_resources=None,
):
    """One ``pluginReports[].violations[]`` entry, camelCase as CDK writes it.

    ``violatingResources`` is included and left null on purpose. The real report carries both
    keys, with the resources one always null, and the jsii class ``aws_cdk.PolicyViolation``
    exposes it as ``violating_resources`` -- so a parser written from the class rather than
    from the file reads the null key, finds no constructs, and reports a violating template as
    clean. Keeping the decoy in the fixture means that mistake fails a test.
    """
    if construct_paths is None:
        construct_paths = [_construct_path()]
    return {
        "ruleName": rule_name,
        "description": description,
        "severity": severity,
        "violatingConstructs": [
            {
                "constructPath": path,
                "constructFqn": "aws-cdk-lib.aws_s3.CfnBucket",
                "libraryVersion": "2.267.0",
                "stackTraces": ["...aws-cdk-lib, jsii runtime, node internals..."],
            }
            for path in construct_paths
        ],
        "violatingResources": violating_resources,
    }


def _plugin_report(plugin_name="AwsSolutions", violations=None, conclusion="failure"):
    """One ``pluginReports[]`` entry. Keys measured from a real report."""
    return {
        "pluginName": plugin_name,
        "conclusion": conclusion,
        "violations": [] if violations is None else list(violations),
    }


def _report(*plugin_reports):
    """Serialize a whole ``validation-report.json``."""
    return json.dumps(
        {
            "version": "54.0.0",
            "title": "Validation Report",
            "pluginReports": list(plugin_reports),
        }
    )


def _one_violation_report(**violation_kwargs):
    """The common case: one pack, one violation, one construct."""
    return _report(_plugin_report(violations=[_violation(**violation_kwargs)]))


class _ValidationReport:
    """What a pack's ``validate()`` returns: the fields the wrapper's recorder reads.

    Shaped like ``aws_cdk.PolicyValidationPluginReportBeta1`` -- ``success`` and
    ``violations`` -- because that is the object the real ``NagPack.validate`` returns
    and :func:`~automated_security_helper.utils.cdk_nag_wrapper._record_validate_outcome`
    reads. CDK then OMITS the report entry of a plugin whose return was success with
    zero violations (aws-cdk-lib 2.258.0, aws/aws-cdk#38009), which is why this return
    value, not the report file, is the evidence a compliant template was evaluated.
    """

    def __init__(self, success=True, violations=()):
        self.success = success
        # None is kept as None: the real report class allows a null violations
        # list, and the recorder reads that as zero.
        self.violations = None if violations is None else list(violations)


class _Recorder:
    """Collects the objects the wrapper built, so tests can assert on them."""

    def __init__(self):
        self.apps = []
        self.stacks = []
        self.cfn_includes = []
        self.pack_instances = []
        # The text ``App.synth()`` writes to validation-report.json. None means write no file
        # at all, which is how "cdk-nag evaluated nothing" is expressed.
        self.report_text = None
        # Set to an exception instance to make synth raise after writing the report. Real CDK
        # raises when a plugin reports violations, so this is the ordinary path, not an edge
        # case. See test_findings_survive_the_synth_raise_that_violations_cause.
        self.synth_raises = None
        self.synth_count = 0
        # None (the default) means synth never calls the plugins' validate(), and a
        # validate() call from anywhere is the wrapper reaching in where only CDK
        # may -- the original tripwire. A dict opts in: synth calls each registered
        # plugin's validate(), which answers with the dict's value for the pack's
        # reported name (a _ValidationReport, or an exception instance to raise),
        # the way CDK drives plugins during synthesis.
        self.validate_results = None
        self.validate_calls = []


@pytest.fixture
def cdk_doubles(monkeypatch):
    """Install ``cdk_nag`` / ``aws_cdk`` / ``constructs`` doubles.

    Returns a :class:`_Recorder`. Assign ``recorder.report_text`` before calling the wrapper;
    ``App.synth()`` writes it to ``validation-report.json`` in the synth output directory.
    """
    recorder = _Recorder()

    # ---- cdk_nag -------------------------------------------------------
    class NagPack:
        """Mirrors the real ``NagPack`` constructor signature exactly.

        Measured from cdk_nag 3.x:
        ``(self, scope=None, *, verbose=None, write_suppressions_to_cloud_formation=None)``.
        The signature is copied rather than approximated with ``**kwargs`` so that passing
        ``reports=True`` -- which 2.x accepted and 3.x rejects -- raises ``TypeError`` here
        just as it does against the installed package. A ``**kwargs`` double would swallow it
        and let the wrapper keep passing a dead argument forever.
        """

        def __init__(
            self,
            scope=None,
            *,
            verbose=None,
            write_suppressions_to_cloud_formation=None,
        ):
            self.scope = scope
            self.verbose = verbose
            self.write_suppressions_to_cloud_formation = (
                write_suppressions_to_cloud_formation
            )
            recorder.pack_instances.append(self)

        def validate(self, context):
            """v3 packs are plugins, so they validate. CDK's synth is the only caller.

            With ``recorder.validate_results`` unset, any call is the wrapper
            reaching in where only CDK may -- the original tripwire, kept. A test
            that opts in (see ``App.synth``) supplies the per-pack result here,
            keyed by the pack's reported name; an exception instance is raised
            instead, mirroring a pack whose validate() throws under CDK.
            """
            if recorder.validate_results is None:
                raise AssertionError(
                    "validate() is CDK's to call during synth, not the wrapper's"
                )
            pack_name = getattr(self, "name", type(self).__name__)
            recorder.validate_calls.append(pack_name)
            outcome = recorder.validate_results.get(pack_name)
            if isinstance(outcome, BaseException):
                raise outcome
            if outcome is None:
                raise AssertionError(
                    f"no validate result configured for pack {pack_name!r}; "
                    "validate_results opts every registered pack in"
                )
            return outcome

    # Each real cdk-nag 3.x pack exposes the name it writes its ``pluginReports[]``
    # entry under as ``name`` (the ``IPolicyValidationPlugin`` property), which is also
    # the prefix of every rule id it mints. Not derivable from the class name:
    # ``HIPAASecurityChecks`` reports as ``HIPAA.Security`` (see the HIPAA fixture
    # above). The doubles carry it so the real name reader is exercised against them.
    class AwsSolutionsChecks(NagPack):
        name = "AwsSolutions"

    class HIPAASecurityChecks(NagPack):
        name = "HIPAA.Security"

    class NotANagPack:
        """Present so the isclass/issubclass filter has something to reject."""

    cdk_nag_mod = types.ModuleType("cdk_nag")
    cdk_nag_mod.NagPack = NagPack
    cdk_nag_mod.AwsSolutionsChecks = AwsSolutionsChecks
    cdk_nag_mod.HIPAASecurityChecks = HIPAASecurityChecks
    cdk_nag_mod.NotANagPack = NotANagPack

    # ---- constructs / aws_cdk ------------------------------------------
    class Construct:
        pass

    class _Node:
        def __init__(self):
            self.children = []

    class DefaultStackSynthesizer:
        """Records only the flag the wrapper sets.

        The real class emits a ``BootstrapVersion`` parameter and a
        ``CheckBootstrapVersion`` rule into every synthesized template unless
        ``generate_bootstrap_version_rule`` is False. A template that was itself
        produced by ``cdk synth`` already carries both, so re-including one collided
        with ``SectionAlreadyContains: section 'Parameters' already contains
        'BootstrapVersion'`` -- raised inside ``app.synth()``, which the wrapper
        swallows because a raise there is how cdk-nag reports violations. No report
        was written and the template read as "produced no validation report".
        Recording the flag is how a unit test can see the fix without synthesizing.
        """

        def __init__(self, *, generate_bootstrap_version_rule=True, **kwargs):
            self.generate_bootstrap_version_rule = generate_bootstrap_version_rule
            self.kwargs = kwargs

    class Stack(Construct):
        # `id` mirrors aws_cdk.Stack(scope, id), the signature this fake stands in
        # for. Renaming it would make the fake diverge from the real constructor.
        #
        # `synthesizer` is keyword-only on the real Stack and is passed by keyword,
        # so it is declared that way here. Defaulted rather than required so the
        # fake still stands in for a plain Stack construction.
        def __init__(self, scope=None, id=None, *, synthesizer=None):  # noqa: A002
            self.scope = scope
            self.id = id
            self.synthesizer = synthesizer
            self.node = _Node()
            # Kept so a test can assert it stayed EMPTY. Under 2.x the packs landed here; if
            # they land here again the plugins never register and no rule is evaluated.
            self.aspects = []
            recorder.stacks.append(self)

    class CfnInclude:
        # `id` is required, not stylistic: the code under test calls
        # CfnInclude(self, id=logical_id, template_file=...) with id as a KEYWORD,
        # so renaming this parameter breaks the call this fake is here to receive.
        def __init__(self, scope, id, template_file):  # noqa: A002
            self.scope = scope
            self.id = id
            self.template_file = template_file
            scope.node.children.append(self)
            recorder.cfn_includes.append(self)

    class _ValidationRegistrar:
        def __init__(self, target):
            self._target = target

        def add_plugins(self, *plugins):
            """Variadic, matching ``Validations.add_plugins(self, *plugins)``."""
            self._target.plugins.extend(plugins)

    class Validations:
        @staticmethod
        def of(scope):
            return _ValidationRegistrar(scope)

    class App:
        def __init__(self, outdir):
            self.outdir = outdir
            self.plugins = []
            recorder.apps.append(self)

        def synth(self):
            recorder.synth_count += 1
            if recorder.validate_results is not None:
                # Real CDK invokes every registered plugin during synthesis and
                # catches one that throws (recording a failed entry for it in the
                # report it writes); the report text the test supplies below is
                # what CDK then writes, so the two are configured independently.
                for plugin in self.plugins:
                    try:
                        plugin.validate(object())
                    except Exception:
                        pass
            if recorder.report_text is not None:
                Path(self.outdir).joinpath("validation-report.json").write_text(
                    recorder.report_text, encoding="utf-8"
                )
            if recorder.synth_raises is not None:
                raise recorder.synth_raises

    aws_cdk_mod = types.ModuleType("aws_cdk")
    aws_cdk_mod.App = App
    aws_cdk_mod.Stack = Stack
    aws_cdk_mod.Validations = Validations
    aws_cdk_mod.DefaultStackSynthesizer = DefaultStackSynthesizer
    # NOTE: no ``Aspects``. Its absence is the tripwire described in the module docstring.

    cfn_include_mod = types.ModuleType("aws_cdk.cloudformation_include")
    cfn_include_mod.CfnInclude = CfnInclude
    aws_cdk_mod.cloudformation_include = cfn_include_mod

    constructs_mod = types.ModuleType("constructs")
    constructs_mod.Construct = Construct

    for name, module in (
        ("cdk_nag", cdk_nag_mod),
        ("aws_cdk", aws_cdk_mod),
        ("aws_cdk.cloudformation_include", cfn_include_mod),
        ("constructs", constructs_mod),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    return recorder


@pytest.fixture
def template_file(tmp_path):
    path = tmp_path / "secure-s3-template.yaml"
    path.write_text(TEMPLATE_YAML, encoding="utf-8")
    return path


@pytest.fixture
def outdir(tmp_path):
    path = tmp_path / "cdknag-out"
    path.mkdir()
    return path


def _run(template_file, outdir, **kwargs):
    return run_cdk_nag_against_cfn_template(
        template_path=template_file,
        outdir=outdir,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# Response container
# ---------------------------------------------------------------------------


def test_response_container_retains_all_three_fields(tmp_path):
    """``CdkNagWrapperResponse`` stores what it is handed, defaulting to None."""
    empty = CdkNagWrapperResponse()
    assert empty.results is None
    assert empty.outdir is None
    assert empty.template is None

    populated = CdkNagWrapperResponse(
        results={"AwsSolutions": []}, outdir=tmp_path, template="sentinel-template"
    )
    assert populated.results == {"AwsSolutions": []}
    assert populated.outdir == tmp_path
    assert populated.template == "sentinel-template"


# ---------------------------------------------------------------------------
# Early exits
# ---------------------------------------------------------------------------


def test_template_without_resources_returns_none(cdk_doubles, tmp_path, outdir):
    """A YAML file that is not a CloudFormation template is skipped.

    The only bare-None return left in the wrapper, and the control for the two that were
    converted to ``failure`` responses. If this ever returns a failure instead, every
    repository with no CloudFormation in it starts reporting ERROR for cdk-nag.
    """
    not_a_template = tmp_path / "compose.yaml"
    not_a_template.write_text("services:\n  web:\n    image: nginx\n", encoding="utf-8")

    assert _run(not_a_template, outdir) is None
    # The wrapper bailed before building an app.
    assert recorder_is_untouched(cdk_doubles)


def test_a_template_the_model_rejects_returns_a_failure_not_a_skip(
    cdk_doubles, tmp_path, outdir
):
    """A Resources mapping ASH cannot model is a fourth ``failure`` state.

    The counterpart to the test above, and the reason the bare-None return needed a
    companion rather than a wider net. This file is CloudFormation -- Resources holds a
    mapping -- so cdk-nag was asked to evaluate a real template and evaluated nothing.
    Returning None here made the scanner take its documented not-a-CloudFormation-file
    branch, which *decrements* ``targets_attempted``; a scan set in which every template
    tripped the model therefore ended at zero attempts and reported SKIPPED with exit
    code 0.

    The resource type here fails the model's own pattern rather than testing a charset
    question: ``get_model_from_template`` now admits _, @ and - because CloudFormation
    documents them, so a space is used to get a rejection that is unambiguous.
    """
    unmodelable = tmp_path / "unmodelable.yaml"
    unmodelable.write_text(
        "Resources:\n  Bad:\n    Type: 'invalid type with spaces'\n", encoding="utf-8"
    )

    response = _run(unmodelable, outdir)

    assert response is not None, (
        "a template ASH could not model must not arrive as the not-a-template skip"
    )
    assert response.failure is not None
    assert "could not be modeled" in response.failure
    # The reason, not just the fact: the scanner writes this string into its error list
    # and that is the operator's only record of why the template went unevaluated.
    assert "ValidationError" in response.failure
    # Nothing was synthesized, so the empty results say nothing about compliance.
    assert recorder_is_untouched(cdk_doubles)


def recorder_is_untouched(recorder):
    return not recorder.apps and not recorder.stacks and recorder.synth_count == 0


def test_outdir_none_raises_value_error(cdk_doubles, template_file):
    """``outdir`` has no usable default, so None must be rejected loudly."""
    with pytest.raises(ValueError, match="outdir is required"):
        run_cdk_nag_against_cfn_template(template_path=template_file, outdir=None)


def test_unknown_nag_pack_name_raises_key_error(cdk_doubles, template_file, outdir):
    """Only classes that subclass ``NagPack`` are resolvable pack names.

    ``NotANagPack`` exists on the cdk_nag double but is not a NagPack subclass, so the pack
    lookup must not contain it, and an unresolvable name must raise rather than be skipped.
    Skipping it would let a request for several packs evaluate a subset and still exit zero.
    """
    with pytest.raises(KeyError):
        _run(template_file, outdir, nag_packs=["NotANagPack"])


def test_one_bad_pack_name_fails_the_whole_call_not_just_that_pack(
    cdk_doubles, template_file, outdir
):
    """A misspelled pack among valid ones is fatal, and nothing is synthesized.

    This is the partial-scan case, and it is the one a "log the error and continue" branch
    lets through: two of three requested packs evaluate, the run exits zero, and the only
    record that a third of the requested rules never ran is a log line nobody reads. The
    total-failure guard does not catch it either, because some packs did register.
    """
    cdk_doubles.report_text = _one_violation_report()

    with pytest.raises(KeyError, match="NotANagPack"):
        _run(
            template_file,
            outdir,
            nag_packs=["AwsSolutionsChecks", "NotANagPack", "HIPAASecurityChecks"],
        )

    assert cdk_doubles.synth_count == 0, (
        "the call must fail before synthesis, not scan with a partial pack set"
    )


def test_empty_pack_list_reports_a_failure_rather_than_an_empty_clean_result(
    cdk_doubles, template_file, outdir
):
    """Requesting zero packs cannot produce a report, so it must not look like a clean scan.

    With no pack registered no rule can fire, and the resulting empty findings set is
    indistinguishable from a compliant template.

    This used to assert None on the reading that None means "unavailable" to the scanner. It
    does not: ``cdk_nag_scanner`` has one branch for None and it is the per-file skip, which
    decrements the attempt count back down. So a scan of real templates with every pack
    disabled ended at zero attempts and reported SKIPPED -- on the completeness allowlist in
    both gates, therefore exit code 0 with executionSuccessful=True, for a run in which no rule
    was evaluated against a real CloudFormation template.

    ``failure`` is the signal that means "no rule was evaluated"; the scanner counts a response
    carrying it as a failed target, which reaches ERROR. See
    ``tests/unit/plugin_modules/ash_builtin/test_cdk_nag_unevaluated_is_not_skipped.py`` for
    why the previous classification was overturned rather than kept, and for the control
    proving a repository with no CloudFormation in it is still a clean skip.
    """
    response = _run(template_file, outdir, nag_packs=[])

    assert response is not None, (
        "a bare None lands in the scanner's not-a-CloudFormation-template branch, which "
        "un-counts the attempt and lets a scan that evaluated nothing exit 0"
    )
    assert response.failure is not None
    assert "no cdk-nag pack was registered" in response.failure
    assert response.results == {}, (
        "and the results must stay empty -- the failure explains the emptiness rather than "
        "the emptiness being read as compliance"
    )
    assert cdk_doubles.pack_instances == []


# ---------------------------------------------------------------------------
# The happy path: a non-empty report must produce non-empty findings
# ---------------------------------------------------------------------------


def test_non_empty_validation_report_produces_non_empty_findings(
    cdk_doubles, template_file, outdir
):
    """A report with one violation yields exactly one SARIF result.

    This is the anti-"clean scan" assertion: an empty-parse bug in the report handling would
    return an empty results dict and read as a passing scan, which is the defect the v3
    migration exists to fix.
    """
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None
    # The results key comes from pluginReports[].pluginName. Under 2.x it came from the report
    # *filename*, which no longer exists.
    assert list(response.results.keys()) == ["AwsSolutions"]
    findings = response.results["AwsSolutions"]
    assert len(findings) == 1, (
        f"expected 1 finding from a 1-violation report, got {len(findings)}"
    )

    finding = findings[0]
    assert finding.ruleId == "AwsSolutions-S1"
    assert finding.level == Level.error
    assert finding.kind == Kind.fail
    assert finding.message.root.text == (
        f"{DEFAULT_DESCRIPTION}\n\nException Reason: N/A"
    )

    # Tags carry the pack, rule, resource, and the resource's CFN type.
    tags = finding.properties.tags
    assert "cdk-nag" in tags
    assert "AwsSolutions" in tags
    assert "AwsSolutions-S1" in tags
    assert "MyDataBucket" in tags
    assert "AWS::S3::Bucket" in tags
    assert "tool_name::cdk-nag" in tags
    assert "tool_type::IAC" in tags

    # The raw record is attached for the scanner, which indexes it by these keys.
    raw = finding.properties.model_extra["cdk_nag_finding"]
    assert raw["rule_id"] == "AwsSolutions-S1"
    assert raw["compliance"] == "Non-Compliant"
    assert raw["rule_level"] == "Error"

    # The template model is handed back so the caller can resolve resources.
    assert "MyDataBucket" in response.template.Resources
    assert response.template.Resources["MyDataBucket"].Type == "AWS::S3::Bucket"


@pytest.mark.parametrize("run_from", ["parent", "template_dir", "elsewhere"])
def test_the_result_uris_name_the_template_wherever_ash_runs(
    cdk_doubles, tmp_path, outdir, monkeypatch, run_from
):
    """The URIs were relative to the working directory, so ASH run from an ancestor
    of the source directory reported ``proj/t.yaml``, which the path sanitizer then
    read as relative to the source directory. They name the template absolutely now,
    and the sanitizer makes that relative to the source directory."""
    template = tmp_path / "proj" / "infra" / "t.yaml"
    template.parent.mkdir(parents=True)
    template.write_text(TEMPLATE_YAML, encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    cwd = {
        "parent": tmp_path,
        "template_dir": template.parent,
        "elsewhere": elsewhere,
    }[run_from]
    monkeypatch.chdir(cwd)
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    finding = response.results["AwsSolutions"][0]
    location_uri = finding.locations[0].physicalLocation.root.artifactLocation.uri
    assert location_uri == template.as_posix(), location_uri
    assert finding.analysisTarget.uri == template.as_posix()


def test_the_parser_reads_violating_constructs_not_violating_resources(
    cdk_doubles, template_file, outdir
):
    """The findings must come from ``violatingConstructs``, the key CDK actually writes.

    Both keys exist in a real report and ``violatingResources`` is always null, while the
    jsii class exposes the resources name in snake_case. A parser written from the class
    reads the null key and reports a violating template as clean -- the exact defect class
    this module is being hardened against, one level down. Populating only the decoy must
    therefore yield nothing.
    """
    decoy_only = _report(
        _plugin_report(
            violations=[
                {
                    "ruleName": "AwsSolutions-S1",
                    "description": DEFAULT_DESCRIPTION,
                    "severity": "error",
                    "violatingConstructs": [],
                    "violatingResources": [
                        {"constructPath": _construct_path(), "constructFqn": "x"}
                    ],
                }
            ]
        )
    )
    cdk_doubles.report_text = decoy_only

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    # No finding under any pack: the decoy's violatingResources was not read. The
    # violation cites no construct at all, so the pack that reported failure is a failed
    # pack (no entry, a failure naming it) rather than a compliant evaluation.
    assert not any(response.results.values()), (
        "violatingResources must not be read; if it is, the real report's null value "
        "silently yields zero findings"
    )
    assert response.results == {}
    assert response.failure is not None
    assert "AwsSolutions" in response.failure


def test_one_violation_citing_two_constructs_becomes_two_findings(
    cdk_doubles, template_file, outdir
):
    """Each violating construct gets its own SARIF result.

    Measured against the real library: AwsSolutions-S10 cites both the bucket and its policy
    in a single violation. Collapsing them to one finding would report a single location for
    two non-compliant resources, and whichever one lost would look compliant.
    """
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[
                _violation(
                    rule_name="AwsSolutions-S10",
                    construct_paths=[
                        _construct_path("MyDataBucket"),
                        _construct_path("MyDataBucketPolicy"),
                    ],
                )
            ]
        )
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    findings = response.results["AwsSolutions"]
    assert len(findings) == 2
    resources = sorted(
        f.properties.model_extra["cdk_nag_finding"]["resource_id"].split("/")[-1]
        for f in findings
    )
    assert resources == ["MyDataBucket", "MyDataBucketPolicy"]


def test_a_construct_with_no_path_is_skipped_not_crashed_on(
    cdk_doubles, template_file, outdir
):
    """A violating construct missing ``constructPath`` cannot be located, so it is dropped."""
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[
                {
                    "ruleName": "AwsSolutions-S1",
                    "description": DEFAULT_DESCRIPTION,
                    "severity": "error",
                    "violatingConstructs": [
                        {"constructFqn": "aws-cdk-lib.aws_s3.CfnBucket"},
                        {"constructPath": _construct_path()},
                    ],
                }
            ]
        )
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert len(response.results["AwsSolutions"]) == 1


def test_finding_line_number_uses_word_boundary_not_substring(
    cdk_doubles, template_file, outdir
):
    """The reported region points at ``MyDataBucket:``, not ``MyDataBucketPolicy:``.

    ``MyDataBucketPolicy`` appears on an earlier line and contains ``MyDataBucket`` as a
    prefix. A substring search would report that earlier line; the word-boundary regex must
    skip it. This also pins the 1-based line numbering -- a 0-based ``enumerate`` would report
    one line early.
    """
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    region = (
        response.results["AwsSolutions"][0].locations[0].physicalLocation.root.region
    )

    assert region.startLine == BUCKET_DECLARATION_LINE, (
        f"expected the MyDataBucket declaration at line "
        f"{BUCKET_DECLARATION_LINE}; got {region.startLine}. A lower number "
        f"means the search matched MyDataBucketPolicy on an earlier line."
    )
    assert region.endLine == BUCKET_DECLARATION_LINE
    # The constant is the 0-based index of the id in its line; SARIF counts columns
    # from 1, and endColumn names the character after the region.
    assert region.startColumn == BUCKET_DECLARATION_COLUMN + 1
    assert region.endColumn == BUCKET_DECLARATION_COLUMN + 1 + len("MyDataBucket")
    # The snippet is the rendered resource, not the raw template line.
    assert "AWS::S3::Bucket" in region.snippet.text


def test_only_the_last_construct_path_segment_is_used_as_the_logical_id(
    cdk_doubles, template_file, outdir
):
    """``<stack>/<template>/<LogicalId>`` resolves by its final segment.

    The construct path carries the stack name and the template's CfnInclude id ahead of the
    logical id. Reading any earlier segment, or the whole path, would fail every lookup
    against ``model.Resources`` and return an empty -- clean-looking -- result set.
    """
    cdk_doubles.report_text = _one_violation_report(
        construct_paths=[
            "SomeOtherStackName/an--unrelated--template--yaml/MyDataBucket"
        ]
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    findings = response.results["AwsSolutions"]
    assert len(findings) == 1, (
        "the leading segments are not part of the logical id and must not affect lookup"
    )
    assert "MyDataBucket" in findings[0].properties.tags


def test_resource_absent_from_template_is_dropped(cdk_doubles, template_file, outdir):
    """A violation naming a resource the template does not define is skipped."""
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[
                _violation(
                    construct_paths=[_construct_path("ResourceThatIsNotInTheTemplate")]
                ),
                _violation(rule_name="AwsSolutions-S2"),
            ]
        )
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    rule_ids = [f.ruleId for f in response.results["AwsSolutions"]]
    assert rule_ids == ["AwsSolutions-S2"], (
        f"only the resolvable resource should survive; got {rule_ids}"
    )


# ---------------------------------------------------------------------------
# Severity normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "severity, expected_level, expected_kind",
    [
        # The report writes lower case. Comparing it raw against "Error" fails, which would
        # demote every real error to a warning and slip it under a severity gate.
        ("error", Level.error, Kind.fail),
        ("ERROR", Level.error, Kind.fail),
        # A violation is a failed rule at every severity; the level carries the severity.
        # SARIF 2.1.0 3.27.10 gives level=none to every kind but fail, so the
        # warning/informational pair the wrapper used to write was not a SARIF result,
        # and a consumer reading kind took a real violation for a non-problem.
        ("warning", Level.warning, Kind.fail),
        # cdk-nag's info level is SARIF's note, not warning: rendered as warning, an
        # informational rule graded a step above what its pack declared.
        ("info", Level.note, Kind.fail),
    ],
)
def test_report_severity_is_normalized_before_the_level_comparison(
    cdk_doubles, template_file, outdir, severity, expected_level, expected_kind
):
    """Severity casing must not decide whether a finding fails the scan."""
    cdk_doubles.report_text = _one_violation_report(severity=severity)

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    finding = response.results["AwsSolutions"][0]
    assert finding.level == expected_level
    assert finding.kind == expected_kind


@pytest.mark.parametrize("severity", ["", None, "catastrophe"])
def test_an_unrecognized_severity_is_treated_as_an_error(
    cdk_doubles, template_file, outdir, severity
):
    """An unmapped severity fails the scan rather than being quietly downgraded.

    A new severity string in a future cdk-nag would otherwise land in the warning bucket and
    stop failing builds, which is the wrong direction for an unknown.
    """
    cdk_doubles.report_text = _one_violation_report(severity=severity)

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.results["AwsSolutions"][0].level == Level.error


def test_normalize_rule_level_maps_only_the_documented_strings():
    """Direct coverage of the mapping, including the error-on-unknown default."""
    assert _normalize_rule_level("error") == "Error"
    assert _normalize_rule_level("Error") == "Error"
    assert _normalize_rule_level("  warning  ") == "Warning"
    assert _normalize_rule_level("info") == "Info"
    assert _normalize_rule_level("") == "Error"
    assert _normalize_rule_level("something-new") == "Error"


# ---------------------------------------------------------------------------
# Compliance -> level/kind mapping
#
# Tested against _level_and_kind directly. The v3 validation report contains violations only,
# so "Compliant" and "Suppressed" records cannot arise from a real scan and faking a report
# that contains one would assert against a payload cdk-nag cannot write.
# ---------------------------------------------------------------------------


#: The compliance table, one row per (compliance, rule level, exception reason) with the
#: (level, kind) it maps to. One table for the parametrized test and for the distinctness
#: guard below, so an edit to a row reaches both.
_COMPLIANCE_ROWS = [
    # Non-compliant + Error is the only combination that fails the scan, and the only one
    # the v3 report can currently produce.
    ("Non-Compliant", "Error", "N/A", Level.error, Kind.fail),
    # Non-compliant at a lower rule level is still a failed rule, at that level.
    ("Non-Compliant", "Warning", "N/A", Level.warning, Kind.fail),
    ("Non-Compliant", "Info", "N/A", Level.note, Kind.fail),
    # A suppression with a stated reason is routed to human review.
    (
        "Suppressed",
        "Error",
        "Accepted risk, tracked separately",
        Level.none,
        Kind.review,
    ),
    # A suppression with no stated reason is not review-worthy.
    ("Suppressed", "Error", "N/A", Level.none, Kind.informational),
    # A compliant record carries no severity signal at all.
    ("Compliant", "Error", "N/A", Level.none, Kind.informational),
]


@pytest.mark.parametrize(
    "compliance, rule_level, exception_reason, expected_level, expected_kind",
    _COMPLIANCE_ROWS,
)
def test_compliance_maps_to_distinct_level_and_kind(
    compliance, rule_level, exception_reason, expected_level, expected_kind
):
    """Each compliance/rule-level pair maps to its own (level, kind) pair."""
    assert _level_and_kind(
        compliance=compliance,
        rule_level=rule_level,
        exception_reason=exception_reason,
    ) == (expected_level, expected_kind)


def test_the_compliance_rows_other_than_compliant_are_mutually_distinct():
    """Guard against the parametrized table above collapsing to one case.

    If a future edit makes several rows expect the same (level, kind), the table would be
    testing one behavior N times while still looking thorough. The rows are read from the
    table itself (a literal copy here guarded nothing: editing the table could not make it
    fail). The compliant row is excluded because it shares (none, informational) with an
    unreasoned suppression by design; the other five are required to stay distinct.
    """
    rows = [
        (level, kind)
        for compliance, _rule_level, _reason, level, kind in _COMPLIANCE_ROWS
        if compliance != "Compliant"
    ]
    assert len(rows) == 5, rows
    assert len(set(rows)) == len(rows), rows


def test_every_finding_from_a_v3_report_is_non_compliant(
    cdk_doubles, template_file, outdir
):
    """The report carries violations only, so no other compliance state can be produced.

    This is what makes the three unreachable rows above unreachable, and it is asserted rather
    than assumed because it is the premise the reachability argument rests on.
    """
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[_violation(), _violation(rule_name="AwsSolutions-S2")]
        )
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    compliances = {
        f.properties.model_extra["cdk_nag_finding"]["compliance"]
        for f in response.results["AwsSolutions"]
    }
    assert compliances == {"Non-Compliant"}


def test_include_compliant_checks_is_inert_against_a_v3_report(
    cdk_doubles, template_file, outdir
):
    """``include_compliant_checks`` no longer changes the result, and that is a behavior loss.

    Under cdk-nag 2.x the report listed compliant and suppressed checks alongside violations,
    so this flag surfaced them. The v3 validation report has no such records, so the flag has
    nothing to include. It is kept in the signature because callers pass it, but the two
    results are identical and a reader should not expect otherwise.
    """
    cdk_doubles.report_text = _one_violation_report()
    without = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    cdk_doubles.report_text = _one_violation_report()
    with_flag = _run(
        template_file,
        outdir,
        nag_packs=["AwsSolutionsChecks"],
        include_compliant_checks=True,
    )

    assert [f.ruleId for f in without.results["AwsSolutions"]] == [
        f.ruleId for f in with_flag.results["AwsSolutions"]
    ]
    assert len(with_flag.results["AwsSolutions"]) == 1


# ---------------------------------------------------------------------------
# Report file handling
# ---------------------------------------------------------------------------


def test_multiple_packs_are_keyed_separately(cdk_doubles, template_file, outdir):
    """Two plugin reports in one file produce two independently keyed result lists.

    Under 2.x this came from two files. It is now two ``pluginReports[]`` entries in a single
    ``validation-report.json``.
    """
    cdk_doubles.report_text = _report(
        _plugin_report(
            plugin_name="AwsSolutions",
            violations=[_violation(rule_name="AwsSolutions-S1")],
        ),
        _plugin_report(
            plugin_name="HIPAA.Security",
            violations=[_violation(rule_name="HIPAA.Security-S3BucketLoggingEnabled")],
        ),
    )

    response = _run(
        template_file,
        outdir,
        nag_packs=["AwsSolutionsChecks", "HIPAASecurityChecks"],
    )

    assert sorted(response.results.keys()) == ["AwsSolutions", "HIPAA.Security"]
    assert [f.ruleId for f in response.results["AwsSolutions"]] == ["AwsSolutions-S1"]
    assert [f.ruleId for f in response.results["HIPAA.Security"]] == [
        "HIPAA.Security-S3BucketLoggingEnabled"
    ]
    # One plugin instance per requested pack, each constructed with the only property v3
    # exposes that this wrapper cares about.
    assert len(cdk_doubles.pack_instances) == 2
    assert all(p.verbose is True for p in cdk_doubles.pack_instances)


def test_pack_construction_passes_no_argument_v3_rejects(
    cdk_doubles, template_file, outdir
):
    """The pack is built with kwargs the installed cdk-nag accepts.

    ``reports=True`` and ``report_formats=[...]`` were the 2.x way to get a file report and
    are hard errors in 3.x. That single constructor call is where a breaking major bump lands,
    and while it sat inside the per-template loop the only way to reach it was a full
    synthesis, which nothing in the suite did.

    The second half is a positive control: it proves the double would in fact reject the dead
    argument, so the first half is evidence rather than an artifact of a permissive fake.
    """
    cdk_doubles.report_text = _one_violation_report()

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    pack = cdk_doubles.pack_instances[0]
    assert pack.verbose is True
    assert pack.write_suppressions_to_cloud_formation is None

    import cdk_nag  # the double installed by the fixture

    with pytest.raises(TypeError, match="reports"):
        cdk_nag.AwsSolutionsChecks(reports=True)


def test_report_containing_json_null_is_skipped(cdk_doubles, template_file, outdir):
    """A report file holding literal ``null`` must not crash the scanner.

    ``json.loads("null")`` returns None, and calling ``.get`` on it raises AttributeError out
    of the wrapper and into the scanner as an unhandled error. It decodes successfully, so a
    try/except around the parse does not catch it -- the decoded type has to be checked.
    """
    cdk_doubles.report_text = "null"

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert isinstance(response, CdkNagWrapperResponse)
    assert response.results == {}


def test_unparseable_report_is_logged_and_skipped(
    cdk_doubles, template_file, outdir, caplog
):
    """A malformed report is logged at error level, not raised."""
    cdk_doubles.report_text = "{not valid json"

    with caplog.at_level("ERROR"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.results == {}
    assert any(
        "Could not parse cdk-nag validation report" in record.message
        for record in caplog.records
    ), f"expected a parse error; got {[r.message for r in caplog.records]}"


def test_a_plugin_report_with_null_violations_yields_an_empty_list_not_a_crash(
    cdk_doubles, template_file, outdir
):
    """``violations: null`` is a plugin that reported nothing, not a broken report."""
    cdk_doubles.report_text = json.dumps(
        {
            "version": "54.0.0",
            "title": "Validation Report",
            "pluginReports": [
                {
                    "pluginName": "AwsSolutions",
                    "conclusion": "success",
                    "violations": None,
                }
            ],
        }
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.results == {"AwsSolutions": []}


def test_a_missing_report_is_reported_as_nothing_scanned(
    cdk_doubles, template_file, outdir, caplog
):
    """A synth that writes no report must report the failure on the response, not only log it.

    This is the defect that started all of this. An absent report is indistinguishable, in the
    results, from a compliant template: both are an empty findings set. So the distinction is
    carried on ``response.failure``, and that is the assertion that matters here.

    An earlier version of this test asserted only ``results == {}`` plus the log line, while its
    docstring claimed the distinction also lived "in the scanner's target-failure counters". It
    did not: the scanner increments those only from its ``except`` block, and a report-less run
    returned a non-None response and raised nothing, so a template that evaluated no rule was
    counted as clean. The prose asserted more than the test did, which is how the two halves
    were able to drift apart while this file stayed green. The scanner-side half now lives in
    tests/unit/plugin_modules/ash_builtin/test_cdk_nag_scanner_behavior.py.

    An empty dict is still returned rather than None, so the caller can tell "ran and parsed
    nothing" from "the scanner is unavailable".
    """
    cdk_doubles.report_text = None

    with caplog.at_level("ERROR"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert isinstance(response, CdkNagWrapperResponse)
    assert response.results == {}
    assert cdk_doubles.synth_count == 1
    assert response.failure is not None, (
        "the response must carry the reason no rules were evaluated; a log line alone is not "
        "readable by the scanner, which is what let this pass as a clean scan"
    )
    assert "NOT scanned" in response.failure
    assert any("NOT scanned" in record.message for record in caplog.records), (
        "an absent validation report must be logged as nothing having been scanned; "
        f"got {[r.message for r in caplog.records]}"
    )


@pytest.mark.parametrize(
    "label, report_text, expect_failure",
    [
        # Every way the report can be unreadable must set ``failure``.
        ("no report written", None, True),
        ("literal null", "null", True),
        ("malformed json", "{not valid json", True),
        (
            "parsed but no plugin reported",
            json.dumps(
                {"version": "54.0.0", "title": "Validation Report", "pluginReports": []}
            ),
            True,
        ),
        # And every way it can be readable must leave it None, including the case that looks
        # like the failures above -- a pack that ran and found nothing.
        ("one violation", _one_violation_report(), False),
        (
            "pack ran, zero violations",
            _report(_plugin_report(violations=[], conclusion="success")),
            False,
        ),
        (
            "pack ran, violations null",
            json.dumps(
                {
                    "version": "54.0.0",
                    "title": "Validation Report",
                    "pluginReports": [
                        {
                            "pluginName": "AwsSolutions",
                            "conclusion": "success",
                            "violations": None,
                        }
                    ],
                }
            ),
            False,
        ),
    ],
)
def test_failure_is_set_exactly_when_no_rule_was_evaluated(
    cdk_doubles, template_file, outdir, label, report_text, expect_failure
):
    """``response.failure`` is the scanner's only readable signal, so pin both directions.

    The negative rows are the point. "A pack ran and found nothing" and "no report existed at
    all" both produce an empty findings set, and the whole defect was that the caller could not
    tell them apart. Asserting only the positive rows would pass just as well against a wrapper
    that marked every clean template as a failure, which would turn compliant repositories into
    scanner errors.

    A mutation that hardcoded ``failure=None`` on the response survived the scanner-side tests,
    because those drive a wrapper double and never exercise this return. This is the test that
    catches it.
    """
    cdk_doubles.report_text = report_text

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None
    if expect_failure:
        assert response.failure is not None, (
            f"{label}: no rule was evaluated, so the response must say so"
        )
    else:
        assert response.failure is None, (
            f"{label}: cdk-nag did evaluate this template; got failure={response.failure!r}"
        )


@pytest.mark.parametrize(
    "label, report_text, expected_code",
    [
        ("no report written", None, ReasonCode.RESULTS_NOT_WRITTEN),
        ("an empty file", "", ReasonCode.RESULTS_EMPTY),
        ("only white space", " \n\t\n", ReasonCode.RESULTS_EMPTY),
        ("literal null", "null", ReasonCode.RESULTS_EMPTY),
        ("malformed json", "{not valid json", ReasonCode.RESULTS_UNREADABLE),
        ("a JSON array", "[]", ReasonCode.RESULTS_UNREADABLE),
        (
            "parsed but no plugin reported",
            json.dumps(
                {"version": "54.0.0", "title": "Validation Report", "pluginReports": []}
            ),
            ReasonCode.RESULTS_NO_RUN,
        ),
    ],
)
def test_the_response_carries_the_code_of_a_report_that_is_the_problem(
    cdk_doubles, template_file, outdir, label, report_text, expected_code
):
    """The code the reader gives the failure is on the response the worker sends.

    ``failure`` is text and the worker sends text only, so the scanner could not tell a
    report that was never written from one that held nothing. ``failure_code`` is the
    field that crosses beside it, set where the response is built from the reader's
    answer. Each row here is a way the report file is the problem; the code for each is
    pinned against the reader itself in
    ``test_a_cdk_nag_validation_report_that_is_the_problem_names_its_reason.py``.
    """
    cdk_doubles.report_text = report_text

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None and response.failure is not None, label
    assert getattr(response, "failure_code", None) == expected_code, label


@pytest.mark.parametrize(
    "label, report_text, nag_packs, expect_failure",
    [
        (
            "a report that was read",
            _one_violation_report(),
            ["AwsSolutionsChecks"],
            False,
        ),
        (
            "a pack that ran and found nothing",
            _report(_plugin_report(violations=[], conclusion="success")),
            ["AwsSolutionsChecks"],
            False,
        ),
        (
            "a requested pack that reported failure",
            _report(_plugin_report(violations=[], conclusion="failure")),
            ["AwsSolutionsChecks"],
            True,
        ),
        ("no pack registered", None, [], True),
    ],
)
def test_control_a_failure_that_is_not_the_reports_carries_no_code(
    cdk_doubles, template_file, outdir, label, report_text, nag_packs, expect_failure
):
    """The code names a report that is the problem, and nothing else.

    A report that was read, a pack that failed beside others, and a scan with no pack
    registered each leave the template with the reason it had before: the response has
    no code, so the row keeps the count of targets no rule was evaluated against.
    """
    cdk_doubles.report_text = report_text

    response = _run(template_file, outdir, nag_packs=nag_packs)

    assert response is not None
    assert (response.failure is not None) is expect_failure, (label, response.failure)
    assert getattr(response, "failure_code", None) is None, label


def test_findings_survive_the_synth_raise_that_violations_cause(
    cdk_doubles, template_file, outdir
):
    """CDK raises when a plugin reports violations, and the report is still read.

    This is the ordinary path for a scanner, not an edge case: findings are the product. If
    the raise propagated, every non-compliant template would surface as a scanner error and
    its findings would be lost -- and cdk-nag 2.x, which did not raise, had no equivalent
    behavior for the older tests to cover.
    """
    cdk_doubles.report_text = _one_violation_report()
    cdk_doubles.synth_raises = RuntimeError(
        "Validation failed. See the validation report"
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None
    assert len(response.results["AwsSolutions"]) == 1


# ---------------------------------------------------------------------------
# App / stack wiring and output directory
# ---------------------------------------------------------------------------


def test_synth_outdir_is_a_named_subdirectory_of_the_requested_outdir(
    cdk_doubles, template_file, outdir
):
    """Each template synthesizes into its own subdirectory of ``outdir``.

    Templates from different paths must not share a synth directory, or their reports collide
    and one template's findings are attributed to the other.
    """
    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert len(cdk_doubles.apps) == 1
    synth_dir = Path(cdk_doubles.apps[0].outdir)
    assert synth_dir.is_dir()
    assert synth_dir.parent == outdir
    assert synth_dir != outdir
    # The returned outdir is the synth directory, not the parent.
    assert Path(response.outdir) == synth_dir
    # Separators and dots in the template path are folded into the name.
    assert "/" not in synth_dir.name
    assert "." not in synth_dir.name


def test_stack_includes_the_template_and_the_app_receives_the_plugins(
    cdk_doubles, template_file, outdir
):
    """The wrapper builds one stack holding a CfnInclude, and registers plugins on the app.

    This assertion is inverted from its cdk-nag 2.x form, which required the packs to be on
    the stack and not the app. v3 packs are ``IPolicyValidationPlugin`` -- ``visit`` is absent
    and ``validate`` is present -- so they belong to the app's validation set. Registering
    them as stack aspects attaches nothing and evaluates no rule, which is why the stack is
    asserted to have received none.
    """
    cdk_doubles.report_text = _one_violation_report()

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert len(cdk_doubles.stacks) == 1
    stack = cdk_doubles.stacks[0]
    assert stack.id == STACK_NAME
    assert stack.scope is cdk_doubles.apps[0]

    assert len(cdk_doubles.cfn_includes) == 1
    include = cdk_doubles.cfn_includes[0]
    assert Path(include.template_file) == template_file
    assert include in stack.node.children

    # The nag pack was registered on the app, as a validation plugin.
    assert cdk_doubles.apps[0].plugins == cdk_doubles.pack_instances
    assert stack.aspects == [], (
        "packs registered as stack aspects evaluate nothing under cdk-nag 3.x"
    )


def test_custom_stack_name_names_the_stack(cdk_doubles, template_file, outdir):
    """``stack_name`` names the stack; it no longer participates in finding lookup.

    Under 2.x the stack name was embedded in each report's filename and was stripped back off
    to key the results, so a mismatch dropped every finding. v3 keys by plugin name and
    locates resources by the construct path's last segment, so the stack name is now
    incidental -- which is the more robust arrangement, and is asserted here by resolving
    findings whose construct path names a different stack entirely.
    """
    custom = "CustomScannerStack"
    cdk_doubles.report_text = _one_violation_report(
        construct_paths=[_construct_path(stack=custom)]
    )

    response = _run(
        template_file, outdir, nag_packs=["AwsSolutionsChecks"], stack_name=custom
    )

    assert cdk_doubles.stacks[0].id == custom
    assert list(response.results.keys()) == ["AwsSolutions"]
    assert len(response.results["AwsSolutions"]) == 1


def test_default_nag_pack_is_aws_solutions_checks(cdk_doubles, template_file, outdir):
    """Passing no ``nag_packs`` registers exactly the AwsSolutionsChecks pack."""
    _run(template_file, outdir)

    assert len(cdk_doubles.pack_instances) == 1
    assert type(cdk_doubles.pack_instances[0]).__name__ == "AwsSolutionsChecks"


# ---------------------------------------------------------------------------
# The wrapper stack must not emit a bootstrap-version parameter of its own
# ---------------------------------------------------------------------------


def test_the_wrapper_stack_turns_off_the_bootstrap_version_rule(
    cdk_doubles, template_file, outdir
):
    """A CDK-synthesized template could not be scanned at all without this.

    ``DefaultStackSynthesizer`` adds a ``BootstrapVersion`` parameter and a
    ``CheckBootstrapVersion`` rule to every stack it synthesizes. A template produced by
    ``cdk synth`` already carries both, so ``CfnInclude``-ing one into a fresh stack raised
    ``SectionAlreadyContains: section 'Parameters' already contains 'BootstrapVersion'``.

    The raise landed inside ``app.synth()``, which this wrapper catches and logs at DEBUG --
    correctly, because cdk-nag reports violations BY raising there. So the collision was
    swallowed, no ``validation-report.json`` was written, and the only trace left was "cdk-nag
    produced no validation report". Measured on this repository: two of eleven cdk-nag targets,
    both CDK-synthesized fixtures, half of the reported incompleteness. With the rule off they
    evaluate and yield 30 violations each across five packs.

    Asserted on the construction rather than on a synthesized template because the doubles here
    do not implement CloudFormation section merging -- the real collision was measured end to
    end instead. What this pins is that the wrapper keeps asking for it, which is the part a
    later edit could quietly drop.
    """
    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert cdk_doubles.stacks, "the wrapper built no stack"
    synthesizer = cdk_doubles.stacks[-1].synthesizer
    assert synthesizer is not None, (
        "WrapperStack must pass an explicit synthesizer; with the default one a template that "
        "was itself produced by `cdk synth` collides on BootstrapVersion and is never evaluated"
    )
    assert synthesizer.generate_bootstrap_version_rule is False, (
        "generate_bootstrap_version_rule must be False. The bootstrap check is deploy-time "
        "machinery and this wrapper never deploys; leaving it on re-adds the parameter that "
        "collides with an already-synthesized template's own copy"
    )


# ---------------------------------------------------------------------------
# Process-state hygiene: env vars and stderr must not leak
# ---------------------------------------------------------------------------


def test_jsii_env_vars_are_restored_after_the_call(
    cdk_doubles, template_file, outdir, monkeypatch
):
    """Pre-existing values are restored; absent vars are removed again.

    The wrapper sets these to "1" because JSII reads them at import time. They are
    process-global, and scanners run in parallel threads, so a permanent write would leak into
    unrelated work.
    """
    monkeypatch.setenv("JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION", "0")
    monkeypatch.delenv("NODE_NO_WARNINGS", raising=False)
    monkeypatch.delenv("JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION", raising=False)

    import os

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert os.environ["JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION"] == "0", (
        "a pre-existing value must be restored, not left at the wrapper's '1'"
    )
    assert "NODE_NO_WARNINGS" not in environ_names(), (
        "a var that did not exist before the call must be removed again"
    )
    assert "JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION" not in environ_names()


def test_env_vars_are_restored_even_when_a_bad_pack_name_raises(
    cdk_doubles, template_file, outdir, monkeypatch
):
    """The restore is in a finally block, so a raise on the way through still runs it.

    Worth its own case now that an unknown pack raises rather than logging: the raise happens
    after the env vars have been set and before the normal return.
    """
    monkeypatch.delenv("NODE_NO_WARNINGS", raising=False)

    with pytest.raises(KeyError):
        _run(template_file, outdir, nag_packs=["NotANagPack"])

    assert "NODE_NO_WARNINGS" not in environ_names()


def test_stderr_is_restored_even_when_the_call_raises(
    cdk_doubles, template_file, monkeypatch
):
    """stderr is redirected to devnull during the scan and always restored."""
    original_stderr = sys.stderr

    with pytest.raises(ValueError, match="outdir is required"):
        run_cdk_nag_against_cfn_template(template_path=template_file, outdir=None)

    assert sys.stderr is original_stderr, (
        "sys.stderr was left pointing at devnull after a failed scan"
    )
    assert not sys.stderr.closed


# ---------------------------------------------------------------------------
# Defensive fallbacks around get_shortest_name
# ---------------------------------------------------------------------------


class _FailingShortestName:
    """Raises on the first N calls, then delegates to the real implementation."""

    def __init__(self, real, failures, exc):
        self._real = real
        self._failures = failures
        self._exc = exc
        self.calls = 0

    # `input` is required: this stands in for get_shortest_name, which the code
    # under test calls as get_shortest_name(input=...). See the A002 note in
    # utils/get_shortest_name.py for why that keyword cannot be renamed.
    def __call__(self, input):  # noqa: A002
        self.calls += 1
        if self.calls <= self._failures:
            raise self._exc
        return self._real(input=input)


@pytest.mark.parametrize(
    "failures, exc",
    [
        # First call is the template-filename shortening (ValueError branch).
        (1, ValueError("not a relative path")),
        # A non-ValueError there is caught by the broader handler.
        (1, RuntimeError("unexpected path failure")),
        # Two failures also reach the logical-id fallback inside the stack.
        (2, ValueError("not a relative path")),
    ],
)
def test_shortest_name_failure_falls_back_to_the_posix_path(
    cdk_doubles, template_file, outdir, monkeypatch, failures, exc
):
    """When path shortening fails the wrapper falls back, it does not crash.

    Both fallbacks substitute the template's full POSIX path, so the scan still completes and
    still produces findings.
    """
    from automated_security_helper.utils.get_shortest_name import get_shortest_name

    stub = _FailingShortestName(get_shortest_name, failures, exc)
    monkeypatch.setattr(cdk_nag_wrapper, "get_shortest_name", stub)

    cdk_doubles.report_text = _one_violation_report()

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert stub.calls > failures, "the stub should have been called past its failures"
    assert len(response.results["AwsSolutions"]) == 1


# ---------------------------------------------------------------------------
# In-band suppressions: Metadata.cdk_nag.rules_to_suppress
# ---------------------------------------------------------------------------
#
# A template synthesized by a CDK app that ran cdk-nag carries that app's reviewed
# suppressions in its own resource metadata, because that is where NagSuppressions writes
# them and it is the only record that survives into the committed template.
#
# cdk-nag 2.x honored them on a re-scan; its packs were aspects that read construct
# metadata. The 3.x packs are IPolicyValidationPlugins that judge the synthesized template
# and never read that key -- 3.x has no NagSuppressions class at all and only ever WRITES
# the metadata, via WriteNagSuppressionsToCloudFormationAspect. CfnInclude does copy the
# metadata through, so it is present and simply unread.
#
# Measured against the real library at cdk-nag 3.0.2 / aws-cdk-lib 2.267.0: a template
# resource carrying `AwsSolutions-SMG4` in rules_to_suppress has that exact rule reported
# back as a violation with `Exception Reason: N/A`. So without the wrapper honoring it, an
# author's reason applies to nothing.


SUPPRESSED_RULE = "AwsSolutions-S1"
SUPPRESSION_REASON = (
    "Access logs for this bucket are delivered by the bucket in front of it, so pointing "
    "it at itself would recurse."
)
WILDCARD_SUPPRESSION_REASON = (
    "The only wildcard is object access inside a bucket this stack creates."
)

# Shaped like CDK synth output. ``MyDataBucket`` suppresses two rules; ``MyDataBucketPolicy``
# suppresses nothing and is the per-resource negative control -- a suppression must not leak
# from one resource to another in the same template.
TEMPLATE_WITH_SUPPRESSIONS_YAML = f"""Resources:
  MyDataBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: placeholder-name
  MyDataBucket:
    Type: AWS::S3::Bucket
    Metadata:
      cdk_nag:
        rules_to_suppress:
          - id: {SUPPRESSED_RULE}
            reason: "{SUPPRESSION_REASON}"
          - id: AwsSolutions-IAM5
            reason: "{WILDCARD_SUPPRESSION_REASON}"
    Properties:
      BucketName: placeholder-name
"""


@pytest.fixture
def suppressing_template_file(tmp_path):
    path = tmp_path / "suppressed-s3-template.yaml"
    path.write_text(TEMPLATE_WITH_SUPPRESSIONS_YAML, encoding="utf-8")
    return path


def _only_finding(response, pack="AwsSolutions"):
    findings = response.results[pack]
    assert len(findings) == 1, f"expected exactly 1 finding, got {len(findings)}"
    return findings[0]


def test_a_rule_the_template_suppresses_is_marked_suppressed_with_the_templates_reason(
    cdk_doubles, suppressing_template_file, outdir
):
    """The template's own reason becomes the finding's suppression justification."""
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    response = _run(suppressing_template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    finding = _only_finding(response)
    assert finding.suppressions is not None, (
        "the template suppresses this exact rule on this exact resource; reporting it as "
        "unsuppressed makes the author's recorded reason apply to nothing"
    )
    assert len(finding.suppressions) == 1
    suppression = finding.suppressions[0]
    assert suppression.kind == Kind1.inSource
    assert SUPPRESSION_REASON in suppression.justification
    # The prefix names where the suppression came from, so a reader of the report can tell
    # a template-declared acceptance from an .ash.yaml one.
    assert suppression.justification.startswith(
        "(ASH cdk-nag in-template suppression) "
    )


def test_a_suppressed_finding_keeps_the_level_and_kind_cdk_nag_gave_it(
    cdk_doubles, suppressing_template_file, outdir
):
    """Suppression is recorded alongside the verdict, not by rewriting it.

    ASH decides "suppressed" from the ``suppressions`` field and severity from ``level``, so
    demoting the level here would throw away what cdk-nag actually said and make these
    findings render differently from every other suppressed finding in the report.
    """
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(
        _run(suppressing_template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    )

    assert finding.level == Level.error
    assert finding.kind == Kind.fail
    assert finding.properties.model_extra["cdk_nag_finding"]["compliance"] == (
        "Non-Compliant"
    )


def test_a_bare_rule_suppression_covers_the_applies_to_variant(
    cdk_doubles, suppressing_template_file, outdir
):
    """``AwsSolutions-IAM5`` suppresses ``AwsSolutions-IAM5[Resource::*]``.

    cdk-nag reports a wildcard-scoped finding with its scope appended and treats a bare-id
    suppression as covering every variant. Comparing the full rule id only would leave the
    granular findings unsuppressed -- on a real synthesized template those are the majority,
    so the honoring would look implemented and change almost nothing.
    """
    cdk_doubles.report_text = _one_violation_report(
        rule_name="AwsSolutions-IAM5[Resource::*]"
    )

    finding = _only_finding(
        _run(suppressing_template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    )

    assert finding.ruleId == "AwsSolutions-IAM5[Resource::*]", (
        "the reported rule id must be preserved verbatim; only the match is widened"
    )
    assert finding.suppressions is not None
    assert WILDCARD_SUPPRESSION_REASON in finding.suppressions[0].justification


def test_a_rule_the_template_does_not_suppress_stays_actionable(
    cdk_doubles, suppressing_template_file, outdir
):
    """The negative control: honoring metadata must not suppress everything.

    Without this, a bug that returned a reason unconditionally would pass every other test
    in this section while silencing the whole scanner.
    """
    cdk_doubles.report_text = _one_violation_report(rule_name="AwsSolutions-S10")

    finding = _only_finding(
        _run(suppressing_template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    )

    assert finding.suppressions is None


def test_a_suppression_on_one_resource_does_not_cover_another_resource(
    cdk_doubles, suppressing_template_file, outdir
):
    """Matching is per resource, not per template.

    ``MyDataBucketPolicy`` declares no suppressions, so the same rule that is accepted on
    ``MyDataBucket`` must still be reported against the policy.
    """
    cdk_doubles.report_text = _one_violation_report(
        rule_name=SUPPRESSED_RULE,
        construct_paths=[_construct_path(logical_id="MyDataBucketPolicy")],
    )

    finding = _only_finding(
        _run(suppressing_template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    )

    assert "MyDataBucketPolicy" in finding.properties.tags
    assert finding.suppressions is None


def test_honoring_can_be_turned_off_so_ignore_suppressions_still_shows_everything(
    cdk_doubles, suppressing_template_file, outdir
):
    """``honor_template_suppressions=False`` reports the finding unsuppressed.

    This is what ``--ignore-suppressions`` is plumbed to. An audit run with that flag has to
    see what the template accepted in-band, otherwise the flag stops meaning "show me
    everything" as soon as the scanned repository is CDK output.
    """
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(
        _run(
            suppressing_template_file,
            outdir,
            nag_packs=["AwsSolutionsChecks"],
            honor_template_suppressions=False,
        )
    )

    assert finding.suppressions is None


def test_a_template_with_no_cdk_nag_metadata_is_unaffected(
    cdk_doubles, template_file, outdir
):
    """The ordinary case stays ordinary.

    ``template_file`` carries no ``Metadata`` at all, which is what a hand-written template
    looks like. Locked down explicitly so the metadata lookup cannot start inventing
    suppressions for templates that declare none.
    """
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(
        _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    )

    assert finding.suppressions is None


def test_a_suppression_with_no_reason_is_honored_and_says_the_reason_is_missing(
    cdk_doubles, tmp_path, outdir
):
    """cdk-nag requires a reason; a hand-edited template can still omit one.

    The suppression is honored because the author's intent is unambiguous, but the report
    says the rationale is missing rather than presenting an empty string as one.
    """
    path = tmp_path / "reasonless-template.yaml"
    path.write_text(
        """Resources:
  MyDataBucket:
    Type: AWS::S3::Bucket
    Metadata:
      cdk_nag:
        rules_to_suppress:
          - id: AwsSolutions-S1
    Properties:
      BucketName: placeholder-name
""",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None
    assert finding.suppressions[0].justification == (
        "(ASH cdk-nag in-template suppression) No reason provided"
    )


@pytest.mark.parametrize(
    "metadata_block, why",
    [
        ("    Metadata: not-a-mapping\n", "Metadata is a scalar"),
        ("    Metadata:\n      cdk_nag: not-a-mapping\n", "cdk_nag is a scalar"),
        (
            "    Metadata:\n      cdk_nag:\n        rules_to_suppress: not-a-list\n",
            "rules_to_suppress is a scalar",
        ),
        (
            "    Metadata:\n      cdk_nag:\n        rules_to_suppress:\n          - just-a-string\n",
            "an entry is not a mapping",
        ),
        (
            "    Metadata:\n      cdk_nag:\n        rules_to_suppress:\n          - reason: no id here\n",
            "an entry has no id",
        ),
    ],
)
def test_malformed_suppression_metadata_is_ignored_not_raised(
    cdk_doubles, tmp_path, outdir, metadata_block, why
):
    """Unparseable metadata leaves the finding actionable instead of failing the scan.

    A template is arbitrary user input, and cdk-nag's metadata is a convention rather than a
    validated schema. Raising here would turn one malformed resource into a failed target,
    which this module reports as "the template was NOT scanned" -- a worse outcome than
    reporting the finding.
    """
    path = tmp_path / f"malformed-{abs(hash(why))}.yaml"
    path.write_text(
        "Resources:\n  MyDataBucket:\n    Type: AWS::S3::Bucket\n"
        + metadata_block
        + "    Properties:\n      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None, f"{why}: should be ignored, not honored"


# ---------------------------------------------------------------------------
# Granular suppressions: the applies_to scope
# ---------------------------------------------------------------------------
#
# cdk-nag narrows a suppression to particular findings with `appliesTo`, which
# `NagSuppressionHelper.toCfnFormat` renames to `applies_to` on its way into a template. Read
# from the installed bundles rather than from memory: cdk-nag 2.38.2's
# `lib/utils/nag-suppression-helper.js` decides applicability in three steps -- the bare rule
# id must match, a suppression with no `appliesTo` applies to every variant, and a suppression
# WITH one applies only when the finding's own qualifier is a member of it. The last step
# returns false, so a narrow suppression does not fall back to covering everything.
#
# Ignoring the key is more permissive than either cdk-nag major. 2.x rejects the suppression as
# non-matching. 3.0.2 never widens at all: `lib/nag-pack.js` builds the finding's id as
# `${ruleId}[${finding}]` and asks `isAcknowledged`, which is `ids.includes(ruleId)` -- exact
# string equality with no stripping. So a reason written about one S3 prefix must not silence
# `Resource::*`, which is an unrestricted resource wildcard.

# The shape a CDK asset-bucket suppression really has. 123456789012 is the account id AWS's own
# documentation uses as its example, and appears elsewhere in this repository already.
NARROW_SCOPE = "Resource::arn:aws:s3:::cdk-hnb659fds-assets-123456789012-us-east-1/*"
NARROW_SCOPE_REASON = "Only object access inside the CDK asset bucket this stack owns."
SCOPED_RULE = "AwsSolutions-IAM5"

# The qualifier the narrow suppression above must NOT silence. An unrestricted resource
# wildcard is the finding the rule exists to raise.
WILDCARD_QUALIFIER = "Resource::*"

# Two findings the same rule really emits, whose names share a prefix. AwsSolutionsChecks
# reports one IAM5 finding per over-broad permission and spells it either `Resource::<arn>` or
# `Action::<action>`, so a policy granting `s3:GetObject*` yields both of these as separate
# findings. They exist to pin membership as equality rather than as any prefix rule -- see
# test_a_scope_member_matches_the_qualifier_exactly_not_by_prefix.
ACTION_SCOPE = "Action::s3:GetObject"
ACTION_QUALIFIER_EXTENDING_IT = "Action::s3:GetObjectVersion"


def _scoped_suppression_template(
    tmp_path,
    name,
    scope_block="",
    rule_id=SCOPED_RULE,
    reason=NARROW_SCOPE_REASON,
    extra_entry_lines="",
):
    """One resource whose sole suppression is ``rule_id``, plus whatever scope is given.

    ``scope_block`` and ``extra_entry_lines`` are raw YAML indented to sit inside the
    ``rules_to_suppress`` entry, so a test can express a scope cdk-nag would accept, one it
    would reject, and one this wrapper cannot evaluate -- without a helper that quietly
    normalizes any of them into something well-formed.
    """
    path = tmp_path / f"{name}.yaml"
    path.write_text(
        "Resources:\n"
        "  MyDataBucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Metadata:\n"
        "      cdk_nag:\n"
        "        rules_to_suppress:\n"
        f"          - id: {rule_id}\n"
        f'            reason: "{reason}"\n'
        + extra_entry_lines
        + scope_block
        + "    Properties:\n"
        "      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    return path


def _applies_to_block(*members, key="applies_to"):
    """A YAML ``applies_to`` sequence, or an empty one when no members are given."""
    if not members:
        return f"            {key}: []\n"
    lines = [f"            {key}:\n"]
    lines += [f'              - "{member}"\n' for member in members]
    return "".join(lines)


def test_a_granular_suppression_does_not_cover_a_qualifier_it_does_not_name(
    cdk_doubles, tmp_path, outdir
):
    """The finding this whole section exists for.

    The template accepts wildcard access to one asset bucket's object keys. The finding is
    ``AwsSolutions-IAM5[Resource::*]`` -- permission on every resource in the account. Treating
    the narrow reason as covering it both hides a real finding and attaches a justification
    that is untrue of it, which is worse than reporting it: a reader auditing the suppressed
    column is told the wildcard is scoped to a bucket.
    """
    path = _scoped_suppression_template(
        tmp_path, "narrow-scope", _applies_to_block(NARROW_SCOPE)
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None, (
        "a suppression scoped to one bucket prefix must not silence Resource::*; both "
        "cdk-nag majors refuse this match"
    )


def test_a_granular_suppression_covers_the_qualifier_it_names(
    cdk_doubles, tmp_path, outdir
):
    """The positive half: narrowing must not become "never suppress".

    Without this, a fix that simply stopped honoring any entry carrying ``applies_to`` would
    pass the negative test above while throwing away every scoped suppression an author wrote.
    """
    path = _scoped_suppression_template(
        tmp_path, "narrow-scope-hit", _applies_to_block(NARROW_SCOPE)
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{NARROW_SCOPE}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None, (
        "the finding's qualifier is a member of the declared scope, so the author's reason "
        "applies to exactly this finding"
    )
    assert NARROW_SCOPE_REASON in finding.suppressions[0].justification


@pytest.mark.parametrize(
    ("declared_scope", "reported_qualifier"),
    [
        (WILDCARD_QUALIFIER, NARROW_SCOPE),
        (ACTION_SCOPE, ACTION_QUALIFIER_EXTENDING_IT),
        (ACTION_QUALIFIER_EXTENDING_IT, ACTION_SCOPE),
    ],
    ids=[
        "declared-wildcard-vs-a-specific-arn",
        "declared-scope-is-a-prefix-of-the-qualifier",
        "qualifier-is-a-prefix-of-the-declared-scope",
    ],
)
def test_a_scope_member_matches_the_qualifier_exactly_not_by_prefix(
    cdk_doubles, tmp_path, outdir, declared_scope, reported_qualifier
):
    """Scope membership is string equality, and nothing weaker.

    Both cdk-nag majors say so: 2.38.2's ``doesApply`` compares a string element to the
    qualifier with ``===``, and 3.0.2's ``isAcknowledged`` is ``ids.includes(ruleId)``. Neither
    interprets the member as a pattern, which matters most for the member that looks most like
    one. ``Resource::*`` is a finding STRING -- the text cdk-nag emits for a permission on every
    resource -- not a glob over finding strings. An author who reviewed and accepted that one
    wildcard finding has said nothing about the specific-ARN findings on the same resource, so a
    prefix rule would silence them too AND stamp the wildcard's reason on them as the recorded
    justification.

    Why this needs its own test rather than resting on the section's other negatives: those
    happen to have their two strings in the opposite prefix order. The declared scope there is a
    long bucket ARN and the qualifier is the short ``Resource::*``, so substituting
    ``qualifier.startswith(member.rstrip("*"))`` for the equality still answers False and every
    one of them still passes -- measured, 119 passed with that substitution in place. Nothing
    pinned the equality itself, which is what a later refactor toward glob-ish matching would
    quietly relax.

    The three cases cover both prefix directions plus the trailing star, so the equality is
    pinned however a prefix rule is spelled rather than against one spelling of it.
    """
    path = _scoped_suppression_template(
        tmp_path, "prefix-scope", _applies_to_block(declared_scope)
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{reported_qualifier}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None, (
        f"declared scope {declared_scope!r} is not the qualifier {reported_qualifier!r}, so "
        "it must not cover it; sharing a prefix is not membership"
    )


def test_one_member_of_a_multi_member_scope_is_enough(cdk_doubles, tmp_path, outdir):
    """Membership, not identity: cdk-nag tests the qualifier against every element."""
    path = _scoped_suppression_template(
        tmp_path,
        "multi-scope",
        _applies_to_block(
            "Action::sts:AssumeRole", NARROW_SCOPE, "Action::kms:Decrypt"
        ),
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[Action::kms:Decrypt]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None


def test_the_camel_case_spelling_of_applies_to_is_also_read(
    cdk_doubles, tmp_path, outdir
):
    """A hand-written template can carry cdk-nag's API spelling.

    ``toCfnFormat`` writes ``applies_to``, but nothing stops an author from writing the
    ``appliesTo`` they read in cdk-nag's own documentation. Reading only the snake_case key
    would treat such an entry as having no scope at all and widen it to every variant -- the
    exact over-suppression this section is about, reintroduced through a spelling.
    """
    path = _scoped_suppression_template(
        tmp_path,
        "camel-scope",
        _applies_to_block(NARROW_SCOPE, key="appliesTo"),
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


def test_a_granular_suppression_does_not_cover_an_unqualified_finding(
    cdk_doubles, tmp_path, outdir
):
    """A scoped suppression says nothing about a rule that reported no scope.

    cdk-nag agrees by construction: ``doesApply`` guards the membership test on ``findingId``
    being non-empty, so a granular suppression cannot match a finding that has no qualifier.
    """
    path = _scoped_suppression_template(
        tmp_path, "scope-vs-bare", _applies_to_block(NARROW_SCOPE)
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SCOPED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


@pytest.mark.parametrize(
    "reported_rule_id",
    [f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]", SCOPED_RULE],
    ids=["qualified-finding", "unqualified-finding"],
)
def test_an_empty_applies_to_covers_nothing(
    cdk_doubles, tmp_path, outdir, reported_rule_id
):
    """``applies_to: []`` is a scope with no members, not an absent scope.

    This is the case a truthiness check gets exactly backwards, and JavaScript is the reason
    it is worth a test: an empty array is truthy, so cdk-nag's ``!suppression.appliesTo``
    shortcut is not taken and the membership test then finds nothing. Reading the key with
    ``if not scope`` in Python would flip "covers nothing" into "covers everything".
    """
    path = _scoped_suppression_template(tmp_path, "empty-scope", _applies_to_block())
    cdk_doubles.report_text = _one_violation_report(rule_name=reported_rule_id)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


def test_a_regex_scoped_suppression_is_not_honored_and_says_so(
    cdk_doubles, tmp_path, outdir, caplog
):
    """The ``{regex: ...}`` scope element form fails closed, loudly.

    cdk-nag 2.x accepts an object element and evaluates it as a JavaScript regular
    expression: ``toRegEx`` parses ``/pattern/flags`` and ``regex.test(findingId)`` runs an
    unanchored partial match. Python's ``re`` is a different engine -- ``\\d`` and ``\\w`` have
    different widths, ``\\A`` means start-of-string here and a literal ``A`` there, ``$``
    tolerates a trailing newline here and not there, and named groups and property escapes
    use incompatible syntax. Translating one into the other would be an approximation, and an
    approximation that matches too much silently over-suppresses, which is the defect this
    whole section removes.

    So the element is refused rather than guessed at. The finding stays actionable and the log
    says which rule was affected, because the alternative -- dropping the suppression with no
    signal -- leaves an author wondering why their reason did nothing.
    """
    path = _scoped_suppression_template(
        tmp_path,
        "regex-scope",
        '            applies_to:\n              - regex: "/^Resource::.*$/"\n',
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    with caplog.at_level("WARNING"):
        finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None
    assert any(
        "regex" in record.message and SCOPED_RULE in record.message
        for record in caplog.records
    ), (
        "an unevaluated suppression must name itself in the log; got "
        f"{[r.message for r in caplog.records]}"
    )


def test_a_non_list_applies_to_is_not_honored(cdk_doubles, tmp_path, outdir):
    """A scalar where cdk-nag requires an array is refused, not coerced.

    cdk-nag types ``appliesTo`` as an array and calls ``.some`` on it, so a bare string makes
    the real library throw. Coercing it to a one-element list here would honor a suppression
    cdk-nag itself would refuse to process, and a substring or membership test against a bare
    string is a different question from membership in a list.
    """
    path = _scoped_suppression_template(
        tmp_path,
        "scalar-scope",
        f'            applies_to: "{WILDCARD_QUALIFIER}"\n',
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


def test_an_explicit_null_applies_to_leaves_the_suppression_ungranular(
    cdk_doubles, tmp_path, outdir
):
    """``applies_to: null`` is how JSON spells absent, and cdk-nag reads it that way.

    ``toApiFormat`` only sets ``appliesTo`` when the value is truthy, so a null leaves the
    suppression non-granular and it covers every variant. Distinguishing this from
    ``applies_to: []`` is why the key's presence cannot be the whole test.
    """
    path = _scoped_suppression_template(
        tmp_path, "null-scope", "            applies_to: null\n"
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None
    assert NARROW_SCOPE_REASON in finding.suppressions[0].justification


# ---------------------------------------------------------------------------
# The cdk-nag 3.x round trip: a qualified id written into the template
# ---------------------------------------------------------------------------
#
# 3.0.2's `WriteNagSuppressionsToCloudFormationAspect` is the only thing in 3.x that writes
# this metadata, and it writes the acknowledged id verbatim -- it strips an `annotation::`
# prefix and nothing else. Since `applyRule` acknowledges granular findings under
# `${ruleId}[${finding}]`, a template synthesized by a 3.x app that used
# `writeSuppressionsToCloudFormation` carries `id: AwsSolutions-IAM5[Resource::*]`, brackets
# included, and carries no `applies_to` at all.
#
# These three lock that shape in. They are guards rather than reproductions: the shipped
# matcher already handles all three, and it is the fix for the section above that could break
# them -- narrowing implemented as "a bracketed rule id requires an applies_to" would refuse
# every 3.x-written suppression.


def test_a_three_x_written_qualified_id_matches_the_finding_verbatim(
    cdk_doubles, tmp_path, outdir
):
    """An id carrying its own qualifier suppresses exactly that finding."""
    qualified = f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    path = _scoped_suppression_template(tmp_path, "v3-roundtrip", rule_id=qualified)
    cdk_doubles.report_text = _one_violation_report(rule_name=qualified)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None, (
        "a 3.x-synthesized template records the acknowledged id with its brackets; refusing "
        "it would discard every suppression such an app wrote"
    )
    assert NARROW_SCOPE_REASON in finding.suppressions[0].justification


def test_a_qualified_id_does_not_widen_to_a_different_qualifier(
    cdk_doubles, tmp_path, outdir
):
    """``id: X[Action::sts:AssumeRole]`` says nothing about ``X[Resource::*]``."""
    path = _scoped_suppression_template(
        tmp_path,
        "v3-other-qualifier",
        rule_id=f"{SCOPED_RULE}[Action::sts:AssumeRole]",
    )
    cdk_doubles.report_text = _one_violation_report(
        rule_name=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]"
    )

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


def test_a_qualified_id_does_not_cover_the_unqualified_rule(
    cdk_doubles, tmp_path, outdir
):
    """Widening runs one way only: bare covers qualified, never the reverse."""
    path = _scoped_suppression_template(
        tmp_path,
        "v3-narrow-vs-bare",
        rule_id=f"{SCOPED_RULE}[{WILDCARD_QUALIFIER}]",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SCOPED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is None


# ---------------------------------------------------------------------------
# Encoded reasons: is_reason_encoded
# ---------------------------------------------------------------------------
#
# `toCfnFormat` base64-encodes the reason and sets `is_reason_encoded: true` whenever the
# reason contains a codepoint above 255; `toApiFormat` decodes it on the way back. The flag is
# cdk-nag's own, so a template written by any 2.x app whose author used a dash, a quotation
# mark or a non-Latin script carries one.
#
# Taking the stored string verbatim puts base64 in the report's justification field. That
# defeats the reason this module suppresses rather than drops: the whole point is that a
# reviewer can read what was accepted and on what grounds. This is live in this repository --
# deploy/cdk/templates/AshFargate.template.json carries eleven encoded entries, five of them
# on AwsSolutions-ECS2, a rule the AwsSolutions pack does evaluate.

# cdk-nag encodes a reason exactly when some codepoint exceeds 255, so a faithful fixture has
# to contain one. Spelled by codepoint rather than pasted so the trigger is visible.
_ABOVE_LATIN1 = chr(0x2014)
ENCODED_REASON_TEXT = (
    "No secret is in this environment map "
    + _ABOVE_LATIN1
    + " it carries a port, a mount path and two booleans, and the value itself is fetched "
    "inside the container from the ARN named here."
)
ENCODED_REASON_B64 = base64.b64encode(ENCODED_REASON_TEXT.encode("utf-8")).decode(
    "ascii"
)


def test_an_encoded_reason_is_decoded_into_the_justification(
    cdk_doubles, tmp_path, outdir
):
    """The audit trail has to be readable, or suppressing is no better than dropping."""
    assert ENCODED_REASON_B64 != ENCODED_REASON_TEXT, (
        "the fixture must really be encoded"
    )
    path = _scoped_suppression_template(
        tmp_path,
        "encoded-reason",
        rule_id=SUPPRESSED_RULE,
        reason=ENCODED_REASON_B64,
        extra_entry_lines="            is_reason_encoded: true\n",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None
    justification = finding.suppressions[0].justification
    assert ENCODED_REASON_TEXT in justification, (
        f"expected the decoded reason; got {justification!r}"
    )
    assert ENCODED_REASON_B64 not in justification, (
        "the base64 must not survive into the report"
    )


def test_a_reason_labeled_encoded_that_is_not_base64_falls_back_to_the_raw_text(
    cdk_doubles, tmp_path, outdir
):
    """A mislabeled entry degrades to readable-ish rather than failing the target.

    A hand-edited template can set the flag on plain text. Raising there would turn one
    resource's metadata into a failed target, which this scanner reports as "the template was
    NOT scanned" -- strictly worse than showing the author's own words.
    """
    plain = "Not base64 at all, just a sentence somebody mislabeled."
    path = _scoped_suppression_template(
        tmp_path,
        "mislabeled-reason",
        rule_id=SUPPRESSED_RULE,
        reason=plain,
        extra_entry_lines="            is_reason_encoded: true\n",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None
    assert plain in finding.suppressions[0].justification


def test_a_reason_not_labeled_encoded_is_left_alone_even_when_it_looks_like_base64(
    cdk_doubles, tmp_path, outdir
):
    """Decoding is driven by the flag, never by whether the string happens to decode.

    The negative control for the decode: ``ENCODED_REASON_B64`` is valid base64, so a
    matcher that tried a decode unconditionally would replace a perfectly good reason with
    whatever those bytes spell.
    """
    path = _scoped_suppression_template(
        tmp_path,
        "unlabeled-reason",
        rule_id=SUPPRESSED_RULE,
        reason=ENCODED_REASON_B64,
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=SUPPRESSED_RULE)

    finding = _only_finding(_run(path, outdir, nag_packs=["AwsSolutionsChecks"]))

    assert finding.suppressions is not None
    assert ENCODED_REASON_B64 in finding.suppressions[0].justification
    assert ENCODED_REASON_TEXT not in finding.suppressions[0].justification


# ---------------------------------------------------------------------------
# Reading the template under the scanned-tree rule
# ---------------------------------------------------------------------------
#
# With ``scan_root`` the wrapper reads the template once, through
# ``utils/scanned_tree.py``, and uses that one read for the model, the line map and
# the file CfnInclude synthesizes. These tests use the doubles above, so CfnInclude
# is recorded rather than run; the double's constructor is wrapped to capture what
# the file it was given held at the moment it was constructed, which is when the real
# CfnInclude reads it.

SCANNED_TREE_MARKER = "HOST-ONLY-CONTENT-c6d2"


@pytest.fixture
def include_contents(cdk_doubles, monkeypatch):
    """The text of each file CfnInclude was given, read as it was constructed."""
    contents: list[str] = []
    cfn_include = sys.modules["aws_cdk.cloudformation_include"].CfnInclude
    original = cfn_include.__init__

    def recording_init(self, scope, id, template_file):  # noqa: A002
        contents.append(Path(template_file).read_text(encoding="utf-8"))
        original(self, scope, id=id, template_file=template_file)

    monkeypatch.setattr(cfn_include, "__init__", recording_init)
    return contents


def test_with_a_scan_root_cfninclude_reads_a_copy_of_the_checked_text(
    cdk_doubles, include_contents, template_file, outdir
):
    cdk_doubles.report_text = _one_violation_report()

    with_root = _run(
        template_file,
        outdir,
        nag_packs=["AwsSolutionsChecks"],
        scan_root=template_file.parent,
    )

    (include,) = cdk_doubles.cfn_includes
    assert Path(include.template_file) != template_file
    assert not Path(include.template_file).exists(), "the copy is removed afterwards"
    assert include_contents == [TEMPLATE_YAML]
    # The logical id is still named after the real template.
    assert include.id == cdk_nag_wrapper.get_shortest_name(input=template_file)
    # Findings are placed on the same lines as a read by path places them.
    finding = with_root.results["AwsSolutions"][0]
    region = finding.locations[0].physicalLocation.root.region
    assert region.startLine == BUCKET_DECLARATION_LINE


@pytest.mark.skipif(sys.platform == "win32", reason="needs symlinks")
def test_with_a_scan_root_a_symlinked_template_is_refused_before_it_is_read(
    cdk_doubles, tmp_path, outdir
):
    from automated_security_helper.utils.scanned_tree import TreeInputRefused

    host = tmp_path / "host"
    host.mkdir()
    (host / "t.yaml").write_text(
        TEMPLATE_YAML.replace("placeholder-name", SCANNED_TREE_MARKER.lower()),
        encoding="utf-8",
    )
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "t.yaml").symlink_to(host / "t.yaml")
    cdk_doubles.report_text = _one_violation_report()

    with pytest.raises(TreeInputRefused):
        _run(tree / "t.yaml", outdir, scan_root=tree)

    assert cdk_doubles.cfn_includes == []
    assert recorder_is_untouched(cdk_doubles)
    for path in outdir.rglob("*"):
        if path.is_file():
            assert SCANNED_TREE_MARKER.lower() not in path.read_text(encoding="utf-8")


@pytest.mark.skipif(not hasattr(os, "link"), reason="no hard links")
def test_with_a_scan_root_a_hard_linked_template_is_read(
    cdk_doubles, include_contents, tmp_path, outdir
):
    """A hard-linked regular file is the tree's own bytes under a second name.

    The read refused it as it refuses a symlink, and the scanner took the refusal
    as a skip, so a repository that hard-links its templates was reported clean.
    The read now admits it: the template is modeled, synthesized from the checked
    text, and its findings come back.
    """
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "t.yaml").write_text(TEMPLATE_YAML, encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    try:
        os.link(elsewhere / "t.yaml", tree / "t.yaml")
    except OSError as exc:  # pragma: no cover - filesystem without hard links
        pytest.skip(f"cannot create a hard link here: {exc}")
    cdk_doubles.report_text = _one_violation_report()

    response = _run(
        tree / "t.yaml", outdir, nag_packs=["AwsSolutionsChecks"], scan_root=tree
    )

    assert response is not None
    assert response.failure is None
    assert len(response.results["AwsSolutions"]) == 1
    assert include_contents == [TEMPLATE_YAML]


def test_the_debug_log_does_not_dump_the_template(cdk_doubles, template_file, outdir):
    """The model is the template's content; the debug line gives a count instead."""
    import logging

    records: list[logging.LogRecord] = []

    class _Collector(logging.Handler):
        def emit(self, record):
            records.append(record)

    template_file.write_text(
        TEMPLATE_YAML.replace("placeholder-name", SCANNED_TREE_MARKER.lower()),
        encoding="utf-8",
    )
    logger = logging.getLogger("ash")
    handler = _Collector(level=logging.DEBUG)
    previous = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        _run(template_file, outdir)
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)

    messages = [r.getMessage() for r in records]
    assert not any(SCANNED_TREE_MARKER.lower() in m for m in messages), messages
    assert any("2 resource(s)" in m for m in messages), messages


@pytest.mark.skipif(sys.platform == "win32", reason="needs symlinks")
def test_a_link_left_at_the_copys_name_is_not_written_through(
    cdk_doubles, include_contents, template_file, outdir, tmp_path
):
    """The copy for CfnInclude is created fresh, never through what is at its name.

    The synth directory is named by the wrapper's own namer, and the test asserts the
    wrapper synthesized INTO it: a copy of the old sanitizer regex here planted the link
    in a directory the wrapper no longer used once the namer changed, and the test then
    passed whatever the wrapper did with a link at the real copy's name."""
    other = tmp_path / "elsewhere.yaml"
    other.write_text("unchanged\n", encoding="utf-8")
    synth_dir = outdir.joinpath(
        cdk_nag_wrapper._synth_directory_name(
            template_file, cdk_nag_wrapper.get_shortest_name(input=template_file)
        )
    )
    synth_dir.mkdir(parents=True)
    (synth_dir / ".ash-cfn-include.yaml").symlink_to(other)
    cdk_doubles.report_text = _one_violation_report()

    _run(template_file, outdir, scan_root=template_file.parent)

    assert [Path(app.outdir) for app in cdk_doubles.apps] == [synth_dir], (
        "the link was planted where the wrapper did not synthesize, so the test "
        "measured nothing"
    )
    assert other.read_text(encoding="utf-8") == "unchanged\n"
    assert include_contents == [TEMPLATE_YAML]


# ---------------------------------------------------------------------------
# The node jsii starts
# ---------------------------------------------------------------------------


@pytest.fixture
def jsii_node_during_the_call(monkeypatch):
    """What JSII_NODE was while the wrapper ran, read where the packs are built."""
    import os

    seen: list = []
    build = cdk_nag_wrapper._build_nag_pack

    def recording_build(pack_name, validate_outcomes=None):
        seen.append(os.environ.get("JSII_NODE"))
        return build(pack_name, validate_outcomes)

    monkeypatch.setattr(cdk_nag_wrapper, "_build_nag_pack", recording_build)
    return seen


def _fake_node(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    node = directory / ("node.exe" if sys.platform == "win32" else "node")
    node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    node.chmod(0o755)
    return node


@pytest.fixture
def hermetic_lookup(monkeypatch, tmp_path):
    from automated_security_helper.utils import subprocess_utils

    monkeypatch.delenv("JSII_NODE", raising=False)
    monkeypatch.setattr(
        subprocess_utils, "path_independent_dirs", lambda: [tmp_path / "ash-bin"]
    )
    # The lookup's own candidate list: on Windows the unit tests' tool guard
    # narrows "node" to its .bat stand-in, and these cells' fake node is node.exe.
    use_the_real_candidate_names(monkeypatch)
    subprocess_utils.clear_find_executable_cache()
    yield
    subprocess_utils.clear_find_executable_cache()


def test_jsii_is_given_the_node_ash_resolved(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """By absolute path: jsii starts "node" by name otherwise, which Windows looks
    for in the working directory first."""
    node = _fake_node(tmp_path / "installed" / "bin")
    monkeypatch.setenv("PATH", str(node.parent))

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == [str(node)]
    assert "JSII_NODE" not in environ_names(), "restored after the call"


def test_an_operators_jsii_node_is_kept(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    _fake_node(tmp_path / "installed" / "bin")
    monkeypatch.setenv("PATH", str(tmp_path / "installed" / "bin"))
    monkeypatch.setenv("JSII_NODE", "/opt/node-20/bin/node")

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == ["/opt/node-20/bin/node"]


def test_a_node_reached_only_through_the_working_directory_is_refused(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    repo = tmp_path / "repo"
    _fake_node(repo / "bin")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", "bin")

    with pytest.raises(RuntimeError, match="through the working directory"):
        _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == [], "cdk-nag started anyway"


def test_with_no_node_anywhere_jsii_is_left_to_report_it(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == [None]


def test_a_node_found_only_in_the_tree_is_refused(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """Not left to jsii, which would start "node" by name and find that copy."""
    monkeypatch.delenv("ASH_ALLOW_IN_TREE_TOOLS", raising=False)
    tree = tmp_path / "repo"
    node = _fake_node(tree / "node_modules" / ".bin")
    monkeypatch.setenv("PATH", str(node.parent))

    with pytest.raises(RuntimeError, match="found only inside the scanned tree"):
        _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"], scan_root=tree)

    assert jsii_node_during_the_call == []


def test_a_template_suppression_is_logged_as_given(
    cdk_doubles, tmp_path, outdir, monkeypatch
):
    """The suppression's log line styles the reason, so it logs with MARKUP and
    escapes the four values it quotes, all from the template. Each such site is
    tested under the real console handler.

    Through the console handler get_logger builds: an unescaped "[/x]" in the
    rule, the template path or the reason raised MarkupError or dropped text, and
    a dropped extra=MARKUP printed the [yellow] tags.
    """
    import io
    import logging

    from automated_security_helper.utils.console import ash_console
    from automated_security_helper.utils.log import ConsoleHandler

    rule, reason = "AwsSolutions-[/x]S1", "accepted [/x] by review"
    folder = tmp_path / "cfn[" / "x]"
    folder.mkdir(parents=True)
    template = folder / "template.yaml"
    template.write_text(
        "Resources:\n"
        "  MyDataBucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Metadata:\n"
        "      cdk_nag:\n"
        "        rules_to_suppress:\n"
        f'          - id: "{rule}"\n'
        f'            reason: "{reason}"\n'
        "    Properties:\n"
        "      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report(rule_name=rule)
    buffer = io.StringIO()
    handler = ConsoleHandler(
        console=ash_console(file=buffer, width=400, color_system=None),
        markup=False,
        show_time=False,
        show_path=False,
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    monkeypatch.setattr(cdk_nag_wrapper.ASH_LOGGER, "handlers", [handler])
    monkeypatch.setattr(cdk_nag_wrapper.ASH_LOGGER, "level", 5)

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    finding = _only_finding(response)
    assert finding.suppressions, finding
    shown = " ".join(buffer.getvalue().split())
    assert f"Suppressing rule '{rule}' on resource 'MyDataBucket'" in shown, shown
    assert "cfn[/x]/template.yaml" in shown, shown
    assert f"template's own cdk_nag metadata: {reason}" in shown, shown
    assert "[yellow]" not in shown and "\\[" not in shown, shown


# ---------------------------------------------------------------------------
# A pack that reported failure without a violation did not evaluate the template
# ---------------------------------------------------------------------------
#
# CDK records a plugin whose validate() threw as a failed plugin report with zero
# violations. Read as ``{pack: []}``, that was an evaluated, compliant template: the
# emptiness of the violations list was read before the plugin's own conclusion.


def test_a_failed_plugin_report_with_no_violations_is_a_failure_not_a_clean_evaluation(
    cdk_doubles, template_file, outdir
):
    """At the base this returned ``failure=None`` and ``{"AwsSolutions": []}``."""
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="failure")
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None
    assert response.failure is not None, (
        "a pack that reported failure and listed no violation evaluated nothing; "
        "the response must say so"
    )
    assert "AwsSolutions" in response.failure


def test_a_failed_packs_recorded_error_reaches_the_failure_text(
    cdk_doubles, template_file, outdir
):
    cdk_doubles.report_text = json.dumps(
        {
            "version": "54.0.0",
            "title": "Validation Report",
            "pluginReports": [
                {
                    "pluginName": "AwsSolutions",
                    "conclusion": "failure",
                    "violations": [],
                    "metadata": {"error": "validate() threw: node heap exhausted"},
                }
            ],
        }
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None
    assert "node heap exhausted" in response.failure


def test_a_failed_pack_beside_one_that_ran_still_fails_the_template_and_keeps_findings(
    cdk_doubles, template_file, outdir
):
    """One pack evaluated the template and found a violation; the other threw.

    The finding is kept (it is a fact about the template) and the response still carries
    ``failure``, because the second pack's rules were never evaluated.
    """
    cdk_doubles.report_text = _report(
        _plugin_report(
            plugin_name="AwsSolutions", violations=[_violation()], conclusion="failure"
        ),
        _plugin_report(
            plugin_name="HIPAA.Security", violations=[], conclusion="failure"
        ),
    )

    response = _run(
        template_file, outdir, nag_packs=["AwsSolutionsChecks", "HIPAASecurityChecks"]
    )

    assert len(response.results["AwsSolutions"]) == 1
    assert response.failure is not None
    # Only the pack that evaluated nothing is named as failed.
    assert "reported failure without evaluating a rule: HIPAA.Security)" in (
        response.failure
    ), response.failure


def test_a_successful_pack_with_no_violations_is_still_a_clean_evaluation(
    cdk_doubles, template_file, outdir
):
    """The negative control for the conclusion read: success with nothing to list is clean."""
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="success")
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is None
    assert response.results == {"AwsSolutions": []}


# ---------------------------------------------------------------------------
# A requested pack with no entry in the report never ran
# ---------------------------------------------------------------------------
#
# From aws-cdk-lib 2.262.0 CDK's own CloudFormation Validate plugin writes an entry into
# every report, so the "no plugin reported" guard can no longer notice a requested pack
# that produced no entry. The packs are checked for presence by the name they report under.


def test_the_real_name_reader_reads_the_doubles_as_the_real_packs_report(
    cdk_doubles, template_file, outdir
):
    """The presence check depends on ``_plugin_report_name`` answering what CDK writes
    as ``pluginName``; every other test here used to patch the reader away, so the one
    real call in this file saw a nameless double and the reader's own answer was never
    pinned. The doubles carry the real packs' ``name`` and the reader reads it."""
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="success"),
        _plugin_report(
            plugin_name="HIPAA.Security", violations=[], conclusion="success"
        ),
    )

    response = _run(
        template_file, outdir, nag_packs=["AwsSolutionsChecks", "HIPAASecurityChecks"]
    )

    assert response.failure is None
    assert [
        cdk_nag_wrapper._plugin_report_name(pack) for pack in cdk_doubles.pack_instances
    ] == ["AwsSolutions", "HIPAA.Security"]


def test_a_requested_pack_absent_from_the_report_is_a_failure(
    cdk_doubles, template_file, outdir, monkeypatch
):
    cdk_doubles.report_text = _report(
        _plugin_report(
            plugin_name="CloudFormation Validate", violations=[], conclusion="success"
        )
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None, (
        "CloudFormation Validate reported and AwsSolutions did not; at the base the "
        "non-empty report read as a clean evaluation"
    )
    assert "AwsSolutions" in response.failure


def test_a_requested_pack_present_in_the_report_is_not_a_failure(
    cdk_doubles, template_file, outdir, monkeypatch
):
    """The negative control: the requested pack's entry is there, beside CDK's own."""
    cdk_doubles.report_text = _report(
        _plugin_report(
            plugin_name="CloudFormation Validate", violations=[], conclusion="success"
        ),
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="success"),
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is None


def test_a_pack_whose_name_cannot_be_read_is_stood_for_by_an_unrequested_entry_and_said(
    cdk_doubles, template_file, outdir, monkeypatch, caplog
):
    """The requested pack exposes no readable name, so its entry cannot be looked for by
    name. The one entry that is neither a requested name nor CDK's own plugin's stands
    for it, and the match is said at WARNING because the names cannot be paired; with
    no such entry the template fails (the report_rows tests pin that side). This test
    used to assert only ``failure is None`` on the same report, which also held when the
    presence check was skipped for a nameless pack in silence."""
    monkeypatch.setattr(cdk_nag_wrapper, "_plugin_report_name", lambda plugin: None)
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="success")
    )

    with caplog.at_level("WARNING"):
        response = _run(template_file, outdir, nag_packs=["HIPAASecurityChecks"])

    assert response.failure is None
    paired = [
        r.getMessage() for r in caplog.records if "cannot be paired" in r.getMessage()
    ]
    assert len(paired) == 1, [r.getMessage() for r in caplog.records]
    assert "'AwsSolutions'" in paired[0]


# ---------------------------------------------------------------------------
# A violation that cannot be placed on a resource is said out loud
# ---------------------------------------------------------------------------


def test_a_construct_with_no_path_is_logged_not_dropped_in_silence(
    cdk_doubles, template_file, outdir, caplog
):
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[
                {
                    "ruleName": "AwsSolutions-S1",
                    "description": DEFAULT_DESCRIPTION,
                    "severity": "error",
                    "violatingConstructs": [{"constructPath": None}],
                    "violatingResources": None,
                }
            ]
        )
    )

    with caplog.at_level("WARNING"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    # The pack reported failure and nothing it listed could be placed, so the template
    # is not shown compliant on it: no entry, and a failure that names the pack.
    assert response.results == {}
    assert response.failure is not None
    assert "AwsSolutions" in response.failure
    assert any(
        "AwsSolutions-S1" in r.message and "constructPath" in r.message
        for r in caplog.records
    ), [r.message for r in caplog.records]


def test_a_construct_naming_no_resource_of_the_template_is_logged_not_dropped_in_silence(
    cdk_doubles, template_file, outdir, caplog
):
    cdk_doubles.report_text = _one_violation_report(
        construct_paths=[_construct_path("NotInThisTemplate")]
    )

    with caplog.at_level("WARNING"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.results == {"AwsSolutions": []}
    assert any(
        "NotInThisTemplate" in r.message and "not a resource" in r.message
        for r in caplog.records
    ), [r.message for r in caplog.records]


# ---------------------------------------------------------------------------
# Each template gets its own synth directory, and never another's report
# ---------------------------------------------------------------------------
#
# Before the fix the sanitizer folded every separator and dot into the same two dashes,
# so ``a/b.yaml`` and ``a.b.yaml`` shared one synth directory, and a template whose synth
# wrote no report was graded from the other template's validation-report.json. The
# directory name now ends in a digest of the template's full path
# (``_synth_directory_name``).


def test_templates_whose_names_sanitize_alike_get_distinct_synth_directories(
    cdk_doubles, tmp_path, outdir
):
    nested = tmp_path / "a" / "b.yaml"
    nested.parent.mkdir()
    nested.write_text(TEMPLATE_YAML, encoding="utf-8")
    dotted = tmp_path / "a.b.yaml"
    dotted.write_text(TEMPLATE_YAML, encoding="utf-8")
    cdk_doubles.report_text = _one_violation_report()

    first = _run(nested, outdir, nag_packs=["AwsSolutionsChecks"])
    second = _run(dotted, outdir, nag_packs=["AwsSolutionsChecks"])

    assert first.outdir != second.outdir, (
        "two templates must never synthesize into one directory; at the base both "
        f"landed in {first.outdir}"
    )
    assert first.outdir.parent == outdir and second.outdir.parent == outdir


def test_a_report_left_by_an_earlier_synth_is_not_read_as_this_synths_answer(
    cdk_doubles, template_file, outdir
):
    """The second run of the same template writes no report and must say so.

    At the base the first run's validation-report.json was still in the synth directory
    and was read as the second run's result: ``failure=None`` with the old finding.
    """
    cdk_doubles.report_text = _one_violation_report()
    first = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])
    assert len(first.results["AwsSolutions"]) == 1

    cdk_doubles.report_text = None
    second = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert second.failure is not None, (
        "a synth that wrote no report was answered with the previous run's report"
    )
    assert second.results == {}


# ---------------------------------------------------------------------------
# The per-finding shortest-name call is guarded like the other two
# ---------------------------------------------------------------------------


def test_a_shortest_name_failure_inside_the_finding_loop_keeps_the_findings(
    cdk_doubles, template_file, outdir, monkeypatch
):
    """Three failures: the two guarded sites, then the one inside the finding loop.

    At the base the third call had no handler, so a template in a sibling directory whose
    name starts with the working directory's name raised ValueError there and every
    finding it had was lost.
    """
    from automated_security_helper.utils.get_shortest_name import get_shortest_name

    stub = _FailingShortestName(
        get_shortest_name,
        3,
        ValueError("is not in the subpath of the working directory"),
    )
    monkeypatch.setattr(cdk_nag_wrapper, "get_shortest_name", stub)
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert stub.calls >= 3, stub.calls
    assert len(response.results["AwsSolutions"]) == 1


# ---------------------------------------------------------------------------
# A finding is placed on the resource's declaration, not on its first mention
# ---------------------------------------------------------------------------


TEMPLATE_WITH_EARLY_MENTIONS = """Resources:
  MyDataBucketPolicy:
    Type: AWS::S3::BucketPolicy
    DependsOn: MyDataBucket
    Properties:
      Bucket: !Ref MyDataBucket
  MyDataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: placeholder-name
"""


def test_the_finding_line_is_the_resources_declaration_not_an_earlier_reference(
    cdk_doubles, tmp_path, outdir
):
    """``DependsOn`` and ``Ref`` mention the id on lines 4 and 6; it is declared on 7.

    At the base the first word-boundary mention won, so the finding sat on the policy's
    ``DependsOn`` line, and a same-line ``ash-ignore`` there would have been applied to it.
    """
    template = tmp_path / "early.yaml"
    template.write_text(TEMPLATE_WITH_EARLY_MENTIONS, encoding="utf-8")
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == 7, region
    # Declared at index 2 of its line, which is SARIF column 3.
    assert region.startColumn == 3, region


def test_a_short_id_that_is_also_a_type_suffix_is_placed_on_its_declaration(
    cdk_doubles, tmp_path, outdir
):
    """``Bucket`` ends ``AWS::S3::Bucket`` on another resource's Type line first."""
    template = tmp_path / "short.yaml"
    template.write_text(
        "Resources:\n"
        "  Other:\n"
        "    Type: AWS::S3::Bucket\n"
        "  Bucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Properties:\n"
        "      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report(
        construct_paths=[_construct_path("Bucket")]
    )

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == 4, region


def test_a_json_declaration_is_found_by_its_quoted_key(cdk_doubles, tmp_path, outdir):
    template = tmp_path / "t.json"
    template.write_text(
        json.dumps(
            {
                "Resources": {
                    "MyDataBucketPolicy": {
                        "Type": "AWS::S3::BucketPolicy",
                        "Properties": {"Bucket": {"Ref": "MyDataBucket"}},
                    },
                    "MyDataBucket": {
                        "Type": "AWS::S3::Bucket",
                        "Properties": {"BucketName": "placeholder-name"},
                    },
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    lines = template.read_text(encoding="utf-8").splitlines()
    declaration = next(
        i
        for i, line in enumerate(lines, start=1)
        if line.strip().startswith('"MyDataBucket"')
    )
    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == declaration, (region, lines)


def test_a_colon_in_the_template_name_is_folded_out_of_the_synth_directory_name(
    cdk_doubles, tmp_path, outdir
):
    """A name that keeps a colon is drive-qualified on Windows (``C:--other--t--yaml``),
    and ``joinpath`` then discards the output directory when the drives differ. The
    sanitizer folds the colon with the separators; pinned here with a colon that a
    POSIX filename may carry, since the drive-letter shape cannot exist on this host."""
    template = tmp_path / "drive:like.yaml"
    template.write_text(TEMPLATE_YAML, encoding="utf-8")
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    assert ":" not in Path(response.outdir).name, response.outdir
    assert Path(response.outdir).parent == outdir


def test_an_unrequested_plugins_failure_does_not_fail_the_template(
    cdk_doubles, template_file, outdir, monkeypatch, caplog
):
    """CDK's own CloudFormation Validate plugin writes into the same report. Its failure
    says nothing about the requested packs' rules, so it is logged, not counted; before
    this read every failed entry counted, and an unrequested plugin's error failed every
    template and dropped every cdk-nag finding with it."""
    cdk_doubles.report_text = json.dumps(
        {
            "version": "54.0.0",
            "title": "Validation Report",
            "pluginReports": [
                {
                    "pluginName": "CloudFormation Validate",
                    "conclusion": "failure",
                    "violations": [],
                    "metadata": {"error": "validator crashed"},
                },
                {
                    "pluginName": "AwsSolutions",
                    "conclusion": "success",
                    "violations": [],
                },
            ],
        }
    )

    with caplog.at_level("WARNING"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is None, response.failure
    assert any(
        "CloudFormation Validate" in r.message and "not requested" in r.message
        for r in caplog.records
    ), [r.message for r in caplog.records]


def test_a_requested_packs_failure_still_fails_the_template_when_names_are_known(
    cdk_doubles, template_file, outdir, monkeypatch
):
    """The control for the previous test: the same failed entry under a requested name."""
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="failure")
    )

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None
    assert "AwsSolutions" in response.failure


def test_a_nameless_requested_packs_failure_still_fails_the_template_beside_a_named_one(
    cdk_doubles, template_file, outdir, monkeypatch, caplog
):
    """Two packs requested; only one exposes a readable name. The nameless pack's failed,
    violation-less entry is not in the requested-name set, so a reader that trusts that set
    takes it for an unrequested plugin's failure and the template reads clean on the named
    pack's success. With a requested pack unnamed, every failed entry counts (fail closed)."""
    monkeypatch.setattr(
        cdk_nag_wrapper,
        "_plugin_report_name",
        lambda plugin: (
            "AwsSolutions" if type(plugin).__name__ == "AwsSolutionsChecks" else None
        ),
    )
    cdk_doubles.report_text = _report(
        _plugin_report(plugin_name="AwsSolutions", violations=[], conclusion="success"),
        _plugin_report(
            plugin_name="HIPAA.Security", violations=[], conclusion="failure"
        ),
    )

    with caplog.at_level("WARNING"):
        response = _run(
            template_file,
            outdir,
            nag_packs=["AwsSolutionsChecks", "HIPAASecurityChecks"],
        )

    assert response.failure is not None, (
        "the nameless pack's failure was read as unrequested"
    )
    assert "HIPAA.Security" in response.failure
    assert not any("not requested" in r.message for r in caplog.records), [
        r.message for r in caplog.records
    ]


TEMPLATE_WITH_OUTPUT_FIRST = """Outputs:
  MyDataBucket:
    Value: !Ref MyDataBucket
Resources:
  MyDataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: placeholder-name
"""


def test_an_output_named_like_the_resource_does_not_take_the_finding(
    cdk_doubles, tmp_path, outdir
):
    """Outputs are their own namespace, so an Output spelled like the resource is legal.
    The declaration is the key line inside the Resources section, line 5 here; before
    this read the Output's key line at the same indent won by coming first."""
    template = tmp_path / "output-first.yaml"
    template.write_text(TEMPLATE_WITH_OUTPUT_FIRST, encoding="utf-8")
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == 5, region


def _declaration_line(template, resource_log_id, response):
    """The line that declares the id under the TOP-LEVEL ``Resources`` key.

    Read from the top-level key onward, not from the file's start: these templates
    put an Output or a nested key of the same spelling before the section on purpose,
    and the first such line in the file is the decoy, not the declaration.
    """
    lines = template.read_text(encoding="utf-8").splitlines()
    # Unindented, with a JSON object's opening brace allowed before the key, so that
    # ``{"Resources": {`` on line 1 and a bare ``"Resources": {`` both read as the key.
    resources_at = next(
        i
        for i, line in enumerate(lines, start=1)
        if line == line.lstrip()
        and line.lstrip("{").lstrip().startswith(("Resources:", '"Resources":'))
    )
    declaration = next(
        i
        for i, line in enumerate(lines, start=1)
        if i > resources_at
        and (
            line.strip().startswith(f"{resource_log_id}:")
            or line.strip().startswith(f'"{resource_log_id}":')
        )
    )
    region = _only_finding(response).locations[0].physicalLocation.root.region
    return declaration, region.startLine, lines


def test_a_folded_description_reading_resources_does_not_open_the_section_early(
    cdk_doubles, tmp_path, outdir
):
    """``Description: >`` folds its text over indented lines, one of which reads
    ``Resources: ...``. That line matches the section key's shape at indent 2 and the
    next top-level key ends the section at once, so a reader that stops at the first
    candidate finds no key line and falls to the first mention, the Output's line.
    The real section, shallower and later, is where the declaration is."""
    template = tmp_path / "folded.yaml"
    template.write_text(
        "Description: >\n"
        "  Resources: one bucket, one queue.\n"
        "Outputs:\n"
        "  MyDataBucket:\n"
        "    Value: !Ref MyDataBucket\n"
        "Resources:\n"
        "  MyDataBucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Properties:\n"
        "      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    declaration, start_line, lines = _declaration_line(
        template, "MyDataBucket", response
    )
    assert declaration == 7, lines
    assert start_line == declaration, (start_line, lines)


def test_a_resources_key_nested_under_metadata_does_not_open_the_section_early(
    cdk_doubles, tmp_path, outdir
):
    """The same shape with a real nested key: ``Metadata: {Resources: {...}}`` is legal,
    and its section holds no logical id; the top-level section after it does."""
    template = tmp_path / "nested.yaml"
    template.write_text(
        "Metadata:\n"
        "  Resources:\n"
        "    Note: a nested key named like the section\n"
        "Outputs:\n"
        "  MyDataBucket:\n"
        "    Value: !Ref MyDataBucket\n"
        "Resources:\n"
        "  MyDataBucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Properties:\n"
        "      BucketName: placeholder-name\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    declaration, start_line, lines = _declaration_line(
        template, "MyDataBucket", response
    )
    assert declaration == 8, lines
    assert start_line == declaration, (start_line, lines)


def test_json_whose_object_opens_on_the_resources_line_is_read_as_a_section(
    cdk_doubles, tmp_path, outdir
):
    """``{"Resources": {`` on line 1: the brace before the key hid the section, and the
    finding went to an earlier ``Ref`` of the id inside another resource."""
    template = tmp_path / "brace-first.json"
    template.write_text(
        '{"Resources": {\n'
        '  "MyDataBucketPolicy": {\n'
        '    "Type": "AWS::S3::BucketPolicy",\n'
        '    "Properties": {"Bucket": {"Ref": "MyDataBucket"}}\n'
        "  },\n"
        '  "MyDataBucket": {\n'
        '    "Type": "AWS::S3::Bucket",\n'
        '    "Properties": {"BucketName": "placeholder-name"}\n'
        "  }\n"
        "}}\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    declaration, start_line, lines = _declaration_line(
        template, "MyDataBucket", response
    )
    assert declaration == 6, lines
    assert start_line == declaration, (start_line, lines)


def test_unindented_json_falls_back_to_the_whole_file_key_search_not_the_first_mention(
    cdk_doubles, tmp_path, outdir
):
    """Every key sits at the section's own depth, so the section reads as empty; the
    whole-file shallowest-key search that ran before the section bound existed is what
    places the finding, not the first mention (the ``Ref`` on line 5)."""
    template = tmp_path / "flat.json"
    template.write_text(
        "{\n"
        '"Resources": {\n'
        '"MyDataBucketPolicy": {\n'
        '"Type": "AWS::S3::BucketPolicy",\n'
        '"Properties": {"Bucket": {"Ref": "MyDataBucket"}}\n'
        "},\n"
        '"MyDataBucket": {\n'
        '"Type": "AWS::S3::Bucket",\n'
        '"Properties": {"BucketName": "placeholder-name"}\n'
        "}\n"
        "}\n"
        "}\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    declaration, start_line, lines = _declaration_line(
        template, "MyDataBucket", response
    )
    assert declaration == 7, lines
    assert start_line == declaration, (start_line, lines)


def test_a_json_output_named_like_the_resource_does_not_take_the_finding(
    cdk_doubles, tmp_path, outdir
):
    template = tmp_path / "output-first.json"
    template.write_text(
        json.dumps(
            {
                "Outputs": {"MyDataBucket": {"Value": {"Ref": "MyDataBucket"}}},
                "Resources": {
                    "MyDataBucket": {
                        "Type": "AWS::S3::Bucket",
                        "Properties": {"BucketName": "placeholder-name"},
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    lines = template.read_text(encoding="utf-8").splitlines()
    resources_at = next(
        i
        for i, line in enumerate(lines, start=1)
        if line.strip().startswith('"Resources"')
    )
    declaration = next(
        i
        for i, line in enumerate(lines, start=1)
        if i > resources_at and line.strip().startswith('"MyDataBucket"')
    )
    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == declaration, (region, lines)


def test_a_resources_section_written_on_one_line_places_the_finding_on_that_line(
    cdk_doubles, tmp_path, outdir
):
    """Compact JSON writes the whole Resources object on its key's line, so the section
    body is empty; the whole-file fallback then found the Output's key line (line 4), the
    collision the section bound exists to stop, and a same-line ``ash-ignore`` on the
    Output would have been applied to the resource's finding. The section key line
    itself holds the declaration."""
    template = tmp_path / "compact.json"
    template.write_text(
        "{\n"
        '  "Resources": {"MyDataBucket": {"Type": "AWS::S3::Bucket", '
        '"Properties": {"BucketName": "placeholder-name"}}},\n'
        '  "Outputs": {\n'
        '    "MyDataBucket": {"Value": {"Ref": "MyDataBucket"}}\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == 2, region
    # The id's first character, past its opening quote, as a 1-based SARIF column.
    assert region.startColumn == 18, region


def test_a_flow_style_yaml_resources_section_places_the_finding_on_its_line(
    cdk_doubles, tmp_path, outdir
):
    template = tmp_path / "flow.yaml"
    template.write_text(
        "Resources: {MyDataBucket: {Type: AWS::S3::Bucket, "
        "Properties: {BucketName: placeholder-name}}}\n"
        "Outputs:\n"
        "  MyDataBucket:\n"
        "    Value: !Ref MyDataBucket\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    region = _only_finding(response).locations[0].physicalLocation.root.region
    assert region.startLine == 1, region
    assert region.startColumn == 13, region


def test_unindented_json_with_outputs_first_keeps_the_finding_out_of_outputs(
    cdk_doubles, tmp_path, outdir
):
    """Every key at depth 0, Outputs before Resources: the section body reads as empty
    and the whole-file fallback's "shallowest" key meant "first in the file", the
    Output's. The fallback leaves the other top-level sections' bodies out."""
    template = tmp_path / "flat-outputs-first.json"
    template.write_text(
        "{\n"
        '"Outputs": {\n'
        '"MyDataBucket": {"Value": {"Ref": "MyDataBucket"}}\n'
        "},\n"
        '"Resources": {\n'
        '"MyDataBucket": {\n'
        '"Type": "AWS::S3::Bucket",\n'
        '"Properties": {"BucketName": "placeholder-name"}\n'
        "}\n"
        "}\n"
        "}\n",
        encoding="utf-8",
    )
    cdk_doubles.report_text = _one_violation_report()

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    declaration, start_line, lines = _declaration_line(
        template, "MyDataBucket", response
    )
    assert declaration == 6, lines
    assert start_line == declaration, (start_line, lines)


def test_the_template_is_read_once_for_every_finding_of_it(
    cdk_doubles, tmp_path, outdir, monkeypatch
):
    """The declaration search used to re-read the whole template per finding, under
    the environment lock and inside the worker's scan timeout; one object per template
    now answers every id of it, and a repeated id is answered from its first read."""
    built = []
    real = cdk_nag_wrapper._TemplateLocations

    class Counting(real):
        def __init__(self, template_lines):
            built.append(len(template_lines))
            super().__init__(template_lines)

    monkeypatch.setattr(cdk_nag_wrapper, "_TemplateLocations", Counting)
    template = tmp_path / "many.yaml"
    template.write_text(TEMPLATE_WITH_EARLY_MENTIONS, encoding="utf-8")
    cdk_doubles.report_text = _report(
        _plugin_report(
            violations=[
                _violation(rule_name="AwsSolutions-S1"),
                _violation(rule_name="AwsSolutions-S2"),
                _violation(rule_name="AwsSolutions-S10"),
            ]
        )
    )

    response = _run(template, outdir, nag_packs=["AwsSolutionsChecks"])

    assert len(response.results["AwsSolutions"]) == 3
    assert built == [len(TEMPLATE_WITH_EARLY_MENTIONS.splitlines())], built
    # Every finding of the one resource sits on the one declaration line.
    assert {
        finding.locations[0].physicalLocation.root.region.startLine
        for finding in response.results["AwsSolutions"]
    } == {7}


def test_template_locations_answer_an_id_once_and_agree_with_the_one_shot_search():
    lines = TEMPLATE_WITH_EARLY_MENTIONS.splitlines(keepends=True)
    locations = cdk_nag_wrapper._TemplateLocations(lines)

    first = locations.of("MyDataBucket")

    assert first == (7, 2)
    assert locations.of("MyDataBucket") is first
    assert first == cdk_nag_wrapper._resource_location(lines, "MyDataBucket")
    assert locations.of("NoSuchResource") == (None, None)


UNINDENTED_JSON_WITH_RESOURCE_METADATA = (
    "{\n"
    '"Resources": {\n'
    '"First": {\n'
    '"Type": "AWS::SNS::Topic",\n'
    '"Properties": {"TopicName": {"Ref": "Next"}},\n'
    '"Metadata": {"cdk_nag": {"rules_to_suppress": []}}},\n'
    '"Next": {\n'
    '"Type": "AWS::S3::Bucket",\n'
    '"Properties": {"BucketName": "placeholder-name"}}\n'
    "},\n"
    '"Outputs": {"Out": {"Value": {"Ref": "Next"}}}\n'
    "}\n"
)


def test_a_resource_level_metadata_in_unindented_json_is_not_a_section():
    """``Metadata`` is a legal resource attribute (cdk_nag's suppressions live there) as
    well as a top-level section. In unindented JSON a resource's Metadata sits at indent
    0 like the sections do, and taken for one it excluded the lines after it from the
    whole-file fallback, the next resource's declaration included; that finding then
    went to the first mention of the id, an earlier ``"Ref"``. A section key is one only
    outside the Resources object's braces."""
    lines = UNINDENTED_JSON_WITH_RESOURCE_METADATA.splitlines(keepends=True)
    locations = cdk_nag_wrapper._TemplateLocations(lines)

    assert locations.of("Next") == (7, 1), lines[6]
    assert locations.of("First") == (3, 1), lines[2]


def test_a_resource_level_metadata_in_indented_yaml_is_not_a_section():
    """The indented control: a resource's ``Metadata`` sits deeper than the Resources key
    and is bounded by indent; the top-level Outputs section still is one."""
    lines = (
        "Resources:\n"
        "  First:\n"
        "    Type: AWS::SNS::Topic\n"
        "    Properties:\n"
        "      TopicName: !Ref Next\n"
        "    Metadata:\n"
        "      cdk_nag:\n"
        "        rules_to_suppress: []\n"
        "  Next:\n"
        "    Type: AWS::S3::Bucket\n"
        "Outputs:\n"
        "  Next:\n"
        "    Value: !Ref Next\n"
    ).splitlines(keepends=True)
    locations = cdk_nag_wrapper._TemplateLocations(lines)

    assert locations.of("Next") == (9, 2), lines[8]
    assert locations.of("First") == (2, 2), lines[1]


def test_an_id_that_ends_another_key_is_not_found_inside_it_on_a_one_line_section():
    """``Bucket`` on a one-line section used to match inside ``"MyBucket":``."""
    line = (
        '{"Resources": {"MyBucket": {"Type": "AWS::S3::Bucket"}, '
        '"Bucket": {"Type": "AWS::S3::Bucket"}}}\n'
    )
    locations = cdk_nag_wrapper._TemplateLocations([line])

    assert locations.of("Bucket") == (1, line.index('"Bucket":') + 1)
    assert locations.of("MyBucket") == (1, line.index('"MyBucket":') + 1)


# ---------------------------------------------------------------------------
# A failed pack's recorded error text stays on the failure reason, out of ash.log
# ---------------------------------------------------------------------------


def test_a_failed_packs_recorded_error_is_on_the_failure_reason_not_in_the_log(
    cdk_doubles, template_file, outdir, monkeypatch, caplog
):
    """CDK writes a pack that threw as ``Validation plugin '<name>' failed: <message>``,
    and the message can interpolate values resolved out of the template, which ash.log is
    kept free of (the not-evaluated rows drop their description for the same reason).
    The text stays on the per-template failure reason; the log names the pack only."""
    entry = _plugin_report(
        plugin_name="AwsSolutions", violations=[], conclusion="failure"
    )
    entry["error"] = "Validation plugin 'AwsSolutions' failed: resolved-template-value"
    cdk_doubles.report_text = _report(entry)

    with caplog.at_level("WARNING"):
        response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None
    assert "resolved-template-value" in response.failure
    assert not any(
        "resolved-template-value" in r.getMessage() for r in caplog.records
    ), [r.getMessage() for r in caplog.records]
    assert any(
        "reported 'failure' with no violations and recorded an error" in r.getMessage()
        for r in caplog.records
    ), [r.getMessage() for r in caplog.records]


# ---------------------------------------------------------------------------
# An Output written over several lines in unindented JSON
# ---------------------------------------------------------------------------

UNINDENTED_JSON_WITH_A_MULTI_LINE_OUTPUT = (
    "{\n"
    '"Outputs": {\n'
    '"Other": {\n'
    '"Value": "x"\n'
    "},\n"
    '"MyDataBucket": {"Value": {"Ref": "MyDataBucket"}}\n'
    "},\n"
    '"Resources": {\n'
    '"MyDataBucket": {\n'
    '"Type": "AWS::S3::Bucket"}\n'
    "}\n"
    "}\n"
)


def test_an_output_written_over_several_lines_does_not_end_the_outputs_section():
    """The Outputs section used to be bounded by indent, ending at the first ``}`` at
    its own indent, which in unindented JSON closes the first Output's object, not the
    section. The later Output named like the resource then stayed in the whole-file
    fallback and, sitting first, took the resource's finding, so a same-line
    ``ash-ignore`` on the Output would have applied to it. A JSON section is bounded by
    its braces, as the Resources object is."""
    lines = UNINDENTED_JSON_WITH_A_MULTI_LINE_OUTPUT.splitlines(keepends=True)
    locations = cdk_nag_wrapper._TemplateLocations(lines)

    assert locations.of("MyDataBucket") == (9, 1), lines[8]


def test_a_one_line_outputs_section_is_left_out_of_the_fallback_whole():
    """The one-line control: the section's key line holds its whole body, and no key
    on it declares a resource."""
    lines = (
        "{\n"
        '"Outputs": {"MyDataBucket": {"Value": "x"}},\n'
        '"Resources": {\n'
        '"MyDataBucket": {\n'
        '"Type": "AWS::S3::Bucket"}\n'
        "}\n"
        "}\n"
    ).splitlines(keepends=True)
    locations = cdk_nag_wrapper._TemplateLocations(lines)

    assert locations.of("MyDataBucket") == (4, 1), lines[3]


# ---------------------------------------------------------------------------
# A bare JSII_NODE is resolved through the scan lookup before jsii starts it
# ---------------------------------------------------------------------------


def test_a_bare_jsii_node_is_resolved_to_the_path_the_check_approved(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """jsii hands JSII_NODE to the spawn as given; a bare name is looked up by the
    spawn, which on Windows reads the working directory (the scanned repository)
    before PATH. The dependency check approved the PATH copy, so the wrapper hands
    jsii that copy's absolute path, through the same lookup every tool of the scan
    gets."""
    resolved = _fake_node(tmp_path / "installed" / "bin")
    asked: list = []

    def lookup(command, root):
        asked.append((command, Path(root)))
        return str(resolved), None

    monkeypatch.setattr(cdk_nag_wrapper, "lookup_for_scan", lookup)
    monkeypatch.setenv("JSII_NODE", "nodejs")

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert [command for command, _ in asked] == ["nodejs"]
    assert jsii_node_during_the_call == [str(resolved)]
    assert environ_value("JSII_NODE") == "nodejs", "the operator's value is restored"


def test_a_bare_jsii_node_found_only_in_the_tree_is_refused(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    monkeypatch.setattr(
        cdk_nag_wrapper,
        "lookup_for_scan",
        lambda command, root: (None, f"{command} found only in the scanned tree"),
    )
    monkeypatch.setenv("JSII_NODE", "nodejs")

    with pytest.raises(RuntimeError, match="found only in the scanned tree"):
        _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == [], "cdk-nag started anyway"


def test_a_bare_jsii_node_on_no_path_is_left_as_the_operator_set_it(
    cdk_doubles,
    template_file,
    outdir,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """Neither on PATH nor in the tree: the value stands and jsii's own error names
    what it could not start."""
    monkeypatch.setattr(cdk_nag_wrapper, "lookup_for_scan", lambda c, r: (None, None))
    monkeypatch.setenv("JSII_NODE", "nodejs")

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert jsii_node_during_the_call == ["nodejs"]


def test_a_bare_jsii_node_reached_only_through_the_working_directory_is_refused(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """The lookup answers (None, None) for a name that is neither on PATH nor refused
    in the tree, which leaves a copy in the working directory unruled out: Windows
    starts one from there before it reads PATH, and the scanned repository is usually
    the working directory. The default branch (no JSII_NODE) refuses that copy; the
    bare-name branch ran it. The decision is a function-level one, so the working
    directory search is stood in for and the test needs no Windows."""
    copy = tmp_path / "repo" / "nodejs.exe"
    asked: list = []

    def started(name, cwd=None, env=None):
        asked.append(name)
        return str(copy)

    monkeypatch.setattr(cdk_nag_wrapper, "lookup_for_scan", lambda c, r: (None, None))
    monkeypatch.setattr(cdk_nag_wrapper, "started_from_working_directory", started)
    monkeypatch.setenv("JSII_NODE", "nodejs")

    with pytest.raises(RuntimeError, match="through the working directory") as raised:
        _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert asked == ["nodejs"]
    assert str(copy) in str(raised.value)
    assert jsii_node_during_the_call == [], "cdk-nag started anyway"
    assert environ_value("JSII_NODE") == "nodejs", "the operator's value is restored"


def test_a_bare_jsii_node_with_no_working_directory_copy_is_left_as_set(
    cdk_doubles,
    template_file,
    outdir,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """The control: the working directory search is asked about the bare name and finds
    nothing, so the operator's value stands. Asking is part of the assertion, so a
    stand-in that is never reached cannot pass for it."""
    asked: list = []

    def started(name, cwd=None, env=None):
        asked.append(name)
        return None

    monkeypatch.setattr(cdk_nag_wrapper, "lookup_for_scan", lambda c, r: (None, None))
    monkeypatch.setattr(cdk_nag_wrapper, "started_from_working_directory", started)
    monkeypatch.setenv("JSII_NODE", "nodejs")

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert asked == ["nodejs"]
    assert jsii_node_during_the_call == ["nodejs"]


def test_a_bare_jsii_node_found_on_path_does_not_ask_the_working_directory(
    cdk_doubles,
    template_file,
    outdir,
    tmp_path,
    monkeypatch,
    hermetic_lookup,
    jsii_node_during_the_call,
):
    """The other control: a name PATH resolves is started by its absolute path, so the
    working directory is never a candidate and is not searched."""
    resolved = _fake_node(tmp_path / "installed" / "bin")
    asked: list = []

    def started(name, cwd=None, env=None):
        asked.append(name)
        return str(tmp_path / "repo" / "nodejs.exe")

    monkeypatch.setattr(
        cdk_nag_wrapper, "lookup_for_scan", lambda c, r: (str(resolved), None)
    )
    monkeypatch.setattr(cdk_nag_wrapper, "started_from_working_directory", started)
    monkeypatch.setenv("JSII_NODE", "nodejs")

    _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert asked == []
    assert jsii_node_during_the_call == [str(resolved)]


# ---------------------------------------------------------------------------
# A compliant template under aws-cdk-lib >= 2.258.0 (issue #887)
# ---------------------------------------------------------------------------
# Since aws/aws-cdk#38009 (first released in 2.258.0), ``buildPluginReports``
# skips every plugin that succeeded with zero violations and nothing
# suppressed::
#
#     if (rep.success && rep.violations.length === 0 && !suppressed) continue;
#
# so a template that every requested pack evaluated WITHOUT violations writes
# ``{"pluginReports": []}`` -- byte-identical, in the report, to a synth where
# no pack ran at all. The wrapper records what each pack's ``validate()``
# returned at its own boundary, and that record is what tells the two apart.
# The doubles below opt in to synth driving ``validate()``
# (``recorder.validate_results``), which is what real CDK does during
# synthesis.

EMPTY_PLUGIN_REPORTS = json.dumps(
    {"version": "55.0.0", "title": "Validation Report", "pluginReports": []}
)


def test_a_clean_template_whose_pack_completed_is_evaluated_not_failed(
    cdk_doubles, template_file, outdir
):
    """The issue-887 shape: pack ran clean, CDK omitted its entry, report is empty.

    The pack DID evaluate the template -- its validate() returned success with no
    violations -- so the response must be a clean evaluation (``failure=None`` and
    the compliant ``{pack: []}`` results shape), not "No pack evaluated this
    template" / "requested pack(s) with no entry".
    """
    cdk_doubles.validate_results = {"AwsSolutions": _ValidationReport(success=True)}
    cdk_doubles.report_text = EMPTY_PLUGIN_REPORTS

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response is not None
    assert cdk_doubles.validate_calls == ["AwsSolutions"]
    assert response.failure is None, (
        "the pack's own validate() completed with zero violations, so this is an "
        f"evaluated, compliant template; got failure={response.failure!r}"
    )
    assert response.results == {"AwsSolutions": []}, (
        "a compliant evaluation is the {pack: []} shape, so the scanner counts the "
        f"template as evaluated; got {response.results!r}"
    )


def test_a_clean_pack_beside_a_violating_pack_is_not_reported_missing(
    cdk_doubles, template_file, outdir
):
    """Two requested packs, one violating (entry written), one clean (entry omitted).

    aws-cdk-lib >= 2.258.0 writes the violating pack's entry and skips the clean
    one's, so before the completion record the clean pack read as 'requested
    pack(s) with no entry in the report' and the whole template as not fully
    evaluated. Both packs completed; the violating pack's findings must survive
    beside the clean pack's empty evaluation.
    """
    cdk_doubles.validate_results = {
        "AwsSolutions": _ValidationReport(success=False, violations=[object()]),
        "HIPAA.Security": _ValidationReport(success=True),
    }
    cdk_doubles.report_text = _one_violation_report()

    response = _run(
        template_file,
        outdir,
        nag_packs=["AwsSolutionsChecks", "HIPAASecurityChecks"],
    )

    assert response.failure is None, (
        "both requested packs evaluated the template (one found a violation, the "
        f"other found nothing); got failure={response.failure!r}"
    )
    assert len(response.results["AwsSolutions"]) == 1
    assert response.results["HIPAA.Security"] == []


def test_an_empty_report_with_no_completion_record_is_still_a_failure(
    cdk_doubles, template_file, outdir
):
    """Fail-closed control: no entry AND no record of validate() running = failure.

    This is the pre-2.258.0 meaning of an empty report (no pack ran), and it is
    also what a synth that never reached validation produces. Without the pack's
    own completion evidence, nothing says any rule was evaluated.
    """
    cdk_doubles.report_text = EMPTY_PLUGIN_REPORTS

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None
    assert "contains no plugin reports" in response.failure
    assert response.results == {}


@pytest.mark.parametrize(
    "label, outcome",
    [
        # CDK records a plugin that throws as a failed entry; if the entry is
        # nonetheless absent, the raise must not read as a clean evaluation.
        ("validate raised", RuntimeError("pack blew up")),
        # A non-success return with no entry: the report half of it is the failed
        # arm; the record half must not stand in for an evaluation either.
        ("validate returned failure", None),
    ],
)
def test_a_pack_that_did_not_complete_cleanly_does_not_stand_in(
    cdk_doubles, template_file, outdir, label, outcome
):
    cdk_doubles.validate_results = {
        "AwsSolutions": (
            outcome if outcome is not None else _ValidationReport(success=False)
        )
    }
    cdk_doubles.report_text = EMPTY_PLUGIN_REPORTS

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None, (
        f"{label}: the pack did not complete a clean evaluation, so the empty "
        "report must stay a failure"
    )
    assert response.results == {}


def test_a_recorded_success_whose_violations_the_report_lost_does_not_stand_in(
    cdk_doubles, template_file, outdir
):
    """Success WITH violations and no entry is an inconsistent pair, not a clean scan.

    CDK omits an entry only for a plugin with zero violations, so a recorded
    violation count above zero beside an absent entry means findings were LOST on
    the way to the report. Standing the pack in as ``{pack: []}`` would grade the
    template compliant on rules that found something.
    """
    cdk_doubles.validate_results = {
        "AwsSolutions": _ValidationReport(success=True, violations=[object()])
    }
    cdk_doubles.report_text = EMPTY_PLUGIN_REPORTS

    response = _run(template_file, outdir, nag_packs=["AwsSolutionsChecks"])

    assert response.failure is not None
    assert "No pack evaluated" in response.failure
    assert response.results == {}


def test_an_unreadable_validate_return_is_no_clean_evidence():
    """``_record_validate_outcome`` must not mint evidence off a report it cannot read."""

    class _RaisingReport:
        @property
        def success(self):
            raise RuntimeError("jsii proxy gone")

        violations = []

    class _UnsizedViolations:
        success = True
        violations = 7  # no len()

    class _NonBoolSuccess:
        success = "true"
        violations = []

    for report in (_RaisingReport(), _UnsizedViolations(), _NonBoolSuccess()):
        entry = {"returned": False, "success": None, "violations": None, "raised": None}
        cdk_nag_wrapper._record_validate_outcome(entry, report)
        assert entry["returned"] is True
        assert entry["success"] is None, (
            f"{type(report).__name__}: an unreadable return must leave the pack "
            "unproven, so it cannot stand in as a clean evaluation"
        )

    entry = {"returned": False, "success": None, "violations": None, "raised": None}
    cdk_nag_wrapper._record_validate_outcome(
        entry, _ValidationReport(success=True, violations=None)
    )
    assert entry == {
        "returned": True,
        "success": True,
        "violations": 0,
        "raised": None,
    }, "null violations reads as zero, matching the report file's own null entry"
