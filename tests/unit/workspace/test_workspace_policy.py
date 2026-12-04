# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the workspace-level policy file.

These are the acceptance criteria for Phase 3 (criteria 7, 19, 20, 21).

Two biases run through the whole file, and they point in opposite directions on
purpose:

* **The ceiling may only tighten.** ``max_severity_threshold`` names the loosest
  a project may be, so a project that is already stricter is left exactly as it
  was. A test that cannot tell "tightened" from "replaced" is worthless here,
  so every threshold case asserts the untouched direction as well.
* **A pushed-down pattern may only narrow.** A workspace suppression that ASH
  cannot rewrite soundly for a project is refused, and one that cannot match
  inside a project is not passed to it. Over-suppression is the dangerous
  direction because a suppressed finding leaves no trace -- see
  ``utils/workspace_paths.py``.
"""

import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from automated_security_helper.config.ash_workspace_config import (
    AshWorkspaceConfig,
    WorkspacePolicyConfig,
)
from automated_security_helper.core.exceptions import (
    WorkspaceDefinitionError,
    WorkspacePatternError,
)
from automated_security_helper.models.core import (
    AshSuppression,
    IgnorePathWithReason,
)
from automated_security_helper.workspace.policy import (
    WORKSPACE_POLICY_FILE_NAMES,
    ceiling_unreachable_counts,
    load_workspace_policy,
    named_workspace_policy_path,
    policy_for_project,
    resolve_workspace_policy,
)

pytestmark = pytest.mark.unit

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _policy(**fields):
    """A WorkspacePolicyConfig with *fields* set and everything else default."""
    return WorkspacePolicyConfig(**fields)


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _suppression(path, **extra):
    return AshSuppression(path=path, reason="test", **extra)


# ---------------------------------------------------------------------------
# 1. The schema itself
# ---------------------------------------------------------------------------


def test_an_empty_policy_file_is_valid_and_carries_no_policy():
    """A policy file that sets nothing must not invent a threshold.

    Defaulting max_severity_threshold to MEDIUM here would silently tighten
    every project in a workspace whose operator wrote an empty file.
    """
    config = AshWorkspaceConfig()
    assert config.workspace.max_severity_threshold is None
    assert config.workspace.suppressions == []
    assert config.workspace.ignore_paths == []
    assert config.workspace.additional_scanners == []
    assert config.workspace.policy_scanners_gate is False


def test_an_unknown_policy_key_is_refused():
    """extra=forbid, so a typo is an error rather than a silently ignored key."""
    with pytest.raises(ValidationError):
        AshWorkspaceConfig.model_validate(
            {"workspace": {"max_severity_threshhold": "HIGH"}}
        )


@pytest.mark.parametrize(
    "entry,key",
    [
        (
            "suppressions:\n    - path: src/a.py\n      reason: r\n      ruleId: B101",
            "ruleId",
        ),
        (
            (
                "ignore_paths:\n    - path: vendor/\n      reason: r\n"
                "      expiry_date: 2030-01-01"
            ),
            "expiry_date",
        ),
    ],
)
def test_a_policy_entry_with_an_unknown_key_is_a_policy_error(tmp_path, entry, key):
    """A typo in a policy suppression or ignore path refuses the policy file.

    It is a WorkspaceDefinitionError, so ``ash scan workspace`` exits 4 (a workspace
    definition or policy error), not 3 as an unknown key in a project's own
    configuration does; the message names the file and the key.
    """
    policy_file = _write(tmp_path / "ash-workspace.yaml", f"workspace:\n  {entry}\n")
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        load_workspace_policy(policy_file)
    assert f"Unknown key '{key}'" in str(excinfo.value)
    assert policy_file.name in str(excinfo.value)


def test_an_unknown_top_level_key_is_refused():
    with pytest.raises(ValidationError):
        AshWorkspaceConfig.model_validate({"global_settings": {}})


@pytest.mark.parametrize("value", ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
def test_every_ladder_value_is_accepted_as_a_ceiling(value):
    config = AshWorkspaceConfig.model_validate(
        {"workspace": {"max_severity_threshold": value}}
    )
    assert config.workspace.max_severity_threshold == value


@pytest.mark.parametrize("value", ["medium", "SEVERE", "", "NONE"])
def test_an_off_ladder_ceiling_is_refused(value):
    """The ladder is case-sensitive, so 'medium' must not be accepted.

    severity_ladder gates an unrecognised threshold like CRITICAL -- the
    loosest setting -- so accepting 'medium' here would quietly turn a ceiling
    the operator meant as MEDIUM into no ceiling at all.
    """
    with pytest.raises(ValidationError):
        AshWorkspaceConfig.model_validate(
            {"workspace": {"max_severity_threshold": value}}
        )


def test_the_generated_schema_includes_the_workspace_config():
    """The lint job regenerates schemas and fails on a diff, so it must be listed."""
    from automated_security_helper.schemas.generate_schemas import generate_schemas

    schemas = generate_schemas("dict")
    assert "AshWorkspaceConfig" in schemas
    properties = schemas["AshWorkspaceConfig"]["properties"]
    assert "workspace" in properties


# ---------------------------------------------------------------------------
# 2. The ceiling tightens a lax project and leaves a strict one alone
# ---------------------------------------------------------------------------


def test_a_project_looser_than_the_ceiling_is_tightened():
    """CRITICAL is the loosest setting, so a MEDIUM ceiling must pull it in."""
    resolved = policy_for_project(
        _policy(max_severity_threshold="MEDIUM"),
        project_prefix="api",
        project_threshold="CRITICAL",
        project_scanners=(),
    )
    assert resolved.effective_threshold == "MEDIUM"
    assert resolved.threshold_tightened is True


def test_a_project_stricter_than_the_ceiling_is_untouched():
    """LOW is stricter than MEDIUM, so the ceiling must not loosen it to MEDIUM."""
    resolved = policy_for_project(
        _policy(max_severity_threshold="MEDIUM"),
        project_prefix="api",
        project_threshold="LOW",
        project_scanners=(),
    )
    assert resolved.effective_threshold == "LOW"
    assert resolved.threshold_tightened is False


def test_the_strictest_project_setting_survives_the_loosest_ceiling():
    resolved = policy_for_project(
        _policy(max_severity_threshold="CRITICAL"),
        project_prefix="api",
        project_threshold="ALL",
        project_scanners=(),
    )
    assert resolved.effective_threshold == "ALL"
    assert resolved.threshold_tightened is False


def test_no_ceiling_leaves_the_project_threshold_exactly_as_it_was():
    resolved = policy_for_project(
        _policy(),
        project_prefix="api",
        project_threshold="CRITICAL",
        project_scanners=(),
    )
    assert resolved.effective_threshold == "CRITICAL"
    assert resolved.threshold_tightened is False


def test_a_project_with_the_gate_turned_off_is_still_tightened_by_the_ceiling():
    """A falsy project threshold means "nothing fails", which is looser than any
    ceiling. The ceiling has to reach it, or an operator could opt out of
    workspace policy by deleting their own threshold."""
    resolved = policy_for_project(
        _policy(max_severity_threshold="HIGH"),
        project_prefix="api",
        project_threshold=None,
        project_scanners=(),
    )
    assert resolved.effective_threshold == "HIGH"
    assert resolved.threshold_tightened is True


@pytest.mark.parametrize(
    "project,ceiling,expected",
    [
        ("CRITICAL", "HIGH", "HIGH"),
        ("CRITICAL", "MEDIUM", "MEDIUM"),
        ("HIGH", "MEDIUM", "MEDIUM"),
        ("HIGH", "CRITICAL", "HIGH"),
        ("MEDIUM", "MEDIUM", "MEDIUM"),
        ("LOW", "HIGH", "LOW"),
        ("ALL", "LOW", "ALL"),
    ],
)
def test_the_effective_threshold_is_the_stricter_of_the_two(project, ceiling, expected):
    """The RFC's worked table, plus the untouched direction for each row."""
    resolved = policy_for_project(
        _policy(max_severity_threshold=ceiling),
        project_prefix="api",
        project_threshold=project,
        project_scanners=(),
    )
    assert resolved.effective_threshold == expected


def test_the_effective_threshold_is_never_looser_than_the_project_asked_for():
    """Property: over every pair, the ceiling can only tighten or do nothing.

    The strictness order is spelled out here rather than imported from
    severity_ladder ON PURPOSE. Asserting against ``stricter_of`` would compare
    the implementation to itself -- both sides would derive from the same
    function, so an inverted ladder would satisfy the test. This table is an
    independent statement of the order the RFC specifies, so if the two ever
    disagree the test fails rather than agreeing with the bug.
    """
    # Strictest first. Raising a threshold LOOSENS the gate.
    order = ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

    checked = 0
    for project in order:
        for ceiling in order:
            resolved = policy_for_project(
                _policy(max_severity_threshold=ceiling),
                project_prefix="api",
                project_threshold=project,
                project_scanners=(),
            )
            effective = resolved.effective_threshold

            # The result is one of the two inputs, and it is the stricter one --
            # i.e. the earlier one in the order above.
            assert effective in (project, ceiling)
            assert order.index(effective) == min(
                order.index(project), order.index(ceiling)
            ), f"project={project} ceiling={ceiling} gave {effective}"
            # And never looser than the project already was.
            assert order.index(effective) <= order.index(project)
            checked += 1

    assert checked == len(order) ** 2


# ---------------------------------------------------------------------------
# 3. Suppressions and ignore_paths are pushed DOWN into each project
# ---------------------------------------------------------------------------


def test_a_suppression_anchored_at_one_project_reaches_only_that_project():
    """The whole point of the push-down: api's suppression must not silence web."""
    policy = _policy(suppressions=[_suppression("api/src/legacy.py")])

    for_api = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    for_web = policy_for_project(
        policy,
        project_prefix="web",
        project_threshold="MEDIUM",
        project_scanners=(),
    )

    assert [s.path for s in for_api.suppressions] == ["src/legacy.py"]
    assert for_web.suppressions == ()


def test_a_double_star_suppression_reaches_every_project():
    policy = _policy(suppressions=[_suppression("**/generated.py")])

    for prefix in ("api", "web", "services/worker"):
        resolved = policy_for_project(
            policy,
            project_prefix=prefix,
            project_threshold="MEDIUM",
            project_scanners=(),
        )
        assert [s.path for s in resolved.suppressions] == ["**/generated.py"], prefix


@pytest.mark.parametrize("field", ["suppressions", "ignore_paths"])
def test_a_dot_slash_policy_path_is_refused_not_pushed_down_as_everything(field):
    """ "./" names nothing to the matcher. Pushed down as "**", it suppressed or
    ignored every finding in every project and the scan exited 0; it is refused
    with a WorkspaceDefinitionError, so ``ash scan workspace`` exits 4."""
    entry = (
        _suppression("./")
        if field == "suppressions"
        else IgnorePathWithReason(path="./", reason="test")
    )
    policy = _policy(**{field: [entry]})
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        policy_for_project(
            policy,
            project_prefix="api",
            project_threshold="MEDIUM",
            project_scanners=(),
        )
    assert "'./'" in str(excinfo.value)


@pytest.mark.parametrize("pattern, pushed", [("***", ()), ("****", ())])
def test_a_run_of_three_stars_is_pushed_down_as_one_star(tmp_path, pattern, pushed):
    """``***`` reads as one ``*`` per component, so at workspace level it covers no
    project file and no project gets it; pushed down as ``**`` it suppressed every
    finding in every project. ``***/x.py`` is refused instead (its own test below):
    its only remainder is glob-free, which the bare-directory rule (issue #894)
    reads wider than the workspace pattern."""
    policy_file = _write(
        tmp_path / "ash-workspace.yaml",
        f"workspace:\n  suppressions:\n    - path: '{pattern}'\n      reason: r\n",
    )
    policy = load_workspace_policy(policy_file).workspace
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert tuple(entry.path for entry in resolved.suppressions) == pushed


def test_a_suppression_naming_the_project_directory_covers_the_project():
    """ "api" names the directory and the files below it (the bare-directory
    rule, issue #894), so the suppression covers every file of project api and
    comes down as "**". The operator asked for exactly that subtree."""
    policy = _policy(suppressions=[_suppression("api")])
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert tuple(entry.path for entry in resolved.suppressions) == ("**",)


def test_each_entry_is_pushed_down_as_its_own_kind():
    """ "api/" reads as the directory's files for an ignore path, and since the
    bare-directory rule (issue #894) a glob-free suppression path reads the same
    way, so for project api both kinds cover the whole project and both come
    down as "**"."""
    policy = _policy(
        suppressions=[_suppression("api/")],
        ignore_paths=[IgnorePathWithReason(path="api/", reason="test")],
    )
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert tuple(entry.path for entry in resolved.suppressions) == ("**",)
    assert [entry.path for entry in resolved.ignore_paths] == ["**"]


def test_an_unrewritable_suppression_is_refused_and_names_the_pattern():
    """A pattern with no sound single-pattern rewrite must not be dropped quietly.

    Dropping it would leave the operator's stated policy unapplied with nothing
    in the output to say so; ``*/sub/*.py`` is the two-glob-semantics case from
    workspace_paths.
    """
    policy = _policy(suppressions=[_suppression("*/sub/*.py")])
    with pytest.raises((WorkspaceDefinitionError, WorkspacePatternError)) as excinfo:
        policy_for_project(
            policy,
            project_prefix="api",
            project_threshold="MEDIUM",
            project_scanners=(),
        )
    assert "*/sub/*.py" in str(excinfo.value)


def test_a_glob_whose_only_remainder_is_glob_free_is_refused():
    """``***/x.py`` covers exactly ``api/x.py`` of project api, but its only
    remainder, ``x.py``, is glob-free, and under the bare-directory rule
    (issue #894) a glob-free project pattern also covers the subtree below
    ``x.py``, which the workspace pattern never matched. There is no
    project-side spelling of "this exact path only", so it is refused."""
    policy = _policy(suppressions=[_suppression("***/x.py")])
    with pytest.raises((WorkspaceDefinitionError, WorkspacePatternError)) as excinfo:
        policy_for_project(
            policy,
            project_prefix="api",
            project_threshold="MEDIUM",
            project_scanners=(),
        )
    assert "bare-directory" in str(excinfo.value)


def test_ignore_paths_are_pushed_down_the_same_way_as_suppressions():
    policy = _policy(
        ignore_paths=[
            IgnorePathWithReason(path="api/vendor/**", reason="third party"),
            IgnorePathWithReason(path="web/dist/**", reason="build output"),
        ]
    )
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert [p.path for p in resolved.ignore_paths] == ["vendor/**"]


def test_everything_except_the_path_survives_the_push_down_unchanged():
    """Rewriting the path must not drop the rule_id, reason, lines or expiry.

    A suppression that loses its rule_id widens from "this rule here" to
    "every rule here".
    """
    policy = _policy(
        suppressions=[
            AshSuppression(
                path="api/src/x.py",
                reason="tracked in TICKET-1",
                rule_id="B101",
                line_start=10,
                line_end=20,
                expiration="2099-01-01",
            )
        ]
    )
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )

    (pushed,) = resolved.suppressions
    assert pushed.path == "src/x.py"
    assert pushed.reason == "tracked in TICKET-1"
    assert pushed.rule_id == "B101"
    assert pushed.line_start == 10
    assert pushed.line_end == 20
    assert pushed.expiration == "2099-01-01"


def test_the_pushed_down_suppression_is_a_copy_not_the_policy_object():
    """Each project gets its own object, or rewriting one would rewrite all.

    The policy is shared across projects, so mutating in place would leave the
    second project's push-down operating on the first project's coordinates.
    """
    original = _suppression("api/src/x.py")
    policy = _policy(suppressions=[original])
    resolved = policy_for_project(
        policy,
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert resolved.suppressions[0] is not original
    assert original.path == "api/src/x.py"


# ---------------------------------------------------------------------------
# 4. additional_scanners are additive, and policy-origin ones do not gate
# ---------------------------------------------------------------------------


def test_a_scanner_the_project_already_declares_is_not_policy_origin():
    """It runs under the project's own config, so it is the project's finding."""
    resolved = policy_for_project(
        _policy(additional_scanners=["bandit"]),
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=("bandit", "checkov"),
    )
    assert resolved.policy_scanners == ()


def test_a_scanner_only_the_policy_names_is_policy_origin():
    resolved = policy_for_project(
        _policy(additional_scanners=["semgrep"]),
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=("bandit",),
    )
    assert resolved.policy_scanners == ("semgrep",)


def test_policy_origin_scanners_do_not_gate_by_default():
    resolved = policy_for_project(
        _policy(additional_scanners=["semgrep"]),
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert resolved.policy_scanners == ("semgrep",)
    assert resolved.policy_scanners_gate is False


def test_policy_origin_scanners_gate_when_the_operator_opts_in():
    resolved = policy_for_project(
        _policy(additional_scanners=["semgrep"], policy_scanners_gate=True),
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=(),
    )
    assert resolved.policy_scanners_gate is True


def test_the_scanner_comparison_ignores_case_and_separator_style():
    """--scanners accepts the alias form, so cdk-nag and cdk_nag are one scanner.

    Treating them as different would run a second copy under default config and
    report its findings as policy-origin duplicates of the project's own.
    """
    resolved = policy_for_project(
        _policy(additional_scanners=["cdk-nag"]),
        project_prefix="api",
        project_threshold="MEDIUM",
        project_scanners=("cdk_nag",),
    )
    assert resolved.policy_scanners == ()


# ---------------------------------------------------------------------------
# 5. Finding the policy file, and refusing to read a project's config as one
# ---------------------------------------------------------------------------


def test_the_policy_file_names_are_disjoint_from_the_project_config_names():
    """Structural guarantee that discovery can never pick up a project config."""
    from automated_security_helper.core.constants import ASH_CONFIG_FILE_NAMES

    assert not set(WORKSPACE_POLICY_FILE_NAMES) & set(ASH_CONFIG_FILE_NAMES)


def test_a_policy_file_beside_the_workspace_file_is_discovered(tmp_path):
    _write(
        tmp_path / ".ash" / "ash-workspace.yaml",
        "workspace:\n  max_severity_threshold: HIGH\n",
    )
    config, source = resolve_workspace_policy(tmp_path)
    assert config.workspace.max_severity_threshold == "HIGH"
    assert source == (tmp_path / ".ash" / "ash-workspace.yaml").resolve()


def test_no_policy_file_at_all_is_not_an_error(tmp_path):
    """Workspace policy is opt-in; Phase 2b behaviour must survive its absence."""
    config, source = resolve_workspace_policy(tmp_path)
    assert config is None
    assert source is None


def test_an_explicit_policy_file_is_used(tmp_path):
    explicit = _write(
        tmp_path / "custom-policy.yaml",
        "workspace:\n  max_severity_threshold: LOW\n",
    )
    config, source = resolve_workspace_policy(tmp_path, explicit=explicit)
    assert config.workspace.max_severity_threshold == "LOW"
    assert source == explicit.resolve()


def test_a_workspace_root_that_is_also_a_project_keeps_both_files_separate(tmp_path):
    """The collision case from the RFC, stated as behaviour.

    .ash.yaml at the workspace root belongs to the root project. Reading it
    as workspace policy would apply one project's threshold to its siblings.
    """
    _write(
        tmp_path / ".ash.yaml",
        "global_settings:\n  severity_threshold: CRITICAL\n",
    )
    _write(
        tmp_path / ".ash" / "ash-workspace.yaml",
        "workspace:\n  max_severity_threshold: MEDIUM\n",
    )

    config, source = resolve_workspace_policy(tmp_path)
    assert source.name == "ash-workspace.yaml"
    assert config.workspace.max_severity_threshold == "MEDIUM"


def test_pointing_the_policy_at_a_project_config_is_refused_naming_the_file(tmp_path):
    project_config = _write(
        tmp_path / ".ash.yaml",
        "global_settings:\n  severity_threshold: HIGH\n",
    )
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(tmp_path, explicit=project_config)

    message = str(excinfo.value)
    assert "ash.yaml" in message
    assert "ash-workspace" in message


def test_pointing_the_policy_at_a_named_project_config_is_refused(tmp_path):
    """Caught by identity against the project's own config path, not by name.

    An operator may name their policy file anything; what makes this a
    collision is that the file IS a project's config, so a symlink alias to one
    has to be caught too.
    """
    project = tmp_path / "api"
    project_config = _write(project / ".ash.yaml", "global_settings: {}\n")
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(
            tmp_path,
            explicit=project_config,
            project_config_paths=(project_config,),
        )
    assert "api" in str(excinfo.value)


def test_two_candidate_policy_files_are_refused_rather_than_ranked(tmp_path):
    """Sort order or mtime would silently pick a different file over time."""
    _write(tmp_path / ".ash" / "ash-workspace.yaml", "workspace: {}\n")
    _write(tmp_path / ".ash" / "ash-workspace.yml", "workspace: {}\n")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(tmp_path)

    message = str(excinfo.value)
    assert "ash-workspace.yaml" in message
    assert "ash-workspace.yml" in message


def test_a_malformed_policy_file_is_refused(tmp_path):
    _write(tmp_path / ".ash" / "ash-workspace.yaml", "workspace: [this is not a map\n")
    with pytest.raises(WorkspaceDefinitionError):
        resolve_workspace_policy(tmp_path)


def test_an_explicit_policy_file_that_does_not_exist_is_refused(tmp_path):
    """Silently ignoring it would run with no policy while the operator believes
    a ceiling is in force."""
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(tmp_path, explicit=tmp_path / "absent.yaml")
    assert "absent.yaml" in str(excinfo.value)


def test_a_policy_file_with_an_unknown_key_is_refused_naming_the_file(tmp_path):
    path = _write(
        tmp_path / ".ash" / "ash-workspace.yaml",
        "workspace:\n  max_severity_threshhold: HIGH\n",
    )
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(tmp_path)
    assert path.name in str(excinfo.value)


def test_an_unsubstituted_env_placeholder_refuses_rather_than_disabling_the_gate(
    tmp_path,
):
    """The policy loader does no ${VAR} substitution, and that must fail CLOSED.

    AshConfig.from_file resolves ${VAR} in its YAML; this loader deliberately
    does not, because a ceiling an environment variable can loosen is not a
    ceiling. The danger is the failure MODE, not the missing feature: if
    '${THRESH}' were accepted and then read as an unrecognised threshold, the
    ladder would gate it like CRITICAL -- the loosest setting -- and the operator
    would have no ceiling while believing they had one. It must refuse instead.
    """
    _write(
        tmp_path / ".ash" / "ash-workspace.yaml",
        "workspace:\n  max_severity_threshold: ${ASH_THRESHOLD}\n",
    )

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        resolve_workspace_policy(tmp_path)

    message = str(excinfo.value)
    assert "ash-workspace.yaml" in message
    # The message has to show the value that was rejected, or an operator with a
    # templated CI config cannot tell substitution never happened.
    assert "ASH_THRESHOLD" in message


def test_an_env_placeholder_is_not_silently_substituted_from_the_environment(
    tmp_path, monkeypatch
):
    """Companion to the above: even with the variable SET, it must not expand.

    Without this, the previous test would pass for the wrong reason on a machine
    where the variable happens to be unset, and the loader could quietly gain
    substitution later without any test noticing.
    """
    monkeypatch.setenv("ASH_THRESHOLD", "CRITICAL")
    _write(
        tmp_path / ".ash" / "ash-workspace.yaml",
        "workspace:\n  max_severity_threshold: ${ASH_THRESHOLD}\n",
    )

    with pytest.raises(WorkspaceDefinitionError):
        resolve_workspace_policy(tmp_path)


# ---------------------------------------------------------------------------
# 6. The ceiling's reach, disclosed from the findings actually present
# ---------------------------------------------------------------------------


def _finding(level="error", issue_severity=None, scanner="checkov"):
    result = {"ruleId": "R1", "level": level, "properties": {}}
    if scanner is not None:
        result["properties"]["scanner_name"] = scanner
    if issue_severity is not None:
        result["properties"]["issue_severity"] = issue_severity
    return result


def test_a_level_only_error_finding_is_reported_as_beyond_the_ceilings_reach():
    """The measured limitation, disclosed per scanner from the findings.

    An `error` with no issue_severity is treated as CRITICAL by both threshold
    gates, so it is actionable at every threshold and tightening CRITICAL to
    MEDIUM changes nothing for it.
    """
    counts = ceiling_unreachable_counts(
        [_finding(level="error", scanner="checkov")],
        declared_threshold="CRITICAL",
        effective_threshold="MEDIUM",
    )
    assert counts == {"checkov": 1}


def test_a_severity_carrying_finding_is_not_reported():
    """The ceiling reaches it, so there is nothing to disclose.

    bandit's MEDIUM finding is not actionable at CRITICAL and is actionable at
    MEDIUM, so the tightening did exactly what it says.
    """
    counts = ceiling_unreachable_counts(
        [_finding(level="warning", issue_severity="MEDIUM", scanner="bandit")],
        declared_threshold="CRITICAL",
        effective_threshold="MEDIUM",
    )
    assert counts == {}


def test_a_genuinely_critical_finding_is_not_reported_as_unreachable():
    """It is actionable at both thresholds, but that is correct, not a limitation.

    Reporting it would tell the operator the ceiling failed on a finding the
    ceiling was never meant to change. The discriminator is the ABSENCE of
    issue_severity, not sameness of verdict alone.
    """
    counts = ceiling_unreachable_counts(
        [_finding(level="error", issue_severity="CRITICAL", scanner="bandit")],
        declared_threshold="CRITICAL",
        effective_threshold="MEDIUM",
    )
    assert counts == {}


def test_nothing_is_reported_when_the_ceiling_did_not_tighten():
    """Load-bearing only: no tightening means there is no claim to qualify."""
    counts = ceiling_unreachable_counts(
        [_finding(level="error", scanner="checkov")],
        declared_threshold="MEDIUM",
        effective_threshold="MEDIUM",
    )
    assert counts == {}


def test_a_suppressed_finding_is_not_reported():
    """It is not actionable at any threshold, so the ceiling is irrelevant to it."""
    suppressed = _finding(level="error", scanner="checkov")
    suppressed["suppressions"] = [{"kind": "external"}]
    counts = ceiling_unreachable_counts(
        [suppressed],
        declared_threshold="CRITICAL",
        effective_threshold="MEDIUM",
    )
    assert counts == {}


def test_counts_are_split_per_scanner_and_unattributed_findings_are_named():
    counts = ceiling_unreachable_counts(
        [
            _finding(scanner="checkov"),
            _finding(scanner="checkov"),
            _finding(scanner="cfn-nag"),
            _finding(scanner=None),
        ],
        declared_threshold="CRITICAL",
        effective_threshold="MEDIUM",
    )
    assert counts == {"checkov": 2, "cfn-nag": 1, "unattributed": 1}


def test_a_note_level_finding_the_ceiling_does_reach_is_not_reported():
    """Not every level-only finding is beyond reach; only those whose verdict is
    unchanged. A `note` is not actionable at CRITICAL and is actionable at LOW,
    so tightening CRITICAL to LOW does affect it."""
    counts = ceiling_unreachable_counts(
        [_finding(level="note", scanner="checkov")],
        declared_threshold="CRITICAL",
        effective_threshold="LOW",
    )
    assert counts == {}


def test_a_pass_result_with_a_null_level_is_not_counted_as_unreachable():
    """A result that states no finding is not one the ceiling could fail to reach.

    A `pass` result with an explicit null level and no issue_severity states no
    finding, and every count of the project's findings leaves it out. Grading its
    absent level reads it as MEDIUM, which fails both MEDIUM and LOW, so without
    the skip it was disclosed as beyond the reach of a MEDIUM-to-LOW tightening.
    """
    result = _finding(level=None, scanner="checkov")
    result["kind"] = "pass"
    counts = ceiling_unreachable_counts(
        [result],
        declared_threshold="MEDIUM",
        effective_threshold="LOW",
    )
    assert counts == {}


def test_a_level_only_warning_finding_is_still_counted_as_unreachable():
    """The control: a finding judged from its level keeps its disclosure.

    A `warning` with no issue_severity defaults to kind `fail` and grades MEDIUM,
    so a MEDIUM-to-LOW tightening changes nothing for it: actionable at both
    thresholds, it is disclosed as beyond the tightening's reach.
    """
    counts = ceiling_unreachable_counts(
        [_finding(level="warning", scanner="checkov")],
        declared_threshold="MEDIUM",
        effective_threshold="LOW",
    )
    assert counts == {"checkov": 1}


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_a_no_finding_kind_at_level_none_is_not_counted_as_unreachable(kind):
    """A level `none` result of these kinds stays uncounted, before and after.

    `none` is read as INFO, which fails neither MEDIUM nor LOW, so such a result
    was already skipped as below both thresholds; the no-finding skip keeps that
    answer on a cheaper path.
    """
    result = _finding(level="none", scanner="checkov")
    result["kind"] = kind
    counts = ceiling_unreachable_counts(
        [result],
        declared_threshold="MEDIUM",
        effective_threshold="LOW",
    )
    assert counts == {}


def test_a_json_policy_file_is_read(tmp_path):
    _write(
        tmp_path / ".ash" / "ash-workspace.json",
        json.dumps({"workspace": {"max_severity_threshold": "HIGH"}}),
    )
    config, _ = resolve_workspace_policy(tmp_path)
    assert config.workspace.max_severity_threshold == "HIGH"


# ---------------------------------------------------------------------------
# 7. The policy's name keeps the spelling it was given
# ---------------------------------------------------------------------------


def _tree_with_a_link_out(tmp_path):
    """A workspace tree whose ``link`` directory points outside it.

    ``tree/link`` is a link to ``outside/deep``. Lexically ``tree/link/..`` is
    ``tree``, so ``tree/link/../ash-workspace.yaml`` collapses to a file inside
    the tree; the kernel walks the link and reaches ``outside/ash-workspace.yaml``.
    """
    tree = tmp_path / "tree"
    tree.mkdir()
    (tmp_path / "outside" / "deep").mkdir(parents=True)
    _write(tmp_path / "outside" / "ash-workspace.yaml", "workspace: {}\n")
    _write(tree / "ash-workspace.yaml", "workspace: {}\n")
    link = tree / "link"
    link.symlink_to(tmp_path / "outside" / "deep", target_is_directory=True)
    return tree, link


def test_a_policy_named_through_a_link_and_dotdot_keeps_that_spelling(tmp_path):
    """The link gate judges the name, so a ``..`` after a link must not be collapsed.

    Collapsed lexically, the name reads as the in-tree file and the link the
    kernel follows is gone from what the gate sees.
    """
    tree, link = _tree_with_a_link_out(tmp_path)
    given = tmp_path / "tree" / "link" / ".." / "ash-workspace.yaml"
    assert ".." in given.parts

    named = named_workspace_policy_path(tree, explicit=given)

    assert named == given
    assert ".." in named.parts
    assert named != tree / "ash-workspace.yaml"


def test_a_relative_policy_name_keeps_its_link_and_dotdot_segments(
    tmp_path, monkeypatch
):
    """A relative name is only prefixed with the working directory."""
    tree, link = _tree_with_a_link_out(tmp_path)
    monkeypatch.chdir(tree)

    named = named_workspace_policy_path(tree, explicit="link/../ash-workspace.yaml")

    assert named == Path(os.getcwd()) / "link" / ".." / "ash-workspace.yaml"
    assert named.parts[-3:] == ("link", "..", "ash-workspace.yaml")


def test_a_plainly_named_policy_keeps_its_absolute_path(tmp_path):
    """Control: no link and no ``..`` gives the same answer as before."""
    policy = _write(tmp_path / "plain" / "policy.yaml", "workspace: {}\n")

    assert named_workspace_policy_path(tmp_path, explicit=policy) == policy


def test_a_discovered_policy_is_named_as_found_under_the_root(tmp_path):
    """Control: discovery returns the candidate path under the root, unchanged."""
    found = _write(tmp_path / ".ash" / "ash-workspace.yaml", "workspace: {}\n")

    assert named_workspace_policy_path(tmp_path) == found
