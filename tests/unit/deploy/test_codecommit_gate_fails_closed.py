#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Terraform CodeCommit gate must not approve code it did not scan.

Why this file exists
--------------------
Review finding, and until now nothing tested this file at all -- no Python test targeted
``ash_pr_gate.py``, which is why both defects below could sit in a control that can APPROVE a pull
request.

**Exit 0 did not mean "scanned and clean".** ASH exits 0 when no scanner completed, because no
scanner produced a finding to fail on. The gate mapped exit 0 to outcome "pass", and "pass" is the
only outcome that calls ``update_pull_request_approval_state`` with APPROVE. So arming
``ASH_MANAGE_APPROVAL_STATE`` on a Lambda where the scanners cannot run produced auto-approval of
unscanned code. Not hypothetical: Lambda's root filesystem is read-only, ASH's scanners write caches
at scan time, and a measured run on that image reported three scanners MISSING, one ERROR, and grype
PASSED with zero findings. ``--fail-on-incomplete-scanners`` is what makes exit 0 mean what the gate
reads it as meaning.

**A stale approval outlived the code it was granted for.** The gate approved on a clean commit and
then, when a later commit introduced findings, left that approval in place -- declining to withdraw
the very approval it had granted, on code it had just judged unclean. The CDK gate revokes. These
two have to agree, because choosing an infrastructure flavour is not choosing a security posture.

The gate is loaded by path rather than imported: it lives under ``deploy/terraform/modules/`` and is
packaged into a Lambda, so it is not on any import path. Loading it by path is also what lets this
test exist at all, which is the point the review made.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import sys
from types import ModuleType, SimpleNamespace
from typing import Any, Dict, List

import pytest

from tests.unit.deploy.buildspec_extraction import (
    GATE_HANDLER_MARKER,
    heredoc_body,
    joined_buildspec_document,
    sole_command_containing,
    templates_with_joined_buildspec_marker,
)

pytestmark = pytest.mark.unit

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
GATE_PATH = (
    REPO_ROOT
    / "deploy"
    / "terraform"
    / "modules"
    / "codecommit-gate"
    / "files"
    / "ash_pr_gate.py"
)
CDK_SCRIPTS = REPO_ROOT / "deploy" / "cdk" / "lib" / "ash-container-scripts.ts"


def _load_gate() -> ModuleType:
    """Load the gate by path, since it is packaged into a Lambda rather than importable."""
    assert GATE_PATH.is_file(), f"gate not found at {GATE_PATH}"
    spec = importlib.util.spec_from_file_location("_ash_pr_gate_under_test", GATE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def gate() -> ModuleType:
    return _load_gate()


# ---------------------------------------------------------------------------
# 1. Exit 0 has to mean "every requested scanner ran"
# ---------------------------------------------------------------------------


def test_the_scan_argv_forces_incomplete_scanners_to_fail(gate, monkeypatch, tmp_path):
    """Without this flag, a run where nothing ran exits 0 and the gate calls that a pass."""
    captured: List[List[str]] = []

    # `env=` is accepted because `run_scan` now passes the redirected scan
    # environment; see _scan_env and test_codecommit_gate_scan_environment.py. The
    # value is not asserted here -- this test is about argv -- but a stub that
    # refused the keyword would fail on the signature rather than on the property.
    def _fake_run(argv, cwd=None, env=None):
        if list(argv) == ["ash", "scan", "--help"]:
            return SimpleNamespace(returncode=0, stdout=SCAN_HELP, stderr="")
        captured.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(gate, "_run", _fake_run)
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")

    gate.run_scan(tmp_path / "src", "low", True)

    assert captured, "run_scan did not invoke the scanner"
    argv = captured[0]
    assert "--fail-on-incomplete-scanners" in argv, (
        "a gate that can APPROVE must treat ERROR/MISSING scanners as a failure; without "
        f"this flag exit 0 is indistinguishable from a clean scan. argv={argv}"
    )


def _resolve_scan_params(argv: list[str]) -> dict[str, Any]:
    """Resolve an ``ash scan`` argv through the real CLI and return the parameter values.

    Membership in argv is not the property that matters. ``click`` resolves a repeated option
    to its LAST occurrence, so a flag can sit in argv and still resolve to the opposite value --
    which is how the fail-closed flag came to be switchable. Extra args were appended after it,
    and appending the negation resolved ``fail_on_incomplete_scanners`` to ``False`` while
    leaving the affirmative token in argv for an ``in argv`` assertion to find. Building the
    real command and reading ``ctx.params`` is the only way to assert what ASH will do.

    Imported inside the function because this module otherwise loads the gate by path and needs
    nothing from the package; the import exists to get the genuine option definitions rather
    than a restatement of them here that could drift from the CLI.
    """
    import typer.main

    from automated_security_helper.cli.main import app

    assert argv[:2] == ["ash", "scan"], f"unexpected argv prefix: {argv[:2]}"
    scan_command = typer.main.get_command(app).commands["scan"]
    return scan_command.make_context("scan", argv[2:], resilient_parsing=False).params


#: What the gate's probe of ``ash scan --help`` is answered with: an ASH that has
#: the completeness option and ``--no-honor-ignore-files``, as this repository's
#: does. test_codecommit_gate_completeness_probe.py covers the other answers, and
#: section 4 below an ASH that has the first and not the second.
SCAN_HELP = (
    "  --fail-on-incomplete-scanners / --no-fail-on-incomplete-scanners\n"
    "  --honor-ignore-files / --no-honor-ignore-files\n"
)


def _capture_argv(gate, monkeypatch, tmp_path) -> list[list[str]]:
    """Point the gate's subprocess runner at a list, and return that list.

    The help probe is answered and not recorded: it is not a scan.
    """
    captured: list[list[str]] = []

    def _fake_run(argv, cwd=None, env=None):
        if list(argv) == ["ash", "scan", "--help"]:
            return SimpleNamespace(returncode=0, stdout=SCAN_HELP, stderr="")
        captured.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(gate, "_run", _fake_run)
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")
    return captured


def test_the_flag_is_not_switchable_by_configuration(gate, monkeypatch, tmp_path):
    """The fail-closed behaviour must not depend on how the gate was deployed.

    An environment variable that can disable it is a control whose safety varies by deployment,
    and the failure is silent when it is set wrong. ASH_SCAN_EXTRA_ARGS is the one knob that could
    plausibly be used to smuggle in the negation, so both halves of the property are asserted: a
    benign extra arg leaves the flag RESOLVING to True, and the negation is not honored.

    The second half is what this test was missing. It asserted the affirmative token was ``in
    argv``, which the appended negation does not disturb, so it could not fail for the condition
    it is named after.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", "--verbose")

    gate.run_scan(tmp_path / "src", "low", True)

    argv = captured[0]
    assert "--fail-on-incomplete-scanners" in argv

    params = _resolve_scan_params(argv)
    assert params["fail_on_incomplete_scanners"] is True, (
        "the flag is in argv but resolves to "
        f"{params['fail_on_incomplete_scanners']!r}; argv={argv}"
    )

    # Positive control on the instrument above. An assertion that a value resolves True is
    # worthless if the resolver cannot produce False, and this is the exact argv shape the gate
    # used to build: extra args appended after the gate's own flags.
    negated = _resolve_scan_params([*argv, "--no-fail-on-incomplete-scanners"])
    assert negated["fail_on_incomplete_scanners"] is False, (
        "appending the negation did not resolve to False, so this test's resolver cannot "
        "distinguish the switched-off case and the assertion above proves nothing"
    )

    # The negation itself: refused, so there is no argv for it to resolve in.
    captured.clear()
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", "--no-fail-on-incomplete-scanners")
    with pytest.raises(RuntimeError):
        gate.run_scan(tmp_path / "src", "low", True)
    assert not captured, (
        "the negation was carried into the scan; whatever argv ordering says today, the gate's "
        f"verdict is now switchable from the environment. argv={captured}"
    )


def test_a_refusal_names_the_offending_token(gate, monkeypatch, tmp_path):
    """Refusal over silent dropping, and the error has to be actionable.

    An operator whose intent was discarded has no signal to correct it, and the gate keeps
    running in a configuration nobody chose. The refusal reaches the pull request as outcome
    "error", which says the code has not been assessed and revokes any standing approval -- so
    this message is the only place the operator learns which token was rejected.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv(
        "ASH_SCAN_EXTRA_ARGS", "--verbose --no-fail-on-incomplete-scanners"
    )

    with pytest.raises(RuntimeError) as excinfo:
        gate.run_scan(tmp_path / "src", "low", True)

    message = str(excinfo.value)
    assert "--no-fail-on-incomplete-scanners" in message, (
        "the error must name the offending token, or an operator cannot tell which of their "
        f"extra args was rejected: {message}"
    )
    assert "ASH_SCAN_EXTRA_ARGS" in message, (
        f"the error must name the variable: {message}"
    )
    assert not captured, (
        "the scan ran anyway; a refusal that still invokes the scanner leaves the resolved "
        f"flag to argv ordering. argv={captured}"
    )


@pytest.mark.parametrize(
    "extra, why",
    [
        (
            "--no-fail-on-incomplete-scanners",
            "the completeness gate is the whole point",
        ),
        ("--no-fail-on-findings", "would make a pull request with findings pass"),
        (
            "--fail-on-incomplete-scanners",
            "a redundant affirmative today is one edit away from the negation",
        ),
        ("--fail-on-findings", "the same, in the other direction"),
        (
            "--no-honor-ignore-files",
            "the gate passes it; a repeat is one edit away from the other polarity",
        ),
        (
            "--honor-ignore-files",
            "would let the tree's own ignore files choose what is scanned",
        ),
        (
            "--min-severity critical",
            "would raise the floor so medium findings stop failing",
        ),
        (
            "--min-severity=critical",
            "the same override in the other form click accepts",
        ),
        ("--source-dir /elsewhere", "would scan a tree that is not the pull request"),
        (
            "--output-dir /elsewhere",
            "would hide the results file the comment is built from",
        ),
    ],
)
def test_no_gate_owned_option_can_be_set_from_extra_args(
    gate, monkeypatch, tmp_path, extra, why
):
    """Every option the gate sets is refused in extra args, not only the flag that was reported.

    The reported defect named one flag. The mechanism -- extra args resolving last -- applies to
    every option the gate passes, so guarding only the reported one leaves the same hole open
    under a different name.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", extra)

    with pytest.raises(RuntimeError):
        gate.run_scan(tmp_path / "src", "low", True)

    assert not captured, f"{extra} was honored: {why}"


#: Options that take a value and narrow, or redirect, what the gate's verdict is computed
#: from. The gate passes none of them, so the argv ordering below is no defence and the
#: refusal is the only one; and none of them is covered by --fail-on-incomplete-scanners,
#: because a scanner that was never selected is recorded SKIPPED rather than MISSING and
#: SKIPPED is on the completeness allowlist.
#:
#: The value in each pair is one that would do damage, not a placeholder, and
#: ``test_a_reserved_option_would_really_have_narrowed_the_scan`` resolves these same values
#: through the real CLI. Without that, a typo in the frozenset would leave this table green
#: while the hole stayed open: the refusal would fire on a spelling ASH does not accept, and
#: the spelling ASH does accept would sail past. Two kinds of pair have no row in that
#: resolution table: ``--cli-json-input``, because the CLI opens its document while it
#: parses, so each of its controls
#: (``test_a_cli_json_input_document_sets_an_option_the_gate_does_not_pass`` and
#: ``test_a_cli_json_input_document_would_really_have_set_the_selection``) writes a
#: document of its own at a temporary path; and ``--ash-plugin-modules`` and
#: ``--offline-semgrep-rulesets``, whose refusal does not depend on the value. What keeps
#: a typo in those from leaving this table green while the hole stays open is
#: ``test_every_option_ash_scan_declares_is_decided``, which reads every spelling off the
#: real click command.
_NARROWING_OPTIONS_WITH_VALUES = [
    ("--scanners", "bandit", "scans one scanner and reports the other nine as SKIPPED"),
    (
        "--exclude-scanners",
        "semgrep",
        "drops a scanner the completeness gate would otherwise have covered",
    ),
    (
        "--only-scanners",
        "bandit",
        "states the whole selection, so every scanner it does not name is SKIPPED",
    ),
    (
        "--add-scanners",
        "bandit",
        "without default_scanners.only it is the whole selection, as --scanners is",
    ),
    (
        "--mode",
        "precommit",
        "the precommit preset replaces the selection with a fixed list of fast scanners",
    ),
    (
        "--phases",
        "convert",
        "drops the scan phase, so there are no scanner statuses left to be incomplete",
    ),
    (
        "--config",
        "/tmp/none.yaml",  # nosec B108 - a test argument, never opened
        "a config that disables every scanner is --scanners with no names",
    ),
    (
        "--config-overrides",
        "scanners.bandit.enabled=false",
        "reaches the same settings a replacement config would, one key at a time",
    ),
    (
        "--shard-index",
        "0",
        "one shard runs a disjoint subset and nothing here recombines",
    ),
    ("--shard-count", "4", "the same, from the other half of the pair"),
    (
        "--base-ref",
        "HEAD~1",
        "filters findings to one commit's diff before the exit code is computed",
    ),
    (
        "--cli-json-input",
        "/opt/ash/scan.json",
        "a document sets options the command line leaves unset",
    ),
    (
        "--baseline",
        "/opt/ash/base.json",
        "findings already in the saved results stop counting toward the exit code",
    ),
    (
        "--ash-config-from-host",
        "/opt/ash/host.yaml",
        "replaces the file ASH_CONFIG names, which the gate sets to its own config",
    ),
    (
        "--config-file-from-scanned-repository",
        "/opt/ash/ash.yaml",
        "that file of the gate's config chain loses what only an operator may set",
    ),
    (
        "--config-file-from-another-checkout",
        "/opt/ash/ash.yaml",
        "that file is read as a config in another checkout and can no longer grant",
    ),
    (
        "--ash-plugin-modules",
        "some_module",
        "imports a module of plugins and subscribers that can change what is reported",
    ),
    (
        "--offline-semgrep-rulesets",
        "p/none",
        (
            "names semgrep's rule sets for offline mode and is read only on the "
            "container-mode path, so it has no effect of its own in local mode; "
            "reserved with --offline"
        ),
    ),
]

#: The same class, spelled as flags that take no value. ``--full`` and its aliases are ASH's
#: own default, so they change nothing today; they are refused for the reason this file
#: already refuses a redundant ``--fail-on-incomplete-scanners``, which is that accepting the
#: harmless polarity establishes this variable as the place the setting gets chosen, and the
#: next edit to it is the harmful one.
#:
#: ``--allow-stale-content-db`` and its negation set the content-database staleness
#: settings that ``--config-overrides`` also reaches: with the first, a scan against a
#: database older than its declared bound passes instead of failing.
#:
#: The last three leave nothing scanned: ``--help``, ``--version`` and
#: ``--generate-cli-skeleton`` each end ``ash scan`` with exit 0 before any
#: scanner starts, and exit 0 is the outcome this gate reads as a pass.
_NARROWING_FLAGS = [
    ("--python-only", "narrows to Python-only plugins; the rest are recorded SKIPPED"),
    ("--python-based-scanners-only", "an alias of the same option"),
    ("--python-based-plugins-only", "another alias of the same option"),
    ("--full", "the safe polarity, refused so the pair is decided in one place"),
    ("--all-enabled-scanners", "an alias of that polarity"),
    ("--all-enabled-plugins", "another alias of that polarity"),
    ("--use-existing", "answers from a prior results file instead of scanning"),
    ("--no-use-existing", "the other polarity of the same option"),
    ("--changed-files-only", "drops findings outside a git diff from the verdict"),
    (
        "--config-from-scanned-repository",
        "the gate's config loses what only an operator's file may set",
    ),
    # Not narrowings of the selection: whether an over-age content database fails the
    # scan is part of the verdict, so the pair is the gate's to decide, and nothing in
    # the gate's scan should run a program from the pull request.
    ("--allow-stale-content-db", "a stale content database stops failing the scan"),
    ("--no-allow-stale-content-db", "the other polarity of the same option"),
    ("--allow-in-tree-tools", "lets a program in the pull request run in the scan"),
    (
        "--offline",
        (
            "sets ASH_OFFLINE: grep-based scanners swap a registry ruleset for the "
            "baked cache and trivy drops its Terraform checks; the gate decides "
            "offline mode through ash_offline_mode"
        ),
    ),
    (
        "--no-offline",
        "the other polarity, refused so the pair is decided in one place",
    ),
    ("--help", "prints the help and exits 0 before any scanner runs"),
    ("--version", "prints the version and exits 0 before any scanner runs"),
    (
        "--generate-cli-skeleton",
        "prints a --cli-json-input template and exits 0 before any scanner runs",
    ),
]


@pytest.mark.parametrize(
    "option, value, why",
    _NARROWING_OPTIONS_WITH_VALUES,
    ids=[option for option, _, _ in _NARROWING_OPTIONS_WITH_VALUES],
)
@pytest.mark.parametrize("form", ["space", "equals"])
def test_no_reserved_option_with_a_value_can_be_set_from_extra_args(
    gate, monkeypatch, tmp_path, option, value, why, form
):
    """Narrowing the selection switches the gate off by a route the ordering cannot close.

    ``--fail-on-incomplete-scanners`` gates only the scanners that were selected, so every
    option here is a more thorough way to reach the outcome that flag exists to prevent: a
    pull request with critical findings scanned by nothing that would see them, exiting 0,
    commented as a pass, and APPROVEd wherever the deployment arms approval management.

    Both forms are asserted because ``click`` accepts both for an option that takes a value,
    and the guard splits on the first ``=`` in order to see the second one.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    extra = f"{option} {value}" if form == "space" else f"{option}={value}"
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", extra)

    with pytest.raises(RuntimeError) as excinfo:
        gate.run_scan(tmp_path / "src", "low", True)

    assert option in str(excinfo.value), (
        f"the refusal does not name {option}, so an operator cannot tell which of their extra "
        f"args was rejected: {excinfo.value}"
    )
    assert not captured, f"{extra} was honored: {why}"


@pytest.mark.parametrize(
    "flag, why", _NARROWING_FLAGS, ids=[flag for flag, _ in _NARROWING_FLAGS]
)
def test_no_reserved_flag_can_be_set_from_extra_args(
    gate, monkeypatch, tmp_path, flag, why
):
    """The same class of option, in the spellings that take no value.

    Only the bare token is exercised. ``click`` would reject ``--python-only=true`` as a usage
    error, so asserting that the guard refuses that shape would be asserting about a token
    which could never have reached the CLI in the first place.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", flag)

    with pytest.raises(RuntimeError):
        gate.run_scan(tmp_path / "src", "low", True)

    assert not captured, f"{flag} was honored: {why}"


#: Flags that end ``ash scan`` with exit 0 before any scanner starts. Exit 0 is outcome
#: "pass", so each of them would answer the pull request with a pass about a scan that
#: never ran. ``test_a_flag_that_ends_the_run_exits_0_before_any_scanner_starts`` runs
#: each one through the real CLI.
_FLAGS_THAT_END_THE_RUN = [
    ("--help", "prints the help, the answer the gate's own probe asks for"),
    ("--version", "prints the version line and exits before the scan starts"),
    ("--generate-cli-skeleton", "prints the --cli-json-input template and exits"),
]


@pytest.mark.parametrize(
    "flag, why",
    _FLAGS_THAT_END_THE_RUN,
    ids=[flag for flag, _ in _FLAGS_THAT_END_THE_RUN],
)
def test_no_flag_that_ends_the_run_before_a_scan_can_be_set_from_extra_args(
    gate, monkeypatch, tmp_path, flag, why
):
    """A run that ends before a scanner starts exits 0, which the gate reads as a pass.

    ``--fail-on-incomplete-scanners`` does not help: no scan phase runs, so there is no
    scanner status for it to read.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", flag)

    with pytest.raises(RuntimeError):
        gate.run_scan(tmp_path / "src", "low", True)

    assert not captured, f"{flag} was honored: {why}"


@pytest.mark.parametrize(
    "flag, marker",
    [
        ("--help", "Usage"),
        ("--version", "automated-security-helper v"),
        ("--generate-cli-skeleton", '"source_dir"'),
    ],
    ids=["--help", "--version", "--generate-cli-skeleton"],
)
def test_a_flag_that_ends_the_run_exits_0_before_any_scanner_starts(
    monkeypatch, flag, marker
):
    """The positive control behind the refusal above, run through the real CLI.

    ``check_completeness_flag`` refuses to scan unless ``ash scan --help`` exits 0, and
    this asks the same of each flag: exit 0 with its own output, and no scan started.
    ``run_ash_scan`` is replaced so that a flag which failed to end the run would show
    up here as a call rather than start a real scan.
    """
    from typer.testing import CliRunner

    import automated_security_helper.cli.scan as scan_module
    from automated_security_helper.cli.main import app

    started: list = []
    monkeypatch.setattr(
        scan_module, "run_ash_scan", lambda *args, **kwargs: started.append(args)
    )

    result = CliRunner().invoke(app, ["scan", flag])

    assert result.exit_code == 0, (flag, result.exit_code, result.output[-2000:])
    assert marker in result.output, (flag, result.output[-2000:])
    assert started == [], f"{flag} started a scan"


def test_every_eager_option_of_ash_scan_is_reserved():
    """``click`` processes an eager option before every other one, the gate's included.

    The two eager options ``ash scan`` declares end the run: ``--help`` prints the help
    and ``--generate-cli-skeleton`` prints the ``--cli-json-input`` template, each with
    exit 0 and before any scanner starts. They are read from the real command through
    ``Command.get_params``, which is where ``click`` adds ``--help``, so an eager option
    added to ``ash scan`` later fails this until the gate reserves it.
    """
    import typer.main

    from automated_security_helper.cli.main import app

    scan_command = typer.main.get_command(app).commands["scan"]
    ctx = scan_command.make_context("scan", [], resilient_parsing=True)
    eager = {
        spelling
        for param in scan_command.get_params(ctx)
        if param.is_eager
        for spelling in (*param.opts, *param.secondary_opts)
    }
    gate_module = _load_gate()
    reserved = (
        gate_module.GATE_OWNED_SCAN_OPTIONS | gate_module.GATE_OWNED_SHORT_OPTIONS
    )

    assert eager, "ash scan declares no eager option, so this check read nothing"
    assert eager <= reserved, (
        f"these eager options of ash scan are not reserved: {sorted(eager - reserved)}"
    )


def test_a_cli_json_input_document_sets_an_option_the_gate_does_not_pass(tmp_path):
    """The positive control behind refusing ``--cli-json-input``.

    A document's values apply to the options the command line leaves unset (the
    precedence list in ``automated_security_helper/cli/json_input.py``), and the gate
    passes only its own options on the command line. So the document could set the
    scanner selection, which the refusal reads only as tokens and never sees here.
    """
    document = tmp_path / "scan.json"
    document.write_text('{"scanners": ["bandit"]}', encoding="utf-8")

    params = _resolve_scan_params(["ash", "scan", "--cli-json-input", str(document)])

    assert tuple(params["scanners"]) == ("bandit",), params["scanners"]


@pytest.mark.parametrize(
    "extra, offending",
    [
        ("--honor-ignore-files", "--honor-ignore-files"),
        ("--no-honor-ignore-files", "--no-honor-ignore-files"),
        ("--verbose --honor-ignore-files", "--honor-ignore-files"),
        ("--offline", "--offline"),
        ("--no-offline", "--no-offline"),
        ("--output-formats html --offline", "--offline"),
    ],
)
def test_the_operator_owned_scan_settings_are_refused_like_the_other_reserved_options(
    gate, monkeypatch, tmp_path, extra, offending
):
    """--honor-ignore-files and --offline, with their negations, are refused.

    ``ash scan`` turns the first pair into a ``--config-overrides`` entry, which outranks the
    ``--config`` this gate passes, and ``--offline`` sets ``ASH_OFFLINE``, which swaps rulesets
    and drops checks in some scanners. Both were once passed through on reasons that did not
    hold against the code. The refusal is the same as for every other reserved option: a
    RuntimeError naming the token and the variable, and no scan.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", extra)

    with pytest.raises(RuntimeError) as excinfo:
        gate.run_scan(tmp_path / "src", "low", True)

    message = str(excinfo.value)
    assert offending in message and "ASH_SCAN_EXTRA_ARGS" in message, message
    assert not captured, f"{extra} reached the scan: {captured}"


@pytest.mark.parametrize(
    "extra",
    ["-c /tmp/none.yaml", "-c=/tmp/none.yaml", "-c/tmp/none.yaml"],
)
def test_the_short_alias_of_a_reserved_option_is_refused(
    gate, monkeypatch, tmp_path, extra
):
    """``--config`` has a short alias, and an exact match on the long spelling cannot see it.

    ``click`` lets a short option's value be attached with no separator, so
    ``-c/tmp/none.yaml`` resolves ``config`` to ``/tmp/none.yaml`` while splitting that token
    on ``=`` leaves it whole -- an exact-equality entry for ``-c`` would miss it. Measured
    against the real CLI in ``test_a_reserved_option_would_really_have_narrowed_the_scan``,
    which resolves the attached form and asserts what it produces.

    This is the one short alias that matters: no other reserved option has one.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", extra)

    with pytest.raises(RuntimeError):
        gate.run_scan(tmp_path / "src", "low", True)

    assert not captured, (
        f"{extra} reached the scan, setting --config from the environment"
    )


@pytest.mark.parametrize(
    "extra",
    [
        "--min-severity-foo bar",
        "--output-directory /elsewhere",
        "--source-dir-extra /elsewhere",
        "--scanners-list bandit",
        "--config-file /tmp/other.yaml",
        "--modes container",
        "--container-uid 1000",
    ],
)
def test_an_option_that_merely_shares_a_prefix_is_not_refused(
    gate, monkeypatch, tmp_path, extra
):
    """Refusal is by spelling and not by prefix, for the long options.

    A guard that refused anything starting with a reserved spelling would reject
    ``--container-uid`` on account of ``-c``, and a plugin's own option on account of sharing
    a stem with ``--scanners``. The gate would then refuse to scan for a reason the operator
    cannot deduce from the message, which is the same fail-closed behaviour aimed at the wrong
    input.

    ``--container-uid`` is the case that survives even a greedy prefix rule, because it begins
    with two dashes: ``"--container-uid".startswith("-c")`` is False. It is here so that the
    reason the other six are safe is not confused with the reason this one is.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", extra)

    gate.run_scan(tmp_path / "src", "low", True)

    assert captured, f"{extra} was refused, but it sets no option the gate reserves"
    for token in extra.split():
        assert token in captured[0], f"{token} was dropped from argv: {captured[0]}"


def test_every_reserved_spelling_is_one_the_cli_actually_accepts():
    """A reserved spelling ASH does not accept is a hole that reads as a closed one.

    This is the failure mode the refusal tests cannot catch on their own. A typo --
    ``--exclude-scanner`` for ``--exclude-scanners``, or a spelling ASH renames later --
    leaves every one of them green, because the guard refuses the token the test feeds it and
    the test never asks whether that token is the one ASH resolves. The real spellings are
    read off the real click command for that reason, rather than restated here where they
    could drift from it.

    Note what this does NOT check: that the set is non-empty. An empty set is trivially a
    subset, so this test is a guard on the contents of a populated set and not on the set
    being populated. The refusal tests above are what hold that.
    """
    import typer.main

    from automated_security_helper.cli.main import app

    scan_command = typer.main.get_command(app).commands["scan"]
    # get_params, not params: click adds its help option there, and --help is a
    # spelling the gate reserves. Resilient parsing, under which the eager
    # callbacks return without printing or exiting.
    ctx = scan_command.make_context("scan", [], resilient_parsing=True)
    declared = {
        spelling
        for param in scan_command.get_params(ctx)
        for spelling in (*param.opts, *param.secondary_opts)
    }
    gate_module = _load_gate()
    reserved = (
        gate_module.GATE_OWNED_SCAN_OPTIONS | gate_module.GATE_OWNED_SHORT_OPTIONS
    )

    assert reserved <= declared, (
        "these reserved spellings are not options ASH declares, so refusing them protects "
        f"nothing: {sorted(reserved - declared)}"
    )


_CONTAINER_MODE_ONLY = (
    "a container-mode option: ash scan reads it to build or run the container, and "
    "this gate's --mode is reserved, so the gate always scans in local mode where it "
    "has no part in what is scanned or the exit code"
)

_PRESENTATION = (
    "changes how output is written or how much of it, and is not an input to which "
    "findings count or to the exit code"
)

#: Every spelling ``ash scan`` declares that the gate leaves to ASH_SCAN_EXTRA_ARGS, with
#: the reason it cannot change what is scanned or the exit code. A spelling is either
#: here or in ``GATE_OWNED_SCAN_OPTIONS`` / ``GATE_OWNED_SHORT_OPTIONS``, never both and
#: never neither: ``test_every_option_ash_scan_declares_is_decided`` holds that, so an
#: option ASH adds fails CI until it is placed. A reason is a claim about the CLI at the
#: time of writing; read the option's help text in ``cli/scan.py`` before relying on it.
_PASSTHROUGH_OPTIONS = {
    # Output and diagnostics, listed in the gate module as deliberately absent.
    "--format": _PRESENTATION,
    "--formats": _PRESENTATION,
    "--output-format": _PRESENTATION,
    "--output-formats": _PRESENTATION,
    "-f": _PRESENTATION,
    "--progress": _PRESENTATION,
    "--no-progress": _PRESENTATION,
    "-p": _PRESENTATION,
    "-P": _PRESENTATION,
    "--cleanup": "removes the work directory after the scan; the verdict is already computed",
    "--no-cleanup": "keeps the work directory after the scan; the verdict is already computed",
    "--inspect": _PRESENTATION,
    "--no-inspect": _PRESENTATION,
    "--verbose": _PRESENTATION,
    "-v": _PRESENTATION,
    "--debug": _PRESENTATION,
    "-d": _PRESENTATION,
    "--quiet": _PRESENTATION,
    "--no-quiet": _PRESENTATION,
    "--log-level": _PRESENTATION,
    "--color": _PRESENTATION,
    "--no-color": _PRESENTATION,
    "--show-summary": _PRESENTATION,
    "--no-show-summary": _PRESENTATION,
    "--simple": _PRESENTATION,
    "--no-simple": _PRESENTATION,
    "--compact-report": _PRESENTATION,
    "--annotate-duplicates": (
        "adds columns to the CSV and flat-JSON reports; rows, counts, suppressions and "
        "baselines are unchanged"
    ),
    "--fold-duplicates": (
        "shows one row per duplicate cluster in the human-readable reports and adds "
        "deduplicated counts beside the per-scanner counts; findings are not dropped"
    ),
    "--strategy": "runs the selected scanners in parallel or in sequence; the selection is unchanged",
    "--ignore-suppressions": (
        "makes suppressed findings actionable, so it can only report more findings"
    ),
    "--no-ignore-suppressions": "ASH's own default",
    "--sandbox": (
        "runs scanner subprocesses in an OS sandbox, and a scanner whose sandbox cannot "
        "be set up is graded as refused or missing, which the completeness gate covers; "
        "it cannot select fewer scanners"
    ),
    "--express": (
        "chooses between the resident daemon and a cold in-process run of the same "
        "scan, which ASH already picks by itself when its socket exists"
    ),
    "--no-express": "forces the cold in-process run of the same scan",
    "--require-scanner-selection": (
        "hidden; container mode passes it to the scan it starts, and it only refuses "
        "a scan whose settled default_scanners differs from the JSON document it is "
        "given, or a document it cannot read, so it can stop a scan but cannot narrow "
        "one"
    ),
    "--staged": (
        "ash scan refuses it outside --mode precommit (_refuse_staged_outside_precommit_mode), "
        "and --mode is reserved"
    ),
    # Replace the source directory or need workspace mode, and the gate always passes
    # --source-dir.
    "--workspace": "exclusive with --source-dir, which the gate always passes, so ASH refuses it",
    "--workspace-config": "the policy file of a workspace scan, which --workspace is reserved against",
    "--allow-missing-projects": "workspace mode only, and a workspace scan is not reachable",
    "--dry-run": "workspace mode only, and a workspace scan is not reachable",
    "--source-git": "exclusive with --source-dir, which the gate always passes, so ASH refuses it",
    "--git-ref": (
        "applies to --source-git only: without it ash scan refuses it as a usage "
        "error, and with it the --source-git refusal above already ends the run"
    ),
    "--git-depth": (
        "applies to --source-git only: without it ash scan refuses it as a usage "
        "error, and with it the --source-git refusal above already ends the run"
    ),
    "--image": "exclusive with --source-dir, which the gate always passes, so ASH refuses it",
    "--image-archive": "exclusive with --source-dir, which the gate always passes, so ASH refuses it",
    "--image-layout": "exclusive with --source-dir, which the gate always passes, so ASH refuses it",
    # Container-mode options.
    "--build": _CONTAINER_MODE_ONLY,
    "--no-build": _CONTAINER_MODE_ONLY,
    "-b": _CONTAINER_MODE_ONLY,
    "-B": _CONTAINER_MODE_ONLY,
    "--run": _CONTAINER_MODE_ONLY,
    "--no-run": _CONTAINER_MODE_ONLY,
    "-r": _CONTAINER_MODE_ONLY,
    "-R": _CONTAINER_MODE_ONLY,
    "--force": _CONTAINER_MODE_ONLY,
    "--oci": _CONTAINER_MODE_ONLY,
    "--oci-runner": _CONTAINER_MODE_ONLY,
    "--runner": _CONTAINER_MODE_ONLY,
    "-o": _CONTAINER_MODE_ONLY,
    "--build-target": _CONTAINER_MODE_ONLY,
    "--container-uid": _CONTAINER_MODE_ONLY,
    "-u": _CONTAINER_MODE_ONLY,
    "--container-gid": _CONTAINER_MODE_ONLY,
    "-g": _CONTAINER_MODE_ONLY,
    "--ash-revision-to-install": _CONTAINER_MODE_ONLY,
    "--custom-containerfile": _CONTAINER_MODE_ONLY,
    "--custom-build-arg": _CONTAINER_MODE_ONLY,
}


def test_every_option_ash_scan_declares_is_decided():
    """Every spelling ``ash scan`` declares is reserved by the gate or listed here.

    ``GATE_OWNED_SCAN_OPTIONS`` is a literal while the CLI keeps growing. Two earlier
    tests tried to catch a new option by a heuristic, one on a spelling that names
    scanners and one on ``expose_value=False``, and each missed whole classes
    (``--ash-config-from-host``, ``--baseline`` and ``--allow-in-tree-tools`` among
    them). This one has no heuristic: every spelling that
    ``scan_command.get_params(ctx)`` returns, hidden options and the other half of a
    boolean pair included, must be in the gate's reserved set or in
    ``_PASSTHROUGH_OPTIONS`` with the reason it cannot change what is scanned or the
    exit code. An option ASH adds therefore fails this test until someone decides
    which side it belongs on.
    """
    import typer.main

    from automated_security_helper.cli.main import app

    scan_command = typer.main.get_command(app).commands["scan"]
    # Resilient parsing, under which the eager callbacks return without acting.
    ctx = scan_command.make_context("scan", [], resilient_parsing=True)
    declared = {
        spelling
        for param in scan_command.get_params(ctx)
        for spelling in (*param.opts, *param.secondary_opts)
    }

    # Controls on the enumeration itself: a rule that read nothing would pass every
    # check below. It has to find options of each kind this test exists for.
    for spelling in (
        "--scanners",
        "--help",
        "--cli-json-input",
        "--ash-config-from-host",
        "--no-allow-stale-content-db",
        "--baseline",
        "--allow-in-tree-tools",
    ):
        assert spelling in declared, f"the enumeration missed {spelling}"

    gate_module = _load_gate()
    reserved = (
        gate_module.GATE_OWNED_SCAN_OPTIONS | gate_module.GATE_OWNED_SHORT_OPTIONS
    )
    passthrough = set(_PASSTHROUGH_OPTIONS)

    undecided = sorted(declared - reserved - passthrough)
    assert not undecided, (
        "ash scan declares these options and the gate neither reserves them nor "
        f"lists them in _PASSTHROUGH_OPTIONS: {undecided}. Decide each one: add it to "
        "GATE_OWNED_SCAN_OPTIONS if it can change what is scanned or the exit code, "
        "or to _PASSTHROUGH_OPTIONS with the reason it cannot."
    )

    both = sorted(reserved & passthrough)
    assert not both, f"these spellings are both reserved and passed through: {both}"

    stale = sorted(passthrough - declared)
    assert not stale, (
        f"these passthrough entries name no option ash scan declares: {stale}"
    )

    for spelling, reason in _PASSTHROUGH_OPTIONS.items():
        assert reason.strip(), f"{spelling} is passed through with no reason"


@pytest.mark.parametrize(
    "argv_tail, parameter, expected",
    [
        (["--scanners", "bandit"], "scanners", ("bandit",)),
        (["--exclude-scanners", "semgrep"], "exclude_scanners", ("semgrep",)),
        (["--only-scanners", "bandit"], "only_scanners", ("bandit",)),
        (["--only-scanners=bandit"], "only_scanners", ("bandit",)),
        (["--add-scanners", "bandit"], "add_scanners", ("bandit",)),
        (["--add-scanners=bandit"], "add_scanners", ("bandit",)),
        (["--python-only"], "python_based_plugins_only", True),
        (["--changed-files-only"], "changed_files_only", True),
        (["--base-ref", "HEAD~1"], "base_ref", "HEAD~1"),
        (["--shard-index", "0"], "shard_index", 0),
        (["--shard-count", "4"], "shard_count", 4),
        (["--use-existing"], "use_existing", True),
        (["--honor-ignore-files"], "honor_ignore_files", True),
        (["--no-honor-ignore-files"], "honor_ignore_files", False),
        (["--offline"], "offline", True),
        (["--allow-stale-content-db"], "allow_stale_content_db", True),
        (["--no-allow-stale-content-db"], "allow_stale_content_db", False),
        (["--version"], "version", True),
        (["--config", "/tmp/none.yaml"], "config", "/tmp/none.yaml"),  # nosec B108
        (["-c", "/tmp/none.yaml"], "config", "/tmp/none.yaml"),  # nosec B108
        (["-c/tmp/none.yaml"], "config", "/tmp/none.yaml"),  # nosec B108
        (["--baseline", "/opt/ash/base.json"], "baseline", "/opt/ash/base.json"),
        (
            ["--ash-config-from-host", "/opt/ash/host.yaml"],
            "ash_config_from_host",
            "/opt/ash/host.yaml",
        ),
        (["--config-from-scanned-repository"], "config_from_scanned_repository", True),
        (
            ["--config-file-from-scanned-repository", "/opt/ash/ash.yaml"],
            "config_file_from_scanned_repository",
            ("/opt/ash/ash.yaml",),
        ),
        (
            ["--config-file-from-another-checkout", "/opt/ash/ash.yaml"],
            "config_file_from_another_checkout",
            ("/opt/ash/ash.yaml",),
        ),
        (["--allow-in-tree-tools"], "allow_in_tree_tools", True),
    ],
)
def test_a_reserved_option_would_really_have_narrowed_the_scan(
    argv_tail, parameter, expected
):
    """The positive control behind every refusal above.

    A refusal is only worth its cost to an operator if the token it refuses would have changed
    what ASH does. Each case here is resolved through the real CLI, so the assertion is on the
    value ASH would have used rather than on a token being present in a list. A spelling ASH
    does not declare is a usage error, so resolving it raises and the case fails -- which is
    what makes this a control and not a restatement. (While ``ash scan`` set
    ignore_unknown_options, such a spelling left the parameter at its default, and the
    assertion failed instead.)

    The last two cases are why ``-c`` is matched by prefix rather than by equality: ``click``
    resolves ``-c/tmp/none.yaml`` to the same value as ``-c /tmp/none.yaml``, and no amount of
    splitting on ``=`` recovers the ``-c`` from the attached form.
    """
    params = _resolve_scan_params(["ash", "scan", *argv_tail])

    assert params[parameter] == expected, (
        f"{argv_tail} resolves {parameter} to {params[parameter]!r}, not {expected!r}; if this "
        "option does not do what the refusal says it does, the refusal is costing an operator "
        "an extra arg for nothing"
    )


@pytest.mark.parametrize("flag", ["--help", "--generate-cli-skeleton"])
def test_an_eager_reserved_flag_would_have_ended_the_scan_with_exit_0(flag):
    """The positive control for the two eager flags in ``_NARROWING_FLAGS``.

    ``click`` runs an eager option's callback while it parses, so resolving the command
    line is enough to see it end the command: each raises ``Exit(0)`` before the scan
    function is called, and exit 0 is the outcome this gate reads as a pass.
    ``--version`` is not eager; its row in the table above resolves it, and
    ``run_ash_scan_cli_command`` exits 0 on it before starting anything.
    """
    import typer

    # typer vendors click, so the parse raises typer's Exit, not the click package's.
    with pytest.raises(typer.Exit) as excinfo:
        _resolve_scan_params(["ash", "scan", flag])

    assert excinfo.value.exit_code == 0, (
        f"{flag} ended the command with {excinfo.value.exit_code}, not 0"
    )


@pytest.mark.parametrize("form", ["space", "equals"])
def test_a_cli_json_input_document_would_really_have_set_the_selection(tmp_path, form):
    """The positive control for ``--cli-json-input`` in the refusal table.

    Its value has to name a real document, so it is resolved here rather than in the
    table above. A document that sets ``only_scanners`` decides the selection the same
    way ``--only-scanners`` does, which is why the option is reserved: the gate passes
    no selection of its own for the command line to win with.
    """
    document = tmp_path / "selection.json"
    document.write_text('{"only_scanners": ["bandit"]}\n', encoding="utf-8")
    if form == "space":
        tail = ["--cli-json-input", str(document)]
    else:
        tail = [f"--cli-json-input={document}"]

    params = _resolve_scan_params(["ash", "scan", *tail])

    assert tuple(params["only_scanners"]) == ("bandit",), params["only_scanners"]


@pytest.mark.parametrize(
    "flag, policy",
    [("--allow-stale-content-db", "warn"), ("--no-allow-stale-content-db", "fail")],
)
def test_the_staleness_flag_would_really_have_set_the_policy(flag, policy):
    """The positive control for the two staleness flags in ``_NARROWING_FLAGS``.

    ``run_ash_scan_cli_command`` turns the parameter either flag resolves to into
    ``--config-overrides`` entries through ``content_db_staleness_flag_overrides``,
    and these are the entries it adds. With ``--allow-stale-content-db`` the policy
    is "warn", so a database past its bound no longer fails the scan. The negation
    sets "fail" and empties the per-database exceptions, so it overrides whatever
    the config chose.
    """
    from automated_security_helper.utils.content_databases import (
        STALENESS_CONFIG_FIELD,
        STALENESS_OVERRIDES_CONFIG_FIELD,
        content_db_staleness_flag_overrides,
    )

    params = _resolve_scan_params(["ash", "scan", flag])
    overrides = content_db_staleness_flag_overrides(
        allow_stale=params["allow_stale_content_db"]
    )

    assert f"{STALENESS_CONFIG_FIELD}={policy}" in overrides, overrides
    assert f"{STALENESS_OVERRIDES_CONFIG_FIELD}=[]" in overrides, overrides


def test_a_benign_extra_arg_is_still_passed_through(gate, monkeypatch, tmp_path):
    """The guard rejects the options the gate reserves, not extra args in general.

    The extras here were chosen for being unable to narrow the verdict, which
    ``--scanners bandit`` -- what this test used to offer as its example of a benign arg -- is
    not, and neither is ``--offline``, which this test once offered: it changes which rules and
    checks some scanners run, so the gate reserves it. ``--verbose`` and ``--output-formats``
    decide how much is printed and which report files get written, and are read by nothing
    that computes the exit code.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", "--verbose --output-formats html")

    gate.run_scan(tmp_path / "src", "low", True)

    argv = captured[0]
    assert "--verbose" in argv and "--output-formats" in argv and "html" in argv, argv


def test_the_gates_own_options_are_resolved_last(gate, monkeypatch, tmp_path):
    """Ordering is the second line of defence, behind the refusal.

    The refusal knows the spellings ASH accepts today. If a future spelling slips past it,
    last-occurrence-wins still has to land on the gate's value rather than the operator's, so
    every option the gate owns is emitted after the operator's extras.

    Note what this defence does NOT cover, which is why it is the second line and not the
    first: it helps only for options the gate itself passes. An unrecognized spelling of
    ``--scanners`` would resolve to the operator's value whatever the ordering, because the
    gate passes no ``--scanners`` of its own for the ordering to favour.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", "--verbose --output-formats html")

    gate.run_scan(tmp_path / "src", "medium", False)

    argv = captured[0]
    last_extra = max(argv.index("--verbose"), argv.index("html"))
    for owned in (
        "--source-dir",
        "--output-dir",
        "--min-severity",
        "--no-fail-on-findings",
        "--fail-on-incomplete-scanners",
        "--no-honor-ignore-files",
    ):
        assert argv.index(owned) > last_extra, (
            f"{owned} is emitted before the operator's extra args, so a repeat of it in "
            f"ASH_SCAN_EXTRA_ARGS would resolve last and win. argv={argv}"
        )

    # And the values ASH resolves are the gate's, with the operator's tokens interspersed.
    params = _resolve_scan_params(argv)
    assert params["fail_on_incomplete_scanners"] is True
    assert params["fail_on_findings"] is False
    assert params["min_severity"] == "medium"
    assert params["honor_ignore_files"] is False


# ---------------------------------------------------------------------------
# 2. Approval state: APPROVE only on pass, REVOKE otherwise, matching CDK
# ---------------------------------------------------------------------------


class _FakeCodeCommit:
    """Records approval-state calls. Nothing else about the client is exercised."""

    def __init__(self) -> None:
        self.approval_calls: List[Dict[str, Any]] = []
        self.comments: List[Dict[str, Any]] = []

    def post_comment_for_pull_request(self, **kwargs):
        self.comments.append(kwargs)
        return {}

    def update_pull_request_approval_state(self, **kwargs):
        self.approval_calls.append(kwargs)
        return {}


def _drive_handler(gate, monkeypatch, tmp_path, scan_exit: int) -> _FakeCodeCommit:
    """Run the handler end to end with the scan's exit code forced.

    ``boto3.client`` is patched rather than a module attribute, because the handler builds its own
    client inline. Patching an attribute that does not exist with ``raising=False`` looked like it
    worked and let the real factory run -- botocore then found the developer's own
    ``~/.aws/credentials`` and failed on a missing region, which is a unit test one environment
    variable away from calling a live AWS API.
    """
    client = _FakeCodeCommit()
    monkeypatch.setattr(
        gate.boto3,
        "client",
        lambda service, *a, **k: (
            client
            if service == "codecommit"
            else pytest.fail(f"unexpected boto3 client requested: {service}")
        ),
    )
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")
    monkeypatch.setattr(gate, "clone_source", lambda *a, **k: tmp_path / "src")
    monkeypatch.setattr(
        gate, "run_scan", lambda *a, **k: (scan_exit, tmp_path / "out", "log tail")
    )
    monkeypatch.setattr(gate, "read_severity_counts", lambda *a, **k: None)
    monkeypatch.setenv("ASH_MANAGE_APPROVAL_STATE", "true")
    # The handler reads os.environ["AWS_REGION"] directly (ash_pr_gate.py:330) -- a KeyError, not
    # a .get with a default -- because Lambda always sets it. Set explicitly rather than inherited:
    # the first version of this file passed locally only because this developer's shell had
    # AWS_REGION exported, and failed on every CI leg where it is absent -- 18 of them at the
    # time, 25 since ash-unified-ci.yml gained Python 3.14 and dropped its macos-14 exclusions.
    # A test whose verdict depends on what happens to be in the environment is not testing the
    # code, and local green was not evidence of anything.
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    event = {
        "detail": {
            "pullRequestId": "7",
            "repositoryNames": ["repo"],
            "sourceCommit": "a" * 40,
            "destinationCommit": "b" * 40,
            "sourceReference": "refs/heads/feature",
            "revisionId": "rev-1",
        }
    }
    gate.handler(event, object())
    return client


def test_a_refused_extra_arg_reaches_the_pull_request_as_error_and_revokes(
    gate, monkeypatch, tmp_path
):
    """The refusal has to be fail-closed end to end, not only a raise inside run_scan.

    This is the reason refusing beats dropping the token, so it is asserted rather than reasoned
    about: the real ``handler`` runs with the negation set, and the outcome has to be "error",
    which comments that the pull request was not assessed and REVOKEs an approval standing from
    an earlier commit. ``run_scan`` is NOT stubbed here; only the clone and the subprocess are.

    ``pytest.fail`` in the subprocess stub is load-bearing: ``handler`` wraps the scan in a bare
    ``except Exception``, and ``Failed`` derives from ``BaseException``, so a scan that ran
    anyway fails this test rather than being absorbed into the error outcome it is asserting.
    """
    client = _FakeCodeCommit()
    monkeypatch.setattr(
        gate.boto3,
        "client",
        lambda service, *a, **k: (
            client
            if service == "codecommit"
            else pytest.fail(f"unexpected boto3 client requested: {service}")
        ),
    )
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")
    monkeypatch.setattr(gate, "clone_source", lambda *a, **k: tmp_path / "src")
    monkeypatch.setattr(
        gate,
        "_run",
        lambda argv, cwd=None, env=None: pytest.fail(
            f"the scan ran despite a refused extra arg: {argv}"
        ),
    )
    monkeypatch.setenv("ASH_MANAGE_APPROVAL_STATE", "true")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("ASH_SCAN_EXTRA_ARGS", "--no-fail-on-incomplete-scanners")

    result = gate.handler(
        {
            "detail": {
                "pullRequestId": "7",
                "repositoryNames": ["repo"],
                "sourceCommit": "a" * 40,
                "destinationCommit": "b" * 40,
                "sourceReference": "refs/heads/feature",
                "revisionId": "rev-1",
            }
        },
        object(),
    )

    assert result["outcome"] == "error", (
        "a gate that cannot run must not report a verdict; anything but 'error' here means the "
        f"refusal was folded into a real outcome: {result}"
    )
    assert [call["approvalState"] for call in client.approval_calls] == ["REVOKE"], (
        "an approval granted on an earlier commit survives a gate that refused to run: "
        f"{client.approval_calls}"
    )
    assert client.comments, "the refusal left no comment on the pull request"


@pytest.mark.parametrize(
    "scan_exit, expected_state, why",
    [
        (0, "APPROVE", "a clean scan is the one outcome that may approve"),
        (
            2,
            "REVOKE",
            "findings must withdraw an approval granted on earlier, cleaner code",
        ),
        (
            1,
            "REVOKE",
            (
                "exit 1 is the incomplete-scanner failure: nothing was scanned, so nothing "
                "supports an approval"
            ),
        ),
        (
            5,
            "REVOKE",
            (
                "exit 5 is ASH refusing its command line (ASH_EXIT_USAGE_ERROR): "
                "nothing was scanned, so nothing supports an approval"
            ),
        ),
        (70, "REVOKE", "an unrecognised failure is not evidence of cleanliness"),
    ],
)
def test_approval_state_follows_the_outcome(
    gate, monkeypatch, tmp_path, scan_exit, expected_state, why
):
    client = _drive_handler(gate, monkeypatch, tmp_path, scan_exit)

    assert len(client.approval_calls) == 1, (
        f"exit {scan_exit}: expected exactly one approval-state call, got "
        f"{client.approval_calls}"
    )
    assert client.approval_calls[0]["approvalState"] == expected_state, why


def test_a_non_pass_outcome_never_leaves_the_state_untouched(
    gate, monkeypatch, tmp_path
):
    """The specific regression: silence on a non-pass leaves a stale APPROVE standing.

    Asserted separately from the parametrized table because "no call was made" and "the wrong
    call was made" are different failures, and only this one describes the defect that was found.
    """
    client = _drive_handler(gate, monkeypatch, tmp_path, 2)

    assert client.approval_calls, (
        "findings left the approval state untouched; an approval granted on an earlier clean "
        "commit therefore survives on code the gate has just judged unclean"
    )


def test_a_usage_error_says_to_check_the_extra_args(gate, monkeypatch, tmp_path):
    """Exit 5 is ASH refusing the command line, and the gate's own options are fixed.

    ASH releases after 3.7.1 exit 5 for an option or value they do not accept. Every
    option this gate passes is one it owns, so the token that turned a pull request's
    scan into exit 5 is almost always in ASH_SCAN_EXTRA_ARGS, and every pull request
    then reports an error until it is removed. The comment has to say where to look;
    "exited 5" alone sends the operator to the Lambda logs for a deployment setting.
    """
    client = _drive_handler(gate, monkeypatch, tmp_path, 5)

    assert [call["approvalState"] for call in client.approval_calls] == ["REVOKE"]
    body = client.comments[0]["content"]
    assert "usage error" in body, body
    assert "ash_scan_extra_args" in body and "ASH_SCAN_EXTRA_ARGS" in body, body
    assert getattr(gate, "EXIT_USAGE_ERROR", None) == 5


def _deployed_cdk_gate_handlers(tmp_path) -> dict[str, ModuleType]:
    """The CDK gate handler as each committed template deploys it, imported as a module.

    Read from the image build's `cat > ash-src/ash_gate_handler.py <<'ASH_CDK_EOF'`
    heredoc in the synthesized templates, not sliced out of the TypeScript: the
    template is what an adopter deploys, and the IaC drift gate holds it equal to a
    fresh synth. The quoted heredoc writes its body byte for byte, so the module
    imported here is the file the image carries. Importing it only imports boto3; no
    client is created until handler() runs.
    """
    handlers = {}
    for name, template in templates_with_joined_buildspec_marker(
        GATE_HANDLER_MARKER
    ).items():
        document = joined_buildspec_document(template, GATE_HANDLER_MARKER)
        command = sole_command_containing(
            document, "build", "cat > ash-src/ash_gate_handler.py"
        )
        module_path = tmp_path / name / "ash_gate_handler.py"
        module_path.parent.mkdir()
        module_path.write_text(
            heredoc_body(command, delimiter="ASH_CDK_EOF"), encoding="utf-8"
        )
        spec = importlib.util.spec_from_file_location(
            f"_cdk_gate_handler_{name}", module_path
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert callable(getattr(module, "_verdict", None)), f"{name}: no _verdict"
        handlers[name] = module
    return handlers


def test_the_cdk_gate_names_a_usage_error(tmp_path):
    for name, module in _deployed_cdk_gate_handlers(tmp_path).items():
        verdict, explanation = module._verdict(5)
        assert verdict == "errored", name
        assert "usage error" in explanation and "AshVersion" in explanation, (
            name,
            explanation,
        )
        assert getattr(module, "EXIT_USAGE_ERROR", None) == 5, name
        # The unknown-code arm must still catch everything else.
        assert module._verdict(70) == (
            "errored",
            "ASH exited with unexpected code 70.",
        ), name


# ---------------------------------------------------------------------------
# 3. CDK and Terraform must not disagree about what revokes
# ---------------------------------------------------------------------------


def test_cdk_and_terraform_gates_both_revoke_on_a_non_pass():
    """Parity between the two infrastructure flavours.

    A behavioural parity test would need both runtimes -- the CDK gate's handler is a Python
    string inside a TypeScript template literal, executed only inside a Lambda image. What is
    checkable here is that neither file carries the shape this review flagged: an approval path
    that revokes in one flavour and declines to act in the other. Stated as the structural check
    it is, because a text assertion cannot prove behaviour, only that the branch exists.
    """
    assert CDK_SCRIPTS.is_file(), f"CDK scripts not found at {CDK_SCRIPTS}"
    cdk = CDK_SCRIPTS.read_text(encoding="utf-8")
    terraform = GATE_PATH.read_text(encoding="utf-8")

    assert "REVOKE" in cdk, "the CDK gate no longer revokes; parity has moved"
    assert "REVOKE" in terraform, (
        "the Terraform gate has no REVOKE path, so a stale approval survives a failing scan "
        "while the CDK gate withdraws it"
    )
    assert "leaving approval state unchanged" not in terraform, (
        "the leave-untouched branch is back; that is the defect this test exists for"
    )


# ---------------------------------------------------------------------------
# 4. The pull request's own ignore files do not choose what is scanned
# ---------------------------------------------------------------------------


def test_the_scan_argv_turns_the_trees_ignore_files_off(gate, monkeypatch, tmp_path):
    """ASH leaves out what the tree's .gitignore and .ignore match, with two exceptions.

    The pull request under judgment writes those files, so under ASH's default it
    would choose part of what the gate scans. Resolved through the real CLI, as the
    completeness flag is above, because a flag in argv can still resolve otherwise.

    The exceptions: ASH keeps a ``*.template.json`` file unless the file is under a
    directory the root .gitignore excludes, and it still walks such a directory for
    its templates when it is a CDK cloud assembly, such as ``cdk.out``.
    """
    captured = _capture_argv(gate, monkeypatch, tmp_path)

    gate.run_scan(tmp_path / "src", "low", True)

    params = _resolve_scan_params(captured[0])
    assert params["honor_ignore_files"] is False, (
        "the scanned tree's own ignore files decide which of its files ASH scans; "
        f"argv={captured[0]}"
    )


#: A committed file that the pull request's own ignore files list, three ways: a
#: directory the root .gitignore lists, a file the root .ignore lists, and a file a
#: .gitignore in a subdirectory lists, which applies to its own directory.
_LISTED_BY_THE_TREE = [
    pytest.param(
        {".gitignore": "vendor/\n", "vendor/lib.py": "x = 1\n"},
        "vendor/lib.py",
        id="root-gitignore",
    ),
    pytest.param(
        {".ignore": "*.log\n", "debug.log": "x\n"},
        "debug.log",
        id="root-ignore",
    ),
    pytest.param(
        {"app/.gitignore": "local.py\n", "app/local.py": "x = 1\n"},
        "app/local.py",
        id="nested-gitignore",
    ),
]


@pytest.mark.parametrize("tree, listed", _LISTED_BY_THE_TREE)
def test_a_file_the_repositorys_ignore_files_list_is_scanned_and_reported(
    gate, monkeypatch, tmp_path, tree, listed
):
    """A file the pull request commits and lists in its own ignore files is scanned.

    The real ``handler`` runs, with the clone, CodeCommit and ``ash`` replaced. The
    replacement ``ash`` resolves the gate's argv through the real CLI, builds the
    scan set with ASH's own ``scan_set`` from the resolved setting, as ``ash scan``
    does, and writes the results file's ``ignore_file_exclusions`` record from that
    walk. So the file is in the scan set only when the gate's argv turns the tree's
    ignore files off, and the comment reports what ASH recorded.
    """
    from automated_security_helper.utils.get_scan_set import scan_set

    source = tmp_path / "src"
    for name, text in {"app.py": "x = 1\n", **tree}.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    scanned: List[str] = []

    def _fake_run(argv, cwd=None, env=None):
        argv = list(argv)
        if argv == ["ash", "scan", "--help"]:
            return SimpleNamespace(returncode=0, stdout=SCAN_HELP, stderr="")
        params = _resolve_scan_params(argv)
        exclusions: Dict[str, Any] = {}
        found = scan_set(
            source=argv[argv.index("--source-dir") + 1],
            exclusions=exclusions,
            honor_ignore_files=params["honor_ignore_files"],
        )
        for name in found:
            relative = os.path.relpath(os.path.join(source, name), source)
            scanned.append(pathlib.PurePath(relative).as_posix())
        output = pathlib.Path(argv[argv.index("--output-dir") + 1])
        output.mkdir(parents=True, exist_ok=True)
        results = {
            "metadata": {
                "summary_stats": {"critical": 0, "high": 0, "medium": 0},
                "ignore_file_exclusions": exclusions,
            }
        }
        (output / gate.RESULTS_FILENAME).write_text(
            json.dumps(results), encoding="utf-8"
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    client = _FakeCodeCommit()
    monkeypatch.setattr(
        gate.boto3,
        "client",
        lambda service, *a, **k: (
            client
            if service == "codecommit"
            else pytest.fail(f"unexpected boto3 client requested: {service}")
        ),
    )
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")
    monkeypatch.setattr(gate, "clone_source", lambda *a, **k: source)
    monkeypatch.setattr(gate, "_run", _fake_run)
    for name in ("ASH_BASE_CONFIG_SSM_PARAMETER", "ASH_CONFIG", "ASH_SCAN_EXTRA_ARGS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    gate.handler(
        {
            "detail": {
                "pullRequestId": "7",
                "repositoryNames": ["repo"],
                "sourceCommit": "a" * 40,
                "destinationCommit": "b" * 40,
                "sourceReference": "refs/heads/feature",
                "revisionId": "rev-1",
            }
        },
        object(),
    )

    assert listed in scanned, (
        f"{listed} is committed, and the pull request's own ignore files left it out "
        f"of ASH's scan set: {sorted(scanned)}"
    )
    body = client.comments[0]["content"]
    assert "files were not applied" in body, body


def test_the_comment_says_the_repositorys_ignore_files_were_not_applied(gate):
    """With the tree's ignore files off, ASH records that they left nothing out.

    ``excluded_file_count`` then counts only ignore files the caller named, which is
    none for ``ash scan``, and ASH keeps no list of what they would have left out,
    so the comment says what was recorded and names no file.
    """
    body = gate.build_comment(
        "pass",
        None,
        "low",
        0,
        "a" * 40,
        "",
        10000,
        ignore_files={
            "honored": False,
            "excluded_file_count": 0,
            "by_ignore_file": {},
            "output_dir_file_count": 0,
        },
    )

    assert "`.gitignore` and `.ignore` files were not applied" in body, body


def test_the_comment_reports_the_count_when_ignore_files_were_applied(gate):
    """An ASH that applied them anyway shows up as a count of the files left out."""
    body = gate.build_comment(
        "pass",
        None,
        "low",
        0,
        "a" * 40,
        "",
        10000,
        ignore_files={"honored": True, "excluded_file_count": 3},
    )

    assert "files left 3 file(s) out of this scan" in body, body


def test_a_results_file_without_the_ignore_file_record_adds_no_line(gate):
    """Results that ASH releases before the record wrote get no ignore-file line."""
    body = gate.build_comment("pass", None, "low", 0, "a" * 40, "", 10000)

    assert ".gitignore" not in body, body


def test_the_ignore_file_record_is_read_from_the_results_file(gate, tmp_path):
    """The record is returned as ASH wrote it."""
    record = {
        "honored": False,
        "excluded_file_count": 0,
        "by_ignore_file": {},
        "output_dir_file_count": 0,
    }
    (tmp_path / gate.RESULTS_FILENAME).write_text(
        json.dumps({"metadata": {"ignore_file_exclusions": record}}), encoding="utf-8"
    )

    assert gate.read_ignore_file_exclusions(tmp_path) == record


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(None, id="missing"),
        pytest.param("not json", id="not-json"),
        pytest.param("[]", id="list"),
        pytest.param(
            '{"metadata": {"ignore_file_exclusions": {"honored": "false"}}}',
            id="honored-not-bool",
        ),
    ],
)
def test_an_unreadable_ignore_file_record_adds_no_line(gate, tmp_path, content):
    """Display only, as the severity table is: no record, no line, no error."""
    if content is not None:
        (tmp_path / gate.RESULTS_FILENAME).write_text(content, encoding="utf-8")

    assert gate.read_ignore_file_exclusions(tmp_path) is None


def test_the_deployed_cdk_gate_turns_the_trees_ignore_files_off(tmp_path):
    """The CDK gate, as each committed template deploys it, passes the same option.

    Read from the handler module the image build writes, not from the TypeScript,
    for the reason ``_deployed_cdk_gate_handlers`` gives. The two gates have to
    agree on what a pull request may choose about its own scan.
    """
    handlers = _deployed_cdk_gate_handlers(tmp_path)
    assert handlers, "no committed template deploys the CDK gate handler"
    for name, module in handlers.items():
        tree = ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))
        argv_strings: set[str] = set()
        for assign in ast.walk(tree):
            if not isinstance(assign, ast.Assign):
                continue
            if not any(getattr(t, "id", None) == "argv" for t in assign.targets):
                continue
            argv_strings |= {
                node.value
                for node in ast.walk(assign.value)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            }
        assert "--no-honor-ignore-files" in argv_strings, (name, sorted(argv_strings))


#: An ``ash scan`` with the completeness option and without
#: ``--no-honor-ignore-files``, as ASH's commits between the two options have. Those
#: still collect an option they do not know, so the gate's flag would be dropped
#: without an error and the pull request's own ignore files would still choose what
#: is scanned.
SCAN_HELP_WITHOUT_IGNORE_FILES = (
    "  --fail-on-incomplete-scanners / --no-fail-on-incomplete-scanners\n"
)


def _answer_help_without_the_ignore_file_option(gate, monkeypatch) -> None:
    """Answer the help probe without ``--no-honor-ignore-files``; fail on a scan.

    ``pytest.fail`` is load-bearing, as in the refused extra arg test above:
    ``handler`` absorbs an ``Exception`` from the scan, and ``Failed`` is not one.
    The variables that point the scan at another config or extra arguments are
    cleared, so a value inherited from the environment cannot refuse it first.
    """

    def _fake_run(argv, cwd=None, env=None):
        if list(argv) == ["ash", "scan", "--help"]:
            return SimpleNamespace(
                returncode=0, stdout=SCAN_HELP_WITHOUT_IGNORE_FILES, stderr=""
            )
        pytest.fail(f"the scan ran on an ASH without --no-honor-ignore-files: {argv}")

    monkeypatch.setattr(gate, "_run", _fake_run)
    for name in ("ASH_BASE_CONFIG_SSM_PARAMETER", "ASH_CONFIG", "ASH_SCAN_EXTRA_ARGS"):
        monkeypatch.delenv(name, raising=False)


def test_an_ash_without_the_ignore_file_option_is_refused_before_it_scans(
    gate, monkeypatch, tmp_path
):
    """An image that would drop the option is refused, naming it, before any scan."""
    _answer_help_without_the_ignore_file_option(gate, monkeypatch)
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")

    with pytest.raises(RuntimeError, match="--no-honor-ignore-files"):
        gate.run_scan(tmp_path / "src", "low", True)


def test_that_refusal_reaches_the_pull_request_naming_the_option_and_revokes(
    gate, monkeypatch, tmp_path
):
    """The refusal takes the completeness check's path: comment, error, REVOKE."""
    client = _FakeCodeCommit()
    monkeypatch.setattr(
        gate.boto3,
        "client",
        lambda service, *a, **k: (
            client
            if service == "codecommit"
            else pytest.fail(f"unexpected boto3 client requested: {service}")
        ),
    )
    monkeypatch.setattr(gate, "WORK_ROOT", tmp_path / "ash-gate")
    monkeypatch.setattr(gate, "clone_source", lambda *a, **k: tmp_path / "src")
    _answer_help_without_the_ignore_file_option(gate, monkeypatch)
    monkeypatch.setenv("ASH_MANAGE_APPROVAL_STATE", "true")
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    result = gate.handler(
        {
            "detail": {
                "pullRequestId": "7",
                "repositoryNames": ["repo"],
                "sourceCommit": "a" * 40,
                "destinationCommit": "b" * 40,
                "sourceReference": "refs/heads/feature",
                "revisionId": "rev-1",
            }
        },
        object(),
    )

    assert result["outcome"] == "error", result
    assert [call["approvalState"] for call in client.approval_calls] == ["REVOKE"]
    body = client.comments[0]["content"]
    assert "--no-honor-ignore-files" in body, body


def test_control_an_ash_with_both_options_scans(gate, monkeypatch, tmp_path):
    """Control: an ASH whose help lists both options is scanned."""
    assert "--fail-on-incomplete-scanners" in SCAN_HELP
    assert "--no-honor-ignore-files" in SCAN_HELP
    captured = _capture_argv(gate, monkeypatch, tmp_path)

    gate.run_scan(tmp_path / "src", "low", True)

    assert len(captured) == 1, captured
