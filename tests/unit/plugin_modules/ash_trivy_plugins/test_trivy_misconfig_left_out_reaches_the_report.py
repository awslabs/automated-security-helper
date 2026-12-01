# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A trivy scan that left its misconfiguration scanner out says so in each report.

trivy and trivy-repo share one method that takes trivy's Terraform checks out of a
command (``TrivyScannerBase._without_terraform_checks``). When it has to take the whole
misconfiguration scanner out, because trivy's list of its checks cannot be read or the
operator chose only the Terraform ones, the scan goes on without the IaC checks, and
what it left out has to reach the report of every target, from either scanner:

* the method returns the arguments and what it left out together, so a caller that
  forgets the second half breaks where it is written instead of reporting nothing;
* both scanners write the notification through the one helper
  (``attach_misconfig_not_run``), which the builtin trivy scanner never did;
* the notification is an error, so the completeness gate acts on it: a scan that ran
  none of its IaC checks is not a complete one;
* its text goes through the scan's redaction, and names no path when nothing can be
  redacted, as the rest of the invocation does;
* the places that say what still checks Terraform say it the same way.
"""

import json
import re
from pathlib import Path
from typing import List
from unittest.mock import patch

import pytest

from automated_security_helper.base import scanner_plugin
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.interactions.run_ash_scan import (
    ScanOptions,
    _compute_exit_code,
    unevaluated_rules,
)
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _trivy_scanner_base as trivy_base,
    trivy_scanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
    TrivyScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins import (
    trivy_repo_scanner,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.utils.config_trust import record_provenance
from tests.utils.trivy_help import DEFAULT_MISCONFIG_SCANNERS, WITHOUT_TERRAFORM

pytestmark = pytest.mark.unit

REPOSITORY = Path(__file__).resolve().parents[4]

#: Where these tests say trivy is installed.
TRIVY = "/opt/trivy/bin/trivy"

#: The descriptor id of the notification that says the misconfiguration scanner was
#: left out of a scan.
NOT_RUN_ID = "ASH-TRIVY-MISCONFIG-NOT-RUN"

OFFLINE = trivy_base._OFFLINE_TERRAFORM_CHECKS_OFF

#: How the notification opens, and what it says when trivy's list could not be read.
SKIPPED = f"trivy's misconfiguration checks are {OFFLINE.skipped}: "
COULD_NOT_READ = f"{SKIPPED}ASH could not read trivy's list of them from "

#: A value the scan redacts, and a trivy installed under it.
MARKER = "marker-trivy-home-4f8a1c"
TRIVY_UNDER_THE_MARKER = f"/home/{MARKER}/bin/trivy"

EMPTY_SARIF = {
    "version": "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "runs": [
        {
            "tool": {"driver": {"name": "Trivy", "version": "0.1.0", "rules": []}},
            "results": [],
        }
    ],
}


@pytest.fixture(autouse=True)
def offline_with_trivy_at_a_known_path(monkeypatch):
    """Offline, where both scanners leave trivy's Terraform checks out, with trivy
    installed at ``TRIVY`` and nothing in the environment choosing its scanners."""
    monkeypatch.setenv("ASH_OFFLINE", "YES")
    for name in (
        "TRIVY_CONFIG",
        "TRIVY_IGNOREFILE",
        "TRIVY_SECRET_CONFIG",
        "TRIVY_SCANNERS",
        "TRIVY_MISCONFIG_SCANNERS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(scanner_plugin, "find_executable", lambda *a, **k: TRIVY)
    monkeypatch.setattr(trivy_base, "find_executable", lambda *a, **k: TRIVY)


@pytest.fixture
def context(tmp_path) -> PluginContext:
    ctx = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (ctx.source_dir, ctx.output_dir, ctx.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (ctx.source_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ctx.work_dir / "converted.py").write_text("y = 2\n", encoding="utf-8")
    return ctx


def _trivys_help_gives(monkeypatch, names) -> None:
    """The list trivy's help gives both scanners: ``names``, or None when it cannot
    be read. The reading of the help is what other tests pin."""
    answer = None if names is None else list(names)
    # trivy-repo looks the reading up through its own module, so it carries a method of
    # its own; the builtin scanner uses the base's.
    for scanner_class in (trivy_base.TrivyScannerBase, TrivyRepoScanner):
        monkeypatch.setattr(
            scanner_class, "_default_misconfig_scanners", lambda self, binary: answer
        )


def _trivy_repo(context: PluginContext) -> TrivyRepoScanner:
    scanner = TrivyRepoScanner(
        context=context,
        config=TrivyRepoScannerConfig(options=TrivyRepoScannerConfigOptions()),
    )
    scanner.dependencies_satisfied = True
    return scanner


def _builtin_trivy(context: PluginContext) -> TrivyScanner:
    # Built from no config file in the tree, so the scanner set is the operator's
    # (TrivyScanner._honor_scanner_set keeps it): misconfig runs only when asked for.
    record_provenance(context.config, in_tree=[])
    scanner = TrivyScanner(
        context=context,
        config=TrivyScannerConfig(
            enabled=True,
            options=TrivyScannerConfigOptions(scanners=["vuln", "misconfig"]),
        ),
    )
    scanner.dependencies_satisfied = True
    return scanner


#: Each test of the notification runs against both scanners.
BOTH = pytest.mark.parametrize(
    "build", [_trivy_repo, _builtin_trivy], ids=["trivy-repo", "trivy"]
)


def _scan(scanner, context: PluginContext, targets=("source",)):
    """The scanner's scan of each of ``targets``, with a trivy that writes an empty
    report. Returns the report of each scan and the argv each ran trivy with."""
    where = {"source": context.source_dir, "converted": context.work_dir}
    ran: List[List[str]] = []

    def run(*, command, results_dir=None, **kwargs):
        ran.append([str(part) for part in command])
        destination = Path(command[command.index("--output") + 1])
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(EMPTY_SARIF), encoding="utf-8")
        return {"stdout": "", "stderr": "", "returncode": 0}

    reports = []
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_run_subprocess", side_effect=run),
    ):
        for target_type in targets:
            reports.append(
                scanner.scan(target=where[target_type], target_type=target_type)
            )
    return reports, ran


def _values(command: List[str], flag: str) -> List[str]:
    found = []
    for index, arg in enumerate(command):
        if arg.startswith(f"{flag}="):
            found.append(arg.split("=", 1)[1])
        elif arg == flag and index + 1 < len(command):
            found.append(command[index + 1])
    return found


def _scanners_of(command: List[str]) -> List[str]:
    return ",".join(_values(command, "--scanners")).split(",")


def _notifications(report) -> list:
    """The tool execution notifications on the scan's one invocation."""
    invocations = report.runs[0].invocations
    assert len(invocations) == 1, invocations
    return list(invocations[0].toolExecutionNotifications or [])


def _text(notification) -> str:
    return notification.message.root.text


def _level(notification) -> str:
    return getattr(notification.level, "value", notification.level)


def _model(report) -> AshAggregatedResults:
    """What the run's gates read: an aggregate holding the scan's report."""
    model = AshAggregatedResults(ash_config=get_default_config())
    model.sarif = report
    return model


def _exit_code(tmp_path, model) -> int:
    """``_compute_exit_code`` over ``model`` with every other input neutralized: no
    scanner in the metrics list, and no finding in the report."""
    options = ScanOptions(source_dir=tmp_path / "src", output_dir=tmp_path / "out")
    with patch(
        "automated_security_helper.interactions.run_ash_scan."
        "get_unified_scanner_metrics",
        return_value=[],
    ):
        return _compute_exit_code(model, options)


# ---------------------------------------------------------------------------
# What the method returns, and who writes it on the report
# ---------------------------------------------------------------------------


def test_the_terraform_checks_helpers_return_the_args_and_what_they_left_out(
    monkeypatch, context
):
    args = ["trivy", "repository", "--scanners", "vuln,misconfig", "/src"]

    _trivys_help_gives(monkeypatch, None)
    dropped = _trivy_repo(context)._without_terraform_checks(list(args), OFFLINE)
    assert dropped.args == ["trivy", "repository", "--scanners", "vuln", "/src"]
    assert dropped.left_out is not None
    assert dropped.left_out.text.startswith(COULD_NOT_READ), dropped.left_out

    # Another scanner: a failed read of trivy's list is kept per scanner and scan.
    _trivys_help_gives(monkeypatch, DEFAULT_MISCONFIG_SCANNERS)
    scanner = _trivy_repo(context)
    kept = scanner._without_terraform_checks(list(args), OFFLINE)
    assert _values(kept.args, "--misconfig-scanners") == [",".join(WITHOUT_TERRAFORM)]
    assert kept.left_out is None

    # The offline entry point passes the offline texts and returns the same shape.
    offline = scanner._offline_misconfig_args(list(args))
    assert offline._fields == ("args", "left_out")
    assert offline == kept


def test_the_method_leaves_nothing_behind_on_the_scanner(monkeypatch, context):
    """What a scan left out travels in the method's result. A copy of it kept on the
    scanner is a side channel each caller has to remember to read right after the
    call, and the builtin trivy scanner did not."""
    scanner = _trivy_repo(context)
    _trivys_help_gives(monkeypatch, None)

    scanner._without_terraform_checks(
        ["trivy", "repository", "--scanners", "vuln,misconfig", "/src"], OFFLINE
    )

    assert not hasattr(scanner, "_misconfig_left_out")


@pytest.mark.parametrize(
    "module", [trivy_scanner, trivy_repo_scanner], ids=["trivy", "trivy-repo"]
)
def test_both_scanners_write_the_notification_through_the_one_helper(module):
    assert module.attach_misconfig_not_run is trivy_base.attach_misconfig_not_run


# ---------------------------------------------------------------------------
# Each target's report says what its scan left out, from either scanner
# ---------------------------------------------------------------------------


@BOTH
def test_each_targets_report_says_the_misconfig_scanner_was_left_out(
    monkeypatch, context, build
):
    _trivys_help_gives(monkeypatch, None)

    reports, ran = _scan(build(context), context, targets=("source", "converted"))

    assert len(reports) == len(ran) == 2
    for report, argv in zip(reports, ran):
        # The scan goes on without the misconfiguration scanner, since it cannot
        # tell which of its checks would leave Terraform out.
        scanners = _scanners_of(argv)
        assert "misconfig" not in scanners and "vuln" in scanners, argv
        assert _values(argv, "--misconfig-scanners") == [], argv
        # The log says it once per scanner; each target's report says it too.
        notices = _notifications(report)
        assert len(notices) == 1, notices
        assert _text(notices[0]).startswith(COULD_NOT_READ), _text(notices[0])
        assert notices[0].descriptor.root.id == NOT_RUN_ID


@BOTH
def test_an_operator_who_chose_only_terraform_checks_is_told_in_the_report(
    monkeypatch, context, build
):
    _trivys_help_gives(monkeypatch, DEFAULT_MISCONFIG_SCANNERS)
    monkeypatch.setenv("TRIVY_MISCONFIG_SCANNERS", "terraform")

    reports, ran = _scan(build(context), context)

    (report,), (argv,) = reports, ran
    assert "misconfig" not in _scanners_of(argv), argv
    (notice,) = _notifications(report)
    assert _text(notice).startswith(SKIPPED), _text(notice)
    assert _text(notice).endswith(OFFLINE.alone), _text(notice)
    assert notice.descriptor.root.id == NOT_RUN_ID


@BOTH
def test_control_a_scan_that_kept_its_other_checks_reports_nothing_left_out(
    monkeypatch, context, build
):
    _trivys_help_gives(monkeypatch, DEFAULT_MISCONFIG_SCANNERS)

    reports, ran = _scan(build(context), context, targets=("source", "converted"))

    for report, argv in zip(reports, ran):
        assert _values(argv, "--misconfig-scanners") == [",".join(WITHOUT_TERRAFORM)]
        assert "misconfig" in _scanners_of(argv), argv
        assert _notifications(report) == []


# ---------------------------------------------------------------------------
# An error, which the completeness gate acts on
# ---------------------------------------------------------------------------


@BOTH
def test_the_notification_is_an_error_the_completeness_gate_reads(
    monkeypatch, context, build, tmp_path
):
    _trivys_help_gives(monkeypatch, None)

    (report,), _ = _scan(build(context), context)

    (notice,) = _notifications(report)
    assert _level(notice) == "error"
    assert notice.descriptor.root.id == NOT_RUN_ID
    # No rule is named, so the gate reports the message itself.
    assert unevaluated_rules(_model(report)) == [_text(notice).strip()]
    # And the run exits 1, as incomplete, whatever the findings and the options say.
    assert _exit_code(tmp_path, _model(report)) == 1


@BOTH
def test_control_a_report_with_nothing_left_out_exits_zero(
    monkeypatch, context, build, tmp_path
):
    _trivys_help_gives(monkeypatch, DEFAULT_MISCONFIG_SCANNERS)

    (report,), _ = _scan(build(context), context)

    assert unevaluated_rules(_model(report)) == []
    assert _exit_code(tmp_path, _model(report)) == 0


@pytest.mark.parametrize(
    "page",
    [
        "docs/content/docs/plugins/alpha/trivy-plugin.md",
        "docs/content/docs/plugins/builtin/trivy.md",
    ],
)
def test_the_docs_name_the_notification_a_consumer_can_key_on(page):
    named = NOT_RUN_ID in (REPOSITORY / page).read_text(encoding="utf-8")

    assert named, f"{page} does not name {NOT_RUN_ID}"


# ---------------------------------------------------------------------------
# The text goes through the scan's redaction
# ---------------------------------------------------------------------------


def _raising_hook(_self):
    raise RuntimeError("the values hook broke")


def _none_hook(_self):
    return None


@BOTH
def test_the_notification_hides_a_value_the_rest_of_the_invocation_hides(
    monkeypatch, context, build
):
    _trivys_help_gives(monkeypatch, None)
    monkeypatch.setattr(
        trivy_base, "find_executable", lambda *a, **k: TRIVY_UNDER_THE_MARKER
    )
    scanner = build(context)
    monkeypatch.setattr(type(scanner), "_values_to_redact", lambda _self: (MARKER,))

    (report,), _ = _scan(scanner, context)

    (notice,) = _notifications(report)
    assert MARKER not in _text(notice), _text(notice)
    assert "<value>" in _text(notice), _text(notice)
    assert _text(notice).startswith(COULD_NOT_READ), _text(notice)


@BOTH
def test_control_a_value_that_is_not_in_the_text_leaves_it_whole(
    monkeypatch, context, build
):
    _trivys_help_gives(monkeypatch, None)
    scanner = build(context)
    monkeypatch.setattr(type(scanner), "_values_to_redact", lambda _self: (MARKER,))

    (report,), _ = _scan(scanner, context)

    (notice,) = _notifications(report)
    shown = f"`{TRIVY} {' '.join(scanner.subcommands)} --help`"
    assert shown in _text(notice), _text(notice)


@BOTH
@pytest.mark.parametrize(
    "hook", [_raising_hook, _none_hook], ids=["raises", "answers-none"]
)
def test_the_notification_names_no_path_when_nothing_can_be_redacted(
    monkeypatch, context, build, hook
):
    """With no usable answer from the values hook the command records hold only the
    command's name, and so does the text."""
    _trivys_help_gives(monkeypatch, None)
    scanner = build(context)
    monkeypatch.setattr(type(scanner), "_values_to_redact", hook)

    (report,), _ = _scan(scanner, context)

    (notice,) = _notifications(report)
    text = _text(notice)
    shown = f"`{scanner.command} {' '.join(scanner.subcommands)} --help`"
    assert shown in text, text
    assert TRIVY not in text and "/opt/" not in text, text
    assert text.startswith(COULD_NOT_READ), text


# ---------------------------------------------------------------------------
# What still checks Terraform, said the same way everywhere
# ---------------------------------------------------------------------------

#: checkov is not in every run (``ash --scanners trivy-repo`` and ``--offline
#: --scanners trivy`` leave it out), so every place says it checks Terraform when it
#: is in the run, not that it does.
CHECKOV_COVERS_TERRAFORM = "checkov still checks Terraform when it is in the run"
UNCONDITIONAL = re.compile(r"checkov still checks Terraform(?! when it is in the run)")


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _page(path: str) -> str:
    return _one_line((REPOSITORY / path).read_text(encoding="utf-8"))


PLACES = {
    "the offline log line": lambda: OFFLINE.kept,
    "the online log line": lambda: trivy_repo_scanner._TERRAFORM_CHECKS_LEFT_OUT.kept,
    "the fetch_terraform_modules description": lambda: (
        (
            TrivyRepoScannerConfigOptions.model_fields["fetch_terraform_modules"]
        ).description
    ),
    "the helper's docstring": lambda: _one_line(
        trivy_base.TrivyScannerBase._without_terraform_checks.__doc__
    ),
    "the trivy-repo page": lambda: _page(
        "docs/content/docs/plugins/alpha/trivy-plugin.md"
    ),
    "the trivy page": lambda: _page("docs/content/docs/plugins/builtin/trivy.md"),
    "the advanced usage page": lambda: _page("docs/content/docs/advanced-usage.md"),
    "the advanced usage template": lambda: _page(
        "docs/content/docs/advanced-usage.md.template"
    ),
    "the scanners reference": lambda: _page("docs/content/reference/scanners.md"),
}


@pytest.mark.parametrize("place", sorted(PLACES))
def test_every_place_says_checkov_checks_terraform_when_it_is_in_the_run(place):
    text = PLACES[place]()
    says_it = CHECKOV_COVERS_TERRAFORM in text
    unconditional = UNCONDITIONAL.search(text)

    # The names, not the page: a failure here must not print a whole document.
    assert says_it, f"{place} does not say {CHECKOV_COVERS_TERRAFORM!r}"
    assert not unconditional, f"{place} says it without the condition"
