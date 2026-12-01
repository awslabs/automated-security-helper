"""trivy-repo online, when trivy's help does not give it the list to leave Terraform out.

An online scan leaves trivy's Terraform checks out unless the operator turns the module
fetch on. It does that by passing ``--misconfig-scanners`` with trivy's default list
minus ``terraform``, which it reads from ``trivy repository --help``. When that list
cannot be read (the probe fails, or its pattern does not match the help) ASH cannot
name the checks that leave Terraform out, so the scan runs without the misconfiguration
scanner at all: no CloudFormation, Kubernetes, Dockerfile or Helm check either.

What these tests pin is how that reads. The scan's own result says what it left out, in
a tool execution notification of its invocation, not in the log alone. A failed read of
the help is kept for the scan it failed in, so the next target does not ask trivy again,
and for no longer. An operator who chose only the Terraform checks is told theirs do
not run online, and is refused when nothing else would run. Every other test of this
directory runs against a trivy whose help can be read (conftest.py).
"""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, List, Optional
from unittest.mock import patch

import pytest

from automated_security_helper.base import scanner_plugin
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    _TERRAFORM_CHECKS_LEFT_OUT as LEFT_OUT,
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.utils import subprocess_utils
from tests.utils.trivy_help import (
    HELP_WITHOUT_THE_LIST,
    WITHOUT_TERRAFORM,
    help_text,
    is_the_help_probe,
)

pytestmark = pytest.mark.unit

#: Where the tests say trivy is installed: the lookup they patch, and so the one the
#: probe of trivy's help has to follow.
TRIVY = "/opt/trivy/bin/trivy"

#: The descriptor id of the notification that says the misconfiguration scanner was
#: left out of a scan.
NOT_RUN_ID = "ASH-TRIVY-MISCONFIG-NOT-RUN"

#: How the notification opens, and what it says when trivy's list could not be read.
SKIPPED = f"trivy's misconfiguration checks are {LEFT_OUT.skipped}: "
COULD_NOT_READ = f"{SKIPPED}ASH could not read trivy's list of them from "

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
def online_with_trivy_at_a_known_path(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in (
        "TRIVY_CONFIG",
        "TRIVY_IGNOREFILE",
        "TRIVY_SECRET_CONFIG",
        "TRIVY_SCANNERS",
        "TRIVY_MISCONFIG_SCANNERS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(scanner_plugin, "find_executable", lambda name: TRIVY)


def _new_context(root: Path) -> PluginContext:
    ctx = PluginContext(
        source_dir=root / "repo",
        output_dir=root / "out",
        work_dir=root / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (ctx.source_dir, ctx.output_dir, ctx.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (ctx.source_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ctx.work_dir / "converted.py").write_text("y = 2\n", encoding="utf-8")
    return ctx


@pytest.fixture
def context(tmp_path) -> PluginContext:
    return _new_context(tmp_path)


def _scanner(context: PluginContext, options=None) -> TrivyRepoScanner:
    scanner = TrivyRepoScanner(
        context=context,
        config=TrivyRepoScannerConfig(
            options=TrivyRepoScannerConfigOptions(**(options or {}))
        ),
    )
    scanner.dependencies_satisfied = True
    return scanner


def _scan(
    context: PluginContext,
    options: Optional[dict] = None,
    targets=("source",),
    ran: Optional[List[List[str]]] = None,
):
    """trivy-repo's scan of each of ``targets``, with a trivy that writes an empty
    report.

    Returns the scanner, the report of each scan and the argv each scan ran trivy
    with; ``ran`` is that last list when the caller wants it even if a scan raises.
    """
    scanner = _scanner(context, options)
    where = {"source": context.source_dir, "converted": context.work_dir}
    ran = [] if ran is None else ran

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
            target = where[target_type]
            reports.append(scanner.scan(target=target, target_type=target_type))
    return scanner, reports, ran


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


def _the_help_answers(monkeypatch, answer: Callable[[], object]) -> List[List[str]]:
    """Answer ``<trivy> repository --help`` with what ``answer()`` returns, or raises.

    Patched over the answer the conftest gives, and passing every other command on to
    it. Returns the probes asked, each as the argv it was run with.
    """
    previous = subprocess_utils.run_command
    probes: List[List[str]] = []

    def run_command(command, *args, **kwargs):
        if is_the_help_probe(command):
            probes.append([str(part) for part in command])
            return answer()
        return previous(command, *args, **kwargs)

    monkeypatch.setattr(subprocess_utils, "run_command", run_command)
    return probes


def _cannot_run():
    raise OSError("the trivy binary could not be started")


def _prints_no_list():
    return SimpleNamespace(stdout=HELP_WITHOUT_THE_LIST, stderr="", returncode=0)


def _prints_the_default_list():
    return SimpleNamespace(stdout=help_text(), stderr="", returncode=0)


UNREADABLE = pytest.mark.parametrize(
    "answer",
    [_cannot_run, _prints_no_list],
    ids=["the-probe-fails", "the-parse-regex-misses"],
)


# ---------------------------------------------------------------------------
# The probe asks the trivy the test says is installed
# ---------------------------------------------------------------------------


def test_the_probe_asks_the_trivy_the_tests_say_is_installed(monkeypatch, context):
    probes = _the_help_answers(monkeypatch, _prints_the_default_list)

    _scan(context)

    assert probes == [[TRIVY, "repository", "--help"]], probes


def test_a_default_online_scan_keeps_every_check_but_terraform(context):
    """With no test answering the probe, the conftest does, as trivy does."""
    _, (report,), (argv,) = _scan(context)

    chosen = _values(argv, "--misconfig-scanners")
    assert "misconfig" in _scanners_of(argv), argv
    assert chosen == [",".join(WITHOUT_TERRAFORM)], argv
    assert _notifications(report) == []


# ---------------------------------------------------------------------------
# The result says what the scan left out
# ---------------------------------------------------------------------------


@UNREADABLE
def test_a_scan_whose_trivy_help_cannot_be_read_says_it_left_misconfig_out(
    monkeypatch, context, answer
):
    probes = _the_help_answers(monkeypatch, answer)

    _, (report,), (argv,) = _scan(context)

    assert probes == [[TRIVY, "repository", "--help"]], probes
    # The scan goes on without the misconfiguration scanner, since it cannot tell
    # which of its checks would leave Terraform out.
    scanners = _scanners_of(argv)
    assert "misconfig" not in scanners and "vuln" in scanners, argv
    assert _values(argv, "--misconfig-scanners") == [], argv
    # The result of that scan says so, as the log does.
    notices = _notifications(report)
    assert len(notices) == 1, notices
    text = _text(notices[0])
    assert text.startswith(COULD_NOT_READ), text
    assert f"`{TRIVY} repository --help`" in text, text
    assert _level(notices[0]) == "warning"
    assert notices[0].descriptor.root.id == NOT_RUN_ID


def test_an_operator_who_chose_only_terraform_checks_is_told_they_do_not_run(
    monkeypatch, context
):
    monkeypatch.setenv("TRIVY_MISCONFIG_SCANNERS", "terraform")

    _, (report,), (argv,) = _scan(context)

    scanners = _scanners_of(argv)
    assert "misconfig" not in scanners and "vuln" in scanners, argv
    assert _values(argv, "--misconfig-scanners") == [], argv
    notices = _notifications(report)
    assert len(notices) == 1, notices
    text = _text(notices[0])
    assert text.startswith(SKIPPED), text
    assert text.endswith(LEFT_OUT.alone), text
    assert _level(notices[0]) == "warning"
    assert notices[0].descriptor.root.id == NOT_RUN_ID


# ---------------------------------------------------------------------------
# A scan with nothing else to run is refused
# ---------------------------------------------------------------------------


def test_a_scan_of_only_the_terraform_checks_is_refused_online(monkeypatch, context):
    monkeypatch.setenv("TRIVY_MISCONFIG_SCANNERS", "terraform")
    ran: List[List[str]] = []

    with pytest.raises(ScannerError) as raised:
        _scan(context, options={"scanners": ["misconfig"]}, ran=ran)

    message = str(raised.value)
    assert SKIPPED in message, message
    assert message.endswith(LEFT_OUT.alone), message
    assert ran == [], ran


@UNREADABLE
def test_only_misconfig_is_refused_online_when_trivys_help_cannot_be_read(
    monkeypatch, context, answer
):
    _the_help_answers(monkeypatch, answer)
    ran: List[List[str]] = []

    with pytest.raises(ScannerError) as raised:
        _scan(context, options={"scanners": ["misconfig"]}, ran=ran)

    message = str(raised.value)
    assert COULD_NOT_READ in message, message
    assert ran == [], ran


# ---------------------------------------------------------------------------
# A failed read of the help is kept for the scan, and for no longer
# ---------------------------------------------------------------------------


@UNREADABLE
def test_a_failed_help_read_is_not_repeated_per_target(monkeypatch, context, answer):
    probes = _the_help_answers(monkeypatch, answer)

    _, reports, ran = _scan(context, targets=("source", "converted"))

    assert len(probes) == 1, probes
    # The kept failure leaves each target as the first was left: without misconfig,
    # and saying so.
    assert len(reports) == len(ran) == 2
    for report, argv in zip(reports, ran):
        assert "misconfig" not in _scanners_of(argv), argv
        notices = _notifications(report)
        assert len(notices) == 1, notices
        assert _text(notices[0]).startswith(COULD_NOT_READ), _text(notices[0])


def test_a_failed_help_read_is_not_kept_for_the_next_scan(monkeypatch, tmp_path):
    """A long-running process (the MCP server) scans again: that scan asks trivy
    again, as a list that was read is kept per binary and a failure is not for good."""
    scanner = _scanner(_new_context(tmp_path / "first"))
    answering = {"answer": _cannot_run}

    def answer():
        return answering["answer"]()

    probes = _the_help_answers(monkeypatch, answer)
    args = ["trivy", "repository", "--scanners", "vuln,misconfig", "/src"]

    scanner._without_terraform_checks(list(args), LEFT_OUT)
    scanner._without_terraform_checks(list(args), LEFT_OUT)
    assert len(probes) == 1, probes

    scanner.context = _new_context(tmp_path / "second")
    answering["answer"] = _prints_the_default_list
    after = scanner._without_terraform_checks(list(args), LEFT_OUT)

    assert len(probes) == 2, probes
    assert _values(after, "--misconfig-scanners") == [",".join(WITHOUT_TERRAFORM)]


# ---------------------------------------------------------------------------
# What the log line says about checkov
# ---------------------------------------------------------------------------


def test_the_terraform_checks_line_does_not_say_checkov_always_runs():
    """checkov is not in every run (``ash --scanners trivy-repo`` leaves it out), so
    the line says it checks Terraform when it is, not that it does."""
    assert "checkov still checks Terraform." not in LEFT_OUT.kept
    assert "checkov still checks Terraform when it is in the run." in LEFT_OUT.kept
