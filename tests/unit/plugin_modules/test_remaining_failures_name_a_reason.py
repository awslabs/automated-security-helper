# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The scanner template's and fourteen scanners' remaining failures name a reason.

``test_scanner_own_failures_name_a_reason`` drives the failures of the scanners that
already carried reasons. This file does the same for the rest: the scanner template
(``base/scanner_plugin.py``), whose results-file readings, flagged-run readings and
refusals every template scanner shares, and the fourteen scanner modules that used
to build ``ScannerError`` with no reason. The scan phase records the reason of the
error on the scanner's row and the reports show it, so the reason has to say which
failure it was and has to be safe to print: a count or an option name, never a path,
a value the operator set, or text the scanned tree supplied.

Each case drives one failure through the entry point that scanner's own tests use,
with the tool replaced by a stand-in that runs nothing, and checks the reason
``reason_of`` finds on what was raised.

The control for each case runs it again with the module that holds the raise site
raising an error that keeps no reason, which is what a site written without one
does, and expects the check to fail: a case that passed with the reason removed
would check nothing. It also expects the error it gets to come from that module's own
raise site, the innermost link of the chain that carries a reason in the kept run
and the innermost one the drop-in made in the other, with the same text.

Presence at every raise site is checked in
``tests/unit/core/test_every_scanner_error_names_a_reason.py``; here the values are:
the code, and a sentence that names a count or an option and holds none of what the
failure's own message quotes. A case that lists such text also checks that the
message of the error it got holds it, so the detail the sentence leaves out is shown
to be kept in the message.

Two shapes get a case of their own:

* The template's results-file readings (a file too large, empty, with no run, not
  SARIF, a file the tool never wrote) and its readings of a run the subprocess
  layer flagged or whose exit code it does not accept.
* The reason a scanner CAPTURES. ``syft`` and ``trivy-repo`` build the error they
  raise after the ``except`` block that caught the failure, so it keeps the caught
  error as neither its cause nor its context and ``reason_of`` cannot reach the
  reason from it: the handler reads it inside the block and passes it on. Their
  cases make the failure come from the template, whose module is not the one the
  control drops, so the control removes only the hand-over.
"""

import io
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, ClassVar, Iterator, Literal, Optional
from unittest.mock import patch

import pytest

from automated_security_helper.base import plugin_base as plugin_base_module
from automated_security_helper.base import scanner_plugin as template_module
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    FailureReason,
    ScannerError,
    is_reason_code,
    reason_of,
)
from automated_security_helper.core.exceptions import ReasonCode as _ReasonCode
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    actionlint_scanner as actionlint_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    cfn_guard_scanner as cfn_guard_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    cfn_lint_scanner as cfn_lint_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    cfn_nag_scanner as cfn_nag_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    checkov_scanner as checkov_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    detect_secrets_scanner as detect_secrets_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    gitleaks_scanner as gitleaks_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    npm_audit_scanner as npm_audit_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    syft_scanner as syft_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_guard_scanner import (
    CfnGuardScanner,
    CfnGuardScannerConfig,
    CfnGuardScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_lint_scanner import (
    CfnLintScanner,
    CfnLintScannerConfig,
    CfnLintScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.cfn_nag_scanner import (
    CfnNagScanner,
    CfnNagScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
    CheckovScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    GitleaksScanner,
    GitleaksScannerConfig,
    GitleaksScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.npm_audit_scanner import (
    NpmAuditScanner,
    NpmAuditScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
    SyftScanner,
    SyftScannerConfig,
    SyftScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_ferret_plugins import (
    ferret_scanner as ferret_module,
)
from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
    FerretScannerConfig,
    FerretScannerConfigOptions,
    FerretScanScanner,
)
from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
    guarddog_scanner as guarddog_module,
)
from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
    GuardDogScanner,
    GuardDogScannerConfig,
    GuardDogScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_hadolint_plugins import (
    hadolint_scanner as hadolint_module,
)
from automated_security_helper.plugin_modules.ash_hadolint_plugins.hadolint_scanner import (
    HadolintScanner,
    HadolintScannerConfig,
)
from automated_security_helper.plugin_modules.ash_snyk_plugins import (
    snyk_code_scanner as snyk_module,
)
from automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner import (
    SnykCodeScanner,
    SnykCodeScannerConfig,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins import (
    trivy_repo_scanner as trivy_repo_module,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from automated_security_helper.utils.config_trust import record_provenance
from automated_security_helper.utils.short_reason import is_short_reason

PluginContext.model_rebuild()


class ReasonCode(_ReasonCode):
    """The codes of ``core/exceptions.py``, the ones this change adds written out.

    A case names its code by constant. The codes this change adds are given here as
    the strings reports carry, so the cases are written against the wire value, and
    a module read where those constants do not exist yet (these cases run on the
    commit before the change) fails each case on its own assertion, not at
    collection. ``TestTheCodesThisChangeAdds`` checks the real constants agree.
    """

    RESULTS_TOO_LARGE = "results_too_large"
    RESULTS_EMPTY = "results_empty"
    RESULTS_NO_RUN = "results_no_run"
    RESULTS_NOT_WRITTEN = "results_not_written"
    TARGET_MISSING = "target_missing"
    TARGET_UNREADABLE = "target_unreadable"
    IMAGE_SCAN_NOT_IMPLEMENTED = "image_scan_not_implemented"
    SCAN_NOT_SET_UP = "scan_not_set_up"
    CONFIG_FILE_REFUSED = "config_file_refused"
    WORK_DIRECTORY_REFUSED = "work_directory_refused"
    UPLOAD_REFUSED = "upload_refused"
    SCAN_COPY_FAILED = "scan_copy_failed"
    RULES_BUNDLE_UNAVAILABLE = "rules_bundle_unavailable"
    IGNORE_FILE_CHANGED = "ignore_file_changed"
    RESCAN_FAILED = "rescan_failed"
    WORKER_FAILED = "worker_failed"
    OUTPUT_SHAPE_UNEXPECTED = "output_shape_unexpected"
    OUTPUT_NOT_JSON = "output_not_json"
    EXIT_CODE_CONTRADICTS_OUTPUT = "exit_code_contradicts_output"


#: The constants above, by name: the codes this change adds to ``core/exceptions.py``.
NEW_CODES = {name: value for name, value in vars(ReasonCode).items() if name.isupper()}

pytestmark = [
    pytest.mark.unit,
    pytest.mark.usefixtures("no_tool_probes"),
    pytest.mark.skipif(sys.platform == "win32", reason="the fixtures use POSIX paths"),
]


# --------------------------------------------------------------------------- #
# The check, and what a case is
# --------------------------------------------------------------------------- #


def _reason(
    error: BaseException,
    code: str,
    *,
    holds: tuple[str, ...] = (),
    never: tuple[str, ...] = (),
) -> FailureReason:
    """The reason ``error`` carries, checked: its code, a fit sentence, what it says.

    Each ``never`` text is left out of the sentence and kept in the error's own
    message. A text the message lacks too would pass the first half with nothing
    shown about where the detail went.
    """
    reason = reason_of(error)
    assert reason is not None, f"{type(error).__name__} carries no reason"
    assert reason.code == code, (reason.code, reason.sentence)
    assert is_short_reason(reason.sentence), reason.sentence
    for text in holds:
        assert text in reason.sentence, (text, reason.sentence)
    for text in never:
        assert text not in reason.sentence, (text, reason.sentence)
        assert text in str(error), (
            f"the message lacks what the sentence leaves out: {text!r} is not in "
            f"{str(error)!r}"
        )
    return reason


class _DidNotFail(Exception):
    """The action a case expects to fail returned."""


def _raised(action: Callable[[], object]) -> BaseException:
    """What ``action`` raised; a skip or a failed assertion passes through."""
    try:
        action()
    except AssertionError:
        # A failed assertion inside the action is a failed case, not the error the
        # case is waiting for: it is an Exception too, and would be returned as one.
        # pytest's own outcomes (skip, fail, xfail) derive from BaseException and
        # already pass through the handler below.
        raise
    except Exception as error:  # noqa: BLE001 - the case reads whatever was raised
        return error
    raise _DidNotFail("the action a case expects to fail returned")


class _DropsTheReason(ScannerError):
    """A ``ScannerError`` that keeps no reason: a raise site written without one."""

    def __init__(
        self,
        *args: object,
        reason: Optional[FailureReason] = None,
        **kwargs: Any,
    ) -> None:
        # Drops the reason and forwards everything else, so a site that passes
        # another keyword fails the control for its own reason, not on a TypeError.
        super().__init__(*args, **kwargs)


def _drop_in(module: Any) -> Callable[[pytest.MonkeyPatch], None]:
    """Make ``module`` raise errors that keep no reason."""

    def drop(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(module, "ScannerError", _DropsTheReason)

    return drop


def _links(error: BaseException) -> Iterator[BaseException]:
    """``error``, and what it was raised from or while handling, each once."""
    pending: list[BaseException] = [error]
    seen: set[int] = set()
    while pending:
        link = pending.pop()
        if id(link) in seen:
            continue
        seen.add(id(link))
        yield link
        # As reason_of follows them: a context that ``raise ... from None`` (or
        # ``from`` anything) suppressed is not a link.
        pending.extend(
            other
            for other in (
                link.__cause__,
                None if link.__suppress_context__ else link.__context__,
            )
            if other is not None
        )


def _came_from_a_dropped_site(error: BaseException) -> bool:
    """Whether the error, or what it was raised from, is one the control made.

    The control removes the reason where a module raises it. A scenario that fails
    earlier, at a check that carries no reason in any case, would fail the check
    too and prove nothing about the site.
    """
    return any(isinstance(link, _DropsTheReason) for link in _links(error))


def _site_of(error: BaseException, *, dropped: bool) -> Optional[BaseException]:
    """The innermost link the raise site made.

    For the run that keeps its reason, the innermost link that carries one; for the
    control, the innermost link the drop-in built. Innermost, because a wrapper that
    re-raises the error (the template's handler around a scan) builds a link of its
    own, and the site under test is what it wraps. Both are the error raised at the
    site, so their text and type can be compared: a control that failed at some
    other raise of the same module would show another text.
    """
    found: Optional[BaseException] = None
    for link in _links(error):
        if dropped:
            if isinstance(link, _DropsTheReason):
                found = link
        elif isinstance(getattr(link, "reason", None), FailureReason):
            found = link
    return found


@dataclass(frozen=True)
class Case:
    """One failure: how to cause it, how to remove its reason, and what it must say."""

    name: str
    scenario: Callable[[Path, pytest.MonkeyPatch], BaseException]
    drop: Callable[[pytest.MonkeyPatch], None]
    code: str
    holds: tuple[str, ...] = ()
    never: tuple[str, ...] = ()


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


# --------------------------------------------------------------------------- #
# The template: a minimal scanner that runs nothing
# --------------------------------------------------------------------------- #


def _template_scanner(tmp_path: Path) -> ScannerPluginBase:
    """A scanner of the template with one file to scan and no tool to run.

    The scanner's dependency check passes, its ``_execute_scan`` names a results
    file and starts nothing, and its accepted exit codes are the template's own
    (0 and 1).
    """
    source = tmp_path / "source"
    source.mkdir(exist_ok=True)
    (source / "file.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir(exist_ok=True)
    work = output / ASH_WORK_DIR_NAME
    work.mkdir(exist_ok=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=work,
        config=AshConfig(project_name="test"),
    )

    class StubConfig(ScannerPluginConfigBase):
        name: Literal["stub"] = "stub"

    class StubScanner(ScannerPluginBase):
        offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

        def model_post_init(self, context):
            self.command = "stub-tool"
            self.tool_type = ScannerToolType.SAST
            super().model_post_init(context)

        def validate_plugin_dependencies(self) -> bool:
            return True

        def _execute_scan(self, target, target_type, global_ignore_paths):
            results_dir = self.results_dir / target_type
            results_dir.mkdir(parents=True, exist_ok=True)
            return ["stub-tool"], results_dir / "stub.sarif", None

    return StubScanner(config=StubConfig(), context=context)


def _results_file(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "results.sarif"
    path.write_bytes(content)
    return path


def _graded(scanner: ScannerPluginBase, results: Path, tmp_path: Path):
    """The tail of a scan, over a run that exited 0 and left ``results``."""
    return scanner._graded_results(
        {"returncode": 0, "stdout": "", "stderr": ""}, results, [], tmp_path, None
    )


def _template_results_too_large(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    monkeypatch.setattr(template_module, "_RESULTS_FILE_READ_LIMIT", 16)
    results = _results_file(tmp_path, b"x" * 64)
    return _raised(lambda: scanner._read_results_file(results))


def _template_results_empty(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    return _raised(scanner._handle_empty_results)


def _template_results_with_no_run(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    results = _results_file(tmp_path, b'{"version": "2.1.0", "runs": []}')
    return _raised(lambda: _graded(scanner, results, tmp_path))


def _template_results_not_sarif(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    results = _results_file(tmp_path, b'{"unrelated": true}')
    return _raised(lambda: _graded(scanner, results, tmp_path))


def _template_empty_file_hook_returns_no_run(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    results = _results_file(tmp_path, b"")
    with patch.object(
        scanner,
        "_handle_empty_results",
        return_value=SarifReport(version="2.1.0", runs=[]),
    ):
        return _raised(lambda: _graded(scanner, results, tmp_path))


def _template_repaired_report_with_no_run(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    scanner._ingest_record.note("dropped", "unknown_property", ("runs", 0))
    report = SarifReport(version="2.1.0", runs=[])
    return _raised(lambda: scanner._refuse_a_repaired_report_with_no_run(report))


def _template_results_never_written(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    source = Path(scanner.context.source_dir)
    with patch.object(scanner, "_pre_scan", return_value=True):
        scanner.dependencies_satisfied = True
        with patch.object(
            scanner,
            "_run_subprocess",
            return_value={"returncode": 0, "stdout": "", "stderr": ""},
        ):
            return _raised(lambda: scanner.scan(target=source, target_type="source"))


def _flagged(response: dict, *, could_not_stop: bool = False):
    def scenario(tmp_path, monkeypatch):
        scanner = _template_scanner(tmp_path)
        if could_not_stop:
            scanner._scan_could_not_stop = "timed_out"
        return _raised(lambda: scanner._refuse_flagged_response(response, 30.0))

    return scenario


def _rejected(flag: Optional[str], exit_code: int, *, could_not_stop: bool = False):
    def scenario(tmp_path, monkeypatch):
        scanner = _template_scanner(tmp_path)
        scanner.exit_code = exit_code
        if flag is not None:
            scanner._scan_kept_flag = (flag, "recorded by the run")
        if could_not_stop:
            scanner._scan_could_not_stop = "timed_out"
        return _raised(
            lambda: scanner._refuse_rejected_exit_code(tmp_path / "results.sarif")
        )

    return scenario


def _template_image_scan_not_implemented(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    return _raised(lambda: scanner._execute_image_scan(object()))


def _template_target_missing(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    return _raised(
        lambda: scanner._pre_scan(
            target=tmp_path / "an-absent-directory", target_type="source"
        )
    )


def _template_no_results_directory(tmp_path, monkeypatch):
    scanner = _template_scanner(tmp_path)
    scanner.results_dir = None
    return _raised(scanner._require_results_dir)


def _template_configuration_empty(tmp_path, monkeypatch):
    # Built through its constructor, as pydantic wraps ``model_post_init`` to set up
    # the model's private attributes first, which a stand-in object does not have.
    # The class name is what the error's text names.
    built = _template_scanner(tmp_path)
    return _raised(lambda: type(built)(config=None, context=built.context))


def _template_no_context(tmp_path, monkeypatch):
    built = _template_scanner(tmp_path)
    return _raised(lambda: type(built)(config=built.config, context=None))


_TEMPLATE = _drop_in(template_module)
#: The results-directory check is ``PluginBase._require_results_dir``, so its raise
#: is made in the base module, which the template's drop-in does not reach.
_PLUGIN_BASE = _drop_in(plugin_base_module)

TEMPLATE_CASES = [
    Case(
        "template results file larger than it reads",
        _template_results_too_large,
        _TEMPLATE,
        ReasonCode.RESULTS_TOO_LARGE,
        holds=("larger than",),
        never=("16",),
    ),
    Case(
        "template results file empty",
        _template_results_empty,
        _TEMPLATE,
        ReasonCode.RESULTS_EMPTY,
        holds=("empty",),
    ),
    Case(
        "template results file with no run",
        _template_results_with_no_run,
        _TEMPLATE,
        ReasonCode.RESULTS_NO_RUN,
        holds=("no SARIF run",),
    ),
    Case(
        "template results file that is not SARIF",
        _template_results_not_sarif,
        _TEMPLATE,
        ReasonCode.RESULTS_UNREADABLE,
        holds=("not SARIF",),
    ),
    Case(
        "template empty-file hook that returns a report with no run",
        _template_empty_file_hook_returns_no_run,
        _TEMPLATE,
        ReasonCode.RESULTS_NO_RUN,
        holds=("empty-results hook",),
    ),
    Case(
        "template report with no run once its repair was set aside",
        _template_repaired_report_with_no_run,
        _TEMPLATE,
        ReasonCode.RESULTS_NO_RUN,
        holds=("set aside",),
    ),
    Case(
        "template results file the tool never wrote",
        _template_results_never_written,
        _TEMPLATE,
        ReasonCode.RESULTS_NOT_WRITTEN,
        holds=("without writing its results file",),
        never=("stub.sarif",),
    ),
    Case(
        "template run that timed out",
        _flagged({"timed_out": True}),
        _TEMPLATE,
        ReasonCode.TIMED_OUT,
        holds=("timed out",),
        never=("30",),
    ),
    Case(
        "template run that timed out and was not stopped",
        _flagged({"timed_out": True}, could_not_stop=True),
        _TEMPLATE,
        ReasonCode.COULD_NOT_STOP,
        holds=("could not be stopped",),
    ),
    Case(
        "template run that never started",
        _flagged({"spawn_failed": True}),
        _TEMPLATE,
        ReasonCode.COULD_NOT_START,
        holds=("could not start",),
    ),
    Case(
        "template run whose output ASH could not record",
        _flagged({"post_run_error": True, "error": "disk full under the output"}),
        _TEMPLATE,
        ReasonCode.OUTPUT_NOT_RECORDED,
        holds=("could not record",),
        never=("disk full",),
    ),
    Case(
        "template run ended by a signal ASH did not send",
        _flagged({"signaled": True, "error": "ended on signal 9 of its group"}),
        _TEMPLATE,
        ReasonCode.DID_NOT_FINISH,
        holds=("signal ASH did not send",),
        never=("group",),
    ),
    Case(
        "template exit code outside the accepted set",
        _rejected(None, 7),
        _TEMPLATE,
        ReasonCode.EXIT_CODE_REJECTED,
        holds=("exited with code 7",),
    ),
    Case(
        "template run that was cancelled",
        _rejected("cancelled", 130),
        _TEMPLATE,
        ReasonCode.CANCELLED,
        never=("130",),
    ),
    Case(
        "template run whose result was rejected",
        _rejected("result_rejected", 125),
        _TEMPLATE,
        ReasonCode.RESULT_REJECTED,
        never=("125",),
    ),
    # The code of a run that kept a flag is one ASH recorded, and the message says so
    # (test_a_flagged_runs_exit_code_is_the_one_ash_recorded.py): ``never`` holds the
    # number for the first two because the message names it as ASH's, never the tool's.
    Case(
        "template run ended by a signal, judged by its exit code",
        _rejected("signaled", 137),
        _TEMPLATE,
        ReasonCode.DID_NOT_FINISH,
        holds=("signal ASH did not send",),
        never=("137",),
    ),
    Case(
        "template run that kept a timeout flag, judged by its exit code",
        _rejected("timed_out", 124),
        _TEMPLATE,
        ReasonCode.TIMED_OUT,
        holds=("timed out",),
        never=("124",),
    ),
    # A tool ASH could not stop returned no code, and the message names none: this case
    # required "124" in the message, which could only hold while the message said the
    # tool exited with it and, beside that, that it had no exit code.
    Case(
        "template run that kept a timeout flag and was not stopped",
        _rejected("timed_out", 124, could_not_stop=True),
        _TEMPLATE,
        ReasonCode.COULD_NOT_STOP,
        holds=("could not be stopped",),
    ),
    Case(
        "template image scan the scanner does not implement",
        _template_image_scan_not_implemented,
        _TEMPLATE,
        ReasonCode.IMAGE_SCAN_NOT_IMPLEMENTED,
        holds=("image",),
    ),
    Case(
        "template target that does not exist",
        _template_target_missing,
        _TEMPLATE,
        ReasonCode.TARGET_MISSING,
        holds=("does not exist",),
        never=("an-absent-directory",),
    ),
    Case(
        "template scanner with no results directory",
        _template_no_results_directory,
        _PLUGIN_BASE,
        ReasonCode.NO_RESULTS_DIRECTORY,
        holds=("results directory",),
    ),
    Case(
        "template scanner built with an empty configuration",
        _template_configuration_empty,
        _TEMPLATE,
        ReasonCode.CONSTRUCTION_FAILED,
        holds=("configuration is empty",),
        never=("StubScanner",),
    ),
    Case(
        "template scanner built with no context",
        _template_no_context,
        _TEMPLATE,
        ReasonCode.NO_PLUGIN_CONTEXT,
        never=("StubScanner",),
    ),
]


# --------------------------------------------------------------------------- #
# gitleaks
# --------------------------------------------------------------------------- #


def _gitleaks_scanner(
    tmp_path: Path, *, operator: bool = False, **options: Any
) -> GitleaksScanner:
    """A scanner over ``tmp_path/src``, built as the scanner's own tests build it
    (``_context`` and ``_scanner`` in ``test_gitleaks_scanner.py``); ``operator``
    records its options as the operator's."""
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    output = source / ".ash" / "ash_output"
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )
    if operator:
        record_provenance(context.config, in_tree=[], trusted=AshConfig())
    return GitleaksScanner(
        context=context,
        config=GitleaksScannerConfig(
            enabled=True, options=GitleaksScannerConfigOptions(**options)
        ),
    )


def _gitleaks_exit_code(tmp_path, monkeypatch):
    # The scanner's own refusal is in _read_results_file. scan() reaches the
    # template's refusal of the exit code first (_graded_results refuses it before
    # it reads the results file), so the case calls the override directly, as the
    # betterleaks and trivy cases of test_scanner_own_failures_name_a_reason do.
    scanner = _gitleaks_scanner(tmp_path)
    scanner.exit_code = 1
    return _raised(lambda: scanner._read_results_file(tmp_path / "results.sarif"))


def _gitleaks_config_file_names_no_file(tmp_path, monkeypatch):
    # The operator's config_file, for a file that is not there: the one gitleaks
    # would be given is the operator's, so the scan fails rather than run the
    # default rules in its place.
    scanner = _gitleaks_scanner(tmp_path, operator=True, config_file="missing.file")
    return _raised(lambda: scanner._operator_option_path("config_file"))


# --------------------------------------------------------------------------- #
# checkov
# --------------------------------------------------------------------------- #


def _checkov_scanner(source: Path, output: Path, **options: Any) -> CheckovScanner:
    """Built as ``_scanner`` in ``test_checkov_scanner_paths_and_options.py``."""
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )
    return CheckovScanner(
        context=context,
        config=CheckovScannerConfig(options=CheckovScannerConfigOptions(**options)),
    )


def _checkov_results_directory_with_a_comma(tmp_path, monkeypatch):
    # checkov splits --output-file-path on commas, so a results directory below an
    # output directory whose name holds one is refused before checkov is started.
    source = tmp_path / "src"
    source.mkdir()
    (source / "main.tf").write_text("", encoding="utf-8")
    scanner = _checkov_scanner(source, tmp_path / "ash,output")
    return _raised(lambda: scanner._execute_scan(source, "source", []))


# --------------------------------------------------------------------------- #
# actionlint
# --------------------------------------------------------------------------- #


def _actionlint_output_not_an_object(tmp_path, monkeypatch):
    # The reader of actionlint's output, given an array where its template writes
    # an object with an "errors" key, as test_actionlint_scanner.py's
    # test_malformed_output_raises gives it one.
    return _raised(lambda: actionlint_module.build_sarif([], 0))


# --------------------------------------------------------------------------- #
# cfn-guard
# --------------------------------------------------------------------------- #


def _cfn_guard_scanner(tmp_path: Path) -> CfnGuardScanner:
    """A scanner over ``tmp_path/repo`` whose options are the operator's, built as
    ``_scanner`` in ``test_cfn_guard_scanner.py`` builds it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig())
    context = PluginContext(
        source_dir=repo,
        output_dir=repo / ".ash" / "ash_output",
        work_dir=repo / ".ash" / "ash_output" / "converted",
        config=config,
    )
    return CfnGuardScanner(
        context=context,
        config=CfnGuardScannerConfig(
            enabled=True, options=CfnGuardScannerConfigOptions()
        ),
    )


class _CfnGuardOptionsOfAnotherKind(SimpleNamespace):
    """The stand-in's class name is what the error's text names."""


def _cfn_guard_options_of_another_kind(tmp_path, monkeypatch):
    scanner = _cfn_guard_scanner(tmp_path)
    # A plugin's config is not validated on assignment: a section whose options
    # are not the ones cfn-guard reads.
    scanner.config = SimpleNamespace(options=_CfnGuardOptionsOfAnotherKind())
    return _raised(scanner._options)


def _cfn_guard_no_plugin_context(tmp_path, monkeypatch):
    scanner = _cfn_guard_scanner(tmp_path)
    scanner.context = None
    return _raised(scanner._source_dir)


CASES_GITLEAKS = [
    Case(
        "gitleaks exit code outside the codes it accepts",
        _gitleaks_exit_code,
        _drop_in(gitleaks_module),
        ReasonCode.EXIT_CODE_REJECTED,
        holds=("exited with code 1",),
    ),
    Case(
        "gitleaks config_file option that names no file",
        _gitleaks_config_file_names_no_file,
        _drop_in(gitleaks_module),
        ReasonCode.CONFIG_FILE_MISSING,
        holds=("config_file option does not name a file",),
        never=("missing.file",),
    ),
]

CASES_CHECKOV = [
    Case(
        "checkov results directory that holds a comma",
        _checkov_results_directory_with_a_comma,
        _drop_in(checkov_module),
        ReasonCode.WORK_DIRECTORY_REFUSED,
        holds=("results directory holds a comma",),
        never=("ash,output",),
    ),
]

CASES_ACTIONLINT = [
    Case(
        "actionlint output that is not a JSON object",
        _actionlint_output_not_an_object,
        _drop_in(actionlint_module),
        ReasonCode.OUTPUT_SHAPE_UNEXPECTED,
        holds=("JSON object with an errors key",),
    ),
]

CASES_CFN_GUARD = [
    Case(
        "cfn-guard options of another kind",
        _cfn_guard_options_of_another_kind,
        _drop_in(cfn_guard_module),
        ReasonCode.OPTION_REFUSED,
        holds=("not the kind of options it reads",),
        never=("_CfnGuardOptionsOfAnotherKind", "CfnGuardScannerConfigOptions"),
    ),
    Case(
        "cfn-guard with no plugin context",
        _cfn_guard_no_plugin_context,
        _drop_in(cfn_guard_module),
        ReasonCode.NO_PLUGIN_CONTEXT,
        holds=("no plugin context",),
    ),
]


# --------------------------------------------------------------------------- #
# cfn-lint
# --------------------------------------------------------------------------- #


def _cfn_lint_scanner(tmp_path: Path) -> CfnLintScanner:
    """A scanner over ``tmp_path/repo`` whose options are the operator's own.

    Built as ``_scanner`` in test_cfn_lint_scanner_options_and_records.py builds it
    with ``operator=True``.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig())
    return CfnLintScanner(
        context=PluginContext(
            source_dir=repo,
            output_dir=repo / ".ash" / "ash_output",
            work_dir=repo / ".ash" / "ash_output" / "converted",
            config=config,
        ),
        config=CfnLintScannerConfig(
            enabled=True, options=CfnLintScannerConfigOptions()
        ),
    )


def _cfn_lint_target_is_a_file(tmp_path, monkeypatch):
    # A file where the target directory should be. scan() lists the target first,
    # before its dependency check and outside the handler around its runs, and
    # listing a file raises NotADirectoryError.
    scanner = _cfn_lint_scanner(tmp_path)
    target = tmp_path / "repo" / "template.yaml"
    target.write_text("AWSTemplateFormatVersion: '2010-09-09'\n", encoding="utf-8")
    return _raised(lambda: scanner.scan(target=target, target_type="source"))


# --------------------------------------------------------------------------- #
# cfn-nag
# --------------------------------------------------------------------------- #

#: A template the model reads (``CFN_TEMPLATE`` in test_cfn_nag_scanner_behavior.py).
_CFN_NAG_TEMPLATE = (
    "Resources:\n"
    "  MyRole:\n"
    "    Type: AWS::IAM::Role\n"
    "    Properties:\n"
    "      RoleName: placeholder-role\n"
)

#: A Resources mapping the model cannot represent (``UNMODELABLE_CFN`` there): a
#: failed target that is never handed to cfn_nag_scan.
_CFN_NAG_UNMODELABLE = "Resources:\n  Bad:\n    Type: 'invalid type with spaces'\n"


def _cfn_nag_no_template_output_read(tmp_path, monkeypatch):
    # Built as the fixtures of test_cfn_nag_scanner_behavior.py build it, with the
    # same two seams stood in for: the dependency check and the subprocess. The
    # converted tree holds a template the model rejects, counted as a failed target
    # without a run, and one the stand-in answers with no stdout. No template's
    # output was read, so scan() refuses the run with one of its two templates
    # unrendered; its own handler re-raises the refusal.
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    (context.work_dir / "printed-nothing.yaml").write_text(
        _CFN_NAG_TEMPLATE, encoding="utf-8"
    )
    (context.work_dir / "unmodelable.yaml").write_text(
        _CFN_NAG_UNMODELABLE, encoding="utf-8"
    )
    scanner = CfnNagScanner(context=context, config=CfnNagScannerConfig())
    with (
        patch.object(
            CfnNagScanner,
            "validate_plugin_dependencies",
            autospec=True,
            return_value=True,
        ),
        patch.object(
            CfnNagScanner,
            "_run_subprocess",
            autospec=True,
            return_value={"returncode": 0, "stdout": "", "stderr": ""},
        ),
    ):
        return _raised(
            lambda: scanner.scan(target=context.work_dir, target_type="converted")
        )


# --------------------------------------------------------------------------- #
# detect-secrets
# --------------------------------------------------------------------------- #


def _detect_secrets_scanner(tmp_path: Path) -> DetectSecretsScanner:
    """A scanner built as the ``plugin_context`` and ``scanner`` fixtures of
    test_detect_secrets_scanner_behavior.py build it."""
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True)
    return DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())


def _detect_secrets_in_worker(scanner: DetectSecretsScanner, work_dir: Path):
    """The worker step of a scan, given nothing to scan and no time limit."""
    return scanner._scan_in_worker(
        baseline=None,
        scan_paths=[],
        scan_settings_dict={},
        work_dir=work_dir,
        scan_timeout=None,
    )


def _detect_secrets_worker_directory_is_a_file(tmp_path, monkeypatch):
    # The directory scan() hands the worker for a source target, here a regular
    # file. The removals the worker makes before it writes its request refuse it,
    # so the scan stops before anything is written or started.
    scanner = _detect_secrets_scanner(tmp_path)
    results = Path(scanner.results_dir)
    results.mkdir(parents=True, exist_ok=True)
    work_dir = results / "source"
    work_dir.write_text("not a directory\n", encoding="utf-8")
    return _raised(lambda: _detect_secrets_in_worker(scanner, work_dir))


def _detect_secrets_worker_before_set_up(tmp_path, monkeypatch):
    # Construction, and scan() for each target, set up the collection the worker's
    # findings are read into. Without one the worker refuses before it touches its
    # directory or starts anything.
    scanner = _detect_secrets_scanner(tmp_path)
    scanner._secrets_collection = None
    return _raised(
        lambda: _detect_secrets_in_worker(scanner, tmp_path / "out" / "worker")
    )


# --------------------------------------------------------------------------- #
# npm-audit
# --------------------------------------------------------------------------- #


def _npm_audit_target_is_a_file(tmp_path, monkeypatch):
    # Built as the ``context`` fixture and ``_scanner`` of
    # test_npm_audit_probe_selection_and_report_shapes.py build it. A file where
    # the target directory should be: the emptiness probe's listing raises
    # NotADirectoryError, which scan() reads before its dependency check and
    # outside the handler around the audits.
    context = PluginContext(
        source_dir=tmp_path / "repo",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    scanner = NpmAuditScanner(context=context, config=NpmAuditScannerConfig())
    scanner.dependencies_satisfied = True
    target = context.source_dir / "package.json"
    target.write_text('{"name": "app"}\n', encoding="utf-8")
    return _raised(lambda: scanner.scan(target=target, target_type="source"))


CASES_CFN_LINT = [
    Case(
        "cfn-lint target that is a file",
        _cfn_lint_target_is_a_file,
        _drop_in(cfn_lint_module),
        ReasonCode.TARGET_UNREADABLE,
        holds=("target directory cannot be read",),
        never=("template.yaml", "Not a directory"),
    ),
]

CASES_CFN_NAG = [
    Case(
        "cfn-nag run with no template output read",
        _cfn_nag_no_template_output_read,
        _drop_in(cfn_nag_module),
        ReasonCode.NOT_EVALUATED,
        # One of the two printed nothing and the other was rejected before the tool
        # ran, so no template was evaluated: the sentence says so and says for how
        # many the tool printed nothing, where it said "1 of its 2 templates".
        holds=(
            "no rule was evaluated against any of its 2 templates",
            "its tool printed nothing for 1 of them",
        ),
        never=("printed-nothing.yaml",),
    ),
]

CASES_DETECT_SECRETS = [
    Case(
        "detect-secrets worker directory that is a file",
        _detect_secrets_worker_directory_is_a_file,
        _drop_in(detect_secrets_module),
        ReasonCode.WORK_DIRECTORY_REFUSED,
        holds=("link or not a directory",),
        never=("scanners/detect-secrets/source",),
    ),
    Case(
        "detect-secrets worker started before set-up",
        _detect_secrets_worker_before_set_up,
        _drop_in(detect_secrets_module),
        ReasonCode.SCAN_NOT_SET_UP,
        holds=("before the scanner was set up",),
    ),
]

CASES_NPM_AUDIT = [
    Case(
        "npm-audit target that is a file",
        _npm_audit_target_is_a_file,
        _drop_in(npm_audit_module),
        ReasonCode.TARGET_UNREADABLE,
        holds=("target directory cannot be read",),
        never=("package.json", "NotADirectoryError"),
    ),
]


# --------------------------------------------------------------------------- #
# syft: the reason it captures from the template's exit-code refusal
# --------------------------------------------------------------------------- #


def _syft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SyftScanner:
    """A syft scanner over ``tmp_path/src``, built as syft's own scan tests build it.

    ``_context`` and ``_scanner`` of
    tests/unit/plugin_modules/ash_builtin/test_syft_scan_paths_and_failures.py,
    offline as that module runs it. ``AshConfig()`` is what ``get_default_config()``
    returns when ASH_CONFIG names no file, so a variable in the runner's environment
    cannot change the case.

    The process temporary directory is moved under ``tmp_path``: ``scan()`` and
    ``scan_image()`` write the empty config they hand syft there
    (``tool_config_trust.empty_tool_config``). It is made 0700 because that writer
    refuses a directory another account could change
    (``tool_config_dir._changeable_by_others``).
    """
    monkeypatch.setenv("ASH_OFFLINE", "YES")
    private = tmp_path / "tmp"
    private.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    output = tmp_path / "out"
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=output,
        work_dir=output / ASH_WORK_DIR_NAME,
        config=AshConfig(),
    )
    for path in (context.source_dir, context.output_dir, context.work_dir):
        path.mkdir(parents=True, exist_ok=True)
    (context.source_dir / "requirements.txt").write_text(
        "requests==2.19.0\n", encoding="utf-8"
    )
    scanner = SyftScanner(
        context=context,
        config=SyftScannerConfig(options=SyftScannerConfigOptions()),
    )
    scanner.dependencies_satisfied = True
    return scanner


def _syft_refused(scanner: SyftScanner, scan: Callable[[], object]) -> BaseException:
    """What ``scan`` raises when syft's run exits 7 and the subprocess layer flagged
    nothing.

    The template's ``_refuse_rejected_exit_code`` refuses the code (syft accepts 0
    only) with a reason of its own. syft's handler reads that reason inside its
    ``except`` block and raises its own error after the block, so the error it
    raises keeps the template's as neither cause nor context: the reason reaches it
    only by the hand-over, which is what the control removes.
    """
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(
            scanner,
            "_run_subprocess",
            return_value={"returncode": 7, "stdout": "", "stderr": ""},
        ),
    ):
        return _raised(scan)


def _syft_scan_exit_code(tmp_path, monkeypatch):
    scanner = _syft(tmp_path, monkeypatch)
    source = Path(scanner.context.source_dir)
    return _syft_refused(
        scanner, lambda: scanner.scan(target=source, target_type="source")
    )


def _syft_saved_image(tmp_path: Path) -> Path:
    """A saved-image tarball holding only a manifest, as ``_archive`` of
    tests/unit/plugin_modules/ash_builtin/test_syft_repairs_its_sbom.py writes one.
    The stereoscope target reads its member names only
    (``image_tool_targets.archive_scheme``)."""
    path = tmp_path / "image.tar"
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"[]"))
    return path


def _syft_image_scan_exit_code(tmp_path, monkeypatch):
    # A saved archive, not a reference: offline, a reference is skipped before the
    # tool would run (ScannerPluginBase._image_not_scanned_reason).
    scanner = _syft(tmp_path, monkeypatch)
    image = ImageLocator(oci_archive=_syft_saved_image(tmp_path))
    return _syft_refused(scanner, lambda: scanner.scan_image(image))


CASES_SYFT = [
    Case(
        "syft scan that passes on the template's exit-code refusal",
        _syft_scan_exit_code,
        _drop_in(syft_module),
        ReasonCode.EXIT_CODE_REJECTED,
        holds=("exited with code 7",),
        never=("SyftScanner.stderr.log",),
    ),
    Case(
        "syft image scan that passes on the template's exit-code refusal",
        _syft_image_scan_exit_code,
        _drop_in(syft_module),
        ReasonCode.EXIT_CODE_REJECTED,
        holds=("exited with code 7",),
        never=("SyftScanner.stderr.log",),
    ),
]


# --------------------------------------------------------------------------- #
# ferret-scan: the results file it reads
# --------------------------------------------------------------------------- #


def _ferret_scan_leaving(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, written: bytes
) -> BaseException:
    """``scan()`` with a ferret-scan double that leaves ``written`` as its results
    file and exits 0.

    ``_scanner`` and ``_scan_with_results`` of
    tests/unit/plugin_modules/ash_ferret_plugins/test_ferret_results_handling.py,
    with a real context in place of that directory's MagicMock fixture, as
    test_ferret_command_records_hide_env_read_values.py builds one. The temporary
    directory is moved under ``tmp_path`` as for syft: with no bundled config the
    scan writes an empty one there (``FerretScanScanner._empty_config_file``).
    """
    private = tmp_path / "tmp"
    private.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.txt").write_text("hello\n", encoding="utf-8")
    output = tmp_path / "out"
    output.mkdir()
    scanner = FerretScanScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / ASH_WORK_DIR_NAME,
            config=AshConfig(),
        ),
        config=FerretScannerConfig(options=FerretScannerConfigOptions()),
    )
    scanner.dependencies_satisfied = True

    def run(command, results_dir, **kwargs):
        Path(results_dir, "ferret-scan.sarif").write_bytes(written)
        return {"stdout": "", "stderr": "", "returncode": 0}

    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(scanner, "_run_subprocess", side_effect=run),
        patch.object(scanner, "_plugin_log"),
    ):
        return _raised(lambda: scanner.scan(target=source, target_type="source"))


def _ferret_results_not_json(tmp_path, monkeypatch):
    # Cut off mid-document, so json.loads raises and ferret's own JSONDecodeError
    # handler refuses the file.
    return _ferret_scan_leaving(
        tmp_path, monkeypatch, b'{"version": "2.1.0", "runs": ['
    )


def _ferret_results_empty(tmp_path, monkeypatch):
    # read_json_tolerant reads an empty file as None, which ferret refuses as empty.
    return _ferret_scan_leaving(tmp_path, monkeypatch, b"")


CASES_FERRET = [
    Case(
        "ferret-scan results file that is not valid JSON",
        _ferret_results_not_json,
        _drop_in(ferret_module),
        ReasonCode.RESULTS_UNREADABLE,
        holds=("not valid JSON",),
    ),
    Case(
        "ferret-scan results file that is empty",
        _ferret_results_empty,
        _drop_in(ferret_module),
        ReasonCode.RESULTS_EMPTY,
        holds=("empty",),
    ),
]


# --------------------------------------------------------------------------- #
# guarddog: the summary refusal after a target it did not complete
# --------------------------------------------------------------------------- #


def _guarddog_offline_verify(tmp_path, monkeypatch):
    """A requirements file under ``options.verify`` while ASH is offline.

    The refusal ``test_verify_offline_is_not_attempted_and_is_an_error`` of
    tests/unit/plugin_modules/ash_guarddog_plugins/test_guarddog_scanner.py drives,
    built as that module's ``_scanner`` builds the scanner, over a tree with no
    package root: nothing is staged and GuardDog is not invoked at all, which the
    stand-in for ``_run_subprocess`` checks. The verify target is counted as failed
    and the summary after the loop refuses the run.

    The process temporary directory is moved under ``tmp_path``: ``_staging_parent``
    makes its staging directory there, and the scan removes it.
    """
    monkeypatch.setenv("ASH_OFFLINE", "true")
    private = tmp_path / "tmp"
    private.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    repo = tmp_path / "src"
    repo.mkdir()
    (repo / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    output = tmp_path / "out"
    output.mkdir()
    scanner = GuardDogScanner(
        context=PluginContext(
            source_dir=repo,
            output_dir=output,
            work_dir=output / ASH_WORK_DIR_NAME,
            config=AshConfig(),
        ),
        config=GuardDogScannerConfig(
            enabled=True,
            options=GuardDogScannerConfigOptions(verify=True, ecosystems=["pypi"]),
        ),
    )
    scanner.dependencies_satisfied = True
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_run_subprocess", return_value={"returncode": 1}) as run,
    ):
        error = _raised(lambda: scanner.scan(target=repo, target_type="source"))
    # By the command only: a call's env is the process environment.
    assert run.call_count == 0, [
        call.kwargs.get("command") for call in run.call_args_list
    ]
    return error


CASES_GUARDDOG = [
    Case(
        "guarddog verify not attempted offline",
        _guarddog_offline_verify,
        _drop_in(guarddog_module),
        ReasonCode.TARGETS_FAILED,
        holds=("failed on 1 of its 1 targets",),
        never=("requirements.txt", "ASH_OFFLINE"),
    ),
]


# --------------------------------------------------------------------------- #
# hadolint: one run's report, and the response of a run
# --------------------------------------------------------------------------- #


def _hadolint(tmp_path: Path) -> HadolintScanner:
    """A hadolint scanner as tests/unit/plugin_modules/ash_hadolint_plugins/
    test_hadolint_scanner_behavior.py builds one
    (``TestScan.test_output_directory_inside_the_source_is_not_scanned``)."""
    source = tmp_path / "src"
    source.mkdir()
    output = tmp_path / "out"
    return HadolintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / ASH_WORK_DIR_NAME,
            config=AshConfig(),
        ),
        config=HadolintScannerConfig(enabled=True),
    )


def _hadolint_wrote_no_report(tmp_path, monkeypatch):
    # The reading of one run's stdout is a static method: a run that exited 0 and
    # printed nothing.
    return _raised(
        lambda: HadolintScanner._parse_sarif(
            {"returncode": 0, "stdout": "", "stderr": ""}, IngestRecord()
        )
    )


def _hadolint_config_not_parsed(tmp_path, monkeypatch):
    # hadolint reports a config file it cannot parse on stderr, exits 0 and runs with
    # its defaults; the check of the run's response refuses it, quoting the path and
    # what hadolint said.
    scanner = _hadolint(tmp_path)
    response = {
        "returncode": 0,
        "stdout": "",
        "stderr": (
            f"{hadolint_module._CONFIG_PARSE_ERROR_MARKER}: "
            "planted-line-hadolint-printed"
        ),
    }
    config_file = tmp_path / "shared" / "team-hadolint.yaml"
    return _raised(lambda: scanner._check_sarif_response(response, None, config_file))


CASES_HADOLINT = [
    Case(
        "hadolint run that wrote no report",
        _hadolint_wrote_no_report,
        _drop_in(hadolint_module),
        ReasonCode.RESULTS_EMPTY,
        holds=("wrote no report",),
    ),
    Case(
        "hadolint config file it could not parse",
        _hadolint_config_not_parsed,
        _drop_in(hadolint_module),
        ReasonCode.CONFIG_FILE_REFUSED,
        holds=("could not be parsed",),
        never=("team-hadolint.yaml", "planted-line-hadolint-printed"),
    ),
]


# --------------------------------------------------------------------------- #
# snyk-code
# --------------------------------------------------------------------------- #


def _snyk_scanner(tmp_path: Path, output_dir: Path) -> tuple[SnykCodeScanner, Path]:
    """A snyk-code scanner over ``tmp_path/src``, and that directory.

    Built as the snyk-code tests build one: the ``context`` fixture of
    ``test_snyk_tree_exclusion_files.py``, with the output directory where the
    case puts it (inside the tree, as
    ``test_the_same_layout_with_a_directory_is_refused_by_snyk_code_by_its_path``
    in ``test_snyk_code_scanner_behavior.py`` puts it). Each case calls a refusal
    that runs before snyk would be started, so no binary, token or run is stood in.
    """
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.js").write_text("const a = 1;\n", encoding="utf-8")
    output_dir.mkdir(parents=True)
    context = PluginContext(
        source_dir=source, output_dir=output_dir, config=get_default_config()
    )
    return SnykCodeScanner(context=context, config=SnykCodeScannerConfig()), source


def _snyk_output_dir_inside(tmp_path, monkeypatch):
    # ASH's default layout: the output directory inside the tree snyk would upload.
    output = tmp_path / "src" / ".ash" / "ash_output"
    scanner, source = _snyk_scanner(tmp_path, output)
    return _raised(lambda: scanner._refuse_output_dir_inside(source))


def _snyk_link_leaving(tmp_path, monkeypatch):
    scanner, source = _snyk_scanner(tmp_path, tmp_path / "out")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("not for upload\n", encoding="utf-8")
    _symlink_or_skip(source / "creds-link.txt", outside / "secret.txt")
    return _raised(lambda: scanner._refuse_links_leaving(source))


def _snyk_ignored_files(tmp_path, monkeypatch):
    # Two files one ignore path of the operator's names, as the tree of
    # test_snyk_ignored_files_are_not_uploaded.py holds them.
    scanner, source = _snyk_scanner(tmp_path, tmp_path / "out")
    vendored = source / "thirdparty"
    vendored.mkdir()
    for name in ("lib.js", "other.js"):
        (vendored / name).write_text("const b = 2;\n", encoding="utf-8")
    ignore_paths = [IgnorePathWithReason(path="thirdparty/**", reason="vendored")]
    return _raised(lambda: scanner._refuse_ignored_files(source, ignore_paths))


# --------------------------------------------------------------------------- #
# trivy-repo
# --------------------------------------------------------------------------- #

#: What a trivy-repo scan reads from the environment that could fail it at another
#: site first, or start a tool: ASH's offline mode, under which the scan runs
#: ``trivy repository --help`` to read trivy's default misconfiguration scanners,
#: and trivy's own input files and scope.
_TRIVY_REPO_ENV = (
    "ASH_OFFLINE",
    "TRIVY_CONFIG",
    "TRIVY_IGNOREFILE",
    "TRIVY_SECRET_CONFIG",
    "TRIVY_SCANNERS",
    "TRIVY_SKIP_DIRS",
    "TRIVY_SKIP_FILES",
    "TRIVY_MISCONFIG_SCANNERS",
)


def _trivy_repo_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> TrivyRepoScanner:
    """A trivy-repo scanner over ``tmp_path/src`` whose dependencies read as met.

    Built as ``_scanner`` in ``test_trivy_repo_scan_lifecycle.py`` builds one, with
    what that module's ``_online`` fixture clears cleared here too.
    """
    for name in _TRIVY_REPO_ENV:
        monkeypatch.delenv(name, raising=False)
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    for path in (context.source_dir, context.output_dir, context.work_dir):
        path.mkdir(parents=True, exist_ok=True)
    (context.source_dir / "requirements.txt").write_text(
        "requests==2.19.0\n", encoding="utf-8"
    )
    scanner = TrivyRepoScanner(
        context=context,
        config=TrivyRepoScannerConfig(
            options=TrivyRepoScannerConfigOptions(ignore_unfixed=False)
        ),
    )
    scanner.dependencies_satisfied = True
    return scanner


def _trivy_repo_scan(
    scanner: TrivyRepoScanner, response: dict, results: Optional[bytes] = None
) -> object:
    """``scan()`` with ``_pre_scan`` passed and the tool a stand-in that starts
    nothing: it writes ``results`` to the ``--output`` path when given, and answers
    ``response``. ``_run_subprocess`` is replaced whole, so the content-database
    update trivy-repo's own version of it makes before the run is not made either.
    """

    def run(command, results_dir=None, env=None, timeout=None, **kwargs):
        if results is not None:
            Path(command[command.index("--output") + 1]).write_bytes(results)
        return response

    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_run_subprocess", side_effect=run),
    ):
        return scanner.scan(
            target=Path(scanner.context.source_dir), target_type="source"
        )


def _trivy_repo_exit_code_handed_on(tmp_path, monkeypatch):
    # The template's refusal of the exit code (trivy-repo accepts 0 alone) is the
    # failure. trivy-repo's handler reads its reason inside the except block and
    # gives it to the error it raises after the block, which keeps the refusal as
    # neither its cause nor its context.
    scanner = _trivy_repo_scanner(tmp_path, monkeypatch)
    return _raised(
        lambda: _trivy_repo_scan(scanner, {"returncode": 7, "stdout": "", "stderr": ""})
    )


def _trivy_repo_results_empty(tmp_path, monkeypatch):
    scanner = _trivy_repo_scanner(tmp_path, monkeypatch)
    return _raised(
        lambda: _trivy_repo_scan(
            scanner, {"returncode": 0, "stdout": "", "stderr": ""}, results=b""
        )
    )


CASES_SNYK_CODE = [
    Case(
        "snyk-code target that holds the output directory",
        _snyk_output_dir_inside,
        _drop_in(snyk_module),
        ReasonCode.UPLOAD_REFUSED,
        holds=("output directory is inside the scanned tree",),
        never=(".ash/ash_output", "ash_output"),
    ),
    Case(
        "snyk-code target holding a link that leaves it",
        _snyk_link_leaving,
        _drop_in(snyk_module),
        ReasonCode.UPLOAD_REFUSED,
        holds=("a link that leaves the scanned tree",),
        never=("creds-link",),
    ),
    Case(
        "snyk-code target holding files the ignore paths leave out",
        _snyk_ignored_files,
        _drop_in(snyk_module),
        ReasonCode.UPLOAD_REFUSED,
        holds=("2 file(s)", "ignore_paths"),
        never=("thirdparty", "lib.js"),
    ),
]

CASES_TRIVY_REPO = [
    Case(
        "trivy-repo exit code the template refused, its reason handed on",
        _trivy_repo_exit_code_handed_on,
        _drop_in(trivy_repo_module),
        ReasonCode.EXIT_CODE_REJECTED,
        holds=("exited with code 7",),
        never=("success_exit_codes", "stderr.log"),
    ),
    Case(
        "trivy-repo results file empty",
        _trivy_repo_results_empty,
        _drop_in(trivy_repo_module),
        ReasonCode.RESULTS_EMPTY,
        holds=("empty",),
        never=("Trivy scan failed", "trivy's"),
    ),
]


# --------------------------------------------------------------------------- #
# The cases
# --------------------------------------------------------------------------- #

CASES = [
    *TEMPLATE_CASES,
    *CASES_GITLEAKS,
    *CASES_CHECKOV,
    *CASES_ACTIONLINT,
    *CASES_CFN_GUARD,
    *CASES_CFN_LINT,
    *CASES_CFN_NAG,
    *CASES_DETECT_SECRETS,
    *CASES_NPM_AUDIT,
    *CASES_SYFT,
    *CASES_FERRET,
    *CASES_GUARDDOG,
    *CASES_HADOLINT,
    *CASES_SNYK_CODE,
    *CASES_TRIVY_REPO,
]


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_the_failure_names_its_reason(case, tmp_path, monkeypatch):
    error = case.scenario(tmp_path, monkeypatch)

    _reason(error, case.code, holds=case.holds, never=case.never)


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_control_a_site_with_its_reason_removed_fails_its_case(
    case, tmp_path, monkeypatch
):
    # The run that keeps its reason, first, in a directory of its own: the control
    # has to fail at the same site, with the same error, and not at any other
    # raise of the module the drop-in touched.
    kept_dir = tmp_path / "kept"
    kept_dir.mkdir()
    kept = case.scenario(kept_dir, monkeypatch)
    kept_site = _site_of(kept, dropped=False)
    assert kept_site is not None, "the run that keeps its reason has no site"

    case.drop(monkeypatch)
    dropped_dir = tmp_path / "dropped"
    dropped_dir.mkdir()

    error = case.scenario(dropped_dir, monkeypatch)

    assert reason_of(error) is None, "the control left a reason in place"
    assert _came_from_a_dropped_site(error), (
        f"the case failed before it reached the site: {type(error).__name__}"
    )
    dropped_site = _site_of(error, dropped=True)
    assert dropped_site is not None
    # The two runs sit in directories of their own, and some sites name one in their
    # text: compared with the directory each run used written the same way.
    dropped_text = str(dropped_site).replace(str(dropped_dir), "<dir>")
    kept_text = str(kept_site).replace(str(kept_dir), "<dir>")
    assert dropped_text == kept_text, (
        "the control failed at another site than the case it controls",
        dropped_text,
        kept_text,
    )
    assert isinstance(dropped_site, type(kept_site)) or isinstance(
        kept_site, type(dropped_site)
    ), (type(dropped_site).__name__, type(kept_site).__name__)
    with pytest.raises(AssertionError):
        _reason(error, case.code, holds=case.holds, never=case.never)


# --------------------------------------------------------------------------- #
# The check itself
# --------------------------------------------------------------------------- #


class TestTheCheckCanFail:
    def test_an_error_with_no_reason_fails_it(self):
        with pytest.raises(AssertionError, match="carries no reason"):
            _reason(ScannerError("plain"), ReasonCode.RUN_FAILED)

    def test_another_code_fails_it(self):
        error = ScannerError("x", reason=FailureReason(ReasonCode.TIMED_OUT))
        with pytest.raises(AssertionError):
            _reason(error, ReasonCode.NO_PLUGIN_CONTEXT)

    def test_a_sentence_without_what_it_must_say_fails_it(self):
        error = ScannerError(
            "x", reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out")
        )
        with pytest.raises(AssertionError):
            _reason(error, ReasonCode.TIMED_OUT, holds=("killed after",))

    def test_a_sentence_with_what_it_must_not_say_fails_it(self):
        # The message holds the text too, so only the sentence can fail the check.
        error = ScannerError(
            "it timed out after 5 s",
            reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out after 5 s"),
        )
        with pytest.raises(AssertionError):
            _reason(error, ReasonCode.TIMED_OUT, never=("5 s",))

    def test_a_message_without_what_the_sentence_leaves_out_fails_it(self):
        error = ScannerError(
            "it timed out", reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out")
        )
        with pytest.raises(AssertionError, match="the message lacks"):
            _reason(error, ReasonCode.TIMED_OUT, never=("5 s",))

    def test_a_message_with_what_the_sentence_leaves_out_passes_it(self):
        error = ScannerError(
            "it timed out after 5 s",
            reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out"),
        )

        reason = _reason(error, ReasonCode.TIMED_OUT, never=("5 s",))

        assert reason.sentence == "it timed out"

    def test_what_only_the_cause_says_is_not_the_message(self):
        inner = ScannerError("the path /a/b was refused")
        try:
            try:
                raise inner
            except ScannerError:
                raise ScannerError(
                    "wrapper",
                    reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out"),
                )
        except ScannerError as outer:
            error = outer

        assert error.__context__ is inner
        with pytest.raises(AssertionError, match="the message lacks"):
            _reason(error, ReasonCode.TIMED_OUT, never=("/a/b",))

    def test_the_dropped_error_keeps_no_reason_whatever_it_is_given(self):
        error = _DropsTheReason(
            "x", reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out")
        )

        assert reason_of(error) is None

    def test_the_dropped_error_forwards_a_keyword_it_does_not_drop(self):
        with pytest.raises(TypeError, match="unexpected keyword"):
            _DropsTheReason("x", not_a_keyword=1)

    def test_a_failed_assertion_inside_the_action_is_not_returned_as_its_error(self):
        def asserts_false():
            assert False, "the action's own assertion"

        with pytest.raises(AssertionError, match="the action's own assertion"):
            _raised(asserts_false)

    def test_an_action_that_returns_is_not_an_error(self):
        with pytest.raises(_DidNotFail):
            _raised(lambda: None)

    def test_the_site_of_a_wrapped_error_is_the_innermost_link(self):
        inner = ScannerError(
            "inner", reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out")
        )
        try:
            try:
                raise inner
            except ScannerError:
                raise ScannerError(
                    "wrapper", reason=FailureReason(ReasonCode.RUN_FAILED)
                )
        except ScannerError as outer:
            error = outer

        assert _site_of(error, dropped=False) is inner

    def test_the_dropped_site_of_a_wrapped_error_is_the_innermost_drop(self):
        inner = _DropsTheReason("inner")
        try:
            try:
                raise inner
            except ScannerError:
                raise _DropsTheReason("wrapper")
        except ScannerError as outer:
            error = outer

        assert _site_of(error, dropped=True) is inner
        assert _came_from_a_dropped_site(error)

    def test_a_context_that_from_none_suppressed_is_no_link(self):
        inner = ScannerError(
            "inner", reason=FailureReason(ReasonCode.TIMED_OUT, "it timed out")
        )
        try:
            try:
                raise inner
            except ScannerError:
                raise ScannerError("wrapper") from None
        except ScannerError as outer:
            error = outer

        assert inner not in list(_links(error))
        assert reason_of(error) is None


class TestTheCodesThisChangeAdds:
    """The constants the cases name are the ones ``core/exceptions.py`` defines."""

    @pytest.mark.parametrize(("name", "code"), sorted(NEW_CODES.items()))
    def test_the_code_is_defined_with_the_string_the_cases_name(self, name, code):
        assert getattr(_ReasonCode, name, None) == code

    @pytest.mark.parametrize(("name", "code"), sorted(NEW_CODES.items()))
    def test_the_code_reads_as_a_code_and_has_a_short_default_sentence(
        self, name, code
    ):
        assert is_reason_code(code)
        assert code in DEFAULT_SENTENCES, f"{code} has no default sentence"
        assert is_short_reason(DEFAULT_SENTENCES[code]), DEFAULT_SENTENCES[code]

    def test_no_two_of_them_name_the_same_string(self):
        assert len(set(NEW_CODES.values())) == len(NEW_CODES)


class TestTheTemplateNamesAMissingResultsFileOnlyWhenItIsOne:
    """What ``scan()`` and ``scan_image()`` add to the error of a missing file.

    The error's text and type stay as they were. Only the reason is new, and it is
    given for one situation: the tool started, the error is the absence of a file,
    and the results file is what is absent. Every other error is left to the reasons
    the raise sites recorded, to the scan phase's own readings, or to none.
    """

    def test_a_results_file_the_tool_never_wrote_after_it_started(self, tmp_path):
        scanner = _template_scanner(tmp_path)

        reason = scanner._scan_failure_reason(
            FileNotFoundError(2, "No such file"), tmp_path / "absent.sarif", True
        )

        assert reason == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)

    def test_a_tool_that_never_started_has_no_results_file_to_miss(self, tmp_path):
        scanner = _template_scanner(tmp_path)

        reason = scanner._scan_failure_reason(
            FileNotFoundError(2, "No such file"), tmp_path / "absent.sarif", False
        )

        assert reason is None

    def test_a_file_that_is_there_is_not_the_one_that_is_absent(self, tmp_path):
        scanner = _template_scanner(tmp_path)
        present = _results_file(tmp_path, b"{}")

        reason = scanner._scan_failure_reason(
            FileNotFoundError(2, "No such file"), present, True
        )

        assert reason is None

    def test_a_dangling_link_where_the_file_belongs_is_not_an_absent_file(
        self, tmp_path
    ):
        scanner = _template_scanner(tmp_path)
        link = tmp_path / "results.sarif"
        _symlink_or_skip(link, tmp_path / "nowhere")

        reason = scanner._scan_failure_reason(
            FileNotFoundError(2, "No such file"), link, True
        )

        assert reason is None

    def test_a_run_with_no_results_path_has_none_to_miss(self, tmp_path):
        scanner = _template_scanner(tmp_path)

        reason = scanner._scan_failure_reason(
            FileNotFoundError(2, "No such file"), None, True
        )

        assert reason is None

    def test_an_error_that_is_not_the_absence_of_a_file_gets_no_reason(self, tmp_path):
        scanner = _template_scanner(tmp_path)

        reason = scanner._scan_failure_reason(
            ValueError("not a file"), tmp_path / "absent.sarif", True
        )

        assert reason is None

    def test_an_absent_file_error_that_already_names_a_reason_gets_no_second_one(
        self, tmp_path
    ):
        """The one error that reaches the guard is a missing-file error that carries a
        reason: a ``ScannerError`` is no ``FileNotFoundError``, so it returns None
        before the guard is read, and a test over one passes with the guard gone.
        Here the error is the absence of a file, the tool started, and the results
        path is empty, so the only thing that stops ``results_not_written`` is the
        reason already on the chain."""
        scanner = _template_scanner(tmp_path)
        named = ScannerError("x", reason=FailureReason(ReasonCode.TIMED_OUT))
        missing = FileNotFoundError(2, "No such file")
        missing.__cause__ = named

        reason = scanner._scan_failure_reason(missing, tmp_path / "absent.sarif", True)

        assert reason is None
        assert reason_of(missing) == FailureReason(ReasonCode.TIMED_OUT)

    def test_control_the_same_absent_file_error_with_no_reason_on_it_gets_one(
        self, tmp_path
    ):
        """The same call over the same path, with no reason on the chain, is the case
        the template names ``results_not_written``: the guard above is what differs."""
        scanner = _template_scanner(tmp_path)
        missing = FileNotFoundError(2, "No such file")
        missing.__cause__ = ValueError("an error that names no reason")

        reason = scanner._scan_failure_reason(missing, tmp_path / "absent.sarif", True)

        assert reason == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)

    def test_the_file_error_a_scan_raises_keeps_its_text_and_type_with_the_reason(
        self, tmp_path, monkeypatch
    ):
        error = _template_results_never_written(tmp_path, monkeypatch)

        assert type(error) is ScannerError
        assert isinstance(error.__context__, FileNotFoundError)
        assert reason_of(error) == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)
