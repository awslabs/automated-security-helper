# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Scanners that override ``scan()``, built over a tool run the test answers.

A test of what an overriding scanner's failure says on its row has to drive that
scanner's own ``scan()`` through ``ScannerExecutor._execute_scanner``, with the tool
replaced by a stand-in that runs nothing. Each builder here makes one scanner the way
that scanner's own tests make one, installs the stand-in as its ``_run_subprocess``,
and answers with ``response``.

The stand-in records the response the way ``_run_subprocess`` records one it hands
back (``recorded``): the exit code is folded into the scanner's, and each recorder
runs. So when the scanner's own ``scan()`` reads the run, it finds the flag and the
code that a real run of that kind leaves.

A scanner whose tool writes a results file takes the bytes it is to leave there
(``written``), or None for a tool that exits without writing one.

detect-secrets runs no tool of its own: it starts a worker through the process runner
and reads the file the worker writes. Its builder stands in for that call instead of
``_run_subprocess``, and the worker's file is the one ``written`` names.
"""

from __future__ import annotations

import io
import shutil
import tarfile
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.asset import Asset, ImageLocator
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.exceptions import (
    DEFAULT_SENTENCES,
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    actionlint_scanner as actionlint_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.actionlint_scanner import (
    ActionlintScanner,
    ActionlintScannerConfig,
    ActionlintScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    WORKER_OUTPUT_FILE_NAME,
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
    SyftScanner,
    SyftScannerConfig,
)
from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
    FerretScannerConfig,
    FerretScannerConfigOptions,
    FerretScanScanner,
)
from automated_security_helper.plugin_modules.ash_hadolint_plugins import (
    hadolint_scanner as hadolint_module,
)
from automated_security_helper.plugin_modules.ash_hadolint_plugins.hadolint_scanner import (
    HadolintScanner,
    HadolintScannerConfig,
    HadolintScannerConfigOptions,
)
from automated_security_helper.plugin_modules.ash_snyk_plugins import (
    snyk_code_scanner as snyk_module,
)
from automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner import (
    SnykCodeScanner,
    SnykCodeScannerConfig,
)
from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScanner,
    TrivyRepoScannerConfig,
    TrivyRepoScannerConfigOptions,
)
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.config_trust import record_provenance

#: The workflow files the actionlint tests lint, in the tests' own data directory.
ACTIONLINT_REPO = (
    Path(__file__).resolve().parents[2]
    / "test_data"
    / "scanners"
    / "actionlint"
    / "repo"
)

SARIF_OUTPUT_FLAG = "--sarif-file-output="

#: The response ``_run_subprocess`` hands back for each flag a run can keep, shaped as
#: the runner builds it: a cancelled run and a rejected result return no code of the
#: tool's, and a tool a signal ended returns the negative number of the signal.
FLAGGED_RESPONSES: Dict[str, Dict[str, Any]] = {
    "cancelled": {
        "stdout": "",
        "stderr": "",
        "returncode": None,
        "cancelled": True,
        "error": "the scan was cancelled",
    },
    "result_rejected": {
        "stdout": "",
        "stderr": "",
        "returncode": None,
        "result_rejected": True,
        "error": "the run's result was rejected",
    },
    "signaled": {
        "stdout": "",
        "stderr": "",
        "returncode": -9,
        "signaled": True,
        "signal": 9,
        "error": "the tool ended on SIGKILL (signal 9), a signal ASH did not send",
    },
}

#: What the scan phase says for a run that kept each flag when no raise site recorded a
#: reason: the code the flag names, and its sentence. ``cancelled`` and
#: ``result_rejected`` read the code's default sentence; a tool ended by a signal reads
#: the sentence ``_kept_flag_reason`` gives it.
FLAG_REASONS: Dict[str, Tuple[str, str]] = {
    "cancelled": (ReasonCode.CANCELLED, DEFAULT_SENTENCES[ReasonCode.CANCELLED]),
    "result_rejected": (
        ReasonCode.RESULT_REJECTED,
        DEFAULT_SENTENCES[ReasonCode.RESULT_REJECTED],
    ),
    "signaled": (
        ReasonCode.DID_NOT_FINISH,
        "its tool was ended by a signal ASH did not send",
    ),
}


def recorded(scanner: Any, response: Dict[str, Any]) -> Dict[str, Any]:
    """``response``, after ``_run_subprocess`` has recorded it as it records a run.

    The exit code is folded into the scanner's (``_process_command_response``), then
    each recorder runs (``_record_response``): the kept flag, the post-run error, the
    timeout, the spawn failure.
    """
    answered = dict(response)
    scanner._process_command_response(answered)
    scanner._record_response(answered, None, set())
    return answered


def row_of(
    scanner: Any,
    source: Path,
    name: str,
    monkeypatch: pytest.MonkeyPatch,
    kind: str = "source",
):
    """The row ``ScannerExecutor`` builds for ``scanner`` over ``source``.

    The executor is the real one. Its content-database check is set aside: it runs a
    scanner's own binary, which a unit leg never starts. ``kind`` is the target's
    type: ``"image"`` runs the scanner's ``scan_image()`` over the context's asset.
    """
    executor = ScannerExecutor(
        plugin_context=scanner.context,
        progress_display=MagicMock(),
        scanner_tasks=[],
    )
    monkeypatch.setattr(
        executor, "_assess_content_databases", lambda *args, **kwargs: None
    )
    (row,) = executor._execute_scanner(name, scanner, [{"path": source, "type": kind}])
    return row


@contextmanager
def ending_where_the_tool_left_no_results_file() -> Iterator[None]:
    """Let a scan end in the refusal of a run that left no results file.

    For a test that reads what a scan handed its tool (the argv, the environment)
    and stands in a tool that writes nothing. Such a run is refused as
    ``results_not_written``, which these tests do not look at, so that one refusal is
    let go. Any other error goes on up.
    """
    try:
        yield
    except ScannerError as error:
        if reason_of(error) != FailureReason(ReasonCode.RESULTS_NOT_WRITTEN):
            raise


def build_actionlint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: Dict[str, Any]
) -> Tuple[ActionlintScanner, Path]:
    """An actionlint scanner over the tests' workflow repository, and that directory.

    Built as ``test_actionlint_scanner.py`` builds one: the config as the scanned
    tree's own, actionlint found on PATH under a fake name, and the run answered by
    ``response``.
    """
    source = tmp_path / "repo"
    shutil.copytree(ACTIONLINT_REPO, source)
    monkeypatch.setattr(
        actionlint_module,
        "find_absolute_executable",
        lambda name: "/opt/fake/bin/actionlint" if name == "actionlint" else None,
    )
    config = get_default_config()
    record_provenance(
        config,
        in_tree=[source / ".ash.yaml"],
        trusted=AshConfig(),
        config_overrides=[],
    )
    output = tmp_path / "ash_output"
    scanner = ActionlintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=ActionlintScannerConfig(
            enabled=True,
            options=ActionlintScannerConfigOptions(severity_threshold="MEDIUM"),
        ),
    )
    monkeypatch.setattr(
        scanner,
        "_run_subprocess",
        lambda command, **kwargs: recorded(scanner, response),
    )
    return scanner, source


def build_hadolint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: Dict[str, Any]
) -> Tuple[HadolintScanner, Path]:
    """A hadolint scanner over a tree holding one Dockerfile, and that directory.

    Built as ``test_hadolint_scanner_behavior.py`` builds one: the options from the
    operator, hadolint found on PATH under a fake name, and the run answered by
    ``response``.
    """
    source = tmp_path / "src"
    source.mkdir()
    (source / "Dockerfile").write_text("FROM ubuntu:latest\n", encoding="utf-8")
    (source / "app.py").write_text("print(1)\n", encoding="utf-8")
    monkeypatch.setattr(
        hadolint_module, "find_executable", lambda command: f"/fake/bin/{command}"
    )
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig())
    output = tmp_path / "out"
    scanner = HadolintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=HadolintScannerConfig(
            enabled=True, options=HadolintScannerConfigOptions()
        ),
    )
    monkeypatch.setattr(
        scanner,
        "_run_subprocess",
        lambda command, **kwargs: recorded(scanner, response),
    )
    return scanner, source


def build_snyk_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Dict[str, Any],
    written: Optional[bytes] = None,
) -> Tuple[SnykCodeScanner, Path]:
    """A snyk-code scanner over a tree holding one JavaScript file, and that directory.

    Built as ``test_snyk_code_scanner_behavior.py`` builds one: snyk found on PATH
    under a fake name, a token in the environment, and the run answered by
    ``response``. The stand-in writes ``written`` where snyk is told to write its
    SARIF, as that file's tests derive the path from the argv they receive.
    """
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    context.source_dir.mkdir(parents=True)
    context.output_dir.mkdir(parents=True)
    context.work_dir.mkdir(parents=True)
    (context.source_dir / "app.js").write_text(
        "const token = 'placeholder';\n", encoding="utf-8"
    )
    fake_binary = tmp_path / "bin" / "snyk"
    fake_binary.parent.mkdir(parents=True, exist_ok=True)
    fake_binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(snyk_module, "find_executable", lambda name: str(fake_binary))
    monkeypatch.setenv("SNYK_TOKEN", "placeholder-token")
    scanner = SnykCodeScanner(context=context, config=SnykCodeScannerConfig())

    def run(command, **kwargs):
        if written is not None:
            destination = next(
                str(arg).split("=", 1)[1]
                for arg in command
                if str(arg).startswith(SARIF_OUTPUT_FLAG)
            )
            Path(destination).write_bytes(written)
        return recorded(scanner, response)

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, context.source_dir


def build_ferret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Dict[str, Any],
    written: Optional[bytes] = None,
) -> Tuple[FerretScanScanner, Path]:
    """A ferret-scan scanner over a tree holding one text file, and that directory.

    Built as ``_ferret_scan_leaving`` of ``test_remaining_failures_name_a_reason.py``
    builds one: a real context, the temporary directory under ``tmp_path`` (the scan
    writes an empty config there when none is bundled), and the three seams the scan
    reaches before and after its run set aside. The stand-in writes ``written`` as
    the SARIF file ferret-scan is told to write.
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
        if written is not None:
            Path(results_dir, "ferret-scan.sarif").write_bytes(written)
        return recorded(scanner, response)

    monkeypatch.setattr(scanner, "_pre_scan", lambda **kwargs: True)
    monkeypatch.setattr(scanner, "_post_scan", lambda **kwargs: None)
    monkeypatch.setattr(scanner, "_plugin_log", MagicMock())
    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, source


def build_trivy_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Dict[str, Any],
    written: Optional[bytes] = None,
) -> Tuple[TrivyRepoScanner, Path]:
    """A trivy-repo scanner over a tree holding a requirements file, and that directory.

    Built as ``test_trivy_repo_scan_lifecycle.py`` builds one: online, with the
    operator's trivy variables unset, a real context, and the seams before and after
    the run set aside. The stand-in writes ``written`` where trivy is told to
    write its report (``--output``).
    """
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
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

    def run(command, results_dir=None, env=None, timeout=None, **kwargs):
        if written is not None:
            destination = Path(command[command.index("--output") + 1])
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(written)
        return recorded(scanner, response)

    def post_scan(**kwargs):
        # What the base's ``_post_scan`` records, which the invocation below reads.
        scanner.end_time = datetime.now(timezone.utc)

    monkeypatch.setattr(scanner, "_pre_scan", lambda **kwargs: True)
    monkeypatch.setattr(scanner, "_post_scan", post_scan)
    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, context.source_dir


def build_detect_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Dict[str, Any],
    written: Optional[bytes] = None,
) -> Tuple[DetectSecretsScanner, Path]:
    """A detect-secrets scanner over a tree holding one Python file, and that directory.

    Built as ``test_detect_secrets_baseline_entries_are_known.py`` builds one: a real
    context, the working directory at ``tmp_path`` (the baseline lookup reads it) and
    no baseline. The stand-in replaces the start of the worker, as that file's tests
    do. It writes ``written`` where the worker is told to write, which is the last
    word of its command, and answers with ``response``.
    """
    monkeypatch.chdir(tmp_path)
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    context.source_dir.mkdir(parents=True)
    context.output_dir.mkdir(parents=True)
    (context.source_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())

    def run(*, command, **kwargs):
        output = Path(command[-1])
        assert output.name == WORKER_OUTPUT_FILE_NAME, command
        if written is not None:
            output.write_bytes(written)
        return dict(response)

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", run)
    return scanner, context.source_dir


def build_syft(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Dict[str, Any],
    written: Optional[bytes] = None,
    image: bool = False,
) -> Tuple[SyftScanner, Path]:
    """A syft scanner over a tree holding one requirements file, and that directory.

    Built as ``test_syft_scan_paths_and_failures.py`` builds one: offline, a real
    context, and the seams before and after the run set aside. The stand-in writes
    ``written`` where syft is told to write its SBOM (the ``cyclonedx-json@`` output).
    With ``image`` the context holds an image asset, an OCI archive as in
    ``test_syft_repairs_its_sbom.py``, and the row is built with ``kind="image"``.
    """
    monkeypatch.setenv("ASH_OFFLINE", "YES")
    extra: Dict[str, Any] = {}
    if image:
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as handle:
            info = tarfile.TarInfo(name="manifest.json")
            info.size = 2
            handle.addfile(info, io.BytesIO(b"[]"))
        extra["asset"] = Asset(
            kind="container_image", image=ImageLocator(oci_archive=archive)
        )
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
        **extra,
    )
    for path in (context.source_dir, context.output_dir, context.work_dir):
        path.mkdir(parents=True, exist_ok=True)
    (context.source_dir / "requirements.txt").write_text(
        "requests==2.19.0\n", encoding="utf-8"
    )
    scanner = SyftScanner(context=context, config=SyftScannerConfig())
    scanner.dependencies_satisfied = True

    def run(command, **kwargs):
        if written is not None:
            (value,) = [a for a in command if str(a).startswith("cyclonedx-json@")]
            destination = Path(str(value).split("=", 1)[1])
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(written)
        return recorded(scanner, response)

    def post_scan(**kwargs):
        scanner.end_time = datetime.now(timezone.utc)

    monkeypatch.setattr(scanner, "_pre_scan", lambda **kwargs: True)
    monkeypatch.setattr(scanner, "_post_scan", post_scan)
    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner, context.source_dir
