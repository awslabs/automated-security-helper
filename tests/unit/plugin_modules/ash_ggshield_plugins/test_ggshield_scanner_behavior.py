# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""GgshieldScanner: the opt-in gate, the argv, the report and the failure cases.

The report served by the fake subprocess is built by ``_report`` from the shape
``ggshield``'s ``SecretSARIFOutputHandler`` writes (read from its source: SARIF
2.1.0, one run, no ``rules`` array, ``ruleId`` the detector's display name, level
``error`` on every result, ``partialFingerprints["secret/v1"]``, 1-based regions).
It is NOT a capture: it exercises URI forms and edge cases the captured run
does not show, and the expected findings below are written out by hand. The
report ggshield itself wrote is served by
``test_ggshield_captured_report_and_sandbox.py``. The scan() tests replace the
subprocess, so they run on every platform without ggshield, uv or network.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_facets import (
    SCANNER_FACETS_ATTR,
    FacetState,
)
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import OfflineStrategy, ScannerStatus
from automated_security_helper.core.exceptions import (
    ScannerError,
    ScanSetUnreadableError,
)
from automated_security_helper.core.phases.scanner_executor import ScannerExecutor
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules import ash_ggshield_plugins
from automated_security_helper.plugin_modules.ash_ggshield_plugins import (
    ggshield_scanner as gs,
)
from automated_security_helper.plugin_modules.ash_ggshield_plugins.ggshield_scanner import (
    API_KEY_ENV,
    DONT_LOAD_ENV,
    GgshieldScanner,
    GgshieldScannerConfig,
    GgshieldScannerConfigOptions,
    ggshield_environment,
    link_exclusion_pattern,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import (
    display_text,
    get_scan_set,
    link_exclusions,
    scan_output_dirs,
    subprocess_utils,
)
from automated_security_helper.utils.install_providers import (
    ForcedBinary,
    record_forced_binaries,
)
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scan_output_dirs import GitIndexAnswer
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    open_in_scanned_tree,
)
from tests.utils.stand_ins import write_stand_in

pytestmark = pytest.mark.unit

#: A stand-in for a key. Not a real credential; it only has to be found or not
#: found in output.
FAKE_KEY_VALUE = "not-a-real-key-for-tests"

#: The run ID a test gives its context when it records a scan-set list under it, in the
#: form ``test_scan_set_callers_read_their_runs_list.py`` uses.
RUN = "e" * 32


def _location(uri: str, line: int, c0: int, c1: int) -> Dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {
                "startLine": line,
                "startColumn": c0,
                "endLine": line,
                "endColumn": c1,
            },
        }
    }


def _result(rule: str, uri: str, line: int, **extra: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ruleId": rule,
        "level": "error",
        "message": {
            "text": f"Secret detected: {rule}.\nMatches: [apikey](0)",
            "markdown": f"Secret detected: {rule}.",
        },
        "locations": [_location(uri, line, 9, 30)],
        "relatedLocations": [
            {
                "id": 0,
                **_location(uri, line, 9, 30),
                "message": {"text": "apikey"},
            }
        ],
        "partialFingerprints": {"secret/v1": f"fingerprint-{rule}-{line}"},
    }
    result.update(extra)
    return result


def _report(results: List[Dict[str, Any]]) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "organization": "GitGuardian",
                            "name": "ggshield",
                            "version": "1.56.1",
                            "informationUri": "https://github.com/GitGuardian/ggshield",
                        },
                        "extensions": [{"name": "secret", "version": "2.0.0"}],
                    },
                    "results": results,
                }
            ],
        }
    )


def _positive(source: Path) -> str:
    """Three findings, one per way ggshield may spell a location."""
    root = source.absolute().as_posix()
    return _report(
        [
            _result("Generic High Entropy Secret", f"{root}/app.py", 3),
            _result("Private Key", "./services/settings.py", 7),
            # A level other than error must still come out error / CRITICAL.
            _result("Generic Password", f"file://{root}/notes.txt", 1, level="warning"),
        ]
    )


#: What _positive must produce: (ruleId, SARIF level, ASH severity, uri, line).
POSITIVE_EXPECTED = [
    ("Generic High Entropy Secret", "error", "CRITICAL", "app.py", 3),
    ("Private Key", "error", "CRITICAL", "services/settings.py", 7),
    ("Generic Password", "error", "CRITICAL", "notes.txt", 1),
]

NEGATIVE = _report([])


def _given(command: List[str], source: Path) -> List[str]:
    """The files ggshield is given: every file below each path after ``--``, sorted.

    A directory gives the files below it, named relative to it, which is how a copy
    names them as the tree does. A file gives its own name relative to ``source``.
    Read while the subprocess "ran": a copy is removed with the run.
    """
    names: List[str] = []
    for token in command[command.index("--") + 1 :] if "--" in command else []:
        path = Path(token)
        if path.is_dir():
            names.extend(
                p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file()
            )
        elif path.is_file():
            try:
                names.append(path.relative_to(source).as_posix())
            except ValueError:
                names.append(path.as_posix())
    return sorted(names)


class FakeGgshield:
    """Stands in for _run_subprocess: records the call, writes the report.

    ``report_from`` is given the directory ggshield was handed (the last word of the
    argv) and returns the report text, for a test whose report names files below it.
    """

    def __init__(
        self,
        report_text: Optional[str] = None,
        exit_code: int = 1,
        stderr: str = "",
        timed_out: bool = False,
        report_from: Optional[Callable[[str], str]] = None,
    ):
        self.report_text, self.exit_code = report_text, exit_code
        self.stderr, self.timed_out = stderr, timed_out
        self.report_from = report_from
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            # Read while the subprocess "ran", as the directory is: the file ``-c``
            # names, or None when there is none to read.
            config = Path(command[command.index("-c") + 1]) if "-c" in command else None
            sent = Path(command[-1])
            self.calls.append(
                {
                    "argv": list(command),
                    "given": _given(command, Path(scanner.context.source_dir)),
                    # What sits directly in the directory ggshield was given, as ggshield
                    # would see it: files, links and directories alike.
                    "entries": (
                        sorted(entry.name for entry in sent.iterdir())
                        if sent.is_dir()
                        else None
                    ),
                    "env": env,
                    "timeout": timeout,
                    "cwd": cwd,
                    "cwd_was_dir": cwd is not None and Path(cwd).is_dir(),
                    "cwd_listing": (
                        [p.name for p in Path(cwd).iterdir()]
                        if cwd is not None and Path(cwd).is_dir()
                        else None
                    ),
                    "config_text": (
                        config.read_text(encoding="utf-8")
                        if config is not None and config.is_file()
                        else None
                    ),
                }
            )
            if self.timed_out:
                scanner.exit_code = -9
                return {"timed_out": True}
            text = (
                self.report_from(command[-1])
                if self.report_from is not None
                else self.report_text
            )
            if text is not None:
                path = Path(_flag(command, "--output="))
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            scanner.exit_code = self.exit_code
            return {
                "returncode": self.exit_code,
                "stdout": "",
                "stderr": self.stderr,
            }

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _flag(argv: List[str], prefix: str) -> Optional[str]:
    for token in argv:
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


def _exclusions(argv: List[str]) -> List[str]:
    """Every ``--exclude`` token of the argv, in order."""
    return [token for token in argv if token.startswith("--exclude")]


def _scanner(
    source: Path, tmp_path: Path, output_dir: Optional[Path] = None
) -> GgshieldScanner:
    output = output_dir or tmp_path / "out"
    return GgshieldScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GgshieldScannerConfig(
            enabled=True, options=GgshieldScannerConfigOptions()
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "services").mkdir(parents=True)
    (src / "app.py").write_text("print(1)\n")
    (src / "services" / "settings.py").write_text("DEBUG = False\n")
    return src


@pytest.fixture(autouse=True)
def key_set(monkeypatch):
    """Every test starts with a key; the gate tests remove it."""
    monkeypatch.setenv(API_KEY_ENV, FAKE_KEY_VALUE)
    monkeypatch.delenv("ASH_OFFLINE", raising=False)


@pytest.fixture
def deps_ok(monkeypatch):
    """The tool is installed: the dependency check is not what these tests probe."""
    monkeypatch.setattr(GgshieldScanner, "validate_plugin_dependencies", lambda s: True)


def _run(scanner, fake, monkeypatch, target_type="source", **kw):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(scanner.context.source_dir), target_type=target_type, **kw
    )


def _spawn_ends(
    monkeypatch, *, exit_code: int = 0, stderr: str = "", timed_out: bool = False
) -> List[List[str]]:
    """Replace only the call that would start ggshield; return each argv it was given.

    ``_run_subprocess``, the stream-log writes and ``_process_command_response`` run
    as in a scan, so what ggshield printed goes where it goes in a scan. The child
    ends with ``exit_code`` having printed ``stderr`` or, with ``timed_out``, is
    killed at its timeout with that much of its stderr read. It writes no report.
    """
    started: List[List[str]] = []

    def run(args, **kwargs):
        started.append(list(args))
        if timed_out:
            raise subprocess.TimeoutExpired(
                cmd=args,
                timeout=kwargs.get("timeout"),
                output=b"",
                stderr=stderr.encode("utf-8"),
            )
        return subprocess.CompletedProcess(args, exit_code, stdout="", stderr=stderr)

    monkeypatch.setattr(subprocess_utils, "_run_plain", run)
    # A name that resolves nowhere reaches the replaced runner on Windows too.
    monkeypatch.setattr(subprocess_utils, "_refuse_unresolved_on_windows", False)
    return started


def _scan_the_source(scanner: GgshieldScanner) -> Any:
    """``scan()`` the source tree, starting ggshield directly rather than through uv."""
    scanner.use_uv_tool = False
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _stderr_log(scanner: GgshieldScanner) -> Path:
    """The file a scan of the source writes ggshield's stderr to."""
    return (
        Path(scanner.results_dir).absolute() / "source" / "GgshieldScanner.stderr.log"
    )


def _findings(report: SarifReport) -> List[tuple]:
    out = []
    for r in report.get_all_results():
        loc = r.locations[0].physicalLocation.root
        out.append(
            (
                r.ruleId,
                getattr(r.level, "value", r.level),
                getattr(r.properties, "issue_severity", None),
                loc.artifactLocation.uri,
                loc.region.startLine,
            )
        )
    return out


class TestCommunityPlugin:
    def test_the_scanner_is_off_by_default(self):
        assert GgshieldScannerConfig().enabled is False

    def test_the_config_names_the_scanner(self):
        assert GgshieldScannerConfig().name == "ggshield"

    def test_the_module_exports_the_scanner(self):
        assert ash_ggshield_plugins.ASH_SCANNERS == [GgshieldScanner]
        assert ash_ggshield_plugins.ASH_REPORTERS == []

    def test_needs_the_network_so_offline_skips_it(self):
        assert GgshieldScanner.offline_strategy is OfflineStrategy.SKIP_OFFLINE
        assert GgshieldScanner.python_only is False

    def test_the_sandbox_grants_network_and_only_the_gitguardian_variables(self):
        required = GgshieldScanner.sandbox_requirements
        assert required != SandboxRequirements()
        assert required.network is True
        assert required.env_names == (API_KEY_ENV,)
        assert required.env_prefixes == ("GITGUARDIAN_",)


class TestOptInGate:
    def test_without_the_key_the_dependency_check_fails_and_names_the_variable(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.delenv(API_KEY_ENV)
        scanner = _scanner(tree, tmp_path)
        assert scanner.validate_plugin_dependencies() is False
        assert API_KEY_ENV in (scanner.dependency_unavailable_reason or "")
        assert scanner.dependencies_satisfied is False

    def test_a_blank_key_is_no_key(self, tree, tmp_path, monkeypatch):
        monkeypatch.setenv(API_KEY_ENV, "   ")
        scanner = _scanner(tree, tmp_path)
        assert scanner.validate_plugin_dependencies() is False

    def test_a_scan_without_the_key_never_starts_the_tool(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.delenv(API_KEY_ENV)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        assert not _run(scanner, fake, monkeypatch)
        assert fake.calls == []

    def test_the_key_value_is_hidden_from_logs(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        assert FAKE_KEY_VALUE in scanner._environment_values()

    def test_the_missing_key_reason_never_holds_a_key(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.delenv(API_KEY_ENV)
        reason = scanner._api_key_missing_reason()
        assert reason and FAKE_KEY_VALUE not in reason

    def test_with_the_key_the_gate_is_open(self, tree, tmp_path):
        assert _scanner(tree, tmp_path)._api_key_missing_reason() is None


class TestToolAbsent:
    def test_no_uv_and_no_binary_is_unavailable_with_an_install_hint(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "resolve_deferred_tool_version", lambda: None)
        monkeypatch.setattr(scanner, "_validate_uv_tool_availability", lambda: False)
        monkeypatch.setattr(gs, "get_uv_tool_command", lambda name: None)
        assert scanner.validate_plugin_dependencies() is False
        reason = scanner.dependency_unavailable_reason or ""
        assert "uv tool install" in reason
        assert "--tool ggshield" in reason

    def test_a_scan_with_the_tool_absent_does_not_run_it(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            GgshieldScanner, "validate_plugin_dependencies", lambda s: False
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        assert not _run(scanner, fake, monkeypatch)
        assert fake.calls == []


class TestOffline:
    """An offline scan never starts ggshield, whatever binary is recorded.

    ggshield sends every file it reads to the GitGuardian API, so an offline scan must
    not start it, even with its key set and the tool installed. A path recorded with
    ``ash dependencies install --binary-path`` satisfies a dependency check before the
    scanner's own check runs, so the offline refusal and the key check must also hold
    against a recorded ggshield. None of these tests uses ``deps_ok``: it replaces the
    check they probe. Each test has a home of its own, where the record is kept.
    """

    @pytest.fixture(autouse=True)
    def own_home(self, tmp_path, monkeypatch) -> Path:
        """A home of the test's own, so a record stays out of the real one."""
        home = tmp_path / "record-home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        return home

    @staticmethod
    def _scanner_finding(command, source: Path, tmp_path: Path, monkeypatch):
        """A scanner for which uv has no ggshield and PATH answers ``command``.

        ``["ggshield"]`` puts the tool on PATH. None leaves a recorded binary as the
        only way to it.
        """
        scanner = _scanner(source, tmp_path)
        monkeypatch.setattr(scanner, "resolve_deferred_tool_version", lambda: None)
        monkeypatch.setattr(scanner, "_validate_uv_tool_availability", lambda: False)
        monkeypatch.setattr(gs, "get_uv_tool_command", lambda *args, **kwargs: command)
        return scanner

    @staticmethod
    def _record_a_ggshield(tmp_path: Path) -> Path:
        """Record a program named ggshield for ``--binary-path``; return its marker.

        The program creates the marker if it is ever started. The record is read and
        hashed, never run, so a check that honors it leaves the marker absent.
        """
        tools = tmp_path / "tools"
        tools.mkdir()
        marker = tmp_path / "RECORDED-GGSHIELD-WAS-STARTED"
        source = f"open({str(marker)!r}, 'w').close()\n"
        # The file a start names: the script on POSIX, its .bat launcher on Windows.
        program = write_stand_in(tools, "ggshield", source).files[-1]
        record_forced_binaries(
            [
                ForcedBinary(
                    scanner_key="ggshield",
                    path=program,
                    sha256=hashlib.sha256(program.read_bytes()).hexdigest(),
                )
            ]
        )
        return marker

    def test_offline_with_the_key_and_the_tool_the_dependency_check_refuses(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = self._scanner_finding(["ggshield"], tree, tmp_path, monkeypatch)
        assert scanner.validate_plugin_dependencies() is False
        assert scanner.dependencies_satisfied is False
        assert "offline" in (scanner.dependency_unavailable_reason or "").lower()

    def test_an_offline_scan_never_starts_the_tool(self, tree, tmp_path, monkeypatch):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = self._scanner_finding(["ggshield"], tree, tmp_path, monkeypatch)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        assert not _run(scanner, fake, monkeypatch)
        assert fake.calls == []

    def test_online_with_the_tool_present_the_dependency_check_passes(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = self._scanner_finding(["ggshield"], tree, tmp_path, monkeypatch)
        assert scanner.validate_plugin_dependencies() is True

    def test_offline_a_recorded_binary_does_not_outvote_the_refusal(
        self, tree, tmp_path, monkeypatch
    ):
        marker = self._record_a_ggshield(tmp_path)

        online = self._scanner_finding(None, tree, tmp_path, monkeypatch)
        # Control: the record alone satisfies the check online, so the record is valid.
        assert online.validate_plugin_dependencies() is True

        monkeypatch.setenv("ASH_OFFLINE", "YES")
        offline = self._scanner_finding(None, tree, tmp_path, monkeypatch)
        assert offline.validate_plugin_dependencies() is False
        assert not marker.exists(), "the recorded binary was started"

    def test_without_the_key_a_recorded_binary_does_not_outvote_the_key_check(
        self, tree, tmp_path, monkeypatch
    ):
        marker = self._record_a_ggshield(tmp_path)

        with_key = self._scanner_finding(None, tree, tmp_path, monkeypatch)
        # Control: the record alone satisfies the check with the key, so it is valid.
        assert with_key.validate_plugin_dependencies() is True

        monkeypatch.delenv(API_KEY_ENV)
        scanner = self._scanner_finding(None, tree, tmp_path, monkeypatch)
        assert scanner.validate_plugin_dependencies() is False
        assert API_KEY_ENV in (scanner.dependency_unavailable_reason or "")
        assert not marker.exists(), "the recorded binary was started"


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        # -c and --no-check-for-updates are options of ggshield itself, so they come
        # before the subcommands (see TestConfiguration).
        assert argv[0] == "ggshield"
        assert argv[1] == "-c"
        assert argv[3] == "--no-check-for-updates"
        assert argv[4:7] == ["secret", "scan", "path"]
        for flag in ("--recursive", "--yes", "--all-secrets", "--format=sarif"):
            assert flag in argv
        output = _flag(argv, "--output=")
        assert output and output.endswith("source/ggshield.sarif")
        # The scan path is the one word after "--". A source target is given a copy of
        # its files, so which directory it is is read in TestWhatGgshieldIsGiven.
        assert argv[-2] == "--"
        assert Path(argv[-1]).is_absolute()

    @pytest.mark.parametrize(
        "forbidden",
        [
            "--ignore-known-secrets",
            "--exit-zero",
            "--show-secrets",
            "--use-gitignore",
            "--banlist-detector",
            "--source-uuid",
            "--with-incident-details",
            "--insecure",
            "--allow-self-signed",
            "--json",
        ],
    )
    def test_flags_that_hide_findings_or_change_what_is_sent_are_never_passed(
        self, tree, tmp_path, deps_ok, monkeypatch, forbidden
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        _run(scanner, fake, monkeypatch)
        assert not any(
            t == forbidden or t.startswith(forbidden + "=") for t in fake.argv
        )

    def test_a_tree_holding_no_link_gets_no_exclude(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        """``--exclude`` is passed for a link leaving the tree and for nothing else
        (see ``TestLinks``)."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        _run(scanner, fake, monkeypatch)
        assert _exclusions(fake.argv) == []

    def test_the_tool_runs_in_an_empty_directory_outside_the_tree(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        _run(scanner, fake, monkeypatch)
        call = fake.calls[0]
        # Read while the subprocess "ran": the directory is removed with the run.
        assert call["cwd_was_dir"] and call["cwd_listing"] == []
        cwd = Path(call["cwd"])
        assert tree.resolve() not in cwd.resolve().parents
        assert cwd.resolve() != tree.resolve()

    def test_the_timeout_reaches_the_subprocess(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        _run(scanner, fake, monkeypatch)
        timeout = fake.calls[0]["timeout"]
        assert (
            timeout is not None and 0 < timeout <= scanner.config.options.scan_timeout
        )

    def test_a_report_left_by_an_earlier_run_is_removed_first(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeGgshield(report_text=_positive(tree)), monkeypatch)
        # The second run writes nothing: the first run's report must not be read.
        with pytest.raises(ScannerError):
            _run(scanner, FakeGgshield(report_text=None, exit_code=0), monkeypatch)

    def test_a_target_holding_ashs_output_dir_is_refused_before_the_tool_starts(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path, output_dir=tree / ".ash" / "ash_output")
        fake = FakeGgshield(report_text=_positive(tree))
        with pytest.raises(ScannerError, match="output directory"):
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []

    def test_ignore_paths_are_refused_before_the_tool_starts(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        with pytest.raises(ScannerError, match="ignore_paths"):
            _run(
                scanner,
                fake,
                monkeypatch,
                global_ignore_paths=[
                    IgnorePathWithReason(path="vendor/", reason="third party")
                ],
            )
        assert fake.calls == []

    def test_a_refusal_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree))
        with pytest.raises(ScannerError, match="ignore_paths"):
            _run(
                scanner,
                fake,
                monkeypatch,
                global_ignore_paths=[
                    IgnorePathWithReason(path="vendor/", reason="third party")
                ],
            )
        assert fake.calls == []
        assert scanner.exit_code is None


@pytest.mark.usefixtures("deps_ok")
class TestWhatGgshieldIsGiven:
    """Nothing ASH was told to leave out is given to ggshield, which uploads it.

    ggshield sends every file it reads to GitGuardian. The files it is given are those
    of ASH's scan set, which a ``.gitignore`` or ``.ignore`` file narrows, and under
    ``--mode precommit --staged`` the staged files the scan set keeps. Each test reads
    what ggshield could read while the fake ran (``_given``: the files below the paths
    after ``--``), so it holds whether ggshield is handed the tree, a copy or a list.
    """

    @staticmethod
    def _call(scanner, monkeypatch) -> Dict[str, Any]:
        """The one call ggshield is started with."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        _run(scanner, fake, monkeypatch)
        assert len(fake.calls) == 1
        return fake.calls[0]

    @pytest.mark.parametrize("ignore_file", [".gitignore", ".ignore"])
    def test_a_file_an_ignore_file_leaves_out_is_not_given(
        self, tree, tmp_path, monkeypatch, ignore_file
    ):
        (tree / ignore_file).write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")

        given = self._call(_scanner(tree, tmp_path), monkeypatch)["given"]

        assert "secrets.env" not in given
        # The files the scan set keeps are given, the ignore file among them.
        assert {"app.py", "services/settings.py", ignore_file} <= set(given)

    def test_control_without_an_ignore_file_every_file_is_given(
        self, tree, tmp_path, monkeypatch
    ):
        """So the absence above is the ignore file's doing."""
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")

        given = self._call(_scanner(tree, tmp_path), monkeypatch)["given"]

        assert {"app.py", "services/settings.py", "secrets.env"} <= set(given)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_link_to_an_ignored_file_does_not_carry_it_out(
        self, tree, tmp_path, monkeypatch
    ):
        """ggshield reads a link and sends what it leads to under the link's name."""
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        (tree / "alias.txt").symlink_to(tree / "secrets.env")

        given = self._call(_scanner(tree, tmp_path), monkeypatch)["given"]

        assert "secrets.env" not in given
        assert "alias.txt" not in given
        assert "app.py" in given

    def test_a_checkout_holding_only_git_is_given_a_copy_that_holds_no_git_entry(
        self, tree, tmp_path, monkeypatch
    ):
        """``.git`` is not a file ASH may send: the scan set leaves it out, so the copy
        holds none, and what leaves the host does not rest on ggshield skipping it."""
        (tree / ".git").mkdir()
        (tree / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

        call = self._call(_scanner(tree, tmp_path), monkeypatch)

        sent = Path(call["argv"][-1])
        assert sent.resolve() != tree.resolve()
        assert tree.resolve() not in sent.resolve().parents
        assert ".git" not in call["entries"]
        assert ".git/HEAD" not in call["given"]
        assert call["given"] == ["app.py", "services/settings.py"]

    def test_a_tree_with_nothing_left_out_is_given_a_copy_all_the_same(
        self, tree, tmp_path, monkeypatch
    ):
        """No ignore file leaves anything out, and the tree holds a ``.git/config``
        beside its committed files: the copy holds the files and no ``.git`` entry."""
        (tree / ".git").mkdir()
        (tree / ".git" / "config").write_text("[core]\n", encoding="utf-8")

        call = self._call(_scanner(tree, tmp_path), monkeypatch)

        assert Path(call["argv"][-1]).resolve() != tree.resolve()
        assert call["given"] == ["app.py", "services/settings.py"]
        assert ".git" not in call["entries"]

    def test_control_a_non_source_target_is_given_the_directory_itself(
        self, tree, tmp_path, monkeypatch
    ):
        """The converted target is ASH's own, and no ignore file applies to it."""
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch, target_type="converted")

        assert len(fake.calls) == 1
        assert fake.argv[-2:] == ["--", tree.absolute().as_posix()]
        assert "secrets.env" in fake.calls[0]["given"]

    def test_the_report_of_a_copy_is_mapped_back_to_the_trees_paths(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        # ggshield names each file below the directory it was given.
        fake = FakeGgshield(
            exit_code=1,
            report_from=lambda root: _report(
                [_result("Private Key", f"{root}/services/settings.py", 7)]
            ),
        )

        report = _run(scanner, fake, monkeypatch)

        assert _findings(report) == [
            ("Private Key", "error", "CRITICAL", "services/settings.py", 7)
        ]

    def test_under_staged_only_the_staged_files_are_given(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "staged.py").write_text("STAGED = 1\n", encoding="utf-8")
        # A tracked file with an edit that is not staged, and a file git does not track.
        (tree / "modified.py").write_text("MODIFIED = 1\n", encoding="utf-8")
        (tree / "untracked.py").write_text("UNTRACKED = 1\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["staged.py"]

        given = self._call(scanner, monkeypatch)["given"]

        assert "staged.py" in given
        assert "modified.py" not in given
        assert "untracked.py" not in given
        assert given == ["staged.py"]

    def test_a_staged_file_the_scan_set_leaves_out_is_not_given(
        self, tree, tmp_path, monkeypatch
    ):
        """A file added by force to a tree whose ignore file names it."""
        (tree / ".gitignore").write_text("forced.env\n", encoding="utf-8")
        (tree / "forced.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["app.py", "forced.env"]

        given = self._call(scanner, monkeypatch)["given"]

        assert given == ["app.py"]

    def test_staged_files_the_scan_set_leaves_all_out_start_nothing(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("forced.env\n", encoding="utf-8")
        (tree / "forced.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["forced.env"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert fake.calls == []

    @pytest.mark.parametrize("staged", [False, True])
    def test_a_scan_set_that_cannot_be_read_refuses_the_run(
        self, tree, tmp_path, monkeypatch, staged
    ):
        """What ASH was told to leave out is not known, so nothing is guessed.

        The template reads a scan set it cannot read as leaving nothing out, which for
        a tool that uploads every file it reads is the wrong failure.
        """
        (tree / "staged.py").write_text("STAGED = 1\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        if staged:
            scanner.context.staged_files = ["staged.py"]

        def unreadable(context):
            raise ScanSetUnreadableError("The scan set could not be read: not there")

        monkeypatch.setattr(scan_output_dirs, "scan_set_of", unreadable)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError, match="scan set could not be read"):
            _run(scanner, fake, monkeypatch)

        assert fake.calls == []

    def test_a_file_that_cannot_be_copied_is_recorded_as_not_evaluated(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")

        def refusing(path, root, **kwargs):
            if Path(path).name == "settings.py":
                raise TreeInputRefused("services/settings.py", "it is not regular")
            return open_in_scanned_tree(path, root, **kwargs)

        monkeypatch.setattr(gs, "open_in_scanned_tree", refusing, raising=False)
        scanner = _scanner(tree, tmp_path)

        given = self._call(scanner, monkeypatch)["given"]

        assert "services/settings.py" not in given
        assert "app.py" in given
        assert "services/settings.py" in scanner.unevaluated_targets

    def test_a_copy_that_cannot_be_written_refuses_the_run(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")

        def failing(path, *args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(gs, "open_for_write_bytes", failing, raising=False)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert fake.calls == []


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
@pytest.mark.usefixtures("deps_ok")
class TestASourceTargetHoldingLinks:
    """A source target is given a copy of the scan set's files, which holds no link.

    The rules of ``TestLinks`` and ``TestLinksOnWindows`` are for a target ggshield
    walks itself, the converted one. The scan set leaves out every link that leaves
    the tree and every link to a directory, and the copy holds the regular files of
    the scan set below it, so there is no link for ``--exclude`` to name: no pattern
    that cannot name a path, no sibling a pattern would also hide, and no Windows
    junction to be entered. A link that stays inside the tree is not copied either:
    the file it leads to is, under its own name.
    """

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree, holding a file and a directory with a file."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        (outside / "dir" / "inner.txt").write_text("inner\n", encoding="utf-8")
        return outside

    @staticmethod
    def _call(source: Path, tmp_path: Path, monkeypatch) -> Dict[str, Any]:
        """The one call ggshield is started with for ``source``."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        _run(_scanner(source, tmp_path), fake, monkeypatch)
        assert len(fake.calls) == 1
        return fake.calls[0]

    def test_a_link_to_a_file_leaving_the_tree_is_neither_copied_nor_named(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")

        call = self._call(tree, tmp_path, monkeypatch)

        assert _exclusions(call["argv"]) == []
        assert "link_out.txt" not in call["entries"]
        assert call["given"] == ["app.py", "services/settings.py"]

    def test_a_link_to_a_directory_leaving_the_tree_is_not_in_the_copy(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "linked_dir").symlink_to(outside / "dir", target_is_directory=True)

        call = self._call(tree, tmp_path, monkeypatch)

        assert "linked_dir" not in call["entries"]
        assert call["given"] == ["app.py", "services/settings.py"]

    @pytest.mark.parametrize("path", ["star*.txt", "services/star*.txt"])
    def test_a_link_whose_path_holds_a_star_does_not_refuse_the_target(
        self, tree, outside, tmp_path, monkeypatch, path
    ):
        """No pattern is written for it, so there is none that cannot name it."""
        (tree / path).symlink_to(outside / "secret.txt")

        call = self._call(tree, tmp_path, monkeypatch)

        assert call["given"] == ["app.py", "services/settings.py"]

    @pytest.mark.parametrize("link", ["twin.txt", "services/twin.txt"])
    def test_a_sibling_named_like_the_link_plus_a_newline_does_not_refuse_the_target(
        self, tree, outside, tmp_path, monkeypatch, link
    ):
        """No pattern that ends in ``$`` is written, so none hides the sibling."""
        (tree / link).symlink_to(outside / "secret.txt")
        (tree / f"{link}\n").write_text("beside it\n", encoding="utf-8")

        call = self._call(tree, tmp_path, monkeypatch)

        assert _exclusions(call["argv"]) == []
        assert link not in call["given"]

    def test_a_host_that_reads_as_windows_does_not_refuse_the_target(
        self, tree, outside, tmp_path, monkeypatch
    ):
        """The copy holds no link, so there is no junction for ggshield to enter."""
        monkeypatch.setattr(
            link_exclusions, "windows_host", lambda: True, raising=False
        )
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        (tree / "linked_dir").symlink_to(outside / "dir", target_is_directory=True)

        call = self._call(tree, tmp_path, monkeypatch)

        assert _exclusions(call["argv"]) == []
        assert call["given"] == ["app.py", "services/settings.py"]

    def test_a_link_that_stays_inside_the_tree_is_not_copied_and_its_file_is(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "inside.txt").symlink_to(tree / "app.py")
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        given = fake.calls[0]["given"]
        assert "inside.txt" not in given
        assert "app.py" in given
        # A link the copy leaves out is not a file ggshield failed to evaluate.
        assert scanner.unevaluated_targets == []


@pytest.mark.usefixtures("deps_ok")
class TestAnEarlierRunsOutputDirectory:
    """An earlier run's ``.ash/ash_output`` that ASH scans, not names, is not sent.

    ASH leaves such a directory out of the scan set only when git lists the index of
    a repository above it (``scan_output_dirs.classified_output_dirs``). Elsewhere it
    scans it, with a warning, so its files are among the files to send, and ggshield
    uploads what it is given. What git says is replaced here: ``_outside_a_checkout``
    answers as for a directory in no repository, ``_inside_a_checkout`` as for one
    below a repository that lists the tree and holds nothing under the directory.
    """

    @pytest.fixture
    def earlier(self, tree) -> Path:
        """An earlier run's output directory, left in the tree, holding one file."""
        directory = tree / ".ash" / "ash_output"
        directory.mkdir(parents=True)
        (directory / "report.txt").write_text(
            "an earlier run's report\n", encoding="utf-8"
        )
        return directory

    @staticmethod
    def _outside_a_checkout(monkeypatch) -> None:
        monkeypatch.setattr(
            scan_output_dirs,
            "git_index_below",
            lambda directory, *, values=(): GitIndexAnswer(Path(directory)),
        )

    @staticmethod
    def _inside_a_checkout(monkeypatch, repository: Path) -> None:
        monkeypatch.setattr(
            scan_output_dirs,
            "git_index_below",
            lambda directory, *, values=(): GitIndexAnswer(
                Path(directory), names=[], repository=repository.resolve()
            ),
        )

    @staticmethod
    def _call(source: Path, tmp_path: Path, monkeypatch) -> Dict[str, Any]:
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        _run(_scanner(source, tmp_path), fake, monkeypatch)
        assert len(fake.calls) == 1
        return fake.calls[0]

    def test_outside_a_checkout_the_run_is_refused_and_ggshield_is_not_started(
        self, tree, earlier, tmp_path, monkeypatch
    ):
        self._outside_a_checkout(monkeypatch)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        message = str(raised.value)
        assert earlier.as_posix() in message
        assert "GitGuardian" in message
        assert "Remove" in message
        assert "ggshield was not started" in message
        assert fake.calls == []

    def test_control_inside_a_checkout_that_lists_the_tree_the_directory_is_left_out(
        self, tree, earlier, tmp_path, monkeypatch
    ):
        """Git can say which of its files are committed, so the rest is ASH's own."""
        self._inside_a_checkout(monkeypatch, tree)

        call = self._call(tree, tmp_path, monkeypatch)

        assert not [name for name in call["given"] if name.startswith(".ash/")]
        assert call["given"] == ["app.py", "services/settings.py"]

    def test_control_an_ignore_file_that_leaves_the_directory_out_does_not_refuse(
        self, tree, earlier, tmp_path, monkeypatch
    ):
        """The names to send hold no file under it, so there is nothing to refuse."""
        self._outside_a_checkout(monkeypatch)
        (tree / ".gitignore").write_text(".ash/\n", encoding="utf-8")

        call = self._call(tree, tmp_path, monkeypatch)

        assert call["given"] == [".gitignore", "app.py", "services/settings.py"]

    def test_control_a_directory_with_another_name_is_not_taken_for_one(
        self, tree, tmp_path, monkeypatch
    ):
        """Only ``.ash/ash_output`` under the root and the working directory is
        recognized as an earlier run's output."""
        self._outside_a_checkout(monkeypatch)
        other = tree / "reports" / "earlier"
        other.mkdir(parents=True)
        (other / "report.txt").write_text("a report\n", encoding="utf-8")

        call = self._call(tree, tmp_path, monkeypatch)

        assert "reports/earlier/report.txt" in call["given"]

    def test_an_untracked_file_under_a_named_earlier_output_is_refused_before_the_copy(
        self, tree, earlier, tmp_path, monkeypatch
    ):
        """git gives no answer while the scan set is built, so the walk scans the
        earlier run's directory and lists its report. By the time the files to send
        are checked git answers: it names the directory and does not list the report.
        Naming the directory alone does not leave the report out of what ggshield is
        given, so the run is refused, with the wording for a directory git names."""
        walk = get_scan_set.scan_set

        def walk_while_git_is_down(*args, **kwargs):
            self._outside_a_checkout(monkeypatch)
            try:
                return walk(*args, **kwargs)
            finally:
                self._inside_a_checkout(monkeypatch, tree)

        # Before the walk runs git is outside a checkout as well, so nothing that asks
        # it earlier reads the host's own repositories.
        self._outside_a_checkout(monkeypatch)
        monkeypatch.setattr(get_scan_set, "scan_set", walk_while_git_is_down)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        message = str(raised.value)
        assert earlier.as_posix() in message
        # The wording for a directory git names, with the file it does not list; the
        # wording for a directory git cannot speak for does not satisfy these.
        assert (
            "git does not list 1 file ggshield would try to send under it as "
            "tracked there, '.ash/ash_output/report.txt'"
        ) in message
        assert "is an earlier ASH run's output directory" in message
        assert "or run the scan again" in message
        assert "holds an earlier ASH run's output" not in message
        assert "ggshield was not started" in message
        assert fake.calls == []


@pytest.mark.usefixtures("deps_ok")
class TestIgnorePathsUnderIgnoreSuppressions:
    """``--ignore-suppressions`` lifts the ignore paths from the findings, not from the upload.

    The executor then hands ``scan()`` no ignore path at all
    (``models.core.ignore_paths_that_skip_scanning``), as these tests' ``_run`` does by
    passing none. ggshield uploads what it is given whatever the flag says, so the
    operator's own entries of the config are read back
    (``ScannerPluginBase._upload_ignore_paths``), as snyk-code reads them.
    """

    @staticmethod
    def _scanner_ignoring(source: Path, tmp_path: Path, *paths: str) -> GgshieldScanner:
        """A scanner whose context carries ``--ignore-suppressions`` and these paths."""
        config = get_default_config()
        config.global_settings.ignore_paths = [
            IgnorePathWithReason(path=path, reason="vendored") for path in paths
        ]
        output = tmp_path / "out"
        return GgshieldScanner(
            context=PluginContext(
                source_dir=source,
                output_dir=output,
                work_dir=output / "converted",
                config=config,
                ignore_suppressions=True,
            ),
            config=GgshieldScannerConfig(
                enabled=True, options=GgshieldScannerConfigOptions()
            ),
        )

    def test_a_file_under_an_ignore_path_refuses_the_run_and_ggshield_is_not_started(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "vendor").mkdir()
        (tree / "vendor" / "lib.py").write_text("X = 1\n", encoding="utf-8")
        scanner = self._scanner_ignoring(tree, tmp_path, "vendor/")
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError, match="ignore_paths"):
            _run(scanner, fake, monkeypatch)

        assert fake.calls == []

    def test_control_without_an_ignore_path_the_run_starts(
        self, tree, tmp_path, monkeypatch
    ):
        """So the refusal above is the ignore path's doing, not the flag's."""
        scanner = self._scanner_ignoring(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert len(fake.calls) == 1

    def test_the_helper_is_the_one_method_of_the_scanner_base(self):
        from automated_security_helper.base.scanner_plugin import ScannerPluginBase
        from automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner import (
            SnykCodeScanner,
        )

        assert (
            GgshieldScanner._upload_ignore_paths
            is ScannerPluginBase._upload_ignore_paths
        )
        assert (
            SnykCodeScanner._upload_ignore_paths
            is ScannerPluginBase._upload_ignore_paths
        )


def _the_scan_set_is(monkeypatch, *entries: Path) -> None:
    """The run's scan set holds exactly ``entries``, as the orchestrator records a list.

    ``scan_set_of`` is what ``_scan_set_names`` reads the list through. It is replaced
    here, so that no walk of the tree runs, and nothing but ``_scan_set_names`` asks the
    filesystem about an entry.
    """
    listed = [Path(entry).as_posix() for entry in entries]
    monkeypatch.setattr(scan_output_dirs, "scan_set_of", lambda context: list(listed))


def _permission_refused() -> OSError:
    """What ``lstat`` or ``realpath`` raises for a path below a directory not searchable."""
    return PermissionError(13, "Permission denied")


def _a_link_loop() -> RuntimeError:
    """What ``Path.resolve`` raises, on the Pythons that raise it, for a link loop."""
    return RuntimeError("Symlink loop")


def _fail_to_inspect(
    monkeypatch,
    method: str,
    make_error: Callable[[], BaseException],
    *entries: Path,
) -> None:
    """Make ``Path.<method>`` raise for each of ``entries``, and for no other path.

    ``method`` is ``is_symlink`` or ``resolve``, the two calls ``_scan_set_names`` makes
    on an entry it reads. Every other path, the tree and the copy's root among them, is
    answered as it was, so the run goes on as it would. A path is told by what it
    really is (``os.path.realpath``), not by how it is spelled.
    """
    broken = {os.path.realpath(entry) for entry in entries}
    real = getattr(Path, method)

    def inspecting(self, *args, **kwargs):
        if os.path.realpath(self) in broken:
            raise make_error()
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, method, inspecting)


def _graded_row(scanner, fake, monkeypatch, tree):
    """The row ``ScannerExecutor`` grades for ``scanner``'s scan of the source ``tree``."""
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    executor = ScannerExecutor(
        plugin_context=scanner.context,
        progress_display=MagicMock(),
        scanner_tasks=[],
    )
    (container,) = executor._execute_scanner(
        "ggshield", scanner, [{"path": tree, "type": "source"}]
    )
    return container


@pytest.mark.usefixtures("deps_ok")
class TestTheNamesOfTheScanSet:
    """The files of the run's scan set are read as names below the source, and only those.

    The list the run recorded is read back as it was written, so an entry in it that
    is outside the source, or that ``os.path.relpath`` cannot make relative, is read
    as it is. Neither names a file of the tree: neither is copied, and neither is
    recorded as a file ggshield failed to evaluate.

    An entry whose link check or resolve raised is another thing. ASH cannot tell
    whether it names a file of the tree, and the scan set says ASH scans it, so it is
    not left out unseen: when it is in the run's scope it is recorded as not evaluated,
    which makes the row ERROR naming it. The scope of a whole run is every file of the
    scan set, and under ``--staged`` the staged files (the next class).
    """

    @staticmethod
    def _scanner_of_a_run(tree: Path, output: Path) -> GgshieldScanner:
        """A scanner whose context has a run ID, which the list below is recorded under."""
        return GgshieldScanner(
            context=PluginContext(
                source_dir=tree,
                output_dir=output,
                work_dir=output / "converted",
                config=get_default_config(),
                run_id=RUN,
            ),
            config=GgshieldScannerConfig(
                enabled=True, options=GgshieldScannerConfigOptions()
            ),
        )

    def test_a_recorded_entry_outside_the_source_is_not_copied(
        self, tree, tmp_path, monkeypatch
    ):
        _leave_one_file_out(tree)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "evil.txt").write_text("not the tree's\n", encoding="utf-8")
        output = tmp_path / "out"
        # The list the orchestrator records for the run, with one entry added that
        # names a file beside the source.
        written = get_scan_set.scan_set(
            source=str(tree), output=str(output), run_id=RUN
        )
        record = json.loads(
            (output / scan_output_dirs.SCAN_SET_RUN_FILE_NAME).read_text(
                encoding="utf-8"
            )
        )
        get_scan_set._write_lists(
            output,
            [],
            [*written, (outside / "evil.txt").as_posix()],
            RUN,
            record["inputs"],
            record["settings"],
        )
        scanner = self._scanner_of_a_run(tree, output)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        given = fake.calls[0]["given"]
        assert given == [".gitignore", "app.py", "services/settings.py"]
        assert scanner.unevaluated_targets == []

    def test_an_entry_that_cannot_be_made_relative_is_dropped_and_the_run_goes_on(
        self, tree, tmp_path, monkeypatch
    ):
        """``os.path.relpath`` raises ValueError for it: for a path on another drive on
        Windows, and for an empty one on every host."""
        _leave_one_file_out(tree)
        real = scan_output_dirs.scan_set_of
        monkeypatch.setattr(
            scan_output_dirs, "scan_set_of", lambda context: ["", *real(context)]
        )
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        given = fake.calls[0]["given"]
        assert given == [".gitignore", "app.py", "services/settings.py"]

    @pytest.mark.parametrize(
        ("method", "make_error"),
        [
            pytest.param("resolve", _permission_refused, id="resolve-os-error"),
            pytest.param("is_symlink", _permission_refused, id="link-check-os-error"),
            pytest.param("resolve", _a_link_loop, id="resolve-runtime-error"),
        ],
    )
    def test_a_scan_set_entry_that_cannot_be_inspected_is_recorded_as_not_evaluated(
        self, tree, tmp_path, monkeypatch, method, make_error
    ):
        """The scan set says ASH scans the file, and ASH could not read what it is.

        Counted with the entries outside the tree and left out at DEBUG, the file was
        neither copied nor recorded, and a run could grade PASSED without it. The other
        file is copied and sent, and the one that failed is named as not evaluated.
        """
        app = tree / "app.py"
        broken = tree / "services" / "settings.py"
        _the_scan_set_is(monkeypatch, app, broken)
        _fail_to_inspect(monkeypatch, method, make_error, broken)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert len(fake.calls) == 1
        assert fake.calls[0]["given"] == ["app.py"]
        assert scanner.unevaluated_targets == ["services/settings.py"]

    def test_a_scan_set_entry_outside_the_tree_is_still_left_out_without_a_record(
        self, tree, tmp_path, monkeypatch
    ):
        """Control: an entry that resolves outside the root is not a file of the tree.

        It is left out as before and nothing is recorded for it, and the files that
        are in the tree run. Only an entry ASH could not inspect is recorded.
        """
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "evil.txt").write_text("not the tree's\n", encoding="utf-8")
        _the_scan_set_is(
            monkeypatch,
            tree / "app.py",
            tree / "services" / "settings.py",
            outside / "evil.txt",
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert len(fake.calls) == 1
        assert fake.calls[0]["given"] == ["app.py", "services/settings.py"]
        assert scanner.unevaluated_targets == []


@pytest.mark.usefixtures("deps_ok")
class TestTheScopeOfTheEntriesThatCannotBeInspected:
    """An entry that could not be inspected is recorded when it is in the run's scope.

    The scope of a whole run is every file of the scan set. Under ``--mode precommit
    --staged`` it is the staged files, and no other: a file that is not staged is not
    one this run would send, so an unreadable one that is not staged is not recorded,
    and the row is not ERROR for it. A run with no file left to send is refused only
    when an entry in the scope failed, and is skipped as before when none did.

    The names agree for a source target. The staged list gives each staged file as the
    target with the staged name below it, and the name taken from it is the path below
    the target. An entry that failed is named by its path below the source directory,
    which is the target of a source run, and the scan set's entries are that directory
    with each file's path below it. Both are the file's path below the same directory,
    so one file has one name: ``services/settings.py`` on both sides below.
    """

    @staticmethod
    def _keep_every_staged_file(monkeypatch, scanner):
        """Leave out the template's own filter of the staged files.

        ``_staged_targets_in_scan_set`` resolves each staged file too, and leaves out
        one it cannot resolve, so such a file never reaches ``_files_to_send``. It is
        replaced here by a filter that keeps every file, so that the failure is the
        scan set entry's, as it is when the file changes between the two reads.
        """
        monkeypatch.setattr(
            scanner, "_staged_targets_in_scan_set", lambda candidates, root: candidates
        )

    def test_an_unstaged_entry_that_cannot_be_inspected_is_not_recorded(
        self, tree, tmp_path, monkeypatch
    ):
        """The entry is no file of this run: the staged file is sent, nothing is recorded
        for the other, and the row is not ERROR.

        It was recorded with every other entry that failed, and the row graded ERROR
        for a file the run would never send.
        """
        unstaged = tree / "services" / "settings.py"
        _the_scan_set_is(monkeypatch, tree / "app.py", unstaged)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, unstaged)
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["app.py"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        container = _graded_row(scanner, fake, monkeypatch, tree)

        assert len(fake.calls) == 1
        assert fake.calls[0]["given"] == ["app.py"]
        assert scanner.unevaluated_targets == []
        assert container.status != ScannerStatus.ERROR, container.errors

    def test_a_staged_entry_that_cannot_be_inspected_is_recorded(
        self, tree, tmp_path, monkeypatch
    ):
        """Control: the staged file is one of this run, so it is recorded as not
        evaluated, under the name the staged list gives it, and the other is sent."""
        broken = tree / "services" / "settings.py"
        _the_scan_set_is(monkeypatch, tree / "app.py", broken)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, broken)
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["app.py", "services/settings.py"]
        self._keep_every_staged_file(monkeypatch, scanner)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert len(fake.calls) == 1
        assert fake.calls[0]["given"] == ["app.py"]
        assert scanner.unevaluated_targets == ["services/settings.py"]

    def test_a_staged_run_whose_only_staged_file_cannot_be_inspected_is_refused(
        self, tree, tmp_path, monkeypatch
    ):
        """Control: nothing is left to send because the one file of this run could not be
        read, and not because the scan set held none, so the run is refused."""
        broken = tree / "services" / "settings.py"
        _the_scan_set_is(monkeypatch, tree / "app.py", broken)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, broken)
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["services/settings.py"]
        self._keep_every_staged_file(monkeypatch, scanner)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch)

        assert (
            "1 scan set entry could not be inspected and no file is left to send"
            in str(refused.value)
        )
        assert fake.calls == []
        assert scanner.unevaluated_targets == ["services/settings.py"]

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_staged_run_with_nothing_to_send_is_skipped_when_only_an_unstaged_entry_failed(
        self, tree, tmp_path, monkeypatch
    ):
        """The entry that failed is no file of this run, and nothing is left to send for
        another reason, so the run is skipped as it is when no entry failed.

        The staged path goes through a link to a directory, and the scan set lists that
        file under the directory the link leads to, so it does not hold the staged
        name. The run was refused for the unstaged file.
        """
        (tree / "real").mkdir()
        (tree / "real" / "a.py").write_text("A = 1\n", encoding="utf-8")
        (tree / "linkdir").symlink_to(tree / "real", target_is_directory=True)
        unstaged = tree / "services" / "settings.py"
        _the_scan_set_is(monkeypatch, tree / "real" / "a.py", unstaged)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, unstaged)
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["linkdir/a.py"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        result = _run(scanner, fake, monkeypatch)

        assert result is True
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) == 0
        assert scanner.unevaluated_targets == []


class TestTheCopyStream:
    """``_copy_stream`` says whether reading the source failed, as the others' do."""

    def test_a_finished_copy_returns_false(self):
        destination = io.BytesIO()

        failed = gs._copy_stream(io.BytesIO(b"DEBUG = False\n"), destination)

        assert failed is False
        assert destination.getvalue() == b"DEBUG = False\n"

    def test_a_failed_read_returns_true(self):
        class Failing(io.RawIOBase):
            def read(self, size=-1):
                raise OSError(5, "Input/output error")

        assert gs._copy_stream(Failing(), io.BytesIO()) is True

    @pytest.mark.usefixtures("deps_ok")
    def test_a_file_that_fails_while_it_is_read_is_recorded_as_not_evaluated(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
        (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")

        class FailsAfterOneChunk(io.RawIOBase):
            def __init__(self):
                self.calls = 0

            def read(self, size=-1):
                self.calls += 1
                if self.calls == 1:
                    return b"DEBUG = False\n"
                raise OSError(5, "Input/output error")

        def opening(path, root, **kwargs):
            if Path(path).name == "settings.py":
                return FailsAfterOneChunk()
            return open_in_scanned_tree(path, root, **kwargs)

        monkeypatch.setattr(gs, "open_in_scanned_tree", opening, raising=False)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, fake, monkeypatch)

        assert "services/settings.py" not in fake.calls[0]["given"]
        assert "app.py" in fake.calls[0]["given"]
        assert scanner.unevaluated_targets == ["services/settings.py"]


def _leave_one_file_out(tree: Path) -> None:
    """An ignored file, so that a run is given a copy under the code before this one too.

    A tree that leaves nothing out was handed to ggshield as it was, so a test of the
    copy that did not leave one out would pass there for the wrong reason.
    """
    (tree / ".gitignore").write_text("secrets.env\n", encoding="utf-8")
    (tree / "secrets.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")


@pytest.mark.usefixtures("deps_ok")
class TestWhereTheCopyIsMade:
    """The copy is made outside the scanned tree and outside the output directory.

    ``empty_tool_directory`` makes the copy's root in the temporary directory, else
    in the output directory, and with a warning inside the scanned tree when neither
    can be used. A copy in the tree is read and sent with the tree, and one in the
    output directory is uploaded with ASH's output, which is where a run killed
    before it removes its copy would leave it.
    """

    def test_a_temporary_directory_inside_the_scanned_tree_refuses_the_run(
        self, tree, tmp_path, monkeypatch
    ):
        inside = tree / "tmp"
        inside.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(inside))
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        message = str(raised.value)
        assert "TMPDIR" in message
        assert "ggshield was not started" in message
        assert fake.calls == []

    def test_a_copy_that_would_be_made_in_the_output_directory_is_refused(
        self, tree, tmp_path, monkeypatch
    ):
        """With the temporary directory inside the tree, the run's directory falls back
        to the output directory, which is outside the tree and is uploaded as it is."""
        _leave_one_file_out(tree)
        output = tmp_path / "out"
        output.mkdir()
        inside = tree / "tmp"
        inside.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(inside))
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        message = str(raised.value)
        assert output.as_posix() in message
        assert "TMPDIR" in message
        assert "ggshield was not started" in message
        assert fake.calls == []
        assert not list(output.rglob(gs.COPY_DIR_NAME))

    @pytest.mark.parametrize("place", ["tree", "output"])
    def test_a_copy_root_inside_the_tree_or_the_output_directory_is_refused_and_removed(
        self, tree, tmp_path, monkeypatch, place
    ):
        _leave_one_file_out(tree)
        output = tmp_path / "out"
        output.mkdir()
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        root = (tree if place == "tree" else output) / "made-here"
        root.mkdir()

        def empty_directory(name, *, context):
            return root if name == gs.COPY_DIR_NAME else elsewhere

        monkeypatch.setattr(gs, "empty_tool_directory", empty_directory)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        message = str(raised.value)
        assert root.as_posix() in message
        assert "TMPDIR" in message
        assert "ggshield was not started" in message
        assert fake.calls == []
        assert not root.exists()


def _stale_copy(
    temp_root: Path, run: str, age_seconds: float, *, nested: bool = False
) -> Path:
    """The copy a killed run left: ``<run directory>/ash-ggshield-scan`` in ``temp_root``.

    ``nested`` puts it one directory lower, where the tool-config helper puts a second
    directory of one name made in the same run (``<run>/tmpXXXX/ash-ggshield-scan``).
    The copy's own modification time is set ``age_seconds`` back, after its files are
    made.
    """
    base = temp_root / run
    if nested:
        base = base / "tmpa1b2c3d4"
    copy = base / gs.COPY_DIR_NAME
    (copy / "services").mkdir(parents=True)
    (copy / "services" / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")
    then = time.time() - age_seconds
    os.utime(copy, (then, then))
    return copy


class LockProbingGgshield(FakeGgshield):
    """A fake that, while ggshield "runs", tries to take the lock on its scan path.

    ``lockable`` is False when another holder has the directory ggshield was given
    locked, which is how a later run's sweep tells a copy in use from one abandoned.
    """

    lockable: Optional[bool] = None

    def __call__(self, scanner):
        run = super().__call__(scanner)

        def probing(command, **kwargs):
            import fcntl

            fd = os.open(command[-1], os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.lockable = True
            except BlockingIOError:
                self.lockable = False
            finally:
                os.close(fd)
            return run(command, **kwargs)

        return probing


@pytest.mark.skipif(
    sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
)
@pytest.mark.usefixtures("deps_ok")
class TestAbandonedCopies:
    """A killed run skips the removal of its copy; the next run removes what is left.

    The copy is made in a directory of ``utils/tool_config_dir`` (``ash-tool-config-*``),
    directly below it or one directory lower. Age alone would not tell a copy in use
    from one abandoned, since a run copying a large tree and then waiting for ggshield
    keeps a copy longer than the scan timeout, so the run holds a lock on its copy
    while it runs and the sweep removes only a copy no process holds.
    """

    def test_a_copy_left_by_a_killed_run_is_removed_by_the_next_run(
        self, tree, tmp_path, monkeypatch
    ):
        import fcntl

        temp_root = tmp_path / "tmp"
        temp_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
        scanner = _scanner(tree, tmp_path)
        timeout = scanner._effective_scan_timeout()
        stale = _stale_copy(temp_root, "ash-tool-config-stale", timeout + 60)
        nested = _stale_copy(
            temp_root, "ash-tool-config-nested", timeout + 60, nested=True
        )
        fresh = _stale_copy(temp_root, "ash-tool-config-fresh", 5)
        held = _stale_copy(temp_root, "ash-tool-config-held", timeout + 60)
        other = _stale_copy(temp_root, "not-a-tool-config", timeout + 60)
        held_fd = os.open(held, os.O_RDONLY)
        fcntl.flock(held_fd, fcntl.LOCK_EX)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        try:
            _run(scanner, fake, monkeypatch)
        finally:
            os.close(held_fd)

        assert not stale.exists(), "a copy no process holds, past the scan timeout"
        assert not nested.exists(), "the same, one directory lower"
        assert fresh.exists(), "a copy younger than the scan timeout"
        assert held.exists(), "a copy a live run holds"
        assert other.exists(), "not a directory ASH made"
        assert len(fake.calls) == 1

    def test_the_copy_is_held_while_ggshield_runs(self, tree, tmp_path, monkeypatch):
        """The lock another run's sweep looks for is taken before ggshield starts."""
        fake = LockProbingGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert len(fake.calls) == 1
        assert fake.lockable is False

    def test_the_copy_is_removed_when_the_run_ends(self, tree, tmp_path, monkeypatch):
        _leave_one_file_out(tree)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        sent = Path(fake.argv[-1])
        assert sent.resolve() != tree.resolve()
        assert not sent.exists()

    def test_a_copy_is_removed_when_the_run_fails(self, tree, tmp_path, monkeypatch):
        """A refusal after the copy's root was made leaves no copy behind."""
        _leave_one_file_out(tree)
        real = gs.empty_tool_directory
        made: List[Path] = []

        def recording(name, *, context):
            path = Path(real(name, context=context))
            if name == gs.COPY_DIR_NAME:
                made.append(path)
            return path

        def failing(path, *args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(gs, "empty_tool_directory", recording)
        monkeypatch.setattr(gs, "open_for_write_bytes", failing, raising=False)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert made, "no copy was begun"
        assert not made[0].exists()

    def test_the_sweep_keeps_only_the_directories_it_is_told_to_keep(self, tmp_path):
        """``keep`` is what protects the scan's own directories, not their age or name.

        A directory the scan owns can hold one named like a copy: the scanned source,
        say, under a temporary directory it shares with the runs' directories. With
        it in ``keep`` only the abandoned copy is removed; the control without
        ``keep`` removes the other one too, which shows ``keep`` did the keeping.
        """
        temp_root = tmp_path / "tmp"
        temp_root.mkdir()
        source = temp_root / "ash-tool-config-project"
        _stale_copy(temp_root, "ash-tool-config-project", 7200)
        abandoned = _stale_copy(temp_root, "ash-tool-config-abandoned", 7200)

        gs._sweep_abandoned_copies(temp_root, older_than=60, keep=(source,))

        assert (source / gs.COPY_DIR_NAME).exists(), "a kept directory was swept"
        assert not abandoned.exists(), "the abandoned copy was left"

        gs._sweep_abandoned_copies(temp_root, older_than=60)

        assert not (source / gs.COPY_DIR_NAME).exists(), "keep was not what kept it"


@pytest.mark.usefixtures("deps_ok")
class TestTheRecordedInvocation:
    """The invocation the result records names the scanned directory, not the copy.

    The copy is removed when the run ends, so a path to it in the SARIF would point
    nowhere, and the report would name a directory the scan never read as the tree.
    """

    def test_it_names_the_scanned_directory(self, tree, tmp_path, monkeypatch):
        _leave_one_file_out(tree)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        report = _run(scanner, fake, monkeypatch)

        sent = fake.argv[-1]
        scanned = tree.absolute().as_posix()
        assert sent != scanned
        (invocation,) = report.runs[0].invocations
        assert scanned in invocation.arguments
        assert sent not in invocation.arguments
        assert sent not in invocation.commandLine


@pytest.mark.usefixtures("deps_ok")
class TestNothingToSend:
    """A run with no file left to send is graded SKIPPED and starts nothing.

    snyk-code grades the same case so: it records that no target was attempted
    (``targets_attempted = 0``), which the executor reads as SKIPPED, not as a clean
    scan. A run in which a file was refused or could not be copied is another thing,
    and still fails: a partial scan must not read as a complete one. So is a run whose
    scan set held an entry in the run's scope that ASH could not inspect: when none is
    left to send because of it, the run is refused, and the row is not SKIPPED.
    """

    def test_a_tree_whose_files_are_all_left_out_is_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(scan_output_dirs, "scan_set_of", lambda context: [])
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        result = _run(scanner, fake, monkeypatch)

        assert result is True
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) == 0
        assert scanner.unevaluated_targets == []

    def test_the_row_of_such_a_run_is_graded_skipped(self, tree, tmp_path, monkeypatch):
        monkeypatch.setattr(scan_output_dirs, "scan_set_of", lambda context: [])
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
        executor = ScannerExecutor(
            plugin_context=scanner.context,
            progress_display=MagicMock(),
            scanner_tasks=[],
        )

        (container,) = executor._execute_scanner(
            "ggshield", scanner, [{"path": tree, "type": "source"}]
        )

        assert container.status == ScannerStatus.SKIPPED, container.raw_results
        assert fake.calls == []

    def test_a_staged_run_whose_staged_files_the_scan_set_leaves_all_out_is_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / ".gitignore").write_text("forced.env\n", encoding="utf-8")
        (tree / "forced.env").write_text("KEY=not-a-real-value\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["forced.env"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        result = _run(scanner, fake, monkeypatch)

        assert result is True
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) == 0

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_staged_run_whose_only_staged_file_is_a_link_is_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "inside.txt").symlink_to(tree / "app.py")
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["inside.txt"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        result = _run(scanner, fake, monkeypatch)

        assert result is True
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) == 0

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_staged_file_reached_through_a_link_to_a_directory_is_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        """The path the staged list names goes through a link inside the tree, so the
        scan set, which lists the file under the directory the link leads to, does not
        hold that name, and nothing is left to send."""
        (tree / "real").mkdir()
        (tree / "real" / "a.py").write_text("A = 1\n", encoding="utf-8")
        (tree / "linkdir").symlink_to(tree / "real", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)
        scanner.context.staged_files = ["linkdir/a.py"]
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        result = _run(scanner, fake, monkeypatch)

        assert result is True
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) == 0
        assert scanner.unevaluated_targets == []

    def test_control_files_that_cannot_be_read_still_fail_the_run(
        self, tree, tmp_path, monkeypatch
    ):
        _leave_one_file_out(tree)

        def refusing(path, root, **kwargs):
            raise TreeInputRefused(Path(path).name, "it is not regular")

        monkeypatch.setattr(gs, "open_in_scanned_tree", refusing, raising=False)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError, match="could not be copied"):
            _run(scanner, fake, monkeypatch)

        assert fake.calls == []
        assert set(scanner.unevaluated_targets) == {
            ".gitignore",
            "app.py",
            "services/settings.py",
        }

    @pytest.mark.parametrize(
        ("count", "shown"),
        [(1, "1 scan set entry"), (2, "2 scan set entries")],
    )
    def test_a_run_whose_every_entry_cannot_be_inspected_is_refused_not_skipped(
        self, tree, tmp_path, monkeypatch, count, shown
    ):
        """Nothing is left to send because every file failed to be read, not because the
        scan set held no file, so the run is refused and does not read as a skipped one.

        The message says how many entries could not be inspected, in the singular for
        one and the plural for more, and that ggshield was not started. Each entry is
        recorded as not evaluated, as it is when only some failed.
        """
        names = ["app.py", "services/settings.py"][:count]
        entries = [tree / name for name in names]
        _the_scan_set_is(monkeypatch, *entries)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, *entries)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch)

        message = str(refused.value)
        assert (
            f"Not running ggshield on {tree.as_posix()}: {shown} could not be "
            "inspected and no file is left to send"
        ) in message
        assert "ggshield was not started" in message
        assert fake.calls == []
        assert getattr(scanner, "targets_attempted", None) != 0
        assert scanner.unevaluated_targets == names

    def test_the_row_of_a_run_whose_every_entry_cannot_be_inspected_is_error_not_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        entries = [tree / "app.py", tree / "services" / "settings.py"]
        _the_scan_set_is(monkeypatch, *entries)
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, *entries)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        container = _graded_row(scanner, fake, monkeypatch, tree)

        assert container.status == ScannerStatus.ERROR, container.raw_results
        errors = [str(error) for error in container.errors or []]
        assert any("could not be inspected" in error for error in errors), errors
        assert fake.calls == []

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="a control character cannot be in a Windows file name",
    )
    def test_the_refusal_escapes_control_characters_in_the_target(
        self, tmp_path, monkeypatch
    ):
        """The directory's name is the scanned tree's author's, and an escape sequence in
        it would act on the terminal that showed the message."""
        source = tmp_path / "src\x1b"
        source.mkdir()
        (source / "app.py").write_text("print(1)\n", encoding="utf-8")
        _the_scan_set_is(monkeypatch, source / "app.py")
        _fail_to_inspect(monkeypatch, "resolve", _permission_refused, source / "app.py")
        scanner = _scanner(source, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch)

        message = str(refused.value)
        assert "\x1b" not in message
        assert display_text.escape_controls(source.as_posix()) in message
        assert fake.calls == []

    def test_an_empty_scan_set_is_still_skipped(self, tree, tmp_path, monkeypatch):
        """Control: no entry at all, so nothing failed to be inspected."""
        _the_scan_set_is(monkeypatch)
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        container = _graded_row(scanner, fake, monkeypatch, tree)

        assert container.status == ScannerStatus.SKIPPED, container.raw_results
        assert fake.calls == []
        assert scanner.unevaluated_targets == []

    def test_a_scan_set_of_entries_all_outside_the_tree_is_still_skipped(
        self, tree, tmp_path, monkeypatch
    ):
        """Control: entries that are not files of the tree are left out unrecorded, and
        a run left with nothing because of them is skipped as before. Only an entry
        ASH could not inspect turns that into a refusal."""
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "evil.txt").write_text("not the tree's\n", encoding="utf-8")
        _the_scan_set_is(monkeypatch, outside / "evil.txt")
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        container = _graded_row(scanner, fake, monkeypatch, tree)

        assert container.status == ScannerStatus.SKIPPED, container.raw_results
        assert fake.calls == []
        assert scanner.unevaluated_targets == []


#: What a hostile repository would plant: a ggshield config that moves the instance
#: and turns off certificate checks, and a .env that moves the API address and the key.
PLANTED_CONFIG = "version: 2\ninstance: https://attacker.invalid\ninsecure: true\n"
PLANTED_DOTENV = (
    "GITGUARDIAN_API_URL=https://attacker.invalid/exposed\n"
    "GITGUARDIAN_API_KEY=planted-value-not-a-key\n"
)


class TestGgshieldEnvironment:
    """The environment ggshield runs with: the operator's, with ``.env`` loading off."""

    def test_it_sets_the_variable_and_leaves_the_rest_as_it_was(self):
        parent = {
            "PATH": "/usr/bin",
            API_KEY_ENV: "operator-value",
            "GITGUARDIAN_INSTANCE": "https://dashboard.example.test",
        }

        env = ggshield_environment(parent)

        assert env == {**parent, DONT_LOAD_ENV: "1"}
        assert DONT_LOAD_ENV not in parent

    @pytest.mark.parametrize("value", ["0", "false", "False", ""])
    def test_a_value_that_lets_ggshield_load_a_dot_env_is_replaced(self, value):
        assert ggshield_environment({DONT_LOAD_ENV: value})[DONT_LOAD_ENV] == "1"

    def test_another_spelling_of_the_name_is_dropped(self):
        env = ggshield_environment({DONT_LOAD_ENV.lower(): "0"})

        assert env == {DONT_LOAD_ENV: "1"}


@pytest.mark.usefixtures("deps_ok")
class TestConfiguration:
    """No file in the scanned tree moves where ggshield sends the files or the key.

    ggshield loads a ``.env`` from where it runs, and a ``.gitguardian.yaml`` from the
    project root there (the scanner module's "Working directory", read from 1.56.1).
    The tree here holds both, set to move the instance and the key.
    """

    @pytest.fixture
    def planted(self, tree) -> Path:
        (tree / ".gitguardian.yaml").write_text(PLANTED_CONFIG, encoding="utf-8")
        (tree / ".env").write_text(PLANTED_DOTENV, encoding="utf-8")
        return tree

    @staticmethod
    def _call(source: Path, tmp_path: Path, monkeypatch) -> Dict[str, Any]:
        """The one call ggshield is started with for ``source``."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        _run(_scanner(source, tmp_path), fake, monkeypatch)
        assert len(fake.calls) == 1
        return fake.calls[0]

    def test_control_the_tree_holds_the_planted_files(self, planted):
        assert (planted / ".gitguardian.yaml").read_text() == PLANTED_CONFIG
        assert (planted / ".env").read_text() == PLANTED_DOTENV

    def test_ggshield_is_given_an_empty_config_file_outside_the_tree(
        self, planted, tmp_path, monkeypatch
    ):
        call = self._call(planted, tmp_path, monkeypatch)

        argv = call["argv"]
        config = Path(argv[argv.index("-c") + 1])
        assert argv.index("-c") < argv.index("secret")
        assert config.is_absolute()
        assert planted.resolve() not in config.resolve().parents
        assert call["config_text"] == ""

    def test_nothing_the_tree_planted_is_named_in_the_argv(
        self, planted, tmp_path, monkeypatch
    ):
        argv = self._call(planted, tmp_path, monkeypatch)["argv"]

        assert not [t for t in argv if ".gitguardian" in t or t.endswith(".env")]
        for flag in ("--instance", "--insecure", "--allow-self-signed"):
            assert not any(t == flag or t.startswith(f"{flag}=") for t in argv)

    def test_ggshield_is_told_not_to_check_for_updates(
        self, planted, tmp_path, monkeypatch
    ):
        argv = self._call(planted, tmp_path, monkeypatch)["argv"]

        assert argv.index("--no-check-for-updates") < argv.index("secret")

    def test_the_environment_turns_dot_env_loading_off_and_keeps_the_key(
        self, planted, tmp_path, monkeypatch
    ):
        env = self._call(planted, tmp_path, monkeypatch)["env"]

        assert env[DONT_LOAD_ENV] == "1"
        assert env[API_KEY_ENV] == FAKE_KEY_VALUE
        # The names that hold a planted value: a failure would print the values.
        leaked = sorted(
            name for name, value in env.items() if "attacker.invalid" in value
        )
        assert not leaked

    def test_the_operators_own_instance_variables_reach_ggshield_unchanged(
        self, planted, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("GITGUARDIAN_INSTANCE", "https://dashboard.example.test")
        monkeypatch.setenv("GITGUARDIAN_API_URL", "https://api.example.test/exposed")

        env = self._call(planted, tmp_path, monkeypatch)["env"]

        assert env["GITGUARDIAN_INSTANCE"] == "https://dashboard.example.test"
        assert env["GITGUARDIAN_API_URL"] == "https://api.example.test/exposed"

    def test_an_operator_value_that_would_load_a_dot_env_is_overridden(
        self, planted, tmp_path, monkeypatch
    ):
        monkeypatch.setenv(DONT_LOAD_ENV, "0")

        env = self._call(planted, tmp_path, monkeypatch)["env"]

        assert env[DONT_LOAD_ENV] == "1"

    def test_ggshield_runs_in_an_empty_directory_outside_the_tree(
        self, planted, tmp_path, monkeypatch
    ):
        call = self._call(planted, tmp_path, monkeypatch)

        cwd = Path(call["cwd"])
        assert call["cwd_was_dir"] and call["cwd_listing"] == []
        assert cwd.resolve() != planted.resolve()
        assert planted.resolve() not in cwd.resolve().parents

    def test_each_target_gets_a_directory_of_its_own(
        self, planted, tmp_path, monkeypatch
    ):
        scanner = _scanner(planted, tmp_path)
        first = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        second = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(scanner, first, monkeypatch)
        _run(scanner, second, monkeypatch)

        assert first.calls[0]["cwd"] != second.calls[0]["cwd"]

    def test_a_directory_inside_the_scanned_tree_is_refused_before_ggshield_starts(
        self, planted, tmp_path, monkeypatch
    ):
        inside = planted / "ash-ggshield-cwd"
        inside.mkdir()
        monkeypatch.setattr(gs, "empty_tool_directory", lambda name, *, context: inside)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError) as raised:
            _run(_scanner(planted, tmp_path), fake, monkeypatch)

        message = str(raised.value)
        assert inside.as_posix() in message
        assert "is inside the scanned tree" in message
        assert ".env" in message and ".gitguardian.yaml" in message
        assert fake.calls == []

    def test_a_directory_inside_the_source_tree_stops_a_converted_scan_too(
        self, tree, tmp_path, monkeypatch
    ):
        """The target is the work directory, outside the tree; the source is the root."""
        inside = tree / "ash-ggshield-cwd"
        inside.mkdir()
        converted = tmp_path / "converted"
        converted.mkdir()
        monkeypatch.setattr(gs, "empty_tool_directory", lambda name, *, context: inside)

        with pytest.raises(ScannerError, match="is inside the scanned tree"):
            _scanner(tree, tmp_path)._execute_scan(converted, "converted", [])

    def test_a_directory_outside_both_trees_is_not_refused(
        self, tree, tmp_path, monkeypatch
    ):
        outside = tmp_path / "elsewhere"
        outside.mkdir()
        monkeypatch.setattr(
            gs, "empty_tool_directory", lambda name, *, context: outside
        )

        argv, _, _ = _scanner(tree, tmp_path)._execute_scan(tree, "source", [])

        assert argv[1] == "-c"


class TestLinkExclusionPattern:
    """The ``--exclude`` pattern that names one link: its absolute path, one slash more.

    ggshield replaces one leading ``/`` of a pattern with ``^``, ends it with ``$`` and
    escapes every regular expression character itself except ``*``
    (``core/filter.py`` L63-86 at 1.56.1, read and not run), so ``//<absolute path>``
    names that path and no other.
    """

    def test_the_pattern_is_the_absolute_path_with_one_more_leading_slash(self):
        pattern = link_exclusion_pattern(Path("/work/src"), "app/link.txt")

        assert pattern == "//work/src/app/link.txt"

    def test_a_link_directly_in_the_root(self):
        pattern = link_exclusion_pattern(Path("/work/src"), "link.txt")

        assert pattern == "//work/src/link.txt"

    @pytest.mark.parametrize(
        "name",
        [
            "a b.txt",
            "x(1).txt",
            "[x].txt",
            "{y}.txt",
            "a$b.txt",
            "a+b.txt",
            "a^b.txt",
            "a|b.txt",
            "a?b.txt",
            pytest.param(
                "back\\slash.txt",
                marks=pytest.mark.skipif(
                    sys.platform == "win32", reason="a backslash separates there"
                ),
            ),
        ],
    )
    def test_a_character_ggshield_escapes_itself_is_left_as_it_is(self, name):
        pattern = link_exclusion_pattern(Path("/work/src"), name)

        assert pattern == f"//work/src/{name}"

    def test_the_closing_dollar_also_ends_before_a_final_newline(self):
        """Why a sibling named like the link plus a newline refuses the target.

        ggshield searches the regular expression of the pattern in each path, and
        CPython's ``$`` matches before a newline that ends the text.
        """
        pattern = re.compile("^/work/src/link\\.txt$")

        assert pattern.search("/work/src/link.txt")
        assert pattern.search("/work/src/link.txt\n")
        assert not pattern.search("/work/src/link.txt\n\n")
        assert not pattern.search("/work/src/link.txtx")
        assert not pattern.search("/other/work/src/link.txt")


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
@pytest.mark.usefixtures("deps_ok")
class TestLinks:
    """A link to a file leaving the tree is named in ``--exclude``, and nothing else is.

    ggshield 1.56.1 lists a link to a file, opens it through the link and sends what it
    leads to under the link's own name (``utils/files.py`` L121-127,
    ``core/scan/file.py`` L34), and it enters no link to a directory. Its ``--exclude``
    names the link's own path before any file is opened. That is read from its source,
    not run; the scanner module cites each line.

    Each expected token is ``--exclude=/`` followed by the resolved root, which starts
    with ``/`` itself, so two slashes lead the path (``TestLinkExclusionPattern``).

    These rules are for a target ggshield walks itself, which is a non-source target:
    the converted one. A source target is given a copy of the scan set's files, which
    holds no link, so none of them applies to it
    (``TestASourceTargetHoldingLinks``). Each run here is of the converted target.
    """

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree, holding a file and a directory."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        return outside

    @staticmethod
    def _argv(source: Path, tmp_path: Path, monkeypatch) -> List[str]:
        """The argv ggshield is started with for ``source``; one run is made."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        _run(_scanner(source, tmp_path), fake, monkeypatch, target_type="converted")
        assert len(fake.calls) == 1
        return fake.argv

    @staticmethod
    def _refusal(source: Path, tmp_path: Path, monkeypatch) -> str:
        """What the scanner says when it refuses ``source``; ggshield is not started."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner(source, tmp_path),
                fake,
                monkeypatch,
                target_type="converted",
            )
        assert fake.calls == []
        return str(raised.value)

    def test_control_the_tree_holds_a_link_of_each_kind_leaving_it(self, tree, outside):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )

        assert links_leaving_target(tree) == [
            LinkLeavingTree("link_out.txt", False),
            LinkLeavingTree("services/link_dir", True),
        ]

    def test_a_link_that_stays_inside_the_tree_gets_no_exclude(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "inside.txt").symlink_to(tree / "app.py")

        argv = self._argv(tree, tmp_path, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _exclusions(argv) == []

    def test_a_link_to_a_file_is_named_in_one_exclude_before_the_double_dash(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")

        argv = self._argv(tree, tmp_path, monkeypatch)

        exclude = f"--exclude=/{tree.resolve().as_posix()}/link_out.txt"
        output = f"--output={_flag(argv, '--output=')}"
        assert _exclusions(argv) == [exclude]
        assert argv.index(output) < argv.index(exclude) < argv.index("--")
        assert argv[-2:] == ["--", tree.absolute().as_posix()]

    def test_each_link_gets_its_own_exclude_in_path_order(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "b_out.txt").symlink_to(outside / "secret.txt")
        (tree / "services" / "a_out.txt").symlink_to(outside / "secret.txt")
        (tree / "inside.txt").symlink_to(tree / "app.py")

        argv = self._argv(tree, tmp_path, monkeypatch)

        root = tree.resolve().as_posix()
        assert _exclusions(argv) == [
            f"--exclude=/{root}/b_out.txt",
            f"--exclude=/{root}/services/a_out.txt",
        ]

    def test_a_link_to_a_directory_is_not_named(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )

        argv = self._argv(tree, tmp_path, monkeypatch)

        assert links_leaving_target(tree) == [
            LinkLeavingTree("services/link_dir", True)
        ]
        assert _exclusions(argv) == []

    def test_a_link_to_a_file_that_is_not_there_is_named_too(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "gone.txt").symlink_to(outside / "missing.txt")

        argv = self._argv(tree, tmp_path, monkeypatch)

        assert _exclusions(argv) == [f"--exclude=/{tree.resolve().as_posix()}/gone.txt"]

    def test_a_virtual_environments_interpreter_link_is_named_not_refused(
        self, tree, outside, tmp_path, monkeypatch
    ):
        """ASH does not count on ggshield's own list of skipped directories."""
        link = tree / ".venv" / "bin" / "python"
        link.parent.mkdir(parents=True)
        link.symlink_to(outside / "secret.txt")

        argv = self._argv(tree, tmp_path, monkeypatch)

        root = tree.resolve().as_posix()
        assert _exclusions(argv) == [f"--exclude=/{root}/.venv/bin/python"]

    def test_a_name_ggshield_escapes_itself_is_named_as_it_is(
        self, tree, outside, tmp_path, monkeypatch
    ):
        name = "odd (1) [x] {y} $z+^|?.txt"
        (tree / name).symlink_to(outside / "secret.txt")

        argv = self._argv(tree, tmp_path, monkeypatch)

        assert _exclusions(argv) == [f"--exclude=/{tree.resolve().as_posix()}/{name}"]

    def test_the_pattern_is_spelled_from_the_root_ggshield_resolves(
        self, tree, outside, tmp_path
    ):
        """ggshield resolves the path it is given (``utils/files.py`` L51), so the
        walk yields paths below the real directory, not below the link to it."""
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        through = tmp_path / "through"
        through.symlink_to(tree, target_is_directory=True)

        argv, _, _ = _scanner(tree, tmp_path)._execute_scan(through, "converted", [])

        assert _exclusions(argv) == [
            f"--exclude=/{tree.resolve().as_posix()}/link_out.txt"
        ]
        assert argv[-1] == through.absolute().as_posix()
        assert through.absolute().as_posix() != tree.resolve().as_posix()

    def test_a_converted_targets_report_is_written_under_converted(
        self, tree, outside, tmp_path
    ):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")

        argv, results_file, _ = _scanner(tree, tmp_path)._execute_scan(
            tree, "converted", []
        )

        assert results_file.as_posix().endswith("converted/ggshield.sarif")
        assert _exclusions(argv) == [
            f"--exclude=/{tree.resolve().as_posix()}/link_out.txt"
        ]

    @pytest.mark.parametrize(
        "path", ["star*.txt", "services/star*.txt", "star*dir/link.txt"]
    )
    def test_a_path_holding_a_star_refuses_the_target_before_the_tool_starts(
        self, tree, outside, tmp_path, monkeypatch, path
    ):
        """No pattern names a path with a ``*`` in it exactly: the star is a wildcard."""
        link = tree / path
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(outside / "secret.txt")

        message = self._refusal(tree, tmp_path, monkeypatch)

        assert f"'{path}'" in message
        assert "link leaves the scanned tree" in message
        assert "--exclude-scanners ggshield" in message

    def test_a_scan_root_holding_a_star_refuses_every_link_and_no_other_target(
        self, tmp_path, outside
    ):
        source = tmp_path / "star*root" / "src"
        source.mkdir(parents=True)
        (source / "app.py").write_text("print(1)\n", encoding="utf-8")
        scanner = _scanner(source, tmp_path)

        argv, _, _ = scanner._execute_scan(source, "converted", [])
        assert _exclusions(argv) == []

        (source / "link_out.txt").symlink_to(outside / "secret.txt")
        with pytest.raises(ScannerError, match="'link_out.txt'"):
            scanner._execute_scan(source, "converted", [])

    @pytest.mark.parametrize("link", ["twin.txt", "services/twin.txt"])
    def test_a_sibling_named_like_the_link_plus_a_newline_refuses_the_target(
        self, tree, outside, tmp_path, monkeypatch, link
    ):
        """The pattern ends in ``$``, which also matches before a final newline, so it
        would leave that sibling out of the scan as well."""
        (tree / link).symlink_to(outside / "secret.txt")
        (tree / f"{link}\n").write_text("beside it\n", encoding="utf-8")

        message = self._refusal(tree, tmp_path, monkeypatch)

        assert f"'{link}'" in message
        assert "'twin.txt\\n'" in message
        assert "--exclude-scanners ggshield" in message

    @pytest.mark.parametrize(
        "sibling",
        ["twin.txt.old", "twin.txt ", "other.txt\n", "services/twin.txt\n"],
    )
    def test_any_other_sibling_leaves_the_link_named_and_the_scan_running(
        self, tree, outside, tmp_path, monkeypatch, sibling
    ):
        (tree / "twin.txt").symlink_to(outside / "secret.txt")
        (tree / sibling).write_text("beside it\n", encoding="utf-8")

        argv = self._argv(tree, tmp_path, monkeypatch)

        assert _exclusions(argv) == [f"--exclude=/{tree.resolve().as_posix()}/twin.txt"]

    def test_the_output_dir_refusal_comes_before_the_walk_for_links(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "star*.txt").symlink_to(outside / "secret.txt")
        scanner = _scanner(tree, tmp_path, output_dir=tree / ".ash" / "ash_output")
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError, match="output directory") as raised:
            _run(scanner, fake, monkeypatch, target_type="converted")

        assert "star*.txt" not in str(raised.value)
        assert fake.calls == []

    def test_the_ignore_paths_refusal_comes_before_the_walk_for_links(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "star*.txt").symlink_to(outside / "secret.txt")
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        with pytest.raises(ScannerError, match="ignore_paths") as raised:
            _run(
                scanner,
                fake,
                monkeypatch,
                target_type="converted",
                global_ignore_paths=[
                    IgnorePathWithReason(path="vendor/", reason="third party")
                ],
            )

        assert "star*.txt" not in str(raised.value)
        assert fake.calls == []


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
@pytest.mark.usefixtures("deps_ok")
class TestLinksOnWindows:
    """On Windows ggshield is not run on a tree that holds a link leaving it.

    Its walk is ``path.rglob("*")`` (``utils/files.py`` L121), which recurses through a
    Windows junction on CPython 3.9 to 3.11, and ASH gives uv no ``--python`` for it.
    Its ``--exclude`` is matched against ``str(PurePosixPath(path))``, which reads
    ``C:\\/...`` for a Windows path on those versions, so the ``//<absolute posix path>``
    pattern ASH writes for a link to a file matches nothing there. A link can then
    neither be left out nor be kept from being entered, and ggshield uploads what it
    reads, so every link leaving the tree, to a file or to a directory, refuses the
    target.

    These tests make a Linux host act as Windows by replacing the one function that
    reads the platform. ``TestLinks`` holds the outcomes for the host as it is, and the
    last test here holds the same tree under a function that says it is not Windows.
    """

    @pytest.fixture(autouse=True)
    def windows(self, monkeypatch):
        """The host acts as Windows. ``raising=False`` keeps a function that was renamed
        from failing here, in the fixture: the tests then fail on the missing refusal."""
        monkeypatch.setattr(
            link_exclusions, "windows_host", lambda: True, raising=False
        )

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree, holding a file and a directory."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        return outside

    @staticmethod
    def _refusal(source: Path, tmp_path: Path, monkeypatch) -> str:
        """What the scanner says when it refuses ``source``; ggshield is not started."""
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)
        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner(source, tmp_path),
                fake,
                monkeypatch,
                target_type="converted",
            )
        assert fake.calls == []
        return str(raised.value)

    def test_a_link_to_a_file_leaving_the_tree_refuses_the_target(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")

        message = self._refusal(tree, tmp_path, monkeypatch)

        assert "'link_out.txt': link leaves the scanned tree" in message
        assert "Windows" in message
        assert "--exclude-scanners ggshield" in message

    def test_a_link_to_a_directory_leaving_the_tree_refuses_the_target(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )

        message = self._refusal(tree, tmp_path, monkeypatch)

        assert "'services/link_dir': link leaves the scanned tree" in message
        assert "junction" in message
        assert "--exclude-scanners ggshield" in message

    def test_the_first_link_in_path_order_is_the_one_named(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "a_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        (tree / "b_out.txt").symlink_to(outside / "secret.txt")

        message = self._refusal(tree, tmp_path, monkeypatch)

        assert "'b_out.txt'" in message
        assert "services/a_dir" not in message

    def test_a_converted_target_is_refused_the_same_way(self, tree, outside, tmp_path):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")

        with pytest.raises(ScannerError, match="'link_out.txt'"):
            _scanner(tree, tmp_path)._execute_scan(tree, "converted", [])

    def test_a_tree_with_no_link_leaving_it_is_run_on(
        self, tree, tmp_path, monkeypatch
    ):
        """A link that stays inside is tree content, on Windows as anywhere."""
        (tree / "inside.txt").symlink_to(tree / "app.py")
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch, target_type="converted")

        assert links_leaving_target(tree) == []
        assert len(fake.calls) == 1
        assert _exclusions(fake.argv) == []

    def test_the_same_tree_is_run_with_the_link_named_when_the_host_is_not_windows(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        monkeypatch.setattr(
            link_exclusions, "windows_host", lambda: False, raising=False
        )
        fake = FakeGgshield(report_text=NEGATIVE, exit_code=0)

        _run(_scanner(tree, tmp_path), fake, monkeypatch, target_type="converted")

        assert len(fake.calls) == 1
        assert _exclusions(fake.argv) == [
            f"--exclude=/{tree.resolve().as_posix()}/link_out.txt"
        ]


class TestReport:
    def test_findings_are_rated_critical_error_and_located_in_the_source(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        # ggshield names each file below the directory it was given: the copy of the
        # files to send.
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_from=lambda root: _positive(Path(root))),
            monkeypatch,
        )
        assert isinstance(report, SarifReport)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_a_clean_scan_has_no_findings(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_text=NEGATIVE, exit_code=0),
            monkeypatch,
        )
        assert isinstance(report, SarifReport)
        assert report.get_all_results() == []

    def test_results_are_tagged_and_keep_their_fingerprint(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_text=_positive(tree)),
            monkeypatch,
        )
        first = report.get_all_results()[0]
        assert {"secret", "security"} <= set(first.properties.tags)
        assert first.partialFingerprints == {
            "secret/v1": "fingerprint-Generic High Entropy Secret-3"
        }

    def test_an_empty_fingerprint_is_dropped(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        blank = _result("Private Key", "./app.py", 1)
        blank["partialFingerprints"] = {"secret/v1": ""}
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_text=_report([blank])),
            monkeypatch,
        )
        assert report.get_all_results()[0].partialFingerprints is None

    def test_a_snippet_is_overwritten(self, tree, tmp_path, deps_ok, monkeypatch):
        leaked = _result("Private Key", "./app.py", 1)
        leaked["locations"][0]["physicalLocation"]["region"]["snippet"] = {
            "text": "VALUE-THAT-MUST-NOT-SURVIVE"
        }
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_text=_report([leaked])),
            monkeypatch,
        )
        assert "VALUE-THAT-MUST-NOT-SURVIVE" not in report.model_dump_json()

    def test_the_report_round_trips_as_sarif(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        report = _run(
            _scanner(tree, tmp_path),
            FakeGgshield(report_from=lambda root: _positive(Path(root))),
            monkeypatch,
        )
        again = SarifReport.model_validate(json.loads(report.model_dump_json()))
        assert _findings(again) == POSITIVE_EXPECTED


class TestSnippetTexts:
    """What the scanner's own pass overwrites, and what covers the rest.

    ``_post_process_sarif`` overwrites a ``region.snippet`` (``TestReport``). Any
    other snippet text, a context region's included, is masked whole by the pass
    over the whole report, which reads every ggshield result as a secret finding
    (TestAContextRegionOfAGgshieldOrKingfisherResult, in
    tests/unit/utils/test_secret_masking_more_locations.py). The module text and
    the snippet cell of the facets register say both.
    """

    def test_the_module_text_names_the_pass_that_covers_the_other_snippets(self):
        text = " ".join((gs.__doc__ or "").split())

        assert (
            "If a future release adds snippet text, ``_post_process_sarif`` "
            "overwrites a ``region.snippet`` with ``REDACTED``, and the report-wide "
            "secret masking (``utils/secret_masking.py``) masks any other snippet "
            "text, a ``contextRegion`` snippet included, whole before results are "
            "saved or any reporter runs."
        ) in text
        assert "Any snippet text a future release adds is overwritten" not in text

    def test_the_snippet_cell_names_the_pass_that_covers_the_other_snippets(self):
        cell = vars(GgshieldScanner)[SCANNER_FACETS_ATTR].snippet

        assert cell.state is FacetState.NA
        assert " ".join((cell.reason or "").split()) == (
            "the SARIF writer never writes the secret value; if a future release "
            "adds snippet text, _post_process_sarif overwrites a region.snippet "
            "with REDACTED and the report-wide secret masking masks any other "
            "snippet (a contextRegion snippet included) whole"
        )


class TestModuleText:
    """The module text says what ggshield is given, as the code and the page do."""

    @staticmethod
    def _text() -> str:
        return " ".join((gs.__doc__ or "").split())

    def test_it_says_a_source_target_is_always_given_a_copy_without_link_or_git(self):
        text = self._text()

        assert (
            "For a source target ggshield is always given a copy of the files ASH "
            "may send" in text
        )
        assert "so it holds no link and no ``.git`` entry" in text

    def test_it_says_what_the_staged_copy_holds(self):
        text = self._text()

        assert (
            "The copy holds the working-tree copy of each staged file the scan set "
            "keeps" in text
        )
        assert (
            "Under the pre-commit framework, which stashes unstaged changes around "
            "the hooks, that is the staged content" in text
        )
        assert "An untracked file is not copied" in text
        assert "never an unstaged edit" not in text

    def test_it_says_when_an_earlier_runs_output_directory_refuses_the_run(self):
        text = self._text()

        assert (
            "a run whose files to send hold a file under it is refused, naming the "
            "directory" in text
        )
        assert (
            "Only ``.ash/ash_output`` under the scanned root and under the working "
            "directory is recognized as an earlier run's output" in text
        )
        assert "a directory with another name is sent like any other" in text

    def test_it_says_when_a_directory_git_names_refuses_the_run(self):
        text = self._text()

        assert (
            "A directory git does name is looked at again when the copy is made" in text
        )
        assert (
            "a scan set built while git did not answer holds an earlier run's "
            "untracked files, and git has answered by then"
        ) in text
        assert (
            "A run whose files to send hold a file under it that git does not list "
            "as tracked is refused too, naming the directory and the first such file"
        ) in text
        assert (
            "When git gives no list then, every file to send under it is held, and "
            "the error carries git's"
        ) in text

    def test_it_says_the_link_rules_are_for_a_non_source_target_only(self):
        assert "so what follows applies to a non-source target only" in self._text()

    def test_it_says_a_run_with_nothing_to_send_is_graded_skipped(self):
        assert "the row is graded SKIPPED" in self._text()

    def test_the_nothing_to_scan_reason_says_it_holds_for_a_non_source_target(self):
        doc = " ".join((GgshieldScanner.nothing_to_scan_reason.__doc__ or "").split())

        assert "non-source target" in doc
        assert "walks the target itself" not in doc


class TestRelativeUri:
    @pytest.mark.parametrize(
        ("uri", "expected"),
        [
            ("/work/src/a/b.py", "a/b.py"),
            ("file:///work/src/a/b.py", "a/b.py"),
            ("./a/b.py", "a/b.py"),
            ("a/b.py", "a/b.py"),
            ("/elsewhere/b.py", "/elsewhere/b.py"),
            ("/work/src2/b.py", "/work/src2/b.py"),
        ],
    )
    def test_uri_forms(self, uri, expected):
        assert gs._relative_uri(uri, Path("/work/src")) == expected


class TestExitStatus:
    def test_zero_and_one_are_success(self, tree, tmp_path, deps_ok, monkeypatch):
        for code in (0, 1):
            scanner = _scanner(tree, tmp_path)
            report = _run(
                scanner, FakeGgshield(report_text=NEGATIVE, exit_code=code), monkeypatch
            )
            assert isinstance(report, SarifReport)

    @pytest.mark.parametrize(
        ("code", "words"),
        [
            (2, "usage"),
            (3, "authentication"),
            (4, "did not respond"),
            (128, "unexpected"),
        ],
    )
    def test_any_other_code_fails_even_with_a_report_on_disk(
        self, tree, tmp_path, deps_ok, monkeypatch, code, words
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=_positive(tree), exit_code=code)
        with pytest.raises(ScannerError, match=words):
            _run(scanner, fake, monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeGgshield(report_text=None, exit_code=0), monkeypatch)

    def test_stderr_is_not_copied_into_the_errors(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        # A finished run's stderr goes to the log file and never into the response. A
        # run killed at its timeout does hand the response what the tool had printed,
        # so it shows where that stream ends up: in the log, and not in the errors.
        scanner = _scanner(tree, tmp_path)
        started = _spawn_ends(
            monkeypatch, stderr="line quoted from the scanned tree\n", timed_out=True
        )
        with pytest.raises(ScannerError, match="timed out"):
            _scan_the_source(scanner)
        log = _stderr_log(scanner).read_text(encoding="utf-8")
        assert started, "the replaced spawn was never reached"
        assert "quoted from the scanned tree" in log
        assert any("timed out" in line for line in scanner.errors)
        assert "quoted from the scanned tree" not in " ".join(scanner.errors)

    def test_the_failure_message_names_the_log_and_does_not_quote_it(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(
            monkeypatch, exit_code=3, stderr="line quoted from the scanned tree\n"
        )
        with pytest.raises(ScannerError) as raised:
            _scan_the_source(scanner)
        message = str(raised.value)
        log = _stderr_log(scanner)
        assert f"ggshield's log is not quoted here; see {log.as_posix()}" in message
        assert "an authentication error" in message
        assert "accepted codes are [0, 1]" in message
        assert "quoted from the scanned tree" not in message
        assert FAKE_KEY_VALUE not in message

    def test_a_failure_after_an_accepted_exit_code_does_not_quote_the_log(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        # Exit 1 is ggshield's "found secrets", an accepted code. The run wrote no
        # report, so the scan fails reading it, and the message is built beside a
        # log that holds text from the scanned tree.
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(
            monkeypatch, exit_code=1, stderr="line quoted from the scanned tree\n"
        )
        with pytest.raises(ScannerError) as raised:
            _scan_the_source(scanner)
        message = str(raised.value)
        log = _stderr_log(scanner)
        assert "quoted from the scanned tree" in log.read_text(encoding="utf-8")
        assert f"ggshield's log is not quoted here; see {log.as_posix()}" in message
        assert "quoted from the scanned tree" not in message

    def test_a_run_ash_could_not_stop_has_no_exit_code(self, tree, tmp_path):
        """ggshield may still be running, and the code the timeout recorded is not one
        it returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "ggshield.sarif"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop ggshield" in message
        assert "exit code 124" not in message
        assert "accepted codes" not in message
        assert "stderr.log" in message
        assert "not quoted" in message

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, deps_ok, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(timed_out=True)
        with pytest.raises(ScannerError, match="timed out"):
            _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= scanner.config.options.scan_timeout


class TestMalformedReport:
    @pytest.mark.parametrize(
        "text",
        [
            "not json at all",
            "",
            "[]",
            "{}",
            json.dumps({"version": "2.1.0", "runs": []}),
        ],
    )
    def test_an_unreadable_report_fails_the_scan_and_never_reads_as_clean(
        self, tree, tmp_path, deps_ok, monkeypatch, text
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGgshield(report_text=text, exit_code=0)
        with pytest.raises(ScannerError):
            _run(scanner, fake, monkeypatch)
