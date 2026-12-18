# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""GosecScanner: the invocation, exit status handling, severity and failure cases.

The report the scan() tests read is a capture of a real gosec v2.30.0 run
(``tests/test_data/scanners/gosec/captured/``; its README gives the argv, version and
inputs). Its expected findings are written out below by hand from that capture, not
derived from the code under test. The synthetic SARIF helpers build only the edge
cases a capture cannot hold (a rule whose tag cannot be read, a malformed report).
Most scan() tests replace ``_run_subprocess`` with a fake that records the argv,
writes the report and answers with the exit code. The test of what becomes of gosec's
stderr replaces only the call that would start gosec, so ``_run_subprocess`` and
``_process_command_response`` run as they do in a scan. No test needs gosec or the Go
toolchain, so all of them run on every platform, except that a class whose tests make
symlinks is skipped on a host that cannot make one, and the ``pkg/trailing.`` row of
``TestLinks`` is skipped on Windows, which cannot create a name that ends in a dot.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.plugin_base import CustomCommand
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_gosec_plugins
from automated_security_helper.plugin_modules.ash_gosec_plugins import (
    gosec_scanner as gs,
)
from automated_security_helper.plugin_modules.ash_gosec_plugins.gosec_scanner import (
    GosecScanner,
    GosecScannerConfig,
    GosecScannerConfigOptions,
    gosec_reads_link,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import scan_output_dirs, subprocess_utils
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.tool_downloads import downloadable_tools

pytestmark = pytest.mark.unit


def _rule(rule_id: str, severity: str) -> Dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": f"{rule_id} description"},
        "properties": {"tags": ["security", severity], "precision": "high"},
    }


def _result(rule_id: str, level: str, uri: str, line: int) -> Dict[str, Any]:
    return {
        "ruleId": rule_id,
        "ruleIndex": 0,
        "level": level,
        "message": {"text": f"{rule_id} finding"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": line,
                        "endLine": line,
                        "startColumn": 1,
                        "endColumn": 10,
                        "snippet": {"text": "code"},
                    },
                }
            }
        ],
    }


def _sarif(rules: List[Dict[str, Any]], results: List[Dict[str, Any]]) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0-rtm.5.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "gosec",
                            "version": "v2.30.0",
                            "semanticVersion": "2.30.0",
                            "informationUri": "https://github.com/securego/gosec/",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
    )


FIXTURES = Path(__file__).resolve().parents[3] / "test_data" / "scanners" / "gosec"
CAPTURED = FIXTURES / "captured"

#: A real gosec v2.30.0 report over FIXTURES/positive: G402 TLS InsecureSkipVerify
#: (rule tag HIGH, native level error), G304 file inclusion via variable (MEDIUM,
#: error), G104 unhandled error (LOW, warning), in gosec's own result order.
POSITIVE = (CAPTURED / "positive.sarif").read_text(encoding="utf-8")
#: A real gosec v2.30.0 report over FIXTURES/negative: no results, exit 0.
NEGATIVE = (CAPTURED / "negative.sarif").read_text(encoding="utf-8")

#: The part of gosec's JSON report (``-stdout=true -verbose=json``) that the scanner
#: reads, as a run that loaded every package prints it: an empty "Golang errors" map.
NO_LOAD_ERRORS = json.dumps({"Golang errors": {}, "Issues": [], "Stats": {}})


def _load_errors(*files: str) -> str:
    """gosec's JSON report for a run whose packages did not load in ``files``."""
    return json.dumps(
        {
            "Golang errors": {
                name: [{"line": 3, "column": 2, "error": "PLANTED-LOAD-ERROR"}]
                for name in files
            },
            "Issues": [],
            "Stats": {},
        }
    )


#: What POSITIVE must produce: (ruleId, SARIF level, ASH severity, uri, line).
#: The ASH level is set from the severity, so G304 (error natively) becomes warning.
POSITIVE_EXPECTED = [
    ("G402", "error", "HIGH", "pkg/client.go", 12),
    ("G304", "warning", "MEDIUM", "pkg/util.go", 7),
    ("G104", "note", "LOW", "pkg/util.go", 14),
]

#: The native levels in the capture, written from reading it: what gosec itself says
#: before the adapter rates each result.
POSITIVE_NATIVE_LEVELS = {"G402": "error", "G304": "error", "G104": "warning"}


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


class FakeGosec:
    """Stands in for _run_subprocess: records argv, writes the report where -out says, prints ``stdout``."""

    def __init__(
        self,
        sarif_text: Optional[str] = POSITIVE,
        exit_code: int = 1,
        stderr: str = "",
        timed_out: bool = False,
        stdout: Optional[str] = NO_LOAD_ERRORS,
    ):
        self.sarif_text, self.exit_code = sarif_text, exit_code
        self.stderr, self.timed_out = stderr, timed_out
        self.stdout = stdout
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            self.calls.append(
                {"argv": list(command), "env": env, "timeout": timeout, "cwd": cwd}
            )
            if self.timed_out:
                scanner.exit_code = -9
                return {"returncode": -9, "stdout": "", "stderr": "", "timed_out": True}
            out_arg = next(a for a in command if a.startswith("-out="))
            path = Path(out_arg.split("=", 1)[1])
            if self.sarif_text is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(self.sarif_text, encoding="utf-8")
            scanner.exit_code = self.exit_code
            response: Dict[str, Any] = {
                "returncode": self.exit_code,
                "stderr": self.stderr,
            }
            # The runner hands back stdout only when there is some (stdout=None
            # stands for a run that printed nothing).
            if self.stdout is not None:
                response["stdout"] = self.stdout
            return response

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _scanner(source: Path, tmp_path: Path, **options) -> GosecScanner:
    output = tmp_path / "out"
    return GosecScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GosecScannerConfig(
            enabled=True, options=GosecScannerConfigOptions(**options)
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n")
    (src / "main.go").write_text("package main\n\nfunc main() {}\n")
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(gs, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _run(scanner, fake, monkeypatch, target=None, target_type="source"):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type=target_type
    )


def _spawn_ends(
    monkeypatch,
    *,
    exit_code: int = 0,
    stderr: str = "",
    stdout: str = NO_LOAD_ERRORS,
    sarif_text: Optional[str] = None,
    timed_out: bool = False,
) -> List[List[str]]:
    """Replace only the call that would start gosec; return each argv it was given.

    ``_run_subprocess``, the stream-log writes and ``_process_command_response`` run
    as in a scan, so what gosec printed goes where it goes in a scan. The child ends
    with ``exit_code`` having printed ``stderr`` or, with ``timed_out``, is killed at
    its timeout with that much of its stderr read. It prints ``stdout`` (gosec's JSON
    report) and, given ``sarif_text``, writes that report where ``-out`` says;
    otherwise it writes no report.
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
        if sarif_text is not None:
            out_arg = next(a for a in args if a.startswith("-out="))
            path = Path(out_arg.split("=", 1)[1])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(sarif_text, encoding="utf-8")
        return subprocess.CompletedProcess(
            args, exit_code, stdout=stdout, stderr=stderr
        )

    monkeypatch.setattr(subprocess_utils, "_run_plain", run)
    # A name that resolves nowhere reaches the replaced runner on Windows too.
    monkeypatch.setattr(subprocess_utils, "_refuse_unresolved_on_windows", False)
    return started


def _scan_the_source(scanner: GosecScanner) -> Any:
    """``scan()`` the source tree."""
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _stderr_log(scanner: GosecScanner) -> Path:
    """The file a scan of the source writes gosec's stderr to."""
    return Path(scanner.results_dir).absolute() / "source" / "GosecScanner.stderr.log"


def _error_map_file(scanner: GosecScanner) -> Path:
    """The file a scan of the source writes gosec's "Golang errors" map to, beside
    ``gosec.sarif``."""
    return Path(scanner.results_dir).absolute() / "source" / "gosec.golang-errors.json"


def _scanner_writing_inside(source: Path) -> GosecScanner:
    """A scanner whose output directory, ``out``, is inside the tree it scans, as the
    default ``.ash/ash_output`` is."""
    output = source / "out"
    output.mkdir(exist_ok=True)
    return GosecScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GosecScannerConfig(enabled=True, options=GosecScannerConfigOptions()),
    )


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert GosecScannerConfig().enabled is True
        assert GosecScannerConfig().name == "gosec"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "gosec")

    def test_the_module_exports_the_scanner(self):
        assert ash_gosec_plugins.ASH_SCANNERS == [GosecScanner]
        assert ash_gosec_plugins.ASH_REPORTERS == []

    def test_declared_class_variables(self):
        assert GosecScanner.python_only is False
        assert GosecScanner.success_exit_codes == {0, 1}
        assert GosecScanner.sandbox_requirements == SandboxRequirements(
            env_names=("GOWORK",)
        )


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeGosec()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[0] == "gosec"
        assert "-fmt=sarif" in argv
        assert "-nosec=true" in argv
        assert "-stdout=true" in argv
        assert "-verbose=json" in argv
        assert any(a.startswith("-out=") and a.endswith("gosec.sarif") for a in argv)
        # "--" ends flag parsing; the source target is ./... from the source dir.
        assert argv[-2:] == ["--", "./..."]

    def test_tests_are_scanned_only_when_asked(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        off = FakeGosec()
        _run(_scanner(tree, tmp_path), off, monkeypatch)
        assert not any(a.startswith("-tests") for a in off.argv)
        on = FakeGosec()
        _run(_scanner(tree, tmp_path, include_tests=True), on, monkeypatch)
        assert "-tests=true" in on.argv

    @pytest.mark.parametrize(
        "flag", ["-conf", "-no-fail", "-nosec=false", "-ai-api-key", "-ai-api-provider"]
    )
    def test_flags_that_read_config_hide_findings_or_reach_the_network_are_not_passed(
        self, tree, tmp_path, on_path, monkeypatch, flag
    ):
        converted = tmp_path / "converted"
        converted.mkdir()
        (converted / "x.go").write_text("package x\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeGosec()
        _run(scanner, fake, monkeypatch)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        # The scanner runs over the source and then the converted tree, so the flag
        # is looked for in every argv gosec was started with, not the first alone.
        argvs = [call["argv"] for call in fake.calls]
        assert len(argvs) == 2
        for argv in argvs:
            assert argv[0] == "gosec"
            assert not any(a == flag or a.startswith(flag + "=") for a in argv)

    def test_the_converted_target_is_scanned_by_absolute_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "converted"
        converted.mkdir()
        (converted / "x.go").write_text("package x\n")
        fake = FakeGosec()
        _run(
            _scanner(tree, tmp_path),
            fake,
            monkeypatch,
            target=converted,
            target_type="converted",
        )
        assert fake.argv[-2:] == ["--", converted.absolute().as_posix() + "/..."]


class TestWhatTheGoCommandIsTold:
    """gosec loads packages through the go command, and the go command fetches.

    Left to the operator's environment it takes modules from GOPROXY (a public proxy
    by default, and the hosts the module paths name for a module that GOPRIVATE or
    GONOPROXY matches), checks them against GOSUMDB, may download a newer toolchain than
    the one installed (GOTOOLCHAIN), and reads the settings ``go env -w`` saved (GOENV).
    It also reads ``$GOROOT/go.env`` whatever GOENV says, and takes a variable that is
    unset or empty in its environment from that file. ASH hands the tool an environment
    of its own (``gosec_environment``), as it does for KICS, that holds six values
    whatever the parent held: GOPROXY, GOSUMDB and GOENV off, GOTOOLCHAIN local, and
    GOPRIVATE and GONOPROXY set to ``none``, a pattern no module path matches. These
    tests read that environment where the scan returns it and where it reaches the
    spawn, and the register row and the error text that say so. None runs gosec or the
    go command.
    """

    #: What the operator's environment can hold that lets the go command fetch, a
    #: module cache that is theirs, and a PATH.
    PARENT = {
        "GOPROXY": "https://proxy.example.invalid",
        "GOSUMDB": "sum.example.invalid",
        "GOTOOLCHAIN": "auto",
        "GOENV": "/operator/go/env",
        "GOPRIVATE": "*.example.invalid",
        "GONOPROXY": "*.example.invalid",
        "GOMODCACHE": "/operator/go/pkg/mod",
        "PATH": "/operator/bin",
    }

    #: The six values ASH sets, whatever the parent held: the four that turn the go
    #: command's fetches off, and the two lists of private modules, set to ``none``, a
    #: pattern no module path matches.
    SET = {
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTOOLCHAIN": "local",
        "GOENV": "off",
        "GOPRIVATE": "none",
        "GONOPROXY": "none",
    }

    def test_the_environment_sets_the_six_values_whatever_the_parent_held(self):
        parent = dict(self.PARENT)

        env = gs.gosec_environment(parent)

        assert {name: env[name] for name in self.SET} == self.SET
        assert parent == self.PARENT, "the mapping it was given is left as it was"

    @pytest.mark.parametrize(
        "name", ["GOPRIVATE", "GONOPROXY", "goprivate", "GoNoProxy"]
    )
    def test_the_two_private_module_lists_read_none_whatever_the_parents_spelling(
        self, name
    ):
        """GONOPROXY, which GOPRIVATE sets by default, sends a module to its version
        control repository whatever GOPROXY says, and the go command takes either list
        from ``$GOROOT/go.env`` when its environment leaves it unset or empty. Each is
        set to ``none``, a pattern no module path matches, under its upper-case name,
        and no other spelling of the name the parent used is left."""
        env = gs.gosec_environment({name: "*", "UNRELATED_TEST_SETTING": "kept"})

        assert env[name.upper()] == "none"
        assert [n for n in env if n.upper() == name.upper()] == [name.upper()]
        assert env["UNRELATED_TEST_SETTING"] == "kept"

    @pytest.mark.parametrize(
        "name", ["goproxy", "GoProxy", "gosumdb", "Gotoolchain", "goenv", "GoEnv"]
    )
    def test_names_are_compared_in_upper_case(self, name):
        """Windows folds the case of a variable's name, so a spelling is the same one."""
        env = gs.gosec_environment({name: "x", "UNRELATED_TEST_SETTING": "kept"})

        assert name not in env
        assert env[name.upper()] == self.SET[name.upper()]
        assert env["UNRELATED_TEST_SETTING"] == "kept"

    def test_the_other_variables_are_kept(self):
        env = gs.gosec_environment(self.PARENT)

        assert env["GOMODCACHE"] == "/operator/go/pkg/mod"
        assert env["PATH"] == "/operator/bin"

    def test_a_parent_holding_none_of_them_gets_the_six_values_too(self):
        assert gs.gosec_environment({}) == self.SET

    def test_the_environment_the_scan_returns_is_that_environment(
        self, tree, tmp_path, monkeypatch
    ):
        for name, value in self.PARENT.items():
            if name != "PATH":
                monkeypatch.setenv(name, value)
        monkeypatch.setenv("PATH", f"/operator/bin{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv("goproxy", "https://lower.example.invalid")
        monkeypatch.setenv("GoSumDB", "mixed.example.invalid")
        scanner = _scanner(tree, tmp_path)

        _argv, _report, env = scanner._execute_scan(
            target=tree, target_type="source", global_ignore_paths=[]
        )

        assert env is not None, "an environment of its own, not the parent's"
        # By its names and the values planted here: a failure would print the whole
        # environment.
        assert {name: env[name] for name in self.SET} == self.SET
        assert env["GOPRIVATE"] == "none", "not the parent's list of private modules"
        assert env["GONOPROXY"] == "none", "not the parent's list of private modules"
        assert not [n for n in env if n not in self.SET and n.upper() in self.SET]
        assert env["GOMODCACHE"] == "/operator/go/pkg/mod"
        assert env["PATH"].startswith("/operator/bin")

    def test_the_scan_starts_the_tool_with_that_environment(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv("GOPROXY", "https://proxy.example.invalid")
        monkeypatch.setenv("GOPRIVATE", "*.example.invalid")
        fake = FakeGosec()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        env = fake.calls[0]["env"]
        assert env is not None, "an environment of its own, not the parent's"
        assert {name: env[name] for name in self.SET} == self.SET
        assert env["GOPRIVATE"] == "none", "not the parent's list of private modules"
        assert env["GONOPROXY"] == "none", "set although the parent held none"

    def test_exit_one_with_no_findings_names_the_remedies(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Packages that did not load: the run is no clean scan, and the error says what
        to do about it, since the go command has nothing to fetch with. The error says
        which kind of run each statement holds for: ASH sets the go command's
        environment in a run without ``--sandbox``, a sandboxed run is by default
        passed no network and no Go environment variable except ``GOWORK=off``, and
        in an ``--offline`` run ``GOPROXY=off`` and ``GOTOOLCHAIN=local`` as well, and
        a go.work above the scanned tree is not used in either."""
        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text=NEGATIVE, exit_code=1),
                monkeypatch,
            )

        text = str(raised.value)
        for remedy in ("go mod download", "go mod vendor", "GOPROXY=off"):
            assert remedy in text, text
        # The environment a run without --sandbox gets, and what a --sandbox run gets
        # by default and in an --offline run
        # (tests/unit/plugin_modules/test_gosec_sandbox_requirements.py).
        without_sandbox = (
            "In a run without --sandbox, ASH runs the go command with GOPROXY=off and "
            "GOTOOLCHAIN=local and reads no `go env -w` settings (GOENV=off)"
        )
        assert without_sandbox in text, text
        with_sandbox = (
            "by default, a --sandbox run gets no network and no Go environment "
            "variable except the GOWORK=off that keeps a go.work above the scanned "
            "tree out of use, and in an --offline run GOPROXY=off and "
            "GOTOOLCHAIN=local as well"
        )
        assert with_sandbox in text, text
        # A module cache set only with `go env -w` GOPATH is not read in a run without
        # --sandbox, and a go.work above the tree is not used with --sandbox or
        # without, so the remedies name both and say which kind of run each holds for.
        assert "GOPATH" in text, text
        go_env_w = (
            "In a run without --sandbox, a GOMODCACHE or GOPATH set only with "
            "`go env -w` must be set in the environment instead."
        )
        assert go_env_w in text, text
        go_work = (
            "With --sandbox or without, a go.work above the scanned tree is not "
            "used (GOWORK=off)"
        )
        assert go_work in text, text
        assert "not treated as clean" in text
        # A sandboxed run is passed neither GOMODCACHE nor GOPATH by default
        # (tests/unit/plugin_modules/test_gosec_sandbox_requirements.py) and has the
        # home directory hidden (``_policy_home`` in utils/sandbox/policy.py names the
        # home directory the policy hides), so the module cache a `go mod download`
        # filled is not the one it reads: the remedy says so.
        scoped = (
            "a --sandbox run does not use that cache, because by default it is "
            "passed neither GOMODCACHE nor GOPATH and does not see your home directory"
        )
        assert scoped in text, text

    def test_the_network_row_says_what_the_environment_is(self):
        network = vars(GosecScanner)["operational_facets"].network

        assert network.fetch_kind is opsf.FetchKind.NONE
        assert network.fetches == ()
        for token in (
            "gosec_environment",
            "GOPROXY=off",
            "GOSUMDB=off",
            "GOTOOLCHAIN=local",
            "GOENV=off",
            "GOPRIVATE=none",
            "GONOPROXY=none",
            "go telemetry on",
            "no environment variable turns it off",
        ):
            assert token in network.source, token
        # The environment is the one a run without --sandbox gets, and the row says so.
        scoped = (
            "in a run without --sandbox the go command gosec starts runs with the "
            "environment gosec_environment builds"
        )
        assert scoped in network.source, network.source


class TestPackagesThatDidNotLoad:
    """gosec's JSON report maps what it could not load or check to its errors.

    gosec scans the packages that did load and its SARIF does not say which it skipped,
    so the scan reads the "Golang errors" map of the JSON report gosec prints on stdout
    and refuses a run whose map has an entry that counts, or whose report cannot be
    read. A key of the map is a file, a package directory or nothing at all (an
    unnamed package), so the refusal counts entries and does not call each a file
    gosec did not scan, and it names the file the map is written to.
    """

    def test_findings_beside_packages_that_did_not_load_are_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)

        with pytest.raises(ScannerError) as raised:
            _run(
                scanner,
                FakeGosec(stdout=_load_errors("/src/pkg/a.go", "/src/pkg/b.go")),
                monkeypatch,
            )

        text = str(raised.value)
        assert "errors for 2 entries" in text, text
        # A key can be a package directory or empty, and the scan does not know which
        # entries are files: the old wording called each one a file it did not scan.
        assert "file(s)" not in text and "did not scan them" not in text, text
        assert _error_map_file(scanner).as_posix() in text, text
        assert "not treated as complete" in text, text
        for remedy in ("go mod download", "go mod vendor", "GOPATH"):
            assert remedy in text, text
        # The paths and the errors come from the scanned code: neither is quoted.
        assert "PLANTED-LOAD-ERROR" not in text
        assert "a.go" not in text and "b.go" not in text

    def test_exit_zero_with_a_package_that_did_not_load_is_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError, match=r"errors for 1 entry"):
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(
                    sarif_text=NEGATIVE, exit_code=0, stdout=_load_errors("/src/x.go")
                ),
                monkeypatch,
            )

    @pytest.mark.parametrize(
        "stdout",
        [NO_LOAD_ERRORS, json.dumps({"Golang errors": None, "Issues": []})],
        ids=["an empty map", "null"],
    )
    def test_control_a_report_with_no_load_error_is_a_complete_scan(
        self, tree, tmp_path, on_path, monkeypatch, stdout
    ):
        scanner = _scanner(tree, tmp_path)

        report = _run(scanner, FakeGosec(stdout=stdout), monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        # An empty or null map is nothing to record: no file is written for it.
        assert not _error_map_file(scanner).exists()

    @pytest.mark.parametrize(
        "stdout",
        [
            None,
            "",
            "not json",
            "[]",
            json.dumps({"Issues": []}),
            json.dumps({"Golang errors": []}),
            json.dumps({"Golang errors": "x"}),
        ],
        ids=[
            "no stdout",
            "empty",
            "not JSON",
            "not an object",
            "no such key",
            "a list",
            "a string",
        ],
    )
    def test_a_report_that_cannot_be_read_is_refused(
        self, tree, tmp_path, on_path, monkeypatch, stdout
    ):
        with pytest.raises(ScannerError) as raised:
            _run(_scanner(tree, tmp_path), FakeGosec(stdout=stdout), monkeypatch)

        text = str(raised.value)
        assert "could not read gosec's record of the packages it could not load" in text
        assert "not treated as complete" in text, text

    @pytest.mark.parametrize(
        "report, expected",
        [
            (NO_LOAD_ERRORS, {}),
            (json.dumps({"Golang errors": None}), {}),
            (
                _load_errors("/x.go"),
                {"/x.go": [{"line": 3, "column": 2, "error": "PLANTED-LOAD-ERROR"}]},
            ),
            (None, None),
            (b"{}", None),
            ("{", None),
            (json.dumps({"Golang errors": 3}), None),
        ],
        ids=["empty map", "null", "one file", "None", "bytes", "cut JSON", "a number"],
    )
    def test_the_reader_alone(self, report, expected):
        """The map itself for a report that has one, ``{}`` when it is empty or
        ``null``, and None for a report that cannot be read."""
        assert gs.golang_errors(report) == expected

    def test_through_the_runner_the_report_reaches_no_log_output_or_error(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """``_run_subprocess`` runs as in a scan; only the call that starts gosec is
        replaced. The JSON report reaches the grading and nowhere else."""
        printed = json.dumps(
            {
                "Golang errors": {},
                "Issues": [{"code": "PLANTED-SOURCE-LINE", "file": "/src/pkg/a.go"}],
                "Stats": {},
            }
        )
        scanner = _scanner(tree, tmp_path)
        started = _spawn_ends(
            monkeypatch, exit_code=1, stdout=printed, sarif_text=POSITIVE
        )

        report = _scan_the_source(scanner)

        assert _findings(report) == POSITIVE_EXPECTED
        assert "-stdout=true" in started[0] and "-verbose=json" in started[0]
        source_dir = Path(scanner.results_dir).absolute() / "source"
        assert not (source_dir / "GosecScanner.stdout.log").exists()
        kept = " ".join(map(str, [*scanner.output, *scanner.errors]))
        assert "PLANTED-SOURCE-LINE" not in kept

    def test_through_the_runner_a_package_that_did_not_load_is_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(
            monkeypatch,
            exit_code=1,
            stdout=_load_errors("/src/pkg/a.go"),
            sarif_text=POSITIVE,
        )

        with pytest.raises(ScannerError) as raised:
            _scan_the_source(scanner)

        text = str(raised.value)
        assert "errors for 1 entry" in text, text
        assert "PLANTED-LOAD-ERROR" not in text

    def test_the_load_error_refusal_says_the_files_are_under_ashs_output_dirs(self):
        """The entries the count leaves out are for files ASH wrote under any of its
        output directories inside the tree, an earlier run's included, so the message
        says one of them and not this run's own."""
        text = gs.load_errors_refusal(1, None)

        wanted = (
            "not counting files ASH wrote under one of its output directories inside "
            "the scanned tree"
        )
        assert wanted in text, text


class TestTheGolangErrorsMapIsKept:
    """gosec's stdout is returned and never logged, so the map of what it could not
    load is written to a file beside the SARIF, and a refusal names that file."""

    def test_the_golang_errors_map_is_written_beside_the_sarif(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        printed = _load_errors("/src/pkg/a.go")
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(monkeypatch, exit_code=1, stdout=printed, sarif_text=POSITIVE)

        with pytest.raises(ScannerError):
            _scan_the_source(scanner)

        written = _error_map_file(scanner)
        assert (written.parent / "gosec.sarif").is_file()
        text = written.read_text(encoding="utf-8")
        assert json.loads(text) == json.loads(printed)["Golang errors"]
        assert "/src/pkg/a.go" in json.loads(text)
        # The map is the one place the errors are kept, so the error text is in it.
        assert "PLANTED-LOAD-ERROR" in text
        # gosec's stdout still reaches no log, output or error line.
        assert not (written.parent / "GosecScanner.stdout.log").exists()
        kept = " ".join(map(str, [*scanner.output, *scanner.errors]))
        assert "PLANTED-LOAD-ERROR" not in kept

    def test_a_map_that_cannot_be_written_is_said_so_and_the_scan_is_still_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        def refused(path, *args, **kwargs):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(gs, "open_for_write_bytes", refused)
        scanner = _scanner(tree, tmp_path)

        with pytest.raises(ScannerError) as raised:
            _run(scanner, FakeGosec(stdout=_load_errors("/src/pkg/a.go")), monkeypatch)

        text = str(raised.value)
        assert "errors for 1 entry" in text, text
        assert "could not write that map" in text, text
        # No file is named that is not there.
        assert "gosec.golang-errors.json" not in text, text
        assert not _error_map_file(scanner).exists()

    def test_a_map_an_earlier_run_left_does_not_outlive_a_clean_run(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeGosec(stdout=_load_errors("/src/pkg/a.go")), monkeypatch)
        assert _error_map_file(scanner).is_file()

        report = _run(scanner, FakeGosec(), monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert not _error_map_file(scanner).exists()


class TestLoadErrorsInFilesAshWrote:
    """With the output directory inside the tree, gosec's map can hold entries for
    files ASH wrote there (archive members it converted, an earlier run's output),
    which fail to load by construction. They are left out the way the drop leaves out
    a result in such a file, and the exit 1 refusal then names the directory.

    Nothing under the output directory is committed in these trees, so every file in
    it is ASH's. The committed case, which needs git's answer, is in
    test_gosec_committed_output_files_are_kept.py.
    """

    def test_load_errors_only_in_files_ash_wrote_do_not_refuse_a_clean_scan(
        self, tree, on_path, monkeypatch
    ):
        scanner = _scanner_writing_inside(tree)
        printed = _load_errors("out/reports/copied.go")

        report = _run(
            scanner,
            FakeGosec(sarif_text=NEGATIVE, exit_code=0, stdout=printed),
            monkeypatch,
        )

        assert _findings(report) == []
        # The map is kept whole, whatever the scan made of it.
        written = json.loads(_error_map_file(scanner).read_text(encoding="utf-8"))
        assert list(written) == ["out/reports/copied.go"]

    def test_an_entry_in_the_tree_still_refuses_beside_one_in_files_ash_wrote(
        self, tree, on_path, monkeypatch
    ):
        scanner = _scanner_writing_inside(tree)
        printed = _load_errors("out/reports/copied.go", "pkg/a.go")

        with pytest.raises(ScannerError) as raised:
            _run(
                scanner,
                FakeGosec(sarif_text=NEGATIVE, exit_code=0, stdout=printed),
                monkeypatch,
            )

        text = str(raised.value)
        assert "errors for 1 entry" in text, text
        assert _error_map_file(scanner).as_posix() in text, text
        # The map holds both entries, the one the count leaves out too.
        written = json.loads(_error_map_file(scanner).read_text(encoding="utf-8"))
        assert sorted(written) == ["out/reports/copied.go", "pkg/a.go"]

    def test_an_entry_with_no_name_cannot_be_placed_so_it_counts(
        self, tree, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError, match=r"errors for 1 entry"):
            _run(
                _scanner_writing_inside(tree),
                FakeGosec(sarif_text=NEGATIVE, exit_code=0, stdout=_load_errors("")),
                monkeypatch,
            )

    def test_exit_one_with_load_errors_only_in_files_ash_wrote_names_the_directory(
        self, tree, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner_writing_inside(tree),
                FakeGosec(
                    sarif_text=NEGATIVE,
                    exit_code=1,
                    stdout=_load_errors("out/reports/copied.go"),
                ),
                monkeypatch,
            )

        text = str(raised.value)
        assert "not treated as clean" in text, text
        assert "'out'" in text, text
        assert "--output-dir" in text, text
        # Those remedies cannot clear a refusal for ASH's own files.
        assert "go mod download" not in text and "go mod vendor" not in text, text

    def test_an_unreadable_report_beside_dropped_results_is_refused_as_unreadable(
        self, tree, on_path, monkeypatch
    ):
        """gosec exited 1 and its only result is in a file ASH wrote, so the drop
        leaves nothing, but the report that holds the map of load errors could not be
        read. The refusal says that. It does not say every load error gosec reported is
        in a file ASH wrote, which nothing read can tell.
        """
        report = _sarif(
            [_rule("G104", "LOW")],
            [_result("G104", "warning", "out/reports/copied.go", 3)],
        )

        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner_writing_inside(tree),
                FakeGosec(sarif_text=report, exit_code=1, stdout="{"),
                monkeypatch,
            )

        text = str(raised.value)
        assert gs.UNREADABLE_GOLANG_REPORT in text, text
        assert "every load error" not in text, text

    @pytest.mark.parametrize(
        "own",
        [True, False],
        ids=["this run's own output", "an earlier run's output"],
    )
    def test_a_refusal_without_a_read_report_claims_only_the_results(
        self, tree, monkeypatch, own
    ):
        """A call that did not come through ``_graded_results`` has no record of a
        read report, so it cannot say anything of gosec's load errors. Both messages
        that name the directories claim the results alone, whichever way
        ``_names_this_runs_own_output`` answers: it is set to answer each way here,
        and the report has no result left.
        """
        monkeypatch.setattr(
            GosecScanner,
            "_names_this_runs_own_output",
            lambda self, target, dropped_from: own,
        )
        scanner = _scanner_writing_inside(tree)
        scanner.exit_code = 1
        report = SarifReport.model_validate(
            json.loads(_sarif([_rule("G104", "LOW")], []))
        )

        with pytest.raises(ScannerError) as raised:
            scanner._refuse_exit_one_with_no_findings(report, tree, [Path("out")])

        text = str(raised.value)
        assert "every result it reported is in a file" in text, text
        assert "every load error" not in text, text

    @pytest.mark.parametrize(
        "own, advises",
        [(None, True), ([], False)],
        ids=["ownership cannot be read", "none of them is this run's"],
    )
    def test_the_output_dir_advice_follows_whose_directory_the_results_were_in(
        self, tree, tmp_path, on_path, monkeypatch, own, advises
    ):
        """The scanner says which of ASH's output directories inside the tree are
        this run's (``_own_output_dirs_inside``). None, which is not an empty list,
        keeps the ``--output-dir`` advice, which deletes nothing; an empty list says
        the directory is an earlier run's, and the advice is to remove it."""
        monkeypatch.setattr(
            GosecScanner,
            "_ash_output_dirs_inside",
            lambda self, target: [Path(".ash/ash_output")],
        )
        monkeypatch.setattr(
            GosecScanner, "_own_output_dirs_inside", lambda self, target: own
        )
        report = _sarif(
            [_rule("G104", "LOW")],
            [_result("G104", "warning", ".ash/ash_output/reports/old.go", 3)],
        )

        with pytest.raises(ScannerError) as raised:
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text=report, exit_code=1),
                monkeypatch,
            )

        text = str(raised.value)
        assert "not treated as clean" in text, text
        assert ("--output-dir" in text) is advises, text
        assert ("Remove the output an earlier run left" in text) is not advises, text

    def test_own_output_dirs_inside_reads_the_classifiers_owned_flag(
        self, tree, monkeypatch
    ):
        """``_own_output_dirs_inside`` answers which of ASH's output directories inside
        the target are this run's: the ``owned`` candidates of the output-directory
        classifier, reduced to the target. This run's ``out`` is; the
        ``.ash/ash_output`` an earlier run left is nobody's own. None, which is not an
        empty list, says ownership could not be read, and the caller fails toward the
        advice that deletes nothing."""
        # A host that is itself inside ASH's container would add the host's output
        # directory as a candidate of its own.
        monkeypatch.delenv("ASH_ACTUAL_SOURCE_DIR", raising=False)
        monkeypatch.delenv("ASH_ACTUAL_OUTPUT_DIR", raising=False)
        scanner = _scanner_writing_inside(tree)
        source = Path(scanner.context.source_dir)
        (source / ".ash" / "ash_output").mkdir(parents=True)

        assert scanner._own_output_dirs_inside(source) == [Path("out")]

        def unreadable(*args, **kwargs):
            raise OSError("the directory cannot be listed")

        monkeypatch.setattr(
            scan_output_dirs, "_output_dir_candidates_with_owner", unreadable
        )
        assert scanner._own_output_dirs_inside(source) is None

        scanner.context = None
        assert scanner._own_output_dirs_inside(source) is None


class TestTheGoWorkAboveTheTree:
    """A go.work above the scanned tree names directories outside it, and the go
    command uses the nearest one above its working directory. With none of the
    tree's own, the scan sets GOWORK=off; an operator's GOWORK other than off is
    removed."""

    @staticmethod
    def _env(tree, tmp_path, monkeypatch) -> Dict[str, str]:
        monkeypatch.delenv("GOWORK", raising=False)
        _argv, _report, env = _scanner(tree, tmp_path)._execute_scan(
            target=tree, target_type="source", global_ignore_paths=[]
        )
        assert env is not None
        return env

    def test_a_go_work_above_the_tree_is_turned_off(self, tree, tmp_path, monkeypatch):
        (tmp_path / "go.work").write_text("go 1.22\n\nuse ./src\n", encoding="utf-8")

        assert self._env(tree, tmp_path, monkeypatch)["GOWORK"] == "off"

    def test_the_trees_own_go_work_is_used(self, tree, tmp_path, monkeypatch):
        (tmp_path / "go.work").write_text("go 1.22\n", encoding="utf-8")
        (tree / "go.work").write_text("go 1.22\n\nuse .\n", encoding="utf-8")

        assert "GOWORK" not in self._env(tree, tmp_path, monkeypatch)

    @pytest.mark.parametrize("name", ["GOWORK", "gowork"])
    def test_an_operators_gowork_is_removed(self, tree, tmp_path, monkeypatch, name):
        monkeypatch.setattr(gs, "_go_work_above", lambda target: False)

        env = gs.gosec_go_work({name: "/elsewhere/go.work", "KEPT": "1"}, tree)

        assert not [n for n in env if n.upper() == "GOWORK"]
        assert env["KEPT"] == "1"

    def test_an_operators_gowork_off_is_kept(self, tree, monkeypatch):
        monkeypatch.setattr(gs, "_go_work_above", lambda target: False)

        assert gs.gosec_go_work({"GOWORK": "off"}, tree) == {"GOWORK": "off"}

    def test_with_none_above_gowork_is_not_set(self, tree, monkeypatch):
        monkeypatch.setattr(gs, "_go_work_above", lambda target: False)

        assert gs.gosec_go_work({"KEPT": "1"}, tree) == {"KEPT": "1"}

    def test_one_above_replaces_the_operators_value(self, tree, monkeypatch):
        monkeypatch.setattr(gs, "_go_work_above", lambda target: True)

        env = gs.gosec_go_work({"GoWork": "/elsewhere/go.work"}, tree)

        assert env == {"GOWORK": "off"}

    def test_a_parent_that_cannot_be_read_counts_as_holding_one(
        self, tree, monkeypatch
    ):
        real_is_file = Path.is_file

        def is_file(path):
            if path.name == "go.work":
                raise PermissionError(13, "denied", str(path))
            return real_is_file(path)

        monkeypatch.setattr(Path, "is_file", is_file)

        assert gs._go_work_above(tree) is True


class TestLinkRule:
    """Which link leaving the tree gosec's toolchain reads.

    go/build opens each source file of a package directory by name unless the name
    begins with ``_`` or ``.``, and the go command opens ``go.mod``, ``go.sum``,
    ``go.work``, ``go.work.sum`` and ``vendor/modules.txt`` by name. An import crosses
    a link to a directory when every element of the link's path can be part of an
    import path. The extensions below are written out from go/build's
    ``fileListForExt`` (v1.27.3, ``go/build/build.go`` L1085-1105), not taken from
    the code under test.
    """

    @pytest.mark.parametrize(
        "extension",
        [
            ".go",
            ".c",
            ".cc",
            ".cpp",
            ".cxx",
            ".m",
            ".h",
            ".hh",
            ".hpp",
            ".hxx",
            ".f",
            ".F",
            ".for",
            ".f90",
            ".s",
            ".S",
            ".sx",
            ".swig",
            ".swigcxx",
        ],
    )
    def test_a_link_with_a_build_source_extension_is_read(self, tmp_path, extension):
        assert gosec_reads_link(LinkLeavingTree(f"pkg/x{extension}", False), tmp_path)

    @pytest.mark.parametrize("path", ["pkg/-gen.go", "pkg/+x.go", "pkg/~x.go"])
    def test_a_source_link_whose_name_begins_with_a_hyphen_a_plus_or_a_tilde_is_read(
        self, tmp_path, path
    ):
        """Only a name that begins with ``_`` or ``.`` is left unopened."""
        assert gosec_reads_link(LinkLeavingTree(path, False), tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "go.mod",
            "go.sum",
            "go.work",
            "go.work.sum",
            "sub/go.mod",
            "vendor/modules.txt",
            "sub/vendor/modules.txt",
        ],
    )
    def test_a_link_the_go_command_opens_by_name_is_read(self, tmp_path, path):
        assert gosec_reads_link(LinkLeavingTree(path, False), tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "GO.MOD",
            "Go.Mod",
            "GO.SUM",
            "go.work.SUM",
            "GO.WORK",
            "sub/GO.MOD",
            "Vendor/modules.txt",
            "vendor/MODULES.TXT",
            "sub/VENDOR/Modules.Txt",
        ],
    )
    def test_a_link_the_go_command_opens_by_name_is_read_in_any_case(
        self, tmp_path, path
    ):
        """A case-insensitive volume opens ``GO.MOD`` and ``Vendor/modules.txt`` by
        the names the go command looks up, so the names are compared without case."""
        assert gosec_reads_link(LinkLeavingTree(path, False), tmp_path)

    def test_a_go_mod_in_another_case_marks_the_module_root_too(self, tmp_path):
        (tmp_path / "my dir").mkdir()
        (tmp_path / "my dir" / "GO.MOD").write_text("module example.com/m\n")

        assert gosec_reads_link(LinkLeavingTree("my dir/pkg", True), tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "x.syso",
            "_x.go",
            ".x.go",
            "pkg/_gen.c",
            "pkg/.hidden.h",
            "x.GO",
            "x.Go",
            "x.go.bak",
            "x.txt",
            "x.md",
            "x",
            "gomod",
            "go.mod.bak",
            "go.sumx",
            "modules.txt",
            "pkg/modules.txt",
            "vendor/sub/modules.txt",
            "vendor/other.txt",
            ".venv/bin/python",
            "node_modules/.bin/tool",
        ],
    )
    def test_any_other_link_to_a_file_is_not_read(self, tmp_path, path):
        assert not gosec_reads_link(LinkLeavingTree(path, False), tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "docs",
            "pkg/shared",
            "a/b/c",
            ".x",
            "_x",
            "testdata",
            "v1.2.3",
            "a~b",
            "a+b",
            # ``module.CheckImportPath`` takes a hyphen and letters of either case, so
            # an element with one is an import path element like any other.
            "pkg/my-lib",
            "pkg/MyLib",
            # An element is tested for the characters it holds and for ending in a dot,
            # not for how it begins, so one that begins with a hyphen, a plus sign or a
            # tilde counts like one that begins with a dot or an underscore.
            "pkg/-gen",
            "pkg/+x",
            "pkg/~x",
            # go/build does not open a link to a directory as a source file, but an
            # import can still cross it.
            "x.go",
            "vendor/github.com/foo/bar",
            "pkg/_x/y",
        ],
    )
    def test_a_link_to_a_directory_an_import_can_cross_is_read(self, tmp_path, path):
        assert gosec_reads_link(LinkLeavingTree(path, True), tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "my docs",
            "docs/my docs",
            "x@v1",
            "a,b",
            "a(b)",
            "x.",
            "a./b",
            "...",
            "pkg/_x/y z",
            # A hyphen and an upper-case letter in one element do not excuse another.
            "My-Pkg/my docs",
        ],
    )
    def test_a_link_to_a_directory_no_import_path_can_hold_is_not_read(
        self, tmp_path, path
    ):
        """With no ``go.mod`` below the target, every element of the path counts."""
        assert not gosec_reads_link(LinkLeavingTree(path, True), tmp_path)

    @pytest.mark.parametrize(
        "path, module_roots, read",
        [
            # The go command joins an import path to the module root, the directory of
            # the nearest go.mod, so an element above that root is no part of one.
            ("my dir/pkg", ["my dir"], True),
            ("my dir/shared", ["my dir"], True),
            ("a/my dir/pkg", ["a/my dir"], True),
            ("my dir/sub dir/pkg", ["my dir/sub dir"], True),
            ("my svc/vendor/github.com/foo/bar", ["my svc"], True),
            # An element below the root that no import path can hold still exempts it.
            ("my dir/pkg/my docs", ["my dir"], False),
            ("my dir/pkg/x@v1", ["my dir"], False),
            ("a/b c/d", ["a"], False),
            # The nearest go.mod decides: the one in the link's own directory, then
            # the ones above it.
            ("a/b c/d", ["a", "a/b c"], True),
            ("a/b/c", ["a", "a/b"], True),
            ("a/b c/d/e f", ["a", "a/b c"], False),
            # No go.mod at or below the target: the target is the root.
            ("my dir/pkg", [], False),
        ],
    )
    def test_the_elements_that_count_are_those_below_the_nearest_go_mod(
        self, tmp_path, path, module_roots, read
    ):
        for root in module_roots:
            (tmp_path / root).mkdir(parents=True, exist_ok=True)
            (tmp_path / root / "go.mod").write_text("module example.com/m\n")

        assert gosec_reads_link(LinkLeavingTree(path, True), tmp_path) is read

    def test_a_go_mod_at_the_target_makes_every_path_element_below_it_count(
        self, tmp_path
    ):
        """The target is the module root, so ``pkg`` and ``shared`` are import path
        elements and ``my docs`` is not."""
        (tmp_path / "go.mod").write_text("module example.com/m\n")

        assert gosec_reads_link(LinkLeavingTree("pkg/shared", True), tmp_path)
        assert not gosec_reads_link(LinkLeavingTree("my docs/shared", True), tmp_path)


#: What a go.mod holds above the line under test: a module that requires another.
_GO_MOD = "module example.com/demo\n\ngo 1.22\n\nrequire m v0.0.0\n\n"

#: The ``replace`` text of a go.mod whose right side is a file path, in each spelling of
#: one. ``x@v1`` is the name of the link the tests below put in the tree: no import
#: path can spell it, so a link of that name is run on unless something names it.
_REPLACES_WITH_A_FILE_PATH = {
    "a relative path": "replace m => ./x@v1\n",
    "a path above": "replace m => ../x@v1\n",
    "a version on the left": "replace m v1.0.0 => ./x@v1\n",
    "a block": "replace (\n\tm => ./x@v1\n)\n",
    "a block of several": "replace (\n\tn => a.com/n v1.0.0\n\tm => ./x@v1\n)\n",
    "a quoted path": 'replace m => "./x@v1"\n',
    "a raw string": "replace m => `./x@v1`\n",
    "a Windows path": "replace m => .\\x@v1\n",
    "a Windows path above": "replace m => ..\\x@v1\n",
    "an absolute path": "replace m => /srv/x@v1\n",
    "a rooted Windows path": "replace m => \\srv\\x@v1\n",
    "a drive": "replace m => C:\\srv\\x@v1\n",
    "after a comment": "// local build\nreplace m => ./x@v1\n",
    "before a comment": "replace m => ./x@v1 // local build\n",
}

#: Text with no ``replace`` whose right side is a file path: none at all, a module
#: path on the right, and the text of a local replace that sits in a comment.
_REPLACES_WITH_NO_FILE_PATH = {
    "nothing": "",
    "a module path": "replace m => example.com/other v1.0.0\n",
    "a quoted module path": 'replace m => "example.com/other" v1.0.0\n',
    "a block of module paths": "replace (\n\tm => example.com/other v1.0.0\n)\n",
    "a commented replace": "// replace m => ./x@v1\n",
    "a replace in a trailing comment": "require n v1.0.0 // replace m => ./x@v1\n",
    "an exclusion": "exclude m v0.1.0\n",
}


def _can_make_a_symlink() -> bool:
    """Whether a test can make a symlink on this host.

    Windows lets only a user with the privilege to make symbolic links, or one in
    developer mode, make one, and a file system can have none.
    """
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        target = Path(scratch, "target")
        target.mkdir()
        try:
            os.symlink(target, Path(scratch, "link"), target_is_directory=True)
        except (OSError, NotImplementedError):
            return False
    return True


#: Skips a class whose tests make symlinks on a host that cannot make one.
_needs_a_symlink = pytest.mark.skipif(
    not _can_make_a_symlink(), reason="this host cannot create a symlink"
)


@_needs_a_symlink
class TestLinks:
    """A link leaving the tree stops the scan only when gosec's toolchain reads it."""

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree: Go source, a module file, a directory, text."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "lib.go").write_text("package lib\n", encoding="utf-8")
        (outside / "go.mod").write_text(
            "module example.com/outside\n\ngo 1.22\n", encoding="utf-8"
        )
        (outside / "notes.txt").write_text("outside\n", encoding="utf-8")
        return outside

    @staticmethod
    def _link(root: Path, rel: str, leads_to: Path) -> None:
        link = root / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(leads_to, target_is_directory=leads_to.is_dir())

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("pkg/link.go", "lib.go"),
            ("pkg/link.c", "notes.txt"),
            ("pkg/link.S", "notes.txt"),
            ("pkg/link_windows.go", "lib.go"),
            ("sub/go.mod", "go.mod"),
            ("go.sum", "notes.txt"),
            ("go.work", "notes.txt"),
            ("go.work.sum", "notes.txt"),
            ("vendor/modules.txt", "notes.txt"),
            ("pkg/gone.go", "missing"),
            ("pkg/shared", "dir"),
            ("a/b/c", "dir"),
            ("pkg/_x", "dir"),
            ("sub/GO.MOD", "go.mod"),
            ("Go.Sum", "notes.txt"),
            ("Vendor/modules.txt", "notes.txt"),
            ("vendor/MODULES.TXT", "notes.txt"),
        ],
        ids=[
            "Go source",
            "C source, any target",
            "assembly source",
            "Go source for another platform",
            "nested module file",
            "go.sum",
            "go.work",
            "go.work.sum",
            "vendor/modules.txt",
            "dangling Go source",
            "directory an import can cross",
            "nested directory",
            "directory with a leading underscore",
            "go.mod in upper case",
            "go.sum in mixed case",
            "modules.txt below Vendor",
            "MODULES.TXT below vendor",
        ],
    )
    def test_a_link_the_toolchain_reads_is_refused_before_the_tool_starts(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "gosec loads packages through the go command" in text
        assert "--exclude-scanners gosec" in text
        assert fake.calls == []

    def test_no_refused_link_row_collides_with_a_tree_file_by_letter_case(self, tree):
        """A refused row never links at a path the tree holds, in any letter case.

        A case-insensitive volume, the macOS default, resolves a link path that differs
        from a file in letter case alone to that file, so ``symlink_to`` raises
        ``FileExistsError`` and the case errors instead of testing the refusal. A row
        for the upper-case spelling of a name the tree holds links it in a directory
        the tree does not write.
        """
        refused = self.test_a_link_the_toolchain_reads_is_refused_before_the_tool_starts
        marks = [mark for mark in refused.pytestmark if mark.name == "parametrize"]
        assert len(marks) == 1, marks
        rows = marks[0].args[1]
        assert rows, "the refused-link parametrization lists no rows"
        written = {
            entry.relative_to(tree).as_posix().lower() for entry in tree.rglob("*")
        }
        colliding = sorted(rel for rel, _ in rows if rel.lower() in written)
        assert colliding == [], colliding

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("pkg/link.txt", "lib.go"),
            ("pkg/link.GO", "lib.go"),
            ("pkg/link.go.bak", "lib.go"),
            ("pkg/_hidden.go", "lib.go"),
            ("pkg/.hidden.go", "lib.go"),
            ("pkg/link.syso", "notes.txt"),
            ("modules.txt", "notes.txt"),
            ("vendor/other/modules.txt", "notes.txt"),
            ("docs/my docs", "dir"),
            ("x@v1", "dir"),
            pytest.param(
                "pkg/trailing.",
                "dir",
                marks=pytest.mark.skipif(
                    sys.platform == "win32",
                    reason="Win32 cannot create a name that ends in a dot",
                ),
            ),
            (".venv/bin/python", "notes.txt"),
        ],
        ids=[
            "Go target, other name",
            "upper-case extension",
            "extension not last",
            "leading underscore",
            "leading dot",
            "object file, never read",
            "modules.txt outside vendor",
            "modules.txt below another directory",
            "directory with a space",
            "directory with an at sign",
            "directory ending in a dot",
            "virtual environment interpreter",
        ],
    )
    def test_any_other_link_is_run_on_and_never_named(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    def test_a_link_that_stays_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "pkg" / "inside.go").symlink_to(tree / "main.go")
        (tree / "alias").symlink_to(tree / "pkg", target_is_directory=True)
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_link_in_a_module_below_a_directory_with_a_space_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``my svc`` holds the module, so the import path is ``example.com/svc/shared``."""
        (tree / "my svc").mkdir()
        (tree / "my svc" / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n")
        self._link(tree, "my svc/shared", outside / "dir")
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'my svc/shared': link leaves the scanned tree" in text, text
        assert "gosec loads packages through the go command" in text
        assert fake.calls == []

    def test_a_link_in_a_directory_with_a_space_below_a_module_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """The module is ``my svc``'s, and ``my files`` below it is no import path."""
        (tree / "my svc").mkdir()
        (tree / "my svc" / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n")
        self._link(tree, "my svc/my files/x", outside / "dir")
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [
            "my svc/my files/x"
        ]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_link_reached_through_a_link_in_a_nested_module_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """A module below the target: ``pkg/alias`` leads to ``my files``, whose ``x``
        leaves the tree, and the module root is ``my svc``."""
        module = tree / "my svc"
        (module / "pkg").mkdir(parents=True)
        (module / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n")
        (module / "main.go").write_text(
            'package main\n\nimport _ "example.com/svc/pkg/alias/x"\n\nfunc main() {}\n'
        )
        (module / "my files").mkdir()
        (module / "my files" / "x").symlink_to(
            outside / "dir", target_is_directory=True
        )
        (module / "pkg" / "alias").symlink_to(
            module / "my files", target_is_directory=True
        )
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'my svc/my files/x': link leaves the scanned tree" in text, text
        assert "reached as 'my svc/pkg/alias/x' through links inside the tree" in text
        assert fake.calls == []

    def test_the_first_link_the_toolchain_reads_is_the_one_named(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._link(tree, "a/skipped.txt", outside / "notes.txt")
        self._link(tree, "b/read.go", outside / "lib.go")
        self._link(tree, "c/also.go", outside / "lib.go")
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'b/read.go'" in text
        assert "a/skipped.txt" not in text
        assert "c/also.go" not in text

    def test_the_converted_target_is_refused_the_same_way(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = tmp_path / "converted"
        converted.mkdir()
        (converted / "x.go").write_text("package x\n")
        self._link(converted, "pkg/link.go", outside / "lib.go")
        scanner = _scanner(tree, tmp_path)
        fake = FakeGosec()
        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))

        with pytest.raises(ScannerError) as refused:
            scanner.scan(target=converted, target_type="converted")

        assert "'pkg/link.go': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []

    @staticmethod
    def _write(root: Path, files: Dict[str, Any]) -> None:
        """Write ``files`` (a path below ``root`` to its text or bytes) into the tree."""
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(
                content if isinstance(content, bytes) else content.encode("utf-8")
            )

    @staticmethod
    def _refusal(tree, tmp_path, monkeypatch, rel: str) -> str:
        """Run the scan, which refuses the directory link ``rel`` before gosec starts."""
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "names module directories by file path" in text, text
        assert "--exclude-scanners gosec" in text
        assert fake.calls == []
        return text

    @staticmethod
    def _run_on(tree, tmp_path, monkeypatch, rel: str) -> None:
        """Run the scan, which goes on past the one link ``rel`` and never names it."""
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    @pytest.mark.parametrize(
        "files, rel",
        [
            ({"go.work": "go 1.22\n\nuse .\n"}, "docs/my docs"),
            ({"go.work": "go 1.22\n"}, "x@v1"),
            ({"GO.WORK": "go 1.22\n"}, "docs/my docs"),
            ({"Go.Work": "go 1.22\n"}, "x@v1"),
            ({"sub/dir/go.work": "go 1.22\n"}, "docs/my docs"),
            ({"sub/go.mod": _GO_MOD + "replace m => ./y@v1\n"}, "docs/my docs"),
            ({"go.mod": b"\xff\xfe\x00 not text\n"}, "x@v1"),
        ],
        ids=[
            "go.work at the root",
            "go.work, a link named x@v1",
            "GO.WORK in capitals",
            "Go.Work in mixed case",
            "go.work below the root",
            "a go.mod below the root with a local replace",
            "a go.mod that is not text",
        ],
    )
    def test_a_directory_link_is_refused_beside_a_go_work_or_a_local_replace(
        self, tree, tmp_path, outside, on_path, monkeypatch, files, rel
    ):
        """A ``use`` line in a go.work and the right side of a ``replace`` name module
        directories by file path, so a link to a directory is read under any name."""
        self._write(tree, files)
        self._link(tree, rel, outside / "dir")

        self._refusal(tree, tmp_path, monkeypatch, rel)

    def test_a_directory_link_is_refused_below_an_enclosing_go_mod_with_a_local_replace(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """A tree with no go.mod at its root belongs to the module of the go.mod above
        it, whose replace lines name module directories for it too."""
        (tree / "go.mod").unlink()
        enclosing = tmp_path / "go.mod"
        enclosing.write_text(_GO_MOD + "replace m => ./y@v1\n", encoding="utf-8")
        self._link(tree, "docs/my docs", outside / "dir")

        text = self._refusal(tree, tmp_path, monkeypatch, "docs/my docs")

        assert enclosing.as_posix() in text, text

    def test_control_an_enclosing_go_mod_with_no_local_replace_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        (tree / "go.mod").unlink()
        (tmp_path / "go.mod").write_text(_GO_MOD, encoding="utf-8")
        self._link(tree, "docs/my docs", outside / "dir")

        self._run_on(tree, tmp_path, monkeypatch, "docs/my docs")

    def test_control_a_go_mod_above_a_tree_with_its_own_is_not_read(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        (tmp_path / "go.mod").write_text(
            _GO_MOD + "replace m => ./y@v1\n", encoding="utf-8"
        )
        self._link(tree, "docs/my docs", outside / "dir")

        self._run_on(tree, tmp_path, monkeypatch, "docs/my docs")

    @pytest.mark.parametrize(
        "text",
        list(_REPLACES_WITH_A_FILE_PATH.values()),
        ids=list(_REPLACES_WITH_A_FILE_PATH),
    )
    def test_a_directory_link_is_refused_beside_a_replace_with_a_file_path(
        self, tree, tmp_path, outside, on_path, monkeypatch, text
    ):
        self._write(tree, {"go.mod": _GO_MOD + text})
        self._link(tree, "x@v1", outside / "dir")

        self._refusal(tree, tmp_path, monkeypatch, "x@v1")

    @pytest.mark.parametrize(
        "text",
        list(_REPLACES_WITH_NO_FILE_PATH.values()),
        ids=list(_REPLACES_WITH_NO_FILE_PATH),
    )
    def test_a_directory_link_is_run_on_beside_no_replace_with_a_file_path(
        self, tree, tmp_path, outside, on_path, monkeypatch, text
    ):
        """Control: the link of the test above, with a go.mod that names no directory."""
        self._write(tree, {"go.mod": _GO_MOD + text})
        self._link(tree, "x@v1", outside / "dir")

        self._run_on(tree, tmp_path, monkeypatch, "x@v1")

    @pytest.mark.parametrize(
        "files",
        [
            {},
            {"go.work.sum": ""},
            {"sub/notes.txt": "go.work\n"},
            {"go.work/keep": ""},
        ],
        ids=[
            "nothing",
            "only a go.work.sum",
            "a file that mentions it",
            "a directory of the name",
        ],
    )
    def test_a_directory_link_is_run_on_when_the_tree_holds_no_go_work(
        self, tree, tmp_path, outside, on_path, monkeypatch, files
    ):
        """Control: the link of the first test above, with nothing that is a go.work."""
        self._write(tree, files)
        self._link(tree, "docs/my docs", outside / "dir")

        self._run_on(tree, tmp_path, monkeypatch, "docs/my docs")

    def test_a_link_inside_the_tree_is_run_on_beside_a_go_work(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Control: only a link that leaves the tree is refused for it."""
        self._write(tree, {"go.work": "go 1.22\n"})
        (tree / "alias").symlink_to(tree / "pkg", target_is_directory=True)
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_use_line_that_leaves_the_tree_is_run_on_when_no_link_is_there(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """No link rule can see a ``use`` path that leaves the tree with no link at
        all: the go command reads the module there, ASH reads no ``use`` line, and
        the scan goes on. The gosec page names this among the cases ASH does not
        cover."""
        self._write(tree, {"go.work": "go 1.22\n\nuse ../elsewhere\n"})
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_link_to_a_file_is_judged_by_its_name_beside_a_go_work(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """Only a link to a directory is read under any name: of the two links beside a
        go.work, the one to a directory is refused, and the one to a file is judged
        by its name and never named."""
        self._write(tree, {"go.work": "go 1.22\n"})
        # No import path can spell ``x@v1``, so the first pass lets it go and the
        # go.work is looked for. ``pkg/link.txt`` sorts before it, so a rule that read
        # a link to a file under any name would be the one to name it.
        self._link(tree, "pkg/link.txt", outside / "notes.txt")
        self._link(tree, "x@v1", outside / "dir")
        assert links_leaving_target(tree) == [
            LinkLeavingTree("pkg/link.txt", False),
            LinkLeavingTree("x@v1", True),
        ]

        text = self._refusal(tree, tmp_path, monkeypatch, "x@v1")

        assert "pkg/link.txt" not in text, text

    def test_a_link_to_a_file_alone_is_run_on_beside_a_go_work(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """Control: the link to a file of the test above, with no link to a directory
        beside it. Nothing met one, so the go.work is not looked for."""
        self._write(tree, {"go.work": "go 1.22\n"})
        self._link(tree, "pkg/link.txt", outside / "notes.txt")

        self._run_on(tree, tmp_path, monkeypatch, "pkg/link.txt")

    def test_a_go_work_in_ashs_own_output_directory_is_not_read(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """Control: ASH writes its output under the tree by default, and what is there
        is not the tree's own. The same go.work anywhere else is read (the first test
        above)."""
        scanner = _scanner(tree, tree / ".ash")
        self._write(tree, {".ash/out/converted/go.work": "go 1.22\n"})
        self._link(tree, "docs/my docs", outside / "dir")
        fake = FakeGosec()

        report = _run(scanner, fake, monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_go_mod_over_the_read_limit_is_taken_for_one_with_a_local_replace(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """ASH reads a bounded part of a go.mod, and refuses rather than guesses."""
        text = _GO_MOD + "// " + "x" * 100 + "\n"
        limit = len(text.encode("utf-8")) - 1
        monkeypatch.setattr(gs, "_GO_MOD_READ_LIMIT", limit, raising=False)
        self._write(tree, {"go.mod": text})
        self._link(tree, "x@v1", outside / "dir")

        self._refusal(tree, tmp_path, monkeypatch, "x@v1")

    def test_a_go_mod_of_exactly_the_read_limit_is_read_in_full(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """Control: the same go.mod, with a limit that holds it."""
        text = _GO_MOD + "// " + "x" * 100 + "\n"
        limit = len(text.encode("utf-8"))
        monkeypatch.setattr(gs, "_GO_MOD_READ_LIMIT", limit, raising=False)
        self._write(tree, {"go.mod": text})
        self._link(tree, "x@v1", outside / "dir")

        self._run_on(tree, tmp_path, monkeypatch, "x@v1")


@_needs_a_symlink
class TestLinksReachedThroughLinksInTheTree:
    """The go command reads a link leaving the tree by every path an import takes to it.

    A link to a directory inside the tree is crossed like any directory, so a link
    leaving the tree in the directory it leads to is read under the link's own name,
    which may be an import path where the directory's own name cannot be.
    """

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        return outside

    @staticmethod
    def _links(tree: Path, outside: Path, *, alias: bool) -> None:
        """``my files/x`` leaves the tree; ``pkg/alias`` (when ``alias``) leads to ``my files``."""
        (tree / "my files").mkdir()
        (tree / "my files" / "x").symlink_to(outside / "dir", target_is_directory=True)
        if alias:
            (tree / "pkg" / "alias").symlink_to(
                tree / "my files", target_is_directory=True
            )

    @staticmethod
    def _lead(tree: Path, routes: Dict[str, str]) -> None:
        """Make each link in ``routes`` lead to the directory it maps to.

        Both are paths in the tree; the directories the links sit in are made first.
        """
        for link in routes:
            (tree / link).parent.mkdir(parents=True, exist_ok=True)
        for link, leads_to in routes.items():
            (tree / link).symlink_to(tree / leads_to, target_is_directory=True)

    @staticmethod
    def _refusal(tree: Path, tmp_path: Path, monkeypatch) -> str:
        """The refusal the scan gives before gosec starts."""
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "Not running gosec on " in text, text
        assert "--exclude-scanners gosec" in text, text
        assert fake.calls == []
        return text

    @staticmethod
    def _names(link: str, reached_as: str) -> str:
        """The start of the refusal that names ``link``, read as ``reached_as``."""
        return (
            f"'{link}': link leaves the scanned tree (reached as '{reached_as}' "
            "through links inside the tree), and gosec loads packages through the go "
            "command"
        )

    def test_a_link_in_a_directory_an_import_crosses_a_link_to_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``<module>/pkg/alias/x`` is an import path, though ``my files`` is not."""
        self._links(tree, outside, alias=True)
        fake = FakeGosec()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'my files/x': link leaves the scanned tree" in text, text
        assert "reached as 'pkg/alias/x' through links inside the tree" in text
        assert "--exclude-scanners gosec" in text
        assert fake.calls == []

    def test_the_same_link_with_no_link_to_its_directory_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._links(tree, outside, alias=False)
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == ["my files/x"]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_chain_of_two_links_gives_the_path_through_both(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``libs`` leads to ``my pkg``, whose ``alias`` leads to ``my files``, so
        ``x`` is read as ``libs/alias/x``. ``my pkg/alias/x``, by one link, is no
        import path."""
        self._links(tree, outside, alias=False)
        self._lead(tree, {"my pkg/alias": "my files", "libs": "my pkg"})

        text = self._refusal(tree, tmp_path, monkeypatch)

        assert self._names("my files/x", "libs/alias/x") in text, text

    def test_a_route_that_is_no_import_path_does_not_hide_a_later_one(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``my libs/alias`` and ``pkg/alias`` both lead to ``my files``. ``x`` is
        read as ``my libs/alias/x``, which is no import path, and as
        ``pkg/alias/x``, which is: the second names it."""
        self._links(tree, outside, alias=False)
        self._lead(tree, {"my libs/alias": "my files", "pkg/alias": "my files"})

        text = self._refusal(tree, tmp_path, monkeypatch)

        assert self._names("my files/x", "pkg/alias/x") in text, text

    def test_of_two_routes_that_are_import_paths_the_first_by_link_path_is_named(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``lib/alias`` and ``pkg/alias`` both lead to ``my files``, and both
        ``lib/alias/x`` and ``pkg/alias/x`` are import paths. The link whose path
        sorts first gives the one named."""
        self._links(tree, outside, alias=False)
        self._lead(tree, {"lib/alias": "my files", "pkg/alias": "my files"})

        text = self._refusal(tree, tmp_path, monkeypatch)

        assert self._names("my files/x", "lib/alias/x") in text, text
        assert "pkg/alias/x" not in text, text

    def test_a_route_of_fewer_links_is_named_before_a_longer_one(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``my pkg/alias`` and ``pkg/alias`` lead to ``my files``, and ``ahead``
        leads to ``my pkg``. ``ahead/alias/x`` is an import path too, by two links,
        and comes through ``my pkg/alias``, which sorts before ``pkg/alias``: the
        route of one link, ``pkg/alias/x``, is named all the same."""
        self._links(tree, outside, alias=False)
        self._lead(
            tree,
            {"ahead": "my pkg", "my pkg/alias": "my files", "pkg/alias": "my files"},
        )

        text = self._refusal(tree, tmp_path, monkeypatch)

        assert self._names("my files/x", "pkg/alias/x") in text, text
        assert "ahead/alias/x" not in text, text

    def test_a_loop_of_two_links_does_not_change_the_path_a_link_is_read_by(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``pkg/alias`` leads to ``my files`` and ``my files/back`` leads to ``pkg``:
        the links lead into each other's directories, and ``x`` is read as
        ``pkg/alias/x`` all the same."""
        self._links(tree, outside, alias=True)
        self._lead(tree, {"my files/back": "pkg"})

        text = self._refusal(tree, tmp_path, monkeypatch)

        assert self._names("my files/x", "pkg/alias/x") in text, text

    def test_a_loop_of_two_links_with_no_import_path_in_it_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``my p/in`` leads to ``my files`` and ``my files/out`` leads to ``my p``,
        so ``x`` is read as ``my p/in/x`` and as ``my files/out/in/x``. Neither is an
        import path. The search ends there, where the next path would enter
        ``my p/in`` again, and the tree is not refused for a chain of links that has
        no end."""
        self._links(tree, outside, alias=False)
        self._lead(tree, {"my p/in": "my files", "my files/out": "my p"})
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == ["my files/x"]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1


class TestReport:
    def test_positive_report_is_rated_and_located(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeGosec(), monkeypatch)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_a_finding_in_a_file_an_ignore_file_excludes_is_reported(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """``.gitignore`` and ``.ignore`` decide ASH's scan set, not what gosec scans
        or reports: gosec is given no exclusion, and no ignore file is applied to its
        findings. The gosec page says so."""
        (tree / ".gitignore").write_text("pkg/\n", encoding="utf-8")
        (tree / ".ignore").write_text("pkg/util.go\n", encoding="utf-8")
        fake = FakeGosec()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert not any(arg.startswith(("-exclude", "-include")) for arg in fake.argv)

    def test_negative_control_is_clean(self, tree, tmp_path, on_path, monkeypatch):
        report = _run(
            _scanner(tree, tmp_path),
            FakeGosec(sarif_text=NEGATIVE, exit_code=0),
            monkeypatch,
        )
        assert _findings(report) == []

    def test_the_capture_holds_every_severity_the_mapping_names(self):
        """The oracle is not trivially one-sided: all three native tags are present."""
        run = json.loads(POSITIVE)["runs"][0]
        tags = {
            rule["id"]: [t for t in rule["properties"]["tags"] if t != "security"]
            for rule in run["tool"]["driver"]["rules"]
        }
        assert tags == {"G104": ["LOW"], "G304": ["MEDIUM"], "G402": ["HIGH"]}
        native = {r["ruleId"]: r["level"] for r in run["results"]}
        assert native == POSITIVE_NATIVE_LEVELS

    def test_severity_rows_over_the_captured_report(self):
        """Each captured result: native level and rule tag in, ASH severity out."""
        report = SarifReport.model_validate(json.loads(POSITIVE))
        rule_severities = gs._rule_severities(report)
        assert rule_severities == {"G104": "LOW", "G304": "MEDIUM", "G402": "HIGH"}
        rated = {
            str(r.ruleId): gs.severity_for(r.level, rule_severities.get(str(r.ruleId)))
            for r in report.get_all_results()
        }
        assert rated == {"G402": "HIGH", "G304": "MEDIUM", "G104": "LOW"}

    def test_an_error_whose_rule_tag_cannot_be_read_is_high(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        rule = _rule("G999", "UNRATED")
        sarif = _sarif([rule], [_result("G999", "error", "main.go", 3)])
        report = _run(
            _scanner(tree, tmp_path), FakeGosec(sarif_text=sarif), monkeypatch
        )
        assert _findings(report) == [("G999", "error", "HIGH", "main.go", 3)]

    def test_every_result_is_a_failure_tagged_security(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeGosec(), monkeypatch)
        for result in report.get_all_results():
            assert getattr(result.kind, "value", result.kind) == "fail"
            assert "security" in result.properties.tags

    @pytest.mark.parametrize(
        "level,rule_severity,expected",
        [
            ("warning", "LOW", "LOW"),
            ("error", "MEDIUM", "MEDIUM"),
            ("error", "HIGH", "HIGH"),
            # error with a rule tag that cannot say which: the more severe reading.
            ("error", "LOW", "HIGH"),
            ("error", None, "HIGH"),
            ("note", None, "LOW"),
        ],
    )
    def test_severity_rows(self, level, rule_severity, expected):
        assert gs.severity_for(level, rule_severity) == expected

    def test_level_and_severity_agree_for_every_result(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeGosec(), monkeypatch)
        for _, level, severity, _, _ in _findings(report):
            assert gs.GOSEC_LEVEL_MAP[severity].value == level

    def test_the_report_round_trips_as_sarif(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeGosec(), monkeypatch)
        assert SarifReport.model_validate(json.loads(report.model_dump_json()))


class TestExitStatus:
    def test_one_with_findings_is_a_success(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeGosec(exit_code=1), monkeypatch)
        assert scanner._exit_code_accepted()

    def test_zero_is_a_success(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeGosec(sarif_text=NEGATIVE, exit_code=0), monkeypatch)
        assert scanner._exit_code_accepted()

    def test_one_with_no_findings_is_a_processing_error_not_a_clean_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text=NEGATIVE, exit_code=1),
                monkeypatch,
            )

    @pytest.mark.parametrize("code", [2, 126, 137])
    def test_any_other_exit_fails_even_with_a_report_on_disk(
        self, tree, tmp_path, on_path, monkeypatch, code
    ):
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), FakeGosec(exit_code=code), monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text=None, exit_code=0),
                monkeypatch,
            )

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakeGosec()
        _run(scanner, first, monkeypatch)
        report = Path(
            next(a for a in first.argv if a.startswith("-out=")).split("=", 1)[1]
        )
        assert report.exists()
        with pytest.raises(ScannerError):
            _run(scanner, FakeGosec(sarif_text=None, exit_code=0), monkeypatch)

    def test_a_timeout_fails_the_scan(self, tree, tmp_path, on_path, monkeypatch):
        fake = FakeGosec(timed_out=True)
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)
        assert len(fake.calls) == 1

    def test_the_scan_timeout_reaches_the_subprocess(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path, scan_timeout=321)
        fake = FakeGosec()
        _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= 321

    def test_a_timeout_failure_names_the_timeout(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError, match="(?i)timed out"):
            _run(
                _scanner(tree, tmp_path, scan_timeout=321),
                FakeGosec(timed_out=True),
                monkeypatch,
            )

    def test_stderr_is_not_copied_into_errors(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # A finished run's stderr goes to the log file and never into the response. A
        # run killed at its timeout does hand the response what the tool had printed,
        # so it shows where that stream ends up: in the log, and not in the errors.
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        started = _spawn_ends(
            monkeypatch, stderr="QUOTED-SOURCE-LINE\n", timed_out=True
        )
        with pytest.raises(ScannerError, match="(?i)timed out"):
            _scan_the_source(scanner)
        log = _stderr_log(scanner).read_text(encoding="utf-8")
        assert started, "the replaced spawn was never reached"
        assert "QUOTED-SOURCE-LINE" in log
        assert any("timed out" in str(line) for line in scanner.errors)
        assert "QUOTED-SOURCE-LINE" not in " ".join(map(str, scanner.errors))


class TestMalformedOutput:
    @pytest.mark.parametrize(
        "text",
        [
            "not json at all",
            "[1, 2, 3]",
            "{}",
            '{"version": "2.1.0", "runs": "nope"}',
        ],
    )
    def test_output_that_is_not_a_sarif_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch, text
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text=text, exit_code=1),
                monkeypatch,
            )

    def test_an_empty_report_file_does_not_pass_as_clean(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeGosec(sarif_text="", exit_code=0),
                monkeypatch,
            )


class TestDependencyCheck:
    def test_a_missing_gosec_is_unsatisfied(self, tree, tmp_path, monkeypatch):
        monkeypatch.setattr(gs, "find_executable", lambda cmd: None)
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is False

    def test_gosec_without_the_go_toolchain_is_unsatisfied(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            gs, "find_executable", lambda cmd: "/fake/gosec" if cmd == "gosec" else None
        )
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is False

    def test_both_present_satisfies_them(self, tree, tmp_path, on_path):
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is True


PLATFORMS = [
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
]


class TestInstall:
    def test_without_a_registered_pin_the_scanner_still_constructs_and_installs_nothing(
        self, tmp_path, monkeypatch
    ):
        """The shared pin table may not know gosec yet; that must not raise."""
        monkeypatch.setattr(gs, "downloadable_tools", list)
        scanner = _scanner(tmp_path, tmp_path)
        for platform, arch in PLATFORMS:
            assert scanner.get_installation_commands(platform, arch) == []

    def test_a_registered_pin_gives_every_published_platform_a_command(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(gs, "downloadable_tools", lambda: ["gosec"])
        seen = []

        def fake_pinned(tool):
            seen.append(tool)
            table: dict = {}
            for p, a in PLATFORMS:
                table.setdefault(p, {})[a] = [
                    CustomCommand(args=["install", tool, p, a], shell=False)
                ]
            return table

        monkeypatch.setattr(gs, "pinned_tool_install_commands", fake_pinned)
        scanner = _scanner(tmp_path, tmp_path)
        assert seen == ["gosec"]
        for platform, arch in PLATFORMS:
            commands = scanner.get_installation_commands(platform, arch)
            assert commands, f"no install command for {platform}/{arch}"
            assert commands[0].args == ["install", "gosec", platform, arch]

    @pytest.mark.skipif(
        "gosec" not in downloadable_tools(),
        reason="the gosec pin in utils/tool_downloads.py is registered by the "
        "integration change; this row runs once it is",
    )
    def test_the_real_pin_installs_on_every_published_platform(self, tmp_path):
        scanner = _scanner(tmp_path, tmp_path)
        for platform, arch in PLATFORMS:
            commands = scanner.get_installation_commands(platform, arch)
            assert commands, f"no install command for {platform}/{arch}"
            assert "gosec" in commands[0].args

    def test_the_hint_when_gosec_is_missing_matches_the_pin_state(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(gs, "find_executable", lambda cmd: None)
        warnings = []
        monkeypatch.setattr(gs.ASH_LOGGER, "warning", warnings.append)
        monkeypatch.setattr(gs, "downloadable_tools", list)
        assert _scanner(tmp_path, tmp_path).validate_plugin_dependencies() is False
        assert "pins no gosec release" in warnings[-1]
        monkeypatch.setattr(gs, "downloadable_tools", lambda: ["gosec"])
        monkeypatch.setattr(gs, "pinned_tool_install_commands", lambda tool: {})
        assert _scanner(tmp_path, tmp_path).validate_plugin_dependencies() is False
        assert "ash dependencies install" in warnings[-1]


class TestDeclarations:
    def test_the_facet_rows_name_the_tool_the_scanner_runs(self):
        ops = vars(GosecScanner)["operational_facets"]
        assert ops.scanner_name == GosecScannerConfig().name == "gosec"
        assert ops.runtime.tool_versions_key == gs.GOSEC_TOOL_NAME
        assert ops.exit_codes.success_exit_codes == tuple(
            sorted(GosecScanner.success_exit_codes)
        )
        assert vars(GosecScanner)["facets"].rule_id.state.value == "mapped"

    def test_the_captured_native_report_is_sarif(self):
        document = json.loads(POSITIVE)
        assert document["version"].startswith("2.1") and "runs" in document


class TestFailedScanMessage:
    """What a failed scan's message says of gosec's stderr log.

    gosec's stderr quotes the scanned source. These tests call the describer
    itself, with the log on disk: the scan() tests above replace the subprocess
    with a fake, and the describer never runs through it.
    """

    def test_the_message_names_the_stderr_log_and_does_not_quote_it(
        self, tree, tmp_path
    ):
        sentinel = "SOURCE-QUOTED-BY-GOSEC-STDERR"
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 2
        results = tmp_path / "out" / "source" / "gosec.sarif"
        log = results.parent / f"{type(scanner).__name__}.stderr.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(
            f"[gosec] Checking file: main.go\n{sentinel}\n", encoding="utf-8"
        )
        # Control: the log on disk holds what the message must not carry.
        assert sentinel in log.read_text(encoding="utf-8")
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert sentinel not in message, message
        assert log.as_posix() in message, message

    def test_a_tool_ash_could_not_stop_still_has_no_exit_code(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        # The code the timeout recorded is not one the tool returned.
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "gosec.sarif"
        message = scanner._describe_scan_failure(ScannerError("timed out"), results)
        assert "no exit code" in message, message
        assert "could not stop" in message, message
        assert "exit code " not in message.replace("no exit code", ""), message
