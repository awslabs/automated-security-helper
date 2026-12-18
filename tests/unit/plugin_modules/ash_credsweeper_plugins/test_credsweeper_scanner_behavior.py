# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""CredSweeperScanner: the invocation, the report conversion and failure handling.

The scan() tests replace the subprocess with a fake that writes a report in the shape
the CredSweeper guide documents (a JSON array; per finding ``rule``, ``severity``,
``confidence``, ``ml_probability`` and ``line_data_list`` with ``path``, ``line_num``,
``line``, ``value``), so they run on every platform without the tool. The
``value`` fields hold a placeholder, never a credential-shaped string.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_credsweeper_plugins
from automated_security_helper.plugin_modules.ash_credsweeper_plugins import (
    credsweeper_scanner as cs,
)
from automated_security_helper.plugin_modules.ash_credsweeper_plugins.credsweeper_scanner import (
    CredSweeperScanner,
    CredSweeperScannerConfig,
    CredSweeperScannerConfigOptions,
    convert_credsweeper_report,
    rate_confidence,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import (
    link_exclusions,
    pre_installed_tool,
    subprocess_utils,
    uv_tool_runner,
)
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)

pytestmark = pytest.mark.unit

PLACEHOLDER = "PLACEHOLDER_NOT_A_CREDENTIAL"


def _finding(
    rule: str = "Password",
    confidence: str = "moderate",
    path: str = "app.py",
    line_num: int = 4,
    severity: str = "medium",
    probability: Optional[float] = 0.79,
) -> Dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "confidence": confidence,
        "ml_probability": probability,
        "line_data_list": [
            {
                "line": PLACEHOLDER,
                "line_num": line_num,
                "path": path,
                "info": "FILE:" + path,
                "variable": PLACEHOLDER,
                "variable_start": 0,
                "variable_end": 8,
                "value": PLACEHOLDER,
                "value_start": 11,
                "value_end": 40,
                "entropy": 3.1,
            }
        ],
    }


POSITIVE = [
    _finding("Password", "strong", "app.py", 4, "high", 0.97),
    _finding("Token", "moderate", "services/settings.py", 3, "medium", 0.71),
    _finding("Key", "weak", "./notes.txt", 9, "low", 0.52),
]

#: Written out by hand from POSITIVE: (ruleId, SARIF level, ASH severity, uri, line).
POSITIVE_EXPECTED = [
    ("Password", "error", "HIGH", "app.py", 4),
    ("Token", "warning", "MEDIUM", "services/settings.py", 3),
    ("Key", "note", "LOW", "notes.txt", 9),
]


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


class FakeCredSweeper:
    """Stands in for _run_subprocess: records argv, writes a report."""

    def __init__(
        self,
        report: Any = None,
        report_text: Optional[str] = None,
        write_report: bool = True,
        exit_code: int = 0,
        response_extra: Optional[Dict[str, Any]] = None,
    ):
        self.report = POSITIVE if report is None else report
        self.report_text = report_text
        self.write_report = write_report
        self.exit_code = exit_code
        self.response_extra = response_extra or {}
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            self.calls.append(
                {"argv": list(command), "env": env, "timeout": timeout, "cwd": cwd}
            )
            if self.write_report:
                arg = next(a for a in command if a.startswith("--save-json="))
                path = Path(arg.split("=", 1)[1])
                path.parent.mkdir(parents=True, exist_ok=True)
                text = (
                    self.report_text
                    if self.report_text is not None
                    else json.dumps(self.report)
                )
                path.write_text(text, encoding="utf-8")
            scanner.exit_code = self.exit_code
            return {
                "returncode": self.exit_code,
                "stdout": "",
                "stderr": "",
                **self.response_extra,
            }

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _scanner(source: Path, tmp_path: Path, **options) -> CredSweeperScanner:
    output = tmp_path / "out"
    return CredSweeperScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=CredSweeperScannerConfig(
            enabled=True, options=CredSweeperScannerConfigOptions(**options)
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "services").mkdir(parents=True)
    (src / "app.py").write_text("print(1)\n")
    (src / "services" / "settings.py").write_text("DEBUG = False\n")
    return src


def _run(scanner, fake, monkeypatch, *, deps: bool = True, target=None):
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: deps)
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type="source"
    )


def _spawn_ends(
    monkeypatch, *, exit_code: int = 0, stderr: str = "", timed_out: bool = False
) -> List[List[str]]:
    """Replace only the call that would start CredSweeper; return each argv it got.

    ``_run_subprocess``, the stream-log writes and ``_process_command_response`` run
    as in a scan, so what CredSweeper printed goes where it goes in a scan. The child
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


def _scan_the_source(scanner: CredSweeperScanner, monkeypatch) -> Any:
    """``scan()`` the source tree, starting CredSweeper directly rather than via uv."""
    monkeypatch.setattr(scanner, "validate_plugin_dependencies", lambda: True)
    scanner.use_uv_tool = False
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _stderr_log(scanner: CredSweeperScanner) -> Path:
    """The file a scan of the source writes CredSweeper's stderr to."""
    return (
        Path(scanner.results_dir).absolute()
        / "source"
        / "CredSweeperScanner.stderr.log"
    )


class TestCommunityPlugin:
    def test_the_module_exports_the_scanner(self):
        assert ash_credsweeper_plugins.ASH_SCANNERS == [CredSweeperScanner]
        assert ash_credsweeper_plugins.ASH_REPORTERS == []

    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert CredSweeperScannerConfig().enabled is True
        assert CredSweeperScannerConfig().name == "credsweeper"

    def test_class_declarations(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        assert scanner.command == "credsweeper"
        assert scanner.use_uv_tool is True
        assert CredSweeperScanner.success_exit_codes == {0}
        assert CredSweeperScanner.python_only is False
        assert CredSweeperScanner.offline_strategy.name == "BUNDLED"


class TestSeverity:
    @pytest.mark.parametrize(
        "confidence,expected",
        [
            ("strong", ("HIGH", "error")),
            ("moderate", ("MEDIUM", "warning")),
            ("weak", ("LOW", "note")),
            ("STRONG", ("HIGH", "error")),
            ("unheard-of", ("HIGH", "error")),
            (None, ("HIGH", "error")),
            (3, ("HIGH", "error")),
        ],
    )
    def test_confidence_rows(self, confidence, expected):
        assert rate_confidence(confidence) == expected

    def test_issue_severity_and_level_agree_on_every_result(self, tree):
        doc = convert_credsweeper_report(POSITIVE, tree)
        report = SarifReport.model_validate(doc)
        assert _findings(report) == POSITIVE_EXPECTED


class TestConversion:
    def test_positive_report_is_rated_and_located(self, tree):
        report = SarifReport.model_validate(convert_credsweeper_report(POSITIVE, tree))
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_an_empty_array_has_a_run_and_no_findings(self, tree):
        report = SarifReport.model_validate(convert_credsweeper_report([], tree))
        assert len(report.runs) == 1
        assert report.get_all_results() == []

    def test_the_credential_text_never_reaches_the_sarif(self, tree):
        text = json.dumps(convert_credsweeper_report(POSITIVE, tree))
        assert PLACEHOLDER not in text
        assert cs.REDACTED in text

    def test_an_absolute_path_under_the_source_becomes_relative(self, tree):
        finding = _finding(path=(tree / "app.py").as_posix())
        report = SarifReport.model_validate(convert_credsweeper_report([finding], tree))
        assert _findings(report)[0][3] == "app.py"

    def test_a_finding_without_a_line_has_no_region(self, tree):
        finding = _finding()
        finding["line_data_list"][0]["line_num"] = 0
        doc = convert_credsweeper_report([finding], tree)
        physical = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert "region" not in physical

    @pytest.mark.parametrize(
        "bad",
        [{"rule": "x"}, "text", 7, None, ["not an object"]],
    )
    def test_malformed_documents_fail_the_scan_not_clean(self, tree, bad):
        with pytest.raises(ScannerError):
            convert_credsweeper_report(bad, tree)


def _uri_of(result: Dict[str, Any]) -> str:
    """The URI a converted result is located at."""
    physical = result["locations"][0]["physicalLocation"]
    return str(physical["artifactLocation"]["uri"])


def _scanner_writing_inside(tree: Path) -> CredSweeperScanner:
    """A scanner with its output directory inside the tree, ASH's default layout."""
    output = tree / "out"
    output.mkdir()
    return CredSweeperScanner(
        context=PluginContext(
            source_dir=tree,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=CredSweeperScannerConfig(enabled=True),
    )


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows file name cannot hold a backslash"
)
class TestResultPathsOnPosix:
    """On POSIX a backslash is a character of a file's name, not a separator.

    A file named ``out\\x.txt`` at the root of the tree is one file, and the tool
    reports it as written. Read as a separator the name became ``out/x.txt``: a path
    that names no file, that lies under ASH's own ``out`` directory when that is the
    output directory, and that the fingerprint cannot tell from the real
    ``out/x.txt``.
    """

    @pytest.mark.parametrize(
        ("reported", "uri"),
        [
            pytest.param("./out\\x.txt", "out\\x.txt", id="below-dot-slash"),
            pytest.param("out\\x.txt", "out\\x.txt", id="bare"),
            pytest.param("./dir/a\\b.txt", "dir/a\\b.txt", id="below-a-directory"),
            pytest.param("./a\\\\b.txt", "a\\\\b.txt", id="two-in-a-row"),
        ],
    )
    def test_a_backslash_in_a_file_name_stays_in_the_uri(self, tree, reported, uri):
        assert cs._result_uri(reported, tree) == uri

    def test_a_backslash_in_the_name_of_a_file_below_the_source_is_kept(self, tree):
        reported = (tree / "a\\b.txt").as_posix()
        assert cs._result_uri(reported, tree) == "a\\b.txt"

    def test_a_finding_in_a_file_named_like_an_output_path_is_not_dropped(
        self, tree, monkeypatch
    ):
        """``out\\leak.txt`` is a file in the tree, not a file under ``out/``."""
        scanner = _scanner_writing_inside(tree)
        monkeypatch.setattr(cs, "committed_output_files", lambda context: set())
        findings = [
            _finding(path="./out/written_by_ash.txt"),
            _finding(path="./out\\leak.txt"),
        ]
        doc = convert_credsweeper_report(findings, tree)
        report = SarifReport.model_validate(doc)

        scanner._drop_results_under_output_dir(report, tree)

        assert [row[3] for row in _findings(report)] == ["out\\leak.txt"]

    def test_two_files_that_differ_by_a_backslash_are_two_findings(self, tree):
        findings = [_finding(path="a/b.txt"), _finding(path="a\\b.txt")]
        doc = convert_credsweeper_report(findings, tree)
        slashed, backslashed = doc["runs"][0]["results"]

        assert _uri_of(slashed) == "a/b.txt"
        assert _uri_of(backslashed) == "a\\b.txt"
        assert backslashed["partialFingerprints"] != slashed["partialFingerprints"]


class TestResultPathsOnWindows:
    """On Windows a backslash separates, and a drive letter makes a path absolute.

    The tool is given the absolute path of a target that is not the source directory,
    so for one below it a result holds ``D:/proj/services/settings.py``, or
    ``D:/proj\\services\\settings.py`` because the tool joins what it walks with a
    backslash. ``posixpath`` calls neither absolute, so the path came back whole: the
    URI named the machine's directory, and the fingerprint made from it differed from
    the one the same finding has anywhere else. ``Path`` takes its Windows flavour
    here, so a POSIX host runs these too.
    """

    @pytest.fixture
    def windows_source(self, monkeypatch):
        """``D:/proj`` as ``Path`` makes it on Windows, whatever host runs the test."""
        from pathlib import PureWindowsPath

        class WindowsDir(PureWindowsPath):
            def absolute(self):
                return self

        monkeypatch.setattr(cs, "Path", WindowsDir)
        return WindowsDir("D:/proj")

    @pytest.mark.parametrize(
        "reported",
        [
            pytest.param("D:\\proj\\services\\settings.py", id="backslashes"),
            pytest.param("D:/proj/services/settings.py", id="slashes"),
            pytest.param("D:/proj\\services\\settings.py", id="mixed"),
        ],
    )
    def test_a_drive_letter_path_below_the_source_becomes_relative(
        self, windows_source, reported
    ):
        assert cs._result_uri(reported, windows_source) == "services/settings.py"

    def test_only_a_path_below_the_source_directory_maps(self, windows_source):
        assert cs._result_uri("D:\\proj\\app.py", windows_source) == "app.py"
        # A directory whose name starts with the source's, another directory and
        # another drive are not below it: each is kept whole, with "/" separators.
        sibling = cs._result_uri("D:\\proj-other\\app.py", windows_source)
        elsewhere = cs._result_uri("D:\\elsewhere\\app.py", windows_source)
        other_drive = cs._result_uri("E:\\proj\\app.py", windows_source)
        assert sibling == "D:/proj-other/app.py"
        assert elsewhere == "D:/elsewhere/app.py"
        assert other_drive == "E:/proj/app.py"

    def test_one_file_is_one_finding_however_the_tool_spells_its_path(
        self, windows_source
    ):
        spellings = [
            "D:\\proj\\services\\settings.py",
            "D:/proj\\services\\settings.py",
            ".\\services\\settings.py",
            "services\\settings.py",
        ]
        findings = [_finding(path=spelling) for spelling in spellings]
        doc = convert_credsweeper_report(findings, windows_source)
        results = doc["runs"][0]["results"]

        assert {_uri_of(result) for result in results} == {"services/settings.py"}
        fingerprints = {r["partialFingerprints"]["credsweeper/v1"] for r in results}
        assert len(fingerprints) == 1


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(self, tree, tmp_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        fake = FakeCredSweeper()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[0] == "credsweeper"
        assert "--path=." in argv
        assert any(
            a.startswith("--save-json=") and a.endswith("/source/credsweeper.json")
            for a in argv
        )
        for flag in ("--no-stdout", "--no-color", "--no-progress", "--hashed"):
            assert flag in argv
        assert "--no-error" in argv
        assert "--error" not in argv

    def test_every_option_is_one_token(self, tree, tmp_path, monkeypatch):
        fake = FakeCredSweeper()
        _run(_scanner(tree, tmp_path), fake, monkeypatch)
        for token in fake.argv[1:]:
            assert token.startswith("--")
            assert "=" in token or token in {
                "--no-stdout",
                "--no-color",
                "--no-progress",
                "--hashed",
                "--no-error",
            }

    @pytest.mark.parametrize(
        "flag",
        [
            "--config",
            "--rules",
            "--denylist",
            "--skip_ignored",
            "--ml_threshold",
            "--ml_model",
            "--ml_config",
            "--severity",
            "--confidence",
            "--git",
            "--diff_path",
            "--doc",
            "--depth",
            "--log_config",
        ],
    )
    def test_flags_that_read_the_tree_or_hide_findings_are_never_passed(
        self, tree, tmp_path, monkeypatch, flag
    ):
        fake = FakeCredSweeper()
        _run(_scanner(tree, tmp_path), fake, monkeypatch)
        assert not any(a == flag or a.startswith(flag + "=") for a in fake.argv)

    def test_a_subdirectory_target_is_passed_absolute(
        self, tree, tmp_path, monkeypatch
    ):
        fake = FakeCredSweeper()
        _run(
            _scanner(tree, tmp_path),
            fake,
            monkeypatch,
            target=tree / "services",
        )
        assert f"--path={(tree / 'services').absolute().as_posix()}" in fake.argv

    def test_a_missing_target_never_reaches_the_tool(self, tree, tmp_path, monkeypatch):
        fake = FakeCredSweeper()
        _run(_scanner(tree, tmp_path), fake, monkeypatch, target=tmp_path / "gone")
        assert fake.calls == []

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeCredSweeper(), monkeypatch)
        stale = Path(scanner.results_dir) / "source" / "credsweeper.json"
        assert stale.exists()
        fake = FakeCredSweeper(write_report=False)
        with pytest.raises(ScannerError):
            _run(scanner, fake, monkeypatch)
        assert not stale.exists()

    def test_the_scan_timeout_reaches_the_subprocess(self, tree, tmp_path, monkeypatch):
        fake = FakeCredSweeper()
        scanner = _scanner(tree, tmp_path, scan_timeout=77)
        _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= 77


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinks:
    """A link leaving the tree changes nothing for credsweeper, which skips every link.

    credsweeper 1.19.7 (``file_handler/file_path_extractor.py`` L41-47) skips each
    entry ``os.path.islink`` calls a link while it walks ``--path``, to a file or to a
    directory, and has no option that follows one. It reads through a link in one way:
    a file named directly as ``--path`` (L35-39). So what ASH passes there is a
    directory, and nothing else about the argv depends on a link. That holds off
    Windows; ``TestLinksOnWindows`` holds the rule for a junction there.
    """

    @pytest.fixture
    def linked(self, tree, tmp_path) -> Path:
        """``tree`` with a link to a file and one to a directory, both leaving it."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        return tree

    def test_control_the_tree_holds_a_link_of_each_kind_leaving_it(self, linked):
        assert links_leaving_target(linked) == [
            LinkLeavingTree("link_out.txt", False),
            LinkLeavingTree("services/link_dir", True),
        ]

    def test_a_target_holding_them_is_run_and_no_link_is_named(
        self, linked, tmp_path, monkeypatch
    ):
        fake = FakeCredSweeper()

        report = _run(_scanner(linked, tmp_path), fake, monkeypatch)

        assert isinstance(report, SarifReport)
        assert len(fake.calls) == 1
        assert not [a for a in fake.argv if "link_out" in a or "link_dir" in a]

    def test_the_scan_path_is_a_directory_never_a_file(
        self, linked, tmp_path, monkeypatch
    ):
        """``.`` for the source directory, and an absolute directory for another."""
        source_run = FakeCredSweeper()
        _run(_scanner(linked, tmp_path), source_run, monkeypatch)
        below_run = FakeCredSweeper()
        _run(
            _scanner(linked, tmp_path),
            below_run,
            monkeypatch,
            target=linked / "services",
        )

        (source_path,) = [a for a in source_run.argv if a.startswith("--path=")]
        (below_path,) = [a for a in below_run.argv if a.startswith("--path=")]

        assert source_path == "--path=."
        assert (linked / source_path.split("=", 1)[1]).is_dir()
        assert below_path == f"--path={(linked / 'services').absolute().as_posix()}"
        assert Path(below_path.split("=", 1)[1]).is_dir()

    def test_a_virtual_environments_interpreter_link_does_not_stop_the_scan(
        self, tree, tmp_path, monkeypatch
    ):
        """``.venv/bin/python`` leads to an interpreter outside the tree."""
        interpreter = tmp_path / "interpreter" / "python3"
        interpreter.parent.mkdir()
        interpreter.write_text("", encoding="utf-8")
        link = tree / ".venv" / "bin" / "python"
        link.parent.mkdir(parents=True)
        link.symlink_to(interpreter)
        fake = FakeCredSweeper()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        expected = [LinkLeavingTree(".venv/bin/python", False)]
        assert links_leaving_target(tree) == expected
        assert isinstance(report, SarifReport)
        assert len(fake.calls) == 1


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinksOnWindows:
    """On Windows credsweeper is not run on a tree holding a link to a directory that
    leaves it.

    credsweeper skips what ``os.path.islink`` calls a link (``file_path_extractor.py``
    L41-47). On Windows that is false for a junction, which the ``os.walk`` of Python
    3.10 and 3.11 enters, and the interpreter request ASH gives uv (``>=3.11,<3.14``)
    admits 3.11, so a junction that leaves the tree is read. A link to a file is still
    skipped, since a symlink is a link there. The tests make a Linux host act as Windows
    by replacing the one function that reads the platform; ``TestLinks`` holds the
    outcomes for the host as it is, and the last test here holds the same tree under a
    function that says it is not Windows.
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

    def test_a_link_to_a_directory_leaving_the_tree_refuses_the_target(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        fake = FakeCredSweeper()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        message = str(refused.value)
        assert "'services/link_dir': link leaves the scanned tree" in message
        assert "Windows" in message
        assert "junction" in message
        assert "--exclude-scanners credsweeper" in message
        assert fake.calls == []

    def test_the_first_link_to_a_directory_is_the_one_named(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "b_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        (tree / "a_dir").symlink_to(outside / "dir", target_is_directory=True)
        (tree / "a_file.txt").symlink_to(outside / "secret.txt")
        fake = FakeCredSweeper()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        message = str(refused.value)
        assert "'a_dir'" in message
        assert "'services/b_dir'" not in message and "'a_file.txt'" not in message

    def test_a_converted_target_is_refused_the_same_way(self, tree, outside, tmp_path):
        (tree / "link_dir").symlink_to(outside / "dir", target_is_directory=True)

        with pytest.raises(ScannerError, match="'link_dir'"):
            _scanner(tree, tmp_path)._execute_scan(tree, "converted", [])

    def test_a_link_to_a_file_leaving_the_tree_is_run_on(
        self, tree, outside, tmp_path, monkeypatch
    ):
        """credsweeper skips a symlink to a file on Windows too."""
        (tree / "link_out.txt").symlink_to(outside / "secret.txt")
        fake = FakeCredSweeper()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == [LinkLeavingTree("link_out.txt", False)]
        assert isinstance(report, SarifReport)
        assert len(fake.calls) == 1

    def test_a_link_to_a_directory_that_stays_inside_is_run_on(
        self, tree, tmp_path, monkeypatch
    ):
        (tree / "in_dir").symlink_to(tree / "services", target_is_directory=True)
        fake = FakeCredSweeper()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert isinstance(report, SarifReport)
        assert len(fake.calls) == 1

    def test_the_same_tree_is_run_when_the_host_is_not_windows(
        self, tree, outside, tmp_path, monkeypatch
    ):
        (tree / "services" / "link_dir").symlink_to(
            outside / "dir", target_is_directory=True
        )
        monkeypatch.setattr(
            link_exclusions, "windows_host", lambda: False, raising=False
        )
        fake = FakeCredSweeper()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert isinstance(report, SarifReport)
        assert len(fake.calls) == 1
        assert not [a for a in fake.argv if "link_dir" in a]


class TestScan:
    def test_happy_path_returns_the_findings(self, tree, tmp_path, monkeypatch):
        report = _run(_scanner(tree, tmp_path), FakeCredSweeper(), monkeypatch)
        assert isinstance(report, SarifReport)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_clean_run_has_no_findings(self, tree, tmp_path, monkeypatch):
        report = _run(_scanner(tree, tmp_path), FakeCredSweeper(report=[]), monkeypatch)
        assert isinstance(report, SarifReport)
        assert report.get_all_results() == []

    @pytest.mark.parametrize("code", [1, 2, 126, 137])
    def test_nonzero_exit_fails_even_with_findings_on_disk(
        self, tree, tmp_path, monkeypatch, code
    ):
        with pytest.raises(ScannerError, match="credsweeper"):
            _run(
                _scanner(tree, tmp_path),
                FakeCredSweeper(exit_code=code),
                monkeypatch,
            )

    def test_a_timeout_fails_the_scan_and_says_so(self, tree, tmp_path, monkeypatch):
        fake = FakeCredSweeper(
            write_report=False, exit_code=0, response_extra={"timed_out": True}
        )
        with pytest.raises(ScannerError, match="timed out"):
            _run(_scanner(tree, tmp_path, scan_timeout=5), fake, monkeypatch)

    def test_a_failed_run_names_its_exit_code_and_the_log(self, tree, tmp_path):
        """The control: a tool that returned a code is described with it."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 126
        results = tmp_path / "out" / "source" / "credsweeper.json"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "exit code 126" in message
        assert "stderr.log" in message
        assert "not quoted" in message

    def test_a_run_ash_could_not_stop_has_no_exit_code(self, tree, tmp_path):
        """CredSweeper may still be running, and the code the timeout recorded is not
        one it returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "credsweeper.json"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop credsweeper" in message
        assert "exit code 124" not in message
        assert "stderr.log" in message
        assert "not quoted" in message

    def test_a_failure_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, monkeypatch
    ):
        """The scan raises after its results directory is made and before CredSweeper
        is started, and no exit code is recorded for it."""
        scanner = _scanner(tree, tmp_path)

        def refuse(*args, **kwargs):
            raise ScannerError("the arguments could not be resolved")

        monkeypatch.setattr(scanner, "_build_arguments", refuse)
        fake = FakeCredSweeper()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert str(raised.value).endswith("(credsweeper was not started)")
        assert scanner.exit_code is None

    @pytest.mark.parametrize(
        "text",
        ["{not json", '{"rule": "x"}', '"a string"', "[1, 2]"],
    )
    def test_malformed_output_fails_the_scan(self, tree, tmp_path, monkeypatch, text):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeCredSweeper(report_text=text),
                monkeypatch,
            )

    def test_an_empty_report_file_fails_the_scan(self, tree, tmp_path, monkeypatch):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeCredSweeper(report_text=""),
                monkeypatch,
            )

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakeCredSweeper(write_report=False),
                monkeypatch,
            )

    def test_stderr_is_not_copied_into_the_scanner_errors(
        self, tree, tmp_path, monkeypatch
    ):
        # A finished run's stderr goes to the log file and never into the response. A
        # run killed at its timeout does hand the response what the tool had printed,
        # so it shows where that stream ends up: in the log, and not in the errors.
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        stderr = "quoted tree text XYZZY\n"
        started = _spawn_ends(monkeypatch, stderr=stderr, timed_out=True)
        with pytest.raises(ScannerError, match="timed out"):
            _scan_the_source(scanner, monkeypatch)
        log = _stderr_log(scanner).read_text(encoding="utf-8")
        assert started, "the replaced spawn was never reached"
        assert "XYZZY" in log
        assert any("timed out" in line for line in scanner.errors)
        assert not any("XYZZY" in line for line in scanner.errors)

    def test_tool_absent_skips_the_scan_without_starting_the_tool(
        self, tree, tmp_path, monkeypatch
    ):
        fake = FakeCredSweeper()
        result = _run(_scanner(tree, tmp_path), fake, monkeypatch, deps=False)
        assert result is False
        assert fake.calls == []


class TestDependencyCheck:
    def test_a_missing_tool_is_unavailable_with_the_install_hint(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "resolve_deferred_tool_version", lambda: None)
        monkeypatch.setattr(scanner, "_validate_uv_tool_availability", lambda: False)
        monkeypatch.setattr(cs, "get_uv_tool_command", lambda *a, **k: None)
        assert scanner.validate_plugin_dependencies() is False
        reason = scanner.dependency_unavailable_reason
        assert reason is not None
        assert "--tool credsweeper" in reason
        assert "ash_credsweeper_plugins" in reason

    def test_a_recorded_unavailable_reason_stays_false(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        scanner.dependency_unavailable_reason = "recorded earlier"
        assert scanner.validate_plugin_dependencies() is False

    def test_a_copy_on_path_is_used_when_uv_is_missing(
        self, tree, tmp_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "resolve_deferred_tool_version", lambda: None)
        monkeypatch.setattr(scanner, "_validate_uv_tool_availability", lambda: False)
        monkeypatch.setattr(
            cs, "get_uv_tool_command", lambda *a, **k: ["/fake/bin/credsweeper"]
        )
        # The check of the copy is replaced, as the bandit route's tests replace it
        # (test_the_recorded_version_follows_the_route_that_runs.py): with no uv to
        # resolve the requirement against, the answer for a copy it cannot check. The
        # test then starts nothing and reads nothing of the host's: not its uv, and
        # not a file at the copy's path, which does not exist.
        checked: List[str] = []

        def cannot_be_checked(executable, *args, **kwargs):
            checked.append(executable)
            return SimpleNamespace(
                status="unverifiable",
                executable=executable,
                detail="there is no uv to check it with",
                summary="",
                from_nix=False,
                version=None,
            )

        monkeypatch.setattr(uv_tool_runner, "find_uv_or_none", lambda: None)
        monkeypatch.setattr(
            pre_installed_tool, "verify_pre_installed_tool", cannot_be_checked
        )
        assert scanner.validate_plugin_dependencies() is True
        assert scanner.use_uv_tool is False
        assert checked == ["/fake/bin/credsweeper"]


class TestInstall:
    def test_default_constraint_and_python_request(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        assert (
            scanner._get_tool_version_constraint()
            == cs.CREDSWEEPER_DEFAULT_VERSION_CONSTRAINT
        )
        (row,) = CredSweeperScanner.operational_facets.runtime_compat.rows
        assert (
            scanner._get_tool_python_request() == row.runtime_request == ">=3.11,<3.14"
        )

    def test_the_python_request_is_the_same_under_a_configured_tool_version(
        self, tree, tmp_path
    ):
        scanner = _scanner(tree, tmp_path, tool_version="==1.19.6")
        assert scanner._get_tool_python_request() == ">=3.11,<3.14"

    def test_the_interpreter_request_comes_from_the_register_row(self):
        assert "_get_tool_python_request" not in vars(CredSweeperScanner)

    def test_the_missing_tool_install_command_carries_the_request(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path)
        scanner._record_missing_reason()
        assert (
            "uv tool install --python '>=3.11,<3.14' 'credsweeper>=1.19.6,<2.0.0'"
            in (scanner.dependency_unavailable_reason or "")
        )

    def test_the_constraint_is_a_bounded_range_not_floating(self):
        assert "<" in cs.CREDSWEEPER_DEFAULT_VERSION_CONSTRAINT
        assert cs.CREDSWEEPER_DEFAULT_VERSION_CONSTRAINT.startswith(">=")

    def test_a_configured_tool_version_wins(self, tree, tmp_path):
        scanner = _scanner(tree, tmp_path, tool_version="==1.19.6")
        assert scanner._get_tool_version_constraint() == "==1.19.6"
