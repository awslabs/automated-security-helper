# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""DependencyCheckScanner: the invocation, the severity rating and the report.

The subprocess is replaced by a fake that writes a SARIF report shaped like the one
the tool's own template (``sarifReport.vsl``, release v13.0.0) produces: the severity
sits on the rules, every result says ``warning``, and every URI is an absolute
``file://`` URI. The report is built here, not captured from a run, because no host
with Java was available; the integration notes in the plugin README say so.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import socket
import stat
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_dependency_check_plugins
from automated_security_helper.plugin_modules.ash_dependency_check_plugins import (
    dependency_check_scanner as ds,
)
from automated_security_helper.plugin_modules.ash_dependency_check_plugins.dependency_check_scanner import (
    DEPENDENCY_CHECK_SHA256,
    DEPENDENCY_CHECK_URL,
    DEPENDENCY_CHECK_VERSION,
    DependencyCheckScanner,
    DependencyCheckScannerConfig,
    DependencyCheckScannerConfigOptions,
    dependency_check_reads_link,
    rate_rule,
    severity_for_score,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.install_providers import (
    ForcedBinary,
    record_forced_binaries,
)
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)
from automated_security_helper.utils.scanned_tree import TreeInputRefused
from tests.utils.stand_ins import write_stand_in

pytestmark = pytest.mark.unit

#: An obviously fake NVD key, used only to prove it never reaches the argv.
FAKE_KEY = "fake-nvd-key-for-tests"

#: Each rule: id, properties. Written by hand from the template's property names.
RULES = [
    ("CVE-2021-0001", {"cvssv3_baseScore": 10.0, "security-severity": "10.0"}),
    ("CVE-2021-0002", {"cvssv3_baseScore": 7.5, "security-severity": "7.5"}),
    ("CVE-2021-0003", {"cvssv3_baseScore": 5.3, "security-severity": "5.3"}),
    ("CVE-2021-0004", {"cvssv3_baseScore": 2.1, "security-severity": "2.1"}),
    ("CVE-2021-0005", {"cvssv2_score": 9.3, "cvssv2_severity": "HIGH"}),
    ("CVE-2021-0006", {}),
]

#: (ruleId, file under the source dir), one result per rule, in this order.
RESULT_FILES = [
    ("CVE-2021-0001", "lib/log4j-core-2.14.1.jar"),
    ("CVE-2021-0002", "lib/jackson-databind-2.9.0.jar"),
    ("CVE-2021-0003", "web/package-lock.json"),
    ("CVE-2021-0004", "web/package-lock.json"),
    ("CVE-2021-0005", "requirements.txt"),
    ("CVE-2021-0006", "requirements.txt"),
]

#: What the report above must produce, written out by hand: ruleId, SARIF level,
#: ASH severity, source-relative URI.
EXPECTED = [
    ("CVE-2021-0001", "error", "CRITICAL", "lib/log4j-core-2.14.1.jar"),
    ("CVE-2021-0002", "error", "HIGH", "lib/jackson-databind-2.9.0.jar"),
    ("CVE-2021-0003", "warning", "MEDIUM", "web/package-lock.json"),
    ("CVE-2021-0004", "note", "LOW", "web/package-lock.json"),
    ("CVE-2021-0005", "error", "HIGH", "requirements.txt"),
    ("CVE-2021-0006", "warning", "MEDIUM", "requirements.txt"),
]


def sarif_for(source: Path, *, with_results: bool = True) -> Dict[str, Any]:
    """A report shaped like ``sarifReport.vsl``'s output, over files in ``source``."""
    base = source.absolute().as_posix()
    results = []
    if with_results:
        for rule_id, name in RESULT_FILES:
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "warning",
                    "message": {"text": f"{rule_id} - a vulnerability"},
                    "partialFingerprints": {"vulnerabilityHash": "0" * 32},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f"file://{base}/{name}",
                                    "index": 0,
                                }
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dependency-check",
                        "version": DEPENDENCY_CHECK_VERSION,
                        "informationUri": "https://dependency-check.github.io/DependencyCheck/",
                        "rules": [
                            {
                                "id": rule_id,
                                "shortDescription": {"text": rule_id},
                                "fullDescription": {"text": rule_id},
                                "properties": {**props, "source": "NVD"},
                            }
                            for rule_id, props in RULES
                        ],
                    }
                },
                "artifacts": [
                    {"location": {"uri": f"file://{base}/lib/log4j-core-2.14.1.jar"}}
                ],
                "results": results,
            }
        ],
    }


class FakeDependencyCheck:
    """Stands in for _run_subprocess: records the call, writes the report."""

    def __init__(
        self,
        source: Path,
        exit_code: int = 0,
        write_report: bool = True,
        sarif_text: Optional[str] = None,
        clean: bool = False,
        stderr: str = "",
    ):
        self.source, self.exit_code = source, exit_code
        self.write_report, self.sarif_text = write_report, sarif_text
        self.clean, self.stderr = clean, stderr
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            properties = next(
                (a for a in command if a.startswith("--propertyfile=")), None
            )
            self.calls.append(
                {
                    "argv": list(command),
                    "env": env,
                    "timeout": timeout,
                    "cwd": cwd,
                    # Read now: the directory is removed with the run.
                    "properties": (
                        Path(properties.split("=", 1)[1]).read_text()
                        if properties
                        else None
                    ),
                    "properties_mode": (
                        stat.S_IMODE(os.stat(properties.split("=", 1)[1]).st_mode)
                        if properties
                        else None
                    ),
                }
            )
            out = next(a for a in command if a.startswith("--out="))
            path = Path(out.split("=", 1)[1]) / ds.REPORT_NAME
            if self.write_report:
                path.parent.mkdir(parents=True, exist_ok=True)
                text = self.sarif_text
                if text is None:
                    text = json.dumps(
                        sarif_for(self.source, with_results=not self.clean)
                    )
                path.write_text(text, encoding="utf-8")
            scanner.exit_code = self.exit_code
            return {"returncode": self.exit_code, "stdout": "", "stderr": self.stderr}

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _scanner(
    source: Path, tmp_path: Path, output_dir: Optional[Path] = None
) -> DependencyCheckScanner:
    output = output_dir or tmp_path / "out"
    return DependencyCheckScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=DependencyCheckScannerConfig(enabled=True),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "lib").mkdir(parents=True)
    (src / "web").mkdir()
    (src / "lib" / "log4j-core-2.14.1.jar").write_bytes(b"PK")
    (src / "requirements.txt").write_text("flask==0.1\n")
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(ds, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


@pytest.fixture(autouse=True)
def no_nvd_key(monkeypatch):
    monkeypatch.delenv(ds.NVD_API_KEY_ENV, raising=False)


def _run(scanner, fake, monkeypatch, target=None, target_type="source"):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type=target_type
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
            )
        )
    return out


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert DependencyCheckScannerConfig().enabled is True
        assert DependencyCheckScannerConfig().name == "dependency-check"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "dependency-check")
        assert not hasattr(get_default_config().scanners, "dependency_check")

    def test_the_module_exports_the_scanner(self):
        assert ash_dependency_check_plugins.ASH_SCANNERS == [DependencyCheckScanner]
        assert ash_dependency_check_plugins.ASH_REPORTERS == []

    def test_no_option_can_point_the_tool_at_a_file_or_hide_findings(self):
        from automated_security_helper.base.options import ScannerOptionsBase

        assert set(DependencyCheckScannerConfigOptions.model_fields) == set(
            ScannerOptionsBase.model_fields
        )

    def test_class_declarations(self):
        from automated_security_helper.core.enums import OfflineStrategy
        from automated_security_helper.utils.sandbox.policy import SandboxRequirements

        assert DependencyCheckScanner.python_only is False
        assert DependencyCheckScanner.offline_strategy is OfflineStrategy.SKIP_OFFLINE
        assert DependencyCheckScanner.success_exit_codes == {0}
        requirements = DependencyCheckScanner.sandbox_requirements
        assert isinstance(requirements, SandboxRequirements)
        assert requirements.network is True
        assert ds.NVD_API_KEY_ENV in requirements.env_names


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[0] == "dependency-check"
        for expected in (
            "--format=SARIF",
            "--disableOssIndex",
            "--disableMSBuild",
            "--scan=.",
        ):
            assert expected in argv
        out = next(a for a in argv if a.startswith("--out="))
        assert out.endswith("/source")
        assert fake.calls[0]["cwd"] is None, "the run starts in the source directory"

    @pytest.mark.parametrize("target_type", ["source", "converted"])
    def test_the_msbuild_analyzer_is_off_for_every_target(
        self, tree, tmp_path, on_path, monkeypatch, target_type
    ):
        """Its search for ``Directory.Build.props`` and ``Directory.Packages.props``
        runs from a project file's directory to the filesystem root and follows
        relative ``<Import>`` paths (Dependency-Check v13.0.0,
        MSBuildProjectAnalyzer.java:253-258, :302-307, :320), so it reads above the
        scan root, which ASH cannot bound. The flag is in the argument list of the
        source run and of the converted run."""
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(
            scanner,
            fake,
            monkeypatch,
            target=converted if target_type == "converted" else None,
            target_type=target_type,
        )
        assert fake.argv.count("--disableMSBuild") == 1, fake.argv

    #: Every analyzer ASH turns off, by the tool's own flag (Dependency-Check v13.0.0,
    #: cli/src/site/markdown/arguments.md). OSS Index sends package coordinates to a
    #: third party and MSBuild reads above the scan root. Each of the six after them
    #: starts a program of its own in the scanned directory (``ProcessBuilder`` in
    #: YarnAuditAnalyzer, PnpmAuditAnalyzer, RubyBundleAuditAnalyzer,
    #: ElixirMixAuditAnalyzer, GolangModAnalyzer and AssemblyAnalyzer, the only
    #: analyzers that have one). Mix audit and Go modules are experimental, so the tool
    #: leaves them off until ``--enableExperimental``; their flags are passed all the
    #: same, so a change to that default cannot turn them on.
    DISABLED_ANALYZER_FLAGS = (
        "--disableOssIndex",
        "--disableMSBuild",
        "--disableYarnAudit",
        "--disablePnpmAudit",
        "--disableBundleAudit",
        "--disableMixAudit",
        "--disableGolangMod",
        "--disableAssembly",
    )

    @pytest.mark.parametrize("target_type", ["source", "converted"])
    def test_the_eight_disable_flags_are_passed_and_nodeaudit_is_not_disabled(
        self, tree, tmp_path, on_path, monkeypatch, target_type
    ):
        """Each of the eight flags is in the argument list once, in the source run and
        in the converted run, and no other ``--disable`` flag is.

        NodeAudit sends its request from inside the tool's own process and starts no
        program, so it stays on: the request is one of the sends the module text, the
        register row and the off-host table name. Turning it off would drop the npm
        audit lookups from every scan and leave that send undeclared."""
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(
            scanner,
            fake,
            monkeypatch,
            target=converted if target_type == "converted" else None,
            target_type=target_type,
        )
        argv = fake.argv
        for flag in self.DISABLED_ANALYZER_FLAGS:
            assert argv.count(flag) == 1, (flag, argv)
        passed = sorted(token for token in argv if token.startswith("--disable"))
        assert passed == sorted(self.DISABLED_ANALYZER_FLAGS), argv
        assert "--disableNodeAudit" not in argv, argv

    def test_every_option_is_one_token(self, tree, tmp_path, on_path, monkeypatch):
        """``--scan .`` would be two tokens; ``--format SARIF`` too."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        for flag in ("--scan", "--out", "--format", "--exclude", "--propertyfile"):
            assert flag not in fake.argv
        assert "." not in fake.argv and "SARIF" not in fake.argv

    @pytest.mark.parametrize(
        "forbidden",
        [
            "--failOnCVSS",
            "--junitFailOnCVSS",
            "--noupdate",
            "--purge",
            "--updateonly",
            "--suppression",
            "--hints",
            "--symLink",
            "--enableExperimental",
            "--enableNexus",
            "--enableArtifactory",
            "--nvdApiKey",
            "--nvdPassword",
            "--nvdBearerToken",
            "--connectionString",
            "--dbPassword",
        ],
    )
    def test_flags_that_hide_findings_read_the_tree_or_carry_a_secret_are_never_passed(
        self, tree, tmp_path, on_path, monkeypatch, forbidden
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert not any(
            a == forbidden or a.startswith(f"{forbidden}=") for a in fake.argv
        )

    def test_the_converted_target_is_an_absolute_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        assert f"--scan={converted.absolute().as_posix()}" in fake.argv

    def test_ashs_output_directory_inside_the_tree_is_excluded(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The exclude is the Ant pattern for the directory's whole path below the scan
        root, with ``**/`` before it and ``/**`` after it, so that it takes in every
        file under the directory and not the directory's own entry alone."""
        scanner = _scanner(tree, tmp_path, output_dir=tree / ".ash" / "ash_output")
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        excludes = [a for a in fake.argv if a.startswith("--exclude=")]
        assert excludes == ["--exclude=**/.ash/ash_output/**"], excludes

    def test_no_exclude_when_the_output_directory_is_outside_the_tree(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert not [a for a in fake.argv if a.startswith("--exclude=")]

    def test_the_timeout_reaches_the_subprocess(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        timeout = fake.calls[0]["timeout"]
        assert (
            timeout is not None and 0 < timeout <= scanner.config.options.scan_timeout
        )


class TestLinkRule:
    """Which link leaving the tree dependency-check opens.

    Its walk follows no link, so a link is read only at a path an analyzer builds from
    a walked file: the ``package.json`` beside a lock file, and ``node_modules`` with
    the packages under it, below a directory that holds a regular manifest or npm lock
    file.
    """

    @staticmethod
    def _write(root: Path, *names: str) -> None:
        for name in names:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text("{}\n", encoding="utf-8")

    @pytest.mark.parametrize(
        "lock",
        ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"],
    )
    def test_a_package_json_link_beside_a_lock_file_is_read(self, tmp_path, lock):
        self._write(tmp_path, f"web/{lock}")

        link = LinkLeavingTree("web/package.json", False)

        assert dependency_check_reads_link(link, tmp_path)

    def test_the_module_text_says_why_the_yarn_and_pnpm_lock_files_stay_in_the_rule(
        self,
    ):
        """ASH turns off the yarn audit and pnpm audit analyzers, yet ``yarn.lock``
        and ``pnpm-lock.yaml`` stay in ``NODE_LOCK_FILES``: the source was not read for
        what the tool's other analyzers open beside a file. The module text says so,
        and the constant still names both."""
        text = " ".join((ds.__doc__ or "").split())
        assert (
            "``yarn.lock`` and ``pnpm-lock.yaml`` stay in the list although ASH turns "
            "off the analyzers that read them, because the source was not read for "
            "what the tool's other analyzers open beside a file (see Not covered)."
        ) in text
        assert {"yarn.lock", "pnpm-lock.yaml"} <= set(ds.NODE_LOCK_FILES)

    @pytest.mark.parametrize(
        "lock",
        [
            "PACKAGE-LOCK.JSON",
            "Package-Lock.json",
            "NPM-SHRINKWRAP.JSON",
            "YARN.LOCK",
            "Pnpm-Lock.yaml",
        ],
    )
    def test_a_lock_file_in_another_case_counts_as_that_lock_file(self, tmp_path, lock):
        """A case-insensitive volume opens ``PACKAGE-LOCK.JSON`` as the lock file."""
        self._write(tmp_path, f"web/{lock}")

        link = LinkLeavingTree("web/package.json", False)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize("name", ["PACKAGE.JSON", "Package.Json", "package.JSON"])
    def test_a_package_json_link_in_another_case_is_read(self, tmp_path, name):
        self._write(tmp_path, "web/package-lock.json")

        link = LinkLeavingTree(f"web/{name}", False)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory, manifest",
        [
            ("Node_Modules", True, "package.json"),
            ("NODE_MODULES/left-pad", True, "PACKAGE.JSON"),
            ("web/Node_Modules/@babel/core", True, "web/Package-Lock.json"),
            ("node_modules/left-pad/PACKAGE.JSON", False, "package.json"),
            ("Node_Modules/@babel/core/Package.Json", False, "package.json"),
        ],
    )
    def test_a_link_below_node_modules_in_another_case_is_read(
        self, tmp_path, path, is_directory, manifest
    ):
        self._write(tmp_path, manifest)

        link = LinkLeavingTree(path, is_directory)

        assert dependency_check_reads_link(link, tmp_path)

    def test_a_package_json_link_with_no_lock_file_beside_it_is_not_read(
        self, tmp_path
    ):
        self._write(tmp_path, "web/other.json", "lock/package-lock.json")

        link = LinkLeavingTree("web/package.json", False)

        assert not dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("web/package.json", True),
            ("web/data.json", False),
            ("web/yarn.lock", False),
        ],
    )
    def test_nothing_else_beside_a_lock_file_is_read(
        self, tmp_path, path, is_directory
    ):
        self._write(tmp_path, "web/package-lock.json")

        link = LinkLeavingTree(path, is_directory)

        assert not dependency_check_reads_link(link, tmp_path)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_lock_file_that_is_itself_a_link_does_not_count(self, tmp_path):
        """Ant's walk drops it, so no analyzer runs on it.

        It leads to a file that exists: a link to nothing is no file by itself, and the
        test would pass with the check that a lock file is no link deleted.
        """
        (tmp_path / "web").mkdir()
        (tmp_path / "elsewhere").write_text("{}\n", encoding="utf-8")
        (tmp_path / "web" / "package-lock.json").symlink_to(tmp_path / "elsewhere")

        link = LinkLeavingTree("web/package.json", False)

        assert not dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("node_modules", True),
            ("node_modules/left-pad", True),
            ("node_modules/@babel", True),
            ("node_modules/@babel/core", True),
            ("node_modules/left-pad/package.json", False),
            ("node_modules/@babel/core/package.json", False),
            ("node_modules/left-pad/node_modules/ms", True),
            ("web/node_modules/left-pad", True),
            ("web/node_modules/@babel/core/package.json", False),
        ],
    )
    def test_a_link_at_a_path_the_package_analyzer_builds_is_read(
        self, tmp_path, path, is_directory
    ):
        self._write(tmp_path, "package.json", "web/package-lock.json")

        link = LinkLeavingTree(path, is_directory)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("node_modules/left-pad/lib", True),
            ("node_modules/left-pad/lib/index.js", False),
            ("node_modules/@babel/core/lib", True),
            ("node_modules/left-pad", False),
            ("node_modules/package.json", False),
            ("node_modules/.bin/tool", False),
            ("node_modules/left-pad/package.json", True),
            ("docs/node_modules_old", True),
            ("src/left-pad", True),
        ],
    )
    def test_any_other_link_is_not_read(self, tmp_path, path, is_directory):
        self._write(tmp_path, "package.json")

        link = LinkLeavingTree(path, is_directory)

        assert not dependency_check_reads_link(link, tmp_path)

    def test_a_node_modules_link_with_no_manifest_above_it_is_not_read(self, tmp_path):
        link = LinkLeavingTree("web/node_modules/left-pad", True)

        assert not dependency_check_reads_link(link, tmp_path)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinks:
    """A link leaving the tree stops the scan only where dependency-check reads it."""

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree: a manifest, a directory and a text file."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "package.json").write_text('{"name": "x"}\n', encoding="utf-8")
        (outside / "notes.txt").write_text("outside\n", encoding="utf-8")
        return outside

    @staticmethod
    def _link(root: Path, rel: str, leads_to: Path) -> None:
        link = root / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(leads_to, target_is_directory=leads_to.is_dir())

    @staticmethod
    def _write(root: Path, *names: str) -> None:
        for name in names:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text("{}\n", encoding="utf-8")

    @pytest.mark.parametrize(
        "lock",
        ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"],
    )
    def test_a_package_json_link_beside_a_lock_file_is_refused_before_the_tool_starts(
        self, tree, tmp_path, outside, on_path, monkeypatch, lock
    ):
        self._write(tree, f"web/{lock}")
        self._link(tree, "web/package.json", outside / "package.json")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'web/package.json': link leaves the scanned tree" in text, text
        assert "dependency-check does not follow a link while it walks" in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "rel, leads_to, manifest",
        [
            ("node_modules", "dir", "package.json"),
            ("web/node_modules/left-pad", "dir", "web/package-lock.json"),
            ("web/node_modules/@babel/core", "dir", "web/npm-shrinkwrap.json"),
            (
                "web/node_modules/left-pad/package.json",
                "package.json",
                "web/package.json",
            ),
            ("Node_Modules", "dir", "package.json"),
            ("web/NODE_MODULES/left-pad", "dir", "web/PACKAGE-LOCK.JSON"),
            (
                "web/node_modules/left-pad/PACKAGE.JSON",
                "package.json",
                "web/Package.json",
            ),
        ],
        ids=[
            "the node_modules directory",
            "a package directory",
            "a scoped package directory",
            "a package's manifest",
            "Node_Modules in another case",
            "a package directory below NODE_MODULES, beside an upper-case lock file",
            "a package's manifest in upper case",
        ],
    )
    def test_a_link_at_a_path_the_package_analyzer_builds_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to, manifest
    ):
        self._write(tree, manifest)
        self._link(tree, rel, outside / leads_to)
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert f"'{rel}': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []

    @pytest.mark.parametrize(
        "rel, leads_to, files",
        [
            ("web/package.json", "package.json", ()),
            ("web/data.json", "package.json", ("web/package-lock.json",)),
            ("web/node_modules/left-pad/lib", "dir", ("web/package-lock.json",)),
            ("node_modules/left-pad", "dir", ()),
            ("build/out", "dir", ()),
            ("lib/link.jar", "notes.txt", ()),
            (".venv/bin/python", "notes.txt", ()),
            ("web/package-lock.json", "package.json", ()),
        ],
        ids=[
            "package.json with no lock file beside it",
            "another name beside a lock file",
            "a directory inside a package",
            "node_modules with no manifest above it",
            "a directory",
            "a jar the walk would drop",
            "virtual environment interpreter",
            "a lock file that is itself a link",
        ],
    )
    def test_any_other_link_is_run_on_and_never_named(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to, files
    ):
        self._write(tree, *files)
        self._link(tree, rel, outside / leads_to)
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    def test_a_link_that_stays_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        self._write(tree, "web/package-lock.json")
        (tree / "web" / "package.json").symlink_to(tree / "requirements.txt")
        (tree / "node_modules").symlink_to(tree / "lib", target_is_directory=True)
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_link_in_ashs_output_directory_is_not_looked_at(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """The tool is told to leave that directory out, so its walk never reaches it."""
        output = tree / ".ash" / "ash_output"
        self._write(output, "web/package-lock.json")
        self._link(output, "web/package.json", outside / "package.json")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [
            ".ash/ash_output/web/package.json"
        ]
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_the_first_link_the_analyzers_read_is_the_one_named(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._write(tree, "a/package-lock.json", "b/package-lock.json")
        self._link(tree, "a/data.json", outside / "package.json")
        self._link(tree, "b/package.json", outside / "package.json")
        self._link(tree, "a/package.json", outside / "package.json")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'a/package.json'" in text
        assert "a/data.json" not in text
        assert "b/package.json" not in text

    def test_the_converted_target_is_refused_the_same_way(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        self._write(converted, "pkg/package-lock.json")
        self._link(converted, "pkg/package.json", outside / "package.json")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)

        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch, target=converted, target_type="converted")

        assert "'pkg/package.json': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLockKeys:
    """A lock file whose keys name a path outside the tree stops the scan.

    The npm package analyzer joins each key of a lock file's ``packages`` object to the
    directory holding the lock and reads the ``package.json`` there, so a key can
    leave the tree with a ``..`` segment or through a link, whatever it is named.
    """

    @staticmethod
    def _lock(root: Path, rel: str, *keys: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {"lockfileVersion": 3, "packages": {key: {} for key in keys}}
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    @staticmethod
    def _write_lock(root: Path, rel: str, document: Any) -> Path:
        """``document`` as the JSON of ``rel`` below ``root``, keys of any shape."""
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    @staticmethod
    def _hard_link(original: Path, link: Path) -> None:
        """``link`` as a second name for ``original``, or skip on a volume with none."""
        try:
            os.link(original, link)
        except OSError as error:
            pytest.skip(f"this volume makes no hard link: {error}")
        assert original.stat().st_nlink == 2

    @pytest.fixture
    def elsewhere(self, tmp_path) -> Path:
        """A directory beside the tree: a manifest, a directory and an app with a lib."""
        elsewhere = tmp_path / "elsewhere"
        (elsewhere / "dir").mkdir(parents=True)
        (elsewhere / "app" / "lib").mkdir(parents=True)
        (elsewhere / "package.json").write_text('{"name": "x"}\n', encoding="utf-8")
        return elsewhere

    @pytest.mark.parametrize("name", ["package-lock.json", "npm-shrinkwrap.json"])
    def test_a_key_that_leaves_the_tree_is_refused_before_the_tool_starts(
        self, tree, tmp_path, on_path, monkeypatch, name
    ):
        self._lock(tree, f"web/{name}", "", "node_modules/left-pad", "../../outside")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'web/{name}': its \"packages\" object names '../../outside'" in text
        assert "leaves the scanned tree" in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    @pytest.mark.parametrize("name", ["PACKAGE-LOCK.JSON", "Npm-Shrinkwrap.json"])
    def test_a_lock_file_in_another_case_has_its_keys_checked(
        self, tree, tmp_path, on_path, monkeypatch, name
    ):
        """A case-insensitive volume opens it as the lock file the analyzer reads."""
        self._lock(tree, f"web/{name}", "", "../../outside")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'web/{name}': its \"packages\" object names '../../outside'" in text
        assert fake.calls == []

    def test_a_lock_below_a_directory_named_like_node_modules_is_read(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The analyzers refuse a canonical path that holds ``/node_modules/``, compared
        as written, so a lock below ``Node_Modules`` is read, and its keys are checked."""
        self._lock(tree, "Node_Modules/pkg/package-lock.json", "../../../../outside")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "'Node_Modules/pkg/package-lock.json'" in str(refused.value)
        assert fake.calls == []

    def test_a_key_that_stays_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """``../lib`` and ``..`` from ``web`` are the tree's own ``lib`` and the tree."""
        self._lock(tree, "web/package-lock.json", "../lib", "..", "./x/../y")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_key_that_reaches_a_link_out_through_a_real_directory_is_refused(
        self, tree, tmp_path, elsewhere, on_path, monkeypatch
    ):
        """No ``..`` in the key, and the link is no path the analyzer builds for a
        package: ``node_modules/a`` is a real directory and ``b`` leads out of the tree."""
        self._lock(tree, "web/package-lock.json", "", "node_modules/a/b")
        (tree / "web" / "node_modules" / "a").mkdir(parents=True)
        (tree / "web" / "node_modules" / "a" / "b").symlink_to(
            elsewhere / "dir", target_is_directory=True
        )
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert (
            "'web/package-lock.json': its \"packages\" object names 'node_modules/a/b'"
            in text
        )
        assert "leaves the scanned tree" in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "key",
        ["packages/app", "packages/app/lib"],
        ids=["the workspace", "a path below the workspace"],
    )
    def test_a_workspace_key_under_a_link_out_is_refused(
        self, tree, tmp_path, elsewhere, on_path, monkeypatch, key
    ):
        """A workspace is a directory the lock names by its path. ``packages/app`` leads
        out of the tree, so the key does too, with no ``..`` in it."""
        self._lock(tree, "package-lock.json", "", key)
        (tree / "packages").mkdir()
        (tree / "packages" / "app").symlink_to(
            elsewhere / "app", target_is_directory=True
        )
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'package-lock.json': its \"packages\" object names {key!r}" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "lock, key, directory",
        [
            ("web/package-lock.json", "node_modules/../../shared", "shared"),
            ("package-lock.json", "packages/app", "packages/app"),
        ],
        ids=["a key with .. to a directory inside", "a workspace directory"],
    )
    def test_a_key_whose_package_json_leads_out_is_refused(
        self, tree, tmp_path, elsewhere, on_path, monkeypatch, lock, key, directory
    ):
        """The analyzer reads ``<key directory>/package.json``. The directory is inside
        the tree and the manifest in it is a link out."""
        self._lock(tree, lock, "", key)
        (tree / "web" / "node_modules").mkdir()
        (tree / directory).mkdir(parents=True)
        (tree / directory / "package.json").symlink_to(elsewhere / "package.json")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"names {key!r}, whose package.json leaves the scanned tree" in text
        assert fake.calls == []

    def test_a_key_under_ashs_output_directory_is_checked(
        self, tree, tmp_path, elsewhere, on_path, monkeypatch
    ):
        """The tool is told to leave that directory out of its walk. A path a lock names
        is opened and not walked to, so the exclusion does not reach it."""
        output = tree / ".ash" / "ash_output"
        (output / "node_modules").mkdir(parents=True)
        (output / "node_modules" / "x").symlink_to(
            elsewhere / "dir", target_is_directory=True
        )
        self._lock(tree, "package-lock.json", "", ".ash/ash_output/node_modules/x")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        assert "names '.ash/ash_output/node_modules/x'" in str(refused.value)
        assert fake.calls == []

    def test_a_lock_whose_keys_all_resolve_inside_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Ordinary keys, a workspace that is a link to a directory inside the tree and
        a manifest that is a link to a file inside it are tree content."""
        self._lock(
            tree,
            "package-lock.json",
            "",
            "node_modules/left-pad",
            "node_modules/@babel/core",
            "packages/app",
            "packages/app/lib",
            "packages/linked",
        )
        (tree / "node_modules" / "left-pad").mkdir(parents=True)
        (tree / "packages" / "app" / "lib").mkdir(parents=True)
        (tree / "packages" / "app" / "package.json").symlink_to(
            tree / "requirements.txt"
        )
        (tree / "packages" / "linked").symlink_to(
            tree / "lib", target_is_directory=True
        )
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_key_ash_cannot_resolve_is_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """A path holding a NUL names no file. ASH cannot say where the tool would go
        with it, so the lock is refused and the key is named."""
        self._lock(tree, "web/package-lock.json", "", "a\x00b")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert (
            "'web/package-lock.json': its \"packages\" object names 'a\\x00b'" in text
        )
        assert "which ASH cannot resolve" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "content",
        [
            b"{",
            b"",
            b"[" * 100000,
            b'{"packages": {"": }}',
            b'{"packages": {"../../outside": {}, "x": {"d": "\xff"}}}',
        ],
        ids=[
            "not JSON",
            "empty",
            "nested past the parser's depth",
            "a value missing",
            "a byte that is not UTF-8 inside a string",
        ],
    )
    def test_a_lock_ash_cannot_parse_is_refused_naming_it(
        self, tree, tmp_path, on_path, monkeypatch, content
    ):
        """ASH's parser and the tool's are not the same program, so a lock ASH cannot
        parse is not known to hold no keys."""
        (tree / "web" / "package-lock.json").write_bytes(content)
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'web/package-lock.json': ASH cannot parse it" in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "error, why",
        [
            (PermissionError(13, "Permission denied"), "Permission denied"),
            (
                TreeInputRefused("web/package-lock.json", "it is not a regular file"),
                "it is not a regular file",
            ),
        ],
        ids=["the operating system refuses the read", "the tree-read rule refuses it"],
    )
    def test_a_lock_ash_cannot_read_is_refused_naming_it(
        self, tree, tmp_path, on_path, monkeypatch, error, why
    ):
        """Its keys cannot be listed, so none can be taken as absent."""
        self._lock(tree, "web/package-lock.json", "", "node_modules/left-pad")

        def refuse(path, root, **_):
            raise error

        monkeypatch.setattr(ds, "open_in_scanned_tree", refuse)
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'web/package-lock.json': ASH cannot read it ({why})" in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "key",
        ["../../outside", "node_modules/a/b"],
        ids=["a key with ..", "a key through a link"],
    )
    def test_a_hard_linked_lock_has_its_keys_checked(
        self, tree, tmp_path, elsewhere, on_path, monkeypatch, key
    ):
        """A hard link is the lock's own bytes under a second name, which the tool reads
        under this one. ASH reads it too and takes its keys."""
        original = self._lock(tmp_path, "original-lock.json", "", key)
        self._hard_link(original, tree / "web" / "package-lock.json")
        (tree / "web" / "node_modules" / "a").mkdir(parents=True)
        (tree / "web" / "node_modules" / "a" / "b").symlink_to(
            elsewhere / "dir", target_is_directory=True
        )
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'web/package-lock.json': its \"packages\" object names {key!r}" in text
        assert fake.calls == []

    def test_a_hard_linked_lock_whose_keys_stay_inside_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        original = self._lock(
            tmp_path, "original-lock.json", "", "node_modules/left-pad"
        )
        self._hard_link(original, tree / "web" / "package-lock.json")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    @pytest.mark.parametrize(
        "document, name, under, link",
        [
            (
                {"lockfileVersion": 1, "dependencies": {"a/b": {"version": "1.0.0"}}},
                "a/b",
                "node_modules/a/b",
                "web/node_modules/a/b",
            ),
            (
                {"lockfileVersion": 1, "dependencies": {"../../../outside": {}}},
                "../../../outside",
                "node_modules/../../../outside",
                None,
            ),
            (
                {
                    "lockfileVersion": 1,
                    "dependencies": {"a": {"dependencies": {"b/c": {}}}},
                },
                "b/c",
                "node_modules/a/node_modules/b/c",
                "web/node_modules/a/node_modules/b/c",
            ),
        ],
        ids=[
            "a name with a slash, through a link",
            "a name with .., out of the tree",
            "a name nested under a package, through a link",
        ],
    )
    def test_the_names_in_an_old_locks_dependencies_are_checked(
        self,
        tree,
        tmp_path,
        elsewhere,
        on_path,
        monkeypatch,
        document,
        name,
        under,
        link,
    ):
        """For a lock with ``lockfileVersion`` below 2 the analyzer joins each name in
        ``dependencies`` to ``node_modules`` below the directory holding the lock."""
        self._write_lock(tree, "web/package-lock.json", document)
        (tree / "web" / "node_modules" / "a" / "node_modules" / "b").mkdir(parents=True)
        if link is not None:
            (tree / link).symlink_to(elsewhere / "dir", target_is_directory=True)
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert (
            f"'web/package-lock.json': its \"dependencies\" object names {name!r}, "
            f"which leaves the scanned tree as {under!r}"
        ) in text
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    def test_a_lock_whose_dependencies_stay_inside_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """A lock written by npm 7 or later lists its packages twice for the older
        npm, and each name is a directory under ``node_modules``."""
        self._write_lock(
            tree,
            "web/package-lock.json",
            {
                "lockfileVersion": 2,
                "packages": {"": {}, "node_modules/left-pad": {}},
                "dependencies": {
                    "left-pad": {"version": "1.0.0"},
                    "@babel/core": {"dependencies": {"ms": {"version": "2.0.0"}}},
                },
            },
        )
        (tree / "web" / "node_modules" / "left-pad").mkdir(parents=True)
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_key_is_judged_by_where_the_operating_system_takes_it(
        self, tree, tmp_path, outside_link, on_path, monkeypatch
    ):
        """``shortcut/../x`` is ``web/x`` as written, and beside ``dir`` as read."""
        self._lock(tree, "web/package-lock.json", "shortcut/../x")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "names 'shortcut/../x'" in str(refused.value)
        assert fake.calls == []

    @pytest.fixture
    def outside_link(self, tree, tmp_path) -> Path:
        """``web/shortcut``: a link to a directory outside the tree, named for no package."""
        target = tmp_path / "outside" / "dir"
        target.mkdir(parents=True)
        (tree / "web" / "shortcut").symlink_to(target, target_is_directory=True)
        return target

    @pytest.mark.parametrize(
        "rel",
        [
            "node_modules/pkg/package-lock.json",
            "web/bower_components/pkg/package-lock.json",
        ],
    )
    def test_a_lock_the_npm_analyzers_refuse_is_not_read(
        self, tree, tmp_path, on_path, monkeypatch, rel
    ):
        self._lock(tree, rel, "../../../../outside")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_lock_in_ashs_output_directory_is_not_read(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The tool's walk never lists it, so no analyzer is given that lock. A key
        another lock names under that directory is checked (see the key tests above)."""
        output = tree / ".ash" / "ash_output"
        self._lock(output, "package-lock.json", "../../../../outside")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_lock_file_that_is_a_link_is_not_read(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Ant's walk drops it, so no analyzer joins its keys to anything."""
        elsewhere = tmp_path / "elsewhere.json"
        elsewhere.write_text(
            json.dumps({"packages": {"../../../outside": {}}}), encoding="utf-8"
        )
        (tree / "web" / "package-lock.json").symlink_to(elsewhere)
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    @pytest.mark.parametrize(
        "text",
        ["[]", '{"packages": []}', '{"packages": "../../outside"}'],
        ids=["not an object", "packages is a list", "packages is a string"],
    )
    def test_a_lock_with_no_packages_object_is_left_to_the_tool(
        self, tree, tmp_path, on_path, monkeypatch, text
    ):
        """It parses and holds no name for an analyzer to join to a path."""
        (tree / "web" / "package-lock.json").write_text(text, encoding="utf-8")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_lock_too_large_to_read_is_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Its keys cannot be checked, and a tree cannot dodge the check by size."""
        monkeypatch.setattr(ds, "_LOCK_READ_LIMIT", 16)
        self._lock(tree, "web/package-lock.json", "a", "b", "c")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "'web/package-lock.json' is larger than" in str(refused.value)
        assert fake.calls == []

    def test_the_converted_target_is_checked_the_same_way(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        self._lock(converted, "pkg/package-lock.json", "../../outside")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)

        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch, target=converted, target_type="converted")

        assert "'pkg/package-lock.json'" in str(refused.value)
        assert fake.calls == []


def _as_a_junction(monkeypatch, junction: Path, leads_to: Path) -> None:
    """Make the real directory ``junction`` read as a Windows junction to ``leads_to``.

    ``os.path.isjunction`` answers True for it, which is what ``get_scan_set`` asks of
    a directory entry, and ``os.path.realpath`` resolves it to ``leads_to``, as
    Windows does for a junction. Both are read off ``os.path`` when called, so the
    stand-in is seen on every host.
    """
    where = os.path.abspath(junction)
    destination = os.path.realpath(leads_to)
    real_realpath = os.path.realpath

    def isjunction(path) -> bool:
        return os.path.abspath(os.fspath(path)) == where

    def realpath(path, *args, **kwargs):
        text = os.fspath(path)
        if isinstance(text, str):
            absolute = os.path.abspath(text)
            if absolute == where or absolute.startswith(where + os.sep):
                return real_realpath(
                    destination + absolute[len(where) :], *args, **kwargs
                )
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "isjunction", isjunction, raising=False)
    monkeypatch.setattr(os.path, "realpath", realpath)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinksReachedThroughLinksInTheTree:
    """A package a link leads to is read by every path the analyzers build to it.

    The npm package analyzer reads ``node_modules/<name>`` below a directory that
    holds a lock file, and ``node_modules`` may itself be a link to a directory inside
    the tree, which holds a link leaving it under the name of a package.
    """

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        return outside

    @staticmethod
    def _links(tree: Path, outside: Path, *, node_modules: bool) -> None:
        """``vendor_nm/left-pad`` leaves the tree; ``web/node_modules`` (when
        ``node_modules``) leads to ``vendor_nm``."""
        (tree / "web" / "package-lock.json").write_text("{}\n", encoding="utf-8")
        (tree / "vendor_nm").mkdir()
        (tree / "vendor_nm" / "left-pad").symlink_to(
            outside / "dir", target_is_directory=True
        )
        if node_modules:
            (tree / "web" / "node_modules").symlink_to(
                tree / "vendor_nm", target_is_directory=True
            )

    def test_a_package_in_a_directory_node_modules_links_to_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._links(tree, outside, node_modules=True)
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'vendor_nm/left-pad': link leaves the scanned tree" in text, text
        assert (
            "reached as 'web/node_modules/left-pad' through links inside the tree"
            in text
        )
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    def test_the_same_link_with_no_link_to_its_directory_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._links(tree, outside, node_modules=False)
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [
            "vendor_nm/left-pad"
        ]
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    @staticmethod
    def _links_into_the_output_directory(tree: Path, outside: Path, name: str) -> Path:
        """``.ash/ash_output/nm/left-pad`` leaves the tree; ``web/<name>`` leads to
        ``.ash/ash_output/nm``, and ``web/package.json`` is a regular file. Returns
        ASH's output directory."""
        output = tree / ".ash" / "ash_output"
        (tree / "web" / "package.json").write_text("{}\n", encoding="utf-8")
        (output / "nm").mkdir(parents=True)
        (output / "nm" / "left-pad").symlink_to(
            outside / "dir", target_is_directory=True
        )
        (tree / "web" / name).symlink_to(output / "nm", target_is_directory=True)
        return output

    def test_a_link_in_ashs_output_directory_is_refused_when_a_link_leads_into_it(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """The tool's walk skips the output directory, but ``web/node_modules`` leads
        into it, and the npm analyzer opens ``web/node_modules/left-pad`` for the
        manifest in ``web``: the operating system follows the link on the way."""
        output = self._links_into_the_output_directory(tree, outside, "node_modules")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        text = str(refused.value)
        named = "'.ash/ash_output/nm/left-pad': link leaves the scanned tree"
        assert named in text, text
        assert (
            "reached as 'web/node_modules/left-pad' through links inside the tree"
            in text
        )
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    def test_the_same_link_reached_by_a_link_of_another_name_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """``web/modules`` is no path the npm analyzer builds, so no analyzer opens
        the link."""
        output = self._links_into_the_output_directory(tree, outside, "modules")
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path, output_dir=output), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [
            ".ash/ash_output/nm/left-pad"
        ]
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1

    def test_a_junction_inside_the_tree_gives_a_package_the_path_the_analyzer_reads(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """On Windows ``web/node_modules`` can be a junction, a link to a directory that
        ``os.path.islink`` does not call one. The walk reads it as a link to a
        directory, so the search through links inside the tree does too: the link
        ``vendor_nm/left-pad`` is read as ``web/node_modules/left-pad``."""
        self._links(tree, outside, node_modules=False)
        (tree / "web" / "node_modules").mkdir()
        _as_a_junction(monkeypatch, tree / "web" / "node_modules", tree / "vendor_nm")
        fake = FakeDependencyCheck(tree)

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'vendor_nm/left-pad': link leaves the scanned tree" in text, text
        assert (
            "reached as 'web/node_modules/left-pad' through links inside the tree"
            in text
        )
        assert "--exclude-scanners dependency-check" in text
        assert fake.calls == []

    def test_the_same_directory_that_is_no_junction_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """The control: ``web/node_modules`` is a plain directory, so it leads nowhere."""
        self._links(tree, outside, node_modules=False)
        (tree / "web" / "node_modules").mkdir()
        fake = FakeDependencyCheck(tree)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [
            "vendor_nm/left-pad"
        ]
        assert _findings(report) == EXPECTED
        assert len(fake.calls) == 1


class TestNvdApiKey:
    def test_without_a_key_no_properties_file_is_passed(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert not [a for a in fake.argv if a.startswith("--propertyfile=")]

    def test_the_key_goes_in_a_private_file_and_never_on_the_argv(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv(ds.NVD_API_KEY_ENV, FAKE_KEY)
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert FAKE_KEY not in " ".join(fake.argv)
        assert fake.calls[0]["properties"] == f"nvd.api.key={FAKE_KEY}\n"
        if os.name == "posix":
            assert fake.calls[0]["properties_mode"] == 0o600

    def test_the_key_file_is_outside_the_scanned_tree(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """In ASH's default layout the output directory, which holds the scanner's
        results directory, is inside the scanned tree. The key file belongs in
        neither. The temporary directory is the test's own, outside the tree, so
        where the file goes does not depend on the host's."""
        private = tmp_path / "private-tmp"
        private.mkdir(mode=0o700)
        monkeypatch.setattr(tempfile, "tempdir", str(private))
        monkeypatch.setenv(ds.NVD_API_KEY_ENV, FAKE_KEY)
        scanner = _scanner(tree, tmp_path, output_dir=tree / ".ash" / "ash_output")
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        results = Path(scanner.results_dir).resolve()
        assert results.is_relative_to(tree.resolve()), "the results are in the tree"
        argument = next(a for a in fake.argv if a.startswith("--propertyfile="))
        path = Path(argument.split("=", 1)[1]).resolve()
        assert not path.is_relative_to(results), path
        assert not path.is_relative_to(tree.resolve()), path

    def test_a_newline_in_the_key_cannot_add_a_property(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv(ds.NVD_API_KEY_ENV, "abc\nanalyzer.retirejs.enabled=false")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert fake.calls[0]["properties"].count("\n") == 1


class TestWhatDependencyCheckSends:
    """Dependency-Check v13.0.0 makes a telemetry call unless one of two variables is ``true``.

    The call goes to a Scarf gateway unless ``SCARF_NO_ANALYTICS`` or ``DO_NOT_TRACK``
    is ``true`` (Dependency-Check v13.0.0, TelemetryCollector.java:37, :54-61, called
    at App.java:197). ASH sets both. These tests read the environment ASH hands the
    child, as FakeDependencyCheck records it; none runs the tool or reads its traffic.
    The sends that stay on are named in the module text, the register row and the
    off-host table, and the tests at the end hold each of them to that.
    """

    #: What the operator's environment holds: both variables at a value that leaves the
    #: call on, a name the scanner passes on, and a name that is nothing to do with it.
    PARENT = {
        "SCARF_NO_ANALYTICS": "false",
        "DO_NOT_TRACK": "0",
        "JAVA_HOME": "/opt/java",
        "UNRELATED_TEST_SETTING": "kept",
    }

    def test_the_environment_sets_both_whatever_the_parent_held(self):
        env = ds.dependency_check_environment(self.PARENT)
        assert env["SCARF_NO_ANALYTICS"] == "true"
        assert env["DO_NOT_TRACK"] == "true"

    @pytest.mark.parametrize("value", ["false", "0", "1", "no", "", "TRUE"])
    def test_a_value_that_does_not_opt_out_is_replaced(self, value):
        env = ds.dependency_check_environment(
            dict.fromkeys(ds.TELEMETRY_ENV_NAMES, value)
        )
        assert env == dict.fromkeys(ds.TELEMETRY_ENV_NAMES, "true")

    def test_a_parent_holding_neither_gets_both_too(self):
        assert ds.dependency_check_environment({}) == {
            "SCARF_NO_ANALYTICS": "true",
            "DO_NOT_TRACK": "true",
        }

    def test_the_rest_of_the_environment_is_kept_and_the_parent_is_left_as_it_was(
        self,
    ):
        parent = dict(self.PARENT)
        env = ds.dependency_check_environment(parent)
        assert env["JAVA_HOME"] == "/opt/java"
        assert env["UNRELATED_TEST_SETTING"] == "kept"
        assert parent == self.PARENT, "the mapping it was given is left as it was"

    @pytest.mark.parametrize("name", ["scarf_no_analytics", "Do_Not_Track"])
    def test_names_are_compared_in_upper_case(self, name):
        """Windows folds the case of a variable's name, so a spelling is the same one."""
        env = ds.dependency_check_environment(
            {name: "false", "UNRELATED_TEST_SETTING": "kept"}
        )
        assert name not in env
        assert env["UNRELATED_TEST_SETTING"] == "kept"
        assert env["SCARF_NO_ANALYTICS"] == env["DO_NOT_TRACK"] == "true"

    def test_the_scan_starts_the_tool_with_that_environment(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        for name, value in self.PARENT.items():
            monkeypatch.setenv(name, value)
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        env = fake.calls[0]["env"]
        assert env is not None, "an environment of its own, not the parent's"
        assert env["SCARF_NO_ANALYTICS"] == "true"
        assert env["DO_NOT_TRACK"] == "true"
        assert env["JAVA_HOME"] == "/opt/java"
        assert env["UNRELATED_TEST_SETTING"] == "kept"

    def test_the_converted_run_gets_it_too(self, tree, tmp_path, on_path, monkeypatch):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        monkeypatch.setenv("SCARF_NO_ANALYTICS", "false")
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        assert fake.calls[0]["env"]["SCARF_NO_ANALYTICS"] == "true"

    def test_the_nvd_key_still_reaches_the_tool_in_that_environment(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The environment is the whole child environment now, so the key is in it
        beside the opt-outs. It is also in the properties file; the argv never holds it."""
        monkeypatch.setenv(ds.NVD_API_KEY_ENV, FAKE_KEY)
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree)
        _run(scanner, fake, monkeypatch)
        assert fake.calls[0]["env"][ds.NVD_API_KEY_ENV] == FAKE_KEY
        assert FAKE_KEY not in " ".join(fake.argv)

    #: Each send that stays on, as a phrase the module text holds: the database update
    #: (not "vulnerability data", which "vulnerability database" also contains), the
    #: Maven Central lookups, and the npm audit request. Dependency-Check v13.0.0,
    #: NodeAuditAnalyzer.java:187-191. The yarn audit and pnpm audit runs
    #: (YarnAuditAnalyzer.java:260-271, PnpmAuditAnalyzer.java:215-216) are off, with
    #: the other four analyzers that start a program. What the RetireJS analyzer
    #: fetches was not read, so no text names it as a send.
    STAYS_ON = (
        "updates its database before any analyzer runs",
        "Maven Central",
        "https://registry.npmjs.org/-/npm/v1/security/audits",
    )

    #: The six analyzers that start a program of their own, by the flag that turns each
    #: off (the module text, Invocation).
    PROGRAM_STARTING_FLAGS = (
        "--disableYarnAudit",
        "--disablePnpmAudit",
        "--disableBundleAudit",
        "--disableMixAudit",
        "--disableGolangMod",
        "--disableAssembly",
    )

    @pytest.mark.parametrize(
        "text",
        [
            "https://dependency-check.gateway.scarf.sh/scan/",
            "SCARF_NO_ANALYTICS",
            "DO_NOT_TRACK",
            "--disableMSBuild",
            ".NET project files",
            *STAYS_ON,
        ],
    )
    def test_the_module_text_names_each_send_and_the_msbuild_search(self, text):
        assert text in " ".join((ds.__doc__ or "").split())

    @pytest.mark.parametrize(
        "text",
        [
            *PROGRAM_STARTING_FLAGS,
            (
                "starts none of ``yarn``, ``pnpm``, ``bundle-audit``, ``mix_audit``, "
                "``go`` and ``dotnet``, the programs those six analyzers run"
            ),
            "--enableExperimental",
        ],
    )
    def test_the_module_text_names_each_analyzer_that_starts_a_program(self, text):
        assert text in " ".join((ds.__doc__ or "").split())

    #: What each of the six analyzers would start and where, as the module text words
    #: it (Dependency-Check v13.0.0, the ``ProcessBuilder`` calls). The first command
    #: of each runs in the tool's working directory, which is the source directory
    #: under ASH, or in the tool's temporary directory; a later one runs in the
    #: directory of the file the analyzer analyzes, except for the assembly analyzer,
    #: which starts all three of its commands in the working directory.
    ANALYZER_COMMANDS = (
        (
            "``YarnAuditAnalyzer``: ``yarn --version`` in the tool's working "
            "directory, then ``yarn audit`` (``yarn npm audit`` from yarn 2) in the "
            "directory of each ``yarn.lock``."
        ),
        (
            "``PnpmAuditAnalyzer``: ``pnpm --help`` in the tool's working directory, "
            "then ``pnpm audit`` in the directory of each pnpm lock file."
        ),
        (
            "``RubyBundleAuditAnalyzer``: ``bundle-audit version`` in the tool's "
            "temporary directory, then ``bundle-audit check`` in the directory of "
            "each ``Gemfile.lock``."
        ),
        (
            "``ElixirMixAuditAnalyzer``: ``mix_audit --version`` in the tool's "
            "temporary directory, then ``mix_audit`` in the directory of each "
            "``mix.lock``."
        ),
        (
            "``GolangModAnalyzer``: ``go mod edit`` in the tool's temporary "
            "directory, then ``go list -json -m -mod=readonly all`` in the directory "
            "of each ``go.mod``."
        ),
        (
            "``AssemblyAnalyzer``: ``dotnet --info`` (only when no dotnet path is "
            "set), then ``dotnet`` on the tool's GrokAssembly helper, once on its own "
            "and then over each ``.dll`` and ``.exe``, all in the tool's working "
            "directory."
        ),
    )

    @pytest.mark.parametrize("sentence", ANALYZER_COMMANDS)
    def test_the_module_text_says_what_each_analyzer_would_start_and_where(
        self, sentence
    ):
        assert sentence in " ".join((ds.__doc__ or "").split())

    def test_the_module_text_says_the_tools_working_directory_is_the_source_directory(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The commands that start in the tool's working directory start in the source
        directory because the scanner sets no directory of its own for the tool."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(scanner, fake, monkeypatch)
        assert fake.calls[0]["cwd"] is None, "the run starts in the source directory"
        assert "_subprocess_cwd" not in vars(DependencyCheckScanner)
        text = " ".join((ds.__doc__ or "").split())
        assert (
            "ASH runs the tool from the source directory, so the tool's working "
            "directory, named below, is the source directory"
        ) in text
        assert "go list -m all" not in text

    #: Each kind of file the opening of the module text says ASH no longer analyzes,
    #: with the flag that turns off the analyzer that read it.
    FILES_NO_LONGER_ANALYZED = (
        ("``yarn.lock``", "--disableYarnAudit"),
        ("pnpm lock files", "--disablePnpmAudit"),
        ("``Gemfile.lock``", "--disableBundleAudit"),
        ("``.dll`` and ``.exe`` files", "--disableAssembly"),
        ("``.csproj`` or ``.vbproj`` files", "--disableMSBuild"),
    )

    @pytest.mark.parametrize("kind, flag", FILES_NO_LONGER_ANALYZED)
    def test_the_module_text_names_each_kind_of_file_a_disabled_analyzer_read(
        self, tree, tmp_path, on_path, monkeypatch, kind, flag
    ):
        """The opening of the module text names the kind of file, and the argument
        list holds the flag that turns off the analyzer that read it."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(scanner, fake, monkeypatch)
        assert fake.argv.count(flag) == 1, (flag, fake.argv)
        text = " ".join((ds.__doc__ or "").split())
        opening = text.partition("It is a Java program")[0]
        assert kind in opening, (kind, opening)

    def test_the_module_text_does_not_list_the_yarn_and_pnpm_audits_among_the_sends_that_stay(
        self,
    ):
        text = " ".join((ds.__doc__ or "").split())
        stays_on = text.partition("The other sends stay on.")[2].partition(
            "Links leaving the tree ----------------------"
        )[0]
        # The control: the slice is the list of sends that stay on, which ends where
        # the next section of the module text starts.
        for send in self.STAYS_ON:
            assert send in stays_on, (send, stays_on)
        assert "yarn" not in stays_on and "pnpm" not in stays_on, stays_on

    #: The tool's sends that ASH turns off, each by what turns it off. The telemetry
    #: call goes by the environment (``SCARF_NO_ANALYTICS`` and ``DO_NOT_TRACK``), and
    #: each of these by a flag of its own.
    SEND_FLAGS_TURNED_OFF = (
        "--disableOssIndex",
        "--disableYarnAudit",
        "--disablePnpmAudit",
    )

    def test_the_module_text_counts_and_lists_the_sends_ash_turns_off_against_the_argv(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The text says how many of the tool's sends ASH turns off and names each: the
        telemetry call, which the environment turns off, and one send for each flag of
        ``SEND_FLAGS_TURNED_OFF``, each of which the argument list holds once."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, clean=True)
        _run(scanner, fake, monkeypatch)
        for flag in self.SEND_FLAGS_TURNED_OFF:
            assert fake.argv.count(flag) == 1, (flag, fake.argv)
        env = fake.calls[0]["env"]
        assert [env[name] for name in ds.TELEMETRY_ENV_NAMES] == ["true", "true"]
        count = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}[
            1 + len(self.SEND_FLAGS_TURNED_OFF)
        ]
        lead_in = f"ASH turns off {count} of the tool's sends:"
        text = " ".join((ds.__doc__ or "").split())
        assert lead_in in text
        # The control: the slice is the list of those sends, up to the next paragraph.
        listed = text.partition(lead_in)[2].partition("The MSBuild search")[0]
        for token in (
            "Telemetry.",
            "OSS Index",
            "The yarn audit request",
            "The pnpm audit request",
            *self.SEND_FLAGS_TURNED_OFF,
        ):
            assert token in listed, (token, listed)

    def test_the_network_row_says_what_is_turned_off_and_what_stays_on(self):
        source = DependencyCheckScanner.operational_facets.network.source
        turned_off, _, stays_on = source.partition("The vulnerability data downloads")
        for token in (
            ds.SCARF_NO_ANALYTICS_ENV,
            ds.DO_NOT_TRACK_ENV,
            "--disableOssIndex",
            "--disableYarnAudit",
            "--disablePnpmAudit",
        ):
            assert token in turned_off, token
        # The control: the slice after the marker is the list of sends that stay on.
        for token in ("Maven Central", "npm audit"):
            assert token in stays_on, token
        assert "yarn" not in stays_on and "pnpm" not in stays_on, stays_on
        assert "RetireJS" not in source, source

    def test_the_network_row_declares_the_sends_that_list_the_package_off_host(self):
        """The row names the lookups that stay on (``PACKAGE_METADATA``: the npm
        audit payload and Maven Central) and the telemetry call ASH turns off
        (``VENDOR_REPORT``). tests/unit/config/
        test_off_host_plugin_modules_from_repo_config.py derives the off-host table
        from these declarations, so a row that stopped naming either would drop the
        package from what that test expects."""
        network = DependencyCheckScanner.operational_facets.network
        assert network.fetch_kind is opsf.FetchKind.CONTENT_FETCH
        assert opsf.Fetched.VULN_DB in network.fetches
        assert opsf.Fetched.PACKAGE_METADATA in network.fetches
        assert opsf.Fetched.VENDOR_REPORT in network.fetches
        # What the telemetry call carries was not read, and the row says so.
        assert "telemetry call" in (network.unconfirmed or "")


class TestReport:
    def test_the_report_is_rated_and_relocated(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree), monkeypatch)
        assert _findings(report) == EXPECTED

    def test_negative_control_a_report_with_no_vulnerabilities_has_no_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree, clean=True), monkeypatch)
        assert _findings(report) == []

    def test_level_and_severity_agree_on_every_result(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree), monkeypatch)
        agreed = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        for result in report.get_all_results():
            level = getattr(result.level, "value", result.level)
            assert agreed[result.properties.issue_severity] == level

    def test_results_are_marked_as_failures_and_tagged(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree), monkeypatch)
        for result in report.get_all_results():
            assert getattr(result.kind, "value", result.kind) == "fail"
            assert {"sca", "vulnerability", "security"} <= set(result.properties.tags)

    def test_a_uri_outside_the_source_directory_keeps_its_absolute_form(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        raw = sarif_for(tree)
        raw["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"] = "file:///opt/elsewhere/lib.jar"
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner,
            FakeDependencyCheck(tree, sarif_text=json.dumps(raw)),
            monkeypatch,
        )
        assert _findings(report)[0][3] == "file:///opt/elsewhere/lib.jar"

    def test_a_result_whose_rule_is_missing_is_rated_medium(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        raw = sarif_for(tree)
        raw["runs"][0]["tool"]["driver"]["rules"] = []
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner,
            FakeDependencyCheck(tree, sarif_text=json.dumps(raw)),
            monkeypatch,
        )
        assert {(f[1], f[2]) for f in _findings(report)} == {("warning", "MEDIUM")}

    def test_the_report_survives_a_round_trip_through_the_sarif_model(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree), monkeypatch)
        again = SarifReport.model_validate_json(
            report.model_dump_json(exclude_none=True, by_alias=True)
        )
        assert _findings(again) == EXPECTED


class TestSeverityRating:
    @pytest.mark.parametrize(
        "score, expected",
        [
            (10.0, ("CRITICAL", "error")),
            (9.0, ("CRITICAL", "error")),
            (8.9, ("HIGH", "error")),
            (7.0, ("HIGH", "error")),
            (6.9, ("MEDIUM", "warning")),
            (4.0, ("MEDIUM", "warning")),
            (3.9, ("LOW", "note")),
            (0.1, ("LOW", "note")),
            (0.0, ("INFO", "note")),
        ],
    )
    def test_cvss_score_bands(self, score, expected):
        assert severity_for_score(score) == expected

    @pytest.mark.parametrize(
        "properties, expected",
        [
            ({"security-severity": "9.8"}, ("CRITICAL", "error")),
            ({"security-severity": 5.0}, ("MEDIUM", "warning")),
            ({"cvssv2_severity": "HIGH"}, ("HIGH", "error")),
            ({"cvssv2_severity": " medium "}, ("MEDIUM", "warning")),
            ({"cvssv2_severity": "LOW"}, ("LOW", "note")),
            # The v3/v4 score wins over the v2 word.
            ({"security-severity": "2.0", "cvssv2_severity": "HIGH"}, ("LOW", "note")),
            ({"security-severity": "not a number"}, ("MEDIUM", "warning")),
            ({"cvssv2_severity": "SEVERE"}, ("MEDIUM", "warning")),
            ({}, ("MEDIUM", "warning")),
            (None, ("MEDIUM", "warning")),
            ("text", ("MEDIUM", "warning")),
        ],
    )
    def test_rule_properties(self, properties, expected):
        assert rate_rule(properties) == expected


class TestExitStatus:
    def test_zero_is_a_success(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeDependencyCheck(tree), monkeypatch)
        assert scanner._exit_code_accepted()

    def test_findings_do_not_change_the_exit_code(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """No --failOnCVSS, so a run with findings exits 0 and counts as finished."""
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeDependencyCheck(tree, exit_code=0), monkeypatch)
        assert len(_findings(report)) == len(RESULT_FILES)
        assert scanner.exit_code == 0

    @pytest.mark.parametrize("code", [1, 2, 4, 11, 12, 13, 14, 15, 126, 137])
    def test_any_other_exit_fails_the_scan_even_with_a_report_on_disk(
        self, tree, tmp_path, on_path, monkeypatch, code
    ):
        """14 is a non-fatal analysis error: the report is partial."""
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeDependencyCheck(tree, exit_code=code), monkeypatch)

    def test_a_timeout_fails_the_scan_and_the_budget_reached_the_tool(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """A timed out run exits 124 and may have left a partial report."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeDependencyCheck(tree, exit_code=124)
        with pytest.raises(ScannerError):
            _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= scanner.config.options.scan_timeout

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeDependencyCheck(tree, write_report=False), monkeypatch)

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakeDependencyCheck(tree)
        _run(scanner, first, monkeypatch)
        out = Path(
            next(a for a in first.argv if a.startswith("--out=")).split("=", 1)[1]
        )
        report = out / ds.REPORT_NAME
        assert report.exists(), "the first run left its report"
        with pytest.raises(ScannerError):
            _run(scanner, FakeDependencyCheck(tree, write_report=False), monkeypatch)
        assert not report.exists()

    def test_the_tools_stderr_is_not_copied_into_the_scans_errors(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner._process_command_response(
            {"returncode": 0, "stdout": "", "stderr": "analyzing PLANTED-FILE-NAME"}
        )
        assert not any("PLANTED-FILE-NAME" in line for line in scanner.errors)

    def test_the_failure_message_names_the_log_and_does_not_quote_it(
        self, tree, tmp_path, on_path
    ):
        """The tool's stderr names the files it analyzed. It is in the log and in the
        scan's error lines when the message is built, and the message gives the
        log's path and none of that text."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 14
        results = tmp_path / "out" / "source" / ds.REPORT_NAME
        log = results.parent / f"{type(scanner).__name__}.stderr.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("analyzing PLANTED-LOG-LINE\n", encoding="utf-8")
        scanner.errors.append("analyzing PLANTED-ERROR-LINE")
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert f"see {log.as_posix()}" in message, message
        assert "exit code 14" in message, message
        assert "not quoted" in message, message
        assert "PLANTED" not in message, message

    def test_a_failure_before_the_tool_started_has_no_exit_code(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        message = scanner._describe_scan_failure(
            ScannerError("boom"), None, tool_started=False
        )
        assert "was not started" in message
        assert "exit code" not in message

    def test_a_failure_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The scan raises after its output directory is made and before the tool is
        started, and no exit code is recorded for it."""
        scanner = _scanner(tree, tmp_path)

        def refuse(*args, **kwargs):
            raise ScannerError("the arguments could not be resolved")

        monkeypatch.setattr(scanner, "_build_arguments", refuse)
        fake = FakeDependencyCheck(tree)
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert str(raised.value).endswith("(dependency-check was not started)")
        assert scanner.exit_code is None

    def test_a_run_ash_could_not_stop_has_no_exit_code(self, tree, tmp_path, on_path):
        """dependency-check may still be running, and the code the timeout recorded is
        not one it returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / ds.REPORT_NAME
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop dependency-check" in message
        assert "exit code 124" not in message
        assert "success_exit_codes" not in message
        assert "stderr.log" in message
        assert "not quoted" in message


class TestMalformedOutput:
    @pytest.mark.parametrize(
        "text",
        [
            "this is not json",
            '{"runs": [',
            "[]",
            '"a string"',
            "{}",
            '{"runs": "nope"}',
            "",
            "   \n",
        ],
    )
    def test_output_that_is_not_a_sarif_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch, text
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(Exception) as caught:
            _run(scanner, FakeDependencyCheck(tree, sarif_text=text), monkeypatch)
        # Never a clean report: a tool that wrote garbage did not scan.
        assert not isinstance(caught.value, AssertionError)

    def test_a_result_that_is_not_an_object_does_not_crash_the_rating(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The rating works on the parsed JSON, before the SARIF model reads the
        report. It steps over a result that is no object and rates every other one as
        it would have. The scan then fails on the model's refusal of that result, not
        on a crash in the rating."""
        raw = sarif_for(tree)
        raw["runs"][0]["results"].insert(0, "junk")
        scanner = _scanner(tree, tmp_path)

        rated = json.loads(json.dumps(raw))["runs"][0]
        scanner._rate_run(rated)
        assert rated["results"][0] == "junk"
        assert [
            (
                result["ruleId"],
                result["level"],
                result["properties"]["issue_severity"],
                result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            )
            for result in rated["results"][1:]
        ] == EXPECTED

        fake = FakeDependencyCheck(tree, sarif_text=json.dumps(raw))
        with pytest.raises(ScannerError) as refused:
            _run(scanner, fake, monkeypatch)
        text = str(refused.value)
        assert "its results file is not SARIF ASH can read" in text, text
        assert "has no attribute" not in text, text
        assert len(fake.calls) == 1


class TestDependencyCheck:
    @pytest.fixture
    def own_home(self, tmp_path, monkeypatch) -> Path:
        """A home of the test's own, so a record stays out of the real one."""
        home = tmp_path / "record-home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        return home

    @staticmethod
    def _record_a_dependency_check(tmp_path: Path) -> Path:
        """Record a program named dependency-check for ``--binary-path``; its marker.

        The program creates the marker if it is ever started. The record is read and
        hashed, never run, so a check that honors it leaves the marker absent.
        """
        tools = tmp_path / "tools"
        tools.mkdir()
        marker = tmp_path / "RECORDED-DEPENDENCY-CHECK-WAS-STARTED"
        source = f"open({str(marker)!r}, 'w').close()\n"
        # The file a start names: the script on POSIX, its .bat launcher on Windows.
        program = write_stand_in(tools, "dependency-check", source).files[-1]
        record_forced_binaries(
            [
                ForcedBinary(
                    scanner_key="dependency-check",
                    path=program,
                    sha256=hashlib.sha256(program.read_bytes()).hexdigest(),
                )
            ]
        )
        return marker

    def test_a_missing_binary_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            ds,
            "find_executable",
            lambda cmd: "/fake/bin/java" if cmd == "java" else None,
        )
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: False)
        assert scanner.validate_plugin_dependencies() is False

    def test_a_missing_java_runtime_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            ds,
            "find_executable",
            lambda cmd: "/fake/bin/dependency-check" if cmd != "java" else None,
        )
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: False)
        assert scanner.validate_plugin_dependencies() is False

    def test_a_present_binary_and_java_satisfy_them(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: False)
        assert scanner.validate_plugin_dependencies() is True

    def test_offline_the_scanner_is_skipped(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: True)
        assert scanner.validate_plugin_dependencies() is False

    def test_offline_a_recorded_binary_does_not_outvote_the_refusal(
        self, tree, tmp_path, own_home, monkeypatch
    ):
        marker = self._record_a_dependency_check(tmp_path)
        # Nothing is on PATH, so only the record can satisfy the check.
        monkeypatch.setattr(ds, "find_executable", lambda cmd: None)

        online = _scanner(tree, tmp_path)
        monkeypatch.setattr(online, "_is_offline_mode", lambda: False)
        # Control: the record alone satisfies the check online, so the record is valid.
        assert online.validate_plugin_dependencies() is True

        offline = _scanner(tree, tmp_path)
        monkeypatch.setattr(offline, "_is_offline_mode", lambda: True)
        assert offline.validate_plugin_dependencies() is False
        assert not marker.exists(), "the recorded binary was started"

    def test_a_missing_nvd_key_warns_and_does_not_block(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: False)
        logged: List[str] = []
        monkeypatch.setattr(
            scanner, "_plugin_log", lambda message, **_: logged.append(str(message))
        )
        assert scanner.validate_plugin_dependencies() is True
        assert any("NVD_API_KEY" in m for m in logged)

    @pytest.mark.parametrize("blank", [" ", "\t "], ids=["space", "tab-and-space"])
    def test_a_blank_nvd_key_draws_the_warning_because_it_passes_no_key(
        self, tree, tmp_path, on_path, monkeypatch, blank
    ):
        """A key of only whitespace is read as no key, so it draws the warning.

        ``_property_file`` strips the key and passes none when nothing is left, and
        the warning has to agree with it. The recorder keeps the level it is given,
        so a warning logged at any other level fails here.
        """
        import logging

        monkeypatch.setenv(ds.NVD_API_KEY_ENV, blank)
        scanner = _scanner(tree, tmp_path)
        monkeypatch.setattr(scanner, "_is_offline_mode", lambda: False)
        logged: List[tuple] = []

        def record(*messages, level=None, **_):
            logged.append((" ".join(str(message) for message in messages), level))

        monkeypatch.setattr(scanner, "_plugin_log", record)
        # Control: no key reaches dependency-check, so the warning is owed.
        assert scanner._property_file() is None
        assert scanner.validate_plugin_dependencies() is True
        warned = [
            text
            for text, level in logged
            if level == logging.WARNING and "NVD_API_KEY" in text
        ]
        assert len(warned) == 1, logged
        assert "blank" in warned[0], warned[0]

    def test_an_unavailable_reason_blocks_it(self, tree, tmp_path, on_path):
        scanner = _scanner(tree, tmp_path)
        scanner.dependency_unavailable_reason = "refused"
        assert scanner.validate_plugin_dependencies() is False


class TestInstall:
    def test_install_commands_cover_every_platform_the_launcher_runs_on(self, tmp_path):
        scanner = _scanner(tmp_path, tmp_path)
        for platform, arch in [
            ("linux", "amd64"),
            ("linux", "arm64"),
            ("darwin", "amd64"),
            ("darwin", "arm64"),
        ]:
            commands = scanner.get_installation_commands(platform, arch)
            assert commands, f"no install command for {platform}/{arch}"
            joined = " ".join(commands[0].args)
            assert DEPENDENCY_CHECK_URL in joined
            assert DEPENDENCY_CHECK_SHA256 in joined

    def test_windows_has_no_install_command_rather_than_an_empty_one(self, tmp_path):
        scanner = _scanner(tmp_path, tmp_path)
        assert "windows" not in scanner.custom_install_commands

    def test_the_pin_is_a_stable_release_with_a_full_digest(self):
        assert re.fullmatch(r"\d+\.\d+\.\d+", DEPENDENCY_CHECK_VERSION)
        assert re.fullmatch(r"[0-9a-f]{64}", DEPENDENCY_CHECK_SHA256)
        assert DEPENDENCY_CHECK_URL.startswith("https://github.com/")
        assert f"v{DEPENDENCY_CHECK_VERSION}/" in DEPENDENCY_CHECK_URL
        assert DEPENDENCY_CHECK_URL.endswith(f"{DEPENDENCY_CHECK_VERSION}-release.zip")

    #: What the install script looks for once it has unpacked the release asset.
    RELEASE_SCRIPT = ("dependency-check/bin/dependency-check.sh", b"#!/bin/sh\n")

    @staticmethod
    def _release(*members: tuple[str, bytes]) -> bytes:
        """A zip holding ``members``, shaped like the release asset."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as release:
            for name, data in members:
                release.writestr(name, data)
        return buffer.getvalue()

    @staticmethod
    def _run_the_install_script(
        monkeypatch, cwd: Path, bin_dir: Path, release: bytes, digest: str
    ) -> None:
        """Run ``_INSTALL_SCRIPT`` as ``python -c`` runs it, with ``release`` served as
        the download, so the script's own checks run and nothing reaches a network."""

        def serve(url, *args, **kwargs):
            assert url == DEPENDENCY_CHECK_URL, url
            return io.BytesIO(release)

        def refuse(*args, **kwargs):
            raise AssertionError("the install script reached the network")

        cwd.mkdir(parents=True)
        monkeypatch.chdir(cwd)
        monkeypatch.setattr(urllib.request, "urlopen", serve)
        monkeypatch.setattr(socket, "getaddrinfo", refuse)
        monkeypatch.setattr(
            sys, "argv", ["-c", DEPENDENCY_CHECK_URL, digest, str(bin_dir)]
        )
        exec(  # nosec B102 -- the product's own install script, download served here
            compile(ds._INSTALL_SCRIPT, "<install script>", "exec"), {}
        )

    def test_the_install_script_refuses_a_download_whose_digest_differs(
        self, tmp_path, monkeypatch
    ):
        """The script hashes what it downloaded and compares that with the digest it
        was given, and it installs nothing before they agree."""
        release = self._release(self.RELEASE_SCRIPT)
        served = hashlib.sha256(release).hexdigest()
        asked_for = hashlib.sha256(b"another release asset").hexdigest()
        bin_dir = tmp_path / "bin"
        with pytest.raises(SystemExit) as refused:
            self._run_the_install_script(
                monkeypatch, tmp_path / "cwd", bin_dir, release, asked_for
            )
        assert refused.value.code == (
            "sha256 mismatch for the Dependency-Check release asset: got " + served
        )
        assert not (bin_dir / ".dependency-check" / "dependency-check").exists()
        assert not (bin_dir / "dependency-check").exists()

    @pytest.mark.parametrize(
        "name",
        [
            "../escape.txt",
            "/escape-absolute.txt",
            "../.dependency-check-sibling/escape.txt",
        ],
        ids=["parent-directory", "absolute-path", "sibling-directory"],
    )
    def test_the_install_script_refuses_a_member_outside_the_install_directory(
        self, tmp_path, monkeypatch, name
    ):
        """The digest is the right one and the first member is the one the script
        needs, so only the second member's path decides. The script refuses before
        it unpacks anything, that first member included."""
        release = self._release(self.RELEASE_SCRIPT, (name, b"outside\n"))
        digest = hashlib.sha256(release).hexdigest()
        bin_dir = tmp_path / "bin"
        with pytest.raises(SystemExit) as refused:
            self._run_the_install_script(
                monkeypatch, tmp_path / "cwd", bin_dir, release, digest
            )
        assert refused.value.code == (
            f"refusing an archive member outside the install directory: {name}"
        )
        assert not (bin_dir / ".dependency-check" / "dependency-check").exists()
        assert not (bin_dir / "dependency-check").exists()

    def test_the_install_script_installs_a_download_that_passes_both_checks(
        self, tmp_path, monkeypatch
    ):
        """The control for the refusals above: the same script, run the same way,
        installs an archive whose digest is right and whose members stay inside."""
        release = self._release(
            self.RELEASE_SCRIPT, ("dependency-check/lib/example.jar", b"PK")
        )
        digest = hashlib.sha256(release).hexdigest()
        bin_dir = tmp_path / "bin"
        self._run_the_install_script(
            monkeypatch, tmp_path / "cwd", bin_dir, release, digest
        )
        installed = (bin_dir / ".dependency-check").resolve() / "dependency-check"
        script = installed / "bin" / "dependency-check.sh"
        assert script.read_bytes() == self.RELEASE_SCRIPT[1]
        assert (installed / "lib" / "example.jar").read_bytes() == b"PK"
        launcher = bin_dir / "dependency-check"
        assert launcher.read_text(encoding="utf-8") == (
            f'#!/bin/sh\nexec "{script}" "$@"\n'
        )


class TestLinkRuleChainHead:
    """Which ``node_modules`` in a path starts the chain an analyzer reads.

    The npm package analyzer opens the ``node_modules`` beside a walked manifest or npm
    lock file, and the packages below it, however deep they nest. A path is therefore
    read from the first ``node_modules`` whose parent directory holds such a file. That
    is not always the first one in the path: the analyzers refuse only a path that holds
    ``/node_modules/`` or ``/bower_components/`` as written, so a manifest below
    ``Node_Modules`` is walked and analyzed, and the ``node_modules`` beside it is
    opened. A manifest inside either directory, as written, is refused, so the
    ``node_modules`` beside it starts no chain.
    """

    @staticmethod
    def _write(root: Path, *names: str) -> None:
        for name in names:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text("{}\n", encoding="utf-8")

    @pytest.mark.parametrize(
        "holder",
        ["package.json", "PACKAGE.JSON", "package-lock.json", "npm-shrinkwrap.json"],
    )
    def test_a_link_in_the_node_modules_of_a_manifest_below_another_case_is_read(
        self, tmp_path, holder
    ):
        """Nothing at the root holds a manifest or lock file, but ``Node_Modules/x``
        does: the walk lists it, and the analyzer opens the ``node_modules`` beside
        it."""
        self._write(tmp_path, f"Node_Modules/x/{holder}")

        link = LinkLeavingTree("Node_Modules/x/node_modules/dep", True)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("Node_Modules/x/node_modules", True),
            ("Node_Modules/x/node_modules/dep", True),
            ("Node_Modules/x/node_modules/@scope", True),
            ("Node_Modules/x/node_modules/@scope/dep", True),
            ("Node_Modules/x/node_modules/dep/package.json", False),
            ("Node_Modules/x/node_modules/dep/PACKAGE.JSON", False),
            ("Node_Modules/x/node_modules/@scope/dep/package.json", False),
        ],
        ids=[
            "the-node_modules-directory",
            "a-package-directory",
            "a-scope-directory",
            "a-scoped-package-directory",
            "a-package-manifest",
            "a-package-manifest-in-upper-case",
            "a-scoped-package-manifest",
        ],
    )
    def test_each_path_built_below_that_node_modules_is_read(
        self, tmp_path, path, is_directory
    ):
        """The paths the analyzer builds below a ``node_modules`` beside a manifest at
        the root, now below the one beside ``Node_Modules/x/package.json``."""
        self._write(tmp_path, "Node_Modules/x/package.json")

        link = LinkLeavingTree(path, is_directory)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, manifest",
        [
            ("NODE_MODULES/x/NODE_MODULES/dep", "NODE_MODULES/x/package.json"),
            ("web/Node_Modules/x/node_modules/dep", "web/Node_Modules/x/package.json"),
            ("Node_Modules/x/Node_Modules/dep", "Node_Modules/x/Package-Lock.json"),
            ("Node_Modules/node_modules", "Node_Modules/package.json"),
            (
                "Node_Modules/x/node_modules/y/node_modules/z",
                "Node_Modules/x/package.json",
            ),
        ],
        ids=[
            "upper-case-chain",
            "below-a-directory",
            "both-in-another-case-beside-a-lock-file",
            "node_modules-beside-a-manifest-inside-node_modules",
            "nested-below-the-manifest-with-none-at-each-level",
        ],
    )
    def test_a_chain_in_another_spelling_or_deeper_is_read(
        self, tmp_path, path, manifest
    ):
        """The chain starts below a ``node_modules`` that the root holds no manifest
        for: in upper case, below a directory, beside a lock file, with the manifest
        inside the ``node_modules`` directory itself, or with deep nesting below it."""
        self._write(tmp_path, manifest)

        link = LinkLeavingTree(path, True)

        assert dependency_check_reads_link(link, tmp_path)

    def test_a_link_in_the_node_modules_beside_a_manifest_at_the_root_is_read(
        self, tmp_path
    ):
        """The control: one spelling, and the manifest beside the first
        ``node_modules``."""
        self._write(tmp_path, "package.json")

        link = LinkLeavingTree("node_modules/dep", True)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path",
        [
            "node_modules/a/node_modules/b",
            "Node_Modules/a/node_modules/b",
            "node_modules/a/Node_Modules/b",
            "node_modules/a/node_modules/@scope/b",
        ],
        ids=[
            "lower-case",
            "first-in-another-case",
            "second-in-another-case",
            "scoped",
        ],
    )
    def test_a_nested_chain_below_one_manifest_is_read_with_none_at_each_level(
        self, tmp_path, path
    ):
        """The lock of the entry names the nested packages, so none of their
        directories has to hold a ``package.json`` on disk."""
        self._write(tmp_path, "package.json")

        link = LinkLeavingTree(path, True)

        assert dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, files",
        [
            ("Node_Modules/x/node_modules/dep", ()),
            (
                "Node_Modules/x/node_modules/dep",
                ("Node_Modules/x/data.json", "other/package.json"),
            ),
            ("web/Node_Modules/x/node_modules/dep", ("package.json", "web/data.json")),
            ("Node_Modules/x", ("Node_Modules/package.json",)),
        ],
        ids=[
            "no-files",
            "files-elsewhere",
            "a-root-manifest-the-path-does-not-go-through",
            "a-manifest-inside-the-first-node_modules",
        ],
    )
    def test_a_chain_that_no_manifest_or_lock_file_holds_is_not_read(
        self, tmp_path, path, files
    ):
        """No ``node_modules`` in the path has a parent directory that holds a manifest
        or lock file: a manifest elsewhere, one at the root that the path does not go
        through, and one inside the first ``node_modules`` itself hold nothing."""
        self._write(tmp_path, *files)

        link = LinkLeavingTree(path, True)

        assert not dependency_check_reads_link(link, tmp_path)

    def test_a_node_modules_above_the_start_of_the_chain_builds_no_path(self, tmp_path):
        """``Node_Modules/@s/package.json`` starts the chain at the second
        ``node_modules``, and a ``package.json`` directly in it is no package's
        manifest. Read from the first one, ``@s/node_modules/package.json`` would be
        the manifest of a scoped package, but nothing at the root holds a manifest to
        start a chain there."""
        self._write(tmp_path, "Node_Modules/@s/package.json")

        link = LinkLeavingTree("Node_Modules/@s/node_modules/package.json", False)

        assert not dependency_check_reads_link(link, tmp_path)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_manifest_that_is_a_link_starts_no_chain(self, tmp_path):
        """Ant's walk drops it, so no analyzer runs on it and none opens a
        ``node_modules`` beside it.

        It leads to a file that exists: a link to nothing is no file by itself, and the
        test would pass with the check that a manifest is no link deleted.
        """
        (tmp_path / "Node_Modules" / "x").mkdir(parents=True)
        (tmp_path / "elsewhere.json").write_text("{}\n", encoding="utf-8")
        (tmp_path / "Node_Modules" / "x" / "package.json").symlink_to(
            tmp_path / "elsewhere.json"
        )

        link = LinkLeavingTree("Node_Modules/x/node_modules/dep", True)

        assert not dependency_check_reads_link(link, tmp_path)

    @pytest.mark.parametrize(
        "path, manifest",
        [
            ("node_modules/a/node_modules/b", "node_modules/a/package.json"),
            ("node_modules/a/node_modules/b", "node_modules/a/package-lock.json"),
            ("node_modules/a/node_modules/b", "node_modules/a/npm-shrinkwrap.json"),
            ("web/node_modules/a/node_modules/b", "web/node_modules/a/package.json"),
        ],
        ids=[
            "manifest",
            "lock-file",
            "shrinkwrap-file",
            "below-a-directory",
        ],
    )
    def test_a_manifest_inside_a_node_modules_as_written_starts_no_chain(
        self, tmp_path, path, manifest
    ):
        """The analyzers refuse a path that holds ``/node_modules/``, so a manifest or
        lock file inside a ``node_modules`` is never analyzed and the ``node_modules``
        beside it is never opened. Nothing else holds a manifest, so no chain starts
        and the link is not read."""
        self._write(tmp_path, manifest)

        link = LinkLeavingTree(path, True)

        assert not dependency_check_reads_link(link, tmp_path)

    def test_a_package_json_link_below_a_manifest_inside_a_node_modules_is_not_read(
        self, tmp_path
    ):
        """The same holds for the ``package.json`` of a package in that chain: the
        manifest at ``node_modules/a`` is refused, so no path below it is built."""
        self._write(tmp_path, "node_modules/a/package.json")

        link = LinkLeavingTree("node_modules/a/node_modules/b/package.json", False)

        assert not dependency_check_reads_link(link, tmp_path)

    def test_a_manifest_inside_bower_components_as_written_starts_no_chain(
        self, tmp_path
    ):
        """The analyzers refuse ``/bower_components/`` as they do ``/node_modules/``,
        so the manifest at ``bower_components/x`` is never analyzed and the
        ``node_modules`` beside it is never opened."""
        self._write(tmp_path, "bower_components/x/package.json")

        link = LinkLeavingTree("bower_components/x/node_modules/y", True)

        assert not dependency_check_reads_link(link, tmp_path)

    def test_a_root_manifest_still_starts_the_chain_beside_a_nested_manifest(
        self, tmp_path
    ):
        """The root holds a manifest and no ``node_modules`` is above it, so the chain
        starts there. The manifest inside ``node_modules/a`` starts none of its own,
        and the path below the ``node_modules`` beside it is still a package path of
        the chain from the root."""
        self._write(tmp_path, "package.json", "node_modules/a/package.json")

        link = LinkLeavingTree("node_modules/a/node_modules/b", True)

        assert dependency_check_reads_link(link, tmp_path)

    def test_a_manifest_inside_bower_components_in_another_case_starts_a_chain(
        self, tmp_path
    ):
        """The analyzers refuse ``/bower_components/`` as written, as they do
        ``/node_modules/``, so a manifest inside ``Bower_Components`` is walked and
        analyzed, and the ``node_modules`` beside it is opened."""
        self._write(tmp_path, "Bower_Components/x/package.json")

        link = LinkLeavingTree("Bower_Components/x/node_modules/y", True)

        assert dependency_check_reads_link(link, tmp_path)
