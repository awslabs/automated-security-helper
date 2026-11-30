# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Behavior of the Polaris community scanner with the subprocess replaced.

The positive report below is a trimmed copy of what ``polaris audit`` v10.2.6 wrote for
``deploy.yaml`` (a Deployment ``web`` in namespace ``demo`` with ``hostNetwork: true``, a
privileged ``nginx:latest`` container and no resource limits), run as
``polaris audit --audit-path ./deploy.yaml --format=json --only-show-failed-tests
--output-file=out.json``. Checks were dropped to keep it short; the field names, nesting
and severities are as Polaris wrote them. The negative report is Polaris's output for a
directory that holds one YAML file that is not Kubernetes.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_polaris_plugins
from automated_security_helper.plugin_modules.ash_polaris_plugins import (
    polaris_scanner as ps,
)
from automated_security_helper.plugin_modules.ash_polaris_plugins.polaris_scanner import (
    PolarisScanner,
    PolarisScannerConfig,
    PolarisScannerConfigOptions,
    polaris_reads_link,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)

pytestmark = pytest.mark.unit


def _check(check_id, message, severity, category, details=None) -> Dict[str, Any]:
    return {
        "ID": check_id,
        "Message": message,
        "Details": details,
        "Success": False,
        "Severity": severity,
        "Category": category,
        "Mutations": None,
    }


POSITIVE: Dict[str, Any] = {
    "PolarisOutputVersion": "1.0",
    "AuditTime": "2026-11-19T15:44:52Z",
    "SourceType": "Path",
    "SourceName": ".",
    "DisplayName": ".",
    "ClusterInfo": {
        "Version": "unknown",
        "Nodes": 0,
        "Pods": 0,
        "Namespaces": 0,
        "Controllers": 1,
    },
    "Results": [
        {
            "Name": "web",
            "Namespace": "demo",
            "Kind": "Deployment",
            "Results": {
                "deploymentMissingReplicas": _check(
                    "deploymentMissingReplicas",
                    "Only one replica is scheduled",
                    "warning",
                    "Reliability",
                ),
            },
            "PodResult": {
                "Name": "",
                "Results": {
                    "hostNetworkSet": _check(
                        "hostNetworkSet",
                        "Host network should not be configured",
                        "danger",
                        "Security",
                    ),
                },
                "ContainerResults": [
                    {
                        "Name": "nginx",
                        "Results": {
                            "cpuLimitsMissing": _check(
                                "cpuLimitsMissing",
                                "CPU limits should be set",
                                "warning",
                                "Efficiency",
                            ),
                            "runAsPrivileged": _check(
                                "runAsPrivileged",
                                "Should not be running as privileged",
                                "danger",
                                "Security",
                            ),
                        },
                    }
                ],
            },
            "CreatedTime": "0001-01-01T00:00:00Z",
        }
    ],
    "Score": 40,
}

NEGATIVE: Dict[str, Any] = {
    "PolarisOutputVersion": "1.0",
    "AuditTime": "2026-11-19T15:45:00Z",
    "SourceType": "Path",
    "SourceName": ".",
    "DisplayName": ".",
    "ClusterInfo": {
        "Version": "unknown",
        "Nodes": 0,
        "Pods": 0,
        "Namespaces": 0,
        "Controllers": 0,
    },
    "Results": [],
    "Score": 100,
}

DEPLOY_YAML = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: demo
spec:
  replicas: 1
"""

#: (ruleId, SARIF level, ASH severity, uri, line), written out by hand from POSITIVE and
#: DEPLOY_YAML (metadata.name is on line 4: apiVersion, kind, metadata, name), in the
#: order the converter emits: the controller's checks, then the pod's, then each
#: container's, each sorted by check id.
POSITIVE_EXPECTED = [
    ("deploymentMissingReplicas", "warning", "MEDIUM", "k8s/deploy.yaml", 4),
    ("hostNetworkSet", "error", "HIGH", "k8s/deploy.yaml", 4),
    ("cpuLimitsMissing", "warning", "MEDIUM", "k8s/deploy.yaml", 4),
    ("runAsPrivileged", "error", "HIGH", "k8s/deploy.yaml", 4),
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


class FakePolaris:
    """Stands in for _run_subprocess: records argv, writes a report where argv says."""

    def __init__(
        self,
        document: Optional[Any] = None,
        exit_code: int = 3,
        text: Optional[str] = None,
        write: bool = True,
        timed_out: bool = False,
        stderr: str = "",
    ):
        self.document = POSITIVE if document is None else document
        self.exit_code, self.text, self.write = exit_code, text, write
        self.timed_out, self.stderr = timed_out, stderr
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            self.calls.append(
                {"argv": list(command), "env": env, "timeout": timeout, "cwd": cwd}
            )
            if self.timed_out:
                scanner.exit_code = -9
                return {"timed_out": True}
            out = next(a for a in command if a.startswith("--output-file="))
            path = Path(out.split("=", 1)[1])
            if self.write:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    self.text if self.text is not None else json.dumps(self.document),
                    encoding="utf-8",
                )
            scanner.exit_code = self.exit_code
            return {"returncode": self.exit_code, "stdout": "", "stderr": self.stderr}

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _scanner(
    source: Path, tmp_path: Path, output: Optional[Path] = None, **options
) -> PolarisScanner:
    config = get_default_config()
    output = output if output is not None else tmp_path / "out"
    return PolarisScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=PolarisScannerConfig(
            enabled=True, options=PolarisScannerConfigOptions(**options)
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "k8s").mkdir(parents=True)
    (src / "k8s" / "deploy.yaml").write_text(DEPLOY_YAML)
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(ps, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _run(scanner, fake, monkeypatch, target_type="source"):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(scanner.context.source_dir), target_type=target_type
    )


def _spawn_ends(
    monkeypatch, *, exit_code: int = 0, stderr: str = "", timed_out: bool = False
) -> List[List[str]]:
    """Replace only the call that would start Polaris; return each argv it was given.

    ``_run_subprocess``, the stream-log writes and ``_process_command_response`` run
    as in a scan, so what Polaris printed goes where it goes in a scan. The child ends
    with ``exit_code`` having printed ``stderr`` or, with ``timed_out``, is killed at
    its timeout with that much of its stderr read. It writes no report.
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


def _scan_the_source(scanner: PolarisScanner) -> Any:
    """``scan()`` the source tree."""
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _stderr_log(scanner: PolarisScanner) -> Path:
    """The file a scan of the source writes Polaris's stderr to."""
    return Path(scanner.results_dir).absolute() / "source" / "PolarisScanner.stderr.log"


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert PolarisScannerConfig().enabled is True
        assert PolarisScannerConfig().name == "polaris"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "polaris")

    def test_the_module_exports_the_scanner(self):
        assert ash_polaris_plugins.ASH_SCANNERS == [PolarisScanner]
        assert ash_polaris_plugins.ASH_REPORTERS == []

    def test_the_plugin_has_no_option_that_lets_the_tree_choose_findings(self):
        own = set(PolarisScannerConfigOptions.model_fields) - set(
            ps.ScannerOptionsBase.model_fields
        )
        assert own == set()

    def test_class_vars(self):
        assert PolarisScanner.python_only is False
        assert PolarisScanner.success_exit_codes == {0, 3}
        assert PolarisScanner.offline_strategy.name == "BUNDLED"


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[:2] == ["polaris", "audit"]
        assert "--audit-path=." in argv
        assert "--format=json" in argv
        assert "--only-show-failed-tests=true" in argv
        assert "--set-exit-code-on-danger=true" in argv
        assert "--disallow-exemptions=true" in argv
        assert any(a.startswith("--output-file=") for a in argv)
        assert fake.calls[0]["cwd"] in (None, tree)

    def test_every_option_is_one_token(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris()
        _run(scanner, fake, monkeypatch)
        assert all(a.startswith("--") or a in ("polaris", "audit") for a in fake.argv)

    @pytest.mark.parametrize(
        "flag",
        [
            "--config",
            "--merge-config",
            "--output-url",
            "--context",
            "--namespace",
            "--resource",
            "--helm-chart",
            "--insights-host",
            "--skip-ssl-validation",
        ],
    )
    def test_flags_that_read_the_tree_or_reach_a_cluster_or_network_are_never_passed(
        self, flag, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris()
        _run(scanner, fake, monkeypatch)
        assert not any(a == flag or a.startswith(flag + "=") for a in fake.argv)

    def test_a_converted_target_is_an_absolute_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.yaml").write_text(DEPLOY_YAML)
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris(document=NEGATIVE, exit_code=0)
        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
        scanner.scan(target=converted, target_type="converted")
        assert f"--audit-path={converted.absolute().as_posix()}" in fake.argv

    def test_a_missing_target_never_reaches_the_tool(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris()
        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
        scanner.scan(target=tmp_path / "nope", target_type="source")
        assert fake.calls == []

    def test_a_report_left_by_an_earlier_run_is_not_read_as_this_runs(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakePolaris()
        _run(scanner, first, monkeypatch)
        stale = Path(
            next(a for a in first.argv if a.startswith("--output-file=")).split("=", 1)[
                1
            ]
        )
        assert stale.exists()
        with pytest.raises(ScannerError):
            _run(scanner, FakePolaris(write=False, exit_code=0), monkeypatch)


class TestLinkRule:
    """Which link leaving the tree Polaris opens: one whose name ends in YAML's.

    v10.2.6 (``pkg/kube/resources.go`` L200-219) opens, with ``os.ReadFile``, each
    path ``filepath.Walk`` gives it whose name ends in ``.yaml`` or ``.yml``, and Walk
    gives it a link as a non-directory without entering it.
    """

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("x.yaml", False),
            ("x.yml", False),
            ("k8s/deploy.yaml", False),
            ("a/b/c.yml", True),
            (".yaml", False),
            (".yml", True),
        ],
    )
    def test_a_link_named_for_a_yaml_file_is_read_whatever_it_leads_to(
        self, tmp_path, path, is_directory
    ):
        assert polaris_reads_link(LinkLeavingTree(path, is_directory), tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("x.YAML", False),
            ("x.Yml", False),
            ("x.yaml.bak", False),
            ("x.txt", False),
            ("x.json", False),
            ("xyaml", False),
            ("yaml", True),
            ("creds", True),
            (".venv/bin/python", False),
        ],
    )
    def test_any_other_link_is_not_read(self, tmp_path, path, is_directory):
        assert not polaris_reads_link(LinkLeavingTree(path, is_directory), tmp_path)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinks:
    """A link leaving the tree stops the scan only when Polaris would open it."""

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree: a manifest, a directory and a text file."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "deploy.yaml").write_text(DEPLOY_YAML, encoding="utf-8")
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
            ("k8s/link.yaml", "deploy.yaml"),
            ("k8s/link.yml", "deploy.yaml"),
            ("k8s/dir.yaml", "dir"),
            ("deep/er/x.yml", "dir"),
            (".yaml", "notes.txt"),
            ("k8s/gone.yaml", "missing"),
        ],
        ids=[
            "file, .yaml",
            "file, .yml",
            "directory, .yaml",
            "nested directory, .yml",
            "the bare suffix",
            "dangling",
        ],
    )
    def test_a_link_named_for_a_yaml_file_is_refused_before_the_tool_starts(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakePolaris()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "polaris reads every path whose name ends in .yaml or .yml" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("k8s/link.txt", "deploy.yaml"),
            ("k8s/link.YAML", "deploy.yaml"),
            ("k8s/link.yaml.bak", "deploy.yaml"),
            ("k8s/link.json", "notes.txt"),
            ("k8s/linkyaml", "deploy.yaml"),
            ("creds", "dir"),
            (".venv/bin/python", "notes.txt"),
        ],
        ids=[
            "yaml target, other name",
            "upper-case suffix",
            "suffix not last",
            "json name",
            "no dot",
            "directory",
            "virtual environment interpreter",
        ],
    )
    def test_any_other_link_is_run_on_and_never_named(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakePolaris()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    def test_a_link_named_for_a_yaml_file_that_stays_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "inside.yaml").symlink_to(tree / "k8s" / "deploy.yaml")
        fake = FakePolaris()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_the_converted_target_is_refused_the_same_way(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.yaml").write_text(DEPLOY_YAML)
        self._link(converted, "pkg/link.yaml", outside / "deploy.yaml")
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris(document=NEGATIVE, exit_code=0)
        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))

        with pytest.raises(ScannerError) as refused:
            scanner.scan(target=converted, target_type="converted")

        assert "'pkg/link.yaml': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []


class TestReport:
    def test_positive_report_is_located_and_rated(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)
        assert isinstance(report, SarifReport)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_has_no_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        fake = FakePolaris(document=NEGATIVE, exit_code=0)
        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)
        assert isinstance(report, SarifReport)
        assert report.runs and _findings(report) == []

    def test_container_findings_name_the_container(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)
        by_rule = {r.ruleId: r.message.root.text for r in report.get_all_results()}
        assert "container nginx" in by_rule["runAsPrivileged"]
        assert "container" not in by_rule["hostNetworkSet"]

    @pytest.mark.parametrize(
        "severity,expected",
        [
            ("danger", ("error", "HIGH")),
            ("warning", ("warning", "MEDIUM")),
            ("somethingnew", ("error", "HIGH")),
        ],
    )
    def test_severity_mapping_row_by_row(
        self, severity, expected, tree, tmp_path, on_path, monkeypatch
    ):
        doc = copy.deepcopy(POSITIVE)
        doc["Results"][0]["Results"]["deploymentMissingReplicas"]["Severity"] = severity
        report = _run(_scanner(tree, tmp_path), FakePolaris(document=doc), monkeypatch)
        first = _findings(report)[0]
        assert first[0] == "deploymentMissingReplicas"
        assert first[1:3] == expected

    def test_ignore_severity_and_successful_checks_are_not_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        doc = copy.deepcopy(POSITIVE)
        doc["Results"][0]["Results"]["deploymentMissingReplicas"]["Severity"] = "ignore"
        doc["Results"][0]["PodResult"]["Results"]["hostNetworkSet"]["Success"] = True
        report = _run(_scanner(tree, tmp_path), FakePolaris(document=doc), monkeypatch)
        assert [f[0] for f in _findings(report)] == [
            "cpuLimitsMissing",
            "runAsPrivileged",
        ]

    def test_an_object_defined_in_two_files_is_reported_against_both(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "copy.yml").write_text(DEPLOY_YAML)
        report = _run(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)
        uris = {f[3] for f in _findings(report)}
        assert uris == {"k8s/deploy.yaml", "k8s/copy.yml"}

    def test_an_object_no_file_defines_is_dropped(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "deploy.yaml").write_text(
            "kind: Service\nmetadata:\n  name: x\n"
        )
        report = _run(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)
        assert _findings(report) == []

    def test_a_file_reached_through_a_link_is_not_a_location(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The scan runs end to end past the link, with the refusal set aside.

        Without it, ``link.yaml`` stops the scan, so a run through ``_run`` would
        say nothing of what the report conversion does with the link.
        """
        outside = tmp_path / "outside.yaml"
        outside.write_text(DEPLOY_YAML)
        (tree / "k8s" / "deploy.yaml").unlink()
        (tree / "k8s" / "link.yaml").symlink_to(outside)
        monkeypatch.setattr(
            PolarisScanner, "_refuse_links_leaving", lambda self, target: None
        )
        fake = FakePolaris()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        # The index reads regular files only, so the link locates nothing and the
        # object only the link's target defines is dropped.
        assert len(fake.calls) == 1
        assert _findings(report) == []
        assert _scanner(tree, tmp_path)._index_target(tree) == {}

    def test_the_index_text_says_when_a_junction_is_entered(self):
        """``_index_target`` walks with ``os.walk(followlinks=False)`` and skips a
        symlink to a file, so a symlink is not followed. On Windows under Python 3.11
        the walk enters a junction, a link to a directory that ``os.path.islink`` does
        not report, and a file behind one is no symlink itself, so it is read. The
        text names that case and no longer says a link is never followed.

        Red at the base: the text says a link is not followed, with no exception.
        """
        text = " ".join((PolarisScanner._index_target.__doc__ or "").split())
        assert "on Windows under Python 3.11 ``os.walk`` enters a junction" in text
        assert "so a file behind a junction that leaves the tree is read" in text
        assert "(a link is not followed, so a file outside the tree" not in text

    def test_a_target_holding_a_link_leaving_it_is_refused(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        outside = tmp_path / "outside.yaml"
        outside.write_text(DEPLOY_YAML)
        (tree / "k8s" / "link.yaml").symlink_to(outside)
        fake = FakePolaris()

        with pytest.raises(ScannerError, match="link leaves the scanned tree"):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert fake.calls == []

    def test_a_file_under_ashs_output_directory_is_not_a_location(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        out = tree / ".ash" / "ash_output"
        out.mkdir(parents=True)
        (tree / "k8s" / "deploy.yaml").unlink()
        (out / "copy.yaml").write_text(DEPLOY_YAML)
        # ASH's default output directory is the one under the scanned tree.
        report = _run(_scanner(tree, tmp_path, output=out), FakePolaris(), monkeypatch)
        assert _findings(report) == []

    def test_every_result_carries_severity_and_level(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)
        for r in report.get_all_results():
            assert getattr(r.properties, "issue_severity") in ("HIGH", "MEDIUM")
            level = getattr(r.level, "value", r.level)
            assert (level == "error") == (r.properties.issue_severity == "HIGH")


class TestExitStatusAndFailures:
    def test_zero_and_three_succeed(self, tree, tmp_path, on_path, monkeypatch):
        for code in (0, 3):
            fake = FakePolaris(exit_code=code)
            assert isinstance(
                _run(_scanner(tree, tmp_path), fake, monkeypatch), SarifReport
            )

    @pytest.mark.parametrize("code", [1, 2, 4, 126, 137])
    def test_any_other_code_fails_even_with_a_report_on_disk(
        self, code, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError, match="exited"):
            _run(_scanner(tree, tmp_path), FakePolaris(exit_code=code), monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), FakePolaris(write=False), monkeypatch)

    def test_a_failure_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The scan raises after its results directory is made and before Polaris is
        started, and no exit code is recorded for it."""
        scanner = _scanner(tree, tmp_path)

        def refuse(*args, **kwargs):
            raise ScannerError("the arguments could not be resolved")

        monkeypatch.setattr(scanner, "_build_arguments", refuse)
        fake = FakePolaris()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert str(raised.value).endswith("(polaris was not started)")
        assert scanner.exit_code is None

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakePolaris(timed_out=True)
        # The shared template flow words it "<Name> timed out after '<n>' s and was
        # killed, so it produced no results file" (timeout_limit_token).
        with pytest.raises(
            ScannerError,
            match=r"PolarisScanner timed out after '5' s and was killed, so it "
            r"produced no results file",
        ):
            _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= 5

    @pytest.mark.parametrize(
        "text",
        [
            "not json",
            "[1, 2]",
            '"a string"',
            '{"PolarisOutputVersion": "1.0", "Results": [1]}',
            '{"PolarisOutputVersion": "9.0", "Results": []}',
            '{"Results": []}',
        ],
    )
    def test_malformed_output_fails_the_scan(
        self, text, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path),
                FakePolaris(text=text, exit_code=0),
                monkeypatch,
            )

    @pytest.mark.parametrize(
        "report",
        [
            {},
            {key: value for key, value in NEGATIVE.items() if key != "Results"},
        ],
        ids=["an empty object", "the clean report without its Results key"],
    )
    def test_a_report_with_no_results_key_is_not_a_clean_scan(
        self, report, tree, tmp_path, on_path, monkeypatch
    ):
        # The negative control and test_null_results_is_a_clean_scan pin an empty
        # list and null as clean, so a report with no Results key has to be told
        # from them. The second report is the clean one with only that key removed
        # and it keeps its version, so only the check for the key refuses it;
        # without that check it converts clean. The empty object has no version
        # either, and the check on the version would refuse it in other words.
        fake = FakePolaris(text=json.dumps(report), exit_code=0)
        with pytest.raises(
            ScannerError, match="its results are not a Polaris audit document"
        ):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

    @pytest.mark.parametrize(
        "results",
        [{}, "", 0, False, {"a": 1}],
        ids=[
            "an empty object",
            "an empty string",
            "zero",
            "false",
            "an object with a key",
        ],
    )
    def test_a_results_value_that_is_not_a_list_is_not_a_clean_scan(
        self, results, tree, tmp_path, on_path, monkeypatch
    ):
        # Without the check on the type, an empty object or string is walked as a
        # list with no entries and converts clean, and zero or false fails with
        # Python's own words. An object with a key is refused by the check on each
        # entry too, in the same words, so it does not tell the two checks apart.
        document = dict(NEGATIVE, Results=results)
        fake = FakePolaris(text=json.dumps(document), exit_code=0)
        with pytest.raises(
            ScannerError, match="its results are not a Polaris audit document"
        ):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

    def test_an_empty_report_file_is_not_a_clean_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(
                _scanner(tree, tmp_path), FakePolaris(text="", exit_code=0), monkeypatch
            )

    def test_null_results_is_a_clean_scan(self, tree, tmp_path, on_path, monkeypatch):
        doc = dict(NEGATIVE, Results=None)
        report = _run(
            _scanner(tree, tmp_path),
            FakePolaris(document=doc, exit_code=0),
            monkeypatch,
        )
        assert _findings(report) == []

    def test_stderr_is_not_copied_into_errors(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # A finished run's stderr goes to the log file and never into the response. A
        # run killed at its timeout does hand the response what the tool had printed,
        # so it shows where that stream ends up: in the log, and not in the errors.
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        stderr = 'level=info msg="secret-path/in/tree"\n'
        started = _spawn_ends(monkeypatch, stderr=stderr, timed_out=True)
        with pytest.raises(ScannerError, match="timed out"):
            _scan_the_source(scanner)
        log = _stderr_log(scanner).read_text(encoding="utf-8")
        assert started, "the replaced spawn was never reached"
        assert "secret-path/in/tree" in log
        assert any("timed out" in e for e in scanner.errors)
        assert not any("secret-path" in e for e in scanner.errors)

    def test_the_failure_message_does_not_quote_the_log(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(monkeypatch, exit_code=1, stderr="LEAKY-LOG-LINE\n")
        with pytest.raises(ScannerError) as raised:
            _scan_the_source(scanner)
        message = str(raised.value)
        log = _stderr_log(scanner)
        sentence = "polaris' log is not quoted here; see"
        assert f"(exit code 1). {sentence} {log.as_posix()}" in message
        assert "LEAKY-LOG-LINE" not in message

    def test_a_failure_after_an_accepted_exit_code_does_not_quote_the_log(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # Exit 3 is Polaris's "a danger-level check failed", an accepted code. The run
        # wrote no report, so the scan fails reading it, and the message is built
        # beside a log that holds text from the scanned tree.
        scanner = _scanner(tree, tmp_path)
        _spawn_ends(monkeypatch, exit_code=3, stderr="LEAKY-LOG-LINE\n")
        with pytest.raises(ScannerError) as raised:
            _scan_the_source(scanner)
        message = str(raised.value)
        log = _stderr_log(scanner)
        sentence = "polaris' log is not quoted here; see"
        assert "LEAKY-LOG-LINE" in log.read_text(encoding="utf-8")
        assert f"(exit code 3). {sentence} {log.as_posix()}" in message
        assert "LEAKY-LOG-LINE" not in message

    def test_a_run_ash_could_not_stop_has_no_exit_code(self, tree, tmp_path, on_path):
        """Polaris may still be running, and the code the timeout recorded is not one
        it returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "polaris.json"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop polaris" in message
        assert "exit code 124" not in message
        assert "stderr.log" in message
        assert "not quoted" in message

    def test_missing_binary_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(ps, "find_executable", lambda cmd: None)
        scanner = _scanner(tree, tmp_path)
        fake = FakePolaris()
        assert _run(scanner, fake, monkeypatch) is False
        assert scanner.dependencies_satisfied is False
        assert fake.calls == []

    def test_dependency_check_finds_the_binary_on_path(self, tree, tmp_path, on_path):
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is True


class TestInstall:
    def test_install_commands_cover_every_published_platform(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ASH_BIN_PATH", str(tmp_path / "bin"))
        scanner = _scanner(tmp_path, tmp_path)
        for platform, arch in [
            ("linux", "amd64"),
            ("linux", "arm64"),
            ("darwin", "amd64"),
            ("darwin", "arm64"),
            ("windows", "amd64"),
        ]:
            commands = scanner.get_installation_commands(platform, arch)
            assert commands, f"no install command for {platform}/{arch}"
            # A command is a CustomCommand whose argv runs the module-local installer.
            argv = " ".join(str(a) for a in commands[0].args)
            assert "polaris_install" in argv and platform in argv and arch in argv


class TestUnlocatedObjects:
    """An object no indexed file defines has no place in the report.

    Polaris's JSON names an object and no file, so ASH finds the file by indexing the
    tree's YAML. When the index holds no file that defines the object, its failed
    checks cannot be reported, and they are not a clean result either: each such
    object is recorded as unevaluated, so a run that reported nothing else is not
    graded PASSED.
    """

    #: A file that defines another object, so the report's Deployment has no place.
    ELSEWHERE = "kind: Service\nmetadata:\n  name: x\n"

    #: How the run names the Deployment of POSITIVE once it cannot place it.
    DEPLOYMENT = "Deployment/web in namespace demo"

    @staticmethod
    def _unlocated_warnings(scanner, fake, monkeypatch) -> List[str]:
        """The warnings one run gives for checks that no file could place."""
        warned: List[str] = []
        monkeypatch.setattr(
            ps.ASH_LOGGER, "warning", lambda m, *a, **k: warned.append(str(m))
        )
        _run(scanner, fake, monkeypatch)
        return [w for w in warned if w.startswith("polaris reported")]

    @staticmethod
    def _row(scanner, fake, monkeypatch):
        """The row the executor grades for one run of ``scanner`` over its source."""
        from unittest.mock import MagicMock

        from automated_security_helper.core.phases.scanner_executor import (
            ScannerExecutor,
        )

        monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
        executor = ScannerExecutor(
            plugin_context=scanner.context,
            progress_display=MagicMock(),
            scanner_tasks=[],
        )
        targets = [{"path": scanner.context.source_dir, "type": "source"}]
        (row,) = executor._execute_scanner("polaris", scanner, targets)
        return row

    @staticmethod
    def _unevaluated_lines(row) -> List[str]:
        """The lines of a row that name a target no rule was evaluated against."""
        return [str(e) for e in row.errors if "no rule was evaluated" in str(e)]

    def test_an_object_no_file_defines_is_recorded_as_unevaluated(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "deploy.yaml").write_text(self.ELSEWHERE)
        scanner = _scanner(tree, tmp_path)

        report = _run(scanner, FakePolaris(), monkeypatch)

        assert _findings(report) == []
        assert scanner.unevaluated_targets == [self.DEPLOYMENT]

    def test_an_object_defined_in_a_file_the_index_skipped_is_recorded_too(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # deploy.yaml defines the Deployment and is one byte over what the index reads.
        monkeypatch.setattr(ps, "MAX_INDEXED_FILE_BYTES", len(DEPLOY_YAML) - 1)
        scanner = _scanner(tree, tmp_path)
        assert scanner._index_target(tree) == {}

        report = _run(scanner, FakePolaris(), monkeypatch)

        assert _findings(report) == []
        assert scanner.unevaluated_targets == [self.DEPLOYMENT]

    def test_the_warning_names_only_what_the_index_read(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "deploy.yaml").write_text(self.ELSEWHERE)

        (text,) = self._unlocated_warnings(
            _scanner(tree, tmp_path), FakePolaris(), monkeypatch
        )

        assert text == (
            "polaris reported 4 check failure(s) on 1 object(s) that no YAML file ASH "
            "read defines; they are not reported. ASH reads regular .yaml and .yml "
            "files of at most 8 MiB, so the file that defines them may be one it did "
            "not read"
        )

    def test_the_warning_claims_nothing_of_a_file_the_index_skipped(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # deploy.yaml defines the Deployment, so a warning that the tree holds no file
        # that does would be false: the index did not read it.
        monkeypatch.setattr(ps, "MAX_INDEXED_FILE_BYTES", len(DEPLOY_YAML) - 1)

        (text,) = self._unlocated_warnings(
            _scanner(tree, tmp_path), FakePolaris(), monkeypatch
        )

        assert "that no YAML file ASH read defines" in text
        assert "in the scanned tree" not in text
        assert text.endswith("may be one it did not read")

    def test_a_located_object_is_not_recorded(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)

        warned = self._unlocated_warnings(scanner, FakePolaris(), monkeypatch)

        assert warned == []
        assert scanner.unevaluated_targets == []

    def test_only_the_object_no_file_defines_is_recorded(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        doc = copy.deepcopy(POSITIVE)
        pod_checks = doc["Results"][0]["PodResult"]["Results"]
        doc["Results"].append(
            {
                "Name": "db",
                "Namespace": "demo",
                "Kind": "StatefulSet",
                "Results": copy.deepcopy(pod_checks),
            }
        )
        scanner = _scanner(tree, tmp_path)

        report = _run(scanner, FakePolaris(document=doc), monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert scanner.unevaluated_targets == ["StatefulSet/db in namespace demo"]

    def test_an_unlocated_check_that_is_not_a_finding_is_not_recorded(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "k8s" / "deploy.yaml").write_text(self.ELSEWHERE)
        doc = copy.deepcopy(POSITIVE)
        entry = doc["Results"][0]
        for checks in (
            entry["Results"],
            entry["PodResult"]["Results"],
            entry["PodResult"]["ContainerResults"][0]["Results"],
        ):
            for check in checks.values():
                check["Severity"] = "ignore"
        scanner = _scanner(tree, tmp_path)

        warned = self._unlocated_warnings(
            scanner, FakePolaris(document=doc), monkeypatch
        )

        assert warned == []
        assert scanner.unevaluated_targets == []

    def test_a_run_with_an_unlocated_object_is_not_graded_complete(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        from automated_security_helper.core.enums import ScannerStatus

        (tree / "k8s" / "deploy.yaml").write_text(self.ELSEWHERE)

        row = self._row(_scanner(tree, tmp_path), FakePolaris(), monkeypatch)

        assert row.status == ScannerStatus.ERROR
        lines = self._unevaluated_lines(row)
        assert lines == [f"no rule was evaluated against {self.DEPLOYMENT}"]

    def test_a_clean_run_is_still_graded_complete(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        from automated_security_helper.core.enums import ScannerStatus

        row = self._row(
            _scanner(tree, tmp_path),
            FakePolaris(document=NEGATIVE, exit_code=0),
            monkeypatch,
        )

        assert row.status == ScannerStatus.PASSED
        assert self._unevaluated_lines(row) == []

    def test_the_register_says_what_becomes_of_an_object_no_file_defines(self):
        reason = PolarisScanner.facets.resource_id.reason

        assert "recorded as unevaluated" in (reason or "")

    def test_the_register_names_both_roles_of_the_namespace(self):
        # The Namespace filters the files that can place an object, and it is also
        # part of the name an object no file defines is recorded under.
        reason = PolarisScanner.facets.resource_id.reason or ""

        assert (
            "the Namespace picks the file and is also part of the label that "
            "names an unevaluated object"
        ) in reason
        assert "the Namespace only picks the file" not in reason

    def test_the_register_says_when_an_object_no_file_defines_is_recorded(self):
        # An object with no failed check, or only checks of severity ignore, is not
        # recorded, and the recording is the scan flow's, not the conversion's.
        reason = PolarisScanner.facets.resource_id.reason or ""

        assert (
            "an object no file ASH read defines gets no result, and is recorded as "
            "unevaluated by the scan flow only when at least one of its failed "
            "checks has a severity other than ignore"
        ) in reason
        assert "gets no result and is recorded as unevaluated" not in reason
