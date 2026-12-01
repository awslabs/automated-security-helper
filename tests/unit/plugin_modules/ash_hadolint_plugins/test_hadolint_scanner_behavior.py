# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""HadolintScanner: severity mapping, target selection and failure handling.

The parser tests read SARIF and JSON that hadolint 2.15.1 (the pinned version)
actually wrote for the fixtures under tests/test_data/scanners/hadolint; see the
README in captured/ for the argv. The scan() tests replace the subprocess with a
fake that serves those captured files, so they run on every platform without the
binary. tests/integration/scanners/test_hadolint_scanner.py runs the real one.
"""

from __future__ import annotations

import copy
import json
import sys
import os
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import (
    ReasonCode,
    ScannerError,
    reason_of,
)
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_hadolint_plugins import (
    hadolint_scanner as hs,
)
from automated_security_helper.plugin_modules.ash_hadolint_plugins.hadolint_scanner import (
    HadolintScanner,
    HadolintScannerConfig,
    HadolintScannerConfigOptions,
    is_dockerfile_name,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.config_trust import record_provenance
from automated_security_helper.utils.subprocess_utils import COULD_NOT_STOP_ENDING

pytestmark = pytest.mark.unit

FIXTURES = Path(__file__).resolve().parents[3] / "test_data" / "scanners" / "hadolint"
CAPTURED = FIXTURES / "captured"


def _load(name: str):
    return json.loads((CAPTURED / name).read_text(encoding="utf-8"))


def _findings(report: SarifReport) -> List[tuple]:
    """(ruleId, SARIF level, ASH severity, uri, line) for every result, in order."""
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


def _levels_from(json_name: str) -> Dict[str, str]:
    seen: Dict[str, set] = {}
    for e in _load(json_name):
        seen.setdefault(e["code"], set()).add(e["level"])
    return {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}


#: What the positive fixture must produce. Written out by hand from the
#: fixtures' contents, not derived from the parser under test.
POSITIVE_EXPECTED = [
    ("DL3007", "warning", "MEDIUM", "Dockerfile", 2),
    ("DL3015", "note", "LOW", "Dockerfile", 3),
    ("DL3008", "warning", "MEDIUM", "Dockerfile", 3),
    ("DL3009", "note", "LOW", "Dockerfile", 3),
    ("DL3003", "warning", "MEDIUM", "Dockerfile", 4),
    ("SC2086", "note", "LOW", "Dockerfile", 4),
    ("SC2006", "none", "INFO", "Dockerfile", 5),
    ("DL4000", "error", "HIGH", "Dockerfile", 6),
    ("DL1000", "error", "HIGH", "services/Dockerfile.broken", 3),
    ("DL3013", "warning", "MEDIUM", "services/api.Dockerfile", 2),
    ("DL3042", "warning", "MEDIUM", "services/api.Dockerfile", 2),
    ("DL3002", "warning", "MEDIUM", "services/api.Dockerfile", 3),
    ("DL3066", "note", "LOW", "services/api.Dockerfile", 3),
]

#: What a scan reports for the same capture: the DL1000 parse error is not a
#: finding (services/Dockerfile.broken was not evaluated), so it is absent here and
#: that file is a failed target instead.
SCANNED_EXPECTED = [f for f in POSITIVE_EXPECTED if f[0] != "DL1000"]


class TestUnparseableDockerfiles:
    """A Dockerfile hadolint cannot parse is an unevaluated target, not a finding.

    Maintainer decision: hadolint applies no rule to such a file, so reporting
    its DL1000 as a HIGH finding would describe an unevaluated file as an
    evaluated one with one problem. It is a failed target instead -- the scan
    is incomplete (#640) and the file is named -- and no finding is emitted.
    """

    def test_take_unparseable_removes_dl1000_and_names_the_file(self):
        report = SarifReport.model_validate(_load("positive.sarif"))
        unparseable = hs.take_unparseable(report)
        assert list(unparseable) == ["services/Dockerfile.broken"]
        assert unparseable["services/Dockerfile.broken"].startswith("unexpected 'N'")
        assert [r.ruleId for r in report.get_all_results()].count("DL1000") == 0
        assert len(report.get_all_results()) == len(POSITIVE_EXPECTED) - 1

    def test_negative_control_a_report_without_dl1000_is_untouched(self):
        raw = copy.deepcopy(_load("positive.sarif"))
        raw["runs"][0]["results"] = [
            r for r in raw["runs"][0]["results"] if r["ruleId"] != "DL1000"
        ]
        report = SarifReport.model_validate(raw)
        before = len(report.get_all_results())
        assert hs.take_unparseable(report) == {}
        assert len(report.get_all_results()) == before

    def test_the_scan_is_incomplete_and_names_the_file(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeHadolint(), monkeypatch)
        assert scanner.targets_failed == 1
        assert any("services/Dockerfile.broken" in e for e in scanner.errors)
        assert "DL1000" not in [f[0] for f in _findings(report)]

    def test_every_file_unparseable_fails_every_target(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """So the scanner's status is ERROR, not a FAILED with one finding."""
        raw = _load("positive.sarif")
        broken = next(r for r in raw["runs"][0]["results"] if r["ruleId"] == "DL1000")
        only = copy.deepcopy(raw)
        only["runs"][0]["results"] = []
        for uri in ("Dockerfile", "services/api.Dockerfile"):
            result = copy.deepcopy(broken)
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = uri
            only["runs"][0]["results"].append(result)
        captured = tmp_path / "all-broken.sarif"
        captured.write_text(json.dumps(only), encoding="utf-8")
        # FakeHadolint serves captures from CAPTURED; point it at this one.
        monkeypatch.setattr(sys.modules[__name__], "CAPTURED", tmp_path)
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner, FakeHadolint(sarif="all-broken.sarif", json_name=None), monkeypatch
        )
        assert scanner.targets_attempted == 2
        assert scanner.targets_failed == 2
        assert _findings(report) == []


class TestAlphaPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert HadolintScannerConfig().enabled is True
        assert HadolintScannerConfig().name == "hadolint"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "hadolint")


class TestDockerfileNames:
    @pytest.mark.parametrize(
        "name",
        [
            "Dockerfile",
            "Containerfile",
            "api.Dockerfile",
            "Dockerfile.prod",
            "Dockerfile.broken",
            "-x.Dockerfile",
        ],
    )
    def test_linted(self, name):
        assert is_dockerfile_name(name)

    @pytest.mark.parametrize(
        "name",
        [
            "dockerfile",
            "Dockerfile.dockerignore",
            "api.Dockerfile.dockerignore",
            ".dockerignore",
            ".Dockerfile",
            "Dockerfile.",
            "Dockerfiles",
            "docker-compose.yml",
            "Containerfile.prod",
        ],
    )
    def test_not_linted(self, name):
        assert not is_dockerfile_name(name)


class TestSeverityMapping:
    def test_captured_positive_maps_every_hadolint_level(self):
        report = SarifReport.model_validate(_load("positive.sarif"))
        HadolintScanner.apply_severity_mapping(report, _levels_from("positive.json"))
        assert _findings(report) == POSITIVE_EXPECTED

    @pytest.mark.parametrize(
        ("index", "field", "value"),
        [
            (0, "ruleId", "DL3006"),
            (1, "level", "warning"),
            (3, "line", 99),
            (8, "uri", "services/api.Dockerfile"),
        ],
    )
    def test_negative_control_a_mutated_finding_fails_the_expectation(
        self, index, field, value
    ):
        """Mutate one captured result; the same assertion must now fail.

        Proves the comparison above reads rule id, level and location rather
        than passing on any report of the right length.
        """
        raw = copy.deepcopy(_load("positive.sarif"))
        result = raw["runs"][0]["results"][index]
        if field == "ruleId":
            result["ruleId"] = value
        elif field == "level":
            result["level"] = value
        elif field == "line":
            result["locations"][0]["physicalLocation"]["region"]["startLine"] = value
        else:
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = (
                value
            )
        report = SarifReport.model_validate(raw)
        HadolintScanner.apply_severity_mapping(report, _levels_from("positive.json"))
        assert _findings(report) != POSITIVE_EXPECTED

    def test_without_the_json_table_every_note_is_low(self):
        """The fail-safe direction: style is never reported below info."""
        report = SarifReport.model_validate(_load("positive.sarif"))
        HadolintScanner.apply_severity_mapping(report, None)
        sc2006 = [f for f in _findings(report) if f[0] == "SC2006"]
        assert sc2006 == [("SC2006", "note", "LOW", "Dockerfile", 5)]

    def test_the_table_cannot_downgrade_a_warning_or_error(self):
        report = SarifReport.model_validate(_load("positive.sarif"))
        HadolintScanner.apply_severity_mapping(
            report, {"DL3007": "style", "DL4000": "style"}
        )
        by_rule = {f[0]: f for f in _findings(report)}
        assert by_rule["DL3007"][1:3] == ("warning", "MEDIUM")
        assert by_rule["DL4000"][1:3] == ("error", "HIGH")

    def test_the_table_cannot_promote_a_note_past_info(self):
        """A note is info or style; any other level from the table is ignored."""
        report = SarifReport.model_validate(_load("positive.sarif"))
        HadolintScanner.apply_severity_mapping(report, {"DL3015": "error"})
        by_rule = {f[0]: f for f in _findings(report)}
        assert by_rule["DL3015"][1:3] == ("note", "LOW")

    def test_a_code_at_two_levels_is_not_refined(self, monkeypatch, tmp_path):
        """Ambiguous JSON levels for one code leave that code's notes at LOW."""
        scanner = _scanner(tmp_path, tmp_path)
        responses = iter(
            [
                {
                    "stdout": json.dumps(
                        [
                            {"code": "SC2006", "level": "style"},
                            {"code": "SC2006", "level": "info"},
                            {"code": "DL3015", "level": "info"},
                        ]
                    )
                }
            ]
        )

        def run(command, **_):
            scanner.exit_code = 0
            return next(responses)

        monkeypatch.setattr(scanner, "_run_subprocess", run)
        table = scanner._hadolint_levels(["hadolint"], [["Dockerfile"]], tmp_path, None)
        assert table == {"DL3015": "info"}

    def test_a_result_without_a_level_is_medium(self):
        """ASH's SARIF model defaults a missing Result.level to warning, SARIF's
        own default (2.1.0, 3.27.10), so the result is read as hadolint's warning
        and is MEDIUM."""
        raw = copy.deepcopy(_load("positive.sarif"))
        del raw["runs"][0]["results"][0]["level"]
        report = SarifReport.model_validate(raw)
        HadolintScanner.apply_severity_mapping(report, None)
        assert _findings(report)[0][1:3] == ("warning", "MEDIUM")

    def test_an_unknown_level_is_high(self):
        report = SarifReport.model_validate(_load("positive.sarif"))
        report.runs[0].results[0].level = "bogus"
        HadolintScanner.apply_severity_mapping(report, None)
        assert _findings(report)[0][1:3] == ("error", "HIGH")

    def test_user_config_ignores_and_overrides_are_honored(self):
        """configured/.hadolint.yaml ignores DL3007 and makes DL3008 style."""
        report = SarifReport.model_validate(_load("configured.sarif"))
        HadolintScanner.apply_severity_mapping(report, _levels_from("configured.json"))
        by_rule = {f[0]: f for f in _findings(report)}
        assert "DL3007" not in by_rule
        assert by_rule["DL3008"][1:3] == ("none", "INFO")

    def test_negative_fixture_is_clean(self):
        report = SarifReport.model_validate(_load("negative.sarif"))
        assert _findings(report) == []


# ---------------------------------------------------------------------------
# scan() with the subprocess replaced
# ---------------------------------------------------------------------------


class FakeHadolint:
    """Stands in for _run_subprocess: records argv/env, writes captured output."""

    def __init__(
        self,
        sarif: Optional[str] = "positive.sarif",
        json_name: Optional[str] = "positive.json",
        exit_code: int = 0,
        stderr: str = "",
        json_exit_code: int = 0,
        timed_out: bool = False,
        sarif_call_overrides: Optional[Dict[int, dict]] = None,
        stdout_even_on_failure: bool = False,
        could_not_stop: bool = False,
        flags: Optional[Dict[str, object]] = None,
    ):
        self.sarif, self.json_name = sarif, json_name
        self.exit_code, self.stderr = exit_code, stderr
        self.json_exit_code, self.timed_out = json_exit_code, timed_out
        # Index of a SARIF invocation (0 = first chunk) -> what it does instead.
        self.sarif_call_overrides = sarif_call_overrides or {}
        self.stdout_even_on_failure = stdout_even_on_failure
        # A timeout whose stop failed: the response says so and the plugin keeps
        # the record, as ``_run_subprocess`` leaves them.
        self.could_not_stop = could_not_stop
        # Keys a run's response carries beside its output, as the subprocess layer
        # flags a run (``spawn_failed``, ``signaled``, ``post_run_error``).
        self.flags = flags or {}
        self.calls: List[dict] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, **_):
            self.calls.append({"argv": list(command), "env": env, "timeout": timeout})
            assert "--output" not in command, "nixpkgs' hadolint has no --output"
            fmt = command[command.index("--format") + 1]
            override = {}
            if fmt == "sarif":
                index = sum(1 for c in self.calls if "sarif" in c["argv"]) - 1
                override = self.sarif_call_overrides.get(index, {})
            if self.timed_out or override.get("timed_out"):
                scanner.exit_code = -9
                if self.could_not_stop:
                    answer = {
                        "timed_out": True,
                        "returncode": None,
                        "could_not_stop": True,
                        "error": "ASH could not stop the tool (pid 4242), "
                        "which may still be running",
                    }
                    scanner._could_not_stop_state(answer)
                    return answer
                return {"timed_out": True}
            name, code = (
                (self.sarif, override.get("exit_code", self.exit_code))
                if fmt == "sarif"
                else (self.json_name, self.json_exit_code)
            )
            scanner.exit_code = code
            serve = name and (code == 0 or self.stdout_even_on_failure)
            stdout = (CAPTURED / name).read_text() if serve else ""
            stderr = override.get("stderr", self.stderr)
            return {
                "returncode": code,
                "stdout": stdout,
                "stderr": stderr,
                **self.flags,
            }

        return run


def _scanner(
    source: Path, tmp_path: Path, *, operator: bool = True, **options
) -> HadolintScanner:
    """``operator``: the options came from the operator, or from the scanned tree."""
    config = get_default_config()
    record_provenance(
        config,
        in_tree=[] if operator else [source / ".ash.yaml"],
        trusted=AshConfig(),
    )
    return HadolintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=tmp_path / "out",
            work_dir=tmp_path / "out" / "converted",
            config=config,
        ),
        config=HadolintScannerConfig(
            enabled=True, options=HadolintScannerConfigOptions(**options)
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "services").mkdir(parents=True)
    (src / "Dockerfile").write_text("FROM ubuntu:latest\n")
    (src / "services" / "api.Dockerfile").write_text("FROM python:3.12\n")
    (src / "services" / "Dockerfile.dockerignore").write_text("x\n")
    (src / "app.py").write_text("print(1)\n")
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(hs, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _run(scanner: HadolintScanner, fake: FakeHadolint, monkeypatch, **kw):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(scanner.context.source_dir), target_type="source", **kw
    )


class TestScan:
    def test_files_are_passed_explicitly_after_double_dash(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        report = _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert argv[0] == "hadolint"
        assert "--no-fail" in argv
        assert argv[argv.index("--format") + 1] == "sarif"
        files = argv[argv.index("--") + 1 :]
        assert files == ["Dockerfile", "services/api.Dockerfile"]
        assert scanner.targets_attempted == 2
        # The capture reports services/Dockerfile.broken as DL1000.
        assert scanner.targets_failed == 1
        assert _findings(report) == SCANNED_EXPECTED

    def test_json_pass_runs_with_the_same_files_and_config(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        sarif_argv, json_argv = (c["argv"] for c in fake.calls)
        assert json_argv[json_argv.index("--format") + 1] == "json"
        assert (
            sarif_argv[sarif_argv.index("--") :] == json_argv[json_argv.index("--") :]
        )
        cfg = sarif_argv[sarif_argv.index("--config") + 1]
        assert json_argv[json_argv.index("--config") + 1] == cfg

    def test_json_pass_is_skipped_when_there_is_no_note(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint(sarif="negative.sarif")
        _run(scanner, fake, monkeypatch)
        assert len(fake.calls) == 1

    def test_a_failed_json_pass_keeps_the_sarif_verdict_and_reports_low(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        # The failed pass still prints a usable table, so only the exit-code
        # check can be what keeps the notes at LOW.
        fake = FakeHadolint(json_exit_code=1, stdout_even_on_failure=True)
        report = _run(scanner, fake, monkeypatch)
        assert scanner.exit_code == 0
        assert ("SC2006", "note", "LOW", "Dockerfile", 5) in _findings(report)

    def test_invocation_env_vars_are_removed_and_policy_vars_kept(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv("HADOLINT_FORMAT", "json")
        monkeypatch.setenv("HADOLINT_NOFAIL", "false")
        monkeypatch.setenv("HADOLINT_IGNORE", "DL3007")
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        for call in fake.calls:
            # Names narrowed into a local first, so a failure prints the names
            # and never the environment's values (tests/utils/env_assertions.py).
            names = set(call["env"])
            assert "HADOLINT_FORMAT" not in names
            assert "HADOLINT_NOFAIL" not in names
            assert call["env"]["HADOLINT_IGNORE"] == "DL3007"

    def test_no_dockerfiles_is_an_empty_report_with_zero_targets(
        self, tmp_path, on_path, monkeypatch
    ):
        src = tmp_path / "src"
        src.mkdir()
        (src / "app.py").write_text("print(1)\n")
        scanner = _scanner(src, tmp_path)
        fake = FakeHadolint()
        report = _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert scanner.targets_attempted == 0
        assert report.runs and report.runs[0].results == []

    def test_global_ignore_paths_remove_a_dockerfile(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(
            scanner,
            fake,
            monkeypatch,
            global_ignore_paths=[
                IgnorePathWithReason(path="services/**", reason="test")
            ],
        )
        argv = fake.calls[0]["argv"]
        assert argv[argv.index("--") + 1 :] == ["Dockerfile"]

    def test_output_directory_inside_the_source_is_not_scanned(
        self, tree, on_path, monkeypatch
    ):
        out = tree / ".ash" / "ash_output"
        (out / "scanners").mkdir(parents=True)
        (out / "scanners" / "Dockerfile").write_text("FROM x\n")
        scanner = HadolintScanner(
            context=PluginContext(
                source_dir=tree, output_dir=out, config=get_default_config()
            ),
            config=HadolintScannerConfig(enabled=True),
        )
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert argv[argv.index("--") + 1 :] == ["Dockerfile", "services/api.Dockerfile"]

    @pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
    def test_a_symlink_leaving_the_tree_is_not_followed(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        outside = tmp_path / "outside"
        outside.write_text("secret\n")
        (tree / "linked.Dockerfile").symlink_to(outside)
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert argv[argv.index("--") + 1 :] == ["Dockerfile", "services/api.Dockerfile"]
        assert not any("outside" in a for a in argv)

    @pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
    def test_a_symlink_inside_the_tree_is_linted_under_its_own_name(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "alias.Dockerfile").symlink_to(tree / "Dockerfile")
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert argv[argv.index("--") + 1 :] == [
            "Dockerfile",
            "alias.Dockerfile",
            "services/api.Dockerfile",
        ]

    def test_a_config_parse_error_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """hadolint ignores a bad config and exits 0; ASH must not."""
        bad = tmp_path / "shared" / "hadolint.yaml"
        bad.parent.mkdir()
        bad.write_text("ignored: [\n")
        scanner = _scanner(tree, tmp_path, config_file=str(bad))
        fake = FakeHadolint(
            stderr="\"Error parsing your config file in  '.hadolint.yaml':\\n...\""
        )
        with pytest.raises(ScannerError, match="could not parse its configuration"):
            _run(scanner, fake, monkeypatch)

    def test_a_configured_config_file_that_is_missing_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        missing = tmp_path / "shared" / "nope.yaml"
        scanner = _scanner(tree, tmp_path, config_file=str(missing))
        fake = FakeHadolint()
        with pytest.raises(ScannerError, match="does not exist"):
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []

    def test_a_long_or_control_character_stderr_is_excerpted(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        bad = tmp_path / "shared" / "hadolint.yaml"
        bad.parent.mkdir()
        bad.write_text("ignored: [\n")
        scanner = _scanner(tree, tmp_path, config_file=str(bad))
        noise = "\x1b[2J\x1b[31m" + "x" * 5000 + "\x07\x00"
        fake = FakeHadolint(stderr="Error parsing your config file " + noise)
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        message = str(raised.value)
        assert "\x1b" not in message and "\x07" not in message and "\x00" not in message
        assert "characters omitted" in message
        assert len(message) < 1500

    def test_a_non_zero_exit_fails_the_scan(self, tree, tmp_path, on_path, monkeypatch):
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint(exit_code=1)
        with pytest.raises(ScannerError, match="did not complete"):
            _run(scanner, fake, monkeypatch)

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The limit is the shared token every timeout message prints, ``'5' s``:
        it is the form that keeps a limit an environment value typed out of the
        text, which the raw ``5s`` was not."""
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakeHadolint(timed_out=True)
        with pytest.raises(ScannerError, match="timed out after '5' s") as raised:
            _run(scanner, fake, monkeypatch)
        assert "after 5s" not in str(raised.value)
        assert reason_of(raised.value).code == ReasonCode.TIMED_OUT
        assert 0 < fake.calls[0]["timeout"] <= 5

    def test_a_timeout_whose_stop_failed_is_not_said_to_be_killed(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The message said "was killed" for every timeout, beside a note that ASH
        could not stop the tool: it told the operator the tool was gone when it
        may still be running."""
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakeHadolint(timed_out=True, could_not_stop=True)
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        message = str(raised.value)
        assert COULD_NOT_STOP_ENDING in message
        assert "was killed" not in message
        assert reason_of(raised.value).code == ReasonCode.COULD_NOT_STOP

    def test_a_budget_spent_before_a_run_started_is_not_said_to_be_a_kill(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """No tool ran for it, so none was killed: the scan's one budget was used
        up by the runs before."""
        clock = iter([100.0, 106.0])
        monkeypatch.setattr(hs, "_now", lambda: next(clock))
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakeHadolint()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        message = str(raised.value)
        assert fake.calls == []
        assert "timed out after '5' s" in message
        assert "killed" not in message
        assert reason_of(raised.value).code == ReasonCode.TIMED_OUT
        assert "killed" not in reason_of(raised.value).sentence

    @pytest.mark.parametrize(
        ("exit_code", "flags", "code"),
        [
            (127, {"spawn_failed": True}, ReasonCode.COULD_NOT_START),
            (
                137,
                {"signaled": True, "error": "the tool ended on SIGKILL"},
                ReasonCode.DID_NOT_FINISH,
            ),
            (
                0,
                {"post_run_error": True, "error": "its output could not be written"},
                ReasonCode.OUTPUT_NOT_RECORDED,
            ),
        ],
        ids=["spawn-failed", "signaled", "post-run-error"],
    )
    def test_a_flagged_run_is_refused_for_what_the_flag_says(
        self, tree, tmp_path, on_path, monkeypatch, exit_code, flags, code
    ):
        """The reading every template scanner makes of a flagged run, before its
        exit code: a run flagged ``spawn_failed`` was a tool that never started, not
        "exited 127", and a run whose output ASH could not record was not graded,
        whatever its code."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint(exit_code=exit_code, flags=flags)
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert reason_of(raised.value).code == code

    def test_missing_binary_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(hs, "find_executable", lambda cmd: None)
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        assert _run(scanner, fake, monkeypatch) is False
        assert scanner.dependencies_satisfied is False
        assert fake.calls == []


class TestLargeTreesAndBudgets:
    def test_a_long_file_list_is_split_and_the_results_merged(
        self, tmp_path, on_path, monkeypatch
    ):
        src = tmp_path / "src"
        names = []
        for i in range(400):
            d = src / ("d" * 60 + f"{i:03d}")
            d.mkdir(parents=True)
            (d / "Dockerfile").write_text("FROM x\n")
            names.append(f"{d.name}/Dockerfile")
        scanner = _scanner(src, tmp_path)
        fake = FakeHadolint(sarif="positive.sarif", json_name="positive.json")
        report = _run(scanner, fake, monkeypatch)

        sarif_calls = [c for c in fake.calls if "sarif" in c["argv"]]
        assert len(sarif_calls) > 1
        passed = [
            a for c in sarif_calls for a in c["argv"][c["argv"].index("--") + 1 :]
        ]
        assert sorted(passed) == sorted(names)
        for call in fake.calls:
            assert len(" ".join(call["argv"])) <= hs._MAX_COMMAND_LINE_CHARS
        assert len(_findings(report)) == len(SCANNED_EXPECTED) * len(sarif_calls)
        # Every chunk's capture names the same unparseable file; it counts once.
        assert scanner.targets_failed == 1
        assert scanner.targets_attempted == 400

    @staticmethod
    def _many(tmp_path: Path, count: int = 400) -> Path:
        src = tmp_path / "src"
        for i in range(count):
            d = src / ("d" * 60 + f"{i:03d}")
            d.mkdir(parents=True)
            (d / "Dockerfile").write_text("FROM x\n")
        return src

    @pytest.mark.parametrize(
        ("override", "message"),
        [
            ({"timed_out": True}, "timed out after"),
            ({"exit_code": 1}, "did not complete"),
            (
                {"stderr": "Error parsing your config file in '.hadolint.yaml'"},
                "could not parse its configuration",
            ),
        ],
        ids=["timeout", "exit", "config-error"],
    )
    def test_a_failure_in_a_later_chunk_fails_the_scan(
        self, tmp_path, on_path, monkeypatch, override, message
    ):
        scanner = _scanner(self._many(tmp_path), tmp_path, scan_timeout=60)
        fake = FakeHadolint(sarif_call_overrides={1: override})
        with pytest.raises(ScannerError, match=message):
            _run(scanner, fake, monkeypatch)
        assert scanner.end_time is not None, "_post_scan must run however it ends"

    def test_the_json_pass_covers_every_chunk(self, tmp_path, on_path, monkeypatch):
        scanner = _scanner(self._many(tmp_path), tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        sarif = [c["argv"] for c in fake.calls if "sarif" in c["argv"]]
        json_ = [c["argv"] for c in fake.calls if "json" in c["argv"]]
        assert [a[a.index("--") :] for a in sarif] == [
            a[a.index("--") :] for a in json_
        ]

    def test_chunks_count_the_fixed_arguments_against_the_cap(self):
        """A long --config path is part of every command line, so it is budgeted."""
        base = ["hadolint", "--no-fail", "--no-color", "--config", "/" + "c" * 20_000]
        paths = [f"dir{i:04d}/" + "p" * 80 + "/Dockerfile" for i in range(200)]
        chunks = hs._argv_chunks(base, paths)
        assert [p for chunk in chunks for p in chunk] == paths
        for chunk in chunks:
            line = " ".join(HadolintScanner._format_args(base, "sarif", chunk))
            assert len(line) <= hs._MAX_COMMAND_LINE_CHARS

    def test_every_run_shares_one_deadline(self, tree, tmp_path, on_path, monkeypatch):
        """The JSON pass gets what the SARIF pass left, not a fresh budget."""
        clock = iter([100.0, 100.0, 103.0])
        monkeypatch.setattr(hs, "_now", lambda: next(clock))
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        sarif_call, json_call = fake.calls
        assert sarif_call["timeout"] == pytest.approx(5)
        assert json_call["timeout"] == pytest.approx(2)

    def test_an_exhausted_budget_skips_the_json_pass_and_reports_low(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        clock = iter([100.0, 100.0, 106.0])
        monkeypatch.setattr(hs, "_now", lambda: next(clock))
        scanner = _scanner(tree, tmp_path, scan_timeout=5)
        fake = FakeHadolint()
        report = _run(scanner, fake, monkeypatch)
        assert len(fake.calls) == 1
        assert ("SC2006", "note", "LOW", "Dockerfile", 5) in _findings(report)

    @pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
    def test_a_discovered_config_symlinked_outside_the_tree_is_not_used(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        outside = tmp_path / "outside.yaml"
        outside.write_text("ignored: [DL3007]\n")
        (tree / ".hadolint.yaml").symlink_to(outside)
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        # Leaving --config off is not enough: hadolint would read ./.hadolint.yaml
        # from its working directory itself. An explicit empty config stops that.
        argv = fake.calls[0]["argv"]
        stub = Path(argv[argv.index("--config") + 1])
        assert stub.read_text().strip() == "{}"
        assert not stub.resolve().is_relative_to(tree.resolve())
        assert stub != outside

    @pytest.mark.skipif(os.name == "nt", reason="no /dev/zero or FIFOs on Windows")
    @pytest.mark.parametrize("kind", ["device", "fifo", "directory", "loop"])
    def test_a_discovered_config_that_is_not_a_regular_file_is_not_read(
        self, tree, tmp_path, on_path, monkeypatch, kind
    ):
        """hadolint would open it itself; /dev/zero exhausts its memory."""
        if kind == "loop":
            real_resolve = Path.resolve

            def resolve(self, *a, **k):
                if self.name == ".hadolint.yaml" and self.is_symlink():
                    raise RuntimeError(f"Symlink loop from {self!r}")
                return real_resolve(self, *a, **k)

            # Reproduce the <3.13 behavior on every interpreter.
            monkeypatch.setattr(Path, "resolve", resolve)
        if kind == "device":
            (tree / ".hadolint.yaml").symlink_to("/dev/zero")
        elif kind == "fifo":
            fifo = tmp_path / "fifo"
            os.mkfifo(fifo)
            (tree / ".hadolint.yml").symlink_to(fifo)
        elif kind == "loop":
            # resolve() raises RuntimeError on this before Python 3.13.
            (tree / ".hadolint.yaml").symlink_to(".hadolint.yaml")
        else:
            (tree / ".hadolint.yaml").mkdir()
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        stub = Path(argv[argv.index("--config") + 1])
        assert stub.read_text().strip() == "{}"

    def test_without_an_operator_config_hadolint_gets_an_empty_one(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """An explicit --config, so hadolint reads no .hadolint.yaml from its cwd."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        for call in fake.calls:
            stub = Path(call["argv"][call["argv"].index("--config") + 1])
            assert stub.read_text().strip() == "{}"
            assert not stub.resolve().is_relative_to(tree.resolve())

    @pytest.mark.parametrize(
        "name", [".hadolint.yaml", ".hadolint.yml", ".ash/hadolint.yaml"]
    )
    def test_a_config_the_tree_carries_is_not_read(
        self, tree, tmp_path, on_path, monkeypatch, caplog, name
    ):
        planted = tree / name
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("ignored: [DL3007]\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeHadolint()
        with caplog.at_level("INFO"):
            _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        stub = Path(argv[argv.index("--config") + 1])
        assert stub.read_text().strip() == "{}"
        assert planted.resolve().as_posix() not in " ".join(argv)
        assert "is not read" in caplog.text

    @pytest.mark.parametrize("where", ["outside", "inside"])
    def test_a_config_file_set_by_the_tree_is_not_used(
        self, tree, tmp_path, on_path, monkeypatch, caplog, where
    ):
        chosen = (
            tmp_path / "shared" / "hadolint.yaml"
            if where == "outside"
            else tree / "lint" / "hadolint.yaml"
        )
        chosen.parent.mkdir(parents=True)
        chosen.write_text("ignored: [DL3007]\n")
        scanner = _scanner(tree, tmp_path, operator=False, config_file=str(chosen))
        fake = FakeHadolint()
        with caplog.at_level("WARNING"):
            _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert Path(argv[argv.index("--config") + 1]).read_text().strip() == "{}"
        assert chosen.resolve().as_posix() not in " ".join(argv)
        assert "scanners.hadolint.options.config_file" in caplog.text

    def test_the_operator_cannot_name_a_config_inside_the_tree(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        inside = tree / "lint" / "hadolint.yaml"
        inside.parent.mkdir()
        inside.write_text("ignored: [DL3007]\n")
        scanner = _scanner(tree, tmp_path, config_file="lint/hadolint.yaml")
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert inside.resolve().as_posix() not in " ".join(argv)

    @pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
    def test_an_explicitly_configured_config_outside_the_tree_is_used(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        outside = tmp_path / "shared" / "hadolint.yaml"
        outside.parent.mkdir()
        outside.write_text("ignored: [DL3007]\n")
        scanner = _scanner(tree, tmp_path, config_file=str(outside))
        fake = FakeHadolint()
        _run(scanner, fake, monkeypatch)
        argv = fake.calls[0]["argv"]
        assert argv[argv.index("--config") + 1] == outside.resolve().as_posix()


class TestInstall:
    def test_install_commands_cover_every_published_platform(self, tmp_path):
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
            assert "hadolint" in commands[0]
        assert scanner.get_installation_commands("windows", "arm64") == []


class TestRedistributionNotices:
    """The image ships hadolint (GPL-3.0); its notices must ship with it, current.

    hadolint goes through the same mechanism as every bundled tool: its entry in
    THIRD_PARTY_LICENSES. `install-pinned-tool hadolint` in the image's core stage
    fetches LICENSE and ThirdPartyNotices.txt from the release commit, checks them
    against their SHA256, and writes a SOURCE file with the corresponding-source
    section a copyleft entry gets. Nothing is carried in the wheel (the
    artifact-contents gate keeps third-party files out of it).
    """

    REPO = Path(__file__).resolve().parents[4]
    # Tag v2.15.1 of github.com/hadolint/hadolint, and the SHA256 of LICENSE and
    # ThirdPartyNotices.txt at it.
    COMMIT = "2eece55955ced00200be9729e9728cb7dacca505"  # pragma: allowlist secret
    LICENSE_SHA256 = "589ed823e9a84c56feb95ac58e7cf384626b9cbf4fda2a907bc36e103de1bad2"  # pragma: allowlist secret
    NOTICES_SHA256 = "424561d8aade37960e8db594ca5403f9a4a98f593ff1126a296298f11d3d1a27"  # pragma: allowlist secret

    def _dockerfile(self) -> str:
        return (self.REPO / "Dockerfile").read_text(encoding="utf-8")

    def test_the_entry_pins_the_notices_at_the_release_commit(self):
        from automated_security_helper.utils.tool_downloads import (
            THIRD_PARTY_LICENSES,
            TOOL_VERSIONS,
        )

        entry = THIRD_PARTY_LICENSES["hadolint"]
        assert entry.version == TOOL_VERSIONS["hadolint"]
        assert entry.commit == self.COMMIT
        assert entry.license == "GPL-3.0-only"
        assert entry.copyleft, "a GPL tool must get the corresponding-source section"
        files = {f.name: f for f in entry.files}
        assert sorted(files) == ["LICENSE", "ThirdPartyNotices.txt"]
        assert files["LICENSE"].sha256 == self.LICENSE_SHA256
        assert files["ThirdPartyNotices.txt"].sha256 == self.NOTICES_SHA256
        for f in files.values():
            assert f.url == (
                "https://raw.githubusercontent.com/hadolint/hadolint/"
                f"{self.COMMIT}/{f.name}"
            )
        notice = entry.source_notice()
        assert "Corresponding source" in notice
        assert f"git -C hadolint checkout {self.COMMIT}" in notice

    def test_the_image_installs_it_through_the_license_mechanism(self):
        """One mechanism: no hand-rolled download of the same files beside it."""
        dockerfile = self._dockerfile()
        assert "RUN with-retry 'install-pinned-tool hadolint -b /usr/local/bin'" in (
            dockerfile
        )
        assert "raw.githubusercontent.com/hadolint" not in dockerfile
        assert "SOURCE.txt" not in dockerfile

    def test_the_dockerfile_pins_the_same_version_as_the_tool_table(self):
        from automated_security_helper.utils.tool_downloads import TOOL_VERSIONS

        assert (
            f'ARG HADOLINT_VERSION="{TOOL_VERSIONS["hadolint"]}"' in self._dockerfile()
        )
