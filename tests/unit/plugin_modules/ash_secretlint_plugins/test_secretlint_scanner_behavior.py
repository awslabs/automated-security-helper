# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""SecretlintScanner: the invocation, the exit status, and the report.

The subprocess is replaced by a fake that writes SARIF in the shape the
``@secretlint/secretlint-formatter-sarif`` source produces (read from its repository
at v14.0.1; the expected findings below are written out by hand from that shape).
The tests run on every platform without Node.js or Secretlint installed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_secretlint_plugins
from automated_security_helper.plugin_modules.ash_secretlint_plugins import (
    secretlint_scanner as ss,
)
from automated_security_helper.plugin_modules.ash_secretlint_plugins.secretlint_scanner import (
    SecretlintScanner,
    SecretlintScannerConfig,
    SecretlintScannerConfigOptions,
    ignore_file_is_a_link_leaving,
    scan_glob_names_a_path,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.install_providers import (
    ForcedBinary,
    record_forced_binaries,
)
from automated_security_helper.utils.link_exclusions import links_leaving_target
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from tests.utils.stand_ins import write_stand_in

pytestmark = pytest.mark.unit


def _result(rule: str, level: str, uri: str, line: int, text: str) -> Dict[str, Any]:
    return {
        "level": level,
        "message": {"text": text},
        "ruleId": rule,
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": line,
                        "startColumn": 8,
                        "endLine": line,
                        "endColumn": 48,
                    },
                }
            }
        ],
    }


def _sarif(results: List[Dict[str, Any]]) -> str:
    rule_ids = []
    for r in results:
        if r["ruleId"] not in rule_ids:
            rule_ids.append(r["ruleId"])
    return json.dumps(
        {
            "version": "2.1.0",
            "$schema": "http://json.schemastore.org/sarif-2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "secretlint",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/secretlint/secretlint",
                            "rules": [
                                {
                                    "id": rid,
                                    "shortDescription": {
                                        "text": f"secretlint rule({rid}) error"
                                    },
                                }
                                for rid in rule_ids
                            ],
                        }
                    },
                    "results": results,
                }
            ],
        }
    )


AWS_RULE = (
    "@secretlint/secretlint-rule-preset-recommend > @secretlint/secretlint-rule-aws"
)
GH_RULE = (
    "@secretlint/secretlint-rule-preset-recommend > @secretlint/secretlint-rule-github"
)
PRIVKEY_RULE = (
    "@secretlint/secretlint-rule-preset-recommend > "
    "@secretlint/secretlint-rule-privatekey"
)

POSITIVE = _sarif(
    [
        _result(AWS_RULE, "error", "app.py", 4, "found AWS Access Key ID: AKIA****"),
        _result(
            GH_RULE, "error", "services/settings.py", 3, "found GitHub Token: ghp_****"
        ),
        _result(PRIVKEY_RULE, "warning", "keys/dev.pem", 1, "found private key"),
        _result(AWS_RULE, "note", "notes.txt", 2, "found AWS Account ID"),
    ]
)
NEGATIVE = _sarif([])

#: Written out by hand from POSITIVE: (ruleId, SARIF level, ASH severity, uri, line).
POSITIVE_EXPECTED = [
    (AWS_RULE, "error", "CRITICAL", "app.py", 4),
    (GH_RULE, "error", "CRITICAL", "services/settings.py", 3),
    (PRIVKEY_RULE, "warning", "MEDIUM", "keys/dev.pem", 1),
    (AWS_RULE, "note", "LOW", "notes.txt", 2),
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


class FakeSecretlint:
    """Stands in for _run_subprocess: records argv, writes the --output file."""

    def __init__(
        self,
        sarif_text: Optional[str] = POSITIVE,
        exit_code: int = 0,
        extra: Optional[Dict[str, Any]] = None,
        stderr: str = "",
    ):
        self.sarif_text, self.exit_code = sarif_text, exit_code
        self.extra, self.stderr = extra or {}, stderr
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            self.calls.append(
                {"argv": list(command), "env": env, "timeout": timeout, "cwd": cwd}
            )
            output_arg = next(a for a in command if a.startswith("--output="))
            path = Path(output_arg.split("=", 1)[1])
            if self.sarif_text is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(self.sarif_text, encoding="utf-8")
            scanner.exit_code = self.exit_code
            return {
                "returncode": self.exit_code,
                "stdout": "",
                "stderr": self.stderr,
                **self.extra,
            }

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _scanner(source: Path, tmp_path: Path) -> SecretlintScanner:
    output = tmp_path / "out"
    return SecretlintScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=SecretlintScannerConfig(
            enabled=True, options=SecretlintScannerConfigOptions()
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    (src / "services").mkdir(parents=True)
    (src / "app.py").write_text("print(1)\n")
    (src / "services" / "settings.py").write_text("DEBUG = False\n")
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(ss, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


@pytest.fixture
def forced_secretlint(tmp_path, receipt_home) -> Path:
    """A ``--binary-path`` force recorded for secretlint, in a home of the test's own.

    The record names a stand-in that the dependency check reads and hashes and never
    starts. ``receipt_home`` keeps the record out of the real ``~/.ash``.
    """
    tools = tmp_path / "forced-bin"
    tools.mkdir()
    # The file a start names: the script on POSIX, its .bat launcher on Windows.
    program = write_stand_in(tools, "secretlint", "pass\n").files[-1]
    record_forced_binaries(
        [
            ForcedBinary(
                scanner_key="secretlint",
                path=program,
                sha256=hashlib.sha256(program.read_bytes()).hexdigest(),
            )
        ]
    )
    return program


def _run(scanner, fake, monkeypatch, target=None, target_type="source"):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type=target_type
    )


def _flag(argv: List[str], prefix: str) -> Optional[str]:
    for token in argv:
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert SecretlintScannerConfig().enabled is True
        assert SecretlintScannerConfig().name == "secretlint"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "secretlint")

    def test_the_module_exports_the_scanner(self):
        assert ash_secretlint_plugins.ASH_SCANNERS == [SecretlintScanner]
        assert ash_secretlint_plugins.ASH_REPORTERS == []

    def test_the_sandbox_declaration_is_the_strict_default(self):
        assert SecretlintScanner.sandbox_requirements == SandboxRequirements()
        assert SecretlintScanner.sandbox_requirements.network is False


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_glob(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeSecretlint()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[0] == "secretlint"
        for expected in (
            f"--format={ss.SARIF_FORMATTER}",
            f"--secretlintrcJSON={ss.RC_JSON}",
            "--no-gitignore",
            "--no-color",
            "--no-terminalLink",
        ):
            assert expected in argv
        assert argv[-1] == "**/*"
        assert fake.calls[0]["cwd"] is None, "the run starts in the source directory"

    def test_the_rc_is_the_recommended_preset_and_nothing_from_the_tree(self):
        assert json.loads(ss.RC_JSON) == {
            "rules": [{"id": "@secretlint/secretlint-rule-preset-recommend"}]
        }

    def test_a_converted_target_is_given_as_an_absolute_glob(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "a.txt").write_text("x\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeSecretlint(sarif_text=NEGATIVE)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        assert fake.argv[-1] == f"{converted.absolute().as_posix()}/**/*"

    @pytest.mark.parametrize(
        "forbidden", ["--no-maskSecrets", "--secretlintrc", "--secretlintignore"]
    )
    def test_flags_that_unmask_or_read_tree_config_are_never_passed(
        self, tree, tmp_path, on_path, monkeypatch, forbidden
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeSecretlint()
        _run(scanner, fake, monkeypatch)
        assert not any(
            a == forbidden or a.startswith(f"{forbidden}=") for a in fake.argv
        )

    def test_a_missing_target_never_reaches_the_tool(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeSecretlint()
        _run(scanner, fake, monkeypatch, target=tmp_path / "gone")
        assert fake.calls == []

    def test_a_tree_ignore_file_is_logged_as_a_warning(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / ".secretlintignore").write_text("secrets/\n")
        scanner = _scanner(tree, tmp_path)
        logged: List[tuple] = []
        monkeypatch.setattr(
            scanner,
            "_plugin_log",
            lambda *msgs, **kw: logged.append((" ".join(str(m) for m in msgs), kw)),
        )
        _run(scanner, FakeSecretlint(), monkeypatch)
        notes = [
            kw
            for text, kw in logged
            if ".secretlintignore" in text and "not reported" in text
        ]
        assert notes, "the ignore file was not mentioned"
        assert all(kw.get("level") == logging.WARNING for kw in notes)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinks:
    """Secretlint drops every link it walks; two reads still go through one.

    v14.0.1 never follows a link while it walks (``secretlint/src/search.ts`` L104,
    ``@secretlint/walker/src/walk.ts`` L355). It reads the ``.secretlintignore`` of
    each directory it walks with ``readFileSync`` and no file-type check
    (``ignore-stack.ts`` L123), so a link of that name that leaves the tree is
    refused at any depth, and it reads a glob that names an existing path as that
    path (``walk.ts`` L167-169, L436-438).
    """

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree: a file, a directory, and one holding ``*``."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "starred").mkdir()
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        (outside / "starred" / "*").write_text("outside\n", encoding="utf-8")
        return outside

    @staticmethod
    def _link(root: Path, rel: str, leads_to: Path) -> None:
        link = root / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(leads_to, target_is_directory=leads_to.is_dir())

    @staticmethod
    def _converted(tmp_path: Path) -> Path:
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "a.txt").write_text("x\n", encoding="utf-8")
        return converted

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("link_out.txt", "secret.txt"),
            ("creds", "dir"),
            (".venv/bin/python", "secret.txt"),
            ("deep/er/link_dir", "dir"),
            (".secretlintignore.bak", "secret.txt"),
            ("sub/.secretlintignore.bak", "secret.txt"),
            ("**", "dir"),
        ],
        ids=[
            "file",
            "directory",
            "virtual environment interpreter",
            "nested directory",
            "root ignore file with a suffix",
            "nested ignore file with a suffix",
            "a link named ** with no * in it",
        ],
    )
    def test_a_walked_link_is_run_on_and_never_named(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakeSecretlint()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    @pytest.mark.parametrize(
        "leads_to",
        ["secret.txt", "dir", "missing"],
        ids=["file", "directory", "dangling"],
    )
    def test_a_root_ignore_file_that_is_a_link_leaving_the_tree_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch, leads_to
    ):
        self._link(tree, ".secretlintignore", outside / leads_to)
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'.secretlintignore': link leaves the scanned tree" in text, text
        assert "as ignore rules" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "rel",
        [
            "sub/.secretlintignore",
            "deep/er/.secretlintignore",
            "sub/.SecretLintIgnore",
        ],
        ids=["one directory down", "two directories down", "another case"],
    )
    @pytest.mark.parametrize(
        "leads_to",
        ["secret.txt", "dir", "missing"],
        ids=["file", "directory", "dangling"],
    )
    def test_a_nested_ignore_file_that_is_a_link_leaving_the_tree_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        """Secretlint reads the ``.secretlintignore`` of each directory it walks, so a
        link of that name at any depth is read as ignore rules, whatever the case of
        the name (the refusal names the nested file, not the root's)."""
        self._link(tree, rel, outside / leads_to)
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "as ignore rules" in text
        assert fake.calls == []

    def test_the_first_nested_ignore_link_in_path_order_is_the_one_named(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._link(tree, "b/.secretlintignore", outside / "secret.txt")
        self._link(tree, "a/deep/.secretlintignore", outside / "secret.txt")
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert "'a/deep/.secretlintignore'" in text, text
        assert "b/.secretlintignore" not in text

    def test_a_nested_ignore_file_that_is_a_link_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "sub").mkdir()
        (tree / "sub" / "rules.txt").write_text("secrets/\n", encoding="utf-8")
        (tree / "sub" / ".secretlintignore").symlink_to(tree / "sub" / "rules.txt")
        fake = FakeSecretlint()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_converted_targets_nested_ignore_link_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = self._converted(tmp_path)
        self._link(converted, "pkg/.secretlintignore", outside / "secret.txt")
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        assert "'pkg/.secretlintignore': link leaves the scanned tree" in str(
            refused.value
        )
        assert fake.calls == []

    def test_a_root_ignore_file_that_is_a_link_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "rules.txt").write_text("secrets/\n", encoding="utf-8")
        (tree / ".secretlintignore").symlink_to(tree / "rules.txt")
        fake = FakeSecretlint()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_converted_targets_ignore_link_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = self._converted(tmp_path)
        self._link(converted, ".secretlintignore", outside / "secret.txt")
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        assert "'.secretlintignore': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []

    def test_the_source_directorys_ignore_link_is_refused_for_a_converted_target(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        """The run's working directory is the source directory, whose ignore file is
        read whatever directory the glob names."""
        self._link(tree, ".secretlintignore", outside / "secret.txt")
        converted = self._converted(tmp_path)
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        named = (tree.absolute() / ".secretlintignore").as_posix()
        assert f"'{named}': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []

    @pytest.mark.parametrize("how", ["real", "link"])
    def test_a_glob_that_names_an_existing_path_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch, how
    ):
        if how == "real":
            (tree / "**").mkdir()
            (tree / "**" / "*").write_text("in the tree\n", encoding="utf-8")
        else:
            self._link(tree, "**", outside / "starred")
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "'**/*' exists below it" in str(refused.value)
        assert fake.calls == []

    def test_the_glob_of_a_converted_target_is_checked_below_that_target(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = self._converted(tmp_path)
        (converted / "**").mkdir()
        (converted / "**" / "*").write_text("x\n", encoding="utf-8")
        fake = FakeSecretlint()

        with pytest.raises(ScannerError) as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        assert "'**/*' exists below it" in str(refused.value)
        assert fake.calls == []

    def test_a_directory_named_with_stars_that_holds_no_star_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "**").mkdir()
        (tree / "**" / "x.txt").write_text("in the tree\n", encoding="utf-8")
        fake = FakeSecretlint()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_the_ignore_file_check_judges_where_the_link_leads(self, tmp_path, outside):
        root = tmp_path / "root"
        root.mkdir()
        assert not ignore_file_is_a_link_leaving(root)
        (root / "rules.txt").write_text("a\n", encoding="utf-8")
        (root / ".secretlintignore").write_text("b\n", encoding="utf-8")
        assert not ignore_file_is_a_link_leaving(root)
        (root / ".secretlintignore").unlink()
        (root / ".secretlintignore").symlink_to(root / "rules.txt")
        assert not ignore_file_is_a_link_leaving(root)
        (root / ".secretlintignore").unlink()
        (root / ".secretlintignore").symlink_to(outside / "secret.txt")
        assert ignore_file_is_a_link_leaving(root)

    def test_the_glob_check_needs_the_whole_path_to_exist(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        assert not scan_glob_names_a_path(root)
        (root / "**").mkdir()
        assert not scan_glob_names_a_path(root)
        (root / "**" / "*").write_text("x\n", encoding="utf-8")
        assert scan_glob_names_a_path(root)


class TestReport:
    def test_the_positive_capture_is_rated_and_located(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeSecretlint(), monkeypatch)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_the_clean_capture_has_no_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(
            _scanner(tree, tmp_path), FakeSecretlint(sarif_text=NEGATIVE), monkeypatch
        )
        assert _findings(report) == []

    def test_results_are_marked_as_secret_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # The SARIF model reads a result that states no kind as "fail", so each
        # result here states another kind: only the scanner can make its report
        # say "fail".
        document = json.loads(POSITIVE)
        results = document["runs"][0]["results"]
        kinds = ("informational", "review", "open", "pass")
        for raw, kind in zip(results, kinds):
            raw["kind"] = kind
        report = _run(
            _scanner(tree, tmp_path),
            FakeSecretlint(sarif_text=json.dumps(document)),
            monkeypatch,
        )
        found = report.get_all_results()
        assert len(found) == len(results) == len(kinds)
        for result in found:
            assert getattr(result.kind, "value", result.kind) == "fail"
            assert {"secret", "security"} <= set(result.properties.tags)

    def test_a_result_with_no_level_reads_as_the_sarif_default_warning(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # SARIF's default level is warning and ASH's SARIF model applies it on
        # parse, so an unlevelled result is MEDIUM, as for every other scanner.
        bare = _result(AWS_RULE, "error", "app.py", 4, "found")
        del bare["level"]
        report = _run(
            _scanner(tree, tmp_path),
            FakeSecretlint(sarif_text=_sarif([bare])),
            monkeypatch,
        )
        assert _findings(report) == [(AWS_RULE, "warning", "MEDIUM", "app.py", 4)]

    def test_a_level_outside_the_table_is_rated_critical_error(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        odd = _result(AWS_RULE, "none", "app.py", 4, "found")
        report = _run(
            _scanner(tree, tmp_path),
            FakeSecretlint(sarif_text=_sarif([odd])),
            monkeypatch,
        )
        assert _findings(report) == [(AWS_RULE, "error", "CRITICAL", "app.py", 4)]

    def test_level_and_severity_agree_on_every_result(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        report = _run(_scanner(tree, tmp_path), FakeSecretlint(), monkeypatch)
        expected = {"error": "CRITICAL", "warning": "MEDIUM", "note": "LOW"}
        for _, level, severity, _, _ in _findings(report):
            assert expected[level] == severity

    def test_the_formatters_constant_version_is_not_reported(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # The formatter writes the constant "1.0.0" as the driver's version, so the
        # input carries it in both version fields and only the scanner can drop it.
        document = json.loads(POSITIVE)
        written = document["runs"][0]["tool"]["driver"]
        written["version"] = "1.0.0"
        written["semanticVersion"] = "1.0.0"
        report = _run(
            _scanner(tree, tmp_path),
            FakeSecretlint(sarif_text=json.dumps(document)),
            monkeypatch,
        )
        driver = report.runs[0].tool.driver
        assert driver.semanticVersion is None
        assert driver.version is None

    def test_results_under_ashs_output_directory_are_dropped(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        out = tree / ".ash" / "ash_output"
        out.mkdir(parents=True)
        sarif = _sarif(
            [
                _result(AWS_RULE, "error", "app.py", 4, "found"),
                _result(AWS_RULE, "error", ".ash/ash_output/copy.py", 4, "found"),
            ]
        )
        scanner = SecretlintScanner(
            context=PluginContext(
                source_dir=tree,
                output_dir=out,
                work_dir=out / "converted",
                config=get_default_config(),
            ),
            config=SecretlintScannerConfig(),
        )
        report = _run(scanner, FakeSecretlint(sarif_text=sarif), monkeypatch)
        assert [f[3] for f in _findings(report)] == ["app.py"]


_CAPTURED = (
    Path(__file__).resolve().parents[3]
    / "test_data"
    / "scanners"
    / "secretlint"
    / "captured"
)


class TestCapturedReports:
    """The same conversion over reports Secretlint 14.0.1 really wrote.

    See tests/test_data/scanners/secretlint/captured/README.md for how they were
    made. These are the oracle for the report shape; the hand-built documents
    above add the warning and note levels, which the recommended preset never
    produced in the capture.
    """

    def test_the_positive_capture_is_rated_located_and_marked(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        text = (_CAPTURED / "positive.sarif").read_text(encoding="utf-8")
        report = _run(
            _scanner(tree, tmp_path), FakeSecretlint(sarif_text=text), monkeypatch
        )
        assert _findings(report) == [
            (
                GH_RULE,
                "error",
                "CRITICAL",
                "app.yml",
                1,
            )
        ]
        result = report.get_all_results()[0]
        assert getattr(result.kind, "value", result.kind) == "fail"
        assert {"secret", "security"} <= set(result.properties.tags)

    def test_the_captured_message_holds_no_secret_value(self):
        text = (_CAPTURED / "positive.sarif").read_text(encoding="utf-8")
        assert "ghp_" not in text
        assert "*****" in text

    def test_the_formatters_constant_version_is_dropped_from_the_capture(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        text = (_CAPTURED / "positive.sarif").read_text(encoding="utf-8")
        assert json.loads(text)["runs"][0]["tool"]["driver"]["version"] == "1.0.0"
        report = _run(
            _scanner(tree, tmp_path), FakeSecretlint(sarif_text=text), monkeypatch
        )
        assert report.runs[0].tool.driver.version is None

    def test_negative_control_the_clean_capture_has_no_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        text = (_CAPTURED / "negative.sarif").read_text(encoding="utf-8")
        assert json.loads(text)["runs"][0]["results"] == []
        report = _run(
            _scanner(tree, tmp_path), FakeSecretlint(sarif_text=text), monkeypatch
        )
        assert _findings(report) == []


class TestExitStatus:
    def test_zero_is_a_success_even_with_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """With --output Secretlint exits 0 when it found errors."""
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeSecretlint(exit_code=0), monkeypatch)
        assert scanner._exit_code_accepted()

    @pytest.mark.parametrize("code", [1, 2, 126, 137])
    def test_any_other_exit_fails_the_scan_even_with_a_report_on_disk(
        self, tree, tmp_path, on_path, monkeypatch, code
    ):
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), FakeSecretlint(exit_code=code), monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), FakeSecretlint(sarif_text=None), monkeypatch)

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakeSecretlint()
        _run(scanner, first, monkeypatch)
        report = Path(_flag(first.argv, "--output="))
        assert report.exists()
        with pytest.raises(ScannerError):
            _run(scanner, FakeSecretlint(sarif_text=None), monkeypatch)
        assert not report.exists()

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeSecretlint(sarif_text=None, exit_code=124, extra={"timed_out": True})
        with pytest.raises(ScannerError, match="timed out"):
            _run(scanner, fake, monkeypatch)
        timeout = fake.calls[0]["timeout"]
        assert (
            timeout is not None and 0 < timeout <= scanner.config.options.scan_timeout
        )

    @pytest.mark.parametrize(
        "text",
        [
            "this is not json",
            '{"version": "2.1.0", "runs"',
            "[]",
            '{"hello": "world"}',
            '"a string"',
        ],
    )
    def test_malformed_output_fails_the_scan_and_is_never_clean(
        self, tree, tmp_path, on_path, monkeypatch, text
    ):
        with pytest.raises(Exception) as caught:
            _run(
                _scanner(tree, tmp_path),
                FakeSecretlint(sarif_text=text),
                monkeypatch,
            )
        assert caught.type is not AssertionError

    def test_an_empty_report_is_not_a_clean_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), FakeSecretlint(sarif_text=""), monkeypatch)

    def test_the_tools_stderr_is_not_copied_into_the_scans_errors(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner._process_command_response(
            {"returncode": 0, "stdout": "", "stderr": "PLANTED-LINE quoted from a file"}
        )
        assert not any("PLANTED-LINE" in line for line in scanner.errors)

    def test_the_failure_message_names_the_log_and_does_not_quote_it(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 2
        results = tmp_path / "out" / "source" / "secretlint.sarif"
        # The tool's words sit where a message could quote them from: in the log
        # file the message names, and in the scan's error lines.
        planted = "PLANTED-LOG-LINE from the scanned tree"
        log = results.parent / f"{scanner.__class__.__name__}.stderr.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(f"{planted}\n", encoding="utf-8")
        scanner.errors.append(planted)
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "stderr.log" in message
        assert log.as_posix() in message
        assert "exit code 2" in message
        assert "not quoted" in message
        assert planted not in message

    def test_a_failure_before_the_tool_started_has_no_exit_code(
        self, tree, tmp_path, on_path
    ):
        message = _scanner(tree, tmp_path)._describe_scan_failure(
            ScannerError("boom"), None, tool_started=False
        )
        assert "was not started" in message
        assert "exit code" not in message

    def test_a_failure_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The scan raises after its results directory is made and before Secretlint
        is started, and no exit code is recorded for it."""
        scanner = _scanner(tree, tmp_path)

        def refuse(*args, **kwargs):
            raise ScannerError("the arguments could not be resolved")

        monkeypatch.setattr(scanner, "_build_arguments", refuse)
        fake = FakeSecretlint()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert str(raised.value).endswith("(secretlint was not started)")
        assert scanner.exit_code is None

    def test_a_run_ash_could_not_stop_has_no_exit_code(self, tree, tmp_path, on_path):
        """Secretlint may still be running, and the code the timeout recorded is not
        one it returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "secretlint.sarif"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop secretlint" in message
        assert "exit code 124" not in message
        assert "stderr.log" in message
        assert "not quoted" in message


class TestDependencyCheck:
    def test_tool_absent_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(ss, "find_executable", lambda cmd: None)
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is False

    def test_tool_absent_and_node_absent_names_node(self, tree, tmp_path, monkeypatch):
        monkeypatch.setattr(ss, "find_executable", lambda cmd: None)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        _scanner(tree, tmp_path).validate_plugin_dependencies()
        assert any("Node.js 22" in w for w in warnings)

    def test_tool_absent_with_node_present_gives_the_install_hint(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            ss, "find_executable", lambda cmd: "/fake/node" if cmd == "node" else None
        )
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        _scanner(tree, tmp_path).validate_plugin_dependencies()
        assert any("--tool secretlint" in w for w in warnings)
        assert any(
            w.startswith("secretlint executable not found in PATH") for w in warnings
        )
        assert not any("Node.js" in w for w in warnings)

    def test_a_present_binary_satisfies_them(self, tree, tmp_path, on_path):
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is True

    def test_an_unavailable_reason_wins_over_a_binary_on_path(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner.dependency_unavailable_reason = "refused"
        assert scanner.validate_plugin_dependencies() is False

    def test_tool_present_and_node_absent_is_unsatisfied_and_names_node(
        self, tree, tmp_path, monkeypatch, receipt_home
    ):
        """A secretlint on PATH cannot run without node, so it is missing."""
        monkeypatch.setattr(
            ss,
            "find_executable",
            lambda cmd: None if cmd == "node" else f"/fake/bin/{cmd}",
        )
        scanner = _scanner(tree, tmp_path)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        assert scanner.validate_plugin_dependencies() is False
        assert any("Node.js 22 or later" in w for w in warnings)
        assert not any("executable not found" in w for w in warnings)

    def test_tool_present_and_node_present_is_satisfied_without_a_warning(
        self, tree, tmp_path, on_path, monkeypatch, receipt_home
    ):
        scanner = _scanner(tree, tmp_path)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        assert scanner.validate_plugin_dependencies() is True
        assert warnings == []

    def test_tool_absent_and_node_absent_is_unsatisfied_and_names_only_node(
        self, tree, tmp_path, monkeypatch, receipt_home
    ):
        monkeypatch.setattr(ss, "find_executable", lambda cmd: None)
        scanner = _scanner(tree, tmp_path)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        assert scanner.validate_plugin_dependencies() is False
        assert any("Node.js 22 or later" in w for w in warnings)
        assert not any("executable not found" in w for w in warnings)

    def test_tool_absent_with_node_present_is_unsatisfied_with_the_install_hint(
        self, tree, tmp_path, monkeypatch, receipt_home
    ):
        monkeypatch.setattr(
            ss, "find_executable", lambda cmd: "/fake/node" if cmd == "node" else None
        )
        scanner = _scanner(tree, tmp_path)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        assert scanner.validate_plugin_dependencies() is False
        assert any(
            "secretlint executable not found" in w and "--tool secretlint" in w
            for w in warnings
        )
        assert not any("Node.js" in w for w in warnings)

    def test_a_recorded_force_does_not_outvote_a_missing_node(
        self, tree, tmp_path, monkeypatch, forced_secretlint
    ):
        """The record answers where secretlint is, never whether node can run it."""
        monkeypatch.setattr(
            ss, "find_executable", lambda cmd: "/fake/node" if cmd == "node" else None
        )
        scanner = _scanner(tree, tmp_path)
        # Control: with node found the record alone satisfies the check.
        assert scanner.validate_plugin_dependencies() is True

        monkeypatch.setattr(ss, "find_executable", lambda cmd: None)
        warnings: List[str] = []
        debug: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        monkeypatch.setattr(ss.ASH_LOGGER, "debug", lambda m, *a, **k: debug.append(m))
        assert scanner.validate_plugin_dependencies() is False
        assert any("Node.js 22 or later" in w for w in warnings)
        assert any(
            "forced --binary-path record" in d and "Node.js 22 or later" in d
            for d in debug
        )

    def test_a_recorded_force_satisfies_the_check_when_node_is_found(
        self, tree, tmp_path, monkeypatch, forced_secretlint
    ):
        """Secretlint off PATH and node found: the record is the answer."""
        monkeypatch.setattr(
            ss, "find_executable", lambda cmd: "/fake/node" if cmd == "node" else None
        )
        scanner = _scanner(tree, tmp_path)
        warnings: List[str] = []
        monkeypatch.setattr(
            ss.ASH_LOGGER, "warning", lambda m, *a, **k: warnings.append(m)
        )
        assert scanner.validate_plugin_dependencies() is True
        assert warnings == []

        # Control: with the record erased the same check finds no secretlint.
        record_forced_binaries([], erase=["secretlint"])
        assert scanner.validate_plugin_dependencies() is False

    def test_the_forced_record_is_precluded_when_node_is_missing(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(ss, "find_executable", lambda cmd: None)
        reason = _scanner(tree, tmp_path)._forced_binary_precluded_reason()
        assert reason is not None
        assert "Node.js 22 or later" in reason

    def test_the_forced_record_is_not_precluded_when_node_is_found(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            ss, "find_executable", lambda cmd: "/fake/node" if cmd == "node" else None
        )
        assert _scanner(tree, tmp_path)._forced_binary_precluded_reason() is None


class TestInstall:
    def test_install_commands_cover_every_platform(self, tmp_path):
        scanner = _scanner(tmp_path, tmp_path)
        for platform in ("linux", "darwin", "windows"):
            for arch in ("amd64", "arm64"):
                commands = scanner.get_installation_commands(platform, arch)
                assert commands, f"no install command for {platform}/{arch}"
                assert commands[0] == [
                    "npm",
                    "install",
                    "-g",
                    f"secretlint@{ss.SECRETLINT_VERSION}",
                ]
                assert (
                    commands[1][-1] == f"{ss.SARIF_FORMATTER}@{ss.SECRETLINT_VERSION}"
                )

    def test_the_pin_is_an_exact_release(self):
        parts = ss.SECRETLINT_VERSION.split(".")
        assert len(parts) == 3 and all(p.isdigit() for p in parts)
