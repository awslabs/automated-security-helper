# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""KingfisherScanner: the invocation, the exit status and the report.

The report tests read the SARIF committed under
``tests/test_data/scanners/kingfisher/captured/`` (see its README for how it was
captured and what was replaced). The scan() tests replace the subprocess with a fake
that serves those captures, so they run on every platform without the binary.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_kingfisher_plugins
from automated_security_helper.plugin_modules.ash_kingfisher_plugins import (
    kingfisher_scanner as ks,
)
from automated_security_helper.plugin_modules.ash_kingfisher_plugins.kingfisher_scanner import (
    KingfisherScanner,
    KingfisherScannerConfig,
    KingfisherScannerConfigOptions,
    kingfisher_reads_link,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.config_trust import record_provenance
from automated_security_helper.utils.link_exclusions import (
    LinkLeavingTree,
    links_leaving_target,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

pytestmark = pytest.mark.unit

#: The flags every run carries, as the pinned version documents them.
EXPECTED_FLAGS = (
    "--no-validate",
    "--no-update-check",
    "--quiet",
    "--redact",
    "--no-ignore",
    "--git-history=none",
    "--format=sarif",
)

#: What the positive capture must produce, written out by hand from the directory it
#: was captured over: one fabricated GitHub token in creds.txt at line 1.
POSITIVE_EXPECTED = [
    ("betterleaks.github-pat", "error", "CRITICAL", "creds.txt", 1),
]

#: The committed captures (tests/test_data/scanners/kingfisher/captured/README.md).
CAPTURED = Path(__file__).resolve().parents[3] / (
    "test_data/scanners/kingfisher/captured"
)
POSITIVE = (CAPTURED / "positive.sarif").read_text(encoding="utf-8")
#: A clean directory: Kingfisher writes the run with an empty results list.
NEGATIVE = (CAPTURED / "negative.sarif").read_text(encoding="utf-8")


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


class FakeKingfisher:
    """Stands in for _run_subprocess: records argv, writes a captured report."""

    def __init__(
        self,
        sarif_text: Optional[str] = POSITIVE,
        exit_code: int = 200,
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


def _scanner(
    source: Path,
    tmp_path: Path,
    *,
    operator: bool = True,
    output_dir: Optional[Path] = None,
    **options,
) -> KingfisherScanner:
    """``operator``: the options came from the operator, or from the scanned tree."""
    config = get_default_config()
    record_provenance(
        config,
        in_tree=[] if operator else [source / ".ash.yaml"],
        trusted=AshConfig(),
    )
    output = output_dir or tmp_path / "out"
    return KingfisherScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=config,
        ),
        config=KingfisherScannerConfig(
            enabled=True, options=KingfisherScannerConfigOptions(**options)
        ),
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "creds.txt").write_text("nothing to see\n")
    return src


@pytest.fixture
def on_path(monkeypatch):
    monkeypatch.setattr(ks, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _run(
    scanner: KingfisherScanner,
    fake: FakeKingfisher,
    monkeypatch,
    target: Optional[Path] = None,
    target_type: str = "source",
):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type=target_type
    )


def _flag(argv: List[str], prefix: str) -> Optional[str]:
    """The value of the ``--flag=value`` token starting ``prefix``, or None."""
    for token in argv:
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert KingfisherScannerConfig().enabled is True
        assert KingfisherScannerConfig().name == "kingfisher"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "kingfisher")

    def test_the_module_exports_the_scanner(self):
        assert ash_kingfisher_plugins.ASH_SCANNERS == [KingfisherScanner]
        assert ash_kingfisher_plugins.ASH_REPORTERS == []

    def test_live_validation_is_off_by_default(self):
        assert KingfisherScannerConfigOptions().validate_credentials is False

    def test_the_sandbox_requirements_are_the_strict_default(self):
        assert KingfisherScanner.sandbox_requirements == SandboxRequirements()

    def test_the_network_row_declares_the_validation_requests(self):
        """Validation is off unless the operator turns it on, and then it sends each
        candidate credential to the provider that issued it. The row declares that
        send, which is what lists the package in the off-host table:
        tests/unit/config/test_off_host_plugin_modules_from_repo_config.py derives
        the table from the declarations. The sandbox declaration grants no network, so
        the row says what differs between the runs."""
        network = vars(KingfisherScanner)["operational_facets"].network
        assert network.fetch_kind is opsf.FetchKind.CONTENT_FETCH
        assert network.fetches == (opsf.Fetched.ISSUER_VERIFICATION,)
        assert network.sandbox_network is opsf.SandboxNetwork.NONE
        tension = network.sandbox_tension or ""
        assert "sandbox.mode" in tension and "options.validate_credentials" in tension
        # build_scanner_policy gives a sandboxed scanner a network when the operator's
        # sandbox.network_scanners names it, whatever its declaration says, so the
        # requests go out under the sandbox then too, and the row has to say so.
        assert "sandbox.network_scanners" in tension, tension

    def test_the_network_declaration_says_an_offline_scan_does_not_validate(self):
        """The scan itself is the same offline, and the opt-in validation is not run,
        which is a degraded outcome with a reason, as GuardDog declares for its
        verify. The scanner makes it so: TestOfflineValidation."""
        network = vars(KingfisherScanner)["operational_facets"].network
        assert network.offline_outcome is opsf.OfflineOutcome.DEGRADED
        reason = network.offline_reason or ""
        assert "--no-validate" in reason, reason
        assert "options.validate_credentials" in reason, reason

    def test_the_success_exit_codes_are_the_three_kingfisher_documents(self):
        assert KingfisherScanner.success_exit_codes == {0, 200, 205}


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[:2] == ["kingfisher", "scan"]
        for expected in EXPECTED_FLAGS:
            assert expected in argv
        assert _flag(argv, "--output=").endswith("source/kingfisher.sarif")
        # "--" ends option parsing; the source target is "." from the source dir.
        assert argv[-2:] == ["--", "."]
        assert fake.calls[0]["cwd"] is None, "the run starts in the source directory"

    def test_the_scan_path_is_not_read_as_a_flag(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        before_separator = fake.argv[: fake.argv.index("--")]
        assert "." not in before_separator

    @pytest.mark.parametrize(
        "forbidden",
        [
            "--config",
            "--baseline-file",
            "--manage-baseline",
            "--blast-radius",
            "--access-map",
            "--self-update",
            "--alert-webhook",
            "--rules-path",
            "--allow-internal-ips",
        ],
    )
    def test_flags_that_read_the_tree_or_reach_the_network_are_never_passed(
        self, tree, tmp_path, on_path, monkeypatch, forbidden
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert not any(
            a == forbidden or a.startswith(f"{forbidden}=") for a in fake.argv
        )

    def test_validation_is_refused_unless_the_operator_turned_it_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" in fake.argv

    def test_the_operator_can_turn_validation_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        # Online: an offline scan never validates (TestOfflineValidation).
        monkeypatch.delenv("ASH_OFFLINE", raising=False)
        scanner = _scanner(tree, tmp_path, validate_credentials=True)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" not in fake.argv

    def test_validation_switched_on_by_the_tree_is_refused_with_a_warning(
        self, tree, tmp_path, on_path, monkeypatch, caplog
    ):
        scanner = _scanner(tree, tmp_path, operator=False, validate_credentials=True)
        fake = FakeKingfisher()
        with caplog.at_level("WARNING"):
            _run(scanner, fake, monkeypatch)
        assert "--no-validate" in fake.argv
        assert "scanners.kingfisher.options.validate_credentials" in caplog.text
        # The warning names the same two sources the plugin page names: a config
        # inside a git checkout or the scanned directory, and an MCP client.
        assert "a config inside a git checkout or the scanned directory" in caplog.text
        assert "or from an MCP client, so it is ignored" in caplog.text
        assert "sends no credential anywhere" in caplog.text

    def test_the_converted_target_is_an_absolute_path(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher(sarif_text=NEGATIVE, exit_code=0)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        assert fake.argv[-2:] == ["--", converted.absolute().as_posix()]

    def test_a_missing_target_never_reaches_the_tool(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch, target=tmp_path / "gone")
        assert fake.calls == []


class TestOfflineValidation:
    """An offline scan never validates, whatever ``validate_credentials`` says.

    Validation sends each candidate credential to the provider that issued it, and
    offline mode means no scanner contacts the network
    (``utils/offline_tool_env.py``). The scanner learns that a scan is offline as
    GuardDog does for its ``verify``: ``_is_offline_mode``, which is ``ASH_OFFLINE``
    or the scanner's own ``options.offline``.
    """

    def test_offline_with_validation_on_still_passes_no_validate(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path, validate_credentials=True)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" in fake.argv

    def test_online_with_validation_on_from_the_operator_passes_no_such_flag(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.delenv("ASH_OFFLINE", raising=False)
        scanner = _scanner(tree, tmp_path, validate_credentials=True)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" not in fake.argv

    def test_offline_with_validation_off_still_passes_no_validate(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" in fake.argv

    def test_the_scanners_own_offline_option_is_enough(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        monkeypatch.delenv("ASH_OFFLINE", raising=False)
        scanner = _scanner(tree, tmp_path, validate_credentials=True, offline=True)
        fake = FakeKingfisher()
        _run(scanner, fake, monkeypatch)
        assert "--no-validate" in fake.argv

    def test_both_targets_of_an_offline_scan_pass_no_validate(
        self, tree, tmp_path, monkeypatch
    ):
        """One instance builds the argv for the source and then for the converted
        target, and the second carries the flag as the first does."""
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path, validate_credentials=True)
        source_argv = scanner._build_arguments(tree, tmp_path / "source.sarif")
        converted_argv = scanner._build_arguments(converted, tmp_path / "conv.sarif")
        assert "--no-validate" in source_argv
        assert "--no-validate" in converted_argv

    def test_offline_with_validation_on_says_once_that_the_option_was_not_used(
        self, tree, tmp_path, monkeypatch, caplog
    ):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path, validate_credentials=True)
        with caplog.at_level(logging.INFO, logger="ash"):
            assert scanner._validate_credentials() is False
            assert scanner._validate_credentials() is False
        said = (
            "scanners.kingfisher.options.validate_credentials is true, but this "
            "scan is offline, so it is not used"
        )
        assert caplog.text.count(said) == 1, caplog.text
        assert "sends no credential anywhere" in caplog.text

    def test_offline_with_validation_off_has_nothing_to_say(
        self, tree, tmp_path, monkeypatch, caplog
    ):
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path)
        with caplog.at_level(logging.INFO, logger="ash"):
            assert scanner._validate_credentials() is False
        assert "this scan is offline" not in caplog.text

    def test_a_tree_set_option_is_refused_for_its_own_reason_when_offline(
        self, tree, tmp_path, monkeypatch, caplog
    ):
        """The operator's gate comes first, so a setting from a config inside the
        tree is refused with the warning that names the tree, offline or not."""
        monkeypatch.setenv("ASH_OFFLINE", "YES")
        scanner = _scanner(tree, tmp_path, operator=False, validate_credentials=True)
        with caplog.at_level(logging.INFO, logger="ash"):
            assert scanner._validate_credentials() is False
        assert "a config inside a git checkout or the scanned directory" in caplog.text
        assert "this scan is offline" not in caplog.text


class TestLinkRule:
    """Which link leaving the tree Kingfisher reads: a ``.git`` one, or one in a
    ``.git`` directory, and no other.

    v2.19.1 drops every link its walk meets (``src/input.rs`` L128-144). Its search
    for repositories joins ``.git`` to each directory and follows it
    (``src/scanner/roots.rs`` L131-133), and each repository found is opened with
    gix for the audit record (``src/scanner/runner.rs`` L731-732), which reads its
    HEAD and its shallow state (``src/scan_audit.rs`` L530 and L571-573) through
    links, so a link inside the ``.git`` directory is read as well.
    """

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            (".git", True),
            (".git", False),
            ("sub/.git", True),
            ("a/b/.git", False),
            (".GIT", True),
            ("sub/.Git", False),
        ],
    )
    def test_a_git_link_is_read_at_any_depth_whatever_it_leads_to(
        self, tmp_path, path, is_directory
    ):
        assert kingfisher_reads_link(LinkLeavingTree(path, is_directory), tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            (".git/HEAD", False),
            (".git/shallow", False),
            (".git/refs/heads", True),
            (".GIT/HEAD", False),
            ("sub/.Git/modules/x/HEAD", False),
            ("a/.git/objects/info/alternates", False),
            (".git/anything/at/all", False),
        ],
    )
    def test_a_link_below_a_git_directory_is_read_whatever_it_is_called(
        self, tmp_path, path, is_directory
    ):
        """gix reads a repository's HEAD and shallow state through links."""
        assert kingfisher_reads_link(LinkLeavingTree(path, is_directory), tmp_path)

    @pytest.mark.parametrize(
        "path, is_directory",
        [
            ("link_out.txt", False),
            ("creds", True),
            (".venv/bin/python", False),
            (".gitignore", False),
            (".gitattributes", False),
            (".github", True),
            (".github/workflows/ci.yml", False),
            (".git-credentials", False),
            ("x.git", True),
            ("git", True),
            ("repo.git/HEAD", False),
            ("gitdata/HEAD", False),
            ("a.git/b/HEAD", False),
        ],
    )
    def test_any_other_link_is_not_read(self, tmp_path, path, is_directory):
        assert not kingfisher_reads_link(LinkLeavingTree(path, is_directory), tmp_path)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinks:
    """A link leaving the tree stops the scan only when it is a ``.git`` link or is
    inside a ``.git`` directory."""

    @pytest.fixture
    def outside(self, tmp_path) -> Path:
        """A directory beside the tree: a file, a directory and a pointer file."""
        outside = tmp_path / "outside"
        (outside / "dir").mkdir(parents=True)
        (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
        (outside / "pointer").write_text("gitdir: ../elsewhere\n", encoding="utf-8")
        return outside

    @staticmethod
    def _link(root: Path, rel: str, leads_to: Path) -> None:
        link = root / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(leads_to, target_is_directory=leads_to.is_dir())

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("link_out.txt", "secret.txt"),
            ("creds", "dir"),
            (".venv/bin/python", "secret.txt"),
            ("deep/er/link_dir", "dir"),
            (".gitignore", "secret.txt"),
            (".github", "dir"),
            ("x.git", "dir"),
            ("git", "dir"),
            ("gitdata/HEAD", "secret.txt"),
            (".github/hook", "secret.txt"),
            ("repo.git/HEAD", "secret.txt"),
        ],
        ids=[
            "file",
            "directory",
            "virtual environment interpreter",
            "nested directory",
            ".gitignore",
            ".github",
            "x.git",
            "git",
            "HEAD in a directory of another name",
            "a file in .github",
            "HEAD in a directory ending in .git",
        ],
    )
    def test_a_link_that_is_not_a_git_entry_is_run_on_and_never_named(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakeKingfisher()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == [rel]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert not [arg for arg in fake.argv if arg.endswith(rel)]

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            (".git", "dir"),
            (".git", "pointer"),
            ("sub/.git", "dir"),
            ("a/b/.git", "pointer"),
            (".GIT", "dir"),
        ],
        ids=[
            "root, to a directory",
            "root, to a pointer file",
            "nested, to a directory",
            "deeper, to a pointer file",
            "other case",
        ],
    )
    def test_a_git_link_leaving_the_tree_is_refused_before_the_tool_starts(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        self._link(tree, rel, outside / leads_to)
        fake = FakeKingfisher()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "kingfisher's repository audit opens what a .git link leads to" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            (".git/HEAD", "secret.txt"),
            (".git/shallow", "secret.txt"),
            (".GIT/HEAD", "secret.txt"),
            ("sub/.git/modules/x/HEAD", "secret.txt"),
            (".git/refs/heads", "dir"),
        ],
        ids=[
            "HEAD in a git directory",
            "shallow in a git directory",
            "HEAD in a git directory of another case",
            "HEAD of a submodule, nested",
            "a directory in a git directory",
        ],
    )
    def test_a_link_inside_a_git_directory_is_refused_before_the_tool_starts(
        self, tree, tmp_path, outside, on_path, monkeypatch, rel, leads_to
    ):
        """A real ``.git`` directory whose ``HEAD`` leads outside the tree: gix reads
        the repository's HEAD and shallow state through links."""
        self._link(tree, rel, outside / leads_to)
        fake = FakeKingfisher()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        assert f"'{rel}': link leaves the scanned tree" in text, text
        assert "a link inside a .git directory" in text
        assert "--exclude-scanners kingfisher" in text
        assert fake.calls == []

    def test_the_first_git_link_in_path_order_is_the_one_named(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        self._link(tree, "sub/.git", outside / "dir")
        self._link(tree, ".git", outside / "dir")
        self._link(tree, "link_out.txt", outside / "secret.txt")

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), FakeKingfisher(), monkeypatch)

        assert "'.git': link leaves the scanned tree" in str(refused.value)
        assert "sub/.git" not in str(refused.value)

    def test_a_git_link_that_stays_inside_the_tree_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / "gitdata").mkdir()
        (tree / "gitdata" / "HEAD").write_text("ref: refs/heads/main\n")
        (tree / ".git").symlink_to(tree / "gitdata", target_is_directory=True)
        fake = FakeKingfisher()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    @pytest.mark.parametrize(
        "git, name",
        [
            (".git", "HEAD"),
            (".git", "shallow"),
            (".GIT", "HEAD"),
            ("sub/.git", "HEAD"),
        ],
        ids=["HEAD", "shallow", "HEAD in another case", "HEAD, nested"],
    )
    def test_a_git_link_inside_the_tree_leading_to_a_link_leaving_it_is_refused(
        self, tree, tmp_path, outside, on_path, monkeypatch, git, name
    ):
        """The ``.git`` link stays inside the tree and leads to ``gitdata``, whose
        link ``<name>`` leaves it. Kingfisher's search for repositories follows the
        ``.git`` link, and gix reads the repository's HEAD and shallow state through
        links, so the link is read as ``<git>/<name>`` though the walk finds it as
        ``gitdata/<name>``."""
        (tree / "gitdata").mkdir()
        self._link(tree, f"gitdata/{name}", outside / "secret.txt")
        self._link(tree, git, tree / "gitdata")
        fake = FakeKingfisher()

        with pytest.raises(ScannerError) as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        text = str(refused.value)
        reached = f"(reached as '{git}/{name}' through links inside the tree)"
        assert f"'gitdata/{name}': link leaves the scanned tree" in text, text
        assert reached in text, text
        assert "--exclude-scanners kingfisher" in text
        assert fake.calls == []

    @pytest.mark.parametrize(
        "git", [".github", "x.git", "git", "repo.git", ".git-credentials"]
    )
    def test_a_link_inside_the_tree_with_a_name_like_git_is_run_on(
        self, tree, tmp_path, outside, on_path, monkeypatch, git
    ):
        """The same tree with a look-alike name: no path of the link has a ``.git``
        part, so nothing Kingfisher opens leads to it."""
        (tree / "gitdata").mkdir()
        self._link(tree, "gitdata/HEAD", outside / "secret.txt")
        self._link(tree, git, tree / "gitdata")
        fake = FakeKingfisher()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [link.path for link in links_leaving_target(tree)] == ["gitdata/HEAD"]
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_a_git_directory_that_is_no_link_is_run_on(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        (tree / ".git").mkdir()
        (tree / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        fake = FakeKingfisher()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1

    def test_the_converted_target_is_refused_the_same_way(
        self, tree, tmp_path, outside, on_path, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.py").write_text("print(1)\n")
        self._link(converted, "pkg/.git", outside / "dir")
        fake = FakeKingfisher()

        with pytest.raises(ScannerError) as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        assert "'pkg/.git': link leaves the scanned tree" in str(refused.value)
        assert fake.calls == []


class TestReport:
    def test_the_positive_capture_is_rated_critical_and_located(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_the_clean_capture_has_no_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner, FakeKingfisher(sarif_text=NEGATIVE, exit_code=0), monkeypatch
        )
        assert _findings(report) == []

    def test_a_low_confidence_level_does_not_lower_the_rating(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Kingfisher writes note for low confidence; ASH rates every secret alike."""
        for level in ("note", "warning", "error"):
            raw = json.loads(POSITIVE)
            raw["runs"][0]["results"][0]["level"] = level
            scanner = _scanner(tree, tmp_path)
            report = _run(
                scanner, FakeKingfisher(sarif_text=json.dumps(raw)), monkeypatch
            )
            assert _findings(report) == POSITIVE_EXPECTED, level

    def test_results_are_marked_as_secret_findings(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        for result in report.get_all_results():
            assert getattr(result.kind, "value", result.kind) == "fail"
            assert {"secret", "security"} <= set(result.properties.tags)

    def test_the_run_properties_with_the_scanned_path_are_dropped(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        assert report.runs[0].properties is None
        assert "/scanned/dir" not in report.model_dump_json()

    def test_the_real_driver_version_is_kept(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        driver = report.runs[0].tool.driver
        assert driver.name == "kingfisher"
        assert driver.semanticVersion == "2.19.1"

    def test_a_redacted_snippet_is_kept_as_kingfisher_wrote_it(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        region = report.get_all_results()[0].locations[0].physicalLocation.root.region
        assert region.snippet.text == "[REDACTED:a11dff19]"

    def test_a_snippet_that_is_not_redacted_is_overwritten(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """A run without --redact's effect still leaks nothing into the report."""
        raw = json.loads(POSITIVE)
        region = raw["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "region"
        ]
        region["snippet"]["text"] = "not-a-redaction"
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(sarif_text=json.dumps(raw)), monkeypatch)
        texts = {
            r.locations[0].physicalLocation.root.region.snippet.text
            for r in report.get_all_results()
        }
        assert texts == {"REDACTED"}

    def test_results_under_ashs_own_output_directory_are_dropped(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """Kingfisher has no exclude flag ASH passes, so it reads ASH's output."""
        raw = json.loads(POSITIVE)
        copy = json.loads(json.dumps(raw["runs"][0]["results"][0]))
        copy["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = (
            "./.ash/ash_output/converted/notebook.py"
        )
        raw["runs"][0]["results"].append(copy)
        scanner = _scanner(tree, tmp_path, output_dir=tree / ".ash" / "ash_output")
        report = _run(scanner, FakeKingfisher(sarif_text=json.dumps(raw)), monkeypatch)
        assert [f[3] for f in _findings(report)] == ["creds.txt"]

    def test_the_report_survives_a_round_trip_through_the_sarif_model(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKingfisher(), monkeypatch)
        again = SarifReport.model_validate_json(
            report.model_dump_json(exclude_none=True, by_alias=True)
        )
        assert _findings(again) == POSITIVE_EXPECTED


class TestSnippetTexts:
    """What the scanner's own pass overwrites, and what covers the rest.

    ``_post_process_sarif`` overwrites a ``region.snippet`` that is not in the
    ``[REDACTED:<hash>]`` form (``TestReport``). Any other snippet, a context
    region's included, is masked whole by the pass over the whole report, which
    reads every Kingfisher result as a secret finding
    (TestAContextRegionOfAGgshieldOrKingfisherResult, in
    tests/unit/utils/test_secret_masking_more_locations.py). The module text says
    both.
    """

    def test_the_module_text_names_the_pass_that_covers_the_other_snippets(self):
        text = " ".join((ks.__doc__ or "").split())

        assert (
            "``_post_process_sarif`` also overwrites a ``region.snippet`` that is "
            "not in that form; any other snippet (a ``contextRegion`` snippet "
            "included) is masked whole by the report-wide secret masking "
            "(``utils/secret_masking.py``)."
        ) in text
        assert "also overwrites any snippet that is not in that form" not in text


class TestExitStatus:
    @pytest.mark.parametrize("code", [200, 205])
    def test_finding_secrets_is_a_success(
        self, tree, tmp_path, on_path, monkeypatch, code
    ):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeKingfisher(exit_code=code), monkeypatch)
        assert scanner.exit_code == code
        assert scanner._exit_code_accepted()

    def test_zero_means_clean_and_is_a_success(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeKingfisher(sarif_text=NEGATIVE, exit_code=0), monkeypatch)
        assert scanner._exit_code_accepted()

    @pytest.mark.parametrize("code", [1, 2, 3, 126, 137])
    def test_nonzero_exit_with_findings_on_disk_fails_unless_it_is_a_documented_one(
        self, tree, tmp_path, on_path, monkeypatch, code
    ):
        """Exit 3 is "nothing to scan"; a report on disk decides nothing then."""
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKingfisher(exit_code=code), monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKingfisher(sarif_text=None, exit_code=0), monkeypatch)

    def test_a_failure_before_the_tool_starts_records_no_exit_code(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        """The scan raises after its results directory is made and before Kingfisher
        is started, and no exit code is recorded for it."""
        scanner = _scanner(tree, tmp_path)

        def refuse(*args, **kwargs):
            raise ScannerError("the arguments could not be resolved")

        monkeypatch.setattr(scanner, "_build_arguments", refuse)
        fake = FakeKingfisher()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []
        assert str(raised.value).endswith("(kingfisher was not started)")
        assert scanner.exit_code is None

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakeKingfisher()
        _run(scanner, first, monkeypatch)
        report = Path(_flag(first.argv, "--output="))
        assert report.exists(), "the first run left its report"
        second = FakeKingfisher(sarif_text=None, exit_code=0)
        with pytest.raises(ScannerError):
            _run(scanner, second, monkeypatch)
        assert not report.exists()

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path, scan_timeout=60)
        fake = FakeKingfisher(sarif_text=None, exit_code=124, extra={"timed_out": True})
        with pytest.raises(ScannerError, match="timed out after"):
            _run(scanner, fake, monkeypatch)
        timeout = fake.calls[0]["timeout"]
        assert timeout is not None and 0 < timeout <= 60

    @pytest.mark.parametrize(
        "text",
        [
            "not json at all",
            "{",
            "[]",
            "{}",
            json.dumps({"version": "2.1.0", "runs": []}),
            json.dumps({"version": "2.1.0", "runs": [{"tool": 3}]}),
        ],
        ids=["prose", "truncated", "array", "no-run-object", "no-runs", "bad-run"],
    )
    def test_malformed_output_fails_the_scan_instead_of_reading_as_clean(
        self, tree, tmp_path, on_path, monkeypatch, text
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKingfisher(sarif_text=text, exit_code=0), monkeypatch)

    def test_an_empty_report_file_fails_the_scan(
        self, tree, tmp_path, on_path, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKingfisher(sarif_text="", exit_code=0), monkeypatch)

    def test_the_tools_stderr_is_not_copied_into_the_scans_errors(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner._process_command_response(
            {"returncode": 0, "stdout": "", "stderr": "WARN PLANTED-LINE from a file"}
        )
        assert not any("PLANTED-LINE" in line for line in scanner.errors)

    def test_the_failure_message_names_the_log_and_does_not_quote_it(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 1
        results = tmp_path / "out" / "source" / "kingfisher.sarif"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "stderr.log" in message
        assert "exit code 1" in message
        assert "not quoted" in message

    def test_a_failure_before_the_tool_started_has_no_exit_code(
        self, tree, tmp_path, on_path
    ):
        scanner = _scanner(tree, tmp_path)
        message = scanner._describe_scan_failure(
            ScannerError("boom"), None, tool_started=False
        )
        assert "was not started" in message
        assert "exit code" not in message


class TestDependencyCheck:
    def test_a_missing_binary_is_reported_as_unsatisfied_dependencies(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(ks, "find_executable", lambda cmd: None)
        scanner = _scanner(tree, tmp_path)
        assert scanner.validate_plugin_dependencies() is False

    def test_a_present_binary_satisfies_them(self, tree, tmp_path, on_path):
        scanner = _scanner(tree, tmp_path)
        assert scanner.validate_plugin_dependencies() is True


class TestInstall:
    def test_install_commands_cover_every_published_platform(self, tmp_path):
        from automated_security_helper.utils.tool_downloads import downloadable_tools

        if "kingfisher" not in downloadable_tools():
            pytest.skip("the pinned release table has no kingfisher rows yet")
        scanner = _scanner(tmp_path, tmp_path)
        for platform, arch in [
            ("linux", "amd64"),
            ("linux", "arm64"),
            ("darwin", "amd64"),
            ("darwin", "arm64"),
            ("windows", "amd64"),
            ("windows", "arm64"),
        ]:
            commands = scanner.get_installation_commands(platform, arch)
            assert commands, f"no install command for {platform}/{arch}"
            assert "kingfisher" in str(commands[0])
