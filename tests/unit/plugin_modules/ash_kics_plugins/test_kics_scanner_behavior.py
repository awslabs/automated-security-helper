# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""KicsScanner: the invocation, the severity mapping, the exit status and the install.

The report tests read output shaped like what KICS v2.1.20 wrote for a one-file
Terraform tree that declares a public-read S3 bucket
(``kics scan --report-formats=json,sarif --output-name=kics``). The SARIF and JSON
documents below are that output with the taxonomies, relationships and help links
removed; the expected findings are written out by hand from it, not derived from the
code under test. The scan() tests replace the subprocess with a fake that serves
those documents, so they run on every platform without the binary.

KICS is run from inside a copy of the target that holds no link. The fake records what
the copy holds at the moment it runs (``FakeKics.copies``), which is all the real KICS
could read under ``--path=.``, so a test can say what never reached it.
"""

from __future__ import annotations

import errno
import io
import ipaddress
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import pytest

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.enums import OfflineStrategy
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules import ash_kics_plugins
from automated_security_helper.plugin_modules.ash_kics_plugins import (
    kics_scanner as ks,
)
from automated_security_helper.plugin_modules.ash_kics_plugins.kics_scanner import (
    KicsScanner,
    KicsScannerConfig,
    KicsScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils import scanned_tree
from automated_security_helper.utils.link_exclusions import links_leaving_target
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

pytestmark = pytest.mark.unit

#: (query id, name, KICS severity, rule level in the SARIF, kind in the SARIF, line).
#: The five queries KICS v2.1.20 reported for the captured tree, in its order.
CAPTURED_QUERIES = [
    (
        "38c5ee0d-7f22-4260-ab72-5073048df100",
        "S3 Bucket ACL Allows Read Or Write to All Users",
        "CRITICAL",
        "error",
        "fail",
        3,
    ),
    (
        "f861041c-8c9f-4156-acfc-5e6e524f5884",
        "S3 Bucket Logging Disabled",
        "MEDIUM",
        "warning",
        "fail",
        1,
    ),
    (
        "568a4d22-3517-44a6-a7ad-6a7eed88722c",
        "S3 Bucket Without Versioning",
        "MEDIUM",
        "warning",
        "fail",
        1,
    ),
    (
        "e592a0c5-5bdb-414c-9066-5dba7cdea370",
        "IAM Access Analyzer Not Enabled",
        "LOW",
        "note",
        "fail",
        1,
    ),
    (
        "e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10",
        "Resource Not Using Tags",
        "INFO",
        "none",
        "informational",
        1,
    ),
]

#: What the positive capture must produce: (ruleId, SARIF level, ASH severity, uri, line).
POSITIVE_EXPECTED = [
    ("38c5ee0d-7f22-4260-ab72-5073048df100", "error", "CRITICAL", "main.tf", 3),
    ("f861041c-8c9f-4156-acfc-5e6e524f5884", "warning", "MEDIUM", "main.tf", 1),
    ("568a4d22-3517-44a6-a7ad-6a7eed88722c", "warning", "MEDIUM", "main.tf", 1),
    ("e592a0c5-5bdb-414c-9066-5dba7cdea370", "note", "LOW", "main.tf", 1),
    ("e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10", "none", "INFO", "main.tf", 1),
]


def _sarif_document(queries=CAPTURED_QUERIES, uri: str = "main.tf") -> Dict[str, Any]:
    """The SARIF KICS writes: levels on the rules, none on the results."""
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KICS",
                        "version": "2.1.20",
                        "fullName": "Keeping Infrastructure as Code Secure",
                        "informationUri": "https://www.kics.io/",
                        "rules": [
                            {
                                "id": query_id,
                                "name": name,
                                "shortDescription": {"text": name},
                                "defaultConfiguration": {"level": level},
                            }
                            for query_id, name, _sev, level, _kind, _line in queries
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": query_id,
                        "ruleIndex": index,
                        "kind": kind,
                        "message": {
                            "text": "a captured message",
                            "properties": {"platform": "Terraform"},
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                    }
                    for index, (query_id, _n, _s, _lv, kind, line) in enumerate(queries)
                ],
            }
        ],
    }


def _json_document(queries=CAPTURED_QUERIES) -> Dict[str, Any]:
    """The part of KICS' JSON report ASH reads: each query's id and severity."""
    return {
        "kics_version": "2.1.20",
        "files_scanned": 1,
        "queries": [
            {"query_id": query_id, "query_name": name, "severity": severity}
            for query_id, name, severity, _lv, _k, _ln in queries
        ],
    }


NEGATIVE_SARIF = _sarif_document(queries=[])
NEGATIVE_JSON = _json_document(queries=[])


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


def _copy_listing(root: Path) -> Dict[str, Any]:
    """What the directory ``root`` holds: ``files`` (path to bytes) and ``links``.

    A link is listed and never followed, so a copy that held one shows it.
    """
    files: Dict[str, bytes] = {}
    links: List[str] = []
    for directory, names, filenames in os.walk(root):
        for name in [*names, *filenames]:
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                links.append(relative)
            elif path.is_file():
                files[relative] = path.read_bytes()
    return {"files": files, "links": sorted(links)}


class FakeKics:
    """Stands in for _run_subprocess: records argv, writes the two reports.

    KICS is run from inside a copy of the target, so ``cwd`` is that copy. The fake
    lists what the copy holds as it runs (``copies``), which is everything the real
    KICS could read under ``--path=.``; ``during`` is called with the copy while it
    exists; ``raises`` makes the run fail with that exception, and
    ``sarif_for_copy`` builds the SARIF from the copy's path, for a KICS that wrote
    absolute paths.
    """

    def __init__(
        self,
        sarif: Optional[Dict[str, Any]] | str = None,
        json_report: Optional[Dict[str, Any]] | str = None,
        exit_code: int = 0,
        write_sarif: bool = True,
        write_json: bool = True,
        timed_out: bool = False,
        stderr: str = "",
        sarif_for_copy: Optional[Callable[[Path], Dict[str, Any]]] = None,
        during: Optional[Callable[[Path], None]] = None,
        raises: Optional[BaseException] = None,
    ):
        self.sarif = _sarif_document() if sarif is None else sarif
        self.json_report = _json_document() if json_report is None else json_report
        self.exit_code, self.timed_out, self.stderr = exit_code, timed_out, stderr
        self.write_sarif, self.write_json = write_sarif, write_json
        self.sarif_for_copy, self.during, self.raises = sarif_for_copy, during, raises
        self.calls: List[Dict[str, Any]] = []
        self.copies: List[Optional[Dict[str, Any]]] = []

    @staticmethod
    def _text(value: Any) -> str:
        return value if isinstance(value, str) else json.dumps(value)

    def __call__(self, scanner):
        def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
            self.calls.append(
                {"argv": list(command), "env": env, "timeout": timeout, "cwd": cwd}
            )
            self.copies.append(_copy_listing(Path(cwd)) if cwd is not None else None)
            if self.during is not None and cwd is not None:
                self.during(Path(cwd))
            if self.raises is not None:
                raise self.raises
            out = Path(_flag(command, "--output-path="))
            out.mkdir(parents=True, exist_ok=True)
            sarif = self.sarif
            if self.sarif_for_copy is not None and cwd is not None:
                sarif = self.sarif_for_copy(Path(cwd))
            if self.write_sarif:
                (out / "kics.sarif").write_text(self._text(sarif), encoding="utf-8")
            if self.write_json:
                (out / "kics.json").write_text(
                    self._text(self.json_report), encoding="utf-8"
                )
            scanner.exit_code = self.exit_code
            return {
                "returncode": self.exit_code,
                "stdout": "",
                "stderr": self.stderr,
                "timed_out": self.timed_out,
            }

        return run

    @property
    def argv(self) -> List[str]:
        return self.calls[0]["argv"]


def _flag(argv: List[str], prefix: str) -> Optional[str]:
    """The value of the ``--flag=value`` token starting ``prefix``, or None."""
    for token in argv:
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


def _scanner(
    source: Path,
    tmp_path: Path,
    *,
    output_dir: Optional[Path] = None,
    **options,
) -> KicsScanner:
    output = output_dir or tmp_path / "out"
    return KicsScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=KicsScannerConfig(
            enabled=True, options=KicsScannerConfigOptions(**options)
        ),
    )


def _run(
    scanner: KicsScanner,
    fake: FakeKics,
    monkeypatch,
    target: Optional[Path] = None,
    target_type: str = "source",
):
    monkeypatch.setattr(scanner, "_run_subprocess", fake(scanner))
    return scanner.scan(
        target=Path(target or scanner.context.source_dir), target_type=target_type
    )


@pytest.fixture(autouse=True)
def no_install_table(monkeypatch):
    """The scanner builds without the download table's ``kics`` rows.

    TestPinnedRelease below exercises the real table.
    """
    monkeypatch.setattr(ks, "pinned_tool_install_commands", lambda tool: {})


@pytest.fixture(autouse=True)
def ash_warnings_in_caplog(capture):
    """Route ASH's logger at WARNING into ``caplog`` for every test of this module.

    Several tests read the one warning a run raises, and a few read that it raised
    none. The ``capture`` fixture of tests/unit/conftest.py puts pytest's handlers on
    the logger and sets its level, so a run that warns of nothing is a measurement and
    not the result of a logger that was left at a higher level or that renders to a
    console.
    """
    return capture


@pytest.fixture
def tree(tmp_path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    return src


@pytest.fixture
def kics_install(tmp_path, monkeypatch) -> Path:
    """A ``kics`` on PATH with an ``assets`` directory beside it."""
    bin_dir = tmp_path / "kicsbin"
    (bin_dir / "assets" / "queries").mkdir(parents=True)
    (bin_dir / "assets" / "libraries").mkdir(parents=True)
    binary = bin_dir / "kics"
    binary.write_text("#!/bin/sh\n")
    monkeypatch.setattr(ks, "find_executable", lambda cmd: binary.as_posix())
    return bin_dir


#: A string no file of the scanned tree holds. Every file beside the tree that a link
#: below leads to holds it, so a copy that held one of them, or anything read through
#: a link, would hold it too: the tests count it in what the copy holds.
SENTINEL = "ASH-KICS-OUTSIDE-SENTINEL-7f3a"

#: A backslash, spelled so that no escape sequence is written out in this file.
BACKSLASH = chr(92)


@pytest.fixture(autouse=True)
def temp_root(tmp_path, monkeypatch) -> Path:
    """The directory the copy is made in: this test's own, beside the tree.

    A test then sees only the copies it planted and the one its run made, and the copy
    is outside the scanned directory and the output directory, as it has to be.
    """
    root = tmp_path / "tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", root.as_posix())
    return root


@pytest.fixture
def outside(tmp_path) -> Path:
    """A directory beside the tree, with the files a link in the tree could lead to."""
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "main.tf").write_text(
        f'# {SENTINEL}\nresource "aws_s3_bucket" "o" {{}}\n', encoding="utf-8"
    )
    (outside / "config.yml").write_text(f"a: 1  # {SENTINEL}\n", encoding="utf-8")
    (outside / "notes.txt").write_text(f"{SENTINEL}\n", encoding="utf-8")
    (outside / "dir" / "inner.txt").write_text(f"{SENTINEL}\n", encoding="utf-8")
    return outside


def _link(root: Path, rel: str, leads_to: Path) -> Path:
    """A symbolic link at ``root/rel`` to ``leads_to``, with the directories above it."""
    link = root / rel
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(leads_to, target_is_directory=leads_to.is_dir())
    return link


def _spell_link_as(monkeypatch, link: Path, spelling: Path) -> None:
    """Make ``os.path.realpath`` spell ``link`` as ``spelling``, and nothing else.

    A directory can have a path that ``realpath`` does not fold into its own: a second
    path to it, such as a bind mount, or its name in another case on a
    case-insensitive volume. A test cannot make either on every platform, so the one
    lookup the scanner makes of the link is changed. The link stays what it is, a link
    to the directory, and by device and inode it still leads there.
    """
    real_realpath = os.path.realpath
    named = os.fspath(link)

    def realpath(path, *args, **kwargs):
        if os.fspath(path) == named:
            return os.fspath(spelling)
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(ks.os.path, "realpath", realpath)


def _the_copy(fake: FakeKics) -> Dict[str, Any]:
    """What the copy KICS was run in held when it ran: ``files`` and ``links``."""
    assert len(fake.copies) == 1, "KICS was run once"
    assert fake.copies[0] is not None, "KICS was run in the scanned directory itself"
    return fake.copies[0]


def _sentinels(copy: Dict[str, Any]) -> int:
    """How many times the sentinel is in the files of a copy."""
    return sum(data.count(SENTINEL.encode()) for data in copy["files"].values())


def _listed(scanner: KicsScanner) -> Dict[str, str]:
    """The scanner's ``inputs_not_scanned`` as path to reason."""
    return {
        item["path"]: item["reason"]
        for item in getattr(scanner, "inputs_not_scanned", None) or []
    }


def _warnings(caplog) -> List[str]:
    """The warnings of a run that say input was left out of the copy."""
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.WARNING
        and "left out of the copy" in record.getMessage()
    ]


#: What the directory of a copy made for a kics run starts with: ``ks._COPY_PREFIX``
#: once its run holds a lock on it, and ``ks._UNSWEPT_COPY_PREFIX`` until then, and for
#: good where no lock is taken. A check that no copy is left, or that none is named in a
#: report, has to know both.
COPY_PREFIXES = (ks._COPY_PREFIX, ks._UNSWEPT_COPY_PREFIX)


def _names_a_copy(text: str) -> bool:
    """Whether ``text`` holds the name of a copy made for a kics run, by either prefix."""
    return any(prefix in text for prefix in COPY_PREFIXES)


def _copies_in(directory: Path) -> List[str]:
    """The names in ``directory`` that are copies made for a kics run."""
    return sorted(
        path.name for path in directory.iterdir() if path.name.startswith(COPY_PREFIXES)
    )


def _stale_copy(temp_root: Path, name: str, age_seconds: float) -> Path:
    """A copy a killed run left behind: a directory with a file, last changed long ago."""
    copy = temp_root / name
    copy.mkdir()
    (copy / "main.tf").write_text("left\n", encoding="utf-8")
    then = time.time() - age_seconds
    os.utime(copy, (then, then))
    return copy


class TestCommunityPlugin:
    def test_scanner_is_on_by_default_once_its_module_is_listed(self):
        assert KicsScannerConfig().enabled is True
        assert KicsScannerConfig().name == "kics"

    def test_the_builtin_config_does_not_declare_it(self):
        assert not hasattr(get_default_config().scanners, "kics")

    def test_the_module_exports_the_scanner(self):
        assert ash_kics_plugins.ASH_SCANNERS == [KicsScanner]
        assert ash_kics_plugins.ASH_REPORTERS == []

    def test_there_is_no_option_the_scanned_tree_could_use_to_hide_findings(self):
        """The queries, config and ignore handling are fixed by ASH."""
        own = set(KicsScannerConfigOptions.model_fields) - set(
            ks.ScannerOptionsBase.model_fields
        )
        assert own == set()

    def test_class_variables(self):
        assert KicsScanner.python_only is False
        assert KicsScanner.success_exit_codes == {0}
        # The enum values are lowercase, so a comparison with "UNKNOWN" could not fail.
        assert KicsScanner.offline_strategy is OfflineStrategy.BUNDLED
        assert KicsScanner.offline_strategy is not OfflineStrategy.UNKNOWN

    def test_the_sandbox_requirements_are_the_strict_default_plus_the_two_names(self):
        """No network, no extra path; the one addition is the two variables ASH sets.

        The sandbox passes only the variables it lists, so ``kics_environment``'s two
        have to be named (test_kics_sandbox_requirements.py runs them through it).
        """
        assert KicsScanner.sandbox_requirements == SandboxRequirements(
            env_names=("DISABLE_CRASH_REPORT", "KICS_DESCRIPTIONS_ENDPOINT")
        )
        assert KicsScanner.sandbox_requirements.env_names == ks.KICS_ENV_NAMES


class TestInvocation:
    def test_every_fixed_flag_and_the_scan_path(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        argv = fake.argv
        assert argv[:2] == ["kics", "scan"]
        for expected in (
            "--no-progress",
            "--no-color",
            "--silent",
            "--disable-secrets",
            "--ignore-on-exit=results",
            "--exclude-gitignore",
            "--report-formats=json,sarif",
            "--output-name=kics",
        ):
            assert expected in argv
        # KICS scans its working directory, which is the copy of the target.
        assert argv[-1] == "--path=."
        cwd = fake.calls[0]["cwd"]
        assert cwd is not None, "the run starts in the scanned directory, not a copy"
        assert Path(cwd).resolve() != tree.resolve()

    def test_every_option_is_one_token(self, tree, tmp_path, kics_install, monkeypatch):
        """A value in its own token would be read as the next flag or a path."""
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert all(a.startswith("--") for a in fake.argv[2:])

    @pytest.mark.parametrize(
        "forbidden",
        [
            "--terraform-vars-path",
            "--secrets-regexes-path",
            "--input-data",
            "--payload-path",
            "--enable-openapi-refs",
            "--include-queries",
            "--exclude-queries",
            "--exclude-results",
            "--exclude-severities",
            "--fail-on",
        ],
    )
    def test_flags_that_read_the_tree_or_reach_the_network_are_never_passed(
        self, tree, tmp_path, kics_install, monkeypatch, forbidden
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert not any(
            a == forbidden or a.startswith(f"{forbidden}=") for a in fake.argv
        )

    def test_the_config_is_an_empty_stub_outside_the_tree(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """KICS loads a kics.config from the scanned directory unless told a config."""
        (tree / "kics.config").write_text('{"exclude-paths": ["main.tf"]}')
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        stub = Path(_flag(fake.argv, "--config="))
        assert stub.read_text(encoding="utf-8").strip() == "{}"
        assert not stub.resolve().is_relative_to(tree.resolve())

    def test_the_queries_come_from_the_assets_beside_the_binary(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert (
            _flag(fake.argv, "--queries-path=")
            == (kics_install / "assets" / "queries").as_posix()
        )
        assert (
            _flag(fake.argv, "--libraries-path=")
            == (kics_install / "assets" / "libraries").as_posix()
        )

    def test_the_share_directory_layout_is_found_too(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        root = tmp_path / "prefix"
        (root / "bin").mkdir(parents=True)
        (root / "share" / "kics" / "assets" / "queries").mkdir(parents=True)
        (root / "share" / "kics" / "assets" / "libraries").mkdir(parents=True)
        (root / "bin" / "kics").write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            ks, "find_executable", lambda cmd: (root / "bin" / "kics").as_posix()
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert (
            _flag(fake.argv, "--queries-path=")
            == (root / "share" / "kics" / "assets" / "queries").as_posix()
        )

    def test_a_binary_with_no_assets_fails_the_scan_and_says_why(
        self, tree, tmp_path, monkeypatch
    ):
        bare = tmp_path / "bare"
        bare.mkdir()
        (bare / "kics").write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            ks, "find_executable", lambda cmd: (bare / "kics").as_posix()
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        with pytest.raises(ScannerError, match="queries"):
            _run(scanner, fake, monkeypatch)
        assert fake.calls == []

    def test_the_missing_assets_message_says_how_to_provide_them(
        self, tree, tmp_path, monkeypatch
    ):
        """ASH has no ``kics`` download rows, so ``ash dependencies install --tool kics``
        installs nothing. The message says that ASH does not install KICS, names the
        two places it looks for the assets, and does not send the user to that
        command."""
        bare = tmp_path / "bare"
        bare.mkdir()
        (bare / "kics").write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            ks, "find_executable", lambda cmd: (bare / "kics").as_posix()
        )
        with pytest.raises(ScannerError) as raised:
            _scanner(tree, tmp_path)._assets_dir()
        message = str(raised.value)
        assert "does not install KICS" in message
        assert "bare/assets" in message and "share/kics/assets" in message
        assert "dependencies install" not in message
        assert "--tool kics" not in message

    def test_an_absent_binary_never_reaches_the_tool(self, tree, tmp_path, monkeypatch):
        """The base scan() stops at the dependency check, so nothing is started."""
        monkeypatch.setattr(ks, "find_executable", lambda cmd: None)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        assert _run(scanner, fake, monkeypatch) is False
        assert fake.calls == []

    def test_the_assets_lookup_names_a_missing_binary(
        self, tree, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(ks, "find_executable", lambda cmd: None)
        with pytest.raises(ScannerError, match="not found"):
            _scanner(tree, tmp_path)._assets_dir()

    def test_the_converted_target_is_run_from_a_copy_of_its_own(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics(sarif=NEGATIVE_SARIF, json_report=NEGATIVE_JSON)
        _run(scanner, fake, monkeypatch, target=converted, target_type="converted")
        assert fake.argv[-1] == "--path=."
        assert _the_copy(fake)["files"] == {"x.tf": (converted / "x.tf").read_bytes()}

    def test_ashs_output_directory_inside_the_tree_is_not_copied(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """KICS is never told to leave it out: what it holds is not in the copy.

        A file an earlier run left under it, and the files this run writes there before
        the copy is made, stay out; a file beside it, in the same ``.ash`` directory, is
        the tree's own and is copied.
        """
        output = tree / ".ash" / "ash_output"
        (output / "earlier").mkdir(parents=True)
        (output / "earlier" / "report.sarif").write_text("{}\n", encoding="utf-8")
        (tree / ".ash" / "settings.txt").write_text("kept\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path, output_dir=output)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert sorted(_the_copy(fake)["files"]) == [".ash/settings.txt", "main.tf"]
        assert _flag(fake.argv, "--exclude-paths=") is None

    def test_nothing_is_excluded_when_the_output_directory_is_outside_the_tree(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert _flag(fake.argv, "--exclude-paths=") is None

    def test_a_missing_target_never_reaches_the_tool(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch, target=tmp_path / "gone")
        assert fake.calls == []


class TestTheCopy:
    """KICS is run from inside a copy of the target, made for the run and removed after.

    The fake KICS lists the copy as it runs, which is everything the real tool could
    read under ``--path=.``. The copy is made the way snyk-code's is
    (``SnykCodeScanner._stage_source``): outside the scanned directory and the output
    directory, swept of the copies killed runs left, held by a lock while it is in use,
    removed however the run ends, and never partial.
    """

    def test_the_run_starts_in_a_copy_holding_the_trees_regular_files(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        (tree / "deploy").mkdir()
        (tree / "deploy" / "stack.yaml").write_text("Resources: {}\n", encoding="utf-8")
        fake = FakeKics()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert fake.calls[0]["cwd"] is not None, "KICS ran in the scanned directory"
        assert Path(fake.calls[0]["cwd"]).resolve() != tree.resolve()
        assert _the_copy(fake) == {
            "files": {
                "main.tf": (tree / "main.tf").read_bytes(),
                "deploy/stack.yaml": (tree / "deploy" / "stack.yaml").read_bytes(),
            },
            "links": [],
        }

    def test_no_path_of_the_copy_is_in_the_argument_list_or_the_report(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        fake = FakeKics()

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        copy = fake.calls[0]["cwd"]
        assert copy is not None, "KICS ran in the scanned directory"
        assert fake.argv[-1] == "--path=."
        for text in (" ".join(fake.argv), report.model_dump_json()):
            assert Path(copy).as_posix() not in text
            assert not _names_a_copy(text)

    def test_the_copy_is_made_outside_the_scanned_directory_and_the_output_directory(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        fake = FakeKics()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        cwd = fake.calls[0]["cwd"]
        assert cwd is not None, "KICS ran in the scanned directory"
        copy = Path(cwd).resolve()
        for inside in (tree, tmp_path / "out"):
            assert not copy.is_relative_to(inside.resolve()), (copy, inside)
        assert copy.is_relative_to(temp_root.resolve())
        # A copy a lock holds carries the name a later run's sweep matches (pinned in
        # TestAnotherRunsSweep). Where no lock can be taken, as on Windows, it keeps a
        # name no sweep matches.
        assert copy.name.startswith(("ash-kics-", "ash-unswept-kics-"))

    def test_the_copy_is_removed_when_the_run_ends(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        fake = FakeKics()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        cwd = fake.calls[0]["cwd"]
        assert cwd is not None, "KICS ran in the scanned directory"
        assert not Path(cwd).exists()
        assert _copies_in(temp_root) == []

    @pytest.mark.parametrize(
        "options",
        [
            {"raises": RuntimeError("the tool could not be started")},
            {"exit_code": 126},
            {"write_sarif": False},
            {"sarif": "this is not json"},
        ],
        ids=["the run raised", "an engine error", "no report", "an unreadable report"],
    )
    def test_the_copy_is_removed_when_the_scan_fails(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root, options
    ):
        fake = FakeKics(**options)

        with pytest.raises(ScannerError):
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        cwd = fake.calls[0]["cwd"]
        assert cwd is not None, "KICS ran in the scanned directory"
        assert not Path(cwd).exists()
        assert _copies_in(temp_root) == []

    def test_a_temporary_directory_inside_the_scanned_directory_is_refused(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        inside = tree / "tmp"
        inside.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", inside.as_posix())
        fake = FakeKics()

        with pytest.raises(ScannerError, match="TMPDIR") as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "which is inside the scanned directory" in str(refused.value)
        assert fake.calls == []
        assert _copies_in(inside) == [], "no copy was made there"

    def test_a_temporary_directory_inside_the_output_directory_is_refused(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        inside = tmp_path / "out" / "tmp"
        inside.mkdir(parents=True)
        monkeypatch.setattr(tempfile, "tempdir", inside.as_posix())
        fake = FakeKics()

        with pytest.raises(ScannerError, match="TMPDIR") as refused:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "output directory" in str(refused.value)
        assert fake.calls == []
        assert _copies_in(inside) == [], "no copy was made there"

    def test_a_temporary_directory_inside_the_source_directory_is_refused_on_a_converted_run(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """The converted target is a directory under the output directory.

        The run's own target says nothing of the scan's source directory, which is
        scanned all the same, so a copy made inside it is refused here as it is on the
        source run.
        """
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        inside = tree / "tmp"
        inside.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", inside.as_posix())
        fake = FakeKics()

        with pytest.raises(ScannerError, match="TMPDIR") as refused:
            _run(
                _scanner(tree, tmp_path),
                fake,
                monkeypatch,
                target=converted,
                target_type="converted",
            )

        assert "source directory" in str(refused.value)
        assert fake.calls == []
        assert _copies_in(inside) == [], "no copy was made there"

    def test_control_a_temporary_directory_named_like_the_tree_but_beside_it_is_used(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """``src-copies`` starts with the tree's name and is not inside it."""
        beside = tmp_path / "src-copies"
        beside.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", beside.as_posix())
        fake = FakeKics()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert len(fake.calls) == 1

    def test_a_full_disk_while_copying_is_a_scanner_error(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """KICS must never scan part of the tree and have it reported as the whole."""
        from automated_security_helper.utils.sandbox import fs_guard

        real_open = fs_guard.open_for_write_bytes
        made: List[Path] = []

        class FullDisk:
            def __init__(self, path):
                made.append(Path(path))
                self._handle = real_open(path)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._handle.close()

            def write(self, data):
                raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(ks, "open_for_write_bytes", FullDisk, raising=False)
        fake = FakeKics()

        with pytest.raises(ScannerError, match="No space left on device") as raised:
            _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert "partial tree" in str(raised.value)
        assert fake.calls == [], "KICS was started on part of the tree"
        assert made, "a file of the copy was being written"
        assert not any(path.parent.exists() for path in made), "the copy was removed"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_a_copy_left_by_a_killed_run_is_removed_by_the_next_run(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """A SIGTERM or SIGKILL skips the ``finally`` that removes the copy.

        The next run removes such a copy once no process holds it and it is older than
        the scan timeout. A copy that is too young, one a live run holds, and a
        directory that is not one of these copies are kept.
        """
        import fcntl

        scanner = _scanner(tree, tmp_path)
        timeout = scanner._effective_scan_timeout()
        assert timeout is not None
        stale = _stale_copy(temp_root, "ash-kics-stale", timeout + 60)
        fresh = _stale_copy(temp_root, "ash-kics-fresh", 5)
        held = _stale_copy(temp_root, "ash-kics-held", timeout + 60)
        other = _stale_copy(temp_root, "not-a-kics-copy", timeout + 60)
        held_fd = os.open(held, os.O_RDONLY)
        fcntl.flock(held_fd, fcntl.LOCK_EX)
        fake = FakeKics()

        try:
            _run(scanner, fake, monkeypatch)
        finally:
            os.close(held_fd)

        assert not stale.exists(), "a copy no process holds, past the timeout"
        assert fresh.exists(), "a copy younger than the scan timeout"
        assert held.exists(), "a copy a live run holds"
        assert other.exists(), "not one of kics' copies"
        assert len(fake.calls) == 1

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_the_sweep_leaves_another_users_copies(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        scanner = _scanner(tree, tmp_path)
        real_uid = os.getuid()
        stale = _stale_copy(
            temp_root, "ash-kics-other", scanner._effective_scan_timeout() + 60
        )
        monkeypatch.setattr(ks.os, "getuid", lambda: real_uid + 1)

        _run(scanner, FakeKics(), monkeypatch)

        assert stale.exists(), "a copy another user owns was removed"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_the_sweep_does_not_follow_a_link_named_like_a_copy(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """A link with a copy's name is not a copy: neither it nor its target goes."""
        scanner = _scanner(tree, tmp_path)
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "keep.txt").write_text("keep\n", encoding="utf-8")
        then = time.time() - scanner._effective_scan_timeout() - 60
        os.utime(victim, (then, then))
        link = temp_root / "ash-kics-link"
        link.symlink_to(victim, target_is_directory=True)
        stale = _stale_copy(
            temp_root, "ash-kics-stale", scanner._effective_scan_timeout() + 60
        )
        # ``shutil.rmtree`` refuses a link and ``ignore_errors`` swallows the refusal,
        # so the link and its target survive even a sweep that follows the link. What
        # tells them apart is what the sweep hands to ``rmtree``.
        offered: List[str] = []
        real_rmtree = ks.shutil.rmtree

        def recording_rmtree(path, *args, **kwargs):
            offered.append(Path(os.fspath(path)).name)
            return real_rmtree(path, *args, **kwargs)

        monkeypatch.setattr(ks.shutil, "rmtree", recording_rmtree)

        _run(scanner, FakeKics(), monkeypatch)

        assert not stale.exists(), "the sweep did not remove an old copy"
        assert "ash-kics-stale" in offered, "the sweep's removals were not recorded"
        assert "ash-kics-link" not in offered, "the link was offered for removal"
        assert (victim / "keep.txt").exists()
        assert link.is_symlink()

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_with_no_scan_timeout_a_copy_is_swept_after_an_hour(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        scanner = _scanner(tree, tmp_path, scan_timeout=None)
        assert scanner._effective_scan_timeout() is None
        half = _stale_copy(temp_root, "ash-kics-half", 1801)
        hour = _stale_copy(temp_root, "ash-kics-hour", 3601)

        _run(scanner, FakeKics(), monkeypatch)

        assert half.exists(), "a copy younger than the hour was removed"
        assert not hour.exists(), "a copy older than the hour was kept"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_the_sweep_never_removes_the_scanned_or_output_directory(
        self, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """Both can sit in the temporary directory under a name that starts like a copy's.

        The run makes the output directory look new before it sweeps (it creates its
        work directory there), and the fake KICS creates the report directory again
        after it. So both directories are aged again as the sweep starts, and the
        output directory holds a file of its own: only a directory the sweep spared
        still has it.
        """
        source = temp_root / "ash-kics-source"
        source.mkdir()
        (source / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        output = temp_root / "ash-kics-output"
        (output / "scanners" / "kics" / "source").mkdir(parents=True)
        (output / "kept.txt").write_text("kept\n", encoding="utf-8")
        scanner = _scanner(source, tmp_path, output_dir=output)
        stale = _stale_copy(
            temp_root, "ash-kics-stale", scanner._effective_scan_timeout() + 60
        )
        then = time.time() - scanner._effective_scan_timeout() - 60
        os.utime(source, (then, then))
        os.utime(output, (then, then))
        sweep = ks._sweep_abandoned_copies

        def sweep_with_both_aged(*args, **kwargs):
            os.utime(source, (then, then))
            os.utime(output, (then, then))
            return sweep(*args, **kwargs)

        monkeypatch.setattr(ks, "_sweep_abandoned_copies", sweep_with_both_aged)

        _run(scanner, FakeKics(), monkeypatch)

        assert not stale.exists(), "the sweep did not remove an old copy"
        assert (source / "main.tf").is_file(), "the scanned directory was removed"
        assert (output / "kept.txt").is_file(), "the output directory was removed"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_the_sweep_never_removes_the_source_directory_on_a_converted_run(
        self, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """The converted target is a directory under the output directory.

        The scan's source directory is then no part of what the run was given. It sits
        in the temporary directory under a name that starts like a copy's, owned by
        this user, unlocked and past the age bound, with the output directory outside
        it, and it is still not a copy.
        """
        source = temp_root / "ash-kics-source"
        (source / "sub").mkdir(parents=True)
        (source / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        (source / "sub" / "other.tf").write_text('resource "aws_s3_bucket" "c" {}\n')
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        scanner = _scanner(source, tmp_path)
        before = _copy_listing(source)
        then = time.time() - scanner._effective_scan_timeout() - 60
        os.utime(source, (then, then))

        _run(
            scanner, FakeKics(), monkeypatch, target=converted, target_type="converted"
        )

        assert source.is_dir(), "the source directory was removed"
        assert _copy_listing(source) == before, "the source directory was changed"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
    )
    def test_the_copy_is_held_while_kics_runs(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """The lock another run's sweep checks is taken before KICS starts."""
        import fcntl

        seen: Dict[str, bool] = {}

        def probe(copy: Path) -> None:
            fd = os.open(copy, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen["lockable"] = True
            except BlockingIOError:
                seen["lockable"] = False
            finally:
                os.close(fd)

        _run(_scanner(tree, tmp_path), FakeKics(during=probe), monkeypatch)

        assert seen == {"lockable": False}

    def test_under_a_sandbox_kics_is_granted_the_copy(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """The scope active while KICS runs names the copy as the scan target."""
        from automated_security_helper.utils.sandbox.scope import (
            SandboxScope,
            active_scope,
            sandbox_scope,
        )

        scanner = _scanner(tree, tmp_path)
        seen: Dict[str, Any] = {}

        def probe(copy: Path) -> None:
            seen["scope"] = active_scope()

        fake = FakeKics(during=probe)
        outer = SandboxScope(
            backend=MagicMock(),
            scanner_name="kics",
            requirements=KicsScanner.sandbox_requirements,
            source_dir=tree,
            output_dir=tmp_path / "out",
            results_dir=Path(scanner.results_dir),
            scan_target=tree,
            offline=False,
        )

        with sandbox_scope(outer):
            _run(scanner, fake, monkeypatch)
            after = active_scope()

        assert seen["scope"].scan_target == Path(fake.calls[0]["cwd"])
        assert after is outer, "the grant ends with the run"


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinksLeavingTheTree:
    """A link leaving the tree is left out of the copy and named, whatever it is.

    KICS can read any link, so the copy it is given holds none. Each link is listed in
    ``inputs_not_scanned`` with its path and a reason, and named in one warning for the
    run, and the run goes on and reports what KICS found in the rest.
    """

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("link.tf", "main.tf"),
            ("deploy/link.yml", "config.yml"),
            ("link.json", "notes.txt"),
            ("link.JSON", "notes.txt"),
            ("link.dockerfile", "notes.txt"),
            ("Dockerfile", "notes.txt"),
            ("gone.tf", "missing"),
            ("link.txt", "main.tf"),
            ("link.py", "notes.txt"),
            ("link.tar.gz", "notes.txt"),
            ("link.json.bak", "config.yml"),
            ("lib/python3.12", "notes.txt"),
            ("creds", "dir"),
            ("deep/er/creds.json", "dir"),
            (".venv/lib64", "dir"),
        ],
        ids=[
            "Terraform, any target",
            "nested YAML",
            "JSON name",
            "upper-case extension",
            "dockerfile extension",
            "Dockerfile name",
            "dangling Terraform",
            "Terraform target, text name",
            "Python name",
            "archive name",
            "extension not last",
            "version suffix",
            "directory",
            "directory named for a JSON file",
            "virtual environment directory",
        ],
    )
    def test_a_link_leaving_the_tree_is_left_out_of_the_copy_and_named(
        self,
        tree,
        tmp_path,
        outside,
        kics_install,
        monkeypatch,
        caplog,
        rel,
        leads_to,
    ):
        _link(tree, rel, outside / leads_to)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert copy["links"] == []
        assert list(copy["files"]) == ["main.tf"]
        assert _sentinels(copy) == 0
        assert set(_listed(scanner)) == {rel}
        reason = _listed(scanner)[rel]
        assert reason.startswith("link leaves the scanned tree"), reason
        if (outside / leads_to).is_dir():
            assert "nothing below it was scanned" in reason
        else:
            assert "what it leads to was not scanned" in reason
        (warning,) = _warnings(caplog)
        assert f"{rel!r}" in warning
        assert "1 input of the directory was left out of the copy" in warning
        assert _findings(report) == POSITIVE_EXPECTED

    @pytest.mark.parametrize(
        "rel, leads_to, kind",
        [
            (".venv/bin/python3", "notes.txt", "a virtual environment's interpreter"),
            ("env/bin/python", "notes.txt", "a virtual environment's interpreter"),
            ("env/bin/pypy3.10", "notes.txt", "a virtual environment's interpreter"),
            ("result", "dir", "a Nix result link"),
            ("result-bin", "dir", "a Nix result link"),
            ("bazel-bin", "dir", "a Bazel output link"),
            ("bazel-out", "dir", "a Bazel output link"),
        ],
    )
    def test_a_virtual_environment_nix_and_bazel_link_is_described_plainly(
        self, tree, tmp_path, outside, kics_install, monkeypatch, rel, leads_to, kind
    ):
        _link(tree, rel, outside / leads_to)
        scanner = _scanner(tree, tmp_path)

        _run(scanner, FakeKics(), monkeypatch)

        reason = _listed(scanner)[rel]
        assert reason.startswith("link leaves the scanned tree"), reason
        assert f"it is {kind}, which is not what KICS scans" in reason, reason
        assert "nothing needs to change" in reason, reason
        assert "KICS can read any link" not in reason, reason

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("deep/result", "dir"),
            ("deep/bazel-bin", "dir"),
            ("lib/python3", "notes.txt"),
            ("bin/python-config.json", "notes.txt"),
            ("bin/pythonic", "notes.txt"),
        ],
        ids=[
            "result below the top",
            "bazel link below the top",
            "interpreter name outside a bin directory",
            "interpreter name with an extension",
            "name that only starts like an interpreter",
        ],
    )
    def test_control_any_other_link_is_not_described_as_one_of_the_three(
        self, tree, tmp_path, outside, kics_install, monkeypatch, rel, leads_to
    ):
        _link(tree, rel, outside / leads_to)
        scanner = _scanner(tree, tmp_path)

        _run(scanner, FakeKics(), monkeypatch)

        reason = _listed(scanner)[rel]
        assert "KICS can read any link" in reason, reason
        assert "nothing needs to change" not in reason, reason

    def test_every_link_leaving_the_tree_is_named_not_only_the_first(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        names = ["c/also.tf", "a/first.txt", "b/read.tf", "d/dir-link"]
        _link(tree, "c/also.tf", outside / "main.tf")
        _link(tree, "a/first.txt", outside / "notes.txt")
        _link(tree, "b/read.tf", outside / "main.tf")
        _link(tree, "d/dir-link", outside / "dir")
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        assert sorted(_listed(scanner)) == sorted(names)
        (warning,) = _warnings(caplog)
        assert "4 inputs of the directory were left out of the copy" in warning
        positions = [warning.index(repr(name)) for name in sorted(names)]
        assert positions == sorted(positions), "named in path order"

    @pytest.mark.parametrize(
        "count, words",
        [(1, "1 input of the directory was"), (2, "2 inputs of the directory were")],
    )
    def test_the_warning_counts_in_english(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog, count, words
    ):
        for index in range(count):
            _link(tree, f"link{index}.tf", outside / "main.tf")

        with caplog.at_level(logging.WARNING):
            _run(_scanner(tree, tmp_path), FakeKics(), monkeypatch)

        (warning,) = _warnings(caplog)
        assert f"{words} left out of the copy and not scanned" in warning

    def test_a_run_with_more_than_fifty_links_names_fifty_and_lists_every_one(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        """The one warning stays readable; ``inputs_not_scanned`` holds them all."""
        for index in range(55):
            _link(tree, f"links/l{index:02d}.txt", outside / "notes.txt")
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        assert len(_listed(scanner)) == 55
        (warning,) = _warnings(caplog)
        assert "55 inputs of the directory were left out of the copy" in warning
        assert "'links/l49.txt'" in warning
        assert "'links/l50.txt'" not in warning
        assert "and 5 more, each of them in the scan's inputs_not_scanned" in warning

    def test_control_the_sentinel_check_finds_the_sentinel_in_a_file_of_the_tree(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """What the other tests count: a file of the tree that holds the sentinel."""
        (tree / "inside.txt").write_text(f"{SENTINEL}\n", encoding="utf-8")
        fake = FakeKics()

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert _sentinels(_the_copy(fake)) == 1

    def test_a_tree_holding_no_link_lists_nothing_and_warns_of_nothing(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """The control: ``creds`` is a directory of the tree's own."""
        (tree / "t.yaml").write_text("path: creds/config.json\n", encoding="utf-8")
        (tree / "creds").mkdir()
        (tree / "creds" / "config.json").write_text("{}\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        assert links_leaving_target(tree) == []
        assert _findings(report) == POSITIVE_EXPECTED
        assert len(fake.calls) == 1
        assert _listed(scanner) == {}
        assert _warnings(caplog) == []

    def test_a_value_that_joins_a_path_to_a_linked_directory_reads_nothing_of_it(
        self, tree, tmp_path, outside, kics_install, monkeypatch
    ):
        """``t.yaml`` holds ``creds/config.json``, and ``creds`` leaves the tree."""
        (tree / "t.yaml").write_text("path: creds/config.json\n", encoding="utf-8")
        (outside / "dir" / "config.json").write_text(
            f'{{"s": "{SENTINEL}"}}\n', encoding="utf-8"
        )
        _link(tree, "creds", outside / "dir")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["main.tf", "t.yaml"]
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        assert set(_listed(scanner)) == {"creds"}

    def test_the_converted_target_is_given_a_copy_of_its_own(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        _link(converted, "pkg/link.json", outside / "notes.txt")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch, target=converted, target_type="converted")

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["x.tf"]
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        assert fake.argv[-1] == "--path=."
        assert set(_listed(scanner)) == {"pkg/link.json"}
        (warning,) = _warnings(caplog)
        assert "'pkg/link.json'" in warning

    def test_the_record_belongs_to_the_target_just_scanned(
        self, tree, tmp_path, outside, kics_install, monkeypatch
    ):
        """One instance scans the source, then the converted target, and may return
        before it makes a copy: it must not report the last target's inputs as its own."""
        _link(tree, "link.tf", outside / "main.tf")
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeKics(), monkeypatch)
        assert set(_listed(scanner)) == {"link.tf"}
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True, exist_ok=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')

        _run(
            scanner, FakeKics(), monkeypatch, target=converted, target_type="converted"
        )
        assert _listed(scanner) == {}

        _run(scanner, FakeKics(), monkeypatch)
        assert set(_listed(scanner)) == {"link.tf"}
        empty = tmp_path / "empty"
        empty.mkdir()
        assert scanner.scan(target=empty, target_type="source") is True
        assert _listed(scanner) == {}

    def test_a_file_with_a_second_hard_link_is_left_out_and_named(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        (tree / "other.tf").write_text('resource "aws_s3_bucket" "c" {}\n')
        os.link(tree / "main.tf", tree / "second.tf")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        assert list(_the_copy(fake)["files"]) == ["other.tf"]
        listed = _listed(scanner)
        assert set(listed) == {"main.tf", "second.tf"}
        for reason in listed.values():
            assert reason == (
                "it has more than one hard link, so it was left out of the copy "
                "KICS scans"
            )
        (warning,) = _warnings(caplog)
        assert "2 inputs of the directory were left out of the copy" in warning
        assert "'main.tf'" in warning and "'second.tf'" in warning

    def test_a_file_that_cannot_be_opened_is_left_out_and_named(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        (tree / "locked.tf").write_text('resource "aws_s3_bucket" "c" {}\n')
        real_open = scanned_tree.open_in_scanned_tree

        def opener(path, root):
            if Path(path).name == "locked.tf":
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_open(path, root)

        monkeypatch.setattr(ks, "open_in_scanned_tree", opener, raising=False)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        assert list(_the_copy(fake)["files"]) == ["main.tf"]
        assert _listed(scanner) == {
            "locked.tf": (
                "it could not be opened (PermissionError), so it was left out of the "
                "copy KICS scans"
            )
        }

    @pytest.mark.parametrize("name", ["part.tf", "part.yaml"])
    def test_a_file_that_fails_while_it_is_read_is_left_out_and_not_half_copied(
        self, tree, tmp_path, kics_install, monkeypatch, name
    ):
        (tree / name).write_text("a: 1\n", encoding="utf-8")
        real_open = scanned_tree.open_in_scanned_tree

        class FailsAfterOneChunk(io.RawIOBase):
            def __init__(self):
                self.calls = 0

            def read(self, size=-1):
                self.calls += 1
                if self.calls == 1 and name.endswith(".tf"):
                    return b"# the part read before the failure\n"
                raise OSError(errno.EIO, "Input/output error")

        def opener(path, root):
            if Path(path).name == name:
                return FailsAfterOneChunk()
            return real_open(path, root)

        monkeypatch.setattr(ks, "open_in_scanned_tree", opener, raising=False)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        assert list(_the_copy(fake)["files"]) == ["main.tf"]
        assert _listed(scanner) == {
            name: "it could not be read, so it was left out of the copy KICS scans"
        }

    def test_a_link_leaving_the_tree_under_ashs_output_directory_is_named_too(
        self, tree, tmp_path, outside, kics_install, monkeypatch
    ):
        """A link leaving the tree is left out wherever it is. One that stays inside is
        named only outside ASH's output directory, where the copy leaves out the rest."""
        output = tree / ".ash" / "ash_output"
        (output / "scanners").mkdir(parents=True)
        (output / "scanners" / "real.txt").write_text("ours\n", encoding="utf-8")
        _link(output, "scanners/leak.txt", outside / "notes.txt")
        _link(output, "scanners/inside.txt", output / "scanners" / "real.txt")
        scanner = _scanner(tree, tmp_path, output_dir=output)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert copy["links"] == []
        assert set(_listed(scanner)) == {".ash/ash_output/scanners/leak.txt"}


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinksInsideTheTree:
    """A link that stays inside the tree is not copied: what it leads to is, at its path.

    KICS scans the file there and not under the link's name, so nothing is lost, and the
    link is listed in ``inputs_not_scanned`` with its own reason. The warning counts such
    links and names none of them, unless what a link leads to is not in the copy.
    """

    def test_a_link_to_a_file_is_scanned_at_the_files_own_path_and_listed(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        _link(tree, "inside.tf", tree / "main.tf")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {
            "inside.tf": (
                "a link inside the scanned directory; KICS scans the file it leads "
                "to at its own path, not under this name"
            )
        }
        assert _warnings(caplog) == [], "nothing was left unscanned"
        assert _findings(report) == POSITIVE_EXPECTED

    def test_a_link_to_a_directory_is_scanned_at_the_directorys_own_path_and_listed(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        (tree / "modules").mkdir()
        (tree / "modules" / "m.tf").write_text('resource "aws_s3_bucket" "m" {}\n')
        (tree / "docs").symlink_to("modules", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["main.tf", "modules/m.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {
            "docs": (
                "a link to a directory inside the scanned directory; KICS scans the "
                "files below that directory at their own paths, not under this name"
            )
        }
        assert _warnings(caplog) == []

    @pytest.mark.parametrize(
        "rel, written",
        [
            ("self", "."),
            ("deploy/up", ".."),
            ("deploy/deeper/top", "../.."),
            ("whole", None),
        ],
        ids=[
            "a link to its own directory",
            "a link up one level",
            "a link up two levels",
            "a link written as the directory's absolute path",
        ],
    )
    def test_a_link_to_the_scanned_directory_is_scanned_at_its_own_paths_and_listed(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, rel, written
    ):
        """Everything below the directory is in the copy, so such a link leaves nothing
        out and does not leave the tree."""
        (tree / "deploy" / "deeper").mkdir(parents=True)
        (tree / "deploy" / "stack.yaml").write_text("Resources: {}\n", encoding="utf-8")
        (tree / rel).symlink_to(
            tree if written is None else written, target_is_directory=True
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["deploy/stack.yaml", "main.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {
            rel: (
                "a link to a directory inside the scanned directory; KICS scans the "
                "files below that directory at their own paths, not under this name"
            )
        }
        assert _warnings(caplog) == [], "nothing was left unscanned"
        assert _findings(report) == POSITIVE_EXPECTED

    def test_only_a_link_to_the_directory_above_is_named_in_the_warning(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """A link to the scanned directory is counted, as a link inside it is. One to
        the directory above it leaves the tree, and is named."""
        (tree / "self").symlink_to(".", target_is_directory=True)
        (tree / "parent").symlink_to("..", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        listed = _listed(scanner)
        assert set(listed) == {"self", "parent"}
        assert listed["self"].startswith("a link to a directory inside the scanned")
        assert listed["parent"].startswith("link leaves the scanned tree"), listed
        (warning,) = _warnings(caplog)
        assert "'parent'" in warning
        assert "'self'" not in warning
        assert "1 input of the directory was left out of the copy" in warning
        assert "One link inside the directory was scanned at its target's path." in (
            warning
        )

    def test_a_link_to_the_scanned_directory_under_ashs_output_directory_is_not_listed(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """Like any link that stays inside the tree, it is named only outside ASH's
        output directory, where the copy leaves out the rest."""
        output = tree / ".ash" / "ash_output"
        (output / "scanners").mkdir(parents=True)
        _link(output, "scanners/self", tree)
        scanner = _scanner(tree, tmp_path, output_dir=output)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {}
        assert _warnings(caplog) == []

    @pytest.mark.parametrize(
        "second_path",
        [True, False],
        ids=["a second path to the directory", "the directory's name in another case"],
    )
    def test_a_link_to_the_scanned_directory_is_judged_by_identity_not_spelling(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, second_path
    ):
        """A second path to the directory (a bind mount) or its name in another case on
        a case-insensitive volume is not the spelling ``realpath`` gives the directory.
        A link that leads there still leads to the directory itself: everything below it
        is in the copy, so it leaves nothing out."""
        (tree / "deploy").mkdir()
        (tree / "deploy" / "stack.yaml").write_text("Resources: {}\n", encoding="utf-8")
        link = tree / "same"
        link.symlink_to(tree, target_is_directory=True)
        if second_path:
            spelling = tmp_path / "second-path"
            spelling.symlink_to(tree, target_is_directory=True)
        else:
            spelling = tree.parent / tree.name.upper()
        _spell_link_as(monkeypatch, link, spelling)
        assert os.path.realpath(link) != os.path.realpath(tree), "the spellings differ"
        assert os.path.samefile(link, tree), "the link still leads to the directory"
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["deploy/stack.yaml", "main.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {
            "same": (
                "a link to a directory inside the scanned directory; KICS scans the "
                "files below that directory at their own paths, not under this name"
            )
        }
        assert _warnings(caplog) == [], "nothing was left unscanned"
        assert _findings(report) == POSITIVE_EXPECTED

    def test_only_the_link_above_is_named_when_another_is_spelled_apart(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """A link that leads to the scanned directory is counted, whatever spelling
        ``realpath`` gives it. One to the directory above is another directory, so it
        leaves the tree and is named."""
        same = tree / "same"
        same.symlink_to(tree, target_is_directory=True)
        (tree / "parent").symlink_to("..", target_is_directory=True)
        second = tmp_path / "second-path"
        second.symlink_to(tree, target_is_directory=True)
        _spell_link_as(monkeypatch, same, second)
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        listed = _listed(scanner)
        assert set(listed) == {"same", "parent"}
        assert listed["same"].startswith("a link to a directory inside the scanned")
        assert listed["parent"].startswith("link leaves the scanned tree"), listed
        (warning,) = _warnings(caplog)
        assert "'parent'" in warning
        assert "'same'" not in warning
        assert "1 input of the directory was left out of the copy" in warning
        assert "One link inside the directory was scanned at its target's path." in (
            warning
        )

    def test_a_link_spelled_apart_under_ashs_output_directory_is_not_listed(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """Like any link to the scanned directory, it is named only outside ASH's
        output directory, where the copy leaves out the rest."""
        output = tree / ".ash" / "ash_output"
        (output / "scanners").mkdir(parents=True)
        link = _link(output, "scanners/self", tree)
        second = tmp_path / "second-path"
        second.symlink_to(tree, target_is_directory=True)
        _spell_link_as(monkeypatch, link, second)
        scanner = _scanner(tree, tmp_path, output_dir=output)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert copy["links"] == []
        assert _listed(scanner) == {}
        assert _warnings(caplog) == []

    def test_the_warning_counts_the_links_scanned_at_their_targets_paths(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        _link(tree, "leaves.tf", outside / "main.tf")
        _link(tree, "inside-one.tf", tree / "main.tf")
        _link(tree, "inside-two.tf", tree / "main.tf")
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        assert set(_listed(scanner)) == {"leaves.tf", "inside-one.tf", "inside-two.tf"}
        (warning,) = _warnings(caplog)
        assert "'leaves.tf'" in warning
        assert "inside-one.tf" not in warning and "inside-two.tf" not in warning
        assert "2 links inside the directory were scanned at their targets' paths." in (
            warning
        )

    def test_a_link_that_leads_to_nothing_in_the_copy_is_named_in_the_warning(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        """It stays inside the tree, but there is no file at the path it names."""
        _link(tree, "gone.tf", tree / "nothing.tf")
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        assert _listed(scanner) == {
            "gone.tf": (
                "a link inside the scanned directory that leads to nothing in the "
                "copy, so nothing was scanned through it"
            )
        }
        (warning,) = _warnings(caplog)
        assert "'gone.tf'" in warning
        assert "scanned at" not in warning, "no link was scanned at its target's path"

    def test_a_link_to_a_file_the_copy_left_out_leads_to_nothing_in_the_copy(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        (tree / "a.tf").write_text('resource "aws_s3_bucket" "a" {}\n')
        os.link(tree / "a.tf", tree / "b.tf")
        _link(tree, "l.tf", tree / "a.tf")
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        listed = _listed(scanner)
        assert set(listed) == {"a.tf", "b.tf", "l.tf"}
        assert "leads to nothing in the copy" in listed["l.tf"]
        (warning,) = _warnings(caplog)
        assert "3 inputs of the directory were left out of the copy" in warning

    @pytest.mark.parametrize(
        "rel, leads_to",
        [
            ("chart/files/data.txt", "notes.txt"),
            ("chart/templates/notes.py", "notes.txt"),
            ("chart/charts/dependency", "dir"),
        ],
        ids=["a text file", "a file in templates", "a directory"],
    )
    def test_any_link_below_a_helm_chart_is_left_out_of_the_copy(
        self, tree, tmp_path, outside, kics_install, monkeypatch, rel, leads_to
    ):
        """Helm's loader follows every link below a chart, so none is in the copy."""
        (tree / "chart" / "templates").mkdir(parents=True)
        (tree / "chart" / "Chart.yaml").write_text("name: demo\nversion: 0.1.0\n")
        _link(tree, rel, outside / leads_to)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["chart/Chart.yaml", "main.tf"]
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        assert set(_listed(scanner)) == {rel}

    def test_a_link_in_a_directory_a_chart_links_to_is_left_out_and_the_chart_link_listed(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        """The chart's loader would read ``shared/notes.txt`` as ``chart/templates/notes.txt``.

        The copy holds neither link, so the loader finds a chart with no templates and
        the outside file is not in the copy. ``shared/notes.txt`` is the link that leaves
        the tree and ``chart/templates`` the one that stays inside it.
        """
        (tree / "chart").mkdir()
        (tree / "chart" / "Chart.yaml").write_text("name: demo\nversion: 0.1.0\n")
        (tree / "shared").mkdir()
        (tree / "shared" / "ok.yaml").write_text("a: 1\n", encoding="utf-8")
        _link(tree, "shared/notes.txt", outside / "notes.txt")
        (tree / "chart" / "templates").symlink_to("../shared", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == [
            "chart/Chart.yaml",
            "main.tf",
            "shared/ok.yaml",
        ]
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        listed = _listed(scanner)
        assert set(listed) == {"chart/templates", "shared/notes.txt"}
        assert listed["shared/notes.txt"].startswith("link leaves the scanned tree")
        assert (
            "a link to a directory inside the scanned directory"
            in (listed["chart/templates"])
        )
        (warning,) = _warnings(caplog)
        assert "1 input of the directory was left out of the copy" in warning
        assert "'shared/notes.txt'" in warning
        assert "'chart/templates'" not in warning
        assert "One link inside the directory was scanned at its target's path." in (
            warning
        )


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
class TestLinksReachedThroughLinksInTheTree:
    """A link Helm reaches under another name is left out at its own path.

    Helm's loader follows links to directories, so a chart that holds a link to a
    directory inside the tree reads what that directory holds, a link leaving the
    tree among it, under the chart's own names. The copy holds no link, so the chart's
    loader follows none, and the link leaving the tree is named at the path the walk
    found it, never as another path it could be reached by.
    """

    @pytest.mark.parametrize(
        "name, leads_to",
        [("key.pem", "notes.txt"), ("data", "dir")],
        ids=["a file", "a directory"],
    )
    def test_a_link_in_a_directory_a_chart_links_to_is_named_at_its_own_path(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog, name, leads_to
    ):
        (tree / "chart").mkdir()
        (tree / "chart" / "Chart.yaml").write_text("name: demo\nversion: 0.1.0\n")
        (tree / "shared").mkdir()
        (tree / "shared" / "ok.yaml").write_text("a: 1\n", encoding="utf-8")
        _link(tree, f"shared/{name}", outside / leads_to)
        (tree / "chart" / "files").symlink_to(tree / "shared", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        assert set(_listed(scanner)) == {"chart/files", f"shared/{name}"}
        (warning,) = _warnings(caplog)
        assert f"'shared/{name}'" in warning
        assert "reached as" not in warning

    def test_a_link_two_links_away_from_a_chart_is_named_at_its_own_path(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        (tree / "chart").mkdir()
        (tree / "chart" / "Chart.yaml").write_text("name: demo\nversion: 0.1.0\n")
        (tree / "shared" / "deep").mkdir(parents=True)
        (tree / "shared" / "deep" / "ok.yaml").write_text("a: 1\n", encoding="utf-8")
        (tree / "shared" / "deep" / "key.pem").symlink_to(outside / "notes.txt")
        (tree / "mid").mkdir()
        (tree / "mid" / "deep").symlink_to(
            tree / "shared" / "deep", target_is_directory=True
        )
        (tree / "chart" / "files").symlink_to(tree / "mid", target_is_directory=True)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert copy["links"] == []
        assert _sentinels(copy) == 0
        listed = _listed(scanner)
        assert "shared/deep/key.pem" in listed
        assert listed["shared/deep/key.pem"].startswith("link leaves the scanned tree")
        (warning,) = _warnings(caplog)
        assert "'shared/deep/key.pem'" in warning
        assert "reached as" not in warning


def _is_loopback_endpoint(endpoint: str) -> bool:
    """Whether ``endpoint`` names a loopback address written as an IP literal.

    A host name is not enough: it goes through the resolver, and the point of the
    endpoint is a closed port on this machine.
    """
    host = urlsplit(endpoint).hostname
    if host is None:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class TestWhatKicsSends:
    """KICS v2.1.20 makes three sends of its own, and ASH turns each one off.

    They are the Sentry error reports (KICS v2.1.20, internal/console/kics.go:83,
    :108-123), the full-descriptions request (KICS v2.1.20,
    pkg/scan/post_scan.go:39-47) and the version check (KICS v2.1.20,
    pkg/scan/client.go:74; pkg/descriptions/client.go:193-206). These tests read the
    argument list and the environment ASH hands the child, as FakeKics records them;
    none runs KICS or reads its traffic.
    """

    #: What the operator's environment holds: a DSN, three variables KICS reads its
    #: options and its service address from, a crash-report setting that leaves the
    #: reporter on (``true`` is on), and a name that is nothing to do with KICS.
    PARENT = {
        "SENTRY_DSN": "https://publickey@sentry.example.invalid/1",
        "KICS_QUERIES_PATH": "git::https://example.invalid/queries.git",
        "KICS_LIBRARIES_PATH": "https://example.invalid/libraries.zip",
        "KICS_DESCRIPTIONS_ENDPOINT": "https://example.invalid/descriptions",
        "DISABLE_CRASH_REPORT": "true",
        "UNRELATED_TEST_SETTING": "kept",
    }

    def test_the_environment_drops_the_dsn_and_every_inherited_kics_name(self):
        parent = dict(self.PARENT)
        env = ks.kics_environment(parent)
        assert "SENTRY_DSN" not in env
        assert "KICS_QUERIES_PATH" not in env
        assert "KICS_LIBRARIES_PATH" not in env
        assert env["UNRELATED_TEST_SETTING"] == "kept"
        assert parent == self.PARENT, "the mapping it was given is left as it was"

    def test_the_environment_sets_the_two_switches_whatever_the_parent_held(self):
        env = ks.kics_environment(self.PARENT)
        # The parent's "true" would have left the reporter on.
        assert env["DISABLE_CRASH_REPORT"] == "false"
        assert env["KICS_DESCRIPTIONS_ENDPOINT"] == ks.CLOSED_DESCRIPTIONS_ENDPOINT
        # Removing the prefix did not take the endpoint with it, and left no other.
        assert [name for name in env if name.startswith("KICS_")] == [
            "KICS_DESCRIPTIONS_ENDPOINT"
        ]

    def test_a_parent_holding_none_of_them_gets_the_two_switches_too(self):
        assert ks.kics_environment({}) == {
            "DISABLE_CRASH_REPORT": "false",
            "KICS_DESCRIPTIONS_ENDPOINT": ks.CLOSED_DESCRIPTIONS_ENDPOINT,
        }

    @pytest.mark.parametrize(
        "name", ["sentry_dsn", "Sentry_Dsn", "kics_queries_path", "Kics_Config"]
    )
    def test_names_are_compared_in_upper_case(self, name):
        """Windows folds the case of a variable's name, so a spelling is the same one."""
        env = ks.kics_environment({name: "x", "UNRELATED_TEST_SETTING": "kept"})
        assert name not in env
        assert env["UNRELATED_TEST_SETTING"] == "kept"

    @pytest.mark.parametrize("name", ["disable_crash_report", "Disable_Crash_Report"])
    def test_a_crash_report_setting_in_another_case_is_removed_not_left_beside_ours(
        self, name
    ):
        """Where the case of a name is folded, ``true`` here would be the same variable
        as ASH's and leave the reporter on; elsewhere it is a second name beside ours."""
        env = ks.kics_environment({name: "true", "UNRELATED_TEST_SETTING": "kept"})
        assert name not in env
        assert env["DISABLE_CRASH_REPORT"] == "false"
        assert [n for n in env if n.upper() == "DISABLE_CRASH_REPORT"] == [
            "DISABLE_CRASH_REPORT"
        ]
        assert env["UNRELATED_TEST_SETTING"] == "kept"

    def test_control_an_upper_case_descriptions_endpoint_gives_way_to_ours(self):
        env = ks.kics_environment(
            {"KICS_DESCRIPTIONS_ENDPOINT": "https://example.invalid/descriptions"}
        )
        assert env["KICS_DESCRIPTIONS_ENDPOINT"] == ks.CLOSED_DESCRIPTIONS_ENDPOINT
        assert [n for n in env if n.upper() == "KICS_DESCRIPTIONS_ENDPOINT"] == [
            "KICS_DESCRIPTIONS_ENDPOINT"
        ]

    def test_control_a_mixed_case_descriptions_endpoint_gives_way_to_ours(self):
        env = ks.kics_environment(
            {"Kics_Descriptions_Endpoint": "https://example.invalid/descriptions"}
        )
        assert "Kics_Descriptions_Endpoint" not in env
        assert env["KICS_DESCRIPTIONS_ENDPOINT"] == ks.CLOSED_DESCRIPTIONS_ENDPOINT
        assert [n for n in env if n.upper() == "KICS_DESCRIPTIONS_ENDPOINT"] == [
            "KICS_DESCRIPTIONS_ENDPOINT"
        ]

    def test_the_scan_starts_kics_with_that_environment(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        for name, value in self.PARENT.items():
            monkeypatch.setenv(name, value)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        env = fake.calls[0]["env"]
        assert env is not None, "an environment of its own, not the parent's"
        # By its names: a failure would print the whole environment.
        names = set(env)
        assert "SENTRY_DSN" not in names
        assert "KICS_QUERIES_PATH" not in names
        assert "KICS_LIBRARIES_PATH" not in names
        assert env["UNRELATED_TEST_SETTING"] == "kept"
        assert env["DISABLE_CRASH_REPORT"] == "false"
        assert env["KICS_DESCRIPTIONS_ENDPOINT"] == ks.CLOSED_DESCRIPTIONS_ENDPOINT

    def test_the_argument_list_turns_the_full_descriptions_request_off(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        _run(scanner, fake, monkeypatch)
        assert "--disable-full-descriptions" in fake.argv

    @pytest.mark.parametrize(
        "endpoint,loopback",
        [
            ("http://127.0.0.1:9", True),
            ("http://[::1]:9", True),
            ("http://192.0.2.1:9", False),
            ("http://localhost:9", False),
            ("https://example.invalid", False),
        ],
    )
    def test_control_the_loopback_check_tells_the_cases_apart(self, endpoint, loopback):
        """The predicate below can fail: a public address, a name and a bare host."""
        assert _is_loopback_endpoint(endpoint) is loopback

    def test_the_endpoint_ash_sets_is_a_loopback_address_on_the_discard_port(self):
        endpoint = ks.kics_environment({})["KICS_DESCRIPTIONS_ENDPOINT"]
        assert _is_loopback_endpoint(endpoint), endpoint
        assert urlsplit(endpoint).port == 9, "the discard port, closed on a normal host"

    def test_the_network_row_declares_the_vendor_sends_and_how_each_is_turned_off(self):
        """The register row declares what KICS would send its vendor, and says how ASH
        turns each send off.

        The row is what the off-host table of config/plugin_module_trust.py is held to
        (tests/unit/config/test_off_host_plugin_modules_from_repo_config.py reads it),
        so it names the send even though ASH switches it off: the switches follow
        KICS v2.1.20's source and the binary's traffic was not captured. The sandbox
        grants no network, which is why the row says what differs between the runs.
        """
        network = vars(KicsScanner)["operational_facets"].network
        assert network.fetch_kind is opsf.FetchKind.CONTENT_FETCH
        assert network.fetches == (opsf.Fetched.VENDOR_REPORT,)
        assert network.sandbox_network is opsf.SandboxNetwork.NONE
        assert network.sandbox_tension and "off by default" in network.sandbox_tension
        for token in (
            ks.CRASH_REPORT_ENV,
            ks.SENTRY_DSN_ENV,
            "--disable-full-descriptions",
            ks.DESCRIPTIONS_ENDPOINT_ENV,
            urlsplit(ks.CLOSED_DESCRIPTIONS_ENDPOINT).netloc,
        ):
            assert token in network.source, token


class TestReport:
    def test_the_positive_capture_is_rated_per_query_and_located(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKics(), monkeypatch)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_negative_control_the_clean_capture_has_no_findings(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner,
            FakeKics(sarif=NEGATIVE_SARIF, json_report=NEGATIVE_JSON),
            monkeypatch,
        )
        assert _findings(report) == []

    @pytest.mark.parametrize(
        "kics_severity,rule_level,ash_severity,level",
        [
            ("CRITICAL", "error", "CRITICAL", "error"),
            ("HIGH", "error", "HIGH", "error"),
            ("MEDIUM", "warning", "MEDIUM", "warning"),
            ("LOW", "note", "LOW", "note"),
            ("INFO", "none", "INFO", "none"),
            ("TRACE", "none", "INFO", "none"),
        ],
    )
    def test_every_kics_severity_row(
        self,
        tree,
        tmp_path,
        kics_install,
        monkeypatch,
        kics_severity,
        rule_level,
        ash_severity,
        level,
    ):
        """HIGH and CRITICAL share the SARIF ``error``; the JSON report tells them apart."""
        queries = [("q-1", "Q", kics_severity, rule_level, "fail", 7)]
        scanner = _scanner(tree, tmp_path)
        report = _run(
            scanner,
            FakeKics(
                sarif=_sarif_document(queries), json_report=_json_document(queries)
            ),
            monkeypatch,
        )
        assert _findings(report) == [("q-1", level, ash_severity, "main.tf", 7)]

    def test_level_and_severity_agree_on_every_result(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKics(), monkeypatch)
        expected = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "none",
        }
        for result in report.get_all_results():
            severity = result.properties.issue_severity
            assert getattr(result.level, "value", result.level) == expected[severity]

    def test_results_are_marked_as_iac_findings_and_info_is_informational(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        # KICS' own kind says the opposite of each query's severity, so the kinds read
        # back are the ones ASH gives.
        opposite = [
            (
                query_id,
                name,
                severity,
                level,
                "informational" if kind == "fail" else "fail",
                line,
            )
            for query_id, name, severity, level, kind, line in CAPTURED_QUERIES
        ]
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKics(sarif=_sarif_document(opposite)), monkeypatch)
        kinds = [getattr(r.kind, "value", r.kind) for r in report.get_all_results()]
        assert kinds == ["fail", "fail", "fail", "fail", "informational"]
        for result in report.get_all_results():
            assert "iac" in result.properties.tags

    def test_the_report_survives_a_round_trip_through_the_sarif_model(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKics(), monkeypatch)
        again = SarifReport.model_validate_json(
            report.model_dump_json(exclude_none=True, by_alias=True)
        )
        assert _findings(again) == POSITIVE_EXPECTED

    @pytest.mark.parametrize(
        "broken",
        [
            pytest.param("not json", id="not-json"),
            pytest.param("[1, 2]", id="not-an-object"),
            pytest.param({"queries": "x"}, id="queries-not-a-list"),
        ],
    )
    def test_an_unreadable_json_report_rates_each_result_from_its_rule_level(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, broken
    ):
        """``error`` cannot tell CRITICAL from HIGH, so it errs to CRITICAL."""
        scanner = _scanner(tree, tmp_path)
        with caplog.at_level("WARNING"):
            report = _run(scanner, FakeKics(json_report=broken), monkeypatch)
        assert [f[2] for f in _findings(report)] == [
            "CRITICAL",
            "MEDIUM",
            "MEDIUM",
            "LOW",
            "INFO",
        ]
        if isinstance(broken, str):
            assert "JSON report" in caplog.text

    def test_a_missing_json_report_falls_back_the_same_way(
        self, tree, tmp_path, kics_install, monkeypatch, caplog
    ):
        scanner = _scanner(tree, tmp_path)
        with caplog.at_level("WARNING"):
            report = _run(scanner, FakeKics(write_json=False), monkeypatch)
        assert _findings(report)[0][2] == "CRITICAL"
        assert "JSON report" in caplog.text

    def test_a_query_missing_from_the_json_report_uses_its_rule_level(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        partial = _json_document(CAPTURED_QUERIES[1:])
        scanner = _scanner(tree, tmp_path)
        report = _run(scanner, FakeKics(json_report=partial), monkeypatch)
        # The first query is absent from the table: its rule says ``error``.
        assert _findings(report)[0][2] == "CRITICAL"
        assert _findings(report)[1][2] == "MEDIUM"

    def test_a_malformed_sarif_report_fails_the_scan(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKics(sarif="this is not json"), monkeypatch)

    def test_an_empty_sarif_report_fails_the_scan(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKics(sarif=""), monkeypatch)


class TestReportPaths:
    """Findings are reported at the real tree's paths, never at the copy's.

    KICS is run from inside the copy with ``--path=.``, so it writes paths relative to
    the copy's root, which is the target's own. A path that names the copy anyway, in
    either spelling the copy's directory has, is changed to name the target.
    """

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    @pytest.mark.parametrize("spelling", ["as made", "resolved"])
    def test_a_path_that_names_the_copy_is_given_the_trees_path(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root, spelling
    ):
        """The temporary directory is a link here, so the copy has two spellings."""
        link = tmp_path / "tmp-link"
        link.symlink_to(temp_root, target_is_directory=True)
        monkeypatch.setattr(tempfile, "tempdir", link.as_posix())
        (tree / "deploy").mkdir()
        (tree / "deploy" / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')

        def written(copy: Path) -> Dict[str, Any]:
            named = copy if spelling == "as made" else Path(os.path.realpath(copy))
            return _sarif_document(uri=f"{named.as_posix()}/deploy/main.tf")

        fake = FakeKics(sarif_for_copy=written)

        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)

        assert [finding[3] for finding in _findings(report)] == [
            f"{tree.as_posix()}/deploy/main.tf"
        ] * 5
        assert not _names_a_copy(report.model_dump_json())

    def test_a_message_that_names_the_copy_names_the_tree_instead(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        def written(copy: Path) -> Dict[str, Any]:
            document = _sarif_document()
            document["runs"][0]["results"][0]["message"]["text"] = (
                f"see {copy.as_posix()}/main.tf"
            )
            return document

        report = _run(
            _scanner(tree, tmp_path), FakeKics(sarif_for_copy=written), monkeypatch
        )

        dumped = report.model_dump_json()
        assert f"see {tree.as_posix()}/main.tf" in dumped
        assert not _names_a_copy(dumped)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
    )
    def test_a_path_in_the_longer_spelling_of_the_copy_is_given_the_trees_path(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """The temporary directory is a link to a directory that repeats the link's own
        path below another one, as /var is a link to /private/var on macOS, so the
        copy's as-made spelling is a part of its resolved one."""
        holder = Path(f"{tmp_path.as_posix()}/under{tmp_path.as_posix()}/tmp-link")
        holder.mkdir(parents=True)
        link = tmp_path / "tmp-link"
        link.symlink_to(holder, target_is_directory=True)
        monkeypatch.setattr(tempfile, "tempdir", link.as_posix())
        (tree / "deploy").mkdir()
        (tree / "deploy" / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        spellings: List[tuple] = []

        def written(copy: Path) -> Dict[str, Any]:
            made = copy.as_posix()
            resolved = Path(os.path.realpath(copy)).as_posix()
            spellings.append((made, resolved))
            document = _sarif_document(uri=f"{resolved}/deploy/main.tf")
            results = document["runs"][0]["results"]
            results[0]["message"]["text"] = f"see {made}/main.tf"
            results[1]["message"]["text"] = f"in {resolved}"
            return document

        report = _run(
            _scanner(tree, tmp_path), FakeKics(sarif_for_copy=written), monkeypatch
        )

        ((made, resolved),) = spellings
        assert made != resolved and made in resolved, spellings
        assert [finding[3] for finding in _findings(report)] == [
            f"{tree.as_posix()}/deploy/main.tf"
        ] * 5
        dumped = report.model_dump_json()
        assert f"see {tree.as_posix()}/main.tf" in dumped
        assert f'"in {tree.as_posix()}"' in dumped
        assert not _names_a_copy(dumped)

    @pytest.mark.parametrize(
        "text",
        ["/elsewhere{copy}/main.tf", "{copy}-old/main.tf"],
        ids=["inside a longer path", "the start of a longer name"],
    )
    def test_a_longer_path_that_holds_the_copys_path_is_left_as_it_is(
        self, tree, tmp_path, kics_install, monkeypatch, text
    ):
        """It is another path, not the copy's, so it does not name the tree."""
        named: List[str] = []

        def written(copy: Path) -> Dict[str, Any]:
            named.append(text.format(copy=copy.as_posix()))
            document = _sarif_document()
            document["runs"][0]["results"][0]["message"]["text"] = named[0]
            return document

        report = _run(
            _scanner(tree, tmp_path), FakeKics(sarif_for_copy=written), monkeypatch
        )

        assert named[0] in report.model_dump_json()

    @pytest.mark.parametrize(
        "text",
        [
            "see {copy}.",
            "see {copy}. It names the file.",
            "(see {copy}.)",
            "see {copy}...",
        ],
        ids=["end-of-message", "end-of-sentence", "in-parentheses", "ellipsis"],
    )
    def test_a_copy_path_that_ends_a_sentence_names_the_tree_instead(
        self, tree, tmp_path, kics_install, monkeypatch, text
    ):
        """A period after the copy's path ends a sentence, as in a message that ends on
        a path, and does not start a longer name, so the path is the copy's own. So do
        several periods with no name character after them, an ellipsis (a control: it
        passes with the check that read only one period)."""

        def written(copy: Path) -> Dict[str, Any]:
            document = _sarif_document()
            document["runs"][0]["results"][0]["message"]["text"] = text.format(
                copy=copy.as_posix()
            )
            return document

        report = _run(
            _scanner(tree, tmp_path), FakeKics(sarif_for_copy=written), monkeypatch
        )

        dumped = report.model_dump_json()
        assert text.format(copy=tree.as_posix()) in dumped
        assert not _names_a_copy(dumped)

    @pytest.mark.parametrize(
        "text",
        ["{copy}.old/main.tf", "{copy}.tf", "see {copy}.d", "{copy}..old/main.tf"],
        ids=["dotted-name", "file-extension", "single-letter", "double-period"],
    )
    def test_a_longer_name_that_starts_with_the_copys_path_and_a_dot_is_left_as_it_is(
        self, tree, tmp_path, kics_install, monkeypatch, text
    ):
        """Control: a name character after the period, or after a run of periods, makes
        it another name, as one after a hyphen does, so the text does not name the
        tree.

        Fails at the base for ``double-period`` alone: a second period hid the name
        character from the check, and the path was rewritten to the tree's.
        """
        named: List[str] = []

        def written(copy: Path) -> Dict[str, Any]:
            named.append(text.format(copy=copy.as_posix()))
            document = _sarif_document()
            document["runs"][0]["results"][0]["message"]["text"] = named[0]
            return document

        report = _run(
            _scanner(tree, tmp_path), FakeKics(sarif_for_copy=written), monkeypatch
        )

        assert named[0] in report.model_dump_json()

    def test_a_finding_in_the_converted_target_is_located_by_an_absolute_path(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """ASH reads the converted target's results as absolute paths below it."""
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        fake = FakeKics(sarif=_sarif_document(uri="x.tf"))

        report = _run(
            _scanner(tree, tmp_path),
            fake,
            monkeypatch,
            target=converted,
            target_type="converted",
        )

        expected = (converted / "x.tf").absolute().as_posix()
        assert [finding[3] for finding in _findings(report)] == [expected] * 5

    @pytest.mark.parametrize("uri", ["/elsewhere/x.tf", "file:///elsewhere/x.tf"])
    def test_control_a_location_that_is_not_a_relative_path_is_left_as_it_is(
        self, tree, tmp_path, kics_install, monkeypatch, uri
    ):
        converted = tmp_path / "out" / "converted"
        converted.mkdir(parents=True)
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        fake = FakeKics(sarif=_sarif_document(uri=uri))

        report = _run(
            _scanner(tree, tmp_path),
            fake,
            monkeypatch,
            target=converted,
            target_type="converted",
        )

        assert [finding[3] for finding in _findings(report)] == [uri] * 5


@pytest.mark.skipif(
    sys.platform == "win32", reason="the paths here climb with POSIX separators"
)
class TestAFileThatNamesAPathOutside:
    """A JSON or YAML value can name a path outside the tree with no link at all.

    KICS' file resolver joins a string value to the directory of the file that holds it
    and opens the result, so ``../../outside/notes.txt`` in ``deploy/t.yaml`` reads a
    file beside the tree. Before such a file is copied ASH reads it, and it is left out
    and listed when a string value in it, joined to the file's directory and
    normalized, is a path outside the tree that exists. The list names the file, never
    the value.
    """

    REASON = (
        "it names a path outside the scanned directory, so it was left out of the "
        "copy KICS scans"
    )

    #: ``../..`` with each dot written as an escape, as a JSON string and as a
    #: double-quoted YAML scalar write it.
    JSON_ESCAPED = (
        '{"path": "'
        + (BACKSLASH + "u002e") * 2
        + "/"
        + (BACKSLASH + "u002e") * 2
        + '/outside/notes.txt"}\n'
    )
    YAML_ESCAPED = (
        'path: "'
        + (BACKSLASH + "x2e") * 2
        + "/"
        + (BACKSLASH + "x2e") * 2
        + '/outside/notes.txt"\n'
    )

    @staticmethod
    def _plant(tree: Path, name: str, data: str | bytes) -> None:
        path = tree / "deploy" / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))

    @staticmethod
    def _stream(count: int, last: str | None = None, depth: int = 30) -> str:
        """``count`` YAML documents of one shape, each with values of its own.

        Document ``n`` is a flow sequence nested ``depth`` deep that holds ``doc-n``,
        ``first-n`` and ``second-n``; ``last``, when given, takes the place of the last
        document's ``second``. A value is read only if every node above it is, so the
        deeper it is nested the less a node skipped by mistake can go unnoticed.
        """
        documents = []
        for index in range(count):
            second = f"second-{index}"
            if last is not None and index == count - 1:
                second = last
            values = f"doc-{index}, first-{index}, {second}"
            documents.append(f"---\n{'[' * depth}{values}{']' * depth}\n")
        return "".join(documents)

    @pytest.mark.parametrize(
        "name, data",
        [
            ("t.yaml", "path: ../../outside/notes.txt\n"),
            ("t.yml", "- ../../outside/notes.txt\n"),
            ("t.YAML", "path: ../../outside/notes.txt\n"),
            ("t.json", '{"path": "../../outside/notes.txt"}\n'),
            ("t.Json", '{"a": ["b", {"c": "../../outside/notes.txt"}]}\n'),
            ("t.yaml", "{path: ../../outside/notes.txt}\n"),
            ("t.yaml", "a: 1\n---\npath: ../../outside/notes.txt\n"),
            ("t.yaml", "path: !Ref ../../outside/notes.txt\n"),
            ("t.yaml", "base: &p ../../outside/notes.txt\nagain: *p\n"),
            ("t.yaml", "path: ../../outside/notes.txt\n".encode("utf-16")),
            ("t.json", JSON_ESCAPED),
            ("t.yaml", YAML_ESCAPED),
        ],
        ids=[
            "YAML mapping",
            "YAML list, .yml",
            "upper-case extension",
            "JSON object",
            "JSON nested, mixed-case extension",
            "YAML flow mapping",
            "second YAML document",
            "CloudFormation-style tag",
            "YAML anchor and alias",
            "UTF-16",
            "JSON escapes",
            "YAML escapes",
        ],
    )
    def test_a_file_naming_a_path_outside_is_left_out_and_listed_by_its_own_name(
        self,
        tree,
        tmp_path,
        outside,
        kics_install,
        monkeypatch,
        caplog,
        name,
        data,
    ):
        self._plant(tree, name, data)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert _sentinels(copy) == 0
        assert _listed(scanner) == {f"deploy/{name}": self.REASON}
        (warning,) = _warnings(caplog)
        assert f"'deploy/{name}'" in warning
        assert "outside/notes.txt" not in warning, "the warning names the file only"

    def test_every_value_of_every_document_of_a_long_stream_is_read(self):
        """Each document is read on its own, whatever came before it.

        A node is known by its id, and only objects alive at the same time have ids of
        their own. The composer lets go of a document once it has yielded it, so a
        later document is composed in the memory an earlier one has left, and its nodes
        can be given the ids of the earlier ones. A set of ids kept from one document
        to the next would take such a node for one already read and skip it with
        everything below it. The third document is the first that can be given the ids
        of another, so this stream holds many.
        """
        count = 300
        expected = [
            value
            for index in range(count)
            for value in (f"doc-{index}", f"first-{index}", f"second-{index}")
        ]

        read = list(ks._yaml_strings(self._stream(count).encode("utf-8")))

        missing = set(expected) - set(read)
        assert not missing, f"{len(missing)} of {len(expected)} values were not read"
        assert sorted(read) == sorted(expected)

    def test_a_late_document_naming_a_path_outside_leaves_its_file_out_and_listed(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog
    ):
        """Only the last of many documents names a path outside the tree.

        The documents before it hold values of their own, none of which climbs, so the
        file is left out only if the last document is read as the first would be.
        """
        self._plant(tree, "t.yaml", self._stream(300, last="../../outside/notes.txt"))
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert _sentinels(copy) == 0
        assert _listed(scanner) == {"deploy/t.yaml": self.REASON}
        (warning,) = _warnings(caplog)
        assert "'deploy/t.yaml'" in warning
        assert "outside/notes.txt" not in warning, "the warning names the file only"

    def test_a_file_at_the_top_of_the_tree_is_judged_from_there(
        self, tree, tmp_path, outside, kics_install, monkeypatch
    ):
        (tree / "t.yaml").write_text("path: ../outside/notes.txt\n", encoding="utf-8")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        assert list(_the_copy(fake)["files"]) == ["main.tf"]
        assert _listed(scanner) == {"t.yaml": self.REASON}

    def test_a_value_that_reaches_a_sibling_of_the_copy_is_caught_in_the_copys_frame(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """KICS opens the file in the copy, which sits beside the other directories of
        the temporary directory; from ``deploy``, ``../../victim/secret.txt`` reaches
        one of them, and nothing of that name exists beside the tree."""
        (temp_root / "victim").mkdir()
        (temp_root / "victim" / "secret.txt").write_text(f"{SENTINEL}\n")
        self._plant(tree, "t.yaml", "path: ../../victim/secret.txt\n")
        assert not (tmp_path / "victim").exists()
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert list(copy["files"]) == ["main.tf"]
        assert _sentinels(copy) == 0
        assert _listed(scanner) == {"deploy/t.yaml": self.REASON}

    @pytest.mark.parametrize(
        "name, data",
        [
            ("t.yaml", "path: ../main.tf\n"),
            ("t.yaml", "path: ../../nonexistent/notes.txt\n"),
            ("t.json", '{"../../outside/notes.txt": 1}\n'),
            ("t.yaml", "../../outside/notes.txt: 1\n"),
            ("t.yaml", "a: [../../outside/notes.txt\n"),
            ("t.json", '{"path": "../../outside/notes.txt"\n'),
            ("t.txt", "path: ../../outside/notes.txt\n"),
            ("t.tf", 'variable "p" { default = "../../outside/notes.txt" }\n'),
            ("t.yaml.bak", "path: ../../outside/notes.txt\n"),
            ("t.yaml", "path: .../x\nother: a..b/c\n"),
            ("t.yaml", "no: dots here\n"),
        ],
        ids=[
            "climbs and stays inside the tree",
            "names nothing that exists",
            "a JSON key is not a value",
            "a YAML key is not a value",
            "YAML that cannot be parsed",
            "JSON that cannot be parsed",
            "another extension",
            "Terraform",
            "extension not last",
            "dots that are not a parent directory",
            "no dots at all",
        ],
    )
    def test_control_a_file_that_names_no_path_outside_is_copied_whole(
        self, tree, tmp_path, outside, kics_install, monkeypatch, caplog, name, data
    ):
        self._plant(tree, name, data)
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch)

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == [f"deploy/{name}", "main.tf"]
        assert copy["files"][f"deploy/{name}"] == (tree / "deploy" / name).read_bytes()
        assert _listed(scanner) == {}
        assert _warnings(caplog) == []

    def test_control_a_value_written_as_an_absolute_path_is_joined_under_the_directory(
        self, tree, tmp_path, outside, kics_install, monkeypatch
    ):
        """KICS joins it as Go's ``filepath.Join`` does, so a value that spells the
        file beside the tree with its full path names a path below ``deploy``, which
        is no reason to leave the file out."""
        self._plant(
            tree, "t.yaml", f"path: {outside.as_posix()}/../outside/notes.txt\n"
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        assert sorted(_the_copy(fake)["files"]) == ["deploy/t.yaml", "main.tf"]
        assert _listed(scanner) == {}

    def test_the_limit_is_sixteen_mebibytes(self):
        assert ks._VALUE_CHECK_LIMIT == 16 * 1024 * 1024

    def test_a_file_over_the_limit_is_left_out_unchecked_and_one_at_it_is_checked(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        monkeypatch.setattr(ks, "_VALUE_CHECK_LIMIT", 64, raising=False)
        self._plant(tree, "exact.yaml", "k: " + "v" * 60 + "\n")
        self._plant(tree, "big.yaml", "k: " + "v" * 61 + "\n")
        self._plant(tree, "big.tf", "# " + "v" * 100 + "\n")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        _run(scanner, fake, monkeypatch)

        assert sorted(_the_copy(fake)["files"]) == [
            "deploy/big.tf",
            "deploy/exact.yaml",
            "main.tf",
        ]
        listed = _listed(scanner)
        assert set(listed) == {"deploy/big.yaml"}
        reason = listed["deploy/big.yaml"]
        assert reason.startswith("it is over "), reason
        assert (
            "so ASH did not check whether it names a path outside the scanned directory"
        ) in reason
        assert reason.endswith("so it was left out of the copy KICS scans"), reason


class TestExitStatus:
    def test_zero_is_a_success_with_findings(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        """--ignore-on-exit=results makes "found something" exit 0."""
        scanner = _scanner(tree, tmp_path)
        _run(scanner, FakeKics(exit_code=0), monkeypatch)
        assert scanner._exit_code_accepted()

    @pytest.mark.parametrize("code", [1, 20, 50, 60, 70, 126, 130, 137])
    def test_any_other_exit_fails_the_scan_even_with_a_report_on_disk(
        self, tree, tmp_path, kics_install, monkeypatch, code
    ):
        """126 is KICS' engine error; 20 to 60 would mean the flag was lost."""
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKics(exit_code=code), monkeypatch)

    def test_a_run_that_wrote_no_report_fails_the_scan(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        with pytest.raises(ScannerError):
            _run(scanner, FakeKics(write_sarif=False), monkeypatch)

    def test_a_report_left_by_an_earlier_run_is_removed_before_the_next_one(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path)
        first = FakeKics()
        _run(scanner, first, monkeypatch)
        out = Path(_flag(first.argv, "--output-path="))
        assert (out / "kics.sarif").exists() and (out / "kics.json").exists()
        with pytest.raises(ScannerError):
            _run(scanner, FakeKics(write_sarif=False, write_json=False), monkeypatch)
        assert not (out / "kics.sarif").exists()
        assert not (out / "kics.json").exists()

    def test_a_timeout_fails_the_scan_and_says_so(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        scanner = _scanner(tree, tmp_path, scan_timeout=17)
        fake = FakeKics(
            exit_code=124, timed_out=True, write_sarif=False, write_json=False
        )
        with pytest.raises(ScannerError, match="timed out"):
            _run(scanner, fake, monkeypatch)
        assert 0 < fake.calls[0]["timeout"] <= 17

    def test_the_tools_stderr_is_not_copied_into_the_scans_errors(
        self, tree, tmp_path, kics_install
    ):
        scanner = _scanner(tree, tmp_path)
        scanner._process_command_response(
            {
                "returncode": 0,
                "stdout": "",
                "stderr": "PLANTED-LINE from a scanned file",
            }
        )
        assert not any("PLANTED-LINE" in line for line in scanner.errors)

    def test_the_failure_message_names_the_log_and_does_not_quote_it(
        self, tree, tmp_path, kics_install
    ):
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 126
        results = tmp_path / "out" / "source" / "kics.sarif"
        # The tool's text is there to be quoted: in its log and in the error lines.
        log = results.parent / f"{KicsScanner.__name__}.stderr.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("PLANTED-LINE from a scanned file\n", encoding="utf-8")
        scanner.errors = ["PLANTED-ERROR from a scanned file"]
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "stderr.log" in message
        assert "exit code 126" in message
        assert "not quoted" in message
        assert "PLANTED" not in message

    def test_a_run_ash_could_not_stop_has_no_exit_code(
        self, tree, tmp_path, kics_install
    ):
        """KICS may still be running, and the code the timeout recorded is not one it
        returned, so the message names no code."""
        scanner = _scanner(tree, tmp_path)
        scanner.exit_code = 124
        scanner._scan_could_not_stop = "the tool outlived its timeout"
        results = tmp_path / "out" / "source" / "kics.sarif"
        message = scanner._describe_scan_failure(ScannerError("boom"), results)
        assert "no exit code: ASH could not stop kics" in message
        assert "exit code 124" not in message
        assert "stderr.log" in message
        assert "not quoted" in message

    def test_a_failure_before_the_tool_started_has_no_exit_code(
        self, tree, tmp_path, monkeypatch
    ):
        """The real pre-start path: KICS is found and its assets are not, so the scan
        raises before anything is run and records no exit code."""
        bare = tmp_path / "bare"
        bare.mkdir()
        (bare / "kics").write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            ks, "find_executable", lambda cmd: (bare / "kics").as_posix()
        )
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()
        with pytest.raises(ScannerError) as raised:
            _run(scanner, fake, monkeypatch)
        message = str(raised.value)
        assert fake.calls == []
        assert "queries" in message
        assert message.endswith("(kics was not started)")
        assert "exit code" not in message
        assert scanner.exit_code is None


class TestDependencyCheck:
    def test_a_missing_binary_is_reported_not_found(self, tree, tmp_path, monkeypatch):
        monkeypatch.setattr(ks, "find_executable", lambda cmd: None)
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is False

    def test_a_binary_on_the_path_is_found(self, tree, tmp_path, kics_install):
        assert _scanner(tree, tmp_path).validate_plugin_dependencies() is True

    def test_the_hint_says_how_kics_is_provided_and_names_no_install_command(
        self, tree, tmp_path, monkeypatch, caplog
    ):
        """No ``kics`` download rows exist, so ``ash dependencies install --tool kics``
        has nothing to install and the hint must not send the user to it. It says that
        ASH does not install KICS and where the assets go."""
        monkeypatch.setattr(ks, "find_executable", lambda cmd: None)
        with caplog.at_level("WARNING"):
            _scanner(tree, tmp_path).validate_plugin_dependencies()
        assert "does not install KICS" in caplog.text
        assert "../share/kics/assets" in caplog.text
        assert "dependencies install" not in caplog.text
        assert "--tool kics" not in caplog.text


def _download_rows_exist() -> bool:
    from automated_security_helper.core.exceptions import ToolNotProvisionableError
    from automated_security_helper.utils.tool_downloads import supported_platforms

    try:
        supported_platforms("kics")
    except ToolNotProvisionableError:
        return False
    return True


class TestPinnedRelease:
    """The ``kics`` rows live in ``utils/tool_downloads.py``, a shared file an
    integrator edits (see the plugin's README). The first test holds either way; the
    rest read the rows and skip, naming why, until they exist."""

    PLATFORMS = [
        ("darwin", "amd64"),
        ("darwin", "arm64"),
        ("linux", "amd64"),
        ("linux", "arm64"),
        ("windows", "amd64"),
        ("windows", "arm64"),
    ]

    @pytest.fixture(autouse=True)
    def no_install_table(self):
        """Override the module fixture: these tests read the real download table."""

    def test_the_scanner_constructs_with_or_without_the_download_rows(
        self, tree, tmp_path
    ):
        scanner = _scanner(tree, tmp_path)
        assert scanner.command == "kics"
        assert bool(scanner.custom_install_commands) is _download_rows_exist()

    def test_a_missing_download_row_is_not_an_error(self, tree, tmp_path, monkeypatch):
        from automated_security_helper.core.exceptions import (
            ToolNotProvisionableError,
        )

        def refuse(tool):
            raise ToolNotProvisionableError(f"{tool} has no release-asset table")

        monkeypatch.setattr(ks, "pinned_tool_install_commands", refuse)
        assert _scanner(tree, tmp_path).custom_install_commands == {}

    @pytest.mark.skipif(
        not _download_rows_exist(),
        reason="the kics rows in utils/tool_downloads.py are not in this tree yet",
    )
    def test_the_pin_is_a_stable_release_with_published_binaries(self):
        from automated_security_helper.utils.tool_downloads import TOOL_VERSIONS

        # v2.1.21 and later publish no binary archives.
        assert TOOL_VERSIONS["kics"] == "v2.1.20"

    @pytest.mark.skipif(
        not _download_rows_exist(),
        reason="the kics rows in utils/tool_downloads.py are not in this tree yet",
    )
    def test_install_commands_cover_every_published_platform(self):
        from automated_security_helper.utils.download_utils import (
            pinned_tool_install_commands,
        )
        from automated_security_helper.utils.tool_downloads import (
            supported_platforms,
        )

        assert sorted(tuple(p) for p in supported_platforms("kics")) == self.PLATFORMS
        table = pinned_tool_install_commands("kics")
        for platform, arch in self.PLATFORMS:
            assert table[platform][arch], f"no install command for {platform}/{arch}"


CAPTURED_DIR = (
    Path(__file__).resolve().parents[3] / "test_data" / "scanners" / "kics" / "captured"
)


class TestCapturedReports:
    """The reports a real ``kics scan`` (v2.1.20) wrote, committed as captured.

    ``captured/README.md`` records the argv and the environment the scanner builds, what
    the captures ran with (the argv without ``--disable-full-descriptions``, with the
    empty config named ``stub.json``, and none of the environment), the tool version
    and how to refresh them. Unlike the synthetic documents above, these were not
    shaped by this test file.
    """

    def test_the_captures_exist_and_name_the_pinned_version(self):
        for name in ("positive.sarif", "positive.json", "negative.sarif"):
            assert (CAPTURED_DIR / name).is_file(), name
        assert (CAPTURED_DIR / "README.md").is_file()
        document = json.loads((CAPTURED_DIR / "positive.json").read_text("utf-8"))
        assert document["kics_version"] == "2.1.20"
        sarif = json.loads((CAPTURED_DIR / "positive.sarif").read_text("utf-8"))
        assert sarif["runs"][0]["tool"]["driver"]["version"] == "2.1.20"

    def test_the_real_positive_capture_is_rated_from_its_json_severities(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        fake = FakeKics(
            sarif=(CAPTURED_DIR / "positive.sarif").read_text("utf-8"),
            json_report=(CAPTURED_DIR / "positive.json").read_text("utf-8"),
        )
        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)
        assert _findings(report) == POSITIVE_EXPECTED

    def test_the_real_capture_carries_a_critical_the_sarif_level_cannot_name(self):
        """CRITICAL and HIGH are both ``error`` in the SARIF; only the JSON separates them."""
        sarif = json.loads((CAPTURED_DIR / "positive.sarif").read_text("utf-8"))
        levels = {
            rule["id"]: rule["defaultConfiguration"]["level"]
            for rule in sarif["runs"][0]["tool"]["driver"]["rules"]
        }
        assert levels["38c5ee0d-7f22-4260-ab72-5073048df100"] == "error"
        document = json.loads((CAPTURED_DIR / "positive.json").read_text("utf-8"))
        severities = {q["query_id"]: q["severity"] for q in document["queries"]}
        assert severities["38c5ee0d-7f22-4260-ab72-5073048df100"] == "CRITICAL"

    def test_negative_control_the_real_clean_capture_has_no_findings(
        self, tree, tmp_path, kics_install, monkeypatch
    ):
        fake = FakeKics(
            sarif=(CAPTURED_DIR / "negative.sarif").read_text("utf-8"),
            json_report=(CAPTURED_DIR / "negative.json").read_text("utf-8"),
        )
        report = _run(_scanner(tree, tmp_path), fake, monkeypatch)
        assert _findings(report) == []

    def test_the_captured_json_holds_no_host_path(self):
        text = (CAPTURED_DIR / "positive.json").read_text("utf-8")
        assert "/run/user" not in text and "/home/" not in text


class TestFacetsDeclaration:
    def test_the_register_row_is_the_classes_own(self):
        from automated_security_helper.base.scanner_facets import (
            SCANNER_FACETS_ATTR,
            ScannerFacets,
        )
        from automated_security_helper.base.scanner_operational_facets import (
            OPERATIONAL_FACETS_ATTR,
            ScannerOperationalFacets,
        )

        assert isinstance(vars(KicsScanner)[SCANNER_FACETS_ATTR], ScannerFacets)
        ops = vars(KicsScanner)[OPERATIONAL_FACETS_ATTR]
        assert isinstance(ops, ScannerOperationalFacets)
        assert ops.scanner_name == "kics"

    def test_the_operational_row_mirrors_the_class_declarations(self):
        ops = vars(KicsScanner)["operational_facets"]
        assert ops.network.offline_strategy is KicsScanner.offline_strategy
        assert tuple(ops.exit_codes.success_exit_codes) == tuple(
            sorted(KicsScanner.success_exit_codes)
        )

    def test_the_provenance_row_says_the_user_installs_kics_and_cites_no_pin(self):
        """The register row says the user installs KICS, and its license source cites
        the KICS v2.1.20 LICENSE as read in the release archive with the pin deferred,
        because ASH has no download rows for KICS and so pins none.

        Fails before this commit, because the license source said "the pinned KICS".
        """
        provenance = vars(KicsScanner)["operational_facets"].provenance
        assert provenance.source is opsf.ProvenanceSource.USER_INSTALLED
        expected = (
            "Apache-2.0 (source: the KICS v2.1.20 LICENSE, "
            "read in the release archive; pin deferred)"
        )
        assert provenance.upstream_license == expected
        assert "pinned" not in provenance.upstream_license

    def test_the_severity_the_register_calls_mapped_is_read_from_the_json(self):
        from automated_security_helper.base.scanner_facets import FacetState

        facets = vars(KicsScanner)["facets"]
        assert facets.severity.state is FacetState.MAPPED
        assert "queries[].severity" in (facets.severity.native_field or "")

    def test_the_targets_row_says_the_copy_holds_no_link_and_names_what_it_leaves_out(
        self,
    ):
        """The register row says what KICS is given, and where the rest is recorded."""
        selection = vars(KicsScanner)["operational_facets"].targets.selection
        assert "a copy of the target that holds no link" in selection
        assert "inputs_not_scanned" in selection

    def test_the_file_path_the_register_calls_mapped_is_relative_to_the_copy(self):
        from automated_security_helper.base.scanner_facets import FacetState

        facets = vars(KicsScanner)["facets"]
        assert facets.file_path.state is FacetState.MAPPED
        assert "relative to the copy KICS ran in" in (
            facets.file_path.native_field or ""
        )


def _another_run_sweeps(
    temp_root: Path, seen: Dict[str, Any]
) -> Callable[[Path], None]:
    """A ``during`` hook for ``FakeKics``: another run sweeps while KICS is running.

    The copy is made old first, so only its name and its lock decide whether the sweep
    takes it. ``seen`` gets the copy's name, and whether it was still there afterwards.
    """

    def sweep(copy: Path) -> None:
        old = time.time() - 7200
        os.utime(copy, (old, old))
        seen["name"] = copy.name
        ks._sweep_abandoned_copies(temp_root, older_than=60, keep=())
        seen["survived"] = copy.exists()

    return sweep


@pytest.mark.skipif(
    sys.platform == "win32", reason="the liveness check uses flock, which is POSIX"
)
class TestAnotherRunsSweep:
    """What another run's sweep may take while a run is still scanning its copy.

    A sweep removes a directory whose name starts with the copy prefix, that is older
    than the scan timeout and that no process holds a lock on. A copy is out of its
    reach while its lock is held, and a copy whose lock could not be taken has to be
    out of its reach by its name. The fake KICS runs the sweep from inside the run, as
    a second ASH process would while this one is scanning.
    """

    def test_a_copy_staged_without_its_lock_is_not_removed_by_another_runs_sweep(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """The copy has no lock when its directory cannot be opened for one or flock
        refuses it, which can be a passing condition (a descriptor limit, a full lock
        table) that is gone by the time another run sweeps. The copy is in use all the
        same, and nothing but its name can then keep the sweep off it.
        """
        monkeypatch.setattr(ks, "_hold", lambda directory: None)
        seen: Dict[str, Any] = {}
        fake = FakeKics(during=_another_run_sweeps(temp_root, seen))

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        copy = Path(fake.calls[0]["cwd"])
        assert seen["survived"], (
            "another run's sweep removed a copy this run was still scanning"
        )
        assert not copy.exists(), "the run did not remove its own copy"

    def test_a_copy_staged_with_its_lock_is_left_by_the_sweep_under_the_name_it_matches(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """A copy a lock holds carries the name the sweep matches, and the lock is what
        keeps it from the sweep. A killed run drops its lock, and the name is then what
        lets a later run's sweep find the copy."""
        seen: Dict[str, Any] = {}
        fake = FakeKics(during=_another_run_sweeps(temp_root, seen))

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        copy = Path(fake.calls[0]["cwd"])
        assert seen["name"].startswith(ks._COPY_PREFIX)
        assert seen["survived"], (
            "another run's sweep removed a copy whose lock this run holds"
        )
        assert not copy.exists(), "the run did not remove its own copy"

    def test_a_copy_that_cannot_take_the_sweeps_name_is_still_scanned_and_removed(
        self, tree, tmp_path, kics_install, monkeypatch, temp_root
    ):
        """A refused rename is not an error of the run: the copy keeps the name it was
        made under, KICS runs in it and the run removes it."""

        def refusing(real: Callable[..., Any]) -> Callable[..., Any]:
            def refuse(source: Any, destination: Any, *args: Any, **kwargs: Any):
                if Path(os.fsdecode(destination)).name.startswith(ks._COPY_PREFIX):
                    raise OSError(errno.EACCES, "Permission denied")
                return real(source, destination, *args, **kwargs)

            return refuse

        monkeypatch.setattr(os, "rename", refusing(os.rename))
        monkeypatch.setattr(os, "replace", refusing(os.replace))
        seen: Dict[str, Any] = {}
        fake = FakeKics(during=_another_run_sweeps(temp_root, seen))

        _run(_scanner(tree, tmp_path), fake, monkeypatch)

        copy = Path(fake.calls[0]["cwd"])
        assert len(fake.calls) == 1, "KICS was run once"
        assert seen["survived"], (
            "another run's sweep removed a copy this run was still scanning"
        )
        assert not copy.exists(), "the run did not remove its own copy"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root lists every directory, whatever its mode",
)
class TestADirectoryTheWalkCannotList:
    """A directory the user cannot list is named and recorded, and nothing is copied.

    The walk that makes the copy goes on past a directory it cannot list. The scan
    set's own walk warns of one in the source directory, and no step does for the
    converted directory, so a copy that lacked the directory looked like a whole one:
    nothing in ``inputs_not_scanned`` and nothing in the run's warning.
    """

    @pytest.fixture
    def unlistable(self, request):
        """Lock a directory; its mode comes back when the test ends."""

        def lock(directory: Path) -> Path:
            mode = directory.stat().st_mode & 0o7777
            request.addfinalizer(lambda: directory.chmod(mode))
            directory.chmod(0)
            return directory

        return lock

    def test_one_in_the_converted_target_is_recorded_and_named(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, unlistable
    ):
        """The copy of a converted target lacks the directory, and the run says so."""
        converted = tmp_path / "out" / "converted"
        (converted / "pkg" / "open").mkdir(parents=True)
        (converted / "pkg" / "locked").mkdir()
        (converted / "x.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        (converted / "pkg" / "open" / "ok.tf").write_text(
            'resource "aws_s3_bucket" "o" {}\n'
        )
        (converted / "pkg" / "locked" / "hidden.tf").write_text(
            'resource "aws_s3_bucket" "h" {}\n'
        )
        unlistable(converted / "pkg" / "locked")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            _run(scanner, fake, monkeypatch, target=converted, target_type="converted")

        copy = _the_copy(fake)
        assert sorted(copy["files"]) == ["pkg/open/ok.tf", "x.tf"]
        assert set(_listed(scanner)) == {"pkg/locked"}
        reason = _listed(scanner)["pkg/locked"]
        assert reason.startswith("it could not be listed"), reason
        (warning,) = _warnings(caplog)
        assert "'pkg/locked': it could not be listed" in warning
        assert "1 input of the directory was left out of the copy" in warning

    def test_one_in_the_source_target_is_recorded_and_named(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, unlistable
    ):
        """The record does not change the scanner's status: KICS reports the rest."""
        (tree / "iac" / "locked").mkdir(parents=True)
        (tree / "iac" / "locked" / "hidden.tf").write_text(
            'resource "aws_s3_bucket" "h" {}\n'
        )
        unlistable(tree / "iac" / "locked")
        scanner = _scanner(tree, tmp_path)
        fake = FakeKics()

        with caplog.at_level(logging.WARNING):
            report = _run(scanner, fake, monkeypatch)

        assert list(_the_copy(fake)["files"]) == ["main.tf"]
        assert set(_listed(scanner)) == {"iac/locked"}
        (warning,) = _warnings(caplog)
        assert "'iac/locked': it could not be listed" in warning
        assert _findings(report) == POSITIVE_EXPECTED

    def test_every_one_is_named_once_and_in_path_order(
        self, tree, tmp_path, kics_install, monkeypatch, caplog, unlistable
    ):
        """The staging walks the tree twice and each walk meets each directory, so a
        directory is one record, and the records are in path order."""
        names = ["z/locked", "a/b/locked", "m/locked"]
        for name in names:
            (tree / name).mkdir(parents=True)
            (tree / name / "hidden.tf").write_text('resource "aws_s3_bucket" "h" {}\n')
        for name in names:
            unlistable(tree / name)
        scanner = _scanner(tree, tmp_path)

        with caplog.at_level(logging.WARNING):
            _run(scanner, FakeKics(), monkeypatch)

        recorded = [item["path"] for item in scanner.inputs_not_scanned]
        assert recorded == ["a/b/locked", "m/locked", "z/locked"]
        (warning,) = _warnings(caplog)
        assert "3 inputs of the directory were left out of the copy" in warning
        positions = [warning.index(repr(name)) for name in recorded]
        assert positions == sorted(positions), "named in path order"
