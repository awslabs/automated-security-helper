# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every scanner that walks its target itself is kept off links that leave it.

ASH's scan set leaves out a link to a file whose target leaves the scanned tree, but
only detect-secrets, cfn-nag, cdk-nag, npm-audit, actionlint, zizmor, cfn-lint,
cfn-guard, guarddog, hadolint and mcp-config read the scan set. Every other scanner is
handed a directory and walks it. bandit, checkov and ferret-scan are covered in their
own tests (test_scanners_skip_links_leaving_the_tree.py and the ferret one). This
covers the rest, and pins that every registered scanner is one of the kinds below, so
a new one cannot be added without deciding which:

- grype and syft follow no link leaving their target (measured with grype 0.120.1
  and syft 1.54.1). Each link is still passed in ``--exclude``, as ``./<path>`` with
  the glob characters escaped, which leaves out that path and no other.
- trivy (the trivy and trivy-repo scanners) skips every link (measured with trivy
  0.75.0). Each link is passed in ``--skip-files`` with the glob characters escaped;
  a path with a comma is not, because trivy splits the value on commas.
- gitleaks runs ``gitleaks dir`` without ``--follow-symlinks``, so it reads no link,
  and betterleaks ``betterleaks dir`` without it, which is off by default there too.
- semgrep and opengrep skip every link (measured with semgrep 1.180.0 and opengrep
  1.30.2), and their ``--exclude`` cannot name one path: semgrep matches a pattern
  against paths below the git work tree's root when the target is inside one, and
  opengrep matches a top-level name at every depth. So no link is passed: a name
  that nothing else below the target has can still be one of the target's own
  directories, and passing it would leave out the whole target.
- snyk-code uploads what it reads and has no option that leaves out one path, so it
  does not run on a target that holds a link leaving it, to a file or to a
  directory: the scan is an error that names the link. Past that refusal it tests a
  copy of the scan set (``_stage_source``), made through ``open_in_scanned_tree``,
  which copies no link. A file link leaving the target is not in the scan set, a
  directory link is not descended, and a link the scan set keeps is refused by the
  copy: nothing a link leads to reaches what snyk reads. The refusal is checked
  here for every kind of link, and the copy alone in the cells at the end, with the
  refusal set aside.
- credsweeper skips every link while it walks, a link to a file and a link to a
  directory alike (read from its 1.19.7 source, which its scanner module cites). It
  is given no exclusion and refuses nothing, and its behavior test pins that
  ``--path`` names a directory, since a file named there is read through a link. On
  Windows a junction is no link to that check and the ``os.walk`` of Python 3.10 and
  3.11 enters it, so there it refuses a target holding a link to a directory that
  leaves it (its behavior test makes a Linux host act as Windows).
- kingfisher follows no link while it walks, but its repository audit opens what a
  ``.git`` link leads to and reads a repository's HEAD and shallow state through links
  (read from its v2.19.1 source, which its scanner module cites). So it refuses a
  target holding a link that leaves it and is named ``.git`` or lies inside a
  directory named ``.git``, at any depth and in any case, and is run on every other
  tree. A ``.git`` link that stays inside the tree leads to a directory that can hold
  such a link, so each link is also put to the rule at the paths a link to a
  directory inside the tree gives it: with ``.git`` leading to ``gitdata``, the link
  ``gitdata/HEAD`` is read as ``.git/HEAD``. ``LINK_CASES`` holds the trees, and the
  scanner's own behavior test runs the tool on them.
- secretlint drops every link its walk meets (read from its v14.0.1 source, which its
  scanner module cites), but it reads the ``.secretlintignore`` of each directory
  through a link, and it reads a glob that names an existing path as that path. So it
  refuses a target holding a ``.secretlintignore`` link that leaves it, at any depth
  and in any case, and one that holds the path ``**/*``, and is run on every other
  tree. ``LINK_CASES`` holds the trees.
- polaris opens each path whose name ends in ``.yaml`` or ``.yml``, through a link if
  it is one, and has no option that leaves a path out (read from its v10.2.6 source,
  which its scanner module cites). ASH only drops its results afterwards, which would
  leave the file read. So it refuses a target holding a link leaving it, to a file or
  to a directory, with such a name, and is run on every other tree. ``LINK_CASES``
  holds the trees.
- gosec has the go command read what its walk lists: a source file (Go, C, assembly
  and the like, unless its name begins with ``_`` or ``.``), ``go.mod``, ``go.sum``,
  ``go.work``, ``go.work.sum`` and ``vendor/modules.txt`` through a link to a file,
  and an imported package through a link to a directory (read from its v2.30.0 source
  and Go's, which its scanner module cites). It has no option that names one path. So
  it refuses a target holding such a link, and a link to a directory unless an element
  of its path below its module root (the directory of the nearest ``go.mod``) cannot
  be part of an import path, and is run on every other tree. The go command also
  follows a link to a directory inside the tree, so a link leaving the tree below one
  is put to the same rule at the path an import takes to it, and the refusal names
  both paths. ``LINK_CASES`` holds the trees.
- kics can read any link that leaves its target: it opens a path that a JSON or YAML
  value in the tree names, through a link of any name, to a file or to a directory,
  and Helm's loader follows every link below a chart (read from its v2.1.20 source,
  which its scanner module cites). Its ``--exclude-paths`` matches by file identity,
  so it cannot name a link. So it is given none: it is run from inside a copy of the
  target that holds no link, and each link that leaves the target is left out of the
  copy and listed in ``inputs_not_scanned`` by its path below the target, at any
  depth, whatever it is called and wherever it stands. A link that stays inside the
  target is not copied either, and is listed with the reason that what it leads to is
  scanned at its own path. It is checked here on ``HANDLING_LINKS``, ``LINK_CASES``
  holds the other trees, and the scanner's own behavior test holds the other inputs
  the copy leaves out.
- dependency-check walks with Ant, which follows no link, but its npm analyzers open
  the ``package.json`` beside a walked lock file and the packages under
  ``node_modules`` through any link, read each name an npm lock holds as a path, and
  open what they build through any link to a directory inside the tree (read from its
  v13.0.0 source, which its scanner module cites). The module also refuses a
  ``package.json`` link beside ``yarn.lock`` or ``pnpm-lock.yaml``, whose analyzers ASH
  turns off, because the source was not read for what its other analyzers open beside
  a file. The names the analyzers look up are compared without regard to case. So it
  refuses a target holding a link at such a path, whether the walk finds it there or a
  link inside the tree leads to it, one whose lock names a path outside the tree, and
  one whose lock ASH cannot read or parse, and is run on every other tree.
  ``LINK_CASES`` holds the trees.
- ggshield reads a link to a file and sends what it leads to, under the link's own
  name, and enters no link to a directory (read from its 1.56.1 source, which its
  scanner module cites). The source target is given a copy of the files of the scan
  set, which holds no link and no ``.git`` entry, so no link reaches it and nothing is
  passed to name one: it is checked here on ``HANDLING_LINKS`` as a scanner that reads
  the scan set. Only a target ggshield walks itself, the converted tree ASH wrote, is
  given the link rules. Its ``--exclude`` names one path, so each link to a file that
  leaves that target is passed in it as ``//<resolved path>``, and nothing is passed
  for a link to a directory. It refuses such a target only when a pattern would hold a
  ``*``, or would also leave out a sibling named like the link plus a newline; its
  behavior test pins both. On Windows a junction is entered and the pattern cannot
  match a Windows path, so there it refuses a target holding any link that leaves it
  (its behavior test makes a Linux host act as Windows).
"""

from __future__ import annotations

import contextlib
import re
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.exceptions import ScannerError
from tests.utils.git_fixture import run_git

PluginContext.model_rebuild()

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)

PLUGIN_MODULES = Path(__file__).resolve().parents[3] / (
    "automated_security_helper/plugin_modules"
)

#: Its inputs are ASH's scan set, which leaves the link out.
READS_THE_SCAN_SET = "reads the scan set"
#: Its command names the link in its exclusion option. bandit, checkov and
#: ferret-scan read such a link, and refuse the target when the option cannot carry
#: its name (test_scanners_skip_links_leaving_the_tree.py and the ferret test);
#: grype, syft and trivy follow none, and are given it all the same.
EXCLUDES_THE_LINK = "names the link in its exclusion option"
#: It follows no link, and its command names none.
FOLLOWS_NO_LINK = "follows no link and is given no exclusion"
#: It is not run on a target that holds a link leaving it, whatever the link is:
#: snyk-code uploads what it reads and has no option that names one path. Otherwise
#: snyk-code is run on a copy of the scan set that holds no link.
REFUSES_THE_TARGET = "refuses a target holding any link"
#: It is run on a copy of the target that holds no link, and each link the copy leaves
#: out is listed in ``inputs_not_scanned`` by its path below the target; nothing is
#: refused. kics opens any path a value in the tree names and has no option that
#: leaves one link out, so it is given none.
RUNS_ON_A_COPY = "runs on a copy that holds no link and lists what it left out"
#: It is not run on a target that holds a link its tool reads, and is run on one
#: whose links its tool cannot reach, as the scanner's own rule says and cites.
REFUSES_A_REACHABLE_LINK = "refuses a target holding a link its tool reads"

#: How each registered scanner is kept off a link that leaves its target, which
#: test_each_scanners_link_handling_holds checks for each of them.
LINK_HANDLING = {
    "detect-secrets": READS_THE_SCAN_SET,
    "cfn-nag": READS_THE_SCAN_SET,
    "cdk-nag": READS_THE_SCAN_SET,
    "npm-audit": READS_THE_SCAN_SET,
    "actionlint": READS_THE_SCAN_SET,
    "zizmor": READS_THE_SCAN_SET,
    # Through utils/cfn_template_discovery.py.
    "cfn-lint": READS_THE_SCAN_SET,
    "cfn-guard": READS_THE_SCAN_SET,
    # Through scan_set_of; guarddog also drops every link from the files it stages
    # (guarddog_scanner.py _candidate_files), and hadolint skips a Dockerfile that
    # resolves outside the target (hadolint_scanner.py _dockerfiles).
    "guarddog": READS_THE_SCAN_SET,
    "hadolint": READS_THE_SCAN_SET,
    # Reads the scan set, then opens each config file under the scanned-tree rule. It
    # also lists the tree's root and an entry's cwd, names only and one folder deep,
    # and lists a folder only when it resolves to a place inside the tree
    # (test_mcp_config_scanner.py).
    "mcp-config": READS_THE_SCAN_SET,
    "bandit": EXCLUDES_THE_LINK,
    "checkov": EXCLUDES_THE_LINK,
    "ferret-scan": EXCLUDES_THE_LINK,
    "grype": EXCLUDES_THE_LINK,
    "syft": EXCLUDES_THE_LINK,
    "trivy-repo": EXCLUDES_THE_LINK,
    "trivy": EXCLUDES_THE_LINK,
    "semgrep": FOLLOWS_NO_LINK,
    "opengrep": FOLLOWS_NO_LINK,
    # `gitleaks dir` runs without --follow-symlinks.
    "gitleaks": FOLLOWS_NO_LINK,
    # Likewise `betterleaks dir`, whose --follow-symlinks defaults to false.
    "betterleaks": FOLLOWS_NO_LINK,
    "snyk-code": REFUSES_THE_TARGET,
    # credsweeper's walk skips every link (credsweeper_scanner.py, "Links leaving the
    # tree": the 1.19.7 source, read and not run).
    "credsweeper": FOLLOWS_NO_LINK,
    # Kingfisher's walk and its search for repositories drop every link, but its audit
    # opens what a .git link leads to and reads a repository's HEAD and shallow state
    # through links, so a link leaving the tree that is named .git or lies inside a
    # directory named .git is refused, at its own path or at one a link to a directory
    # inside the tree gives it (kingfisher_scanner.py, "Links leaving the tree": the
    # v2.19.1 source, read and not run). The trees are LINK_CASES's.
    "kingfisher": REFUSES_A_REACHABLE_LINK,
    # Secretlint's walker drops every link, but the scan root's .secretlintignore is
    # read through one and a glob that names an existing path is read as that path
    # (secretlint_scanner.py, "Links leaving the tree": the v14.0.1 source, read and
    # not run). The trees are LINK_CASES's.
    "secretlint": REFUSES_A_REACHABLE_LINK,
    # Polaris opens each path that ends in .yaml or .yml, through a link if it is one,
    # and has no option that leaves a path out (polaris_scanner.py, "Links leaving the
    # tree": the v10.2.6 source, read and not run). ASH only drops its results
    # afterwards (_index_target), so the file would still be read. The trees are
    # LINK_CASES's.
    "polaris": REFUSES_A_REACHABLE_LINK,
    # gosec has the go command read a link to a source file, to go.mod, go.sum,
    # go.work, go.work.sum or vendor/modules.txt, and build an imported package
    # through a link to a directory, one that a link to a directory inside the tree
    # leads to included, and it has no option that names one path (gosec_scanner.py,
    # "Links leaving the tree": the v2.30.0 and Go sources, read and not run). The
    # trees are LINK_CASES's.
    "gosec": REFUSES_A_REACHABLE_LINK,
    # KICS opens the path a JSON or YAML value in the tree names, through a link of
    # any name, and has Helm follow every link below a chart; its --exclude-paths
    # cannot name a link (kics_scanner.py, "Links leaving the tree": the v2.1.20
    # source, read and not run). So it is run on a copy that holds no link, and every
    # link leaving the tree is left out of the copy and listed at its own path.
    # HANDLING_LINKS is the check, and the other trees are LINK_CASES's.
    "kics": RUNS_ON_A_COPY,
    # dependency-check's walk follows no link, but its npm analyzers open the
    # package.json beside a lock file and the packages under node_modules through
    # one, read each name of an npm lock as a path, and open what they build through
    # a link to a directory inside the tree (dependency_check_scanner.py, "Links
    # leaving the tree": the v13.0.0 source, read and not run). A package.json link
    # beside yarn.lock or pnpm-lock.yaml is refused too, though ASH turns off the
    # analyzers that read them. The trees are LINK_CASES's.
    "dependency-check": REFUSES_A_REACHABLE_LINK,
    # ggshield reads a link to a file and uploads what it leads to, and enters no link
    # to a directory (ggshield_scanner.py, "Links leaving the tree": the 1.56.1 source,
    # read and not run). The source target is given a copy of the scan set's files,
    # which holds no link, so it is checked as a scanner that reads the scan set. Only
    # the converted target, which ggshield walks itself, is given --exclude=//<resolved
    # path> for each link to a file; its behavior test holds that.
    "ggshield": READS_THE_SCAN_SET,
}

_SCANNERS = "automated_security_helper.plugin_modules"
#: Where each registered scanner's class and config class live.
SCANNER_CLASSES = {
    "bandit": ("ash_builtin.scanners.bandit_scanner", "BanditScanner", "Bandit"),
    "cdk-nag": ("ash_builtin.scanners.cdk_nag_scanner", "CdkNagScanner", "CdkNag"),
    "cfn-nag": ("ash_builtin.scanners.cfn_nag_scanner", "CfnNagScanner", "CfnNag"),
    "checkov": (
        "ash_builtin.scanners.checkov_scanner",
        "CheckovScanner",
        "Checkov",
    ),
    "detect-secrets": (
        "ash_builtin.scanners.detect_secrets_scanner",
        "DetectSecretsScanner",
        "DetectSecrets",
    ),
    "grype": ("ash_builtin.scanners.grype_scanner", "GrypeScanner", "Grype"),
    "npm-audit": (
        "ash_builtin.scanners.npm_audit_scanner",
        "NpmAuditScanner",
        "NpmAudit",
    ),
    "opengrep": (
        "ash_builtin.scanners.opengrep_scanner",
        "OpengrepScanner",
        "Opengrep",
    ),
    "semgrep": (
        "ash_builtin.scanners.semgrep_scanner",
        "SemgrepScanner",
        "Semgrep",
    ),
    "syft": ("ash_builtin.scanners.syft_scanner", "SyftScanner", "Syft"),
    "ferret-scan": (
        "ash_ferret_plugins.ferret_scanner",
        "FerretScanScanner",
        "Ferret",
    ),
    "snyk-code": (
        "ash_snyk_plugins.snyk_code_scanner",
        "SnykCodeScanner",
        "SnykCode",
    ),
    "trivy-repo": (
        "ash_trivy_plugins.trivy_repo_scanner",
        "TrivyRepoScanner",
        "TrivyRepo",
    ),
    "trivy": ("ash_builtin.scanners.trivy_scanner", "TrivyScanner", "Trivy"),
    "actionlint": (
        "ash_builtin.scanners.actionlint_scanner",
        "ActionlintScanner",
        "Actionlint",
    ),
    "zizmor": ("ash_builtin.scanners.zizmor_scanner", "ZizmorScanner", "Zizmor"),
    "mcp-config": (
        "ash_builtin.scanners.mcp_config_scanner",
        "McpConfigScanner",
        "McpConfig",
    ),
    "cfn-lint": (
        "ash_builtin.scanners.cfn_lint_scanner",
        "CfnLintScanner",
        "CfnLint",
    ),
    "cfn-guard": (
        "ash_builtin.scanners.cfn_guard_scanner",
        "CfnGuardScanner",
        "CfnGuard",
    ),
    "gitleaks": (
        "ash_builtin.scanners.gitleaks_scanner",
        "GitleaksScanner",
        "Gitleaks",
    ),
    "guarddog": (
        "ash_guarddog_plugins.guarddog_scanner",
        "GuardDogScanner",
        "GuardDog",
    ),
    "hadolint": (
        "ash_hadolint_plugins.hadolint_scanner",
        "HadolintScanner",
        "Hadolint",
    ),
    "betterleaks": (
        "ash_betterleaks_plugins.betterleaks_scanner",
        "BetterleaksScanner",
        "Betterleaks",
    ),
    "credsweeper": (
        "ash_credsweeper_plugins.credsweeper_scanner",
        "CredSweeperScanner",
        "CredSweeper",
    ),
    "dependency-check": (
        "ash_dependency_check_plugins.dependency_check_scanner",
        "DependencyCheckScanner",
        "DependencyCheck",
    ),
    "ggshield": (
        "ash_ggshield_plugins.ggshield_scanner",
        "GgshieldScanner",
        "Ggshield",
    ),
    "gosec": ("ash_gosec_plugins.gosec_scanner", "GosecScanner", "Gosec"),
    "kics": ("ash_kics_plugins.kics_scanner", "KicsScanner", "Kics"),
    "kingfisher": (
        "ash_kingfisher_plugins.kingfisher_scanner",
        "KingfisherScanner",
        "Kingfisher",
    ),
    "polaris": (
        "ash_polaris_plugins.polaris_scanner",
        "PolarisScanner",
        "Polaris",
    ),
    "secretlint": (
        "ash_secretlint_plugins.secretlint_scanner",
        "SecretlintScanner",
        "Secretlint",
    ),
}
#: Where the scanners that take their inputs from utils/cfn_template_discovery.py
#: call scan_set, which their own module does not.
_SCAN_SET_MODULE = {
    "cfn-lint": "automated_security_helper.utils.cfn_template_discovery",
    "cfn-guard": "automated_security_helper.utils.cfn_template_discovery",
}
#: The scanners whose own scan() resolves the command, rather than the template
#: scan() calling _execute_scan.
_OWN_SCAN = {"syft", "trivy-repo", "ferret-scan", "snyk-code"}


class _Stop(Exception):
    """Raised in place of running the tool, once its argv is recorded."""


def _tree(base: Path, files: dict[str, str], links: dict[str, str]) -> Path:
    """A source tree with *files* and *links*, and an ``outside`` directory beside it.

    A link target of ``outside`` or ``outside/...`` points there; any other target
    is a path inside the tree.
    """
    outside = base / "outside"
    source = base / "source"
    for directory in (outside, source):
        directory.mkdir(exist_ok=True)
    for name in ("secret.py", "main.tf", "requirements.txt", "config.yml"):
        (outside / name).write_text(f"# outside {name}\n", encoding="utf-8")
    for rel, text in files.items():
        (source / rel).parent.mkdir(parents=True, exist_ok=True)
        (source / rel).write_text(text, encoding="utf-8")
    for rel, target in links.items():
        link = source / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        if target == "outside" or target.startswith("outside/"):
            resolved = base / target
        else:
            resolved = source / target
        link.symlink_to(resolved, target_is_directory=resolved.is_dir())
    return source


def _context(source: Path, base: Path) -> PluginContext:
    output = base / "ash-output"
    output.mkdir(exist_ok=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )


def _values(argv: list[str], flag: str) -> list[str]:
    values = []
    for index, arg in enumerate(argv):
        if arg == flag and index + 1 < len(argv):
            values.append(argv[index + 1])
        elif str(arg).startswith(f"{flag}="):
            values.append(str(arg)[len(flag) + 1 :])
    return values


def _recorded_argv(scanner, target: Path) -> list[str]:
    """The argv ``scanner.scan`` hands the tool, which is never started."""
    recorded: list[list[str]] = []

    def _record(*args, **kwargs):
        recorded.append(list(kwargs.get("command") or args[0]))
        raise _Stop

    scanner.dependencies_satisfied = True
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(scanner, "_run_subprocess", side_effect=_record),
    ):
        with pytest.raises((_Stop, ScannerError)):
            scanner.scan(target=target, target_type="source")
    assert recorded, "the tool was not started"
    return recorded[0]


def _what_snyk_reads(scanner, target: Path) -> dict:
    """The copy the stand-in snyk is given, read while it exists: each regular file
    with its bytes, and each link."""
    seen: dict = {}

    def _record(*args, **kwargs):
        command = [str(arg) for arg in (kwargs.get("command") or args[0])]
        tested = Path(next(arg for arg in command[3:] if not arg.startswith("-")))
        entries = sorted(tested.rglob("*"))
        seen["files"] = {
            path.relative_to(tested).as_posix(): path.read_bytes()
            for path in entries
            if path.is_file() and not path.is_symlink()
        }
        seen["links"] = [
            path.relative_to(tested).as_posix() for path in entries if path.is_symlink()
        ]
        raise _Stop

    scanner.dependencies_satisfied = True
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(scanner, "_run_subprocess", side_effect=_record),
    ):
        with pytest.raises((_Stop, ScannerError)):
            scanner.scan(target=target, target_type="source")
    assert seen, "snyk was not started"
    return seen


def _own_temp_root(base: Path, monkeypatch) -> Path:
    """A temporary directory of this test's own: a copy is made, and a sweep of the
    copies a killed run left is made, there and nowhere else."""
    root = base / "temp"
    root.mkdir(exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", root.as_posix())
    return root


def _kics_on_path(module, base: Path, monkeypatch) -> None:
    """A ``kics`` on PATH with its assets directory beside it; the tool is never run."""
    bin_dir = base / "kicsbin"
    (bin_dir / "assets" / "queries").mkdir(parents=True)
    (bin_dir / "assets" / "libraries").mkdir(parents=True)
    binary = bin_dir / "kics"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(module, "find_executable", lambda command: binary.as_posix())


def _what_the_copy_holds(scanner, target: Path) -> dict:
    """The copy the stand-in kics is run in, read while it exists: each regular file
    with its bytes, each link and the argv; and, once the scan is over, the paths the
    scanner lists as not scanned."""
    seen: dict = {}

    def _record(*args, **kwargs):
        copy = Path(kwargs["cwd"])
        entries = sorted(copy.rglob("*"))
        seen["files"] = {
            path.relative_to(copy).as_posix(): path.read_bytes()
            for path in entries
            if path.is_file() and not path.is_symlink()
        }
        seen["links"] = [
            path.relative_to(copy).as_posix() for path in entries if path.is_symlink()
        ]
        seen["argv"] = [str(arg) for arg in kwargs["command"]]
        raise _Stop

    scanner.dependencies_satisfied = True
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(scanner, "_run_subprocess", side_effect=_record),
    ):
        with pytest.raises((_Stop, ScannerError)):
            scanner.scan(target=target, target_type="source")
    assert seen, "kics was not started"
    seen["listed"] = sorted(item["path"] for item in scanner.inputs_not_scanned)
    return seen


def _refusal(scanner, target: Path) -> str:
    """What a scanner that refuses ``target`` says; its tool is not started.

    Any scanner's ``scan()``: snyk-code raises from its own, the template scanners
    from ``_execute_scan``, which the template wraps in its failure text.
    """
    scanner.dependencies_satisfied = True
    with (
        patch.object(scanner, "_pre_scan", return_value=True),
        patch.object(scanner, "_post_scan"),
        patch.object(scanner, "_run_subprocess", side_effect=_Stop) as run,
    ):
        with pytest.raises(ScannerError) as refused:
            scanner.scan(target=target, target_type="source")
    run.assert_not_called()
    return str(refused.value)


def _no_outside_bytes(files: dict) -> None:
    """No file in the copy holds what a file outside the tree holds."""
    assert not [name for name, data in files.items() if b"# outside" in data], files


# ---------------------------------------------------------------------------
# Every registered scanner is accounted for
# ---------------------------------------------------------------------------


def _registered_scanner_names() -> set[str]:
    names = set()
    for path in PLUGIN_MODULES.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "@ash_scanner_plugin" not in text:
            continue
        names.update(re.findall(r'name: Literal\["([^"]+)"\] = "', text))
    return names


@pytest.mark.unit
def test_every_registered_scanner_has_a_link_handling():
    assert _registered_scanner_names() == set(LINK_HANDLING) == set(SCANNER_CLASSES)


def _scanner_for(name: str, source: Path, base: Path):
    import importlib

    module_name, class_name, config_prefix = SCANNER_CLASSES[name]
    module = importlib.import_module(f"{_SCANNERS}.{module_name}")
    scanner_class = getattr(module, class_name)
    config_class = getattr(module, f"{config_prefix}ScannerConfig")
    return module, scanner_class(context=_context(source, base), config=config_class())


#: Links that leave the tree, one for each kind of file a scanner reads; every name
#: holds "link_out", which no other path in the tree or its argv does.
HANDLING_LINKS = {
    "link_out.py": "outside/secret.py",
    "link_out.tf": "outside/main.tf",
    "link_out.txt": "outside/requirements.txt",
    "link_out.yml": "outside/config.yml",
}
HANDLING_FILES = {
    "app.py": "x = 1\n",
    "main.tf": "",
    "requirements.txt": "six==1.0.0\n",
    "settings.yml": "a: 1\n",
}


class LinkCase(NamedTuple):
    """A tree for a scanner that refuses only a link its tool reads, or that runs on a
    copy and lists what it left out, and what it does.

    ``files`` are added to ``HANDLING_FILES``; ``links`` are made as ``_tree`` makes
    them (a target of ``outside`` or ``outside/...`` leads out of the tree, any other
    target to a path inside it). ``refused`` is the path of the link the scanner's
    refusal names, or None when no link of the tree stops the scan. ``listed`` is, for
    a scanner that runs on a copy, every path its run lists as not scanned: each link,
    sorted.
    """

    files: dict[str, str]
    links: dict[str, str]
    refused: str | None
    listed: tuple[str, ...] = ()


#: For each scanner of kind REFUSES_A_REACHABLE_LINK, the trees its rule is checked
#: on: each has a case whose link its tool reads, and one whose link it cannot reach.
#: The scanner's own behavior test runs the tool on the same trees.
LINK_CASES: dict[str, dict[str, LinkCase]] = {
    "kingfisher": {
        "a .git link to a directory": LinkCase({}, {".git": "outside"}, ".git"),
        "a .git link to a file": LinkCase({}, {".git": "outside/config.yml"}, ".git"),
        "a nested .git link": LinkCase({}, {"deep/er/.git": "outside"}, "deep/er/.git"),
        "a link to a file": LinkCase({}, {"link_out.py": "outside/secret.py"}, None),
        "a link to a directory": LinkCase({}, {"creds": "outside"}, None),
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None
        ),
        "a .git link that stays inside the tree": LinkCase(
            {"gitdata/HEAD": "ref: refs/heads/main\n"}, {".git": "gitdata"}, None
        ),
        "a .git link inside the tree to a directory whose HEAD leaves it": LinkCase(
            {},
            {"gitdata/HEAD": "outside/config.yml", ".git": "gitdata"},
            "gitdata/HEAD",
        ),
        "a link of another name inside the tree to the same directory": LinkCase(
            {}, {"gitdata/HEAD": "outside/config.yml", ".github": "gitdata"}, None
        ),
        # A worktree checkout's .git is a file that names the main repository's git
        # directory; the rule is about links, and a file is none.
        "a regular .git file that names a git directory outside the tree": LinkCase(
            {"vendor/x/.git": "gitdir: ../outside/repo.git\n"}, {}, None
        ),
        # The rows below put a link under a path the tree's .gitignore names: the rule
        # looks at every link of the tree, so the entry changes nothing.
        "a .git link under a path a .gitignore names": LinkCase(
            {".gitignore": "vendor/\n"},
            {"vendor/pkg/.git": "outside"},
            "vendor/pkg/.git",
        ),
    },
    "secretlint": {
        "a root ignore file linking to a file": LinkCase(
            {}, {".secretlintignore": "outside/config.yml"}, ".secretlintignore"
        ),
        "a root ignore file linking to a directory": LinkCase(
            {}, {".secretlintignore": "outside"}, ".secretlintignore"
        ),
        "a path the glob names": LinkCase({"**/*": "x\n"}, {}, "**/*"),
        "a link to a file": LinkCase({}, {"link_out.py": "outside/secret.py"}, None),
        "a link to a directory": LinkCase({}, {"creds": "outside"}, None),
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None
        ),
        "a nested ignore file linking to a file": LinkCase(
            {},
            {"sub/.secretlintignore": "outside/config.yml"},
            "sub/.secretlintignore",
        ),
        "a nested ignore file linking to a directory": LinkCase(
            {}, {"sub/.secretlintignore": "outside"}, "sub/.secretlintignore"
        ),
        "an ignore file two directories down": LinkCase(
            {},
            {"deep/er/.secretlintignore": "outside/config.yml"},
            "deep/er/.secretlintignore",
        ),
        "an ignore file named in another case": LinkCase(
            {},
            {"sub/.SecretLintIgnore": "outside/config.yml"},
            "sub/.SecretLintIgnore",
        ),
        "an ignore file link under a path a .gitignore names": LinkCase(
            {".gitignore": "sub/\n"},
            {"sub/.secretlintignore": "outside/config.yml"},
            "sub/.secretlintignore",
        ),
        "a root ignore file linking inside the tree": LinkCase(
            {"rules.txt": "a\n"}, {".secretlintignore": "rules.txt"}, None
        ),
        "a nested ignore file linking inside the tree": LinkCase(
            {"rules.txt": "a\n"}, {"sub/.secretlintignore": "rules.txt"}, None
        ),
    },
    "polaris": {
        "a file link named for a yaml file": LinkCase(
            {}, {"link_out.yaml": "outside/config.yml"}, "link_out.yaml"
        ),
        "a nested file link named for a yml file": LinkCase(
            {}, {"deploy/link_out.yml": "outside/config.yml"}, "deploy/link_out.yml"
        ),
        "a directory link named for a yaml file": LinkCase(
            {}, {"link_out.yaml": "outside"}, "link_out.yaml"
        ),
        "a link to a yaml file named for a text file": LinkCase(
            {}, {"link_out.txt": "outside/config.yml"}, None
        ),
        "a link with an upper-case suffix": LinkCase(
            {}, {"link_out.YAML": "outside/config.yml"}, None
        ),
        "a link to a directory": LinkCase({}, {"creds": "outside"}, None),
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None
        ),
        "a link named for a yaml file that stays inside the tree": LinkCase(
            {}, {"inside.yaml": "settings.yml"}, None
        ),
        "a yaml link under a path a .gitignore names": LinkCase(
            {".gitignore": "deploy/\n"},
            {"deploy/link_out.yaml": "outside/config.yml"},
            "deploy/link_out.yaml",
        ),
    },
    "gosec": {
        "a link named for a Go file": LinkCase(
            {}, {"link_out.go": "outside/secret.py"}, "link_out.go"
        ),
        "a nested link named for a C file": LinkCase(
            {}, {"pkg/link_out.c": "outside/secret.py"}, "pkg/link_out.c"
        ),
        "a nested module file link": LinkCase(
            {}, {"sub/go.mod": "outside/config.yml"}, "sub/go.mod"
        ),
        "a vendor modules.txt link": LinkCase(
            {}, {"vendor/modules.txt": "outside/requirements.txt"}, "vendor/modules.txt"
        ),
        "a link to a directory an import can cross": LinkCase(
            {}, {"shared": "outside"}, "shared"
        ),
        "a nested link to a directory": LinkCase(
            {}, {"pkg/shared": "outside"}, "pkg/shared"
        ),
        "a link to a file with another name": LinkCase(
            {}, {"link_out.py": "outside/secret.py"}, None
        ),
        "a link to a Go file named for a text file": LinkCase(
            {}, {"link_out.txt": "outside/secret.py"}, None
        ),
        "a Go file name with a leading underscore": LinkCase(
            {}, {"_link_out.go": "outside/secret.py"}, None
        ),
        "a link to a directory no import path can hold": LinkCase(
            {}, {"my creds": "outside"}, None
        ),
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None
        ),
        "a link named for a Go file that stays inside the tree": LinkCase(
            {}, {"inside.go": "app.py"}, None
        ),
        "a Go file link under a path a .gitignore names": LinkCase(
            {".gitignore": "ignored/\n"},
            {"ignored/link_out.go": "outside/secret.py"},
            "ignored/link_out.go",
        ),
    },
    "dependency-check": {
        "a package.json link beside a lock file": LinkCase(
            {"web/package-lock.json": "{}\n"},
            {"web/package.json": "outside/config.yml"},
            "web/package.json",
        ),
        "a node_modules link below a manifest": LinkCase(
            {"package.json": "{}\n"}, {"node_modules": "outside"}, "node_modules"
        ),
        "a package directory link below a lock file": LinkCase(
            {"web/package-lock.json": "{}\n"},
            {"web/node_modules/left-pad": "outside"},
            "web/node_modules/left-pad",
        ),
        "a lock file naming a path outside the tree": LinkCase(
            {"web/package-lock.json": '{"packages": {"../../outside": {}}}\n'},
            {},
            "web/package-lock.json",
        ),
        "a package.json link with no lock file beside it": LinkCase(
            {}, {"web/package.json": "outside/config.yml"}, None
        ),
        "a link to a file": LinkCase({}, {"link_out.py": "outside/secret.py"}, None),
        "a link to a directory": LinkCase({}, {"creds": "outside"}, None),
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None
        ),
        "a node_modules link with no manifest above it": LinkCase(
            {}, {"web/node_modules/left-pad": "outside"}, None
        ),
        "a lock file naming a path inside the tree": LinkCase(
            {"web/package-lock.json": '{"packages": {"../app": {}}}\n'}, {}, None
        ),
        # The tree's .gitignore does not reach the rule: it looks at the walk, and the
        # analyzers open the package through the link whatever the ignore file says.
        "a package directory link below a lock file, with node_modules ignored": (
            LinkCase(
                {"web/package-lock.json": "{}\n", ".gitignore": "node_modules/\n"},
                {"web/node_modules/left-pad": "outside"},
                "web/node_modules/left-pad",
            )
        ),
    },
    # A scanner that runs on a copy holding no link: nothing is refused, and ``listed``
    # is every path its run lists as not scanned, sorted. A link that leaves the tree is
    # among them wherever it stands, and so is one that stays inside, with the reason
    # that what it leads to is scanned at its own path.
    "kics": {
        "a virtual environment's interpreter": LinkCase(
            {}, {".venv/bin/python": "outside/secret.py"}, None, (".venv/bin/python",)
        ),
        "a Nix result link to a directory": LinkCase(
            {}, {"result": "outside"}, None, ("result",)
        ),
        "a Bazel output link to a directory": LinkCase(
            {}, {"bazel-bin": "outside"}, None, ("bazel-bin",)
        ),
        "all three of those together": LinkCase(
            {},
            {
                ".venv/bin/python": "outside/secret.py",
                "result": "outside",
                "bazel-bin": "outside",
            },
            None,
            (".venv/bin/python", "bazel-bin", "result"),
        ),
        "a link to a file": LinkCase(
            {}, {"link_out.py": "outside/secret.py"}, None, ("link_out.py",)
        ),
        "a link to a directory": LinkCase({}, {"creds": "outside"}, None, ("creds",)),
        "a nested link": LinkCase(
            {},
            {"deep/er/link_out.yml": "outside/config.yml"},
            None,
            ("deep/er/link_out.yml",),
        ),
        "a dangling link": LinkCase(
            {}, {"gone.tf": "outside/missing.tf"}, None, ("gone.tf",)
        ),
        "a link to a file that stays inside the tree": LinkCase(
            {}, {"inside.py": "app.py"}, None, ("inside.py",)
        ),
        "a link to a directory that stays inside the tree": LinkCase(
            {"modules/m.tf": ""}, {"docs": "modules"}, None, ("docs",)
        ),
        "no link at all": LinkCase({}, {}, None, ()),
        "a link under a directory a .gitignore names": LinkCase(
            {".gitignore": "vendor/\n"},
            {"vendor/pkg/link_out.py": "outside/secret.py"},
            None,
            ("vendor/pkg/link_out.py",),
        ),
        "a link named by a .gitignore entry": LinkCase(
            {".gitignore": "link_out.py\n"},
            {"link_out.py": "outside/secret.py"},
            None,
            ("link_out.py",),
        ),
    },
}


@pytest.mark.parametrize("name", sorted(LINK_HANDLING))
@pytest.mark.unit
def test_each_scanners_link_handling_holds(tmp_path, monkeypatch, name):
    """What LINK_HANDLING says of each scanner, checked on a tree with such links."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setenv("SNYK_TOKEN", "placeholder-token")
    if name in ("trivy-repo", "trivy"):
        from automated_security_helper.plugin_modules.ash_builtin.scanners import (
            _trivy_scanner_base,
        )

        # No database update: the recorder replaces the run that would make one.
        monkeypatch.setattr(
            _trivy_scanner_base, "prepare_content_db", lambda *args, **kwargs: None
        )
    source = _tree(tmp_path, HANDLING_FILES, HANDLING_LINKS)
    module, scanner = _scanner_for(name, source, tmp_path)
    handling = LINK_HANDLING[name]

    if handling == READS_THE_SCAN_SET:
        import importlib

        seen: list[list[str]] = []
        # A scanner that does not import scan_set itself reads it through a helper
        # that imports it when called (cfn-nag and cdk-nag, through
        # cfn_template_model.cloudformation_candidate_files): spy on it there.
        # cfn-lint and cfn-guard read it through utils/cfn_template_discovery
        # (_SCAN_SET_MODULE).
        from automated_security_helper.utils import get_scan_set as get_scan_set_module

        if name in _SCAN_SET_MODULE:
            reads_from = importlib.import_module(_SCAN_SET_MODULE[name])
        elif hasattr(module, "scan_set"):
            reads_from = module
        else:
            reads_from = get_scan_set_module
        real = reads_from.scan_set

        def _spy(*args, **kwargs):
            seen.append([str(path) for path in real(*args, **kwargs)])
            raise _Stop

        scanner.dependencies_satisfied = True
        with (
            patch.object(reads_from, "scan_set", side_effect=_spy),
            patch.object(scanner, "_pre_scan", return_value=True),
            patch.object(scanner, "_post_scan"),
            patch.object(scanner, "_run_subprocess", side_effect=_Stop),
            # cfn-guard's rules come from an installed bundle, which the scan
            # reads before its templates; no rule is needed to reach them.
            (
                patch.object(scanner, "_selected_rules", return_value=[])
                if name == "cfn-guard"
                else contextlib.nullcontext()
            ),
        ):
            try:
                scanner.scan(target=source, target_type="source")
            except (_Stop, ScannerError):
                pass
        assert seen, f"{name} did not take its inputs from the scan set"
        assert any(path.endswith("/app.py") for path in seen[0]), seen[0]
        assert not [path for path in seen[0] if "link_out" in path]
        return

    if handling == REFUSES_THE_TARGET:
        refusal = _refusal(scanner, source)
        assert "'link_out.py'" in refusal, refusal
        assert "link leaves the scanned tree" in refusal, refusal
        return

    if handling == RUNS_ON_A_COPY:
        # The tool starts in a copy that holds each regular file of the tree and no
        # link, and nothing of what a link leads to; every link is listed.
        _own_temp_root(tmp_path, monkeypatch)
        _kics_on_path(module, tmp_path, monkeypatch)
        seen = _what_the_copy_holds(scanner, source)
        assert seen["argv"][-1] == "--path=.", seen["argv"]
        assert seen["links"] == [], seen["links"]
        assert sorted(seen["files"]) == sorted(HANDLING_FILES), sorted(seen["files"])
        _no_outside_bytes(seen["files"])
        assert seen["listed"] == sorted(HANDLING_LINKS), seen["listed"]
        return

    if handling == REFUSES_A_REACHABLE_LINK:
        # Which links it refuses depends on the tool, so its trees are LINK_CASES's.
        return

    if name in _OWN_SCAN:
        argv = _recorded_argv(scanner, source)
    else:
        argv, _, _ = scanner._execute_scan(source, "source", [])
    naming_the_link = [str(arg) for arg in argv if "link_out" in str(arg)]
    if handling == EXCLUDES_THE_LINK:
        assert naming_the_link, argv
    else:
        assert handling == FOLLOWS_NO_LINK
        assert naming_the_link == [], argv


def _link_case_params(handling: str):
    """The trees of ``LINK_CASES`` for the scanners whose link handling is ``handling``."""
    return [
        pytest.param(name, case_id, id=f"{name}: {case_id}")
        for name, cases in LINK_CASES.items()
        if LINK_HANDLING[name] == handling
        for case_id in cases
    ]


@pytest.mark.unit
def test_every_scanner_that_refuses_a_reachable_link_has_trees_of_both_kinds():
    """Each has a link its rule refuses and one it leaves alone, so neither is vacuous."""
    refusing = {
        name
        for name, handling in LINK_HANDLING.items()
        if handling == REFUSES_A_REACHABLE_LINK
    }
    copying = {
        name for name, handling in LINK_HANDLING.items() if handling == RUNS_ON_A_COPY
    }

    assert set(LINK_CASES) == refusing | copying
    for name in refusing:
        cases = LINK_CASES[name]
        refused = [case_id for case_id, case in cases.items() if case.refused]
        assert refused, f"{name} has no link its rule refuses"
        assert len(refused) < len(cases), f"{name} has no link its rule leaves alone"
    for name in copying:
        cases = LINK_CASES[name]
        listing = [case_id for case_id, case in cases.items() if case.listed]
        assert listing, f"{name} has no tree whose run lists a link"
        assert len(listing) < len(cases), f"{name} has no tree whose run lists none"
        assert not [case_id for case_id, case in cases.items() if case.refused], (
            f"{name} runs on every tree, so none of its trees is refused"
        )


@pytest.mark.parametrize("name, case_id", _link_case_params(RUNS_ON_A_COPY))
@pytest.mark.unit
def test_a_scanner_that_runs_on_a_copy_lists_each_input_it_leaves_out(
    tmp_path, monkeypatch, name, case_id
):
    """Nothing is refused. The tool starts in a copy that holds every regular file of
    the tree and no link, nothing a link leads to, and each link is listed as not
    scanned, a link that stays inside the tree among them."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    case = LINK_CASES[name][case_id]
    source = _tree(tmp_path, {**HANDLING_FILES, **case.files}, case.links)
    module, scanner = _scanner_for(name, source, tmp_path)
    _own_temp_root(tmp_path, monkeypatch)
    _kics_on_path(module, tmp_path, monkeypatch)

    seen = _what_the_copy_holds(scanner, source)

    regular = sorted(
        path.relative_to(source).as_posix()
        for path in source.rglob("*")
        if path.is_file() and not path.is_symlink()
    )
    assert seen["links"] == [], seen["links"]
    assert sorted(seen["files"]) == regular, sorted(seen["files"])
    _no_outside_bytes(seen["files"])
    assert seen["listed"] == sorted(case.listed), seen["listed"]


@pytest.mark.parametrize("name, case_id", _link_case_params(REFUSES_A_REACHABLE_LINK))
@pytest.mark.unit
def test_a_link_is_refused_only_when_its_tool_reads_it(
    tmp_path, monkeypatch, name, case_id
):
    """A link the scanner's tool reads stops the scan: the error names it and the
    tool is not started. Any other link is left alone by the scanner's own check."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    case = LINK_CASES[name][case_id]
    source = _tree(tmp_path, {**HANDLING_FILES, **case.files}, case.links)
    _, scanner = _scanner_for(name, source, tmp_path)

    if case.refused is None:
        scanner._refuse_links_leaving(source)
        return

    refusal = _refusal(scanner, source)
    assert f"'{case.refused}'" in refusal, refusal
    if case.links:
        assert "link leaves the scanned tree" in refusal, refusal


# ---------------------------------------------------------------------------
# grype and syft
# ---------------------------------------------------------------------------

LINKS = {
    "link_out.txt": "outside/requirements.txt",
    "deep/requirements.txt": "outside/requirements.txt",
    "l[1]{a,b}*?.txt": "outside/requirements.txt",
    "back\\slash.txt": "outside/requirements.txt",
    "in_tree.txt": "real/requirements.txt",
}
FILES = {"requirements.txt": "six==1.0.0\n", "real/requirements.txt": "idna==2.0\n"}
DOUBLESTAR_EXCLUDES = {
    "./link_out.txt",
    "./deep/requirements.txt",
    "./l\\[1\\]\\{a,b\\}\\*\\?.txt",
    "./back\\\\slash.txt",
}


@pytest.mark.unit
def test_grype_is_given_each_link_leaving_its_target_and_nothing_else(tmp_path):
    from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
        GrypeScanner,
        GrypeScannerConfig,
    )

    source = _tree(tmp_path, FILES, LINKS)
    scanner = GrypeScanner(
        context=_context(source, tmp_path), config=GrypeScannerConfig()
    )
    before = [(a.key, a.value) for a in scanner.args.extra_args]

    argv, _, _ = scanner._execute_scan(source, "source", [])

    assert set(_values(argv, "--exclude")) == DOUBLESTAR_EXCLUDES
    # For this resolution only: the next target has links of its own.
    assert [(a.key, a.value) for a in scanner.args.extra_args] == before


def _scanner_named(name: str, source: Path, base: Path):
    if name == "grype":
        from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
            GrypeScanner as scanner_class,
            GrypeScannerConfig as config_class,
        )
    elif name == "checkov":
        from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
            CheckovScanner as scanner_class,
            CheckovScannerConfig as config_class,
        )
    else:
        from automated_security_helper.plugin_modules.ash_builtin.scanners.bandit_scanner import (
            BanditScanner as scanner_class,
            BanditScannerConfig as config_class,
        )
    return scanner_class(context=_context(source, base), config=config_class())


@pytest.mark.parametrize("name", ["grype", "checkov", "bandit"])
@pytest.mark.unit
def test_the_list_extra_args_held_is_left_as_it_was(tmp_path, name):
    """The per-target entries go into a new list, not the one extra_args held.

    Code holding that list (a caller, a test) saw the link entries appended to it,
    even though extra_args itself was set back to a copy afterwards. And extra_args
    is that same list again after the resolution, not a copy of it.
    """
    # No glob character in a link name: bandit refuses a target with one.
    source = _tree(
        tmp_path,
        {**FILES, "main.tf": "", "app.py": "x = 1\n"},
        {
            "link_out.txt": "outside/requirements.txt",
            "deep/requirements.txt": "outside/requirements.txt",
            "link_out.tf": "outside/main.tf",
            "link_out.py": "outside/secret.py",
            "in_tree.txt": "real/requirements.txt",
        },
    )
    scanner = _scanner_named(name, source, tmp_path)
    held = scanner.args.extra_args
    before = [(a.key, a.value) for a in held]

    argv, _, _ = scanner._execute_scan(source, "source", [])

    assert [(a.key, a.value) for a in held] == before
    assert scanner.args.extra_args is held
    # And the per-target entries did reach this resolution.
    assert any("link_out" in str(arg) for arg in argv)


@pytest.mark.unit
def test_grypes_own_resolution_leaves_the_list_it_holds_as_it_was(tmp_path):
    """grype's _resolve_arguments adds an --exclude per ASH output directory inside
    the target, for that resolution only, in a new list: the one extra_args held is
    left as it was and is extra_args again afterwards."""
    from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
        GrypeScanner,
        GrypeScannerConfig,
    )

    source = _tree(tmp_path, {**FILES}, {})
    output = source / ".ash" / "ash_output"
    output.mkdir(parents=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )
    scanner = GrypeScanner(context=context, config=GrypeScannerConfig())
    held = scanner.args.extra_args
    before = [(a.key, a.value) for a in held]

    argv = scanner._resolve_arguments(
        target=f"dir:{source.as_posix()}", results_file=tmp_path / "r.sarif"
    )

    assert [(a.key, a.value) for a in held] == before
    assert scanner.args.extra_args is held
    # And the output directory's exclude did reach this resolution.
    assert any(".ash" in str(arg) for arg in _values(argv, "--exclude")), argv


@pytest.mark.parametrize("name", ["grype", "checkov", "bandit"])
@pytest.mark.unit
def test_a_target_with_no_link_leaving_it_leaves_the_list_as_it_was(tmp_path, name):
    """The entries every resolution adds (bandit's --ini, grype's --config) too.

    With no link to leave out, the list extra_args held was the one these were
    added to, and as that list is the one put back, each scan added one more.
    """
    source = _tree(tmp_path, {**FILES, "main.tf": "", "app.py": "x = 1\n"}, {})
    scanner = _scanner_named(name, source, tmp_path)
    held = scanner.args.extra_args
    before = [(a.key, a.value) for a in held]

    first, _, _ = scanner._execute_scan(source, "source", [])
    second, _, _ = scanner._execute_scan(source, "source", [])

    assert [(a.key, a.value) for a in held] == before
    assert scanner.args.extra_args is held
    # The same options again; an empty config file's path is new each time.
    assert len(second) == len(first)
    assert [arg for arg in second if str(arg).startswith("-")] == [
        arg for arg in first if str(arg).startswith("-")
    ]


@pytest.mark.unit
def test_syft_is_given_each_link_leaving_its_target_and_nothing_else(tmp_path):
    from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
        SyftScanner,
        SyftScannerConfig,
    )

    source = _tree(tmp_path, FILES, LINKS)
    scanner = SyftScanner(
        context=_context(source, tmp_path), config=SyftScannerConfig()
    )

    argv = _recorded_argv(scanner, source)

    assert set(_values(argv, "--exclude")) == DOUBLESTAR_EXCLUDES


@pytest.mark.unit
def test_the_operators_syft_excludes_are_kept_beside_them(tmp_path):
    from automated_security_helper.models.core import IgnorePathWithReason
    from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
        SyftScanner,
        SyftScannerConfig,
        SyftScannerConfigOptions,
    )

    source = _tree(tmp_path, FILES, {"link_out.txt": "outside/requirements.txt"})
    config = SyftScannerConfig(
        options=SyftScannerConfigOptions(
            exclude=[IgnorePathWithReason(path="./vendor/**", reason="vendored")]
        )
    )
    scanner = SyftScanner(context=_context(source, tmp_path), config=config)

    argv = _recorded_argv(scanner, source)

    assert sorted(_values(argv, "--exclude")) == ["./link_out.txt", "./vendor/**"]


# ---------------------------------------------------------------------------
# trivy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scanner_name", ["trivy-repo", "trivy"])
@pytest.mark.unit
def test_trivy_is_given_each_link_leaving_its_target_without_a_comma(
    tmp_path, monkeypatch, scanner_name
):
    """Both trivy scanners build their argv in the shared base's terms."""
    from automated_security_helper.plugin_modules.ash_builtin.scanners import (
        _trivy_scanner_base,
    )
    from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
        TrivyScanner,
        TrivyScannerConfig,
    )
    from automated_security_helper.plugin_modules.ash_trivy_plugins import (
        trivy_repo_scanner,
    )

    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    # No database update: the recorder below replaces the run that would make one.
    monkeypatch.setattr(
        _trivy_scanner_base, "prepare_content_db", lambda *args, **kwargs: None
    )
    source = _tree(
        tmp_path,
        FILES,
        {
            "link_out.txt": "outside/requirements.txt",
            "deep/config.yml": "outside/config.yml",
            "we[1]*?{x}.txt": "outside/requirements.txt",
            "co,mma.txt": "outside/requirements.txt",
            "in_tree.txt": "real/requirements.txt",
        },
    )
    if scanner_name == "trivy":
        scanner = TrivyScanner(
            context=_context(source, tmp_path), config=TrivyScannerConfig()
        )
    else:
        scanner = trivy_repo_scanner.TrivyRepoScanner(
            context=_context(source, tmp_path),
            config=trivy_repo_scanner.TrivyRepoScannerConfig(),
        )

    argv = _recorded_argv(scanner, source)

    assert set(_values(argv, "--skip-files")) == {
        "link_out.txt",
        "deep/config.yml",
        "we\\[1\\]\\*\\?\\{x\\}.txt",
    }


@pytest.mark.unit
def test_a_link_trivy_cannot_be_given_is_logged_once(tmp_path):
    """A link left out of --skip-files is named in one debug record, not dropped silently."""
    from automated_security_helper.utils import link_exclusions
    from automated_security_helper.utils.log import ASH_LOGGER

    source = _tree(
        tmp_path,
        FILES,
        {
            "link_out.txt": "outside/requirements.txt",
            "co,mma.txt": "outside/requirements.txt",
            'quo"te.txt': "outside/requirements.txt",
            "line\nbreak.txt": "outside/requirements.txt",
        },
    )

    with patch.object(ASH_LOGGER, "debug") as debug:
        values = link_exclusions.trivy_skip_files(source)

    assert values == ["link_out.txt"]
    assert debug.call_count == 1
    args = debug.call_args.args
    message = args[0] % args[1:]
    for left_out in ("co,mma.txt", 'quo"te.txt', "line\nbreak.txt"):
        assert repr(left_out) in message
    assert "'link_out.txt'" not in message


@pytest.mark.unit
def test_nothing_is_logged_when_every_link_can_be_given_to_trivy(tmp_path):
    from automated_security_helper.utils import link_exclusions
    from automated_security_helper.utils.log import ASH_LOGGER

    source = _tree(tmp_path, FILES, {"link_out.txt": "outside/requirements.txt"})

    with patch.object(ASH_LOGGER, "debug") as debug:
        assert link_exclusions.trivy_skip_files(source) == ["link_out.txt"]

    debug.assert_not_called()


# ---------------------------------------------------------------------------
# semgrep and opengrep
# ---------------------------------------------------------------------------


@pytest.fixture(params=["semgrep", "opengrep"])
def grep_scanner_class(request):
    if request.param == "semgrep":
        from automated_security_helper.plugin_modules.ash_builtin.scanners.semgrep_scanner import (
            SemgrepScanner,
            SemgrepScannerConfig,
        )

        return SemgrepScanner, SemgrepScannerConfig
    from automated_security_helper.plugin_modules.ash_builtin.scanners.opengrep_scanner import (
        OpengrepScanner,
        OpengrepScannerConfig,
    )

    return OpengrepScanner, OpengrepScannerConfig


def _added_excludes(scanner, source: Path) -> list[str]:
    """The ``--exclude`` values the scan adds to the scanner's configured ones.

    The configured ones take both forms: the tools' default ignore list as a split
    ``--exclude <pattern>`` pair, and the operator's patterns joined as
    ``--exclude=<pattern>`` (the key carries the value).
    """
    prefix = "--exclude="
    configured = []
    for arg in scanner.args.extra_args:
        if arg.key == "--exclude":
            configured.append(arg.value)
        elif str(arg.key).startswith(prefix):
            configured.append(str(arg.key)[len(prefix) :])
    argv, _, _ = scanner._execute_scan(source, "source", [])
    added = list(_values(argv, "--exclude"))
    for value in configured:
        added.remove(value)
    return added


@pytest.mark.unit
def test_a_grep_scanner_is_given_no_link_exclusion(
    tmp_path, monkeypatch, grep_scanner_class
):
    """semgrep and opengrep follow no link, and their --exclude cannot name one path.

    A link's name was passed when nothing else below the target had it. semgrep
    matches that name against paths below its project root, the git work tree's
    root, so a name that is also one of the target's own directories hid the whole
    target (54 results down to 0, measured with semgrep 1.180.0).
    """
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    scanner_class, config_class = grep_scanner_class
    source = _tree(
        tmp_path,
        {"app.py": "x = 1\n"},
        {
            "link_out.py": "outside/secret.py",
            "deep/vendor_conf.yml": "outside/config.yml",
            "dir_out": "outside",
            "in_tree.py": "app.py",
        },
    )
    scanner = scanner_class(context=_context(source, tmp_path), config=config_class())
    before = [(a.key, a.value) for a in scanner.args.extra_args]

    assert _added_excludes(scanner, source) == []
    assert [(a.key, a.value) for a in scanner.args.extra_args] == before


@pytest.mark.integration
def test_a_link_named_like_the_targets_own_directory_does_not_hide_it(
    tmp_path, monkeypatch, grep_scanner_class
):
    """The target is a directory inside a git work tree, as a workspace project is."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    scanner_class, config_class = grep_scanner_class
    repo = tmp_path / "repo"
    repo.mkdir()
    run_git("init", "-q", str(repo), check=True)
    project = repo / "proj"
    (project / "sub").mkdir(parents=True)
    (project / "real.py").write_text("x = 1\n", encoding="utf-8")
    (project / "sub" / "proj").symlink_to(tmp_path / "elsewhere" / "proj")
    scanner = scanner_class(context=_context(project, tmp_path), config=config_class())

    added = _added_excludes(scanner, project)

    assert "proj" not in added
    assert added == []


# ---------------------------------------------------------------------------
# snyk-code
# ---------------------------------------------------------------------------


def _snyk(source: Path, base: Path, monkeypatch):
    from automated_security_helper.plugin_modules.ash_snyk_plugins import (
        snyk_code_scanner,
    )

    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setenv("SNYK_TOKEN", "placeholder-token")
    return snyk_code_scanner.SnykCodeScanner(
        context=_context(source, base),
        config=snyk_code_scanner.SnykCodeScannerConfig(),
    )


@pytest.fixture
def snyk_refusals_set_aside(monkeypatch):
    """Run snyk-code's scan() without the refusals that come before the copy, so a
    cell can look at what the copy itself leaves out of a tree they would stop."""
    from automated_security_helper.plugin_modules.ash_snyk_plugins import (
        snyk_code_scanner,
    )

    for refusal in (
        "_refuse_output_dir_inside",
        "_refuse_links_leaving",
        "_refuse_ignored_files",
    ):
        monkeypatch.setattr(
            snyk_code_scanner.SnykCodeScanner,
            refusal,
            lambda self, *args, **kwargs: None,
        )


@pytest.mark.parametrize(
    "links, named",
    [
        ({"config.yml": "outside/config.yml"}, "config.yml"),
        ({"creds": "outside"}, "creds"),
        ({"deep/aws": "outside"}, "deep/aws"),
    ],
    ids=["file", "top-level directory", "nested directory"],
)
@pytest.mark.unit
def test_snyk_code_refuses_a_target_holding_a_link_leaving_it(
    tmp_path, monkeypatch, links, named
):
    """A link to a file, or to a directory such as one pointing at ~/.aws, whose
    target is outside the directory: snyk is not started and the error names it."""
    source = _tree(tmp_path, {"app.py": "x = 1\n"}, links)
    scanner = _snyk(source, tmp_path, monkeypatch)

    refusal = _refusal(scanner, source)

    assert f"'{named}': link leaves the scanned tree" in refusal, refusal


@pytest.mark.unit
def test_snyk_codes_copy_leaves_out_a_link_leaving_the_target(
    tmp_path, monkeypatch, snyk_refusals_set_aside
):
    """Nor a link inside it: snyk reads only the target's regular files."""
    source = _tree(
        tmp_path,
        {"app.py": "x = 1\n"},
        {"config.yml": "outside/config.yml", "in_tree.py": "app.py"},
    )
    scanner = _snyk(source, tmp_path, monkeypatch)

    read = _what_snyk_reads(scanner, source)

    assert sorted(read["files"]) == ["app.py"]
    assert read["links"] == []
    _no_outside_bytes(read["files"])


@pytest.mark.parametrize(
    "link",
    ["creds", "deep/aws"],
    ids=["top-level", "nested"],
)
@pytest.mark.unit
def test_snyk_codes_copy_holds_nothing_below_a_directory_link_leaving_it(
    tmp_path, monkeypatch, snyk_refusals_set_aside, link
):
    """A link to a directory outside, such as one pointing at ~/.aws.

    snyk might read every file below it. The scan set does not enter a directory
    link, so nothing below it is in the copy snyk is given.
    """
    source = _tree(tmp_path, {"app.py": "x = 1\n"}, {link: "outside"})
    scanner = _snyk(source, tmp_path, monkeypatch)

    read = _what_snyk_reads(scanner, source)

    assert sorted(read["files"]) == ["app.py"]
    assert read["links"] == []
    _no_outside_bytes(read["files"])


# The two guards the copy rests on, each pinned alone on the scan set's own output:
# the cells above go red only when both are off for a kind of link, since the copy
# (open_in_scanned_tree) refuses a link the scan set kept.


@pytest.mark.unit
def test_the_scan_set_snyk_code_copies_leaves_out_a_file_link_leaving_it(tmp_path):
    from automated_security_helper.utils.get_scan_set import scan_set

    source = _tree(
        tmp_path,
        {"app.py": "x = 1\n"},
        {"config.yml": "outside/config.yml", "in_tree.py": "app.py"},
    )

    files = scan_set(source=str(source), output=str(tmp_path / "ash-output"))

    assert sorted(Path(f).relative_to(source).as_posix() for f in files) == [
        "app.py",
        "in_tree.py",
    ]


@pytest.mark.unit
def test_the_scan_set_snyk_code_copies_does_not_enter_a_directory_link(tmp_path):
    """Not even one to a directory inside the tree, whose files all resolve inside
    it: so nothing below a directory link reaches the copy by the scan set."""
    from automated_security_helper.utils.get_scan_set import scan_set

    source = _tree(
        tmp_path,
        {"app.py": "x = 1\n", "real/x.py": "y = 2\n"},
        {"alias": "real", "creds": "outside"},
    )

    files = scan_set(source=str(source), output=str(tmp_path / "ash-output"))

    assert sorted(Path(f).relative_to(source).as_posix() for f in files) == [
        "app.py",
        "real/x.py",
    ]


@pytest.mark.unit
def test_snyk_code_still_scans_a_target_whose_links_stay_inside(tmp_path, monkeypatch):
    source = _tree(
        tmp_path,
        {"app.py": "x = 1\n", "real/x.py": "y = 2\n"},
        {"in_tree.py": "app.py", "dir_in": "real"},
    )
    scanner = _snyk(source, tmp_path, monkeypatch)

    argv = _recorded_argv(scanner, source)

    assert argv[:3] == ["snyk", "code", "test"]
