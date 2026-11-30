"""dependency-check is not told to skip a file committed under ASH's output directory.

The default output directory, ``.ash/ash_output``, is a fixed path inside the scanned
tree, and a repository can commit files to it. The scanner gave ``--exclude`` the run's
whole output directory (``ScannerPluginBase._output_dir_inside``), so a
``requirements.txt`` committed under ``.ash/ash_output/hidden/`` was never analyzed,
while the scanners that take ``_ash_output_dirs_inside`` (checkov, grype, syft, bandit,
trivy) read it. The scanner now takes that helper alone: the output directory is skipped
whole when git lists no committed file under it, and ASH's own directories in it
otherwise. The check that refuses a lock file naming a path outside the tree leaves out
the same directories, so a lock file committed there is checked like any other.

These tests read the command line ``_build_arguments`` writes and the refusal
``_refuse_links_leaving`` raises, so no dependency-check binary runs. Every
``--exclude`` value ASH writes is ``**/<directory>/**``, which the tests read as the
directory it names below the scanned root.

Two tests fail when the scanner excludes the run's whole output directory:

- ``test_a_file_committed_under_the_output_dir_is_not_excluded``
- ``test_a_lock_file_committed_under_the_output_dir_is_checked_like_any_other``; the
  check that refuses a lock file naming a path outside the tree leaves out the same
  directories

The rest pass either way. They pin what must not weaken: every directory ASH creates
in its output directory is still excluded, the output directory is still excluded
whole when it holds nothing the repository committed, and a file committed under an
earlier run's ``.ash/ash_output`` is still analyzed when this run's output is
elsewhere.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_dependency_check_plugins import (
    dependency_check_scanner as ds,
)
from automated_security_helper.plugin_modules.ash_dependency_check_plugins.dependency_check_scanner import (
    DependencyCheckScanner,
    DependencyCheckScannerConfig,
)
from automated_security_helper.utils.scan_output_dirs import ash_own_dir_names
from tests.unit.workspace.test_execution import _git

#: Every test here runs git.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

DEFAULT_OUTPUT = ".ash/ash_output"

#: Committed to git under ASH's default output directory, in directories ASH never
#: creates there.
COMMITTED = (
    ".ash/ash_output/hidden/requirements.txt",
    ".ash/ash_output/hidden/deep/settings.txt",
)
#: What ASH wrote there: in no index.
ASH_WROTE = (
    ".ash/ash_output/reports/ash.sarif",
    ".ash/ash_output/scanners/dependency-check/source/report.sarif",
)

#: A lock file naming a path that leaves the scanned tree from where it sits.
LEAVING_LOCK = {"lockfileVersion": 3, "packages": {"": {}, "../../../../outside": {}}}


@pytest.fixture(autouse=True)
def no_nvd_key(monkeypatch):
    """A key in the environment would make the builder write a properties file."""
    monkeypatch.delenv(ds.NVD_API_KEY_ENV, raising=False)


def _tree(root: Path, *, commit_output: bool = True) -> Path:
    """``repo/``, a git checkout: ``app.py``, the committed files and what ASH wrote.

    ``app.py`` and, unless *commit_output* is False, the committed files are staged.
    Nothing ASH wrote is.
    """
    source = root / "repo"
    for relative in ("app.py", *COMMITTED, *ASH_WROTE):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("flask==0.1\n", encoding="utf-8")
    assert _git(source, "init", "-q").returncode == 0
    staged = ("app.py", *COMMITTED) if commit_output else ("app.py",)
    added = _git(source, "add", "--", *staged)
    assert added.returncode == 0, added.stderr
    return source


def _scanner(source: Path, output: Path) -> DependencyCheckScanner:
    return DependencyCheckScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=DependencyCheckScannerConfig(enabled=True),
    )


def _excluded(
    scanner: DependencyCheckScanner, source: Path, tmp_path: Path
) -> List[str]:
    """The directories the command line leaves out, as each ``--exclude`` names one."""
    argv = scanner._build_arguments(source, tmp_path / "results" / "report.sarif")
    directories = []
    for token in argv:
        if not token.startswith("--exclude="):
            continue
        pattern = token.removeprefix("--exclude=")
        assert pattern.startswith("**/") and pattern.endswith("/**"), pattern
        directories.append(pattern[len("**/") : -len("/**")])
    return directories


def _left_out(directories: List[str], relative: str) -> bool:
    """Whether the tool skips *relative*, a path below the scanned root.

    ``**/<directory>/**`` skips what is at or below the directory it names. Compared
    literally: no name in these tests holds a pattern character.
    """
    return any(
        relative == directory or relative.startswith(f"{directory}/")
        for directory in directories
    )


def test_a_file_committed_under_the_output_dir_is_not_excluded(tmp_path):
    source = _tree(tmp_path)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    directories = _excluded(scanner, source, tmp_path)

    for relative in COMMITTED:
        assert not _left_out(directories, relative), directories
    # The control: ASH's own files beside them are still left out.
    for relative in ASH_WROTE:
        assert _left_out(directories, relative), directories


@pytest.mark.parametrize("name", ash_own_dir_names())
def test_each_directory_ash_creates_in_its_output_dir_is_still_excluded(tmp_path, name):
    """Nothing ASH generates is read by the tool because the repository also committed
    a file in the same output directory."""
    source = _tree(tmp_path)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    directories = _excluded(scanner, source, tmp_path)

    assert _left_out(directories, f"{DEFAULT_OUTPUT}/{name}/anything"), directories


def test_without_a_committed_file_the_output_dir_is_excluded_whole(tmp_path):
    source = _tree(tmp_path, commit_output=False)
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    assert _excluded(scanner, source, tmp_path) == [DEFAULT_OUTPUT]


def test_a_file_committed_under_an_earlier_runs_output_dir_is_not_excluded(tmp_path):
    """This run's output is elsewhere, so the ``.ash/ash_output`` in the tree is an
    earlier run's, which git lists a committed file in."""
    source = _tree(tmp_path)
    scanner = _scanner(source, tmp_path / "out")

    directories = _excluded(scanner, source, tmp_path)

    for relative in COMMITTED:
        assert not _left_out(directories, relative), directories
    for relative in ASH_WROTE:
        assert _left_out(directories, relative), directories


def test_a_lock_file_committed_under_the_output_dir_is_checked_like_any_other(tmp_path):
    """The tool reads the committed lock file now, and joins each name in it to the
    directory holding it, so ASH checks the names as it does for a lock file anywhere
    else in the tree: this one names a path that leaves it."""
    source = _tree(tmp_path)
    lock = ".ash/ash_output/hidden/package-lock.json"
    (source / lock).write_text(json.dumps(LEAVING_LOCK), encoding="utf-8")
    added = _git(source, "add", "--", lock)
    assert added.returncode == 0, added.stderr
    scanner = _scanner(source, source / DEFAULT_OUTPUT)

    with pytest.raises(ScannerError, match="leaves the scanned tree"):
        scanner._refuse_links_leaving(source)
